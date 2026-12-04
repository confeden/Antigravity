use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// The actual receiving parent retains the work before its outer worker starts.
pub(crate) struct ResolverWork {
    state: Mutex<ResolverWorkState>,
    cancelled: ResolverCancellation,
    receiver: thread::Thread,
}

#[derive(Clone)]
pub(crate) struct ResolverCancellation {
    local: Arc<AtomicBool>,
    parent: Arc<AtomicBool>,
}

impl ResolverCancellation {
    pub(crate) fn is_cancelled(&self) -> bool {
        self.local.load(Ordering::Acquire) || self.parent.load(Ordering::Acquire)
    }

    pub(crate) fn remaining(&self, deadline: Instant) -> Result<Duration, String> {
        if self.is_cancelled() {
            return Err("WSL DNS resolver cancelled".into());
        }
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| "WSL DNS resolver deadline expired".into())
    }
}

struct ResolverWorkState {
    closed: bool,
    entries: Vec<ResolverEntry>,
}

struct ResolverEntry {
    kind: ResolverChildKind,
    thread: Option<thread::ThreadId>,
    state: ResolverEntryState,
}

enum ResolverEntryState {
    Reserved,
    Running(Option<thread::JoinHandle<ResolverChildResult>>),
    Finished(Option<thread::Result<ResolverChildResult>>),
    StartFailed(Option<std::io::Error>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolverChildKind {
    Liveness(IpAddr),
    Provider(usize),
    Reference(Ipv4Addr),
    ControlProvider(usize),
    ControlReference(Ipv4Addr),
}

/// The receiver retains observations privately and summarizes reply sizes.
pub(crate) enum ResolverObservation {
    Reply(Vec<u8>),
    NoAnswer,
    Error(String),
    Reachable(bool),
    Cancelled,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolverDelivery {
    Sent,
    NoMessage,
    ReceiverGone,
    Cancelled,
    Expired,
}

pub(crate) struct ResolverChildResult {
    pub(crate) observation: ResolverObservation,
    pub(crate) delivery: ResolverDelivery,
    pub(crate) cancelled: bool,
}

pub(crate) enum ResolverTermination {
    StartFailed(std::io::Error),
    Finished(thread::Result<ResolverChildResult>),
}

pub(crate) struct ResolverTerminal {
    pub(crate) kind: ResolverChildKind,
    pub(crate) thread: Option<thread::ThreadId>,
    /// The owner cancellation flag sampled at transfer.
    pub(crate) cancelled: bool,
    pub(crate) result: ResolverTermination,
}

struct ResolverWake(thread::Thread);

impl Drop for ResolverWake {
    fn drop(&mut self) {
        self.0.unpark();
    }
}

impl ResolverWork {
    pub(crate) fn with_cancellation(receiver: thread::Thread, parent: Arc<AtomicBool>) -> Self {
        Self {
            state: Mutex::new(ResolverWorkState {
                closed: false,
                entries: Vec::new(),
            }),
            cancelled: ResolverCancellation {
                local: Arc::new(AtomicBool::new(false)),
                parent,
            },
            receiver,
        }
    }

    pub(crate) fn cancel(&self) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.closed = true;
        self.cancelled.local.store(true, Ordering::Release);
        drop(state);
        self.receiver.unpark();
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.is_cancelled()
    }

    pub(crate) fn remaining(&self, deadline: Instant) -> Result<Duration, String> {
        self.cancelled.remaining(deadline)
    }

    /// Return a timely reply to the discovery worker while keeping each actual
    /// terminal, including late replies, private to the receiving parent.
    pub(crate) fn spawn_reply(
        &self,
        kind: ResolverChildKind,
        deadline: Instant,
        sender: mpsc::Sender<(ResolverChildKind, Vec<u8>)>,
        operation: impl FnOnce(&ResolverCancellation) -> Result<Option<Vec<u8>>, String> + Send + 'static,
    ) -> Result<(), String> {
        self.remaining(deadline)?;
        self.spawn(kind, move |cancelled| {
            let result = cancelled.remaining(deadline).and_then(|_| operation(cancelled));
            let (observation, delivery) = match result {
                Ok(Some(reply)) => {
                    let delivery = if cancelled.is_cancelled() {
                        ResolverDelivery::Cancelled
                    } else if Instant::now() >= deadline {
                        ResolverDelivery::Expired
                    } else if sender.send((kind, reply.clone())).is_ok() {
                        ResolverDelivery::Sent
                    } else {
                        ResolverDelivery::ReceiverGone
                    };
                    (ResolverObservation::Reply(reply), delivery)
                }
                Ok(None) => (ResolverObservation::NoAnswer, ResolverDelivery::NoMessage),
                Err(error) => (ResolverObservation::Error(error), ResolverDelivery::NoMessage),
            };
            ResolverChildResult { observation, delivery, cancelled: cancelled.is_cancelled() }
        })
    }

    /// Admit a short in-memory publication while serialized with `cancel`.
    /// The closure must avoid I/O and must never re-enter this work. The parent
    /// cancellation flag is sampled once, at entry.
    pub(crate) fn with_open<T>(&self, operation: impl FnOnce() -> T) -> Result<T, String> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.closed || self.is_cancelled() {
            return Err("resolver work admission is closed; launched children remain owned".into());
        }
        let result = operation();
        drop(state);
        Ok(result)
    }

    pub(crate) fn spawn(
        &self,
        kind: ResolverChildKind,
        operation: impl FnOnce(&ResolverCancellation) -> ResolverChildResult + Send + 'static,
    ) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.closed || self.is_cancelled() {
            return Err("resolver work admission is closed; launched children remain owned".into());
        }
        state.entries.try_reserve(1).map_err(|error| error.to_string())?;
        let index = state.entries.len();
        state.entries.push(ResolverEntry {
            kind,
            thread: None,
            state: ResolverEntryState::Reserved,
        });
        let cancelled = self.cancelled.clone();
        let receiver = self.receiver.clone();
        let started = thread::Builder::new().spawn(move || {
            let _wake = ResolverWake(receiver);
            if cancelled.is_cancelled() {
                return ResolverChildResult {
                    observation: ResolverObservation::Cancelled,
                    delivery: ResolverDelivery::Cancelled,
                    cancelled: true,
                };
            }
            let mut result = operation(&cancelled);
            result.cancelled = cancelled.is_cancelled();
            result
        });
        match started {
            Ok(handle) => {
                let id = handle.thread().id();
                state.entries[index].state = ResolverEntryState::Running(Some(handle));
                state.entries[index].thread = Some(id);
                Ok(())
            }
            Err(error) => {
                state.entries[index].state = ResolverEntryState::StartFailed(Some(error));
                Err("resolver child did not start; actual launch error retained".into())
            }
        }
    }

    /// Join only actual finished handles. Joined terminals stay owned here.
    fn poll_finished(&self) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        for entry in &mut state.entries {
            if let ResolverEntryState::Running(handle) = &mut entry.state {
                if handle.as_ref().is_some_and(|handle| handle.is_finished()) {
                    let result = handle.take().expect("finished resolver handle").join();
                    entry.state = ResolverEntryState::Finished(Some(result));
                }
            }
        }
        Ok(())
    }

    /// Reserve capacity before transferring terminals to the retained parent buffer.
    pub(crate) fn receive_into(&self, result: &mut Vec<ResolverTerminal>) -> Result<(), String> {
        self.poll_finished()?;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        result.try_reserve(state.entries.len()).map_err(|error| error.to_string())?;
        for entry in &mut state.entries {
            let terminal = match &mut entry.state {
                ResolverEntryState::Finished(value) => value.take().map(ResolverTermination::Finished),
                ResolverEntryState::StartFailed(value) => {
                    value.take().map(ResolverTermination::StartFailed)
                }
                _ => None,
            };
            if let Some(terminal) = terminal {
                result.push(ResolverTerminal {
                    kind: entry.kind,
                    thread: entry.thread,
                    cancelled: self.is_cancelled(),
                    result: terminal,
                });
            }
        }
        state.entries.retain(|entry| {
            !matches!(entry.state, ResolverEntryState::Finished(None) | ResolverEntryState::StartFailed(None))
        });
        Ok(())
    }

    pub(crate) fn has_unreceived(&self) -> bool {
        !self.state.lock().unwrap_or_else(|error| error.into_inner()).entries.is_empty()
    }
}

/// Receive a private terminal batch into the parent's current result.
pub(crate) fn receive_terminals(
    terminals: &mut Vec<ResolverTerminal>,
    facts: &mut Vec<String>,
    panics: &mut Vec<Box<dyn std::any::Any + Send>>,
) -> Result<(), String> {
    facts.try_reserve(terminals.len()).map_err(|error| error.to_string())?;
    panics.try_reserve(terminals.len()).map_err(|error| error.to_string())?;
    let received = terminals.iter().map(|terminal| {
        let kind = match terminal.kind {
            ResolverChildKind::Liveness(_) => "liveness",
            ResolverChildKind::Provider(_) => "provider",
            ResolverChildKind::Reference(_) => "reference",
            ResolverChildKind::ControlProvider(_) => "control-provider",
            ResolverChildKind::ControlReference(_) => "control-reference",
        };
        let result = match &terminal.result {
            ResolverTermination::StartFailed(error) => format!("start={:?}/{:?}", error.kind(), error.raw_os_error()),
            ResolverTermination::Finished(Err(_)) => "unwound; original payload retained".into(),
            ResolverTermination::Finished(Ok(result)) => {
                let observation = match &result.observation {
                    ResolverObservation::Reply(reply) => format!("reply_bytes={}", reply.len()),
                    ResolverObservation::NoAnswer => "no answer".into(),
                    ResolverObservation::Error(error) => format!("error={error}"),
                    ResolverObservation::Reachable(value) => format!("reachable={value}"),
                    ResolverObservation::Cancelled => "cancelled before operation".into(),
                };
                let delivery = match result.delivery {
                    ResolverDelivery::Sent => "sent", ResolverDelivery::NoMessage => "no-message",
                    ResolverDelivery::ReceiverGone => "receiver-gone", ResolverDelivery::Cancelled => "cancelled",
                    ResolverDelivery::Expired => "expired",
                };
                format!("{observation}; delivery={delivery}; child_cancelled={}", result.cancelled)
            }
        };
        format!("resolver {kind}; thread={:?}; owner_cancelled={}; {result}", terminal.thread, terminal.cancelled)
    });
    facts.extend(received);
    for terminal in terminals.drain(..) {
        if let ResolverTermination::Finished(Err(payload)) = terminal.result {
            panics.push(payload);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_receipt_preserves_the_order_of_acquired_facts() {
        let terminal = |kind, error: &str| ResolverTerminal {
            kind,
            thread: None,
            cancelled: false,
            result: ResolverTermination::Finished(Ok(ResolverChildResult {
                observation: ResolverObservation::Error(error.into()),
                delivery: ResolverDelivery::NoMessage,
                cancelled: false,
            })),
        };
        let mut facts = Vec::new();
        let mut panics = Vec::new();
        let mut pending = vec![terminal(ResolverChildKind::ControlProvider(0), "first fixture")];
        receive_terminals(&mut pending, &mut facts, &mut panics).unwrap();
        assert!(pending.is_empty());
        pending.push(terminal(ResolverChildKind::Provider(1), "second fixture"));
        receive_terminals(&mut pending, &mut facts, &mut panics).unwrap();
        receive_terminals(&mut pending, &mut facts, &mut panics).unwrap();
        assert!(pending.is_empty() && panics.is_empty());
        assert_eq!(facts.len(), 2);
        assert!(facts[0].contains("first fixture"));
        assert!(facts[1].contains("second fixture"));
    }

    #[test]
    fn cancellation_withholds_a_reply_but_keeps_the_real_child_result_until_join() {
        let bound = Duration::from_secs(4);
        let deadline = Instant::now() + bound;
        let work = ResolverWork::with_cancellation(thread::current(), Arc::new(AtomicBool::new(false)));
        let (started, is_started) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let (reply, result) = mpsc::channel();
        let expected = vec![1, 2, 3];
        let observed = expected.clone();
        let kind = ResolverChildKind::Provider(0);
        work.spawn_reply(kind, deadline, reply, move |_| {
            started.send(()).unwrap();
            released.recv_timeout(bound).unwrap();
            Ok(Some(observed))
        }).unwrap();
        is_started.recv_timeout(bound).unwrap();
        work.cancel();
        release.send(()).unwrap();
        assert!(matches!(result.recv_timeout(bound), Err(mpsc::RecvTimeoutError::Disconnected)));

        let mut terminals = Vec::new();
        let cutoff = Instant::now() + bound;
        while work.has_unreceived() {
            work.receive_into(&mut terminals).unwrap();
            assert!(Instant::now() < cutoff);
            thread::yield_now();
        }
        assert_eq!(terminals.len(), 1);
        let terminal = terminals.pop().unwrap();
        assert!(terminal.kind == kind && terminal.cancelled && terminal.thread.is_some());
        assert!(matches!(terminal.result,
            ResolverTermination::Finished(Ok(ResolverChildResult {
                observation: ResolverObservation::Reply(raw),
                delivery: ResolverDelivery::Cancelled,
                cancelled: true,
            })) if raw == expected));
    }

    #[test]
    fn closing_the_fast_reply_window_retains_the_slow_child_until_join() {
        let bound = Duration::from_secs(4);
        let deadline = Instant::now() + bound;
        let work = ResolverWork::with_cancellation(thread::current(), Arc::new(AtomicBool::new(false)));
        let (reply, results) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let slow = ResolverChildKind::ControlProvider(0);
        let fast = ResolverChildKind::ControlProvider(1);
        work.spawn_reply(slow, deadline, reply.clone(), move |_| {
            released.recv_timeout(bound).unwrap();
            Ok(Some(vec![0]))
        }).unwrap();
        work.spawn_reply(fast, deadline, reply, |_| Ok(Some(vec![1]))).unwrap();
        let (kind, bytes) = results.recv_timeout(bound).unwrap();
        assert!(kind == fast && bytes == [1]);
        drop(results);
        release.send(()).unwrap();

        let mut terminals = Vec::new();
        let cutoff = Instant::now() + bound;
        while work.has_unreceived() {
            work.receive_into(&mut terminals).unwrap();
            assert!(Instant::now() < cutoff);
            thread::yield_now();
        }
        assert_eq!(terminals.len(), 2);
        let terminal = terminals.into_iter().find(|terminal| terminal.kind == slow).unwrap();
        assert!(matches!(terminal.result,
            ResolverTermination::Finished(Ok(ResolverChildResult {
                observation: ResolverObservation::Reply(raw),
                delivery: ResolverDelivery::ReceiverGone,
                cancelled: false,
            })) if raw == [0]));
    }
}
