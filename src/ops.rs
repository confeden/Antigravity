//! The switch layer: every capability the window can turn on or off, and the
//! one worker thread that does it.
//!
//! The console build expressed this as numbered menu items, each a script that
//! printed as it went. A switch needs three things a menu item never did: an
//! honest *enable*, an *undo* that is its exact mirror, and a read-only *state*
//! query so the switch can be drawn where the system actually is rather than
//! where the user last left it.
//!
//! ## What is load-bearing here
//!
//! The order of the steps, not the steps. Every sequence below is a documented
//! bug fix and is marked with the invariant it encodes:
//!
//! * **I5** — the relay comes up *before* the NRPT rules, because the rules name
//!   it as the first nameserver.
//! * **I20** — nothing may be re-patching while an unpatch runs, so both
//!   watchdogs stop first and are put back afterwards.
//! * **I39** — the legacy CA comes out *last*, and only once the relay is
//!   current; pulling it from under an old relay kills every gate request.
//! * **I45** — an undo path has no fast exit. Every step runs, each is judged on
//!   its own, failures are collected. `?` between undo steps is the bug.
//! * **I52/I53/I54** — the proxy variable is written only after the legacy pair
//!   is gone, no foreign proxy exists, the rename landed, and something actually
//!   answers on the port.
//!
//! ## Threading
//!
//! One worker, one queue, for everything that touches the system. Not for
//! tidiness: `setup_dns_nrpt` is remove-then-add with no lock, `enable`/`disable`
//! both drive the same image name, and two patch runs race the same files. A
//! second worker would interleave them into a half-installed state.

use std::collections::HashMap;
#[cfg(windows)]
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
#[cfg(windows)]
use std::sync::{Arc, Mutex, atomic::{AtomicBool, AtomicUsize, Ordering}};
use std::time::Duration;

use crate::settings::Settings;
use crate::utils::is_admin;
use crate::{background, dns, endpoint, patch_binary, proxy, upstream};
#[cfg(windows)]
use crate::windows_coordinator::windows_installation as wsl_installation;
#[cfg(windows)]
use crate::wsl_api::{
    DesktopDiscovery, WslPreferences, WslRefreshOutcome, WslRefreshResult, WslStartError, WslStatus,
};
#[cfg(windows)]
use crate::wsl_controller::{DiscoveryOrigin, WslController};

// Same receiving cadence as the existing WSL owner, only while work is live.
#[cfg(windows)]
const WSL_RECEIVE_INTERVAL: Duration = Duration::from_millis(50);

#[cfg(windows)]
mod wsl_discovery;
#[cfg(windows)]
use wsl_discovery::{
    local_wsl_selection, qualify_displayed_desktop, read_wsl_status, receive_wsl_preflight,
    selected_wsl_registrations, wsl_apply_eligibility,
};

/// Everything the UI can flip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cap {
    /// Switch 1: the client patch that lifts the account-region block.
    ClientPatch,
    /// Re-applies the patch after Antigravity updates itself.
    Watchdog,
    /// The DNS half of the 400 bypass: local relay + NRPT rules.
    Dns,
    /// Our own CONNECT proxy, named by the private env var the patch installs.
    LocalProxy,
    /// The user's own HTTP proxy.
    OwnProxy,
    GroupProxy,
    /// Whether the DNS pool rotates, or only its first enabled member answers.
    DnsRotation,
    // `VpnDetect` is gone (D25): the layer no longer stands down for a tunnel,
    // so there is nothing left for that switch to decide. `settings.vpn_detect`
    // stays in the file so an older build reading it still finds the field.
}

impl Cap {
    /// Windows gates the DNS layer behind UAC. Without admin these do not fail —
    /// the cmdlets carry `-ErrorAction SilentlyContinue` — they quietly do
    /// nothing, which is exactly the way a switch ends up lying.
    pub fn needs_admin(self) -> bool {
        cfg!(target_os = "windows") && matches!(self, Cap::Dns | Cap::Watchdog)
    }

    pub fn title(self) -> &'static str {
        match self {
            Cap::ClientPatch => "Разблокировать вход в аккаунт",
            Cap::Watchdog => "Автопатч Antigravity",
            Cap::Dns => "Обход через DNS",
            Cap::LocalProxy => "Локальный прокси",
            Cap::OwnProxy => "Свой HTTP-прокси",
            Cap::GroupProxy => "Лицензия FREE",
            Cap::DnsRotation => "Ротация DNS-серверов",
        }
    }
}

/// Where a capability actually is, as opposed to where the user put the switch.
#[derive(Debug, Clone, PartialEq)]
pub enum State {
    On,
    Off,
    /// On, but not the whole way — some installs patched and some not, or rules
    /// present with the relay down.
    Partial(String),
    /// **Off**, with a line saying what being off costs. Draws as an off switch.
    ///
    /// Not a flavour of `Partial`, and the difference is a bug that shipped:
    /// `is_on()` is true for `Partial`, so a switch whose off state was described
    /// with one drew itself back **on** the moment the worker's snapshot landed —
    /// «Сверять TLS» and «Ротация» could not be turned off at all, while the log
    /// said they had been. A note is a note; whether the thing is on is a
    /// separate question and now has a separate variant.
    OffNote(String),
    /// Cannot be turned on right now, and the reason is not the user's mistake:
    /// no admin, a foreign proxy that outranks ours, a VPN the layer stood down
    /// for. Drawn as an off switch with the reason next to it.
    Blocked(String),
}

impl State {
    pub fn is_on(&self) -> bool {
        matches!(self, State::On | State::Partial(_))
    }
    pub fn note(&self) -> Option<&str> {
        match self {
            State::Partial(s) | State::Blocked(s) | State::OffNote(s) => Some(s),
            _ => None,
        }
    }
}

/// One Antigravity *kind*, as the paths list draws it.
///
/// There is a row per kind rather than per found install, and it survives the
/// kind not being installed: an empty row with a pencil is how a user says
/// "it is here, you missed it". A list that only shows what was found gives
/// them nowhere to say it.
#[derive(Debug, Clone)]
pub struct InstallRow {
    /// `None` when this kind was neither found nor pointed at by hand.
    pub path: Option<PathBuf>,
    pub label: &'static str,
    /// `None` while it has not been inspected yet — inspecting reads the whole
    /// Language Server binary, so it is not done on the drawing thread.
    pub patched: Option<bool>,
    /// Added by hand through the pencil, rather than found by the scan.
    pub manual: bool,
}

/// What the VPN measurement found, as the indicator draws it.
///
/// The distinction is the whole point and it is a measured one, not a guess: a
/// tunnel being up says nothing about whether *Antigravity* is inside it. Per-app
/// split tunnelling made "a VPN is connected" mean the opposite of what it looks
/// like, and reading it as "skip the rules" left the client in the blocked region
/// with no bypass at all (G29).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnSeen {
    /// No tunnel on the machine.
    None,
    /// A tunnel is up, but Antigravity's own sockets do not leave through it.
    NotCarryingClient,
    /// Measured: Antigravity's sockets leave through the tunnel.
    CarryingClient,
    /// Measured: some of them do and some do not — two language servers on
    /// different sides of a split tunnel, or sockets that outlived a rule
    /// change. The half inside faces the gate from wherever the tunnel exits.
    PartlyCarryingClient,
    /// A tunnel is up, and Antigravity's own traffic goes to **our** proxy — so
    /// the socket that faces the gate is the relay's, not the client's.
    ///
    /// The ordinary state for a patched client with the local-proxy route on,
    /// and the one the tool's own success created: excluding `language_server`
    /// from a VPN stopped meaning anything the moment it stopped making gate
    /// connections. Whether the *relay* is in the tunnel is a question this
    /// measurement does not answer (P34).
    ViaLocalProxy,
    /// A tunnel is up and there was nothing to read: Antigravity is not running,
    /// or has not dialled out yet.
    ///
    /// Its own variant because it used to be folded into `NotCarryingClient`,
    /// and that is the same mistake the tool forbids itself elsewhere — treating
    /// an absence of evidence as evidence (the resolver rule in CLAUDE.md). The
    /// window opens before Antigravity is started far more often than not, so
    /// the message every VPN user got was the confident and usually wrong «VPN
    /// активен, но Antigravity идёт мимо него». What the layer *does* is
    /// unchanged: no measurement still means the rules go in (S37).
    Unmeasured,
}

#[derive(Debug, Clone)]
pub struct ProviderRow {
    pub name: String,
    pub enabled: bool,
    /// False only for the «свой DNS» slot while the user has put nothing in it:
    /// drawn off and not switchable.
    pub available: bool,
}

/// A whole-system snapshot. Produced on the worker, rendered on the UI thread.
#[derive(Debug, Clone)]
pub struct Status {
    pub admin: bool,
    pub installs: Vec<InstallRow>,
    pub client_patch: State,
    pub watchdog: State,
    pub dns: State,
    pub local_proxy: State,
    pub own_proxy: State,
    pub group_proxy: State,
    pub own_proxy_configured: bool,
    pub group_proxy_configured: bool,
    pub dns_rotation: State,
    /// What the last measurement saw. `None` means it has not been taken yet;
    /// taking it spawns PowerShell, so it is not done on every refresh.
    pub vpn: Option<VpnSeen>,
    pub own_proxy_text: String,
    pub custom_dns_text: String,
    pub relay_outdated: bool,
    /// Whether the relay task is registered *and* running. The raw fact, kept
    /// beside the `dns` row that already folds it into a verdict: the gate strip
    /// has to say "there is nobody to catch the next 400" without re-deriving it
    /// from a string meant for a switch.
    pub relay_running: bool,
    /// Whether our NRPT rules are in. The raw fact, beside `relay_running`, for
    /// the same reason: a running service with no rules is a bypass nobody's
    /// queries ever reach, and the status card has to be able to say so.
    pub rules: bool,
    pub providers: Vec<ProviderRow>,
    pub paid_apps: Vec<crate::paid::PaidAppStatus>,
    pub paid_restart_needed: Vec<String>,
    /// Where **our own** service's connections leave. `None` when there was
    /// nothing to read, or no tunnel to read it against.
    ///
    /// The half the client stopped being able to answer (G46), and the one that
    /// decides whether a provider serving only Russian addresses will serve us
    /// at all. Reported, never acted on: the stand-down decision is still the
    /// client's (D13, P34).
    pub relay_egress: Option<crate::egress::ClientEgress>,
    #[cfg(windows)]
    pub wsl: WslStatus,
}

impl Status {
    pub fn get(&self, cap: Cap) -> &State {
        match cap {
            Cap::ClientPatch => &self.client_patch,
            Cap::Watchdog => &self.watchdog,
            Cap::Dns => &self.dns,
            Cap::LocalProxy => &self.local_proxy,
            Cap::OwnProxy => &self.own_proxy,
            Cap::GroupProxy => &self.group_proxy,
            Cap::DnsRotation => &self.dns_rotation,
        }
    }

    /// The bypass master switch. Derived, never stored: it is on when any part
    /// of the bypass is, which keeps one truth instead of two.
    pub fn bypass_on(&self) -> bool {
        self.dns.is_on()
            || self.local_proxy.is_on()
            || self.group_proxy.is_on()
            || self.own_proxy.is_on()
    }
}

/// The parts of the bypass, in the order the master switch sends them.
///
/// Not the same in both directions. ON: the relay has to be answering before the
/// proxy variable may name it (I53) â€” the worker runs these in order, so DNS
/// finishes first. OFF: the variable comes off *before* the listener it names
/// goes away, or a sign-in that lands in between dials a dead port (G31).
pub fn bypass_order(on: bool, group_configured: bool) -> Vec<Cap> {
    if on {
        // The user's own proxy is theirs to switch on: it needs an address.
        let mut caps = vec![Cap::Dns, Cap::LocalProxy];
        if group_configured {
            caps.push(Cap::GroupProxy);
        }
        caps
    } else {
        vec![Cap::LocalProxy, Cap::OwnProxy, Cap::GroupProxy, Cap::Dns]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Step,
    Info,
    Ok,
    Warn,
    Err,
}

/// Worker → UI.
pub enum Event {
    Log(Level, String),
    Status(Box<Status>),
    /// `Some(what)` while an action runs, `None` when the queue drains. The UI
    /// dims the switches in between so a second click cannot queue a race.
    Busy(Option<String>),
    ProxySaved(Cap, Result<(), String>),
    PaidRestartNeeded(Vec<String>),
    Deactivated { retained_user_state: bool },
}

/// UI → worker.
pub enum Cmd {
    /// Persist the user's UI theme preference.
    SetTheme(crate::settings::ThemeMode),
    /// Ask the system again where the client's traffic leaves.
    ///
    /// Its own command because it is the one measurement that goes stale on its
    /// own — a user connects a VPN, or starts Antigravity, and nothing in this
    /// window was touched. Sent by the gate watcher, which knows when it is
    /// worth paying for (`gate`), and answered here because `ops` owns the
    /// measurement the DNS layer's decision is made from (I59).
    RemeasureVpn,
    /// The answer to the above, coming back from the thread it was taken on.
    ///
    /// It carries the relay's liveness too, because that is the other fact the
    /// gate strip shows and the other one that goes stale on its own — a relay
    /// can die while the window sits open, and until this arrived nothing
    /// re-read it short of the user flipping a switch. Both probes are cheap
    /// process spawns and neither belongs on the worker's queue.
    Probed {
        vpn: VpnSeen,
        relay: bool,
        relay_egress: Option<crate::egress::ClientEgress>,
    },
    /// Re-read the system *including* whether each install is patched, which
    /// means reading every Language Server binary end to end.
    #[allow(dead_code)]
    DeepRefresh,
    /// Re-read system state cheaply without re-scanning full Language Server binaries.
    RefreshSystem,
    /// Re-read running PAID processes to check whether any still need restart.
    RefreshPaidRestart,
    Set(Cap, bool),
    AddPath(PathBuf),
    #[allow(dead_code)]
    ForgetPath(PathBuf),
    /// The «Пропатчить» button of one install row.
    PatchInstall(PathBuf),
    /// The «Отменить патч» hover button of one install row.
    UnpatchInstall(PathBuf),
    SetOwnProxy { text: String, enable: bool },
    SetCustomDns(String),
    SetGroupKey { text: String, enable: bool },
    SetProvider(String, bool),
    /// The whole pool in the order the user dragged it into.
    ReorderProviders(Vec<String>),
    /// Everything on, in the order that works: the patch, auto-patch, then the
    /// bypass. The one button a user who is not a programmer needs.
    EnableAll,
    /// Puts the service back the way the switches say it should be: reinstalls
    /// the relay when it is missing, stopped or older than this build, rewrites
    /// the rules, restores the proxy variable.
    Repair,
    Deactivate,
    #[cfg(windows)]
    SetWslEnabled(bool),
    #[cfg(windows)]
    SetWslDistro { name: String, selected: bool },
    #[cfg(windows)]
    RefreshWsl,
    #[cfg(windows)]
    CheckWslLocal,
    #[cfg(windows)]
    ApplyWsl,
    #[cfg(windows)]
    InspectWslRecovery,
    #[cfg(windows)]
    InspectWslRegistrationRenewal,
    #[cfg(windows)]
    RecoverWsl { offer: String, option: String },
    #[cfg(windows)]
    CancelWslRecoveryOffer { offer: String },
    #[cfg(windows)]
    CancelWsl,
    #[cfg(windows)]
    QuiesceWsl(Sender<Result<(), String>>),
    #[allow(dead_code)]
    Stop,
}

#[cfg(windows)]
impl Cmd {
    fn is_wsl_recovery_request(&self) -> bool {
        matches!(self, Self::InspectWslRecovery | Self::InspectWslRegistrationRenewal | Self::RecoverWsl { .. })
    }
}

struct WorkerRequest {
    command: Cmd,
    #[cfg(windows)]
    custody: Option<WslCustody>,
}

impl From<Cmd> for WorkerRequest {
    fn from(command: Cmd) -> Self {
        Self {
            command,
            #[cfg(windows)]
            custody: None,
        }
    }
}

#[cfg(windows)]
#[derive(Default)]
enum WslSettlement {
    #[default]
    Confirmed,
    Unconfirmed(String),
}

#[cfg(windows)]
impl WslSettlement {
    fn result(&self) -> Result<(), String> {
        match self {
            Self::Confirmed => Ok(()),
            Self::Unconfirmed(cause) => Err(format!("Завершение операции WSL не подтверждено. {cause}")),
        }
    }
}

#[cfg(windows)]
struct WslRecoveryOfferAuthorization {
    id: String,
    cancellation: Arc<AtomicBool>,
    renew_registration: bool,
}

#[cfg(windows)]
#[derive(Default)]
struct WslLifecycle {
    closing: bool,
    quiescing: usize,
    cancellation: Option<Arc<AtomicBool>>,
    operation_requests: usize,
    refresh_attempt: u64,
    recovery_pending: bool,
    recovery_offer: Option<WslRecoveryOfferAuthorization>,
    settlement: WslSettlement,
}

#[cfg(windows)]
impl WslLifecycle {
    fn start_operation(&mut self) -> Arc<AtomicBool> {
        let cancellation = Arc::default();
        self.cancellation = Some(Arc::clone(&cancellation));
        cancellation
    }

    fn cancel(&self) {
        if let Some(cancellation) = &self.cancellation { cancellation.store(true, Ordering::SeqCst); }
        self.invalidate_recovery_offer();
    }

    fn invalidate_recovery_offer(&self) {
        if let Some(offer) = &self.recovery_offer { offer.cancellation.store(true, Ordering::SeqCst); }
    }

    fn confirmed_recovery_offer(&self, id: &str) -> Option<&WslRecoveryOfferAuthorization> {
        self.recovery_offer.as_ref().filter(|offer|
            offer.id == id && !offer.cancellation.load(Ordering::SeqCst))
    }

    fn has_recovery_offer(&self, id: &str) -> bool {
        self.confirmed_recovery_offer(id).is_some()
    }

    fn begin_close(&mut self) {
        self.closing = true;
        self.cancel();
    }
}

#[cfg(windows)]
#[derive(Default)]
struct WslWorkerState {
    outstanding: AtomicUsize,
    lifecycle: Mutex<WslLifecycle>,
}

#[cfg(windows)]
impl WslWorkerState {
    fn begin_close(&self) -> bool {
        let mut lifecycle = self.lifecycle.lock().expect("WSL lifecycle lock");
        lifecycle.begin_close();
        self.outstanding.load(Ordering::SeqCst) != 0
    }
}

#[cfg(windows)]
struct WslQuiescence<'a>(&'a Mutex<WslLifecycle>);

#[cfg(windows)]
impl Drop for WslQuiescence<'_> {
    fn drop(&mut self) { self.0.lock().expect("WSL lifecycle lock").quiescing -= 1; }
}

#[cfg(windows)]
struct WslCustody {
    worker: Arc<WslWorkerState>,
    operation_request: bool,
    owns_operation: bool,
    started: bool,
    refresh_attempt: Option<u64>,
    recovery_request: bool,
    recovery_offer_id: Option<String>,
    renew_registration: bool,
}

#[cfg(windows)]
impl WslCustody {
    fn reserve_operation(worker: &WslWorkerState, lifecycle: &mut WslLifecycle) {
        lifecycle.operation_requests += 1;
        worker.outstanding.fetch_add(1, Ordering::SeqCst);
    }

    fn try_start_automatic(worker: &Arc<WslWorkerState>) -> Option<(Self, Arc<AtomicBool>)> {
        let mut lifecycle = worker.lifecycle.lock().expect("WSL lifecycle lock");
        if lifecycle.closing || lifecycle.quiescing != 0 || lifecycle.operation_requests != 0
            || lifecycle.cancellation.is_some() || lifecycle.settlement.result().is_err()
            || worker.outstanding.load(Ordering::SeqCst) != 0 {
            return None;
        }
        Self::reserve_operation(worker, &mut lifecycle);
        let cancellation = lifecycle.start_operation();
        Some((Self {
            worker: Arc::clone(worker),
            operation_request: true,
            owns_operation: true,
            started: true,
            refresh_attempt: None,
            recovery_request: false,
            recovery_offer_id: None,
            renew_registration: false,
        }, cancellation))
    }

    #[cfg(test)]
    fn receive(worker: &Arc<WslWorkerState>, command: &Cmd) -> Option<Self> {
        let mut lifecycle = worker.lifecycle.lock().expect("WSL lifecycle lock");
        Self::admit(worker, &mut lifecycle, command)
    }

    fn admit(worker: &Arc<WslWorkerState>, lifecycle: &mut WslLifecycle, command: &Cmd) -> Option<Self> {
        let refresh = matches!(command, Cmd::RefreshWsl);
        let recovery_request = command.is_wsl_recovery_request();
        let operation_request = refresh || recovery_request || matches!(command, Cmd::ApplyWsl | Cmd::CheckWslLocal);
        let mut refresh_attempt = None;
        let mut recovery_offer_id = None;
        let mut renew_registration = false;
        if refresh {
            if lifecycle.closing || lifecycle.quiescing != 0
                || lifecycle.operation_requests != 0 || lifecycle.settlement.result().is_err()
            {
                return None;
            }
            let attempt = lifecycle.refresh_attempt.checked_add(1)?;
            lifecycle.refresh_attempt = attempt;
            lifecycle.cancellation = Some(Arc::default());
            refresh_attempt = Some(attempt);
        }
        if recovery_request {
            if lifecycle.closing || lifecycle.quiescing != 0 || lifecycle.operation_requests != 0
                || lifecycle.cancellation.is_some() || lifecycle.settlement.result().is_err()
            {
                return None;
            }
            let token = Arc::default();
            match command {
                Cmd::InspectWslRecovery | Cmd::InspectWslRegistrationRenewal => {
                    let id = wsl_installation::new_request_id().ok()?;
                    lifecycle.invalidate_recovery_offer();
                    renew_registration = matches!(command, Cmd::InspectWslRegistrationRenewal);
                    lifecycle.recovery_offer = Some(WslRecoveryOfferAuthorization {
                        id: id.clone(), cancellation: Arc::clone(&token), renew_registration,
                    });
                    recovery_offer_id = Some(id);
                }
                Cmd::RecoverWsl { offer, .. } => {
                    renew_registration = lifecycle.confirmed_recovery_offer(offer)?.renew_registration;
                }
                _ => {}
            }
            lifecycle.cancellation = Some(token);
            lifecycle.recovery_pending = true;
        }
        if operation_request {
            Self::reserve_operation(worker, lifecycle);
        } else if !command_overlaps_wsl_operation(command) || worker.outstanding.fetch_update(
            Ordering::SeqCst, Ordering::SeqCst, |count| (count > 0).then(|| count + 1),
        ).is_err() {
            return None;
        }
        Some(Self {
            worker: Arc::clone(worker),
            operation_request,
            owns_operation: refresh || recovery_request,
            started: false,
            refresh_attempt,
            recovery_request,
            recovery_offer_id,
            renew_registration,
        })
    }

    fn begin_operation(&mut self) -> Result<Arc<AtomicBool>, WslStartError> {
        let mut lifecycle = self.worker.lifecycle.lock().expect("WSL lifecycle lock");
        if lifecycle.closing || lifecycle.quiescing != 0 {
            return Err(WslStartError::Cancelled("Операция WSL отменена до запуска."));
        }
        lifecycle.settlement.result().map_err(WslStartError::Failed)?;
        if self.refresh_attempt.is_some() || self.recovery_request {
            let cancellation = lifecycle.cancellation.as_ref().expect("reserved WSL operation token");
            if cancellation.load(Ordering::SeqCst) {
                return Err(WslStartError::Cancelled(if self.recovery_request {
                    "Восстановление WSL отменено до запуска."
                } else {
                    "Поиск WSL отменён до запуска."
                }));
            }
            self.started = true;
            return Ok(Arc::clone(cancellation));
        }
        if lifecycle.cancellation.is_some() {
            return Err(WslStartError::Failed("Предыдущая операция WSL ещё не завершена.".into()));
        }
        let cancellation = lifecycle.start_operation();
        self.owns_operation = true;
        self.started = true;
        Ok(cancellation)
    }

    fn finish_operation(&mut self, settlement: WslSettlement) {
        let mut lifecycle = self.worker.lifecycle.lock().expect("WSL lifecycle lock");
        if matches!(&settlement, WslSettlement::Unconfirmed(_)) {
            lifecycle.cancel();
            lifecycle.settlement = settlement;
        }
        lifecycle.cancellation = None;
        if self.recovery_request {
            lifecycle.recovery_pending = false;
        }
        self.owns_operation = false;
    }
}

#[cfg(windows)]
impl Drop for WslCustody {
    fn drop(&mut self) {
        if self.owns_operation {
            let settlement = if self.started {
                WslSettlement::Unconfirmed("Владелец операции завершился до получения результата.".into())
            } else {
                WslSettlement::Confirmed
            };
            self.finish_operation(settlement);
        }
        if self.operation_request {
            let mut lifecycle = self.worker.lifecycle.lock().expect("WSL lifecycle lock");
            lifecycle.operation_requests -= 1;
        }
        self.worker.outstanding.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct Worker {
    tx: Sender<WorkerRequest>,
    #[cfg(windows)]
    thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(windows)]
    wsl_state: Arc<WslWorkerState>,
}

#[cfg(test)]
pub(crate) struct TestWorkerReceiver(Receiver<WorkerRequest>);

#[cfg(test)]
impl TestWorkerReceiver {
    pub(crate) fn try_recv(&self) -> Result<Cmd, mpsc::TryRecvError> {
        self.0.try_recv().map(|request| request.command)
    }
}

#[cfg(test)]
pub(crate) fn test_worker() -> (Worker, TestWorkerReceiver) {
    let (tx, rx) = mpsc::channel();
    (
        Worker {
            tx,
            #[cfg(windows)]
            thread: None,
            #[cfg(windows)]
            wsl_state: Arc::default(),
        },
        TestWorkerReceiver(rx),
    )
}

impl Worker {
    pub fn send(&self, cmd: Cmd) {
        #[cfg(windows)]
        self.send_with_wsl_custody(cmd);
        #[cfg(not(windows))]
        let _ = self.tx.send(cmd.into());
    }

    #[cfg(windows)]
    pub fn quiesce_wsl(&self) -> Result<(), String> {
        let (settled, completion) = mpsc::channel();
        let (_quiescence, queued) = {
            let mut lifecycle = self.wsl_state.lifecycle.lock().expect("WSL lifecycle lock");
            lifecycle.settlement.result()?;
            lifecycle.invalidate_recovery_offer();
            if self.wsl_state.outstanding.load(Ordering::SeqCst) == 0 { return Ok(()); }
            lifecycle.quiescing += 1;
            lifecycle.cancel();
            (WslQuiescence(&self.wsl_state.lifecycle), self.tx.send(Cmd::QuiesceWsl(settled).into()))
        };
        queued
            .map_err(|error| self.quiescence_channel_error(format!("Не удалось передать запрос завершения WSL: {error}")))?;
        completion.recv()
            .map_err(|error| self.quiescence_channel_error(format!("Не получен результат завершения WSL: {error}")))?
    }

    #[cfg(windows)]
    fn quiescence_channel_error(&self, error: String) -> String {
        let lifecycle = self.wsl_state.lifecycle.lock().expect("WSL lifecycle lock");
        match lifecycle.settlement.result() {
            Ok(()) => error,
            Err(cause) => format!("{error}. {cause}"),
        }
    }
}

#[cfg(windows)]
impl Drop for Worker {
    fn drop(&mut self) {
        if !self.wsl_state.begin_close() { return; }
        let _ = self.tx.send(Cmd::Stop.into());
        if let Some(thread) = self.thread.take() { let _ = thread.join(); }
    }
}

/// Starts the worker. `wake` is called after every event so the UI thread
/// repaints — egui sleeps until something asks it not to.
pub fn spawn(events: Sender<Event>, wake: Box<dyn Fn() + Send>) -> Worker {
    let (tx, rx) = mpsc::channel::<WorkerRequest>();
    // The worker keeps a sender of its own, for the one job it hands to a
    // thread and gets an answer back from (`RemeasureVpn`). It means the
    // channel stays connected until Stop or process exit. An idle window still
    // leaves the desktop worker detached when it closes.
    let own = tx.clone();
    #[cfg(windows)]
    let wsl_state = Arc::new(WslWorkerState::default());
    #[cfg(windows)]
    let worker_state = Arc::clone(&wsl_state);
    let _thread = std::thread::Builder::new()
        .name("ops".to_string())
        .spawn(move || run_worker(rx, own, events, wake, #[cfg(windows)] worker_state))
        .ok();
    Worker {
        tx,
        #[cfg(windows)]
        thread: _thread,
        #[cfg(windows)]
        wsl_state,
    }
}

// ---------------------------------------------------------------------------
// The worker loop
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[derive(Clone, Copy)]
struct PendingSettingsReadback {
    released_carrier: bool,
}

struct Ctx {
    events: Sender<Event>,
    wake: Box<dyn Fn() + Send>,
    settings: Settings,
    #[cfg(windows)]
    settings_readback: Option<PendingSettingsReadback>,
    /// Whether the *proxy variable* rename landed in this session's patch run.
    ///
    /// Not a process-wide flag: the console build died after one run, so a
    /// sticky "it landed" atomic was harmless there. A window that patches
    /// twice would inherit the first run's verdict and keep writing a variable
    /// that nothing reads any more. Reset on every patch.
    proxy_var_carried: Option<bool>,
    proxy_var_retryable: bool,
    /// What the last deep pass found, per install.
    ///
    /// A shallow refresh must not throw this away: reading a 150 MB binary is
    /// what makes the answer expensive, and without a memory every cheap refresh
    /// would blank the switch back to "not checked yet" — which reads as the
    /// patch having come undone.
    patched_seen: HashMap<PathBuf, bool>,
    /// Last VPN measurement. `egress::detect` drives PowerShell and is capped at
    /// a minute, so it is taken on the deep pass and after anything that could
    /// change it — never on a plain refresh.
    vpn: Option<VpnSeen>,
    /// Taken with it: where our own service's sockets sit.
    relay_egress: Option<crate::egress::ClientEgress>,
    /// The last snapshot that was actually asked of the system.
    ///
    /// What makes `Scan::Settings` possible: a switch that only writes a field of
    /// `settings.json` cannot have changed a scheduled task, an NRPT rule or an
    /// environment variable, so re-asking Windows about all three is pure latency
    /// — and it was about two seconds of it per flip, which is what «слишком
    /// много времени» was.
    last: Option<Status>,
    /// The raw pair `read_dns` needs, kept from the last system scan so the DNS
    /// row can be recomputed for a new `vpn_detect` without going near PowerShell.
    dns_probe: (bool, bool),
    /// `ensure_route_carrier` switched the local-proxy wish on, rather than the
    /// user: only then does letting go of the last route switch it off again.
    carrier_set_proxy: bool,
    #[cfg(windows)]
    wsl: WslController,
    #[cfg(windows)]
    wsl_custody: Option<WslCustody>,
    #[cfg(windows)]
    wsl_refresh_result: Option<WslRefreshResult>,
    #[cfg(windows)]
    wsl_dispatch_error: Option<String>,
    #[cfg(windows)]
    wsl_desktop_observation: Option<DesktopDiscovery>,
}

/// How much of the system a refresh is allowed to ask about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    /// Everything, including reading every Language Server binary end to end and
    /// re-measuring where the client's traffic leaves.
    Deep,
    /// Everything the system can be asked cheaply: tasks, rules, the proxy
    /// variable. Not the binaries.
    System,
    /// Nothing from the system. The last snapshot with the settings-derived
    /// fields recomputed — instant, and correct exactly for the switches that
    /// change nothing but a line in `settings.json`.
    Settings,
}

impl Ctx {
    fn log(&self, level: Level, msg: impl Into<String>) {
        let msg = msg.into();
        crate::portable_log::write("ops", &msg);
        let _ = self.events.send(Event::Log(level, msg));
        (self.wake)();
    }
    fn busy(&self, what: Option<&str>) {
        let _ = self.events.send(Event::Busy(what.map(|s| s.to_string())));
        (self.wake)();
    }
}

#[cfg(windows)]
fn desktop_candidates(installs: &[InstallRow]) -> impl Iterator<Item = &Path> {
    installs.iter().filter(|row| row.label == INSTALL_KINDS[0]).filter_map(|row| row.path.as_deref())
}

#[cfg(windows)]
fn change_wsl_preferences(ctx: &mut Ctx, preferences: WslPreferences) {
    if let Err(error) = ctx.settings.save_wsl_preferences(preferences) {
        ctx.log(Level::Err, error);
    }
    push_status(ctx, Scan::Settings);
}

#[cfg(windows)]
fn poll_wsl(ctx: &mut Ctx, closing: bool) {
    let previous_refresh = ctx.wsl.manual_refresh_result();
    if let Some(diagnostics) = ctx.wsl.poll() {
        for diagnostic in diagnostics {
            ctx.log(Level::Warn, diagnostic);
        }
        let native_refresh = ctx.wsl.manual_refresh_result().filter(|result| Some(*result) != previous_refresh);
        let custody = if ctx.wsl.has_owned_operation() { None } else { ctx.wsl_custody.take() };
        let refresh = custody.as_ref().and_then(|custody| {
            wsl_discovery::record_refresh_result(ctx, custody,
                native_refresh.map_or(WslRefreshOutcome::Unconfirmed, |result| result.outcome))
        });
        if let Some(refresh) = refresh.filter(|result| result.outcome == WslRefreshOutcome::Completed) {
            let installed = ctx.last.as_ref().map(|status| status.installs.as_slice()).unwrap_or_default();
            let desktop = qualify_displayed_desktop(installed);
            ctx.wsl_desktop_observation = Some(match &desktop {
                Ok(_) => DesktopDiscovery::Present,
                Err(error) => error.clone(),
            });
            if !closing {
                let observation = wsl_discovery::wsl_snapshot(ctx);
                let preflight = selected_wsl_registrations(&observation).and_then(|count| {
                    let Some(registered) = count else { return Ok(None) };
                    let mut desktop = desktop.map_err(|error| {
                        error.error().unwrap_or("Установка Desktop не подтверждена.").to_owned()
                    })?;
                    receive_wsl_preflight(&ctx.settings, &mut desktop)?;
                    Ok(Some((registered.len(), desktop.len())))
                });
                match preflight {
                    Ok(Some((distributions, desktops))) => {
                        ctx.log(Level::Info, format!(
                            "Проверка WSL №{}: подтверждены сохранённый выбор, дистрибутивы ({distributions}), установки Desktop ({desktops}) и файлы пакета. Изменения не применялись.",
                            refresh.attempt,
                        ));
                        if routes_want_relay(&ctx.settings) {
                            let observation = match wsl_installation::observe_wsl_local_listener() {
                                Ok(Some(listener)) => format!("подтверждён владелец локального слушателя Windows {}", listener.addr()),
                                Ok(None) => "локальный слушатель Windows не обнаружен".into(),
                                Err(error) => format!("владелец локального слушателя Windows не подтверждён: {}",
                                    crate::utils::mask_path(&error).replace(char::is_control, " ")),
                            };
                            ctx.log(Level::Info, format!("Наблюдение WSL №{}: {observation}.", refresh.attempt));
                        }
                    }
                    Ok(None) => {},
                    Err(error) => ctx.log(Level::Warn, format!(
                        "Проверка WSL №{} не подтверждена: {}",
                        refresh.attempt,
                        crate::utils::mask_path(&error).replace(char::is_control, " "),
                    )),
                }
            }
        }
        wsl_discovery::publish_wsl_status(ctx, custody);
    }
}

#[cfg(windows)]
fn wsl_settlement(controller: &WslController) -> WslSettlement {
    match controller.unconfirmed_settlement() {
        Some(cause) => WslSettlement::Unconfirmed(cause.to_owned()),
        None => WslSettlement::Confirmed,
    }
}

#[cfg(windows)]
fn start_wsl_operation(ctx: &mut Ctx, custody: Option<WslCustody>,
    start: impl FnOnce(&mut Ctx, Arc<AtomicBool>) -> Result<(), String>) -> Result<(), String> {
    let mut custody = custody.ok_or("Владелец операции WSL не подтверждён.")?;
    let cancellation = custody.begin_operation().map_err(|error| error.to_string())?;
    let result = start(ctx, cancellation);
    if result.is_ok() {
        ctx.wsl_custody = Some(custody);
    } else {
        custody.finish_operation(WslSettlement::Confirmed);
    }
    result
}

#[cfg(windows)]
fn dispatch_wsl_recovery(
    ctx: &mut Ctx,
    custody: Option<WslCustody>,
    start: impl FnOnce(&mut WslController, Arc<AtomicBool>) -> Result<(), String>,
) {
    let Some(mut custody) = custody else { return; };
    let cancelled = match custody.begin_operation() {
        Ok(cancel) if !cancel.load(Ordering::SeqCst) => {
            if start(&mut ctx.wsl, cancel.clone()).is_ok() {
                if custody.recovery_offer_id.is_none() {
                    let lifecycle = custody.worker.lifecycle.lock().expect("WSL lifecycle lock");
                    lifecycle.invalidate_recovery_offer();
                }
                ctx.wsl_custody = Some(custody);
                wsl_discovery::publish_wsl_status(ctx, None);
                return;
            }
            cancel.load(Ordering::SeqCst)
        }
        Ok(_) | Err(WslStartError::Cancelled(_)) => true,
        Err(WslStartError::Failed(_)) => false,
    };
    if cancelled {
        ctx.wsl.cancelled_before_recovery(custody.renew_registration);
    } else {
        ctx.log(Level::Warn, "Восстановление WSL не началось. Проверьте выбранный вариант.");
    }
    wsl_discovery::publish_wsl_status(ctx, Some(custody));
}

#[cfg(windows)]
fn command_overlaps_wsl_operation(command: &Cmd) -> bool {
    matches!(command,
        Cmd::Set(..) | Cmd::SetTheme(_) | Cmd::AddPath(_) | Cmd::ForgetPath(_) | Cmd::PatchInstall(_) | Cmd::UnpatchInstall(_)
        | Cmd::SetOwnProxy { .. } | Cmd::SetCustomDns(_) | Cmd::SetGroupKey { .. }
        | Cmd::SetProvider(..) | Cmd::ReorderProviders(_) | Cmd::EnableAll | Cmd::Repair | Cmd::Deactivate)
}

#[cfg(windows)]
fn require_confirmed_settings_for_command(
    ctx: &mut Ctx,
    command: &Cmd,
    reread: impl FnOnce() -> Option<Settings>,
) -> Result<(), &'static str> {
    let Some(pending) = ctx.settings_readback else { return Ok(()); };
    if !command_overlaps_wsl_operation(command) && !matches!(command,
        Cmd::SetTheme(_) | Cmd::SetWslEnabled(_) | Cmd::SetWslDistro { .. }
        | Cmd::ApplyWsl | Cmd::CheckWslLocal) {
        return Ok(());
    }
    if settle_settings_readback(ctx, reread(), pending.released_carrier) {
        Ok(())
    } else {
        Err("Команда не начата: текущие настройки не удалось подтвердить. Повторите после восстановления доступа.")
    }
}

#[cfg(windows)]
fn settle_wsl_worker(ctx: &mut Ctx) {
    ctx.wsl.request_cancel();
    while ctx.wsl.has_owned_operation() {
        poll_wsl(ctx, true);
        if ctx.wsl.has_owned_operation() {
            std::thread::sleep(WSL_RECEIVE_INTERVAL);
        }
    }
}

#[cfg(windows)]
fn settle_wsl_before_deactivation(ctx: &mut Ctx) -> Result<(), String> {
    settle_wsl_worker(ctx);
    wsl_settlement(&ctx.wsl).result()
}

#[cfg(windows)]
fn receive_worker_command(ctx: &mut Ctx, rx: &Receiver<WorkerRequest>,
    deferred: &mut VecDeque<WorkerRequest>) -> Option<WorkerRequest> {
    loop {
        poll_wsl(ctx, false);
        if !ctx.wsl.holds_settings_snapshot() {
            if let Some(command) = deferred.pop_front() {
                return Some(command);
            }
        }
        if !ctx.wsl.has_owned_operation() {
            return rx.recv().ok();
        }
        match rx.recv_timeout(WSL_RECEIVE_INTERVAL) {
            Ok(request) if matches!(&request.command, Cmd::Stop | Cmd::QuiesceWsl(_)) => {
                settle_wsl_worker(ctx);
                deferred.push_back(request);
            }
            Ok(request) if ctx.wsl.holds_settings_snapshot() && command_overlaps_wsl_operation(&request.command) => {
                // Keep desktop/settings changes on their existing worker, but
                // serialize them with the WSL runtime writer.
                deferred.push_back(request);
            }
            Ok(command) => return Some(command),
            Err(mpsc::RecvTimeoutError::Timeout) => {},
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                settle_wsl_worker(ctx);
                deferred.push_back(Cmd::Stop.into());
            }
        }
    }
}

/// True while a VPN measurement is out at a thread. One at a time: the watcher
/// can ask again before the last answer is back, and two PowerShell probes
/// racing produce the same answer twice at twice the cost.
static MEASURING_VPN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn run_worker(
    rx: Receiver<WorkerRequest>,
    own: Sender<WorkerRequest>,
    events: Sender<Event>,
    wake: Box<dyn Fn() + Send>,
    #[cfg(windows)] wsl_state: Arc<WslWorkerState>,
) {
    let mut ctx = Ctx {
        events,
        wake,
        settings: Settings::load(),
        #[cfg(windows)]
        settings_readback: None,
        proxy_var_carried: None,
        proxy_var_retryable: false,
        patched_seen: HashMap::new(),
        vpn: None,
        relay_egress: None,
        last: None,
        dns_probe: (false, false),
        carrier_set_proxy: false,
        #[cfg(windows)]
        wsl: WslController::default(),
        #[cfg(windows)]
        wsl_custody: None,
        #[cfg(windows)]
        wsl_refresh_result: None,
        #[cfg(windows)]
        wsl_dispatch_error: None,
        #[cfg(windows)]
        wsl_desktop_observation: None,
    };

    settle_decline(&mut ctx);
    startup_housekeeping(&mut ctx);

    push_status(&mut ctx, Scan::Deep);
    if auto_patch_found(&mut ctx, #[cfg(windows)] &wsl_state) {
        push_status(&mut ctx, Scan::Deep);
    } else {
        push_status(&mut ctx, Scan::System);
    }

    #[cfg(windows)]
    let mut deferred = VecDeque::new();
    let mut deactivated = None;
    loop {
        #[cfg(windows)]
        let command = receive_worker_command(&mut ctx, &rx, &mut deferred);
        #[cfg(not(windows))]
        let command = rx.recv().ok();
        let Some(request) = command else { break };
        #[cfg(windows)]
        let custody = request.custody;
        let cmd = request.command;
        #[cfg(windows)]
        if let Err(error) = require_confirmed_settings_for_command(&mut ctx, &cmd, reread_settings) {
            match cmd {
                Cmd::SetOwnProxy { .. } => proxy_saved(&ctx, Cap::OwnProxy, Err(error.into())),
                Cmd::SetGroupKey { .. } => proxy_saved(&ctx, Cap::GroupProxy, Err(error.into())),
                _ => ctx.log(Level::Err, error),
            }
            continue;
        }
        match cmd {
            Cmd::Stop => break,
            #[cfg(windows)]
            Cmd::QuiesceWsl(settled) => { let _ = settled.send(wsl_settlement(&ctx.wsl).result()); }
            #[cfg(windows)]
            Cmd::RefreshWsl => {
                wsl_discovery::dispatch_refresh(&mut ctx, custody.expect("admitted refresh"), |controller, token|
                    controller.request_discovery(DiscoveryOrigin::Manual, token));
            }
            #[cfg(windows)]
            Cmd::CancelWsl => unreachable!("cancellation is applied at admission"),
            #[cfg(windows)]
            Cmd::CancelWslRecoveryOffer { .. } => unreachable!("offer cancellation is applied at admission"),
            #[cfg(windows)]
            Cmd::ApplyWsl => {
                let result = start_wsl_operation(&mut ctx, custody, |ctx, cancellation| {
                    let status = wsl_discovery::wsl_snapshot(ctx);
                    wsl_apply_eligibility(&status, &ctx.settings)?;
                    let saved = crate::settings::saved_local_wsl_intent_sha256(&ctx.settings)?;
                    ctx.wsl.request_apply(&ctx.settings, saved, cancellation)
                });
                if let Err(error) = result {
                    ctx.log(Level::Warn, crate::utils::mask_path(&error).replace(char::is_control, " "));
                }
                push_status(&mut ctx, Scan::Settings);
            }
            #[cfg(windows)]
            Cmd::InspectWslRecovery | Cmd::InspectWslRegistrationRenewal => {
                let id = custody.as_ref().and_then(|owner| owner.recovery_offer_id.clone());
                let renew_registration = custody.as_ref().is_some_and(|owner| owner.renew_registration);
                dispatch_wsl_recovery(&mut ctx, custody, |controller, cancellation| {
                    controller.request_recovery_offer(
                        id.ok_or("Выбор для восстановления WSL не создан.")?, renew_registration, cancellation,
                    )
                });
            }
            #[cfg(windows)]
            Cmd::RecoverWsl { offer, option } => {
                dispatch_wsl_recovery(&mut ctx, custody, |controller, cancellation| {
                    controller.request_recovery_choice(&offer, &option, cancellation)
                });
            }
            #[cfg(windows)]
            Cmd::CheckWslLocal => {
                let check = start_wsl_operation(&mut ctx, custody, |ctx, cancellation| {
                    let status = wsl_discovery::wsl_snapshot(ctx);
                    let selected = local_wsl_selection(&status)?.into_iter().cloned().collect();
                    let saved = crate::settings::saved_local_wsl_intent_sha256(&ctx.settings)
                        .map_err(|_| "Сохранённый выбор WSL не подтверждён.")?;
                    ctx.wsl.request_local_check(saved, selected, cancellation)
                });
                if let Err(error) = check {
                    ctx.log(Level::Warn, error);
                }
                push_status(&mut ctx, Scan::Settings);
            }
            #[cfg(windows)]
            Cmd::SetWslEnabled(enabled) => {
                if ctx.wsl.is_pending() {
                    ctx.log(Level::Warn, "Дождитесь завершения операции WSL.");
                    continue;
                }
                if !wsl_discovery::wsl_snapshot(&ctx).can_change_enabled() {
                    ctx.log(Level::Warn, "Обновите список WSL перед изменением настроек.");
                    continue;
                }
                let distros = ctx.settings.wsl.as_ref().map(|p| p.distros.clone()).unwrap_or_default();
                change_wsl_preferences(&mut ctx, WslPreferences { enabled, distros });
            }
            #[cfg(windows)]
            Cmd::SetWslDistro { name, selected } => {
                let status = wsl_discovery::wsl_snapshot(&ctx);
                if name.is_empty() || name.chars().any(char::is_control) || !status.can_set_distro(&name, selected) {
                    ctx.log(Level::Err, "Дистрибутив не подтверждён. Обновите список WSL.");
                    continue;
                }
                let Some(mut preferences) = status.preferences else { continue };
                preferences.distros.retain(|old| old != &name);
                if selected {
                    preferences.distros.push(name);
                }
                change_wsl_preferences(&mut ctx, preferences);
            }
            Cmd::SetTheme(mode) => {
                if ctx.settings.theme != mode {
                    ctx.settings.theme = mode;
                    save_allows_followup(&mut ctx);
                }
            }
            // Off the queue, not on it. The measurement drives PowerShell and
            // takes seconds; on the queue, a user flipping a switch in the
            // middle of one would watch it snap back until it finished — G42's
            // lesson, applied to a job nobody asked for. No `busy` marker
            // either, for the same reason: nothing the user is waiting on is
            // running.
            Cmd::RemeasureVpn => {
                use std::sync::atomic::Ordering;
                if !MEASURING_VPN.swap(true, Ordering::SeqCst) {
                    let back = own.clone();
                    let spawned = std::thread::Builder::new()
                        .name("vpn-probe".to_string())
                        .spawn(move || {
                            let (vpn, relay_egress) = measure_vpn();
                            let relay = background::is_enabled()
                                && background::is_running()
                                && relay_reporting();
                            MEASURING_VPN.store(false, Ordering::SeqCst);
                            let _ = back.send(
                                Cmd::Probed {
                                    vpn,
                                    relay,
                                    relay_egress,
                                }
                                .into(),
                            );
                        });
                    if spawned.is_err() {
                        // Or the flag would stay raised and this window would
                        // never measure again.
                        MEASURING_VPN.store(false, Ordering::SeqCst);
                    }
                }
            }
            Cmd::Probed {
                vpn,
                relay,
                relay_egress,
            } => {
                let before = ctx.vpn;
                ctx.vpn = Some(vpn);
                ctx.relay_egress = relay_egress;
                if before.is_some() && before != ctx.vpn {
                    if let Some(line) = vpn_change_line(vpn) {
                        ctx.log(Level::Info, line);
                    }
                }
                // The raw half of `dns_probe`, refreshed without re-asking
                // Windows about rules: the relay is the one of the two that
                // stops on its own.
                ctx.dns_probe.1 = relay;
                push_status(&mut ctx, Scan::Settings);
            }
            Cmd::DeepRefresh => {
                ctx.busy(Some("Проверка установок"));
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            Cmd::RefreshSystem => {
                push_status(&mut ctx, Scan::System);
            }
            Cmd::RefreshPaidRestart => {
                #[cfg(windows)]
                let list = crate::paid_windows::paid_apps_needing_restart()
                    .into_iter()
                    .map(str::to_string)
                    .collect();
                #[cfg(not(windows))]
                let list = Vec::new();
                let _ = ctx.events.send(Event::PaidRestartNeeded(list));
                (ctx.wake)();
            }
            #[cfg(windows)]
            Cmd::Set(Cap::ClientPatch, false) => run_legacy_unpatch(&mut ctx, None),
            Cmd::Set(cap, on) => run_set_command(&mut ctx, cap, on,
                #[cfg(windows)] &wsl_state, |ctx| apply(ctx, cap, on)),
            Cmd::AddPath(p) => {
                if !ctx.settings.manual_paths.contains(&p) {
                    let mut requested = ctx.settings.clone();
                    requested.manual_paths.push(p);
                    match save_settings_disposition(&requested) {
                        Ok(_) => ctx.settings = requested,
                        Err(reason) => {
                            let error = refresh_after_protected_save(&mut ctx, reason);
                            ctx.log(Level::Err, error);
                            continue;
                        }
                    }
                }
                #[cfg(windows)]
                if is_admin()
                    && ctx.settings.auto_patch_wanted()
                    && background::is_watchdog_enabled()
                {
                    let _ = crate::launch_guard::uninstall();
                }
                ctx.busy(Some("Проверка установок"));
                push_status(&mut ctx, Scan::Deep);
                // The path the user just pointed at is an install found at last.
                if auto_patch_found(&mut ctx, #[cfg(windows)] &wsl_state) {
                    push_status(&mut ctx, Scan::Deep);
                }
                ctx.busy(None);
            }
            Cmd::PatchInstall(p) => {
                ctx.busy(Some("Патч"));
                let label = crate::install_label(&p);
                if !patch_found(&mut ctx, vec![(label, p)]) {
                    ctx.log(Level::Warn, format!("{}: патч не записан, см. выше", label));
                }
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            #[cfg(windows)]
            Cmd::UnpatchInstall(p) => run_legacy_unpatch(&mut ctx, Some(&p)),
            #[cfg(not(windows))]
            Cmd::UnpatchInstall(p) => {
                ctx.busy(Some("Снятие патча"));
                unpatch_single_install(&mut ctx, &p);
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            Cmd::ForgetPath(p) => {
                ctx.settings.manual_paths.retain(|x| x != &p);
                save_allows_followup(&mut ctx);
                push_status(&mut ctx, Scan::System);
            }
            Cmd::SetOwnProxy { text, enable } => {
                ctx.busy(Some("Проверка прокси"));
                let enable = enable
                    || ctx.settings.own_proxy_enabled
                    || ctx.last.as_ref().is_some_and(|status| status.own_proxy.is_on());
                let result = set_own_proxy(&mut ctx, &text, enable).map_err(OwnProxyError::message);
                push_status(&mut ctx, Scan::System);
                proxy_saved(&ctx, Cap::OwnProxy, result);
                ctx.busy(None);
            }
            Cmd::SetCustomDns(text) => {
                set_custom_dns(&mut ctx, &text);
                save_allows_followup(&mut ctx);
                push_status(&mut ctx, Scan::Settings);
            }
            Cmd::SetGroupKey { text, enable } => {
                ctx.busy(Some("Проверка ключа"));
                let result = set_group_key(&mut ctx, &text, enable);
                if result.is_ok() {
                    push_status(&mut ctx, scan_after(Cap::GroupProxy));
                }
                proxy_saved(&ctx, Cap::GroupProxy, result);
                ctx.busy(None);
            }
            Cmd::EnableAll => {
                ctx.busy(Some("Включаю"));
                enable_all(&mut ctx);
                save_allows_followup(&mut ctx);
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            Cmd::Deactivate => {
                ctx.busy(Some("Полная деактивация"));
                if cfg!(windows) && !is_admin() {
                    ctx.log(Level::Err, "Для полной деактивации запустите анлокер от администратора.");
                    ctx.busy(None);
                    continue;
                }
                #[cfg(windows)]
                if let Err(error) = settle_wsl_before_deactivation(&mut ctx) {
                    ctx.log(Level::Err, format!("Деактивация не начата. {error}"));
                    ctx.busy(None);
                    continue;
                }
                #[cfg(not(windows))]
                {
                    ctx.settings.disable_for_deactivation();
                    if !ctx.settings.save() {
                        ctx.log(Level::Err, "Не удалось сохранить отключение автопатча; откат не начат.");
                        ctx.busy(None);
                        continue;
                    }
                }
                #[cfg(windows)]
                let (errors, retained_user_state) = crate::deactivate::run(&mut ctx.settings);
                #[cfg(not(windows))]
                let (errors, retained_user_state) = crate::deactivate::run(&ctx.settings.manual_paths);
                if errors.is_empty() {
                    deactivated = Some(retained_user_state);
                    break;
                }
                for error in errors {
                    ctx.log(Level::Err, error);
                }
                ctx.log(Level::Warn, "Деактивация не завершена. Устраните ошибки и повторите.");
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            Cmd::Repair => {
                ctx.busy(Some("Чиню службу обхода"));
                match repair(&mut ctx) {
                    Ok(()) => { save_allows_followup(&mut ctx); }
                    Err(error) => ctx.log(Level::Err, error),
                }
                push_status(&mut ctx, Scan::System);
                ctx.busy(None);
            }
            Cmd::ReorderProviders(order) => {
                match reorder_providers_notice(&mut ctx, order, save_command_settings) {
                    Ok(notice) => ctx.log(Level::Info, notice),
                    Err(error) => ctx.log(Level::Err, error),
                }
                // The order is ours alone — nothing on the machine changed, so
                // there is nothing on the machine to re-read.
                push_status(&mut ctx, Scan::Settings);
            }
            Cmd::SetProvider(name, on) => {
                ctx.settings.set_provider_enabled(&name, on);
                // Never let the last one go: an empty pool is a dead DNS layer
                // that still draws as installed.
                if all_providers_disabled(&ctx.settings) {
                    ctx.settings.set_provider_enabled(&name, true);
                    ctx.log(
                        Level::Warn,
                        "Нельзя отключить все DNS-серверы — хотя бы один должен остаться.",
                    );
                } else {
                    ctx.log(
                        Level::Info,
                        format!(
                            "DNS-сервер {} {}",
                            name,
                            if on {
                                "включён"
                            } else {
                                "отключён"
                            }
                        ),
                    );
                }
                let allow_reapply = save_allows_followup(&mut ctx);
                // The switch is shown as flipped **now**: the file is written and
                // the relay re-reads it within seconds. Rewriting the NRPT rules
                // is PowerShell and takes a second or more, so it comes after,
                // and only when the flipped provider is one of the addresses
                // those rules list (a DoH or user-typed server is not).
                push_status(&mut ctx, Scan::Settings);
                let in_rules = crate::resolvers::udp_provider_names()
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&name));
                if allow_reapply && in_rules && reapply_dns_rules(&mut ctx) {
                    // Only when the rules were actually rewritten is there
                    // anything new on the machine to read back.
                    push_status(&mut ctx, Scan::System);
                }
            }
        }
    }
    #[cfg(windows)]
    if deactivated.is_some() {
        wsl_state.begin_close();
        wsl_discovery::cancel_queued_refreshes(&mut ctx, &rx);
    }
    finish_worker(&mut ctx, deactivated);
}

fn finish_worker(ctx: &mut Ctx, deactivated: Option<bool>) {
    #[cfg(windows)]
    settle_wsl_worker(ctx);
    if let Some(retained_user_state) = deactivated {
        let _ = ctx.events.send(Event::Deactivated { retained_user_state });
        (ctx.wake)();
    }
}

/// The one thing that runs on its own, before the user has touched anything.
///
/// `refresh_pinned_hosts` exists because the host routes that keep our queries
/// off a VPN survive a reboot only while the network stays the same. It is also
/// the one call that can turn a switch off by itself: with the client measured
/// inside a tunnel it strips the rules outright (G29). In a console that was
/// invisible and harmless; in a window it reads as the tool spontaneously
/// disabling itself, so the flip is watched for and explained.
fn startup_housekeeping(ctx: &mut Ctx) {
    #[cfg(windows)]
    let _ = crate::launch_guard::uninstall();
    #[cfg(windows)]
    let paid_startup = {
        let apps = crate::paid::active_apps();
        if apps.is_empty()
            || (crate::paid_windows::kill_switch_configured(&apps)
                && !background::relay_is_outdated())
        {
            false
        } else {
            ctx.busy(Some("Настраиваем защиту PAID…"));
            match crate::paid_windows::transition_apps(&apps) {
                Ok(()) => {
                    ctx.settings = Settings::load();
                    ctx.log(Level::Ok, "Защита PAID применена автоматически.");
                }
                Err(error) => ctx.log(
                    Level::Err,
                    format!("Автоматическая настройка защиты PAID: {error}"),
                ),
            }
            ctx.busy(None);
            true
        }
    };
    #[cfg(not(windows))]
    let paid_startup = false;
    if crate::update::started_after_install() && !paid_startup {
        refresh_installed_services(ctx);
    }
    if !cfg!(target_os = "windows") || !is_admin() {
        return;
    }
    #[cfg(windows)]
    if matches!(crate::launch_guard::updater_busy(&crate::watchdog::updater_dirs()), Ok(false)) {
        if ctx.settings.auto_patch_wanted()
            && background::relay_is_outdated()
            && background::is_watchdog_enabled()
        {
            set_watchdog(ctx, true);
        }
        match crate::sidecar::reap_orphans() {
            Ok(n) if n > 0 => ctx.log(Level::Info, format!("Закрыто осиротевших процессов Antigravity: {n}")),
            Ok(_) => {},
            Err(e) => ctx.log(Level::Warn, format!("Не удалось убрать фоновые процессы: {e}")),
        }
    }
    let before = dns::is_nrpt_applied();
    dns::refresh_pinned_hosts();
    dns::invalidate_cache();
    if before && !dns::is_nrpt_applied() {
        ctx.log(
            Level::Warn,
            "Antigravity идёт через активный VPN — правила DNS сняты, чтобы не перебивать \
             ваш туннель. Выключите VPN и включите «Обход через DNS» заново.",
        );
    }
}

fn refresh_installed_services(ctx: &mut Ctx) {
    let relay = background::is_enabled();
    let watchdog = background::is_watchdog_enabled();
    if !relay && !watchdog {
        return;
    }
    #[cfg(windows)]
    if !is_admin() {
        ctx.log(Level::Info, "Для обновления фоновых служб перезапустите AI Unlocker от имени администратора.");
        return;
    }
    let result = if relay {
        background::ensure_running()
    } else {
        background::enable_watchdog()
    };
    if let Err(error) = result {
        ctx.log(Level::Warn, format!("Не удалось обновить фоновую службу: {error}"));
    }
}

/// Whether the provider can be asked at all: everything can, except the user's
/// own slot while it is empty.
fn provider_available(s: &Settings, name: &str) -> bool {
    name != crate::resolvers::CUSTOM_NAME || !s.custom_dns.trim().is_empty()
}

/// What the window draws: switched on **and** there is something to ask.
fn provider_on(s: &Settings, name: &str) -> bool {
    s.provider_enabled(name) && provider_available(s, name)
}

fn all_providers_disabled(s: &Settings) -> bool {
    crate::resolvers::provider_names()
        .iter()
        .all(|n| !provider_on(s, n))
}

/// The one that answers when rotation is off: first in pool order that the user
/// has not switched off. Pool order is by measured substitution, so its head is
/// the one most likely to still be substituting.
fn first_enabled_provider(s: &Settings) -> Option<&'static str> {
    crate::resolvers::ordered_provider_names()
        .into_iter()
        .find(|n| provider_on(s, n))
}

fn reorder_providers_notice(
    ctx: &mut Ctx,
    order: Vec<String>,
    save: impl FnOnce(&mut Ctx) -> Result<bool, String>,
) -> Result<String, String> {
    ctx.settings.provider_order = order;
    save(ctx)?;
    Ok(match first_enabled_provider(&ctx.settings) {
        Some(n) => format!("Порядок DNS изменён, первый — {}", n),
        None => "Порядок DNS изменён.".to_string(),
    })
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// How much of the system has to be re-read after `cap` was flipped.
///
/// The rule is "what could this switch have changed", not "how important is it":
/// `VerifyTls`, `VpnDetect` and `GroupProxy` write one field of `settings.json`
/// and nothing else, so asking Windows about scheduled tasks, NRPT rules and the
/// user environment afterwards is two seconds of latency buying a byte-identical
/// answer.
fn scan_after(cap: Cap) -> Scan {
    match cap {
        // The one action that changes what is *inside* the binaries, so the one
        // that has to pay for re-reading them.
        Cap::ClientPatch => Scan::Deep,
        Cap::Watchdog | Cap::Dns | Cap::LocalProxy | Cap::OwnProxy | Cap::DnsRotation => {
            Scan::System
        }
        Cap::GroupProxy => Scan::Settings,
    }
}

#[cfg(windows)]
fn settings_save_disposition(outcome: crate::settings::SettingsSaveOutcome) -> Result<bool, &'static str> {
    use crate::settings::SettingsSaveOutcome;
    match outcome {
        SettingsSaveOutcome::Saved => Ok(true),
        SettingsSaveOutcome::OrdinaryNotPublished(_) => Ok(false),
        SettingsSaveOutcome::GuardRefused(_) => Err("Сохранение настроек остановлено проверкой защиты WSL."),
        SettingsSaveOutcome::PublishedUnconfirmed(_) => Err("Запись настроек опубликована, но её результат не подтверждён."),
        SettingsSaveOutcome::Unknown(_) => Err("Результат сохранения настроек не подтверждён."),
    }
}

fn save_settings_disposition(settings: &Settings) -> Result<bool, &'static str> {
    #[cfg(windows)]
    { settings_save_disposition(settings.save_classified()) }
    #[cfg(not(windows))]
    { Ok(settings.save()) }
}

fn reread_settings() -> Option<Settings> {
    #[cfg(windows)]
    { Settings::load_confirmed().ok() }
    #[cfg(not(windows))]
    { None }
}

fn refresh_after_protected_save(ctx: &mut Ctx, reason: &str) -> String {
    refresh_after_protected_save_with(ctx, reason, false, reread_settings)
}

fn refresh_after_protected_save_with(
    ctx: &mut Ctx,
    reason: &str,
    released_carrier: bool,
    reread: impl FnOnce() -> Option<Settings>,
) -> String {
    if settle_settings_readback(ctx, reread(), released_carrier) {
        format!("{reason} Текущие настройки перечитаны.")
    } else {
        format!("{reason} Не удалось перечитать текущие настройки.")
    }
}

fn settle_settings_readback(ctx: &mut Ctx, current: Option<Settings>, released_carrier: bool) -> bool {
    #[cfg(windows)]
    {
        ctx.settings_readback = current.is_none().then_some(PendingSettingsReadback { released_carrier });
    }
    if let Some(current) = current {
        if released_carrier {
            ctx.carrier_set_proxy = current.local_proxy;
        }
        ctx.settings = current;
        true
    } else {
        // Do not restore a snapshot older than effects or inner saves.
        if released_carrier {
            ctx.carrier_set_proxy = true;
        }
        false
    }
}

fn save_command_settings(ctx: &mut Ctx) -> Result<bool, String> {
    save_settings_disposition(&ctx.settings)
        .map_err(|reason| refresh_after_protected_save(ctx, reason))
}

fn save_allows_followup(ctx: &mut Ctx) -> bool {
    match save_command_settings(ctx) {
        Ok(_) => true,
        Err(error) => {
            ctx.log(Level::Err, error);
            false
        }
    }
}

fn save_set_tail_with(
    ctx: &mut Ctx,
    previously_owned_carrier: bool,
    save: impl FnOnce(&Settings) -> Result<bool, &'static str>,
    reread: impl FnOnce() -> Option<Settings>,
) -> Result<bool, String> {
    save(&ctx.settings).map_err(|reason| {
        let released = previously_owned_carrier && !ctx.carrier_set_proxy && !ctx.settings.local_proxy;
        refresh_after_protected_save_with(ctx, reason, released, reread)
    })
}

fn run_set_command(ctx: &mut Ctx, cap: Cap, on: bool,
    #[cfg(windows)] wsl_state: &Arc<WslWorkerState>, effect: impl FnOnce(&mut Ctx) -> Result<(), String>) {
    run_set_command_with(
        ctx,
        cap,
        on,
        effect,
        |ctx, previously_owned| save_set_tail_with(ctx, previously_owned, save_settings_disposition, reread_settings),
        |ctx, scan, error| {
            if let Some(error) = error {
                ctx.log(Level::Err, error);
            }
            push_status(ctx, scan);
        },
        |ctx| auto_patch_found(ctx, #[cfg(windows)] wsl_state),
    );
}

fn run_set_command_with(
    ctx: &mut Ctx,
    cap: Cap,
    on: bool,
    effect: impl FnOnce(&mut Ctx) -> Result<(), String>,
    save: impl FnOnce(&mut Ctx, bool) -> Result<bool, String>,
    mut status: impl FnMut(&mut Ctx, Scan, Option<String>),
    auto_patch: impl FnOnce(&mut Ctx) -> bool,
) {
    ctx.busy(Some(cap.title()));
    let previously_owned = ctx.carrier_set_proxy;
    let result = effect(ctx).and_then(|()| save(ctx, previously_owned));
    let allow_auto_patch = result.is_ok();
    status(ctx, scan_after(cap), result.err());
    // Preserve the original immediate pass on ordinary I/O failure.
    if allow_auto_patch && cap == Cap::Watchdog && on && auto_patch(ctx) {
        status(ctx, Scan::Deep, None);
    }
    ctx.busy(None);
}

#[cfg(windows)]
fn run_legacy_unpatch(ctx: &mut Ctx, selected: Option<&Path>) {
    if ctx.wsl.has_owned_operation() || wsl_settlement(&ctx.wsl).result().is_err() {
        ctx.log(Level::Err, "Снятие патча не начато: операция WSL ещё не завершена или её результат не подтверждён.");
        return;
    }
    let manual = ctx.settings.manual_paths.clone();
    let expected = ctx.settings.clone();
    let result = wsl_installation::with_legacy_unpatch_profile(&crate::dns_forwarder::log_dir(), selected,
        |scope| crate::settings::verified_legacy_unpatch_settings(&expected, scope), || {
            let mut checked = crate::find_all_installs_checked(&AtomicBool::new(false))?;
            let upstream_targets = legacy_unpatch_targets(&manual);
            checked.extend(upstream_targets.iter().cloned());
            let targets = match selected { Some(path) => vec![path.to_owned()], None => upstream_targets };
            Ok((targets, checked))
        }, |scope, targets| run_admitted_unpatch(ctx, scope, selected.is_some(), targets));
    if let Err(error) = result {
        ctx.log(Level::Err, format!("Снятие патча не начато: {}", crate::utils::mask_path(&error).replace(char::is_control, " ")));
    }
}

#[cfg(windows)]
fn run_admitted_unpatch(ctx: &mut Ctx, scope: wsl_installation::RollbackSettingsScope,
    single: bool, targets: &[PathBuf]) -> Result<(), String> {
    run_admitted_unpatch_with(ctx, scope, single, targets,
        revert_single_install, disable_client_patch, push_status)
}

#[cfg(windows)]
fn run_admitted_unpatch_with(ctx: &mut Ctx, scope: wsl_installation::RollbackSettingsScope,
    single: bool, targets: &[PathBuf],
    revert_single: impl FnOnce(&mut Ctx, &Path, &str),
    revert_all: impl FnOnce(&mut Ctx, &[PathBuf]),
    refresh_status: impl FnOnce(&mut Ctx, Scan),
) -> Result<(), String> {
    let save = |settings: &Settings| settings_save_disposition(settings.save_legacy_unpatch(scope));
    if single {
        let [target] = targets else {
            return Err("Выбранная установка недоступна для снятия патча.".into());
        };
        ctx.busy(Some("Снятие патча"));
        let label = log_single_unpatch_start(ctx, target);
        let result = after_saving_legacy_unpatch_intent(
            ctx, true, save, reread_settings, |ctx, _| {
                revert_single(ctx, target, &label);
                refresh_status(ctx, Scan::Deep);
            },
        );
        ctx.busy(None);
        return result;
    }

    ctx.busy(Some(Cap::ClientPatch.title()));
    let result = after_saving_legacy_unpatch_intent(
        ctx, false, save, reread_settings, |ctx, saved| {
            if !saved {
                ctx.log(Level::Warn, UNSAVED_PATCH_DECLINE);
            }
            revert_all(ctx, targets);
            if let Err(reason) = save(&ctx.settings) {
                let error = refresh_after_protected_save(ctx, reason);
                ctx.log(Level::Err, error);
            }
            refresh_status(ctx, scan_after(Cap::ClientPatch));
        },
    );
    ctx.busy(None);
    result
}

#[cfg(all(windows, test))]
pub(crate) fn test_run_admitted_unpatch(settings: Settings, scope: wsl_installation::RollbackSettingsScope,
    single: bool, targets: &[PathBuf],
    revert_single: impl FnOnce(&mut Settings, &Path),
    revert_all: impl FnOnce(&mut Settings, &[PathBuf]),
    refresh_status: impl FnOnce(&Settings),
) -> Result<(), String> {
    let (events, _receiver) = mpsc::channel();
    let mut ctx = tests::test_worker_context(events, WslController::default(), None);
    ctx.settings = settings;
    run_admitted_unpatch_with(&mut ctx, scope, single, targets,
        |ctx, target, _| revert_single(&mut ctx.settings, target),
        |ctx, targets| revert_all(&mut ctx.settings, targets),
        |ctx, _| refresh_status(&ctx.settings),
    )
}

const UNSAVED_PATCH_DECLINE: &str =
    "Настройки не сохранились (файл занят?) — автопатч может вернуть патч. Выключите и «Автопатч».";

#[cfg(windows)]
fn after_saving_legacy_unpatch_intent(
    ctx: &mut Ctx,
    single: bool,
    save: impl FnOnce(&Settings) -> Result<bool, &'static str>,
    reread: impl FnOnce() -> Option<Settings>,
    effect: impl FnOnce(&mut Ctx, bool),
) -> Result<(), String> {
    let mut requested = ctx.settings.clone();
    if !single {
        requested.client_patch = false;
    }
    requested.patch_declined = true;
    // Ordinary failure is admitted only by the settings owner and the caller
    // still holds the legacy unpatch namespace lease.
    let saved = save(&requested)
        .map_err(|reason| refresh_after_protected_save_with(ctx, reason, false, reread))?;
    ctx.settings = requested;
    effect(ctx, saved);
    Ok(())
}

fn push_status(ctx: &mut Ctx, scan: Scan) {
    // The measurement answers "do the client's own sockets leave through a
    // tunnel", which no switch in this window changes — only what we then do
    // about it. So it is taken on the deep pass and when it has never been
    // taken, and a settings flip inherits it rather than paying a PowerShell
    // round trip to be told the same thing.
    if scan == Scan::Deep || ctx.vpn.is_none() {
        let (vpn, relay_egress) = measure_vpn();
        ctx.vpn = Some(vpn);
        ctx.relay_egress = relay_egress;
    }

    let status = match scan {
        Scan::Settings => match ctx.last.clone() {
            Some(prev) => settings_only_status(ctx, prev),
            // Nothing to reuse yet (a flip before the first snapshot landed):
            // ask properly rather than invent a snapshot.
            None => read_status(ctx, false),
        },
        Scan::System => read_status(ctx, false),
        Scan::Deep => read_status(ctx, true),
    };

    if scan == Scan::Deep {
        ctx.patched_seen = status
            .installs
            .iter()
            .filter_map(|r| match (&r.path, r.patched) {
                (Some(p), Some(v)) => Some((p.clone(), v)),
                _ => None,
            })
            .collect();
    }
    publish_status(ctx, status);
}

fn publish_status(ctx: &mut Ctx, status: Status) {
    publish_status_before_wake(ctx, status, || {});
}

fn publish_status_before_wake(ctx: &mut Ctx, status: Status, before_wake: impl FnOnce()) {
    ctx.last = Some(status.clone());
    let _ = ctx.events.send(Event::Status(Box::new(status)));
    before_wake();
    (ctx.wake)();
}

/// The last snapshot with every settings-derived field recomputed, and nothing
/// asked of the machine.
///
/// The DNS row is included because it is settings-derived *in part*: whether a
/// measured tunnel blocks it depends on `vpn_detect`. It is rebuilt from the raw
/// pair the last system scan kept, so a settings-only flip updates the row
/// it governs without going near a scheduled task.
fn settings_only_status(ctx: &Ctx, prev: Status) -> Status {
    let (rules, relay) = ctx.dns_probe;
    Status {
        dns: dns_state(
            prev.admin,
            rules,
            relay,
            ctx.vpn,
            ctx.settings.vpn_detect,
            ctx.settings.dns,
        ),
        // Not `..prev`: `Cmd::Probed` refreshes this behind the window's back,
        // and a row carried forward from the last system scan would say a relay
        // that died an hour ago is still running.
        relay_running: relay,
        rules,
        own_proxy_text: own_proxy_display(&ctx.settings),
        vpn: ctx.vpn,
        relay_egress: ctx.relay_egress,
        #[cfg(windows)]
        wsl: read_wsl_status(ctx, &prev.installs),
        ..prev
    }
    .with_settings_switches(&ctx.settings)
}

impl Status {
    /// The four switches that are nothing but a field of `settings.json`, plus
    /// the provider list they order. Written once so `read_status` and
    /// `settings_only_status` cannot drift apart — the bug that would produce is
    /// a switch that answers differently depending on which path drew it.
    fn with_settings_switches(mut self, s: &Settings) -> Self {
        // On, but the pool refuses this key (replaced by a newer one, or the PC
        // changed): said on the switch itself, where the user looks.
        self.own_proxy_configured = self.own_proxy.is_on() || upstream::parse(&s.own_proxy).is_ok();
        self.group_proxy_configured = s.group_proxy_configured();
        let active_paid = crate::paid::active_apps();
        for row in &mut self.paid_apps {
            row.active = active_paid.contains(&row.app);
        }
        let ag_paid = active_paid.iter().any(|app| app.is_antigravity());
        if ag_paid {
            self.dns = State::Blocked("Активен Antigravity PAID".into());
            self.local_proxy = State::Blocked("Активен Antigravity PAID".into());
            self.group_proxy = State::Blocked("Не требуется: активен PAID".into());
        } else {
            self.group_proxy = if s.group_proxy_wanted() && crate::group::key_rejected() {
                State::Partial(crate::group::KEY_DEAD_NOTE.into())
            } else {
                on_off(s.group_proxy_wanted())
            };
        }
        self.custom_dns_text = s.custom_dns.clone();
        self.dns_rotation = if s.rotate_providers {
            State::On
        } else {
            // Naming the one that will answer is the whole point of switching
            // rotation off, so the switch says which it is rather than leaving
            // the user to count down the list.
            State::OffNote(match first_enabled_provider(s) {
                Some(name) => format!("используется только {}", name),
                None => "ни один сервер не включён".to_string(),
            })
        };
        self.providers = crate::resolvers::ordered_provider_names()
            .iter()
            .map(|n| ProviderRow {
                name: (*n).to_string(),
                enabled: provider_on(s, n),
                available: provider_available(s, n),
            })
            .collect();
        self
    }
}

fn on_off(v: bool) -> State {
    if v {
        State::On
    } else {
        State::Off
    }
}

fn read_status(ctx: &mut Ctx, deep: bool) -> Status {
    #[cfg(windows)]
    { ctx.wsl_desktop_observation = None; }
    let admin = is_admin();

    // Every probe below spawns a helper process — two scheduled-task queries, a
    // tasklist, up to three reads of the user environment — and they are
    // independent of one another. Run in series they added up to seconds per
    // switch; run at once the refresh costs the slowest one. They only read, so
    // there is nothing here for them to race over.
    let settings = &ctx.settings;
    let patched_seen = &ctx.patched_seen;
    let (installs, watchdog, dns_probe, local_proxy, own_proxy, own_proxy_text, relay_outdated) =
        std::thread::scope(|scope| {
            let installs = scope.spawn(move || collect_installs(settings, deep, patched_seen));
            let watchdog = scope.spawn(move || read_watchdog(admin));
            let dns_probe = scope.spawn(probe_dns);
            let local_proxy = scope.spawn(move || read_local_proxy(settings));
            let own_proxy = scope.spawn(read_own_proxy);
            let own_proxy_text = scope.spawn(move || own_proxy_display(settings));
            let relay_outdated = scope.spawn(background::relay_is_outdated);
            (
                installs.join().unwrap_or_default(),
                watchdog.join().unwrap_or(State::Off),
                dns_probe.join().unwrap_or((false, false)),
                local_proxy.join().unwrap_or(State::Off),
                own_proxy.join().unwrap_or(State::Off),
                own_proxy_text.join().unwrap_or_default(),
                relay_outdated.join().unwrap_or(false),
            )
        });
    ctx.dns_probe = dns_probe;

    let patched: Vec<bool> = installs.iter().filter_map(|i| i.patched).collect();
    let client_patch = if patched.is_empty() {
        // Not inspected yet, or nothing found. Fall back to what the user asked
        // for rather than claiming knowledge we do not have.
        if ctx.settings.client_patch {
            State::Partial("состояние ещё не проверено".into())
        } else {
            State::Off
        }
    } else if patched.iter().all(|p| *p) {
        State::On
    } else if patched.iter().any(|p| *p) {
        State::Partial("пропатчены не все установки".into())
    } else {
        State::Off
    };

    #[cfg(windows)]
    let paid_apps = crate::paid_windows::discover_apps(&installs);
    #[cfg(not(windows))]
    let paid_apps = Vec::new();
    #[cfg(windows)]
    let paid_restart_needed = crate::paid_windows::paid_apps_needing_restart()
        .into_iter()
        .map(str::to_string)
        .collect();
    #[cfg(not(windows))]
    let paid_restart_needed = Vec::new();

    Status {
        admin,
        client_patch,
        watchdog,
        dns: dns_state(
            admin,
            dns_probe.0,
            dns_probe.1,
            ctx.vpn,
            ctx.settings.vpn_detect,
            ctx.settings.dns,
        ),
        local_proxy,
        own_proxy,
        own_proxy_text,
        custom_dns_text: ctx.settings.custom_dns.clone(),
        group_proxy: State::Off,
        own_proxy_configured: false,
        group_proxy_configured: false,
        vpn: ctx.vpn,
        dns_rotation: State::Off,
        relay_outdated,
        relay_running: dns_probe.1,
        rules: dns_probe.0,
        relay_egress: ctx.relay_egress,
        providers: Vec::new(),
        paid_apps,
        paid_restart_needed,
        #[cfg(windows)]
        wsl: read_wsl_status(ctx, &installs),
        installs,
    }
    .with_settings_switches(&ctx.settings)
}

/// Measure the relay even when a split tunnel does not own the default route.
/// The client verdict still uses the default-route check shared with DNS.
#[cfg(target_os = "windows")]
fn measure_vpn() -> (VpnSeen, Option<crate::egress::ClientEgress>) {
    use crate::egress::ClientEgress;
    let egress = crate::egress::detect();
    let reading = crate::egress::read();
    if !egress.as_ref().is_some_and(|e| e.vpn_active) {
        return (VpnSeen::None, Some(reading.relay));
    }
    // One reading, both halves — the same call `egress::vpn_verdict` makes for
    // the DNS layer, so the row this colours and the decision that layer takes
    // cannot be looking at different data. What is *reported* is the
    // measurement itself, not the verdict derived from it: "stand the layer
    // down" and "the client is outside the tunnel" are different questions, and
    // reading the first as the second is what made the indicator claim a
    // measurement nobody had taken.
    let client = match reading.client {
        ClientEgress::Tunnel => VpnSeen::CarryingClient,
        ClientEgress::Mixed => VpnSeen::PartlyCarryingClient,
        ClientEgress::Physical => VpnSeen::NotCarryingClient,
        ClientEgress::ViaLocalProxy => VpnSeen::ViaLocalProxy,
        ClientEgress::Unknown => VpnSeen::Unmeasured,
    };
    (client, Some(reading.relay))
}

#[cfg(not(target_os = "windows"))]
fn measure_vpn() -> (VpnSeen, Option<crate::egress::ClientEgress>) {
    let vpn = if crate::egress::detect().is_some_and(|e| e.vpn_active) {
        VpnSeen::Unmeasured
    } else {
        VpnSeen::None
    };
    // The relay reports its own connections through gate.json.
    (vpn, None)
}

/// The one line the journal gets when the answer changes. An `Unmeasured` is
/// not a change worth a line: it says only that Antigravity stopped running.
fn vpn_change_line(now: VpnSeen) -> Option<&'static str> {
    match now {
        VpnSeen::None => Some("VPN отключён — обход снова работает сам."),
        VpnSeen::CarryingClient => Some(
            "Antigravity пошёл через VPN — снятие ошибки 400 теперь зависит от вашего сервера.",
        ),
        VpnSeen::NotCarryingClient => Some("Трафик Antigravity идёт мимо VPN — обход применяется."),
        VpnSeen::ViaLocalProxy => Some(
            "Antigravity ходит через локальный прокси — до серверов Google \
             соединение открывает служба обхода, а не он сам.",
        ),
        VpnSeen::PartlyCarryingClient => {
            Some("Часть трафика Antigravity пошла через VPN, часть идёт мимо.")
        }
        VpnSeen::Unmeasured => None,
    }
}

/// Windows registers the watcher as a machine task, which takes UAC; on Linux
/// it is a user unit and anyone may have it. Without this the «Включить всё»
/// path and the patch switch skipped auto-patch for every non-root user, and the
/// row stayed off for good.
fn watchdog_allowed(admin: bool) -> bool {
    admin || !cfg!(target_os = "windows")
}

fn read_watchdog(admin: bool) -> State {
    if background::is_watchdog_enabled() {
        State::On
    } else if !admin && cfg!(target_os = "windows") {
        State::Blocked("нужны права администратора".into())
    } else {
        State::Off
    }
}

/// The two facts about the DNS layer that only the machine can answer: are our
/// NRPT rules in, and is the relay task both registered and running.
///
/// Split from the verdict below so a settings-only refresh can rebuild the row
/// from the last measurement instead of asking Windows again (`Scan::Settings`).
fn probe_dns() -> (bool, bool) {
    let rules = dns::is_nrpt_applied();
    let relay = background::is_enabled() && background::is_running() && relay_reporting();
    (rules, relay)
}

/// Whether the relay itself is alive, and not only a process of its name.
///
/// `is_running` matches `ag_dns.exe` in the task list, and the watchdog is a
/// second process with that same image name - so a relay that died on startup
/// still read as running for as long as its watchdog lived (P54). A field
/// report printed both halves of that contradiction in one paste: «Служба:
/// запущена» over «Записи нет — служба не запущена или старая». The relay
/// writes `gate.json` from its first moment (`gate::note_started`) and on every
/// warm pass; the watchdog never writes it.
///
/// Windows only. The Linux proxy writes that file solely to record a blocker,
/// so there the systemd unit being active is all there is to go on.
fn relay_reporting() -> bool {
    !cfg!(target_os = "windows") || crate::gate::read().is_some_and(|r| !r.is_stale())
}

fn dns_state(
    admin: bool,
    rules: bool,
    relay: bool,
    vpn: Option<VpnSeen>,
    detect_on: bool,
    wanted: bool,
) -> State {
    // No VPN branch any more (D25): the layer does not stand down for a tunnel,
    // so a client measured inside one says nothing about whether the rules are
    // doing their job. The parameters stay so the callers keep one signature.
    let _ = (vpn, detect_on);
    match (rules, relay) {
        (true, true) => State::On,
        // The rules name the relay first (I5). Rules without it resolve through
        // the fallback providers only, which works but is not what was asked
        // for — and it is exactly what a crashed relay looks like.
        (true, false) => State::Partial("правила стоят, служба не запущена".into()),
        // A service that runs for the sake of a route (own proxy, group, exits)
        // is not a half-installed DNS layer: the DNS switch is off, and drawing
        // it as `Partial` - which reads as on - made it impossible to switch off
        // while any route kept the service up.
        (false, true) if !wanted => {
            if !admin && cfg!(target_os = "windows") {
                State::Blocked("нужны права администратора".into())
            } else {
                State::Off
            }
        }
        (false, true) => State::Partial("служба работает, правил нет".into()),
        (false, false) => {
            if !admin && cfg!(target_os = "windows") {
                State::Blocked("нужны права администратора".into())
            } else {
                State::Off
            }
        }
    }
}

/// The local-proxy switch: what the user asked for, and whether the variable
/// has caught up with it.
///
/// Both halves, because the two readers of this route are not the same process.
/// The relay obeys `settings.local_proxy` and nothing else; the window used to
/// draw the switch from the environment alone, so a variable that outlived a
/// failed removal made the window say «вкл» in the same minute the service
/// logged «выключена в настройках», with nothing on screen to explain it or
/// any way for the user to act on it (G74, two field reports on `2.15.1`).
fn read_local_proxy(settings: &Settings) -> State {
    let url = proxy::proxy_url();
    if let Some(foreign) = endpoint::foreign_proxy(&url) {
        // Measured (G33): ours wins over theirs inside the patched server, so
        // leaving both set silently hijacks a proxy the user configured on
        // purpose. Theirs means ours stays off - whatever the setting says.
        let _ = foreign;
        return State::Blocked("в системе задан свой прокси".into());
    }
    local_proxy_state(settings.local_proxy, endpoint::proxy_env_is_ours())
}

/// The switch itself, away from the machine it reads.
///
/// The invariant, and the whole point of the split: the switch **never reads as
/// on while the setting is off**, because the setting is the only thing the
/// relay obeys. Anything else is a window that disagrees with the service and
/// leaves the user nothing to act on (G74).
fn local_proxy_state(wanted: bool, ours: bool) -> State {
    match (wanted, ours) {
        (true, true) => State::On,
        // Asked for, not written yet: the relay writes it once its listener
        // answers, and `repair` does the same while the window is open. An
        // on-ish state, so `Partial` and never `OffNote` - the switch has to
        // stay switchable (G41).
        (true, false) => State::Partial("переменная ещё не выставлена".into()),
        // Off, and the variable is still there: a removal that did not land.
        // The relay takes it off within a minute now; saying so beats a switch
        // that contradicts the service's own log.
        (false, true) => State::OffNote("переменная ещё не снята".into()),
        (false, false) => State::Off,
    }
}

fn read_own_proxy() -> State {
    if upstream::configured().is_some() {
        State::On
    } else {
        State::Off
    }
}

fn own_proxy_display(settings: &Settings) -> String {
    upstream::configured()
        .or_else(|| upstream::parse(&settings.own_proxy).ok())
        .map(|proxy| proxy.display())
        .unwrap_or_default()
}

/// The kinds, in the order the window lists them. VS Code is the Antigravity
/// extension's backend in `~/.gemini/bin` (`install_label`).
const INSTALL_KINDS: [&str; 4] = [
    "Antigravity 2.0",
    "Antigravity IDE",
    "Antigravity CLI",
    "Antigravity для VS Code",
];

pub fn collect_install_rows_fast() -> Vec<InstallRow> {
    collect_installs(&Settings::load(), false, &HashMap::new())
}

fn collect_installs(
    settings: &Settings,
    deep: bool,
    seen: &HashMap<PathBuf, bool>,
) -> Vec<InstallRow> {
    // A path the user pointed at wins over one the scan found: pointing at it is
    // what they do when the scan picked the wrong copy.
    let mut chosen: Vec<(PathBuf, bool)> = settings
        .manual_paths
        .iter()
        .map(|p| (p.clone(), true))
        .collect();
    for path in crate::discover_installs_fast() {
        if !chosen.iter().any(|(p, _)| p == &path) {
            chosen.push((path, false));
        }
    }

    let mut rows: Vec<InstallRow> = Vec::new();
    for label in INSTALL_KINDS {
        let hit = chosen
            .iter()
            .find(|(p, _)| crate::install_label(p) == label)
            .cloned();
        rows.push(match hit {
            Some((path, manual)) => InstallRow {
                label,
                patched: None,
                manual,
                path: Some(path),
            },
            None => InstallRow {
                label,
                patched: None,
                manual: false,
                path: None,
            },
        });
    }
    // Anything the user pointed at that does not answer to one of the three
    // names still gets a row - it is theirs, and dropping it silently would look
    // like the pencil did nothing.
    for (path, manual) in chosen {
        if !manual || rows.iter().any(|r| r.path.as_ref() == Some(&path)) {
            continue;
        }
        rows.push(InstallRow {
            label: crate::install_label(&path),
            patched: None,
            manual: true,
            path: Some(path),
        });
    }

    for row in &mut rows {
        let Some(path) = row.path.clone() else {
            continue;
        };
        if deep {
            let state = patch_binary::inspect_install(&path);
            row.patched = if state.is_empty() {
                None
            } else {
                Some(state.fully_patched())
            };
        } else {
            row.patched = seen.get(&path).copied();
        }
    }
    rows
}

// ---------------------------------------------------------------------------
// Applying a switch
// ---------------------------------------------------------------------------

fn apply(ctx: &mut Ctx, cap: Cap, on: bool) -> Result<(), String> {
    if cap.needs_admin() && !is_admin() {
        ctx.log(
            Level::Err,
            "Нужны права администратора. Нажмите «Перезапустить от имени администратора».",
        );
        return Ok(());
    }

    match (cap, on) {
        (Cap::ClientPatch, true) => {
            // From the click, unlike the line below: the user wants the patch
            // whether or not an install was found to take it, and auto-patch
            // puts it on whatever turns up later (D27).
            ctx.settings.patch_declined = false;
            // Set from the result, not from the click: a run that found no
            // install patched nothing, and persisting `true` there would leave
            // the switch reading On for ever on a machine with no Antigravity.
            ctx.settings.client_patch = enable_client_patch(ctx);
            // Switching the patch off took the watchdog task down with it. The
            // relay's own watchdog thread acts again the moment the decline is
            // gone, so without the task back the switch would read off while
            // patching went on. `set_watchdog` no longer starts the relay, so
            // this does not depend on the bypass being wanted.
            if watchdog_allowed(is_admin())
                && ctx.settings.auto_patch_wanted()
                && !background::is_watchdog_enabled()
            {
                set_watchdog(ctx, true);
            }
        }
        #[cfg(not(windows))]
        (Cap::ClientPatch, false) => decline_client_patch(ctx),
        #[cfg(windows)]
        (Cap::ClientPatch, false) => ctx.log(Level::Err, "Снятие патча требует проверки владельца WSL."),
        (Cap::Watchdog, on) => {
            ctx.settings.auto_patch = on;
            // Auto-patch switched on is the newer wish, and it means "keep
            // Antigravity patched" - a patch declined earlier would otherwise
            // leave the switch on and the watchdog doing nothing.
            if on {
                ctx.settings.patch_declined = false;
            }
            set_watchdog(ctx, on);
        }
        (Cap::Dns, on) => {
            ctx.settings.dns = on;
            if on {
                enable_dns(ctx)
            } else {
                disable_dns(ctx)
            }
        }
        (Cap::LocalProxy, on) => {
            ctx.settings.local_proxy = on;
            if on {
                enable_local_proxy(ctx)
            } else {
                disable_local_proxy(ctx)
            }
        }
        (Cap::OwnProxy, on) => {
            if on {
                let text = ctx.settings.own_proxy.clone();
                let result = if text.trim().is_empty() {
                    Err(OwnProxyError::Effect("Укажите адрес своего прокси в настройках.".into()))
                } else {
                    set_own_proxy(ctx, &text, true)
                };
                match result {
                    Ok(()) => {}
                    Err(OwnProxyError::Effect(error)) => ctx.log(Level::Err, error),
                    Err(OwnProxyError::Protected(error)) => return Err(error),
                }
            } else {
                match upstream::try_clear() {
                    Ok(()) => {
                        ctx.settings.own_proxy_enabled = false;
                        ctx.log(Level::Ok, "Свой прокси отключён.");
                        release_route_carrier(ctx);
                    }
                    Err(error) => ctx.log(Level::Err, format!("Свой прокси не отключён: {error}")),
                }
            }
        }
        (Cap::DnsRotation, on) => {
            let previous = ctx.settings.rotate_providers;
            ctx.settings.rotate_providers = on;
            if let Err(reason) = save_settings_disposition(&ctx.settings) {
                ctx.settings.rotate_providers = previous;
                return Err(refresh_after_protected_save(ctx, reason));
            }
            reapply_dns_rules(ctx);
            ctx.log(
                Level::Ok,
                if on {
                    "Ротация включена — запрос идёт ко всем включённым серверам, ответ сверяется с эталонным."
                        .to_string()
                } else {
                    match first_enabled_provider(&ctx.settings) {
                        Some(name) => format!(
                            "Ротация выключена — используется только {}. Запасных серверов не будет.",
                            name
                        ),
                        None => "Ротация выключена, но все серверы отключены.".to_string(),
                    }
                },
            );
        }
        (Cap::GroupProxy, on) => {
            if on && !ctx.settings.group_proxy_configured() {
                ctx.log(Level::Warn, "Добавьте код для прокси из группы.");
                return Ok(());
            }
            if ctx.settings.group_proxy != on {
                let mut settings = ctx.settings.clone();
                settings.group_proxy = on;
                match save_settings_disposition(&settings) {
                    Ok(true) => {}
                    Ok(false) => {
                        ctx.log(Level::Err, "Не удалось сохранить состояние FREE.");
                        return Ok(());
                    }
                    Err(reason) => return Err(refresh_after_protected_save(ctx, reason)),
                }
                ctx.settings = settings;
            }
            ctx.log(
                Level::Ok,
                if on {
                    "Прокси из группы включён."
                } else {
                    "Прокси из группы выключен."
                },
            );
            if on {
                ensure_route_carrier(ctx)?;
            } else {
                release_route_carrier(ctx);
            }
        }
    }
    Ok(())
}


// --- the two buttons --------------------------------------------------------

/// «Включить всё». Each part only if it is not on already, and in the order the
/// switches themselves need: the patch first (it closes Antigravity, so nothing
/// is holding a file), then the relay (I5 - the rules name it), the proxy
/// variable only once something answers on its port (I53), and auto-patch last,
/// because it runs out of the relay's install directory.
fn enable_all(ctx: &mut Ctx) {
    let admin = is_admin() || !cfg!(target_os = "windows");
    // "Everything" includes the patch on installs that do not exist yet.
    ctx.settings.patch_declined = false;
    // Only when it is not already on everywhere: patching closes Antigravity,
    // and closing it for a no-op is exactly the kind of surprise this button
    // must not have.
    if !patch_is_on(ctx) {
        let _ = apply(ctx, Cap::ClientPatch, true);
    }
    if crate::paid::antigravity_enabled() {
        if watchdog_allowed(admin) && !background::is_watchdog_enabled() {
            let _ = apply(ctx, Cap::Watchdog, true);
        }
        ctx.log(
            Level::Ok,
            "Готово. Для Antigravity активен режим PAID.",
        );
        return;
    }
    // Nothing but a line in settings.json, so it needs nobody's permission.
    // The service they ride on is brought up below, with DNS.
    ctx.settings.group_proxy = ctx.settings.group_proxy_configured();
    let dns_on =
        dns::is_nrpt_applied() && background::is_running() && !background::relay_is_outdated();
    if !dns_on {
        if !admin {
            // Said only when it is actually missing: the card offers this button
            // for a patch that is off too, with the bypass already running.
            ctx.log(
                Level::Warn,
                "Обход ошибки 400 не включён: нужны права администратора. Нажмите «Перезапустить от имени администратора».",
            );
            return;
        }
        let _ = apply(ctx, Cap::Dns, true);
    }
    // A proxy the user set up themselves stays theirs (G33): `enable_local_proxy`
    // says so and leaves ours off, which also keeps the loopback door shut.
    if !endpoint::proxy_env_is_ours() {
        let _ = apply(ctx, Cap::LocalProxy, true);
    }
    // Whether or not the patch found anything to patch: auto-patch is what
    // patches the Antigravity installed after this click (D27).
    if watchdog_allowed(admin) && !background::is_watchdog_enabled() {
        let _ = apply(ctx, Cap::Watchdog, true);
    }
    ctx.log(
        Level::Ok,
        "Готово. Откройте Antigravity и напишите что-нибудь в чат — здесь появится подтверждение, что модель ответила.",
    );
}

fn patch_is_on(ctx: &Ctx) -> bool {
    ctx.last
        .as_ref()
        .is_some_and(|s| s.client_patch == State::On)
}

/// «Починить». The service is the part that can stop on its own - a crash the
/// task's restart policy gave up on, a relay older than this build, an antivirus
/// that ate the copy in `%ProgramData%` - and every one of those is fixed by
/// installing it again and putting its rules and variable back.

fn repair(ctx: &mut Ctx) -> Result<(), String> {
    if cfg!(target_os = "windows") && !is_admin() {
        ctx.log(
            Level::Err,
            "Нужны права администратора. Нажмите «Перезапустить от имени администратора».",
        );
        return Ok(());
    }
    // `ensure_running` reinstalls only a copy that differs from this build;
    // a relay that is merely stopped or outdated needs the full `enable`.
    if let Err(e) = background::enable() {
        ctx.log(Level::Err, format!("Служба обхода не запустилась: {}", e));
        return Ok(());
    }
    ctx.log(Level::Ok, "Служба обхода переустановлена и запущена.");
    #[cfg(windows)]
    {
        let apps = crate::paid::active_apps();
        if !apps.is_empty() {
            match crate::paid_windows::apply_apps(&apps) {
                Ok(()) => ctx.log(Level::Ok, "Защита PAID применена."),
                Err(error) => ctx.log(Level::Err, format!("Не удалось применить защиту PAID: {error}")),
            }
            if apps.iter().any(|app| app.is_antigravity()) {
                return Ok(());
            }
        }
    }
    // DNS is put back only when it was wanted, or when nothing else is: a user
    // running just their own proxy must not get DNS rules from a repair.
    let with_dns = ctx.settings.dns || !routes_want_relay(&ctx.settings);
    if with_dns {
        ctx.settings.dns = true;
    }
    if with_dns {
        enable_dns(ctx);
    } else {
        ensure_route_carrier(ctx)?;
    }
    Ok(())
}

// --- client patch ----------------------------------------------------------

/// Settles `patch_declined` for a settings file an older build wrote (D27).
///
/// Before D27 a patch switched off by hand left two traces: `client_patch`
/// false, and the standalone watchdog task removed (`disable_client_patch`).
/// `parse` could only read the first and so took every patch-off file as
/// declined. The task is the second trace, and only this side can ask for it:
/// with it still registered the user saw auto-patch *on*, and it may act -
/// which is the owner's own machine (G55). Written back at once, so the relay
/// reads the settled answer and this runs once per machine.
fn settle_decline(ctx: &mut Ctx) {
    if !ctx.settings.decline_unrecorded {
        return;
    }
    let patch_declined = !ctx.settings.client_patch && !background::is_watchdog_enabled();
    #[cfg(windows)]
    ctx.settings.settle_startup_decline(patch_declined);
    #[cfg(not(windows))]
    {
        ctx.settings.patch_declined = patch_declined;
        ctx.settings.decline_unrecorded = false;
        ctx.settings.save();
    }
}

/// Auto-patch from the window (D27): every install the last deep scan found
/// unpatched is patched now, without a click, while auto-patch is on and the
/// patch was not switched off by hand. True when something was written, so the
/// caller knows the dots need a deep re-read.
///
/// The watchdog's own primitive, not `enable_client_patch`: that one closes
/// every Antigravity process up front, which is right for a button the user
/// pressed and wrong for something nobody asked for this second. This one
/// closes a process only when a binary it holds cannot be written otherwise -
/// and Desktop restarts its language server by itself and reloads the window,
/// which is what brings a black window back to life.
fn auto_patch_found(ctx: &mut Ctx, #[cfg(windows)] wsl_state: &Arc<WslWorkerState>) -> bool {
    auto_patch_found_with(ctx,
        #[cfg(windows)] wsl_state,
        #[cfg(windows)] crate::watchdog::wsl_updater_busy,
        #[cfg(windows)] crate::wsl_runtime::automatic_vendor_update)
}

fn auto_patch_found_with(
    ctx: &mut Ctx,
    #[cfg(windows)] wsl_state: &Arc<WslWorkerState>,
    #[cfg(windows)] mut updater_busy: impl FnMut() -> std::io::Result<bool>,
    #[cfg(windows)] mut update_vendor: impl FnMut(&Path, &Settings, &AtomicBool) -> Result<bool, String>,
) -> bool {
    // Only while the switch is drawn on («при включенной опции»). Its state is
    // the standalone task, which a user without admin rights cannot have and
    // which `disable_dns` takes down with the relay («вернётся вместе с
    // обходом»); patching behind a switch that reads off is the surprise the
    // switch exists to rule out.
    let switch_on = ctx.last.as_ref().is_some_and(|s| s.watchdog.is_on());
    if !switch_on || !ctx.settings.auto_patch_wanted() {
        return false;
    }
    let found: Vec<(&'static str, PathBuf)> = ctx
        .last
        .as_ref()
        .map(|s| {
            s.installs
                .iter()
                .filter(|r| r.patched == Some(false))
                .filter_map(|r| Some((r.label, r.path.clone()?)))
                .collect()
        })
        .unwrap_or_default();
    let patched = patch_found(ctx, found);
    #[cfg(windows)]
    {
        if ctx.settings_readback.is_some() || ctx.wsl.has_owned_operation()
            || wsl_settlement(&ctx.wsl).result().is_err()
            || !crate::wsl_runtime::automatic_vendor_update_wanted(&ctx.settings) {
            return patched;
        }
        // A healthy native binary says nothing about the checked WSL archive.
        // The runtime owner determines which of these roots has prior custody.
        let roots: Vec<_> = ctx.last.as_ref().map(|status| status.installs.iter()
            .filter_map(|row| row.path.clone()).collect()).unwrap_or_default();
        if roots.is_empty() { return patched; }
        let Some((mut custody, cancellation)) = WslCustody::try_start_automatic(wsl_state) else {
            return patched;
        };
        let mut updated = false;
        for root in roots {
            if cancellation.load(Ordering::SeqCst) { break; }
            match updater_busy() {
                Ok(false) => {}
                Ok(true) => break,
                Err(error) => {
                    ctx.log(Level::Warn, format!("Автообновление WSL отложено: состояние обновлятора не подтверждено: {}",
                        crate::utils::mask_path(&error.to_string()).replace(char::is_control, " ")));
                    break;
                }
            }
            if cancellation.load(Ordering::SeqCst) { break; }
            match update_vendor(&root, &ctx.settings, &cancellation) {
                Ok(true) => {
                    updated = true;
                    ctx.log(Level::Ok, "Обновлён WSL-хук Desktop.");
                }
                Ok(false) => {}
                Err(error) => ctx.log(Level::Warn, format!("Автообновление WSL отложено: {}",
                    crate::utils::mask_path(&error).replace(char::is_control, " "))),
            }
        }
        // An actual return settles worker custody. Any durable Pending still
        // belongs to the runtime owner and requires its explicit recovery.
        custody.finish_operation(WslSettlement::Confirmed);
        patched || updated
    }
    #[cfg(not(windows))]
    patched
}

/// Patches the given installs without closing anything. The shared body of
/// auto-patch and of the row's «Пропатчить» button, which is what a user is left
/// with when the automatic pass could not write.
fn patch_found(ctx: &mut Ctx, found: Vec<(&'static str, PathBuf)>) -> bool {
    if found.is_empty() {
        return false;
    }

    ctx.busy(Some("Автопатч"));
    let mut wrote = false;
    for (label, inst) in found {
        // Never a password prompt nobody asked for: the automatic pass leaves a
        // root-owned install to the button, which asks.
        if crate::elevate::needs_root(&inst) {
            ctx.log(
                Level::Warn,
                format!(
                    "Автопатч: {} — установка принадлежит root. Нажмите «Включить всё» и введите пароль.",
                    label
                ),
            );
            continue;
        }
        let mut patched = 0usize;
        let mut unknown = 0usize;
        let mut failed: Option<String> = None;
        for (_, outcome) in crate::watchdog::patch_now(&inst) {
            match outcome {
                patch_binary::RepatchOutcome::Repatched(_) => patched += 1,
                patch_binary::RepatchOutcome::AlreadyPatched => {}
                patch_binary::RepatchOutcome::SignatureMissing => unknown += 1,
                patch_binary::RepatchOutcome::Failed(e)
                | patch_binary::RepatchOutcome::Deferred(e) => failed = Some(e),
            }
        }
        let where_ = crate::utils::mask_path(&inst.display().to_string());
        if patched > 0 {
            wrote = true;
            ctx.log(
                Level::Ok,
                format!("Автопатч: {} — патч наложен ({})", label, where_),
            );
        }
        if let Some(e) = failed {
            ctx.log(
                Level::Warn,
                format!(
                    "Автопатч: {} — не удалось записать ({}). Закройте Antigravity и нажмите «Включить всё».",
                    label, e
                ),
            );
        } else if unknown > 0 && patched == 0 {
            // The watchdog's rule (I19): a build this patcher does not know is
            // left exactly as it is, so Antigravity shows its own error.
            ctx.log(
                Level::Warn,
                format!(
                    "Автопатч: {} — эта сборка Antigravity анлокеру ещё не знакома, файлы не тронуты. Нужна новая версия анлокера. [{}]",
                    label,
                    patch_binary::describe_targets(&inst)
                ),
            );
        }
    }
    if wrote {
        // What the switch falls back to before the next deep read, and what an
        // older build reading this file takes as the user's wish.
        ctx.settings.client_patch = true;
        save_allows_followup(ctx);
    }
    // Left raised: every caller re-reads the installs next and lowers it after.
    wrote
}

fn enable_client_patch(ctx: &mut Ctx) -> bool {
    ctx.log(Level::Step, "Патч клиента Antigravity");
    patch_binary::kill_affected_processes();

    let installs = crate::find_all_installs();
    let manual: Vec<PathBuf> = ctx.settings.manual_paths.clone();
    let mut targets = installs;
    for p in manual {
        if !targets.contains(&p) {
            targets.push(p);
        }
    }

    if targets.is_empty() {
        ctx.log(
            Level::Err,
            "Установки Antigravity не найдены. Укажите путь вручную (карандаш).",
        );
        return false;
    }

    // Recomputed every run: see Ctx::proxy_var_carried.
    ctx.proxy_var_carried = Some(false);
    ctx.proxy_var_retryable = false;

    let mut ok = 0usize;
    for inst in &targets {
        // A root-owned Linux install: only this write is done as root, behind
        // the desktop's password prompt (`elevate`).
        if crate::elevate::needs_root(inst) {
            let where_ = crate::utils::mask_path(&inst.display().to_string());
            ctx.log(
                Level::Step,
                format!("{where_} принадлежит root — запрашиваю пароль для записи патча"),
            );
            match crate::elevate::patch_as_root(inst) {
                Ok(done) => {
                    ok += 1;
                    if done.proxy_var {
                        ctx.proxy_var_carried = Some(true);
                    }
                    if done.proxy_var_retryable {
                        ctx.proxy_var_retryable = true;
                    }
                    ctx.log(Level::Ok, format!("{} — {}", done.label, where_));
                    for w in done.warnings {
                        ctx.log(Level::Warn, w);
                    }
                }
                Err(e) => ctx.log(Level::Err, format!("{where_} — {e}")),
            }
            continue;
        }
        match crate::process_install(inst) {
            Ok(outcome) => {
                ok += 1;
                if outcome.summary.proxy_var > 0 {
                    ctx.proxy_var_carried = Some(true);
                }
                if outcome.summary.proxy_var_retryable {
                    ctx.proxy_var_retryable = true;
                }
                ctx.log(
                    Level::Ok,
                    format!(
                        "{} — {}",
                        outcome.label,
                        crate::utils::mask_path(&inst.display().to_string())
                    ),
                );
                for w in outcome.warnings {
                    ctx.log(Level::Warn, w);
                }
            }
            Err(e) => ctx.log(
                Level::Err,
                format!(
                    "{} — {}",
                    crate::utils::mask_path(&inst.display().to_string()),
                    e
                ),
            ),
        }
    }

    if ok == 0 {
        ctx.log(Level::Err, "Ни одна установка не пропатчена.");
        return false;
    }

    // I39: the legacy CA comes out last, and `remove_legacy_ca` itself refuses
    // while the relay is still an older build.
    crate::remove_legacy_ca_quiet();

    ctx.log(Level::Ok, format!("Пропатчено установок: {}", ok));
    true
}

#[cfg(not(windows))]
fn decline_client_patch(ctx: &mut Ctx) {
    ctx.settings.client_patch = false;
    // Save before unpatching so an observing watchdog sees the decline.
    ctx.settings.patch_declined = true;
    if !ctx.settings.save() {
        ctx.log(Level::Warn, UNSAVED_PATCH_DECLINE);
    }
    disable_client_patch(ctx);
}

fn legacy_unpatch_targets(manual: &[PathBuf]) -> Vec<PathBuf> {
    let mut targets = crate::find_all_installs();
    for path in manual {
        if !targets.contains(path) { targets.push(path.clone()); }
    }
    targets
}

fn disable_client_patch(ctx: &mut Ctx, #[cfg(windows)] targets: &[PathBuf]) {
    ctx.log(Level::Step, "Снятие патча клиента");

    // I20: a live watchdog treats an unpatch as an update and puts the patch
    // straight back. Both of them stop first — the standalone task and the one
    // that runs inside the relay — and are restored below to whatever the user
    // still has switched on.
    // The relay comes back if the user still wants the DNS bypass. The watchdog
    // does NOT: a watchdog is a process whose whole job is to put the patch back.
    // Restoring it here undid the unpatch about four seconds later and flipped
    // the switch on again. The relay's own watchdog thread comes back with the
    // relay and stays idle, because `patch_declined` is already on disk - the
    // caller saved it before calling this, and the relay reads the file fresh
    // when it starts (a save after the relay was up would lose the race to its
    // first two polls). `settings.auto_patch` keeps its value, so the watchdog
    // returns the moment the patch does.
    let want_relay = ctx.settings.dns;
    background::disable_watchdog();
    if let Err(e) = background::disable() {
        ctx.log(Level::Warn, format!("Служба DNS не остановлена: {}", e));
    }

    patch_binary::kill_affected_processes();

    #[cfg(not(windows))]
    let targets = legacy_unpatch_targets(&ctx.settings.manual_paths);

    // I45: every step runs, each judged on its own. No `?` between them.
    for inst in targets.iter() {
        let where_ = crate::utils::mask_path(&inst.display().to_string());
        // Each file is judged on its own (I45), and a failure is said out loud:
        // a count alone turned "one of two files could not be written" into a
        // clean revert, and the user kept a half-patched install. A root-owned
        // install (`/opt`) is reverted through pkexec, as it was patched: written
        // from here it only ever failed with `Permission denied`.
        // Asked only when there is something to take off: a clean root-owned
        // install does not deserve a password prompt.
        let patched_here = patch_binary::inspect_install(inst)
            .files
            .iter()
            .any(|(_, st)| *st == patch_binary::FileState::Patched);
        let done = if patched_here && crate::elevate::needs_root(inst) {
            ctx.log(
                Level::Info,
                format!("{} — установка принадлежит root, запрашиваю пароль", where_),
            );
            match crate::elevate::unpatch_as_root(inst) {
                Ok(d) => d,
                Err(e) => {
                    ctx.log(Level::Err, format!("{} — {}", where_, e));
                    continue;
                }
            }
        } else {
            crate::elevate::revert_files(inst)
        };
        for e in &done.errors {
            ctx.log(Level::Err, format!("{} — {}", where_, e));
        }
        for w in &done.warnings {
            ctx.log(Level::Warn, format!("{} — {}", where_, w));
        }
        let reverted = done.files;
        if let Err(e) = endpoint::remove_ide(inst) {
            ctx.log(Level::Warn, format!("Оверрайд эндпоинта не снят: {}", e));
        }
        ctx.log(
            Level::Ok,
            format!("{} — возвращено файлов: {}", where_, reverted),
        );
    }
    if let Err(e) = endpoint::remove_cli() {
        ctx.log(Level::Warn, format!("Переменная CLI не снята: {}", e));
    }

    // The proxy variable is only read by a patched binary, so an unpatched
    // machine must not keep it: it would sit in the user environment forever,
    // naming a port nothing listens on.
    disable_local_proxy(ctx);
    ctx.proxy_var_carried = Some(false);

    if want_relay {
        if let Err(e) = background::ensure_running() {
            ctx.log(
                Level::Warn,
                format!("Служба DNS не поднялась обратно: {}", e),
            );
        }
    }
}

fn log_single_unpatch_start(ctx: &Ctx, inst: &Path) -> String {
    let label = crate::utils::mask_path(&inst.display().to_string());
    ctx.log(Level::Step, format!("Снятие патча: {label}"));
    label
}

#[cfg(not(windows))]
fn unpatch_single_install(ctx: &mut Ctx, inst: &Path) {
    let label = log_single_unpatch_start(ctx, inst);
    // Keep the watchdog from immediately re-patching this install (I20).
    ctx.settings.patch_declined = true;
    ctx.settings.save();
    revert_single_install(ctx, inst, &label);
}

fn revert_single_install(ctx: &mut Ctx, inst: &Path, where_: &str) {
    let want_relay = ctx.settings.dns;
    background::disable_watchdog();
    if let Err(e) = background::disable() {
        ctx.log(Level::Warn, format!("Служба DNS не остановлена: {}", e));
    }

    patch_binary::kill_affected_processes();

    let patched_here = patch_binary::inspect_install(inst)
        .files
        .iter()
        .any(|(_, st)| *st == patch_binary::FileState::Patched);
    let done = if patched_here && crate::elevate::needs_root(inst) {
        ctx.log(
            Level::Info,
            format!("{} — установка принадлежит root, запрашиваю пароль", where_),
        );
        match crate::elevate::unpatch_as_root(inst) {
            Ok(d) => d,
            Err(e) => {
                ctx.log(Level::Err, format!("{} — {}", where_, e));
                if want_relay {
                    if let Err(err) = background::ensure_running() {
                        ctx.log(Level::Warn, format!("Служба DNS не перезапущена: {}", err));
                    }
                }
                return;
            }
        }
    } else {
        crate::elevate::revert_files(inst)
    };
    for e in &done.errors {
        ctx.log(Level::Err, format!("{} — {}", where_, e));
    }
    for w in &done.warnings {
        ctx.log(Level::Warn, format!("{} — {}", where_, w));
    }
    if let Err(e) = endpoint::remove_ide(inst) {
        ctx.log(Level::Warn, format!("Оверрайд эндпоинта не снят: {}", e));
    }
    ctx.log(
        Level::Ok,
        format!("{} — возвращено файлов: {}", where_, done.files),
    );

    if want_relay {
        if let Err(e) = background::ensure_running() {
            ctx.log(
                Level::Warn,
                format!("Служба DNS не перезапущена: {}", e),
            );
        }
    }
}

// --- watchdog --------------------------------------------------------------

fn set_watchdog(ctx: &mut Ctx, on: bool) {
    if !on {
        background::disable_watchdog();
        ctx.log(Level::Ok, "Автовосстановление патча отключено.");
        return;
    }
    // The task launches the copy in %ProgramData%, so it has to be there - but
    // only the file: starting the relay here switched the 400 bypass on for a
    // user who asked for auto-patch alone.
    if let Err(e) = background::ensure_installed() {
        ctx.log(
            Level::Warn,
            format!("Не удалось установить копию для автопатча: {}", e),
        );
    }
    match background::enable_watchdog() {
        Ok(()) => ctx.log(Level::Ok, "Автовосстановление патча включено."),
        Err(e) => ctx.log(Level::Err, format!("Не удалось включить: {}", e)),
    }
}

// --- DNS -------------------------------------------------------------------

fn enable_dns(ctx: &mut Ctx) {
    ctx.log(Level::Step, "Обход через DNS");

    // I5: the rules name the relay as their first nameserver, so it has to be
    // answering before they are written.
    if let Err(e) = background::ensure_running() {
        ctx.log(Level::Err, format!("Служба DNS не запустилась: {}", e));
        return;
    }
    ctx.log(Level::Ok, "Локальная служба DNS запущена.");

    match dns::setup_dns_nrpt() {
        Ok(outcome) => {
            dns::invalidate_cache();
            // The rules are in; what the client cached before them is not ours
            // to keep (G75). The relay does the same at its own start.
            dns::flush_client_cache();
            if outcome.stood_down_for_vpn {
                // Not a failure, and not "on" either: with the client measured
                // inside a tunnel the rules would override the resolver the user
                // turned on, and the substituted address is reached through the
                // tunnel anyway (D13, G26, G29).
                ctx.log(
                    Level::Warn,
                    "Обнаружен активный VPN, через который идёт Antigravity — \
                     правила DNS не создавались. Выключите VPN и включите переключатель заново.",
                );
            } else {
                ctx.log(Level::Ok, "Правила DNS установлены.");
            }
            if let Some(note) = dns::outcome_note(&outcome) {
                ctx.log(Level::Info, strip_ansi(&note));
            }
        }
        Err(e) => ctx.log(Level::Err, format!("Правила DNS не установлены: {}", e)),
    }

    // Both of these were taken down *by* `disable_dns` rather than by the user,
    // so they come back with it. Anything the user switched off themselves stays
    // off: these read the saved wish, not the previous system state.
    if ctx.settings.local_proxy && !endpoint::proxy_env_is_ours() {
        enable_local_proxy(ctx);
    }
    if ctx.settings.auto_patch_wanted() && !background::is_watchdog_enabled() {
        set_watchdog(ctx, true);
    }
}

fn disable_dns(ctx: &mut Ctx) {
    ctx.log(Level::Step, "Отключение обхода через DNS");

    // The relay is also the carrier of every route (local proxy, own proxy,
    // group, exits): it stays while any of them is wanted, and only the rules
    // come off.
    let keep_relay = routes_want_relay(&ctx.settings);

    // First, because the listener is about to stop existing: the local proxy
    // runs *inside* the relay, so stopping the relay leaves `AG_LS_PROXY`
    // naming a port nothing answers on, and Antigravity loses its sign-in with
    // `dial tcp 127.0.0.1: ... actively refused` (I53, G31). The user's wish for
    // the proxy is kept in settings, so it comes back when the relay does.
    if !keep_relay && endpoint::proxy_env_is_ours() {
        disable_local_proxy(ctx);
    }

    // I45: both steps run regardless of what the first one did.
    dns::remove_dns_nrpt();
    dns::invalidate_cache();
    ctx.log(Level::Ok, "Правила DNS сняты.");
    if keep_relay {
        ctx.log(
            Level::Info,
            "Служба осталась запущенной: она нужна включённым прокси и выходам.",
        );
    } else {
        stop_relay(ctx);
        // Again, after: the relay's own maintainer re-reads the settings on a
        // timer and may have put the variable back between the removal above and
        // the stop, leaving it on a port nothing answers (the window's switch
        // read off while Antigravity still died on `actively refused`).
        if endpoint::proxy_env_is_ours() {
            disable_local_proxy(ctx);
        }
        // The listener is gone now, and the registry no longer names it - but a
        // running Antigravity got its copy of the variable at launch and keeps
        // handing it to its language server, so the next request dies on
        // `proxyconnect … actively refused` until it is restarted.
        restart_stale_holders(ctx);
    }
}

/// Image names of the Antigravity shells: restarting one is what gives its
/// language server an environment without `AG_LS_PROXY`.
const AG_SHELLS: [&str; 2] = ["Antigravity.exe", "Antigravity IDE.exe"];

/// Editors the Antigravity extension runs in (S95): its `agy` backend inherits
/// the editor's environment, so the editor is what has to be restarted. Not
/// closed for the user - unsaved work there is not ours to risk. Everything else
/// started at logon holds the variable too (measured: dozens of processes) and
/// never reads it, so it is not worth a line.
const EXTENSION_HOSTS: [&str; 5] = [
    "Code.exe",
    "Code - Insiders.exe",
    "Cursor.exe",
    "Windsurf.exe",
    "VSCodium.exe",
];

/// Restarts the Antigravity windows whose environment still names the proxy
/// that was just switched off, and names every other program that holds it.
fn restart_stale_holders(ctx: &mut Ctx) {
    let holders = crate::stale_env::holders(endpoint::PROXY_ENV_VAR);
    if holders.is_empty() {
        return;
    }
    let mut shells: Vec<std::path::PathBuf> = Vec::new();
    let mut others: Vec<String> = Vec::new();
    for h in &holders {
        if AG_SHELLS.iter().any(|s| s.eq_ignore_ascii_case(&h.name)) {
            if let Some(p) = &h.path {
                if !shells.contains(p) {
                    shells.push(p.clone());
                }
            }
        } else if EXTENSION_HOSTS
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&h.name))
            && !others.contains(&h.name)
        {
            others.push(h.name.clone());
        }
    }
    if !shells.is_empty() {
        ctx.log(
            Level::Step,
            "Перезапуск Antigravity: он запомнил адрес выключенного прокси",
        );
        patch_binary::kill_affected_processes();
        for path in &shells {
            launch_clean(path, endpoint::PROXY_ENV_VAR);
        }
        ctx.log(
            Level::Ok,
            "Antigravity перезапущен и обращается к Google напрямую.",
        );
    }
    // Only when the extension's backend is actually running: every editor
    // started while the bypass was on holds the variable, used or not.
    let agy_runs = holders
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("agy.exe"));
    if agy_runs && !others.is_empty() {
        ctx.log(
            Level::Info,
            format!(
                "Расширение Antigravity помнит адрес выключенного прокси — перезапустите {}.",
                others.join(", ")
            ),
        );
    }
}

/// Starts `path` without `var` in its environment. From an elevated window it
/// goes through `explorer.exe`, so it runs unelevated with the user's current
/// environment, which no longer has the variable.
fn launch_clean(path: &std::path::Path, var: &str) {
    #[cfg(target_os = "windows")]
    if is_admin() {
        let mut cmd = std::process::Command::new("explorer.exe");
        cmd.arg(path);
        if crate::utils::no_window(&mut cmd).spawn().is_ok() {
            return;
        }
    }
    let mut cmd = std::process::Command::new(path);
    cmd.env_remove(var);
    let _ = cmd.spawn();
}

/// Takes the relay service down for good, with auto-patch kept.
///
/// The standalone watchdog task launches the copy of this exe that
/// `background::disable` is about to delete. It is taken down first and put
/// back after, on a copy of its own: auto-patch is not part of the bypass,
/// and switching the bypass off must not switch it off too.
fn stop_relay(ctx: &mut Ctx) {
    let restore_watchdog = ctx.settings.auto_patch_wanted();
    if restore_watchdog {
        background::disable_watchdog();
    }
    match background::disable() {
        Ok(()) => ctx.log(Level::Ok, "Локальная служба DNS остановлена."),
        Err(e) => ctx.log(
            Level::Warn,
            format!("Служба остановлена не полностью: {}", e),
        ),
    }
    if restore_watchdog {
        set_watchdog(ctx, true);
    }
}

/// Whether something other than the DNS rules needs the relay running: the
/// proxy listener and every route it serves live inside it.
pub(crate) fn routes_want_relay(s: &Settings) -> bool {
    s.local_proxy || routes_want_relay_without_proxy_var(s) || crate::paid::enabled()
}

/// A route that was switched on by itself has to have something to ride on.
///
/// The routes (own proxy, group, exits) are chosen by the local proxy, which
/// lives in the relay, and the client reaches that proxy by its variable or by
/// the loopback door. With DNS off neither exists, so a route switched on alone
/// carried nothing - which is exactly how «свой прокси» "did not work" with the
/// other ways off. Starts the service and points the client at it; the DNS
/// rules are not touched.
fn ensure_route_carrier(ctx: &mut Ctx) -> Result<(), String> {
    if cfg!(target_os = "windows") && !is_admin() {
        ctx.log(
            Level::Warn,
            "Служба обхода не запущена: нужны права администратора. Нажмите «Перезапустить от имени администратора».",
        );
        return Ok(());
    }
    if let Err(e) = background::ensure_running() {
        ctx.log(Level::Err, format!("Служба обхода не запустилась: {}", e));
        return Ok(());
    }
    // Wanted, whatever `enable_local_proxy` manages below: the relay writes the
    // variable itself once its listener answers, and the door opens only while
    // this is set (`loopback::is_up`).
    let already_wanted = ctx.settings.local_proxy;
    ctx.settings.local_proxy = true;
    if let Err(reason) = save_settings_disposition(&ctx.settings) {
        ctx.settings.local_proxy = already_wanted;
        let error = refresh_after_protected_save(ctx, reason);
        return Err(format!("Служба обхода подготовлена. {error} Команда настройки локального прокси не запущена."));
    }
    if !already_wanted {
        ctx.carrier_set_proxy = true;
    }
    if !endpoint::proxy_env_is_ours() {
        enable_local_proxy(ctx);
    }
    Ok(())
}

/// The counterpart: a route went off, and if nothing else wants the service it
/// goes too. Not while DNS is on - then it is the DNS layer's.
fn release_route_carrier(ctx: &mut Ctx) {
    if ctx.settings.dns
        || routes_want_relay_without_proxy_var(&ctx.settings)
        || crate::paid::enabled()
    {
        return;
    }
    if cfg!(target_os = "windows") && !is_admin() {
        return;
    }
    if ctx.carrier_set_proxy {
        ctx.carrier_set_proxy = false;
        ctx.settings.local_proxy = false;
        if endpoint::proxy_env_is_ours() {
            disable_local_proxy(ctx);
        }
    }
    // The local proxy switched on by the user keeps the service.
    if ctx.settings.local_proxy {
        return;
    }
    stop_relay(ctx);
    // Same as `disable_dns`: the relay may have put the variable back before it
    // stopped, and a running Antigravity still holds the old copy.
    if endpoint::proxy_env_is_ours() {
        disable_local_proxy(ctx);
    }
    restart_stale_holders(ctx);
}

/// `routes_want_relay` minus the proxy variable's own wish: a route's carrier
/// sets that wish itself, so it must not count against letting go of it.
fn routes_want_relay_without_proxy_var(s: &Settings) -> bool {
    s.own_proxy_enabled || s.group_proxy_wanted()
}

/// Re-writes the NRPT rules when the pool they name has changed.
///
/// A rule lists one address per enabled provider, so switching a provider off —
/// or turning rotation off, which narrows the list to one — changes what Windows
/// is pointed at. Without this the switch looks like it did nothing: the pool
/// stops asking that provider, but the machine keeps it as a nameserver until
/// the DNS switch is toggled off and on again.
/// Returns whether it actually went near the system — the caller uses that to
/// decide whether the following refresh has anything new to read.
fn reapply_dns_rules(ctx: &mut Ctx) -> bool {
    if !dns::is_nrpt_applied() {
        return false;
    }
    if !is_admin() && cfg!(target_os = "windows") {
        ctx.log(
            Level::Warn,
            "Список DNS сохранён, но правила не переписаны — нужны права администратора.",
        );
        return false;
    }
    match dns::setup_dns_nrpt() {
        Ok(_) => {
            dns::invalidate_cache();
            dns::flush_client_cache();
            ctx.log(Level::Ok, "Правила DNS переписаны под новый список.");
        }
        Err(e) => ctx.log(Level::Warn, format!("Правила DNS не переписаны: {}", e)),
    }
    true
}

// --- local proxy -----------------------------------------------------------

fn enable_local_proxy(ctx: &mut Ctx) {
    ctx.log(Level::Step, "Локальный прокси");
    let url = proxy::proxy_url();

    // 1. The user-wide pair that builds up to 2.11.0_4 wrote. It goes first:
    //    leaving it puts the whole machine through loopback (D19).
    match endpoint::remove_legacy_proxy_env(&url) {
        Ok(true) => ctx.log(Level::Ok, "Прежняя общесистемная HTTPS_PROXY снята."),
        Ok(false) => {}
        Err(e) => {
            ctx.log(Level::Err, format!("Прежняя HTTPS_PROXY не снята: {}", e));
            return;
        }
    }

    // 2. Measured (G33): ours outranks theirs inside the patched server. A user
    //    who configured their own proxy must keep it, so ours comes off — this
    //    is not a "skip".
    if endpoint::foreign_proxy(&url).is_some() {
        match endpoint::remove_proxy(&url, "") {
            Ok(()) => {
                ctx.log(
                    Level::Warn,
                    "В системе задан свой прокси — наш не включаем, чтобы не перехватывать чужой.",
                );
                ctx.settings.local_proxy = false;
            }
            // Swallowed by a `let _ =` until `2.15.1_2`, and that is one way the
            // two readers came apart: the setting went off while the variable
            // stayed set, so the relay stopped writing it and the window went on
            // drawing it as on (G74). A removal that did not happen must not be
            // recorded as a switch that did.
            Err(e) => ctx.log(
                Level::Err,
                format!(
                    "В системе задан свой прокси, но нашу переменную снять не удалось: {}",
                    e
                ),
            ),
        }
        return;
    }

    // 3. The variable has a private name that only a patched binary reads. If
    //    the rename did not land, writing it is writing into nothing.
    if ctx.proxy_var_carried == Some(false) {
        ctx.log(
            Level::Err,
            if ctx.proxy_var_retryable {
                "Файл был занят — закройте Antigravity полностью и включите переключатель заново."
            } else {
                "В этой сборке Antigravity нет места для переменной прокси — \
                 вероятно, вышла новая версия и нужен более новый анлокер."
            },
        );
        return;
    }

    // 4. I53/G31: never name a listener that is not there. A variable pointing
    //    at a dead port takes the sign-in down with it.
    //    Named by the port that answered, not the one read above: the relay can
    //    move the proxy while this waits (P26), and a URL for the port it left
    //    would be a dead one no watchdog takes back off.
    let Some(port) = proxy::wait_for_our_listener(Duration::from_secs(3)) else {
        ctx.log(
            Level::Err,
            "Локальный прокси не отвечает — сначала включите «Обход через DNS».",
        );
        return;
    };
    let url = proxy::url_at(port);

    match endpoint::apply_proxy(&url, "") {
        Ok(_) => ctx.log(Level::Ok, "Локальный прокси включён."),
        Err(e) => ctx.log(Level::Err, format!("Не удалось включить: {}", e)),
    }
}

fn disable_local_proxy(ctx: &mut Ctx) {
    let url = proxy::proxy_url();
    // I45 again: `remove_proxy` collects its own failures and joins them, so a
    // half-failed removal still takes off everything it can.
    match endpoint::remove_proxy(&url, "") {
        Ok(()) => ctx.log(Level::Ok, "Локальный прокси отключён."),
        Err(e) => ctx.log(Level::Warn, format!("Снято не полностью: {}", e)),
    }
}

// --- own proxy -------------------------------------------------------------

/// Saves the user's own DNS server(s): IPv4 addresses, `https://` (DoH) and
/// `tls://` (DoT) servers. Anything else is refused with the reason, and the
/// slot stays as it was.
fn set_custom_dns(ctx: &mut Ctx, text: &str) {
    let text = text.trim();
    if text.is_empty() {
        ctx.settings.custom_dns.clear();
        ctx.log(Level::Ok, "Свой DNS убран.");
        return;
    }
    let found = match crate::resolvers::parse_custom_dns(text) {
        Ok(found) if !found.is_empty() => found,
        Ok(_) => return,
        Err(e) => {
            ctx.log(
                Level::Err,
                format!(
                    "{} Принимаются IPv4-адрес (77.88.8.8), DoH (https://dns.example.com/dns-query)                      и DoT (tls://dns.example.com), через пробел.",
                    e
                ),
            );
            return;
        }
    };
    ctx.settings.custom_dns = found.iter().map(|s| s.text()).collect::<Vec<_>>().join(" ");
    ctx.settings
        .set_provider_enabled(crate::resolvers::CUSTOM_NAME, true);
    ctx.log(
        Level::Ok,
        format!(
            "Свой DNS сохранён ({}). Он участвует в пуле наравне с остальными: ответ сверяется с эталонным.",
            ctx.settings.custom_dns
        ),
    );
}

fn proxy_saved(ctx: &Ctx, cap: Cap, result: Result<(), String>) {
    if let Err(error) = &result {
        ctx.log(Level::Err, error);
    }
    let _ = ctx.events.send(Event::ProxySaved(cap, result));
    (ctx.wake)();
}

fn set_group_key(ctx: &mut Ctx, text: &str, enable: bool) -> Result<(), String> {
    crate::group_key::parse_key(text).map_err(|error| error.to_string())?;
    let mut settings = ctx.settings.clone();
    settings.group_proxy = enable || settings.group_proxy_wanted();
    settings.group_key = text.trim().to_string();
    settings.group_key_at = crate::gate::now_unix();
    match save_settings_disposition(&settings) {
        Ok(true) => {}
        Ok(false) => return Err("Не удалось сохранить код из группы.".into()),
        Err(reason) => return Err(refresh_after_protected_save(ctx, reason)),
    }
    ctx.settings = settings;
    if ctx.settings.group_proxy_wanted() {
        apply(ctx, Cap::GroupProxy, true)
            .map_err(|error| format!("Ключ принят. {error}"))?;
    }
    ctx.log(Level::Ok, "Ключ принят.");
    Ok(())
}

enum OwnProxyError {
    Effect(String),
    Protected(String),
}

impl OwnProxyError {
    fn message(self) -> String {
        match self {
            Self::Effect(message) | Self::Protected(message) => message,
        }
    }
}

fn set_own_proxy(ctx: &mut Ctx, text: &str, enable: bool) -> Result<(), OwnProxyError> {
    let text = text.trim();
    let mut settings = ctx.settings.clone();
    settings.own_proxy = text.to_string();
    settings.own_proxy_enabled = enable && !text.is_empty();
    if text.is_empty() {
        upstream::try_clear().map_err(|error| OwnProxyError::Effect(format!("Не удалось убрать свой прокси: {error}")))?;
        ctx.settings = settings;
        if !save_command_settings(ctx).map_err(|error| OwnProxyError::Protected(format!("Свой прокси убран из таблицы маршрутов. {error}")))? {
            return Err(OwnProxyError::Effect("Свой прокси отключён, но не удалось удалить его адрес из настроек.".into()));
        }
        ctx.log(Level::Ok, "Свой прокси убран.");
        release_route_carrier(ctx);
        return Ok(());
    }

    let up = upstream::parse(text).map_err(|error| OwnProxyError::Effect(format!("Адрес не разобран: {error}")))?;
    if !enable {
        match save_settings_disposition(&settings) {
            Ok(true) => {}
            Ok(false) => return Err(OwnProxyError::Effect("Не удалось сохранить адрес своего прокси.".into())),
            Err(reason) => return Err(OwnProxyError::Protected(refresh_after_protected_save(ctx, reason))),
        }
        ctx.settings = settings;
        ctx.log(Level::Ok, "Адрес своего прокси сохранён.");
        return Ok(());
    }

    // Saved and switched on whatever the network probe says: the user typed it in,
    // and the route table is what decides whether it carries anything - a proxy
    // that does not open is stepped around on the connection that finds out, and
    // one that draws a region 400 is benched by the watch (G81). Refusing to save
    // it made the user keep a proxy they wanted out of the table altogether.
    upstream::save(&up).map_err(|error| OwnProxyError::Effect(format!("Прокси не сохранён: {error}")))?;
    settings.own_proxy_at = crate::gate::now_unix();
    ctx.settings = settings;
    let saved = save_command_settings(ctx).map_err(|error| OwnProxyError::Protected(
        format!("Адрес своего прокси записан в таблицу маршрутов. {error}"),
    ))?;
    ctx.log(Level::Ok, format!("Свой прокси включён: {}", up.display()));
    // Alone it needs the service and the variable; DNS is not part of it.
    ensure_route_carrier(ctx).map_err(OwnProxyError::Protected)?;

    // Whether it carries a request to Google, and nothing else. Its exit country
    // is never traced (D34): through the user's proxy the only traffic is to
    // Google, and the region is judged by the refusal Google actually gives -
    // Cloudflare's geolocation only guessed at it, and no unsigned Google call
    // can tell (401/403 from any exit, measured).
    ctx.log(Level::Info, "Проверяю прокси…");
    match upstream::probe(&up) {
        Ok(()) => ctx.log(Level::Ok, "Прокси отвечает."),
        Err(e) => {
            ctx.log(
                Level::Warn,
                format!(
                    "Прокси не отвечает: {} — сохранён всё равно; пока он не отвечает, запросы пойдут другими маршрутами.",
                    e
                ),
            );
        }
    }
    if saved {
        Ok(())
    } else {
        Err(OwnProxyError::Effect("Свой прокси включён, но не удалось сохранить адрес в настройках.".into()))
    }
}

/// Strips SGR escapes from a string built for a terminal.
///
/// `dns::outcome_note` returns text with colour codes baked in — it was written
/// to be printed. Rendering it in a window would show the raw `ESC[33m`.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // Drop until the final byte of the sequence (a letter).
            for c2 in chars.by_ref() {
                if c2.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether a path looks like an install root, for the manual "pencil" dialog.
pub fn resolve_manual_path(raw: &Path) -> Option<PathBuf> {
    crate::resolve_install_root(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_colours_do_not_reach_the_window() {
        let coloured = "\x1b[33mвнимание\x1b[0m\x1b[92m: правило";
        assert_eq!(strip_ansi(coloured), "внимание: правило");
    }

    #[test]
    fn a_capability_that_edits_system_policy_asks_for_admin_on_windows() {
        // The trap this guards: without elevation `remove_dns_nrpt` and
        // `background::disable` do not fail, they silently do nothing — so an
        // unelevated OFF switch would render as off while the rules stayed.
        assert_eq!(Cap::Dns.needs_admin(), cfg!(target_os = "windows"));
        assert!(!Cap::ClientPatch.needs_admin(), "the patch needs no UAC");
        assert!(!Cap::OwnProxy.needs_admin());
    }

    /// G74: the window drew the local-proxy switch from the environment alone,
    /// so a variable that outlived a failed removal showed «вкл» while the relay
    /// logged «выключена в настройках» in the same minute. The setting is what
    /// the relay obeys, so the setting is what the switch may never contradict.
    #[test]
    fn the_local_proxy_switch_never_reads_on_while_the_setting_is_off() {
        for ours in [true, false] {
            assert!(
                !local_proxy_state(false, ours).is_on(),
                "switch on with the setting off (variable present: {ours})"
            );
        }
        assert_eq!(local_proxy_state(true, true), State::On);
        assert_eq!(local_proxy_state(false, false), State::Off);
        // Both mismatches say which way round they are, rather than going quiet.
        assert!(local_proxy_state(true, false).note().is_some());
        assert!(local_proxy_state(false, true).note().is_some());
        // And each stays switchable the other way (G41): asked-for reads as on
        // so it can be turned off, left-over reads as off so it can be turned on.
        assert!(local_proxy_state(true, false).is_on());
        assert!(!local_proxy_state(false, true).is_on());
    }

    #[test]
    fn with_rotation_off_the_one_that_answers_is_the_first_one_left_on() {
        let names = crate::resolvers::provider_names();
        assert!(names.len() >= 2, "the test needs a pool to narrow");

        let mut s = Settings::default();
        assert_eq!(first_enabled_provider(&s), Some(names[0]));

        // Turning the head off must move the choice down the list, not leave it
        // pointing at a provider that is switched off.
        s.set_provider_enabled(names[0], false);
        assert_eq!(first_enabled_provider(&s), None, "an empty custom slot cannot answer");
        s.custom_dns = "192.0.2.53".into();
        assert_eq!(first_enabled_provider(&s), Some(crate::resolvers::CUSTOM_NAME));

        for n in &names {
            s.set_provider_enabled(n, false);
        }
        assert_eq!(first_enabled_provider(&s), None);
        assert!(all_providers_disabled(&s));
    }

    #[test]
    fn a_partial_state_still_reads_as_on() {
        // Half-patched must not draw as off: the user would flip it on and get
        // a no-op on the installs that are already done.
        assert!(State::Partial("x".into()).is_on());
        assert!(!State::Blocked("нет прав".into()).is_on());
        assert!(!State::Off.is_on());
    }

    /// The bug this pins: «Сверять TLS» and «Ротация» described their *off*
    /// state with a note, the note was a `Partial`, and `Partial` reads as on —
    /// so the switch sprang back the moment the worker's snapshot arrived and
    /// neither could be turned off, while the log said they had been.
    #[test]
    fn a_switch_that_is_off_with_a_note_is_off() {
        let mut s = Settings::default();
        s.rotate_providers = false;
        let st = blank_status().with_settings_switches(&s);

        assert!(!st.dns_rotation.is_on());
        // The note itself must survive — it is what the row says underneath.
        assert!(st.dns_rotation.note().is_some());

        let on = blank_status().with_settings_switches(&Settings::default());
        assert!(on.dns_rotation.is_on());
    }

    /// A settings-only refresh must produce the same switches a full one does,
    /// or a flip would answer differently depending on which path drew it.
    #[test]
    fn the_cheap_refresh_and_the_full_one_agree_about_the_settings_switches() {
        let mut s = Settings::default();
        s.rotate_providers = false;
        let a = blank_status().with_settings_switches(&s);
        let b = blank_status().with_settings_switches(&s);
        assert_eq!(a.dns_rotation, b.dns_rotation);
        assert_eq!(a.providers.len(), crate::resolvers::provider_names().len());
    }

    /// A switch that only writes `settings.json` must not send the worker back
    /// to Windows for scheduled tasks and environment variables.
    #[test]
    fn only_the_switches_that_touch_the_system_pay_for_a_system_scan() {
        assert_eq!(scan_after(Cap::GroupProxy), Scan::Settings);
        assert_eq!(scan_after(Cap::Dns), Scan::System);
        assert_eq!(scan_after(Cap::LocalProxy), Scan::System);
        assert_eq!(scan_after(Cap::ClientPatch), Scan::Deep);
    }

    /// Any single way can be the only one on: the master switch follows it
    /// instead of reading off (which is what unset it under the user's own proxy).
    #[test]
    fn any_single_way_keeps_the_master_switch_on() {
        let blank = blank_status();
        assert!(!blank.bypass_on());
        for set in [
            |s: &mut Status| s.own_proxy = State::On,
            |s: &mut Status| s.group_proxy = State::On,
            |s: &mut Status| s.local_proxy = State::On,
            |s: &mut Status| s.dns = State::On,
        ] {
            let mut s = blank_status();
            set(&mut s);
            assert!(s.bypass_on());
        }
    }

    /// The master switch off lets go of every way, DNS last (the service dies
    /// with it) and the user's own proxy included, or it would draw itself on again.
    #[test]
    fn master_off_takes_every_way_down_and_on_never_picks_the_users_proxy() {
        let off = bypass_order(false, false);
        assert_eq!(off.last(), Some(&Cap::Dns));
        assert!(off.contains(&Cap::OwnProxy) && off.contains(&Cap::GroupProxy));
        assert!(!bypass_order(true, false).contains(&Cap::OwnProxy));
        assert!(!bypass_order(true, false).contains(&Cap::GroupProxy));
        assert!(bypass_order(true, true).contains(&Cap::GroupProxy));
    }

    /// A service kept up for a route is not a half-installed DNS layer: with the
    /// DNS switch off it reads off, with it on it is still a fault.
    #[test]
    fn a_service_running_for_a_route_does_not_pin_the_dns_switch_on() {
        let off = dns_state(true, false, true, None, true, false);
        assert!(!off.is_on());
        let broken = dns_state(true, false, true, None, true, true);
        assert!(broken.is_on());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn dns_without_admin_is_blocked_even_when_relay_runs_for_routes() {
        assert_eq!(
            dns_state(false, false, true, None, true, false),
            State::Blocked("нужны права администратора".into())
        );
        assert_eq!(dns_state(true, false, true, None, true, false), State::Off);
    }

    #[test]
    fn the_service_is_wanted_while_any_route_is() {
        let mut s = Settings::default();
        s.local_proxy = false;
        s.group_proxy = false;
        s.own_proxy_enabled = false;
        assert!(!routes_want_relay(&s));
        s.own_proxy_enabled = true;
        assert!(routes_want_relay(&s));
    }

    /// Live: what a switch actually costs, which is the complaint this was built
    /// to answer («слишком много времени»). Prints, asserts only the shape.
    ///
    ///     cargo test what_a_refresh_costs -- --ignored --nocapture
    #[test]
    #[ignore = "times real helper processes; run on Windows with --ignored"]
    fn what_a_refresh_costs() {
        let (tx, _rx) = mpsc::channel();
        let mut ctx = Ctx {
            events: tx,
            wake: Box::new(|| {}),
            settings: Settings::load(),
            #[cfg(windows)]
            settings_readback: None,
            proxy_var_carried: None,
            proxy_var_retryable: false,
            patched_seen: HashMap::new(),
            vpn: Some(VpnSeen::None),
            relay_egress: None,
            last: None,
            dns_probe: (false, false),
            carrier_set_proxy: false,
            #[cfg(windows)]
            wsl: WslController::default(),
            #[cfg(windows)]
            wsl_custody: None,
            #[cfg(windows)]
            wsl_refresh_result: None,
            #[cfg(windows)]
            wsl_dispatch_error: None,
            #[cfg(windows)]
            wsl_desktop_observation: None,
        };

        let t = std::time::Instant::now();
        let full = read_status(&mut ctx, false);
        let system = t.elapsed();
        ctx.last = Some(full);

        let t = std::time::Instant::now();
        let _ = settings_only_status(&ctx, ctx.last.clone().unwrap());
        let settings = t.elapsed();

        println!("Scan::System   {:?}", system);
        println!("Scan::Settings {:?}", settings);
        assert!(
            settings < system,
            "the cheap path is not cheaper: {:?} vs {:?}",
            settings,
            system
        );
    }

    pub(super) fn blank_status() -> Status {
        Status {
            admin: true,
            installs: Vec::new(),
            client_patch: State::Off,
            watchdog: State::Off,
            dns: State::Off,
            local_proxy: State::Off,
            own_proxy: State::Off,
            group_proxy: State::Off,
            own_proxy_configured: false,
            group_proxy_configured: false,
            dns_rotation: State::Off,
            vpn: None,
            own_proxy_text: String::new(),
            custom_dns_text: String::new(),
            relay_outdated: false,
            relay_running: false,
            rules: false,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_restart_needed: Vec::new(),
            relay_egress: None,
            #[cfg(windows)]
            wsl: WslStatus::default(),
        }
    }

    #[cfg(windows)]
    fn test_worker(run: impl FnOnce(Receiver<WorkerRequest>) + Send + 'static) -> Worker {
        let (tx, rx) = mpsc::channel();
        Worker {
            tx,
            thread: Some(std::thread::spawn(move || run(rx))),
            wsl_state: Arc::new(WslWorkerState::default()),
        }
    }

    #[cfg(windows)]
    #[test]
    fn wsl_custody_covers_click_and_close_before_worker_dispatch() {
        let (settled, receipt) = mpsc::channel();
        let worker = test_worker(move |rx| {
            let mut apply = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(matches!(apply.command, Cmd::ApplyWsl));
            assert!(apply.custody.is_some());
            let stop = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(matches!(stop.command, Cmd::Stop));
            assert!(apply.custody.as_mut().unwrap().begin_operation().is_err(),
                "the queued Apply must be rejected at the dispatch gate before spawning");
            settled.send(()).unwrap();
        });
        worker.send(Cmd::ApplyWsl);
        drop(worker);
        assert!(receipt.try_recv().is_ok(), "Drop must join the outstanding work");
    }

    #[cfg(windows)]
    #[test]
    fn wsl_custody_keeps_one_cancellation_token_and_excludes_a_competing_apply() {
        let worker = Arc::new(WslWorkerState::default());
        let (events, _observed) = mpsc::channel();
        let mut ctx = test_worker_context(events, WslController::default(), None);
        let initial = WslCustody::receive(&worker, &Cmd::ApplyWsl).unwrap();
        let mut started = None;
        start_wsl_operation(&mut ctx, Some(initial), |ctx, cancellation| {
            let lifecycle = worker.lifecycle.lock().unwrap();
            assert!(Arc::ptr_eq(lifecycle.cancellation.as_ref().unwrap(), &cancellation));
            started = Some(Arc::clone(&cancellation));
            ctx.wsl = crate::wsl_controller::test_wsl_operation_until_cancelled(cancellation, false);
            Ok(())
        }).unwrap();

        let competing = WslCustody::receive(&worker, &Cmd::ApplyWsl).unwrap();
        assert_eq!(worker.outstanding.load(Ordering::SeqCst), 2);
        assert!(start_wsl_operation(&mut ctx, Some(competing),
            |_, _| panic!("competing Apply entered the effect")).is_err());
        assert_eq!(worker.outstanding.load(Ordering::SeqCst), 1);
        let started = started.unwrap();
        assert!(Arc::ptr_eq(worker.lifecycle.lock().unwrap().cancellation.as_ref().unwrap(), &started));

        settle_wsl_before_deactivation(&mut ctx).unwrap();
        assert!(started.load(Ordering::SeqCst));
        assert_eq!(worker.outstanding.load(Ordering::SeqCst), 0);
        assert!(ctx.wsl_custody.is_none());
        let lifecycle = worker.lifecycle.lock().unwrap();
        assert!(lifecycle.cancellation.is_none());
        assert_eq!(lifecycle.operation_requests, 0);
    }

    #[cfg(windows)]
    fn healthy_native_wsl_update_context(
        roots: &[PathBuf], events: Sender<Event>,
    ) -> Ctx {
        let mut ctx = test_worker_context(events, WslController::default(), None);
        ctx.settings.auto_patch = true;
        ctx.settings.patch_declined = false;
        ctx.settings.client_patch = true;
        ctx.settings.wsl = Some(WslPreferences { enabled: true, distros: vec!["fixture".into()] });
        let status = ctx.last.as_mut().unwrap();
        status.watchdog = State::On;
        status.installs = roots.iter().map(|root| InstallRow {
            path: Some(root.clone()), label: "fixture Desktop", patched: Some(true), manual: false,
        }).collect();
        ctx
    }

    #[cfg(windows)]
    #[test]
    fn window_wsl_autopatch_reaches_native_healthy_roots_with_one_cancelled_custody() {
        let roots = [PathBuf::from("first-fixture"), PathBuf::from("second-fixture")];
        let (events, _observed) = mpsc::channel();
        let mut ctx = healthy_native_wsl_update_context(&roots, events);
        let worker = Arc::new(WslWorkerState::default());
        let mut calls = Vec::new();
        assert!(auto_patch_found_with(&mut ctx, &worker, || Ok(false), |root, _, cancellation| {
            calls.push(root.to_owned());
            assert_eq!(worker.outstanding.load(Ordering::SeqCst), 1);
            assert!(std::ptr::eq(worker.lifecycle.lock().unwrap().cancellation.as_deref().unwrap(), cancellation));
            let mut competing = WslCustody::receive(&worker, &Cmd::ApplyWsl).unwrap();
            assert!(competing.begin_operation().is_err(), "competing Apply must hold");
            drop(competing);
            assert!(worker.begin_close(), "close must observe the active automatic operation");
            assert!(cancellation.load(Ordering::SeqCst));
            Ok(true)
        }));
        assert_eq!(calls.as_slice(), &roots[..1]);
        assert_eq!(worker.outstanding.load(Ordering::SeqCst), 0);
        let lifecycle = worker.lifecycle.lock().unwrap();
        assert!(lifecycle.cancellation.is_none());
        assert_eq!(lifecycle.operation_requests, 0);
        assert!(lifecycle.settlement.result().is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn window_wsl_autopatch_respects_switches_updater_and_existing_custody() {
        let roots = [PathBuf::from("fixture-desktop")];
        let (events, _observed) = mpsc::channel();
        let mut ctx = healthy_native_wsl_update_context(&roots, events);
        let worker = Arc::new(WslWorkerState::default());
        let unexpected = |_: &Path, _: &Settings, _: &AtomicBool| -> Result<bool, String> {
            panic!("unconfirmed WSL update was dispatched");
        };

        for (switch_on, auto_patch, declined, wsl_enabled) in [
            (false, true, false, true), (true, false, false, true),
            (true, true, true, true), (true, true, false, false),
        ] {
            ctx.last.as_mut().unwrap().watchdog = if switch_on { State::On } else { State::Off };
            ctx.settings.auto_patch = auto_patch;
            ctx.settings.patch_declined = declined;
            ctx.settings.wsl.as_mut().unwrap().enabled = wsl_enabled;
            assert!(!auto_patch_found_with(&mut ctx, &worker, || panic!("disabled intent checked updater"), unexpected));
        }
        ctx.settings.wsl.as_mut().unwrap().enabled = true;
        assert!(!auto_patch_found_with(&mut ctx, &worker, || Ok(true), unexpected));

        let queued_apply = WslCustody::receive(&worker, &Cmd::ApplyWsl).unwrap();
        assert!(!auto_patch_found_with(&mut ctx, &worker, || panic!("busy worker checked updater"), unexpected));
        assert_eq!(worker.outstanding.load(Ordering::SeqCst), 1);
        drop(queued_apply);
        worker.lifecycle.lock().unwrap().settlement = WslSettlement::Unconfirmed("fixture result".into());
        assert!(!auto_patch_found_with(&mut ctx, &worker, || panic!("unsettled worker checked updater"), unexpected));
        assert_eq!(worker.outstanding.load(Ordering::SeqCst), 0);
    }

    #[cfg(windows)]
    #[test]
    fn window_wsl_autopatch_rechecks_updater_before_each_root_and_fails_closed() {
        let roots = [PathBuf::from("first-fixture"), PathBuf::from("second-fixture")];
        let (events, _observed) = mpsc::channel();
        let mut ctx = healthy_native_wsl_update_context(&roots, events);
        let worker = Arc::new(WslWorkerState::default());
        for interruption in [
            Ok(true),
            Err(std::io::Error::other("fixture updater directory enumeration failed")),
        ] {
            let mut observations = [Ok(false), interruption].into_iter();
            let mut updated = Vec::new();
            assert!(auto_patch_found_with(&mut ctx, &worker,
                || observations.next().expect("one updater check per candidate root"),
                |root, _, _| { updated.push(root.to_owned()); Ok(true) }));
            assert_eq!(updated.as_slice(), &roots[..1]);
            assert!(observations.next().is_none());
            assert_eq!(worker.outstanding.load(Ordering::SeqCst), 0);
        }

        assert!(!auto_patch_found_with(&mut ctx, &worker,
            || { assert!(worker.begin_close()); Ok(false) },
            |_, _, _| panic!("cancellation during updater check admitted a write")));
        assert_eq!(worker.outstanding.load(Ordering::SeqCst), 0);
    }

    #[cfg(windows)]
    #[test]
    fn idle_desktop_close_does_not_stop_the_worker() {
        let (observed, receipt) = mpsc::channel();
        let worker = test_worker(move |rx| {
            assert!(matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap().command, Cmd::EnableAll));
            observed.send(matches!(rx.recv_timeout(Duration::from_secs(5)), Err(mpsc::RecvTimeoutError::Disconnected))).unwrap();
        });
        worker.send(Cmd::EnableAll);
        drop(worker);
        assert!(receipt.recv_timeout(Duration::from_secs(5)).unwrap());
    }

    #[cfg(windows)]
    pub(super) fn test_worker_context(events: Sender<Event>, wsl: WslController, custody: Option<WslCustody>) -> Ctx {
        Ctx {
            events,
            wake: Box::new(|| {}),
            settings: Settings::default(),
            settings_readback: None,
            proxy_var_carried: None,
            proxy_var_retryable: false,
            patched_seen: HashMap::new(),
            vpn: Some(VpnSeen::Unmeasured),
            relay_egress: None,
            last: Some(blank_status()),
            dns_probe: (false, false),
            carrier_set_proxy: false,
            wsl,
            wsl_custody: custody,
            wsl_refresh_result: None,
            wsl_dispatch_error: None,
            wsl_desktop_observation: None,
        }
    }


    #[cfg(windows)]
    #[test]
    fn provider_reorder_has_no_success_notice_after_protected_save() {
        use crate::settings::SettingsSaveOutcome;
        for outcome in [
            SettingsSaveOutcome::GuardRefused("synthetic".into()),
            SettingsSaveOutcome::PublishedUnconfirmed("synthetic".into()),
        ] {
            let (events, _) = mpsc::channel();
            let mut ctx = test_worker_context(events, WslController::default(), None);
            let previous = vec!["previous".into()];
            ctx.settings.provider_order = previous.clone();
            let confirmed = ctx.settings.clone();
            let requested = vec!["requested".into()];
            let result = reorder_providers_notice(&mut ctx, requested.clone(), |ctx| {
                assert_eq!(ctx.settings.provider_order, requested);
                settings_save_disposition(outcome).map_err(|reason| {
                    refresh_after_protected_save_with(ctx, reason, false, || Some(confirmed))
                })
            });
            assert!(result.unwrap_err().contains("Текущие настройки перечитаны"));
            assert_eq!(ctx.settings.provider_order, previous);
        }
    }

    #[cfg(windows)]
    #[test]
    fn classified_settings_save_protects_only_refusal_and_uncertainty() {
        use crate::settings::SettingsSaveOutcome;
        assert_eq!(settings_save_disposition(SettingsSaveOutcome::Saved), Ok(true));
        assert_eq!(
            settings_save_disposition(SettingsSaveOutcome::OrdinaryNotPublished("synthetic".into())),
            Ok(false),
        );
        for outcome in [
            SettingsSaveOutcome::GuardRefused("synthetic".into()),
            SettingsSaveOutcome::PublishedUnconfirmed("synthetic".into()),
            SettingsSaveOutcome::Unknown("synthetic".into()),
        ] {
            assert!(settings_save_disposition(outcome).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn watchdog_dispatch_continues_ordinary_failure_and_stops_protected_followup() {
        use crate::settings::SettingsSaveOutcome;
        for protected in [false, true] {
            let (events, observed) = mpsc::channel();
            let mut ctx = test_worker_context(events, WslController::default(), None);
            let mut patched = false;
            run_set_command_with(
                &mut ctx,
                Cap::Watchdog,
                true,
                |ctx| {
                    ctx.dns_probe.1 = true;
                    Ok(())
                },
                |ctx, owned| save_set_tail_with(ctx, owned, |_| {
                    let outcome = if protected {
                        SettingsSaveOutcome::GuardRefused("synthetic".into())
                    } else {
                        SettingsSaveOutcome::OrdinaryNotPublished("synthetic".into())
                    };
                    settings_save_disposition(outcome)
                }, || None),
                |ctx, scan, error| {
                    assert_eq!(error.is_some(), protected);
                    assert!(matches!(scan, Scan::System));
                    assert!(ctx.dns_probe.1);
                },
                |_| {
                    patched = true;
                    false
                },
            );
            assert_eq!(patched, !protected);
            assert!(matches!(observed.try_recv(), Ok(Event::Busy(Some(_)))));
            assert!(matches!(observed.try_recv(), Ok(Event::Busy(None))));
        }
    }

    #[cfg(windows)]
    #[test]
    fn protected_proxy_tail_preserves_release_retry_and_post_effect_settings() {
        let (events, _) = mpsc::channel();
        let mut ctx = test_worker_context(events, WslController::default(), None);
        ctx.settings.group_proxy = false;
        ctx.settings.local_proxy = false;
        ctx.carrier_set_proxy = false;
        let result = save_set_tail_with(&mut ctx, true, |_| Err("synthetic"), || None);
        assert!(result.is_err());
        assert!(ctx.carrier_set_proxy);
        assert!(!ctx.settings.group_proxy);
        assert!(!ctx.settings.local_proxy);

        // An authoritative read of the disabled state settles ownership.
        ctx.carrier_set_proxy = false;
        let current = ctx.settings.clone();
        assert!(save_set_tail_with(&mut ctx, true, |_| Err("synthetic"), || Some(current)).is_err());
        assert!(!ctx.carrier_set_proxy);
    }

    #[cfg(windows)]
    #[test]
    fn legacy_unpatch_ordinary_save_failure_keeps_the_admitted_effect() {
        for single in [false, true] {
            let (events, _) = mpsc::channel();
            let mut ctx = test_worker_context(events, WslController::default(), None);
            ctx.settings.client_patch = true;
            ctx.settings.patch_declined = false;
            let mut effect_ran = false;
            after_saving_legacy_unpatch_intent(
                &mut ctx, single,
                |requested| {
                    assert!(requested.patch_declined);
                    assert_eq!(requested.client_patch, single);
                    settings_save_disposition(crate::settings::SettingsSaveOutcome::OrdinaryNotPublished(
                        "synthetic".into(),
                    ))
                },
                || panic!("ordinary failure should keep the original command flow"),
                |ctx, saved| {
                    assert!(!saved);
                    assert!(ctx.settings.patch_declined);
                    assert_eq!(ctx.settings.client_patch, single);
                    effect_ran = true;
                },
            ).unwrap();
            assert!(effect_ran);
        }
    }

    #[cfg(windows)]
    #[test]
    fn legacy_unpatch_unconfirmed_publication_rereads_without_effects() {
        for single in [false, true] {
            let (events, observed) = mpsc::channel();
            let mut ctx = test_worker_context(events, WslController::default(), None);
            ctx.settings.client_patch = true;
            ctx.settings.patch_declined = false;
            let mut published = ctx.settings.clone();
            published.patch_declined = true;
            published.client_patch = single;
            let failure = after_saving_legacy_unpatch_intent(
                &mut ctx, single,
                |_| settings_save_disposition(crate::settings::SettingsSaveOutcome::PublishedUnconfirmed(
                    "synthetic".into(),
                )),
                || Some(published),
                |_, _| panic!("unpatch effects ran after an unconfirmed publication"),
            );
            assert!(failure.unwrap_err().contains("настройки перечитаны"));
            assert!(ctx.settings.patch_declined);
            assert_eq!(ctx.settings.client_patch, single);
            assert!(matches!(observed.try_recv(), Err(mpsc::TryRecvError::Empty)));
        }
    }

    #[cfg(windows)]
    #[test]
    fn next_settings_command_waits_for_checked_read_after_unconfirmed_save() {
        let (events, _) = mpsc::channel();
        let mut ctx = test_worker_context(events, WslController::default(), None);
        ctx.settings.dns = true;
        ctx.dns_probe.1 = true;
        assert!(save_set_tail_with(&mut ctx, false, |_| Err("synthetic"), || None).is_err());
        assert!(ctx.settings.dns && ctx.dns_probe.1);

        let next = Cmd::Set(Cap::Watchdog, true);
        assert!(require_confirmed_settings_for_command(&mut ctx, &next, || None).is_err());
        assert!(require_confirmed_settings_for_command(&mut ctx, &Cmd::RefreshSystem, || {
            panic!("read-only refresh should remain available");
        }).is_ok());
        assert!(ctx.settings_readback.is_some());

        let mut current = ctx.settings.clone();
        current.dns = false;
        require_confirmed_settings_for_command(&mut ctx, &next, || Some(current)).unwrap();
        assert!(!ctx.settings.dns);
        assert!(ctx.dns_probe.1);
        assert!(ctx.settings_readback.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn wsl_barrier_joins_the_operation_and_drains_deferred_commands_in_order() {
        let (tx, rx) = mpsc::channel();
        let worker = Worker { tx, thread: None, wsl_state: Arc::new(WslWorkerState::default()) };
        let (events, _observed) = mpsc::channel();
        let mut custody = WslCustody::receive(&worker.wsl_state, &Cmd::ApplyWsl).unwrap();
        let cancellation = custody.begin_operation().unwrap();
        let wsl = crate::wsl_controller::test_wsl_operation_until_cancelled(cancellation, false);
        let mut ctx = test_worker_context(events, wsl, Some(custody));
        let mut deferred = VecDeque::new();
        worker.send(Cmd::SetTheme(crate::settings::ThemeMode::Dark));
        worker.send(Cmd::EnableAll);
        worker.send(Cmd::Repair);
        worker.send(Cmd::DeepRefresh);
        let next = |ctx: &mut Ctx, deferred: &mut VecDeque<_>| receive_worker_command(ctx, &rx, deferred).unwrap();
        let first = next(&mut ctx, &mut deferred);
        if !matches!(first.command, Cmd::DeepRefresh) {
            settle_wsl_before_deactivation(&mut ctx).unwrap();
        }
        assert!(matches!(first.command, Cmd::DeepRefresh));

        let (settled, receipt) = mpsc::channel();
        worker.send(Cmd::QuiesceWsl(settled));
        let theme = next(&mut ctx, &mut deferred);
        assert!(matches!(theme.command, Cmd::SetTheme(crate::settings::ThemeMode::Dark)));
        drop(theme);
        let first = next(&mut ctx, &mut deferred);
        assert!(matches!(first.command, Cmd::EnableAll));
        assert!(!ctx.wsl.has_owned_operation());
        assert_eq!(worker.wsl_state.outstanding.load(Ordering::SeqCst), 2);
        drop(first);
        assert!(matches!(next(&mut ctx, &mut deferred).command, Cmd::Repair));
        let Cmd::QuiesceWsl(settled) = next(&mut ctx, &mut deferred).command else {
            panic!("the barrier must follow the commands already deferred");
        };
        settled.send(wsl_settlement(&ctx.wsl).result()).unwrap();
        assert!(receipt.try_recv().unwrap().is_ok());
        assert_eq!(worker.wsl_state.outstanding.load(Ordering::SeqCst), 0);
        assert!(worker.quiesce_wsl().is_ok());
        worker.send(Cmd::DeepRefresh);
        assert!(matches!(next(&mut ctx, &mut deferred).command, Cmd::DeepRefresh));
    }

    #[cfg(windows)]
    #[test]
    fn wsl_quiesce_retains_the_panic_cause_after_the_custody_count_reaches_zero() {
        let (tx, _rx) = mpsc::channel();
        let worker = Worker { tx, thread: None, wsl_state: Arc::new(WslWorkerState::default()) };
        let (events, _observed) = mpsc::channel();
        let mut custody = WslCustody::receive(&worker.wsl_state, &Cmd::ApplyWsl).unwrap();
        let cancellation = custody.begin_operation().unwrap();
        let wsl = crate::wsl_controller::test_panicked_wsl_operation(cancellation);
        let mut ctx = test_worker_context(events, wsl, Some(custody));
        let cause = settle_wsl_before_deactivation(&mut ctx).unwrap_err();
        assert!(!ctx.wsl.has_owned_operation());
        assert_eq!(worker.wsl_state.outstanding.load(Ordering::SeqCst), 0);
        assert!(cause.contains("synthetic WSL settlement failure"));
        assert_eq!(worker.quiesce_wsl().unwrap_err(), cause);
        assert_eq!(worker.quiesce_wsl().unwrap_err(), cause);
    }

    #[cfg(windows)]
    #[test]
    fn deactivation_settles_wsl_discovery_before_effects_and_exit() {
        let (events, observed) = mpsc::channel();
        let state = Arc::new(WslWorkerState::default());
        let mut custody = WslCustody::receive(&state, &Cmd::RefreshWsl).unwrap();
        let cancellation = custody.begin_operation().unwrap();
        let wsl = crate::wsl_controller::test_wsl_operation_until_cancelled(Arc::clone(&cancellation), true);
        let mut ctx = test_worker_context(events, wsl, Some(custody));
        assert!(ctx.wsl.has_owned_operation());
        settle_wsl_before_deactivation(&mut ctx).unwrap();
        assert!(cancellation.load(Ordering::SeqCst));
        assert!(!ctx.wsl.has_owned_operation());
        assert_eq!(state.outstanding.load(Ordering::SeqCst), 0);
        assert!(!observed.try_iter().any(|event| matches!(event, Event::Deactivated { .. })));
        // Stand-in for the caller's effects, after the same production gate.
        ctx.settings.client_patch = false;
        finish_worker(&mut ctx, Some(false));
        assert!(matches!(observed.try_iter().last(), Some(Event::Deactivated { .. })));
    }

    #[cfg(windows)]
    #[test]
    fn wsl_local_check_defers_theme_until_settlement() {
        let (tx, rx) = mpsc::channel();
        let worker = Worker { tx, thread: None, wsl_state: Arc::new(WslWorkerState::default()) };
        let (events, _observed) = mpsc::channel();
        let mut custody = WslCustody::receive(&worker.wsl_state, &Cmd::CheckWslLocal).unwrap();
        let cancellation = custody.begin_operation().unwrap();
        let wsl = crate::wsl_controller::test_wsl_local_proof_until_cancelled(cancellation);
        let mut ctx = test_worker_context(events, wsl, Some(custody));
        let mut deferred = VecDeque::new();
        worker.send(Cmd::SetTheme(crate::settings::ThemeMode::Dark));
        worker.send(Cmd::DeepRefresh);
        let next = |ctx: &mut Ctx, deferred: &mut VecDeque<_>| receive_worker_command(ctx, &rx, deferred).unwrap();
        let first = next(&mut ctx, &mut deferred);
        if !matches!(first.command, Cmd::DeepRefresh) {
            settle_wsl_before_deactivation(&mut ctx).unwrap();
        }
        assert!(matches!(first.command, Cmd::DeepRefresh));

        let (settled, receipt) = mpsc::channel();
        worker.send(Cmd::QuiesceWsl(settled));
        let theme = next(&mut ctx, &mut deferred);
        assert!(matches!(theme.command, Cmd::SetTheme(crate::settings::ThemeMode::Dark)));
        assert!(!ctx.wsl.has_owned_operation());
        drop(theme);
        let Cmd::QuiesceWsl(settled) = next(&mut ctx, &mut deferred).command else {
            panic!("expected quiescence request after the deferred theme");
        };
        settled.send(Ok(())).unwrap();
        assert!(receipt.recv().unwrap().is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn wsl_apply_only_defers_commands_that_overlap_its_effects() {
        assert!(!command_overlaps_wsl_operation(&Cmd::DeepRefresh));
        assert!(command_overlaps_wsl_operation(&Cmd::SetTheme(crate::settings::ThemeMode::System)));
        assert!(!command_overlaps_wsl_operation(&Cmd::CancelWsl));
        assert!(command_overlaps_wsl_operation(&Cmd::EnableAll));
        assert!(command_overlaps_wsl_operation(&Cmd::Set(Cap::Dns, true)));
        assert!(command_overlaps_wsl_operation(&Cmd::PatchInstall(PathBuf::from("fixture"))));
        assert!(command_overlaps_wsl_operation(&Cmd::UnpatchInstall(PathBuf::from("fixture"))));
    }

    #[cfg(windows)]
    #[test]
    fn wsl_apply_accepts_explicit_rollback_without_registering_a_guest() {
        let mut settings = Settings::default();
        let status = WslStatus::default();
        assert!(wsl_apply_eligibility(&status, &settings).is_err());
        settings.wsl = Some(WslPreferences { enabled: false, distros: vec!["former guest".into()] });
        assert!(wsl_apply_eligibility(&status, &settings).is_ok());
        let preferences = settings.wsl.as_mut().unwrap();
        preferences.enabled = true;
        preferences.distros.clear();
        assert!(wsl_apply_eligibility(&status, &settings).is_ok());
        let status = WslStatus { pending: true, ..status };
        assert!(wsl_apply_eligibility(&status, &settings).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn read_only_wsl_preflight_requires_exact_fresh_registered_selection() {
        use crate::wsl_api::{RegisteredDistro, RegistrationFreshness, RegistrationState, WslRefreshResult};

        let name = "Дистрибутив с пробелом";
        let mut status = WslStatus {
            preferences: Some(WslPreferences { enabled: true, distros: vec![name.into()] }),
            registration_freshness: RegistrationFreshness::Current,
            refresh_result: Some(WslRefreshResult { attempt: 1, outcome: WslRefreshOutcome::Completed }),
            distributions: vec![RegisteredDistro {
                name: name.into(),
                registration: RegistrationState::Present,
                selected: true,
                running: Some(false),
            }],
            ..WslStatus::default()
        };
        assert_eq!(selected_wsl_registrations(&status).unwrap().unwrap().len(), 1);
        assert!(local_wsl_selection(&status).is_err());
        let mut settings = Settings::default();
        settings.client_patch = true;
        settings.wsl = status.preferences.clone();
        assert!(wsl_apply_eligibility(&status, &settings).is_ok());
        status.pending = true;
        assert!(wsl_apply_eligibility(&status, &settings).is_err());
        status.pending = false;
        status.error = Some("running-state observation incomplete".into());
        assert!(wsl_apply_eligibility(&status, &settings).is_err());
        status.error = None;
        status.distributions[0].running = None;
        assert!(wsl_apply_eligibility(&status, &settings).is_err());
        status.distributions[0].running = Some(true);
        assert_eq!(local_wsl_selection(&status).unwrap()[0].name, name);
        assert!(!status.can_apply());
        status.registration_freshness = RegistrationFreshness::Stale;
        assert!(selected_wsl_registrations(&status).is_err());
        assert!(wsl_apply_eligibility(&status, &settings).is_err());
        status.registration_freshness = RegistrationFreshness::Current;
        status.preferences.as_mut().unwrap().distros.push(name.into());
        assert!(selected_wsl_registrations(&status).is_err());
        status.preferences.as_mut().unwrap().distros.pop();
        status.distributions[0].registration = RegistrationState::Absent;
        assert!(selected_wsl_registrations(&status).is_err());
        status.preferences.as_mut().unwrap().enabled = false;
        assert_eq!(selected_wsl_registrations(&status).unwrap(), None);
    }

    /// The regression the `Unmeasured` variant exists for: a tunnel is up and
    /// the client has not dialled out, which is what a window opened before
    /// Antigravity almost always sees. Reading that as "the client is outside
    /// the tunnel" is the indicator claiming a measurement nobody took.
    #[test]
    fn a_tunnel_with_nothing_to_read_is_not_a_client_outside_it() {
        use crate::egress::ClientEgress;
        let seen = |client| match client {
            ClientEgress::Tunnel => VpnSeen::CarryingClient,
            ClientEgress::Mixed => VpnSeen::PartlyCarryingClient,
            ClientEgress::Physical => VpnSeen::NotCarryingClient,
            ClientEgress::ViaLocalProxy => VpnSeen::ViaLocalProxy,
            ClientEgress::Unknown => VpnSeen::Unmeasured,
        };
        assert_eq!(seen(ClientEgress::Unknown), VpnSeen::Unmeasured);
        assert_ne!(seen(ClientEgress::Unknown), VpnSeen::NotCarryingClient);
        // The state the proxy route puts a patched client in: measured, and not
        // the same answer as "nothing to read".
        assert_eq!(seen(ClientEgress::ViaLocalProxy), VpnSeen::ViaLocalProxy);
        assert_ne!(seen(ClientEgress::ViaLocalProxy), VpnSeen::Unmeasured);
        // And an unmeasured tunnel must not block the DNS row: it takes evidence
        // to stand down, not the absence of it (S37).
        assert_eq!(
            dns_state(true, true, true, Some(VpnSeen::Unmeasured), true, true),
            State::On
        );
        // A client in a tunnel no longer blocks the row either (D25).
        assert_eq!(
            dns_state(true, true, true, Some(VpnSeen::CarryingClient), true, true),
            State::On
        );
    }
}
