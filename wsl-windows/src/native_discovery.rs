//! Read-only Windows WSL metadata queries. Registration queries do not start a distribution.

use crate::{names, observe_queries, DiscoveryObservation, Result};
use super::native_path::{io, pin_executable, CheckedPath as Pinned};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy)]
enum MetadataPurpose { RegisteredNames, RunningNames }

impl MetadataPurpose {
    fn label(self) -> &'static str {
        match self {
            Self::RegisteredNames => "RegisteredNames",
            Self::RunningNames => "RunningNames",
        }
    }
}

#[derive(Clone, Copy)]
struct MetadataContext<'a> {
    pub purpose: MetadataPurpose,
    pub distro: Option<&'a str>,
    pub private_values: &'a [&'a str],
}
impl<'a> MetadataContext<'a> {
    pub(crate) fn new(purpose: MetadataPurpose, distro: Option<&'a str>) -> Self {
        Self { purpose, distro, private_values: &[] }
    }
    pub(super) fn heading(&self) -> String {
        match self.distro {
            Some(name) => format!("{} [{}]", self.purpose.label(), escaped(name)),
            None => self.purpose.label().to_owned(),
        }
    }
    #[cfg(test)]
    fn safe_stderr(&self, bytes: &[u8]) -> String {
        self.safe_stderr_extra(bytes, &[])
    }
    pub(crate) fn safe_text(&self, text: &str) -> String {
        self.safe_text_extra(text, &[])
    }
    fn safe_text_extra(&self, text: &str, extra: &[String]) -> String {
        self.safe_projected(text.as_bytes(), extra, true)
    }
    fn failure_stdout(&self, bytes: &[u8], extra: &[String]) -> String {
        if private_stdout_payload(bytes) { "[private output withheld]".into() }
        else { self.safe_stderr_extra(bytes, extra) }
    }
    fn safe_stderr_extra(&self, bytes: &[u8], extra: &[String]) -> String {
        self.safe_projected(bytes, extra, false)
    }
    fn safe_projected(&self, bytes: &[u8], extra: &[String], known_utf8: bool) -> String {
        let mut private: Vec<String> = self.private_values.iter().filter(|s| !s.is_empty()).map(|s| (*s).to_owned()).collect();
        private.extend(extra.iter().filter(|s| !s.is_empty()).cloned());
        for name in ["USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA"] {
            if let Some(value) = std::env::var_os(name).and_then(|s| s.into_string().ok()) {
                if !value.is_empty() { private.push(value); }
            }
        }
        let hidden = private_byte_spans(bytes, &private);
        let render = |text: &str, offset: usize, wide: bool| {
            let mut projected = String::new();
            let mut position = offset;
            let mut masking = false;
            for ch in text.chars() {
                let width = if wide { ch.len_utf16() * 2 } else { ch.len_utf8() };
                let private = hidden[position..position + width].iter().any(|hidden| *hidden);
                if private {
                    if !masking { projected.push_str("[private]"); }
                } else { projected.push(ch); }
                masking = private;
                position += width;
            }
            if projected.is_empty() { return "[empty]".to_owned(); }
            projected.split('\n').map(|line| {
                let trimmed = line.trim_start();
                let category = trimmed.strip_prefix('+').map(str::trim_start)
                    .is_some_and(|s| s.starts_with("CategoryInfo") || s.starts_with("FullyQualifiedErrorId"));
                if (trimmed.starts_with('+') && !category) || trimmed.starts_with("At line:") || trimmed.starts_with("строка:") {
                    "[source excerpt removed]".to_owned()
                } else { escaped(line) }
            }).collect::<Vec<_>>().join("\\n")
        };
        let utf8_bom = !known_utf8 && bytes.starts_with(&[0xef, 0xbb, 0xbf]);
        let utf16_bom = !known_utf8 && bytes.starts_with(&[0xff, 0xfe]);
        let utf8_offset = if utf8_bom { 3 } else { 0 };
        let utf16_offset = if utf16_bom { 2 } else { 0 };
        let utf8 = if utf16_bom { None } else { std::str::from_utf8(&bytes[utf8_offset..]).ok() };
        let raw16 = &bytes[utf16_offset..];
        let utf16 = if known_utf8 || utf8_bom || raw16.len() % 2 != 0 { None } else {
            let units: Vec<u16> = raw16.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
            String::from_utf16(&units).ok()
        };
        match (utf8, utf16) {
            (Some(a), Some(b)) => {
                let a = render(a, utf8_offset, false);
                let b = render(&b, utf16_offset, true);
                if a == b { a } else { format!("[encoding ambiguous; UTF-8] {a}; [UTF-16LE] {b}") }
            },
            (Some(a), None) if utf8_bom || known_utf8 => render(a, utf8_offset, false),
            (Some(a), None) => format!("[encoding unconfirmed; UTF-8] {}", render(a, utf8_offset, false)),
            (None, Some(b)) if utf16_bom => render(&b, utf16_offset, true),
            (None, Some(b)) => format!("[encoding unconfirmed; UTF-16LE] {}", render(&b, utf16_offset, true)),
            (None, None) => format!("[undecodable: {} bytes]", bytes.len()),
        }
    }
}

fn private_byte_spans(bytes: &[u8], values: &[String]) -> Vec<bool> {
    let mut hidden = vec![false; bytes.len()];
    for value in values.iter().filter(|value| !value.is_empty()) {
        let wide: Vec<u8> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
        for needle in [value.as_bytes(), wide.as_slice()] {
            if needle.len() <= bytes.len() {
                for (start, window) in bytes.windows(needle.len()).enumerate() {
                    if window == needle { hidden[start..start + needle.len()].fill(true); }
                }
            }
        }
    }
    hidden
}
fn escaped(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { c.escape_default().to_string() } else { c.to_string() }).collect()
}

fn private_stdout_payload(bytes: &[u8]) -> bool {
    // The registration purposes have no private structured-output markers.
    // Keep the donor's malformed-wide-output withholding rule.
    let wide_marker = bytes.starts_with(&[b'A', 0, b'G', 0]);
    if bytes.starts_with(&[0xff, 0xfe]) || wide_marker {
        let raw = bytes.strip_prefix(&[0xff, 0xfe]).unwrap_or(bytes);
        if raw.len() % 2 != 0 { return true; }
        let units: Vec<u16> = raw.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
        return String::from_utf16(&units).is_err();
    }
    false
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn CancelSynchronousIo(thread: *mut std::ffi::c_void) -> i32;
}

pub(super) fn system_program(relative: &Path) -> Result<Pinned> {
    use std::os::windows::ffi::OsStringExt;
    let needed = unsafe { GetSystemDirectoryW(std::ptr::null_mut(), 0) };
    if needed == 0 {
        return Err(io("Windows system directory size", std::io::Error::last_os_error()));
    }
    let mut path = vec![0u16; needed as usize];
    let written = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), needed) };
    if written == 0 || written >= needed {
        return Err("Windows system directory changed during receiving".into());
    }
    if relative.components().any(|component| !matches!(component, std::path::Component::Normal(_))) {
        return Err("ordinary system program relative path required".into());
    }
    let path = PathBuf::from(OsString::from_wide(&path[..written as usize])).join(relative);
    pin_executable(&path)
}

fn query(program: &Pinned, running: bool, cancelled: &AtomicBool) -> Result<Vec<String>> {
    let context = MetadataContext::new(if running { MetadataPurpose::RunningNames } else { MetadataPurpose::RegisteredNames }, None);
    if cancelled.load(Ordering::SeqCst) { return Err(format!("{}: WSL discovery cancelled", context.heading())); }
    program.recheck().map_err(|error| format!("{}: program receiving: {}", context.heading(), context.safe_text(&error)))?;
    let mut command = Command::new(program.as_path());
    command.args(["--list", "--quiet"]);
    if running { command.arg("--running"); }
    let output = metadata_output(program, command, cancelled, context)?;
    names(&output.stdout).map_err(|error| format!("{}: {error}; exit=success; capture=complete; stderr={}",
        context.heading(), output.diagnostic_stderr(context)))
}

/// One owner for finite metadata-child/pipe custody. Output remains private
/// memory, and cancellation settles the exact creator Child before returning.
#[derive(Debug)]
struct MetadataOutput { stdout: Vec<u8>, stderr: Vec<u8>, redactions: Vec<String> }
impl MetadataOutput {
    fn diagnostic_stderr(&self, context: MetadataContext<'_>) -> String {
        context.safe_stderr_extra(&self.stderr, &self.redactions)
    }
}

type OutputReader = thread::JoinHandle<Captured>;

struct Captured {
    bytes: Vec<u8>,
    error: Option<std::io::Error>,
}

fn drain<R: Read>(mut stream: R) -> Captured {
    let mut bytes = Vec::new();
    let mut buffer = [0; 8192];
    let error = loop {
        match stream.read(&mut buffer) {
            Ok(0) => break None,
            Ok(count) => bytes.extend_from_slice(&buffer[..count]),
            // An interrupted read is terminal here, including Windows'
            // ERROR_OPERATION_ABORTED. Keep its actual status and prefix.
            Err(error) => break Some(error),
        }
    };
    Captured { bytes, error }
}

fn start_reader<R: Read + Send + 'static>(name: &str, reader: R) -> std::io::Result<OutputReader> {
    thread::Builder::new().name(name.into()).spawn(move || drain(reader))
}

fn receive_reader(reader: OutputReader) -> Captured {
    reader.join().unwrap_or_else(|_| Captured {
        bytes: Vec::new(),
        error: Some(std::io::Error::other("reader panicked; bytes unavailable")),
    })
}

struct OutputSettlement {
    exit: std::process::ExitStatus,
    capture: Captured,
    stderr_capture: Captured,
    cancellation_received: bool,
    stop: Option<std::io::Result<()>>,
    failure: Option<String>,
    stdout_cancel_error: Option<std::io::Error>,
    stderr_cancel_error: Option<std::io::Error>,
}

fn cancel_reader(reader: &OutputReader, failure: &mut Option<std::io::Error>) {
    use std::os::windows::io::AsRawHandle;
    if !reader.is_finished() && unsafe { CancelSynchronousIo(reader.as_raw_handle()) } == 0 {
        let error = std::io::Error::last_os_error();
        // There may be no pending read yet. Keep this exact thread handle and
        // retry until the I/O is cancelled or the reader actually terminates.
        if error.raw_os_error() != Some(1168) && !reader.is_finished() {
            failure.get_or_insert(error);
        }
    }
}

fn settle_output(mut child: std::process::Child, started: std::io::Result<OutputReader>,
    stderr_started: std::io::Result<OutputReader>, cancelled: &AtomicBool) -> OutputSettlement {
    let (mut stderr_reader, mut stderr_capture) = match stderr_started {
        Ok(reader) => (Some(reader), None),
        Err(error) => (None, Some(Captured { bytes: Vec::new(), error: Some(std::io::Error::other(format!("stderr reader: {error}"))) })),
    };
    let (mut reader, mut capture) = match started {
        Ok(reader) => (Some(reader), None),
        Err(error) => (None, Some(Captured { bytes: Vec::new(), error: Some(std::io::Error::other(format!("stdout reader: {error}"))) })),
    };
    let reader_start_failed = capture.is_some() || stderr_capture.is_some();
    let mut exit = None;
    let mut stop = None;
    let mut cancellation_received = false;
    let mut failure = None;
    let mut stdout_cancel_error = None;
    let mut stderr_cancel_error = None;
    loop {
        cancellation_received |= cancelled.load(Ordering::SeqCst);
        let stopping = cancellation_received || reader_start_failed;
        if exit.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => exit = Some(status),
                Ok(None) if stopping && stop.is_none() => stop = Some(child.kill()),
                Ok(None) => {},
                Err(error) => {
                    failure.get_or_insert_with(|| format!("child observation: {error}"));
                }
            }
        }
        if reader.as_ref().is_some_and(|reader| reader.is_finished()) {
            capture = Some(receive_reader(reader.take().unwrap()));
        }
        if stderr_reader.as_ref().is_some_and(|reader| reader.is_finished()) {
            stderr_capture = Some(receive_reader(stderr_reader.take().unwrap()));
        }
        if let Some(exit) = exit {
            if reader.is_none() && stderr_reader.is_none() {
                return OutputSettlement {
                    exit, capture: capture.unwrap(), stderr_capture: stderr_capture.unwrap(),
                    cancellation_received: cancellation_received || cancelled.load(Ordering::SeqCst),
                    stop, failure, stdout_cancel_error, stderr_cancel_error,
                };
            }
        }
        // Direct exit is not stream EOF. Continue to check cancellation and
        // address both owned readers until they have actually completed.
        if stopping {
            if let Some(reader) = &reader {
                cancel_reader(reader, &mut stdout_cancel_error);
            }
            if let Some(reader) = &stderr_reader {
                cancel_reader(reader, &mut stderr_cancel_error);
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn metadata_output(program: &Pinned, mut command: Command, cancelled: &AtomicBool, context: MetadataContext<'_>) -> Result<MetadataOutput> {
    if cancelled.load(Ordering::SeqCst) { return Err(format!("{}: metadata query cancelled", context.heading())); }
    if command.get_program() != program.as_path().as_os_str() { return Err(format!("{}: metadata program pin differs", context.heading())); }
    program.recheck().map_err(|error| format!("{}: program receiving: {}", context.heading(), context.safe_text(&error)))?;
    let program_name = program.as_path().file_name().and_then(|name| name.to_str()).map(escaped).unwrap_or_else(|| "[name unavailable]".into());
    use std::os::windows::process::CommandExt;
    command.creation_flags(0x0800_0000);
    let mut command_private = Vec::new();
    for arg in command.get_args().filter_map(|arg| arg.to_str()) {
        if arg.contains('\\') || arg.starts_with('/') || arg.contains('\n') || arg.contains('$') {
            command_private.push(arg.to_owned());
            if arg.contains('\n') { command_private.extend(arg.lines().filter(|line| !line.trim().is_empty()).map(str::to_owned)); }
        }
    }
    // std::process piped stdout/stderr on Windows use asynchronous reads.
    // These pair constructors give the retained readers synchronous handles.
    let pipe_error = |stream: &str, error: std::io::Error| {
        format!("{}: program={program_name}; {stream} pipe: {}", context.heading(),
            context.safe_text_extra(&error.to_string(), &command_private))
    };
    let (stdout, stdout_writer) = std::io::pipe().map_err(|e| pipe_error("stdout", e))?;
    let (stderr, stderr_writer) = std::io::pipe().map_err(|e| pipe_error("stderr", e))?;
    let started = command.stdin(Stdio::null()).stdout(stdout_writer).stderr(stderr_writer).spawn();
    // Command owns our original writers. Only the created process should hold
    // them once both readers are receiving, including on an error path.
    drop(command);
    let child = started.map_err(|e| format!("{}: program={program_name}; spawn: {}", context.heading(),
        context.safe_text_extra(&e.to_string(), &command_private)))?;
    let stderr_started = start_reader("metadata-stderr", stderr);
    let started = start_reader("wsl-registration-output", stdout);
    let OutputSettlement { exit, capture, stderr_capture, cancellation_received, stop, failure,
        stdout_cancel_error, stderr_cancel_error } = settle_output(child, started, stderr_started, cancelled);
    let recheck = program.recheck();
    if cancellation_received || failure.is_some() || !exit.success() || capture.error.is_some() || stderr_capture.error.is_some()
        || stdout_cancel_error.is_some() || stderr_cancel_error.is_some()
        || stop.as_ref().is_some_and(|result| result.is_err()) || recheck.is_err() {
        let cause = if cancellation_received { "metadata operation cancelled" }
            else if capture.error.is_some() || stderr_capture.error.is_some() { "metadata output failed" }
            else if failure.is_some() { "metadata observation failed" }
            else if !exit.success() { "metadata query failed" }
            else { "WSL metadata program recheck failed" };
        let failure_stdout = if !exit.success() {
            context.failure_stdout(&capture.bytes, &command_private)
        } else { "[private output withheld]".into() };
        let stdout_error = capture.error.as_ref().map(|error| context.safe_text_extra(&error.to_string(), &command_private));
        let stderr_error = stderr_capture.error.as_ref().map(|error| context.safe_text_extra(&error.to_string(), &command_private));
        let stderr_text = if stderr_capture.error.is_some() && stderr_capture.bytes.is_empty() {
            "[stderr unavailable or empty; capture failed]".into()
        } else { context.safe_stderr_extra(&stderr_capture.bytes, &command_private) };
        let stop_text = context.safe_text_extra(&format!("{stop:?}"), &command_private);
        let stdout_cancel = stdout_cancel_error.as_ref().map(|e| context.safe_text_extra(&e.to_string(), &command_private));
        let stderr_cancel = stderr_cancel_error.as_ref().map(|e| context.safe_text_extra(&e.to_string(), &command_private));
        let observation = failure.as_ref().map(|error| context.safe_text_extra(&error.to_string(), &command_private));
        let recheck_error = recheck.err().map(|error| context.safe_text_extra(&error, &command_private));
        return Err(format!("{} ({cause}): program={program_name}; {exit}; cancellation={cancellation_received}; stop={stop_text}; observation={observation:?}; capture={stdout_error:?}; stderr_capture={stderr_error:?}; stdout_cancel={stdout_cancel:?}; stderr_cancel={stderr_cancel:?}; stdout_bytes={}; stdout={failure_stdout}; stderr={stderr_text}; recheck={recheck_error:?}", context.heading(), capture.bytes.len()));
    }
    Ok(MetadataOutput { stdout: capture.bytes, stderr: stderr_capture.bytes, redactions: command_private })
}

/// Observe Windows WSL registration and running state with the read-only list commands.
///
/// Cancellation stops the live direct child and interrupts both owned
/// synchronous readers. The caller must keep this owner alive until it returns.
pub fn observe_registered_distributions(cancelled: Arc<AtomicBool>) -> Result<DiscoveryObservation> {
    observe_registered_distributions_with_cancel(&cancelled)
}

fn observe_registered_distributions_with_cancel(cancelled: &AtomicBool) -> Result<DiscoveryObservation> {
    let program = system_program(Path::new("wsl.exe")).map_err(|error| format!("WSL is unavailable: {error}"))?;
    observe_queries(cancelled, |running| query(&program, running, cancelled))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE_WAIT: Duration = Duration::from_secs(5);
    const FIXTURE_OUT: &[u8] = b"fixture-stdout";
    const FIXTURE_ERR: &[u8] = b"fixture-stderr";

    // Test-only observation, with no other native I/O on the reader thread.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetThreadIOPendingFlag(thread: *mut std::ffi::c_void, pending: *mut i32) -> i32;
    }

    struct ObservedRead {
        pipe: std::io::PipeReader,
        remaining: usize,
        consumed: Option<std::sync::mpsc::Sender<()>>,
    }

    impl Read for ObservedRead {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let count = self.pipe.read(buffer)?;
            self.remaining = self.remaining.saturating_sub(count);
            if self.remaining == 0 {
                if let Some(consumed) = self.consumed.take() {
                    let _ = consumed.send(());
                }
            }
            Ok(count)
        }
    }

    fn pending_read(reader: &OutputReader) -> std::io::Result<bool> {
        use std::os::windows::io::AsRawHandle;
        let mut pending = 0;
        if unsafe { GetThreadIOPendingFlag(reader.as_raw_handle(), &mut pending) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(pending != 0)
    }

    fn synthetic_output(hold_writers: bool) -> (OutputSettlement, bool) {
        use std::os::windows::process::CommandExt;
        use std::sync::mpsc;
        use std::time::Instant;
        let program = system_program(Path::new(r"WindowsPowerShell\v1.0\powershell.exe")).unwrap();
        let (reader, writer) = std::io::pipe().unwrap();
        let (stderr_reader, stderr_writer) = std::io::pipe().unwrap();
        let extra = hold_writers.then(|| [writer.try_clone().unwrap(), stderr_writer.try_clone().unwrap()]);
        let mut command = Command::new(program.as_path());
        command.args([
            "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
            "[Console]::Out.Write('fixture-stdout'); [Console]::Error.Write('fixture-stderr')",
        ]);
        command.creation_flags(0x0800_0000)
            .current_dir(program.as_path().parent().unwrap())
            .stdin(Stdio::null()).stdout(writer).stderr(stderr_writer);
        let actual = command.spawn();
        drop(command);
        let mut child = actual.unwrap();
        let (stdout_signal, stdout_received) = mpsc::channel();
        let (stderr_signal, stderr_received) = mpsc::channel();
        let stdout = start_reader("fixture-stdout", ObservedRead {
            pipe: reader, remaining: FIXTURE_OUT.len(), consumed: Some(stdout_signal),
        });
        let stderr = start_reader("fixture-stderr", ObservedRead {
            pipe: stderr_reader, remaining: FIXTURE_ERR.len(), consumed: Some(stderr_signal),
        });
        let cancelled = AtomicBool::new(false);
        if !hold_writers {
            return (settle_output(child, stdout, stderr, &cancelled), true);
        }

        let ready = (|| -> std::io::Result<()> {
            let deadline = Instant::now() + FIXTURE_WAIT;
            for consumed in [&stdout_received, &stderr_received] {
                consumed.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .map_err(|_| std::io::Error::other("fixture reader did not consume its known prefix"))?;
            }
            let stdout = stdout.as_ref().map_err(|e| std::io::Error::other(e.to_string()))?;
            let stderr = stderr.as_ref().map_err(|e| std::io::Error::other(e.to_string()))?;
            loop {
                if let Some(status) = child.try_wait()? {
                    if !status.success() { return Err(std::io::Error::other("fixture child failed")); }
                    if pending_read(stdout)? && pending_read(stderr)? { return Ok(()); }
                }
                if Instant::now() >= deadline {
                    return Err(std::io::Error::other("direct child exit and both pending reads were not observed"));
                }
                thread::sleep(Duration::from_millis(5));
            }
        })();
        if let Err(error) = ready {
            // Keep our only writers until this point; release them before
            // joining anything on failure. The remaining Child is exact.
            drop(extra);
            cancelled.store(true, Ordering::SeqCst);
            let drained = settle_output(child, stdout, stderr, &cancelled);
            panic!("synthetic precondition failed: {error}; child {}", drained.exit);
        }

        thread::scope(|scope| {
            let extra = extra;
            let (done, terminal) = mpsc::channel();
            // The direct Child has exited. The two private extra writers now
            // hold the pending synchronous reads until our test releases them.
            let owner_cancelled = &cancelled;
            let owner = scope.spawn(move || {
                let settled = settle_output(child, stdout, stderr, owner_cancelled);
                let _ = done.send(());
                settled
            });
            cancelled.store(true, Ordering::SeqCst);
            let returned_while_held = terminal.recv_timeout(FIXTURE_WAIT).is_ok();
            // Also the timeout path: release own writers before joining the
            // supervisor so even the former unconditional joins can settle.
            drop(extra);
            (owner.join().unwrap(), returned_while_held)
        })
    }

    #[test]
    fn cancel_after_child_exit_retires_both_synchronous_readers_with_writers_open() {
        let (settled, returned_while_held) = synthetic_output(true);
        assert!(returned_while_held, "both readers must finish before the fixture releases its extra writers");
        assert!(settled.exit.success());
        assert!(settled.cancellation_received);
        assert!(settled.stop.is_none(), "an exited child must not be killed");
        for (capture, expected) in [(&settled.capture, FIXTURE_OUT), (&settled.stderr_capture, FIXTURE_ERR)] {
            assert_eq!(capture.bytes, expected);
            assert_eq!(capture.error.as_ref().and_then(std::io::Error::raw_os_error), Some(995));
        }
    }

    #[test]
    fn normal_synchronous_pipe_eof_retains_both_complete_streams() {
        let (settled, _) = synthetic_output(false);
        assert!(settled.exit.success());
        assert!(!settled.cancellation_received);
        assert!(settled.stop.is_none());
        assert!(settled.capture.error.is_none() && settled.stderr_capture.error.is_none());
        assert_eq!(settled.capture.bytes, FIXTURE_OUT);
        assert_eq!(settled.stderr_capture.bytes, FIXTURE_ERR);
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "opt-in native WSL registration and running-state metadata read"]
    fn native_wsl_registration_and_running_discovery() {
        let observation = observe_registered_distributions(Arc::new(AtomicBool::new(false)))
            .unwrap_or_else(|_| panic!("failed to receive native WSL registration metadata"));
        assert!(observation.error.is_none(), "running-state discovery incomplete");
        let mut names = std::collections::HashSet::new();
        let mut running_count = 0;
        for registration in &observation.registrations {
            assert!(!registration.name.is_empty(), "empty WSL registration name");
            assert!(names.insert(registration.name.as_str()), "duplicate WSL registration name");
            let running = registration.running.expect("receive running state for every registration");
            running_count += usize::from(running);
        }
        println!(
            "WSL_NATIVE_DISCOVERY registered={} running={running_count}",
            observation.registrations.len()
        );
    }

    #[test]
    fn diagnostic_masks_known_values_and_script_excerpt_without_losing_cause() {
        let context = MetadataContext { purpose: MetadataPurpose::RegisteredNames, distro: Some("Ubuntu"),
            private_values: &["fixture-secret", "/fixture-home"] };
        let input = "native error 51 fixture-secret /fixture-home\n+ invoke-secret fixture-secret\n+ CategoryInfo : denied\r\u{1b}";
        let safe = context.safe_stderr(input.as_bytes());
        assert!(safe.contains("native error 51") && safe.contains("CategoryInfo") && safe.contains("[source excerpt removed]"));
        assert!(!safe.contains("fixture-secret") && !safe.contains("/fixture-home") && !safe.contains('\n') && !safe.contains('\u{1b}'));
        let utf16: Vec<_> = "error 51".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(context.safe_stderr(&utf16).contains("error 51"));
        assert!(context.safe_stderr(&[0xff]).contains("undecodable"));
        assert_eq!(context.safe_stderr(&[]), "[empty]");
        assert!(context.failure_stdout(b"native error 51\0", &[]).contains("native error 51\\u{0}"));
        let wide_error: Vec<_> = "native error 51".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(context.failure_stdout(&wide_error, &[]).contains("native error 51"));
        for purpose in [MetadataPurpose::RegisteredNames, MetadataPurpose::RunningNames] {
            let context = MetadataContext::new(purpose, None);
            assert!(context.failure_stdout(b"native error 51\0", &[]).contains("native error 51\\u{0}"));
        }
        assert_eq!(context.failure_stdout(&[0xff, 0xfe, 0], &[]), "[private output withheld]");
        let input = b"a\0b\0fixture-secret";
        let safe = context.safe_stderr(input);
        let alias_units: Vec<_> = b"fixture-secret".chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
        let alias = String::from_utf16(&alias_units).unwrap();
        assert!(safe.contains("encoding ambiguous") && safe.contains("a\\u{0}b\\u{0}") && safe.contains("[private]"));
        assert!(!safe.contains("fixture-secret") && !safe.contains(&alias));
        let mut bom = vec![0xff, 0xfe];
        bom.extend("cause fixture-secret".encode_utf16().flat_map(u16::to_le_bytes));
        let safe = context.safe_stderr(&bom);
        assert!(safe.contains("cause") && safe.contains("[private]") && !safe.contains("fixture-secret"));
        let spans = private_byte_spans(b"zabcdx", &["abc".into(), "bcd".into(), "".into()]);
        assert_eq!(spans, [false, true, true, true, true, false]);
        let nonascii = MetadataContext { purpose: MetadataPurpose::RegisteredNames, distro: None, private_values: &["é"] };
        let safe = nonascii.safe_stderr("cause é".as_bytes());
        assert!(safe.contains("cause") && safe.contains("[private]") && !safe.contains('é'));
        assert_eq!(context.safe_text("None"), "None");
        let known = context.safe_text("native cause 91 fixture-secret");
        assert!(known.contains("native cause 91") && known.contains("[private]") && !known.contains("encoding ambiguous"));
        assert!(!known.contains("fixture-secret"));
    }
}
