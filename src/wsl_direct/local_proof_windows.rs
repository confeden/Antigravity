//! Explicit, finite loopback-only Windows half of the WSL local peer proof.

use super::{
    child_environment, registered_distributions_with_cancel, runtime_metadata, system_wsl_program,
    windows_installation::{self, CheckedPath, LocalRelayObservation, PackageAssets, PathKind, PathPurpose},
    ConsoleGuard, MetadataContext, MetadataPurpose, CANCEL, OWNER_OBSERVATION_CADENCE,
};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[path = "local_proof_wire.rs"]
mod wire;
use wire::{transcript, Role, BOOTSTRAP_LEN, BUDGET, KEY_LEN, NONCE_LEN, RELAY_ENVIRONMENT, RELAY_SOCKET, TAG_LEN};

pub(crate) const LOCAL_PROOF_FLAG: &str = "--wsl-local-proof-check";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
// The command text is fixed; path, expected digest and port are positional
// arguments. Only the verified helper receives the inherited proof stdin.
const EXEC_PROOF: &str = r#"set -eu
exec 3<"$1"
received=$(/usr/bin/sha256sum -b -- /proc/self/fd/3 </dev/null)
[ "$received" = "$2 */proc/self/fd/3" ] || exit 65
exec /proc/self/fd/3 "$3" "$4"
"#;
type Result<T> = std::result::Result<T, String>;

pub(crate) enum LocalProofOutcome {
    Verified,
    Failed(String),
    Cancelled,
    Unconfirmed(String),
}

enum PeerFailure {
    Failed(String),
    Cancelled,
}

impl From<&str> for PeerFailure {
    fn from(error: &str) -> Self { Self::Failed(error.into()) }
}

impl From<String> for PeerFailure {
    fn from(error: String) -> Self { Self::Failed(error) }
}

type PeerResult<T> = std::result::Result<T, PeerFailure>;

pub(crate) fn run_local_proof(mut args: impl Iterator<Item = OsString>) -> i32 {
    let result = (|| -> Result<()> {
        let distro = args.next().and_then(|value| value.into_string().ok())
            .filter(|name| !name.is_empty() && !name.chars().any(char::is_control))
            .ok_or("local WSL proof requires one exact distribution name")?;
        if args.next().is_some() {
            return Err("local WSL proof received an unexpected argument".into());
        }
        let _console = ConsoleGuard::install()?;
        // This line is issued before any actor is acquired. No terminal
        // result is printed while a native child is still owned.
        eprintln!("WSL local proof started; cancellation retains any pending child until exit.");
        let saved = crate::settings::saved_local_wsl_intent_sha256(&crate::settings::Settings::load())
            .map_err(|_| "saved WSL selection is unavailable")?;
        match receive_local_proof(&saved, &distro, &CANCEL) {
            LocalProofOutcome::Verified => Ok(()),
            LocalProofOutcome::Cancelled => Err("local proof cancelled".into()),
            LocalProofOutcome::Failed(error) | LocalProofOutcome::Unconfirmed(error) => Err(error),
        }
    })();
    match result {
        Ok(()) => {
            println!("WSL_LOCAL_PROOF_V1 VERIFIED");
            0
        }
        Err(error) => {
            eprintln!("WSL local proof: {error}");
            1
        }
    }
}

pub(crate) fn receive_local_proof(saved: &[u8; 32], distro: &str, cancelled: &AtomicBool) -> LocalProofOutcome {
    let unconfirmed = |error| {
        if cancelled.load(Ordering::SeqCst) { LocalProofOutcome::Cancelled }
        else { LocalProofOutcome::Unconfirmed(error) }
    };
    if cancelled.load(Ordering::SeqCst) {
        return LocalProofOutcome::Cancelled;
    }
    let admission = (|| -> Result<_> {
        let relay_requested = check_selection(saved, distro)?;
        require_running(distro, cancelled)?;
        let wsl = system_wsl_program().map_err(|_| "system WSL executable could not be received")?;
        require_mirrored(&wsl, distro, cancelled)?;
        let source = std::env::current_exe().map_err(|_| "current Windows package path unavailable")?;
        let host = CheckedPath::open(&source, PathKind::File, PathPurpose::Executable)
            .map_err(|_| "Windows package image could not be received")?;
        let assets = PackageAssets::receive(&host, option_env!("AG_WSL_EXPECTED_HELPER_SHA256"))
            .map_err(|_| "sibling WSL proof package could not be verified")?;
        let launcher = receive_guest_launcher(&wsl, distro, &assets, cancelled)?;
        check_selection(saved, distro)?;
        require_running(distro, cancelled)?;
        wsl.recheck().map_err(|_| "system WSL executable changed")?;
        assets.recheck().map_err(|_| "sibling WSL proof package changed")?;
        Ok((wsl, host, assets, launcher, relay_requested))
    })();
    let (wsl, host, assets, launcher, relay_requested) = match admission {
        Ok(inputs) => inputs,
        Err(error) => return unconfirmed(error),
    };
    if cancelled.load(Ordering::SeqCst) {
        return LocalProofOutcome::Cancelled;
    }
    let relay = relay_requested.then(|| {
        // Budget both owner observations and the peer exchange between them.
        let deadline = Instant::now() + windows_installation::DESKTOP_RELAY_OBSERVATION_BUDGET * 2 + BUDGET;
        (deadline, observe_proof_relay(cancelled, deadline))
    });
    let before = relay.as_ref().map(|(_, before)| before);
    let peer_deadline = match admit_local_peer(relay.as_ref(), Instant::now()) {
        Ok(deadline) => deadline,
        Err(error) => return unconfirmed(append_relay_error(error, "до обмена", before)),
    };
    match run_peer(wsl.as_path(), distro, &launcher, assets.helper_digest(), peer_deadline, cancelled) {
        Ok(()) => {},
        Err(PeerFailure::Cancelled) => return LocalProofOutcome::Cancelled,
        Err(PeerFailure::Failed(error)) => {
            return LocalProofOutcome::Failed(append_relay_error(error, "до обмена", before));
        }
    }
    let readback = (|| -> Result<()> {
        wsl.recheck().map_err(|_| "system WSL executable changed after proof")?;
        host.recheck().map_err(|_| "Windows package image changed after proof")?;
        assets.recheck().map_err(|_| "sibling WSL proof package changed after proof")?;
        check_selection(saved, distro)?;
        require_running(distro, cancelled)?;
        require_mirrored(&wsl, distro, cancelled)
    })();
    match readback {
        Ok(()) if cancelled.load(Ordering::SeqCst) => LocalProofOutcome::Cancelled,
        Ok(()) => {
            if let Some((deadline, before)) = relay {
                let after = observe_proof_relay(cancelled, deadline);
                if cancelled.load(Ordering::SeqCst) {
                    return LocalProofOutcome::Cancelled;
                }
                if let Err(error) = check_same_relay(before, after) {
                    return LocalProofOutcome::Unconfirmed(error);
                }
            }
            LocalProofOutcome::Verified
        },
        Err(error) => unconfirmed(append_relay_error(error, "до обмена", before)),
    }
}

enum ProofRelayFailure {
    OwnerUnconfirmed,
    WindowEnded { cancelled: bool, owner_unconfirmed: bool },
}

impl ProofRelayFailure {
    fn detail(&self) -> &'static str {
        match self {
            Self::OwnerUnconfirmed => "владелец локального relay не подтверждён",
            Self::WindowEnded { cancelled: true, owner_unconfirmed: false } => "наблюдение владельца отменено",
            Self::WindowEnded { cancelled: true, owner_unconfirmed: true } => "наблюдение отменено, владелец не подтверждён",
            Self::WindowEnded { cancelled: false, owner_unconfirmed: false } => "истёк срок наблюдения владельца",
            Self::WindowEnded { cancelled: false, owner_unconfirmed: true } => "истёк срок наблюдения, владелец не подтверждён",
        }
    }
}

type ProofRelayObservation = std::result::Result<Option<LocalRelayObservation>, ProofRelayFailure>;

fn relay_observation_deadline(shared: Instant, now: Instant) -> Instant {
    shared.min(now + windows_installation::DESKTOP_RELAY_OBSERVATION_BUDGET)
}

fn admit_local_peer(relay: Option<&(Instant, ProofRelayObservation)>, now: Instant) -> Result<Instant> {
    let deadline = now + BUDGET;
    if let Some((shared, before)) = relay {
        if matches!(before, Err(ProofRelayFailure::WindowEnded { .. })) {
            return Err("Локальный обмен не начат после завершения окна наблюдения владельца relay.".into());
        }
        if deadline > *shared {
            return Err("Локальный обмен не начат: оставшегося срока недостаточно для полного бюджета обмена.".into());
        }
    }
    Ok(deadline)
}

fn observe_proof_relay(cancelled: &AtomicBool, shared: Instant) -> ProofRelayObservation {
    let deadline = relay_observation_deadline(shared, Instant::now());
    proof_relay_window(deadline, cancelled, false)?;
    let observed = windows_installation::observe_wsl_desktop_relay_until(cancelled, deadline);
    finish_proof_relay_observation(observed, deadline, cancelled)
}

fn proof_relay_window(deadline: Instant, cancelled: &AtomicBool, owner_unconfirmed: bool)
    -> std::result::Result<(), ProofRelayFailure> {
    remaining(deadline, cancelled).map(|_| ()).map_err(|failure| ProofRelayFailure::WindowEnded {
        cancelled: matches!(failure, PeerFailure::Cancelled), owner_unconfirmed,
    })
}

fn finish_proof_relay_observation(observed: Result<Option<LocalRelayObservation>>,
    deadline: Instant, cancelled: &AtomicBool) -> ProofRelayObservation {
    proof_relay_window(deadline, cancelled, observed.is_err())?;
    // Owner errors may include private paths. Keep their failure category
    // and stage at this boundary without rendering the original string.
    observed.map_err(|_| ProofRelayFailure::OwnerUnconfirmed)
}

fn append_relay_error(error: String, phase: &str, observation: Option<&ProofRelayObservation>) -> String {
    match observation {
        Some(Err(cause)) => format!("{error} ({phase}: {})", cause.detail()),
        _ => error,
    }
}

fn check_same_relay(
    before: ProofRelayObservation,
    after: ProofRelayObservation,
) -> Result<()> {
    match (&before, &after) {
        (Ok(Some(before)), Ok(Some(after))) if before == after => Ok(()),
        (Ok(Some(_)), Ok(Some(_))) => Err("Обмен с WSL подтверждён, но экземпляр локального relay Windows изменился.".into()),
        (Err(_), _) | (_, Err(_)) => {
            let error = "Обмен с WSL подтверждён, но проверка владельца локального relay Windows недоступна.".into();
            let error = append_relay_error(error, "до обмена", Some(&before));
            Err(append_relay_error(error, "после обмена", Some(&after)))
        }
        _ => Err("Обмен с WSL подтверждён, но локальный relay Windows не был обнаружен до или после проверки.".into()),
    }
}

#[cfg(test)]
#[test]
fn local_proof_observation_rechecks_the_budget_and_cancellation_after_receipt() {
    let cancellation = AtomicBool::new(false);
    let live = Instant::now() + BUDGET;
    assert!(finish_proof_relay_observation(Ok(None), live, &cancellation).is_ok());

    let expired = Instant::now();
    let late = finish_proof_relay_observation(Ok(None), expired, &cancellation).err().unwrap();
    assert!(matches!(late, ProofRelayFailure::WindowEnded { cancelled: false, owner_unconfirmed: false }));
    let late_failure = finish_proof_relay_observation(Err("owner observation failed".into()), expired,
        &cancellation).err().unwrap();
    assert!(matches!(late_failure, ProofRelayFailure::WindowEnded { cancelled: false, owner_unconfirmed: true }));

    cancellation.store(true, Ordering::SeqCst);
    let cancelled = finish_proof_relay_observation(Ok(None), live, &cancellation).err().unwrap();
    assert!(matches!(cancelled, ProofRelayFailure::WindowEnded { cancelled: true, owner_unconfirmed: false }));
}

#[cfg(test)]
#[test]
fn local_proof_does_not_admit_peer_after_observation_expiry_or_without_full_budget() {
    let now = Instant::now();
    let owner_budget = windows_installation::DESKTOP_RELAY_OBSERVATION_BUDGET;
    let shared = now + owner_budget * 2 + BUDGET;
    assert_eq!(relay_observation_deadline(shared, now), now + owner_budget);
    assert_eq!(relay_observation_deadline(now, now), now);

    let expired = finish_proof_relay_observation(Ok(None), now, &AtomicBool::new(false));
    assert!(admit_local_peer(Some(&(shared, expired)), now).is_err());
    assert!(admit_local_peer(Some(&(now + BUDGET - Duration::from_millis(1), Ok(None))), now).is_err());
    let timely = (shared, Err(ProofRelayFailure::OwnerUnconfirmed));
    assert_eq!(admit_local_peer(Some(&timely), now).unwrap(), now + BUDGET);
    assert_eq!(admit_local_peer(None, now).unwrap(), now + BUDGET);
}

#[cfg(test)]
#[test]
fn local_proof_preserves_both_relay_failure_stages_without_owner_paths() {
    let cancellation = AtomicBool::new(false);
    let deadline = Instant::now() + BUDGET;
    let before = finish_proof_relay_observation(Err(r"open E:\outside-fixture\relay.dll".into()), deadline, &cancellation);
    let after = finish_proof_relay_observation(Err(r"open \\fixture-host\private-share\relay.dll".into()), deadline, &cancellation);
    let failure = check_same_relay(before, after).unwrap_err();
    assert!(failure.contains("до обмена: владелец локального relay не подтверждён"));
    assert!(failure.contains("после обмена: владелец локального relay не подтверждён"));
    assert!(!failure.contains("outside-fixture") && !failure.contains("private-share"));
    assert!(check_same_relay(Ok(None), Ok(None)).is_err());
}

fn check_selection(saved: &[u8; 32], distro: &str) -> Result<bool> {
    let settings = crate::settings::receive_saved_intent(saved)
        .map_err(|_| "saved WSL selection changed or is unreadable")?;
    let selected = settings.wsl.as_ref().filter(|selection| selection.enabled)
        .ok_or("WSL selection is not enabled in saved settings")?;
    if selected.distros.iter().filter(|name| *name == distro).count() != 1 {
        return Err("distribution is not uniquely selected in saved settings".into());
    }
    Ok(crate::ops::routes_want_relay(&settings))
}

fn require_running(distro: &str, cancelled: &AtomicBool) -> Result<()> {
    let registrations = registered_distributions_with_cancel(cancelled)
        .map_err(|_| "current WSL registrations could not be received")?;
    let mut matches = registrations.iter().filter(|row| row.name == distro);
    if matches.next().and_then(|row| row.running) != Some(true) || matches.next().is_some() {
        return Err("the exact selected WSL distribution is not confirmed running".into());
    }
    Ok(())
}

fn guest_metadata(
    wsl: &CheckedPath,
    distro: &str,
    command: Command,
    purpose: MetadataPurpose,
    cancelled: &AtomicBool,
) -> Result<String> {
    runtime_metadata(wsl, command, cancelled, true,
        MetadataContext::new(purpose, Some(distro)))
        .map_err(|_| "private WSL metadata query failed".into())
}

fn require_mirrored(wsl: &CheckedPath, distro: &str, cancelled: &AtomicBool) -> Result<()> {
    if !mirrored_network_mode(wsl, distro, cancelled)? {
        return Err("selected distribution is not in verified mirrored networking mode".into());
    }
    Ok(())
}

pub(crate) fn mirrored_network_mode(wsl: &CheckedPath, distro: &str, cancelled: &AtomicBool) -> Result<bool> {
    let mut mode = Command::new(wsl.as_path());
    mode.args(["-d", distro, "--exec", "/usr/bin/wslinfo", "--networking-mode"]);
    let output = guest_metadata(wsl, distro, mode, MetadataPurpose::GuestNetworkContext, cancelled)?;
    Ok(output.trim_end_matches(['\r', '\n']) == "mirrored")
}

fn receive_guest_launcher(wsl: &CheckedPath, distro: &str, assets: &PackageAssets, cancelled: &AtomicBool) -> Result<String> {
    let mut translate = Command::new(wsl.as_path());
    translate.args(["-d", distro, "--exec", "/usr/bin/wslpath", "-a", "--"]).arg(assets.helper_path());
    let guest = guest_metadata(wsl, distro, translate, MetadataPurpose::HelperPath, cancelled)?;
    let guest = guest.trim_end_matches(['\r', '\n']);
    if !child_environment::valid_launcher(guest) || !guest.ends_with("/ag_wsl_launch") {
        return Err("guest helper path is not an exact regular package leaf".into());
    }
    let mut back = Command::new(wsl.as_path());
    back.args(["-d", distro, "--exec", "/usr/bin/wslpath", "-a", "-w", "--", guest]);
    let windows = guest_metadata(wsl, distro, back, MetadataPurpose::HelperPath, cancelled)?;
    let windows = windows.trim_end_matches(['\r', '\n']);
    if windows.chars().any(char::is_control) || !windows_installation::same_windows_path(
        Path::new(windows), assets.helper_path(),
    ).map_err(|_| "translated helper identity unavailable")? {
        return Err("guest helper path did not resolve back to its pinned Windows package".into());
    }
    Ok(guest.to_owned())
}

pub(crate) fn recheck_desktop_relay(expected: &LocalRelayObservation, cancel: &AtomicBool) -> Result<()> {
    recheck_desktop_relay_until(expected, cancel, Instant::now() + BUDGET)
}

fn recheck_desktop_relay_until(expected: &LocalRelayObservation, cancel: &AtomicBool, deadline: Instant) -> Result<()> {
    relay_probe_remaining(deadline, cancel)?;
    if windows_installation::observe_wsl_desktop_relay_until(cancel, deadline)?.as_ref() != Some(expected) {
        return Err("confirmed Desktop relay listener changed".into());
    }
    Ok(())
}

/// Prove the accepted Windows endpoint of the same held guest socket before
/// allowing a fixed OPTIONS request. This cannot reserve later guest sockets.
pub(crate) fn verify_desktop_relay(wsl: &CheckedPath, distro: &str, assets: &PackageAssets,
    expected: &LocalRelayObservation, cancelled: &AtomicBool) -> Result<()> {
    let (endpoint, relay_pid) = expected.desktop_endpoint().ok_or("existing Desktop relay is not qualified")?;
    require_mirrored(wsl, distro, cancelled)?;
    recheck_desktop_relay(expected, cancelled)?;
    wsl.recheck()?;
    assets.recheck()?;
    let launcher = receive_guest_launcher(wsl, distro, assets, cancelled)?;
    let inherited = std::env::vars_os().collect::<Vec<_>>();
    let environment = child_environment::plan_desktop_relay_environment(&inherited, endpoint)
        .map_err(|_| "Desktop relay child environment conflicts with the qualified endpoint")?;
    let deadline = Instant::now() + BUDGET;
    if cancelled.load(Ordering::SeqCst) { return Err("Cancelled: Desktop relay loopback proof".into()); }
    let mut child = Command::new(wsl.as_path())
        .args(["-d", distro, "--exec", "/bin/sh", "-c", EXEC_PROOF, "ag-wsl-proof-exec",
            &launcher, assets.helper_digest(), "--wsl-desktop-relay-proof"])
        .env_clear().envs(environment.environment().iter().cloned())
        .arg(endpoint.port().to_string()).creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()
        .map_err(|_| "Desktop relay probe child could not start")?;
    let mut input = child.stdin.take();
    let mut output = child.stdout.take();
    let probe = (|| -> Result<()> {
        let input = input.as_mut().ok_or("Desktop relay private control pipe unavailable")?;
        let output = output.as_mut().ok_or("Desktop relay private receipt pipe unavailable")?;
        let mut ready = [0; 6];
        loop {
            let delay = relay_probe_remaining(deadline, cancelled)?;
            let mut available = 0;
            let ok = unsafe { windows_sys::Win32::System::Pipes::PeekNamedPipe(output.as_raw_handle(),
                std::ptr::null_mut(), 0, std::ptr::null_mut(), &mut available, std::ptr::null_mut()) };
            if ok == 0 { return Err("Desktop relay private receipt pipe failed".into()); }
            if available > ready.len() as u32 { return Err("Desktop relay tuple record exceeded its schema".into()); }
            if available == ready.len() as u32 { break; }
            if child.try_wait().map_err(|_| "Desktop relay probe child observation failed")?.is_some() {
                return Err("Desktop relay probe ended before receiving a held socket".into());
            }
            thread::sleep(delay.min(OWNER_OBSERVATION_CADENCE));
        }
        output.read_exact(&mut ready).map_err(|_| "Desktop relay private tuple receipt failed")?;
        let remote = decode_relay_socket(ready, endpoint)?;
        loop {
            let delay = relay_probe_remaining(deadline, cancelled)?;
            match crate::portcheck::tcp_established_owner(endpoint, remote)? {
                Some(pid) if pid == relay_pid => break,
                Some(_) => return Err("selected guest socket is owned by a different Windows process".into()),
                None => thread::sleep(delay.min(OWNER_OBSERVATION_CADENCE)),
            }
        }
        recheck_desktop_relay_until(expected, cancelled, deadline)?;
        if crate::portcheck::tcp_established_owner(endpoint, remote)? != Some(relay_pid) {
            return Err("selected guest socket owner changed before local proof".into());
        }
        relay_probe_remaining(deadline, cancelled)?;
        input.write_all(&[1]).map_err(|_| "Desktop relay private proof command failed".into())
    })();
    // Closing the only control writer releases a silent guest on every error.
    // A started helper has a deadline, but the Windows carrier stays owned
    // until its actual exit even if it exceeds that deadline.
    drop(input);
    drop(output);
    let mut observation_failed = false;
    let exit = loop {
        match child.try_wait() {
            Ok(Some(exit)) => break exit,
            Ok(None) => {},
            Err(_) => observation_failed = true,
        }
        thread::sleep(OWNER_OBSERVATION_CADENCE);
    };
    if let Err(error) = probe {
        return Err(format!("{error}; Desktop relay probe child exit={exit}"));
    }
    if observation_failed || !exit.success() {
        return Err(format!("Desktop relay did not confirm the expected same-socket response; child exit={exit}"));
    }
    relay_probe_remaining(deadline, cancelled)?;
    assets.recheck()?;
    require_mirrored(wsl, distro, cancelled)?;
    recheck_desktop_relay_until(expected, cancelled, deadline)?;
    relay_probe_remaining(deadline, cancelled).map(|_| ())
}

fn relay_probe_remaining(deadline: Instant, cancelled: &AtomicBool) -> Result<Duration> {
    if cancelled.load(Ordering::SeqCst) { return Err("Cancelled: Desktop relay loopback proof".into()); }
    deadline.checked_duration_since(Instant::now()).filter(|duration| !duration.is_zero())
        .ok_or_else(|| "Desktop relay loopback proof timed out".into())
}

fn decode_relay_socket(record: [u8; 6], endpoint: SocketAddrV4) -> Result<SocketAddrV4> {
    if record[..4] == RELAY_ENVIRONMENT && record[4] == 0 {
        return Err(match record[5] {
            1 => "Desktop relay address differs in the actual WSL child environment",
            2 => "NO_PROXY bypasses the Desktop relay for a configured Antigravity host in WSL",
            3 => "NO_PROXY encoding is unconfirmed in the actual WSL child environment",
            _ => "Desktop relay environment result is outside its schema",
        }.into());
    }
    let port = u16::from_be_bytes([record[4], record[5]]);
    if record[..4] != RELAY_SOCKET || port == 0 || port == endpoint.port() {
        return Err("Desktop relay tuple receipt is invalid".into());
    }
    Ok(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
}

#[cfg(test)]
#[test]
fn desktop_relay_control_tuple_rejects_foreign_and_degenerate_records() {
    let endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53129);
    let mut record = *b"AGR1\x12\x34";
    assert_eq!(decode_relay_socket(record, endpoint).unwrap().port(), 0x1234);
    record[4..].copy_from_slice(&endpoint.port().to_be_bytes());
    assert!(decode_relay_socket(record, endpoint).is_err());
    record[4..].copy_from_slice(&0u16.to_be_bytes());
    assert!(decode_relay_socket(record, endpoint).is_err());
    assert!(decode_relay_socket(*b"BAD1\x12\x34", endpoint).is_err());
    assert!(decode_relay_socket(*b"AGE1\0\x02", endpoint).unwrap_err().contains("NO_PROXY bypasses"));
}

fn run_peer(wsl: &Path, distro: &str, launcher: &str, expected_digest: &str,
    deadline: Instant, cancelled: &AtomicBool) -> PeerResult<()> {
    remaining(deadline, cancelled)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| "private Windows loopback listener unavailable")?;
    listener.set_nonblocking(true).map_err(|_| "private listener mode unavailable")?;
    let port = listener.local_addr().map_err(|_| "private listener address unavailable")?.port();
    let mut bootstrap = [0; BOOTSTRAP_LEN];
    SystemRandom::new().fill(&mut bootstrap).map_err(|_| "proof entropy unavailable")?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &bootstrap[..KEY_LEN]);
    let session = bootstrap[KEY_LEN..].to_vec();
    let closing = AtomicBool::new(false);
    let mut command = Command::new(wsl);
    command.args(["-d", distro, "--exec", "/bin/sh", "-c", EXEC_PROOF, "ag-wsl-proof-exec",
        launcher, expected_digest, "--wsl-local-proof"])
        .arg(port.to_string()).creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    thread::scope(|scope| {
        let guest_closing = &closing;
        let worker = thread::Builder::new().name("wsl-local-proof-child".into())
            .spawn_scoped(scope, move || receive_guest(command, bootstrap, deadline, guest_closing, cancelled))
            .map_err(|_| "native proof child owner could not start")?;
        let protocol = (|| {
            let mut stream = loop {
                let delay = remaining(deadline, cancelled)?;
                if worker.is_finished() {
                    return Err("native proof child exited before connecting".into());
                }
                match listener.accept() {
                    Ok((stream, peer)) if peer.ip() == Ipv4Addr::LOCALHOST => break stream,
                    Ok(_) => return Err("a non-loopback peer contacted the proof endpoint".into()),
                    Err(error) if retry(&error) => thread::sleep(delay.min(OWNER_OBSERVATION_CADENCE)),
                    Err(_) => return Err("private proof listener failed".into()),
                }
            };
            host_handshake(&mut stream, deadline, port, &key, &session, cancelled)
        })();
        closing.store(true, Ordering::SeqCst);
        drop(listener);
        // The task retains a late Windows spawn or unsettled child even after
        // the protocol budget. The controller receives only the joined result.
        let child = worker.join().unwrap_or_else(|_| Err("native proof child owner failed".into()));
        match (protocol, child) {
            (Err(PeerFailure::Failed(first)), Err(PeerFailure::Failed(child))) => Err(format!("{first}; {child}").into()),
            (Err(PeerFailure::Failed(first)), Ok(exit)) => Err(format!("{first}; native child exit={exit}").into()),
            (Err(first), _) => Err(first),
            (Ok(()), result) => {
                let exit = result?;
                if !exit.success() {
                    return Err(format!("native proof child exited unsuccessfully: {exit}").into());
                }
                remaining(deadline, cancelled).map(|_| ())
            }
        }
    })
}

fn receive_guest(
    mut command: Command,
    bootstrap: [u8; BOOTSTRAP_LEN],
    deadline: Instant,
    closing: &AtomicBool,
    cancelled: &AtomicBool,
) -> PeerResult<ExitStatus> {
    remaining(deadline, cancelled)?;
    if closing.load(Ordering::SeqCst) {
        return Err("native proof launch was closed".into());
    }
    let mut child = command.spawn().map_err(|_| "native proof child could not start")?;
    let input = (|| -> PeerResult<()> {
        let mut stdin = child.stdin.take().ok_or("private proof stdin unavailable")?;
        remaining(deadline, cancelled)?;
        if closing.load(Ordering::SeqCst) {
            return Err("native proof bootstrap was closed".into());
        }
        stdin.write_all(&bootstrap).map_err(|_| "private proof bootstrap delivery failed".into())
    })();
    // The only pipe has been released on every path. A started helper has
    // an absolute deadline; an unreceived carrier remains with this owner.
    let mut observation_failed = false;
    loop {
        match child.try_wait() {
            Ok(Some(exit)) => {
                match input {
                    Ok(()) => {},
                    Err(PeerFailure::Failed(error)) => return Err(format!("{error}; native child exit={exit}").into()),
                    Err(PeerFailure::Cancelled) => return Err(PeerFailure::Cancelled),
                }
                if observation_failed {
                    return Err(format!("native proof child observation failed before exit={exit}").into());
                }
                return Ok(exit);
            }
            Ok(None) => {},
            Err(_) => observation_failed = true,
        }
        thread::sleep(OWNER_OBSERVATION_CADENCE);
    }
}

fn host_handshake(
    stream: &mut TcpStream,
    deadline: Instant,
    port: u16,
    key: &hmac::Key,
    session: &[u8],
    cancelled: &AtomicBool,
) -> PeerResult<()> {
    let mut guest_nonce = [0; NONCE_LEN];
    receive_record(stream, &mut guest_nonce, deadline, cancelled)?;
    let mut host_nonce = [0; NONCE_LEN];
    SystemRandom::new().fill(&mut host_nonce).map_err(|_| "host proof nonce unavailable")?;
    let host_tag = hmac::sign(key, &transcript(Role::Host, port, session, &guest_nonce, &host_nonce));
    let mut response = [0; NONCE_LEN + TAG_LEN];
    response[..NONCE_LEN].copy_from_slice(&host_nonce);
    response[NONCE_LEN..].copy_from_slice(host_tag.as_ref());
    send_record(stream, &response, deadline, cancelled)?;
    let mut guest_tag = [0; TAG_LEN];
    receive_record(stream, &mut guest_tag, deadline, cancelled)?;
    hmac::verify(key, &transcript(Role::Guest, port, session, &guest_nonce, &host_nonce), &guest_tag)
        .map_err(|_| "local WSL peer authentication failed")?;
    let accept = hmac::sign(key, &transcript(Role::Accept, port, session, &guest_nonce, &host_nonce));
    send_record(stream, accept.as_ref(), deadline, cancelled)
}

fn remaining(deadline: Instant, cancelled: &AtomicBool) -> PeerResult<Duration> {
    if cancelled.load(Ordering::SeqCst) {
        return Err(PeerFailure::Cancelled);
    }
    deadline.checked_duration_since(Instant::now()).filter(|duration| !duration.is_zero())
        .ok_or_else(|| "local proof deadline expired".into())
}

fn retry(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

fn receive_record(stream: &mut TcpStream, mut record: &mut [u8], deadline: Instant, cancelled: &AtomicBool) -> PeerResult<()> {
    while !record.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline, cancelled)?.min(OWNER_OBSERVATION_CADENCE)))
            .map_err(|_| "local proof read unavailable")?;
        match stream.read(record) {
            Ok(0) => return Err("local peer record truncated".into()),
            Ok(count) => record = &mut record[count..],
            Err(error) if retry(&error) => {},
            Err(_) => return Err("local proof read failed".into()),
        }
    }
    remaining(deadline, cancelled).map(|_| ())
}

fn send_record(stream: &mut TcpStream, mut record: &[u8], deadline: Instant, cancelled: &AtomicBool) -> PeerResult<()> {
    while !record.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline, cancelled)?.min(OWNER_OBSERVATION_CADENCE)))
            .map_err(|_| "local proof write unavailable")?;
        match stream.write(record) {
            Ok(0) => return Err("local peer stopped receiving".into()),
            Ok(count) => record = &record[count..],
            Err(error) if retry(&error) => {},
            Err(_) => return Err("local proof write failed".into()),
        }
    }
    remaining(deadline, cancelled).map(|_| ())
}
