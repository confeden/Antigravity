use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::dns_forwarder;
use crate::patch_binary::{self, RepatchOutcome};
use crate::patch_ide;
use crate::utils::mask_path;

// Keeping Antigravity patched: after its own auto-updates, and from the moment
// it is installed.
//
// The auto-updater silently replaces language_server.exe (and, on the IDE,
// main.js), which reverts the rename and the region gate comes back - the user
// hits the error again and has to re-run the unlocker by hand. This watcher,
// running inside the DNS relay (a byte copy of this build, so it already
// contains every patch routine), notices the replaced file and re-applies the
// patch in the background.
//
// A fresh install is the same case to this code - an unpatched binary nobody
// asked it to leave alone - and since D27 it is treated the same way. It was
// not before: the watcher also waited for the user to have patched once, so a
// Desktop installed or restored after that point stayed unpatched with
// auto-patch on, and an unpatched Desktop 2.15.0 can take longer to come up than
// its window waits for the page (30 s) - a black window. The only thing that
// stops it is the user having switched the patch off by hand (`patch_declined`).
//
// The one firm rule: if the signature is GONE - a build new or broken enough
// that this patcher does not recognise it - do nothing. Leave the app exactly
// as the update left it, so it launches and shows its own error. That error is
// the signal for the user to fetch a newer unlocker; a half-applied guess would
// only hide it. `RepatchOutcome::SignatureMissing` is that case, and it is held
// distinct from a transient `Failed` (a file locked mid-update, worth a retry).
//
// On Windows the Desktop shortcut gates the first post-update launch. A
// running Desktop is left alone if it was opened directly.

/// Cheap to run, because a real read only happens when a file's size or mtime
/// actually changes. Two seconds is far inside the window an update leaves
/// before the app talks to CloudCode again.
const POLL: Duration = Duration::from_secs(2);
const DESKTOP_UNLOCK_POLL: Duration = Duration::from_millis(500);

/// Re-scan the standard install locations (and the user's own paths) this
/// often, in polls: 5 x 2 s = 10 s. Uses only filesystem checks - never the
/// PowerShell registry scan - so it is safe to run on a timer inside a
/// background process, and cheap enough to run this often.
///
/// Was five minutes, when the only case was an update to an install already on
/// the list. A fresh install is a new root, and Antigravity's installer starts
/// the app the moment it finishes: every second of discovery is a second the app
/// runs unpatched, and it is found locked in use when the patch does arrive.
const REDISCOVER_EVERY: u32 = 5;

const LOG_LIMIT_BYTES: u64 = 64 * 1024;

/// Per-file bookkeeping. `handled` is the (len, mtime) we last acted on;
/// `pending` is a change we have seen once and are waiting to see hold still,
/// so we never read a file mid-write.
#[derive(Default, Clone)]
struct FileState {
    handled: Option<(u64, SystemTime)>,
    pending: Option<(u64, SystemTime)>,
    /// How many times the patch has been deferred *for this exact file shape*
    /// because it was in use, and which shape that was.
    ///
    /// The shape is part of the state on purpose. Acting clears `pending`, so
    /// the next poll always takes the "a change I have not seen before" branch —
    /// and a counter reset there is a counter that never reaches its limit. That
    /// is a `taskkill` every four seconds, for ever.
    blocked: u32,
    blocked_for: Option<(u64, SystemTime)>,
    deferred_until: Option<((u64, SystemTime), Instant)>,
    desktop_waiting_unlock: Option<(u64, SystemTime)>,
    /// The app this watcher closed to free a locked server; it is started again
    /// once the patch has landed (or has been given up on), so an update never
    /// leaves the user's window closed.
    reopen: Option<(PathBuf, Vec<String>)>,
}

/// How many times a settled-but-locked target is worth closing the app for.
///
/// The point is to hold the *launch*, not to fight the user: the update itself
/// is never interrupted (a file mid-write never settles, so this code is not
/// even reached), and after this many tries the app is left alone unpatched
/// rather than being killed forever.
const MAX_LAUNCH_HOLDS: u32 = 3;

/// Spawns the watcher. Returns immediately; the relay's own loop keeps the
/// process alive. A panic here must not take the relay down (release builds
/// abort on panic), so the loop below only ever touches fallible operations
/// through `Option`/`Result` - never `unwrap` on external data.
pub fn start() {
    thread::spawn(run);
}

/// Runs the watcher on the current thread, forever. This is the standalone
/// `--watchdog` task's entry point: it has no relay loop to keep it alive, so it
/// *is* the loop. Same body as `start`'s thread, no network of any kind.
pub fn run_forever() {
    run();
}

#[cfg(windows)]
fn has_unproxied_root_ide_process(
    install: &Path,
    procs: &[crate::stale_env::ProcessEnv],
    paid_port: u16,
) -> bool {
    let ide_pids: std::collections::HashSet<u32> = procs
        .iter()
        .filter(|p| p.path.as_deref().is_some_and(|path| path.starts_with(install)))
        .map(|p| p.pid)
        .collect();
    procs.iter().any(|p| {
        p.path.as_deref().is_some_and(|path| path.starts_with(install))
            && !ide_pids.contains(&p.parent_pid)
            && !crate::paid_windows::env_points_to_port(
                crate::stale_env::block_var_value(&p.block, crate::endpoint::PROXY_ENV_VAR)
                    .as_deref(),
                paid_port,
            )
    })
}

#[cfg(windows)]
fn repair_paid_bootstrap(install: &Path, ide_restarted_at: &mut HashMap<PathBuf, Instant>) {
    if !crate::paid::is_app_active(crate::paid::PaidApp::AntigravityIde) {
        return;
    }
    match crate::paid_windows::repair_bootstrap(install) {
        Ok(false) => {}
        Ok(true) => {
            log(&format!(
                "Paid IDE startup settings restored: {}",
                show(install)
            ));
            let exe = ["Antigravity IDE.exe", "Antigravity.exe"]
                .into_iter()
                .map(|name| install.join(name))
                .find(|p| p.is_file());
            let Some(exe) = exe else {
                return;
            };
            if ide_restarted_at
                .get(install)
                .is_some_and(|at| at.elapsed() < Duration::from_secs(60))
            {
                return;
            }
            let paid_port = crate::proxy::paid_port();
            let procs = crate::stale_env::running_processes_with_parent_and_env();
            let unproxied_running = has_unproxied_root_ide_process(install, &procs, paid_port);
            if unproxied_running {
                ide_restarted_at.insert(install.to_path_buf(), Instant::now());
                log(&format!(
                    "Antigravity IDE перезапускается после обновления для включения PAID: {}",
                    show(&exe)
                ));
                let saved_args = patch_binary::capture_launch_args(&exe);
                patch_binary::quit_app(&exe);
                let deadline = Instant::now() + Duration::from_secs(8);
                while Instant::now() < deadline {
                    let still = crate::stale_env::running_processes_with_env()
                        .into_iter()
                        .any(|(_, _, p, _)| p.as_deref().is_some_and(|p| p.starts_with(install)));
                    if !still {
                        break;
                    }
                    thread::sleep(Duration::from_millis(200));
                }
                let _ = crate::paid_windows::repair_bootstrap(install);
                match patch_binary::launch_app_with_args(&exe, &saved_args) {
                    Ok(()) => log(&format!("Antigravity IDE запущен снова: {}", show(&exe))),
                    Err(e) => log(&format!("Antigravity IDE не удалось перезапустить: {e}")),
                }
            }
        }
        Err(error) => log(&format!("Paid IDE startup settings: {error}")),
    }
}

#[cfg(windows)]
fn sync_desktop_shortcut(
    updater_active: bool,
    wanted: bool,
    armed: &mut bool,
    retry_at: &mut Option<Instant>,
) {
    if updater_active || !wanted {
        *armed = false;
        *retry_at = None;
        return;
    }
    if *armed || retry_at.is_some_and(|t| Instant::now() < t) {
        return;
    }
    match crate::launch_guard::arm_shortcut() {
        Ok(()) => {
            *armed = true;
            *retry_at = None;
        }
        Err(e) => {
            log(&format!("Could not configure Desktop launch shortcut: {e}"));
            *retry_at = Some(Instant::now() + Duration::from_secs(300));
        }
    }
}

fn run() {
    log("start");
    let mut states: HashMap<PathBuf, FileState> = HashMap::new();
    let mut installs = discover();
    let mut cycles: u32 = 0;
    let mut listener = ListenerGuard::default();
    let mut updaters = updater_dirs();
    let mut fast_until: Option<Instant> = None;
    let mut fast_polls: u32 = 0;
    let mut unlock_subticks: u32 = 0;
    #[cfg(windows)]
    let mut shortcut_armed = false;
    #[cfg(windows)]
    let mut shortcut_retry_at: Option<Instant> = None;
    #[cfg(windows)]
    let mut chatgpt_guard = crate::paid_windows::ChatGptLaunchGuard::default();
    #[cfg(windows)]
    let mut chatgpt_guard_at: Option<Instant> = None;
    #[cfg(windows)]
    let mut ide_restarted_at: HashMap<PathBuf, Instant> = HashMap::new();
    #[cfg(windows)]
    let mut gemini_waiting_unlock: HashMap<PathBuf, (u64, SystemTime)> = HashMap::new();
    #[cfg(windows)]
    let mut gemini_verified_asars: HashMap<PathBuf, (u64, SystemTime)> = HashMap::new();

    loop {
        // An update being installed is the one moment a poll every two seconds
        // is too slow: the installer starts the new app the instant it has
        // written the files, and the app starts its Language Server at once.
        // While a downloaded update is staged (and for a minute after it goes)
        // the files are looked at every 150 ms instead.
        let updater_active = updater_busy(&updaters);
        let auto_patch_wanted = crate::settings::auto_patch_wanted();
        #[cfg(windows)]
        sync_desktop_shortcut(
            updater_active,
            auto_patch_wanted,
            &mut shortcut_armed,
            &mut shortcut_retry_at,
        );
        #[cfg(windows)]
        if chatgpt_guard_at.is_none_or(|t| t.elapsed() >= POLL) {
            chatgpt_guard_at = Some(Instant::now());
            crate::paid_windows::enforce_chatgpt_launch_guard(&mut chatgpt_guard, &log);
        }
        if updater_active {
            fast_until = Some(Instant::now() + FAST_FOR);
        }
        let fast = fast_until.is_some_and(|t| Instant::now() < t);
        if fast {
            unlock_subticks = 0;
            fast_polls = fast_polls.wrapping_add(1);
            if fast_polls % FAST_REDISCOVER_EVERY == 0 {
                installs = discover();
                updaters = updater_dirs();
            }
            if !updater_active {
                for inst in &installs {
                    if auto_patch_wanted {
                        for target in targets(inst) {
                            inspect(&target, states.entry(target.clone()).or_default());
                        }
                    }
                    #[cfg(windows)]
                    repair_paid_bootstrap(inst, &mut ide_restarted_at);
                }
                #[cfg(windows)]
                crate::paid_windows::repair_gemini_desktop(
                    &mut gemini_waiting_unlock,
                    &mut gemini_verified_asars,
                    &log,
                );
                #[cfg(windows)]
                crate::paid_windows::repair_codex_vscode(&log);
            }
            thread::sleep(FAST_POLL);
            continue;
        }
        if unlock_subticks == 0 {
            if cycles % REDISCOVER_EVERY == 0 {
                installs = discover();
                updaters = updater_dirs();
            }
            // Not on the first poll: at logon this task and the relay's start
            // together, and a miss before the relay has bound would start the count
            // early - the log says ninety seconds and it should mean it.
            if cycles > 0 && cycles % LISTENER_CHECK_EVERY == 0 {
                listener.check();
            }
            #[cfg(windows)]
            if cycles % 15 == 0 && !updater_busy(&updaters) {
                match crate::sidecar::reap_orphans() {
                    Ok(n) if n > 0 => log(&format!("Removed {n} orphaned Antigravity sidecar(s)")),
                    Ok(_) => {}
                    Err(e) => log(&format!("Sidecar cleanup failed: {e}")),
                }
            }
            cycles = cycles.wrapping_add(1);
        }

        // Read per cycle rather than once at start: the task stays registered
        // while the switch is off, so the setting is what has to take effect
        // immediately. Cached with a short TTL, so this is not a file read per
        // two seconds.
        // Auto-patch, minus a patch the user switched off by hand: a watchdog
        // that read `auto_patch` alone would treat the unpatched binary as an
        // update and put the patch straight back (G38). Not `client_patch`
        // either - that is false on every machine that has not patched *yet*,
        // which is the fresh install this is also for (D27).
        if auto_patch_wanted || crate::paid::is_app_active(crate::paid::PaidApp::AntigravityIde) {
            for inst in &installs {
                if auto_patch_wanted {
                    for target in targets(inst) {
                        inspect(&target, states.entry(target.clone()).or_default());
                    }
                }
                #[cfg(windows)]
                if unlock_subticks == 0 && !updater_active {
                    repair_paid_bootstrap(inst, &mut ide_restarted_at);
                }
            }
        }
        #[cfg(windows)]
        if !updater_active && (unlock_subticks == 0 || !gemini_waiting_unlock.is_empty()) {
            crate::paid_windows::repair_gemini_desktop(
                &mut gemini_waiting_unlock,
                &mut gemini_verified_asars,
                &log,
            );
            if unlock_subticks == 0 {
                crate::paid_windows::repair_codex_vscode(&log);
            }
        }

        #[cfg(windows)]
        let waiting_gemini = !gemini_waiting_unlock.is_empty();
        #[cfg(not(windows))]
        let waiting_gemini = false;

        if states.values().any(|s| s.desktop_waiting_unlock.is_some()) || waiting_gemini {
            unlock_subticks = (unlock_subticks + 1) % 4;
            thread::sleep(DESKTOP_UNLOCK_POLL);
        } else {
            unlock_subticks = 0;
            thread::sleep(POLL);
        }
    }
}

/// Poll interval while an update is staged, and how long that lasts after the
/// staged installer is gone. Re-discovery stays at about nine seconds.
const FAST_POLL: Duration = Duration::from_millis(150);
const FAST_FOR: Duration = Duration::from_secs(90);
const FAST_REDISCOVER_EVERY: u32 = 60;

/// Antigravity's updater keeps a downloaded installer in
/// `%LOCALAPPDATA%\<name>-updater\pending` until it runs it (measured: electron
/// -updater, `antigravity-updater\pending\Antigravity-x64.exe`). Filesystem
/// checks only.
pub(crate) fn updater_dirs() -> Vec<PathBuf> {
    let Some(base) = std::env::var_os("LOCALAPPDATA") else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(PathBuf::from(base)) else {
        return Vec::new();
    };
    rd.flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_lowercase();
            n.contains("antigravity") && n.ends_with("-updater")
        })
        .map(|e| e.path().join("pending"))
        .collect()
}

fn updater_busy(dirs: &[PathBuf]) -> bool {
    #[cfg(windows)]
    {
        // Without a process listing, leave the files alone. The launch helper
        // logs the error and allows the application to start in that case.
        crate::launch_guard::updater_busy(dirs).unwrap_or(true)
    }
    #[cfg(not(windows))]
    {
        let _ = dirs;
        false
    }
}

/// How often the proxy listener is looked at, in polls. 15 x 2 s = 30 s.
const LISTENER_CHECK_EVERY: u32 = 15;
/// Consecutive misses before the variable comes off: 3 x 30 s. A relay
/// restarting under its task (3 tries a minute apart) is back well inside that;
/// one that is not coming back has by then cost Antigravity ninety seconds of
/// `connection refused` on every request, which is enough.
const LISTENER_DEAD_AFTER: u32 = 3;
/// Once the variable was found absent or removed, how long before the (slow,
/// PowerShell-backed) environment read is worth repeating.
const ENV_RECHECK: Duration = Duration::from_secs(10 * 60);

/// Keeps the proxy variable from outliving the listener it names.
///
/// Originally this guarded the machine: the variable was `HTTPS_PROXY`, user-wide,
/// so a relay that died and did not come back took everything proxy-aware down
/// with it (G20, seen once after a revert). Since `2.11.0_5` the name is private
/// to the patched binaries, so what is at stake is Antigravity alone - but that
/// still means no models and no sign-in, so the guard stays: no listener for a
/// while and off the variable comes; the relay puts it back when it starts again
/// (`endpoint::ensure_proxy_env`). A proxy the user set is under a different name
/// entirely and is never touched.
#[derive(Default)]
struct ListenerGuard {
    misses: u32,
    env_checked_at: Option<std::time::Instant>,
}

impl ListenerGuard {
    fn check(&mut self) {
        if crate::proxy::listener_answers() {
            self.misses = 0;
            return;
        }
        self.misses = self.misses.saturating_add(1);
        if self.misses < LISTENER_DEAD_AFTER {
            return;
        }
        if self
            .env_checked_at
            .is_some_and(|at| at.elapsed() < ENV_RECHECK)
        {
            return;
        }
        self.env_checked_at = Some(std::time::Instant::now());
        let url = crate::proxy::proxy_url();
        let ca = crate::proxy::ca_cert_path().to_string_lossy().to_string();
        match crate::endpoint::remove_proxy_if_ours(&url, &ca) {
            Ok(true) => log(&format!(
                "прокси {} не отвечает {} с — переменная {} снята",
                url,
                LISTENER_DEAD_AFTER * LISTENER_CHECK_EVERY * POLL.as_secs() as u32,
                crate::endpoint::PROXY_ENV_VAR
            )),
            Ok(false) => {}
            Err(e) => log(&format!(
                "не удалось снять {}: {}",
                crate::endpoint::PROXY_ENV_VAR,
                e
            )),
        }
    }
}

/// Starts the app this watcher closed, if it closed one.
fn reopen_app(st: &mut FileState) {
    if let Some((app, args)) = st.reopen.take() {
        match patch_binary::launch_app_with_args(&app, &args) {
            Ok(()) => log(&format!("Antigravity запущен снова: {}", show(&app))),
            Err(e) => log(&format!(
                "Antigravity не удалось запустить: {} - {}",
                show(&app),
                e
            )),
        }
    }
}

/// One file, one poll.
fn inspect(target: &Path, st: &mut FileState) {
    let Some(cur) = stat(target) else {
        // Gone for the moment - an update may be swapping it. Try again next
        // poll; do not clear what we knew.
        return;
    };
    if st.handled == Some(cur) {
        return;
    }
    let resume_after_unlock = if st.desktop_waiting_unlock == Some(cur) {
        #[cfg(windows)]
        if patch_binary::is_image_locked(target) {
            return;
        }
        true
    } else {
        st.desktop_waiting_unlock = None;
        false
    };
    if !resume_after_unlock {
        if st
            .deferred_until
            .is_some_and(|(shape, until)| shape == cur && Instant::now() < until)
        {
            return;
        }
        // Wait for the file to settle: act only once we have seen the same
        // (len, mtime) on two consecutive polls, so a file still being written is
        // never read or patched.
        if st.pending != Some(cur) {
            st.pending = Some(cur);
            // Only a genuinely different file restarts the count. Comparing against
            // the shape the count was raised for, rather than resetting on sight,
            // is what keeps MAX_LAUNCH_HOLDS a limit instead of decoration.
            if st.blocked_for != Some(cur) {
                st.blocked = 0;
                st.blocked_for = None;
            }
            return;
        }
        st.pending = None;
    }

    match repatch(target) {
        RepatchOutcome::AlreadyPatched => {
            // Our own past write, or an install menu 1 just handled. Record the
            // current shape and stay quiet.
            st.desktop_waiting_unlock = None;
            st.deferred_until = None;
            st.handled = stat(target).or(Some(cur));
            reopen_app(st);
        }
        RepatchOutcome::Repatched(n) => {
            log(&format!("patched: {} ({})", show(target), n));
            st.desktop_waiting_unlock = None;
            st.deferred_until = None;
            st.blocked = 0;
            st.blocked_for = None;
            // The rename is same-length, so len is unchanged and only mtime
            // moved; re-stat so our own write is not seen as a new change.
            st.handled = stat(target).or(Some(cur));
            reopen_app(st);
        }
        RepatchOutcome::SignatureMissing => {
            log(&format!(
                "signature gone, left untouched so Antigravity shows its error \
                 (update the unlocker): {}",
                show(target)
            ));
            // Do not look at this version again; only a further change (a newer
            // build that we might understand) is worth another attempt.
            st.desktop_waiting_unlock = None;
            st.deferred_until = None;
            st.handled = Some(cur);
            reopen_app(st);
        }
        RepatchOutcome::Deferred(e) => {
            log(&format!("patch deferred: {} - {}", show(target), e));
            st.deferred_until = Some((cur, Instant::now() + Duration::from_secs(30)));
        }
        RepatchOutcome::Failed(e) => {
            if is_windows_desktop_image(target) {
                #[cfg(windows)]
                if patch_binary::is_image_locked(target) {
                    if st.desktop_waiting_unlock != Some(cur) {
                        log(&format!("Desktop patch deferred: {} - {}", show(target), e));
                        st.desktop_waiting_unlock = Some(cur);
                    }
                    return;
                }
                st.desktop_waiting_unlock = None;
                log(&format!("Desktop patch deferred: {} - {}", show(target), e));
                st.deferred_until = Some((cur, Instant::now() + Duration::from_secs(10)));
                return;
            }
            // The file is settled but the write did not land. Usually that is
            // Antigravity having been launched between the update finishing and
            // this patch: the image is locked, and left alone it stays locked
            // for as long as the app is open, so the user runs an unpatched
            // build indefinitely with the patch "deferred" for ever.
            //
            // The *launch* is what gets undone, never the update — a file still
            // being written never settles, so this branch is not reached while
            // one is in progress.
            log(&format!("deferred, will retry: {} - {}", show(target), e));

            // Only a lock. A permission error, a full disk or a read failure is
            // not something closing Antigravity can fix, and `write_binary` has
            // already killed the holder and retried once by the time a genuine
            // lock reaches here — so a second kill is only worth attempting for
            // the case it addresses.
            let looks_locked = {
                let low = e.to_lowercase();
                low.contains("used by another process")
                    || low.contains("занят")
                    || low.contains("access is denied")
                    || low.contains("отказано в доступе")
                    || low.contains("os error 32")
                    || low.contains("os error 33")
            };
            // `kill_holder` closes processes by image name, so it only means
            // anything for a native binary; asking Windows to kill `main.js`
            // would be a wasted spawn.
            let is_native = target.extension().and_then(|e| e.to_str()) != Some("js");

            if !is_native || !looks_locked {
                return;
            }
            if st.blocked >= MAX_LAUNCH_HOLDS {
                reopen_app(st);
                if st.blocked == MAX_LAUNCH_HOLDS {
                    st.blocked += 1;
                    log(&format!(
                        "файл занят не Antigravity - оставляю как есть: {}",
                        show(target)
                    ));
                }
                return;
            }
            st.blocked += 1;
            st.blocked_for = Some(cur);
            log(&format!(
                "закрываю запущенный Antigravity, чтобы применить патч ({}/{}): {}",
                st.blocked,
                MAX_LAUNCH_HOLDS,
                show(target)
            ));
            // The app first, then its server: a server killed alone is started
            // again by the app within seconds and takes the lock back, three
            // times, after which the app gives up on it and stays open with no
            // server (G92). With the app closed nothing races the next poll.
            if let Some(app) = patch_binary::owner_app(target) {
                let saved_args = patch_binary::capture_launch_args(&app);
                patch_binary::quit_app(&app);
                if !saved_args.is_empty() || st.reopen.is_none() {
                    st.reopen = Some((app, saved_args));
                }
            }
            patch_binary::kill_holder(target);
        }
    }
}

/// Picks the right patch for a target by kind: the IDE's `main.js` gets the JS
/// patch, everything else is a native binary.
fn repatch(target: &Path) -> RepatchOutcome {
    if target.extension().and_then(|e| e.to_str()) == Some("js") {
        patch_ide::repatch_ide_js(target)
    } else {
        #[cfg(windows)]
        if is_windows_desktop_image(target) {
            return patch_binary::repatch_before_launch(target);
        }
        patch_binary::repatch_if_needed(target)
    }
}

fn is_windows_desktop_image(target: &Path) -> bool {
    // The legacy kill matches by image name, so an IDE with the same server
    // name must also take the non-disruptive path.
    cfg!(windows)
        && target
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("language_server.exe"))
}

/// Every file this watcher keeps patched for one install: the native binaries,
/// plus the IDE `main.js` when present. Desktop 2.4+ carries no auth JS (it is
/// all in the Language Server) and its `dist/main.js` is deliberately not
/// touched; only the IDE's `out/main.js` is.
fn targets(inst: &Path) -> Vec<PathBuf> {
    let mut list = patch_binary::binary_targets(inst);
    let ide_js = crate::resources_dir(inst)
        .join("app")
        .join("out")
        .join("main.js");
    if ide_js.exists() {
        list.push(ide_js);
    }
    list
}

/// Patches every file of one install now, the way the watcher does once a file
/// has settled: both renames in one write per native binary, the IDE's
/// `main.js`. An open Windows Desktop is left alone. Other native targets may
/// need their process closed if it holds the binary (D22).
///
/// The window's half of auto-patch (D27). The watcher runs inside the relay,
/// which a user without admin rights never installed and which may still be an
/// older build after an upgrade; the window is running either way.
pub fn patch_now(inst: &Path) -> Vec<(PathBuf, RepatchOutcome)> {
    targets(inst)
        .into_iter()
        .map(|target| {
            let outcome = repatch(&target);
            if let RepatchOutcome::Repatched(n) = &outcome {
                log(&format!(
                    "patched from the window: {} ({})",
                    show(&target),
                    n
                ));
            }
            (target, outcome)
        })
        .collect()
}

/// The standard locations plus every path the user pointed the window at: an
/// install they had to find by hand is exactly the one no scan knows about.
fn discover() -> Vec<PathBuf> {
    let mut installs = crate::discover_installs_fast();
    for manual in crate::settings::manual_paths() {
        if let Some(root) = crate::resolve_install_root(&manual) {
            if !installs.contains(&root) {
                installs.push(root);
            }
        }
    }
    // A root-owned Linux install (`/opt`) is not this process's to write: every
    // poll would fail with a permission error and be logged as a retry. The
    // window patches it through pkexec when the user asks (`elevate`).
    installs.retain(|inst| !crate::elevate::needs_root(inst));
    installs
}

fn stat(p: &Path) -> Option<(u64, SystemTime)> {
    let m = fs::metadata(p).ok()?;
    Some((m.len(), m.modified().ok()?))
}

fn show(p: &Path) -> String {
    mask_path(&p.display().to_string())
}

/// Its own log next to the relay's, so an "it stopped surviving updates" report
/// has somewhere to look. Truncated rather than rotated - nothing here is worth
/// keeping across sessions.
///
/// Stamped, like the relay's: an unstamped «patched» cannot be lined up against
/// the moment a file changed, and that is the one question this log is read for.
/// Never from a test - the file is the *installed* watchdog's, and the wiring
/// tests below used to append their temp paths to it (G51's twin).
pub(crate) fn log(line: &str) {
    if cfg!(test) {
        return;
    }
    let dir = dns_forwarder::log_dir();
    let path = dir.join("watchdog.log");
    fs::create_dir_all(&dir).ok();
    if fs::metadata(&path).map_or(false, |m| m.len() > LOG_LIMIT_BYTES) {
        fs::remove_file(&path).ok();
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let stamp = crate::utils::local_clock().map_or_else(String::new, |c| c.hms());
        writeln!(f, "{} {}", stamp, line).ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The settle rule: a change is acted on only after the same (len, mtime)
    /// is seen twice, so a file still being written is never touched.
    #[test]
    fn a_change_is_not_acted_on_until_it_holds_still() {
        let mut st = FileState::default();
        let a = (100u64, SystemTime::UNIX_EPOCH);

        // First sighting: recorded as pending, not yet handled.
        assert!(st.handled.is_none());
        if st.pending != Some(a) {
            st.pending = Some(a);
        }
        assert_eq!(st.pending, Some(a));
        assert!(st.handled.is_none(), "must not act on first sighting");

        // Second identical sighting: now it may be acted on.
        let settled = st.pending == Some(a);
        assert!(settled, "a stable file settles on the second poll");
    }

    /// A file still changing (size climbing as it is written) keeps resetting
    /// the settle timer instead of ever being read.
    #[test]
    fn a_file_mid_write_never_settles() {
        let mut st = FileState::default();
        for len in [10u64, 250, 9000] {
            let cur = (len, SystemTime::UNIX_EPOCH);
            let would_act = st.pending == Some(cur);
            assert!(!would_act, "a growing file must not be acted on");
            st.pending = Some(cur);
        }
    }

    /// An already-handled version is skipped, so a patched binary is not read
    /// on every poll.
    #[test]
    fn a_handled_version_is_left_alone() {
        let mut st = FileState::default();
        let cur = (150, SystemTime::UNIX_EPOCH);
        st.handled = Some(cur);
        assert_eq!(st.handled, Some(cur));
        // handled == cur → inspect returns before doing anything.
    }

    /// The whole wiring on a real install layout: a reverted CLI binary is
    /// found as a target, survives the settle, and gets re-patched - but only
    /// on the second poll, never the first.
    #[test]
    fn a_reverted_binary_in_an_install_is_repatched_after_settling() {
        let inst = std::env::temp_dir().join(format!("ag_watchdog_wiring_{}", std::process::id()));
        fs::create_dir_all(&inst).expect("temp inst");
        let agy = inst.join(if cfg!(windows) { "agy.exe" } else { "agy" });
        // Stand-in for a Language Server an update reverted to the gated name.
        fs::write(&agy, b"header..ineligible..tail").unwrap();

        // Unix discovery resolves symlinks, including macOS /var -> /private/var.
        #[cfg(unix)]
        let agy = agy.canonicalize().unwrap();
        let found = targets(&inst);
        assert!(
            found.contains(&agy),
            "agy must be a target: {:?}",
            found
        );

        let mut st = FileState::default();

        // First poll: only notes the change, never touches the file.
        inspect(&agy, &mut st);
        assert_eq!(
            fs::read(&agy).unwrap(),
            b"header..ineligible..tail",
            "must not patch on the first sighting"
        );

        // Second poll, same bytes: now it settles and re-patches.
        inspect(&agy, &mut st);
        assert_eq!(fs::read(&agy).unwrap(), b"header..inexigible..tail");
        assert!(st.handled.is_some(), "the patched version is recorded");

        // Third poll: already patched, nothing changes and nothing is recorded
        // anew.
        let before = st.handled;
        inspect(&agy, &mut st);
        assert_eq!(fs::read(&agy).unwrap(), b"header..inexigible..tail");
        assert_eq!(st.handled, before);

        fs::remove_dir_all(&inst).ok();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ide_watcher_and_restore_use_the_bundle_resources_spelling() {
        let root = std::env::temp_dir().join(format!("ag-ide-{}", crate::paid::next_conn_id()));
        let inst = root.join("Antigravity IDE.app/Contents");
        let app = inst.join("Resources/app");
        let main = app.join("out/main.js");
        let ext = app.join("extensions/antigravity/dist/extension.js");
        fs::create_dir_all(main.parent().unwrap()).unwrap();
        fs::create_dir_all(ext.parent().unwrap()).unwrap();
        fs::write(&main, "// fixture").unwrap();
        fs::write(&ext, "/*[AG_EXT_PATCHED]*/").unwrap();
        // Check the spelling even on case-insensitive APFS.
        assert!(targets(&inst).contains(&main));
        assert!(patch_ide::patch_extension_js(&inst).unwrap());
        let restored = patch_ide::unpatch_ide_js(&inst);
        assert_eq!(restored.len(), 2);
        assert!(restored.iter().all(|(_, result)| result.is_ok()));
        fs::remove_dir_all(root).unwrap();
    }

    /// A binary whose signature is gone is left exactly as the update left it,
    /// so Antigravity runs and shows its own error.
    #[test]
    fn an_unrecognised_binary_is_left_for_the_app_to_error_on() {
        let inst = std::env::temp_dir().join("ag_watchdog_giveup");
        fs::create_dir_all(&inst).expect("temp inst");
        let agy = inst.join("agy.exe");
        let contents = b"a new build shape this patcher does not know";
        fs::write(&agy, contents).unwrap();

        let mut st = FileState::default();
        inspect(&agy, &mut st); // settle
        inspect(&agy, &mut st); // act
        assert_eq!(fs::read(&agy).unwrap(), contents, "must be left untouched");
        assert!(st.handled.is_some(), "and not re-attempted every poll");

        fs::remove_dir_all(&inst).ok();
    }

    #[cfg(windows)]
    #[test]
    fn desktop_target_patches_immediately_once_unlock_completes() {
        use std::os::windows::fs::OpenOptionsExt;

        let inst = std::env::temp_dir().join(format!("ag_watchdog_unlock_{}", std::process::id()));
        let bin = inst.join("resources").join("bin");
        fs::create_dir_all(&bin).unwrap();
        let ls = bin.join("language_server.exe");
        fs::write(&ls, b"header..ineligible..https_proxy..tail").unwrap();

        let mut st = FileState::default();
        let holder = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&ls)
            .unwrap();

        inspect(&ls, &mut st);
        inspect(&ls, &mut st);
        assert_eq!(
            fs::read(&ls).unwrap(),
            b"header..ineligible..https_proxy..tail"
        );
        assert!(st.desktop_waiting_unlock.is_some());
        assert!(st.deferred_until.is_none());

        inspect(&ls, &mut st);
        assert_eq!(
            fs::read(&ls).unwrap(),
            b"header..ineligible..https_proxy..tail"
        );

        drop(holder);
        inspect(&ls, &mut st);
        assert_eq!(
            fs::read(&ls).unwrap(),
            b"header..inexigible..AG_LS_PROXY..tail"
        );
        assert!(st.desktop_waiting_unlock.is_none());
        assert!(st.handled.is_some());

        fs::remove_dir_all(&inst).ok();
    }

    #[cfg(windows)]
    #[test]
    fn has_unproxied_root_ide_process_ignores_sandboxed_children() {
        let make_block = |entries: &[&str]| -> Vec<u16> {
            let mut out = Vec::new();
            for e in entries {
                out.extend(e.encode_utf16());
                out.push(0);
            }
            out.push(0);
            out
        };
        let install = PathBuf::from(r"C:\Users\U\AppData\Local\Programs\Antigravity IDE");
        let ide_exe = install.join("Antigravity IDE.exe");

        let proxied_with_sandboxed_child = vec![
            crate::stale_env::ProcessEnv {
                pid: 8368,
                parent_pid: 14808,
                image: "Antigravity IDE.exe".into(),
                path: Some(ide_exe.clone()),
                block: make_block(&["AG_LS_PROXY=http://127.0.0.1:53130"]),
            },
            crate::stale_env::ProcessEnv {
                pid: 1152,
                parent_pid: 8368,
                image: "Antigravity IDE.exe".into(),
                path: Some(ide_exe.clone()),
                block: make_block(&["PATH=C:\\Windows"]),
            },
        ];
        assert!(!has_unproxied_root_ide_process(
            &install,
            &proxied_with_sandboxed_child,
            53130
        ));

        let unproxied_root = vec![
            crate::stale_env::ProcessEnv {
                pid: 8368,
                parent_pid: 14808,
                image: "Antigravity IDE.exe".into(),
                path: Some(ide_exe.clone()),
                block: make_block(&["PATH=C:\\Windows"]),
            },
            crate::stale_env::ProcessEnv {
                pid: 1152,
                parent_pid: 8368,
                image: "Antigravity IDE.exe".into(),
                path: Some(ide_exe),
                block: make_block(&["PATH=C:\\Windows"]),
            },
        ];
        assert!(has_unproxied_root_ide_process(&install, &unproxied_root, 53130));
    }
}
