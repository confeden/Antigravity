//! The Gemini Web launcher keeps its own Chrome profile and route. An optional
//! native messaging host serves a normal tab in an existing Linux profile.

use crate::paid::{PaidApp, PaidAppStatus};
use crate::paid_linux_entries::{atomic_entry, desktop_arg, desktop_path, read_user_entry};
use crate::paid_wsl::gemini::{Bridge, Route};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, ToSocketAddrs};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[path = "gemini_tab.rs"]
pub(crate) mod tab;

pub(crate) const FLAG: &str = "--gemini-web";
const APP: PaidApp = PaidApp::GeminiDesktop;
const ENTRY: &str = "ai-unlocker-gemini.desktop";
const MARK: &str = "# AI Unlocker Gemini Web v1\n";
const WSL_FREE: &str = "X-AIUnlocker-WSL-Free=";
const CHROME: &str = "/opt/google/chrome/chrome";
const MISSING: &str = "Установите Google Chrome Stable для Linux с сайта Google.";

pub(crate) fn chrome() -> Option<PathBuf> {
    let path = PathBuf::from(CHROME);
    fs::metadata(&path)
        .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
        .then_some(path)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Entry {
    paid: bool,
    windows_free: Option<PathBuf>,
}

fn helper_path(path: &Path) -> io::Result<&str> {
    path.to_str()
        .filter(|s| {
            path.is_absolute()
                && s.trim() == *s
                && !s.contains(['\n', '\r', '\\', '\0'])
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        })
        .ok_or_else(|| {
            io::Error::other("Укажите полный путь WSL к приложению AI Unlocker для Windows.")
        })
}

fn render(launcher: &Path, entry: &Entry) -> io::Result<String> {
    let route = if entry.paid { "PAID" } else { "FREE" };
    let windows = match entry.windows_free.as_deref() {
        Some(path) => format!("{WSL_FREE}{}\n", helper_path(path)?),
        None => String::new(),
    };
    Ok(format!(
        "{MARK}[Desktop Entry]\nType=Application\nName=Gemini (AI Unlocker)\n\
         Comment=Gemini Web · {route}\nExec={} {FLAG} --gui\n\
         Icon=google-chrome\nTerminal=false\nCategories=Network;\n\
         StartupNotify=false\nX-AIUnlocker-Route={route}\n{windows}",
        desktop_arg(launcher)?
    ))
}

// The route is read at launch under the same lock as the switch. A cached
// desktop entry can never downgrade a PAID launch to FREE.
fn read_entry(path: &Path) -> io::Result<Option<Entry>> {
    let Some((text, permissions)) = read_user_entry(path)? else {
        return Ok(None);
    };
    let mut routes = text
        .lines()
        .filter_map(|line| line.strip_prefix("X-AIUnlocker-Route="));
    let mut helpers = text.lines().filter_map(|line| line.strip_prefix(WSL_FREE));
    let invalid = || {
        io::Error::other(format!(
            "Не удалось подтвердить ярлык Gemini. Файл оставлен без изменений: {}",
            path.display()
        ))
    };
    let paid = match (text.starts_with(MARK), routes.next(), routes.next()) {
        (true, Some("PAID"), None) => true,
        (true, Some("FREE"), None) => false,
        _ => return Err(invalid()),
    };
    let windows_free = helpers.next().map(PathBuf::from);
    if permissions & 0o022 != 0 || helpers.next().is_some() {
        return Err(invalid());
    }
    if let Some(helper) = &windows_free {
        helper_path(helper)?;
    }
    Ok(Some(Entry { paid, windows_free }))
}

pub(crate) fn status() -> PaidAppStatus {
    let entry = desktop_path(ENTRY).and_then(|path| read_entry(&path).map(|route| (route, path)));
    let (active, path_hint) = match entry {
        Ok((Some(entry), path)) => {
            let mut hint = path.display().to_string();
            if entry.windows_free.is_some() {
                hint.push_str("\nFREE через AI Unlocker для Windows");
            }
            (entry.paid, Some(hint))
        }
        Ok((None, _)) => (false, None),
        Err(error) => {
            return PaidAppStatus {
                app: APP,
                found: false,
                active: false,
                path_hint: Some(error.to_string()),
            }
        }
    };
    PaidAppStatus {
        app: APP,
        found: chrome().is_some(),
        path_hint,
        active,
    }
}

fn write_entry(path: &Path, launcher: &Path, entry: &Entry) -> io::Result<()> {
    let text = render(launcher, entry)?;
    read_entry(path)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    atomic_entry(path, &text, 0o644)
}

pub(crate) fn set(paid: bool) -> io::Result<()> {
    configure(Some(paid), FreeChoice::Keep)
}

enum FreeChoice<'a> {
    Keep,
    Local,
    Windows(&'a Path),
}

fn configure(route: Option<bool>, free: FreeChoice<'_>) -> io::Result<()> {
    let _lock = crate::paid_linux::lock_launch(APP).map_err(io::Error::other)?;
    let path = desktop_path(ENTRY)?;
    let current = read_entry(&path)?;
    let installing = current.is_none();
    let mut entry = current.unwrap_or_default();
    if let Some(paid) = route {
        entry.paid = paid;
    }
    if (entry.paid || installing) && chrome().is_none() {
        return Err(io::Error::other(MISSING));
    }
    if route == Some(true) {
        crate::paid_linux::require_paid().map_err(io::Error::other)?;
    }
    match free {
        FreeChoice::Keep => {}
        FreeChoice::Local => entry.windows_free = None,
        FreeChoice::Windows(helper) => {
            helper_path(helper)?;
            // Validate interop and the route-specific handshake before saving.
            drop(Bridge::start(helper, Route::Group)?);
            entry.windows_free = Some(helper.to_owned());
        }
    }
    write_entry(&path, &fs::canonicalize(std::env::current_exe()?)?, &entry)
}

pub(crate) fn remove() -> io::Result<()> {
    let path = desktop_path(ENTRY)?;
    if !path.try_exists()? && !tab::installed() {
        return Ok(());
    }
    let _lock = crate::paid_linux::lock_launch(APP).map_err(io::Error::other)?;
    let has_entry = read_entry(&path)?.is_some();
    tab::remove_locked()?;
    if has_entry {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn profile() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .ok_or_else(|| io::Error::other("HOME не задан."))?;
    // Keep web sign-in across route changes, outside the masked Unlocker state.
    let path = home.join(".config/ai-unlocker-gemini");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&path)?;
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "Нужен личный каталог профиля Gemini с правами 0700.",
        ));
    }
    Ok(path)
}

fn app_command(executable: &OsStr, proxy: &str, profile: &Path) -> Command {
    let mut user_data = OsString::from("--user-data-dir=");
    user_data.push(profile);
    let mut command = Command::new(executable);
    command
        .arg(user_data)
        .arg(format!("--proxy-server={proxy}"))
        .args([
            "--disable-quic",
            "--disable-background-mode",
            "--no-first-run",
            "--no-default-browser-check",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--app=https://gemini.google.com/app",
        ]);
    if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        command.arg("--ozone-platform=wayland");
    }
    command
}

pub(crate) fn command(executable: &OsStr, proxy: &str) -> io::Result<Command> {
    Ok(app_command(executable, proxy, &profile()?))
}

pub(crate) fn launch_paid() -> Result<i32, String> {
    let exe = chrome().ok_or(MISSING)?;
    crate::paid_linux_sandbox::launch(APP, &exe, Vec::new())
}

pub(crate) const STATIC_HOST: &str = "www.gstatic.com";

/// This is the ordinary network's asset CDN, separate from the DNS-proxy pool.
/// A VPN can accept TCP immediately and then stall at TLS on just a few edges.
/// Probe it in the background so the actual Chrome TLS stream is never touched.
#[derive(Default)]
pub(crate) struct FreeSession {
    warm_until: Option<Instant>,
    asset: Mutex<Option<Ipv4Addr>>,
    refresh: Option<mpsc::SyncSender<()>>,
    windows: Option<Bridge>,
}

impl FreeSession {
    pub(crate) fn windows(&self) -> Option<&Bridge> {
        self.windows.as_ref()
    }

    fn via_windows(helper: &Path, route: Route) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            windows: Some(Bridge::start(helper, route)?),
            ..Self::default()
        }))
    }

    pub(crate) fn warming(&self) -> bool {
        self.warm_until.is_some_and(|until| Instant::now() < until)
    }

    pub(crate) fn asset(&self) -> Option<Ipv4Addr> {
        *self.asset.lock().ok()?
    }

    pub(crate) fn asset_failed(&self, ip: Ipv4Addr) {
        let Ok(mut current) = self.asset.lock() else {
            return;
        };
        // A late failure must not discard a newer, healthy selection.
        if *current == Some(ip) {
            *current = None;
            if let Some(refresh) = &self.refresh {
                let _ = refresh.try_send(());
            }
        }
    }

    fn start() -> Arc<Self> {
        if crate::settings::group_proxy_enabled() || crate::upstream::available() {
            return Arc::new(Self::default());
        }
        crate::dns_route::start_gemini();
        let (refresh, wake) = mpsc::sync_channel(1);
        let session = Arc::new(Self {
            warm_until: Some(Instant::now() + Duration::from_secs(3)),
            refresh: Some(refresh),
            ..Self::default()
        });
        let worker = Arc::downgrade(&session);
        let mut offline = false;
        thread::spawn(move || loop {
            let Some(session) = worker.upgrade() else {
                break;
            };
            let selected = reachable_asset();
            if let Ok(mut asset) = session.asset.lock() {
                *asset = selected;
            }
            drop(session);
            if offline != selected.is_none() {
                offline = selected.is_none();
                crate::dns_forwarder::log_proxy(if offline {
                    "Gemini FREE: проверка www.gstatic.com не прошла. Используется обычная сеть, повторная проверка через 30 с."
                } else {
                    "Gemini FREE: доступ к www.gstatic.com восстановлен."
                });
            }
            let delay = if offline {
                Duration::from_secs(30)
            } else {
                crate::dns_route::CHECK_EVERY
            };
            if matches!(
                wake.recv_timeout(delay),
                Err(mpsc::RecvTimeoutError::Disconnected)
            ) {
                break;
            }
        });
        session
    }
}

fn reachable_asset() -> Option<Ipv4Addr> {
    let addresses = (STATIC_HOST, 443).to_socket_addrs().ok()?;
    let (tx, rx) = mpsc::channel();
    for ip in addresses
        .filter_map(|a| match a {
            SocketAddr::V4(addr) if crate::resolvers::is_public_v4(*addr.ip()) => Some(*addr.ip()),
            _ => None,
        })
        .take(8)
    {
        let tx = tx.clone();
        thread::spawn(move || {
            if matches!(
                crate::proxy::probe_dns_endpoint(STATIC_HOST, ip, 0),
                crate::dns_route::Probe::Reachable(_)
            ) {
                let _ = tx.send(ip);
            }
        });
    }
    drop(tx);
    rx.recv_timeout(Duration::from_secs(6)).ok()
}

fn launch_free(windows: Option<(&Path, Route)>) -> io::Result<i32> {
    let exe = chrome().ok_or_else(|| io::Error::other(MISSING))?;
    let session = match windows {
        Some((helper, route)) => FreeSession::via_windows(helper, route)?,
        None => FreeSession::start(),
    };
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let proxy = format!("http://{}", listener.local_addr()?);
    listener.set_nonblocking(true)?;
    let mut child = command(exe.as_os_str(), &proxy)?.spawn()?;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.code().unwrap_or(1));
        }
        match listener.accept() {
            Ok((client, _)) => {
                let session = session.clone();
                thread::spawn(move || crate::proxy::serve_gemini_free(client, &session));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15))
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    }
}

fn launch(windows: Option<(&Path, Route)>) -> Result<i32, String> {
    let _lock = crate::paid_linux::lock_launch(APP)?;
    match desktop_path(ENTRY)
        .and_then(|path| read_entry(&path))
        .map_err(|e| e.to_string())?
    {
        Some(Entry { paid: true, .. }) => {
            crate::paid_linux::require_paid()?;
            launch_paid()
        }
        Some(entry) => {
            let saved = entry
                .windows_free
                .as_deref()
                .map(|path| (path, Route::Group));
            launch_free(windows.or(saved)).map_err(|e| e.to_string())
        }
        None => Err("Добавьте Gemini в меню на вкладке «Интеграция».".into()),
    }
}

pub(crate) fn run() -> i32 {
    let args: Vec<_> = std::env::args_os().skip(2).collect();
    let gui = args.first().is_some_and(|a| a == "--gui");
    let launch_args = &args[usize::from(gui)..];
    let result = if args == ["--install"] || args == ["--set-free"] || args == ["--set-paid"] {
        // Check the previous route while holding the same launch lock as the UI.
        let choice = (args != ["--install"]).then_some(args == ["--set-paid"]);
        configure(choice, FreeChoice::Keep)
            .map(|()| 0)
            .map_err(|e| e.to_string())
    } else if args.len() == 3 && args[0] == "--install" && args[1] == "--wsl-free" {
        configure(None, FreeChoice::Windows(Path::new(&args[2])))
            .map(|()| 0)
            .map_err(|e| e.to_string())
    } else if args == ["--install", "--local-free"] {
        configure(None, FreeChoice::Local)
            .map(|()| 0)
            .map_err(|e| e.to_string())
    } else if args == ["--install-tab"] {
        tab::install()
            .map(|dir| {
                println!("{}", dir.display());
                0
            })
            .map_err(|e| e.to_string())
    } else if args == ["--remove-tab"] {
        tab::remove().map(|()| 0).map_err(|e| e.to_string())
    } else if args == ["--remove"] {
        remove().map(|()| 0).map_err(|e| e.to_string())
    } else if launch_args.is_empty() {
        launch(None)
    } else if launch_args.len() == 2
        && (launch_args[0] == "--wsl-happ" || launch_args[0] == "--wsl-free")
    {
        let route = if launch_args[0] == "--wsl-free" {
            Route::Group
        } else {
            Route::Happ
        };
        launch(Some((Path::new(&launch_args[1]), route)))
    } else {
        Err(format!(
            "Использование: {FLAG} [--install [--wsl-free ПУТЬ | --local-free] | --set-free | --set-paid | --install-tab | --remove-tab | --remove | [--gui] [--wsl-free ПУТЬ | --wsl-happ ПУТЬ]]"
        ))
    };
    let error = match result {
        Ok(0) => return 0,
        Ok(code) => format!("Chrome завершился с кодом {code}."),
        Err(error) => error,
    };
    let message = format!("Gemini Web: {error}");
    eprintln!("{message}");
    if gui {
        crate::utils::message_box(crate::APP_NAME, &message);
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::symlink;

    pub(super) struct Scratch(pub(super) PathBuf);

    impl Scratch {
        pub(super) fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("aiu-web-{}", crate::paid::next_conn_id()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.0) {
                eprintln!("Could not remove temporary Gemini test profile: {error}");
            }
        }
    }

    #[test]
    fn desktop_round_trip_rejects_foreign_or_ambiguous_routes() {
        let root = Scratch::new();
        let path = root.0.join(ENTRY);
        let exe = Path::new("/home/test/a b/%x/AI Unlocker");
        assert_eq!(read_entry(&path).unwrap(), None);
        for paid in [false, true, false] {
            let entry = Entry {
                paid,
                windows_free: None,
            };
            write_entry(&path, exe, &entry).unwrap();
            assert_eq!(read_entry(&path).unwrap(), Some(entry));
            let entry = fs::read_to_string(&path).unwrap();
            assert!(entry.contains("Exec=\"/home/test/a b/%%x/AI Unlocker\" --gemini-web --gui\n"));
            assert!(!entry.contains("--proxy-server"));
        }
        for text in [
            "unrelated desktop file".to_string(),
            format!(
                "{}X-AIUnlocker-Route=FREE\n",
                render(
                    exe,
                    &Entry {
                        paid: true,
                        windows_free: None
                    }
                )
                .unwrap()
            ),
            format!(
                "{}{WSL_FREE}/mnt/c/a.exe\n{WSL_FREE}/mnt/c/b.exe\n",
                render(exe, &Entry::default()).unwrap()
            ),
            format!(
                "{}{WSL_FREE}relative.exe\n",
                render(exe, &Entry::default()).unwrap()
            ),
        ] {
            fs::write(&path, &text).unwrap();
            assert!(write_entry(&path, exe, &Entry::default()).is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
        let link = root.0.join("alias");
        symlink(&path, &link).unwrap();
        assert!(write_entry(&link, exe, &Entry::default()).is_err());
    }

    #[test]
    fn windows_free_choice_survives_route_changes_without_entering_the_exec_line() {
        let root = Scratch::new();
        let path = root.0.join(ENTRY);
        let exe = Path::new("/opt/aiu/ag_unlocker");
        let helper = PathBuf::from("/mnt/c/Apps/AI Unlocker.exe");
        let mut entry = Entry {
            paid: false,
            windows_free: Some(helper.clone()),
        };
        for paid in [false, true, false] {
            entry.paid = paid;
            write_entry(&path, exe, &entry).unwrap();
            entry = read_entry(&path).unwrap().unwrap();
            assert_eq!(entry.paid, paid);
            assert_eq!(entry.windows_free.as_ref(), Some(&helper));
            assert!(fs::read_to_string(&path)
                .unwrap()
                .lines()
                .any(|l| l == "Exec=\"/opt/aiu/ag_unlocker\" --gemini-web --gui"));
        }
        for bad in [
            "missing.exe",
            "/bin/sh",
            "/mnt/c/x\nName=bad.exe",
            "/mnt/c/x\r.exe",
        ] {
            assert!(helper_path(Path::new(bad)).is_err());
        }
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read_entry(&path).is_err());
    }

    #[test]
    fn chrome_uses_a_dedicated_profile_and_keeps_its_sandbox() {
        let cmd = app_command(
            OsStr::new(CHROME),
            "http://127.0.0.1:53129",
            Path::new("/home/a b/gemini"),
        );
        let args: Vec<_> = cmd.get_args().map(|arg| arg.to_str().unwrap()).collect();
        assert!(args.contains(&"--app=https://gemini.google.com/app"));
        assert!(args.contains(&"--proxy-server=http://127.0.0.1:53129"));
        assert!(args.contains(&"--disable-quic"));
        assert!(args.contains(&"--user-data-dir=/home/a b/gemini"));
        assert!(!args
            .iter()
            .any(|arg| arg.starts_with("--no-sandbox") || arg.starts_with("--ignore-certificate")));
    }

    #[test]
    fn asset_failures_refresh_only_the_selected_edge_once() {
        let (refresh, wake) = mpsc::sync_channel(1);
        let selected = Ipv4Addr::new(192, 0, 2, 1);
        let session = FreeSession {
            asset: Mutex::new(Some(selected)),
            refresh: Some(refresh),
            ..FreeSession::default()
        };
        session.asset_failed(Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(session.asset(), Some(selected));
        assert!(wake.try_recv().is_err());
        session.asset_failed(selected);
        assert_eq!(session.asset(), None);
        assert!(wake.try_recv().is_ok());
        session.asset_failed(selected);
        assert!(wake.try_recv().is_err());
    }

    #[test]
    fn free_listener_does_not_forward_arbitrary_web_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let session = FreeSession::default();
        for line in [
            "GET http://gemini.google.com/ HTTP/1.1",
            "CONNECT example.org:443 HTTP/1.1",
            "CONNECT gemini.google.com.invalid:443 HTTP/1.1",
            "CONNECT user@evil.google.com:443 HTTP/1.1",
            "CONNECT 127.0.0.1:443 HTTP/1.1",
            "CONNECT accounts.google.com:8080 HTTP/1.1",
        ] {
            let mut socket = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (client, _) = listener.accept().unwrap();
            write!(socket, "{line}\r\n\r\n").unwrap();
            crate::proxy::serve_gemini_free(client, &session);
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 405"), "{line}");
        }
    }

    #[test]
    #[ignore = "requires Chrome Stable, curl and network access to Google"]
    fn free_web_loads_the_app_and_static_assets_in_a_clean_profile() {
        with_free_proxy(FreeSession::start(), check_web);
    }

    #[test]
    #[ignore = "requires WSL interop, AIU_TEST_WSL_HELPER and running Windows HAPP"]
    fn free_web_through_windows_loopback() {
        let helper = std::env::var_os("AIU_TEST_WSL_HELPER").expect("Windows test helper path");
        with_free_proxy(
            FreeSession::via_windows(Path::new(&helper), Route::Happ).unwrap(),
            check_web,
        );
    }

    #[test]
    #[ignore = "checks guest Gemini in a clean Chrome profile (one question or assets only)"]
    fn gemini_guest_answer() {
        let python = std::env::var_os("AIU_TEST_GUEST_PYTHON").expect("Python with Playwright");
        let session = match (
            std::env::var_os("AIU_TEST_WSL_HELPER"),
            std::env::var_os("AIU_TEST_WSL_FREE"),
        ) {
            (Some(helper), None) => {
                FreeSession::via_windows(Path::new(&helper), Route::Happ).unwrap()
            }
            (None, Some(helper)) => {
                FreeSession::via_windows(Path::new(&helper), Route::Group).unwrap()
            }
            (None, None) => FreeSession::start(),
            _ => panic!("choose one Windows route"),
        };
        with_free_proxy(session, |proxy| {
            let result = crate::utils::bounded_output(
                Command::new(python)
                    .arg("src/gemini_guest_test.py")
                    .arg(CHROME)
                    .arg(proxy),
                Duration::from_secs(120),
            )
            .expect("guest Gemini check timed out");
            eprintln!("{}", String::from_utf8_lossy(&result.stdout));
            assert!(result.status.success(), "guest Gemini check did not pass");
        });
    }

    #[test]
    fn wsl_helper_requires_explicit_executable_path() {
        for route in [Route::Happ, Route::Group] {
            assert!(FreeSession::via_windows(Path::new("ag_unlocker.exe"), route).is_err());
            assert!(FreeSession::via_windows(Path::new("/bin/sh"), route).is_err());
        }
    }

    fn with_free_proxy(session: Arc<FreeSession>, check: impl FnOnce(&str)) {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Stop(Arc<AtomicBool>);
        impl Drop for Stop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let stop = Stop(Arc::new(AtomicBool::new(false)));
        let finished = stop.0.clone();
        let worker = thread::spawn(move || {
            while !finished.load(Ordering::SeqCst) {
                if let Ok((stream, _)) = listener.accept() {
                    let session = session.clone();
                    thread::spawn(move || crate::proxy::serve_gemini_free(stream, &session));
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        });
        check(&proxy);
        drop(stop);
        worker.join().unwrap();
    }

    fn check_web(proxy: &str) {
        for (url, expected) in [
            ("https://gemini.google.com/app", "200"),
            ("https://www.gstatic.com/generate_204", "204"),
        ] {
            let response = Command::new("curl")
                .args([
                    "-s",
                    "--max-time",
                    "20",
                    "--noproxy",
                    "",
                    "--proxy",
                    proxy,
                    "-w",
                    "%{http_connect}/%{http_code}",
                    "-o",
                    "/dev/null",
                    url,
                ])
                .output()
                .unwrap();
            let codes = String::from_utf8_lossy(&response.stdout);
            eprintln!("{url} CONNECT/HTTPS {codes}");
            assert_eq!(codes, format!("200/{expected}"));
        }
        let profile = Scratch::new();
        let result = crate::utils::bounded_output(
            Command::new(CHROME)
                .arg(format!("--user-data-dir={}", profile.0.display()))
                .arg(format!("--proxy-server={proxy}"))
                .args([
                    "--headless",
                    "--no-first-run",
                    "--disable-background-networking",
                    "--disable-quic",
                    "--timeout=25000",
                    "--dump-dom",
                    "https://gemini.google.com/app",
                ]),
            Duration::from_secs(60),
        );
        let result = result.expect("Chrome timed out");
        let dom = String::from_utf8_lossy(&result.stdout);
        let app = dom.contains("<chat-app")
            || dom.contains("<bard-sidenav")
            || dom.contains("<gemini-app");
        let consent = dom.contains("consent.google.com") && dom.contains("<form");
        let editor = dom.contains("contenteditable=\"true\"") || dom.contains("<rich-textarea");
        eprintln!(
            "Clean Chrome profile: bytes={} app={app} editor={editor} consent={consent}",
            dom.len()
        );
        assert!(
            result.status.success()
                && ((app && editor) || consent)
                && !dom.contains("ERR_TUNNEL_CONNECTION_FAILED")
        );
    }
}
