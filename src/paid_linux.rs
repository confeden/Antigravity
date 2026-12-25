//! PAID discovery and launch settings for Linux applications.

use crate::paid::{require_paid, PaidApp};
use crate::patch_binary::{self, RepatchOutcome};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub(crate) const LAUNCH_FLAG: &str = "--paid-launch";
pub(crate) const APPS: [PaidApp; 6] = [
    PaidApp::AntigravityDesktop,
    PaidApp::AntigravityIde,
    PaidApp::AntigravityCli,
    PaidApp::GeminiDesktop,
    PaidApp::ClaudeCode,
    PaidApp::CodexCli,
];

pub(crate) fn is_cli(app: PaidApp) -> bool {
    matches!(
        app,
        PaidApp::AntigravityCli | PaidApp::ClaudeCode | PaidApp::CodexCli
    )
}

pub(crate) fn runtime_dir() -> io::Result<PathBuf> {
    let uid = unsafe { libc::geteuid() };
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")));
    let metadata = fs::symlink_metadata(&dir)?;
    if !dir.is_absolute()
        || !metadata.is_dir()
        || metadata.uid() != uid
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "XDG_RUNTIME_DIR is not private",
        ));
    }
    Ok(dir)
}

fn open_lock_file(app: PaidApp) -> Result<fs::File, String> {
    let lock_path = runtime_dir()
        .map_err(|error| error.to_string())?
        .join(format!("agunlocker-{}.lock", app.id()));
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_path)
        .map_err(|error| error.to_string())?;
    if !file
        .metadata()
        .map_err(|error| error.to_string())?
        .is_file()
    {
        return Err("Неверный файл блокировки PAID.".into());
    }
    Ok(file)
}

pub(crate) fn lock_launch(app: PaidApp) -> Result<fs::File, String> {
    let file = open_lock_file(app)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) if app == PaidApp::GeminiDesktop => {
            Err("Сначала закройте окно Gemini (AI Unlocker) или вкладки, открытые через расширение.".into())
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            Err("Для этого приложения или общего сервера уже выполняется запуск через PAID.".into())
        }
        Err(error) => Err(error.to_string()),
    }
}

/// Short-lived lock used only while resolving/patching a multi-instance CLI,
/// waiting briefly if another terminal is preparing or toggling the wrapper.
pub(crate) fn lock_prepare(app: PaidApp) -> Result<fs::File, String> {
    let file = open_lock_file(app)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err("Не удалось дождаться завершения подготовки другого запуска через PAID.".into());
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

fn requests_shared_server(args: &[OsString]) -> bool {
    args.first().is_some_and(|arg| arg == "server")
        || args.iter().take_while(|arg| *arg != "--").any(|arg| {
            let flag = arg.as_encoded_bytes();
            flag == b"--server"
                || flag.starts_with(b"--server=")
                || flag.starts_with(b"--no-server=")
        })
}

fn has_no_server_flag(args: &[OsString]) -> bool {
    args.iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--no-server")
}

pub(crate) fn executable(app: PaidApp, install: Option<&Path>) -> Option<PathBuf> {
    if app == PaidApp::GeminiDesktop {
        return crate::gemini_linux::chrome();
    }
    if crate::paid_linux_entries::is_agent_cli(app) {
        let spec = crate::paid_linux_entries::cli_spec(app)?;
        let entry = match install {
            Some(dir) => dir.join(spec.name),
            None => crate::paid_linux_entries::find_agent_cli(app)?,
        };
        return crate::paid_linux_entries::agent_native(spec, entry);
    }
    let dir = install?;
    match app {
        PaidApp::AntigravityDesktop => ["antigravity-app", "antigravity", "Antigravity"]
            .into_iter()
            .map(|name| dir.join(name))
            .find(|path| path.is_file()),
        PaidApp::AntigravityIde => {
            let path = dir.join("antigravity-ide");
            path.is_file().then_some(path)
        }
        PaidApp::AntigravityCli => {
            let mut path = dir.join("agy");
            path = crate::paid_linux_entries::native_cli(path);
            path = crate::patch_binary::resolve_cli_wrapper(&path);
            path.is_file().then_some(path)
        }
        _ => None,
    }
}

fn already_running(executable: &Path, backends: &[PathBuf]) -> io::Result<bool> {
    let executable = fs::canonicalize(executable)?;
    let uid = unsafe { libc::geteuid() };
    Ok(fs::read_dir("/proc")?.flatten().any(|entry| {
        if !entry
            .file_name()
            .to_string_lossy()
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            || !entry.metadata().is_ok_and(|metadata| metadata.uid() == uid)
        {
            return false;
        }
        fs::read_link(entry.path().join("exe"))
            .is_ok_and(|path| path == executable || backends.contains(&path))
    }))
}

fn patch_backends(app: PaidApp, backends: &[PathBuf]) -> Result<(), String> {
    for backend in backends {
        match patch_binary::repatch_before_launch(backend) {
            RepatchOutcome::AlreadyPatched | RepatchOutcome::Repatched(_) => {}
            RepatchOutcome::SignatureMissing => {
                return Err(format!(
                    "{}: сигнатура не найдена в {}",
                    app.label(),
                    backend.display()
                ));
            }
            RepatchOutcome::Failed(error) | RepatchOutcome::Deferred(error) => {
                return Err(format!("{}: {} — {error}", app.label(), backend.display()));
            }
        }
    }
    Ok(())
}

fn launch(app: PaidApp, args: Vec<OsString>) -> Result<i32, String> {
    if crate::paid_linux_entries::is_agent_cli(app) {
        // Resolve the native target under the wrapper lock so a concurrent toggle
        // cannot sit half-applied, then release the lock so multiple terminal
        // sessions of Claude Code or Codex CLI can run simultaneously.
        let executable = {
            let _resolve_lock = lock_prepare(app).ok();
            executable(app, None)
                .ok_or_else(|| format!("{}: исполняемый файл не найден", app.label()))?
        };
        require_paid()?;
        return if crate::settings::paid_linux_direct_net() {
            launch_direct(app, &executable, &[], args)
        } else {
            crate::paid_linux_sandbox::launch(app, &executable, args)
        };
    }
    if app == PaidApp::AntigravityCli {
        if requests_shared_server(&args) {
            return Err("PAID запускает отдельный сеанс agy. Общий сервер не поддерживается.".into());
        }
        require_paid()?;
        let (executable, backends) = {
            let _prepare_lock = lock_prepare(app)?;
            let rows = crate::ops::collect_install_rows_fast();
            let install = crate::paid_linux_entries::preferred_install_for(app, &rows)
                .or_else(|| {
                    crate::find_all_installs()
                        .into_iter()
                        .find(|path| {
                            crate::install_label(path) == app.label()
                                && !crate::is_gemini_bin(path)
                        })
                })
                .ok_or_else(|| format!("{}: установка не найдена", app.label()))?;
            let executable = executable(app, Some(&install))
                .ok_or_else(|| format!("{}: исполняемый файл не найден", app.label()))?;
            let backends = patch_binary::binary_targets(&install);
            if backends.is_empty() {
                return Err(format!(
                    "{}: не найден сервер Antigravity. Запустите приложение один раз для установки компонентов.",
                    app.label()
                ));
            }
            patch_backends(app, &backends)?;
            (executable, backends)
        };
        return if crate::settings::paid_linux_direct_net() {
            launch_direct(app, &executable, &backends, args)
        } else {
            crate::paid_linux_sandbox::launch(app, &executable, args)
        };
    }
    let _launch_lock = lock_launch(app)?;
    require_paid()?;
    if app == PaidApp::GeminiDesktop {
        if !args.is_empty() {
            return Err("Gemini запускается без дополнительных аргументов.".into());
        }
        return crate::gemini_linux::launch_paid();
    }
    let rows = crate::ops::collect_install_rows_fast();
    let install = rows
        .iter()
        .find(|row| row.label == app.label())
        .and_then(|row| row.path.clone())
        .or_else(|| {
            crate::find_all_installs()
                .into_iter()
                .find(|path| crate::install_label(path) == app.label())
        })
        .ok_or_else(|| format!("{}: установка не найдена", app.label()))?;
    let executable = executable(app, Some(&install))
        .ok_or_else(|| format!("{}: исполняемый файл не найден", app.label()))?;
    if app == PaidApp::AntigravityIde {
        if let Ok(true) = crate::paid_linux_entries::unwrap_gemini_bin_if_wrapped() {
            crate::dns_forwarder::log_proxy(
                "Восстановлен ~/.gemini/bin/agy из PAID-обёртки CLI для Antigravity IDE",
            );
        }
    }
    let backends = patch_binary::binary_targets(&install);
    if backends.is_empty() {
        return Err(format!(
            "{}: не найден сервер Antigravity. Запустите приложение один раз для установки компонентов.",
            app.label()
        ));
    }
    if already_running(&executable, &backends).map_err(|error| error.to_string())? {
        return Err(format!(
            "{}: полностью закройте приложение и его фоновые процессы перед запуском через PAID.",
            app.label()
        ));
    }
    patch_backends(app, &backends)?;
    let mut args = args;
    if matches!(app, PaidApp::AntigravityDesktop | PaidApp::AntigravityIde)
        && existing_shortcut_no_sandbox(app)
        && !args.iter().any(|arg| arg == "--no-sandbox")
    {
        args.insert(0, "--no-sandbox".into());
    }
    if crate::settings::paid_linux_direct_net() {
        launch_direct(app, &executable, &backends, args)
    } else {
        crate::paid_linux_sandbox::launch(app, &executable, args)
    }
}

const DIRECT_WAIT: Duration = Duration::from_millis(15);
const MAX_ANCESTOR_HOPS: usize = 16;

struct DirectAuthContext {
    child_pid: u32,
    uid: u32,
    proxy_port: u16,
    proxy_env_entry: String,
    allowed_exes: Vec<PathBuf>,
}

fn is_dedicated_agent_binary(app: PaidApp, canon: &Path) -> bool {
    let Some(name) = canon.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    match app {
        PaidApp::ClaudeCode => lower.contains("claude"),
        PaidApp::CodexCli => lower.contains("codex"),
        _ => true,
    }
}

fn command_direct(app: PaidApp, executable: &Path, proxy: &str, args: Vec<OsString>) -> Command {
    let mut command = Command::new(executable);
    if let Some(spec) = crate::paid_linux_entries::cli_spec(app) {
        command.arg0(executable.with_file_name(spec.name));
    }
    if crate::paid_linux_entries::is_agent_cli(app) {
        command.env_remove(crate::endpoint::PROXY_ENV_VAR);
        for name in [
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "ws_proxy",
            "wss_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "WS_PROXY",
            "WSS_PROXY",
        ] {
            command.env(name, proxy);
        }
        for name in ["no_proxy", "NO_PROXY"] {
            command.env(name, "localhost,127.0.0.1,::1");
        }
        command.env("NODE_USE_ENV_PROXY", "1");
    } else {
        command.env(crate::endpoint::PROXY_ENV_VAR, proxy);
        // Drop inherited generic proxy variables so child tools (`ssh`, `scp`,
        // `rsync`, `docker`, `git`, `curl`) use host networking directly while
        // patched Antigravity binaries use `AG_LS_PROXY`.
        for name in [
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ] {
            command.env_remove(name);
        }
    }
    if matches!(app, PaidApp::AntigravityDesktop | PaidApp::AntigravityIde) {
        command
            .arg(format!("--proxy-server={proxy}"))
            .arg("--disable-quic");
    }
    if app == PaidApp::AntigravityCli && !has_no_server_flag(&args) {
        command.arg("--no-server");
    }
    command.args(args);
    command
}

fn launch_direct(
    app: PaidApp,
    executable: &Path,
    backends: &[PathBuf],
    args: Vec<OsString>,
) -> Result<i32, String> {
    launch_direct_inner(app, executable, backends, args)
        .map_err(|error| format!("{}: прямой запуск PAID — {error}", app.label()))
}

fn launch_direct_inner(
    app: PaidApp,
    executable: &Path,
    backends: &[PathBuf],
    args: Vec<OsString>,
) -> io::Result<i32> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let proxy_port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let proxy_url = format!("http://127.0.0.1:{proxy_port}");
    let mut allowed_exes = Vec::new();
    if let Ok(canon) = fs::canonicalize(executable) {
        if is_dedicated_agent_binary(app, &canon) {
            allowed_exes.push(canon);
        }
    }
    for backend in backends {
        if let Ok(canon) = fs::canonicalize(backend) {
            if !allowed_exes.contains(&canon) {
                allowed_exes.push(canon);
            }
        }
    }
    let proxy_env_entry = if crate::paid_linux_entries::is_agent_cli(app) {
        format!("HTTPS_PROXY={proxy_url}")
    } else {
        format!("{}={proxy_url}", crate::endpoint::PROXY_ENV_VAR)
    };
    let mut child = command_direct(app, executable, &proxy_url, args).spawn()?;
    let auth = Arc::new(DirectAuthContext {
        child_pid: child.id(),
        uid: unsafe { libc::geteuid() },
        proxy_port,
        proxy_env_entry,
        allowed_exes,
    });
    let exit = serve_direct_until_exit(&listener, &mut child, &auth);
    if exit.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    exit
}

fn serve_direct_until_exit(
    listener: &TcpListener,
    child: &mut Child,
    auth: &Arc<DirectAuthContext>,
) -> io::Result<i32> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.code().unwrap_or(1));
        }
        match listener.accept() {
            Ok((mut stream, peer)) => {
                if peer.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST)
                    || !authorize_direct_client(peer.port(), auth)
                {
                    crate::dns_forwarder::log_proxy(&format!(
                        "PAID direct proxy: blocked unauthorized local client ({peer})"
                    ));
                    continue;
                }
                thread::spawn(move || {
                    if let Err(error) = crate::proxy::serve_paid_linux(
                        &mut stream,
                        TcpStream::try_clone,
                        TcpStream::set_read_timeout,
                        TcpStream::set_write_timeout,
                    ) {
                        if !matches!(
                            error.kind(),
                            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                        ) {
                            crate::dns_forwarder::log_proxy(&format!(
                                "PAID direct proxy: {error}"
                            ));
                        }
                    }
                });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(DIRECT_WAIT),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn parse_proc_net_tcp_inode(content: &str, local_port: u16, remote_port: u16) -> Option<u64> {
    let local_hex = format!("0100007F:{local_port:04X}");
    let remote_hex = format!("0100007F:{remote_port:04X}");
    for line in content.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let (Some(_sl), Some(local), Some(remote), Some(state)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if state == "0A" || local != local_hex || remote != remote_hex {
            continue;
        }
        if let Some(inode) = fields.nth(5).and_then(|s| s.parse::<u64>().ok()) {
            if inode > 0 {
                return Some(inode);
            }
        }
    }
    None
}

fn parse_proc_stat_ppid(stat: &str) -> Option<u32> {
    let close = stat.rfind(')')?;
    let mut fields = stat.get(close + 1..)?.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse().ok()
}

fn find_loopback_peer_pid(local_port: u16, remote_port: u16, uid: u32) -> Option<u32> {
    let tcp = fs::read_to_string("/proc/net/tcp").ok()?;
    let inode = parse_proc_net_tcp_inode(&tcp, local_port, remote_port)?;
    let target = format!("socket:[{inode}]");
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        if !entry.metadata().is_ok_and(|meta| meta.uid() == uid) {
            continue;
        }
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if fs::read_link(fd.path())
                .ok()
                .is_some_and(|link| link.as_os_str() == target.as_str())
            {
                return Some(pid);
            }
        }
    }
    None
}

fn is_descendant_of(pid: u32, root_pid: u32) -> bool {
    let mut cur = pid;
    for _ in 0..MAX_ANCESTOR_HOPS {
        if cur == root_pid {
            return true;
        }
        if cur <= 1 {
            return false;
        }
        let Ok(stat) = fs::read_to_string(format!("/proc/{cur}/stat")) else {
            return false;
        };
        let Some(ppid) = parse_proc_stat_ppid(&stat) else {
            return false;
        };
        if ppid == cur {
            return false;
        }
        cur = ppid;
    }
    false
}

fn has_proxy_env(pid: u32, expected_entry: &str) -> bool {
    let Ok(raw) = fs::read(format!("/proc/{pid}/environ")) else {
        return false;
    };
    raw.split(|&b| b == 0)
        .any(|item| item == expected_entry.as_bytes())
}

fn is_allowed_exe(pid: u32, allowed_exes: &[PathBuf]) -> bool {
    if allowed_exes.is_empty() {
        return false;
    }
    fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| fs::canonicalize(p).ok())
        .is_some_and(|canon| allowed_exes.contains(&canon))
}

fn authorize_direct_client(peer_port: u16, auth: &DirectAuthContext) -> bool {
    let Some(pid) = find_loopback_peer_pid(peer_port, auth.proxy_port, auth.uid) else {
        return false;
    };
    is_descendant_of(pid, auth.child_pid)
        || has_proxy_env(pid, &auth.proxy_env_entry)
        || is_allowed_exe(pid, &auth.allowed_exes)
}

pub(crate) fn command_in_sandbox(
    app: PaidApp,
    executable: OsString,
    proxy: &str,
    args: impl Iterator<Item = OsString>,
) -> io::Result<Command> {
    if app == PaidApp::GeminiDesktop {
        return crate::gemini_linux::command(&executable, proxy);
    }
    let mut command = Command::new(&executable);
    if let Some(spec) = crate::paid_linux_entries::cli_spec(app) {
        command.arg0(Path::new(&executable).with_file_name(spec.name));
    }
    if app.is_antigravity() {
        command.env(crate::endpoint::PROXY_ENV_VAR, proxy);
    }
    for name in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "ws_proxy",
        "wss_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "WS_PROXY",
        "WSS_PROXY",
    ] {
        command.env(name, proxy);
    }
    for name in ["no_proxy", "NO_PROXY"] {
        command.env(name, "localhost,127.0.0.1,::1");
    }
    if matches!(
        app,
        PaidApp::AntigravityDesktop
            | PaidApp::AntigravityIde
            | PaidApp::ClaudeCode
            | PaidApp::CodexCli
    ) {
        command.env("NODE_USE_ENV_PROXY", "1");
    }
    if matches!(app, PaidApp::AntigravityDesktop | PaidApp::AntigravityIde) {
        command
            .arg(format!("--proxy-server={proxy}"))
            .arg("--disable-quic");
    }
    if !is_cli(app) {
        command.arg("--ozone-platform=wayland");
    }
    let args: Vec<OsString> = args.collect();
    if app == PaidApp::AntigravityCli && !has_no_server_flag(&args) {
        command.arg("--no-server");
    }
    command.args(args);
    Ok(command)
}

fn existing_shortcut_no_sandbox(app: PaidApp) -> bool {
    let Some(data) = std::env::var_os("XDG_DATA_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
    else {
        return false;
    };
    let apps_dir = data.join("applications");
    crate::paid_linux_entries::desktop_names(app)
        .iter()
        .any(|name| {
            fs::read_to_string(apps_dir.join(name)).is_ok_and(|source| {
                source
                    .lines()
                    .filter_map(|line| line.strip_prefix("Exec="))
                    .any(|line| line.split_whitespace().any(|arg| arg == "--no-sandbox"))
            })
        })
}

pub(crate) fn run() -> i32 {
    let mut args = std::env::args_os().skip(2).peekable();
    let gui = args.next_if(|arg| arg == "--gui").is_some();
    let requested = args.next().and_then(|id| PaidApp::from_id(id.to_str()?));
    let Some(app) = requested.filter(|app| APPS.contains(app)) else {
        let error = if requested == Some(PaidApp::AntigravityVscode) {
            "Antigravity для VS Code пока не поддерживает запуск через PAID на Linux."
        } else {
            "Укажите поддерживаемое приложение для запуска через PAID."
        };
        eprintln!("{error}");
        if gui {
            crate::utils::message_box(crate::APP_NAME, error);
        }
        return 2;
    };
    let mut args = args.collect::<Vec<_>>();
    if args.first().is_some_and(|arg| arg == "--") {
        args.remove(0);
    }
    match launch(app, args) {
        Ok(status) if gui && status != 0 => {
            let error = format!(
                "{}: запуск через PAID завершился с кодом {status}. Подробности можно увидеть при запуске из терминала с аргументами {LAUNCH_FLAG} {}.",
                app.label(),
                app.id()
            );
            crate::dns_forwarder::log_proxy(&error);
            crate::utils::message_box(crate::APP_NAME, &error);
            status
        }
        Ok(status) => status,
        Err(error) => {
            crate::dns_forwarder::log_proxy(&format!("PAID {}: {error}", app.label()));
            eprintln!("{error}");
            if gui {
                crate::utils::message_box(crate::APP_NAME, &error);
            }
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_direct_sets_only_ag_ls_proxy_and_clears_generic_proxies() {
        let cli = command_direct(
            PaidApp::AntigravityCli,
            Path::new("/opt/antigravity/agy"),
            "http://127.0.0.1:44111",
            vec!["--help".into()],
        );
        let envs: Vec<(String, Option<String>)> = cli
            .get_envs()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|s| s.to_string_lossy().into_owned())))
            .collect();
        assert!(envs.iter().any(|(k, v)| {
            k == crate::endpoint::PROXY_ENV_VAR && v.as_deref() == Some("http://127.0.0.1:44111")
        }));
        for removed in ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"] {
            assert!(
                envs.iter().any(|(k, v)| k == removed && v.is_none()),
                "expected {removed} to be removed"
            );
        }
        let cli_args: Vec<String> = cli.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(cli_args, vec!["--no-server", "--help"]);

        let desktop = command_direct(
            PaidApp::AntigravityDesktop,
            Path::new("/opt/antigravity/antigravity"),
            "http://127.0.0.1:44112",
            Vec::new(),
        );
        let desk_args: Vec<String> = desktop
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(desk_args.contains(&"--proxy-server=http://127.0.0.1:44112".to_string()));
        assert!(desk_args.contains(&"--disable-quic".to_string()));
        assert!(!desk_args.iter().any(|a| a.starts_with("--ozone-platform")));
    }

    #[test]
    fn agent_cli_commands_set_standard_proxies_and_skip_wayland_flags() {
        for (app, path) in [
            (PaidApp::ClaudeCode, "/home/user/.local/share/claude/versions/2.1.50"),
            (PaidApp::CodexCli, "/usr/local/bin/codex"),
        ] {
            let direct = command_direct(
                app,
                Path::new(path),
                "http://127.0.0.1:44222",
                vec!["--version".into()],
            );
            let direct_envs: Vec<(String, Option<String>)> = direct
                .get_envs()
                .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|s| s.to_string_lossy().into_owned())))
                .collect();
            assert!(direct_envs.iter().any(|(k, v)| k == "HTTPS_PROXY" && v.as_deref() == Some("http://127.0.0.1:44222")));
            assert!(direct_envs.iter().any(|(k, v)| k == "WSS_PROXY" && v.as_deref() == Some("http://127.0.0.1:44222")));
            assert!(direct_envs.iter().any(|(k, v)| k == "NO_PROXY" && v.as_deref() == Some("localhost,127.0.0.1,::1")));
            assert!(direct_envs.iter().any(|(k, v)| k == crate::endpoint::PROXY_ENV_VAR && v.is_none()));
            let direct_args: Vec<String> = direct.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
            assert_eq!(direct_args, vec!["--version"]);

            let sandboxed = command_in_sandbox(
                app,
                path.into(),
                "http://127.0.0.1:44333",
                vec![OsString::from("exec")].into_iter(),
            )
            .unwrap();
            let sb_args: Vec<String> = sandboxed.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
            assert_eq!(sb_args, vec!["exec"]);
            let sb_envs: Vec<(String, Option<String>)> = sandboxed
                .get_envs()
                .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|s| s.to_string_lossy().into_owned())))
                .collect();
            assert!(sb_envs.iter().any(|(k, v)| k == "HTTPS_PROXY" && v.as_deref() == Some("http://127.0.0.1:44333")));
            assert!(!sb_envs.iter().any(|(k, _)| k == crate::endpoint::PROXY_ENV_VAR));
        }
        assert!(!is_dedicated_agent_binary(PaidApp::CodexCli, Path::new("/usr/bin/node")));
        assert!(is_dedicated_agent_binary(PaidApp::CodexCli, Path::new("/usr/local/bin/codex")));
        assert!(is_dedicated_agent_binary(PaidApp::ClaudeCode, Path::new("/home/u/.claude/local/claude")));
    }

    #[test]
    fn parse_proc_net_tcp_inode_matches_connected_loopback_socket() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9C40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000000000000000 100 0 0 10 0
   1: 0100007F:D431 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 98765 1 0000000000000000 100 0 0 10 0
";
        assert_eq!(parse_proc_net_tcp_inode(sample, 0xD431, 0x9C40), Some(98765));
        assert_eq!(parse_proc_net_tcp_inode(sample, 0x9C40, 0x0000), None);
    }

    #[test]
    fn parse_proc_stat_ppid_handles_spaces_and_parens_in_comm() {
        let stat = "12345 (Web Content (isolated) helper) S 6789 12345 12345 0 -1 4194304";
        assert_eq!(parse_proc_stat_ppid(stat), Some(6789));
    }

    #[test]
    fn find_loopback_peer_pid_resolves_current_process() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (_accepted, peer) = listener.accept().unwrap();
        let uid = unsafe { libc::geteuid() };
        assert_eq!(
            find_loopback_peer_pid(peer.port(), port, uid),
            Some(std::process::id())
        );
        drop(client);
    }

    #[test]
    fn antigravity_cli_rejects_shared_server_and_injects_no_server_once() {
        for flag in ["server", "--server", "--server=true", "--no-server=false"] {
            assert!(requests_shared_server(&[flag.into()]), "expected {flag} to be rejected");
        }
        assert!(!requests_shared_server(&["-p".into(), "server".into()]));
        assert!(!requests_shared_server(&["--".into(), "--server".into()]));

        let direct_with_existing = command_direct(
            PaidApp::AntigravityCli,
            Path::new("/opt/antigravity/agy"),
            "http://127.0.0.1:44111",
            vec!["--no-server".into(), "-p".into(), "hi".into()],
        );
        let direct_args: Vec<String> = direct_with_existing
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(direct_args, vec!["--no-server", "-p", "hi"]);

        let sb_default = command_in_sandbox(
            PaidApp::AntigravityCli,
            "/opt/antigravity/agy".into(),
            "http://127.0.0.1:44111",
            vec![OsString::from("-p"), OsString::from("hi")].into_iter(),
        )
        .unwrap();
        let sb_args: Vec<String> = sb_default
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(sb_args, vec!["--no-server", "-p", "hi"]);

        let sb_with_existing = command_in_sandbox(
            PaidApp::AntigravityCli,
            "/opt/antigravity/agy".into(),
            "http://127.0.0.1:44111",
            vec![OsString::from("--no-server"), OsString::from("-p"), OsString::from("hi")].into_iter(),
        )
        .unwrap();
        let sb_existing_args: Vec<String> = sb_with_existing
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(sb_existing_args, vec!["--no-server", "-p", "hi"]);
    }

    #[test]
    fn lock_prepare_waits_for_release_and_allows_sequential_prepares() {
        if runtime_dir().is_err() {
            return;
        }
        let guard = lock_launch(PaidApp::AntigravityCli).unwrap();
        let waiter = thread::spawn(|| {
            let start = std::time::Instant::now();
            let _lock = lock_prepare(PaidApp::AntigravityCli).unwrap();
            start.elapsed()
        });
        thread::sleep(Duration::from_millis(80));
        drop(guard);
        let waited = waiter.join().unwrap();
        assert!(
            waited >= Duration::from_millis(50),
            "expected lock_prepare to wait for holder release, waited {waited:?}"
        );
    }

    #[test]
    fn executable_finds_antigravity_app_and_legacy_names() {
        let base = std::env::temp_dir().join(format!(
            "ag_paid_linux_exec_{}",
            crate::paid::next_conn_id()
        ));
        let _ = fs::remove_dir_all(&base);
        let dir_new = base.join("new");
        let dir_legacy = base.join("legacy");
        let dir_cap = base.join("cap");
        let dir_both = base.join("both");
        for dir in [&dir_new, &dir_legacy, &dir_cap, &dir_both] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(dir_new.join("antigravity-app"), b"bin").unwrap();
        fs::write(dir_legacy.join("antigravity"), b"bin").unwrap();
        fs::write(dir_cap.join("Antigravity"), b"bin").unwrap();
        fs::write(dir_both.join("antigravity-app"), b"bin").unwrap();
        fs::write(dir_both.join("antigravity"), b"bin").unwrap();

        assert_eq!(
            executable(PaidApp::AntigravityDesktop, Some(&dir_new)),
            Some(dir_new.join("antigravity-app"))
        );
        assert_eq!(
            executable(PaidApp::AntigravityDesktop, Some(&dir_legacy)),
            Some(dir_legacy.join("antigravity"))
        );
        assert_eq!(
            executable(PaidApp::AntigravityDesktop, Some(&dir_cap)),
            Some(dir_cap.join("Antigravity"))
        );
        assert_eq!(
            executable(PaidApp::AntigravityDesktop, Some(&dir_both)),
            Some(dir_both.join("antigravity-app"))
        );

        let _ = fs::remove_dir_all(&base);
    }
}
