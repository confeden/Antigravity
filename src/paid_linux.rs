//! Process-scoped PAID proxy settings for Antigravity on Linux.

use crate::paid::{Device, PaidApp};
use crate::patch_binary::{self, RepatchOutcome};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::net::{SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

pub(crate) const LAUNCH_FLAG: &str = "--paid-launch";
pub(crate) const APPS: [PaidApp; 4] = [
    PaidApp::AntigravityDesktop,
    PaidApp::AntigravityIde,
    PaidApp::AntigravityCli,
    PaidApp::AntigravityVscode,
];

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

fn lock_launch(app: PaidApp) -> Result<fs::File, String> {
    let lock_name = match app {
        PaidApp::AntigravityIde | PaidApp::AntigravityVscode => "antigravity-ide",
        _ => app.id(),
    };
    let lock_path = runtime_dir()
        .map_err(|error| error.to_string())?
        .join(format!("agunlocker-{lock_name}.lock"));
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
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => {
            Err("Для этого приложения или общего сервера уже выполняется запуск через PAID.".into())
        }
        Err(error) => Err(error.to_string()),
    }
}

fn find_editor() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let path = std::env::var_os("PATH")?;
    for (command, profile) in [("code", ".vscode"), ("code-insiders", ".vscode-insiders")] {
        let extensions = home.join(profile).join("extensions");
        let installed = fs::read_dir(extensions).is_ok_and(|entries| {
            entries.flatten().any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("google.google-antigravity-")
            })
        });
        if installed {
            if let Some(executable) = std::env::split_paths(&path)
                .map(|dir| dir.join(command))
                .filter(|path| path.is_absolute())
                .filter_map(|path| fs::canonicalize(path).ok())
                .find_map(|path| {
                    // The official tar and Debian installs put the CLI script
                    // under bin/ and the Electron process one directory above.
                    let native = path.parent()?.parent()?.join(command);
                    (path.parent()?.file_name()? == "bin" && native.is_file()).then_some(native)
                })
            {
                return Some(executable);
            }
        }
    }
    None
}

pub(crate) fn executable(app: PaidApp, install: Option<&Path>) -> Option<PathBuf> {
    if app == PaidApp::AntigravityVscode {
        return find_editor();
    }
    let name = match app {
        PaidApp::AntigravityDesktop => "antigravity",
        PaidApp::AntigravityIde => "antigravity-ide",
        PaidApp::AntigravityCli => "agy",
        _ => return None,
    };
    let path = install?.join(name);
    path.is_file().then_some(path)
}

fn already_running(executable: &Path, backends: &[PathBuf], editor: bool) -> io::Result<bool> {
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
        fs::read_link(entry.path().join("exe")).is_ok_and(|path| {
            path == executable
                || backends.contains(&path)
                || (editor
                    && path
                        .file_name()
                        .is_some_and(|name| name == "code" || name == "code-insiders"))
        })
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
        if app == PaidApp::AntigravityVscode {
            patch_binary::patch_proxy_var_with(backend, false)
                .map_err(|error| format!("{}: {} — {error}", app.label(), backend.display()))?;
        }
    }
    Ok(())
}

// Linux does not provide SO_PEERCRED for TCP. Find the connecting TCP socket's
// UID using both ends of its loopback tuple. Deny a connection we cannot verify.
fn same_user(stream: &TcpStream, uid: u32) -> bool {
    let (Ok(std::net::SocketAddr::V4(client)), Ok(std::net::SocketAddr::V4(server))) =
        (stream.peer_addr(), stream.local_addr())
    else {
        return false;
    };
    fn kernel_addr(addr: SocketAddrV4) -> String {
        format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(addr.ip().octets()),
            addr.port()
        )
    }
    let from = kernel_addr(client);
    let to = kernel_addr(server);
    fs::read_to_string("/proc/net/tcp").is_ok_and(|table| {
        table.lines().skip(1).any(|line| {
            let mut fields = line.split_whitespace().skip(1);
            fields.next() == Some(from.as_str())
                && fields.next() == Some(to.as_str())
                && fields.nth(4).and_then(|value| value.parse().ok()) == Some(uid)
        })
    })
}

fn launch(app: PaidApp, args: Vec<OsString>) -> Result<i32, String> {
    let _launch_lock = lock_launch(app)?;
    let license = Device::load()?.check().map_err(String::from)?;
    if !license.eligible {
        return Err(license
            .reason
            .and_then(|reason| reason.user_message())
            .unwrap_or(crate::paid::AUTHORIZATION_REQUIRED)
            .into());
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
    let backends = patch_binary::binary_targets(&install);
    if backends.is_empty() {
        return Err(format!(
            "{}: не найден сервер Antigravity. Запустите приложение один раз для установки компонентов.",
            app.label()
        ));
    }
    let editor = app == PaidApp::AntigravityVscode;
    if already_running(&executable, &backends, editor).map_err(|error| error.to_string())? {
        return Err(format!(
            "{}: полностью закройте приложение и его фоновые процессы перед запуском через PAID.",
            app.label()
        ));
    }
    patch_backends(app, &backends)?;

    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|error| error.to_string())?;
    listener
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    let proxy = format!(
        "http://{}",
        listener.local_addr().map_err(|error| error.to_string())?
    );
    let mut command = Command::new(executable);
    command.env(crate::endpoint::PROXY_ENV_VAR, &proxy);
    if editor {
        // Only the patched agy backend reads our private proxy variable.
        command.arg("--new-window");
    } else {
        for name in [
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ] {
            command.env(name, &proxy);
        }
        for name in ["no_proxy", "NO_PROXY"] {
            command.env(name, "localhost,127.0.0.1,::1");
        }
    }
    if matches!(app, PaidApp::AntigravityDesktop | PaidApp::AntigravityIde) {
        command
            .arg(format!("--proxy-server={proxy}"))
            .arg("--disable-quic")
            .env("NODE_USE_ENV_PROXY", "1");
        if existing_shortcut_no_sandbox(app) && !args.iter().any(|arg| arg == "--no-sandbox") {
            command.arg("--no-sandbox");
        }
    }
    let mut child = command
        .args(args)
        .spawn()
        .map_err(|error| error.to_string())?;
    let uid = unsafe { libc::geteuid() };
    loop {
        if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
            return Ok(status.code().unwrap_or(1));
        }
        match listener.accept() {
            Ok((mut stream, _)) if same_user(&stream, uid) => {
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
                            crate::dns_forwarder::log_proxy(&format!("PAID proxy: {error}"));
                        }
                    }
                });
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.to_string()),
        }
    }
}

fn existing_shortcut_no_sandbox(app: PaidApp) -> bool {
    let Some(data) = std::env::var_os("XDG_DATA_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
    else {
        return false;
    };
    let name = if app == PaidApp::AntigravityIde {
        "antigravity-ide.desktop"
    } else {
        "antigravity.desktop"
    };
    fs::read_to_string(data.join("applications").join(name)).is_ok_and(|source| {
        source
            .lines()
            .filter_map(|line| line.strip_prefix("Exec="))
            .any(|line| line.split_whitespace().any(|arg| arg == "--no-sandbox"))
    })
}

pub(crate) fn run() -> i32 {
    let mut args = std::env::args_os().skip(2).peekable();
    let gui = args.next_if(|arg| arg == "--gui").is_some();
    let Some(app) = args
        .next()
        .and_then(|id| PaidApp::from_id(id.to_str()?))
        .filter(|app| APPS.contains(app))
    else {
        eprintln!("Укажите приложение Antigravity для запуска через PAID.");
        return 2;
    };
    let mut args = args.collect::<Vec<_>>();
    if args.first().is_some_and(|arg| arg == "--") {
        args.remove(0);
    }
    match launch(app, args) {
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
    fn loopback_peer_belongs_to_the_connecting_user() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let uid = unsafe { libc::geteuid() };
        assert!(same_user(&accepted, uid));
        assert!(!same_user(&accepted, uid.wrapping_add(1)));
    }
}
