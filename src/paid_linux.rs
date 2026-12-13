//! PAID discovery and launch settings for Linux applications.

use crate::paid::{Device, PaidApp};
use crate::patch_binary::{self, RepatchOutcome};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) const LAUNCH_FLAG: &str = "--paid-launch";
pub(crate) const APPS: [PaidApp; 4] = [
    PaidApp::AntigravityDesktop,
    PaidApp::AntigravityIde,
    PaidApp::AntigravityCli,
    PaidApp::GeminiDesktop,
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

pub(crate) fn lock_launch(app: PaidApp) -> Result<fs::File, String> {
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

pub(crate) fn executable(app: PaidApp, install: Option<&Path>) -> Option<PathBuf> {
    if app == PaidApp::GeminiDesktop {
        return crate::gemini_linux::chrome();
    }
    let name = match app {
        PaidApp::AntigravityDesktop => "antigravity",
        PaidApp::AntigravityIde => "antigravity-ide",
        PaidApp::AntigravityCli => "agy",
        _ => return None,
    };
    let mut path = install?.join(name);
    if app == PaidApp::AntigravityCli {
        path = crate::paid_linux_entries::native_cli(path);
    }
    path.is_file().then_some(path)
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

pub(crate) fn require_paid() -> Result<(), String> {
    let license = Device::load()?.check().map_err(String::from)?;
    if !license.eligible {
        return Err(license
            .reason
            .and_then(|reason| reason.user_message())
            .unwrap_or(crate::paid::AUTHORIZATION_REQUIRED)
            .into());
    }

    Ok(())
}

fn launch(app: PaidApp, args: Vec<OsString>) -> Result<i32, String> {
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
    crate::paid_linux_sandbox::launch(app, &executable, args)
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
    if app == PaidApp::AntigravityCli {
        command.arg0(Path::new(&executable).with_file_name("agy"));
    }
    command.env(crate::endpoint::PROXY_ENV_VAR, proxy);
    for name in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        command.env(name, proxy);
    }
    for name in ["no_proxy", "NO_PROXY"] {
        command.env(name, "localhost,127.0.0.1,::1");
    }
    if matches!(app, PaidApp::AntigravityDesktop | PaidApp::AntigravityIde) {
        command
            .arg(format!("--proxy-server={proxy}"))
            .arg("--disable-quic")
            .env("NODE_USE_ENV_PROXY", "1");
    }
    if app != PaidApp::AntigravityCli {
        command.arg("--ozone-platform=wayland");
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
