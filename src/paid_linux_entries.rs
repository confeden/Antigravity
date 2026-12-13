//! User-owned Linux application launchers and reversible FREE/PAID switching.

use crate::paid::{PaidApp, PaidAppStatus};
use crate::paid_linux::{APPS, LAUNCH_FLAG};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const DESKTOP_MARK: &str = "# AI Unlocker PAID entry ";
const CLI_MARK: &str = "#!/bin/sh\n# AI Unlocker PAID CLI\n";
const CLI_SHADOW_MARK: &str = "# AI Unlocker PAID CLI shadow ";
const CLI_BACKUP: &str = ".agy-agunlocker-original";

fn desktop_name(app: PaidApp) -> Option<&'static str> {
    match app {
        PaidApp::AntigravityDesktop => Some("antigravity.desktop"),
        PaidApp::AntigravityIde => Some("antigravity-ide.desktop"),
        _ => None,
    }
}

pub(super) fn desktop_path(name: &str) -> io::Result<PathBuf> {
    // Use the same XDG data root as the application installer and the relay.
    let data = crate::dns_forwarder::log_dir();
    let base = data
        .parent()
        .filter(|base| base.is_absolute())
        .ok_or_else(|| io::Error::other("Каталог данных пользователя недоступен."))?;
    Ok(base.join("applications").join(name))
}

pub(super) fn read_user_entry(path: &Path) -> io::Result<Option<(String, u32)>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::other(
            "Ярлык должен быть обычным файлом пользователя.",
        ));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(Some((text, metadata.mode() & 0o777)))
}

fn cli_wrapper(path: &Path) -> bool {
    let mut prefix = [0u8; CLI_MARK.len()];
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .is_ok_and(|mut file| {
            file.metadata().is_ok_and(|metadata| metadata.is_file())
                && file.read_exact(&mut prefix).is_ok()
                && prefix == CLI_MARK.as_bytes()
        })
}

fn shadow_cli_path_for(home: &Path) -> PathBuf {
    home.join(".local/bin").join("agy")
}

fn shadow_cli_path() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME не задан."))?;
    Ok(shadow_cli_path_for(&fs::canonicalize(home)?))
}

fn read_shadow_target(path: &Path) -> Option<PathBuf> {
    let text = read_user_entry(path).ok().flatten()?.0;
    if !text.starts_with(CLI_MARK) {
        return None;
    }
    let line = text.lines().nth(2)?;
    let raw = line.strip_prefix(CLI_SHADOW_MARK)?;
    let target: String = serde_json::from_str(raw).ok()?;
    let target = PathBuf::from(target);
    target.is_absolute().then_some(target)
}

fn path_precedes(path_env: Option<&std::ffi::OsStr>, preferred: &Path, other: &Path) -> bool {
    let Some(path_env) = path_env else {
        return false;
    };
    let normalize = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let preferred = normalize(preferred);
    let other = normalize(other);
    let mut preferred_idx = None;
    let mut other_idx = None;
    for (idx, entry) in std::env::split_paths(path_env).enumerate() {
        let norm = normalize(&entry);
        if preferred_idx.is_none() && norm == preferred {
            preferred_idx = Some(idx);
        }
        if other_idx.is_none() && norm == other {
            other_idx = Some(idx);
        }
    }
    match (preferred_idx, other_idx) {
        (Some(p), Some(o)) => p < o,
        (Some(_), None) => true,
        _ => false,
    }
}

pub(crate) fn native_cli(path: PathBuf) -> PathBuf {
    if let Some(target) = read_shadow_target(&path) {
        target
    } else if cli_wrapper(&path) {
        path.with_file_name(CLI_BACKUP)
    } else {
        path
    }
}

pub(crate) fn statuses(rows: &[crate::ops::InstallRow]) -> Vec<PaidAppStatus> {
    APPS.into_iter()
        .map(|app| {
            if app == PaidApp::GeminiDesktop {
                return crate::gemini_linux::status();
            }
            let install = rows
                .iter()
                .find(|row| row.label == app.label())
                .and_then(|row| row.path.as_deref());
            let found = crate::paid_linux::executable(app, install).is_some();
            let active = if let Some(name) = desktop_name(app) {
                desktop_path(name)
                    .and_then(|path| read_user_entry(&path))
                    .is_ok_and(|entry| {
                        entry.is_some_and(|(text, _)| text.starts_with(DESKTOP_MARK))
                    })
            } else {
                install.is_some_and(|dir| cli_wrapper(&dir.join("agy")))
                    || shadow_cli_path()
                        .ok()
                        .is_some_and(|path| read_shadow_target(&path).is_some())
            };
            PaidAppStatus {
                app,
                found,
                active,
                path_hint: install.map(|dir| dir.display().to_string()),
            }
        })
        .collect()
}

pub(crate) fn set(app: PaidApp, install: Option<&Path>, paid: bool) -> io::Result<()> {
    if app == PaidApp::GeminiDesktop {
        return crate::gemini_linux::set(paid);
    }
    let launcher = fs::canonicalize(std::env::current_exe()?)?;
    if let Some(name) = desktop_name(app) {
        let path = desktop_path(name)?;
        let original = read_user_entry(&path)?;
        let saved = original
            .as_ref()
            .and_then(|(text, _)| text.lines().next()?.strip_prefix(DESKTOP_MARK));
        if let Some(saved) = saved {
            if !paid {
                let saved: Option<(String, u32)> = serde_json::from_str(saved)?;
                if let Some((text, mode)) = saved {
                    atomic_entry(&path, &text, mode)?;
                } else {
                    fs::remove_file(&path)?;
                }
            }
            return Ok(());
        }
        if !paid {
            return Ok(());
        }
        let target = crate::paid_linux::executable(app, install)
            .ok_or_else(|| io::Error::other("Исполняемый файл Antigravity не найден."))?;
        let source = original.as_ref().map(|(text, _)| text.clone()).or_else(|| {
            let dirs = std::env::var_os("XDG_DATA_DIRS")
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
            std::env::split_paths(&dirs)
                .filter(|path| path.is_absolute())
                .find_map(|path| fs::read_to_string(path.join("applications").join(name)).ok())
        });
        let entry = render_desktop(app, &launcher, &target, source.as_deref(), &original)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        atomic_entry(&path, &entry, original.map_or(0o644, |(_, mode)| mode))?;
        return Ok(());
    }
    if app != PaidApp::AntigravityCli {
        return Err(io::Error::other("Приложение недоступно для PAID на Linux."));
    }
    let install = install.ok_or_else(|| io::Error::other("Каталог Antigravity CLI не найден."))?;
    let _lock = crate::paid_linux::lock_launch(app).map_err(io::Error::other)?;
    set_cli(&fs::canonicalize(install)?, &launcher, paid)
}

pub(crate) fn restore(installs: &[PathBuf]) -> Vec<String> {
    let mut errors = Vec::new();
    if let Err(error) = crate::gemini_linux::remove() {
        errors.push(format!("Gemini: {error}"));
    }
    for app in [PaidApp::AntigravityDesktop, PaidApp::AntigravityIde] {
        let managed = desktop_name(app)
            .and_then(|name| desktop_path(name).ok())
            .and_then(|path| read_user_entry(&path).ok().flatten())
            .is_some_and(|(text, _)| text.starts_with(DESKTOP_MARK));
        if managed {
            if let Err(error) = set(app, None, false) {
                errors.push(format!("{}: {error}", app.label()));
            }
        }
    }
    for install in installs.iter().filter(|dir| cli_wrapper(&dir.join("agy"))) {
        if let Err(error) = set(PaidApp::AntigravityCli, Some(install), false) {
            errors.push(format!("Antigravity CLI ({}): {error}", install.display()));
        }
    }
    if let Ok(shadow) = shadow_cli_path() {
        if read_shadow_target(&shadow).is_some() {
            if let Err(error) = fs::remove_file(&shadow) {
                errors.push(format!("Antigravity CLI ({}): {error}", shadow.display()));
            }
        }
    }
    errors
}

pub(super) fn desktop_arg(path: &Path) -> io::Result<String> {
    let path = path
        .to_str()
        .filter(|path| !path.contains(['\n', '\r']))
        .ok_or_else(|| io::Error::other("Путь приложения нельзя записать в ярлык."))?;
    // Desktop string unescaping runs before argument parsing.
    let argument = path
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('\x60', "\\\x60")
        .replace('%', "%%")
        .replace('\\', "\\\\");
    Ok(format!("\"{argument}\""))
}

fn render_desktop(
    app: PaidApp,
    launcher: &Path,
    target: &Path,
    original: Option<&str>,
    saved: &Option<(String, u32)>,
) -> io::Result<String> {
    let fallback = format!(
        "[Desktop Entry]\nType=Application\nName={}\nExec={} %{}\nTerminal=false\n",
        app.label(),
        desktop_arg(target)?,
        if app == PaidApp::AntigravityIde {
            'F'
        } else {
            'U'
        }
    );
    let mut result = format!("{DESKTOP_MARK}{}\n", serde_json::to_string(saved)?);
    let command = format!(
        "Exec={} {LAUNCH_FLAG} --gui {} --",
        desktop_arg(launcher)?,
        app.id()
    );
    let mut has_exec = false;
    for line in original.unwrap_or(&fallback).lines() {
        if let Some(exec) = line.strip_prefix("Exec=") {
            let exec = exec.trim_start();
            let (program, args) = if let Some(quoted) = exec.strip_prefix('"') {
                quoted
                    .split_once('"')
                    .ok_or_else(|| io::Error::other("Некорректный Exec в ярлыке."))?
            } else if let Some(quoted) = exec.strip_prefix('\'') {
                quoted
                    .split_once('\'')
                    .ok_or_else(|| io::Error::other("Некорректный Exec в ярлыке."))?
            } else {
                let split = exec.find(char::is_whitespace).unwrap_or(exec.len());
                exec.split_at(split)
            };
            let executable = program.replace("%%", "%");
            if Path::new(&executable).file_name() != target.file_name() {
                return Err(io::Error::other(
                    "Ярлык запускает приложение через стороннюю обёртку.",
                ));
            }
            result.push_str(&command);
            if !args.trim().is_empty() {
                result.push(' ');
                result.push_str(args.trim_start());
            }
            has_exec = true;
        } else if line.starts_with("DBusActivatable=") {
            result.push_str("DBusActivatable=false");
        } else {
            result.push_str(line);
        }
        result.push('\n');
    }
    if !has_exec {
        return Err(io::Error::other(
            "В ярлыке Antigravity нет команды запуска.",
        ));
    }
    Ok(result)
}

fn set_cli(dir: &Path, launcher: &Path, paid: bool) -> io::Result<()> {
    let home = std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME не задан."))?;
    let path_env = std::env::var_os("PATH");
    set_cli_in(dir, launcher, paid, Path::new(&home), path_env.as_deref())
}

fn set_cli_in(
    dir: &Path,
    launcher: &Path,
    paid: bool,
    home: &Path,
    path_env: Option<&std::ffi::OsStr>,
) -> io::Result<()> {
    let path = dir.join("agy");
    let backup = dir.join(CLI_BACKUP);
    if read_shadow_target(&path).is_some() {
        if !paid {
            fs::remove_file(&path)?;
        }
        return Ok(());
    }
    if cli_wrapper(&path) {
        if !paid {
            fs::rename(backup, path)?;
        }
        return Ok(());
    }
    let home_canon = fs::canonicalize(home)?;
    let dir_canon = fs::canonicalize(dir)?;
    if dir_canon.starts_with(&home_canon) {
        if !paid {
            return Ok(());
        }
        if !path.is_file() {
            return Err(io::Error::other("Исполняемый файл agy не найден."));
        }
        let launcher = launcher
            .to_str()
            .ok_or_else(|| io::Error::other("Некорректный путь AI Unlocker."))?;
        let wrapper = format!(
            "{CLI_MARK}exec {} {LAUNCH_FLAG} antigravity-cli -- \"$@\"\n",
            crate::elevate::shell_quote(launcher)
        );
        fs::hard_link(&path, &backup).map_err(|error| {
            io::Error::other(format!(
                "Не удалось сохранить исходный agy ({}): {error}",
                backup.display()
            ))
        })?;
        if let Err(error) = atomic_entry(&path, &wrapper, 0o755) {
            fs::remove_file(&backup)?;
            return Err(error);
        }
        return Ok(());
    }

    let shadow = shadow_cli_path_for(&home_canon);
    let shadow_dir = shadow
        .parent()
        .ok_or_else(|| io::Error::other("Неверный путь ~/.local/bin."))?;
    if !paid {
        if read_shadow_target(&shadow).is_some() {
            fs::remove_file(&shadow)?;
        }
        return Ok(());
    }
    if !path.is_file() {
        return Err(io::Error::other("Исполняемый файл agy не найден."));
    }
    if read_shadow_target(&shadow).is_none() && fs::symlink_metadata(&shadow).is_ok() {
        return Err(io::Error::other(
            "В ~/.local/bin/agy уже существует другой файл — переключение режима системного agy невозможно.",
        ));
    }
    if !path_precedes(path_env, shadow_dir, &dir_canon) {
        return Err(io::Error::other(format!(
            "Для переключения режима системного agy добавьте {} в начало PATH (перед {}) или установите CLI в домашний каталог.",
            shadow_dir.display(),
            dir_canon.display(),
        )));
    }
    let launcher = launcher
        .to_str()
        .ok_or_else(|| io::Error::other("Некорректный путь AI Unlocker."))?;
    let target = fs::canonicalize(&path)?;
    let target_str = target
        .to_str()
        .ok_or_else(|| io::Error::other("Некорректный путь agy."))?;
    let wrapper = format!(
        "{CLI_MARK}{CLI_SHADOW_MARK}{}\nexec {} {LAUNCH_FLAG} antigravity-cli -- \"$@\"\n",
        serde_json::to_string(target_str)?,
        crate::elevate::shell_quote(launcher)
    );
    fs::create_dir_all(shadow_dir)?;
    atomic_entry(&shadow, &wrapper, 0o755)?;
    Ok(())
}

pub(super) fn atomic_entry(path: &Path, text: &str, mode: u32) -> io::Result<()> {
    let temporary = path.with_extension(format!("aglaunch-{}", crate::paid::next_conn_id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temporary)?;
    let result = file
        .write_all(text.as_bytes())
        .and_then(|()| file.set_permissions(fs::Permissions::from_mode(mode)))
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_entry_keeps_arguments_actions_and_exact_restore_data() {
        let original = "[Desktop Entry]\r\nName=Antigravity IDE\r\n\
            DBusActivatable=true\r\nExec=\"/opt/Antigravity IDE/antigravity-ide\" %F\r\n\
            Actions=new-window;\r\n[Desktop Action new-window]\r\nName=New Window\r\n\
            Exec=\"/opt/Antigravity IDE/antigravity-ide\" --new-window %F\r\n";
        let saved = Some((original.to_string(), 0o640));
        let entry = render_desktop(
            PaidApp::AntigravityIde,
            Path::new("/home/test/AI Unlocker/ag_unlocker"),
            Path::new("/opt/Antigravity IDE/antigravity-ide"),
            Some(original),
            &saved,
        )
        .unwrap();
        let prefix =
            "Exec=\"/home/test/AI Unlocker/ag_unlocker\" --paid-launch --gui antigravity-ide --";
        assert!(entry.contains(&format!("{prefix} %F\n")));
        assert!(entry.contains(&format!("{prefix} --new-window %F\n")));
        assert!(entry.contains("DBusActivatable=false\n"));
        let metadata = entry
            .lines()
            .next()
            .unwrap()
            .strip_prefix(DESKTOP_MARK)
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Option<(String, u32)>>(metadata).unwrap(),
            saved
        );
    }

    #[test]
    fn desktop_entry_accepts_single_quoted_kde_exec() {
        let original = "[Desktop Entry]\nName=Antigravity IDE\n\
            Exec='/home/oppa/Apps/Antigravity IDE/antigravity-ide'\nType=Application\n";
        let entry = render_desktop(
            PaidApp::AntigravityIde,
            Path::new("/home/oppa/.local/share/ag-unlocker/ag_unlocker"),
            Path::new("/home/oppa/Apps/Antigravity IDE/antigravity-ide"),
            Some(original),
            &Some((original.to_string(), 0o755)),
        )
        .unwrap();
        assert!(entry.contains(
            "Exec=\"/home/oppa/.local/share/ag-unlocker/ag_unlocker\" --paid-launch --gui antigravity-ide --\n"
        ));
    }

    #[test]
    fn shadow_cli_wrapper_enables_resolves_native_and_restores() {
        let base = std::env::temp_dir().join("ag_shadow_cli_ok");
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let sys_dir = base.join("usr_bin");
        let launcher = base.join("ag_unlocker");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&sys_dir).unwrap();
        fs::write(sys_dir.join("agy"), b"#!/bin/sh\necho real\n").unwrap();
        fs::write(&launcher, b"#!/bin/sh\n").unwrap();

        let local_bin = home.join(".local/bin");
        let path_env = std::env::join_paths([&local_bin, &sys_dir]).unwrap();

        set_cli_in(&sys_dir, &launcher, true, &home, Some(path_env.as_os_str())).unwrap();

        let shadow = local_bin.join("agy");
        assert!(shadow.is_file());
        assert!(cli_wrapper(&shadow));
        let expected_target = fs::canonicalize(sys_dir.join("agy")).unwrap();
        assert_eq!(read_shadow_target(&shadow), Some(expected_target.clone()));
        assert_eq!(native_cli(shadow.clone()), expected_target);
        assert_eq!(
            fs::read(sys_dir.join("agy")).unwrap(),
            b"#!/bin/sh\necho real\n"
        );

        // Disabling via system dir removes shadow wrapper.
        set_cli_in(&sys_dir, &launcher, false, &home, Some(path_env.as_os_str())).unwrap();
        assert!(!shadow.exists());

        // Re-enable, then disable via shadow dir directly.
        set_cli_in(&sys_dir, &launcher, true, &home, Some(path_env.as_os_str())).unwrap();
        assert!(shadow.is_file());
        set_cli_in(&local_bin, &launcher, false, &home, Some(path_env.as_os_str())).unwrap();
        assert!(!shadow.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shadow_cli_rejects_when_local_bin_not_ahead_in_path() {
        let base = std::env::temp_dir().join("ag_shadow_cli_path");
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let sys_dir = base.join("usr_bin");
        let launcher = base.join("ag_unlocker");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&sys_dir).unwrap();
        fs::write(sys_dir.join("agy"), b"real").unwrap();
        fs::write(&launcher, b"unlocker").unwrap();

        let local_bin = home.join(".local/bin");
        let reversed = std::env::join_paths([&sys_dir, &local_bin]).unwrap();
        assert!(set_cli_in(&sys_dir, &launcher, true, &home, Some(reversed.as_os_str())).is_err());

        let missing = std::env::join_paths([&sys_dir]).unwrap();
        assert!(set_cli_in(&sys_dir, &launcher, true, &home, Some(missing.as_os_str())).is_err());
        assert!(!local_bin.join("agy").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shadow_cli_refuses_to_overwrite_unrelated_local_bin_agy() {
        let base = std::env::temp_dir().join("ag_shadow_cli_conflict");
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let local_bin = home.join(".local/bin");
        let sys_dir = base.join("usr_bin");
        let launcher = base.join("ag_unlocker");
        fs::create_dir_all(&local_bin).unwrap();
        fs::create_dir_all(&sys_dir).unwrap();
        fs::write(local_bin.join("agy"), b"custom-script").unwrap();
        fs::write(sys_dir.join("agy"), b"real").unwrap();
        fs::write(&launcher, b"unlocker").unwrap();

        let path_env = std::env::join_paths([&local_bin, &sys_dir]).unwrap();
        assert!(set_cli_in(&sys_dir, &launcher, true, &home, Some(path_env.as_os_str())).is_err());
        assert_eq!(fs::read(local_bin.join("agy")).unwrap(), b"custom-script");

        let _ = fs::remove_dir_all(&base);
    }
}
