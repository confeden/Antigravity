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

/// A terminal command switched to PAID by a wrapper with the same name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CliSpec {
    pub(crate) app: PaidApp,
    pub(crate) name: &'static str,
    backup: &'static str,
    // agy keeps its historical canonical shadow target. Claude Code and Codex
    // update by re-pointing a symlink, so their shadow follows the entry path.
    canonical_shadow: bool,
}

const AGY: CliSpec = CliSpec {
    app: PaidApp::AntigravityCli,
    name: "agy",
    backup: CLI_BACKUP,
    canonical_shadow: true,
};
const CLAUDE: CliSpec = CliSpec {
    app: PaidApp::ClaudeCode,
    name: "claude",
    backup: ".claude-agunlocker-original",
    canonical_shadow: false,
};
const CODEX: CliSpec = CliSpec {
    app: PaidApp::CodexCli,
    name: "codex",
    backup: ".codex-agunlocker-original",
    canonical_shadow: false,
};
const AGENT_CLIS: [CliSpec; 2] = [CLAUDE, CODEX];

pub(crate) fn cli_spec(app: PaidApp) -> Option<CliSpec> {
    match app {
        PaidApp::AntigravityCli => Some(AGY),
        PaidApp::ClaudeCode => Some(CLAUDE),
        PaidApp::CodexCli => Some(CODEX),
        _ => None,
    }
}

/// Third-party agent CLIs found on PATH rather than by the Antigravity scan.
pub(crate) fn is_agent_cli(app: PaidApp) -> bool {
    AGENT_CLIS.iter().any(|spec| spec.app == app)
}

pub(crate) fn desktop_names(app: PaidApp) -> &'static [&'static str] {
    match app {
        PaidApp::AntigravityDesktop => &["antigravity-app.desktop", "antigravity.desktop"],
        PaidApp::AntigravityIde => &["antigravity-ide.desktop"],
        _ => &[],
    }
}

fn preferred_desktop_names(app: PaidApp, target: &Path) -> &'static [&'static str] {
    if app == PaidApp::AntigravityDesktop {
        if target.file_name().and_then(|n| n.to_str()) == Some("antigravity-app") {
            &["antigravity-app.desktop", "antigravity.desktop"]
        } else {
            &["antigravity.desktop", "antigravity-app.desktop"]
        }
    } else {
        desktop_names(app)
    }
}

fn pick_desktop_name(
    app: PaidApp,
    target: &Path,
    user_apps_dir: &Path,
    xdg_data_dirs: Option<&std::ffi::OsStr>,
) -> Option<&'static str> {
    let candidates = preferred_desktop_names(app, target);
    if candidates.is_empty() {
        return None;
    }
    let dirs = xdg_data_dirs
        .filter(|value| !value.is_empty())
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    let system_dirs: Vec<PathBuf> = std::env::split_paths(&dirs)
        .filter(|path| path.is_absolute())
        .collect();
    candidates
        .iter()
        .copied()
        .find(|name| {
            fs::symlink_metadata(user_apps_dir.join(name)).is_ok()
                || system_dirs
                    .iter()
                    .any(|dir| dir.join("applications").join(name).is_file())
        })
        .or(Some(candidates[0]))
}

fn restore_desktop_entry(path: &Path) -> io::Result<bool> {
    let original = read_user_entry(path)?;
    let Some(saved) = original
        .as_ref()
        .and_then(|(text, _)| text.lines().next()?.strip_prefix(DESKTOP_MARK))
    else {
        return Ok(false);
    };
    let saved: Option<(String, u32)> = serde_json::from_str(saved)?;
    if let Some((text, mode)) = saved {
        atomic_entry(path, &text, mode)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(true)
}

#[cfg(not(test))]
fn refresh_desktop_cache(apps_dir: PathBuf) {
    let _ = std::thread::Builder::new()
        .name("desktop-db-refresh".into())
        .spawn(move || {
            let timeout = std::time::Duration::from_secs(3);
            let mut db = std::process::Command::new("update-desktop-database");
            db.arg(&apps_dir);
            let _ = crate::utils::bounded_output(&mut db, timeout);

            let mut kde6 = std::process::Command::new("kbuildsycoca6");
            kde6.arg("--noincremental");
            if crate::utils::bounded_output(&mut kde6, timeout).is_none() {
                let mut kde5 = std::process::Command::new("kbuildsycoca5");
                kde5.arg("--noincremental");
                let _ = crate::utils::bounded_output(&mut kde5, timeout);
            }
        });
}

#[cfg(test)]
fn refresh_desktop_cache(_apps_dir: PathBuf) {}

fn system_desktop_source(name: &str, xdg_data_dirs: Option<&std::ffi::OsStr>) -> Option<String> {
    let dirs = xdg_data_dirs
        .filter(|value| !value.is_empty())
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    std::env::split_paths(&dirs)
        .filter(|path| path.is_absolute())
        .find_map(|path| fs::read_to_string(path.join("applications").join(name)).ok())
}

fn rerender_managed_desktop(
    app: PaidApp,
    name: &str,
    current_text: &str,
    launcher: &Path,
    target: &Path,
    xdg_data_dirs: Option<&std::ffi::OsStr>,
) -> io::Result<Option<String>> {
    let Some(saved_raw) = current_text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix(DESKTOP_MARK))
    else {
        return Ok(None);
    };
    let saved: Option<(String, u32)> = serde_json::from_str(saved_raw)?;
    let source = saved
        .as_ref()
        .map(|(text, _)| text.clone())
        .or_else(|| system_desktop_source(name, xdg_data_dirs));
    let rendered = render_desktop(app, launcher, target, source.as_deref(), &saved)?;
    Ok((rendered != current_text).then_some(rendered))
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

fn shadow_cli_path_for(home: &Path, name: &str) -> PathBuf {
    home.join(".local/bin").join(name)
}

fn shadow_cli_path(name: &str) -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME не задан."))?;
    Ok(shadow_cli_path_for(&fs::canonicalize(home)?, name))
}

/// True for our wrapper, also when reached through a symlink.
pub(crate) fn is_managed_wrapper(path: &Path) -> bool {
    cli_wrapper(path) || fs::canonicalize(path).is_ok_and(|target| cli_wrapper(&target))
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
    native_cli_with(path, CLI_BACKUP)
}

fn native_cli_with(path: PathBuf, backup: &str) -> PathBuf {
    if let Some(target) = read_shadow_target(&path) {
        target
    } else if cli_wrapper(&path) {
        path.with_file_name(backup)
    } else {
        path
    }
}

/// The real program behind `entry` (a wrapper, a shadow or the program itself).
pub(crate) fn agent_native(spec: CliSpec, entry: PathBuf) -> Option<PathBuf> {
    let native = native_cli_with(entry, spec.backup);
    (native.is_file() && !is_managed_wrapper(&native)).then_some(native)
}

// A desktop session often lacks the shell's PATH additions, so the usual
// per-user install roots of the native installers and npm/bun/volta/nvm follow.
fn agent_cli_dirs(home: Option<&Path>, path_env: Option<&std::ffi::OsStr>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = path_env
        .map(|value| {
            std::env::split_paths(value)
                .filter(|dir| dir.is_absolute())
                .collect()
        })
        .unwrap_or_default();
    if let Some(home) = home.filter(|home| home.is_absolute()) {
        for rel in [".local/bin", ".claude/local", ".npm-global/bin", ".bun/bin", ".volta/bin", "bin"] {
            dirs.push(home.join(rel));
        }
        if let Ok(entries) = fs::read_dir(home.join(".nvm/versions/node")) {
            let mut nodes: Vec<PathBuf> = entries.flatten().map(|entry| entry.path().join("bin")).collect();
            nodes.sort();
            nodes.reverse();
            dirs.extend(nodes);
        }
    }
    dirs.extend(["/usr/local/bin", "/usr/bin", "/home/linuxbrew/.linuxbrew/bin"].map(PathBuf::from));
    dirs
}

fn find_agent_cli_in(
    spec: CliSpec,
    home: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    agent_cli_dirs(home, path_env)
        .into_iter()
        .map(|dir| dir.join(spec.name))
        .find(|entry| fs::symlink_metadata(entry).is_ok() && agent_native(spec, entry.clone()).is_some())
}

/// The command the user's shell would run for Claude Code or Codex CLI.
pub(crate) fn find_agent_cli(app: PaidApp) -> Option<PathBuf> {
    let spec = cli_spec(app).filter(|spec| is_agent_cli(spec.app))?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let path_env = std::env::var_os("PATH");
    find_agent_cli_in(spec, home.as_deref(), path_env.as_deref())
}

fn cli_wrapper_dir_in(spec: CliSpec, install_dirs: &[&Path], home: Option<&Path>) -> Option<PathBuf> {
    for dir in install_dirs {
        if cli_wrapper(&dir.join(spec.name)) {
            return Some(dir.to_path_buf());
        }
    }
    let home = fs::canonicalize(home?).ok()?;
    let shadow = shadow_cli_path_for(&home, spec.name);
    read_shadow_target(&shadow).and_then(|_| shadow.parent().map(Path::to_path_buf))
}

fn cli_path_shadow_in(
    spec: CliSpec,
    wrapper_dir: &Path,
    path_env: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    let path_env = path_env?;
    let norm_wrapper_dir =
        fs::canonicalize(wrapper_dir).unwrap_or_else(|_| wrapper_dir.to_path_buf());
    for dir in std::env::split_paths(path_env) {
        if !dir.is_absolute() {
            continue;
        }
        let norm_dir = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if norm_dir == norm_wrapper_dir {
            return None;
        }
        let candidate = dir.join(spec.name);
        if fs::metadata(&candidate)
            .is_ok_and(|meta| meta.is_file() && meta.mode() & 0o111 != 0)
            && !is_managed_wrapper(&candidate)
        {
            return Some(candidate);
        }
    }
    None
}

fn format_cli_path_shadow_warning(spec: CliSpec, wrapper_dir: &Path, shadowed_by: &Path) -> String {
    format!(
        "В PATH раньше найден {} — команда {} пойдёт мимо PAID (обёртка в {}). Поставьте {} в начало PATH или удалите лишнюю копию.",
        shadowed_by.display(),
        spec.name,
        wrapper_dir.display(),
        wrapper_dir.display(),
    )
}

pub(crate) fn path_shadow_warning(app: PaidApp, install: Option<&Path>) -> Option<String> {
    let spec = cli_spec(app)?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let path_env = std::env::var_os("PATH");
    let discovered = (install.is_none() && is_agent_cli(app))
        .then(|| find_agent_cli(app).and_then(|entry| entry.parent().map(Path::to_path_buf)))
        .flatten();
    let install_dirs: Vec<&Path> = match (install, discovered.as_deref()) {
        (Some(dir), _) => vec![dir],
        (None, Some(dir)) => vec![dir],
        (None, None) => Vec::new(),
    };
    let wrapper_dir = cli_wrapper_dir_in(spec, &install_dirs, home.as_deref())?;
    let shadowed_by = cli_path_shadow_in(spec, &wrapper_dir, path_env.as_deref())?;
    Some(format_cli_path_shadow_warning(spec, &wrapper_dir, &shadowed_by))
}

fn cli_install_dirs<'a>(app: PaidApp, rows: &'a [crate::ops::InstallRow]) -> Vec<&'a Path> {
    rows.iter()
        .filter(|row| row.label == app.label())
        .filter_map(|row| row.path.as_deref())
        .filter(|dir| !(app == PaidApp::AntigravityCli && crate::is_gemini_bin(dir)))
        .collect()
}

pub(crate) fn preferred_install_for(
    app: PaidApp,
    rows: &[crate::ops::InstallRow],
) -> Option<PathBuf> {
    cli_install_dirs(app, rows)
        .first()
        .map(|dir| dir.to_path_buf())
}

fn unwrap_gemini_bin_in(home: &Path) -> io::Result<bool> {
    let dir = home.join(".gemini").join("bin");
    let path = dir.join("agy");
    let backup = dir.join(CLI_BACKUP);
    if read_shadow_target(&path).is_some() {
        fs::remove_file(&path)?;
        return Ok(true);
    }
    if cli_wrapper(&path) && fs::symlink_metadata(&backup).is_ok() {
        fs::rename(&backup, &path)?;
        return Ok(true);
    }
    Ok(false)
}

pub(crate) fn unwrap_gemini_bin_if_wrapped() -> io::Result<bool> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Ok(false);
    };
    unwrap_gemini_bin_in(&home)
}

pub(crate) fn path_warnings(rows: &[crate::ops::InstallRow]) -> Vec<(PaidApp, String)> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let path_env = std::env::var_os("PATH");
    let mut warnings = Vec::new();
    for app in APPS {
        let Some(spec) = cli_spec(app) else {
            continue;
        };
        let discovered = is_agent_cli(app)
            .then(|| find_agent_cli(app).and_then(|entry| entry.parent().map(Path::to_path_buf)))
            .flatten();
        let install_dirs: Vec<&Path> = if is_agent_cli(app) {
            discovered.as_deref().into_iter().collect()
        } else {
            cli_install_dirs(app, rows)
        };
        if let Some(wrapper_dir) = cli_wrapper_dir_in(spec, &install_dirs, home.as_deref()) {
            if let Some(shadowed_by) = cli_path_shadow_in(spec, &wrapper_dir, path_env.as_deref()) {
                warnings.push((
                    app,
                    format_cli_path_shadow_warning(spec, &wrapper_dir, &shadowed_by),
                ));
            }
        }
    }
    warnings
}

pub(crate) fn statuses(rows: &[crate::ops::InstallRow]) -> Vec<PaidAppStatus> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    APPS.into_iter()
        .map(|app| {
            if app == PaidApp::GeminiDesktop {
                return crate::gemini_linux::status();
            }
            let discovered = is_agent_cli(app)
                .then(|| find_agent_cli(app).and_then(|entry| entry.parent().map(Path::to_path_buf)))
                .flatten();
            let install_dirs: Vec<&Path> = if is_agent_cli(app) {
                discovered.as_deref().into_iter().collect()
            } else {
                cli_install_dirs(app, rows)
            };
            let install = install_dirs.first().copied();
            let found = if is_agent_cli(app) {
                crate::paid_linux::executable(app, install).is_some()
            } else if !install_dirs.is_empty() {
                install_dirs
                    .iter()
                    .any(|dir| crate::paid_linux::executable(app, Some(dir)).is_some())
            } else {
                crate::paid_linux::executable(app, None).is_some()
            };
            let desktop = desktop_names(app);
            let active = if !desktop.is_empty() {
                desktop.iter().any(|name| {
                    desktop_path(name)
                        .and_then(|path| read_user_entry(&path))
                        .is_ok_and(|entry| {
                            entry.is_some_and(|(text, _)| text.starts_with(DESKTOP_MARK))
                        })
                })
            } else if let Some(spec) = cli_spec(app) {
                cli_wrapper_dir_in(spec, &install_dirs, home.as_deref()).is_some()
            } else {
                false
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
    let desktop = desktop_names(app);
    if !desktop.is_empty() {
        if !paid {
            let mut changed = false;
            let mut apps_dir = None;
            for name in desktop {
                let path = desktop_path(name)?;
                if apps_dir.is_none() {
                    apps_dir = path.parent().map(Path::to_path_buf);
                }
                if restore_desktop_entry(&path)? {
                    changed = true;
                }
            }
            if changed {
                if let Some(dir) = apps_dir {
                    refresh_desktop_cache(dir);
                }
            }
            return Ok(());
        }
        let target = crate::paid_linux::executable(app, install)
            .ok_or_else(|| io::Error::other("Исполняемый файл Antigravity не найден."))?;
        if app == PaidApp::AntigravityIde {
            let _ = unwrap_gemini_bin_if_wrapped();
        }
        let first_path = desktop_path(desktop[0])?;
        let user_apps_dir = first_path
            .parent()
            .ok_or_else(|| io::Error::other("Каталог данных пользователя недоступен."))?;
        let xdg_dirs = std::env::var_os("XDG_DATA_DIRS");
        let name = pick_desktop_name(app, &target, user_apps_dir, xdg_dirs.as_deref())
            .ok_or_else(|| io::Error::other("Приложение недоступно для PAID на Linux."))?;
        let path = desktop_path(name)?;
        let original = read_user_entry(&path)?;
        let mut changed = false;
        if let Some((current_text, mode)) = original.as_ref() {
            if current_text
                .lines()
                .next()
                .is_some_and(|line| line.starts_with(DESKTOP_MARK))
            {
                if let Some(updated) = rerender_managed_desktop(
                    app,
                    name,
                    current_text,
                    &launcher,
                    &target,
                    xdg_dirs.as_deref(),
                )? {
                    atomic_entry(&path, &updated, *mode)?;
                    changed = true;
                }
                for other in desktop.iter().copied().filter(|other| *other != name) {
                    if let Ok(other_path) = desktop_path(other) {
                        if restore_desktop_entry(&other_path).unwrap_or(false) {
                            changed = true;
                        }
                    }
                }
                if changed {
                    refresh_desktop_cache(user_apps_dir.to_path_buf());
                }
                return Ok(());
            }
        }
        let source = original
            .as_ref()
            .map(|(text, _)| text.clone())
            .or_else(|| system_desktop_source(name, xdg_dirs.as_deref()));
        let entry = render_desktop(app, &launcher, &target, source.as_deref(), &original)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        atomic_entry(&path, &entry, original.map_or(0o644, |(_, mode)| mode))?;
        changed = true;
        for other in desktop.iter().copied().filter(|other| *other != name) {
            if let Ok(other_path) = desktop_path(other) {
                if restore_desktop_entry(&other_path).unwrap_or(false) {
                    changed = true;
                }
            }
        }
        if changed {
            refresh_desktop_cache(user_apps_dir.to_path_buf());
        }
        return Ok(());
    }
    let Some(spec) = cli_spec(app) else {
        return Err(io::Error::other("Приложение недоступно для PAID на Linux."));
    };
    let _lock = crate::paid_linux::lock_launch(app).map_err(io::Error::other)?;
    let install = match install {
        Some(dir) => dir.to_path_buf(),
        None if is_agent_cli(app) => match find_agent_cli(app)
            .and_then(|entry| entry.parent().map(Path::to_path_buf))
        {
            Some(dir) => dir,
            None if !paid => return cleanup_missing_agent_cli(spec),
            None => {
                return Err(io::Error::other(format!(
                    "Команда {} не найдена в PATH и обычных каталогах установки.",
                    spec.name
                )));
            }
        },
        None => return Err(io::Error::other("Каталог Antigravity CLI не найден.")),
    };
    set_cli(spec, &fs::canonicalize(install)?, &launcher, paid)
}

pub(crate) fn restore(installs: &[PathBuf]) -> Vec<String> {
    let mut errors = Vec::new();
    let _ = unwrap_gemini_bin_if_wrapped();
    if let Err(error) = crate::gemini_linux::remove() {
        errors.push(format!("Gemini: {error}"));
    }
    for app in [PaidApp::AntigravityDesktop, PaidApp::AntigravityIde] {
        let managed = desktop_names(app).iter().any(|name| {
            desktop_path(name)
                .ok()
                .and_then(|path| read_user_entry(&path).ok().flatten())
                .is_some_and(|(text, _)| text.starts_with(DESKTOP_MARK))
        });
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
    for spec in AGENT_CLIS {
        let Some(dir) = find_agent_cli(spec.app).and_then(|entry| entry.parent().map(Path::to_path_buf)) else {
            continue;
        };
        if cli_wrapper(&dir.join(spec.name)) {
            if let Err(error) = set(spec.app, Some(&dir), false) {
                errors.push(format!("{} ({}): {error}", spec.app.label(), dir.display()));
            }
        }
    }
    for spec in [AGY, CLAUDE, CODEX] {
        if let Ok(shadow) = shadow_cli_path(spec.name) {
            if read_shadow_target(&shadow).is_some() {
                if let Err(error) = fs::remove_file(&shadow) {
                    errors.push(format!("{} ({}): {error}", spec.app.label(), shadow.display()));
                }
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

fn cleanup_missing_agent_cli(spec: CliSpec) -> io::Result<()> {
    if let Ok(shadow) = shadow_cli_path(spec.name) {
        if read_shadow_target(&shadow).is_some() {
            fs::remove_file(&shadow)?;
        }
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let path_env = std::env::var_os("PATH");
    for dir in agent_cli_dirs(home.as_deref(), path_env.as_deref()) {
        let path = dir.join(spec.name);
        if cli_wrapper(&path) {
            let backup = dir.join(spec.backup);
            if fs::symlink_metadata(&backup).is_ok() {
                fs::rename(&backup, &path)?;
            } else {
                fs::remove_file(&path)?;
            }
        }
    }
    Ok(())
}

fn stop_codex_daemon_best_effort(native_codex: &Path, home: &Path) {
    let codex_home = std::env::var_os("CODEX_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".codex"));
    if !codex_home.join("app-server-daemon/daemon.pid").is_file() || !native_codex.is_file() {
        return;
    }
    let mut cmd = std::process::Command::new(native_codex);
    cmd.args(["app-server", "daemon", "stop"]);
    let _ = crate::utils::bounded_output(&mut cmd, std::time::Duration::from_secs(5));
}

fn set_cli(spec: CliSpec, dir: &Path, launcher: &Path, paid: bool) -> io::Result<()> {
    let home = std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME не задан."))?;
    let path_env = std::env::var_os("PATH");
    set_cli_in(spec, dir, launcher, paid, Path::new(&home), path_env.as_deref())
}

fn set_cli_in(
    spec: CliSpec,
    dir: &Path,
    launcher: &Path,
    paid: bool,
    home: &Path,
    path_env: Option<&std::ffi::OsStr>,
) -> io::Result<()> {
    let name = spec.name;
    let app_id = spec.app.id();
    let path = dir.join(name);
    let backup = dir.join(spec.backup);
    if let Some(target) = read_shadow_target(&path) {
        if !paid {
            fs::remove_file(&path)?;
            if spec.app == PaidApp::CodexCli {
                stop_codex_daemon_best_effort(&target, home);
            }
        }
        return Ok(());
    }
    if cli_wrapper(&path) {
        if !paid {
            fs::rename(&backup, &path)?;
            if spec.app == PaidApp::CodexCli {
                stop_codex_daemon_best_effort(&path, home);
            }
        }
        return Ok(());
    }
    let home_canon = fs::canonicalize(home)?;
    let dir_canon = fs::canonicalize(dir)?;
    if dir_canon.starts_with(&home_canon) {
        if !paid {
            return Ok(());
        }
        if spec.app == PaidApp::AntigravityCli && crate::is_gemini_bin(&dir_canon) {
            return Err(io::Error::other(
                "~/.gemini/bin/agy — внутренний компонент Antigravity IDE / VS Code. Включайте PAID для Antigravity IDE.",
            ));
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| io::Error::other(format!("Исполняемый файл {name} не найден.")))?;
        if !path.is_file() {
            return Err(io::Error::other(format!(
                "Исполняемый файл {name} не найден."
            )));
        }
        let launcher = launcher
            .to_str()
            .ok_or_else(|| io::Error::other("Некорректный путь AI Unlocker."))?;
        let wrapper = format!(
            "{CLI_MARK}exec {} {LAUNCH_FLAG} {app_id} -- \"$@\"\n",
            crate::elevate::shell_quote(launcher)
        );
        if fs::symlink_metadata(&backup).is_ok() {
            let _ = fs::remove_file(&backup);
        }
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&path)?;
            std::os::unix::fs::symlink(&link_target, &backup).map_err(|error| {
                io::Error::other(format!(
                    "Не удалось сохранить ссылку {name} ({}): {error}",
                    backup.display()
                ))
            })?;
        } else {
            fs::hard_link(&path, &backup).map_err(|error| {
                io::Error::other(format!(
                    "Не удалось сохранить исходный {name} ({}): {error}",
                    backup.display()
                ))
            })?;
        }
        if let Err(error) = atomic_entry(&path, &wrapper, 0o755) {
            fs::remove_file(&backup)?;
            return Err(error);
        }
        if spec.app == PaidApp::CodexCli {
            stop_codex_daemon_best_effort(&backup, &home_canon);
        }
        return Ok(());
    }

    let shadow = shadow_cli_path_for(&home_canon, name);
    let shadow_dir = shadow
        .parent()
        .ok_or_else(|| io::Error::other("Неверный путь ~/.local/bin."))?;
    if !paid {
        if let Some(target) = read_shadow_target(&shadow) {
            fs::remove_file(&shadow)?;
            if spec.app == PaidApp::CodexCli {
                stop_codex_daemon_best_effort(&target, &home_canon);
            }
        }
        return Ok(());
    }
    if !path.is_file() {
        return Err(io::Error::other(format!(
            "Исполняемый файл {name} не найден."
        )));
    }
    if read_shadow_target(&shadow).is_none() && fs::symlink_metadata(&shadow).is_ok() {
        return Err(io::Error::other(format!(
            "В ~/.local/bin/{name} уже существует другой файл — переключение режима системного {name} невозможно."
        )));
    }
    if !path_precedes(path_env, shadow_dir, &dir_canon) {
        return Err(io::Error::other(format!(
            "Для переключения режима системного {name} добавьте {} в начало PATH (перед {}) или установите CLI в домашний каталог.",
            shadow_dir.display(),
            dir_canon.display(),
        )));
    }
    let launcher = launcher
        .to_str()
        .ok_or_else(|| io::Error::other("Некорректный путь AI Unlocker."))?;
    let target = if spec.canonical_shadow {
        fs::canonicalize(&path)?
    } else {
        dir_canon.join(name)
    };
    let target_str = target
        .to_str()
        .ok_or_else(|| io::Error::other(format!("Некорректный путь {name}.")))?;
    let wrapper = format!(
        "{CLI_MARK}{CLI_SHADOW_MARK}{}\nexec {} {LAUNCH_FLAG} {app_id} -- \"$@\"\n",
        serde_json::to_string(target_str)?,
        crate::elevate::shell_quote(launcher)
    );
    fs::create_dir_all(shadow_dir)?;
    atomic_entry(&shadow, &wrapper, 0o755)?;
    if spec.app == PaidApp::CodexCli {
        stop_codex_daemon_best_effort(&target, &home_canon);
    }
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

        set_cli_in(AGY, &sys_dir, &launcher, true, &home, Some(path_env.as_os_str())).unwrap();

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
        set_cli_in(AGY, &sys_dir, &launcher, false, &home, Some(path_env.as_os_str())).unwrap();
        assert!(!shadow.exists());

        // Re-enable, then disable via shadow dir directly.
        set_cli_in(AGY, &sys_dir, &launcher, true, &home, Some(path_env.as_os_str())).unwrap();
        assert!(shadow.is_file());
        set_cli_in(AGY, &local_bin, &launcher, false, &home, Some(path_env.as_os_str())).unwrap();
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
        assert!(set_cli_in(AGY, &sys_dir, &launcher, true, &home, Some(reversed.as_os_str())).is_err());

        let missing = std::env::join_paths([&sys_dir]).unwrap();
        assert!(set_cli_in(AGY, &sys_dir, &launcher, true, &home, Some(missing.as_os_str())).is_err());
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
        assert!(set_cli_in(AGY, &sys_dir, &launcher, true, &home, Some(path_env.as_os_str())).is_err());
        assert_eq!(fs::read(local_bin.join("agy")).unwrap(), b"custom-script");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn agent_cli_symlink_in_home_preserves_link_target_and_restores() {
        let base = std::env::temp_dir().join("ag_agent_cli_symlink");
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let local_bin = home.join(".local/bin");
        let versions = home.join(".local/share/claude/versions");
        let launcher = base.join("ag_unlocker");
        fs::create_dir_all(&local_bin).unwrap();
        fs::create_dir_all(&versions).unwrap();
        let real_bin = versions.join("2.1.50");
        fs::write(&real_bin, b"#!/bin/sh\necho claude-2.1.50\n").unwrap();
        fs::write(&launcher, b"#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink("../share/claude/versions/2.1.50", local_bin.join("claude")).unwrap();

        let path_env = std::env::join_paths([&local_bin]).unwrap();
        assert_eq!(
            find_agent_cli_in(CLAUDE, Some(&home), Some(path_env.as_os_str())),
            Some(local_bin.join("claude"))
        );

        set_cli_in(CLAUDE, &local_bin, &launcher, true, &home, Some(path_env.as_os_str())).unwrap();
        assert!(cli_wrapper(&local_bin.join("claude")));
        let wrapper_text = fs::read_to_string(local_bin.join("claude")).unwrap();
        assert!(wrapper_text.contains("--paid-launch claude-code --"));
        let resolved = agent_native(CLAUDE, local_bin.join("claude")).unwrap();
        assert_eq!(fs::canonicalize(&resolved).unwrap(), fs::canonicalize(&real_bin).unwrap());
        assert_eq!(
            fs::read_link(local_bin.join(".claude-agunlocker-original")).unwrap(),
            PathBuf::from("../share/claude/versions/2.1.50")
        );

        set_cli_in(CLAUDE, &local_bin, &launcher, false, &home, Some(path_env.as_os_str())).unwrap();
        assert!(!cli_wrapper(&local_bin.join("claude")));
        assert!(!local_bin.join(".claude-agunlocker-original").exists());
        assert_eq!(
            fs::read_link(local_bin.join("claude")).unwrap(),
            PathBuf::from("../share/claude/versions/2.1.50")
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn agent_cli_system_shadow_follows_symlink_updates_and_restores() {
        let base = std::env::temp_dir().join("ag_agent_cli_sys_shadow");
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let local_bin = home.join(".local/bin");
        let sys_bin = base.join("usr_local_bin");
        let pkg_v1 = base.join("pkg_v1/codex.js");
        let pkg_v2 = base.join("pkg_v2/codex.js");
        let launcher = base.join("ag_unlocker");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&sys_bin).unwrap();
        fs::create_dir_all(pkg_v1.parent().unwrap()).unwrap();
        fs::create_dir_all(pkg_v2.parent().unwrap()).unwrap();
        fs::write(&pkg_v1, b"#!/usr/bin/env node\n// v1\n").unwrap();
        fs::write(&pkg_v2, b"#!/usr/bin/env node\n// v2\n").unwrap();
        fs::write(&launcher, b"#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink(&pkg_v1, sys_bin.join("codex")).unwrap();

        let path_env = std::env::join_paths([&local_bin, &sys_bin]).unwrap();
        set_cli_in(CODEX, &sys_bin, &launcher, true, &home, Some(path_env.as_os_str())).unwrap();

        let shadow = local_bin.join("codex");
        assert!(cli_wrapper(&shadow));
        let expected_entry = fs::canonicalize(&sys_bin).unwrap().join("codex");
        assert_eq!(read_shadow_target(&shadow), Some(expected_entry.clone()));

        // Simulate global package upgrade re-pointing /usr/local/bin/codex -> pkg_v2.
        fs::remove_file(sys_bin.join("codex")).unwrap();
        std::os::unix::fs::symlink(&pkg_v2, sys_bin.join("codex")).unwrap();
        let resolved = agent_native(CODEX, shadow.clone()).unwrap();
        assert_eq!(fs::canonicalize(resolved).unwrap(), fs::canonicalize(&pkg_v2).unwrap());

        set_cli_in(CODEX, &local_bin, &launcher, false, &home, Some(path_env.as_os_str())).unwrap();
        assert!(!shadow.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn desktop_entry_renders_antigravity_app_from_system_entry() {
        let original = "[Desktop Entry]\n\
            Name=Antigravity App\n\
            Exec=/opt/Antigravity/antigravity-app %U\n\
            Terminal=false\n\
            Type=Application\n\
            Icon=antigravity-app\n\
            StartupWMClass=antigravity-app\n\
            GenericName=Agentic Desktop Application\n\
            Comment=Antigravity - Agentic Desktop Application\n\
            MimeType=x-scheme-handler/antigravity;\n\
            Categories=Development;\n";
        let entry = render_desktop(
            PaidApp::AntigravityDesktop,
            Path::new("/opt/antigravity/ag_unlocker"),
            Path::new("/opt/Antigravity/antigravity-app"),
            Some(original),
            &None,
        )
        .unwrap();
        assert_eq!(
            entry.lines().next().unwrap(),
            format!("{DESKTOP_MARK}null")
        );
        assert!(entry.contains(
            "Exec=\"/opt/antigravity/ag_unlocker\" --paid-launch --gui antigravity-desktop -- %U\n"
        ));
        assert!(entry.contains("Icon=antigravity-app\n"));
        assert!(entry.contains("StartupWMClass=antigravity-app\n"));
        assert!(entry.contains("MimeType=x-scheme-handler/antigravity;\n"));
    }

    #[test]
    fn rerender_managed_desktop_updates_moved_launcher_and_preserves_metadata() {
        let base = std::env::temp_dir().join(format!(
            "ag_rerender_desktop_{}",
            crate::paid::next_conn_id()
        ));
        let _ = fs::remove_dir_all(&base);
        let sys_apps = base.join("applications");
        fs::create_dir_all(&sys_apps).unwrap();
        let original = "[Desktop Entry]\nName=Antigravity App\nExec=/opt/Antigravity/antigravity-app %U\nType=Application\n";
        fs::write(sys_apps.join("antigravity-app.desktop"), original).unwrap();

        let wrapped_old = render_desktop(
            PaidApp::AntigravityDesktop,
            Path::new("/opt/antigravity/ag_unlocker"),
            Path::new("/opt/Antigravity/antigravity-app"),
            Some(original),
            &None,
        )
        .unwrap();

        let updated = rerender_managed_desktop(
            PaidApp::AntigravityDesktop,
            "antigravity-app.desktop",
            &wrapped_old,
            Path::new("/home/user/.local/share/ag-unlocker/ag_unlocker"),
            Path::new("/opt/Antigravity/antigravity-app"),
            Some(base.as_os_str()),
        )
        .unwrap()
        .expect("expected launcher path update");
        assert_eq!(updated.lines().next().unwrap(), format!("{DESKTOP_MARK}null"));
        assert!(updated.contains(
            "Exec=\"/home/user/.local/share/ag-unlocker/ag_unlocker\" --paid-launch --gui antigravity-desktop -- %U\n"
        ));

        // Same launcher yields no rewrite.
        assert_eq!(
            rerender_managed_desktop(
                PaidApp::AntigravityDesktop,
                "antigravity-app.desktop",
                &updated,
                Path::new("/home/user/.local/share/ag-unlocker/ag_unlocker"),
                Path::new("/opt/Antigravity/antigravity-app"),
                Some(base.as_os_str()),
            )
            .unwrap(),
            None
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pick_desktop_name_matches_antigravity_app_and_legacy_entries() {
        let base = std::env::temp_dir().join(format!(
            "ag_pick_desktop_{}",
            crate::paid::next_conn_id()
        ));
        let _ = fs::remove_dir_all(&base);
        let user_apps = base.join("user_apps");
        let sys_root = base.join("sys");
        let sys_apps = sys_root.join("applications");
        fs::create_dir_all(&user_apps).unwrap();
        fs::create_dir_all(&sys_apps).unwrap();
        let xdg = sys_root.as_os_str();

        // 2. antigravity-app binary + no system .desktop -> antigravity-app.desktop
        assert_eq!(
            pick_desktop_name(
                PaidApp::AntigravityDesktop,
                Path::new("/opt/Antigravity/antigravity-app"),
                &user_apps,
                Some(xdg),
            ),
            Some("antigravity-app.desktop")
        );

        // 4. legacy antigravity binary + no system .desktop -> antigravity.desktop
        assert_eq!(
            pick_desktop_name(
                PaidApp::AntigravityDesktop,
                Path::new("/opt/Antigravity/antigravity"),
                &user_apps,
                Some(xdg),
            ),
            Some("antigravity.desktop")
        );

        // 3. legacy antigravity binary + system antigravity.desktop -> antigravity.desktop
        fs::write(sys_apps.join("antigravity.desktop"), b"[Desktop Entry]\n").unwrap();
        assert_eq!(
            pick_desktop_name(
                PaidApp::AntigravityDesktop,
                Path::new("/opt/Antigravity/antigravity"),
                &user_apps,
                Some(xdg),
            ),
            Some("antigravity.desktop")
        );

        // 1. antigravity-app binary + system antigravity-app.desktop -> antigravity-app.desktop
        fs::write(sys_apps.join("antigravity-app.desktop"), b"[Desktop Entry]\n").unwrap();
        assert_eq!(
            pick_desktop_name(
                PaidApp::AntigravityDesktop,
                Path::new("/opt/Antigravity/antigravity-app"),
                &user_apps,
                Some(xdg),
            ),
            Some("antigravity-app.desktop")
        );

        // 5. antigravity-app binary + both system antigravity-app.desktop and legacy user antigravity.desktop -> prefers antigravity-app.desktop
        fs::write(user_apps.join("antigravity.desktop"), b"[Desktop Entry]\n").unwrap();
        assert_eq!(
            pick_desktop_name(
                PaidApp::AntigravityDesktop,
                Path::new("/opt/Antigravity/antigravity-app"),
                &user_apps,
                Some(xdg),
            ),
            Some("antigravity-app.desktop")
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_path_shadow_detects_earlier_system_binary_and_ignores_clean_path() {
        let base = std::env::temp_dir().join("ag_cli_path_shadow");
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let local_bin = home.join(".local/bin");
        let sys_dir = base.join("usr_bin");
        let launcher = base.join("ag_unlocker");
        fs::create_dir_all(&local_bin).unwrap();
        fs::create_dir_all(&sys_dir).unwrap();
        let sys_agy = sys_dir.join("agy");
        fs::write(&sys_agy, b"#!/bin/sh\necho sys\n").unwrap();
        fs::set_permissions(&sys_agy, fs::Permissions::from_mode(0o755)).unwrap();
        let local_agy = local_bin.join("agy");
        fs::write(&local_agy, b"#!/bin/sh\necho local\n").unwrap();
        fs::set_permissions(&local_agy, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&launcher, b"#!/bin/sh\n").unwrap();

        let clean_path = std::env::join_paths([&local_bin, &sys_dir]).unwrap();
        set_cli_in(AGY, &local_bin, &launcher, true, &home, Some(clean_path.as_os_str())).unwrap();
        assert!(cli_wrapper(&local_agy));

        let shadowed_path = std::env::join_paths([&sys_dir, &local_bin]).unwrap();
        assert_eq!(
            cli_path_shadow_in(AGY, &local_bin, Some(shadowed_path.as_os_str())),
            Some(sys_agy.clone())
        );

        let menu_path = std::env::join_paths([&sys_dir]).unwrap();
        assert_eq!(
            cli_path_shadow_in(AGY, &local_bin, Some(menu_path.as_os_str())),
            Some(sys_agy.clone())
        );

        assert_eq!(
            cli_path_shadow_in(AGY, &local_bin, Some(clean_path.as_os_str())),
            None
        );

        fs::set_permissions(&sys_agy, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            cli_path_shadow_in(AGY, &local_bin, Some(shadowed_path.as_os_str())),
            None
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_path_shadow_no_false_positive_when_no_other_binary_in_path() {
        let base = std::env::temp_dir().join("ag_cli_path_shadow_empty");
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let local_bin = home.join(".local/bin");
        let sys_dir = base.join("usr_bin");
        let launcher = base.join("ag_unlocker");
        fs::create_dir_all(&local_bin).unwrap();
        fs::create_dir_all(&sys_dir).unwrap();
        fs::write(local_bin.join("agy"), b"#!/bin/sh\necho local\n").unwrap();
        fs::write(&launcher, b"#!/bin/sh\n").unwrap();

        let menu_path = std::env::join_paths([&sys_dir]).unwrap();
        set_cli_in(AGY, &local_bin, &launcher, true, &home, Some(menu_path.as_os_str())).unwrap();
        assert_eq!(
            cli_path_shadow_in(AGY, &local_bin, Some(menu_path.as_os_str())),
            None
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_path_shadow_detects_shadow_wrapper_when_path_reordered() {
        let base = std::env::temp_dir().join("ag_cli_shadow_reordered");
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let local_bin = home.join(".local/bin");
        let sys_dir = base.join("usr_bin");
        let launcher = base.join("ag_unlocker");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&sys_dir).unwrap();
        let sys_agy = sys_dir.join("agy");
        fs::write(&sys_agy, b"#!/bin/sh\necho sys\n").unwrap();
        fs::set_permissions(&sys_agy, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&launcher, b"#!/bin/sh\n").unwrap();

        let clean_path = std::env::join_paths([&local_bin, &sys_dir]).unwrap();
        set_cli_in(AGY, &sys_dir, &launcher, true, &home, Some(clean_path.as_os_str())).unwrap();
        assert_eq!(
            cli_wrapper_dir_in(AGY, &[sys_dir.as_path()], Some(&home)),
            Some(fs::canonicalize(&local_bin).unwrap())
        );

        let reversed_path = std::env::join_paths([&sys_dir, &local_bin]).unwrap();
        let found = cli_path_shadow_in(AGY, &local_bin, Some(reversed_path.as_os_str()));
        assert_eq!(found, Some(sys_agy.clone()));
        assert_eq!(
            cli_path_shadow_in(AGY, &local_bin, Some(clean_path.as_os_str())),
            None
        );

        let msg = format_cli_path_shadow_warning(AGY, &local_bin, &sys_agy);
        assert!(msg.contains(&sys_agy.display().to_string()));
        assert!(msg.contains(&local_bin.display().to_string()));
        assert!(msg.contains("agy"));
        assert!(msg.contains("PAID"));
        assert!(msg.contains("PATH"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn gemini_bin_is_not_treated_as_standalone_cli_and_refuses_paid_wrap() {
        let base = std::env::temp_dir().join("ag_gemini_bin_cli_guard");
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let gemini_bin = home.join(".gemini/bin");
        let local_bin = home.join(".local/bin");
        let launcher = base.join("ag_unlocker");
        fs::create_dir_all(&gemini_bin).unwrap();
        fs::create_dir_all(&local_bin).unwrap();
        fs::write(gemini_bin.join("agy"), b"\x7fELFide-backend").unwrap();
        fs::write(local_bin.join("agy"), b"\x7fELFstandalone-cli").unwrap();
        fs::write(&launcher, b"#!/bin/sh\n").unwrap();

        let gemini_row = crate::ops::InstallRow {
            label: "Antigravity CLI",
            patched: Some(true),
            manual: false,
            path: Some(gemini_bin.clone()),
        };
        let local_row = crate::ops::InstallRow {
            label: "Antigravity CLI",
            patched: Some(true),
            manual: false,
            path: Some(local_bin.clone()),
        };

        let only_gemini = statuses(std::slice::from_ref(&gemini_row));
        let cli_status = only_gemini
            .iter()
            .find(|s| s.app == PaidApp::AntigravityCli)
            .unwrap();
        assert!(!cli_status.found);
        assert!(!cli_status.active);

        assert_eq!(
            preferred_install_for(PaidApp::AntigravityCli, &[gemini_row, local_row]),
            Some(local_bin.clone())
        );

        let path_env = std::env::join_paths([&local_bin]).unwrap();
        assert!(set_cli_in(AGY, &gemini_bin, &launcher, true, &home, Some(path_env.as_os_str())).is_err());
        assert_eq!(fs::read(gemini_bin.join("agy")).unwrap(), b"\x7fELFide-backend");
        assert!(!gemini_bin.join(CLI_BACKUP).exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unwrap_gemini_bin_restores_previously_wrapped_ide_backend() {
        let base = std::env::temp_dir().join("ag_unwrap_gemini_bin");
        let _ = fs::remove_dir_all(&base);
        let gemini_bin = base.join(".gemini/bin");
        fs::create_dir_all(&gemini_bin).unwrap();
        let agy = gemini_bin.join("agy");
        let backup = gemini_bin.join(CLI_BACKUP);
        fs::write(&agy, format!("{CLI_MARK}exec /bin/false\n")).unwrap();
        fs::write(&backup, b"\x7fELFreal-backend").unwrap();

        assert!(unwrap_gemini_bin_in(&base).unwrap());
        assert!(!backup.exists());
        assert_eq!(fs::read(&agy).unwrap(), b"\x7fELFreal-backend");
        assert!(!unwrap_gemini_bin_in(&base).unwrap());

        let _ = fs::remove_dir_all(&base);
    }
}
