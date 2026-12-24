//! Safe telemetry disabling for supported apps (starting with Claude Code & Desktop).
//!
//! Design goals:
//! - Safe for Remote Control, feature flags, and auto-updates: NEVER sets
//!   `DISABLE_TELEMETRY`, `DO_NOT_TRACK`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`,
//!   `DISABLE_AUTOUPDATER`, `DISABLE_UPDATES`, or `CLAUDE_CODE_ATTRIBUTION_HEADER`.
//! - Never touches `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` (owned by `paid_windows.rs`).
//! - Never touches `remoteControlMachineId`, `oauthAccount`, `projects`,
//!   `cachedGrowthBookFeatures`, `cachedFeatureFlags`, `hasCompletedOnboarding`,
//!   `ant-did`, or `ant-device-registry.json`.
//! - Never locks `Crashpad/` or `sentry/` directories (locking them can crash
//!   Electron / `chrome_crashpad_handler`); only wipes queue/report files inside them.
//! - Deferred queue `~/.claude/telemetry/` is securely overwritten (zeros + sync +
//!   truncate + unlink, never following symlinks) and write-locked while enabled.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const BACKUP_FILE: &str = "claude-telemetry-backup.json";
#[cfg(windows)]
const DESKTOP_POLICY_SUBKEY: &str = r"SOFTWARE\Policies\Claude";
#[cfg(windows)]
const DESKTOP_POLICY_VALUE: &str = "disableEssentialTelemetry";
#[cfg(windows)]
const DESKTOP_POLICY_BACKUP_FILE: &str = "claude-desktop-policy-backup.json";
const WIPE_CHUNK_LEN: usize = 65_536;

/// Safe Claude Code environment variables that reduce telemetry/error/survey leaks
/// without breaking Remote Control, GrowthBook flags, Message Threads, or updates.
pub const CLAUDE_SAFE_TELEMETRY_ENV: &[(&str, &str)] = &[
    ("DISABLE_ERROR_REPORTING", "1"),
    ("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "1"),
    ("DISABLE_FEEDBACK_COMMAND", "1"),
    ("DISABLE_BUG_COMMAND", "1"),
    ("CLAUDE_CODE_ENHANCED_TELEMETRY_BETA", "0"),
    ("OTEL_LOG_USER_PROMPTS", "0"),
    ("OTEL_LOG_TOOL_DETAILS", "0"),
];

const CLAUDE_COUNTER_MAPS: &[&str] = &[
    "tipsHistory",
    "tipLifetimeShownCounts",
    "tipsHistoryByCommand",
    "skillUsage",
    "pluginUsage",
    "announcementImpressions",
];

const CLAUDE_ROTATED_IDS: &[&str] = &["userID", "machineID"];

const DESKTOP_SENTRY_FILES: &[&str] = &[
    "scope_v3.json",
    "queue-v2.json",
    "dump-organizations.json",
    "session.json",
    "queue-purge-owed",
];

const DESKTOP_CRASHPAD_SUBDIRS: &[&str] = &["reports", "pending", "completed"];

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClaudeSyncReport {
    pub present: bool,
    pub env_changed: bool,
    pub desktop_policy_changed: bool,
    pub wiped_files: usize,
    pub telemetry_dir_locked: bool,
    pub telemetry_dir_unlocked: bool,
    pub state_sanitized: bool,
    pub warnings: Vec<String>,
}

impl ClaudeSyncReport {
    pub fn has_changes(&self) -> bool {
        self.env_changed
            || self.desktop_policy_changed
            || self.wiped_files > 0
            || self.telemetry_dir_locked
            || self.telemetry_dir_unlocked
            || self.state_sanitized
    }

    pub fn summary(&self, enabled: bool) -> Option<String> {
        if !self.has_changes() {
            return None;
        }
        let mut parts = Vec::new();
        if self.env_changed {
            parts.push(if enabled {
                "обновлён settings.json".to_string()
            } else {
                "восстановлен settings.json".to_string()
            });
        }
        if self.desktop_policy_changed {
            parts.push(if enabled {
                "обновлена политика Claude Desktop".to_string()
            } else {
                "восстановлена политика Claude Desktop".to_string()
            });
        }
        if self.wiped_files > 0 {
            parts.push(format!("затёрто файлов: {}", self.wiped_files));
        }
        if self.telemetry_dir_locked {
            parts.push("папка telemetry заблокирована для записи".to_string());
        }
        if self.telemetry_dir_unlocked {
            parts.push("папка telemetry разблокирована".to_string());
        }
        if self.state_sanitized {
            parts.push("сброшены счётчики и некритичные ID".to_string());
        }
        let prefix = if enabled {
            "Отключение телеметрии Claude применено"
        } else {
            "Отключение телеметрии Claude снято"
        };
        Some(format!("{prefix}: {}", parts.join(", ")))
    }
}

#[derive(Debug, Clone)]
struct ClaudePaths {
    config_dir: PathBuf,
    state_json: PathBuf,
    desktop_dirs: Vec<PathBuf>,
    backup_path: PathBuf,
    #[cfg(windows)]
    policy_subkey: Option<String>,
    #[cfg(windows)]
    policy_backup_path: Option<PathBuf>,
}

static CLAUDE_TARGET: AtomicBool = AtomicBool::new(true);
static CLAUDE_GEN: AtomicU64 = AtomicU64::new(0);
static CLAUDE_LOCK: Mutex<()> = Mutex::new(());
static ID_COUNTER: AtomicU64 = AtomicU64::new(1);

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let var = "USERPROFILE";
    #[cfg(not(windows))]
    let var = "HOME";
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn real_claude_paths() -> Option<ClaudePaths> {
    let home = home_dir()?;
    let env_config = std::env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let (config_dir, state_json) = match env_config {
        Some(dir) => {
            let state = dir.join(".claude.json");
            (dir, state)
        }
        None => (home.join(".claude"), home.join(".claude.json")),
    };

    let mut desktop_dirs = Vec::new();
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
        let base = PathBuf::from(appdata);
        for name in ["Claude", "Claude-3p"] {
            let candidate = base.join(name);
            if candidate.is_dir() {
                desktop_dirs.push(candidate);
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let candidate = home.join("Library/Application Support/Claude");
        if candidate.is_dir() {
            desktop_dirs.push(candidate);
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let candidate = base.join("Claude");
        if candidate.is_dir() {
            desktop_dirs.push(candidate);
        }
    }

    let backup_dir = crate::dns_forwarder::log_dir();
    if backup_dir.as_os_str().is_empty() {
        return None;
    }
    let backup_path = backup_dir.join(BACKUP_FILE);
    #[cfg(windows)]
    let policy_backup_path = Some(backup_dir.join(DESKTOP_POLICY_BACKUP_FILE));

    Some(ClaudePaths {
        config_dir,
        state_json,
        desktop_dirs,
        backup_path,
        #[cfg(windows)]
        policy_subkey: Some(DESKTOP_POLICY_SUBKEY.to_string()),
        #[cfg(windows)]
        policy_backup_path,
    })
}

fn is_claude_present(paths: &ClaudePaths) -> bool {
    paths.config_dir.exists() || paths.state_json.exists() || !paths.desktop_dirs.is_empty()
}

pub fn is_claude_present_real() -> bool {
    real_claude_paths().is_some_and(|paths| is_claude_present(&paths))
}

/// Runs Claude telemetry sync asynchronously on a dedicated background thread.
/// Calls are serialized with `CLAUDE_LOCK` and converge to the latest requested target.
pub fn sync_claude_async(
    enabled: bool,
    on_done: impl FnOnce(bool, ClaudeSyncReport) + Send + 'static,
) {
    CLAUDE_TARGET.store(enabled, Ordering::SeqCst);
    let my_gen = CLAUDE_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    let _ = std::thread::Builder::new()
        .name("claude-telemetry".to_string())
        .spawn(move || {
            let _guard = CLAUDE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if CLAUDE_GEN.load(Ordering::SeqCst) != my_gen {
                return;
            }
            let desired = CLAUDE_TARGET.load(Ordering::SeqCst);
            let report = apply_claude_real(desired);
            on_done(desired, report);
        });
}

/// Synchronously reverts Claude telemetry changes (used during Deactivate before
/// owned app directories containing the backup file are deleted).
pub fn revert_claude() -> Result<(), String> {
    let _guard = CLAUDE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    CLAUDE_TARGET.store(false, Ordering::SeqCst);
    CLAUDE_GEN.fetch_add(1, Ordering::SeqCst);
    let report = apply_claude_real(false);
    if report.warnings.is_empty() {
        Ok(())
    } else {
        Err(report.warnings.join("; "))
    }
}

fn apply_claude_real(enabled: bool) -> ClaudeSyncReport {
    let Some(paths) = real_claude_paths() else {
        return ClaudeSyncReport::default();
    };
    apply_claude_at(&paths, enabled)
}

/// Starts a lightweight periodic relay maintenance thread (60s initial delay,
/// then every 30 minutes). Only maintains `~/.claude/telemetry/`, Desktop
/// `sentry/` + `Crashpad/` queues, and `stats-cache.json` — never rewrites
/// `.claude.json`, `settings.json`, or Windows Registry in the background loop.
pub fn spawn_relay_maintainer() {
    let _ = std::thread::Builder::new()
        .name("claude-telemetry-relay".to_string())
        .spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(60));
            loop {
                if crate::settings::telemetry_disable_claude() {
                    if let Ok(_guard) = CLAUDE_LOCK.lock() {
                        if let Some(paths) = real_claude_paths() {
                            let _ = maintain_claude_periodic_at(&paths);
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_secs(30 * 60));
            }
        });
}

fn maintain_claude_periodic_at(paths: &ClaudePaths) -> ClaudeSyncReport {
    let mut report = ClaudeSyncReport::default();
    let present = is_claude_present(paths);
    report.present = present;
    if !present {
        return report;
    }
    sync_deferred_telemetry_dir(paths, true, &mut report);
    wipe_desktop_telemetry(paths, &mut report);
    let stats_cache = paths.config_dir.join("stats-cache.json");
    wipe_if_exists_quiet_busy(&stats_cache, &mut report);
    report
}

fn apply_claude_at(paths: &ClaudePaths, enabled: bool) -> ClaudeSyncReport {
    let mut report = ClaudeSyncReport::default();
    let present = is_claude_present(paths);
    report.present = present;

    if !enabled {
        #[cfg(windows)]
        let has_policy_backup = paths
            .policy_backup_path
            .as_ref()
            .is_some_and(|p| p.exists());
        #[cfg(not(windows))]
        let has_policy_backup = false;

        if !present && !paths.backup_path.exists() && !has_policy_backup {
            return report;
        }
        sync_deferred_telemetry_dir(paths, false, &mut report);
        restore_claude_settings_env(paths, &mut report);
        #[cfg(windows)]
        sync_desktop_policy(paths, false, &mut report);
        return report;
    }

    if !present {
        return report;
    }

    apply_claude_settings_env(paths, &mut report);
    #[cfg(windows)]
    sync_desktop_policy(paths, true, &mut report);
    sync_deferred_telemetry_dir(paths, true, &mut report);
    wipe_desktop_telemetry(paths, &mut report);
    sanitize_claude_local_state(paths, &mut report);
    report
}

#[cfg(windows)]
fn sync_desktop_policy(paths: &ClaudePaths, enabled: bool, report: &mut ClaudeSyncReport) {
    let (Some(subkey), Some(backup_path)) = (&paths.policy_subkey, &paths.policy_backup_path)
    else {
        return;
    };
    match desktop_policy::apply_desktop_policy_at(subkey, backup_path, enabled) {
        Ok(changed) => {
            if changed {
                report.desktop_policy_changed = true;
            }
        }
        Err(err) => report.warnings.push(err),
    }
}

fn strip_bom(text: &str) -> &str {
    text.trim_start_matches('\u{feff}')
}

fn read_json_object(path: &Path) -> Result<Option<Value>, String> {
    match fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => Ok(Some(json!({}))),
        Ok(text) => {
            let val: Value = serde_json::from_str(strip_bom(&text))
                .map_err(|e| format!("{}: ошибка разбора JSON ({e})", path.display()))?;
            if val.is_object() {
                Ok(Some(val))
            } else {
                Err(format!("{}: ожидался JSON-объект", path.display()))
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn load_backup(path: &Path) -> Result<Option<BTreeMap<String, Option<String>>>, String> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let map = serde_json::from_str(strip_bom(&text))
                .map_err(|e| format!("{}: ошибка чтения бэкапа ({e})", path.display()))?;
            Ok(Some(map))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn save_backup(path: &Path, map: &BTreeMap<String, Option<String>>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let encoded = serde_json::to_string_pretty(map).map_err(|e| e.to_string())?;
    crate::patch_ide::write_atomic(path, &encoded)
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn apply_claude_settings_env(paths: &ClaudePaths, report: &mut ClaudeSyncReport) {
    let settings_path = paths.config_dir.join("settings.json");
    let mut root = match read_json_object(&settings_path) {
        Ok(Some(v)) => v,
        Ok(None) => json!({}),
        Err(err) => {
            report.warnings.push(err);
            return;
        }
    };

    let Some(root_obj) = root.as_object_mut() else {
        report
            .warnings
            .push(format!("{}: ожидался JSON-объект", settings_path.display()));
        return;
    };

    if !root_obj.contains_key("env") {
        root_obj.insert("env".to_string(), json!({}));
    }
    let Some(env_obj) = root_obj.get_mut("env").and_then(Value::as_object_mut) else {
        report.warnings.push(format!(
            "Поле env в {} не является объектом",
            settings_path.display()
        ));
        return;
    };

    let mut backup = match load_backup(&paths.backup_path) {
        Ok(Some(m)) => m,
        Ok(None) => BTreeMap::new(),
        Err(err) => {
            report.warnings.push(err);
            return;
        }
    };

    let mut backup_dirty = false;
    for (key, _) in CLAUDE_SAFE_TELEMETRY_ENV {
        if !backup.contains_key(*key) {
            let orig = env_obj.get(*key).and_then(Value::as_str).map(str::to_owned);
            backup.insert((*key).to_string(), orig);
            backup_dirty = true;
        }
    }
    if backup_dirty {
        if let Err(err) = save_backup(&paths.backup_path, &backup) {
            report.warnings.push(err);
            return;
        }
    }

    let mut changed = false;
    for (key, val) in CLAUDE_SAFE_TELEMETRY_ENV {
        if env_obj.get(*key).and_then(Value::as_str) != Some(*val) {
            env_obj.insert((*key).to_string(), json!(*val));
            changed = true;
        }
    }

    if changed {
        if let Some(parent) = settings_path.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                report.warnings.push(format!("{}: {e}", parent.display()));
                return;
            }
        }
        match serde_json::to_string_pretty(&root) {
            Ok(encoded) => {
                if let Err(e) = crate::patch_ide::write_atomic(&settings_path, &encoded) {
                    report
                        .warnings
                        .push(format!("{}: {e}", settings_path.display()));
                } else {
                    report.env_changed = true;
                }
            }
            Err(e) => report.warnings.push(e.to_string()),
        }
    }
}

fn restore_claude_settings_env(paths: &ClaudePaths, report: &mut ClaudeSyncReport) {
    let settings_path = paths.config_dir.join("settings.json");
    let root_opt = match read_json_object(&settings_path) {
        Ok(v) => v,
        Err(err) => {
            report.warnings.push(err);
            return;
        }
    };
    let Some(mut root) = root_opt else {
        if paths.backup_path.exists() {
            let _ = fs::remove_file(&paths.backup_path);
        }
        return;
    };

    let backup_opt = match load_backup(&paths.backup_path) {
        Ok(v) => v,
        Err(err) => {
            report.warnings.push(err);
            return;
        }
    };

    let mut changed = false;
    if let Some(env_obj) = root
        .as_object_mut()
        .and_then(|obj| obj.get_mut("env"))
        .and_then(Value::as_object_mut)
    {
        if let Some(backup) = &backup_opt {
            for (key, orig) in backup {
                match orig {
                    Some(prev) => {
                        if env_obj.get(key).and_then(Value::as_str) != Some(prev.as_str()) {
                            env_obj.insert(key.clone(), json!(prev));
                            changed = true;
                        }
                    }
                    None => {
                        if env_obj.remove(key).is_some() {
                            changed = true;
                        }
                    }
                }
            }
        } else {
            for (key, val) in CLAUDE_SAFE_TELEMETRY_ENV {
                if env_obj.get(*key).and_then(Value::as_str) == Some(*val) {
                    env_obj.remove(*key);
                    changed = true;
                }
            }
        }
    }

    if changed {
        match serde_json::to_string_pretty(&root) {
            Ok(encoded) => {
                if let Err(e) = crate::patch_ide::write_atomic(&settings_path, &encoded) {
                    report
                        .warnings
                        .push(format!("{}: {e}", settings_path.display()));
                    return;
                }
                report.env_changed = true;
            }
            Err(e) => {
                report.warnings.push(e.to_string());
                return;
            }
        }
    }

    if backup_opt.is_some() {
        if let Err(e) = fs::remove_file(&paths.backup_path) {
            if e.kind() != io::ErrorKind::NotFound {
                report
                    .warnings
                    .push(format!("{}: {e}", paths.backup_path.display()));
            }
        }
    }
}

fn sync_deferred_telemetry_dir(
    paths: &ClaudePaths,
    enabled: bool,
    report: &mut ClaudeSyncReport,
) {
    let telemetry_dir = paths.config_dir.join("telemetry");
    if !enabled {
        if telemetry_dir.exists() && is_dir_write_locked(&telemetry_dir) {
            match unlock_dir_write(&telemetry_dir) {
                Ok(()) => report.telemetry_dir_unlocked = true,
                Err(err) => report.warnings.push(format!(
                    "Не удалось разблокировать {}: {err}",
                    telemetry_dir.display()
                )),
            }
        }
        return;
    }

    if !telemetry_dir.exists() {
        if let Err(e) = fs::create_dir_all(&telemetry_dir) {
            report.warnings.push(format!(
                "Не удалось создать {}: {e}",
                telemetry_dir.display()
            ));
            return;
        }
    } else if fs::symlink_metadata(&telemetry_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        report.warnings.push(format!(
            "Пропущена символическая ссылка {}",
            telemetry_dir.display()
        ));
        return;
    }

    let was_locked = is_dir_write_locked(&telemetry_dir);
    let has_entries = fs::read_dir(&telemetry_dir)
        .ok()
        .is_some_and(|mut it| it.next().is_some());

    let mut need_lock = !was_locked;
    if has_entries {
        if was_locked {
            if let Err(err) = unlock_dir_write(&telemetry_dir) {
                report.warnings.push(format!(
                    "Не удалось временно разблокировать {}: {err}",
                    telemetry_dir.display()
                ));
                return;
            }
            need_lock = true;
        }
        report.wiped_files += secure_wipe_dir_contents(&telemetry_dir, &mut report.warnings, false);
    }

    if need_lock {
        match lock_dir_write(&telemetry_dir) {
            Ok(()) => report.telemetry_dir_locked = true,
            Err(err) => report.warnings.push(format!(
                "Не удалось заблокировать запись в {}: {err}",
                telemetry_dir.display()
            )),
        }
    }
}

fn wipe_desktop_telemetry(paths: &ClaudePaths, report: &mut ClaudeSyncReport) {
    for dir in &paths.desktop_dirs {
        let sentry_dir = dir.join("sentry");
        if sentry_dir.is_dir()
            && !fs::symlink_metadata(&sentry_dir)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
        {
            for name in DESKTOP_SENTRY_FILES {
                let target = sentry_dir.join(name);
                wipe_if_exists_quiet_busy(&target, report);
            }
            let queue_dir = sentry_dir.join("queue");
            if queue_dir.is_dir()
                && !fs::symlink_metadata(&queue_dir)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
            {
                report.wiped_files +=
                    secure_wipe_dir_contents(&queue_dir, &mut report.warnings, true);
            }
        }

        let crashpad_dir = dir.join("Crashpad");
        if crashpad_dir.is_dir()
            && !fs::symlink_metadata(&crashpad_dir)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
        {
            for sub in DESKTOP_CRASHPAD_SUBDIRS {
                let target = crashpad_dir.join(sub);
                if target.is_dir()
                    && !fs::symlink_metadata(&target)
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false)
                {
                    report.wiped_files +=
                        secure_wipe_dir_contents(&target, &mut report.warnings, true);
                }
            }
        }
    }
}

fn sanitize_claude_local_state(paths: &ClaudePaths, report: &mut ClaudeSyncReport) {
    let stats_cache = paths.config_dir.join("stats-cache.json");
    wipe_if_exists(&stats_cache, report);

    let mut root = match read_json_object(&paths.state_json) {
        Ok(Some(v)) => v,
        Ok(None) => return,
        Err(err) => {
            report.warnings.push(err);
            return;
        }
    };

    let Some(obj) = root.as_object_mut() else {
        return;
    };

    let mut changed = false;
    if let Some(num) = obj.get("numStartups") {
        if num.as_u64() != Some(0) {
            obj.insert("numStartups".to_string(), json!(0));
            changed = true;
        }
    }
    for key in CLAUDE_COUNTER_MAPS {
        if let Some(val) = obj.get(*key) {
            let empty_map = val.as_object().is_some_and(|m| m.is_empty());
            if !empty_map {
                obj.insert((*key).to_string(), json!({}));
                changed = true;
            }
        }
    }
    for key in CLAUDE_ROTATED_IDS {
        if obj.contains_key(*key) {
            obj.insert((*key).to_string(), json!(fresh_hex_id()));
            changed = true;
        }
    }

    if changed {
        match serde_json::to_string_pretty(&root) {
            Ok(encoded) => {
                if let Err(e) = crate::patch_ide::write_atomic(&paths.state_json, &encoded) {
                    report
                        .warnings
                        .push(format!("{}: {e}", paths.state_json.display()));
                } else {
                    report.state_sanitized = true;
                }
            }
            Err(e) => report.warnings.push(e.to_string()),
        }
    }
}

fn is_file_in_use_error(err: &io::Error) -> bool {
    #[cfg(windows)]
    {
        err.raw_os_error().is_some_and(|code| code == 32 || code == 33)
            || err.kind() == io::ErrorKind::PermissionDenied
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

fn wipe_if_exists(path: &Path, report: &mut ClaudeSyncReport) {
    wipe_if_exists_inner(path, report, false);
}

fn wipe_if_exists_quiet_busy(path: &Path, report: &mut ClaudeSyncReport) {
    wipe_if_exists_inner(path, report, true);
}

fn wipe_if_exists_inner(path: &Path, report: &mut ClaudeSyncReport, quiet_busy: bool) {
    match fs::symlink_metadata(path) {
        Ok(_) => match secure_wipe_file(path) {
            Ok(true) => report.wiped_files += 1,
            Ok(false) => {}
            Err(e) if quiet_busy && is_file_in_use_error(&e) => {}
            Err(e) => report
                .warnings
                .push(format!("{}: не удалось затереть ({e})", path.display())),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) if quiet_busy && is_file_in_use_error(&e) => {}
        Err(e) => report.warnings.push(format!("{}: {e}", path.display())),
    }
}

/// Overwrites a regular file with zeros, flushes data, truncates to 0, and removes it.
/// Symlinks are unlinked directly without ever following them.
fn secure_wipe_file(path: &Path) -> io::Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() {
        remove_symlink(path)?;
        return Ok(true);
    }
    if !meta.file_type().is_file() {
        return Ok(false);
    }

    let mut perms = meta.permissions();
    if perms.readonly() {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }

    let len = meta.len();
    {
        let mut file = OpenOptions::new().write(true).open(path)?;
        if len > 0 {
            let zeros = vec![0u8; WIPE_CHUNK_LEN.min(len as usize)];
            let mut remaining = len;
            while remaining > 0 {
                let n = remaining.min(zeros.len() as u64) as usize;
                file.write_all(&zeros[..n])?;
                remaining -= n as u64;
            }
        }
        file.sync_data()?;
        file.set_len(0)?;
    }

    fs::remove_file(path)?;
    Ok(true)
}

fn remove_symlink(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        fs::remove_file(path).or_else(|_| fs::remove_dir(path))
    }
    #[cfg(not(windows))]
    {
        fs::remove_file(path)
    }
}

fn secure_wipe_dir_contents(dir: &Path, warnings: &mut Vec<String>, quiet_busy: bool) -> usize {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return 0,
        Err(e) if quiet_busy && is_file_in_use_error(&e) => return 0,
        Err(e) => {
            warnings.push(format!("{}: {e}", dir.display()));
            return 0;
        }
    };

    let mut wiped = 0usize;
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                if !(quiet_busy && is_file_in_use_error(&e)) {
                    warnings.push(format!("{}: {e}", dir.display()));
                }
                continue;
            }
        };
        let path = entry.path();
        let ftype = match entry.file_type() {
            Ok(ft) => ft,
            Err(e) => {
                if !(quiet_busy && is_file_in_use_error(&e)) {
                    warnings.push(format!("{}: {e}", path.display()));
                }
                continue;
            }
        };
        if ftype.is_symlink() {
            match remove_symlink(&path) {
                Ok(()) => wiped += 1,
                Err(e) if quiet_busy && is_file_in_use_error(&e) => {}
                Err(e) => warnings.push(format!("{}: {e}", path.display())),
            }
        } else if ftype.is_dir() {
            wiped += secure_wipe_dir_contents(&path, warnings, quiet_busy);
            if let Err(e) = fs::remove_dir(&path) {
                if !(quiet_busy && is_file_in_use_error(&e)) {
                    warnings.push(format!("{}: {e}", path.display()));
                }
            }
        } else if ftype.is_file() {
            match secure_wipe_file(&path) {
                Ok(true) => wiped += 1,
                Ok(false) => {}
                Err(e) if quiet_busy && is_file_in_use_error(&e) => {}
                Err(e) => warnings.push(format!("{}: {e}", path.display())),
            }
        }
    }
    wiped
}

/// Generates a fresh 64-character lowercase hex identifier from OS entropy.
fn fresh_hex_id() -> String {
    let mut hasher = Sha256::new();
    let seq = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(nanos.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());

    #[cfg(windows)]
    {
        for _ in 0..2 {
            let mut guid = windows_sys::core::GUID {
                data1: 0,
                data2: 0,
                data3: 0,
                data4: [0; 8],
            };
            unsafe {
                windows_sys::Win32::System::Rpc::UuidCreate(&mut guid);
            }
            hasher.update(guid.data1.to_le_bytes());
            hasher.update(guid.data2.to_le_bytes());
            hasher.update(guid.data3.to_le_bytes());
            hasher.update(guid.data4);
        }
    }

    #[cfg(unix)]
    {
        use std::io::Read;
        let mut buf = [0u8; 32];
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            let _ = f.read_exact(&mut buf);
            hasher.update(buf);
        }
    }

    hex::encode(hasher.finalize())
}

#[cfg(windows)]
mod perms {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetTokenInformation, TokenUser,
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        SECURITY_DESCRIPTOR_CONTROL, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct LocalAlloc(*mut c_void);

    impl Drop for LocalAlloc {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn current_user_sid() -> Result<String, String> {
        let mut raw_token = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };
        let mut len = 0u32;
        unsafe { GetTokenInformation(raw_token, TokenUser, null_mut(), 0, &mut len) };
        if len == 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        let mut buf = vec![0usize; (len as usize).div_ceil(std::mem::size_of::<usize>())];
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle_compat(),
                TokenUser,
                buf.as_mut_ptr().cast(),
                len,
                &mut len,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().to_string());
        }
        let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
        let mut str_sid = null_mut();
        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut str_sid) } == 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        let _free = LocalAlloc(str_sid.cast());
        let mut n = 0usize;
        while unsafe { *str_sid.add(n) } != 0 {
            n += 1;
        }
        String::from_utf16(unsafe { std::slice::from_raw_parts(str_sid, n) })
            .map_err(|e| e.to_string())
    }

    trait RawHandleCompat {
        fn as_raw_handle_compat(&self) -> *mut c_void;
    }

    impl RawHandleCompat for OwnedHandle {
        fn as_raw_handle_compat(&self) -> *mut c_void {
            use std::os::windows::io::AsRawHandle;
            self.as_raw_handle()
        }
    }

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain([0]).collect()
    }

    fn apply_dir_sddl(path: &Path, sddl: &str, flags: u32) -> Result<(), String> {
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut sd = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error().to_string());
        }
        let _free_sd = LocalAlloc(sd);

        let mut present = 0;
        let mut dacl = null_mut();
        let mut defaulted = 0;
        if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0
            || present == 0
        {
            return Err(io::Error::last_os_error().to_string());
        }

        let mut wide = wide_path(path);
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide.as_mut_ptr(),
                SE_FILE_OBJECT,
                flags,
                null_mut(),
                null_mut(),
                dacl,
                null(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32).to_string());
        }
        Ok(())
    }

    pub fn lock_dir_write(dir: &Path) -> Result<(), String> {
        let sid = current_user_sid()?;
        // 0x001600a9 = FILE_LIST_DIRECTORY | FILE_READ_EA | FILE_TRAVERSE |
        //              FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | SYNCHRONIZE
        // Allows listing/reading and later unlocking, denies create/write/append/delete.
        let sddl = format!(
            "D:P(A;OICI;0x001600a9;;;{sid})(A;OICI;0x001600a9;;;BA)(A;OICI;0x001600a9;;;SY)"
        );
        apply_dir_sddl(
            dir,
            &sddl,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        )
    }

    pub fn unlock_dir_write(dir: &Path) -> Result<(), String> {
        let sid = current_user_sid()?;
        let sddl = format!("D:AI(A;OICI;FA;;;{sid})(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)");
        apply_dir_sddl(
            dir,
            &sddl,
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
        )
    }

    pub fn is_dir_write_locked(dir: &Path) -> bool {
        let wide = wide_path(dir);
        let mut sd = null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if status != 0 || sd.is_null() {
            return false;
        }
        let _free_sd = LocalAlloc(sd);
        let mut control: SECURITY_DESCRIPTOR_CONTROL = 0;
        let mut revision = 0u32;
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
            return false;
        }
        (control & SE_DACL_PROTECTED as SECURITY_DESCRIPTOR_CONTROL) != 0
    }
}

#[cfg(unix)]
mod perms {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    pub fn lock_dir_write(dir: &Path) -> Result<(), String> {
        fs::set_permissions(dir, Permissions::from_mode(0o555)).map_err(|e| e.to_string())
    }

    pub fn unlock_dir_write(dir: &Path) -> Result<(), String> {
        fs::set_permissions(dir, Permissions::from_mode(0o700)).map_err(|e| e.to_string())
    }

    pub fn is_dir_write_locked(dir: &Path) -> bool {
        fs::metadata(dir).is_ok_and(|m| (m.permissions().mode() & 0o222) == 0)
    }
}

fn lock_dir_write(dir: &Path) -> Result<(), String> {
    perms::lock_dir_write(dir)
}

fn unlock_dir_write(dir: &Path) -> Result<(), String> {
    perms::unlock_dir_write(dir)
}

fn is_dir_write_locked(dir: &Path) -> bool {
    perms::is_dir_write_locked(dir)
}

#[cfg(windows)]
mod desktop_policy {
    use super::{strip_bom, DESKTOP_POLICY_VALUE};
    use serde::{Deserialize, Serialize};
    use std::fs;
    use std::io;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryInfoKeyW,
        RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE,
    };

    #[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
    struct PolicyBackup {
        hive: String,
        had_value: bool,
        previous_dword: Option<u32>,
    }

    struct RegKey(HKEY);

    impl Drop for RegKey {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { RegCloseKey(self.0) };
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn hkey_for(hive: &str) -> Option<HKEY> {
        match hive {
            "HKLM" => Some(HKEY_LOCAL_MACHINE),
            "HKCU" => Some(HKEY_CURRENT_USER),
            _ => None,
        }
    }

    fn subkey_value_count(root: HKEY, subkey: &str) -> u32 {
        let wk = wide(subkey);
        let mut hkey = null_mut();
        let status = unsafe { RegOpenKeyExW(root, wk.as_ptr(), 0, KEY_READ, &mut hkey) };
        if status != 0 || hkey.is_null() {
            return 0;
        }
        let key = RegKey(hkey);
        let mut values_count = 0u32;
        let q = unsafe {
            RegQueryInfoKeyW(
                key.0,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut values_count,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if q == 0 {
            values_count
        } else {
            0
        }
    }

    fn read_dword(root: HKEY, subkey: &str, name: &str) -> Option<u32> {
        let wk = wide(subkey);
        let wn = wide(name);
        let mut hkey = null_mut();
        let status = unsafe { RegOpenKeyExW(root, wk.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) };
        if status != 0 || hkey.is_null() {
            return None;
        }
        let key = RegKey(hkey);
        let mut val_type = 0u32;
        let mut data = 0u32;
        let mut size = std::mem::size_of::<u32>() as u32;
        let q = unsafe {
            RegQueryValueExW(
                key.0,
                wn.as_ptr(),
                null(),
                &mut val_type,
                (&mut data as *mut u32).cast(),
                &mut size,
            )
        };
        if q == 0 && val_type == REG_DWORD && size == std::mem::size_of::<u32>() as u32 {
            Some(data)
        } else {
            None
        }
    }

    fn write_dword(root: HKEY, subkey: &str, name: &str, value: u32) -> Result<(), u32> {
        let wk = wide(subkey);
        let wn = wide(name);
        let mut hkey = null_mut();
        let status = unsafe {
            RegCreateKeyExW(
                root,
                wk.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                null(),
                &mut hkey,
                null_mut(),
            )
        };
        if status != 0 {
            return Err(status);
        }
        let key = RegKey(hkey);
        let set_status = unsafe {
            RegSetValueExW(
                key.0,
                wn.as_ptr(),
                0,
                REG_DWORD,
                (&value as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        if set_status != 0 {
            Err(set_status)
        } else {
            Ok(())
        }
    }

    fn delete_value(root: HKEY, subkey: &str, name: &str) -> Result<(), u32> {
        let wk = wide(subkey);
        let wn = wide(name);
        let mut hkey = null_mut();
        let status = unsafe { RegOpenKeyExW(root, wk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if status != 0 {
            return Err(status);
        }
        let key = RegKey(hkey);
        let del = unsafe { RegDeleteValueW(key.0, wn.as_ptr()) };
        if del == 0 || del == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(del)
        }
    }

    fn load_policy_backup(path: &Path) -> Result<Option<PolicyBackup>, String> {
        match fs::read_to_string(path) {
            Ok(text) => {
                let parsed: PolicyBackup = serde_json::from_str(strip_bom(&text))
                    .map_err(|e| format!("{}: ошибка чтения бэкапа политики ({e})", path.display()))?;
                Ok(Some(parsed))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn save_policy_backup(path: &Path, backup: &PolicyBackup) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let encoded = serde_json::to_string_pretty(backup).map_err(|e| e.to_string())?;
        crate::patch_ide::write_atomic(path, &encoded)
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn apply_desktop_policy_at(
        subkey: &str,
        backup_path: &Path,
        enabled: bool,
    ) -> Result<bool, String> {
        if !enabled {
            let Some(backup) = load_policy_backup(backup_path)? else {
                return Ok(false);
            };
            let Some(root) = hkey_for(&backup.hive) else {
                return Err(format!("Неизвестный раздел реестра: {}", backup.hive));
            };
            let res = if backup.had_value {
                match backup.previous_dword {
                    Some(prev) => write_dword(root, subkey, DESKTOP_POLICY_VALUE, prev),
                    None => delete_value(root, subkey, DESKTOP_POLICY_VALUE),
                }
            } else {
                delete_value(root, subkey, DESKTOP_POLICY_VALUE)
            };
            if let Err(code) = res {
                if code == ERROR_ACCESS_DENIED && backup.hive == "HKLM" {
                    return Err(
                        "Для снятия политики disableEssentialTelemetry из HKLM требуются права администратора"
                            .to_string(),
                    );
                }
                return Err(format!(
                    "Не удалось восстановить политику {} ({}): {}",
                    DESKTOP_POLICY_VALUE,
                    backup.hive,
                    io::Error::from_raw_os_error(code as i32)
                ));
            }
            if let Err(e) = fs::remove_file(backup_path) {
                if e.kind() != io::ErrorKind::NotFound {
                    return Err(format!("{}: {e}", backup_path.display()));
                }
            }
            return Ok(true);
        }

        // Any value in HKLM stops Claude Desktop from reading HKCU.
        let (hive_name, root) = if subkey_value_count(HKEY_LOCAL_MACHINE, subkey) > 0 {
            ("HKLM", HKEY_LOCAL_MACHINE)
        } else {
            ("HKCU", HKEY_CURRENT_USER)
        };

        let existing = read_dword(root, subkey, DESKTOP_POLICY_VALUE);
        if !backup_path.exists() {
            let backup = PolicyBackup {
                hive: hive_name.to_string(),
                had_value: existing.is_some(),
                previous_dword: existing,
            };
            if existing == Some(1) {
                // Save backup even if already 1? No — leave user's existing policy alone.
                return Ok(false);
            }
            match write_dword(root, subkey, DESKTOP_POLICY_VALUE, 1) {
                Ok(()) => {
                    if let Err(err) = save_policy_backup(backup_path, &backup) {
                        // Best-effort rollback so we don't leave untracked policy state.
                        if !backup.had_value {
                            let _ = delete_value(root, subkey, DESKTOP_POLICY_VALUE);
                        }
                        return Err(err);
                    }
                    return Ok(true);
                }
                Err(code) if code == ERROR_ACCESS_DENIED && hive_name == "HKLM" => {
                    return Ok(false);
                }
                Err(code) => {
                    return Err(format!(
                        "Не удалось записать политику {} ({}): {}",
                        DESKTOP_POLICY_VALUE,
                        hive_name,
                        io::Error::from_raw_os_error(code as i32)
                    ));
                }
            }
        }

        if existing == Some(1) {
            return Ok(false);
        }
        match write_dword(root, subkey, DESKTOP_POLICY_VALUE, 1) {
            Ok(()) => Ok(true),
            Err(code) if code == ERROR_ACCESS_DENIED && hive_name == "HKLM" => Ok(false),
            Err(code) => Err(format!(
                "Не удалось обновить политику {} ({}): {}",
                DESKTOP_POLICY_VALUE,
                hive_name,
                io::Error::from_raw_os_error(code as i32)
            )),
        }
    }

    #[cfg(test)]
    pub(super) fn read_dword_hkcu(subkey: &str, name: &str) -> Option<u32> {
        read_dword(HKEY_CURRENT_USER, subkey, name)
    }

    #[cfg(test)]
    pub(super) fn write_string_hkcu(subkey: &str, name: &str, value: &str) -> Result<(), u32> {
        use windows_sys::Win32::System::Registry::REG_SZ;
        let wk = wide(subkey);
        let wn = wide(name);
        let wv = wide(value);
        let mut hkey = null_mut();
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wk.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                null(),
                &mut hkey,
                null_mut(),
            )
        };
        if status != 0 {
            return Err(status);
        }
        let key = RegKey(hkey);
        let bytes = wv.len() * std::mem::size_of::<u16>();
        let set_status = unsafe {
            RegSetValueExW(key.0, wn.as_ptr(), 0, REG_SZ, wv.as_ptr().cast(), bytes as u32)
        };
        if set_status != 0 {
            Err(set_status)
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    pub(super) fn has_value_hkcu(subkey: &str, name: &str) -> bool {
        let wk = wide(subkey);
        let wn = wide(name);
        let mut hkey = null_mut();
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wk.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) }
            != 0
            || hkey.is_null()
        {
            return false;
        }
        let key = RegKey(hkey);
        let mut val_type = 0u32;
        let mut size = 0u32;
        let res = unsafe {
            RegQueryValueExW(key.0, wn.as_ptr(), null(), &mut val_type, null_mut(), &mut size)
        };
        res == 0
    }

    #[cfg(test)]
    pub(super) fn delete_key_hkcu(subkey: &str) {
        use windows_sys::Win32::System::Registry::RegDeleteTreeW;
        let wk = wide(subkey);
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, wk.as_ptr());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "ag_telemetry_test_{label}_{}_{}",
                std::process::id(),
                fresh_hex_id().get(..12).unwrap_or("0")
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let tel = self.0.join(".claude").join("telemetry");
            if tel.exists() && is_dir_write_locked(&tel) {
                let _ = unlock_dir_write(&tel);
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_fixture(root: &Path) -> ClaudePaths {
        let config_dir = root.join(".claude");
        let desktop_dir = root.join("desktop/Claude");
        let state_json = root.join(".claude.json");
        let backup_path = root.join("unlocker/claude-telemetry-backup.json");
        fs::create_dir_all(config_dir.join("telemetry")).unwrap();
        fs::create_dir_all(desktop_dir.join("sentry/queue")).unwrap();
        fs::create_dir_all(desktop_dir.join("Crashpad/reports")).unwrap();
        fs::create_dir_all(desktop_dir.join("Crashpad/pending")).unwrap();
        fs::create_dir_all(desktop_dir.join("Crashpad/completed")).unwrap();
        ClaudePaths {
            config_dir,
            state_json,
            desktop_dirs: vec![desktop_dir],
            backup_path,
            #[cfg(windows)]
            policy_subkey: None,
            #[cfg(windows)]
            policy_backup_path: None,
        }
    }

    #[test]
    fn skips_machines_without_claude() {
        let tmp = TempDir::new("absent");
        let paths = ClaudePaths {
            config_dir: tmp.path().join(".claude"),
            state_json: tmp.path().join(".claude.json"),
            desktop_dirs: Vec::new(),
            backup_path: tmp.path().join("unlocker/claude-telemetry-backup.json"),
            #[cfg(windows)]
            policy_subkey: None,
            #[cfg(windows)]
            policy_backup_path: None,
        };
        let report = apply_claude_at(&paths, true);
        assert!(!report.present);
        assert!(!report.has_changes());
        assert!(!paths.config_dir.exists());
    }

    #[test]
    fn applies_safe_env_preserves_proxy_and_restores_original_values() {
        let tmp = TempDir::new("env");
        let paths = make_fixture(tmp.path());
        let settings_path = paths.config_dir.join("settings.json");
        fs::write(
            &settings_path,
            serde_json::to_string_pretty(&json!({
                "model": "claude-sonnet-4",
                "remoteControlAtStartup": true,
                "env": {
                    "HTTP_PROXY": "http://127.0.0.1:53130",
                    "HTTPS_PROXY": "http://127.0.0.1:53130",
                    "NO_PROXY": "localhost,127.0.0.1,::1",
                    "DISABLE_BUG_COMMAND": "0"
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let on_report = apply_claude_at(&paths, true);
        assert!(on_report.env_changed);
        assert!(on_report.warnings.is_empty(), "{:?}", on_report.warnings);

        let after_on: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        let env_on = after_on["env"].as_object().unwrap();
        for (k, v) in CLAUDE_SAFE_TELEMETRY_ENV {
            assert_eq!(env_on.get(*k).and_then(Value::as_str), Some(*v));
        }
        // Forbidden vars must never be set.
        for forbidden in [
            "DISABLE_TELEMETRY",
            "DO_NOT_TRACK",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
            "DISABLE_AUTOUPDATER",
            "DISABLE_UPDATES",
            "CLAUDE_CODE_ATTRIBUTION_HEADER",
        ] {
            assert!(!env_on.contains_key(forbidden), "unexpected {forbidden}");
        }
        // Proxy vars owned by paid_windows must be untouched.
        assert_eq!(env_on["HTTP_PROXY"], "http://127.0.0.1:53130");
        assert_eq!(env_on["HTTPS_PROXY"], "http://127.0.0.1:53130");
        assert_eq!(env_on["NO_PROXY"], "localhost,127.0.0.1,::1");

        // Re-applying is idempotent.
        let second = apply_claude_at(&paths, true);
        assert!(!second.env_changed);

        // Turning off restores prior value and removes keys we added.
        let off_report = apply_claude_at(&paths, false);
        assert!(off_report.env_changed);
        assert!(off_report.warnings.is_empty(), "{:?}", off_report.warnings);
        let after_off: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        let env_off = after_off["env"].as_object().unwrap();
        assert_eq!(env_off.get("DISABLE_BUG_COMMAND").and_then(Value::as_str), Some("0"));
        assert!(!env_off.contains_key("DISABLE_ERROR_REPORTING"));
        assert!(!env_off.contains_key("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"));
        assert_eq!(env_off["HTTP_PROXY"], "http://127.0.0.1:53130");
        assert!(!paths.backup_path.exists());
    }

    #[test]
    fn wipes_and_locks_telemetry_dir_then_unlocks_on_disable() {
        let tmp = TempDir::new("tel_dir");
        let paths = make_fixture(tmp.path());
        let tel_dir = paths.config_dir.join("telemetry");
        let batch = tel_dir.join("1p_failed_events.batch.json");
        fs::write(&batch, b"secret telemetry payload").unwrap();

        let on_report = apply_claude_at(&paths, true);
        assert!(on_report.warnings.is_empty(), "{:?}", on_report.warnings);
        assert!(on_report.wiped_files >= 1);
        assert!(on_report.telemetry_dir_locked);
        assert!(!batch.exists());
        assert!(is_dir_write_locked(&tel_dir));

        // Writes must be blocked while enabled.
        let blocked = fs::write(tel_dir.join("new_event.json"), b"x");
        assert!(blocked.is_err(), "expected write to locked telemetry dir to fail");

        // Disabling unlocks the folder so writes work again.
        let off_report = apply_claude_at(&paths, false);
        assert!(off_report.warnings.is_empty(), "{:?}", off_report.warnings);
        assert!(off_report.telemetry_dir_unlocked);
        assert!(!is_dir_write_locked(&tel_dir));
        fs::write(tel_dir.join("allowed.json"), b"ok").unwrap();
    }

    #[test]
    fn wipes_desktop_sentry_and_crashpad_queues_without_touching_metadata_or_locking() {
        let tmp = TempDir::new("desktop");
        let paths = make_fixture(tmp.path());
        let desktop = &paths.desktop_dirs[0];
        let scope = desktop.join("sentry/scope_v3.json");
        let session = desktop.join("sentry/session.json");
        let purge = desktop.join("sentry/queue-purge-owed");
        let qfile = desktop.join("sentry/queue/event.bin");
        let report_file = desktop.join("Crashpad/reports/crash.dmp");
        let settings_dat = desktop.join("Crashpad/settings.dat");
        let metadata = desktop.join("Crashpad/metadata");
        let ant_did = desktop.join("ant-did");
        let dev_reg = desktop.join("ant-device-registry.json");

        fs::write(&scope, b"{}").unwrap();
        fs::write(&session, b"{\"did\":\"id\"}").unwrap();
        fs::write(&purge, b"").unwrap();
        fs::write(&qfile, b"queue").unwrap();
        fs::write(&report_file, b"dump").unwrap();
        fs::write(&settings_dat, b"keep-settings").unwrap();
        fs::write(&metadata, b"keep-metadata").unwrap();
        fs::write(&ant_did, b"keep-did").unwrap();
        fs::write(&dev_reg, b"keep-reg").unwrap();

        let report = apply_claude_at(&paths, true);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert!(!scope.exists());
        assert!(!session.exists());
        assert!(!purge.exists());
        assert!(!qfile.exists());
        assert!(!report_file.exists());
        assert!(settings_dat.exists());
        assert!(metadata.exists());
        assert!(ant_did.exists());
        assert!(dev_reg.exists());
        assert!(!is_dir_write_locked(&desktop.join("sentry")));
        assert!(!is_dir_write_locked(&desktop.join("Crashpad")));
    }

    #[test]
    fn sanitizes_counters_and_rotates_only_non_critical_ids() {
        let tmp = TempDir::new("state");
        let paths = make_fixture(tmp.path());
        let stats = paths.config_dir.join("stats-cache.json");
        fs::write(&stats, b"{\"totalSessions\": 42}").unwrap();
        fs::write(
            &paths.state_json,
            serde_json::to_string_pretty(&json!({
                "numStartups": 51,
                "tipsHistory": {"tip1": 3},
                "tipLifetimeShownCounts": {"tip1": 10},
                "tipsHistoryByCommand": {"help": 2},
                "skillUsage": {"review": 5},
                "pluginUsage": {"foo": 7},
                "announcementImpressions": {"a": 1},
                "userID": "old-user-id",
                "machineID": "old-machine-id",
                "remoteControlMachineId": "keep-remote-id",
                "oauthAccount": {"email": "keep@example.com"},
                "projects": {"p1": {}},
                "cachedGrowthBookFeatures": {"flag": true},
                "cachedFeatureFlags": {"flag2": true},
                "hasCompletedOnboarding": true
            }))
            .unwrap(),
        )
        .unwrap();

        let report = apply_claude_at(&paths, true);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert!(report.state_sanitized);
        assert!(!stats.exists());

        let state: Value =
            serde_json::from_str(&fs::read_to_string(&paths.state_json).unwrap()).unwrap();
        assert_eq!(state["numStartups"], 0);
        for key in CLAUDE_COUNTER_MAPS {
            assert_eq!(state[*key], json!({}), "expected {key} reset");
        }
        let user_id = state["userID"].as_str().unwrap();
        let machine_id = state["machineID"].as_str().unwrap();
        assert_eq!(user_id.len(), 64);
        assert_eq!(machine_id.len(), 64);
        assert_ne!(user_id, "old-user-id");
        assert_ne!(machine_id, "old-machine-id");
        assert_ne!(user_id, machine_id);

        // Critical state must remain intact.
        assert_eq!(state["remoteControlMachineId"], "keep-remote-id");
        assert_eq!(state["oauthAccount"]["email"], "keep@example.com");
        assert_eq!(state["projects"], json!({"p1": {}}));
        assert_eq!(state["cachedGrowthBookFeatures"], json!({"flag": true}));
        assert_eq!(state["cachedFeatureFlags"], json!({"flag2": true}));
        assert_eq!(state["hasCompletedOnboarding"], true);
    }

    #[test]
    fn secure_wipe_does_not_follow_symlinks() {
        let tmp = TempDir::new("symlink");
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, b"do not touch").unwrap();
        let link = tmp.path().join("link.txt");

        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&outside, &link).is_ok();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, &link).is_ok();

        if !linked {
            // Unprivileged Windows environments without Developer Mode cannot create symlinks.
            return;
        }
        let wiped = secure_wipe_file(&link).unwrap();
        assert!(wiped);
        assert!(!link.exists());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "do not touch");
    }

    #[test]
    fn recognizes_file_in_use_errors_per_platform() {
        #[cfg(windows)]
        {
            assert!(is_file_in_use_error(&io::Error::from_raw_os_error(32)));
            assert!(is_file_in_use_error(&io::Error::from_raw_os_error(33)));
            assert!(is_file_in_use_error(&io::Error::from(io::ErrorKind::PermissionDenied)));
            assert!(!is_file_in_use_error(&io::Error::from(io::ErrorKind::NotFound)));
        }
        #[cfg(not(windows))]
        {
            assert!(!is_file_in_use_error(&io::Error::from(io::ErrorKind::PermissionDenied)));
        }
    }

    #[test]
    fn periodic_maintenance_cleans_telemetry_and_sentry_without_touching_state_json() {
        let tmp = TempDir::new("periodic");
        let paths = make_fixture(tmp.path());
        let tel_file = paths.config_dir.join("telemetry/1p_failed_events.x.json");
        let session = paths.desktop_dirs[0].join("sentry/session.json");
        let stats = paths.config_dir.join("stats-cache.json");
        let settings_path = paths.config_dir.join("settings.json");
        fs::write(&tel_file, b"data").unwrap();
        fs::write(&session, b"{\"sid\":\"1\"}").unwrap();
        fs::write(&stats, b"{}").unwrap();
        fs::write(&paths.state_json, b"{\"numStartups\":7}").unwrap();
        fs::write(&settings_path, b"{\"env\":{}}").unwrap();

        let report = maintain_claude_periodic_at(&paths);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert!(!tel_file.exists());
        assert!(!session.exists());
        assert!(!stats.exists());
        assert!(is_dir_write_locked(&paths.config_dir.join("telemetry")));
        assert_eq!(fs::read_to_string(&paths.state_json).unwrap(), "{\"numStartups\":7}");
        assert_eq!(fs::read_to_string(&settings_path).unwrap(), "{\"env\":{}}");
    }

    #[cfg(windows)]
    #[test]
    fn desktop_policy_sets_and_restores_cleanly_in_isolated_hkcu_key() {
        struct RegCleanup(String);
        impl Drop for RegCleanup {
            fn drop(&mut self) {
                desktop_policy::delete_key_hkcu(&self.0);
            }
        }

        let tmp = TempDir::new("reg_policy");
        let subkey = format!(
            r"SOFTWARE\AI Unlocker\TestTelemetryPolicy_{}_{}",
            std::process::id(),
            fresh_hex_id().get(..8).unwrap_or("0")
        );
        let _cleanup = RegCleanup(subkey.clone());
        let backup = tmp.path().join("claude-desktop-policy-backup.json");

        // Pre-populate a sibling egressProxyUrl that must never be touched.
        desktop_policy::write_string_hkcu(&subkey, "egressProxyUrl", "http://127.0.0.1:53130")
            .unwrap();

        // Applying sets disableEssentialTelemetry=1 and creates backup.
        let changed = desktop_policy::apply_desktop_policy_at(&subkey, &backup, true).unwrap();
        assert!(changed);
        assert_eq!(
            desktop_policy::read_dword_hkcu(&subkey, DESKTOP_POLICY_VALUE),
            Some(1)
        );
        assert!(desktop_policy::has_value_hkcu(&subkey, "egressProxyUrl"));
        assert!(backup.exists());

        // Re-applying is idempotent.
        assert!(!desktop_policy::apply_desktop_policy_at(&subkey, &backup, true).unwrap());

        // Reverting deletes disableEssentialTelemetry while keeping egressProxyUrl.
        let reverted = desktop_policy::apply_desktop_policy_at(&subkey, &backup, false).unwrap();
        assert!(reverted);
        assert_eq!(
            desktop_policy::read_dword_hkcu(&subkey, DESKTOP_POLICY_VALUE),
            None
        );
        assert!(desktop_policy::has_value_hkcu(&subkey, "egressProxyUrl"));
        assert!(!backup.exists());
    }
}
