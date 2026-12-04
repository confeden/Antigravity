// The GUI is the product; a console subsystem binary would put a black window
// on screen behind it. The CLI flags that still print (--about/--version) and
// the background modes attach to the parent console instead - see attach_console.
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
// The Windows build is the shipping platform and is fully linted. The Linux port
// is partial (phase 1: the client patch; the NRPT/relay/systemd layer is stubbed,
// P7 phase 5), so a large Windows-only surface is legitimately dead code there.
// Silence exactly that noise on non-Windows targets, and only there, so a real
// dead symbol on Windows is still caught.
#![cfg_attr(
    not(target_os = "windows"),
    allow(dead_code, unused_imports, unused_variables, unused_mut)
)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

mod asar;
#[cfg(test)]
mod auth;
mod background;
mod canary;
mod connect_wire;
mod dns;
mod deactivate;
mod sidecar;
mod dns_client;
mod dns_forwarder;
mod dns_route;
mod doh;
mod dot;
mod egress;
mod elevate;
mod endpoint;
mod gate;
pub mod group;
mod group_key;
mod gui;
mod health;
mod hosts_pin;
mod hwid;
mod instances;
#[cfg(windows)]
mod json_value;
#[cfg(windows)]
mod launch_guard;
mod loopback;
mod ls_log;
#[cfg(target_os = "macos")]
mod macos;
mod net;
#[cfg(not(target_os = "windows"))]
mod netif;
mod ops;
mod paid;
#[cfg(windows)]
mod paid_firewall;
#[cfg(windows)]
mod paid_ide_hub;
#[cfg(windows)]
mod paid_windows;
mod patch_binary;
mod patch_ide;
mod portable_log;
mod portcheck;
mod proxy;
mod resolvers;
mod routes;
mod settings;
mod stale_env;
mod tui;
#[cfg(not(windows))]
mod unix_update;
mod update;
mod upstream;
mod utils;
mod watchdog;
#[cfg(windows)]
mod windows_shell;

#[cfg(windows)]
mod binary_profile;
#[cfg(windows)]
mod gate_hosts;
#[cfg(windows)]
#[path = "wsl_direct/api.rs"]
mod wsl_api;
#[cfg(windows)]
#[path = "wsl_direct/controller.rs"]
mod wsl_controller;
#[cfg(windows)]
#[path = "wsl_direct/runtime.rs"]
mod wsl_runtime;
#[cfg(windows)]
#[path = "wsl_direct/windows_coordinator.rs"]
mod windows_coordinator;
#[cfg(windows)]
pub(crate) use windows_coordinator::find_all_installs_checked;
#[cfg(windows)]
#[path = "wsl_direct/authority.rs"]
mod wsl_direct_authority;
#[cfg(windows)]
#[path = "wsl_direct/gateway.rs"]
mod wsl_direct_gateway;
#[cfg(windows)]
#[path = "wsl_direct/gateway_auth.rs"]
mod wsl_direct_gateway_auth;
#[cfg(windows)]
#[path = "wsl_direct/policy_binding.rs"]
mod wsl_direct_policy_binding;
#[cfg(windows)]
#[path = "wsl_direct/public_policy.rs"]
mod wsl_direct_public_policy;
#[cfg(windows)]
#[path = "wsl_direct/gateway_host.rs"]
mod wsl_direct_gateway_host;
#[cfg(windows)]
#[path = "wsl_direct/resolver_work.rs"]
mod wsl_direct_resolver_work;
#[cfg(windows)]
#[path = "wsl_direct/vendor_runtime.rs"]
mod vendor_runtime;

use asar::extract_asar;
use patch_binary::patch_all_binaries;
use patch_ide::{is_new_desktop_architecture, patch_desktop, patch_extension_js, patch_ide};

pub(crate) const APP_NAME: &str = "AI Unlocker";

pub fn clean_input_path(input: &str) -> String {
    let mut s = input.trim();
    if (s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')) {
        if s.len() >= 2 {
            s = &s[1..s.len() - 1];
        }
    }
    s = s.trim();
    s = s.trim_matches('"').trim_matches('\'').trim();
    s.to_string()
}

fn is_install_root(path: &Path) -> bool {
    if !path.exists() || !path.is_dir() {
        return false;
    }

    let path_str = path.to_string_lossy().to_lowercase();
    if path_str == "c:\\windows"
        || path_str.starts_with("c:\\windows\\")
        || path_str.contains("\\windows\\system32")
        || path_str.contains("\\windows\\syswow64")
    {
        return false;
    }

    #[cfg(target_os = "macos")]
    let resources = macos::resources_dir(path);
    #[cfg(not(target_os = "macos"))]
    let resources = path.join("resources");
    if resources.exists() && resources.is_dir() {
        if resources.join("app.asar").exists()
            || resources.join("app").exists()
            || resources.join("bin").exists()
        {
            return true;
        }
    }
    // `is_file`, not `exists`: `%LOCALAPPDATA%\agy` is the CLI's *directory*, and
    // an `exists()` check there made the parent-walk treat `%LOCALAPPDATA%` itself
    // as an install root. A launcher/CLI is always a file.
    if path.join("agy.exe").is_file() || path.join("agy").is_file() {
        return true;
    }
    if path.join("Antigravity.exe").is_file()
        || path.join("Antigravity IDE.exe").is_file()
        || path.join("antigravity.exe").is_file()
    {
        return true;
    }
    // Linux/macOS launcher names (no extension).
    #[cfg(not(target_os = "windows"))]
    if path.join("antigravity").is_file()
        || path.join("Antigravity").is_file()
        || path.join("antigravity-ide").is_file()
    {
        return true;
    }
    if path.join("out").join("main.js").exists() || path.join("dist").join("main.js").exists() {
        return true;
    }
    false
}

#[cfg(windows)]
fn discovery_metadata(path: &Path) -> Result<Option<fs::Metadata>, String> {
    receive_discovery_metadata(fs::metadata(path))
}

#[cfg(windows)]
fn receive_discovery_metadata(result: std::io::Result<fs::Metadata>) -> Result<Option<fs::Metadata>, String> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => Ok(None),
        Err(error) => Err(format!("installation discovery metadata: {error}")),
    }
}

#[cfg(windows)]
fn discovery_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InstallationKind { Desktop, Ide, Cli }

#[cfg(windows)]
pub(crate) struct InstallationLayout {
    pub(crate) kind: InstallationKind,
    pub(crate) anchor: PathBuf,
    new_desktop: bool,
}

/// The effect branch owns classification; presentation labels cannot mint it.
#[cfg(windows)]
pub(crate) fn receive_installation_layout(root: &Path) -> Result<InstallationLayout, String> {
    let resources = root.join("resources");
    if receive_discovery_metadata(fs::symlink_metadata(&resources))?.as_ref().is_some_and(discovery_reparse_point) {
        return Err("installation resources is a reparse point".into());
    }
    let archive = resources.join("app.asar");
    let scripts = patch_ide::js_targets(root);
    let archive_present = discovery_metadata(&archive)?.is_some();
    let (out, dist, new_desktop) = if archive_present {
        let _pin = windows_coordinator::windows_installation::CheckedPath::open(&archive,
            windows_coordinator::windows_installation::PathKind::File,
            windows_coordinator::windows_installation::PathPurpose::ReplaceSource)?;
        let dist = windows_coordinator::windows_installation::read_asar_entry_checked(&archive, "dist/main.js")?;
        let new_desktop = match dist.as_ref() {
            Some(bytes) => is_new_desktop_architecture(std::str::from_utf8(bytes).map_err(|_| "Desktop entry point encoding")?),
            None => false,
        };
        (windows_coordinator::windows_installation::read_asar_entry_checked(&archive, "out/main.js")?.is_some(), dist.is_some(), new_desktop)
    } else {
        if receive_discovery_metadata(fs::symlink_metadata(resources.join("app")))?.as_ref().is_some_and(discovery_reparse_point) {
            return Err("unpacked installation app is a reparse point".into());
        }
        (discovery_metadata(&scripts.ide_main)?.is_some_and(|value| value.is_file()),
         discovery_metadata(&scripts.desktop_main)?.is_some_and(|value| value.is_file()), false)
    };
    let file = |name: &str| -> Result<Option<PathBuf>, String> {
        let path = root.join(name);
        Ok(discovery_metadata(&path)?.filter(|value| value.is_file()).map(|_| path))
    };
    if new_desktop || (!out && dist) {
        return Ok(InstallationLayout { kind: InstallationKind::Desktop,
            anchor: file("Antigravity.exe")?.ok_or("Desktop executable is unavailable")?, new_desktop });
    }
    if out {
        let executable = match file("Antigravity IDE.exe")? { Some(path) => Some(path), None => file("Antigravity.exe")? };
        let anchor = match executable {
            Some(anchor) => anchor,
            None if archive_present => archive,
            None => scripts.ide_main,
        };
        return Ok(InstallationLayout { kind: InstallationKind::Ide, anchor, new_desktop: false });
    }
    let cli = match file("agy.exe")? { Some(path) => Some(path), None => file("agy")? };
    if let Some(anchor) = cli {
        return Ok(InstallationLayout { kind: InstallationKind::Cli, anchor, new_desktop: false });
    }
    Err("installation effect kind/anchor is unavailable".into())
}

pub fn resolve_install_root(raw: &Path) -> Option<PathBuf> {
    let mut p = raw.to_path_buf();

    if p.is_file() {
        if let Some(parent) = p.parent() {
            p = parent.to_path_buf();
        }
    }

    if !p.exists() {
        return None;
    }

    if is_install_root(&p) {
        return Some(p);
    }

    let mut current = p.clone();
    for _ in 0..4 {
        if let Some(parent) = current.parent() {
            if is_install_root(parent) {
                return Some(parent.to_path_buf());
            }
            current = parent.to_path_buf();
        } else {
            break;
        }
    }

    let subfolder_candidates = [
        "Antigravity IDE",
        "Antigravity",
        "agy",
        "Programs\\Antigravity IDE",
        "Programs\\Antigravity",
        "resources",
        // macOS: the `.app` itself was picked; the root is its `Contents`.
        "Contents",
    ];
    for sub in subfolder_candidates {
        let candidate = p.join(sub);
        if is_install_root(&candidate) {
            return Some(candidate);
        }
    }

    None
}

/// The fixed install locations, before any resolution. Kept separate from
/// `find_all_installs` so the watchdog can enumerate installs without the
/// PowerShell registry scan - spawning PowerShell on a timer inside the
/// background relay would be both wasteful and a stray-window risk.
#[cfg(target_os = "windows")]
fn standard_install_candidates() -> Vec<PathBuf> {
    let local_appdata = env::var("LOCALAPPDATA").unwrap_or_default();
    let prog_files = env::var("PROGRAMFILES").unwrap_or_default();
    let prog_files_x86 = env::var("PROGRAMFILES(X86)").unwrap_or_default();

    vec![
        PathBuf::from(&local_appdata)
            .join("Programs")
            .join("Antigravity"),
        PathBuf::from(&local_appdata)
            .join("Programs")
            .join("Antigravity IDE"),
        PathBuf::from(&prog_files).join("Antigravity"),
        PathBuf::from(&prog_files).join("Antigravity IDE"),
        PathBuf::from(&prog_files_x86).join("Antigravity"),
        PathBuf::from(&prog_files_x86).join("Antigravity IDE"),
        PathBuf::from(&local_appdata).join("Antigravity"),
        PathBuf::from(&local_appdata).join("Antigravity IDE"),
        PathBuf::from(&local_appdata).join("agy").join("bin"),
        PathBuf::from(&local_appdata).join("agy"),
        // IDE 2.6.0 no longer bundles its language server: the extension
        // downloads the `agy` backend here at first start.
        PathBuf::from(env::var("USERPROFILE").unwrap_or_default())
            .join(".gemini")
            .join("bin"),
    ]
}

/// The Linux equivalents. Antigravity ships as an Electron/VS Code fork, which on
/// Linux lands in one of the system prefixes (`.deb` → `/usr/share` or `/opt`;
/// tarball → `/opt` or under the home dir) with the language server at
/// `resources/app/extensions/antigravity/bin/`. The CLI keeps a per-user `agy`
/// tree. Anything not covered here is reachable through menu 2 (manual path),
/// which is why this list can stay short rather than scanning the whole disk.
#[cfg(not(target_os = "windows"))]
fn standard_install_candidates() -> Vec<PathBuf> {
    let home = env::var("HOME").unwrap_or_default();
    let mut v: Vec<PathBuf> = Vec::new();
    // System-wide install roots, both capitalisations the packaging might use.
    for base in ["/opt", "/usr/share", "/usr/lib", "/usr/local/share"] {
        for name in [
            "Antigravity",
            "Antigravity IDE",
            "antigravity",
            "antigravity-ide",
        ] {
            v.push(PathBuf::from(base).join(name));
        }
    }
    // Per-user installs (tarball / AppImage extraction / `agy` CLI).
    if !home.is_empty() {
        let h = PathBuf::from(&home);
        v.push(h.join(".local/share/Antigravity"));
        v.push(h.join(".local/share/Antigravity IDE"));
        v.push(h.join("Antigravity"));
        v.push(h.join("Antigravity IDE"));
        // The `agy` CLI: measured at `~/.local/bin/agy` on a real install, so its
        // bin dir is an install root in its own right (binary_targets scopes to
        // `agy`/`language_server*`, so a shared bin dir patches only ours).
        v.push(h.join(".local/bin"));
        v.push(h.join(".agy/bin"));
        v.push(h.join(".agy"));
        v.push(h.join(".local/share/agy/bin"));
        v.push(h.join(".gemini/bin"));
    }
    // macOS: `.app` bundles in /Applications and ~/Applications; the install
    // root is the bundle's `Contents` (S80).
    #[cfg(target_os = "macos")]
    v.extend(macos::app_bundles());
    v
}

/// The directory holding the `agy` CLI, found via PATH first and then the common
/// per-user/system bin dirs. Linux only; returns the dir (an install root once
/// `agy` is in it), not the file.
#[cfg(not(target_os = "windows"))]
fn find_agy_dir() -> Option<PathBuf> {
    let home = env::var("HOME").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(path) = env::var("PATH") {
        dirs.extend(path.split(':').filter(|d| !d.is_empty()).map(PathBuf::from));
    }
    dirs.push(PathBuf::from(format!("{}/.local/bin", home)));
    dirs.push(PathBuf::from(format!("{}/.agy/bin", home)));
    dirs.push(PathBuf::from("/usr/local/bin"));
    dirs.push(PathBuf::from("/usr/bin"));
    // Never a snap dir: `/snap/bin/agy` is a read-only wrapper, not the real
    // binary - patching it always fails (no signature, read-only mount) and only
    // produces a scary "signature not found". A snap CLI is out of scope; the
    // native `~/.local/bin/agy` is what gets patched.
    dirs.into_iter()
        .find(|d| !is_snap_path(d) && d.join("agy").is_file())
}

/// True for a path served by snapd's read-only squashfs mounts, which cannot be
/// patched in place.
#[cfg(not(target_os = "windows"))]
fn is_snap_path(p: &Path) -> bool {
    p.starts_with("/snap") || p.starts_with("/var/lib/snapd")
}

/// Scans the usual Linux prefixes for any `*antigravity*` directory, so an
/// install whose name is not hardcoded is still found - the analogue of the
/// Windows registry scan. Returns candidate roots to be resolved.
#[cfg(not(target_os = "windows"))]
fn scan_antigravity_dirs() -> Vec<PathBuf> {
    let home = env::var("HOME").unwrap_or_default();
    let mut out = Vec::new();
    let bases = [
        "/opt".to_string(),
        "/usr/share".to_string(),
        "/usr/lib".to_string(),
        "/usr/local/share".to_string(),
        format!("{}/.local/share", home),
    ];
    for base in bases {
        if let Ok(entries) = fs::read_dir(&base) {
            for e in entries.flatten() {
                let p = e.path();
                let hit = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.to_lowercase().contains("antigravity"));
                if hit && p.is_dir() {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// Resolves the standard install locations only - filesystem checks, no
/// PowerShell. This is what the watchdog polls.
pub fn discover_installs_fast() -> Vec<PathBuf> {
    let mut installs = Vec::new();
    for cand in standard_install_candidates() {
        if let Some(resolved) = resolve_install_root(&cand) {
            if !installs.contains(&resolved) {
                installs.push(resolved);
            }
        }
    }
    installs
}

pub fn find_all_installs() -> Vec<PathBuf> {
    let mut installs = Vec::new();
    let mut candidates = standard_install_candidates();

    // Linux: augment the fixed list with a scan of the usual prefixes for
    // *antigravity* dirs and the `agy` CLI's bin dir, so an install we did not
    // hardcode (or a CLI that lives on PATH) is still found.
    #[cfg(not(target_os = "windows"))]
    {
        candidates.extend(scan_antigravity_dirs());
        if let Some(agy_dir) = find_agy_dir() {
            candidates.push(agy_dir);
        }
    }

    #[cfg(target_os = "windows")]
    {
        let ps_cmd = r#"Get-ItemProperty HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* | Where-Object { $_.DisplayName -like '*Antigravity*' -or $_.DisplayName -like '*agy*' -or $_.InstallLocation -like '*Antigravity*' } | ForEach-Object { $_.InstallLocation }"#;
        if let Some(output) = utils::powershell_within(ps_cmd, Duration::from_secs(20)) {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                for line in stdout.lines() {
                    let cleaned = clean_input_path(line);
                    if !cleaned.is_empty() {
                        candidates.push(PathBuf::from(&cleaned));
                    }
                }
            }
        }
    }

    for cand in candidates {
        if let Some(resolved) = resolve_install_root(&cand) {
            if !installs.contains(&resolved) {
                installs.push(resolved);
            }
        }
    }
    // Never a snap: its squashfs is read-only, so a resolved install (or a symlink
    // that resolved into one) could only ever fail to patch. Drop it here as well
    // as in the CLI search, so nothing snap-served reaches the results.
    #[cfg(not(target_os = "windows"))]
    installs.retain(|p| !is_snap_path(p));
    installs
}

/// Puts a v2.4+ install back into its pristine shape: the extracted
/// `resources/app` from an older patch is removed and `app.asar` is restored.
/// Electron prefers `resources/app` over the archive, so the directory must be
/// gone before the archive is put back.
pub fn restore_pristine_asar(resources: &Path) -> Result<(), String> {
    let app_asar = resources.join("app.asar");
    let asar_bak = resources.join("app.asar.bak");

    // Only touch resources/app when it demonstrably came from an archive.
    // Antigravity IDE ships resources/app as its real, unpacked layout - with
    // neither app.asar nor a backup present there is nothing to restore, and
    // deleting the directory would destroy the install.
    if !asar_bak.exists() && !app_asar.exists() {
        return Ok(());
    }

    remove_legacy_archive_shadow(resources)?;
    if asar_bak.exists() && !app_asar.exists() {
        fs::rename(&asar_bak, &app_asar)
            .map_err(|e| format!("не удалось восстановить app.asar: {}", e))?;
    }
    Ok(())
}

pub(crate) fn remove_legacy_archive_shadow(resources: &Path) -> Result<(), String> {
    let app_dir = resources.join("app");
    if app_dir.exists() {
        fs::remove_dir_all(&app_dir)
            .map_err(|e| format!("не удалось удалить resources\\app: {}", e))?;
    }
    Ok(())
}

/// One install, patched. Carries what used to be printed.
///
/// `summary` is returned rather than folded into a process-wide flag on the way
/// past: the console build died after one run, so a sticky "the proxy rename
/// landed" atomic was harmless there. A window that patches twice would inherit
/// the first run's verdict and go on writing the proxy variable for a rename
/// that has since started failing. The caller owns the verdict for *its* run.
pub struct InstallOutcome {
    pub label: &'static str,
    /// Non-fatal notes — a leftover override that would not come off. The patch
    /// succeeded anyway, so these are not errors.
    pub warnings: Vec<String>,
    pub summary: patch_binary::BinarySummary,
}

pub fn process_install(install: &Path) -> Result<InstallOutcome, String> {
    // Patch all relevant binaries (Language Server / CLI).
    let bin_summary = patch_all_binaries(install);
    let mut warnings: Vec<String> = Vec::new();

    #[cfg(target_os = "macos")]
    let resources = macos::resources_dir(install);
    #[cfg(not(target_os = "macos"))]
    let resources = install.join("resources");
    let app_dir = resources.join("app");
    let app_asar = resources.join("app.asar");

    if app_asar.exists() {
        // Peek at dist/main.js straight out of the archive. On v2.4+ the shell
        // carries no auth code, so nothing is unpacked and the install stays
        // byte-identical to a fresh one.
        let is_new_arch = asar::read_asar_entry(&app_asar, "dist/main.js")
            .and_then(|b| String::from_utf8(b).ok())
            .map_or(false, |src| is_new_desktop_architecture(&src));

        if is_new_arch {
            // Clean up leftovers from a patch applied before v2.4.
            restore_pristine_asar(&resources)?;
            // The Language Server is the only thing being patched here, so if
            // it did not take there is nothing to report as success.
            if bin_summary.ok == 0 {
                return Err(binary_failure_message(&bin_summary));
            }
            return Ok(InstallOutcome {
                label: "Antigravity Desktop",
                warnings,
                summary: bin_summary,
            });
        }

        // Older layout: unpack so the JS can be patched.
        if app_dir.exists() {
            let _ = fs::remove_dir_all(&app_dir);
        }
        if !extract_asar(&app_asar, &app_dir) {
            return Err("Ошибка получения доступа к приложению".to_string());
        }
    }

    let ide_js = app_dir.join("out").join("main.js");
    let desktop_js = app_dir.join("dist").join("main.js");

    if ide_js.exists() {
        patch_ide(install, &ide_js)?;
        if let Err(e) = patch_extension_js(install) {
            // Not reported per install: the progress line is one row wide, and
            // the extension patch is cosmetic next to the Language Server one.
            let _ = e;
        }
        // The endpoint is deliberately NOT overridden any more (2.11.0).
        //
        // Pushing the client onto `daily-cloudcode-pa` was a workaround for one
        // fact: nobody substituted `cloudcode-pa`, so the host Antigravity picks
        // for itself had no route (S9/N15). A provider that substitutes it is now
        // measured and first in the pool, so the workaround costs more than it
        // buys - it is a user-visible setting in *their* settings.json that
        // survives our revert paths only if they run one, and it pins a host
        // choice Antigravity is entitled to make differently per build or
        // account. Leave the host alone; route whichever one it asks for.
        //
        // Upgrade duty, same shape as `remove_legacy_ca` (I27): a machine
        // patched by <= 2.10.x still carries the override, and leaving it would
        // silently keep that machine on the old host. Menu 1 takes it back out.
        if let Err(e) = endpoint::remove_ide(install) {
            warnings.push(format!("Прежний оверрайд эндпоинта не снят: {}", e));
        }
        return Ok(InstallOutcome {
            label: "Antigravity IDE",
            warnings,
            summary: bin_summary,
        });
    } else if desktop_js.exists() {
        let js_patched = patch_desktop(install, &desktop_js)?;
        if !js_patched {
            // v2.4+ unpacked by an older build of this tool: undo the unpack.
            restore_pristine_asar(&resources)?;
        }
        return Ok(InstallOutcome {
            label: "Antigravity Desktop",
            warnings,
            summary: bin_summary,
        });
    } else if install.join("agy.exe").is_file() || install.join("agy").is_file() {
        if bin_summary.ok == 0 {
            return Err(binary_failure_message(&bin_summary));
        }
        // Not overridden any more, for the reason spelled out in the IDE arm
        // above; here the leftover is an environment variable rather than a
        // settings key, and it outlives a reinstall, so taking it back out
        // matters more, not less.
        if let Err(e) = endpoint::remove_cli() {
            warnings.push(format!("Прежний {} не снят: {}", endpoint::CLI_ENV_VAR, e));
        }
        return Ok(InstallOutcome {
            label: install_label(install),
            warnings,
            summary: bin_summary,
        });
    }

    Err("Компоненты приложения не найдены".to_string())
}

fn binary_failure_message(summary: &patch_binary::BinarySummary) -> String {
    if summary.total() == 0 {
        "Бинарник Language Server / CLI не найден в этой установке".to_string()
    } else if let Some(err) = &summary.last_error {
        err.clone()
    } else {
        "Сигнатура в Language Server не найдена — вероятно, вышла новая версия Antigravity"
            .to_string()
    }
}

/// The same removal without a word of output, for the window.
///
/// Both guards are load-bearing and neither is cosmetic (I39): nothing to remove
/// is the common case, and pulling the root from under a relay that is still an
/// older build makes every gate request die as `BadCertificate`. Returns whether
/// anything was actually taken out.
pub fn remove_legacy_ca_quiet() -> bool {
    let cert = proxy::ca_cert_path();
    if !cert.exists() {
        return false;
    }
    if background::relay_is_outdated() {
        return false;
    }
    endpoint::clear_node_ca(&cert.to_string_lossy()).ok();
    proxy::untrust_ca();
    true
}

/// Which product an install directory is, for the progress line.
///
/// A guess from the layout rather than the name `process_install` returns,
/// because the line is printed before the work starts - that is the whole point
/// of it.
/// Editor extension folders where the Antigravity extension for VS Code (and
/// its forks, which install from the same marketplace package) lives. The
/// extension downloads its backend to `~/.gemini/bin`, the folder discovery
/// already patches, so the folder is that editor's install in the window.
const VSCODE_EXTENSION_DIRS: [&str; 5] = [
    ".vscode",
    ".vscode-insiders",
    ".vscode-oss",
    ".cursor",
    ".windsurf",
];

/// Whether the Antigravity extension is installed in any VS Code-family editor.
pub fn vscode_extension_installed() -> bool {
    let Some(home) = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME")) else {
        return false;
    };
    let home = PathBuf::from(home);
    VSCODE_EXTENSION_DIRS.iter().any(|d| {
        fs::read_dir(home.join(d).join("extensions"))
            .map(|entries| {
                entries.flatten().any(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .starts_with("google.google-antigravity-")
                })
            })
            .unwrap_or(false)
    })
}

/// `~/.gemini/bin`: the backend of the VS Code extension and of IDE 2.6.0.
fn is_gemini_bin(install: &Path) -> bool {
    install.file_name().is_some_and(|n| n == "bin")
        && install
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|n| n == ".gemini")
}

pub fn install_label(install: &Path) -> &'static str {
    if is_gemini_bin(install) && vscode_extension_installed() {
        "Antigravity для VS Code"
    } else if install.join("agy.exe").is_file() || install.join("agy").is_file() {
        "Antigravity CLI"
    } else if install.join("Antigravity IDE.exe").exists()
        || install.join("resources").join("app").join("out").exists()
        || install.join("Resources").join("app").join("out").exists()
    {
        "Antigravity IDE"
    } else {
        "Antigravity 2.0"
    }
}

fn main() {
    #[cfg(not(windows))]
    unix_update::finish_if_requested();
    #[cfg(windows)]
    {
        let mut args = env::args_os().skip(1);
        let role = args.next();
        if let Some(role) = role.as_deref() {
            if role == windows_coordinator::LOCAL_PROOF_FLAG {
                utils::attach_parent_console();
                std::process::exit(windows_coordinator::run_local_proof(args));
            }
            if role == windows_coordinator::SAVED_DEPLOYMENT_COLLECTION_FLAG {
                utils::attach_parent_console();
                std::process::exit(windows_coordinator::run_saved_deployment_collection(args));
            }
        }
    }
    #[cfg(windows)]
    {
        // Only the first argument selects a WSL child role; the tail stays opaque.
        let mut args = env::args_os().skip(1);
        let role = args.next();
        if role.as_deref() == Some(std::ffi::OsStr::new("--wsl-gateway")) {
            let code = match wsl_direct_gateway_host::run(args.collect()) { Ok(()) => 0, Err(_) => 1 };
            std::process::exit(code);
        }
        if role.as_deref() == Some(std::ffi::OsStr::new("--serve-wsl")) {
            std::process::exit(vendor_runtime::serve(args.collect()));
        }
        if role.as_deref() == Some(std::ffi::OsStr::new(vendor_runtime::OWNER_ROLE)) {
            std::process::exit(vendor_runtime::owner(args.collect()));
        }
    }
    #[cfg(windows)]
    if let Some(mode) = env::args_os().nth(1) {
        if mode == "--set-paid-mode" {
            let result = match env::args().nth(2).as_deref() {
                Some("on") => paid_windows::start(),
                Some("off") => paid_windows::disable(),
                _ => Err("Неизвестный режим маршрутизации PAID".into()),
            };
            if let Err(error) = result {
                dns_forwarder::log_proxy(&error);
                std::process::exit(1);
            }
            return;
        }
        if mode == "--set-paid-apps" {
            let raw = env::args().nth(2).unwrap_or_default();
            let err_file = env::args_os().nth(3).map(PathBuf::from);
            let result = if raw.trim().eq_ignore_ascii_case("none") || raw.trim().is_empty() {
                paid_windows::apply_apps(&[])
            } else {
                let apps: Vec<_> = raw
                    .split(',')
                    .filter_map(crate::paid::PaidApp::from_id)
                    .collect();
                paid_windows::apply_apps(&apps)
            };
            if let Err(error) = result {
                dns_forwarder::log_proxy(&error);
                if let Some(path) = err_file {
                    let _ = fs::write(path, &error);
                }
                std::process::exit(1);
            }
            return;
        }
        if mode == "--clear-paid-mode" {
            std::process::exit(if paid_windows::disable().is_ok() { 0 } else { 1 });
        }
        if mode == launch_guard::SHORTCUT_FLAG {
            launch_guard::run_shortcut();
            return;
        }
        if mode == launch_guard::FLAG {
            launch_guard::run();
            return;
        }
    }
    if env::args().skip(1).any(|a| {
        matches!(
            a.trim_start_matches('-').to_ascii_lowercase().as_str(),
            "about" | "license" | "licence" | "version" | "v" | "cli"
        )
    }) {
        utils::attach_parent_console();
    }

    if env::args().any(|a| a == background::FORWARDER_FLAG) {
        dns_forwarder::detach_console();
        watchdog::start();
        if let Err(e) = dns_forwarder::run() {
            dns_forwarder::log_fatal(&e);
            std::process::exit(1);
        }
        return;
    }

    if env::args().any(|a| a == background::WATCHDOG_FLAG) {
        dns_forwarder::detach_console();
        watchdog::run_forever();
        return;
    }

    if env::args().any(|a| a == background::PROXY_FLAG) {
        dns_forwarder::detach_console();
        if let Err(e) = dns_forwarder::run_proxy_service() {
            dns_forwarder::log_fatal(&e);
            std::process::exit(1);
        }
        return;
    }

    // Root's half of patching a root-owned install (`elevate`): started by
    // pkexec from the window, patches the one install named and exits.
    {
        let args: Vec<String> = env::args().collect();
        if let Some(i) = args.iter().position(|a| a == elevate::PATCH_ROOT_FLAG) {
            elevate::run_helper(args.get(i + 1).cloned());
        }
        if let Some(i) = args.iter().position(|a| a == elevate::UNPATCH_ROOT_FLAG) {
            elevate::run_unpatch_helper(args.get(i + 1).cloned());
        }
    }

    canary::handle_cli_flags();

    // A window of an older release left open would keep re-applying its own
    // state under this one.
    instances::close_others();

    if tui::requested() {
        run_tui(None);
        return;
    }
    // A server over SSH: a terminal, and nothing to draw a window into.
    #[cfg(not(target_os = "windows"))]
    if tui::only_terminal() {
        run_tui(None);
        return;
    }

    if let Err(e) = gui::run() {
        // No renderer opened a window. The terminal UI carries every switch the
        // window does, so it is offered instead of a dead end: on Windows in a
        // console of its own, on Linux only when started from a terminal (a
        // double-clicked launcher has none, and gets the message instead).
        let note = format!("Окно не открылось ({e}) — работаю в терминале.");
        #[cfg(target_os = "windows")]
        run_tui(Some(note));
        #[cfg(not(target_os = "windows"))]
        {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() {
                run_tui(Some(note));
            } else {
                utils::message_box(APP_NAME, &e);
                std::process::exit(1);
            }
        }
    }
}

fn run_tui(note: Option<String>) {
    if let Err(e) = tui::run(note) {
        utils::message_box(APP_NAME, &e);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: `%LOCALAPPDATA%` holds an `agy` *directory* (the CLI's folder).
    /// An `exists()` check matched that directory, so the parent-walk in
    /// `resolve_install_root` treated `%LOCALAPPDATA%` itself as an install root and
    /// menu 1 reported `%LOCALAPPDATA% - Компоненты приложения не найдены`. A
    /// launcher/CLI is a *file*, so a directory named `agy` must not qualify.
    #[test]
    fn a_directory_named_agy_does_not_make_its_parent_an_install() {
        let base = env::temp_dir().join("ag_isroot_dir_test");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("agy").join("bin")).unwrap();
        assert!(
            !is_install_root(&base),
            "a subdirectory named agy must not make its parent an install root"
        );
        // The empty agy dir is not a root either, so resolving a path under it must
        // not walk up to `base`.
        assert_ne!(resolve_install_root(&base.join("agy")), Some(base.clone()));
        fs::remove_dir_all(&base).ok();
    }

    /// The real CLI directory - one that actually holds the `agy` binary as a
    /// file - still resolves as an install root.
    #[test]
    fn a_directory_holding_the_agy_binary_is_an_install() {
        let base = env::temp_dir().join("ag_isroot_file_test");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("agy"), b"binary").unwrap();
        assert!(is_install_root(&base));
        fs::remove_dir_all(&base).ok();
    }
}
