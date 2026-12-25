//! Windows containment and launch settings for paid IDE/application routing.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::paid::{PaidApp, PaidAppStatus};

#[path = "paid_chatgpt.rs"]
mod chatgpt_desktop;
#[path = "paid_browsers.rs"]
pub(crate) mod browsers;

pub const CHATGPT_LAUNCH_FLAG: &str = chatgpt_desktop::LAUNCH_FLAG;
pub const CHATGPT_COCKPIT_RELAUNCH_FLAG: &str = chatgpt_desktop::COCKPIT_RELAUNCH_FLAG;

pub fn launch_chatgpt_desktop(family: Option<&str>) -> Result<(), String> {
    chatgpt_desktop::launch(family)
}

pub fn launch_chatgpt_cockpit_relaunch() -> Result<(), String> {
    chatgpt_desktop::launch_cockpit_relaunch()
}

pub type ChatGptLaunchGuard = chatgpt_desktop::LaunchGuard;

pub fn enforce_chatgpt_launch_guard(guard: &mut ChatGptLaunchGuard, log: &dyn Fn(&str)) {
    chatgpt_desktop::enforce_launch_guard(guard, log);
}

pub fn is_chatgpt_desktop_image(image: &Path) -> bool {
    chatgpt_desktop::is_image(image)
}

pub fn is_chatgpt_shared_daemon_image(image: &Path) -> bool {
    chatgpt_desktop::is_shared_daemon_image(image)
}

const GROUP: &str = "AI Unlocker Paid IDE";
const CLAUDE_FAMILIES: [&str; 2] = [
    "Claude_pzs8sxrjxfjjc",
    "AnthropicPBC.Claude_fnn82j28hfe8t",
];

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn clean_ps_error(stderr: &str, status: std::process::ExitStatus) -> String {
    let mut lines = Vec::new();
    for line in stderr.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("At line:")
            || trimmed.starts_with("строка:")
            || trimmed.starts_with("+ ")
            || trimmed.starts_with('~')
            || trimmed.starts_with("CategoryInfo")
            || trimmed.starts_with("FullyQualifiedErrorId")
        {
            break;
        }
        if !trimmed.is_empty() {
            lines.push(trimmed);
        }
    }
    let msg = lines.join(" ");
    if msg.contains("Enable Windows Firewall for all profiles before enabling paid routing.") {
        return "Включите брандмауэр Windows для всех профилей перед включением PAID.".into();
    }
    if msg.contains("Claude Desktop already has a managed") {
        return "В Claude Desktop уже задан управляемый прокси или PAC. AI Unlocker сохранил эту настройку.".into();
    }
    if msg.contains("Browser proxy policy already exists") {
        return "В браузере уже настроена другая политика прокси или PAC. AI Unlocker сохранил эту настройку.".into();
    }
    if msg.contains("Browser proxy verification failed") {
        return "Windows не подтвердила настройку прокси браузера.".into();
    }
    if msg.contains("Claude Desktop PAID policy failed verification.") {
        return "Windows не подтвердила сохранение настройки PAID для Claude Desktop.".into();
    }
    if msg.contains("Claude Desktop package has no application entry.") {
        return "Windows не нашла точку запуска в пакете Claude Desktop.".into();
    }
    if msg.is_empty() {
        format!("Настройка Windows завершилась со статусом {status}")
    } else {
        msg
    }
}

fn ps(script: &str) -> Result<(), String> {
    let output = crate::utils::powershell_within(
        &format!("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}"),
        Duration::from_secs(75),
    )
    .ok_or("Windows не ответила при настройке режима PAID")?;
    if output.status.success() {
        return Ok(());
    }
    let reason = String::from_utf8_lossy(&output.stderr).trim().to_string();
    crate::dns_forwarder::log_proxy(&format!(
        "paid powershell failed ({}): {}",
        output.status, reason
    ));
    Err(clean_ps_error(&reason, output.status))
}

fn collect_programs(root: &Path, programs: &mut Vec<PathBuf>) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    const REPARSE_POINT: u32 = 0x400;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() && entry.metadata()?.file_attributes() & REPARSE_POINT == 0 {
            collect_programs(&entry.path(), programs)?;
        } else if kind.is_file() {
            let path = entry.path();
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
                && !entry.file_name().to_string_lossy().starts_with("unins")
            {
                programs.push(path);
            }
        }
    }
    Ok(())
}

const BOOTSTRAP: &str = include_str!("paid_ide_bootstrap.js");
const BOOTSTRAP_START: &str = "/* AI Unlocker paid IDE proxy */";
const BOOTSTRAP_END_MARKER: &str = "/* End AI Unlocker paid IDE proxy */";
const IDE_CONFIGURED: &str = "ide-bootstrap-v1\n";

#[derive(Debug)]
struct Ide {
    exe: PathBuf,
    entry: PathBuf,
}

fn ide(install: &Path) -> Option<Ide> {
    if crate::install_label(install) != "Antigravity IDE" {
        return None;
    }
    let exe = ["Antigravity IDE.exe", "Antigravity.exe"]
        .into_iter()
        .map(|name| install.join(name))
        .find(|path| path.is_file())?;
    let app = install.join("resources/app");
    let entry = app.join("out/main.js");
    let package: serde_json::Value =
        serde_json::from_slice(&fs::read(app.join("package.json")).ok()?).ok()?;
    if package["type"] != "module"
        || !matches!(
            package["main"].as_str(),
            Some("./out/main.js" | "out/main.js")
        )
        || !entry.is_file()
    {
        return None;
    }
    Some(Ide { exe, entry })
}

fn installations() -> Vec<Ide> {
    let mut installs = crate::find_all_installs();
    installs.extend(crate::settings::manual_paths());
    let mut ides: Vec<_> = installs.iter().filter_map(|root| ide(root)).collect();
    ides.sort_by(|left, right| left.exe.cmp(&right.exe));
    ides.dedup_by(|left, right| left.exe == right.exe);
    ides
}

fn original_source(source: &str) -> Result<&str, String> {
    if !source.starts_with(BOOTSTRAP_START) {
        return Ok(source);
    }
    let (_, after) = source
        .split_once(BOOTSTRAP_END_MARKER)
        .ok_or_else(|| "Не удалось прочитать настройки запуска Antigravity IDE".to_string())?;
    after
        .strip_prefix("\r\n")
        .or_else(|| after.strip_prefix('\n'))
        .ok_or_else(|| "Не удалось прочитать настройки запуска Antigravity IDE".to_string())
}

pub(crate) fn remove_bootstrap(path: &Path, source: &str) -> Result<bool, String> {
    let original = original_source(source)?;
    if original.len() == source.len() {
        return Ok(false);
    }
    crate::patch_ide::write_atomic(path, original)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(true)
}

fn install_bootstrap(entry: &Path) -> Result<(), String> {
    let source =
        fs::read_to_string(entry).map_err(|error| format!("{}: {error}", entry.display()))?;
    if source.starts_with(BOOTSTRAP) {
        return Ok(());
    }
    let original = original_source(&source)?;
    crate::patch_ide::write_atomic(entry, &format!("{BOOTSTRAP}{original}"))
        .map_err(|error| format!("{}: {error}", entry.display()))
}

pub(crate) fn repair_bootstrap(install: &Path) -> Result<bool, String> {
    use std::io::Read;
    let Some(ide) = ide(install) else {
        return Ok(false);
    };
    let mut head = vec![0; BOOTSTRAP.len()];
    let mut file = fs::File::open(&ide.entry).map_err(|error| error.to_string())?;
    match file.read_exact(&mut head) {
        Ok(()) if head == BOOTSTRAP.as_bytes() => return Ok(false),
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
        Err(error) => return Err(error.to_string()),
    }
    drop(file);
    install_bootstrap(&ide.entry)?;
    Ok(true)
}

fn antigravity_paid_programs(installs: &[PathBuf], label: &str) -> Vec<PathBuf> {
    installs
        .iter()
        .filter(|path| crate::install_label(path) == label)
        .flat_map(|path| crate::patch_binary::binary_targets(path))
        .filter(|path| path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe")))
        .collect()
}

pub fn discover_apps(installs: &[crate::ops::InstallRow]) -> Vec<PaidAppStatus> {
    discover_apps_with_msix(installs, discover_msix_packages())
}

pub(crate) fn discover_apps_with_msix(
    installs: &[crate::ops::InstallRow],
    msix: MsixPackages,
) -> Vec<PaidAppStatus> {
    let active = crate::paid::active_apps();
    let find_ag = |label: &str| -> (bool, Option<String>) {
        match installs
            .iter()
            .filter(|row| row.label == label)
            .filter_map(|row| row.path.as_ref())
            .find(|path| !antigravity_paid_programs(std::slice::from_ref(path), label).is_empty())
        {
            Some(path) => (true, Some(path.display().to_string())),
            None => (false, None),
        }
    };
    PaidApp::ALL
        .into_iter()
        .map(|app| {
            let (found, path_hint) = match app {
                PaidApp::AntigravityDesktop => find_ag("Antigravity 2.0"),
                PaidApp::AntigravityIde => match installs
                    .iter()
                    .find(|row| row.label == "Antigravity IDE")
                    .and_then(|row| row.path.as_ref())
                    .filter(|path| ide(path).is_some())
                {
                    Some(path) => (true, Some(path.display().to_string())),
                    None => (false, None),
                },
                PaidApp::AntigravityCli => find_ag("Antigravity CLI"),
                PaidApp::AntigravityCliWsl => crate::paid_wsl::discover_status(),
                PaidApp::AntigravityVscode => find_ag("Antigravity для VS Code"),
                PaidApp::ClaudeCode => match find_claude_code() {
                    Some(path) => (true, Some(path.display().to_string())),
                    None => (false, None),
                },
                PaidApp::ClaudeDesktop => {
                    if let Some(pkg) = msix.claude.clone() {
                        (true, Some(pkg))
                    } else if let Some(exe) = find_claude_desktop_installer_exe() {
                        (true, Some(exe.display().to_string()))
                    } else {
                        (false, None)
                    }
                }
                PaidApp::CodexCli => match codex_cli_path().filter(|path| path.is_file()) {
                    Some(path) => (true, Some(path.display().to_string())),
                    None => (false, None),
                },
                PaidApp::CodexVscode => {
                    let dirs = codex_vscode_ext_dirs();
                    let has_targets = !codex_vscode_targets().is_empty();
                    match dirs.first().filter(|_| has_targets) {
                        Some(path) => (true, Some(path.display().to_string())),
                        None => (false, None),
                    }
                }
                PaidApp::ChatGptDesktop => match msix.chatgpt.clone() {
                    Some(pkg) => (true, Some(pkg)),
                    None => (false, None),
                },
                PaidApp::GeminiDesktop => match find_gemini_desktop() {
                    Some(path) => (true, Some(path.display().to_string())),
                    None => (false, None),
                },
                PaidApp::Chrome | PaidApp::Firefox | PaidApp::Edge => {
                    let path = browsers::installations(app).into_iter().next();
                    (path.is_some(), path.map(|p| p.display().to_string()))
                }
            };
            PaidAppStatus {
                app,
                found,
                path_hint,
                active: active.contains(&app),
            }
        })
        .collect()
}

const GEMINI_BOOTSTRAP: &str = include_str!("paid_gemini_bootstrap.js");
const GEMINI_BOOTSTRAP_START: &str = "/* AI Unlocker paid Gemini proxy */";
const GEMINI_BOOTSTRAP_END: &str = "/* End AI Unlocker paid Gemini proxy */";
const ELECTRON_FUSES_SENTINEL: &[u8] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";

fn find_gemini_desktop() -> Option<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA")?;
    let exe = PathBuf::from(local).join(r"Google\Gemini\Gemini.exe");
    exe.is_file().then_some(exe)
}

fn gemini_install_dirs() -> Vec<PathBuf> {
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return Vec::new();
    };
    let root = PathBuf::from(local).join(r"Google\Gemini");
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("app-"))
                && p.join("Gemini.exe").is_file()
                && p.join(r"resources\app.asar").is_file()
        })
        .collect();
    dirs.sort();
    dirs
}

fn set_electron_asar_integrity_fuse_in_bytes(data: &mut [u8], enabled: bool) -> Result<bool, String> {
    let pos = data
        .windows(ELECTRON_FUSES_SENTINEL.len())
        .position(|w| w == ELECTRON_FUSES_SENTINEL)
        .ok_or_else(|| "В Gemini.exe не найден блок Electron fuses".to_string())?;
    let len_idx = pos + ELECTRON_FUSES_SENTINEL.len() + 1;
    let fuses_len = *data
        .get(len_idx)
        .ok_or_else(|| "Повреждён заголовок Electron fuses в Gemini.exe".to_string())?
        as usize;
    if fuses_len <= 4 {
        return Err("Недостаточно флагов Electron fuses в Gemini.exe".into());
    }
    let fuse4_idx = pos + ELECTRON_FUSES_SENTINEL.len() + 2 + 4;
    let slot = data
        .get_mut(fuse4_idx)
        .ok_or_else(|| "Индекс fuse #4 выходит за пределы Gemini.exe".to_string())?;
    let target = if enabled { b'1' } else { b'0' };
    if *slot == target {
        return Ok(false);
    }
    *slot = target;
    Ok(true)
}

fn set_electron_asar_integrity_fuse(exe: &Path, enabled: bool) -> Result<(), String> {
    let mut data = fs::read(exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    if !set_electron_asar_integrity_fuse_in_bytes(&mut data, enabled)? {
        return Ok(());
    }
    let tmp = exe.with_extension("exe.tmp");
    fs::write(&tmp, &data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, exe).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{}: {e}", exe.display())
    })
}

fn patch_gemini_main_bytes(bytes: &[u8], enable: bool) -> Result<Vec<u8>, String> {
    let source = std::str::from_utf8(bytes)
        .map_err(|_| "src/main.js внутри Gemini app.asar не является UTF-8".to_string())?;
    let stripped = if source.starts_with(GEMINI_BOOTSTRAP_START) {
        let (_, after) = source
            .split_once(GEMINI_BOOTSTRAP_END)
            .ok_or_else(|| "Не удалось разобрать заголовок AI Unlocker в Gemini app.asar".to_string())?;
        after
            .strip_prefix("\r\n")
            .or_else(|| after.strip_prefix('\n'))
            .unwrap_or(after)
    } else {
        source
    };
    if !enable {
        return Ok(stripped.as_bytes().to_vec());
    }
    Ok(format!("{GEMINI_BOOTSTRAP}{stripped}").into_bytes())
}

const GEMINI_REG_SUBKEY: &str = r"Software\Google\GeminiApp";

fn read_hkcu_dword(subkey: &str, name: &str) -> Option<u32> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_CURRENT_USER, KEY_QUERY_VALUE,
        REG_DWORD,
    };
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = std::ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }
    let mut kind = 0u32;
    let mut value = 0u32;
    let mut len = std::mem::size_of::<u32>() as u32;
    let qrc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut kind,
            (&mut value as *mut u32).cast::<u8>(),
            &mut len,
        )
    };
    unsafe { RegCloseKey(hkey) };
    (qrc == ERROR_SUCCESS && kind == REG_DWORD && len == std::mem::size_of::<u32>() as u32)
        .then_some(value)
}

fn configure_gemini_native_proxy_pref(enable: bool) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW,
        HKEY_CURRENT_USER, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE,
    };

    let subkey_w: Vec<u16> = GEMINI_REG_SUBKEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let enable_name_w: Vec<u16> = "EnableProxyResolver"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    if enable {
        let cur_enable = read_hkcu_dword(GEMINI_REG_SUBKEY, "EnableProxyResolver");
        let cur_direct = read_hkcu_dword(GEMINI_REG_SUBKEY, "DirectConnection");
        let need_enable = cur_enable != Some(1);
        let need_clear_direct = cur_direct.is_some_and(|v| v != 0);
        if !need_enable && !need_clear_direct {
            return Ok(());
        }
        let mut hkey = std::ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS || hkey.is_null() {
            return Err(format!("RegCreateKeyExW({GEMINI_REG_SUBKEY}): {rc}"));
        }
        let set_dword = |name_w: &[u16], val: u32| -> Result<(), String> {
            let bytes = val.to_le_bytes();
            let src = unsafe {
                RegSetValueExW(
                    hkey,
                    name_w.as_ptr(),
                    0,
                    REG_DWORD,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                )
            };
            if src == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(format!("RegSetValueExW({GEMINI_REG_SUBKEY}): {src}"))
            }
        };
        let mut result = Ok(());
        if need_enable {
            result = set_dword(&enable_name_w, 1);
        }
        if result.is_ok() && need_clear_direct {
            let direct_name_w: Vec<u16> = "DirectConnection"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            result = set_dword(&direct_name_w, 0);
        }
        unsafe { RegCloseKey(hkey) };
        result
    } else {
        let mut hkey = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if rc != ERROR_SUCCESS || hkey.is_null() {
            return Err(format!("RegOpenKeyExW({GEMINI_REG_SUBKEY}): {rc}"));
        }
        let drc = unsafe { RegDeleteValueW(hkey, enable_name_w.as_ptr()) };
        unsafe { RegCloseKey(hkey) };
        if drc == ERROR_SUCCESS || drc == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("RegDeleteValueW(EnableProxyResolver): {drc}"))
        }
    }
}

fn gemini_asar_main_entry(asar: &Path) -> String {
    const FALLBACK: &str = "src/main.js";
    let Some(bytes) = crate::asar::read_asar_entry(asar, "package.json") else {
        return FALLBACK.to_string();
    };
    let Ok(pkg) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return FALLBACK.to_string();
    };
    let Some(main) = pkg.get("main").and_then(|v| v.as_str()) else {
        return FALLBACK.to_string();
    };
    let normalized = main.trim().replace('\\', "/");
    let trimmed = normalized
        .strip_prefix("./")
        .unwrap_or(&normalized)
        .trim_start_matches('/');
    if trimmed.is_empty() || trimmed.split('/').any(|seg| seg == "..") {
        return FALLBACK.to_string();
    }
    trimmed.to_string()
}

fn configure_gemini_desktop(enable: bool) -> Result<(), String> {
    if enable {
        let _ = configure_gemini_native_proxy_pref(true);
    } else {
        let _ = configure_gemini_native_proxy_pref(false);
    }
    let dirs = gemini_install_dirs();
    if dirs.is_empty() {
        if enable {
            return Err("Не найден каталог установки Gemini (app-*)".into());
        }
        return Ok(());
    }
    for dir in dirs {
        let exe = dir.join("Gemini.exe");
        let asar = dir.join(r"resources\app.asar");
        let entry = gemini_asar_main_entry(&asar);
        if enable {
            set_electron_asar_integrity_fuse(&exe, false)?;
            crate::asar::rewrite_asar_entry(&asar, &entry, |raw| {
                patch_gemini_main_bytes(raw, true)
            })?;
        } else {
            let _ = crate::asar::rewrite_asar_entry(&asar, &entry, |raw| {
                patch_gemini_main_bytes(raw, false)
            });
            // Do not re-enable ASAR integrity fuse #4 after `rewrite_asar_entry`:
            // re-serializing the ASAR header alters its SHA-256 vs the hash baked
            // into Gemini.exe resources, causing an immediate fatal startup abort.
        }
    }
    Ok(())
}

fn gemini_asar_has_current_bootstrap(asar: &Path) -> bool {
    let entry = gemini_asar_main_entry(asar);
    crate::asar::read_asar_entry(asar, &entry)
        .is_some_and(|raw| raw.starts_with(GEMINI_BOOTSTRAP.as_bytes()))
}

fn gemini_dir_is_settling(dir: &Path) -> bool {
    let now = SystemTime::now();
    for path in [dir.join("Gemini.exe"), dir.join(r"resources\app.asar")] {
        let Ok(meta) = fs::metadata(&path) else {
            return true;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if now.duration_since(modified).is_ok_and(|age| age < Duration::from_secs(3)) {
            return true;
        }
    }
    false
}

fn patch_gemini_dir(dir: &Path) -> Result<(), String> {
    let exe = dir.join("Gemini.exe");
    let asar = dir.join(r"resources\app.asar");
    let entry = gemini_asar_main_entry(&asar);
    set_electron_asar_integrity_fuse(&exe, false)?;
    crate::asar::rewrite_asar_entry(&asar, &entry, |raw| {
        patch_gemini_main_bytes(raw, true)
    })?;
    Ok(())
}

fn refresh_gemini_paid_wfp(log: &dyn Fn(&str)) {
    if !crate::paid::is_app_active(PaidApp::GeminiDesktop) || !crate::utils::is_admin() {
        return;
    }
    let active = crate::paid::active_apps();
    if let Ok(targets) = StrictTargets::find(&active) {
        if let Err(err) = targets.install(&active, crate::proxy::paid_port()) {
            log(&format!("Gemini Desktop: не удалось обновить WFP: {err}"));
        }
    }
}

pub(crate) fn repair_gemini_desktop(
    waiting_unlock: &mut HashMap<PathBuf, (u64, SystemTime)>,
    verified_asars: &mut HashMap<PathBuf, (u64, SystemTime)>,
    log: &dyn Fn(&str),
) {
    let paid_active = crate::paid::is_app_active(PaidApp::GeminiDesktop);
    let free_active = crate::dns_forwarder::log_dir()
        .join("free-gemini-enabled")
        .is_file();
    if !paid_active && !free_active {
        verified_asars.clear();
        waiting_unlock.clear();
        return;
    }

    if let Err(err) = configure_gemini_native_proxy_pref(true) {
        log(&format!("Gemini Desktop: не удалось задать EnableProxyResolver: {err}"));
    }

    for dir in gemini_install_dirs() {
        let exe = dir.join("Gemini.exe");
        let asar = dir.join(r"resources\app.asar");
        let Ok(meta) = fs::metadata(&asar) else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let stamp = (meta.len(), modified);
        if verified_asars.get(&dir) == Some(&stamp) {
            waiting_unlock.remove(&dir);
            continue;
        }
        if gemini_asar_has_current_bootstrap(&asar) {
            verified_asars.insert(dir.clone(), stamp);
            waiting_unlock.remove(&dir);
            continue;
        }
        if gemini_dir_is_settling(&dir) {
            continue;
        }

        if crate::patch_binary::is_image_locked(&exe)
            || crate::patch_binary::is_image_locked(&asar)
        {
            if waiting_unlock.get(&dir) != Some(&stamp) {
                waiting_unlock.insert(dir.clone(), stamp);
                log(&format!(
                    "Gemini Desktop ожидает закрытия для патча: {}",
                    crate::utils::mask_path(&dir.to_string_lossy())
                ));
            }
            continue;
        }

        match patch_gemini_dir(&dir) {
            Ok(()) => {
                if let Ok(new_meta) = fs::metadata(&asar) {
                    if let Ok(new_mod) = new_meta.modified() {
                        verified_asars.insert(dir.clone(), (new_meta.len(), new_mod));
                    }
                }
                waiting_unlock.remove(&dir);
                log(&format!(
                    "Gemini Desktop пропатчен: {}",
                    crate::utils::mask_path(&dir.to_string_lossy())
                ));
                if paid_active {
                    refresh_gemini_paid_wfp(log);
                }
            }
            Err(err) => {
                if waiting_unlock.get(&dir) != Some(&stamp) {
                    waiting_unlock.insert(dir.clone(), stamp);
                    log(&format!(
                        "Gemini Desktop автопатч ({}): {err}",
                        crate::utils::mask_path(&dir.to_string_lossy())
                    ));
                }
            }
        }
    }
}

/// Configures Gemini Desktop (Electron app) to route its traffic through the
/// local FREE proxy when `PaidApp::GeminiDesktop` is not active in PAID mode.
pub fn configure_gemini_desktop_free(enable: bool, port: u16) -> Result<(), String> {
    if enable && crate::paid::is_app_active(PaidApp::GeminiDesktop) {
        let _ = std::fs::remove_file(crate::dns_forwarder::log_dir().join("free-gemini-enabled"));
        return Ok(());
    }
    if !enable && crate::paid::is_app_active(PaidApp::GeminiDesktop) {
        let _ = std::fs::remove_file(crate::dns_forwarder::log_dir().join("free-gemini-enabled"));
        return Ok(());
    }
    apply_gemini_desktop_free(enable, port)
}

fn apply_gemini_desktop_free(enable: bool, port: u16) -> Result<(), String> {
    let marker = crate::dns_forwarder::log_dir().join("free-gemini-enabled");
    if enable {
        if gemini_install_dirs().is_empty() {
            let _ = std::fs::remove_file(&marker);
            return Ok(());
        }
        if let Some(parent) = marker.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&marker, format!("{{\"port\":{port}}}"))
            .map_err(|e| format!("не удалось записать free-gemini-enabled: {e}"))?;
        crate::dns::invalidate_cache();
        configure_gemini_desktop(true)
    } else {
        let _ = std::fs::remove_file(&marker);
        crate::dns::invalidate_cache();
        configure_gemini_desktop(false)
    }
}

fn find_claude_code() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(home) = std::env::var_os("USERPROFILE") {
        let h = PathBuf::from(home);
        candidates.push(h.join(r".local\bin\claude.exe"));
        candidates.push(h.join(r".claude\local\claude.exe"));
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let l = PathBuf::from(local);
        candidates.push(l.join(r"Programs\claude\claude.exe"));
        candidates.push(l.join(r"Microsoft\WinGet\Links\claude.exe"));
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    candidates.extend(std::env::split_paths(&path).map(|dir| dir.join("claude.exe")));
    find_claude_code_exe(candidates).or_else(|| {
        let npm = std::env::var_os("APPDATA")
            .map(|home| PathBuf::from(home).join(r"npm\claude.cmd"));
        npm.into_iter()
            .chain(std::env::split_paths(&path).map(|dir| dir.join("claude.cmd")))
            .find(|candidate| candidate.is_absolute() && candidate.is_file())
    })
}

fn find_claude_code_exe(candidates: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    candidates.into_iter().find(|candidate| {
        candidate.is_absolute()
            && is_standalone_claude_code_exe(candidate)
            && candidate.is_file()
            && candidate
                .canonicalize()
                .is_ok_and(|target| is_standalone_claude_code_exe(&target))
    })
}

/// The native executable behind a Claude Code launcher: `claude.exe` itself, or
/// the binary an npm install keeps in `node_modules\@anthropic-ai\claude-code\bin`
/// next to `claude.cmd`. Older JS-only npm packages have none.
fn claude_code_native_exe(found: &Path) -> Option<PathBuf> {
    if found.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe")) {
        return Some(found.to_path_buf());
    }
    let npm = found
        .parent()?
        .join(r"node_modules\@anthropic-ai\claude-code\bin\claude.exe");
    npm.is_file().then_some(npm)
}

fn claude_msix_exes_optional() -> Result<Vec<PathBuf>, String> {
    let families = CLAUDE_FAMILIES.map(quote).join(",");
    let script = format!(
        r#"
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$families=@({families})
$packages=Get-AppxPackage -Name '*Claude*' | Where-Object {{ $families -contains $_.PackageFamilyName }}
foreach ($pkg in $packages) {{
    $entry=(Get-AppxPackageManifest -Package $pkg).Package.Applications.Application |
        Where-Object {{ $_.Executable -and [IO.Path]::GetFileName($_.Executable) -ieq 'Claude.exe' }} |
        Select-Object -First 1
    if (!$pkg.InstallLocation -or !$entry -or !$entry.Executable) {{
        throw 'Claude Desktop package has no application entry.'
    }}
    Join-Path $pkg.InstallLocation $entry.Executable
}}
"#
    );
    let output = crate::utils::powershell_within(&script, Duration::from_secs(8))
        .ok_or("Windows не ответила при поиске Claude Desktop")?;
    if !output.status.success() {
        return Err(clean_ps_error(&String::from_utf8_lossy(&output.stderr), output.status));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let exes: Vec<_> = stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect();
    if exes.iter().any(|exe| !exe.is_absolute() || !exe.is_file()) {
        return Err("Не удалось найти исполняемый файл установленного Claude Desktop".into());
    }
    Ok(exes)
}

#[cfg_attr(not(test), allow(dead_code))]
fn claude_msix_exes() -> Result<Vec<PathBuf>, String> {
    let exes = claude_msix_exes_optional()?;
    if exes.is_empty() {
        return Err("Не найден установленный MSIX-пакет Claude Desktop".into());
    }
    Ok(exes)
}

fn has_claude_desktop_app_exe(root: &Path) -> bool {
    if root.join("Claude.exe").is_file() {
        return true;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let dir = entry.path();
        dir.is_dir()
            && dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("app-"))
            && dir.join("Claude.exe").is_file()
    })
}

fn claude_desktop_installer_roots_in(
    local_appdata: Option<&Path>,
    program_files: Option<&Path>,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(local) = local_appdata {
        let squirrel = local.join("AnthropicClaude");
        if has_claude_desktop_app_exe(&squirrel) {
            roots.push(squirrel);
        }
        let programs_claude = local.join(r"Programs\Claude");
        if programs_claude.join("Claude.exe").is_file()
            && programs_claude.join(r"resources\app.asar").is_file()
        {
            roots.push(programs_claude);
        }
    }
    if let Some(pf) = program_files {
        let pf_claude = pf.join("Claude");
        if pf_claude.join("Claude.exe").is_file() && pf_claude.join(r"resources\app.asar").is_file()
        {
            roots.push(pf_claude);
        }
    }
    dedup_paths_canonical(roots)
}

fn claude_desktop_installer_roots() -> Vec<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
    claude_desktop_installer_roots_in(local.as_deref(), pf.as_deref())
}

fn find_claude_desktop_installer_exe() -> Option<PathBuf> {
    for root in claude_desktop_installer_roots() {
        let direct = root.join("Claude.exe");
        if direct.is_file() {
            return Some(direct);
        }
        if let Ok(entries) = fs::read_dir(&root) {
            let mut app_exes: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_dir()
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with("app-"))
                })
                .map(|p| p.join("Claude.exe"))
                .filter(|p| p.is_file())
                .collect();
            app_exes.sort();
            if let Some(latest) = app_exes.pop() {
                return Some(latest);
            }
        }
    }
    None
}

const CLAUDE_DESKTOP_CODE_SUBDIRS: [&str; 6] = [
    "claude-code",
    "claude-code-fixed",
    "claude-code-spare",
    "claude-code-vm",
    "ssh-cli-cache",
    "uv-runtime",
];

fn collect_claude_code_subdirs(user_data_root: &Path, programs: &mut Vec<PathBuf>) {
    for sub in CLAUDE_DESKTOP_CODE_SUBDIRS {
        let dir = user_data_root.join(sub);
        if dir.is_dir() {
            let _ = collect_programs(&dir, programs);
        }
    }
}

fn claude_desktop_code_bins_in(
    appdata: Option<&Path>,
    local_appdata: Option<&Path>,
) -> Vec<PathBuf> {
    let mut programs = Vec::new();
    if let Some(roaming) = appdata {
        collect_claude_code_subdirs(&roaming.join("Claude"), &mut programs);
        collect_claude_code_subdirs(&roaming.join("Claude-3p"), &mut programs);
    }
    if let Some(local) = local_appdata {
        collect_claude_code_subdirs(&local.join("Claude-3p"), &mut programs);
        let data_root = local.join("Claude-Data");
        collect_claude_code_subdirs(&data_root, &mut programs);
        if let Ok(entries) = fs::read_dir(&data_root) {
            for entry in entries.flatten() {
                let child = entry.path();
                if child.is_dir() {
                    collect_claude_code_subdirs(&child, &mut programs);
                }
            }
        }
        for family in CLAUDE_FAMILIES {
            collect_claude_code_subdirs(
                &local.join("Packages").join(family).join(r"LocalCache\Roaming\Claude"),
                &mut programs,
            );
        }
    }
    dedup_paths_canonical(programs)
}

fn claude_desktop_code_bins() -> Vec<PathBuf> {
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    claude_desktop_code_bins_in(appdata.as_deref(), local.as_deref())
}

const CLAUDE_MACHINE_POLICY: &str = r"
$key = $machine.OpenSubKey('SOFTWARE\Policies\Claude')
$managed = $key -and ($key.ValueCount -gt 0)
";

const CLAUDE_POLICY_ROOTS: &str = "
$machine = [Microsoft.Win32.Registry]::LocalMachine
$user = [Microsoft.Win32.Registry]::CurrentUser
";

const CLAUDE_PROXY_POLICY: &str = r#"
$path = 'SOFTWARE\Policies\Claude'
$statePath = 'SOFTWARE\AI Unlocker\Claude Proxy'
$name = 'egressProxyUrl'
$pac = 'egressProxyPacUrl'
$mark = 'ManagedUrl'
if ($mode -eq 'remove') {
    foreach ($hive in @($user, $machine)) {
        $state = $hive.OpenSubKey($statePath)
        if (!$state -or !$state.GetValue($mark)) { continue }
        $owned = $state.GetValue($mark)
        $policy = $hive.OpenSubKey($path)
        if ($policy -and $policy.GetValue($name) -ceq $owned) {
            $hive.OpenSubKey($path, $true).DeleteValue($name)
        }
        $hive.OpenSubKey($statePath, $true).DeleteValue($mark)
    }
    return
}
$hive = if ($managed) { $machine } else { $user }
$policy = $hive.OpenSubKey($path)
$state = $hive.OpenSubKey($statePath)
$hasUrl = $policy -and ($policy.GetValueNames() -contains $name)
$current = if ($hasUrl) { $policy.GetValue($name) }
$owned = if ($state) { $state.GetValue($mark) }
if ($policy -and ($policy.GetValueNames() -contains $pac)) {
    throw 'Claude Desktop already has a managed PAC policy.'
}
if ($hasUrl -and (!$owned -or $current -cne $owned)) {
    throw 'Claude Desktop already has a managed proxy policy.'
}
if ($mode -eq 'check') { return }
$policy = $hive.CreateSubKey($path)
$state = $hive.CreateSubKey($statePath)
$policy.SetValue($name, $url, [Microsoft.Win32.RegistryValueKind]::String)
try {
    $state.SetValue($mark, $url, [Microsoft.Win32.RegistryValueKind]::String)
    if ($policy.GetValue($name) -cne $url -or $state.GetValue($mark) -cne $url) {
        throw 'Claude Desktop PAID policy failed verification.'
    }
} catch {
    if ($policy.GetValue($name) -ceq $url) {
        if ($hasUrl) { $policy.SetValue($name, $current, [Microsoft.Win32.RegistryValueKind]::String) }
        else { $policy.DeleteValue($name) }
    }
    if ($state.GetValue($mark) -ceq $url) {
        if ($owned) { $state.SetValue($mark, $owned, [Microsoft.Win32.RegistryValueKind]::String) }
        else { $state.DeleteValue($mark) }
    }
    throw
}
"#;

fn claude_proxy_policy(mode: &str, url: &str) -> Result<(), String> {
    ps(&format!(
        "$mode={}; $url={};\n{CLAUDE_POLICY_ROOTS}\n{CLAUDE_MACHINE_POLICY}\n{CLAUDE_PROXY_POLICY}",
        quote(mode), quote(url)
    ))
}

fn verify_paid_listener(port: u16) -> Result<(), String> {
    if !crate::proxy::is_paid_port(port) {
        return Err("Порт не принадлежит маршруту PAID.".into());
    }
    let relay = crate::background::installed_exe();
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let known = crate::portcheck::listener_path(address)
        .is_some_and(|actual| actual.as_os_str().eq_ignore_ascii_case(relay.as_os_str()));
    if !known {
        return Err("Windows не подтвердила, что порт PAID занят службой AI Unlocker.".into());
    }
    Ok(())
}

pub(crate) const CHATGPT_VERIFY_OWNER_FLAG: &str = "--verify-chatgpt-paid-owner";
pub(crate) const CHATGPT_FAMILY_PROBE_FLAG: &str = crate::paid_firewall::FAMILY_PROBE_FLAG;

pub(crate) fn verify_chatgpt_family_probe(
    pipe: &str,
    source_port: u16,
    paid_port: u16,
) -> Result<(), String> {
    crate::paid_firewall::run_family_probe(pipe, source_port, paid_port)
}

pub(crate) fn verify_chatgpt_owner_worker(port: u16, pid: u32, sid: &str) -> Result<(), String> {
    require_admin()?;
    check_worker_user(Some(sid))?;
    verify_paid_listener(port)?;
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    if crate::portcheck::tcp_listener_owner(addr) != Some(pid) {
        return Err("Владелец порта PAID изменился при проверке.".into());
    }
    Ok(())
}

fn verify_chatgpt_paid_listener(port: u16) -> Result<(), String> {
    let Err(error) = verify_paid_listener(port) else {
        return Ok(());
    };
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    if !crate::proxy::is_paid_port(port) || crate::portcheck::listener_path(addr).is_some() {
        return Err(error);
    }
    let pid = crate::portcheck::tcp_listener_owner(addr).ok_or(error)?;
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let sid = crate::paid_firewall::current_sid()?;
    let args = format!("{CHATGPT_VERIFY_OWNER_FLAG} {port} {pid} {sid}");
    let script = build_elevated_worker_script(&exe, &args);
    let output = crate::utils::powershell_within(
        &format!("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}"),
        Duration::from_secs(60),
    )
    .ok_or("Windows не ответила при проверке владельца порта PAID.")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.code() == Some(1223) || stderr.contains("AIU_UAC_CANCELLED") {
            return Err("Запрос UAC для проверки порта PAID отменён.".into());
        }
        return Err(clean_ps_error(stderr.trim(), output.status));
    }
    if crate::portcheck::tcp_listener_owner(addr) != Some(pid) {
        return Err("Владелец порта PAID изменился при проверке.".into());
    }
    Ok(())
}

const CODEX_NETWORK_EXES: &[&str] = &[
    "codex.exe",
    "codex-exec-server.exe",
    "codex-code-mode-host.exe",
    "codex-voice-host.exe",
];

fn is_codex_network_exe_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    CODEX_NETWORK_EXES
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

fn strip_extended_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|tail| format!(r"\\{tail}"))
        .unwrap_or_else(|| raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string());
    trimmed.replace('/', "\\").to_ascii_lowercase()
}

fn canonical_dedup_key(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    strip_extended_prefix(&resolved)
}

fn collect_codex_network_exes(root: &Path, out: &mut Vec<PathBuf>, recurse: bool) {
    use std::os::windows::fs::MetadataExt;
    const REPARSE_POINT: u32 = 0x400;
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if kind.is_dir() {
            if recurse
                && entry
                    .metadata()
                    .is_ok_and(|meta| meta.file_attributes() & REPARSE_POINT == 0)
            {
                collect_codex_network_exes(&path, out, true);
            }
        } else if kind.is_file() && is_codex_network_exe_name(&entry.file_name()) {
            out.push(path);
        }
    }
}

fn is_windowsapps_codex_path(path: &Path) -> bool {
    let lower = strip_extended_prefix(path).to_ascii_lowercase();
    lower.contains(r"\windowsapps\openai.codex_")
}

fn find_codex_cli_in(
    local_appdata: Option<&Path>,
    appdata: Option<&Path>,
    userprofile: Option<&Path>,
    path_var: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(local) = local_appdata {
        candidates.push(local.join(r"Programs\OpenAI\Codex\bin\codex.exe"));
    }
    if let Some(home) = userprofile {
        candidates.push(home.join(r".codex\packages\standalone\current\bin\codex.exe"));
        candidates.push(home.join(r".codex\packages\app-server-daemon\current\bin\codex.exe"));
    }
    if let Some(found) = candidates.iter().find(|p| p.is_file()) {
        return Some(found.clone());
    }
    if let Some(found) = codex_cli_targets_in(local_appdata, userprofile)
        .into_iter()
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("codex.exe"))
                && p.is_file()
        })
    {
        return Some(found);
    }
    let mut extra = Vec::new();
    if let Some(local) = local_appdata {
        extra.push(local.join(r"Microsoft\WinGet\Links\codex.exe"));
    }
    if let Some(home) = userprofile {
        extra.push(home.join(r"scoop\shims\codex.exe"));
        extra.push(home.join(r".local\bin\codex.exe"));
        extra.push(home.join(r".cargo\bin\codex.exe"));
    }
    if let Some(ad) = appdata {
        extra.push(ad.join(r"npm\codex.cmd"));
        extra.push(ad.join(r"npm\codex.exe"));
    }
    if let Some(found) = extra.iter().find(|p| p.is_file()) {
        return Some(found.clone());
    }
    if let Some(path_var) = path_var {
        for dir in std::env::split_paths(path_var) {
            for name in ["codex.exe", "codex.cmd"] {
                let candidate = dir.join(name);
                if candidate.is_file() && !is_windowsapps_codex_path(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

pub fn codex_cli_path() -> Option<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    let path_var = std::env::var_os("PATH");
    find_codex_cli_in(
        local.as_deref(),
        appdata.as_deref(),
        home.as_deref(),
        path_var.as_deref(),
    )
}

fn codex_cli_targets_in(local_appdata: Option<&Path>, userprofile: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(local) = local_appdata {
        collect_codex_network_exes(&local.join(r"Programs\OpenAI\Codex\bin"), &mut candidates, false);
    }
    if let Some(home) = userprofile {
        let packages = home.join(r".codex\packages");
        for package in ["standalone", "app-server-daemon"] {
            let pkg_root = packages.join(package);
            collect_codex_network_exes(&pkg_root.join("releases"), &mut candidates, true);
            collect_codex_network_exes(&pkg_root.join(r"current\bin"), &mut candidates, false);
            collect_codex_network_exes(
                &pkg_root.join(r"current\codex-resources\voice\bin"),
                &mut candidates,
                false,
            );
        }
    }
    dedup_paths_canonical(candidates)
}

fn dedup_paths_canonical(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut keyed: Vec<(String, PathBuf)> = paths
        .into_iter()
        .map(|path| (canonical_dedup_key(&path), path))
        .collect();
    keyed.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    keyed.dedup_by(|left, right| left.0 == right.0);
    keyed.into_iter().map(|(_, path)| path).collect()
}

pub fn codex_cli_targets() -> Vec<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    let mut targets = codex_cli_targets_in(local.as_deref(), home.as_deref());
    if let Some(ad) = appdata.as_deref() {
        collect_codex_network_exes(&ad.join(r"npm\node_modules\@openai"), &mut targets, true);
    }
    if let Some(cli) = codex_cli_path().filter(|p| {
        p.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            && p.is_file()
    }) {
        targets.push(cli);
    }
    dedup_paths_canonical(targets)
}

fn is_codex_cli_image_in(
    image: &Path,
    local_appdata: Option<&Path>,
    userprofile: Option<&Path>,
) -> bool {
    let Some(name) = image.file_name() else {
        return false;
    };
    if !is_codex_network_exe_name(name) {
        return false;
    }
    let mut roots = Vec::new();
    if let Some(local) = local_appdata {
        roots.push(local.join(r"Programs\OpenAI\Codex\bin"));
    }
    if let Some(home) = userprofile {
        roots.push(home.join(r".codex\packages\standalone"));
        roots.push(home.join(r".codex\packages\app-server-daemon"));
    }
    let norm_roots: Vec<String> = roots
        .iter()
        .flat_map(|root| {
            let mut items = vec![format!("{}\\", strip_extended_prefix(root).trim_end_matches('\\'))];
            if let Ok(canon) = fs::canonicalize(root) {
                items.push(format!("{}\\", strip_extended_prefix(&canon).trim_end_matches('\\')));
            }
            items
        })
        .collect();
    let direct = strip_extended_prefix(image);
    let canonical = canonical_dedup_key(image);
    norm_roots
        .iter()
        .any(|prefix| direct.starts_with(prefix) || canonical.starts_with(prefix))
}

pub fn is_codex_cli_image(image: &Path) -> bool {
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    if is_codex_cli_image_in(image, local.as_deref(), home.as_deref()) {
        return true;
    }
    let Some(name) = image.file_name() else {
        return false;
    };
    if !is_codex_network_exe_name(name) || is_windowsapps_codex_path(image) {
        return false;
    }
    let canonical = canonical_dedup_key(image);
    if let Some(ad) = appdata.as_deref() {
        let npm_root = ad.join(r"npm\node_modules\@openai");
        let npm_prefix = format!("{}\\", strip_extended_prefix(&npm_root).trim_end_matches('\\'));
        if canonical.starts_with(&npm_prefix) {
            return true;
        }
    }
    if let Some(cli_dir) = codex_cli_path()
        .filter(|p| {
            p.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        })
        .and_then(|p| p.parent().map(Path::to_path_buf))
    {
        let prefix = format!("{}\\", strip_extended_prefix(&cli_dir).trim_end_matches('\\'));
        if canonical.starts_with(&prefix) {
            return true;
        }
    }
    false
}

fn stop_codex_daemon_best_effort() {
    let Some(cli) = codex_cli_path().filter(|path| path.is_file()) else {
        return;
    };
    let Some(home) = std::env::var_os("USERPROFILE") else {
        return;
    };
    let pid_file = PathBuf::from(home).join(r".codex\app-server-daemon\daemon.pid");
    if !pid_file.is_file() {
        return;
    }
    let mut cmd = std::process::Command::new(&cli);
    cmd.args(["app-server", "daemon", "stop"]);
    let _ = crate::utils::bounded_output(
        crate::utils::no_window(&mut cmd),
        Duration::from_secs(5),
    );
}

fn configure_codex_cli(enabled: bool) -> Result<(), String> {
    let mode = if enabled { "set" } else { "remove" };
    ps(&format!(
        "& {{\n{}\n}} -Mode {}",
        include_str!("paid_codex.ps1").trim_start_matches('\u{feff}'),
        quote(mode)
    ))?;
    stop_codex_daemon_best_effort();
    Ok(())
}

const CODEX_VSCODE_BOOTSTRAP: &str = include_str!("paid_codex_vscode_bootstrap.js");
const CODEX_VSCODE_BOOTSTRAP_START: &str = "/* AI Unlocker paid Codex VS Code proxy */";
const CODEX_VSCODE_BOOTSTRAP_END: &str = "/* End AI Unlocker paid Codex VS Code proxy */";
const VSCODE_CODEX_EXT_ROOTS: &[&str] = &[
    ".vscode",
    ".vscode-insiders",
    ".vscode-oss",
    ".cursor",
    ".windsurf",
];

fn codex_vscode_ext_dirs_in(userprofile: Option<&Path>) -> Vec<PathBuf> {
    let Some(home) = userprofile else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    for root in VSCODE_CODEX_EXT_ROOTS {
        let ext_root = home.join(root).join("extensions");
        let Ok(entries) = fs::read_dir(&ext_root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if path.is_dir()
                && name.starts_with("openai.chatgpt-")
                && path.join(r"out\extension.js").is_file()
            {
                dirs.push(path);
            }
        }
    }
    dirs = dedup_paths_canonical(dirs);
    dirs.sort_by(|a, b| b.cmp(a));
    dirs
}

fn codex_vscode_ext_dirs() -> Vec<PathBuf> {
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    codex_vscode_ext_dirs_in(home.as_deref())
}

fn codex_vscode_targets_in(userprofile: Option<&Path>) -> Vec<PathBuf> {
    let mut targets = Vec::new();
    for dir in codex_vscode_ext_dirs_in(userprofile) {
        collect_codex_network_exes(&dir.join("bin"), &mut targets, true);
    }
    dedup_paths_canonical(targets)
}

pub fn codex_vscode_targets() -> Vec<PathBuf> {
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    codex_vscode_targets_in(home.as_deref())
}

pub fn is_codex_vscode_image(image: &Path) -> bool {
    let Some(name) = image.file_name() else {
        return false;
    };
    if !is_codex_network_exe_name(name) || is_windowsapps_codex_path(image) {
        return false;
    }
    let norm = strip_extended_prefix(image);
    norm.contains(r"\extensions\openai.chatgpt-")
        && VSCODE_CODEX_EXT_ROOTS
            .iter()
            .any(|root| norm.contains(&format!(r"\{}\extensions\openai.chatgpt-", root.to_ascii_lowercase())))
}

fn patch_codex_vscode_extension_source(source: &str, enable: bool) -> Result<String, String> {
    let stripped = if source.starts_with(CODEX_VSCODE_BOOTSTRAP_START) {
        let (_, after) = source
            .split_once(CODEX_VSCODE_BOOTSTRAP_END)
            .ok_or_else(|| {
                "Не удалось разобрать заголовок AI Unlocker в расширении Codex для VS Code".to_string()
            })?;
        after
            .strip_prefix("\r\n")
            .or_else(|| after.strip_prefix('\n'))
            .unwrap_or(after)
    } else {
        source
    };
    if !enable {
        return Ok(stripped.to_string());
    }
    let header = CODEX_VSCODE_BOOTSTRAP.trim_end();
    Ok(format!("{header}\n{stripped}"))
}

fn configure_codex_vscode(enabled: bool) -> Result<(), String> {
    let dirs = codex_vscode_ext_dirs();
    if dirs.is_empty() {
        if enabled {
            return Err("Расширение Codex для VS Code (openai.chatgpt) не найдено.".into());
        }
        return Ok(());
    }
    for dir in dirs {
        let entry = dir.join(r"out\extension.js");
        let source = match fs::read_to_string(&entry) {
            Ok(text) => text,
            Err(err) if !enabled && err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("{}: {err}", entry.display())),
        };
        let next = patch_codex_vscode_extension_source(&source, enabled)?;
        if next != source {
            crate::patch_ide::write_atomic(&entry, &next)
                .map_err(|err| format!("{}: {err}", entry.display()))?;
        }
    }
    Ok(())
}

pub(crate) fn repair_codex_vscode(log: &dyn Fn(&str)) {
    if !crate::paid::is_app_active(PaidApp::CodexVscode) {
        return;
    }
    let expected = CODEX_VSCODE_BOOTSTRAP.trim_end();
    for dir in codex_vscode_ext_dirs() {
        let entry = dir.join(r"out\extension.js");
        let Ok(source) = fs::read_to_string(&entry) else {
            continue;
        };
        if source.starts_with(expected) {
            continue;
        }
        match patch_codex_vscode_extension_source(&source, true) {
            Ok(next) => {
                if let Err(err) = crate::patch_ide::write_atomic(&entry, &next) {
                    log(&format!(
                        "Codex VS Code: не удалось восстановить прокси-загрузчик в {} ({err})",
                        entry.display()
                    ));
                } else {
                    log(&format!(
                        "Codex VS Code: восстановлен прокси-загрузчик PAID в {}",
                        entry.display()
                    ));
                }
            }
            Err(err) => log(&format!("Codex VS Code: {err}")),
        }
    }
}

#[derive(Default)]
pub(crate) struct MsixPackages {
    claude: Option<String>,
    claude_all: Vec<String>,
    chatgpt: Option<String>,
}

fn is_claude_msix_package(full_name: &str) -> bool {
    let Some((name, metadata)) = full_name.split_once('_') else {
        return false;
    };
    let Some((_, publisher)) = metadata.rsplit_once("__") else {
        return false;
    };
    CLAUDE_FAMILIES.iter().any(|family| {
        family.split_once('_').is_some_and(|(known_name, known_publisher)| {
            name.eq_ignore_ascii_case(known_name) && publisher.eq_ignore_ascii_case(known_publisher)
        })
    })
}

pub(crate) fn discover_msix_packages() -> MsixPackages {
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY_CURRENT_USER, KEY_READ,
    };

    let subkey: Vec<u16> =
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
    let mut hkey = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return MsixPackages::default();
    }
    struct Guard(windows_sys::Win32::System::Registry::HKEY);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
    let _guard = Guard(hkey);

    let mut out = MsixPackages::default();
    let mut index = 0u32;
    let mut name_buf = vec![0u16; 512];
    loop {
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        index += 1;
        if rc == ERROR_MORE_DATA {
            continue;
        }
        if rc != ERROR_SUCCESS {
            break;
        }
        let pkg = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if is_claude_msix_package(&pkg) {
            if out.claude.is_none() {
                out.claude = Some(pkg.clone());
            }
            out.claude_all.push(pkg);
        } else if out.chatgpt.is_none() && chatgpt_desktop::desktop_full_name(&pkg) {
            out.chatgpt = Some(pkg);
        }
    }
    out
}

fn build_running_script(apps: &[PaidApp], ide_exes: &[PathBuf]) -> String {
    let mut names: Vec<&'static str> = Vec::new();
    let mut push_name = |name: &'static str| {
        if !names.contains(&name) {
            names.push(name);
        }
    };
    for &app in apps {
        match app {
            PaidApp::AntigravityDesktop => push_name("Antigravity.exe"),
            PaidApp::AntigravityIde => {
                push_name("Antigravity IDE.exe");
                push_name("Antigravity.exe");
            }
            PaidApp::AntigravityCli | PaidApp::AntigravityVscode => push_name("agy.exe"),
            PaidApp::AntigravityCliWsl => {}
            PaidApp::ClaudeCode | PaidApp::ClaudeDesktop => push_name("claude.exe"),
            PaidApp::CodexCli | PaidApp::CodexVscode => {
                for name in CODEX_NETWORK_EXES {
                    push_name(name);
                }
            }
            PaidApp::ChatGptDesktop => {
                push_name("ChatGPT.exe");
                push_name("ChatGPT Classic.exe");
                push_name("codex.exe");
            }
            PaidApp::GeminiDesktop => push_name("Gemini.exe"),
            PaidApp::Chrome => push_name("chrome.exe"),
            PaidApp::Firefox => push_name("firefox.exe"),
            PaidApp::Edge => push_name("msedge.exe"),
        }
    }
    let filter = names
        .iter()
        .map(|name| format!("Name={}", quote(name)))
        .collect::<Vec<_>>()
        .join(" OR ");
    let ide_paths = ide_exes
        .iter()
        .map(|path| quote(&path.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(",");
    let mut checks = Vec::new();
    for &app in apps {
        let id = quote(app.id());
        let check = match app {
            PaidApp::AntigravityDesktop => {
                format!(
                    "if ($procs | Where-Object {{ $_.Name -ieq 'Antigravity.exe' -and ($idePaths -notcontains $_.ExecutablePath) }}) {{ Write-Output {id} }}"
                )
            }
            PaidApp::AntigravityIde => {
                format!(
                    "if ($procs | Where-Object {{ ($idePaths -contains $_.ExecutablePath) -or ($_.Name -ieq 'Antigravity IDE.exe') }}) {{ Write-Output {id} }}"
                )
            }
            PaidApp::AntigravityCli => {
                format!(
                    "if ($procs | Where-Object {{ $_.Name -ieq 'agy.exe' -and ($_.ExecutablePath -notlike '*\\.gemini\\bin\\*') }}) {{ Write-Output {id} }}"
                )
            }
            PaidApp::AntigravityVscode => {
                format!(
                    "if ($procs | Where-Object {{ $_.Name -ieq 'agy.exe' -and ($_.ExecutablePath -like '*\\.gemini\\bin\\*') }}) {{ Write-Output {id} }}"
                )
            }
            PaidApp::ClaudeCode => {
                format!(
                    "if ($procs | Where-Object {{ $_.Name -ieq 'claude.exe' -and $_.ExecutablePath -and ($_.ExecutablePath -notlike '*\\WindowsApps\\*') -and ($_.ExecutablePath -notlike '*\\AnthropicClaude\\*') -and ($_.ExecutablePath -notlike '*\\AppData\\Roaming\\Claude\\*') -and ($_.ExecutablePath -notlike '*\\AppData\\Local\\Claude-Data\\*') -and ($_.ExecutablePath -notlike '*\\AppData\\Roaming\\Claude-3p\\*') -and ($_.ExecutablePath -notlike '*\\AppData\\Local\\Claude-3p\\*') -and ($_.ExecutablePath -notlike '*\\Packages\\Claude_*') -and ($_.ExecutablePath -notlike '*\\Packages\\AnthropicPBC.Claude_*') -and ($_.ExecutablePath -notlike '*\\Programs\\Claude\\*') -and ($_.ExecutablePath -notlike '*\\Program Files\\Claude\\*') }}) {{ Write-Output {id} }}"
                )
            }
            PaidApp::ClaudeDesktop => {
                format!(
                    "if ($procs | Where-Object {{ $_.Name -ieq 'Claude.exe' -and (-not $_.ExecutablePath -or $_.ExecutablePath -like '*\\WindowsApps\\Claude_*' -or $_.ExecutablePath -like '*\\WindowsApps\\AnthropicPBC.Claude_*' -or $_.ExecutablePath -like '*\\AnthropicClaude\\*' -or $_.ExecutablePath -like '*\\Programs\\Claude\\*' -or $_.ExecutablePath -like '*\\Program Files\\Claude\\*') }}) {{ Write-Output {id} }}"
                )
            }
            PaidApp::CodexCli => {
                format!(
                    "if ($procs | Where-Object {{ ($_.Name -ieq 'codex.exe' -or $_.Name -ieq 'codex-exec-server.exe' -or $_.Name -ieq 'codex-code-mode-host.exe' -or $_.Name -ieq 'codex-voice-host.exe') -and ($_.ExecutablePath -notlike '*\\WindowsApps\\*') -and ($_.ExecutablePath -notlike '*\\extensions\\openai.chatgpt-*') }}) {{ Write-Output {id} }}"
                )
            }
            PaidApp::CodexVscode => {
                format!(
                    "if ($procs | Where-Object {{ ($_.Name -ieq 'codex.exe' -or $_.Name -ieq 'codex-exec-server.exe' -or $_.Name -ieq 'codex-code-mode-host.exe' -or $_.Name -ieq 'codex-voice-host.exe') -and ($_.ExecutablePath -like '*\\extensions\\openai.chatgpt-*') }}) {{ Write-Output {id} }}"
                )
            }
            PaidApp::ChatGptDesktop => chatgpt_desktop::CHECK_RUNNING.to_owned(),
            PaidApp::GeminiDesktop => {
                format!(
                    "if ($procs | Where-Object {{ $_.Name -ieq 'Gemini.exe' }}) {{ Write-Output {id} }}"
                )
            }
            PaidApp::Chrome | PaidApp::Firefox | PaidApp::Edge => {
                let name = quote(browsers::image_name(app));
                format!("if ($procs | Where-Object {{ $_.Name -ieq {name} }}) {{ Write-Output {id} }}")
            }
            PaidApp::AntigravityCliWsl => continue,
        };
        checks.push(check);
    }
    let filter_arg = if apps.contains(&PaidApp::ChatGptDesktop) {
        String::new() // Its bundled helpers have independent names.
    } else {
        format!(" -Filter {}", quote(&filter))
    };
    format!(
        "$ErrorActionPreference='Stop'; $idePaths=@({ide_paths}); $procs=@(Get-CimInstance Win32_Process{filter_arg}); {checks}",
        checks = checks.join("; "),
    )
}

fn close_gemini_desktop() {
    let mut graceful = std::process::Command::new("taskkill");
    graceful.args(["/IM", "Gemini.exe"]);
    crate::utils::no_window(&mut graceful)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok();
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(200));
        if running_for(&[PaidApp::GeminiDesktop]).is_ok_and(|v| v.is_empty()) {
            return;
        }
    }
    let mut force = std::process::Command::new("taskkill");
    force.args(["/F", "/T", "/IM", "Gemini.exe"]);
    crate::utils::no_window(&mut force)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok();
    for _ in 0..5 {
        std::thread::sleep(Duration::from_millis(200));
        if running_for(&[PaidApp::GeminiDesktop]).is_ok_and(|v| v.is_empty()) {
            return;
        }
    }
}

pub fn running_for(apps: &[PaidApp]) -> Result<Vec<&'static str>, String> {
    if apps.iter().all(|app| *app == PaidApp::AntigravityCliWsl) {
        return Ok(Vec::new());
    }
    let ide_exes: Vec<PathBuf> = if apps.contains(&PaidApp::AntigravityIde) {
        installations().into_iter().map(|ide| ide.exe).collect()
    } else {
        Vec::new()
    };
    let script = build_running_script(apps, &ide_exes);
    let output =
        crate::utils::powershell(&script).ok_or("Windows не ответила при проверке открытых IDE")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        crate::dns_forwarder::log_proxy(&format!(
            "running check failed ({}): {}",
            output.status, stderr
        ));
        return Err("Не удалось проверить, какие IDE открыты".into());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut labels = Vec::new();
    for line in stdout.lines() {
        let app = if let Some(value) = line.strip_prefix("chatgpt-image=") {
            let image = Path::new(value);
            (is_chatgpt_desktop_image(image) || is_chatgpt_shared_daemon_image(image))
                .then_some(PaidApp::ChatGptDesktop)
        } else {
            PaidApp::from_id(line)
        };
        if let Some(app) = app {
            let label = app.label();
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
    }
    Ok(labels)
}

fn is_standalone_codex_cli_exe_in(path: &Path, local_appdata: Option<&Path>) -> bool {
    let Some(expected) = local_appdata.map(|l| l.join(r"Programs\OpenAI\Codex\bin\codex.exe")) else {
        return false;
    };
    strip_extended_prefix(path) == strip_extended_prefix(&expected)
}

fn is_claude_desktop_msix_norm(norm: &str) -> bool {
    norm.contains("\\windowsapps\\claude_") || norm.contains("\\windowsapps\\anthropicpbc.claude_")
}

fn is_claude_desktop_installer_norm(norm: &str) -> bool {
    norm.contains("\\anthropicclaude\\")
        || norm.contains("\\programs\\claude\\")
        || norm.contains("\\program files\\claude\\")
}

fn is_claude_desktop_userdata_norm(
    norm: &str,
    appdata: Option<&Path>,
    local_appdata: Option<&Path>,
) -> bool {
    let starts_with_dir = |dir: PathBuf| {
        let prefix = format!("{}\\", strip_extended_prefix(&dir).trim_end_matches('\\'))
            .to_ascii_lowercase();
        norm.starts_with(&prefix)
    };
    if let Some(roaming) = appdata {
        if starts_with_dir(roaming.join("Claude")) || starts_with_dir(roaming.join("Claude-3p")) {
            return true;
        }
    }
    if let Some(local) = local_appdata {
        if starts_with_dir(local.join("Claude-Data"))
            || starts_with_dir(local.join("Claude-3p"))
            || CLAUDE_FAMILIES
                .iter()
                .any(|family| starts_with_dir(local.join("Packages").join(family)))
        {
            return true;
        }
    }
    norm.contains("\\appdata\\roaming\\claude\\")
        || norm.contains("\\appdata\\local\\claude-data\\")
        || norm.contains("\\appdata\\roaming\\claude-3p\\")
        || norm.contains("\\appdata\\local\\claude-3p\\")
        || CLAUDE_FAMILIES.iter().any(|family| {
            norm.contains(&format!("\\packages\\{}\\", family.to_ascii_lowercase()))
        })
}

fn is_claude_desktop_image_in(
    path: &Path,
    appdata: Option<&Path>,
    local_appdata: Option<&Path>,
) -> bool {
    let norm = strip_extended_prefix(path).to_ascii_lowercase();
    if is_claude_desktop_msix_norm(&norm) || is_claude_desktop_installer_norm(&norm) {
        return true;
    }
    is_claude_desktop_userdata_norm(&norm, appdata, local_appdata)
        && CLAUDE_DESKTOP_CODE_SUBDIRS
            .iter()
            .any(|sub| norm.contains(&format!("\\{sub}\\")))
}

pub(crate) fn is_claude_desktop_image(path: &Path) -> bool {
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    is_claude_desktop_image_in(path, appdata.as_deref(), local.as_deref())
}

fn is_claude_desktop_code_exe(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !name.eq_ignore_ascii_case("claude.exe") {
        return false;
    }
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let norm = strip_extended_prefix(path).to_ascii_lowercase();
    is_claude_desktop_userdata_norm(&norm, appdata.as_deref(), local.as_deref())
        && (norm.contains("\\claude-code\\")
            || norm.contains("\\claude-code-fixed\\")
            || norm.contains("\\claude-code-spare\\")
            || norm.contains("\\claude-code-vm\\"))
}

pub(crate) fn is_claude_code_image(path: &Path) -> bool {
    is_standalone_claude_code_exe(path)
}

fn is_standalone_claude_code_exe_in(
    path: &Path,
    appdata: Option<&Path>,
    local_appdata: Option<&Path>,
) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !name.eq_ignore_ascii_case("claude.exe") {
        return false;
    }
    let norm = strip_extended_prefix(path).to_ascii_lowercase();
    !norm.contains("\\windowsapps\\")
        && !is_claude_desktop_installer_norm(&norm)
        && !is_claude_desktop_userdata_norm(&norm, appdata, local_appdata)
}

fn is_standalone_claude_code_exe(path: &Path) -> bool {
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    is_standalone_claude_code_exe_in(path, appdata.as_deref(), local.as_deref())
}

fn is_desktop_language_server(image: &Path) -> bool {
    let Some(name) = image.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some(parent) = image.parent() else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    name.starts_with("language_server")
        && name.ends_with(".exe")
        && parent.file_name().is_some_and(|n| n.eq_ignore_ascii_case("bin"))
        && parent
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|n| n.eq_ignore_ascii_case("resources"))
}

pub(crate) fn env_points_to_port(value: Option<&str>, port: u16) -> bool {
    let Some(val) = value else {
        return false;
    };
    let expected = crate::proxy::url_at(port);
    val.trim().trim_end_matches('/').eq_ignore_ascii_case(&expected)
}

fn apps_needing_restart_from(
    active: &[PaidApp],
    procs: &[crate::stale_env::ProcessEnv],
    paid_port: u16,
    free_port: u16,
    local_appdata: Option<&Path>,
) -> Vec<&'static str> {
    if active.is_empty() {
        return Vec::new();
    }
    let ide_pids: std::collections::HashSet<u32> = procs
        .iter()
        .filter(|p| p.image.eq_ignore_ascii_case("Antigravity IDE.exe"))
        .map(|p| p.pid)
        .collect();
    let mut need: Vec<&'static str> = Vec::new();
    let mut mark = |app: PaidApp, image: &str, path_str: &str| {
        let label = app.label();
        if !need.contains(&label) {
            crate::portable_log::write(
                "paid-restart",
                &format!("needs_restart app={label} image={image} path={path_str}"),
            );
            need.push(label);
        }
    };

    for p in procs {
        let image = p.image.as_str();
        let path = p.path.as_deref();
        let block = p.block.as_slice();
        let path_str = path
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let ag_proxy = crate::stale_env::block_var_value(block, crate::endpoint::PROXY_ENV_VAR);
        let https_proxy =
            crate::stale_env::block_var_value(block, crate::endpoint::LEGACY_PROXY_ENV_VAR);

        if active.contains(&PaidApp::AntigravityIde)
            && image.eq_ignore_ascii_case("Antigravity IDE.exe")
            && !ide_pids.contains(&p.parent_pid)
            && !env_points_to_port(ag_proxy.as_deref(), paid_port)
        {
            mark(PaidApp::AntigravityIde, image, &path_str);
        }

        if active.contains(&PaidApp::AntigravityDesktop)
            && path.as_deref().is_some_and(is_desktop_language_server)
            && !env_points_to_port(ag_proxy.as_deref(), paid_port)
            && !env_points_to_port(ag_proxy.as_deref(), free_port)
        {
            mark(PaidApp::AntigravityDesktop, image, &path_str);
        }

        if active.contains(&PaidApp::AntigravityCli)
            && image.eq_ignore_ascii_case("agy.exe")
            && !env_points_to_port(ag_proxy.as_deref(), paid_port)
            && !env_points_to_port(ag_proxy.as_deref(), free_port)
        {
            mark(PaidApp::AntigravityCli, image, &path_str);
        }

        if active.contains(&PaidApp::AntigravityVscode)
            && image.to_ascii_lowercase().starts_with("language_server")
            && (path_str.contains("\\.vscode\\") || path_str.contains("\\microsoft vs code\\"))
            && !env_points_to_port(ag_proxy.as_deref(), paid_port)
        {
            mark(PaidApp::AntigravityVscode, image, &path_str);
        }

        if active.contains(&PaidApp::ClaudeCode)
            && path.as_deref().is_some_and(is_standalone_claude_code_exe)
            && !env_points_to_port(https_proxy.as_deref(), paid_port)
        {
            mark(PaidApp::ClaudeCode, image, &path_str);
        }

        if active.contains(&PaidApp::ClaudeDesktop)
            && path.as_deref().is_some_and(is_claude_desktop_code_exe)
            && !env_points_to_port(https_proxy.as_deref(), paid_port)
        {
            mark(PaidApp::ClaudeDesktop, image, &path_str);
        }

        if active.contains(&PaidApp::CodexCli)
            && path
                .as_deref()
                .is_some_and(|p| is_standalone_codex_cli_exe_in(p, local_appdata))
            && !env_points_to_port(https_proxy.as_deref(), paid_port)
        {
            mark(PaidApp::CodexCli, image, &path_str);
        }

        if active.contains(&PaidApp::CodexVscode)
            && path.as_deref().is_some_and(is_codex_vscode_image)
            && !env_points_to_port(https_proxy.as_deref(), paid_port)
        {
            mark(PaidApp::CodexVscode, image, &path_str);
        }
    }
    need
}

pub fn paid_apps_needing_restart() -> Vec<&'static str> {
    let active = crate::paid::active_apps();
    if active.is_empty() {
        return Vec::new();
    }
    let procs = crate::stale_env::running_processes_with_parent_and_env();
    let local_appdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    apps_needing_restart_from(
        &active,
        &procs,
        crate::proxy::paid_port(),
        crate::proxy::port(),
        local_appdata.as_deref(),
    )
}

fn require_admin() -> Result<(), String> {
    if !crate::utils::is_admin() {
        Err(format!(
            "Для применения правил Windows нужны права администратора. {}",
            crate::utils::ELEVATION_PROFILE_NOTE
        ))
    } else {
        Ok(())
    }
}

fn remove_firewall_rules() -> Result<(), String> {
    ps(&format!(
        r#"
$rules=@(Get-NetFirewallRule -PolicyStore PersistentStore -Group {} -ErrorAction SilentlyContinue)
foreach ($rule in $rules) {{ $rule | Remove-NetFirewallRule }}
"#,
        quote(GROUP)
    ))
}

fn claude_settings_path() -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE")?;
    Some(PathBuf::from(home).join(r".claude\settings.json"))
}

fn claude_backup_path() -> PathBuf {
    crate::dns_forwarder::log_dir().join("paid-claude-backup.json")
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct ClaudeProxyBackup {
    http_proxy: Option<String>,
    https_proxy: Option<String>,
    no_proxy: Option<String>,
}

fn enable_claude_code(proxy_url: &str) -> Result<(), String> {
    let Some(path) = claude_settings_path() else {
        return Err("Не найден профиль пользователя для Claude Code".into());
    };
    enable_claude_code_at(&path, &claude_backup_path(), proxy_url)
}

fn enable_claude_code_at(
    settings_path: &Path,
    backup_path: &Path,
    proxy_url: &str,
) -> Result<(), String> {
    let mut root: serde_json::Value = match fs::read_to_string(settings_path) {
        Ok(text) if !text.trim().is_empty() => serde_json::from_str(&text)
            .map_err(|error| format!("Не удалось прочитать {}: {error}", settings_path.display()))?,
        Ok(_) => serde_json::json!({}),
        Err(err) if err.kind() == io::ErrorKind::NotFound => serde_json::json!({}),
        Err(err) => return Err(format!("{}: {err}", settings_path.display())),
    };
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| format!("{} должен содержать JSON-объект", settings_path.display()))?;
    if !root_obj.contains_key("env") {
        root_obj.insert("env".into(), serde_json::json!({}));
    }
    let env_obj = root_obj
        .get_mut("env")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| format!("Поле env в {} не является объектом", settings_path.display()))?;

    if !backup_path.exists() {
        let backup = ClaudeProxyBackup {
            http_proxy: env_obj
                .get("HTTP_PROXY")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            https_proxy: env_obj
                .get("HTTPS_PROXY")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            no_proxy: env_obj
                .get("NO_PROXY")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
        };
        if let Some(parent) = backup_path.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        let encoded = serde_json::to_string_pretty(&backup).map_err(|error| error.to_string())?;
        crate::patch_ide::write_atomic(backup_path, &encoded)
            .map_err(|error| error.to_string())?;
    }

    env_obj.insert("HTTP_PROXY".into(), serde_json::json!(proxy_url));
    env_obj.insert("HTTPS_PROXY".into(), serde_json::json!(proxy_url));
    env_obj.insert("NO_PROXY".into(), serde_json::json!("localhost,127.0.0.1,::1"));

    if let Some(parent) = settings_path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let output = serde_json::to_string_pretty(&root).map_err(|error| error.to_string())?;
    crate::patch_ide::write_atomic(settings_path, &output)
        .map_err(|error| format!("{}: {error}", settings_path.display()))
}

fn disable_claude_code() -> Result<(), String> {
    let Some(path) = claude_settings_path() else {
        return Ok(());
    };
    disable_claude_code_at(&path, &claude_backup_path())
}

fn ag_proxy_backup_path() -> PathBuf {
    crate::dns_forwarder::log_dir().join("paid-ag-proxy-backup.json")
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug, PartialEq, Eq)]
#[serde(default)]
struct AntigravityProxyBackup {
    user_https_proxy: Option<String>,
    settings_http_proxies: Vec<(String, String)>,
}

fn backup_and_clear_antigravity_foreign_proxy_at<FRead, FWrite>(
    backup_path: &Path,
    settings_paths: &[PathBuf],
    read_user_https: FRead,
    mut set_user_https: FWrite,
) -> Result<Vec<String>, String>
where
    FRead: FnOnce() -> Option<String>,
    FWrite: FnMut(Option<&str>) -> Result<(), String>,
{
    let mut notes = Vec::new();
    let mut backup: AntigravityProxyBackup = match fs::read_to_string(backup_path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => AntigravityProxyBackup::default(),
        Err(err) => return Err(err.to_string()),
    };
    let mut backup_dirty = false;

    if let Some(val) = read_user_https().filter(|v| !v.trim().is_empty()) {
        let is_ours = crate::proxy::all_our_urls()
            .iter()
            .any(|candidate| val.trim().trim_end_matches('/').eq_ignore_ascii_case(candidate));
        if !is_ours && backup.user_https_proxy.is_none() {
            backup.user_https_proxy = Some(val.clone());
            backup_dirty = true;
        }
        set_user_https(None)?;
        notes.push(format!(
            "временно снята системная HTTPS_PROXY ({}) на время PAID",
            val.trim()
        ));
    }

    for path in settings_paths {
        let Ok(original) = crate::paid_ide_hub::read(path) else {
            continue;
        };
        let Ok((root, object)) = crate::paid_ide_hub::parse(&original) else {
            continue;
        };
        let Some(prop) = object.get("http.proxy") else {
            continue;
        };
        let prev = prop
            .value()
            .and_then(|v| serde_json::from_str::<serde_json::Value>(&v.to_string()).ok())
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        if prev.trim().is_empty() {
            continue;
        }
        let path_str = path.to_string_lossy().into_owned();
        if !backup
            .settings_http_proxies
            .iter()
            .any(|(existing, _)| existing.eq_ignore_ascii_case(&path_str))
        {
            backup.settings_http_proxies.push((path_str.clone(), prev.clone()));
            backup_dirty = true;
        }
        prop.remove();
        crate::paid_ide_hub::write(path, &original, &root)?;
        notes.push(format!(
            "временно убран конфликтующий http.proxy ({prev}) из {}",
            crate::utils::mask_path(&path_str)
        ));
    }

    if backup_dirty {
        if let Some(parent) = backup_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let encoded = serde_json::to_string_pretty(&backup).map_err(|e| e.to_string())?;
        crate::patch_ide::write_atomic(backup_path, &encoded).map_err(|e| e.to_string())?;
    }
    Ok(notes)
}

fn restore_antigravity_foreign_proxy_at<FRead, FWrite>(
    backup_path: &Path,
    read_user_https: FRead,
    mut set_user_https: FWrite,
) -> Result<(), String>
where
    FRead: FnOnce() -> Option<String>,
    FWrite: FnMut(Option<&str>) -> Result<(), String>,
{
    let raw = match fs::read_to_string(backup_path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.to_string()),
    };
    let backup: AntigravityProxyBackup =
        serde_json::from_str(&raw).map_err(|e| format!("Резервная копия http.proxy: {e}"))?;
    for (path_str, prev) in &backup.settings_http_proxies {
        let path = Path::new(path_str);
        if !path.is_file() {
            continue;
        }
        let original = crate::paid_ide_hub::read(path)?;
        let (root, object) = crate::paid_ide_hub::parse(&original)?;
        if object.get("http.proxy").is_none() {
            object.append("http.proxy", jsonc_parser::json!(prev.clone()));
            crate::paid_ide_hub::write(path, &original, &root)?;
        }
    }
    if let Some(prev) = &backup.user_https_proxy {
        if read_user_https().is_none_or(|v| v.trim().is_empty()) {
            set_user_https(Some(prev))?;
        }
    }
    fs::remove_file(backup_path).map_err(|e| e.to_string())
}

fn backup_and_clear_antigravity_foreign_proxy() -> Result<Vec<String>, String> {
    let paths = crate::endpoint::antigravity_settings_paths();
    backup_and_clear_antigravity_foreign_proxy_at(
        &ag_proxy_backup_path(),
        &paths,
        || crate::endpoint::current_user_env(crate::endpoint::LEGACY_PROXY_ENV_VAR),
        |value| crate::endpoint::set_user_env(crate::endpoint::LEGACY_PROXY_ENV_VAR, value),
    )
}

fn restore_antigravity_foreign_proxy() -> Result<(), String> {
    restore_antigravity_foreign_proxy_at(
        &ag_proxy_backup_path(),
        || crate::endpoint::current_user_env(crate::endpoint::LEGACY_PROXY_ENV_VAR),
        |value| crate::endpoint::set_user_env(crate::endpoint::LEGACY_PROXY_ENV_VAR, value),
    )
}

fn disable_claude_code_at(settings_path: &Path, backup_path: &Path) -> Result<(), String> {
    if !settings_path.exists() {
        let _ = fs::remove_file(backup_path);
        return Ok(());
    }
    let text = fs::read_to_string(settings_path)
        .map_err(|error| format!("{}: {error}", settings_path.display()))?;
    let mut root: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| format!("{}: {error}", settings_path.display()))?;
    let Some(env_obj) = root
        .as_object_mut()
        .and_then(|obj| obj.get_mut("env"))
        .and_then(serde_json::Value::as_object_mut)
    else {
        let _ = fs::remove_file(backup_path);
        return Ok(());
    };

    let mut changed = false;
    if backup_path.exists() {
        let backup_raw = fs::read_to_string(backup_path).map_err(|error| error.to_string())?;
        let backup: ClaudeProxyBackup =
            serde_json::from_str(&backup_raw).map_err(|error| error.to_string())?;
        for (key, value) in [
            ("HTTP_PROXY", backup.http_proxy),
            ("HTTPS_PROXY", backup.https_proxy),
            ("NO_PROXY", backup.no_proxy),
        ] {
            match value {
                Some(prev) => {
                    env_obj.insert(key.into(), serde_json::json!(prev));
                    changed = true;
                }
                None => {
                    if env_obj.remove(key).is_some() {
                        changed = true;
                    }
                }
            }
        }
        fs::remove_file(backup_path).map_err(|error| error.to_string())?;
    } else {
        let paid_urls = crate::proxy::all_paid_urls();
        let is_paid = |key: &str| {
            env_obj
                .get(key)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|val| paid_urls.iter().any(|u| val.eq_ignore_ascii_case(u)))
        };
        let removed_http = is_paid("HTTP_PROXY");
        let removed_https = is_paid("HTTPS_PROXY");
        if removed_http {
            env_obj.remove("HTTP_PROXY");
            changed = true;
        }
        if removed_https {
            env_obj.remove("HTTPS_PROXY");
            changed = true;
        }
        if (removed_http || removed_https)
            && env_obj.get("NO_PROXY").and_then(serde_json::Value::as_str)
                == Some("localhost,127.0.0.1,::1")
        {
            env_obj.remove("NO_PROXY");
            changed = true;
        }
    }

    if changed {
        let output = serde_json::to_string_pretty(&root).map_err(|error| error.to_string())?;
        crate::patch_ide::write_atomic(settings_path, &output)
            .map_err(|error| format!("{}: {error}", settings_path.display()))?;
    }
    Ok(())
}

fn normalize_apps(desired: &[PaidApp]) -> Vec<PaidApp> {
    PaidApp::ALL
        .into_iter()
        .filter(|app| desired.contains(app) && app.include_in_bulk())
        .collect()
}

fn needs_admin_for(desired: &[PaidApp]) -> bool {
    !desired.is_empty() || crate::paid::enabled() || policy_file().is_file()
        || (crate::background::is_running() && crate::background::relay_is_outdated())
}

fn worker_error_path() -> PathBuf {
    crate::dns_forwarder::log_dir().join(format!("paid-worker-{}.err", std::process::id()))
}

fn build_elevated_worker_script(exe: &Path, args: &str) -> String {
    format!(
        "try {{ $worker = Start-Process -FilePath {} -ArgumentList {} -Verb RunAs -WindowStyle Hidden -Wait -PassThru }} \
         catch [System.ComponentModel.Win32Exception] {{ \
             if ($_.Exception.NativeErrorCode -eq 1223) {{ [Console]::Error.WriteLine('AIU_UAC_CANCELLED'); exit 1223 }}; \
             throw \
         }} \
         catch {{ \
             if ($_.Exception.InnerException -is [System.ComponentModel.Win32Exception] -and $_.Exception.InnerException.NativeErrorCode -eq 1223) {{ [Console]::Error.WriteLine('AIU_UAC_CANCELLED'); exit 1223 }}; \
             throw \
         }}; \
         if ($worker.ExitCode -ne 0) {{ [Console]::Error.WriteLine('AIU_WORKER_EXIT:' + $worker.ExitCode); exit $worker.ExitCode }}",
        quote(&exe.to_string_lossy()),
        quote(args)
    )
}

pub fn transition_apps(desired: &[PaidApp]) -> Result<(), String> {
    transition_apps_with_report(desired).map(|_| ())
}

pub fn transition_apps_with_report(desired: &[PaidApp]) -> Result<Option<String>, String> {
    let normalized = normalize_apps(desired);
    if crate::utils::is_admin() || !needs_admin_for(&normalized) {
        return apply_apps_with_report(&normalized);
    }
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let arg = if normalized.is_empty() {
        "none".to_string()
    } else {
        normalized
            .iter()
            .map(|app| app.id())
            .collect::<Vec<_>>()
            .join(",")
    };
    let err_path = worker_error_path();
    if let Some(parent) = err_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::remove_file(&err_path);
    let err_arg = err_path.to_string_lossy().replace('"', "");
    let initiating_sid = crate::paid_firewall::current_sid()?;
    let args = format!("--set-paid-apps {arg} \"{err_arg}\" {initiating_sid}");
    let script = build_elevated_worker_script(&exe, &args);
    let output = crate::utils::powershell_within(
        &format!("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}"),
        Duration::from_secs(75),
    );
    let worker_err = fs::read_to_string(&err_path).ok();
    let _ = fs::remove_file(&err_path);
    let output = output.ok_or("Windows не ответила при настройке режима PAID")?;
    if output.status.success() {
        return Ok(worker_err
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()));
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.code() == Some(1223) || stderr.contains("AIU_UAC_CANCELLED") {
        return Err("Нужны права администратора — запрос UAC отменён.".into());
    }
    if let Some(msg) = worker_err.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        return Err(msg);
    }
    crate::dns_forwarder::log_proxy(&format!(
        "paid powershell failed ({}): {}",
        output.status, stderr
    ));
    Err(clean_ps_error(&stderr, output.status))
}

pub(crate) fn check_worker_user(initiating_sid: Option<&str>) -> Result<(), String> {
    if let Some(sid) = initiating_sid {
        if crate::paid_firewall::current_sid()? != sid {
            return Err("Для настройки PAID нужны права администратора той же учётной записи Windows.".into());
        }
    }
    Ok(())
}

fn policy_file() -> PathBuf {
    crate::dns_forwarder::log_dir().join("paid-wfp-state.json")
}

pub(crate) fn has_paid_policy_state() -> bool {
    policy_file().is_file()
}

pub(crate) fn transition_lock_path() -> PathBuf {
    crate::dns_forwarder::log_dir().join("paid-transition.lock")
}

fn lock_transition() -> Result<fs::File, String> {
    let lock_path = transition_lock_path();
    if let Some(dir) = lock_path.parent() {
        fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    }
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|error| error.to_string())?;
    file.try_lock().map_err(|error| match error {
        fs::TryLockError::WouldBlock => "Дождитесь окончания настройки PAID.".into(),
        fs::TryLockError::Error(error) => error.to_string(),
    })?;
    Ok(file)
}

const POLICY_SCHEMA: u32 = 5;

#[derive(serde::Serialize, serde::Deserialize)]
struct PolicyState {
    #[serde(default)]
    schema: u32,
    port: u16,
    apps: Vec<String>,
    ide_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    package_families: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    chatgpt_packages: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    chatgpt_receipt: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    claude_deployments: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    browser_programs: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    allow_plugin_direct: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    relay_app_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WfpBlockDiagnosis {
    StaleAppId,
    LegacyPolicyOnPort,
    None,
}

fn current_relay_app_id() -> Option<String> {
    crate::paid_firewall::app_id_string(&crate::background::installed_exe()).ok()
}

fn current_claude_deployments() -> Vec<String> {
    let msix = discover_msix_packages();
    let mut items: Vec<String> = msix
        .claude_all
        .into_iter()
        .map(|pkg| format!("msix:{}", pkg.to_ascii_lowercase()))
        .chain(
            claude_desktop_installer_roots()
                .into_iter()
                .map(|root| format!("dir:{}", strip_extended_prefix(&root).to_ascii_lowercase())),
        )
        .collect();
    items.sort();
    items.dedup();
    items
}

fn chatgpt_deployments_covered(
    recorded_deployments: &[String],
    verified_families: &std::collections::HashSet<String>,
    package_families_and_deployments: &[(&str, String)],
    daemon_deployments: &[String],
) -> bool {
    let daemon_ok = daemon_deployments
        .iter()
        .all(|dep| recorded_deployments.iter().any(|rec| rec == dep));
    if !daemon_ok {
        return false;
    }
    package_families_and_deployments.iter().all(|(family, dep)| {
        verified_families.contains(&family.to_ascii_lowercase())
            || recorded_deployments.iter().any(|rec| rec == dep)
    })
}

impl PolicyState {
    fn current() -> Option<Self> {
        serde_json::from_str(&fs::read_to_string(policy_file()).ok()?).ok()
    }

    fn covers(&self, apps: &[PaidApp]) -> bool {
        (3..=POLICY_SCHEMA).contains(&self.schema)
            && !self.allow_plugin_direct
            && crate::proxy::is_paid_port(self.port)
            && (!apps.iter().any(|a| a.is_browser())
                || (self.schema >= 5 && !self.browser_programs.is_empty()))
            && (!apps.contains(&PaidApp::ChatGptDesktop)
                || (!self.chatgpt_packages.is_empty() && !self.chatgpt_receipt.is_empty()))
            && self.apps.len() == apps.len()
            && apps.iter().all(|app| self.apps.iter().any(|id| id == app.id()))
            && (!apps.contains(&PaidApp::ClaudeDesktop)
                || CLAUDE_FAMILIES
                    .iter()
                    .all(|family| self.package_families.iter().any(|covered| covered == family)))
    }

    fn matches_route(&self, apps: &[PaidApp]) -> bool {
        self.covers(apps) && self.port == crate::proxy::paid_port()
    }

    fn verify(&self, apps: &[PaidApp]) -> Result<(), String> {
        self.verify_with(apps, current_claude_deployments, current_relay_app_id)
    }

    fn verify_with_claude(
        &self,
        apps: &[PaidApp],
        claude_now: impl FnOnce() -> Vec<String>,
    ) -> Result<(), String> {
        self.verify_with(apps, claude_now, current_relay_app_id)
    }

    fn verify_with(
        &self,
        apps: &[PaidApp],
        claude_now: impl FnOnce() -> Vec<String>,
        relay_app_id_now: impl FnOnce() -> Option<String>,
    ) -> Result<(), String> {
        if !self.matches_route(apps) {
            return Err("Состояние защиты PAID не совпадает с выбранными приложениями и портом.".into());
        }
        if !self.relay_app_id_matches(relay_app_id_now().as_deref()) {
            return Err("Изменился системный путь службы обхода (номер тома Windows). Обновите защиту PAID.".into());
        }
        if apps.contains(&PaidApp::ChatGptDesktop) {
            self.verified_chatgpt_packages()?;
        }
        if apps.contains(&PaidApp::ClaudeDesktop) && self.claude_deployments != claude_now() {
            return Err("Установки Claude Desktop изменились. Обновите защиту PAID.".into());
        }
        self.verify_browser_programs(apps)
    }

    fn relay_app_id_matches(&self, current: Option<&str>) -> bool {
        self.relay_app_id.is_empty()
            || current.is_some_and(|now| self.relay_app_id.eq_ignore_ascii_case(now))
    }

    fn reserves_port(&self, port: u16, free_port: u16) -> bool {
        self.port == port
            || (port == free_port
                && self
                    .apps
                    .iter()
                    .any(|id| id == PaidApp::AntigravityDesktop.id()))
    }

    fn verify_browser_programs(&self, apps: &[PaidApp]) -> Result<(), String> {
        if apps.iter().any(|a| a.is_browser()) {
            let paths: Vec<_> = apps.iter().copied().filter(|a| a.is_browser())
                .flat_map(browsers::installations).collect();
            if self.browser_programs != browsers::program_keys(&paths) {
                return Err("Установки браузеров изменились. Обновите защиту PAID.".into());
            }
        }
        Ok(())
    }

    fn verified_chatgpt_packages(&self) -> Result<Vec<chatgpt_desktop::Package>, String> {
        let verified_families =
            crate::paid_firewall::verify_receipt_families(&self.chatgpt_receipt)?;
        let packages = chatgpt_desktop::packages()?;
        let daemon = chatgpt_desktop::daemon_programs()?;
        let pkg_entries: Vec<(&str, String)> = packages
            .iter()
            .map(|pkg| (pkg.family.as_str(), pkg.deployment()))
            .collect();
        let daemon_entries: Vec<String> = daemon
            .iter()
            .map(|path| chatgpt_desktop::daemon_deployment(path))
            .collect();
        if !chatgpt_deployments_covered(
            &self.chatgpt_packages,
            &verified_families,
            &pkg_entries,
            &daemon_entries,
        ) {
            return Err("Пакеты ChatGPT изменились. Обновите защиту PAID перед запуском.".into());
        }
        Ok(packages)
    }
}

pub fn protected_paid_port() -> Option<u16> {
    PolicyState::current()
        .map(|state| state.port)
        .filter(|port| crate::proxy::is_paid_port(*port))
}

pub(crate) fn wfp_listener_app_id_stale() -> bool {
    PolicyState::current()
        .is_some_and(|policy| !policy.relay_app_id_matches(current_relay_app_id().as_deref()))
}

fn diagnose_wfp_listener_block_with(
    policy: Option<&PolicyState>,
    port: u16,
    free_port: u16,
    current_app_id: Option<&str>,
) -> WfpBlockDiagnosis {
    let Some(policy) = policy else {
        return WfpBlockDiagnosis::None;
    };
    if !policy.reserves_port(port, free_port) {
        return WfpBlockDiagnosis::None;
    }
    if !policy.relay_app_id.is_empty() {
        if !policy.relay_app_id_matches(current_app_id) {
            WfpBlockDiagnosis::StaleAppId
        } else {
            WfpBlockDiagnosis::None
        }
    } else {
        WfpBlockDiagnosis::LegacyPolicyOnPort
    }
}

pub(crate) fn diagnose_wfp_listener_block(port: u16) -> WfpBlockDiagnosis {
    let policy = PolicyState::current();
    let current = current_relay_app_id();
    diagnose_wfp_listener_block_with(
        policy.as_ref(),
        port,
        crate::proxy::port(),
        current.as_deref(),
    )
}

pub fn kill_switch_configured(apps: &[PaidApp]) -> bool {
    PolicyState::current().is_some_and(|state| state.matches_route(apps))
}

pub(crate) fn verify_kill_switch(apps: &[PaidApp]) -> Result<(), String> {
    let state = PolicyState::current().ok_or("Не удалось прочитать состояние защиты PAID.")?;
    state.verify(apps)?;
    browsers::verify(apps, state.port)
}

struct CheckedReceipt {
    receipt: String,
    result: Option<(std::time::Instant, bool)>,
}

/// The UI polls this function while painting. A real package can contribute
/// thousands of filters; check them off the UI thread on a new install or expiry.
pub(crate) fn kill_switch_status(apps: &[PaidApp]) -> bool {
    let Some(policy) = PolicyState::current().filter(|policy| policy.matches_route(apps)) else {
        return false;
    };
    let chatgpt = apps.contains(&PaidApp::ChatGptDesktop);
    let browsers = apps.iter().any(|a| a.is_browser());
    if !chatgpt && !browsers {
        return true;
    }
    let selection = apps.to_vec();
    let receipt = format!("{}|{}|{:?}|{:?}", policy.chatgpt_receipt, policy.port, policy.apps, policy.browser_programs);
    static LAST: std::sync::Mutex<Option<CheckedReceipt>> = std::sync::Mutex::new(None);
    let Ok(mut last) = LAST.lock() else { return false };
    if let Some(entry) = last.as_ref().filter(|entry| entry.receipt == receipt) {
        match entry.result {
            None => return false,
            Some((at, ok)) if at.elapsed() < Duration::from_secs(30) => return ok,
            _ => {}
        }
    }
    *last = Some(CheckedReceipt {
        receipt: receipt.clone(),
        result: None,
    });
    let checker = std::thread::Builder::new()
        .name("paid-filter-check".into())
        .spawn(move || {
            let valid = (!chatgpt || policy.verified_chatgpt_packages().is_ok())
                && (!browsers || (policy.verify_browser_programs(&selection).is_ok()
                    && browsers::verify(&selection, policy.port).is_ok()));
            if let Ok(mut last) = LAST.lock() {
                if let Some(entry) = last.as_mut().filter(|entry| entry.receipt == receipt) {
                    entry.result = Some((std::time::Instant::now(), valid));
                }
            }
        });
    if checker.is_err() {
        if let Some(entry) = last.as_mut() {
            entry.result = Some((std::time::Instant::now(), false));
        }
    }
    false
}

struct StrictTargets {
    programs: Vec<PathBuf>,
    desktop_programs: Vec<PathBuf>,
    loopback_programs: Vec<PathBuf>,
    packages: Vec<&'static str>,
    chatgpt_packages: Vec<String>,
    chatgpt_families: Vec<String>,
    chatgpt_programs: Vec<PathBuf>,
    ides: Vec<Ide>,
    ide_programs: Vec<PathBuf>,
    hub: Option<crate::paid_ide_hub::Hub>,
}

enum ApplyError {
    ChatGpt(String),
    Other(String),
}

impl ApplyError {
    fn into_string(self) -> String {
        match self {
            Self::ChatGpt(msg) | Self::Other(msg) => msg,
        }
    }
}

fn apply_with_chatgpt_fallback<F>(desired: &[PaidApp], mut apply: F) -> Result<Option<String>, String>
where
    F: FnMut(&[PaidApp]) -> Result<(), ApplyError>,
{
    match apply(desired) {
        Ok(()) => Ok(None),
        Err(ApplyError::Other(err)) => Err(err),
        Err(ApplyError::ChatGpt(reason)) => {
            let without_chatgpt: Vec<PaidApp> = desired
                .iter()
                .copied()
                .filter(|&app| app != PaidApp::ChatGptDesktop)
                .collect();
            if !desired.contains(&PaidApp::ChatGptDesktop) || without_chatgpt.is_empty() {
                return Err(reason);
            }
            let log_msg = format!(
                "ChatGPT Desktop не включён в режим PAID ({reason}); включаю PAID для остальных приложений."
            );
            crate::dns_forwarder::log_proxy(&log_msg);
            crate::portable_log::write("paid", &log_msg);
            apply(&without_chatgpt).map_err(ApplyError::into_string)?;
            Ok(Some(format!(
                "ChatGPT Desktop не включён в режим PAID: {reason}"
            )))
        }
    }
}

impl StrictTargets {
    fn find(apps: &[PaidApp]) -> Result<Self, String> {
        Self::find_classified(apps).map_err(ApplyError::into_string)
    }

    fn find_classified(apps: &[PaidApp]) -> Result<Self, ApplyError> {
        if apps.iter().any(|app| app.is_browser()) {
            return Err(ApplyError::Other(
                "Для браузеров подключите расширение AI Unlocker.".into(),
            ));
        }
        let mut targets = Self {
            programs: Vec::new(),
            desktop_programs: Vec::new(),
            loopback_programs: Vec::new(),
            packages: Vec::new(),
            chatgpt_packages: Vec::new(),
            chatgpt_families: Vec::new(),
            chatgpt_programs: Vec::new(),
            ides: Vec::new(),
            ide_programs: Vec::new(),
            hub: None,
        };

        if apps.contains(&PaidApp::AntigravityIde) {
            (|| -> Result<(), String> {
                targets.ides = installations();
                if targets.ides.is_empty() {
                    return Err("Поддерживаемая Antigravity IDE не найдена".into());
                }
                let settings = crate::paid_ide_hub::settings_path()?;
                let mut listeners = Vec::new();
                for ide in &targets.ides {
                    let root = ide.exe.parent().ok_or("Не найден каталог Antigravity IDE")?;
                    if crate::endpoint::ide_settings_path(root).as_deref() != Some(settings.as_path()) {
                        return Err("Защита PAID поддерживает стандартный профиль Antigravity IDE".into());
                    }
                    collect_programs(root, &mut targets.ide_programs).map_err(|error| error.to_string())?;
                    listeners.push(ide.exe.clone());
                }
                let home = std::env::var_os("USERPROFILE").ok_or("Не найден профиль Windows")?;
                let agy = PathBuf::from(home).join(r".gemini\bin\agy.exe");
                if !agy.is_file() {
                    return Err("Antigravity IDE ещё не установила backend agy.exe. Откройте IDE один раз и закройте её.".into());
                }
                listeners.push(agy.clone());
                targets.ide_programs.push(agy);
                targets.loopback_programs.extend(targets.ide_programs.iter().cloned());
                targets.programs.extend(targets.ide_programs.iter().cloned());
                targets.hub = Some(crate::paid_ide_hub::Hub::find(settings, listeners)?);
                Ok(())
            })()
            .map_err(ApplyError::Other)?;
        }

        if apps.iter().any(|app| matches!(app, PaidApp::AntigravityDesktop | PaidApp::AntigravityCli | PaidApp::AntigravityVscode)) {
            let mut installs = crate::discover_installs_fast();
            installs.extend(crate::settings::manual_paths());
            for (app, label) in [
                (PaidApp::AntigravityDesktop, "Antigravity 2.0"),
                (PaidApp::AntigravityCli, "Antigravity CLI"),
                (PaidApp::AntigravityVscode, "Antigravity для VS Code"),
            ] {
                if !apps.contains(&app) {
                    continue;
                }
                let programs = antigravity_paid_programs(&installs, label);
                if programs.is_empty() {
                    return Err(ApplyError::Other(format!(
                        "Не найдены сетевые компоненты {label} для защиты PAID"
                    )));
                }
                if matches!(app, PaidApp::AntigravityDesktop | PaidApp::AntigravityCli) {
                    targets.desktop_programs.extend(programs.iter().cloned());
                }
                targets.loopback_programs.extend(programs.iter().cloned());
                targets.programs.extend(programs);
            }
        }

        if apps.contains(&PaidApp::AntigravityCliWsl) && !crate::paid_wsl::has_any_install() {
            return Err(ApplyError::Other(
                "Не найдена установка Antigravity CLI (WSL)".into(),
            ));
        }

        if apps.contains(&PaidApp::ClaudeDesktop) {
            (|| -> Result<(), String> {
                let msix_exes = claude_msix_exes_optional()?;
                let installer_roots = claude_desktop_installer_roots();
                if msix_exes.is_empty() && installer_roots.is_empty() {
                    return Err(
                        "Не найден установленный Claude Desktop (Microsoft Store или установщик)"
                            .into(),
                    );
                }
                let mut claude_programs = Vec::new();
                for exe in msix_exes {
                    let root = exe.parent().ok_or("Не найден каталог Claude Desktop")?;
                    collect_programs(root, &mut claude_programs).map_err(|error| error.to_string())?;
                }
                for root in installer_roots {
                    collect_programs(&root, &mut claude_programs)
                        .map_err(|error| error.to_string())?;
                }
                claude_programs.extend(claude_desktop_code_bins());
                targets.loopback_programs.extend(claude_programs.iter().cloned());
                targets.programs.extend(claude_programs);
                targets.packages.extend(CLAUDE_FAMILIES);
                Ok(())
            })()
            .map_err(ApplyError::Other)?;
        }
        if apps.contains(&PaidApp::ChatGptDesktop) {
            (|| -> Result<(), String> {
                targets.chatgpt_families.extend(chatgpt_desktop::desktop_families());
                for package in chatgpt_desktop::packages()? {
                    chatgpt_desktop::collect_exes(&package.root, &mut targets.chatgpt_programs)?;
                    targets.chatgpt_packages.push(package.deployment());
                    targets.chatgpt_families.push(package.family);
                }
                targets.chatgpt_families.sort();
                targets.chatgpt_families.dedup();
                let daemon = chatgpt_desktop::daemon_programs()?;
                targets
                    .chatgpt_packages
                    .extend(daemon.iter().map(|path| chatgpt_desktop::daemon_deployment(path)));
                targets.chatgpt_programs.extend(daemon);
                targets.chatgpt_programs =
                    dedup_paths_canonical(std::mem::take(&mut targets.chatgpt_programs));
                Ok(())
            })()
            .map_err(ApplyError::ChatGpt)?;
        }
        if apps.contains(&PaidApp::ClaudeCode) {
            match find_claude_code().as_deref().and_then(claude_code_native_exe) {
                Some(exe) => {
                    targets.loopback_programs.push(exe.clone());
                    targets.programs.push(exe);
                }
                None => {
                    // Without a native binary there is no program to pin the
                    // firewall to (node.exe would be far too broad). The proxy
                    // settings still apply; the other apps must not depend on it.
                    let msg = "Claude Code: нативный claude.exe не найден (для npm-версии нужен пакет с bin\\claude.exe) — защита брандмауэром для него пропущена. Установка: irm https://claude.ai/install.ps1 | iex";
                    crate::portable_log::write("paid", msg);
                    crate::dns_forwarder::log_proxy(msg);
                }
            }
        }
        if apps.contains(&PaidApp::CodexCli) {
            codex_cli_path()
                .filter(|path| path.is_file())
                .ok_or_else(|| {
                    ApplyError::Other(
                        "Для PAID нужна нативная установка Codex CLI для Windows.".into(),
                    )
                })?;
            targets.programs.extend(codex_cli_targets());
        }
        if apps.contains(&PaidApp::CodexVscode) {
            let exts = codex_vscode_ext_dirs();
            let bins = codex_vscode_targets();
            if exts.is_empty() || bins.is_empty() {
                return Err(ApplyError::Other(
                    "Расширение Codex для VS Code (openai.chatgpt) не найдено.".into(),
                ));
            }
            targets.loopback_programs.extend(bins.iter().cloned());
            targets.programs.extend(bins);
        }
        if apps.contains(&PaidApp::GeminiDesktop) {
            let exe = find_gemini_desktop().ok_or_else(|| {
                ApplyError::Other(
                    "Приложение Gemini не найдено в %LOCALAPPDATA%\\Google\\Gemini".into(),
                )
            })?;
            let root = exe
                .parent()
                .ok_or_else(|| ApplyError::Other("Не найден каталог Gemini".into()))?;
            collect_programs(root, &mut targets.programs)
                .map_err(|error| ApplyError::Other(error.to_string()))?;
        }
        targets.programs = dedup_paths_canonical(targets.programs);
        targets.desktop_programs = dedup_paths_canonical(targets.desktop_programs);
        targets.loopback_programs = dedup_paths_canonical(targets.loopback_programs);
        Ok(targets)
    }

    fn merge(&mut self, other: Self) {
        self.programs.extend(other.programs);
        self.programs = dedup_paths_canonical(std::mem::take(&mut self.programs));
        self.desktop_programs.extend(other.desktop_programs);
        self.desktop_programs = dedup_paths_canonical(std::mem::take(&mut self.desktop_programs));
        self.loopback_programs.extend(other.loopback_programs);
        self.loopback_programs = dedup_paths_canonical(std::mem::take(&mut self.loopback_programs));
        for pkg in other.packages {
            if !self.packages.contains(&pkg) {
                self.packages.push(pkg);
            }
        }
        for pkg in other.chatgpt_packages {
            if !self.chatgpt_packages.contains(&pkg) {
                self.chatgpt_packages.push(pkg);
            }
        }
        self.chatgpt_families.extend(other.chatgpt_families);
        self.chatgpt_families.sort();
        self.chatgpt_families.dedup();
        self.chatgpt_programs.extend(other.chatgpt_programs);
        self.chatgpt_programs = dedup_paths_canonical(std::mem::take(&mut self.chatgpt_programs));
        for ide in other.ides {
            if !self.ides.iter().any(|existing| existing.exe == ide.exe) {
                self.ides.push(ide);
            }
        }
        self.ide_programs.extend(other.ide_programs);
        self.ide_programs = dedup_paths_canonical(std::mem::take(&mut self.ide_programs));
        if self.hub.is_none() {
            self.hub = other.hub;
        }
    }

    fn find_available_with(
        apps: &[PaidApp],
        mut find_one: impl FnMut(PaidApp) -> Result<Self, String>,
    ) -> (Self, Vec<PaidApp>) {
        let mut combined = Self {
            programs: Vec::new(),
            desktop_programs: Vec::new(),
            loopback_programs: Vec::new(),
            packages: Vec::new(),
            chatgpt_packages: Vec::new(),
            chatgpt_families: Vec::new(),
            chatgpt_programs: Vec::new(),
            ides: Vec::new(),
            ide_programs: Vec::new(),
            hub: None,
        };
        let mut present = Vec::new();
        for &app in apps {
            if let Ok(single) = find_one(app) {
                combined.merge(single);
                present.push(app);
            }
        }
        (combined, present)
    }

    fn find_available(apps: &[PaidApp]) -> (Self, Vec<PaidApp>) {
        Self::find_available_with(apps, |app| Self::find(&[app]))
    }

    fn find_for_hold(previous: &[PaidApp], desired: &[PaidApp]) -> Result<Option<(Self, Vec<PaidApp>)>, String> {
        let removed: Vec<PaidApp> = previous
            .iter()
            .copied()
            .filter(|app| !desired.contains(app))
            .collect();
        let (extra, kept_removed) = Self::find_available(&removed);
        if kept_removed.is_empty() {
            return Ok(None);
        }
        let mut apps = kept_removed;
        apps.extend(desired.iter().copied());
        let apps = normalize_apps(&apps);
        let mut targets = Self::find(desired)?;
        targets.merge(extra);
        Ok(Some((targets, apps)))
    }

    fn install(&self, apps: &[PaidApp], port: u16) -> Result<(), String> {
        self.install_classified(apps, port)
            .map_err(ApplyError::into_string)
    }

    fn install_classified(&self, apps: &[PaidApp], port: u16) -> Result<(), ApplyError> {
        verify_paid_listener(port).map_err(ApplyError::Other)?;
        let ipc = if let Some(hub) = &self.hub {
            hub.verify(port).map_err(ApplyError::Other)?;
            Some(crate::paid_firewall::IdeIpc {
                port: hub.port,
                programs: &self.ide_programs,
                listeners: &hub.listeners,
            })
        } else {
            None
        };
        let free_port = crate::proxy::port();
        let desktop_extra = (!self.desktop_programs.is_empty() && free_port != port).then_some(
            crate::paid_firewall::DesktopExtraProxy {
                port: free_port,
                programs: &self.desktop_programs,
            },
        );
        let families: Vec<_> = self.chatgpt_families.iter().map(String::as_str).collect();
        let chatgpt = apps.contains(&PaidApp::ChatGptDesktop).then_some(
            crate::paid_firewall::ChatGptGuard {
                programs: &self.chatgpt_programs,
                packages: &families,
                ipc_port: chatgpt_desktop::cockpit_tools_api_port(),
            },
        );
        let marker = policy_file();
        let previous = match fs::read_to_string(&marker) {
            Ok(text) => Some(text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(ApplyError::Other(error.to_string())),
        };
        crate::patch_ide::write_atomic(&marker, "pending")
            .map_err(|error| ApplyError::Other(error.to_string()))?;
        let chatgpt_receipt = match crate::paid_firewall::install(
            &self.programs,
            &self.packages,
            &crate::background::installed_exe(),
            port,
            ipc,
            desktop_extra,
            &self.loopback_programs,
            chatgpt,
        ) {
            Ok(receipt) => receipt,
            Err(error) => {
                let restore = match previous {
                    Some(text) => crate::patch_ide::write_atomic(&marker, &text)
                        .map_err(|error| error.to_string()),
                    None => remove_file_if_exists(&marker),
                };
                return match (error, restore) {
                    (crate::paid_firewall::InstallError::ChatGpt(msg), Ok(())) => {
                        Err(ApplyError::ChatGpt(msg))
                    }
                    (crate::paid_firewall::InstallError::Other(msg), Ok(())) => {
                        Err(ApplyError::Other(msg))
                    }
                    (install_err, Err(restore)) => Err(ApplyError::Other(format!(
                        "{}. Восстановление состояния правил: {restore}",
                        install_err.into_string()
                    ))),
                };
            }
        };
        self.publish_state_classified(apps, port, chatgpt_receipt)
    }

    fn publish_state_classified(
        &self,
        apps: &[PaidApp],
        port: u16,
        chatgpt_receipt: String,
    ) -> Result<(), ApplyError> {
        verify_paid_listener(port).map_err(ApplyError::Other)?;
        let claude_deployments = if apps.contains(&PaidApp::ClaudeDesktop) {
            current_claude_deployments()
        } else {
            Vec::new()
        };
        let relay_app_id = crate::paid_firewall::app_id_string(&crate::background::installed_exe())
            .map_err(ApplyError::Other)?;
        let state = PolicyState {
            schema: POLICY_SCHEMA,
            port,
            apps: apps.iter().map(|app| app.id().to_string()).collect(),
            ide_port: self.hub.as_ref().map(|hub| hub.port),
            package_families: self.packages.iter().map(|family| (*family).into()).collect(),
            chatgpt_packages: self.chatgpt_packages.clone(),
            chatgpt_receipt,
            claude_deployments,
            browser_programs: Vec::new(),
            allow_plugin_direct: false,
            relay_app_id,
        };
        if let Err(err) = state.verify(apps) {
            if apps.contains(&PaidApp::ChatGptDesktop) && state.verified_chatgpt_packages().is_err()
            {
                return Err(ApplyError::ChatGpt(err));
            }
            return Err(ApplyError::Other(err));
        }
        let state = serde_json::to_string(&state)
            .map_err(|error| ApplyError::Other(error.to_string()))?;
        crate::patch_ide::write_atomic(&policy_file(), &state)
            .map_err(|error| ApplyError::Other(error.to_string()))
    }
}

fn clear_kill_switch() -> Result<(), String> {
    if crate::paid::marker().try_exists().map_err(|error| error.to_string())? {
        return Err("Сначала отключите активные маршруты PAID.".into());
    }
    if crate::utils::is_admin() || policy_file().is_file() {
        crate::paid_firewall::remove()?;
        remove_file_if_exists(&policy_file())?;
    }
    Ok(())
}

fn write_apps(apps: &[PaidApp]) -> Result<(), String> {
    let marker = crate::paid::marker();
    if apps.is_empty() {
        return remove_file_if_exists(&marker);
    }
    let encoded = crate::paid::format_marker(apps)?;
    crate::patch_ide::write_atomic(&marker, &encoded).map_err(|error| error.to_string())
}

fn is_windows_antigravity(app: PaidApp) -> bool {
    matches!(
        app,
        PaidApp::AntigravityDesktop
            | PaidApp::AntigravityIde
            | PaidApp::AntigravityCli
            | PaidApp::AntigravityVscode
    )
}

fn antigravity_proxy_scope(apps: &[PaidApp]) -> (bool, bool) {
    (
        apps.iter().any(|&app| is_windows_antigravity(app)),
        apps.iter().any(|app| matches!(
            app, PaidApp::AntigravityDesktop | PaidApp::AntigravityCli | PaidApp::AntigravityVscode
        )),
    )
}

fn configure_app_proxies(
    previous: &[PaidApp], apps: &[PaidApp], port: u16, refresh: bool,
) -> Result<(), ApplyError> {
    let paid_url = &crate::proxy::url_at(port);
    browsers::configure(previous, apps, port).map_err(ApplyError::Other)?;
    if browser_only_transition(previous, apps, refresh) {
        // A browser-only change must not reconfigure FREE Gemini or NRPT.
        return Ok(());
    }
    let (ag, ag_env) = antigravity_proxy_scope(apps);
    if antigravity_proxy_scope(previous) != (ag, ag_env) || (refresh && ag) {
        if ag {
            backup_and_clear_antigravity_foreign_proxy().map_err(ApplyError::Other)?;
        }
        if ag_env {
            crate::endpoint::ensure_paid_proxy_env(paid_url).map_err(ApplyError::Other)?;
        } else if ag {
            crate::endpoint::remove_proxy(&crate::proxy::proxy_url(), "")
                .map_err(ApplyError::Other)?;
        } else {
            crate::endpoint::remove_paid_proxy_env().map_err(ApplyError::Other)?;
            restore_antigravity_foreign_proxy().map_err(ApplyError::Other)?;
        }
    }
    let wsl_cli = apps.contains(&PaidApp::AntigravityCliWsl);
    if previous.contains(&PaidApp::AntigravityCliWsl) != wsl_cli || (refresh && wsl_cli) {
        if wsl_cli {
            crate::paid_wsl::enable_all().map_err(ApplyError::Other)?;
        } else {
            crate::paid_wsl::disable_all().map_err(ApplyError::Other)?;
        }
    }
    let claude_code = apps.contains(&PaidApp::ClaudeCode);
    if previous.contains(&PaidApp::ClaudeCode) != claude_code || (refresh && claude_code) {
        if claude_code {
            enable_claude_code(paid_url).map_err(ApplyError::Other)?;
        } else {
            disable_claude_code().map_err(ApplyError::Other)?;
        }
    }
    let claude_desktop = apps.contains(&PaidApp::ClaudeDesktop);
    if previous.contains(&PaidApp::ClaudeDesktop) != claude_desktop || (refresh && claude_desktop) {
        claude_proxy_policy(if claude_desktop { "set" } else { "remove" }, paid_url)
            .map_err(ApplyError::Other)?;
    }
    let codex_cli = apps.contains(&PaidApp::CodexCli);
    if previous.contains(&PaidApp::CodexCli) != codex_cli || (refresh && codex_cli) {
        if let Err(error) = configure_codex_cli(codex_cli) {
            // The shell hook only serves Codex CLI; do not take every other app down with it
            // unless Codex CLI is the only app that was asked for.
            if !codex_cli || apps.len() <= 1 {
                return Err(ApplyError::Other(error));
            }
            let msg = format!("Codex CLI: не удалось настроить профиль PowerShell, пропускаю ({error})");
            crate::portable_log::write("paid", &msg);
            crate::dns_forwarder::log_proxy(&msg);
        }
    }
    let codex_vscode = apps.contains(&PaidApp::CodexVscode);
    if previous.contains(&PaidApp::CodexVscode) != codex_vscode || (refresh && codex_vscode) {
        configure_codex_vscode(codex_vscode).map_err(ApplyError::Other)?;
    }
    let gemini_desktop = apps.contains(&PaidApp::GeminiDesktop);
    let free_proxy_up = std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], crate::proxy::port())),
        Duration::from_millis(250),
    )
    .is_ok();
    let free_active =
        crate::settings::free_bypass_wanted() || crate::proxy::bound() || free_proxy_up;
    if previous.contains(&PaidApp::GeminiDesktop) != gemini_desktop
        || (refresh && gemini_desktop)
        || (free_active && !gemini_desktop && !crate::dns::is_nrpt_applied())
        || (free_active
            && !gemini_desktop
            && !crate::dns_forwarder::log_dir()
                .join("free-gemini-enabled")
                .is_file())
    {
        if gemini_desktop {
            let _ = std::fs::remove_file(crate::dns_forwarder::log_dir().join("free-gemini-enabled"));
            crate::dns::invalidate_cache();
            configure_gemini_desktop(true).map_err(ApplyError::Other)?;
        } else {
            apply_gemini_desktop_free(free_active, crate::proxy::port())
                .map_err(ApplyError::Other)?;
        }
        if crate::settings::free_bypass_wanted() {
            let _ = crate::dns::setup_dns_nrpt();
            crate::dns::flush_client_cache();
        }
    }
    let chatgpt_desktop = apps.contains(&PaidApp::ChatGptDesktop);
    if previous.contains(&PaidApp::ChatGptDesktop) != chatgpt_desktop
        || (refresh && chatgpt_desktop)
    {
        chatgpt_desktop::configure_shortcut(chatgpt_desktop).map_err(|err| {
            if chatgpt_desktop {
                ApplyError::ChatGpt(err)
            } else {
                ApplyError::Other(err)
            }
        })?;
    }
    Ok(())
}

#[cfg(test)]
#[cfg(test)]
fn ensure_antigravity_patched_in(
    apps: &[PaidApp],
    installs: &[PathBuf],
) -> Result<(), String> {
    ensure_antigravity_patched_with(apps, installs, true)
}

fn install_needs_paid_patch(inst: &Path) -> bool {
    crate::patch_binary::inspect_install(inst)
        .files
        .iter()
        .any(|(_, state)| *state == crate::patch_binary::FileState::Unpatched)
}

fn should_relaunch_paid_process(env_matches_port: bool, install_unpatched: bool) -> bool {
    !env_matches_port || install_unpatched
}

fn auto_restart_due(
    last: &mut HashMap<PathBuf, std::time::Instant>,
    inst: &Path,
    now: std::time::Instant,
    cooldown: Duration,
) -> bool {
    if let Some(prev) = last.get(inst) {
        if now.saturating_duration_since(*prev) < cooldown {
            return false;
        }
    }
    last.insert(inst.to_path_buf(), now);
    true
}

fn auto_restart_cooldown_ok(inst: &Path) -> bool {
    static LAST_AUTO_RESTART: std::sync::Mutex<Option<HashMap<PathBuf, std::time::Instant>>> =
        std::sync::Mutex::new(None);
    let Ok(mut guard) = LAST_AUTO_RESTART.lock() else {
        return false;
    };
    let map = guard.get_or_insert_with(HashMap::new);
    auto_restart_due(map, inst, std::time::Instant::now(), Duration::from_secs(60))
}

fn ensure_antigravity_patched_with(
    apps: &[PaidApp],
    installs: &[PathBuf],
    kill_locked: bool,
) -> Result<(), String> {
    for (app, label) in [
        (PaidApp::AntigravityDesktop, "Antigravity 2.0"),
        (PaidApp::AntigravityIde, "Antigravity IDE"),
        (PaidApp::AntigravityCli, "Antigravity CLI"),
        (PaidApp::AntigravityVscode, "Antigravity для VS Code"),
    ] {
        if !apps.contains(&app) {
            continue;
        }
        for inst in installs.iter().filter(|path| crate::install_label(path) == label) {
            let before = crate::patch_binary::inspect_install(inst);
            let unpatched = before
                .files
                .iter()
                .any(|(_, state)| *state == crate::patch_binary::FileState::Unpatched);
            if unpatched {
                if !kill_locked
                    && before.files.iter().any(|(bin, state)| {
                        *state == crate::patch_binary::FileState::Unpatched
                            && crate::patch_binary::is_image_locked(bin)
                    })
                {
                    return Err(format!(
                        "Не удалось автоматически пропатчить {label} перед включением PAID (файл занят запущенным процессом). Закройте {label} и повторите попытку."
                    ));
                }
                let msg = format!(
                    "{label}: найден непропатченный компонент ({}), применяю патч перед PAID",
                    inst.display()
                );
                crate::portable_log::write("paid", &msg);
                crate::dns_forwarder::log_proxy(&msg);
                let summary = crate::patch_binary::patch_all_binaries(inst);
                let after = crate::patch_binary::inspect_install(inst);
                if after
                    .files
                    .iter()
                    .any(|(_, state)| *state == crate::patch_binary::FileState::Unpatched)
                {
                    let detail = summary
                        .last_error
                        .as_deref()
                        .map(|err| format!(" ({err})"))
                        .unwrap_or_default();
                    return Err(format!(
                        "Не удалось автоматически пропатчить {label} перед включением PAID{detail}. Закройте {label} и повторите попытку."
                    ));
                }
            } else {
                for (bin, state) in &before.files {
                    if *state != crate::patch_binary::FileState::Patched {
                        continue;
                    }
                    if let Err(err) = crate::patch_binary::ensure_proxy_patch(bin, kill_locked) {
                        if kill_locked {
                            return Err(format!(
                                "Не удалось обновить прокси-патч {label} ({err}). Закройте {label} и повторите попытку."
                            ));
                        }
                        crate::dns_forwarder::log_proxy(&format!(
                            "{label}: отложено обновление прокси-патча для {} ({err})",
                            bin.display()
                        ));
                        return Err(format!(
                            "Не удалось обновить прокси-патч {label} ({err}). Закройте {label} и повторите попытку."
                        ));
                    }
                }
            }
        }
    }
    if apps.contains(&PaidApp::AntigravityCliWsl) {
        crate::paid_wsl::ensure_patched()?;
    }
    Ok(())
}

fn ensure_antigravity_patched(apps: &[PaidApp]) -> Result<(), String> {
    ensure_antigravity_patched_mode(apps, true)
}

fn ensure_antigravity_patched_mode(apps: &[PaidApp], kill_locked: bool) -> Result<(), String> {
    let mut installs = crate::discover_installs_fast();
    installs.extend(crate::settings::manual_paths());
    ensure_antigravity_patched_with(apps, &installs, kill_locked)
}

fn check_chatgpt_transition(
    previous: &[PaidApp],
    desired: &[PaidApp],
    refresh: bool,
    inspect: impl FnOnce(&[PaidApp]) -> Result<Vec<&'static str>, String>,
) -> Result<(), String> {
    let active = previous.contains(&PaidApp::ChatGptDesktop);
    let requested = desired.contains(&PaidApp::ChatGptDesktop);
    if active == requested && !(requested && refresh) {
        return Ok(());
    }
    if !inspect(&[PaidApp::ChatGptDesktop])?.is_empty() {
        return Err("Полностью закройте ChatGPT Desktop и Codex Desktop, включая значок в трее, затем повторите переключение PAID.".into());
    }
    Ok(())
}

fn browser_only_transition(previous: &[PaidApp], desired: &[PaidApp], refresh: bool) -> bool {
    let before = previous.iter().filter(|a| !a.is_browser());
    let after = desired.iter().filter(|a| !a.is_browser());
    let browsers_only = before.clone().next().is_none() && after.clone().next().is_none();
    (previous.iter().any(|a| a.is_browser()) || desired.iter().any(|a| a.is_browser()))
        && (browsers_only || (!refresh && before.eq(after)))
}

pub(crate) fn check_paid_cleanup() -> Result<(), String> {
    check_chatgpt_transition(&crate::paid::active_apps(), &[], false, running_for)
}

pub fn apply_apps(desired: &[PaidApp]) -> Result<(), String> {
    apply_apps_with_report(desired).map(|_| ())
}

pub fn apply_apps_with_report(desired: &[PaidApp]) -> Result<Option<String>, String> {
    let desired = normalize_apps(desired);
    if needs_admin_for(&desired) {
        require_admin()?;
    }
    let _transition = lock_transition()?;
    apply_with_chatgpt_fallback(&desired, apply_apps_locked)
}

fn apply_apps_locked(desired: &[PaidApp]) -> Result<(), ApplyError> {
    let previous = crate::paid::active_apps();
    if !previous.is_empty() {
        require_admin().map_err(ApplyError::Other)?;
    }
    let removes = previous.iter().any(|app| !desired.contains(app));
    let adds = desired.iter().any(|app| !previous.contains(app));
    if adds {
        let license = crate::paid::Device::load()
            .map_err(ApplyError::Other)?
            .check()
            .map_err(|e| ApplyError::Other(e.into()))?;
        if !license.eligible {
            return Err(ApplyError::Other(
                license
                    .reason
                    .and_then(crate::paid::LicenseReason::user_message)
                    .unwrap_or("Для активации нужна выданная лицензия")
                    .into(),
            ));
        }
    }
    let policy = PolicyState::current();
    let refresh = policy.as_ref().is_none_or(|state| state.verify(&previous).is_err());
    let chatgpt_refresh = previous.contains(&PaidApp::ChatGptDesktop)
        && policy
            .as_ref()
            .is_none_or(|state| !state.matches_route(&previous) || state.verified_chatgpt_packages().is_err());
    let reapply = refresh || (!previous.is_empty() && desired == previous);
    let browser_change = browser_only_transition(&previous, desired, reapply);
    let want_chatgpt = desired.contains(&PaidApp::ChatGptDesktop);
    let require_closed_chatgpt = || {
        check_chatgpt_transition(&previous, desired, chatgpt_refresh, running_for).map_err(|err| {
            if want_chatgpt {
                ApplyError::ChatGpt(err)
            } else {
                ApplyError::Other(err)
            }
        })
    };
    require_closed_chatgpt()?;
    let had_claude_desktop = previous.contains(&PaidApp::ClaudeDesktop);
    let want_claude_desktop = desired.contains(&PaidApp::ClaudeDesktop);
    if want_claude_desktop && (!had_claude_desktop || reapply) {
        claude_proxy_policy("check", "").map_err(ApplyError::Other)?;
    } else if had_claude_desktop
        && !want_claude_desktop
        && !running_for(&[PaidApp::ClaudeDesktop])
            .map_err(ApplyError::Other)?
            .is_empty()
    {
        return Err(ApplyError::Other(
            "Выйдите из Claude Desktop через значок в трее перед отключением PAID.".into(),
        ));
    }

    let next = (!desired.is_empty())
        .then(|| StrictTargets::find_classified(desired))
        .transpose()?;
    let hold = if adds && removes {
        StrictTargets::find_for_hold(&previous, desired).map_err(ApplyError::Other)?
    } else {
        None
    };

    let had_ide = previous.contains(&PaidApp::AntigravityIde);
    if desired.contains(&PaidApp::AntigravityIde)
        && !had_ide
        && !running_for(&[PaidApp::AntigravityIde])
            .map_err(ApplyError::Other)?
            .is_empty()
    {
        return Err(ApplyError::Other(
            "Закройте Antigravity IDE перед настройкой защиты PAID.".into(),
        ));
    }
    let had_gemini = previous.contains(&PaidApp::GeminiDesktop);
    let want_gemini = desired.contains(&PaidApp::GeminiDesktop);
    if had_gemini != want_gemini
        && !running_for(&[PaidApp::GeminiDesktop])
            .map_err(ApplyError::Other)?
            .is_empty()
    {
        close_gemini_desktop();
        if !running_for(&[PaidApp::GeminiDesktop])
            .map_err(ApplyError::Other)?
            .is_empty()
        {
            return Err(ApplyError::Other(
                if want_gemini {
                    "Закройте приложение Gemini перед настройкой защиты PAID."
                } else {
                    "Закройте приложение Gemini перед отключением PAID."
                }
                .into(),
            ));
        }
    }

    let was_ag = previous.iter().any(|&app| is_windows_antigravity(app));
    let want_ag = desired.iter().any(|&app| is_windows_antigravity(app));
    let mut refreshed_wfp_listener = false;
    if next.is_some() {
        if let Some(existing) = policy.as_ref() {
            let installed = crate::background::installed_exe();
            if installed.is_file()
                && (wfp_listener_app_id_stale() || verify_paid_listener(existing.port).is_err())
            {
                let mut ports = vec![existing.port];
                let free_port = crate::proxy::port();
                if free_port != existing.port {
                    ports.push(free_port);
                }
                if crate::paid_firewall::refresh_listener_owners(&installed, &ports)
                    .map_err(ApplyError::Other)?
                {
                    crate::dns_forwarder::log_proxy(
                        "обновлены устаревшие правила WFP для службы обхода (сменился том Windows)",
                    );
                    refreshed_wfp_listener = true;
                }
            }
        }
    }
    if !desired.is_empty()
        && (refreshed_wfp_listener
            || crate::background::relay_is_outdated()
            || (!was_ag && want_ag)
            || verify_paid_listener(crate::proxy::paid_port()).is_err()
                && !crate::background::is_running())
    {
        crate::background::enable().map_err(ApplyError::Other)?;
    }
    let port = if next.is_some() {
        crate::proxy::wait_for_our_paid_listener(Duration::from_secs(20)).ok_or_else(|| {
            ApplyError::Other("Локальный прокси PAID не запустился".into())
        })?
    } else {
        crate::proxy::paid_port()
    };
    if !browser_change {
        ensure_antigravity_patched(desired).map_err(ApplyError::Other)?;
    }
    if let Some((scope, apps)) = &hold {
        scope.install_classified(apps, port)?;
    } else if let Some(scope) = next.as_ref().filter(|_| !removes) {
        scope.install_classified(desired, port)?;
    }
    let result = (|| -> Result<(), ApplyError> {
        if let Some(targets) = next.as_ref().filter(|_| !browser_change) {
            if let Some(hub) = targets.hub.as_ref().filter(|hub| {
                !had_ide
                    || reapply
                    || !hub.configured
                    || policy.as_ref().and_then(|state| state.ide_port) != Some(hub.port)
                    || !crate::paid::ide_marker().is_file()
            }) {
                hub.configure().map_err(ApplyError::Other)?;
                for ide in &targets.ides {
                    install_bootstrap(&ide.entry).map_err(ApplyError::Other)?;
                }
                crate::patch_ide::write_atomic(&crate::paid::ide_marker(), IDE_CONFIGURED)
                    .map_err(|error| ApplyError::Other(error.to_string()))?;
            }
        }
        if !browser_change && want_ag && (!was_ag || reapply) {
            let mut settings = crate::settings::Settings::load();
            settings.dns = false;
            settings.local_proxy = false;
            settings.group_proxy = false;
            if !settings.save() {
                return Err(ApplyError::Other(
                    "Не удалось сохранить настройки Antigravity для PAID".into(),
                ));
            }
            crate::dns::remove_dns_nrpt_checked().map_err(ApplyError::Other)?;
            crate::dns::invalidate_cache();
            crate::dns::flush_client_cache();
        }
        configure_app_proxies(&previous, desired, port, reapply)?;
        if had_ide && !desired.contains(&PaidApp::AntigravityIde) {
            crate::paid_ide_hub::restore().map_err(ApplyError::Other)?;
            remove_file_if_exists(&crate::paid::ide_marker()).map_err(ApplyError::Other)?;
        }
        // A stock launch could have opened sockets between the first check and
        // the WFP transaction. Commit alone does not drain pre-existing flows.
        require_closed_chatgpt()?;
        write_apps(desired).map_err(ApplyError::Other)
    })();
    if let Err(error) = result {
        // Keep the kernel blocks until the previous proxy settings are restored.
        let restore = configure_app_proxies(desired, &normalize_apps(&previous), port, reapply)
            .map_err(ApplyError::into_string)
            .and_then(|()| {
                if previous.is_empty() && !desired.is_empty() {
                    if desired.contains(&PaidApp::AntigravityIde) {
                        crate::paid_ide_hub::restore()?;
                        remove_file_if_exists(&crate::paid::ide_marker())?;
                    }
                    clear_kill_switch()
                } else if adds {
                    let (targets, kept) = StrictTargets::find_available(&previous);
                    if kept.is_empty() {
                        clear_kill_switch()
                    } else {
                        targets.install(&kept, port)
                    }
                } else {
                    Ok(())
                }
            });
        return match restore {
            Ok(()) => Err(error),
            Err(restore) => Err(ApplyError::Other(format!(
                "{}. Восстановление прокси приложений: {restore}",
                error.into_string()
            ))),
        };
    }

    if let Some(scope) = next.as_ref().filter(|_| removes) {
        scope.install_classified(desired, port)?;
    } else if next.is_none() {
        clear_kill_switch().map_err(ApplyError::Other)?;
    }
    if !browser_change && reapply && (!previous.is_empty() || !desired.is_empty()) {
        remove_firewall_rules().map_err(ApplyError::Other)?;
    }
    Ok(())
}

fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.to_string()),
    }
}

pub fn start() -> Result<(), String> {
    let current_active = crate::paid::active_apps();
    let enable_web = crate::browser_web::should_enable_paid_in_bulk(&current_active);
    let installs = crate::ops::collect_install_rows_fast();
    let found: Vec<PaidApp> = discover_apps(&installs)
        .into_iter()
        .filter(|row| row.found && row.app.include_in_bulk())
        .map(|row| row.app)
        .collect();
    if found.is_empty() {
        return if enable_web {
            crate::browser_web::set_mode(crate::browser_web::Mode::Paid)
        } else {
            require_admin()?;
            Err("Поддерживаемые приложения для PAID не найдены".into())
        };
    }
    require_admin()?;
    let had_new_apps = found.iter().any(|app| !current_active.contains(app));
    if let Some(warning) = apply_apps_with_report(&found)? {
        crate::dns_forwarder::log_proxy(&warning);
    }
    if enable_web {
        let web_result = if had_new_apps {
            crate::browser_web::enable_paid_verified()
        } else {
            crate::browser_web::set_mode(crate::browser_web::Mode::Paid)
        };
        if let Err(err) = web_result {
            crate::dns_forwarder::log_proxy(&format!("Расширение в браузере: {err}"));
        }
    }
    Ok(())
}

pub fn disable() -> Result<(), String> {
    apply_apps(&[])?;
    crate::browser_web::disable_paid()
}

pub fn clean() -> Result<(), String> {
    crate::browser_web::set_mode(crate::browser_web::Mode::Off)?;
    let _transition = lock_transition()?;
    check_paid_cleanup()?;
    browsers::configure(&[], &[], crate::proxy::paid_port())?;
    if crate::paid::is_app_active(PaidApp::CodexCli) {
        configure_codex_cli(false)?;
    }
    let _ = configure_codex_vscode(false);
    configure_gemini_desktop(false)?;
    claude_proxy_policy("remove", "")?;
    chatgpt_desktop::configure_shortcut(false)?;
    crate::paid_ide_hub::restore()?;
    remove_file_if_exists(&crate::paid::ide_marker())?;
    disable_claude_code()?;
    let _ = crate::endpoint::remove_paid_proxy_env()?;
    let _ = restore_antigravity_foreign_proxy();
    // Keep the kernel blocks through config restoration and publication. If
    // cleanup stops here, the policy file lets a subsequent cleanup finish.
    check_paid_cleanup()?;
    write_apps(&[])?;
    if crate::utils::is_admin() {
        remove_firewall_rules()?;
    }
    let _ = clear_kill_switch()?;
    Ok(())
}

/// Repairs local PAID state (env var, conflicting http.proxy, IDE bootstrap/hub, patches)
/// without elevating or breaking running sessions. Returns short notes on what changed.
pub fn repair_antigravity_paid_state() -> Result<Vec<String>, String> {
    repair_antigravity_paid_state_with(false)
}

/// Repairs local PAID state and, if an active Antigravity 2.0 / IDE install is still
/// running unpatched and locked after an auto-update, closes, patches, and relaunches it.
pub fn recover_antigravity_paid_after_10013() -> Result<Vec<String>, String> {
    repair_antigravity_paid_state_with(true)
}

fn repair_antigravity_paid_state_with(allow_restart: bool) -> Result<Vec<String>, String> {
    if !crate::paid::antigravity_enabled() {
        return Ok(Vec::new());
    }
    let mut notes = backup_and_clear_antigravity_foreign_proxy()?;
    let paid_port = crate::proxy::paid_port();
    let paid_url = crate::proxy::url_at(paid_port);

    if crate::paid::antigravity_env_paid() {
        if matches!(
            crate::endpoint::ensure_paid_proxy_env(&paid_url)?,
            crate::endpoint::Outcome::Applied
        ) {
            notes.push(format!(
                "восстановлена переменная {} = {}",
                crate::endpoint::PROXY_ENV_VAR,
                paid_url
            ));
        }
    }

    if crate::paid::is_app_active(PaidApp::AntigravityIde) {
        if !crate::paid::ide_marker().is_file() {
            crate::patch_ide::write_atomic(&crate::paid::ide_marker(), IDE_CONFIGURED)
                .map_err(|e| e.to_string())?;
            notes.push("восстановлен маркер PAID для Antigravity IDE".into());
        }
        if let Ok(settings) = crate::paid_ide_hub::settings_path() {
            let ides = installations();
            let listeners: Vec<PathBuf> = ides.iter().map(|ide| ide.exe.clone()).collect();
            if let Ok(hub) = crate::paid_ide_hub::Hub::find(settings, listeners) {
                if !hub.configured && hub.configure().is_ok() {
                    notes.push(format!(
                        "восстановлен порт backend Antigravity IDE ({})",
                        hub.port
                    ));
                }
            }
            for ide in &ides {
                if repair_bootstrap(ide.exe.parent().unwrap_or(Path::new(".")))? {
                    notes.push(format!(
                        "восстановлен прокси-загрузчик PAID в {}",
                        crate::utils::mask_path(&ide.entry.display().to_string())
                    ));
                }
            }
        }
    }

    if crate::paid::is_app_active(PaidApp::AntigravityDesktop) && crate::settings::auto_patch_wanted() {
        let _ = crate::launch_guard::arm_shortcut();
    }

    let apps = crate::paid::active_apps();
    if let Err(err) = ensure_antigravity_patched_mode(&apps, false) {
        if !allow_restart {
            notes.push(format!("патч отложен: {err}"));
            return Ok(notes);
        }
        if crate::launch_guard::updater_busy(&crate::watchdog::updater_dirs()).unwrap_or(false) {
            notes.push("обновление Antigravity ещё идёт — автоперезапуск для патча отложен".into());
            return Ok(notes);
        }
        let mut installs = crate::discover_installs_fast();
        installs.extend(crate::settings::manual_paths());
        let mut handled_gui = false;
        for (app, label) in [
            (PaidApp::AntigravityDesktop, "Antigravity 2.0"),
            (PaidApp::AntigravityIde, "Antigravity IDE"),
        ] {
            if !apps.contains(&app) {
                continue;
            }
            for inst in installs.iter().filter(|path| crate::install_label(path) == label) {
                if ensure_antigravity_patched_with(&[app], std::slice::from_ref(inst), false).is_ok() {
                    continue;
                }
                handled_gui = true;
                if !auto_restart_cooldown_ok(inst) {
                    notes.push(format!(
                        "{label}: автоперезапуск для патча на паузе ({})",
                        inst.display()
                    ));
                    continue;
                }
                let exe = match app {
                    PaidApp::AntigravityDesktop => {
                        let p = inst.join("Antigravity.exe");
                        p.is_file().then_some(p)
                    }
                    PaidApp::AntigravityIde => ["Antigravity IDE.exe", "Antigravity.exe"]
                        .iter()
                        .map(|n| inst.join(n))
                        .find(|p| p.is_file()),
                    _ => None,
                };
                let Some(exe) = exe else {
                    notes.push(format!(
                        "{label}: не найден исполняемый файл для перезапуска ({})",
                        inst.display()
                    ));
                    continue;
                };
                crate::dns_forwarder::log_proxy(&format!(
                    "{label}: закрываю после обновления, чтобы применить патч и вернуть PAID"
                ));
                let saved_args = crate::patch_binary::capture_launch_args(&exe);
                crate::patch_binary::quit_app(&exe);
                let targets = crate::patch_binary::binary_targets(inst);
                let started = std::time::Instant::now();
                let deadline = started + Duration::from_secs(8);
                let mut killed_holders = false;
                while std::time::Instant::now() < deadline {
                    let still_open = crate::stale_env::running_processes_with_env()
                        .into_iter()
                        .any(|(_, _, p, _)| p.as_deref().is_some_and(|p| p.starts_with(inst)));
                    let still_locked = targets
                        .iter()
                        .any(|b| crate::patch_binary::is_image_locked(b));
                    if !still_open && !still_locked {
                        break;
                    }
                    if !killed_holders && started.elapsed() >= Duration::from_secs(4) {
                        killed_holders = true;
                        for b in &targets {
                            if crate::patch_binary::is_image_locked(b) {
                                crate::patch_binary::kill_holder(b);
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                let patch_res =
                    ensure_antigravity_patched_with(&[app], std::slice::from_ref(inst), true);
                if app == PaidApp::AntigravityIde {
                    let _ = repair_bootstrap(inst);
                }
                let launch_res = crate::patch_binary::launch_app_with_args(&exe, &saved_args);
                match patch_res {
                    Ok(()) => notes.push(format!(
                        "{label}: патч применён после обновления ({})",
                        inst.display()
                    )),
                    Err(e) => notes.push(format!("{label}: не удалось применить патч: {e}")),
                }
                match launch_res {
                    Ok(()) => notes.push(format!(
                        "{label}: перезапущен для PAID ({})",
                        exe.display()
                    )),
                    Err(e) => notes.push(format!(
                        "{label}: не удалось запустить {}: {e}",
                        exe.display()
                    )),
                }
            }
        }
        if !handled_gui {
            notes.push(format!("патч отложен: {err}"));
        }
    }
    Ok(notes)
}

/// Preflight synchronization at relay startup (and after port moves on reboot).
pub fn preflight_sync(live_paid_port: u16) -> Result<Vec<String>, String> {
    if !crate::paid::antigravity_enabled() {
        return Ok(Vec::new());
    }
    let mut notes = repair_antigravity_paid_state()?;
    let active = crate::paid::active_apps();
    if let Some(policy) = PolicyState::current() {
        if policy.port != live_paid_port {
            notes.push(format!(
                "порт прокси PAID изменился ({} -> {live_paid_port})",
                policy.port
            ));
            if crate::utils::is_admin() {
                if let Ok(targets) = StrictTargets::find(&active) {
                    if let Err(err) = targets.install(&active, live_paid_port) {
                        notes.push(format!("не удалось обновить WFP под новый порт: {err}"));
                    } else {
                        notes.push(format!(
                            "правила WFP перенастроены на порт {live_paid_port}"
                        ));
                    }
                }
            }
        }
    }
    let restart = paid_apps_needing_restart();
    if !restart.is_empty() {
        let has_cli = restart
            .iter()
            .any(|name| matches!(*name, "Antigravity CLI" | "Claude Code" | "Codex CLI"));
        let suffix = if has_cli {
            " (для CLI закройте все окна терминала и откройте заново)"
        } else {
            ""
        };
        notes.push(format!(
            "процессы без параметров PAID требуют перезапуска: {}{suffix}",
            restart.join(", ")
        ));
    }
    Ok(notes)
}

/// Repairs Antigravity PAID configuration and restarts running Antigravity GUI apps cleanly
/// so they immediately inherit `AG_LS_PROXY` / IDE bootstrap.
pub fn restart_paid_antigravity_for_user() -> Result<(Vec<String>, Vec<String>), String> {
    let port = crate::proxy::paid_port();
    let _ = preflight_sync(port);
    let active = crate::paid::active_apps();
    let paid_url = crate::proxy::url_at(port);
    if crate::paid::antigravity_env_paid() {
        crate::endpoint::ensure_paid_proxy_env(&paid_url)?;
    }

    let desktop_active = active.contains(&PaidApp::AntigravityDesktop);
    let ide_active = active.contains(&PaidApp::AntigravityIde);
    let ide_exes: Vec<PathBuf> = if ide_active {
        installations().into_iter().map(|ide| ide.exe).collect()
    } else {
        Vec::new()
    };

    let mut targets_to_relaunch: Vec<(PaidApp, PathBuf)> = Vec::new();
    let mut seen_paths: Vec<PathBuf> = Vec::new();
    let mut unpatched_by_root: HashMap<PathBuf, bool> = HashMap::new();
    let procs = crate::stale_env::running_processes_with_parent_and_env();
    let is_ide_entry = |image: &str, path: &Path| {
        ide_active
            && (image.eq_ignore_ascii_case("Antigravity IDE.exe")
                || ide_exes
                    .iter()
                    .any(|p| p.as_os_str().eq_ignore_ascii_case(path.as_os_str())))
    };
    let ide_pids: std::collections::HashSet<u32> = procs
        .iter()
        .filter(|p| p.path.as_deref().is_some_and(|path| is_ide_entry(&p.image, path)))
        .map(|p| p.pid)
        .collect();
    let desktop_exe_pids: std::collections::HashSet<u32> = procs
        .iter()
        .filter(|p| desktop_active && p.image.eq_ignore_ascii_case("Antigravity.exe"))
        .map(|p| p.pid)
        .collect();
    for p in &procs {
        let Some(path) = p.path.as_deref() else {
            continue;
        };
        let image = p.image.as_str();
        let ag_proxy = crate::stale_env::block_var_value(&p.block, crate::endpoint::PROXY_ENV_VAR);
        let env_matches_port = env_points_to_port(ag_proxy.as_deref(), port);
        let is_ide_proc = is_ide_entry(image, path);
        let is_desktop_proc = desktop_active
            && !is_ide_proc
            && (image.eq_ignore_ascii_case("Antigravity.exe") || is_desktop_language_server(path));
        if is_ide_proc {
            if ide_pids.contains(&p.parent_pid) {
                continue;
            }
            let exe = if path.file_name().is_some_and(|n| {
                n.to_string_lossy().to_ascii_lowercase().starts_with("antigravity")
            }) {
                path.to_path_buf()
            } else {
                continue;
            };
            let root = exe.parent().unwrap_or(Path::new(".")).to_path_buf();
            let install_unpatched = *unpatched_by_root
                .entry(root.clone())
                .or_insert_with(|| install_needs_paid_patch(&root));
            if !should_relaunch_paid_process(env_matches_port, install_unpatched) {
                continue;
            }
            if !seen_paths.iter().any(|p| p.as_os_str().eq_ignore_ascii_case(exe.as_os_str())) {
                seen_paths.push(exe.clone());
                targets_to_relaunch.push((PaidApp::AntigravityIde, exe));
            }
        } else if is_desktop_proc {
            if image.eq_ignore_ascii_case("Antigravity.exe")
                && desktop_exe_pids.contains(&p.parent_pid)
            {
                continue;
            }
            let exe = if is_desktop_language_server(path) {
                path.parent()
                    .and_then(Path::parent)
                    .and_then(Path::parent)
                    .map(|root| root.join("Antigravity.exe"))
                    .filter(|p| p.is_file())
            } else {
                Some(path.to_path_buf())
            };
            if let Some(exe) = exe {
                let root = exe.parent().unwrap_or(Path::new(".")).to_path_buf();
                let install_unpatched = *unpatched_by_root
                    .entry(root.clone())
                    .or_insert_with(|| install_needs_paid_patch(&root));
                if !should_relaunch_paid_process(env_matches_port, install_unpatched) {
                    continue;
                }
                if !seen_paths.iter().any(|p| p.as_os_str().eq_ignore_ascii_case(exe.as_os_str())) {
                    seen_paths.push(exe.clone());
                    targets_to_relaunch.push((PaidApp::AntigravityDesktop, exe));
                }
            }
        }
    }

    let mut restarted = Vec::new();
    for (app, exe) in targets_to_relaunch {
        let saved_args = crate::patch_binary::capture_launch_args(&exe);
        crate::patch_binary::quit_app(&exe);
        let root = exe.parent().unwrap_or(Path::new("."));
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while std::time::Instant::now() < deadline {
            let still_open = crate::stale_env::running_processes_with_env()
                .into_iter()
                .any(|(_, _, p, _)| {
                    p.as_deref().is_some_and(|p| p.starts_with(root))
                });
            if !still_open {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let _ = ensure_antigravity_patched(&[app]);
        if app == PaidApp::AntigravityIde {
            let _ = repair_bootstrap(root);
            let ide_js = root.join(r"resources\app\out\main.js");
            if ide_js.is_file() {
                let _ = crate::patch_ide::repatch_ide_js(&ide_js);
                let _ = repair_bootstrap(root);
            }
        }
        crate::patch_binary::launch_app_with_args(&exe, &saved_args)
            .map_err(|e| format!("{}: {e}", exe.display()))?;
        let label = app.label().to_string();
        if !restarted.contains(&label) {
            restarted.push(label);
        }
    }

    let remaining = paid_apps_needing_restart()
        .into_iter()
        .map(str::to_string)
        .collect();
    Ok((restarted, remaining))
}

const ANTIGRAVITY_WSL_DISTRO_ENV: &str = "ANTIGRAVITY_WSL_DISTRO";

fn parse_wsl_state_distro(json: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(json).ok()?;
    let distro = parsed.get("distro")?.as_str()?.trim();
    (!distro.is_empty()).then(|| distro.to_string())
}

fn remove_wsl_state_at(path: &Path) -> Result<bool, String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("{}: {err}", path.display())),
    }
}

fn antigravity_desktop_wsl_state_path() -> Option<PathBuf> {
    Some(
        PathBuf::from(std::env::var_os("APPDATA")?)
            .join("Antigravity")
            .join("wsl_state.json"),
    )
}

/// Returns the WSL distro name if Antigravity 2.0 Desktop is configured to run
/// its language server inside WSL rather than natively on Windows.
pub fn antigravity_desktop_wsl_distro() -> Option<String> {
    for candidate in [
        std::env::var(ANTIGRAVITY_WSL_DISTRO_ENV).ok(),
        crate::endpoint::current_env_in(ANTIGRAVITY_WSL_DISTRO_ENV, "User"),
        crate::endpoint::current_env_in(ANTIGRAVITY_WSL_DISTRO_ENV, "Machine"),
    ]
    .into_iter()
    .flatten()
    {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let path = antigravity_desktop_wsl_state_path()?;
    let text = fs::read_to_string(path).ok()?;
    parse_wsl_state_distro(&text)
}

fn find_antigravity_desktop_exe() -> Option<PathBuf> {
    for (_, image, path_opt, _) in crate::stale_env::running_processes_with_env() {
        let Some(path) = path_opt else {
            continue;
        };
        if image.eq_ignore_ascii_case("Antigravity.exe")
            && path.parent().is_some_and(|root| crate::install_label(root) == "Antigravity 2.0")
            && path.is_file()
        {
            return Some(path);
        }
    }
    crate::find_all_installs()
        .into_iter()
        .filter(|root| crate::install_label(root) == "Antigravity 2.0")
        .map(|root| root.join("Antigravity.exe"))
        .find(|exe| exe.is_file())
}

/// Clears Antigravity 2.0 Desktop's persisted WSL backend choice and relaunches
/// Antigravity in normal Windows mode so Windows FREE/PAID routing applies.
pub fn switch_antigravity_desktop_to_windows() -> Result<Option<String>, String> {
    let prev = antigravity_desktop_wsl_distro();
    if let Some(state_path) = antigravity_desktop_wsl_state_path() {
        remove_wsl_state_at(&state_path)?;
    }
    if crate::endpoint::current_env_in(ANTIGRAVITY_WSL_DISTRO_ENV, "User").is_some() {
        let _ = crate::endpoint::set_user_env(ANTIGRAVITY_WSL_DISTRO_ENV, None);
    }

    if let Some(exe) = find_antigravity_desktop_exe() {
        let saved_args = crate::patch_binary::capture_launch_args(&exe);
        crate::patch_binary::quit_app(&exe);
        let root = exe.parent().unwrap_or(Path::new("."));
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while std::time::Instant::now() < deadline {
            let still_open = crate::stale_env::running_processes_with_env()
                .into_iter()
                .any(|(_, _, p, _)| p.as_deref().is_some_and(|p| p.starts_with(root)));
            if !still_open {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        if crate::paid::is_app_active(PaidApp::AntigravityDesktop) {
            let port = crate::proxy::paid_port();
            let _ = preflight_sync(port);
            let _ = crate::endpoint::ensure_paid_proxy_env(&crate::proxy::url_at(port));
            let _ = ensure_antigravity_patched(&[PaidApp::AntigravityDesktop]);
        }
        crate::patch_binary::launch_app_with_args(&exe, &saved_args)
            .map_err(|e| format!("{}: {e}", exe.display()))?;
    }

    Ok(prev)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wsl_cli_does_not_claim_windows_antigravity_proxy_scope() {
        assert_eq!(antigravity_proxy_scope(&[PaidApp::AntigravityCliWsl]), (false, false));
        assert!(!is_windows_antigravity(PaidApp::AntigravityCliWsl));
        assert!(PaidApp::AntigravityCliWsl.is_antigravity());
    }

    #[test]
    fn parse_and_remove_desktop_wsl_state() {
        assert_eq!(
            parse_wsl_state_distro(r#"{"distro":"Ubuntu"}"#).as_deref(),
            Some("Ubuntu")
        );
        assert_eq!(
            parse_wsl_state_distro(r#"{"distro":"  Ubuntu-24.04  "}"#).as_deref(),
            Some("Ubuntu-24.04")
        );
        assert_eq!(parse_wsl_state_distro(r#"{"distro":""}"#), None);
        assert_eq!(parse_wsl_state_distro(r#"{"distro":"   "}"#), None);
        assert_eq!(parse_wsl_state_distro(r#"{}"#), None);
        assert_eq!(parse_wsl_state_distro("not json"), None);

        let dir = std::env::temp_dir().join(format!("aiu-wsl-state-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("wsl_state.json");
        fs::write(&file, r#"{"distro":"Ubuntu"}"#).unwrap();
        assert_eq!(remove_wsl_state_at(&file), Ok(true));
        assert!(!file.exists());
        assert_eq!(remove_wsl_state_at(&file), Ok(false));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn elevated_worker_rejects_a_different_windows_account() {
        let current = crate::paid_firewall::current_sid().unwrap();
        assert!(check_worker_user(Some(&current)).is_ok());
        assert!(check_worker_user(Some("unknown initiating account")).is_err());
        assert!(check_worker_user(None).is_ok());
    }

    #[test]
    fn chatgpt_transition_requires_a_verified_exit_on_enable_disable_and_repair() {
        let desktop = [PaidApp::ChatGptDesktop];
        for (previous, desired, refresh) in [
            (&[][..], &desktop[..], false),
            (&desktop[..], &[][..], false),
            (&desktop[..], &desktop[..], true),
        ] {
            assert!(check_chatgpt_transition(previous, desired, refresh, |apps| {
                assert_eq!(apps, &desktop);
                Ok(vec![PaidApp::ChatGptDesktop.label()])
            })
            .is_err());
            assert_eq!(
                check_chatgpt_transition(previous, desired, refresh, |_| {
                    Err("process inspection unavailable".into())
                }),
                Err("process inspection unavailable".into())
            );
            assert!(check_chatgpt_transition(previous, desired, refresh, |_| Ok(vec![])).is_ok());
        }
        let with_claude = [PaidApp::ChatGptDesktop, PaidApp::ClaudeCode];
        check_chatgpt_transition(&desktop, &with_claude, false, |_| {
            panic!("an unchanged protected ChatGPT installation need not exit")
        })
        .unwrap();
    }

    #[test]
    fn legacy_browsers_never_enter_a_new_policy_or_firewall_selection() {
        use PaidApp::*;
        assert_eq!(normalize_apps(&[Chrome, Firefox, CodexCli, Edge]), vec![CodexCli]);
        assert!(normalize_apps(&[Chrome, Edge]).is_empty());
    }

    #[test]
    fn browser_only_switches_never_change_free_gemini_or_unrelated_proxy_settings() {
        use PaidApp::*;
        assert!(browser_only_transition(&[], &[Chrome], true));
        assert!(browser_only_transition(&[Chrome], &[Chrome], true));
        assert!(browser_only_transition(&[Chrome], &[], true));
        assert!(browser_only_transition(&[CodexCli], &[CodexCli, Chrome], false));
        assert!(!browser_only_transition(&[CodexCli], &[CodexCli, Chrome], true));
        assert!(!browser_only_transition(&[GeminiDesktop], &[Chrome], false));
        assert!(!browser_only_transition(&[ClaudeDesktop], &[], false));
        assert!(!browser_only_transition(&[], &[], false));
    }

    #[test]
    fn browser_receipt_needs_the_new_schema_and_installed_programs() {
        let apps = [PaidApp::Chrome];
        let mut policy: PolicyState = serde_json::from_value(serde_json::json!({
            "schema": 4, "apps": ["google-chrome"], "port": crate::proxy::DEFAULT_PAID_PORT
        })).unwrap();
        assert!(!policy.covers(&apps));
        policy.schema = POLICY_SCHEMA;
        assert!(!policy.covers(&apps));
        policy.browser_programs.push("browser.exe".into());
        assert!(policy.covers(&apps));
        assert!(!policy.covers(&[PaidApp::Firefox]));
        assert!(policy.verify_browser_programs(&apps).is_err());
        assert!(policy.verify_browser_programs(&[PaidApp::CodexCli]).is_ok());
        assert!(policy.verify_with_claude(&apps, Vec::new).is_err());
    }

    #[test]
    fn chatgpt_policy_needs_a_paid_port_packages_and_a_kernel_receipt() {
        let apps = [PaidApp::ChatGptDesktop];
        let mut policy: PolicyState = serde_json::from_value(serde_json::json!({
            "schema": POLICY_SCHEMA, "port": crate::proxy::DEFAULT_PAID_PORT,
            "apps": ["chatgpt-desktop"], "chatgpt_packages": ["OpenAI.Codex_example"]
        }))
        .unwrap();
        assert!(!policy.covers(&apps));
        policy.chatgpt_receipt = "installed generation".into();
        assert!(policy.covers(&apps));
        policy.port = crate::proxy::DEFAULT_PORT;
        assert!(!policy.covers(&apps));
        policy.port = crate::proxy::DEFAULT_PAID_PORT;
        policy.chatgpt_packages.clear();
        assert!(!policy.covers(&apps));
    }

    #[test]
    fn chatgpt_deployments_covered_accepts_family_updates_and_rejects_uncovered_targets() {
        let recorded = vec![
            r"c:\program files\windowsapps\openai.codex_26.1215.2850.0_x64__2p2nqsd0c76g0"
                .to_owned(),
            r"daemon=c:\users\u\.codex\packages\app-server-daemon\releases\0.172.0\bin\codex.exe"
                .to_owned(),
            r"daemon=c:\users\u\.codex\packages\app-server-daemon\releases\0.173.0\bin\codex.exe"
                .to_owned(),
        ];
        let mut verified = std::collections::HashSet::new();
        verified.insert("openai.codex_2p2nqsd0c76g0".to_owned());

        // Version bump within verified family + pruned old daemon release => covered.
        let bumped_pkg = [(
            "OpenAI.Codex_2p2nqsd0c76g0",
            r"c:\program files\windowsapps\openai.codex_26.1215.5372.0_x64__2p2nqsd0c76g0"
                .to_owned(),
        )];
        let pruned_daemon = [
            r"daemon=c:\users\u\.codex\packages\app-server-daemon\releases\0.173.0\bin\codex.exe"
                .to_owned(),
        ];
        assert!(chatgpt_deployments_covered(
            &recorded,
            &verified,
            &bumped_pkg,
            &pruned_daemon
        ));

        // Legacy Win10 (no verified families): version bump must fail, exact match passes.
        let empty = std::collections::HashSet::new();
        assert!(!chatgpt_deployments_covered(
            &recorded,
            &empty,
            &bumped_pkg,
            &pruned_daemon
        ));
        let exact_pkg = [(
            "OpenAI.Codex_2p2nqsd0c76g0",
            r"c:\program files\windowsapps\openai.codex_26.1215.2850.0_x64__2p2nqsd0c76g0"
                .to_owned(),
        )];
        assert!(chatgpt_deployments_covered(
            &recorded,
            &empty,
            &exact_pkg,
            &pruned_daemon
        ));

        // New uncovered runtime family => rejected.
        let with_runtime = [
            bumped_pkg[0].clone(),
            (
                "OpenAI.CodexPrimaryRuntime.v26-1_3k8sg7r9htsxt",
                r"c:\program files\windowsapps\openai.codexprimaryruntime.v26-1_26.1.0.0_x64__3k8sg7r9htsxt"
                    .to_owned(),
            ),
        ];
        assert!(!chatgpt_deployments_covered(
            &recorded,
            &verified,
            &with_runtime,
            &pruned_daemon
        ));

        // New uncovered external daemon binary => rejected.
        let new_daemon = [
            r"daemon=c:\users\u\.codex\packages\app-server-daemon\releases\0.174.0\bin\codex.exe"
                .to_owned(),
        ];
        assert!(!chatgpt_deployments_covered(
            &recorded,
            &verified,
            &bumped_pkg,
            &new_daemon
        ));
    }

    #[test]
    #[ignore = "read-only check requires active installed ChatGPT PAID policy"]
    fn live_installed_chatgpt_policy_accepts_updated_package() {
        let policy = PolicyState::current().expect("paid-wfp-state.json must exist");
        let packages = policy
            .verified_chatgpt_packages()
            .expect("installed ChatGPT package should be covered by current WFP policy");
        assert!(
            packages
                .iter()
                .any(|p| chatgpt_desktop::desktop_full_name(&p.full)),
            "expected at least one verified desktop package"
        );
    }

    #[test]
    fn apply_with_chatgpt_fallback_retries_other_apps_and_reports_reason() {
        let both = [PaidApp::AntigravityDesktop, PaidApp::ChatGptDesktop];
        let mut calls = Vec::new();
        let res = apply_with_chatgpt_fallback(&both, |apps| {
            calls.push(apps.to_vec());
            if apps.contains(&PaidApp::ChatGptDesktop) {
                Err(ApplyError::ChatGpt("manifest error".into()))
            } else {
                Ok(())
            }
        });
        assert_eq!(
            res.unwrap().as_deref(),
            Some("ChatGPT Desktop не включён в режим PAID: manifest error")
        );
        assert_eq!(
            calls,
            vec![both.to_vec(), vec![PaidApp::AntigravityDesktop]]
        );

        // ChatGPT alone must fail without retrying empty.
        calls.clear();
        let res = apply_with_chatgpt_fallback(&[PaidApp::ChatGptDesktop], |apps| {
            calls.push(apps.to_vec());
            Err(ApplyError::ChatGpt("manifest error".into()))
        });
        assert_eq!(res.unwrap_err(), "manifest error");
        assert_eq!(calls.len(), 1);

        // Non-ChatGPT error must not drop ChatGPT.
        calls.clear();
        let res = apply_with_chatgpt_fallback(&both, |apps| {
            calls.push(apps.to_vec());
            Err(ApplyError::Other("no license".into()))
        });
        assert_eq!(res.unwrap_err(), "no license");
        assert_eq!(calls.len(), 1);

        // Fallback failure propagates fallback error.
        calls.clear();
        let res = apply_with_chatgpt_fallback(&both, |apps| {
            calls.push(apps.to_vec());
            if apps.contains(&PaidApp::ChatGptDesktop) {
                Err(ApplyError::ChatGpt("manifest error".into()))
            } else {
                Err(ApplyError::Other("ide failed".into()))
            }
        });
        assert_eq!(res.unwrap_err(), "ide failed");
        assert_eq!(calls.len(), 2);

        // ChatGPT absent from desired (e.g. disabling) must not retry.
        calls.clear();
        let res = apply_with_chatgpt_fallback(&[PaidApp::AntigravityDesktop], |apps| {
            calls.push(apps.to_vec());
            Err(ApplyError::ChatGpt("still open".into()))
        });
        assert_eq!(res.unwrap_err(), "still open");
        assert_eq!(calls.len(), 1);

        // Full success returns Ok(None).
        let res = apply_with_chatgpt_fallback(&both, |_| Ok(()));
        assert_eq!(res.unwrap(), None);
    }

    #[test]
    fn codex_profiles_scope_proxy_to_the_command_and_restore_existing_bytes() {
        let script = include_str!("paid_codex.ps1").trim_start_matches('\u{feff}');
        ps(&format!(r##"
$tempDir = [IO.Path]::GetTempPath()
$root = Join-Path $tempDir ('aiu-codex-profile-' + [Guid]::NewGuid().ToString('N'))
$profileDir = Join-Path $root 'WindowsPowerShell'
$file = Join-Path $profileDir 'profile.ps1'
[void][IO.Directory]::CreateDirectory($profileDir)
$original = "# Existing profile`n"
[IO.File]::WriteAllText($file, $original, [Text.Encoding]::Unicode)
$originalBytes = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file))
function Configure([string]$mode) {{
    & {{
        {script}
    }} -Mode $mode -Documents $root
}}
try {{
    Configure 'set'
    $installed = [Convert]::ToBase64String([IO.File]::ReadAllBytes($file))
    Configure 'set'
    if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($file)) -cne $installed) {{ throw 'Hook is not idempotent.' }}
    $env:LOCALAPPDATA = $root
    $env:CODEX_HOME = Join-Path $root '.codex'
    $exeDir = Join-Path $root 'Programs\OpenAI\Codex\bin'
    [void][IO.Directory]::CreateDirectory($exeDir)
    Copy-Item -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Destination (Join-Path $exeDir 'codex.exe')
    $env:Path = "$exeDir;$env:Path"
    $env:HTTPS_PROXY = 'http://original.invalid:80'
    $state = Join-Path $root 'AGUnlocker'
    [void][IO.Directory]::CreateDirectory($state)
    $selection = Join-Path $state 'paid-proxy-enabled'
    [IO.File]::WriteAllText($selection, '{{"version":2,"apps":["codex-cli"]}}')
    [IO.File]::WriteAllText((Join-Path $state 'paid-wfp-state.json'), '{{"port":53130,"apps":["codex-cli"]}}')
    . $file
    $routed = (codex /D /C 'echo %HTTPS_PROXY%').Trim()
    if ($routed -ne 'http://127.0.0.1:53130') {{ throw "Wrong proxy: $routed" }}
    if ($env:HTTPS_PROXY -ne 'http://original.invalid:80') {{ throw 'Parent environment changed.' }}
    Configure 'remove'
    if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($file)) -cne $originalBytes) {{ throw 'Profile did not round-trip.' }}
    Remove-Item -LiteralPath $selection
    $direct = (codex /D /C 'echo %HTTPS_PROXY%').Trim()
    if ($direct -ne 'http://original.invalid:80') {{ throw 'The loaded profile did not restore normal execution.' }}
}} finally {{
    $owned = Get-Item -LiteralPath $root
    if ($owned.Parent.FullName -ne $tempDir.TrimEnd('\') -or $owned.Name -notlike 'aiu-codex-profile-*') {{
        throw 'Unexpected test cleanup path.'
    }}
    Remove-Item -LiteralPath $owned.FullName -Recurse -Force
}}
"##)).unwrap();
    }

    #[test]
    fn claude_proxy_policy_respects_precedence_and_ownership() {
        ps(&format!(
            r#"
$parent = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software', $true)
$fixture = 'AIUnlockerClaudeProxyTest-' + [Guid]::NewGuid().ToString('N')
$base = $parent.CreateSubKey($fixture)
try {{
    $user = $base.CreateSubKey('User')
    $machine = $base.CreateSubKey('Machine')
    function Apply-Policy([string]$mode, [string]$url) {{
        {CLAUDE_MACHINE_POLICY}
        {CLAUDE_PROXY_POLICY}
    }}
    $desired = 'http://127.0.0.1:53130'
    $foreign = 'http://127.0.0.1:18080'
    $path = 'SOFTWARE\Policies\Claude'
    $name = 'egressProxyUrl'
    Apply-Policy 'set' $desired
    $userPolicy = $user.OpenSubKey($path, $true)
    if ($userPolicy.GetValue($name) -ne $desired) {{ throw 'User policy missing.' }}
    Apply-Policy 'remove' ''
    if ($userPolicy.GetValue($name)) {{ throw 'User policy leaked after disable.' }}

    $existing = $machine.CreateSubKey($path)
    $existing.SetValue('disableAutoUpdates', 1)
    $existing.SetValue($name, $foreign)
    $preserved = $false
    try {{ Apply-Policy 'set' $desired }} catch {{
        if ($_.Exception.Message -notlike '*already has a managed proxy*') {{ throw }}
        $preserved = $true
    }}
    if (!$preserved -or $existing.GetValue($name) -ne $foreign) {{ throw 'Foreign policy replaced.' }}
    $existing.DeleteValue($name)
    $existing.SetValue('egressProxyPacUrl', 'http://127.0.0.1:18080/test.pac')
    $pacPreserved = $false
    try {{ Apply-Policy 'set' $desired }} catch {{
        if ($_.Exception.Message -notlike '*already has a managed PAC*') {{ throw }}
        $pacPreserved = $true
    }}
    if (!$pacPreserved) {{ throw 'PAC was ignored.' }}
    $existing.DeleteValue('egressProxyPacUrl')
    Apply-Policy 'set' $desired
    if ($existing.GetValue($name) -ne $desired -or $userPolicy.GetValue($name)) {{ throw 'Machine precedence ignored.' }}
    $existing.SetValue($name, $foreign)
    Apply-Policy 'remove' ''
    if ($existing.GetValue($name) -ne $foreign -or $existing.GetValue('disableAutoUpdates') -ne 1) {{
        throw 'Disable removed a foreign setting.'
    }}
}} finally {{
    $base.Dispose()
    $parent.DeleteSubKeyTree($fixture)
    $parent.Dispose()
}}
"#
        )).expect("isolated Claude policy fixture");
    }

    #[test]
    fn running_script_has_valid_powershell_syntax_and_no_stray_backslashes() {
        let script = build_running_script(&PaidApp::ALL, &[PathBuf::from(r"C:\Apps\Antigravity IDE\Antigravity IDE.exe")]);
        assert!(!script.contains("\\\\\n") && !script.contains(" \\ "));
        let check = format!(
            "$err=$null; [void][System.Management.Automation.Language.Parser]::ParseInput({}, [ref]$null, [ref]$err); if ($err.Count) {{ throw ($err | Out-String) }}",
            quote(&script)
        );
        let output = crate::utils::powershell(&check).expect("powershell runs");
        assert!(
            output.status.success(),
            "PowerShell parse error: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn claude_desktop_discovery_matches_both_package_families() {
        assert!(is_claude_msix_package("Claude_18.19841.1.0_x64__pzs8sxrjxfjjc"));
        assert!(is_claude_msix_package(
            "AnthropicPBC.Claude_2.37337.1.0_x64__fnn82j28hfe8t"
        ));
        assert!(!is_claude_msix_package("Claude_18.19841.1.0_x64__fnn82j28hfe8t"));
        assert!(!is_claude_msix_package("Other.Claude_1.0.0.0_x64__fnn82j28hfe8t"));
    }

    #[test]
    fn claude_desktop_policy_requires_both_package_families() {
        let mut state: PolicyState = serde_json::from_str(&format!(
            r#"{{"schema":{POLICY_SCHEMA},"port":53130,"apps":["claude-desktop"]}}"#
        ))
        .unwrap();
        let apps = [PaidApp::ClaudeDesktop];
        assert!(!state.covers(&apps));
        state.package_families.push(CLAUDE_FAMILIES[0].into());
        assert!(!state.covers(&apps));
        state.package_families.push(CLAUDE_FAMILIES[1].into());
        assert!(state.covers(&apps));
        assert!(state.verify_with_claude(&apps, || vec!["msix:a".into()]).is_err());
        state.claude_deployments = vec!["msix:a".into()];
        assert!(state.verify_with_claude(&apps, || vec!["msix:a".into()]).is_ok());
        assert!(state
            .verify_with_claude(&apps, || vec!["msix:a".into(), "msix:b".into()])
            .is_err());
        assert!(state.covers(&apps));
    }

    #[test]
    #[ignore = "requires an installed Claude Desktop MSIX"]
    fn live_claude_desktop_discovery_finds_protection_targets() {
        let discovered = discover_msix_packages();
        assert!(discovered.claude.is_some());
        let exes = claude_msix_exes().unwrap();
        let targets = StrictTargets::find(&[PaidApp::ClaudeDesktop]).unwrap();
        assert_eq!(targets.packages, CLAUDE_FAMILIES);
        for exe in exes {
            let key = canonical_dedup_key(&exe);
            assert!(targets.programs.iter().any(|path| canonical_dedup_key(path) == key));
        }
        crate::paid_firewall::verify_app_ids(&targets.programs).expect("FwpmGetAppIdFromFileName0");
    }

    #[test]
    fn claude_code_discovery_skips_shims_and_desktop_executables() {
        let dir = std::env::temp_dir().join(format!("ag_claude_discovery_{}", std::process::id()));
        let shim = dir.join(r"npm\claude.cmd");
        let store = dir.join(r"WindowsApps\Claude\app\Claude.exe");
        let desktop = dir.join(r"AnthropicClaude\app-1\Claude.exe");
        let cli = dir.join(r".local\bin\claude.exe");
        for file in [&shim, &store, &desktop, &cli] {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, []).unwrap();
        }

        let unsupported = [shim, store, desktop];
        let only_unsupported = find_claude_code_exe(unsupported.clone());
        let with_cli = find_claude_code_exe(unsupported.into_iter().chain([cli.clone()]));
        fs::remove_dir_all(dir).unwrap();

        assert_eq!(only_unsupported, None);
        assert_eq!(with_cli, Some(cli));
    }

    #[test]
    fn claude_desktop_installer_and_code_bins_discovery_covers_store_installer_and_code_mode() {
        let dir = std::env::temp_dir().join(format!("ag_claude_desktop_code_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let local = dir.join(r"AppData\Local");
        let roaming = dir.join(r"AppData\Roaming");
        let pf = dir.join("ProgramFiles");

        let squirrel_stub = local.join(r"AnthropicClaude\Claude.exe");
        let squirrel_app_exe = local.join(r"AnthropicClaude\app-1.2.3\Claude.exe");
        let squirrel_cowork = local.join(r"AnthropicClaude\app-1.2.3\resources\cowork-svc.exe");
        let code_roaming = roaming.join(r"Claude\claude-code\2.1.335\b4d854cb6e07\claude.exe");
        let code_data = local.join(r"Claude-Data\claude_pzs8sxrjxfjjc\claude-code\2.1.325\806e0a45e6f5\claude.exe");
        let code_msix_cache = local.join(r"Packages\AnthropicPBC.Claude_fnn82j28hfe8t\LocalCache\Roaming\Claude\claude-code\2.1.335\abc\claude.exe");
        let unrelated_session = roaming.join(r"Claude\claude-code-sessions\evil.exe");
        let standalone_cli = dir.join(r".local\bin\claude.exe");

        for file in [
            &squirrel_stub,
            &squirrel_app_exe,
            &squirrel_cowork,
            &code_roaming,
            &code_data,
            &code_msix_cache,
            &unrelated_session,
            &standalone_cli,
        ] {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, []).unwrap();
        }

        let roots = claude_desktop_installer_roots_in(Some(&local), Some(&pf));
        assert_eq!(roots, vec![local.join("AnthropicClaude")]);

        let bins = claude_desktop_code_bins_in(Some(&roaming), Some(&local));
        assert!(bins.contains(&code_roaming));
        assert!(bins.contains(&code_data));
        assert!(bins.contains(&code_msix_cache));
        assert!(!bins.contains(&unrelated_session));

        assert!(is_claude_desktop_image(&squirrel_app_exe));
        assert!(is_claude_desktop_image(&squirrel_cowork));
        assert!(is_claude_desktop_image_in(&code_roaming, Some(&roaming), Some(&local)));
        assert!(is_claude_desktop_image(&code_roaming));
        assert!(is_claude_desktop_image(&code_data));
        assert!(is_claude_desktop_image(&code_msix_cache));
        assert!(!is_claude_desktop_image(&standalone_cli));

        assert!(!is_claude_code_image(&code_roaming));
        assert!(!is_claude_code_image(&code_data));
        assert!(!is_claude_code_image(&code_msix_cache));
        assert!(is_claude_code_image(&standalone_cli));
        assert!(!is_standalone_claude_code_exe_in(&code_roaming, Some(&roaming), Some(&local)));

        let make_block = |entries: &[&str]| -> Vec<u16> {
            let mut out = Vec::new();
            for e in entries {
                out.extend(e.encode_utf16());
                out.push(0);
            }
            out.push(0);
            out
        };
        let local_tmp = dir.join("empty_local");
        let procs_code_no_proxy = vec![crate::stale_env::ProcessEnv {
            pid: 100,
            parent_pid: 1,
            image: "claude.exe".into(),
            path: Some(code_roaming.clone()),
            block: make_block(&["PATH=C:\\Windows"]),
        }];
        assert_eq!(
            apps_needing_restart_from(
                &[PaidApp::ClaudeDesktop, PaidApp::ClaudeCode],
                &procs_code_no_proxy,
                53130,
                53129,
                Some(&local_tmp),
            ),
            vec!["Claude Desktop"]
        );

        let procs_code_ok = vec![crate::stale_env::ProcessEnv {
            pid: 101,
            parent_pid: 1,
            image: "claude.exe".into(),
            path: Some(code_roaming),
            block: make_block(&["HTTPS_PROXY=http://127.0.0.1:53130"]),
        }];
        assert!(apps_needing_restart_from(
            &[PaidApp::ClaudeDesktop],
            &procs_code_ok,
            53130,
            53129,
            Some(&local_tmp),
        )
        .is_empty());

        let running_script = build_running_script(&[PaidApp::ClaudeCode, PaidApp::ClaudeDesktop], &[]);
        assert!(running_script.contains("*\\AppData\\Roaming\\Claude\\*"));
        assert!(running_script.contains("*\\AppData\\Local\\Claude-Data\\*"));

        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn claude_code_proxy_enable_and_restore_preserves_other_settings() {
        let dir = std::env::temp_dir().join(format!("ag_claude_paid_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let settings = dir.join("settings.json");
        let backup = dir.join("backup.json");
        fs::write(
            &settings,
            r#"{
  "theme": "dark",
  "env": {
    "CUSTOM_FLAG": "keep",
    "HTTPS_PROXY": "http://127.0.0.1:8888"
  }
}"#,
        )
        .unwrap();

        enable_claude_code_at(&settings, &backup, "http://127.0.0.1:53130").unwrap();
        let enabled: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(enabled["theme"], "dark");
        assert_eq!(enabled["env"]["CUSTOM_FLAG"], "keep");
        assert_eq!(enabled["env"]["HTTP_PROXY"], "http://127.0.0.1:53130");
        assert_eq!(enabled["env"]["HTTPS_PROXY"], "http://127.0.0.1:53130");
        assert_eq!(enabled["env"]["NO_PROXY"], "localhost,127.0.0.1,::1");

        disable_claude_code_at(&settings, &backup).unwrap();
        let restored: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(restored["theme"], "dark");
        assert_eq!(restored["env"]["CUSTOM_FLAG"], "keep");
        assert!(restored["env"].get("HTTP_PROXY").is_none());
        assert_eq!(restored["env"]["HTTPS_PROXY"], "http://127.0.0.1:8888");
        assert!(restored["env"].get("NO_PROXY").is_none());
        assert!(!backup.exists());

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn clean_ps_error_strips_stack_trace_and_translates_firewall_message() {
        let raw = "AI Unlocker could not change paid routing.\r\nAt line:1 char:300\r\n+ ... de -ne 0) { throw ...\r\n+                 ~~~\r\n    + CategoryInfo          : OperationStopped\r\n";
        let status = std::process::Command::new("cmd")
            .args(["/c", "exit 1"])
            .status()
            .unwrap();
        assert_eq!(
            clean_ps_error(raw, status),
            "AI Unlocker could not change paid routing."
        );
        let fw = "Enable Windows Firewall for all profiles before enabling paid routing.\r\nстрока:1 символ:1\r\n";
        assert_eq!(
            clean_ps_error(fw, status),
            "Включите брандмауэр Windows для всех профилей перед включением PAID."
        );
        assert!(clean_ps_error("", status).contains("Настройка Windows завершилась со статусом"));
    }

    #[test]
    fn codex_profile_restarts_stale_daemon_with_paid_proxy_once() {
        let script = include_str!("paid_codex.ps1").trim_start_matches('\u{feff}');
        ps(&format!(r##"
$tempDir = [IO.Path]::GetTempPath()
$root = Join-Path $tempDir ('aiu-codex-daemon-' + [Guid]::NewGuid().ToString('N'))
$profileDir = Join-Path $root 'WindowsPowerShell'
$file = Join-Path $profileDir 'profile.ps1'
[void][IO.Directory]::CreateDirectory($profileDir)
& {{
    {script}
}} -Mode 'set' -Documents $root
try {{
    $env:LOCALAPPDATA = $root
    $env:CODEX_HOME = Join-Path $root '.codex'
    $exeDir = Join-Path $root 'Programs\OpenAI\Codex\bin'
    [void][IO.Directory]::CreateDirectory($exeDir)
    $fakeExe = Join-Path $exeDir 'codex.exe'
    $logFile = Join-Path $root 'invocations.log'
    $env:AIU_TEST_LOG = $logFile
    Add-Type -OutputAssembly $fakeExe -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.IO;
public static class Program {{
    public static void Main(string[] args) {{
        var log = Environment.GetEnvironmentVariable("AIU_TEST_LOG");
        var proxy = Environment.GetEnvironmentVariable("HTTPS_PROXY") ?? "";
        File.AppendAllText(log, proxy + "|" + string.Join(" ", args) + Environment.NewLine);
    }}
}}
'@
    $state = Join-Path $root 'AGUnlocker'
    [void][IO.Directory]::CreateDirectory($state)
    [IO.File]::WriteAllText((Join-Path $state 'paid-proxy-enabled'), '{{"version":2,"apps":["codex-cli"]}}')
    $policyPath = Join-Path $state 'paid-wfp-state.json'
    [IO.File]::WriteAllText($policyPath, '{{"schema":2,"port":53130,"apps":["codex-cli"]}}')
    $daemonDir = Join-Path $env:CODEX_HOME 'app-server-daemon'
    [void][IO.Directory]::CreateDirectory($daemonDir)
    $pidFile = Join-Path $daemonDir 'daemon.pid'
    [IO.File]::WriteAllText($pidFile, '{{"pid":1}}')
    (Get-Item -LiteralPath $pidFile).LastWriteTimeUtc = (Get-Item -LiteralPath $policyPath).LastWriteTimeUtc.AddSeconds(-10)

    . $file
    codex hello
    codex world
    $lines = Get-Content -LiteralPath $logFile
    if ($lines.Count -ne 3) {{ throw "Expected 3 invocations, got $($lines.Count): $($lines -join '; ')" }}
    if ($lines[0] -ne 'http://127.0.0.1:53130|app-server daemon restart') {{ throw "Unexpected first call: $($lines[0])" }}
    if ($lines[1] -ne 'http://127.0.0.1:53130|hello') {{ throw "Unexpected second call: $($lines[1])" }}
    if ($lines[2] -ne 'http://127.0.0.1:53130|world') {{ throw "Unexpected third call: $($lines[2])" }}
}} finally {{
    $owned = Get-Item -LiteralPath $root
    if ($owned.Parent.FullName -ne $tempDir.TrimEnd('\') -or $owned.Name -notlike 'aiu-codex-daemon-*') {{
        throw 'Unexpected test cleanup path.'
    }}
    Remove-Item -LiteralPath $owned.FullName -Recurse -Force
}}
"##)).unwrap();
    }

    #[test]
    fn codex_cli_targets_and_image_matching_cover_daemon_and_exec_server() {
        let root = std::env::temp_dir().join(format!("ag_codex_targets_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let local = root.join("Local");
        let home = root.join("Home");

        let cli_bin = local.join(r"Programs\OpenAI\Codex\bin");
        let standalone_rel = home.join(r".codex\packages\standalone\releases\0.172.0");
        let daemon_rel = home.join(r".codex\packages\app-server-daemon\releases\0.172.0");
        for dir in [
            cli_bin.clone(),
            standalone_rel.join("bin"),
            standalone_rel.join(r"codex-resources\voice\bin"),
            standalone_rel.join("codex-path"),
            daemon_rel.join("bin"),
            daemon_rel.join(r"codex-resources\voice\bin"),
            daemon_rel.join("codex-resources"),
        ] {
            fs::create_dir_all(&dir).unwrap();
        }
        let expected_names = [
            cli_bin.join("codex.exe"),
            standalone_rel.join(r"bin\codex.exe"),
            standalone_rel.join(r"bin\codex-exec-server.exe"),
            standalone_rel.join(r"bin\codex-code-mode-host.exe"),
            standalone_rel.join(r"codex-resources\voice\bin\codex-voice-host.exe"),
            daemon_rel.join(r"bin\codex.exe"),
            daemon_rel.join(r"bin\codex-exec-server.exe"),
            daemon_rel.join(r"bin\codex-code-mode-host.exe"),
            daemon_rel.join(r"codex-resources\voice\bin\codex-voice-host.exe"),
        ];
        for path in &expected_names {
            fs::write(path, b"mz").unwrap();
        }
        for ignored in [
            standalone_rel.join(r"codex-path\rg.exe"),
            daemon_rel.join(r"codex-resources\codex-command-runner.exe"),
        ] {
            fs::write(ignored, b"mz").unwrap();
        }

        let found = codex_cli_targets_in(Some(&local), Some(&home));
        assert_eq!(found.len(), expected_names.len(), "{found:?}");
        for path in &expected_names {
            assert!(found.contains(path), "missing {}", path.display());
            assert!(
                is_codex_cli_image_in(path, Some(&local), Some(&home)),
                "image check failed for {}",
                path.display()
            );
        }
        assert!(!is_codex_cli_image_in(
            Path::new(r"C:\Program Files\WindowsApps\OpenAI.Codex_1.0\app\resources\codex.exe"),
            Some(&local),
            Some(&home),
        ));
        assert!(!is_codex_cli_image_in(
            &daemon_rel.join(r"codex-resources\codex-command-runner.exe"),
            Some(&local),
            Some(&home),
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn find_codex_cli_in_finds_standalone_npm_and_path() {
        let root = std::env::temp_dir().join(format!("ag_codex_find_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let local = root.join("Local");
        let appdata = root.join("Roaming");
        let home = root.join("Home");
        let extra_path = root.join("ExtraPath");
        fs::create_dir_all(&local).unwrap();
        fs::create_dir_all(appdata.join("npm")).unwrap();
        fs::create_dir_all(home.join(r".codex\packages\standalone\current\bin")).unwrap();
        fs::create_dir_all(&extra_path).unwrap();

        let standalone_exe = home.join(r".codex\packages\standalone\current\bin\codex.exe");
        fs::write(&standalone_exe, b"mz").unwrap();
        assert_eq!(
            find_codex_cli_in(Some(&local), Some(&appdata), Some(&home), None),
            Some(standalone_exe.clone())
        );
        fs::remove_file(&standalone_exe).unwrap();

        let npm_cmd = appdata.join(r"npm\codex.cmd");
        fs::write(&npm_cmd, b"@echo off").unwrap();
        assert_eq!(
            find_codex_cli_in(Some(&local), Some(&appdata), Some(&home), None),
            Some(npm_cmd.clone())
        );
        fs::remove_file(&npm_cmd).unwrap();

        let path_exe = extra_path.join("codex.exe");
        fs::write(&path_exe, b"mz").unwrap();
        let path_env = std::env::join_paths([&extra_path]).unwrap();
        assert_eq!(
            find_codex_cli_in(Some(&local), Some(&appdata), Some(&home), Some(&path_env)),
            Some(path_exe)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_codex_policy_does_not_cover_codex_cli() {
        let legacy_policy = PolicyState {
            schema: 0,
            port: 53130,
            apps: vec!["codex-cli".into()],
            ide_port: None,
            package_families: Vec::new(),
            chatgpt_packages: Vec::new(),
            chatgpt_receipt: String::new(),
            claude_deployments: Vec::new(),
            browser_programs: Vec::new(),
            allow_plugin_direct: false,
            relay_app_id: String::new(),
        };
        assert!(!legacy_policy.covers(&[PaidApp::CodexCli]));
        let schema3_policy = PolicyState {
            schema: 3,
            ..legacy_policy
        };
        assert!(schema3_policy.covers(&[PaidApp::CodexCli]));
        let relaxed_policy = PolicyState {
            schema: POLICY_SCHEMA,
            allow_plugin_direct: true,
            ..schema3_policy
        };
        assert!(!relaxed_policy.covers(&[PaidApp::CodexCli]));
        let current_policy = PolicyState {
            schema: POLICY_SCHEMA,
            allow_plugin_direct: false,
            ..relaxed_policy
        };
        assert!(current_policy.covers(&[PaidApp::CodexCli]));
    }

    #[test]
    fn relay_app_id_mismatch_is_detected_and_diagnoses_10013() {
        let mut policy = PolicyState {
            schema: POLICY_SCHEMA,
            port: 53130,
            apps: vec!["antigravity-desktop".into(), "codex-cli".into()],
            ide_port: None,
            package_families: Vec::new(),
            chatgpt_packages: Vec::new(),
            chatgpt_receipt: String::new(),
            claude_deployments: Vec::new(),
            browser_programs: Vec::new(),
            allow_plugin_direct: false,
            relay_app_id: String::new(),
        };
        let apps = [PaidApp::AntigravityDesktop, PaidApp::CodexCli];
        let vol3 = r"\device\harddiskvolume3\programdata\agunlocker\ag_dns.exe";
        let vol4 = r"\device\harddiskvolume4\programdata\agunlocker\ag_dns.exe";

        assert!(policy.relay_app_id_matches(Some(vol3)));
        assert_eq!(
            diagnose_wfp_listener_block_with(Some(&policy), 53130, 53129, Some(vol3)),
            WfpBlockDiagnosis::LegacyPolicyOnPort
        );
        assert_eq!(
            diagnose_wfp_listener_block_with(Some(&policy), 53129, 53129, Some(vol3)),
            WfpBlockDiagnosis::LegacyPolicyOnPort
        );
        assert_eq!(
            diagnose_wfp_listener_block_with(Some(&policy), 53128, 53129, Some(vol3)),
            WfpBlockDiagnosis::None
        );

        policy.relay_app_id = vol4.into();
        assert!(policy.relay_app_id_matches(Some(
            r"\Device\HarddiskVolume4\ProgramData\AGUnlocker\ag_dns.exe"
        )));
        assert!(!policy.relay_app_id_matches(Some(vol3)));
        assert!(!policy.relay_app_id_matches(None));

        assert_eq!(
            diagnose_wfp_listener_block_with(Some(&policy), 53130, 53129, Some(vol4)),
            WfpBlockDiagnosis::None
        );
        assert_eq!(
            diagnose_wfp_listener_block_with(Some(&policy), 53130, 53129, Some(vol3)),
            WfpBlockDiagnosis::StaleAppId
        );
        assert_eq!(
            diagnose_wfp_listener_block_with(Some(&policy), 53129, 53129, Some(vol3)),
            WfpBlockDiagnosis::StaleAppId
        );
        assert_eq!(
            diagnose_wfp_listener_block_with(None, 53130, 53129, Some(vol3)),
            WfpBlockDiagnosis::None
        );

        assert!(policy
            .verify_with(&apps, Vec::new, || Some(vol4.into()))
            .is_ok());
        let err = policy
            .verify_with(&apps, Vec::new, || Some(vol3.into()))
            .unwrap_err();
        assert!(err.contains("номер тома Windows"), "{err}");
    }

    #[test]
    #[ignore = "requires administrator rights and installed Codex CLI"]
    fn live_codex_cli_targets_register_in_wfp() {
        let targets = codex_cli_targets();
        assert!(!targets.is_empty(), "no Codex CLI targets found");
        let has_daemon = targets.iter().any(|p| {
            p.to_string_lossy()
                .to_ascii_lowercase()
                .contains("app-server-daemon")
                && p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("codex.exe"))
        });
        let has_exec = targets
            .iter()
            .any(|p| p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("codex-exec-server.exe")));
        assert!(has_daemon, "missing app-server-daemon codex.exe in {targets:?}");
        assert!(has_exec, "missing codex-exec-server.exe in {targets:?}");
        crate::paid_firewall::verify_app_ids(&targets).expect("FwpmGetAppIdFromFileName0");
    }

    #[test]
    fn elevated_worker_script_has_valid_powershell_syntax() {
        let script = build_elevated_worker_script(
            Path::new(r"C:\Apps\AI Unlocker\ag_unlocker.exe"),
            r#"--set-paid-apps antigravity-desktop "C:\Users\Test\AppData\Local\AGUnlocker\paid-worker.err""#,
        );
        let check = format!(
            "$err=$null; [void][System.Management.Automation.Language.Parser]::ParseInput({}, [ref]$null, [ref]$err); if ($err.Count) {{ throw ($err | Out-String) }}",
            quote(&script)
        );
        let output = crate::utils::powershell(&check).expect("powershell runs");
        assert!(
            output.status.success(),
            "PowerShell parse error: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn original_source_handles_lf_crlf_and_missing_end_marker() {
        let body = "/*! original */\nconsole.log('ok');\r\n";
        assert_eq!(original_source(body).unwrap(), body);

        let lf = format!("{BOOTSTRAP}{body}");
        assert_eq!(original_source(&lf).unwrap(), body);

        let crlf_bootstrap = BOOTSTRAP.replace('\n', "\r\n");
        let crlf = format!("{crlf_bootstrap}{body}");
        assert_eq!(original_source(&crlf).unwrap(), body);

        let broken = format!("{BOOTSTRAP_START}\r\nconsole.log('corrupt');\r\n");
        assert!(original_source(&broken).is_err());

        let missing_newline = format!("{BOOTSTRAP_START}\n{BOOTSTRAP_END_MARKER}console.log(1);");
        assert!(original_source(&missing_newline).is_err());
    }

    #[test]
    fn install_and_remove_bootstrap_handle_crlf_headers() {
        let dir = std::env::temp_dir().join(format!("ag_paid_bootstrap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let entry = dir.join("main.js");
        let body = "/*!--------------------------------------------------------*/\r\nconsole.log('ide');\r\n";
        let crlf_bootstrap = BOOTSTRAP.replace('\n', "\r\n");
        fs::write(&entry, format!("{crlf_bootstrap}{body}")).unwrap();

        install_bootstrap(&entry).unwrap();
        let updated = fs::read_to_string(&entry).unwrap();
        assert_eq!(updated, format!("{BOOTSTRAP}{body}"));

        assert!(remove_bootstrap(&entry, &updated).unwrap());
        assert_eq!(fs::read_to_string(&entry).unwrap(), body);

        fs::write(&entry, format!("{crlf_bootstrap}{body}")).unwrap();
        let crlf_content = fs::read_to_string(&entry).unwrap();
        assert!(remove_bootstrap(&entry, &crlf_content).unwrap());
        assert_eq!(fs::read_to_string(&entry).unwrap(), body);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apps_needing_restart_from_detects_missing_or_wrong_proxy_env() {
        let make_block = |entries: &[&str]| -> Vec<u16> {
            let mut out = Vec::new();
            for e in entries {
                out.extend(e.encode_utf16());
                out.push(0);
            }
            out.push(0);
            out
        };
        let proc_env = |pid: u32, parent_pid: u32, image: &str, path: PathBuf, entries: &[&str]| {
            crate::stale_env::ProcessEnv {
                pid,
                parent_pid,
                image: image.into(),
                path: Some(path),
                block: make_block(entries),
            }
        };
        let ag_exe = PathBuf::from(r"C:\Apps\Antigravity\Antigravity.exe");
        let ls_path = PathBuf::from(r"C:\Apps\Antigravity\resources\bin\language_server.exe");
        let agy_path = PathBuf::from(r"C:\Users\U\.gemini\bin\agy.exe");

        // Electron Antigravity.exe without AG_LS_PROXY does NOT trigger restart;
        // Desktop with FREE port 53129 does NOT need restart; language_server.exe with no AG_LS_PROXY DOES.
        let procs_free = vec![
            proc_env(1, 100, "Antigravity.exe", ag_exe, &["PATH=C:\\Windows"]),
            proc_env(
                2,
                1,
                "language_server.exe",
                ls_path.clone(),
                &["AG_LS_PROXY=http://127.0.0.1:53129"],
            ),
        ];
        let local = PathBuf::from(r"C:\Users\U\AppData\Local");
        assert!(apps_needing_restart_from(
            &[PaidApp::AntigravityDesktop],
            &procs_free,
            53130,
            53129,
            Some(&local),
        )
        .is_empty());

        let procs_free_cli = vec![proc_env(
            3,
            100,
            "agy.exe",
            agy_path.clone(),
            &["AG_LS_PROXY=http://127.0.0.1:53129"],
        )];
        assert!(apps_needing_restart_from(
            &[PaidApp::AntigravityCli],
            &procs_free_cli,
            53130,
            53129,
            Some(&local),
        )
        .is_empty());

        let procs_missing = vec![
            proc_env(4, 1, "language_server.exe", ls_path, &["PATH=C:\\Windows"]),
            proc_env(5, 100, "agy.exe", agy_path, &["PATH=C:\\Windows"]),
        ];
        assert_eq!(
            apps_needing_restart_from(
                &[PaidApp::AntigravityDesktop, PaidApp::AntigravityCli],
                &procs_missing,
                53130,
                53129,
                Some(&local),
            ),
            vec!["Antigravity 2.0", "Antigravity CLI"]
        );

        let codex_daemon = PathBuf::from(
            r"C:\Users\U\.codex\packages\app-server-daemon\releases\0.173.0\bin\codex.exe",
        );
        let codex_temp = PathBuf::from(
            r"C:\Users\U\AppData\Local\Temp\unlocker-codex-network-4gym4ll7\Local\Programs\OpenAI\Codex\bin\codex.exe",
        );
        let codex_cli = local.join(r"Programs\OpenAI\Codex\bin\codex.exe");
        let procs_daemon_and_temp = vec![
            proc_env(6, 100, "codex.exe", codex_daemon, &["PATH=C:\\Windows"]),
            proc_env(7, 100, "codex.exe", codex_temp, &["PATH=C:\\Windows"]),
        ];
        assert!(apps_needing_restart_from(
            &[PaidApp::CodexCli],
            &procs_daemon_and_temp,
            53130,
            53129,
            Some(&local),
        )
        .is_empty());

        let procs_codex_no_proxy = vec![proc_env(
            8,
            100,
            "codex.exe",
            codex_cli.clone(),
            &["PATH=C:\\Windows"],
        )];
        assert_eq!(
            apps_needing_restart_from(
                &[PaidApp::CodexCli],
                &procs_codex_no_proxy,
                53130,
                53129,
                Some(&local),
            ),
            vec!["Codex CLI"]
        );

        let procs_codex_ok = vec![proc_env(
            9,
            100,
            "codex.exe",
            codex_cli,
            &["HTTPS_PROXY=http://127.0.0.1:53130"],
        )];
        assert!(apps_needing_restart_from(
            &[PaidApp::CodexCli],
            &procs_codex_ok,
            53130,
            53129,
            Some(&local),
        )
        .is_empty());

        let claude_desktop_msix = PathBuf::from(
            r"C:\Program Files\WindowsApps\Claude_5.11492.5.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
        );
        let claude_desktop_squirrel =
            PathBuf::from(r"C:\Users\Test\AppData\Local\AnthropicClaude\app-0.7\claude.exe");
        let claude_code_cli = PathBuf::from(r"C:\Users\Test\.local\bin\claude.exe");

        let procs_claude_desktop = vec![
            proc_env(10, 100, "claude.exe", claude_desktop_msix, &["PATH=C:\\Windows"]),
            proc_env(11, 100, "claude.exe", claude_desktop_squirrel, &["PATH=C:\\Windows"]),
        ];
        assert!(apps_needing_restart_from(
            &[PaidApp::ClaudeCode],
            &procs_claude_desktop,
            53130,
            53129,
            Some(&local),
        )
        .is_empty());

        let procs_claude_code_no_proxy = vec![proc_env(
            12,
            100,
            "claude.exe",
            claude_code_cli.clone(),
            &["PATH=C:\\Windows"],
        )];
        assert_eq!(
            apps_needing_restart_from(
                &[PaidApp::ClaudeCode],
                &procs_claude_code_no_proxy,
                53130,
                53129,
                Some(&local),
            ),
            vec!["Claude Code"]
        );

        let procs_claude_code_ok = vec![proc_env(
            13,
            100,
            "claude.exe",
            claude_code_cli,
            &["HTTPS_PROXY=http://127.0.0.1:53130"],
        )];
        assert!(apps_needing_restart_from(
            &[PaidApp::ClaudeCode],
            &procs_claude_code_ok,
            53130,
            53129,
            Some(&local),
        )
        .is_empty());
    }

    #[test]
    fn apps_needing_restart_ignores_sandboxed_ide_renderer_children() {
        let make_block = |entries: &[&str]| -> Vec<u16> {
            let mut out = Vec::new();
            for e in entries {
                out.extend(e.encode_utf16());
                out.push(0);
            }
            out.push(0);
            out
        };
        let proc_env = |pid: u32, parent_pid: u32, image: &str, path: PathBuf, entries: &[&str]| {
            crate::stale_env::ProcessEnv {
                pid,
                parent_pid,
                image: image.into(),
                path: Some(path),
                block: make_block(entries),
            }
        };
        let ide_exe = PathBuf::from(
            r"C:\Users\U\AppData\Local\Programs\Antigravity IDE\Antigravity IDE.exe",
        );
        let agy_exe = PathBuf::from(r"C:\Users\U\.gemini\bin\agy.exe");
        let local = PathBuf::from(r"C:\Users\U\AppData\Local");

        // Case 1: Root IDE and agy.exe carry PAID port, 3 sandboxed renderers have no AG_LS_PROXY.
        let procs_healthy = vec![
            proc_env(8368, 14808, "Antigravity IDE.exe", ide_exe.clone(), &["AG_LS_PROXY=http://127.0.0.1:53130"]),
            proc_env(1152, 8368, "Antigravity IDE.exe", ide_exe.clone(), &["PATH=C:\\Windows"]),
            proc_env(20180, 8368, "Antigravity IDE.exe", ide_exe.clone(), &["PATH=C:\\Windows"]),
            proc_env(11864, 8368, "Antigravity IDE.exe", ide_exe.clone(), &["PATH=C:\\Windows"]),
            proc_env(26880, 23908, "agy.exe", agy_exe, &["AG_LS_PROXY=http://127.0.0.1:53130"]),
        ];
        assert!(apps_needing_restart_from(
            &[PaidApp::AntigravityIde],
            &procs_healthy,
            53130,
            53129,
            Some(&local),
        )
        .is_empty());

        // Case 2: Root IDE missing AG_LS_PROXY.
        let procs_stale_missing = vec![
            proc_env(8368, 14808, "Antigravity IDE.exe", ide_exe.clone(), &["PATH=C:\\Windows"]),
            proc_env(1152, 8368, "Antigravity IDE.exe", ide_exe.clone(), &["PATH=C:\\Windows"]),
        ];
        assert_eq!(
            apps_needing_restart_from(
                &[PaidApp::AntigravityIde],
                &procs_stale_missing,
                53130,
                53129,
                Some(&local),
            ),
            vec!["Antigravity IDE"]
        );

        // Case 3: Root IDE still pointing at FREE port 53129.
        let procs_stale_free = vec![proc_env(
            8368,
            14808,
            "Antigravity IDE.exe",
            ide_exe,
            &["AG_LS_PROXY=http://127.0.0.1:53129"],
        )];
        assert_eq!(
            apps_needing_restart_from(
                &[PaidApp::AntigravityIde],
                &procs_stale_free,
                53130,
                53129,
                Some(&local),
            ),
            vec!["Antigravity IDE"]
        );
    }

    #[test]
    fn electron_asar_integrity_fuse_flips_cleanly() {
        let mut buf = b"prefix".to_vec();
        buf.extend_from_slice(ELECTRON_FUSES_SENTINEL);
        buf.push(1); // version
        buf.push(8); // count
        buf.extend_from_slice(b"01001100");
        buf.extend_from_slice(b"suffix");

        assert!(set_electron_asar_integrity_fuse_in_bytes(&mut buf, false).unwrap());
        assert!(!set_electron_asar_integrity_fuse_in_bytes(&mut buf, false).unwrap());
        let pos = buf.windows(ELECTRON_FUSES_SENTINEL.len()).position(|w| w == ELECTRON_FUSES_SENTINEL).unwrap();
        assert_eq!(&buf[pos + ELECTRON_FUSES_SENTINEL.len() + 2..pos + ELECTRON_FUSES_SENTINEL.len() + 10], b"01000100");

        assert!(set_electron_asar_integrity_fuse_in_bytes(&mut buf, true).unwrap());
        assert_eq!(&buf[pos + ELECTRON_FUSES_SENTINEL.len() + 2..pos + ELECTRON_FUSES_SENTINEL.len() + 10], b"01001100");
    }

    #[test]
    fn ensure_antigravity_patched_in_patches_unpatched_cli_binary() {
        let dir = std::env::temp_dir().join(format!(
            "unlocker-paid-autopatch-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let agy = dir.join("agy.exe");
        fs::write(
            &agy,
            b"padding..ineligible..https_proxy..HTTPS_PROXY..padding",
        )
        .unwrap();
        ensure_antigravity_patched_in(&[PaidApp::AntigravityCli], &[dir.clone()]).unwrap();
        let patched = fs::read(&agy).unwrap();
        assert!(
            patched
                .windows(crate::endpoint::PROXY_ENV_VAR.len())
                .any(|w| w == crate::endpoint::PROXY_ENV_VAR.as_bytes()),
            "expected AG_LS_PROXY in patched binary"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_antigravity_patched_in_upgrades_already_inexigible_binary() {
        let dir = std::env::temp_dir().join(format!(
            "unlocker-paid-upgrade-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let agy = dir.join("agy.exe");
        fs::write(
            &agy,
            b"padding..inexigible..https_proxy..HTTPS_PROXY..padding",
        )
        .unwrap();
        ensure_antigravity_patched_in(&[PaidApp::AntigravityCli], &[dir.clone()]).unwrap();
        let upgraded = fs::read(&agy).unwrap();
        assert!(
            upgraded
                .windows(crate::endpoint::PROXY_ENV_VAR.len())
                .any(|w| w == crate::endpoint::PROXY_ENV_VAR.as_bytes()),
            "expected AG_LS_PROXY in upgraded binary"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn antigravity_foreign_proxy_backup_and_restore_preserves_jsonc() {
        let dir = std::env::temp_dir().join(format!(
            "unlocker-ag-proxy-backup-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let settings = dir.join("settings.json");
        let backup = dir.join("paid-ag-proxy-backup.json");
        let original_json = "{\n  // keep user comment\n  \"editor.fontSize\": 15,\n  \"http.proxy\": \"http://127.0.0.1:2080\",\n}\n";
        fs::write(&settings, original_json).unwrap();

        let env_slot = std::cell::RefCell::new(Some("http://corp.proxy:3128".to_string()));
        let notes = backup_and_clear_antigravity_foreign_proxy_at(
            &backup,
            std::slice::from_ref(&settings),
            || env_slot.borrow().clone(),
            |val| {
                *env_slot.borrow_mut() = val.map(str::to_string);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(notes.len(), 2);
        assert!(env_slot.borrow().is_none());
        let cleared = fs::read_to_string(&settings).unwrap();
        assert!(!cleared.contains("http.proxy"));
        assert!(cleared.contains("// keep user comment"));
        assert!(cleared.contains("\"editor.fontSize\": 15"));
        assert!(backup.is_file());

        restore_antigravity_foreign_proxy_at(
            &backup,
            || env_slot.borrow().clone(),
            |val| {
                *env_slot.borrow_mut() = val.map(str::to_string);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(env_slot.borrow().as_deref(), Some("http://corp.proxy:3128"));
        let restored = fs::read_to_string(&settings).unwrap();
        assert!(restored.contains("\"http.proxy\": \"http://127.0.0.1:2080\""));
        assert!(restored.contains("// keep user comment"));
        assert!(!backup.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apps_needing_restart_from_detects_unbootstrapped_ide() {
        let ide_procs = vec![crate::stale_env::ProcessEnv {
            pid: 200,
            parent_pid: 1,
            image: "Antigravity IDE.exe".into(),
            path: Some(PathBuf::from(r"C:\Apps\Antigravity IDE\Antigravity IDE.exe")),
            block: vec![0u16, 0u16],
        }];
        let local = PathBuf::from(r"C:\Users\U\AppData\Local");
        assert_eq!(
            apps_needing_restart_from(
                &[PaidApp::AntigravityIde],
                &ide_procs,
                53130,
                53129,
                Some(&local),
            ),
            vec!["Antigravity IDE"]
        );
    }

    #[test]
    fn discover_apps_requires_exe_network_targets_for_antigravity_desktop() {
        let dir = std::env::temp_dir().join(format!(
            "unlocker-discover-ag-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("resources/bin")).unwrap();

        let rows = vec![crate::ops::InstallRow {
            label: "Antigravity 2.0",
            path: Some(dir.clone()),
            patched: None,
            manual: false,
        }];
        let empty = discover_apps(&rows);
        let desktop = empty
            .iter()
            .find(|item| item.app == PaidApp::AntigravityDesktop)
            .unwrap();
        assert!(!desktop.found, "leftover folder without .exe targets must not be marked found");

        fs::write(dir.join("resources/bin/language_server.exe"), b"stub").unwrap();
        let present = discover_apps(&rows);
        let desktop = present
            .iter()
            .find(|item| item.app == PaidApp::AntigravityDesktop)
            .unwrap();
        assert!(desktop.found, "folder with language_server.exe must be marked found");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_available_with_skips_missing_removed_apps() {
        let (targets, kept) = StrictTargets::find_available_with(
            &[PaidApp::AntigravityDesktop, PaidApp::CodexCli],
            |app| match app {
                PaidApp::AntigravityDesktop => {
                    Err("Не найдены сетевые компоненты Antigravity 2.0 для защиты PAID".into())
                }
                PaidApp::CodexCli => Ok(StrictTargets {
                    programs: vec![PathBuf::from(r"C:\Apps\codex.exe")],
                    desktop_programs: Vec::new(),
                    loopback_programs: Vec::new(),
                    packages: Vec::new(),
                    chatgpt_packages: Vec::new(),
                    chatgpt_families: Vec::new(),
                    chatgpt_programs: Vec::new(),
                    ides: Vec::new(),
                    ide_programs: Vec::new(),
                    hub: None,
                }),
                _ => unreachable!(),
            },
        );
        assert_eq!(kept, vec![PaidApp::CodexCli]);
        assert_eq!(targets.programs, vec![PathBuf::from(r"C:\Apps\codex.exe")]);
    }

    #[test]
    fn patch_gemini_main_bytes_sets_process_proxy_env_and_restores_original() {
        let original = b"console.log('gemini');\n";
        let patched = patch_gemini_main_bytes(original, true).unwrap();
        let patched_str = std::str::from_utf8(&patched).unwrap();
        assert!(patched_str.starts_with(GEMINI_BOOTSTRAP_START));
        assert!(patched_str.contains("process.env.HTTPS_PROXY = proxy;"));
        assert!(patched_str.contains("process.env.NO_PROXY = 'localhost,127.0.0.1,::1';"));
        assert!(patched_str.contains("node:module"));
        assert!(patched_str.contains(".endsWith('.node')"));
        assert!(patched_str.contains("process.dlopen"));
        assert!(patched_str.contains("aiuApp.relaunch"));
        assert!(patched_str.contains("enableProxyResolver: true"));
        assert!(patched_str.contains("isGoogleAuthHost"));
        assert!(patched_str.contains("accounts.google."));
        assert!(patched_str.contains("lastInternalUrl"));
        assert!(patched_str.contains("isCountryGoogleAuthUrl"));
        assert!(patched_str.contains("will-redirect"));

        let restored = patch_gemini_main_bytes(&patched, false).unwrap();
        assert_eq!(restored, original);
    }

    #[test]
    fn gemini_asar_has_current_bootstrap_detects_patched_and_plain_asar() {
        let dir = std::env::temp_dir().join(format!("ag_gemini_asar_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let asar = dir.join("app.asar");

        let main_js = br#"console.log("hello");"#;
        let tree = serde_json::json!({
            "files": {
                "src": {
                    "files": {
                        "main.js": {
                            "size": main_js.len(),
                            "offset": "0"
                        }
                    }
                }
            }
        });
        let json_bytes = serde_json::to_vec(&tree).unwrap();
        let pad = (4 - (json_bytes.len() % 4)) % 4;
        let padded_len = json_bytes.len() + pad;
        let mut raw = Vec::new();
        raw.extend_from_slice(&4u32.to_le_bytes());
        raw.extend_from_slice(&((8 + padded_len) as u32).to_le_bytes());
        raw.extend_from_slice(&((padded_len + 4) as u32).to_le_bytes());
        raw.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
        raw.extend_from_slice(&json_bytes);
        raw.resize(raw.len() + pad, 0);
        raw.extend_from_slice(main_js);
        fs::write(&asar, &raw).unwrap();

        assert!(!gemini_asar_has_current_bootstrap(&asar));

        crate::asar::rewrite_asar_entry(&asar, "src/main.js", |bytes| {
            patch_gemini_main_bytes(bytes, true)
        })
        .unwrap();
        assert!(gemini_asar_has_current_bootstrap(&asar));

        crate::asar::rewrite_asar_entry(&asar, "src/main.js", |bytes| {
            patch_gemini_main_bytes(bytes, false)
        })
        .unwrap();
        assert!(!gemini_asar_has_current_bootstrap(&asar));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gemini_asar_main_entry_resolves_custom_fallback_and_rejects_traversal() {
        fn write_test_asar(path: &Path, pkg: Option<&[u8]>) {
            let main_js = br#"console.log("ok");"#;
            let mut payload = Vec::new();
            let mut files = serde_json::Map::new();
            if let Some(pkg_bytes) = pkg {
                files.insert(
                    "package.json".to_string(),
                    serde_json::json!({
                        "size": pkg_bytes.len(),
                        "offset": payload.len().to_string(),
                    }),
                );
                payload.extend_from_slice(pkg_bytes);
            }
            files.insert(
                "src".to_string(),
                serde_json::json!({
                    "files": {
                        "main.js": {
                            "size": main_js.len(),
                            "offset": payload.len().to_string(),
                        }
                    }
                }),
            );
            payload.extend_from_slice(main_js);
            let tree = serde_json::json!({ "files": files });
            let json_bytes = serde_json::to_vec(&tree).unwrap();
            let pad = (4 - (json_bytes.len() % 4)) % 4;
            let padded_len = json_bytes.len() + pad;
            let mut raw = Vec::new();
            raw.extend_from_slice(&4u32.to_le_bytes());
            raw.extend_from_slice(&((8 + padded_len) as u32).to_le_bytes());
            raw.extend_from_slice(&((padded_len + 4) as u32).to_le_bytes());
            raw.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
            raw.extend_from_slice(&json_bytes);
            raw.resize(raw.len() + pad, 0);
            raw.extend_from_slice(&payload);
            fs::write(path, &raw).unwrap();
        }

        let dir = std::env::temp_dir().join(format!("ag_gemini_entry_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let asar = dir.join("app.asar");

        write_test_asar(&asar, Some(br#"{"main":"./dist\\index.js"}"#));
        assert_eq!(gemini_asar_main_entry(&asar), "dist/index.js");

        write_test_asar(&asar, None);
        assert_eq!(gemini_asar_main_entry(&asar), "src/main.js");

        write_test_asar(&asar, Some(br#"{"main":"../evil.js"}"#));
        assert_eq!(gemini_asar_main_entry(&asar), "src/main.js");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn should_relaunch_paid_process_covers_unpatched_install_even_when_env_matches() {
        assert!(!should_relaunch_paid_process(true, false));
        assert!(should_relaunch_paid_process(true, true));
        assert!(should_relaunch_paid_process(false, false));
        assert!(should_relaunch_paid_process(false, true));
    }

    #[test]
    fn auto_restart_due_enforces_per_install_cooldown() {
        let mut last = HashMap::new();
        let inst = Path::new(r"C:\Apps\Antigravity");
        let t0 = std::time::Instant::now();
        let cooldown = Duration::from_secs(60);
        assert!(auto_restart_due(&mut last, inst, t0, cooldown));
        assert!(!auto_restart_due(&mut last, inst, t0 + Duration::from_secs(30), cooldown));
        assert!(auto_restart_due(&mut last, inst, t0 + Duration::from_secs(60), cooldown));
    }

    #[test]
    fn ensure_antigravity_patched_with_no_kill_patches_unlocked_cli_binary() {
        let dir = std::env::temp_dir().join(format!(
            "unlocker-paid-nokill-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let agy = dir.join("agy.exe");
        fs::write(&agy, b"padding..ineligible..https_proxy..HTTPS_PROXY..padding").unwrap();
        ensure_antigravity_patched_with(&[PaidApp::AntigravityCli], &[dir.clone()], false).unwrap();
        assert!(!install_needs_paid_patch(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_vscode_discovery_image_matching_and_bootstrap_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "unlocker-codex-vscode-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let ext = dir.join(r".vscode\extensions\openai.chatgpt-26.51201.41126-win32-x64");
        let entry = ext.join(r"out\extension.js");
        let codex_exe = ext.join(r"bin\windows-x86_64\codex.exe");
        let voice_exe = ext.join(r"bin\windows-x86_64\codex-resources\voice\bin\codex-voice-host.exe");
        fs::create_dir_all(entry.parent().unwrap()).unwrap();
        fs::create_dir_all(voice_exe.parent().unwrap()).unwrap();
        fs::write(&entry, "\"use strict\"; module.exports = {};\n").unwrap();
        fs::write(&codex_exe, b"bin").unwrap();
        fs::write(&voice_exe, b"bin").unwrap();

        let found_dirs = codex_vscode_ext_dirs_in(Some(&dir));
        assert_eq!(found_dirs.len(), 1);
        let targets = codex_vscode_targets_in(Some(&dir));
        assert_eq!(targets.len(), 2);
        assert!(is_codex_vscode_image(&codex_exe));
        assert!(is_codex_vscode_image(&voice_exe));
        assert!(!is_codex_vscode_image(Path::new(
            r"C:\Users\User\.codex\packages\standalone\codex.exe"
        )));
        assert!(!is_codex_vscode_image(Path::new(
            r"C:\Program Files\WindowsApps\OpenAI.Codex_1.0.0.0_x64__2p2nqsd0c76g0\app\codex.exe"
        )));

        let original = "\"use strict\"; module.exports = {};\n";
        let patched = patch_codex_vscode_extension_source(original, true).unwrap();
        assert!(patched.starts_with(CODEX_VSCODE_BOOTSTRAP_START));
        assert!(patched.contains(CODEX_VSCODE_BOOTSTRAP_END));
        assert!(patched.ends_with(original));
        let re_patched = patch_codex_vscode_extension_source(&patched, true).unwrap();
        assert_eq!(re_patched, patched);
        let restored = patch_codex_vscode_extension_source(&patched, false).unwrap();
        assert_eq!(restored, original);

        let _ = fs::remove_dir_all(&dir);
    }
}
