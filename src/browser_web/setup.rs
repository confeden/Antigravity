//! User-scoped Native Messaging registration. Never edits browser preferences,
//! installs a policy, or impersonates a store installation.
use super::{root, sites, Browser, CHROME_ID, HOST, SITES};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_SZ, RRF_RT_REG_SZ,
};

const NATIVE_HOST_EXE: &str = "ag_web_host.exe";
const APP_COMPAT_LAYERS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";

const PUBLIC_KEY: &str = include_str!("../../windows/ai-unlocker/chromium-key.txt");
const FILES: &[(&str, &[u8])] = &[
    ("sites.json", SITES.as_bytes()),
    (
        "worker.js",
        include_bytes!("../../windows/ai-unlocker/worker.js"),
    ),
    (
        "notice.js",
        include_bytes!("../../windows/ai-unlocker/notice.js"),
    ),
    (
        "flow.js",
        include_bytes!("../../windows/ai-unlocker/flow.js"),
    ),
    (
        "flow-lifetime.js",
        include_bytes!("../../windows/ai-unlocker/flow-lifetime.js"),
    ),
    (
        "popup.html",
        include_bytes!("../../windows/ai-unlocker/popup.html"),
    ),
    (
        "popup.js",
        include_bytes!("../../windows/ai-unlocker/popup.js"),
    ),
    (
        "popup.css",
        include_bytes!("../../windows/ai-unlocker/popup.css"),
    ),
];

// The same AI artwork is visible on the toolbar and the extensions page
// before the worker starts, while disconnected and in every route mode.
const ICONS: &[(u32, &[u8])] = &[
    (16, include_bytes!("../../windows/ai-unlocker/ai-16.png")),
    (20, include_bytes!("../../windows/ai-unlocker/ai-20.png")),
    (24, include_bytes!("../../windows/ai-unlocker/ai-24.png")),
    (32, include_bytes!("../../windows/ai-unlocker/ai-32.png")),
    (48, include_bytes!("../../windows/ai-unlocker/ai-48.png")),
    (64, include_bytes!("../../windows/ai-unlocker/ai-64.png")),
    (128, include_bytes!("../../windows/ai-unlocker/ai-128.png")),
];

fn icon_name(size: u32) -> String {
    format!("ai-{size}.png")
}

fn manifest() -> Value {
    let icons: BTreeMap<_, _> = ICONS
        .iter()
        .map(|&(size, _)| (size, icon_name(size)))
        .collect();
    let pages: Vec<_> = sites()
        .iter()
        .flat_map(|s| std::iter::once(&s.hosts[0]).chain(&s.aliases))
        .map(|host| format!("https://{host}/*"))
        .collect();
    json!({
        "minimum_chrome_version": "116",
        "background": { "service_worker": "worker.js" },
        "key": PUBLIC_KEY.trim(),
        "name": "AI Unlocker",
        "description": "FREE и PAID для Gemini и Google AI Studio. PAID также для Notebook, Google Flow, Google Flow Music, ChatGPT и Claude.",
        "version": crate::update::current_version(),
        "manifest_version": 3,
        "icons": icons,
        "action": { "default_popup": "popup.html", "default_title": "AI Unlocker", "default_icon": icons },
        "incognito": "not_allowed",
        "permissions": ["nativeMessaging", "proxy", "webRequest", "alarms", "scripting"],
        "host_permissions": pages,
        "content_scripts": [
            { "matches": pages, "js": ["notice.js"], "run_at": "document_start" },
            { "matches": ["https://www.google.com/sorry/*"], "js": ["notice.js"], "run_at": "document_start" }
        ]
    })
}

fn native_manifest(executable: &Path) -> Value {
    json!({
        "name": HOST, "description": "AI Unlocker", "path": executable, "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{CHROME_ID}/")]
    })
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn key_for(app: Browser) -> Vec<u16> {
    // Yandex Browser on Windows reads Chrome and Chromium registrations,
    // not Software\Yandex\YandexBrowser\NativeMessagingHosts.
    let vendor = match app {
        Browser::Chrome | Browser::Yandex => r"Google\Chrome",
        Browser::Edge => r"Microsoft\Edge",
    };
    wide(&format!(r"Software\{vendor}\NativeMessagingHosts\{HOST}"))
}

fn registration(key: &[u16]) -> Result<Option<PathBuf>, String> {
    let mut value = vec![0u16; 32768];
    let mut bytes = (value.len() * 2) as u32;
    // SAFETY: NUL-terminated key; byte count covers the writable UTF-16 buffer.
    let result = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            ptr::null(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            value.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    match result {
        ERROR_FILE_NOT_FOUND => Ok(None),
        ERROR_SUCCESS => {
            let end = value.iter().position(|c| *c == 0).unwrap_or(value.len());
            Ok(Some(PathBuf::from(String::from_utf16_lossy(&value[..end]))))
        }
        code => Err(format!(
            "Не удалось проверить подключение расширения ({code})."
        )),
    }
}

fn register(key: &[u16], path: &Path) -> Result<(), String> {
    if let Some(old) = registration(key)? {
        return if old == path {
            Ok(())
        } else {
            Err("У расширения уже есть другое подключение. Оно сохранено.".into())
        };
    }
    let value = wide(&path.to_string_lossy());
    // SAFETY: key and value are NUL-terminated; REG_SZ includes the terminator.
    let result = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            ptr::null(),
            REG_SZ,
            value.as_ptr().cast(),
            (value.len() * 2) as u32,
        )
    };
    if result != ERROR_SUCCESS || registration(key)?.as_deref() != Some(path) {
        return Err(format!(
            "Не удалось подключить расширение к приложению ({result})."
        ));
    }
    Ok(())
}

pub(super) fn ensure_directory(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("Не найден локальный профиль Windows.".into());
    }
    fs::create_dir_all(path).map_err(|e| e.to_string())?;
    check_kind(path, true)
}

fn check_kind(path: &Path, directory: bool) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    const REPARSE: u32 = 0x400;
    if meta.file_attributes() & REPARSE != 0 || meta.is_dir() != directory {
        return Err(format!("Неподходящий путь расширения: {}", path.display()));
    }
    Ok(())
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
        Ok(_) => {
            check_kind(path, false)?;
            fs::read(path).map(Some).map_err(|e| e.to_string())
        }
    }
}

fn digest(s: &[u8]) -> String {
    hex::encode(Sha256::digest(s))
}

fn install_files(dir: &Path, executable: &Path) -> Result<PathBuf, String> {
    let folder = dir.join("chromium");
    ensure_directory(dir)?;
    ensure_directory(&folder)?;
    let receipt = dir.join("files-chromium.json");
    let previous: BTreeMap<String, String> = match read_optional(&receipt)? {
        Some(text) => {
            serde_json::from_slice(&text).map_err(|_| "Повреждён список файлов расширения.")?
        }
        None => BTreeMap::new(),
    };
    let native = dir.join("native-chromium.json");
    let extension = manifest().to_string();
    let host = native_manifest(executable).to_string();
    let files = FILES
        .iter()
        .map(|&(name, data)| (folder.join(name), data))
        .chain(
            ICONS
                .iter()
                .map(|&(size, data)| (folder.join(icon_name(size)), data)),
        )
        .chain([
            (folder.join("manifest.json"), extension.as_bytes()),
            (native, host.as_bytes()),
        ]);
    let mut next = BTreeMap::new();
    let mut changes = vec![];
    for (path, body) in files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        next.insert(name.clone(), digest(body));
        if let Some(old) = read_optional(&path)? {
            if old.as_slice() == body {
                continue;
            }
            if previous.get(&name) != Some(&digest(&old)) {
                return Err(format!(
                    "Файл {name} изменён вручную. AI Unlocker сохранил его."
                ));
            }
        }
        changes.push((path, body));
    }
    for (path, body) in changes {
        crate::patch_binary::write_atomic(&path, body).map_err(|e| e.to_string())?;
    }
    if next != previous {
        let body = serde_json::to_string(&next).map_err(|e| e.to_string())?;
        crate::patch_ide::write_atomic(&receipt, &body).map_err(|e| e.to_string())?;
    }
    Ok(folder)
}

pub(super) fn has_runasadmin_flag(value: &str) -> bool {
    value
        .split_ascii_whitespace()
        .any(|tok| tok.eq_ignore_ascii_case("RUNASADMIN"))
}

fn normalized_compat_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_owned()
}

fn read_layers_value(hive: windows_sys::Win32::System::Registry::HKEY, path: &Path) -> Option<String> {
    let subkey = wide(APP_COMPAT_LAYERS);
    let value_name = wide(&normalized_compat_path(path));
    let mut buf = vec![0u16; 1024];
    let mut bytes = (buf.len() * 2) as u32;
    // SAFETY: subkey and value_name are NUL-terminated; bytes covers writable buf.
    let rc = unsafe {
        RegGetValueW(
            hive,
            subkey.as_ptr(),
            value_name.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

pub(crate) fn exe_has_runasadmin(path: &Path) -> bool {
    [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE]
        .into_iter()
        .filter_map(|hive| read_layers_value(hive, path))
        .any(|val| has_runasadmin_flag(&val))
}

pub(super) fn registered_native_host_path_in(dir: &Path) -> Option<PathBuf> {
    let bytes = read_optional(&dir.join("native-chromium.json")).ok()??;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let path = value.get("path")?.as_str()?.trim();
    (!path.is_empty()).then(|| PathBuf::from(path))
}

fn any_browser_registered(native: &Path) -> bool {
    Browser::ALL.into_iter().any(|app| {
        registration(&key_for(app))
            .ok()
            .flatten()
            .is_some_and(|p| p == native)
    })
}

pub(super) fn sync_native_host_exe(dir: &Path, source: &Path) -> Result<PathBuf, String> {
    ensure_directory(dir)?;
    let target = dir.join(NATIVE_HOST_EXE);
    let old = dir.join(format!("{NATIVE_HOST_EXE}.old"));
    let _ = fs::remove_file(&old);

    let source_bytes = fs::read(source).map_err(|e| format!("Не удалось прочитать exe: {e}"))?;
    let source_digest = digest(&source_bytes);
    if target.exists() {
        check_kind(&target, false)?;
        if let Ok(existing_bytes) = fs::read(&target) {
            if existing_bytes.len() == source_bytes.len() && digest(&existing_bytes) == source_digest {
                return Ok(target);
            }
        }
    }

    let tmp = dir.join(format!("{NATIVE_HOST_EXE}.new"));
    if let Err(e) = fs::write(&tmp, &source_bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Не удалось обновить {NATIVE_HOST_EXE}: {e}"));
    }
    if let Err(rename_err) = fs::rename(&tmp, &target) {
        if target.exists() {
            let _ = fs::remove_file(&old);
            if fs::rename(&target, &old).is_ok() {
                if let Err(err2) = fs::rename(&tmp, &target) {
                    let _ = fs::rename(&old, &target);
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("Не удалось заменить {NATIVE_HOST_EXE}: {err2}"));
                }
                return Ok(target);
            }
        }
        let _ = fs::remove_file(&tmp);
        return Err(format!("Не удалось заменить {NATIVE_HOST_EXE}: {rename_err}"));
    }
    Ok(target)
}

pub(crate) fn prepare(app: Browser) -> Result<PathBuf, String> {
    let key = key_for(app);
    let dir = root();
    let native = dir.join("native-chromium.json");
    if registration(&key)?.is_some_and(|p| p != native) {
        return Err("У расширения уже есть другое подключение. Оно сохранено.".into());
    }
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let host_exe = sync_native_host_exe(&dir, &executable)?;
    let folder = install_files(&dir, &host_exe)?;
    register(&key, &native)?;
    Ok(folder)
}

pub(crate) fn refresh_registered_host() {
    let dir = root();
    let native = dir.join("native-chromium.json");
    if !native.is_file() || !any_browser_registered(&native) {
        return;
    }
    let Ok(executable) = std::env::current_exe() else {
        return;
    };
    let Ok(host_exe) = sync_native_host_exe(&dir, &executable) else {
        return;
    };
    let _ = install_files(&dir, &host_exe);
}

fn update_native_manifest_only(dir: &Path, host_exe: &Path) -> Result<(), String> {
    let native = dir.join("native-chromium.json");
    let receipt = dir.join("files-chromium.json");
    let body = native_manifest(host_exe).to_string();
    crate::patch_binary::write_atomic(&native, body.as_bytes()).map_err(|e| e.to_string())?;
    let mut map: BTreeMap<String, String> = match read_optional(&receipt)? {
        Some(text) => serde_json::from_slice(&text).unwrap_or_default(),
        None => BTreeMap::new(),
    };
    map.insert("native-chromium.json".into(), digest(body.as_bytes()));
    let next = serde_json::to_string(&map).map_err(|e| e.to_string())?;
    crate::patch_ide::write_atomic(&receipt, &next).map_err(|e| e.to_string())
}

pub(crate) fn repair_native_host() -> Result<(), String> {
    let dir = root();
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let host_exe = sync_native_host_exe(&dir, &executable)?;
    if let Err(_) = install_files(&dir, &host_exe) {
        update_native_manifest_only(&dir, &host_exe)?;
    }
    if exe_has_runasadmin(&host_exe) {
        return Err(format!(
            "Для {} включён запуск от имени администратора. Откройте свойства файла → вкладка «Совместимость» и снимите галочку «Запускать эту программу от имени администратора».",
            host_exe.display()
        ));
    }
    Ok(())
}

pub(crate) fn uac_blocked_native_host() -> Option<PathBuf> {
    let dir = root();
    let native = dir.join("native-chromium.json");
    let active = any_browser_registered(&native) || (native.is_file() && super::mode() != super::Mode::Off);
    if !active {
        return None;
    }
    let host = registered_native_host_path_in(&dir)?;
    exe_has_runasadmin(&host).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_directory() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "aiu-web-files-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        root
    }

    #[test]
    #[ignore = "requires installed Chrome, Edge, Yandex, Node and playwright-core"]
    fn offline_browser_profiles() {
        let root = test_directory();
        let dir = install_files(&root, &root.join("fixture.exe")).unwrap();
        let result = std::process::Command::new("node")
            .arg("tests/windows_web_offline.mjs")
            .arg(dir)
            .status();
        fs::remove_dir_all(root).unwrap();
        assert!(result.unwrap().success());
    }

    #[test]
    fn install_is_repeatable_and_keeps_user_edits_and_unrelated_files() {
        let root = test_directory();
        let exe = root.join("AI Unlocker.exe");
        let dir = install_files(&root, &exe).unwrap();
        for &(name, bytes) in FILES {
            assert_eq!(fs::read(dir.join(name)).unwrap(), bytes);
        }
        for &(size, bytes) in ICONS {
            assert_eq!(fs::read(dir.join(icon_name(size))).unwrap(), bytes);
        }
        let note = dir.join("notes.txt");
        fs::write(&note, "untouched").unwrap();
        assert_eq!(
            install_files(&root, &root.join("renamed.exe")).unwrap(),
            dir
        );
        fs::write(dir.join("worker.js"), "modified").unwrap();
        assert!(install_files(&root, &exe).is_err());
        assert_eq!(
            fs::read_to_string(dir.join("worker.js")).unwrap(),
            "modified"
        );
        assert_eq!(fs::read_to_string(note).unwrap(), "untouched");
        assert!(dir.join("manifest.json").is_file());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn limited_permissions_and_stable_native_identity() {
        assert_eq!(key_for(Browser::Yandex), key_for(Browser::Chrome));
        assert_ne!(key_for(Browser::Edge), key_for(Browser::Chrome));
        let m = manifest();
        assert_eq!(m["name"], "AI Unlocker");
        assert_eq!(m["incognito"], "not_allowed");
        assert_eq!(m["icons"], m["action"]["default_icon"]);
        for &(size, bytes) in ICONS {
            assert_eq!(m["icons"][size.to_string()], icon_name(size));
            assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
            assert_eq!(&bytes[16..20], &size.to_be_bytes());
            assert_eq!(&bytes[20..24], &size.to_be_bytes());
        }
        assert_eq!(m["content_scripts"][0]["matches"], m["host_permissions"]);
        assert_eq!(
            m["content_scripts"][1]["matches"],
            json!(["https://www.google.com/sorry/*"])
        );
        let pages = m["host_permissions"].as_array().unwrap();
        for host in [
            "flow.google.com",
            "www.flowmusic.app",
            "flowmusic.app",
            "flowmusic.google",
            "www.flowmusic.google",
            "notebook.google.com",
            "notebooklm.google.com",
        ] {
            assert!(pages.contains(&json!(format!("https://{host}/*"))));
        }
        for host in [
            "auth.openai.com",
            "api.anthropic.com",
            "accounts.google.com",
            "www.google.com",
            "sb.flowmusic.app",
            "media.flowmusic.app",
            "producer.ai",
        ] {
            assert!(!pages.contains(&json!(format!("https://{host}/*"))));
        }
        for host in m["host_permissions"].as_array().unwrap() {
            let pattern = host.as_str().unwrap();
            assert!(!pattern.contains("*.") && !pattern.contains("<all_urls>"));
        }
        let native = native_manifest(Path::new("program.exe"));
        assert_eq!(native["name"], HOST);
        assert_eq!(
            native["allowed_origins"],
            json!([format!("chrome-extension://{CHROME_ID}/")])
        );
        assert_eq!(
            m["permissions"],
            json!([
                "nativeMessaging",
                "proxy",
                "webRequest",
                "alarms",
                "scripting"
            ])
        );
    }

    #[test]
    fn detects_runasadmin_flag_tokens_case_insensitively() {
        assert!(has_runasadmin_flag("RUNASADMIN"));
        assert!(has_runasadmin_flag("~ RUNASADMIN HIGHDPIAWARE"));
        assert!(has_runasadmin_flag("runasadmin"));
        assert!(!has_runasadmin_flag(""));
        assert!(!has_runasadmin_flag("~ HIGHDPIAWARE"));
        assert!(!has_runasadmin_flag("MY_RUNASADMIN"));
    }

    #[test]
    fn sync_native_host_exe_copies_and_updates_isolated_host() {
        let dir = test_directory();
        let src1 = dir.join("src1.exe");
        let src2 = dir.join("src2.exe");
        fs::write(&src1, b"host-v1").unwrap();
        fs::write(&src2, b"host-v2-longer").unwrap();

        let host = sync_native_host_exe(&dir, &src1).unwrap();
        assert_eq!(host, dir.join(NATIVE_HOST_EXE));
        assert_eq!(fs::read(&host).unwrap(), b"host-v1");

        // Re-syncing identical bytes keeps it unchanged.
        assert_eq!(sync_native_host_exe(&dir, &src1).unwrap(), host);

        // Updating replaces it with the new payload.
        assert_eq!(sync_native_host_exe(&dir, &src2).unwrap(), host);
        assert_eq!(fs::read(&host).unwrap(), b"host-v2-longer");

        // Reading back native-chromium.json path matches what was written.
        install_files(&dir, &host).unwrap();
        assert_eq!(registered_native_host_path_in(&dir), Some(host));

        fs::remove_dir_all(dir).unwrap();
    }
}
