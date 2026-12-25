//! Windows browser extension. The native host is this executable with browser-
//! supplied arguments and framed stdio. The native protocol carries no licence,
//! credentials, device identity, request URL or access to the general proxy.
mod launch;
mod network;
mod setup;
mod transport;

use crate::paid::Device;
pub(crate) use crate::paid_windows::browsers::Browser;
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

pub(crate) use launch::{open_settings, setup_page};
pub(crate) use setup::{
    prepare, refresh_registered_host, repair_native_host, uac_blocked_native_host,
};

const HOST: &str = "eu.nova_app.ai_unlocker.web";
const CHROME_ID: &str = "diceibfolnibbacmljalbdofmnagfcoo";
const SITES: &str = include_str!("../windows/ai-unlocker/sites.json");
const GOOGLE_CHECK: &str = "www.google.com";

// User-session events are only for UI signalling, never authorization. There
// is no stale marker when the last profile disconnects. One auto-reset signal
// opens one settings tab even when several profiles have the extension.
struct WebEvent(windows_sys::Win32::Foundation::HANDLE);

impl Drop for WebEvent {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EventKind {
    Presence,
    Settings,
    Outdated,
    CurrentVersion,
}

fn web_event(app: Browser, kind: EventKind, create: bool) -> Option<WebEvent> {
    use std::ptr;
    use windows_sys::Win32::System::Threading::{
        CreateEventW, OpenEventW, EVENT_MODIFY_STATE, SYNCHRONIZATION_SYNCHRONIZE,
    };
    let suffix = match kind {
        EventKind::Presence => String::new(),
        EventKind::Settings => ".Settings".to_string(),
        EventKind::Outdated => ".Outdated".to_string(),
        EventKind::CurrentVersion => format!(".V.{}", crate::update::current_version()),
    };
    let name = format!(
        r"Local\AIUnlocker.Web.{}.{}{}",
        crate::paid_firewall::current_sid().ok()?,
        app.id(),
        suffix
    );
    // Test signals must never reach an installed browser profile.
    #[cfg(test)]
    let name = format!("{name}.Test.{}", std::process::id());
    let name: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: name is NUL terminated, process-owned handles are closed on drop.
    let handle = unsafe {
        if create {
            CreateEventW(
                ptr::null(),
                i32::from(kind != EventKind::Settings),
                0,
                name.as_ptr(),
            )
        } else {
            let access = if kind == EventKind::Settings {
                EVENT_MODIFY_STATE
            } else {
                SYNCHRONIZATION_SYNCHRONIZE
            };
            OpenEventW(access, 0, name.as_ptr())
        }
    };
    (!handle.is_null()).then(|| WebEvent(handle))
}

pub(crate) fn is_extension_outdated(ext_version: Option<&str>, current: &str) -> bool {
    match ext_version.map(str::trim).filter(|v| !v.is_empty()) {
        None => true,
        Some(loaded) => crate::update::is_newer_version(current, loaded),
    }
}

pub(crate) fn connected(app: Browser) -> bool {
    web_event(app, EventKind::Presence, false).is_some()
}

pub(crate) fn any_connected() -> bool {
    Browser::ALL.into_iter().any(connected)
}

fn should_enable_paid_in_bulk_with(
    current_mode: Mode,
    has_connected_browser: bool,
    active_paid_apps: &[crate::paid::PaidApp],
) -> bool {
    current_mode != Mode::Paid
        && !active_paid_apps.iter().any(|app| app.is_browser())
        && (current_mode == Mode::Free || has_connected_browser)
}

pub(crate) fn should_enable_paid_in_bulk(active_paid_apps: &[crate::paid::PaidApp]) -> bool {
    should_enable_paid_in_bulk_with(mode(), any_connected(), active_paid_apps)
}

pub(crate) fn outdated(app: Browser) -> bool {
    (connected(app) && web_event(app, EventKind::CurrentVersion, false).is_none())
        || web_event(app, EventKind::Outdated, false).is_some()
}

pub(crate) fn request_settings(app: Browser) -> bool {
    // SAFETY: the WebEvent owns a handle opened with EVENT_MODIFY_STATE.
    web_event(app, EventKind::Settings, false).is_some_and(|event| unsafe {
        windows_sys::Win32::System::Threading::SetEvent(event.0) != 0
    })
}

impl WebEvent {
    fn signalled(&self) -> bool {
        // SAFETY: live event handle, zero timeout. Never block native messaging.
        (unsafe { windows_sys::Win32::System::Threading::WaitForSingleObject(self.0, 0) })
            == windows_sys::Win32::Foundation::WAIT_OBJECT_0
    }
}

#[derive(Deserialize)]
struct Site {
    key: String,
    free: bool,
    hosts: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    subdomains: Vec<String>,
}

impl Site {
    fn matches(&self, host: &str) -> bool {
        if self.hosts.iter().any(|allowed| allowed == host) {
            return true;
        }
        // Content and artifact hosts have generated labels. Check the DNS
        // boundary and every label before forwarding an untrusted CONNECT.
        host.len() <= 253
            && self
                .subdomains
                .iter()
                .any(|suffix| host.strip_suffix(suffix).is_some_and(|s| s.ends_with('.')))
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            })
    }
}

fn sites() -> &'static [Site] {
    static LIST: OnceLock<Vec<Site>> = OnceLock::new();
    LIST.get_or_init(|| serde_json::from_str(SITES).expect("bundled browser destinations"))
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    #[default]
    Off,
    Free,
    Paid,
}

impl Mode {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Off => "OFF",
            Self::Free => "FREE",
            Self::Paid => "PAID",
        }
    }

    fn from_label(s: &str) -> Self {
        match s.trim() {
            "FREE" => Self::Free,
            "PAID" => Self::Paid,
            _ => Self::Off,
        }
    }

    fn allows(self, site: &Site) -> bool {
        self == Self::Paid || (self == Self::Free && site.free)
    }

    fn site(self, host: &str) -> Option<&'static Site> {
        sites()
            .iter()
            .find(|site| self.allows(site) && site.matches(host))
    }

    fn available(self) -> bool {
        match self {
            Self::Off => true,
            Self::Free => crate::group::get_active_key().is_some() && !crate::group::key_rejected(),
            Self::Paid => Device::exists(),
        }
    }
}

pub(crate) fn paid_host(host: &str) -> bool {
    // The transport admits GOOGLE_CHECK only on its separate, expiring listener.
    host == GOOGLE_CHECK || Mode::Paid.site(host).is_some()
}

pub(crate) fn free_host(host: &str) -> bool {
    Mode::Free.site(host).is_some()
}

pub(crate) fn root() -> PathBuf {
    crate::dns_forwarder::log_dir().join("web-extension")
}

pub(crate) fn mode() -> Mode {
    fs::read_to_string(root().join("mode"))
        .map(|s| Mode::from_label(&s))
        .unwrap_or_default()
}

pub(crate) fn set_mode(next: Mode) -> Result<(), String> {
    let dir = root();
    if next == Mode::Off && !dir.join("mode").try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    if next != Mode::Off
        && crate::paid::active_apps()
            .iter()
            .any(|app| app.is_browser())
    {
        return Err(
            "Сначала отключите прежний маршрут всех сайтов на вкладке «Интеграция».".into(),
        );
    }
    match next {
        Mode::Free if !next.available() => {
            return Err("Сначала подключите лицензию FREE в AI Unlocker.".into());
        }
        Mode::Paid => {
            let device = Device::load().map_err(|_| "Сначала подключите устройство к PAID.")?;
            let license = device.check().map_err(|_| {
                "Не удалось проверить PAID. Проверьте подключение и повторите попытку."
            })?;
            if !license.eligible {
                return Err("Для этого устройства нет активной лицензии PAID.".into());
            }
        }
        _ => {}
    }
    setup::ensure_directory(&dir)?;
    crate::patch_ide::write_atomic(&dir.join("mode"), next.label()).map_err(|e| e.to_string())
}

pub(crate) fn enable_paid_verified() -> Result<(), String> {
    if crate::paid::active_apps()
        .iter()
        .any(|app| app.is_browser())
    {
        return Err(
            "Сначала отключите прежний маршрут всех сайтов на вкладке «Интеграция».".into(),
        );
    }
    if !Device::exists() {
        return Err("Сначала подключите устройство к PAID.".into());
    }
    let dir = root();
    setup::ensure_directory(&dir)?;
    crate::patch_ide::write_atomic(&dir.join("mode"), Mode::Paid.label())
        .map_err(|e| e.to_string())
}

pub(crate) fn disable_paid() -> Result<(), String> {
    if mode() == Mode::Paid {
        set_mode(Mode::Off)?;
    }
    Ok(())
}

fn from_browser_arg(s: &str) -> Option<Browser> {
    match s {
        "chrome" => Some(Browser::Chrome),
        "edge" => Some(Browser::Edge),
        "yandex" => Some(Browser::Yandex),
        _ => None,
    }
}

fn invoke(args: &[String]) -> Result<String, String> {
    match args {
        [op, browser] if op == "--prepare" => {
            let app = from_browser_arg(browser).ok_or("Неизвестный браузер.")?;
            prepare(app).map(|p| p.display().to_string())
        }
        [op] if op == "--status" => Ok(mode().label().into()),
        [op] if matches!(op.as_str(), "--off" | "--free" | "--paid") => {
            let requested = Mode::from_label(&op[2..].to_uppercase());
            set_mode(requested)?;
            Ok(requested.label().into())
        }
        _ => Err("AI Unlocker --browser-web --prepare chrome|edge|yandex | --off | --free | --paid | --status".into()),
    }
}

pub(crate) fn dispatch() -> Option<i32> {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let first = args.first()?;
    if first == "--browser-web" {
        return Some(match invoke(&args[1..]) {
            Ok(msg) => {
                println!("{msg}");
                0
            }
            Err(msg) => {
                eprintln!("{msg}");
                1
            }
        });
    }
    // Fail closed on obsolete Firefox native invocations without starting the GUI.
    if first.ends_with("native-firefox.json") {
        return Some(1);
    }
    if !first.starts_with("chrome-extension://") {
        return None;
    }
    let valid = *first == format!("chrome-extension://{CHROME_ID}/")
        && args.len() <= 2
        && args.get(1).is_none_or(|arg| {
            arg.strip_prefix("--parent-window=")
                .is_some_and(|hwnd| hwnd.parse::<u64>().is_ok())
        });
    Some(if valid && transport::watch().is_ok() {
        0
    } else {
        1
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn setup_signal_reaches_one_profile_of_the_requested_browser_only() {
        let browser = Browser::Yandex;
        let presence = web_event(browser, EventKind::Presence, true).unwrap();
        assert!(connected(browser));
        assert!(!request_settings(browser));
        let first = web_event(browser, EventKind::Settings, true).unwrap();
        let second = web_event(browser, EventKind::Settings, true).unwrap();
        let chrome = web_event(Browser::Chrome, EventKind::Settings, true).unwrap();
        assert!(request_settings(browser));
        assert!(!chrome.signalled());
        assert!(first.signalled());
        assert!(!second.signalled());
        assert!(request_settings(browser));
        assert!(second.signalled());
        assert!(!first.signalled());
        drop(presence);
        assert!(!connected(browser));
    }

    #[test]
    fn bulk_paid_enables_extension_only_when_active_and_not_blocked_by_legacy() {
        use crate::paid::PaidApp;
        let none: &[PaidApp] = &[];
        let desktop: &[PaidApp] = &[PaidApp::AntigravityDesktop];
        let legacy: &[PaidApp] = &[PaidApp::Chrome];

        for (mode, connected, apps, expected) in [
            (Mode::Off, false, none, false),
            (Mode::Off, false, desktop, false),
            (Mode::Off, true, none, true),
            (Mode::Off, true, desktop, true),
            (Mode::Off, true, legacy, false),
            (Mode::Free, false, none, true),
            (Mode::Free, true, desktop, true),
            (Mode::Free, false, legacy, false),
            (Mode::Paid, false, none, false),
            (Mode::Paid, true, desktop, false),
            (Mode::Paid, true, legacy, false),
        ] {
            assert_eq!(
                should_enable_paid_in_bulk_with(mode, connected, apps),
                expected,
                "mode={mode:?}, connected={connected}, apps={apps:?}"
            );
        }
    }

    #[test]
    fn extension_version_and_outdated_events_track_loaded_extension() {
        assert!(is_extension_outdated(None, "2.43.0"));
        assert!(is_extension_outdated(Some(""), "2.43.0"));
        assert!(is_extension_outdated(Some("2.42.0.5"), "2.43.0"));
        assert!(!is_extension_outdated(Some("2.43.0"), "2.43.0"));
        assert!(!is_extension_outdated(Some("2.43.0.0"), "2.43.0"));
        assert!(!is_extension_outdated(Some("2.44.0"), "2.43.0"));

        let browser = Browser::Edge;
        assert!(!outdated(browser));
        let presence = web_event(browser, EventKind::Presence, true).unwrap();
        // Connected without CurrentVersion event => treated as outdated (pre-extVersion build).
        assert!(outdated(browser));
        let current = web_event(browser, EventKind::CurrentVersion, true).unwrap();
        assert!(!outdated(browser));
        let old = web_event(browser, EventKind::Outdated, true).unwrap();
        assert!(outdated(browser));
        drop(old);
        assert!(!outdated(browser));
        drop(current);
        drop(presence);
        assert!(!outdated(browser));
    }

    #[test]
    fn extension_setup_is_chromium_only() {
        assert_eq!(from_browser_arg("chrome"), Some(Browser::Chrome));
        assert_eq!(from_browser_arg("edge"), Some(Browser::Edge));
        assert_eq!(from_browser_arg("yandex"), Some(Browser::Yandex));
        assert_eq!(from_browser_arg("firefox"), None);
    }

    #[test]
    fn exact_hosts_and_tier_are_enforced_by_the_native_host() {
        let mut unique = BTreeSet::new();
        assert_eq!(
            sites()
                .iter()
                .filter(|s| s.free)
                .map(|s| s.key.as_str())
                .collect::<Vec<_>>(),
            ["gemini", "studio"]
        );
        for group in sites() {
            assert!(!group.hosts.is_empty());
            for alias in &group.aliases {
                assert!(group.hosts.contains(alias) && alias != &group.hosts[0]);
            }
            for suffix in &group.subdomains {
                assert!(!group.free && group.hosts.contains(suffix));
                assert!(matches!(
                    suffix.as_str(),
                    "oaistatic.com" | "oaiusercontent.com" | "claudeusercontent.com"
                ));
            }
            for host in &group.hosts {
                assert!(unique.insert(host));
                assert!(host.bytes().all(|c| c.is_ascii_lowercase()
                    || c.is_ascii_digit()
                    || matches!(c, b'-' | b'.')));
                assert!(Mode::Off.site(host).is_none());
                assert_eq!(free_host(host), group.free);
                assert_eq!(Mode::Paid.site(host).unwrap().key, group.key);
                let dynamic = group
                    .subdomains
                    .iter()
                    .any(|zone| host == zone || host.ends_with(&format!(".{zone}")));
                assert_eq!(paid_host(&format!("other.{host}")), dynamic);
                assert!(Mode::Paid.site(&format!("{host}.invalid")).is_none());
            }
        }
        for host in [
            "accounts.google.com",
            "www.google.com",
            "fonts.gstatic.com",
            "www.youtube.com",
            "openai.com",
            "other.claude.ai",
            "fakeclaudeusercontent.com",
            "a..claudeusercontent.com",
            "-bad.oaiusercontent.com",
            "bad-.oaistatic.com",
            "bad@cdn.oaistatic.com",
            "bad/path.oaiusercontent.com",
            "bad:443.oaistatic.com",
            "claudeusercontent.com.example.org",
            "drive.google.com",
            "other.flowmusic.app",
            "ph.flowmusic.app",
            "accounts.google.com.evil.example",
            "example.org",
            "localhost",
            "127.0.0.1",
        ] {
            assert!(Mode::Paid.site(host).is_none(), "{host}");
        }
        for host in [
            "chatgpt.com",
            "claude.ai",
            "ws.chatgpt.com",
            "cdn.oaistatic.com",
            "api.claude.ai",
            "auth.openai.com",
            "webrtc.chatgpt.com",
            "files-1.eu.oaiusercontent.com",
            "a.claude.ai",
            "api.anthropic.com",
            "bridge.claudeusercontent.com",
            "random-artifact.claudeusercontent.com",
            "notebooklm.google.com",
            "notebook.google.com",
            "flow.google.com",
            "labs.google",
            "aisandbox-pa-webchannel.clients6.google.com",
            "www.flowmusic.app",
            "flowmusic.app",
            "sb.flowmusic.app",
            "media.flowmusic.app",
            "flowmusic.google",
            "www.flowmusic.google",
            "producer.ai",
            "www.producer.ai",
        ] {
            assert!(!free_host(host));
            assert!(Mode::Paid.site(host).is_some());
        }
        assert!(free_host("aisandbox-pa.googleapis.com")); // Existing AI Studio backend.
        assert!(!paid_host(&format!("{}.oaistatic.com", "x".repeat(64))));
        assert!(!paid_host(&format!("{}oaistatic.com", "a.".repeat(122))));
        assert_eq!(Mode::from_label("PAID?"), Mode::Off);
    }
}
