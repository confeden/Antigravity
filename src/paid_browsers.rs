//! Windows browser opt-in. The browser's native policy selects a separate
//! loopback listener. Only the matching installation and Windows user can use it.

use super::{canonical_dedup_key, dedup_paths_canonical, ps, verify_paid_listener};
use crate::paid::PaidApp;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};

pub(crate) const BROWSERS: [PaidApp; 3] = [PaidApp::Chrome, PaidApp::Firefox, PaidApp::Edge];
const POLICY: &str = include_str!("paid_browser_policy.ps1");

pub(crate) fn image_name(app: PaidApp) -> &'static str {
    match app {
        PaidApp::Chrome => "chrome.exe",
        PaidApp::Firefox => "firefox.exe",
        PaidApp::Edge => "msedge.exe",
        _ => unreachable!("not a browser"),
    }
}

pub(crate) fn installations(app: PaidApp) -> Vec<PathBuf> {
    let relative = match app {
        PaidApp::Chrome => r"Google\Chrome\Application\chrome.exe",
        PaidApp::Edge => r"Microsoft\Edge\Application\msedge.exe",
        PaidApp::Firefox => r"Mozilla Firefox\firefox.exe",
        _ => return Vec::new(),
    };
    let mut paths = Vec::new();
    for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(root) = std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            paths.push(root.join(relative));
            if app == PaidApp::Firefox && var == "LOCALAPPDATA" {
                paths.push(root.join("Programs").join(relative));
            }
        }
    }
    paths.retain(|p| p.is_file());
    dedup_paths_canonical(paths)
}

pub(crate) fn by_name(image: &Path) -> Option<PaidApp> {
    let name = image.file_name()?;
    BROWSERS
        .into_iter()
        .find(|app| name.eq_ignore_ascii_case(image_name(*app)))
}

pub(crate) struct Peer {
    pub(crate) app: PaidApp,
    program: String,
}

impl Peer {
    pub(crate) fn authorized(&self) -> bool {
        let active = crate::paid::active_apps();
        active.contains(&self.app)
            && super::PolicyState::current().is_some_and(|state| {
                state.matches_route(&active) && state.browser_programs.contains(&self.program)
            })
    }
}

pub(crate) fn client(stream: &TcpStream) -> Option<Peer> {
    let pid = crate::portcheck::client_pid(stream)?;
    let image = crate::portcheck::process_image(pid)?;
    let app = by_name(&image)?;
    let actual = canonical_dedup_key(&image);
    if !installations(app)
        .iter()
        .any(|path| canonical_dedup_key(path) == actual)
        || crate::paid_firewall::process_sid(pid).ok()?
            != crate::paid_firewall::current_sid().ok()?
    {
        return None;
    }
    Some(Peer {
        app,
        program: actual,
    })
}

pub(crate) fn address(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 2], port))
}

/// The existing WFP listener reservation covers this port on every interface.
/// Both loopback addresses must be held by the very same installed relay.
pub(super) fn verify_listener(port: u16) -> Result<(), String> {
    verify_paid_listener(port)?;
    let main = SocketAddr::from(([127, 0, 0, 1], port));
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if let Some(owner) = crate::portcheck::tcp_listener_owner(address(port)) {
            if crate::portcheck::tcp_listener_owner(main) == Some(owner) {
                return Ok(());
            }
            break;
        }
        if std::time::Instant::now() >= limit {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err(
        "Не удалось подтвердить отдельный прокси браузеров. Обновите фоновую службу AI Unlocker."
            .into(),
    )
}

pub(super) fn program_keys(paths: &[PathBuf]) -> Vec<String> {
    let mut keys: Vec<_> = paths.iter().map(|p| canonical_dedup_key(p)).collect();
    keys.sort();
    keys.dedup();
    keys
}

pub(super) fn verify(apps: &[PaidApp], port: u16) -> Result<(), String> {
    let ops: Vec<_> = apps
        .iter()
        .filter(|a| a.is_browser())
        .map(|&a| (a, "verify"))
        .collect();
    apply(&ops, port)
}

#[cfg(test)]
pub(crate) fn test_policy_ready(app: PaidApp, port: u16) -> bool {
    let script = format!(
        "{}\nSet-AiuBrowserRoute ([Microsoft.Win32.Registry]::CurrentUser) ([Microsoft.Win32.Registry]::LocalMachine) '{}' 'verify' {port}",
        POLICY.trim_start_matches('\u{feff}'), app.id()
    );
    crate::utils::powershell(&format!("$ErrorActionPreference='Stop'; {script}"))
        .is_some_and(|output| output.status.success())
}

pub(crate) fn public_web_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    // The PAID gateway accepts public DNS names, never IP literals. It also
    // verifies the resolved addresses. Local sites bypass the proxy by policy.
    host.len() <= 253
        && host.rsplit_once('.').is_some_and(|(_, last)| {
            last.bytes().any(|b| b.is_ascii_alphabetic())
                && !last
                    .strip_prefix("0x")
                    .or_else(|| last.strip_prefix("0X"))
                    .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && ![".localhost", ".local", ".internal", ".home.arpa"]
            .iter()
            .any(|suffix| host.to_ascii_lowercase().ends_with(suffix))
}

fn apply(operations: &[(PaidApp, &str)], port: u16) -> Result<(), String> {
    if operations.is_empty() {
        return Ok(());
    }
    if !crate::proxy::is_paid_port(port) {
        return Err("Недопустимый порт PAID для браузеров.".into());
    }
    let mut script = POLICY.trim_start_matches('\u{feff}').to_owned();
    for &(app, mode) in operations {
        script.push_str(&format!(
            "\nSet-AiuBrowserRoute ([Microsoft.Win32.Registry]::CurrentUser) ([Microsoft.Win32.Registry]::LocalMachine) '{}' '{mode}' {port}",
            app.id()
        ));
    }
    ps(&script)
}

pub(super) fn preflight(
    previous: &[PaidApp],
    desired: &[PaidApp],
    port: u16,
    refresh: bool,
) -> Result<(), String> {
    let mut ops = Vec::new();
    for app in BROWSERS {
        if desired.contains(&app) && (refresh || !previous.contains(&app)) {
            if app == PaidApp::Firefox {
                for exe in installations(app) {
                    if let Some(parent) = exe.parent() {
                        // Registry policies take precedence over policies.json.
                        // Even a non-proxy file could be shadowed by adding GPO.
                        if parent
                            .join(r"distribution\policies.json")
                            .try_exists()
                            .map_err(|e| e.to_string())?
                        {
                            return Err("Firefox уже использует policies.json. Настройки браузера оставлены без изменений.".into());
                        }
                    }
                }
            }
            ops.push((app, "check"));
        }
    }
    apply(&ops, port)
}

pub(super) fn configure(
    previous: &[PaidApp],
    desired: &[PaidApp],
    port: u16,
    refresh: bool,
) -> Result<(), String> {
    let mut ops = Vec::new();
    for app in BROWSERS {
        if desired.contains(&app) {
            if refresh || !previous.contains(&app) {
                ops.push((app, "set"));
            }
        } else if previous.contains(&app) || desired.is_empty() {
            // A full disable also recovers a crash between registry and marker.
            ops.push((app, "remove"));
        }
    }
    apply(&ops, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_full_web_names_go_to_the_gateway() {
        for name in ["example.org", "accounts.google.com.", "a-b.XN--P1AI"] {
            assert!(public_web_host(name), "{name}");
        }
        for name in [
            "localhost",
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.3",
            "::1",
            "[::1]",
            "1.2.3.4.",
            "0x7f.0x1",
            "127.0X0001",
            "127.01",
            "not..valid",
            "-invalid.tld",
            "a-.net",
            "internal.local",
            "a.LOCALHOST",
            "host.example:443",
            "user@example.com",
            "abc.example\r\nX: bad",
            "evil.com/path",
        ] {
            assert!(!public_web_host(name), "{name}");
        }
    }

    #[test]
    fn browser_ids_and_listener_are_distinct() {
        for app in BROWSERS {
            assert_eq!(by_name(Path::new(image_name(app))), Some(app));
            assert_eq!(PaidApp::from_id(app.id()), Some(app));
            assert!(!app.include_in_bulk());
        }
        assert_eq!(by_name(Path::new("webview2.exe")), None);
        assert_eq!(by_name(Path::new("msedgewebview2.exe")), None);
        assert_eq!(address(53130).to_string(), "127.0.0.2:53130");
    }

    #[test]
    fn policy_round_trip_in_an_isolated_registry_tree() {
        let suite = include_str!("paid_browser_policy_test.ps1").trim_start_matches('\u{feff}');
        ps(&format!(
            "{}\n{suite}",
            POLICY.trim_start_matches('\u{feff}')
        ))
        .unwrap();
    }
}
