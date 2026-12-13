//! Windows browser identification and recovery of pre-extension policies.
//! New routes are per extension profile and never install a browser policy.

use super::{canonical_dedup_key, dedup_paths_canonical, ps};
use crate::paid::PaidApp;
use std::net::TcpStream;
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
}

pub(crate) fn client(stream: &TcpStream) -> Option<Peer> {
    identify(crate::portcheck::client_pid(stream)?)
}

pub(crate) fn identify(pid: u32) -> Option<Peer> {
    let image = crate::portcheck::process_image(pid)?;
    let app = by_name(&image)?;
    let actual = canonical_dedup_key(&image);
    let installed = installations(app)
        .iter()
        .any(|path| canonical_dedup_key(path) == actual);
    if !installed
        || crate::paid_firewall::process_sid(pid).ok()? != crate::paid_firewall::current_sid().ok()?
    {
        return None;
    }
    Some(Peer { app })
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

pub(super) fn configure(
    previous: &[PaidApp],
    desired: &[PaidApp],
    port: u16,
) -> Result<(), String> {
    if desired.iter().any(|a| a.is_browser()) {
        return Err("Для браузеров подключите расширение AI Unlocker.".into());
    }
    // A full disable also recovers a crash between registry and marker.
    let ops: Vec<_> = BROWSERS.into_iter()
        .filter(|app| previous.contains(app) || desired.is_empty())
        .map(|app| (app, "remove"))
        .collect();
    apply(&ops, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_ids_are_distinct_and_excluded_from_bulk() {
        for app in BROWSERS {
            assert_eq!(by_name(Path::new(image_name(app))), Some(app));
            assert_eq!(PaidApp::from_id(app.id()), Some(app));
            assert!(!app.include_in_bulk());
        }
        assert_eq!(by_name(Path::new("webview2.exe")), None);
        assert_eq!(by_name(Path::new("msedgewebview2.exe")), None);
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
