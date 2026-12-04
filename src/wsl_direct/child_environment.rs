//! Pure Windows future-child environment plan; does not launch or read environment.
#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::Command;
use crate::binary_profile::{PROXY_VAR_NEW, WslTransport};
use crate::wsl_direct_gateway_auth::GatewayCredential;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum EnvironmentError {
    InvalidEndpoint,
    AmbiguousPrivateEntry,
    PrivateValueConflict,
    PrivateTransferConflict,
    TransferEncoding,
    InvalidLauncher,
}

/// Presence only: vendor precedence, bypass and actual child inheritance remain unverified.
#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct RoutingUncertainty {
    pub https_proxy_present: bool,
    pub no_proxy_present: bool,
}

/// No Debug: inherited values may contain unrelated sensitive settings.
pub(crate) struct ChildEnvironmentPlan {
    environment: Vec<(OsString, OsString)>,
    pub routing_uncertainty: RoutingUncertainty,
}
impl ChildEnvironmentPlan {
    pub fn environment(&self) -> &[(OsString, OsString)] {
        &self.environment
    }
}

fn same_key(key: &OsStr, canonical: &str) -> bool {
    // Reuse std's actual Windows environment-key comparison, including Unicode.
    // This builder is never executed and never reads the process environment.
    let mut keys = Command::new("");
    keys.env(key, "").env(canonical, "");
    keys.get_envs().count() == 1
}

pub(crate) const VENDOR_LOGIN_ENVIRONMENT: &str = "AGY_WSL_ENV_EXPORTS";
// Desktop 2.38's WSL_SKIPPED_ENV_VARS exports neither the login shell's
// dropped/injected variables nor the guest/bootstrap variables it owns.
const VENDOR_SKIPPED_LOGIN_EXPORTS: &[&str] = &[
    "PWD", "OLDPWD", "SHLVL", "_", "PS1", "PS2", "PROMPT_COMMAND", "TERM", "COLUMNS", "LINES", "SSH_CLIENT",
    "ANTIGRAVITY_RESOLVING_ENVIRONMENT", "DISABLE_AUTO_UPDATE", "ZSH_TMUX_AUTOSTARTED", "ZSH_TMUX_AUTOSTART",
    "ANTIGRAVITY_SERVER_CSRF_TOKEN", "AGY_REQUIRE_AUTHENTICATED_UI_BOOTSTRAP", "ANTIGRAVITY_VSCODE_HOST",
    VENDOR_LOGIN_ENVIRONMENT, "AGY_BROWSER_ACTIVE_PORT_FILE", "AGY_BROWSER_WS_URL",
    "CHROME_DEVTOOLS_MCP_JS", "CHROME_DEVTOOLS_MCP_NO_CONFIG_DISCOVERY",
    "CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS", "CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS",
    "HOME", "IFS", "WSL_DISTRO_NAME", "WSL_INTEROP", "WSLENV",
];

/// Only the exact installed producer may import the vendor's WSLENV carrier.
/// The payload stays in the child environment, outside argv and diagnostics.
pub(crate) struct VendorLoginEnvironment<P> {
    exports: Option<VendorLoginExports>,
    producer: P,
}

impl<P> VendorLoginEnvironment<P> {
    pub(crate) fn prepares_guest(&self) -> bool { self.exports.is_some() }

    pub(crate) fn bind_child(self, command: &mut Command, transport: WslTransport) -> P {
        if let Some(exports) = self.exports {
            command.env(VENDOR_LOGIN_ENVIRONMENT, exports.for_transport(transport));
        }
        self.producer
    }
}

struct VendorLoginExports {
    source: String,
    routing_records: Vec<std::ops::Range<usize>>,
}

impl VendorLoginExports {
    fn for_transport(self, transport: WslTransport) -> String {
        if transport == WslTransport::Disabled || self.routing_records.is_empty() {
            return self.source;
        }
        let mut filtered = String::new();
        let mut start = 0;
        for record in self.routing_records {
            filtered.push_str(&self.source[start..record.start]);
            start = record.end;
        }
        filtered.push_str(&self.source[start..]);
        if filtered.ends_with('\n') { filtered.pop(); }
        filtered
    }
}

pub(crate) fn receive_vendor_login_environment<P>(
    inherited: &[(OsString, OsString)],
    (imports, producer): (bool, P),
) -> Result<VendorLoginEnvironment<P>, String> {
    if !imports { return Ok(VendorLoginEnvironment { exports: None, producer }); }
    let mut carriers = inherited.iter().filter(|(key, _)| same_key(key, VENDOR_LOGIN_ENVIRONMENT));
    let Some((key, value)) = carriers.next() else {
        return Ok(VendorLoginEnvironment { exports: None, producer });
    };
    let invalid = "invalid vendor WSL login environment carrier";
    if key.as_os_str() != OsStr::new(VENDOR_LOGIN_ENVIRONMENT) || carriers.next().is_some() {
        return Err(invalid.into());
    }
    let mut transfers = inherited.iter().filter(|(key, _)| same_key(key, "WSLENV"));
    let (_, entries) = transfers.next().ok_or(invalid)?;
    if transfers.next().is_some() { return Err(invalid.into()); }
    let mut declarations = entries.to_str().ok_or(invalid)?.split(':').filter(|entry| {
        same_key(OsStr::new(entry.split_once('/').map_or(*entry, |(name, _)| name)), VENDOR_LOGIN_ENVIRONMENT)
    });
    if declarations.next() != Some("AGY_WSL_ENV_EXPORTS/u") || declarations.next().is_some() {
        return Err(invalid.into());
    }
    let value = value.to_str().ok_or(invalid)?;
    let exports = checked_vendor_exports(value)?;
    Ok(VendorLoginEnvironment { exports: Some(exports), producer })
}

fn checked_vendor_exports(source: &str) -> Result<VendorLoginExports, String> {
    let invalid = "invalid vendor WSL login environment exports";
    if source.contains('\0') { return Err(invalid.into()); }
    let mut remaining = source;
    let mut names = std::collections::HashSet::new();
    let mut routing_records = Vec::new();
    loop {
        let (name, value) = remaining.strip_prefix("export ").and_then(|line| line.split_once('='))
            .ok_or(invalid)?;
        let mut name_bytes = name.bytes();
        if !name_bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            || !name_bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || !names.insert(name)
            || VENDOR_SKIPPED_LOGIN_EXPORTS.contains(&name) {
            return Err(invalid.into());
        }
        let mut tail = value.strip_prefix('\'').ok_or(invalid)?;
        loop {
            let (_, after_quote) = tail.split_once('\'').ok_or(invalid)?;
            // The producer escapes a literal quote as: close, escaped quote, reopen.
            if let Some(reopened) = after_quote.strip_prefix("\\''") { tail = reopened; }
            else { tail = after_quote; break; }
        }
        // Keep byte ranges of whole declarations, including their separator.
        // The caller's actual transport is received only after this check.
        let next = if tail.is_empty() { tail } else { tail.strip_prefix('\n').ok_or(invalid)? };
        if matches!(name, "AG_WSLPROXY" | PROXY_VAR_NEW) {
            routing_records.push(source.len() - remaining.len()..source.len() - next.len());
        }
        if tail.is_empty() {
            return Ok(VendorLoginExports { source: source.to_owned(), routing_records });
        }
        remaining = next;
    }
}

/// Session/launch owner supplies its independently validated, retained actual endpoint.
/// This leaf checks URL shape only; it proves neither topology nor Desktop/server route.
pub(crate) fn plan_child_environment(
    inherited: &[(OsString, OsString)],
    endpoint: SocketAddrV4,
) -> Result<ChildEnvironmentPlan, EnvironmentError> {
    plan_proxy_environment(inherited, endpoint, "AG_WSLPROXY", "AG_WSLPROXY/u", None)
}

/// Used only by the actual selected NAT consumer, never the Desktop command.
pub(crate) fn plan_authenticated_child_environment(
    inherited: &[(OsString, OsString)],
    endpoint: SocketAddrV4,
    credential: &GatewayCredential,
) -> Result<ChildEnvironmentPlan, EnvironmentError> {
    plan_proxy_environment(inherited, endpoint, "AG_WSLPROXY", "AG_WSLPROXY/u", Some(credential))
}

/// The caller has qualified the existing Desktop relay in the selected mirrored guest.
pub(crate) fn plan_desktop_relay_environment(
    inherited: &[(OsString, OsString)],
    endpoint: SocketAddrV4,
) -> Result<ChildEnvironmentPlan, EnvironmentError> {
    if endpoint.ip() != &Ipv4Addr::LOCALHOST {
        return Err(EnvironmentError::InvalidEndpoint);
    }
    plan_proxy_environment(inherited, endpoint, PROXY_VAR_NEW, "AG_LS_PROXY/u", None)
}

fn plan_proxy_environment(
    inherited: &[(OsString, OsString)],
    endpoint: SocketAddrV4,
    proxy_key: &str,
    transfer_entry: &str,
    credential: Option<&GatewayCredential>,
) -> Result<ChildEnvironmentPlan, EnvironmentError> {
    let ip = endpoint.ip();
    if endpoint.port() == 0 || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err(EnvironmentError::InvalidEndpoint);
    }
    let mut proxy = None;
    let mut transfer = None;
    let mut uncertainty = RoutingUncertainty::default();
    for (index, (key, _)) in inherited.iter().enumerate() {
        if proxy_key == PROXY_VAR_NEW && same_key(key, "AG_WSLPROXY") {
            return Err(EnvironmentError::PrivateValueConflict);
        }
        if same_key(key, proxy_key) && proxy.replace(index).is_some() {
            return Err(EnvironmentError::AmbiguousPrivateEntry);
        }
        if same_key(key, "WSLENV") && transfer.replace(index).is_some() {
            return Err(EnvironmentError::AmbiguousPrivateEntry);
        }
        uncertainty.https_proxy_present |= same_key(key, "HTTPS_PROXY");
        uncertainty.no_proxy_present |= same_key(key, "NO_PROXY");
    }
    let url = OsString::from(match credential {
        Some(credential) => credential.proxy_url(endpoint),
        None => format!("http://{endpoint}"),
    });
    if proxy.is_some_and(|index| inherited[index].1 != url) {
        return Err(EnvironmentError::PrivateValueConflict);
    }
    let existing = match transfer {
        Some(index) => inherited[index]
            .1
            .to_str()
            .ok_or(EnvironmentError::TransferEncoding)?,
        None => "",
    };
    let mut private_transfer = false;
    for entry in existing.split(':') {
        let name = entry.split_once('/').map_or(entry, |(name, _)| name);
        if proxy_key == PROXY_VAR_NEW && same_key(OsStr::new(name), "AG_WSLPROXY") {
            return Err(EnvironmentError::PrivateTransferConflict);
        }
        if same_key(OsStr::new(name), proxy_key) {
            if private_transfer {
                return Err(EnvironmentError::AmbiguousPrivateEntry);
            }
            if entry != transfer_entry {
                return Err(EnvironmentError::PrivateTransferConflict);
            }
            private_transfer = true;
        }
    }
    let merged = if private_transfer {
        existing.to_owned()
    } else {
        let separator = if existing.is_empty() || existing.ends_with(':') {
            ""
        } else {
            ":"
        };
        format!("{existing}{separator}{transfer_entry}")
    };
    let mut environment = inherited.to_vec();
    if proxy.is_none() {
        environment.push((proxy_key.into(), url));
    }
    match transfer {
        Some(index) => environment[index].1 = merged.into(),
        None => environment.push(("WSLENV".into(), merged.into())),
    }
    Ok(ChildEnvironmentPlan {
        environment,
        routing_uncertainty: uncertainty,
    })
}

/// Add the Windows-only producer selector. It is passed by JavaScript as argv,
/// never through WSLENV. Keep the existing proxy-plan owner and key semantics.
pub(crate) fn plan_hook_environment(
    inherited: &[(OsString, OsString)],
    endpoint: SocketAddrV4,
    launcher: &str,
) -> Result<ChildEnvironmentPlan, EnvironmentError> {
    if !valid_launcher(launcher) {
        return Err(EnvironmentError::InvalidLauncher);
    }
    let mut found = false;
    for (key, value) in inherited {
        if same_key(key, "AG_WSL_LAUNCHER") {
            if found {
                return Err(EnvironmentError::AmbiguousPrivateEntry);
            }
            found = true;
            if value != OsStr::new(launcher) {
                return Err(EnvironmentError::PrivateValueConflict);
            }
        }
        if same_key(key, "WSLENV") {
            let value = value.to_str().ok_or(EnvironmentError::TransferEncoding)?;
            if value.split(':').any(|entry| {
                let name = entry.split_once('/').map_or(entry, |(name, _)| name);
                same_key(OsStr::new(name), "AG_WSL_LAUNCHER")
            }) {
                return Err(EnvironmentError::PrivateTransferConflict);
            }
        }
    }
    let mut plan = plan_child_environment(inherited, endpoint)?;
    if !found {
        plan.environment
            .push(("AG_WSL_LAUNCHER".into(), launcher.into()));
    }
    Ok(plan)
}

pub(crate) fn valid_launcher(launcher: &str) -> bool {
    launcher.starts_with('/')
        && launcher != "/"
        && !launcher.chars().any(char::is_control)
        && !launcher[1..]
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_exports_use_only_the_recognized_transferred_carrier() {
        let payload = "export FIXTURE='quote'\\''d\n$dollar'";
        let valid = env(&[(VENDOR_LOGIN_ENVIRONMENT, payload),
            ("WSLENV", "OTHER/u:AGY_WSL_ENV_EXPORTS/u")]);
        let received = receive_vendor_login_environment(&valid, (true, ())).unwrap();
        assert!(received.prepares_guest());
        let mut command = Command::new("");
        received.bind_child(&mut command, WslTransport::Disabled);
        assert_eq!(command.get_envs().next(), Some((OsStr::new(VENDOR_LOGIN_ENVIRONMENT), Some(OsStr::new(payload)))));
        for transfer in ["OTHER/u", "AGY_WSL_ENV_EXPORTS", "AGY_WSL_ENV_EXPORTS/p",
            "AGY_WSL_ENV_EXPORTS/u:AGY_WSL_ENV_EXPORTS/u"] {
            let invalid = env(&[(VENDOR_LOGIN_ENVIRONMENT, payload), ("WSLENV", transfer)]);
            assert!(receive_vendor_login_environment(&invalid, (true, ())).is_err(), "{transfer}");
        }
    }

    #[test]
    fn both_vendor_hooks_keep_their_pins_with_and_without_a_carrier() {
        let old_ambient = env(&[(VENDOR_LOGIN_ENVIRONMENT, "unrelated host value")]);
        let new_carrier = env(&[(VENDOR_LOGIN_ENVIRONMENT, "export NOTE='fixture'"),
            ("WSLENV", "AGY_WSL_ENV_EXPORTS/u")]);
        for (imports, inherited, prepares_guest) in [
            (false, &[][..], false), (false, old_ambient.as_slice(), false),
            (true, &[][..], false), (true, new_carrier.as_slice(), true),
        ] {
            let held = std::rc::Rc::new(());
            let received = receive_vendor_login_environment(inherited, (imports, held.clone())).unwrap();
            assert_eq!(received.prepares_guest(), prepares_guest);
            let mut command = Command::new("");
            let spawn_pin = received.bind_child(&mut command, WslTransport::Disabled);
            assert_eq!(command.get_envs().count(), usize::from(prepares_guest));
            assert!(std::rc::Rc::ptr_eq(&spawn_pin, &held));
        }
    }

    #[test]
    fn vendor_exports_reject_shell_and_cannot_override_selected_transport() {
        let payload = "export FIXTURE='literal; echo fixture'\nexport AG_WSLPROXY='ambient-gateway'\nexport AG_LS_PROXY='ambient-relay'";
        assert_eq!(checked_vendor_exports(payload).unwrap().for_transport(WslTransport::Disabled), payload);
        assert_eq!(checked_vendor_exports(payload).unwrap().for_transport(WslTransport::Gateway),
            "export FIXTURE='literal; echo fixture'");
        for invalid in [
            "echo fixture", "export FIXTURE=unquoted", "export FIXTURE='value'; echo fixture",
            "export FIXTURE='first'\nexport FIXTURE='second'", "export FIXTURE='unterminated",
        ] {
            assert!(checked_vendor_exports(invalid).is_err());
        }
    }

    #[test]
    fn vendor_exports_use_the_transport_received_after_carrier_validation() {
        let payload = "export AG_WSLPROXY='fixture\nrelay'\nexport NOTE='kept\nvalue'\nexport AG_LS_PROXY='fixture'";
        let inherited = env(&[(VENDOR_LOGIN_ENVIRONMENT, payload), ("WSLENV", "AGY_WSL_ENV_EXPORTS/u")]);
        for (initial, actual, expected) in [
            (WslTransport::Gateway, WslTransport::Disabled, payload),
            (WslTransport::Disabled, WslTransport::Gateway, "export NOTE='kept\nvalue'"),
            (WslTransport::Disabled, WslTransport::DesktopRelay, "export NOTE='kept\nvalue'"),
        ] {
            let received = receive_vendor_login_environment(&inherited, (true, initial)).unwrap();
            let mut command = Command::new("");
            let earlier_observation = received.bind_child(&mut command, actual);
            assert_eq!(earlier_observation, initial);
            assert_eq!(command.get_envs().next(),
                Some((OsStr::new(VENDOR_LOGIN_ENVIRONMENT), Some(OsStr::new(expected)))));
        }
    }

    #[test]
    fn vendor_exports_keep_supported_shell_values_and_reject_upstream_exclusions() {
        let payload = "export PATH='/fixture/bin'\nexport LANG='ru_RU.UTF-8'\nexport https_proxy='fixture'\n\
            export FIXTURE_NOTE='first line\nquote'\\''d second line'";
        assert_eq!(checked_vendor_exports(payload).unwrap().for_transport(WslTransport::Disabled), payload);
        for excluded in VENDOR_SKIPPED_LOGIN_EXPORTS {
            let input = format!("{payload}\nexport {excluded}='/different-fixture-home'");
            assert!(checked_vendor_exports(&input).is_err(), "{excluded}");
        }
    }
    use std::os::windows::ffi::OsStringExt;

    fn endpoint() -> SocketAddrV4 {
        SocketAddrV4::new([192, 0, 2, 10].into(), 54321)
    }
    fn env(values: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        values.iter().map(|(k, v)| (k.into(), v.into())).collect()
    }
    fn value<'a>(plan: &'a ChildEnvironmentPlan, key: &str) -> &'a OsStr {
        &plan.environment().iter().find(|(k, _)| k == key).unwrap().1
    }

    #[test]
    fn missing_empty_and_foreign_transfer_settings_are_preserved() {
        for inherited in [
            env(&[]),
            env(&[("WSLENV", "")]),
            env(&[("WSLENV", "KEEP/plw:AG_LS_PROXY/u:Other/unknown:")]),
        ] {
            let original = inherited.clone();
            let plan = plan_child_environment(&inherited, endpoint()).unwrap();
            assert_eq!(inherited, original);
            assert_eq!(value(&plan, "AG_WSLPROXY"), "http://192.0.2.10:54321");
            let expected = if original.first().is_some_and(|(_, v)| !v.is_empty()) {
                "KEEP/plw:AG_LS_PROXY/u:Other/unknown:AG_WSLPROXY/u"
            } else {
                "AG_WSLPROXY/u"
            };
            assert_eq!(value(&plan, "WSLENV"), expected);
            assert_eq!(plan.routing_uncertainty, RoutingUncertainty::default());
        }
    }

    #[test]
    fn foreign_values_are_opaque_and_presence_does_not_claim_precedence() {
        let mut inherited = env(&[
            ("AG_LS_PROXY", "native-marker"),
            ("https_proxy", ""),
            ("NO_PROXY", "opaque-bypass"),
            ("WSLENV", "FOREIGN/p"),
        ]);
        inherited.push(("OPAQUE".into(), OsString::from_wide(&[0xd800])));
        let plan = plan_child_environment(&inherited, endpoint()).unwrap();
        for i in [0, 1, 2, 4] {
            assert_eq!(plan.environment()[i], inherited[i]);
        }
        assert!(plan.routing_uncertainty.https_proxy_present);
        assert!(plan.routing_uncertainty.no_proxy_present);
    }

    #[test]
    fn identical_private_plan_is_idempotent() {
        let inherited = env(&[
            ("AG_WSLPROXY", "http://192.0.2.10:54321"),
            ("WSLENV", "KEEP/u:AG_WSLPROXY/u"),
        ]);
        assert_eq!(
            plan_child_environment(&inherited, endpoint())
                .unwrap()
                .environment(),
            inherited.as_slice()
        );
    }

    #[test]
    fn private_conflicts_and_case_insensitive_duplicates_fail_closed() {
        let bad = [
            env(&[("ag_wslproxy", "other")]),
            env(&[("AG_WSLPROXY", "same"), ("ag_wslproxy", "same")]),
            env(&[("WSLENV", ""), ("wslenv", "")]),
            env(&[("WSLENV", "AG_WSLPROXY/p")]),
            env(&[("WSLENV", "AG_WSLPROXY")]),
            env(&[("WSLENV", "ag_wslproxy/u")]),
            env(&[("WSLENV", "AG_WSLPROXY/u:AG_WSLPROXY/u")]),
        ];
        for inherited in bad {
            assert!(plan_child_environment(&inherited, endpoint()).is_err());
        }
    }

    #[test]
    fn unusable_endpoint_or_unmergeable_transfer_list_is_rejected() {
        for endpoint in [
            SocketAddrV4::new([0, 0, 0, 0].into(), 1),
            SocketAddrV4::new([224, 0, 0, 1].into(), 1),
            SocketAddrV4::new([255, 255, 255, 255].into(), 1),
            SocketAddrV4::new([192, 0, 2, 10].into(), 0),
        ] {
            assert!(plan_child_environment(&[], endpoint).is_err());
        }
        assert!(plan_child_environment(
            &[("WSLENV".into(), OsString::from_wide(&[0xd800]))],
            endpoint()
        )
        .is_err());
    }

    #[test]
    fn hook_selector_is_child_only_and_conflicts_fail_closed() {
        let inherited = env(&[("HTTPS_PROXY", "opaque"), ("WSLENV", "KEEP/p")]);
        let launcher = "/test-fixtures/home/selected/helper digest/launch";
        let plan = plan_hook_environment(&inherited, endpoint(), launcher).unwrap();
        assert_eq!(value(&plan, "AG_WSL_LAUNCHER"), launcher);
        assert_eq!(value(&plan, "WSLENV"), "KEEP/p:AG_WSLPROXY/u");
        assert_eq!(value(&plan, "HTTPS_PROXY"), "opaque");
        assert!(plan.routing_uncertainty.https_proxy_present);
        assert_eq!(
            plan_hook_environment(plan.environment(), endpoint(), launcher)
                .unwrap()
                .environment(),
            plan.environment()
        );
        for bad in ["", "/", "relative", "/a/../b", "/a//b", "/a\n"] {
            assert!(plan_hook_environment(&[], endpoint(), bad).is_err());
        }
        for bad in [
            env(&[("ag_wsl_launcher", "other")]),
            env(&[("AG_WSL_LAUNCHER", launcher), ("ag_wsl_launcher", launcher)]),
            env(&[("WSLENV", "AG_WSL_LAUNCHER/u")]),
            env(&[("WSLENV", "ag_wsl_launcher")]),
        ] {
            assert!(plan_hook_environment(&bad, endpoint(), launcher).is_err());
        }
    }

    #[test]
    fn desktop_relay_uses_only_desktop_channel_in_selected_child() {
        let endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53129);
        let inherited = env(&[("HTTPS_PROXY", "opaque"), ("WSLENV", "KEEP/p:")]);
        let plan = plan_desktop_relay_environment(&inherited, endpoint).unwrap();
        assert_eq!(value(&plan, PROXY_VAR_NEW), "http://127.0.0.1:53129");
        assert_eq!(value(&plan, "WSLENV"), "KEEP/p:AG_LS_PROXY/u");
        assert_eq!(value(&plan, "HTTPS_PROXY"), "opaque");
        assert_eq!(inherited, env(&[("HTTPS_PROXY", "opaque"), ("WSLENV", "KEEP/p:")]));
        assert_eq!(plan_desktop_relay_environment(plan.environment(), endpoint).unwrap().environment(), plan.environment());
        for conflict in [
            env(&[("ag_ls_proxy", "http://127.0.0.1:1")]),
            env(&[("AG_LS_PROXY", "http://127.0.0.1:53129"), ("ag_ls_proxy", "http://127.0.0.1:53129")]),
            env(&[("WSLENV", "AG_LS_PROXY/p")]),
            env(&[("WSLENV", "AG_LS_PROXY/u:AG_LS_PROXY/u")]),
            env(&[("AG_WSLPROXY", "http://127.0.0.1:53129")]),
            env(&[("WSLENV", "AG_WSLPROXY/u")]),
        ] {
            assert!(plan_desktop_relay_environment(&conflict, endpoint).is_err());
        }
        assert!(plan_desktop_relay_environment(&[], SocketAddrV4::new([127,0,0,2].into(), 53129)).is_err());
    }

    #[test]
    fn selected_nat_consumer_url_supplies_basic_without_spilling_to_other_plans() {
        use crate::wsl_direct_gateway::RequestHead;
        use std::sync::{Arc, atomic::AtomicBool};

        let inherited = [(OsString::from("NO_PROXY"), OsString::from("keep.example"))];
        let credential = GatewayCredential::fixture(0x33);
        let endpoint = "192.0.2.1:49152".parse().unwrap();
        let plan = plan_authenticated_child_environment(&inherited, endpoint, &credential).unwrap();
        let proxy = plan.environment().iter().find(|(key, _)| key == "AG_WSLPROXY").unwrap();
        let url = url::Url::parse(proxy.1.to_str().unwrap()).unwrap();
        assert_eq!(url.host_str(), Some("192.0.2.1"));
        assert_eq!(url.port(), Some(49152));
        assert_eq!(plan.environment().iter().filter(|(key, _)| key == "AG_WSLPROXY").count(), 1);
        assert!(plan.environment().contains(&(OsString::from("WSLENV"), OsString::from("AG_WSLPROXY/u"))));
        assert!(plan.environment().contains(&inherited[0]));
        let password = url.password().unwrap();
        assert!(plan.environment().iter().filter(|(key, _)| key != "AG_WSLPROXY")
            .all(|(_, value)| !value.to_string_lossy().contains(password)));

        // The synthetic vendor consumes the actual proxy URL and builds the
        // standard CONNECT header rather than handling a second secret path.
        let basic = crate::upstream::basic(&format!("{}:{password}", url.username()));
        let head = format!("CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {basic}\r\n\r\n");
        let request = format!("{head}opaque");
        let peer: std::net::SocketAddr = "192.0.2.2:51000".parse().unwrap();
        let verifier = Arc::new(credential.verifier(Arc::new(AtomicBool::new(false))));
        let mut parser = RequestHead::new(peer.ip(), peer, head.len(), verifier).unwrap();
        let admitted = parser.push(request.as_bytes()).unwrap();
        assert!(admitted.authority.is_some());
        assert_eq!(&request.as_bytes()[admitted.consumed..], b"opaque");

        let desktop = plan_hook_environment(&inherited, endpoint, "/opt/ag-fixture-helper").unwrap();
        let mirrored = plan_desktop_relay_environment(&inherited, "127.0.0.1:53129".parse().unwrap()).unwrap();
        for other in [&desktop, &mirrored] {
            assert!(other.environment().contains(&inherited[0]));
            assert!(other.environment().iter().all(|(_, value)| !value.to_string_lossy().contains(password)));
        }
        assert_eq!(inherited.len(), 1);
    }
}
