//! Actual Linux-side environment qualification for the Desktop relay profile.

use crate::{binary_profile::PROXY_VAR_NEW, gate_hosts::public_dns_hosts};
use std::ffi::OsStr;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RelayEnvironmentIssue {
    Endpoint,
    Bypass,
    Encoding,
}

impl RelayEnvironmentIssue {
    pub(crate) fn wire(self) -> u8 {
        match self { Self::Endpoint => 1, Self::Bypass => 2, Self::Encoding => 3 }
    }
}

pub(crate) fn receive(port: u16) -> Result<(), RelayEnvironmentIssue> {
    qualify(port, std::env::var_os(PROXY_VAR_NEW).as_deref(), std::env::var_os("AG_WSLPROXY").is_some(),
        std::env::var_os("no_proxy").as_deref(), std::env::var_os("NO_PROXY").as_deref())
}

fn qualify(port: u16, proxy: Option<&OsStr>, foreign: bool, lower: Option<&OsStr>, upper: Option<&OsStr>)
    -> Result<(), RelayEnvironmentIssue> {
    let expected = format!("http://127.0.0.1:{port}");
    if port == 0 || foreign || proxy != Some(OsStr::new(&expected)) {
        return Err(RelayEnvironmentIssue::Endpoint);
    }
    // The actual vendor ELF reads nonempty lowercase first. The matcher below
    // is limited to its verified DNS HTTPS targets; IP/CIDR rules cannot match
    // those URL hosts. None of the received environment is modified or logged.
    let selected = lower.filter(|v| !v.is_empty()).or(upper).unwrap_or_else(|| OsStr::new(""));
    let value = selected.to_str().ok_or(RelayEnvironmentIssue::Encoding)?;
    for entry in value.split(',') {
        if bypasses_gate_host(entry)? { return Err(RelayEnvironmentIssue::Bypass); }
    }
    Ok(())
}

fn bypasses_gate_host(token: &str) -> Result<bool, RelayEnvironmentIssue> {
    let token = token.trim().to_ascii_lowercase();
    if token == "*" { return Ok(true); }
    // The selected ELF matrix established ASCII matching. An unexpected
    // Unicode rule can map to an ASCII gate under the vendor's normalization.
    if !token.is_ascii() { return Err(RelayEnvironmentIssue::Encoding); }
    let (host, port) = if let Some(bracketed) = token.strip_prefix('[') {
        let Some((host, port)) = bracketed.split_once("]:") else { return Ok(false) };
        (host, port)
    } else if let Some((host, port)) = token.split_once(':') {
        (host, port)
    } else { (token.as_str(), "") };
    if !port.is_empty() && port != "443" { return Ok(false); }
    let host = host.strip_prefix('*').filter(|rest| rest.starts_with('.')).unwrap_or(host);
    let (domain, subdomain_only) = host.strip_prefix('.').map_or((host, false), |rest| (rest, true));
    if domain.is_empty() { return Ok(false); }
    Ok(public_dns_hosts().any(|target| {
        (!subdomain_only && target == domain)
            || target.strip_suffix(domain).is_some_and(|prefix| prefix.ends_with('.'))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_vendor_bypass_scope_and_lowercase_precedence() {
        let proxy = Some(OsStr::new("http://127.0.0.1:53129"));
        let guard = |lower: Option<&str>, upper: Option<&str>| {
            qualify(53129, proxy, false, lower.map(OsStr::new), upper.map(OsStr::new))
        };
        for matched in ["*", " GOOGLEAPIS.COM ", ".googleapis.com", "*.googleapis.com:443",
            "cloudcode-pa.googleapis.com", "[daily-cloudcode-pa.googleapis.com]:443", "aicode.googleapis.com:443"] {
            assert_eq!(guard(Some(matched), None), Err(RelayEnvironmentIssue::Bypass));
        }
        for unrelated in ["", "localhost,127.0.0.0/8", "googleapis.com:444", "*.cloudcode-pa.googleapis.com",
            "googleapis.com:0443", "notgoogleapis.com", "https://googleapis.com", "[::1]:443", "aicode.googleapis.com."] {
            assert_eq!(guard(Some(unrelated), None), Ok(()));
        }
        assert_eq!(guard(Some("localhost"), Some("*")), Ok(()));
        assert_eq!(guard(Some(""), Some("*")), Err(RelayEnvironmentIssue::Bypass));
        assert_eq!(guard(Some("example.org,ＧＯＯＧＬＥＡＰＩＳ．ＣＯＭ"), None), Err(RelayEnvironmentIssue::Encoding));
        assert_eq!(qualify(53129, Some(OsStr::new("http://user:opaque@127.0.0.1:53129")), false, None, None),
            Err(RelayEnvironmentIssue::Endpoint));
        assert_eq!(qualify(53129, proxy, true, None, None), Err(RelayEnvironmentIssue::Endpoint));
    }
}
