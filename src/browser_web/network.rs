//! Observe Windows proxy settings and browser socket evidence. Nothing in this
//! module changes the network, probes a destination, or stores visited addresses.
use super::Browser;
use crate::paid_windows::browsers;
use crate::relay_traffic::{sources_link, Link};
use std::net::IpAddr;
use std::ptr;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{GetLastError, GlobalFree, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::NetworkManagement::IpHelper as ip;
use windows_sys::Win32::Networking::{
    WinHttp as http,
    WinSock::{AF_INET, AF_INET6},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum SystemProxy {
    Direct,
    Configured,
    Unknown,
}

fn is_valid_wpad_url(url: &str) -> bool {
    if url.is_empty()
        || url.bytes().any(|b| b < 0x20 || b == 0x7f)
        || url.chars().any(char::is_whitespace)
    {
        return false;
    }
    let rest = if url.len() >= 7 && url[..7].eq_ignore_ascii_case("http://") {
        &url[7..]
    } else if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        &url[8..]
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let valid_port = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n != 0);
    if let Some(inside) = authority.strip_prefix('[') {
        let Some((host, tail)) = inside.split_once(']') else {
            return false;
        };
        if host.is_empty() || !host.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return false;
        }
        return tail.is_empty() || tail.strip_prefix(':').is_some_and(valid_port);
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port {
        if p.contains(':') || !valid_port(p) {
            return false;
        }
    }
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

unsafe fn read_wide_bounded(ptr: *const u16, max_len: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut units = Vec::new();
    for i in 0..max_len {
        // SAFETY: caller guarantees `ptr` points to a NUL-terminated UTF-16 buffer.
        let ch = unsafe { *ptr.add(i) };
        if ch == 0 {
            return String::from_utf16(&units).ok();
        }
        units.push(ch);
    }
    None
}

/// Chrome's PAC API replaces a profile setting. Only layer it over a confirmed
/// direct connection. Windows enables auto-detection by default even when no
/// WPAD server exists, so check the result, not just the checkbox.
#[derive(Default)]
pub(super) struct ProxyCheck {
    auto: Option<(Instant, SystemProxy)>,
}

impl ProxyCheck {
    pub(super) fn read(&mut self) -> SystemProxy {
        use SystemProxy::*;
        let mut config = http::WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default();
        // SAFETY: WinHTTP fills the initialized struct and allocates its strings
        // with GlobalAlloc. No addresses or bypass lists leave this function.
        let configured = unsafe {
            if http::WinHttpGetIEProxyConfigForCurrentUser(&mut config) == 0 {
                return Unknown;
            }
            let configured = [config.lpszProxy, config.lpszAutoConfigUrl]
                .iter()
                .any(|&p| !p.is_null() && *p != 0);
            for p in [
                config.lpszProxy,
                config.lpszAutoConfigUrl,
                config.lpszProxyBypass,
            ] {
                if !p.is_null() {
                    GlobalFree(p.cast());
                }
            }
            configured
        };
        if configured || config.fAutoDetect == 0 {
            self.auto = None;
            return if configured { Configured } else { Direct };
        }
        if let Some((at, result)) = self.auto {
            if at.elapsed() < Duration::from_secs(30) {
                return result;
            }
        }
        let mut url = ptr::null_mut();
        let flags = http::WINHTTP_AUTO_DETECT_TYPE_DHCP | http::WINHTTP_AUTO_DETECT_TYPE_DNS_A;
        // SAFETY: the output is a WinHTTP-allocated, NUL-terminated URL. We
        // validate its syntax and release it without downloading or logging it.
        let result = unsafe {
            if http::WinHttpDetectAutoProxyConfigUrl(flags, &mut url) != 0 {
                if url.is_null() {
                    Direct
                } else {
                    let valid = read_wide_bounded(url, 4096)
                        .is_some_and(|s| is_valid_wpad_url(&s));
                    GlobalFree(url.cast());
                    if valid {
                        Configured
                    } else {
                        Direct
                    }
                }
            } else if GetLastError() == http::ERROR_WINHTTP_AUTODETECTION_FAILED {
                Direct
            } else {
                Unknown
            }
        };
        self.auto = Some((Instant::now(), result));
        result
    }
}

/// Match the browser on the native messaging pipes, including launches through
/// an intermediate shell. A manually supplied extension ID is insufficient.
pub(super) fn browser_parent() -> Option<Browser> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    };
    for pipe in [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
    ] {
        for identify in [GetNamedPipeClientProcessId, GetNamedPipeServerProcessId] {
            let mut pid = 0;
            // SAFETY: stdio owns these handles. Windows writes only the PID.
            if unsafe { identify(pipe, &mut pid) } != 0 && pid != std::process::id() {
                if let Some(peer) = browsers::identify(pid) {
                    return Some(peer);
                }
            }
        }
    }
    None
}

// MIB_TCP[6]TABLE_OWNER_PID has a DWORD count followed by 4-byte aligned rows.
// Reject mixed or ambiguous routes: a tunnel adapter existing on the machine
// does not prove that the browser used it for this main-frame response.
pub(super) fn browser_link(browser: Browser, remote: IpAddr) -> Option<Link> {
    let remote = remote.to_canonical();
    if remote.is_loopback() || remote.is_unspecified() {
        return None;
    }
    let af = if remote.is_ipv4() { AF_INET } else { AF_INET6 };
    let mut bytes = 0u32;
    let class = ip::TCP_TABLE_OWNER_PID_CONNECTIONS;
    // SAFETY: the first call only returns the size. The second buffer has
    // sufficient space and alignment for either Windows owner-PID table.
    let result =
        unsafe { ip::GetExtendedTcpTable(ptr::null_mut(), &mut bytes, 0, af.into(), class, 0) };
    if result != ERROR_INSUFFICIENT_BUFFER || !(4..=16_777_216).contains(&bytes) {
        return None;
    }
    let mut buf = vec![0u32; bytes as usize / 4 + 128];
    bytes = (buf.len() * 4) as u32;
    if unsafe {
        ip::GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut bytes, 0, af.into(), class, 0)
    } != 0
    {
        return None;
    }
    let count = buf[0] as usize;
    let mut sources = Vec::new();
    let mut add = |state: u32, dst: IpAddr, port: u32, src: IpAddr, pid: u32| {
        if state == ip::MIB_TCP_STATE_ESTAB as u32
            && dst == remote
            && u16::from_be(port as u16) == 443
            && browsers::identify(pid) == Some(browser)
            && !sources.contains(&src)
        {
            sources.push(src);
        }
    };
    let data = &buf[1..];
    if remote.is_ipv4() {
        if count > std::mem::size_of_val(data) / size_of::<ip::MIB_TCPROW_OWNER_PID>() {
            return None;
        }
        // SAFETY: length checked above. This repr(C) struct consists of DWORDs.
        let rows = unsafe {
            std::slice::from_raw_parts(data.as_ptr().cast::<ip::MIB_TCPROW_OWNER_PID>(), count)
        };
        for r in rows {
            add(
                r.dwState,
                IpAddr::from(r.dwRemoteAddr.to_ne_bytes()),
                r.dwRemotePort,
                IpAddr::from(r.dwLocalAddr.to_ne_bytes()),
                r.dwOwningPid,
            );
        }
    } else {
        if count > std::mem::size_of_val(data) / size_of::<ip::MIB_TCP6ROW_OWNER_PID>() {
            return None;
        }
        // SAFETY: length checked above. IPv6 rows have the same DWORD alignment.
        let rows = unsafe {
            std::slice::from_raw_parts(data.as_ptr().cast::<ip::MIB_TCP6ROW_OWNER_PID>(), count)
        };
        for r in rows {
            add(
                r.dwState,
                IpAddr::from(r.ucRemoteAddr),
                r.dwRemotePort,
                IpAddr::from(r.ucLocalAddr),
                r.dwOwningPid,
            );
        }
    }
    if sources.len() == 1 {
        sources_link(&sources)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_wpad_urls_and_rejects_dhcp_option_252_stubs() {
        for valid in [
            "http://wpad/wpad.dat",
            "http://wpad.corp.local/wpad.dat",
            "HTTP://192.168.1.1:8080/proxy.pac",
            "https://proxy.example.com/wpad.dat?id=1",
            "http://[::1]:8080/wpad.dat",
        ] {
            assert!(is_valid_wpad_url(valid), "expected valid: {valid:?}");
        }
        for invalid in [
            "",
            "\n",
            "\n000",
            "\r\n",
            "   ",
            "000",
            "wpad.dat",
            "http://",
            "https://",
            "http:///wpad.dat",
            "http://\n000/wpad.dat",
            "http://bad host/wpad.dat",
            "http://wpad:0/wpad.dat",
            "http://wpad:99999/wpad.dat",
            "ftp://wpad/wpad.dat",
            "file:///C:/wpad.dat",
        ] {
            assert!(!is_valid_wpad_url(invalid), "expected invalid: {invalid:?}");
        }
    }

    #[test]
    fn loopback_is_never_a_browser_vpn() {
        for addr in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0"] {
            assert_eq!(browser_link(Browser::Chrome, addr.parse().unwrap()), None);
        }
    }

    #[test]
    #[ignore = "reads the current Windows proxy and WPAD configuration"]
    fn inspect_system_proxy_without_printing_addresses() {
        eprintln!("Windows proxy mode: {:?}", ProxyCheck::default().read());
    }
}
