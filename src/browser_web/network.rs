//! Observe Windows proxy settings and browser socket evidence. Nothing in this
//! module changes the network, probes a destination, or stores visited addresses.
use super::PaidApp;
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
        // only test for presence and release it without downloading a PAC.
        let result = unsafe {
            if http::WinHttpDetectAutoProxyConfigUrl(flags, &mut url) != 0 {
                if !url.is_null() {
                    GlobalFree(url.cast());
                }
                Configured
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
pub(super) fn browser_parent(firefox: bool) -> Option<PaidApp> {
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
                    return ((peer.app == PaidApp::Firefox) == firefox).then_some(peer.app);
                }
            }
        }
    }
    None
}

// MIB_TCP[6]TABLE_OWNER_PID has a DWORD count followed by 4-byte aligned rows.
// Reject mixed or ambiguous routes: a tunnel adapter existing on the machine
// does not prove that the browser used it for this main-frame response.
pub(super) fn browser_vpn(browser: PaidApp, remote: IpAddr) -> bool {
    let remote = remote.to_canonical();
    if remote.is_loopback() || remote.is_unspecified() {
        return false;
    }
    let af = if remote.is_ipv4() { AF_INET } else { AF_INET6 };
    let mut bytes = 0u32;
    let class = ip::TCP_TABLE_OWNER_PID_CONNECTIONS;
    // SAFETY: the first call only returns the size. The second buffer has
    // sufficient space and alignment for either Windows owner-PID table.
    let result =
        unsafe { ip::GetExtendedTcpTable(ptr::null_mut(), &mut bytes, 0, af.into(), class, 0) };
    if result != ERROR_INSUFFICIENT_BUFFER || !(4..=16_777_216).contains(&bytes) {
        return false;
    }
    let mut buf = vec![0u32; bytes as usize / 4 + 128];
    bytes = (buf.len() * 4) as u32;
    if unsafe {
        ip::GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut bytes, 0, af.into(), class, 0)
    } != 0
    {
        return false;
    }
    let count = buf[0] as usize;
    let mut sources = Vec::new();
    let mut add = |state: u32, dst: IpAddr, port: u32, src: IpAddr, pid: u32| {
        if state == ip::MIB_TCP_STATE_ESTAB as u32
            && dst == remote
            && u16::from_be(port as u16) == 443
            && browsers::identify(pid).is_some_and(|p| p.app == browser)
            && !sources.contains(&src)
        {
            sources.push(src);
        }
    };
    let data = &buf[1..];
    if remote.is_ipv4() {
        if count > std::mem::size_of_val(data) / size_of::<ip::MIB_TCPROW_OWNER_PID>() {
            return false;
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
            return false;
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
    sources.len() == 1 && sources_link(&sources) == Some(Link::Vpn)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loopback_is_never_a_browser_vpn() {
        for addr in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0"] {
            assert!(!browser_vpn(PaidApp::Chrome, addr.parse().unwrap()));
        }
    }

    #[test]
    #[ignore = "reads the current Windows proxy and WPAD configuration"]
    fn inspect_system_proxy_without_printing_addresses() {
        eprintln!("Windows proxy mode: {:?}", ProxyCheck::default().read());
    }
}
