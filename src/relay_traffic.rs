//! Windows relay telemetry. Count only live forwarding loops, never the UI,
//! update checks, route probes or unused gateway connections. Only the verdict
//! is published. Source addresses stay in the relay and no destinations are kept.
use std::collections::BTreeMap;
use std::net::{IpAddr, TcpStream};
use std::sync::Mutex;

use windows_sys::Win32::NetworkManagement::{IpHelper as ip, Ndis::IfOperStatusUp};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Link {
    Physical,
    Vpn,
}

type Sources = Mutex<BTreeMap<IpAddr, usize>>;
static ACTIVE: Sources = Mutex::new(BTreeMap::new());

pub(crate) struct Forwarded<'a> {
    sources: &'a Sources,
    addr: IpAddr,
}

fn register(sources: &Sources, addr: IpAddr) -> Option<Forwarded<'_>> {
    let addr = addr.to_canonical();
    if addr.is_loopback() || addr.is_unspecified() {
        return None;
    }
    *sources.lock().ok()?.entry(addr).or_default() += 1;
    Some(Forwarded { sources, addr })
}

pub(crate) fn track(socket: &TcpStream) -> Option<Forwarded<'static>> {
    register(&ACTIVE, socket.local_addr().ok()?.ip())
}

impl Drop for Forwarded<'_> {
    fn drop(&mut self) {
        let Ok(mut counts) = self.sources.lock() else {
            return;
        };
        if let Some(n) = counts.get_mut(&self.addr) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.addr);
            }
        }
    }
}

fn wide(text: &[u16]) -> String {
    let end = text.iter().position(|&x| x == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..end])
}

fn classify(kind: u32, hardware: bool, names: &str) -> Option<Link> {
    if kind == ip::IF_TYPE_SOFTWARE_LOOPBACK {
        return None;
    }
    if matches!(kind, ip::IF_TYPE_PPP | ip::IF_TYPE_TUNNEL) {
        return Some(Link::Vpn);
    }
    if hardware {
        return Some(Link::Physical);
    }
    let names = names.to_ascii_lowercase();
    let known = [
        "wintun",
        "wireguard",
        "amnezia",
        "happ",
        "openvpn",
        "tap-windows",
        "tailscale",
        "tun2proxy",
        "sing-box",
    ];
    (known.iter().any(|tag| names.contains(tag))
        || names
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|s| s == "vpn"))
    .then_some(Link::Vpn)
}

fn link(index: u32) -> Option<Link> {
    let mut row = ip::MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: the initialized row supplies the interface index and receives the result.
    if unsafe { ip::GetIfEntry2(&mut row) } != 0 || row.OperStatus != IfOperStatusUp {
        return None;
    }
    // HardwareInterface is the low bit of InterfaceAndOperStatusFlags.
    let hardware = row.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
    classify(
        row.Type,
        hardware,
        &format!("{} {}", wide(&row.Alias), wide(&row.Description)),
    )
}

fn address(raw: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family is the common first field, and selects the union member.
    unsafe {
        match raw.si_family {
            AF_INET => Some(IpAddr::from(raw.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())),
            AF_INET6 => Some(IpAddr::from(raw.Ipv6.sin6_addr.u.Byte).to_canonical()),
            _ => None,
        }
    }
}

struct AddressTable(*mut ip::MIB_UNICASTIPADDRESS_TABLE);

impl Drop for AddressTable {
    fn drop(&mut self) {
        // SAFETY: ownership of one successful GetUnicastIpAddressTable allocation.
        unsafe { ip::FreeMibTable(self.0.cast()) };
    }
}

fn verdict(sources: &[IpAddr], rows: &[(IpAddr, Option<Link>)]) -> Option<Link> {
    let mut result = None;
    let mut all_physical = !sources.is_empty();
    for source in sources {
        let mut matches = rows.iter().filter(|(ip, _)| ip == source);
        let first = matches.next().and_then(|(_, kind)| *kind);
        // Reused addresses on different adapters cannot identify a socket's route.
        if matches.next().is_some() {
            all_physical = false;
            continue;
        }
        match first {
            Some(Link::Vpn) => result = Some(Link::Vpn),
            Some(Link::Physical) => {}
            None => all_physical = false,
        }
    }
    result.or_else(|| all_physical.then_some(Link::Physical))
}

pub(crate) fn sample() -> Option<Link> {
    let sources: Vec<_> = ACTIVE.lock().ok()?.keys().copied().collect();
    sources_link(&sources)
}

pub(crate) fn sources_link(sources: &[IpAddr]) -> Option<Link> {
    if sources.is_empty() {
        return None;
    }
    let mut ptr = std::ptr::null_mut();
    // SAFETY: IP Helper writes a pointer to a table owned by the caller on success.
    if unsafe { ip::GetUnicastIpAddressTable(AF_UNSPEC, &mut ptr) } != 0 || ptr.is_null() {
        return None;
    }
    let table = AddressTable(ptr);
    // SAFETY: the system allocates NumEntries rows in the flexible trailing array.
    // Use the member's real offset (it includes native padding) until table drops.
    let entries = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table.0).Table).cast::<ip::MIB_UNICASTIPADDRESS_ROW>(),
            (*table.0).NumEntries as usize,
        )
    };
    let rows = entries
        .iter()
        .filter_map(|row| {
            let addr = address(&row.Address)?;
            sources
                .contains(&addr)
                .then(|| (addr, link(row.InterfaceIndex)))
        })
        .collect::<Vec<_>>();
    verdict(sources, &rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn only_forwarded_connections_count_until_the_last_owner_leaves() {
        let counts = Sources::default();
        let source = Ipv4Addr::new(192, 0, 2, 1);
        assert!(register(&counts, Ipv6Addr::LOCALHOST.into()).is_none());
        assert!(register(&counts, Ipv4Addr::LOCALHOST.to_ipv6_mapped().into()).is_none());
        assert!(register(&counts, Ipv4Addr::UNSPECIFIED.into()).is_none());
        let a = register(&counts, source.into()).unwrap();
        let b = register(&counts, source.to_ipv6_mapped().into()).unwrap();
        assert_eq!(counts.lock().unwrap().get(&source.into()), Some(&2));
        drop(a);
        assert_eq!(counts.lock().unwrap().get(&source.into()), Some(&1));
        drop(b);
        assert!(counts.lock().unwrap().is_empty());
    }

    #[test]
    fn adapter_presence_and_unrelated_vpn_sockets_do_not_trigger_a_warning() {
        let lan: IpAddr = "192.0.2.1".parse().unwrap();
        let vpn: IpAddr = "2001:db8::1".parse().unwrap();
        let unknown: IpAddr = "192.0.2.2".parse().unwrap();
        let rows = [(vpn, Some(Link::Vpn)), (lan, Some(Link::Physical))];
        assert_eq!(verdict(&[], &rows), None);
        assert_eq!(verdict(&[lan], &rows), Some(Link::Physical));
        assert_eq!(verdict(&[lan, unknown], &rows), None);
        assert_eq!(verdict(&[unknown], &rows), None);
        assert_eq!(verdict(&[vpn], &rows), Some(Link::Vpn));
        assert_eq!(verdict(&[lan, vpn], &rows), Some(Link::Vpn));
        assert_eq!(verdict(&[vpn], &[rows[0], (vpn, None)]), None);
    }

    #[test]
    fn vpn_heuristics_do_not_count_vmware_or_renamed_ethernet() {
        assert_eq!(
            classify(53, false, "happ-xray Happ Tunnel"),
            Some(Link::Vpn)
        );
        assert_eq!(classify(53, false, "Tailscale Tunnel"), Some(Link::Vpn));
        assert_eq!(classify(53, false, "VMware Virtual Ethernet Adapter"), None);
        assert_eq!(classify(6, true, "No VPN"), Some(Link::Physical));
        assert_eq!(classify(131, false, "Tunnel"), Some(Link::Vpn));
        assert_eq!(classify(24, false, "VPN"), None);
    }

    #[test]
    #[ignore = "requires an active physical adapter and a connected VPN on this Windows machine"]
    fn local_adapter_mapping_with_vpn_enabled() {
        // This is a read-only OS check. No traffic is sent to any destination.
        let source = |key| std::env::var(key).unwrap().parse::<IpAddr>().unwrap();
        let physical = register(&ACTIVE, source("AIU_TEST_PHYSICAL_SOURCE")).unwrap();
        assert_eq!(sample(), Some(Link::Physical));
        let tunnel = register(&ACTIVE, source("AIU_TEST_TUNNEL_SOURCE")).unwrap();
        assert_eq!(sample(), Some(Link::Vpn));
        drop(tunnel);
        assert_eq!(sample(), Some(Link::Physical));
        drop(physical);
        assert_eq!(sample(), None);
    }
}
