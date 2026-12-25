//! Windows relay telemetry. Count only live forwarding loops, never the UI,
//! update checks, route probes or unused gateway connections. Only the verdict
//! is published. Source addresses stay in the relay and no destinations are kept.
use std::collections::BTreeMap;
use std::net::{IpAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use windows_sys::Win32::NetworkManagement::{IpHelper as ip, Ndis::IfOperStatusUp};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Link {
    Physical,
    Vpn(Option<&'static str>),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct SourceState {
    count: usize,
    last_seq: u64,
}

type Sources = Mutex<BTreeMap<IpAddr, SourceState>>;
static ACTIVE: Sources = Mutex::new(BTreeMap::new());
static NEXT_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) struct Forwarded<'a> {
    sources: &'a Sources,
    addr: IpAddr,
}

fn register(sources: &Sources, addr: IpAddr) -> Option<Forwarded<'_>> {
    let addr = addr.to_canonical();
    if addr.is_loopback() || addr.is_unspecified() {
        return None;
    }
    let mut map = sources.lock().ok()?;
    let entry = map.entry(addr).or_default();
    entry.count += 1;
    entry.last_seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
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
        if let Some(entry) = counts.get_mut(&self.addr) {
            entry.count = entry.count.saturating_sub(1);
            if entry.count == 0 {
                counts.remove(&self.addr);
            }
        }
    }
}

fn wide(text: &[u16]) -> String {
    let end = text.iter().position(|&x| x == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..end])
}

// Never pass an adapter alias, server name or company network name to a page.
// Prefer a recognisable product over a shared driver such as Wintun.
fn vpn_product(names: &str) -> Option<&'static str> {
    let names = names.to_ascii_lowercase();
    let words: Vec<_> = names.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty()).collect();
    let has = |s: &str| words.contains(&s);
    let products = [
        (has("happ"), "HAPP"),
        (has("tailscale"), "Tailscale"),
        (has("amnezia") || has("amneziavpn") || has("amneziawg"), "AmneziaVPN"),
        (has("protonvpn") || has("proton") && has("vpn"), "Proton VPN"),
        (has("nordvpn") || has("nordlynx"), "NordVPN"),
        (has("mullvad"), "Mullvad VPN"),
        (has("surfshark"), "Surfshark"),
        (has("expressvpn"), "ExpressVPN"),
        (has("windscribe"), "Windscribe"),
        (has("cloudflare") && has("warp"), "Cloudflare WARP"),
        (has("adguard") && has("vpn"), "AdGuard VPN"),
    ];
    let mut found = products.iter().filter(|(matched, _)| *matched);
    let first = found.next()?.1;
    found.next().is_none().then_some(first)
}

fn is_host_bridge_adapter(names_lower: &str) -> bool {
    [
        "hyper-v virtual ethernet",
        "network adapter multiplexor",
        "mac bridge",
    ]
    .iter()
    .any(|tag| names_lower.contains(tag))
}

fn classify(kind: u32, hardware: bool, names: &str) -> Option<Link> {
    if kind == ip::IF_TYPE_SOFTWARE_LOOPBACK {
        return None;
    }
    if matches!(kind, ip::IF_TYPE_PPP | ip::IF_TYPE_TUNNEL) {
        return Some(Link::Vpn(vpn_product(names)));
    }
    if hardware {
        return Some(Link::Physical);
    }
    let names = names.to_ascii_lowercase();
    let product = vpn_product(&names);
    let known = ["wintun", "wireguard", "openvpn", "tap-windows", "tun2proxy", "sing-box", "sing-tun"];
    if product.is_some()
        || known.iter().any(|tag| names.contains(tag))
        || names.split(|c: char| !c.is_ascii_alphanumeric()).any(|s| s == "vpn")
    {
        return Some(Link::Vpn(product));
    }
    (kind == ip::IF_TYPE_ETHERNET_CSMACD && is_host_bridge_adapter(&names)).then_some(Link::Physical)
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

fn verdict_with_recency(sources: &[(IpAddr, u64)], rows: &[(IpAddr, Option<Link>)]) -> Option<Link> {
    let mut vpn_result = None;
    let mut latest_vpn_seq = 0u64;
    let mut latest_physical_seq = 0u64;
    let mut has_physical = false;
    let mut has_unknown = false;
    let mut all_physical = !sources.is_empty();
    for &(source, seq) in sources {
        let mut matches = rows.iter().filter(|(ip, _)| *ip == source);
        let first = matches.next().and_then(|(_, kind)| *kind);
        // Reused addresses on different adapters cannot identify a socket's route.
        if matches.next().is_some() {
            all_physical = false;
            has_unknown = true;
            continue;
        }
        match first {
            Some(Link::Vpn(name)) => {
                all_physical = false;
                latest_vpn_seq = latest_vpn_seq.max(seq);
                // A mix of products or an unidentified tunnel cannot be given
                // a single product name, even if a later row is recognisable.
                vpn_result = Some(match vpn_result {
                    None => Link::Vpn(name),
                    Some(Link::Vpn(previous)) if name == previous => Link::Vpn(name),
                    _ => Link::Vpn(None),
                });
            }
            Some(Link::Physical) => {
                has_physical = true;
                latest_physical_seq = latest_physical_seq.max(seq);
            }
            None => {
                all_physical = false;
                has_unknown = true;
            }
        }
    }
    if let Some(vpn) = vpn_result {
        if !has_unknown && has_physical && latest_physical_seq > latest_vpn_seq {
            return Some(Link::Physical);
        }
        return Some(vpn);
    }
    all_physical.then_some(Link::Physical)
}

#[cfg(test)]
fn verdict(sources: &[IpAddr], rows: &[(IpAddr, Option<Link>)]) -> Option<Link> {
    let with_seq: Vec<_> = sources.iter().map(|&ip| (ip, 0)).collect();
    verdict_with_recency(&with_seq, rows)
}

pub(crate) fn sample() -> Option<Link> {
    let sources: Vec<_> = ACTIVE
        .lock()
        .ok()?
        .iter()
        .map(|(&ip, state)| (ip, state.last_seq))
        .collect();
    sources_link_with_recency(&sources)
}

pub(crate) fn sources_link(sources: &[IpAddr]) -> Option<Link> {
    let with_seq: Vec<_> = sources.iter().map(|&ip| (ip, 0)).collect();
    sources_link_with_recency(&with_seq)
}

pub(crate) fn sources_link_with_recency(sources: &[(IpAddr, u64)]) -> Option<Link> {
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
                .iter()
                .any(|&(s, _)| s == addr)
                .then(|| (addr, link(row.InterfaceIndex)))
        })
        .collect::<Vec<_>>();
    verdict_with_recency(sources, &rows)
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
        assert_eq!(counts.lock().unwrap().get(&source.into()).map(|s| s.count), Some(2));
        drop(a);
        assert_eq!(counts.lock().unwrap().get(&source.into()).map(|s| s.count), Some(1));
        drop(b);
        assert!(counts.lock().unwrap().is_empty());
    }

    #[test]
    fn newer_physical_traffic_clears_stale_vpn_warning_unless_unknown_present() {
        let lan: IpAddr = "192.0.2.1".parse().unwrap();
        let vpn: IpAddr = "172.19.0.1".parse().unwrap();
        let unknown: IpAddr = "192.0.2.2".parse().unwrap();
        let rows = [
            (vpn, Some(Link::Vpn(Some("HAPP")))),
            (lan, Some(Link::Physical)),
        ];
        assert_eq!(
            verdict_with_recency(&[(vpn, 1), (lan, 2)], &rows),
            Some(Link::Physical)
        );
        assert_eq!(
            verdict_with_recency(&[(lan, 1), (vpn, 2)], &rows),
            Some(Link::Vpn(Some("HAPP")))
        );
        assert_eq!(
            verdict_with_recency(&[(vpn, 1), (lan, 2), (unknown, 3)], &rows),
            Some(Link::Vpn(Some("HAPP")))
        );
    }

    #[test]
    fn adapter_presence_and_unrelated_vpn_sockets_do_not_trigger_a_warning() {
        let lan: IpAddr = "192.0.2.1".parse().unwrap();
        let vpn: IpAddr = "2001:db8::1".parse().unwrap();
        let unknown: IpAddr = "192.0.2.2".parse().unwrap();
        let rows = [(vpn, Some(Link::Vpn(None))), (lan, Some(Link::Physical))];
        assert_eq!(verdict(&[], &rows), None);
        assert_eq!(verdict(&[lan], &rows), Some(Link::Physical));
        assert_eq!(verdict(&[lan, unknown], &rows), None);
        assert_eq!(verdict(&[unknown], &rows), None);
        assert_eq!(verdict(&[vpn], &rows), Some(Link::Vpn(None)));
        assert_eq!(verdict(&[lan, vpn], &rows), Some(Link::Vpn(None)));
        assert_eq!(verdict(&[vpn], &[rows[0], (vpn, None)]), None);
    }

    #[test]
    fn vpn_heuristics_do_not_count_vmware_or_renamed_ethernet() {
        assert_eq!(
            classify(53, false, "happ-xray Happ Tunnel"),
            Some(Link::Vpn(Some("HAPP")))
        );
        assert_eq!(classify(53, false, "Tailscale Tunnel"), Some(Link::Vpn(Some("Tailscale"))));
        assert_eq!(classify(53, false, "VMware Virtual Ethernet Adapter"), None);
        assert_eq!(classify(6, true, "No VPN"), Some(Link::Physical));
        assert_eq!(classify(131, false, "Tunnel"), Some(Link::Vpn(None)));
        assert_eq!(classify(24, false, "VPN"), None);
    }

    #[test]
    fn only_a_single_verified_product_is_named() {
        let a = "192.0.2.1".parse::<IpAddr>().unwrap();
        let b = "192.0.2.2".parse::<IpAddr>().unwrap();
        let known = Some(Link::Vpn(Some("HAPP")));
        assert_eq!(verdict(&[a, b], &[(a, known), (b, known)]), known);
        assert_eq!(verdict(&[a, b], &[(a, known), (b, Some(Link::Vpn(Some("Tailscale"))))]), Some(Link::Vpn(None)));
        assert_eq!(verdict(&[a, b], &[(a, Some(Link::Vpn(None))), (b, known)]), Some(Link::Vpn(None)));
        assert_eq!(classify(53, false, "Private Office Wintun"), Some(Link::Vpn(None)));
        assert_eq!(classify(53, false, "Unhappy virtual adapter"), None);
        assert_eq!(classify(6, true, "Happ Tunnel"), Some(Link::Physical));
        assert_eq!(
            classify(6, false, "vEthernet (External) Hyper-V Virtual Ethernet Adapter"),
            Some(Link::Physical)
        );
        assert_eq!(
            classify(6, false, "Network Bridge MAC Bridge Miniport"),
            Some(Link::Physical)
        );
        assert_eq!(
            classify(6, false, "vEthernet (External) Hyper-V Virtual Ethernet Adapter VPN"),
            Some(Link::Vpn(None))
        );
        assert_eq!(vpn_product("Tailscale Happ Tunnel"), None);
        assert_eq!(vpn_product("ProtonVPN WireGuard Tunnel"), Some("Proton VPN"));
    }

    #[test]
    #[ignore = "requires an active physical adapter and a connected VPN on this Windows machine"]
    fn local_adapter_mapping_with_vpn_enabled() {
        // This is a read-only OS check. No traffic is sent to any destination.
        let source = |key| std::env::var(key).unwrap().parse::<IpAddr>().unwrap();
        let physical = register(&ACTIVE, source("AIU_TEST_PHYSICAL_SOURCE")).unwrap();
        assert_eq!(sample(), Some(Link::Physical));
        let tunnel = register(&ACTIVE, source("AIU_TEST_TUNNEL_SOURCE")).unwrap();
        assert!(matches!(sample(), Some(Link::Vpn(_))));
        if let Ok(name) = std::env::var("AIU_TEST_VPN_PRODUCT") {
            assert!(matches!(sample(), Some(Link::Vpn(Some(actual))) if actual == name));
        }
        drop(tunnel);
        assert_eq!(sample(), Some(Link::Physical));
        drop(physical);
        assert_eq!(sample(), None);
    }
}
