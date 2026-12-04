//! Pre-response route selection and the WSL CONNECT commit boundary.

use super::*;
use crate::{
    dns_route::WslDnsQualification, group, settings::Settings,
    windows_coordinator::{DirectEgress, DirectSource, TunnelEgress, TunnelSource},
    wsl_direct_policy_binding::BoundPublicV1, wsl_direct_resolver_work::ResolverWork,
};
use std::net::{Shutdown, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

/// Credential-bearing transports accept only the native gate's target class.
pub(crate) struct GateTarget443<'a>(&'a str);

impl<'a> GateTarget443<'a> {
    pub(crate) fn new(host: &'a str, port: u16) -> Option<Self> {
        (port == 443 && crate::gate_hosts::is_gate_host(host)).then_some(Self(host))
    }

    pub(crate) fn host(&self) -> &str {
        self.0
    }
}

pub(crate) struct DirectChecks<'a> {
    pub address: &'a dyn Fn(SocketAddr) -> bool,
    pub peer: &'a dyn Fn(SocketAddr, SocketAddr) -> bool,
}

pub(crate) struct DirectProof<'a> {
    literal: SocketAddr,
    checks: &'a DirectChecks<'a>,
    path: DirectPath<'a>,
}

enum DirectPath<'a> {
    System,
    Vpn(TunnelSource),
    Dns {
        qualification: WslDnsQualification<'a>,
        work: &'a ResolverWork,
        egress: DirectEgress,
    },
}

impl<'a> DirectProof<'a> {
    pub(crate) fn new(literal: SocketAddr, checks: &'a DirectChecks<'a>) -> Self {
        Self { literal, checks, path: DirectPath::System }
    }
}

pub(crate) enum OpenedRoute<'a> {
    Tcp {
        socket: TcpStream,
        kind: Option<routes::Kind>,
        direct_proof: Option<DirectProof<'a>>,
    },
    Group(group::OpenedGroup),
}

#[derive(Debug)]
pub(crate) enum OpenFailure {
    Cancelled,
    Deadline,
    DeniedTarget,
    Unavailable(io::Error),
}

fn remaining(deadline: Instant, cancelled: &AtomicBool) -> Result<Duration, OpenFailure> {
    if cancelled.load(Ordering::Acquire) {
        return Err(OpenFailure::Cancelled);
    }
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(OpenFailure::Deadline)
}

fn configured_order(settings: &Settings, host: &str, own_available: bool) -> Vec<routes::Kind> {
    routes::order_for_wsl(
        &settings.debug_route,
        settings.own_proxy_at > settings.group_key_at,
        |kind| match kind {
            routes::Kind::Own => own_available,
            routes::Kind::Group => settings.group_proxy_wanted() && route_usable(kind, host),
            // These routes are only opened when their live evidence is received.
            routes::Kind::Direct | routes::Kind::Vpn => true,
            routes::Kind::Relay | routes::Kind::Exits => false,
        },
    )
}

/// Reuses the HTTP and Group TLS openers. VPN evidence is observed in this
/// WSL process, where the actual trace and gate sockets will be opened.
pub(crate) fn open_configured<'a>(
    target: &GateTarget443<'_>,
    settings: &Settings,
    deadline: Instant,
    cancelled: &AtomicBool,
    checks: &'a DirectChecks<'a>,
    policy: &BoundPublicV1,
    resolver: &'a ResolverWork,
) -> Result<OpenedRoute<'a>, OpenFailure> {
    remaining(deadline, cancelled)?;
    let host = target.host();
    let own = if settings.own_proxy_enabled && upstream::OWN.usable() {
        upstream::configured()
    } else {
        None
    };
    let mut last_error = None;
    let mut denied = false;
    for kind in configured_order(settings, host, own.is_some()) {
        remaining(deadline, cancelled)?;
        let opened = match kind {
            routes::Kind::Own => {
                let attempt = own
                    .as_ref()
                    .ok_or_else(|| "настроенный прокси недоступен".to_string())
                    .and_then(|up| upstream::open_wsl(
                        up, host, 443, deadline.min(Instant::now() + upstream::LIVE_OPEN_BUDGET),
                        cancelled,
                    ));
                remaining(deadline, cancelled)?;
                if let Err(why) = &attempt {
                    crate::dns_forwarder::log_proxy(&format!("свой прокси: {why}"));
                    upstream::OWN.health.note(false);
                }
                attempt
                    .map(|socket| OpenedRoute::Tcp {
                        socket,
                        kind: Some(kind),
                        direct_proof: None,
                    })
                    .map_err(|why| OpenFailure::Unavailable(io::Error::other(why)))
            }
            routes::Kind::Group => {
                group::open_group(target, &settings.group_key, deadline, cancelled)
                    .map(OpenedRoute::Group)
                    .map_err(|why| OpenFailure::Unavailable(io::Error::other(why)))
            }
            routes::Kind::Direct => {
                let opened = open_qualified_direct(
                    target, settings, deadline, cancelled, checks, policy, resolver,
                );
                if let Err(OpenFailure::Unavailable(error)) = &opened {
                    crate::dns_forwarder::log_proxy(&format!("напрямую {host}: {error}"));
                }
                opened
            }
            routes::Kind::Vpn => {
                let observation = observe_vpn(deadline, cancelled, checks);
                remaining(deadline, cancelled)?;
                let (egress, source) = match observation {
                    Ok(observation) => observation,
                    Err(error) => {
                        crate::dns_forwarder::log_proxy(&format!(
                            "маршрут VPN недоступен: {error}"
                        ));
                        last_error = Some(io::Error::other(error));
                        continue;
                    }
                };
                let opened = open_vpn(target, checks, &egress, source, deadline, cancelled);
                if let Err(OpenFailure::Unavailable(error)) = &opened {
                    crate::dns_forwarder::log_proxy(&format!("через VPN {host}: {error}"));
                }
                opened
            }
            _ => unreachable!("only routes with an available pre-response opener are ordered"),
        };
        remaining(deadline, cancelled)?;
        match opened {
            Ok(socket) => return Ok(socket),
            Err(OpenFailure::Unavailable(error)) => {
                last_error = Some(error);
                routes::stumble(kind);
            }
            Err(OpenFailure::DeniedTarget) => denied = true,
            Err(boundary) => return Err(boundary),
        }
    }
    if denied {
        return Err(OpenFailure::DeniedTarget);
    }
    Err(OpenFailure::Unavailable(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "no eligible configured WSL gate route was received",
        )
    })))
}

fn open_qualified_direct<'a>(
    target: &GateTarget443<'_>,
    settings: &Settings,
    deadline: Instant,
    cancelled: &AtomicBool,
    checks: &'a DirectChecks<'a>,
    policy: &BoundPublicV1,
    work: &'a ResolverWork,
) -> Result<OpenedRoute<'a>, OpenFailure> {
    let unavailable = |error| OpenFailure::Unavailable(io::Error::other(error));
    remaining(deadline, cancelled)?;
    let egress = DirectEgress::observe(deadline, cancelled);
    remaining(deadline, cancelled)?;
    let egress = egress.map_err(unavailable)?;
    let qualification = crate::dns_route::qualify_wsl(
        target, settings, &egress, deadline, work, policy,
        Arc::new(|host, port, deadline, cancel| {
            crate::net::resolve_system_hostname_until(host, port, deadline, || cancel.is_cancelled())
        }),
    );
    remaining(deadline, cancelled)?;
    let qualification = qualification.map_err(unavailable)?;
    let ip = qualification.address(target, work).map_err(unavailable)?;
    let literal = SocketAddr::from((ip, 443));
    if !(checks.address)(literal) {
        return Err(OpenFailure::DeniedTarget);
    }
    let source = qualification.source();
    if egress.binding_for(ip).map_err(OpenFailure::Unavailable)? != source.interface {
        return Err(OpenFailure::Unavailable(io::Error::new(
            io::ErrorKind::AddrNotAvailable, "Direct interface changed after qualification",
        )));
    }
    let budget = remaining(deadline, cancelled)?.min(DIRECT_OPEN_BUDGET);
    let connected = crate::net::connect(literal, budget, source.interface);
    remaining(deadline, cancelled)?;
    let socket = connected.map_err(OpenFailure::Unavailable)?;
    let peer = socket.peer_addr().map_err(OpenFailure::Unavailable)?;
    if qualification.address(target, work).map_err(unavailable)? != ip
        || !(checks.peer)(literal, peer)
    {
        return Err(OpenFailure::DeniedTarget);
    }
    let observed = egress.source_for_socket(ip, &socket).map_err(OpenFailure::Unavailable)?;
    validate_direct_source(source, observed).map_err(OpenFailure::Unavailable)?;
    Ok(OpenedRoute::Tcp {
        socket,
        kind: Some(routes::Kind::Direct),
        direct_proof: Some(DirectProof {
            literal,
            checks,
            path: DirectPath::Dns { qualification, work, egress },
        }),
    })
}

fn validate_direct_source(
    expected: DirectSource,
    observed: DirectSource,
) -> io::Result<()> {
    if expected == observed {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable, "Direct source or interface changed after qualification",
        ))
    }
}

fn observe_vpn(
    deadline: Instant,
    cancelled: &AtomicBool,
    checks: &DirectChecks<'_>,
) -> Result<(TunnelEgress, TunnelSource), &'static str> {
    let egress = match TunnelEgress::observe(deadline, cancelled) {
        Ok(Some(egress)) => egress,
        Ok(None) => return Err("активный туннель IPv4 не обнаружен"),
        Err(_) => return Err("состояние туннеля IPv4 не удалось подтвердить"),
    };
    let (source, country) = upstream::machine_exit_on_tunnel(&egress, deadline, cancelled, checks)
        .ok_or("страна выхода VPN неизвестна или маршрут изменился")?;
    if upstream::region_is_blocked(&country) {
        return Err("страна выхода VPN не допускает этот маршрут");
    }
    Ok((egress, source))
}

fn open_vpn<'a>(
    target: &GateTarget443<'_>,
    checks: &'a DirectChecks<'a>,
    egress: &TunnelEgress,
    source: TunnelSource,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<OpenedRoute<'a>, OpenFailure> {
    let failure = |why: &str| OpenFailure::Unavailable(io::Error::other(why.to_owned()));
    remaining(deadline, cancelled)?;
    let addresses = crate::resolvers::genuine_a_owned(target.host(), deadline, || {
        cancelled.load(Ordering::Acquire)
    });
    remaining(deadline, cancelled)?;
    let addresses = addresses.map_err(|why| OpenFailure::Unavailable(io::Error::other(why)))?;
    if addresses.is_empty() {
        return Err(failure("нет адресов целевого сервера через VPN"));
    }
    let permitted: Vec<_> = addresses
        .into_iter()
        .filter(|ip| (checks.address)((*ip, 443).into()))
        .collect();
    if permitted.is_empty() {
        return Err(OpenFailure::DeniedTarget);
    }
    let budget = remaining(deadline, cancelled)?.min(DIRECT_OPEN_BUDGET);
    let connect_deadline = Instant::now() + budget;
    let slice = (budget / permitted.len().max(1) as u32).max(Duration::from_secs(1));
    let mut error = io::Error::other("маршрут VPN изменился до подключения");
    for address in permitted {
        let left = remaining(deadline, cancelled)?
            .min(connect_deadline.saturating_duration_since(Instant::now()));
        if left.is_zero() {
            break;
        }
        if egress.route_to(address) != Some(source.interface) {
            continue;
        }
        let literal = SocketAddr::from((address, 443));
        let attempt = crate::net::connect(literal, slice.min(left), 0);
        remaining(deadline, cancelled)?;
        match attempt {
            Ok(socket) => {
                if !socket
                    .peer_addr()
                    .is_ok_and(|peer| (checks.peer)(literal, peer))
                {
                    error = io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "VPN peer differs from the admitted address",
                    );
                    continue;
                }
                if egress.source_for_socket(&socket) != Some(source) {
                    error = io::Error::other("маршрут VPN изменился во время подключения");
                    continue;
                }
                return Ok(OpenedRoute::Tcp {
                    socket,
                    kind: Some(routes::Kind::Vpn),
                    direct_proof: Some(DirectProof { literal, checks, path: DirectPath::Vpn(source) }),
                });
            }
            Err(cause) => error = cause,
        }
    }
    Err(OpenFailure::Unavailable(error))
}

#[derive(Debug)]
pub(crate) enum CommitCause {
    Boundary(OpenFailure),
    InvalidDirectPeer,
    Io(io::Error),
}

pub(crate) struct CommitFailure {
    pub bytes_written: usize,
    pub error: CommitCause,
    pub client_shutdown: io::Result<()>,
    pub upstream_shutdown: io::Result<()>,
}

fn commit_failed(
    opened: &OpenedRoute<'_>,
    client: &TcpStream,
    bytes_written: usize,
    error: CommitCause,
) -> CommitFailure {
    let upstream_shutdown = match opened {
        OpenedRoute::Tcp { socket, .. } => socket.shutdown(Shutdown::Both),
        OpenedRoute::Group(group) => group.shutdown(),
    };
    CommitFailure {
        bytes_written,
        error,
        client_shutdown: client.shutdown(Shutdown::Both),
        upstream_shutdown,
    }
}

pub(crate) fn write_response<W: Write, E>(
    client: &mut W,
    mut bytes: &[u8],
    written: &mut usize,
    mut before_write: impl FnMut(&mut W) -> Result<(), E>,
    after_complete: impl FnOnce(&mut W) -> Result<(), E>,
    map_io: impl Fn(io::Error) -> E,
) -> Result<(), E> {
    while !bytes.is_empty() {
        before_write(client)?;
        match client.write(bytes) {
            Ok(0) => return Err(map_io(io::ErrorKind::WriteZero.into())),
            Ok(n) => {
                *written += n;
                bytes = &bytes[n..];
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(map_io(error)),
        }
    }
    after_complete(client)
}

pub(crate) enum WslTransfer {
    Tcp {
        client: TcpStream,
        upstream: TcpStream,
        prefetched: Vec<u8>,
    },
    Group {
        client: TcpStream,
        group: group::OpenedGroup,
        prefetched: Vec<u8>,
    },
}

/// On any error both sockets are shut down and no alternative response can
/// follow. The consumed transport becomes available only on a complete 200.
pub(crate) fn commit(
    opened: OpenedRoute<'_>,
    client: TcpStream,
    prefetched: Vec<u8>,
    host: &str,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<WslTransfer, CommitFailure> {
    commit_with_vpn_observation(opened, client, prefetched, host, deadline, cancelled, |socket| {
        TunnelEgress::observe(deadline, cancelled)
            .map(|egress| egress.and_then(|egress| egress.source_for_socket(socket)))
    })
}

fn commit_with_vpn_observation(
    opened: OpenedRoute<'_>,
    mut client: TcpStream,
    prefetched: Vec<u8>,
    host: &str,
    deadline: Instant,
    cancelled: &AtomicBool,
    observe_vpn: impl FnOnce(&TcpStream) -> Result<Option<TunnelSource>, String>,
) -> Result<WslTransfer, CommitFailure> {
    if let OpenedRoute::Tcp {
        socket,
        direct_proof: Some(proof),
        ..
    } = &opened
    {
        let peer = socket
            .peer_addr()
            .map_err(|error| commit_failed(&opened, &client, 0, CommitCause::Io(error)))?;
        if !(proof.checks.address)(proof.literal) || !(proof.checks.peer)(proof.literal, peer) {
            return Err(commit_failed(
                &opened,
                &client,
                0,
                CommitCause::InvalidDirectPeer,
            ));
        }
    }
    let prepare = (|| -> io::Result<()> {
        client.set_nonblocking(false)?;
        client.set_read_timeout(None)?;
        match &opened {
            OpenedRoute::Tcp { socket, .. } => {
                socket.set_nonblocking(false)?;
                socket.set_read_timeout(None)?;
                socket.set_write_timeout(None)
            }
            OpenedRoute::Group(group) => group.prepare_transfer(),
        }
    })();
    if let Err(error) = prepare {
        return Err(commit_failed(&opened, &client, 0, CommitCause::Io(error)));
    }
    if let OpenedRoute::Tcp { socket, direct_proof: Some(proof), .. } = &opened {
        if let DirectPath::Vpn(source) = &proof.path {
            let current = observe_vpn(socket);
            remaining(deadline, cancelled)
                .map_err(|error| commit_failed(&opened, &client, 0, CommitCause::Boundary(error)))?;
            let current = current.map_err(|error| {
                commit_failed(&opened, &client, 0, CommitCause::Io(io::Error::other(error)))
            })?;
            if current != Some(*source) {
                return Err(commit_failed(&opened, &client, 0, CommitCause::Io(
                    io::Error::new(io::ErrorKind::AddrNotAvailable, "VPN source or interface changed before CONNECT"),
                )));
            }
        }
        if let DirectPath::Dns { qualification, work, egress } = &proof.path {
            let current = DirectEgress::observe(deadline, cancelled);
            remaining(deadline, cancelled)
                .map_err(|error| commit_failed(&opened, &client, 0, CommitCause::Boundary(error)))?;
            let current = current.map_err(|error| {
                commit_failed(&opened, &client, 0, CommitCause::Io(io::Error::other(error)))
            })?;
            if !egress.same_default(&current) {
                return Err(commit_failed(&opened, &client, 0, CommitCause::Io(io::Error::new(
                    io::ErrorKind::AddrNotAvailable, "Direct egress changed before CONNECT",
                ))));
            }
            let target = GateTarget443::new(host, proof.literal.port()).ok_or_else(|| {
                commit_failed(&opened, &client, 0, CommitCause::InvalidDirectPeer)
            })?;
            let qualified = qualification.address(&target, work)
                .map_err(|error| commit_failed(&opened, &client, 0, CommitCause::Io(io::Error::other(error))))?;
            let peer = socket.peer_addr()
                .map_err(|error| commit_failed(&opened, &client, 0, CommitCause::Io(error)))?;
            if SocketAddr::from((qualified, proof.literal.port())) != proof.literal
                || !(proof.checks.address)(proof.literal) || !(proof.checks.peer)(proof.literal, peer)
            {
                return Err(commit_failed(&opened, &client, 0, CommitCause::InvalidDirectPeer));
            }
            let observed = current.source_for_socket(qualified, socket)
                .and_then(|observed| validate_direct_source(qualification.source(), observed));
            observed.map_err(|error| commit_failed(&opened, &client, 0, CommitCause::Io(error)))?;
        }
    }
    let mut written = 0;
    let result = write_response(
        &mut client,
        RESP_ESTABLISHED,
        &mut written,
        |client| {
            let left = remaining(deadline, cancelled).map_err(CommitCause::Boundary)?;
            client
                .set_write_timeout(Some(left))
                .map_err(CommitCause::Io)
        },
        |client| {
            remaining(deadline, cancelled).map_err(CommitCause::Boundary)?;
            client.set_write_timeout(None).map_err(CommitCause::Io)
        },
        CommitCause::Io,
    );
    if let Err(error) = result {
        return Err(commit_failed(&opened, &client, written, error));
    }
    Ok(match opened {
        OpenedRoute::Tcp { socket, kind, .. } => {
            if let Some(kind) = kind {
                routes::note_used(kind);
                routes::attach_upstream(&socket);
            }
            WslTransfer::Tcp {
                client,
                upstream: socket,
                prefetched,
            }
        }
        OpenedRoute::Group(group) => {
            group.note_committed(host);
            WslTransfer::Group {
                client,
                group,
                prefetched,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vpn_source_change_before_commit_writes_no_success_bytes() {
        let pair = || {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let (local, _) = listener.accept().unwrap();
            (peer, local)
        };
        let from_trace = TunnelSource::fixture(7, "192.0.2.1".parse().unwrap());
        let changed = TunnelSource::fixture(7, "192.0.2.2".parse().unwrap());
        let cancelled = AtomicBool::new(false);

        let (mut peer, client) = pair();
        let (_origin, socket) = pair();
        let literal = socket.peer_addr().unwrap();
        let address = |address| address == literal;
        let peer_check = |expected, observed| expected == literal && observed == literal;
        let checks = DirectChecks { address: &address, peer: &peer_check };
        let opened = OpenedRoute::Tcp {
            socket,
            kind: Some(routes::Kind::Vpn),
            direct_proof: Some(DirectProof { literal, checks: &checks, path: DirectPath::Vpn(from_trace) }),
        };

        let result = commit_with_vpn_observation(
            opened, client, Vec::new(), "cloudcode-pa.googleapis.com",
            Instant::now() + Duration::from_secs(2), &cancelled,
            |socket| {
                assert_eq!(socket.peer_addr().unwrap(), literal);
                Ok(Some(changed))
            },
        );
        let Err(failure) = result else { panic!("a different source received CONNECT success") };
        assert_eq!(failure.bytes_written, 0);
        assert!(matches!(failure.error, CommitCause::Io(error) if error.kind() == io::ErrorKind::AddrNotAvailable));
        assert_eq!(peer.read(&mut [0u8]).unwrap(), 0);
    }

    #[test]
    fn gate_credentials_are_scoped_to_the_two_private_hosts_on_443() {
        assert!(GateTarget443::new("CLOUDCODE-PA.GOOGLEAPIS.COM.", 443).is_some());
        assert!(GateTarget443::new("daily-cloudcode-pa.googleapis.com", 443).is_some());
        assert!(GateTarget443::new("aicode.googleapis.com", 443).is_none());
        assert!(GateTarget443::new("daily-cloudcode-pa.googleapis.com", 80).is_none());
    }

    #[test]
    fn an_unavailable_pinned_hop_does_not_succeed_through_a_different_hop() {
        let mut settings = Settings::default();
        settings.own_proxy_enabled = false;
        let target = GateTarget443::new("cloudcode-pa.googleapis.com", 443).unwrap();
        let cancelled = AtomicBool::new(false);
        // An incorrectly reached Direct opener must stop before DNS work.
        let resolver = ResolverWork::with_cancellation(thread::current(), Arc::new(AtomicBool::new(true)));
        let policy = BoundPublicV1::bundled().unwrap();
        let checks = DirectChecks {
            address: &|_| panic!("an unavailable pin checked a Direct candidate"),
            peer: &|_, _| panic!("an unavailable pin connected through Direct"),
        };
        for forced in ["own", " ReLaY ", "exits"] {
            settings.debug_route = forced.into();
            assert!(configured_order(&settings, target.host(), false).is_empty());
            assert!(matches!(
                open_configured(&target, &settings, Instant::now() + DIRECT_OPEN_BUDGET,
                    &cancelled, &checks, &policy, &resolver),
                Err(OpenFailure::Unavailable(error)) if error.kind() == io::ErrorKind::Unsupported
            ), "an unavailable pin must fail before opening another route: {forced}");
        }
        assert!(!resolver.has_unreceived());
    }

    #[test]
    fn configured_direct_is_a_route_and_a_pin_does_not_offer_other_routes() {
        let mut settings = Settings::default();
        let host = "cloudcode-pa.googleapis.com";
        assert!(configured_order(&settings, host, true).contains(&routes::Kind::Direct));
        settings.debug_route = "direct".into();
        assert_eq!(configured_order(&settings, host, true), vec![routes::Kind::Direct]);
    }

    #[test]
    fn direct_open_stops_before_egress_or_dns_when_opening_is_terminal() {
        let target = GateTarget443::new("cloudcode-pa.googleapis.com", 443).unwrap();
        let settings = Settings::default();
        let cancelled = Arc::new(AtomicBool::new(false));
        let resolver = ResolverWork::with_cancellation(thread::current(), cancelled.clone());
        let policy = BoundPublicV1::bundled().unwrap();
        let checks = DirectChecks {
            address: &|_| panic!("terminal Direct checked a candidate"),
            peer: &|_, _| panic!("terminal Direct connected"),
        };
        assert!(matches!(
            open_qualified_direct(&target, &settings, Instant::now(), &cancelled, &checks, &policy, &resolver),
            Err(OpenFailure::Deadline)
        ));
        cancelled.store(true, Ordering::Release);
        assert!(matches!(
            open_qualified_direct(&target, &settings, Instant::now() + DIRECT_OPEN_BUDGET,
                &cancelled, &checks, &policy, &resolver),
            Err(OpenFailure::Cancelled)
        ));
        assert!(!resolver.has_unreceived());
    }

    #[test]
    fn direct_serving_requires_the_exact_qualifying_interface_and_source() {
        let ip = "192.0.2.3".parse().unwrap();
        let expected = DirectSource::fixture(12, ip);
        assert!(validate_direct_source(expected, expected).is_ok());
        for changed in [
            DirectSource::fixture(19, ip),
            DirectSource::fixture(12, "192.0.2.4".parse().unwrap()),
        ] {
            let error = validate_direct_source(expected, changed).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
        }
    }
}
