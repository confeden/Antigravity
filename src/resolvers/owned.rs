use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc,
    },
};

use crate::dns_client;
#[cfg(windows)]
use crate::wsl_direct_resolver_work::{ResolverCancellation, ResolverChildKind, ResolverWork};

use super::{is_public_v4, REFERENCE_V4};
#[cfg(windows)]
use super::{
    classify, custom_words, parse_custom_server, CustomServer, Provider, Transport, Verdict,
    CONTROL_NAMES, CUSTOM_NAME, LEAD_PROVIDER, PROVIDERS, QUERY_TIMEOUT, RACE_BUDGET,
    REFERENCE_STUBS,
};

#[cfg(windows)]
const CONTROL_LEARNING_ROUNDS: usize = 2;
const GENUINE_A_QUERY_TIMEOUT: Duration = Duration::from_secs(2);

/// The Windows network owner supplies hostname resolution with its own
/// cancellation and retirement contract.
#[cfg(windows)]
pub(crate) type WslHostnameResolver = dyn Fn(
        &str,
        u16,
        Instant,
        &ResolverCancellation,
    ) -> std::io::Result<Vec<SocketAddr>>
    + Send
    + Sync;

#[cfg(windows)]
struct OwnedDnsDiscovery<'a> {
    work: &'a ResolverWork,
    deadline: Instant,
    pin: u32,
    settings_sha256: [u8; 32],
    custom: Arc<Vec<CustomServer>>,
    resolve_hostname: Arc<WslHostnameResolver>,
}

#[cfg(windows)]
impl OwnedDnsDiscovery<'_> {
    fn lookup(
        &self,
        query: Vec<u8>,
        jobs: impl IntoIterator<Item = ResolverChildKind>,
        receive_until: Instant,
        useful: &dyn Fn(ResolverChildKind, &[u8]) -> bool,
    ) -> Result<Vec<(ResolverChildKind, Vec<u8>)>, String> {
        self.work.remaining(self.deadline)?;
        crate::settings::receive_saved_intent(&self.settings_sha256)?;
        let batch_until = self.deadline.min(Instant::now() + QUERY_TIMEOUT);
        let (sender, receiver) = mpsc::channel();
        let query = Arc::new(query);
        for kind in jobs {
            let sender = sender.clone();
            let query = Arc::clone(&query);
            let custom = Arc::clone(&self.custom);
            let resolve = Arc::clone(&self.resolve_hostname);
            let pin = self.pin;
            self.work.spawn_reply(kind, batch_until, sender, move |cancelled| {
                let stopped = || cancelled.is_cancelled();
                let window = dns_client::OwnedDnsIo::new(batch_until, &stopped);
                match kind {
                    ResolverChildKind::ControlReference(ip) | ResolverChildKind::Reference(ip) => {
                        dns_client::query_raw_owned(&query, ip, pin, window).map(Some)
                    }
                    ResolverChildKind::ControlProvider(index) | ResolverChildKind::Provider(index) => {
                        let resolve = |host: &str, port| {
                            let response = resolve(host, port, batch_until, cancelled)
                                .map_err(|error| error.to_string());
                            let mut addrs: Vec<_> = window
                                .finish(response)?
                                .into_iter()
                                .map(|address| address.ip())
                                .collect();
                            addrs.sort_by_key(|ip| ip.is_ipv6());
                            addrs.dedup();
                            window.finish(Ok(addrs))
                        };
                        query_provider_transport(
                            &PROVIDERS[index],
                            &query,
                            pin,
                            || (*custom).clone(),
                            resolve,
                            window,
                        )
                    }
                    ResolverChildKind::Liveness(_) => {
                        Err("invalid WSL DNS discovery operation".into())
                    }
                }
            })?;
        }
        drop(sender);
        let mut replies = Vec::new();
        let mut collect_until = receive_until.min(batch_until);
        let mut heard_useful = false;
        loop {
            let left = self.work.remaining(self.deadline)?;
            let window = collect_until.saturating_duration_since(Instant::now()).min(left);
            if window.is_zero() {
                break;
            }
            let Ok((kind, reply)) = receiver.recv_timeout(window) else {
                break;
            };
            let now = Instant::now();
            if now >= collect_until {
                break;
            }
            collect_until =
                control_receive_deadline(collect_until, now, &mut heard_useful, useful(kind, &reply));
            replies.push((kind, reply));
        }
        self.work.remaining(self.deadline)?;
        crate::settings::receive_saved_intent(&self.settings_sha256)?;
        Ok(replies)
    }
}

#[cfg(windows)]
fn query_provider_transport(
    provider: &Provider,
    query: &[u8],
    if_index: u32,
    custom_servers: impl FnOnce() -> Vec<CustomServer>,
    resolve: impl Fn(&str, u16) -> Result<Vec<IpAddr>, String>,
    window: dns_client::OwnedDnsIo<'_>,
) -> Result<Option<Vec<u8>>, String> {
    let remaining = |failures: &[String]| {
        window
            .remaining()
            .map_err(|error| provider_failure(failures, &error.to_string()))
    };
    let mut failures = Vec::new();
    match provider.transport {
        Transport::Udp => {
            for server in provider.v4 {
                let Ok(ip) = server.parse::<Ipv4Addr>() else {
                    continue;
                };
                remaining(&failures)?;
                match dns_client::query_raw_owned(query, ip, if_index, window) {
                    Ok(reply) => return Ok(Some(reply)),
                    Err(error) => failures.push(error),
                }
            }
        }
        Transport::Custom => {
            for server in custom_servers() {
                remaining(&failures)?;
                match query_custom(&server, query, if_index, &resolve, window) {
                    Ok(reply) => return Ok(Some(reply)),
                    Err(error) => failures.push(error),
                }
            }
        }
        Transport::Doh(endpoint) => {
            let ips: Vec<IpAddr> = endpoint
                .addrs
                .iter()
                .filter_map(|address| address.parse().ok())
                .collect();
            let reply =
                crate::doh::query_owned(endpoint.host, endpoint.path, &ips, query, if_index, window)?;
            return Ok(Some(restamp_reply(reply, query)));
        }
    }
    if failures.is_empty() {
        Ok(None)
    } else {
        Err(failures.join(". "))
    }
}

#[cfg(windows)]
fn query_custom(
    server: &CustomServer,
    query: &[u8],
    if_index: u32,
    resolve: &impl Fn(&str, u16) -> Result<Vec<IpAddr>, String>,
    window: dns_client::OwnedDnsIo<'_>,
) -> Result<Vec<u8>, String> {
    let reply = match server {
        CustomServer::Udp(ip) => dns_client::query_raw_owned(query, *ip, if_index, window)?,
        CustomServer::Doh { host, path } => {
            let ips = resolve(host, 443)?;
            crate::doh::query_owned(host, path, &ips, query, if_index, window)?
        }
        CustomServer::Dot { host, port } => {
            let ips = resolve(host, *port)?;
            crate::dot::query_owned(host, *port, &ips, query, if_index, window)?
        }
    };
    Ok(restamp_reply(reply, query))
}

#[cfg(windows)]
fn restamp_reply(mut reply: Vec<u8>, query: &[u8]) -> Vec<u8> {
    // Only the transaction ID is rewritten before handing the packet to Windows.
    if reply.len() >= 2 && query.len() >= 2 {
        reply[0] = query[0];
        reply[1] = query[1];
    }
    reply
}

fn provider_failure(failures: &[String], boundary: &str) -> String {
    if failures.is_empty() {
        boundary.into()
    } else {
        format!("{} ({boundary})", failures.join(". "))
    }
}

#[cfg(windows)]
fn control_receive_deadline(
    current: Instant,
    now: Instant,
    heard_useful: &mut bool,
    useful: bool,
) -> Instant {
    if useful && !*heard_useful {
        *heard_useful = true;
        current.min(now + RACE_BUDGET)
    } else {
        current
    }
}

#[cfg(windows)]
fn order_providers(wanted: &[String]) -> Vec<&'static Provider> {
    let mut out: Vec<&'static Provider> = Vec::new();
    // Lead with the owner's service unless the user placed it themselves.
    let user_placed_lead = wanted.iter().any(|n| n.eq_ignore_ascii_case(LEAD_PROVIDER));
    if !user_placed_lead {
        if let Some(p) = PROVIDERS.iter().find(|p| p.name == LEAD_PROVIDER) {
            out.push(p);
        }
    }
    for name in wanted {
        if let Some(p) = PROVIDERS.iter().find(|p| p.name.eq_ignore_ascii_case(name)) {
            if !out.iter().any(|q| q.name == p.name) {
                out.push(p);
            }
        }
    }
    // Providers absent from the saved order retain their compiled order.
    for p in PROVIDERS {
        if !out.iter().any(|q| q.name == p.name) {
            out.push(p);
        }
    }
    out
}

#[cfg(windows)]
fn saved_custom_servers(text: &str) -> Vec<CustomServer> {
    let mut out: Vec<CustomServer> = Vec::new();
    for word in custom_words(text) {
        if let Ok(s) = parse_custom_server(word) {
            if !out.contains(&s) && out.len() < 8 {
                out.push(s);
            }
        }
    }
    out
}

#[cfg(windows)]
fn owned_provider_inputs(settings: &crate::settings::Settings) -> (Vec<usize>, Vec<CustomServer>) {
    let mut providers = order_providers(&settings.provider_order);
    providers.retain(|provider| {
        !settings
            .disabled_providers
            .iter()
            .any(|name| name.eq_ignore_ascii_case(provider.name))
    });
    let custom = if providers.iter().any(|provider| provider.name == CUSTOM_NAME) {
        saved_custom_servers(&settings.custom_dns)
    } else {
        Vec::new()
    };
    providers.retain(|provider| provider.name != CUSTOM_NAME || !custom.is_empty());
    if !settings.rotate_providers {
        providers.truncate(1);
    }
    let selected = PROVIDERS.iter().enumerate().filter_map(|(index, provider)| {
        providers
            .iter()
            .position(|p| p.name == provider.name)
            .map(|order| (order, index))
    });
    let mut selected = selected.collect::<Vec<_>>();
    selected.sort_unstable();
    (selected.into_iter().map(|(_, index)| index).collect(), custom)
}

#[cfg(windows)]
pub(crate) fn qualify_dns_candidates_owned<T>(
    name: &str,
    settings: &crate::settings::Settings,
    settings_sha256: [u8; 32],
    pin: u32,
    deadline: Instant,
    work: &ResolverWork,
    resolve_hostname: Arc<WslHostnameResolver>,
    qualify: impl FnMut(Vec<Ipv4Addr>) -> Result<Option<T>, String>,
) -> Result<Option<T>, String> {
    let (providers, custom) = owned_provider_inputs(settings);
    if providers.is_empty() {
        return Err("no enabled DNS provider for WSL Direct".into());
    }
    let discovery = OwnedDnsDiscovery {
        work,
        deadline,
        pin,
        settings_sha256,
        custom: Arc::new(custom),
        resolve_hostname,
    };
    let candidates = discover_owned_candidates(
        name,
        providers,
        deadline,
        |query, jobs, until, useful| discovery.lookup(query, jobs, until, useful),
        qualify,
    )?;
    work.remaining(deadline)?;
    Ok(candidates)
}

#[cfg(windows)]
fn discover_owned_candidates<T>(
    name: &str,
    providers: Vec<usize>,
    deadline: Instant,
    mut lookup: impl FnMut(
        Vec<u8>,
        Vec<ResolverChildKind>,
        Instant,
        &dyn Fn(ResolverChildKind, &[u8]) -> bool,
    ) -> Result<Vec<(ResolverChildKind, Vec<u8>)>, String>,
    mut qualify: impl FnMut(Vec<Ipv4Addr>) -> Result<Option<T>, String>,
) -> Result<Option<T>, String> {
    static WSL_ROTATION: AtomicUsize = AtomicUsize::new(0);
    let start = WSL_ROTATION.fetch_add(1, Ordering::Relaxed) % providers.len();
    let mut candidate_order = providers.clone();
    candidate_order.rotate_left(start);
    let references: Vec<Ipv4Addr> = REFERENCE_V4
        .iter()
        .filter_map(|server| server.parse().ok())
        .collect();
    let mut learned = vec![Vec::<IpAddr>::new(); PROVIDERS.len()];
    let mut count = 0;
    for name in CONTROL_NAMES {
        if count == CONTROL_LEARNING_ROUNDS {
            break;
        }
        let query = dns_client::build_query(name, 0x0C71);
        let jobs = references.iter().copied().map(ResolverChildKind::ControlReference);
        let reference = lookup(query.clone(), jobs.collect(), deadline, &|_, reply| {
            usable_reference(&dns_client::answer_addrs(reply))
        })?
        .into_iter()
        .flat_map(|(_, reply)| dns_client::answer_addrs(&reply))
        .collect::<Vec<_>>();
        if !usable_reference(&reference) {
            continue;
        }
        let jobs = providers.iter().copied().map(ResolverChildKind::ControlProvider);
        let useful = |_, reply: &[u8]| {
            classify(&public_candidate_addrs(reply), &reference, &[]) == Verdict::Substituted
        };
        for (kind, reply) in lookup(query, jobs.collect(), deadline, &useful)? {
            if let ResolverChildKind::ControlProvider(index) = kind {
                let addrs = public_candidate_addrs(&reply);
                if classify(&addrs, &reference, &[]) == Verdict::Substituted {
                    for addr in addrs {
                        if !learned[index].contains(&addr) {
                            learned[index].push(addr);
                        }
                    }
                }
            }
        }
        count += 1;
        let mut candidates = Vec::new();
        for &index in &candidate_order {
            append_ipv4_candidates(&mut candidates, learned[index].iter().copied());
        }
        if !candidates.is_empty() {
            // Qualify learned addresses while the opening still has time.
            // A later control can add evidence without blocking this attempt.
            if let Some(qualified) = qualify(candidates)? {
                return Ok(Some(qualified));
            }
        }
    }

    let query = dns_client::build_query(name, 0x5A5A);
    let jobs = providers
        .iter()
        .copied()
        .map(ResolverChildKind::Provider)
        .chain(references.into_iter().map(ResolverChildKind::Reference));
    let window = deadline.min(Instant::now() + RACE_BUDGET);
    let mut reference = Vec::new();
    let mut answers = vec![Vec::new(); PROVIDERS.len()];
    for (kind, reply) in lookup(query, jobs.collect(), window, &|_, _| false)? {
        match kind {
            ResolverChildKind::Reference(_) => reference.extend(dns_client::answer_addrs(&reply)),
            ResolverChildKind::Provider(index) => answers[index] = public_candidate_addrs(&reply),
            _ => {}
        }
    }

    let mut out = Vec::new();
    for &index in &candidate_order {
        if !learned[index].is_empty()
            && classify(&answers[index], &reference, &learned[index]) == Verdict::Substituted
        {
            append_ipv4_candidates(&mut out, answers[index].iter().copied());
            break;
        }
    }
    for index in candidate_order {
        append_ipv4_candidates(&mut out, learned[index].iter().copied());
    }
    if out.is_empty() {
        return Err("no usable DNS proxy candidate for WSL Direct".into());
    }
    qualify(out)
}

#[cfg(windows)]
fn usable_reference(addrs: &[IpAddr]) -> bool {
    addrs.iter().any(|addr| match addr {
        IpAddr::V4(ip) => !REFERENCE_STUBS.contains(ip),
        IpAddr::V6(_) => true,
    })
}

#[cfg(windows)]
fn public_candidate_addrs(reply: &[u8]) -> Vec<IpAddr> {
    dns_client::answer_addrs(reply)
        .into_iter()
        .filter(|addr| matches!(addr, IpAddr::V4(ip) if is_public_v4(*ip)))
        .collect()
}

#[cfg(windows)]
fn append_ipv4_candidates(out: &mut Vec<Ipv4Addr>, addrs: impl IntoIterator<Item = IpAddr>) {
    for addr in addrs {
        if let IpAddr::V4(ip) = addr {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
}


/// A reference lookup on its caller's owned WSL worker. Cancellation is checked
/// between calls. An in-flight UDP call can run until its read timeout, and an
/// answer observed after cancellation or the deadline is discarded.
/// This lookup has no access to the desktop cache.
#[cfg(windows)]
pub(crate) fn genuine_a_owned(
    name: &str,
    deadline: Instant,
    cancelled: impl Fn() -> bool,
) -> Result<Vec<Ipv4Addr>, String> {
    let window = dns_client::OwnedDnsIo::new(deadline, &cancelled);
    genuine_a_owned_with(
        name,
        deadline,
        &cancelled,
        Instant::now,
        |query, ip, index, timeout| {
            dns_client::query_raw_owned(query, ip, index, window.clipped(timeout))
        },
    )
}

#[cfg(any(windows, test))]
fn genuine_a_owned_with(
    name: &str,
    deadline: Instant,
    cancelled: impl Fn() -> bool,
    now: impl Fn() -> Instant,
    query_reference: impl FnMut(&[u8], Ipv4Addr, u32, Duration) -> Result<Vec<u8>, String>,
) -> Result<Vec<Ipv4Addr>, String> {
    let remaining = || {
        if cancelled() {
            return Err("WSL reference lookup cancelled");
        }
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return Err("WSL reference lookup deadline expired");
        }
        Ok(remaining.min(GENUINE_A_QUERY_TIMEOUT))
    };
    let key = genuine_a_key(name);
    let out = query_genuine_a(&key, || remaining().ok(), query_reference);
    remaining()?;
    Ok(out)
}

fn genuine_a_key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn query_genuine_a(
    key: &str,
    mut budget: impl FnMut() -> Option<Duration>,
    mut query_reference: impl FnMut(&[u8], Ipv4Addr, u32, Duration) -> Result<Vec<u8>, String>,
) -> Vec<Ipv4Addr> {
    let query = dns_client::build_query(key, 0x7A7A);
    for server in REFERENCE_V4 {
        let Ok(ip) = server.parse::<Ipv4Addr>() else {
            continue;
        };
        let Some(timeout) = budget() else {
            break;
        };
        if let Ok(reply) = query_reference(&query, ip, 0, timeout) {
            let addrs: Vec<_> = dns_client::answer_addrs(&reply)
                .into_iter()
                .filter_map(|a| match a {
                    IpAddr::V4(v4) if is_public_v4(v4) => Some(v4),
                    _ => None,
                })
                .collect();
            if !addrs.is_empty() {
                return addrs;
            }
        }
    }
    Vec::new()
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[cfg(windows)]
    #[test]
    fn wsl_discovery_learns_from_two_usable_controls_before_selecting_target_candidates() {
        let requested = "target.example";
        let deadline = Instant::now() + QUERY_TIMEOUT;
        let mut lookups = Vec::new();
        let result = discover_owned_candidates(requested, vec![0], deadline, |query, jobs, until, _| {
            assert!(until <= deadline);
            let name = dns_client::question_name(&query).unwrap();
            lookups.push((name.clone(), jobs[0]));
            let replies = jobs.into_iter().map(|kind| {
                let ip = match kind {
                    ResolverChildKind::ControlReference(_) if name == CONTROL_NAMES[0] => REFERENCE_STUBS[0],
                    ResolverChildKind::ControlReference(_) | ResolverChildKind::Reference(_) => Ipv4Addr::new(142, 250, 1, 1),
                    ResolverChildKind::ControlProvider(0) if name == CONTROL_NAMES[1] => Ipv4Addr::new(104, 16, 1, 1),
                    ResolverChildKind::ControlProvider(0) if name == CONTROL_NAMES[2] => Ipv4Addr::new(151, 101, 1, 1),
                    ResolverChildKind::Provider(0) if name == requested => Ipv4Addr::new(104, 16, 2, 1),
                    _ => panic!("unexpected lookup {name}"),
                };
                (kind, dns_client::synth_reply(&query, Some(ip), 60).unwrap())
            });
            Ok(replies.collect())
        }, |candidates| {
            if candidates.first() == Some(&Ipv4Addr::new(104, 16, 2, 1)) {
                Ok(Some(candidates))
            } else {
                Ok(None)
            }
        }).unwrap().unwrap();
        assert_eq!(
            lookups.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
            [CONTROL_NAMES[0], CONTROL_NAMES[1], CONTROL_NAMES[1], CONTROL_NAMES[2], CONTROL_NAMES[2], requested],
        );
        assert_eq!(result, [Ipv4Addr::new(104, 16, 2, 1), Ipv4Addr::new(104, 16, 1, 1), Ipv4Addr::new(151, 101, 1, 1)]);
    }

    #[cfg(windows)]
    #[test]
    fn a_fast_learned_candidate_is_offered_before_later_dark_controls() {
        let learned = Ipv4Addr::new(104, 16, 1, 1);
        let reference = Ipv4Addr::new(142, 250, 1, 1);
        for qualifies in [true, false] {
            let mut attempted_dark_control = false;
            let result = discover_owned_candidates(
                "target.example", vec![0], Instant::now() + QUERY_TIMEOUT,
                |query, jobs, _, _| {
                    if dns_client::question_name(&query).as_deref() != Some(CONTROL_NAMES[0]) {
                        attempted_dark_control = true;
                        return Err("later control reached the opening deadline".into());
                    }
                    Ok(jobs.into_iter().map(|kind| {
                        let ip = match kind {
                            ResolverChildKind::ControlReference(_) => reference,
                            ResolverChildKind::ControlProvider(0) => learned,
                            _ => panic!("unexpected early query"),
                        };
                        (kind, dns_client::synth_reply(&query, Some(ip), 60).unwrap())
                    }).collect())
                },
                |candidates| {
                    assert_eq!(candidates, [learned]);
                    Ok(qualifies.then_some(learned))
                },
            );
            if qualifies {
                assert_eq!(result.unwrap(), Some(learned));
                assert!(!attempted_dark_control);
            } else {
                assert_eq!(result.unwrap_err(), "later control reached the opening deadline");
                assert!(attempted_dark_control);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn wsl_provider_snapshot_keeps_custom_transports_and_honors_fixed_order() {
        let first_builtin = PROVIDERS.iter().find(|provider| provider.name != CUSTOM_NAME).unwrap().name;
        let mut settings = crate::settings::Settings::default();
        settings.provider_order = vec![CUSTOM_NAME.into(), first_builtin.into()];
        settings.disabled_providers = PROVIDERS.iter()
            .filter(|provider| !settings.provider_order.iter().any(|name| name == provider.name))
            .map(|provider| provider.name.to_owned()).collect();
        settings.custom_dns = "77.88.8.8 https://dns.example.com/dns-query tls://tls.example.com:8853".into();
        settings.rotate_providers = false;
        let (selected, custom) = owned_provider_inputs(&settings);
        assert_eq!(selected.len(), 1);
        assert_eq!(PROVIDERS[selected[0]].name, CUSTOM_NAME);
        assert!(matches!(custom.as_slice(), [CustomServer::Udp(_), CustomServer::Doh { .. }, CustomServer::Dot { port: 8853, .. }]));
        settings.rotate_providers = true;
        let (selected, _) = owned_provider_inputs(&settings);
        assert_eq!(selected.iter().map(|&i| PROVIDERS[i].name).collect::<Vec<_>>(), [CUSTOM_NAME, first_builtin]);

        settings.rotate_providers = false;
        settings.provider_order = vec![first_builtin.into(), CUSTOM_NAME.into()];
        settings.custom_dns = "bad-token https://dns.example.com/dns-query".into();
        let (selected, _) = owned_provider_inputs(&settings);
        assert_eq!(selected.len(), 1);
        assert_eq!(PROVIDERS[selected[0]].name, first_builtin);
    }

    #[cfg(windows)]
    #[test]
    fn a_usable_control_reply_closes_the_wait_before_an_unrelated_slow_worker() {
        let start = Instant::now();
        let batch = start + QUERY_TIMEOUT;
        let first = start + Duration::from_millis(20);
        let mut heard = false;
        assert_eq!(control_receive_deadline(batch, first, &mut heard, false), batch);
        let shortened = control_receive_deadline(batch, first, &mut heard, true);
        assert_eq!(shortened, first + RACE_BUDGET);
        let later = first + Duration::from_millis(300);
        assert_eq!(control_receive_deadline(shortened, later, &mut heard, true), shortened);
    }

    #[test]
    fn provider_expiry_keeps_acquired_failures() {
        let failures = vec!["first resolver refused".into(), "second resolver was reset".into()];
        assert_eq!(provider_failure(&failures, "deadline expired"),
            "first resolver refused. second resolver was reset (deadline expired)");
    }

    #[test]
    fn owned_genuine_a_queries_the_default_route_and_filters_reference_replies() {
        let now = Instant::now();
        let budget = Duration::from_millis(500);
        let public = Ipv4Addr::new(142, 250, 74, 14);
        let mut servers = REFERENCE_V4.iter();
        let result = genuine_a_owned_with(
            "REFERENCE.Example.",
            now + budget,
            || false,
            || now,
            |query, server, if_index, timeout| {
                assert_eq!(server, servers.next().unwrap().parse::<Ipv4Addr>().unwrap());
                assert_eq!(if_index, 0);
                assert_eq!(timeout, budget);
                assert_eq!(query, dns_client::build_query("reference.example", 0x7A7A));
                if server == REFERENCE_V4[0].parse::<Ipv4Addr>().unwrap() {
                    let private = Ipv4Addr::new(10, 1, 2, 3);
                    let simulated = Ipv4Addr::new(198, 18, 0, 1);
                    let mut reply = dns_client::synth_reply(query, Some(private), 60).unwrap();
                    let simulated_reply = dns_client::synth_reply(query, Some(simulated), 60).unwrap();
                    reply[7] = 2;
                    reply.extend_from_slice(&simulated_reply[query.len()..]);
                    Ok(reply)
                } else {
                    Ok(dns_client::synth_reply(query, Some(public), 60).unwrap())
                }
            },
        );
        assert!(servers.next().is_none());
        assert_eq!(result.unwrap(), vec![public]);
    }

    #[test]
    fn owned_genuine_a_rejects_a_reply_after_cancellation() {
        let now = Instant::now();
        let deadline = now + GENUINE_A_QUERY_TIMEOUT * 2;
        let cancelled = Cell::new(false);
        let result = genuine_a_owned_with(
            "late.example",
            deadline,
            || cancelled.get(),
            || now,
            |query, _, _, timeout| {
                assert_eq!(timeout, GENUINE_A_QUERY_TIMEOUT);
                assert!(!cancelled.replace(true));
                let public = Ipv4Addr::new(142, 250, 74, 14);
                Ok(dns_client::synth_reply(query, Some(public), 60).unwrap())
            },
        );
        assert_eq!(result.unwrap_err(), "WSL reference lookup cancelled");

        let result = genuine_a_owned_with(
            "late.example",
            deadline,
            || cancelled.get(),
            || now,
            |_, _, _, _| panic!("cancelled before the first query"),
        );
        assert_eq!(result.unwrap_err(), "WSL reference lookup cancelled");
    }

    #[test]
    fn owned_genuine_a_rejects_a_reply_at_the_deadline() {
        let now = Cell::new(Instant::now());
        let budget = Duration::from_millis(500);
        let deadline = now.get() + budget;
        let result = genuine_a_owned_with(
            "late.example",
            deadline,
            || false,
            || now.get(),
            |query, _, _, timeout| {
                assert_eq!(timeout, budget);
                now.set(deadline);
                let public = Ipv4Addr::new(142, 250, 74, 14);
                Ok(dns_client::synth_reply(query, Some(public), 60).unwrap())
            },
        );
        assert_eq!(result.unwrap_err(), "WSL reference lookup deadline expired");

        let result = genuine_a_owned_with(
            "late.example",
            deadline,
            || false,
            || now.get(),
            |_, _, _, _| panic!("deadline expired before the first query"),
        );
        assert_eq!(result.unwrap_err(), "WSL reference lookup deadline expired");
    }
}
