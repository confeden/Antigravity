//! DNS proxy eligibility is per host AND address. A successful unauthenticated
//! probe proves transport only; only the client's model answer proves region.
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[cfg(windows)]
use crate::{
    proxy::route_session::GateTarget443,
    resolvers::WslHostnameResolver,
    windows_coordinator::{DirectEgress, DirectSource},
    settings::Settings,
    wsl_direct_policy_binding::BoundPublicV1,
    wsl_direct_resolver_work::ResolverWork,
};

pub const CHECK_EVERY: Duration = Duration::from_secs(10 * 60);
const FRESH_FOR: Duration = Duration::from_secs(25 * 60);

pub enum Probe {
    Reachable(Duration),
    Refused,
    Failed(String),
}

struct Endpoint {
    ip: Ipv4Addr,
    checked: Option<Instant>,
    latency: Duration,
    reachable: bool,
    refused: bool,
    proven: bool,
}

impl Endpoint {
    fn new(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            checked: None,
            latency: Duration::MAX,
            reachable: false,
            refused: false,
            proven: false,
        }
    }

    fn apply(&mut self, probe: &Probe) {
        self.checked = Some(Instant::now());
        match probe {
            Probe::Reachable(latency) => {
                self.latency = *latency;
                self.reachable = true;
                // A 401/403 is NOT evidence against a measured region refusal.
            }
            Probe::Refused => {
                self.refused = true;
                self.proven = false;
            }
            Probe::Failed(_) => {
                self.reachable = false;
            }
        }
    }

    fn usable(&self) -> bool {
        self.reachable && !self.refused && self.checked.is_some_and(|at| at.elapsed() < FRESH_FOR)
    }
}

#[derive(Default)]
struct State {
    generation: u64,
    configuration: Option<Configuration>,
    hosts: HashMap<String, Vec<Endpoint>>,
}

type Configuration = (Vec<String>, Vec<String>, bool, String);

fn configuration() -> Configuration {
    (
        crate::settings::disabled_providers_cached(),
        crate::settings::provider_order_cached(),
        crate::settings::rotation_enabled(),
        crate::settings::custom_dns_cached(),
    )
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(State::default()))
}

static WAKE: OnceLock<mpsc::SyncSender<()>> = OnceLock::new();

pub fn refresh_settings() {
    let configuration = configuration();
    if let Ok(mut s) = state().lock() {
        if s.configuration.as_ref() == Some(&configuration) {
            return;
        }
        s.configuration = Some(configuration);
        s.generation = s.generation.wrapping_add(1);
        for entries in s.hosts.values_mut() {
            for entry in entries {
                entry.reachable = false;
            }
        }
    }
    if let Some(tx) = WAKE.get() {
        let _ = tx.try_send(());
    }
}

/// Runs separately from the warm loop: a slow provider must not delay gate.json,
/// network detection or the other methods' health checks.
pub fn start() {
    WAKE.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || loop {
            check_all();
            match rx.recv_timeout(CHECK_EVERY) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        });
        tx
    });
}

pub fn wake() {
    if let Some(tx) = WAKE.get() {
        let _ = tx.try_send(());
    }
}

pub fn network_changed() {
    if let Ok(mut s) = state().lock() {
        s.generation = s.generation.wrapping_add(1);
        s.hosts.clear();
    }
    if let Some(tx) = WAKE.get() {
        // Coalesce notifications while a check is already pending.
        let _ = tx.try_send(());
    }
}

pub fn addresses(host: &str) -> Vec<Ipv4Addr> {
    let configuration = configuration();
    let Ok(s) = state().lock() else {
        return Vec::new();
    };
    if s.configuration.as_ref() != Some(&configuration) {
        return Vec::new();
    }
    let Some(entries) = s.hosts.get(host) else {
        return Vec::new();
    };
    let mut usable: Vec<_> = entries.iter().filter(|e| e.usable()).collect();
    usable.sort_by_key(|e| (!e.proven, e.latency));
    usable.into_iter().map(|e| e.ip).collect()
}

/// Feedback is attributed to the actual address of the tunnel, not every DNS
/// provider. A bad egress on one proxy must not discard another provider's IP.
pub fn feedback(host: &str, ip: Ipv4Addr, answered: bool) {
    if let Ok(mut s) = state().lock() {
        if let Some(e) = s
            .hosts
            .get_mut(host)
            .and_then(|es| es.iter_mut().find(|e| e.ip == ip))
        {
            e.refused = !answered;
            e.proven = answered;
            if answered {
                e.reachable = true;
                e.checked = Some(Instant::now());
            }
        }
    }
}

fn check_all() {
    if crate::dns_forwarder::free_checks_paused() {
        return;
    }
    refresh_settings();
    let generation = match state().lock() {
        Ok(s) => s.generation,
        Err(_) => return,
    };
    let pin = crate::net::pin_interface();
    std::thread::scope(|scope| {
        for host in crate::dns::core_namespaces() {
            scope.spawn(move || check_host(host, pin, generation));
        }
    });
}

fn publish_probe(host: &str, ip: Ipv4Addr, result: &Probe, generation: u64) -> bool {
    let protected = crate::routes::streaming_dns_endpoints(host).contains(&ip);
    let Ok(mut s) = state().lock() else {
        return false;
    };
    if s.generation != generation {
        return false;
    }
    let entries = s.hosts.entry(host.to_string()).or_default();
    apply_probe(entries, ip, result, protected);
    true
}

fn apply_probe<'a>(
    entries: &'a mut Vec<Endpoint>,
    ip: Ipv4Addr,
    result: &Probe,
    protected: bool,
) -> &'a Endpoint {
    let idx = match entries.iter().position(|e| e.ip == ip) {
        Some(i) => i,
        None => {
            entries.push(Endpoint::new(ip));
            entries.len() - 1
        }
    };
    if !protected || matches!(result, Probe::Reachable(_)) {
        entries[idx].apply(result);
    }
    &entries[idx]
}

fn check_host(host: &str, pin: u32, generation: u64) {
    let before: Vec<_> = match state().lock() {
        Ok(s) => s
            .hosts
            .get(host)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|e| e.usable())
                    .map(|e| e.ip)
                    .collect()
            })
            .unwrap_or_default(),
        Err(_) => return,
    };
    let candidates = crate::resolvers::dns_proxy_candidates(host, pin);
    let mut results = Vec::new();
    for ip in candidates {
        if state().lock().map_or(true, |s| s.generation != generation) {
            return;
        }
        let result = crate::proxy::probe_dns_endpoint(host, ip, pin);
        #[cfg(test)]
        if let Probe::Failed(why) = &result {
            println!("{host}: candidate #{}: {why}", results.len() + 1);
        }
        // Publish the first good address without waiting for dead peers.
        if !publish_probe(host, ip, &result, generation) {
            return;
        }
        results.push((ip, result));
    }
    let Ok(mut s) = state().lock() else {
        return;
    };
    if s.generation != generation {
        return;
    }
    let entries = s.hosts.entry(host.to_string()).or_default();
    // Keep refusal evidence for an address even if DNS temporarily stops
    // returning it. It must not come back as a new, innocent candidate.
    for entry in entries.iter_mut() {
        if !results.iter().any(|(ip, _)| *ip == entry.ip) {
            entry.reachable = false;
        }
    }
    let after: Vec<_> = entries
        .iter()
        .filter(|e| e.usable())
        .map(|e| e.ip)
        .collect();
    let best = entries
        .iter()
        .filter(|e| e.usable())
        .map(|e| e.latency)
        .min();
    drop(s);
    if before != after || after.is_empty() {
        let failures = results
            .iter()
            .filter_map(|(_, r)| match r {
                Probe::Failed(e) => Some(e.as_str()),
                _ => None,
            })
            .next();
        crate::dns_forwarder::log_proxy(&format!(
            "DNS {host}: доступно {}/{} прокси{}{}; регион подтверждается ответом модели",
            after.len(),
            results.len(),
            if failures.is_some() { "; " } else { "" },
            failures.unwrap_or("")
        ));
    }
    if host == "daily-cloudcode-pa.googleapis.com" {
        match best {
            Some(d) => crate::routes::record(crate::routes::Kind::Direct, d),
            None => crate::routes::probe_failed(crate::routes::Kind::Direct),
        }
    }
}

/// A host-specific Direct qualification bound to the saved configuration and
/// the opening window. It is request-local and never seeds the desktop cache.
#[cfg(windows)]
pub(crate) struct WslDnsQualification<'a> {
    host: String,
    ip: Ipv4Addr,
    source: DirectSource,
    settings_sha256: [u8; 32],
    deadline: Instant,
    work: &'a ResolverWork,
}

#[cfg(windows)]
impl WslDnsQualification<'_> {
    pub(crate) fn source(&self) -> DirectSource {
        self.source
    }

    /// Recheck before the serving dial and again before handing out its stream.
    pub(crate) fn address(
        &self,
        target: &GateTarget443<'_>,
        work: &ResolverWork,
    ) -> Result<Ipv4Addr, String> {
        self.address_with(target.host(), work, || {
            crate::settings::receive_saved_intent(&self.settings_sha256).map(|_| ())
        })
    }

    fn address_with(
        &self,
        host: &str,
        work: &ResolverWork,
        check_witness: impl FnOnce() -> Result<(), String>,
    ) -> Result<Ipv4Addr, String> {
        if host != self.host {
            return Err("WSL DNS qualification target changed".into());
        }
        if !std::ptr::eq(self.work, work) {
            return Err("WSL DNS qualification belongs to another operation".into());
        }
        work.remaining(self.deadline)?;
        check_witness()?;
        work.with_open(|| work.remaining(self.deadline))??;
        Ok(self.ip)
    }
}

#[cfg(windows)]
pub(crate) fn qualify_wsl<'a>(
    target: &GateTarget443<'_>,
    settings: &Settings,
    egress: &DirectEgress,
    deadline: Instant,
    work: &'a ResolverWork,
    policy: &BoundPublicV1,
    resolve_hostname: std::sync::Arc<WslHostnameResolver>,
) -> Result<WslDnsQualification<'a>, String> {
    work.remaining(deadline)?;
    let settings_sha256 = crate::settings::saved_local_wsl_intent_sha256(settings)?;
    let mut progress = WslProbeProgress::default();
    let qualified = crate::resolvers::qualify_dns_candidates_owned(
        target.host(), settings, settings_sha256, egress.discovery_pin(), deadline, work, resolve_hostname,
        |candidates| qualify_candidates(
            target.host(), candidates, settings_sha256, deadline, work, &mut progress,
            || crate::settings::receive_saved_intent(&settings_sha256).map(|_| ()),
            |ip| crate::proxy::probe_dns_endpoint_owned(
                target, ip, egress, deadline, || work.is_cancelled(), policy,
            ),
        ),
    );
    qualified.and_then(|value| value.ok_or_else(|| "no qualified DNS proxy for WSL Direct".into()))
        .map_err(|boundary| qualification_failure(&progress.failures, &boundary))
}

#[cfg(windows)]
#[derive(Default)]
struct WslProbeProgress {
    entries: Vec<Endpoint>,
    failures: Vec<String>,
}

#[cfg(windows)]
fn qualify_candidates<'a>(
    host: &str,
    candidates: Vec<Ipv4Addr>,
    settings_sha256: [u8; 32],
    deadline: Instant,
    work: &'a ResolverWork,
    progress: &mut WslProbeProgress,
    check_witness: impl Fn() -> Result<(), String>,
    mut probe: impl FnMut(Ipv4Addr) -> Result<(Probe, DirectSource), String>,
) -> Result<Option<WslDnsQualification<'a>>, String> {
    for ip in candidates {
        if progress.entries.iter().any(|entry| entry.ip == ip) {
            continue;
        }
        work.remaining(deadline)?;
        check_witness()?;
        let (probe, source) = match probe(ip) {
            Ok((probe, source)) => (probe, Some(source)),
            Err(error) => (Probe::Failed(error), None),
        };
        match &probe {
            Probe::Failed(error) => progress.failures.push(error.clone()),
            Probe::Refused => progress.failures.push("WSL DNS candidate refused the target region".into()),
            Probe::Reachable(_) => {}
        }
        work.remaining(deadline)?;
        check_witness()?;
        let qualified = work.with_open(|| work.remaining(deadline)
            .map(|_| apply_probe(&mut progress.entries, ip, &probe, false).usable()))??;
        if qualified {
            return Ok(Some(WslDnsQualification {
                host: host.to_owned(), ip,
                source: source.ok_or("WSL DNS qualification has no physical source")?,
                settings_sha256, deadline, work,
            }));
        }
    }
    Ok(None)
}

#[cfg(windows)]
fn qualification_failure(failures: &[String], boundary: &str) -> String {
    if failures.is_empty() {
        boundary.into()
    } else {
        format!("{} ({boundary})", failures.join(". "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transport_probe_cannot_erase_a_region_refusal() {
        let mut e = Endpoint::new(Ipv4Addr::LOCALHOST);
        assert!(!e.usable());
        e.apply(&Probe::Reachable(Duration::from_millis(50)));
        assert!(e.usable());
        assert!(!e.proven, "401 is not a model answer");
        e.apply(&Probe::Refused);
        e.apply(&Probe::Reachable(Duration::from_millis(30)));
        assert!(!e.usable(), "a known region-blocked proxy stays excluded");
    }

    #[test]
    fn a_failed_background_check_excludes_only_the_failed_endpoint() {
        let mut e = Endpoint::new(Ipv4Addr::LOCALHOST);
        let mut other = Endpoint::new(Ipv4Addr::new(127, 0, 0, 2));
        e.apply(&Probe::Reachable(Duration::from_millis(50)));
        other.apply(&Probe::Reachable(Duration::from_millis(60)));
        e.apply(&Probe::Failed("timeout".into()));
        assert!(!e.usable());
        assert!(other.usable());
        e.apply(&Probe::Reachable(Duration::from_millis(50)));
        assert!(e.usable());
    }

    #[cfg(windows)]
    #[test]
    fn wsl_qualification_rejects_settings_changed_during_probe_and_before_serving() {
        use std::cell::Cell;
        use std::sync::{Arc, atomic::AtomicBool};

        let new_work = || ResolverWork::with_cancellation(
            std::thread::current(), Arc::new(AtomicBool::new(false)),
        );
        let work = new_work();
        let host = "gate.example";
        let ip = Ipv4Addr::new(142, 250, 74, 14);
        let source = DirectSource::fixture(12, Ipv4Addr::new(192, 0, 2, 3));
        let witness = [1; 32];
        let deadline = Instant::now() + Duration::from_secs(4);
        let current = Cell::new(true);
        let check = || if current.get() { Ok(()) } else { Err("fixture settings changed".into()) };
        let result = qualify_candidates(
            host, vec![ip], witness, deadline, &work, &mut WslProbeProgress::default(), check,
            |_| {
                current.set(false);
                Ok((Probe::Reachable(Duration::from_millis(5)), source))
            },
        );
        assert_eq!(result.err().unwrap(), "fixture settings changed");

        current.set(true);
        let qualified = qualify_candidates(
            host, vec![ip], witness, deadline, &work, &mut WslProbeProgress::default(), check,
            |_| Ok((Probe::Reachable(Duration::from_millis(5)), source)),
        ).unwrap().unwrap();
        assert_eq!(qualified.address_with(host, &work, check).unwrap(), ip);
        assert_eq!(qualified.source(), source);
        assert!(qualified.address_with(host, &new_work(), check).is_err());
        assert!(qualified.address_with("other.example", &work, check).is_err());
        current.set(false);
        assert_eq!(qualified.address_with(host, &work, check).unwrap_err(), "fixture settings changed");
        current.set(true);
        work.cancel();
        assert!(qualified.address_with(host, &work, check).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn wsl_qualification_keeps_both_probe_failures_when_settings_drift() {
        use std::cell::Cell;
        use std::sync::{Arc, atomic::AtomicBool};

        let work = ResolverWork::with_cancellation(std::thread::current(), Arc::new(AtomicBool::new(false)));
        let first = Ipv4Addr::new(142, 250, 74, 14);
        let second = Ipv4Addr::new(142, 250, 74, 15);
        let current = Cell::new(true);
        let mut progress = WslProbeProgress::default();
        let result = qualify_candidates(
            "gate.example", vec![first, second], [1; 32],
            Instant::now() + Duration::from_secs(4), &work, &mut progress,
            || if current.get() { Ok(()) } else { Err("fixture settings drift".into()) },
            |ip| {
                if ip == first {
                    return Err("first probe failed".into());
                }
                current.set(false);
                Err("second probe failed".into())
            },
        );
        let error = qualification_failure(&progress.failures, &result.err().unwrap());
        assert_eq!(error, "first probe failed. second probe failed (fixture settings drift)");
    }

    #[test]
    #[ignore = "checks live public DNS proxies; no credentials or model requests"]
    fn inspects_live_dns_proxy_eligibility() {
        check_all();
        let s = state().lock().unwrap();
        for host in crate::dns::core_namespaces() {
            let entries = s.hosts.get(*host).expect("host was checked");
            println!(
                "{host}: {}/{} transport-reachable, {} region-refused, {} model-proven",
                entries.iter().filter(|e| e.usable()).count(),
                entries.len(),
                entries.iter().filter(|e| e.refused).count(),
                entries.iter().filter(|e| e.proven).count()
            );
        }
    }
}
