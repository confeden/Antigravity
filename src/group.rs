//! Group proxy: the owner's dedicated server, whitelisted to the gate hosts.
//! Credential is private in `.group`.
//! No region probe because the server refuses trace hosts (cloudflare etc.) by design;
//! its region is known to be correct.

use std::cell::Cell;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::crypto::ring::default_provider;
use rustls::pki_types::ServerName;
use rustls::ClientConnection;
use sha2::{Digest, Sha256};

use crate::group_key::GroupKey;
use crate::settings;
use crate::upstream::{self, Route};

/// One server of the pool. The key names the first (the bootstrap); the rest
/// are learned from the servers' own signed status answers, so a server added
/// later needs no new key. Named in logs by number only, never by host (I46).
struct Server {
    host: String,
    port: u16,
    addrs: Option<(Vec<SocketAddr>, Instant)>,
    /// The last status poll reached it. Starts true: untried is not dead.
    ok: bool,
    /// The last tunnel or probe through it worked. Kept apart from `ok`: a
    /// server can answer its status and still fail to reach Google, and a status
    /// answer must not hide that. A failure sets a short cooldown so one blip
    /// does not knock the server out for the full 10-minute probe cycle.
    tunnel_ok: bool,
    tunnel_bad_until: Option<Instant>,
    /// Composite load from the last signed status. None means unknown.
    cpu: Option<i64>,
    /// This ingress temporarily could not confirm a lease with its quota owner.
    capacity_until: Option<Instant>,
    /// Region-400 came back through it: its exit is not in a permitted country.
    /// Kept apart from `tunnel_ok` too — the tunnel to it opens fine and a
    /// passing probe (which never reaches a gate host) must not clear this.
    benched_until: Option<Instant>,
}

/// How long a server that failed a tunnel open sits out before it may be tried
/// again without waiting for the 10-minute health probe cycle.
const TUNNEL_FAIL_COOLDOWN: Duration = Duration::from_secs(60);

impl Server {
    fn new(host: String, port: u16) -> Self {
        Server {
            host,
            port,
            addrs: None,
            ok: true,
            tunnel_ok: true,
            tunnel_bad_until: None,
            cpu: None,
            capacity_until: None,
            benched_until: None,
        }
    }
    fn tunnel_ready(&self, now: Instant) -> bool {
        self.tunnel_ok || self.tunnel_bad_until.is_some_and(|until| now >= until)
    }
    fn benched(&self) -> bool {
        self.benched_until.is_some_and(|t| Instant::now() < t)
    }
    fn name(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Default)]
struct GroupState {
    key_string: String,
    parsed: Option<GroupKey>,
    servers: Vec<Server>,
    /// The server new tunnels go to. Changes only while no tunnel is open, or
    /// when it stops answering — a switch never cuts a model answer midway.
    current: Option<usize>,
    /// Sticky EU direct-egress server for Gemini/Studio sessions so all
    /// requests share one exit IP without hardcoding a single host.
    gemini_server: Option<usize>,
    /// When the pool status was last polled (for cold-start discovery throttling).
    last_pool_poll: Option<Instant>,
    /// Servers that answered this key with a refusal (a plain 404, the way they
    /// answer anyone who is not a patcher) since one last accepted it. Network
    /// trouble never counts: only an answer does.
    refusals: u32,
    // A verified, nonce-bound retirement is final for this exact key.
    retired: bool,
    retry_at: Option<Instant>,
    retries: u8,
}

fn pool_poll_gate() -> &'static (Mutex<bool>, Condvar) {
    static GATE: OnceLock<(Mutex<bool>, Condvar)> = OnceLock::new();
    GATE.get_or_init(|| (Mutex::new(false), Condvar::new()))
}

struct PoolPollGuard;

impl Drop for PoolPollGuard {
    fn drop(&mut self) {
        let (lock, cvar) = pool_poll_gate();
        if let Ok(mut in_flight) = lock.lock() {
            *in_flight = false;
            cvar.notify_all();
        }
    }
}

/// Returns true for EU direct-egress FREE nodes (`ag-proxy4+`, e.g. AG4–AG9,
/// AG11–AG12) that carry Gemini/Studio traffic natively instead of RU
/// proxy-only nodes (AG0–AG3).
fn is_direct_egress_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower
        .strip_prefix("ag-proxy")
        .and_then(|s| s.strip_suffix(".nova-app.eu"))
        .and_then(|num| num.parse::<u32>().ok())
        .is_some_and(|n| n >= 4)
}

fn group_state() -> &'static Mutex<GroupState> {
    static STATE: OnceLock<Mutex<GroupState>> = OnceLock::new();
    STATE.get_or_init(Default::default)
}

/// Refusals in a row, with no acceptance between, after which the key counts as
/// dead. A poll asks up to `STATUS_TRIES` servers, so one poll of a two-server
/// pool already gets there; a single stray answer does not.
const REJECT_AFTER: u32 = 2;

/// What the switch says once the pool refuses this PC's key: the key was
/// replaced by a newer one (one PC per user), or this PC's code changed.
pub const KEY_DEAD_NOTE: &str = "код перестал работать — получите новый в группе и вставьте его";

impl GroupState {
    /// A server answered this key with a refusal.
    fn note_refused(&mut self, key: &GroupKey) {
        if self.parsed.as_ref() == Some(key) {
            self.refusals = self.refusals.saturating_add(1);
        }
    }

    /// A server accepted this key (a signed status answer, or a CONNECT that
    /// opened): whatever refusals came before were not about the key.
    fn note_accepted(&mut self, key: &GroupKey) {
        if self.parsed.as_ref() == Some(key) && !self.retired {
            self.refusals = 0;
        }
    }

    // Classification and live streams still depend on this key during a
    // temporary rate limit. Only new handshakes consult the retry deadline.
    fn active_key(&self) -> Option<GroupKey> {
        self.parsed.clone().filter(|_| !self.retired)
    }

    fn paused(&self, key: &GroupKey, now: Instant) -> bool {
        self.parsed.as_ref() == Some(key)
            && (self.retired || self.retry_at.is_some_and(|t| t > now))
    }

    fn backoff(&mut self, key: &GroupKey, now: Instant, base_ms: u64, jitter: f64) {
        if self.parsed.as_ref() != Some(key) || self.paused(key, now) {
            return;
        }
        let delay = (base_ms << self.retries.min(5)).min(24_000);
        self.retries = self.retries.saturating_add(1);
        let jitter_ms = (delay as f64 * 0.25 * jitter.clamp(0.0, 1.0)) as u64;
        self.retry_at = Some(now + Duration::from_millis(delay + jitter_ms));
    }

    fn note_limit(&mut self, key: &GroupKey, server: &str, reason: &str, now: Instant, jitter: f64) {
        if self.parsed.as_ref() != Some(key) || self.paused(key, now) {
            return;
        }
        // All limits pause retries across the pool. Only an authenticated
        // capacity failure can move the next attempt to a different ingress.
        if reason == "capacity" {
            if let Some(s) = self.servers.iter_mut().find(|s| s.name() == server) {
                s.capacity_until = Some(now + Duration::from_secs(15));
            }
        }
        let delay = if reason == "networks" { 5_000 } else { 1_500 };
        self.backoff(key, now, delay, jitter);
    }

    fn note_open(&mut self, key: &GroupKey) {
        self.note_accepted(key);
        if self.parsed.as_ref() == Some(key) && !self.paused(key, Instant::now()) {
            self.retry_at = None;
            self.retries = 0;
        }
    }

    fn retire(&mut self, key: &GroupKey) -> bool {
        if self.parsed.as_ref() != Some(key) || self.retired {
            return false;
        }
        self.retired = true;
        self.refusals = REJECT_AFTER;
        true
    }
}

fn paused(key: &GroupKey) -> bool {
    group_state().lock().unwrap().paused(key, Instant::now())
}

fn signed_refusal<'a>(head: &'a str, key: &GroupKey, nonce: &str) -> Option<&'a str> {
    let status = head.lines().next()?;
    let code = status.strip_prefix("HTTP/")?.split_ascii_whitespace().nth(1)?;
    let value = |name: &str| {
        let mut matches = head.lines().skip(1).filter_map(|line| line.split_once(':'))
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim());
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    };
    let reason = value("X-AGU2-Reason")?;
    if !matches!((code, reason), ("409", "superseded")
        | ("429", "networks" | "connections" | "frequency" | "capacity")) {
        return None;
    }
    let proof = value("X-AGU2-Proof")?;
    let msg = format!("AGU2-REFUSAL\n{}\n{}", nonce, reason);
    let want = hex::encode(hmac_sha256(&key.user_key, msg.as_bytes()));
    crate::group_key::ct_eq(want.as_bytes(), proof.as_bytes()).then_some(reason)
}

fn note_refusal(head: &str, key: &GroupKey, server: &str, nonce: &str, legacy_core: bool) {
    match signed_refusal(head, key, nonce) {
        Some("superseded") => {
            let first = group_state().lock().unwrap().retire(key);
            if first {
                crate::dns_forwarder::log_proxy(KEY_DEAD_NOTE);
            }
        }
        Some(reason) => {
            group_state().lock().unwrap().note_limit(key, server, reason, Instant::now(), unit_random());
        }
        None if legacy_core && head.lines().next().and_then(|l| l.split_ascii_whitespace().nth(1)) == Some("404") => {
            // A legacy 404 remains a UI hint. Only a verified 409 stops the key.
            group_state().lock().unwrap().note_refused(key);
        }
        None => {}
    }
}

/// The saved key is one the pool no longer accepts. False with no key, with a
/// key just pasted (the count starts over with it) and while servers merely
/// do not answer.
pub fn key_rejected() -> bool {
    let saved = settings::group_key();
    if saved.is_empty() {
        return false;
    }
    let state = group_state().lock().unwrap();
    state.key_string == saved && state.parsed.is_some() && state.refusals >= REJECT_AFTER
}

/// Tunnels open through the group right now (any server).
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct ActiveGuard;
impl ActiveGuard {
    fn new() -> Self {
        ACTIVE.fetch_add(1, Ordering::SeqCst);
        ActiveGuard
    }
}
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A server must be this many CPU points less loaded to take over.
const SWITCH_MARGIN: i64 = 20;
/// Load assumed for a server that has not reported one.
const UNKNOWN_CPU: i64 = 50;
const MAX_SERVERS: usize = 16;
/// Servers asked per poll before giving up until the next one.
const STATUS_TRIES: usize = 6;

#[derive(Clone, Copy)]
struct Cand {
    ok: bool,
    cpu: Option<i64>,
}

fn load(c: Cand) -> i64 {
    c.cpu.filter(|&v| v >= 0).unwrap_or(UNKNOWN_CPU)
}

/// Which server new tunnels use. Sticky: with any tunnel open the current one
/// stays as long as it answers; otherwise the least loaded wins, but only by
/// SWITCH_MARGIN, so two near-equal servers do not trade places every poll.
///
/// A fresh pick is weighted-random, not "the least loaded": every client sees
/// the same pool, and all of them moving to the one idle server at once would
/// load it the moment they arrive. Weight (101 - load)^2 still favours the idle
/// ones strongly. `r` is uniform in [0, 1), passed in so tests can fix it.
fn choose(cands: &[Cand], current: Option<usize>, active: usize, r: f64) -> Option<usize> {
    if cands.is_empty() {
        return None;
    }
    let cur = current.filter(|&c| c < cands.len() && cands[c].ok);
    if let Some(c) = cur {
        if active > 0 {
            return Some(c);
        }
        let best = (0..cands.len())
            .filter(|&i| cands[i].ok)
            .map(|i| load(cands[i]))
            .min()
            .unwrap_or(0);
        if load(cands[c]) <= best + SWITCH_MARGIN {
            return Some(c);
        }
    }
    // Re-pick among the answering servers, the current one excluded when it is
    // being left for its load.
    let pool: Vec<usize> = (0..cands.len())
        .filter(|&i| cands[i].ok && Some(i) != cur)
        .collect();
    if pool.is_empty() {
        // Nothing answered: keep trying where we were, else the bootstrap.
        return Some(cur.or(current.filter(|&c| c < cands.len())).unwrap_or(0));
    }
    let weight = |i: usize| ((101 - load(cands[i]).clamp(0, 100)) as f64).powi(2);
    let total: f64 = pool.iter().map(|&i| weight(i)).sum();
    let mut at = r.clamp(0.0, 0.999_999) * total;
    for &i in &pool {
        at -= weight(i);
        if at < 0.0 {
            return Some(i);
        }
    }
    pool.last().copied()
}

/// Uniform in [0, 1) from the system RNG; 0.5 if it fails (then the pick is
/// still a valid one, just not spread).
fn unit_random() -> f64 {
    let mut b = [0u8; 8];
    match default_provider().secure_random.fill(&mut b) {
        Ok(()) => (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64,
        Err(_) => 0.5,
    }
}

/// A `host:port` a server listed; anything else is dropped.
fn valid_server_name(s: &str) -> Option<(String, u16)> {
    let s = s.trim().to_ascii_lowercase();
    let (host, port) = s.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|&p| p != 0)?;
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-']);
    host_ok.then(|| (host.to_string(), port))
}

fn pool_file() -> Option<std::path::PathBuf> {
    if cfg!(test) {
        return None; // a test key must never overwrite a real user's saved pool
    }
    let dir = crate::dns_forwarder::log_dir();
    (!dir.as_os_str().is_empty()).then(|| dir.join("group_servers.json"))
}

fn key_id(key: &GroupKey) -> String {
    format!("{}.{}", key.tg, key.issued)
}

/// The bootstrap from the key, then what an earlier run learned for this key.
fn initial_servers(key: &GroupKey) -> Vec<Server> {
    let mut out = vec![Server::new(key.host.to_ascii_lowercase(), key.port)];
    let saved = pool_file()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
    if let Some(v) = saved {
        if v["key"].as_str() == Some(key_id(key).as_str()) {
            for name in v["servers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str())
            {
                if let Some((h, p)) = valid_server_name(name) {
                    if out.len() < MAX_SERVERS && !out.iter().any(|s| s.host == h && s.port == p) {
                        out.push(Server::new(h, p));
                    }
                }
            }
        }
    }
    out
}

/// Drops every server the live pool does not list, the key's own bootstrap
/// excepted. Empty `listed` drops nothing: a status with no names says nothing.
fn prune_unlisted(
    servers: &mut Vec<Server>,
    bootstrap: &(String, u16),
    listed: &[(String, u16)],
) -> bool {
    if listed.is_empty() {
        return false;
    }
    let before = servers.len();
    servers.retain(|s| {
        (&s.host, s.port) == (&bootstrap.0, bootstrap.1)
            || listed.iter().any(|(h, p)| *h == s.host && *p == s.port)
    });
    servers.len() != before
}

fn save_servers(key: &GroupKey, names: Vec<String>) {
    if let Some(p) = pool_file() {
        let v = serde_json::json!({ "key": key_id(key), "servers": names });
        let _ = std::fs::write(p, v.to_string());
    }
}

/// Fills an empty pool from the key (and the saved list), reading the file
/// outside the lock.
fn ensure_pool(key: &GroupKey) {
    if !group_state().lock().unwrap().servers.is_empty() {
        return;
    }
    let servers = initial_servers(key);
    let mut state = group_state().lock().unwrap();
    if state.servers.is_empty()
        && state
            .parsed
            .as_ref()
            .map_or(true, |k| key_id(k) == key_id(key))
    {
        state.servers = servers;
    }
}

/// The server new tunnels go to: its number (for logs) and its `host:port`
/// (its identity — indices shift when the key and so the pool changes).
fn pick_server(key: &GroupKey, skip: &[String]) -> Option<(usize, String)> {
    ensure_pool(key);
    pick_server_from(group_state(), key, skip)
}

fn pick_server_from(
    pool: &Mutex<GroupState>,
    key: &GroupKey,
    skip: &[String],
) -> Option<(usize, String)> {
    let mut state = pool.lock().unwrap();
    if state.servers.is_empty() {
        let bootstrap = format!("{}:{}", key.host, key.port);
        return (!skip.iter().any(|s| s == &bootstrap)).then_some((0, bootstrap));
    }
    let eligible = |server: &Server| !skip.iter().any(|s| s == &server.name());
    let now = Instant::now();
    let usable = |s: &Server| eligible(s) && s.ok && s.tunnel_ready(now) && !s.benched();
    let ready = |s: &Server| !s.capacity_until.is_some_and(|t| t > now);
    // Keep an isolated member usable after backoff if it is the only choice.
    let alternative = state.servers.iter().any(|s| usable(s) && ready(s));
    let cands: Vec<Cand> = state
        .servers
        .iter()
        .map(|s| Cand {
            ok: usable(s) && (!alternative || ready(s)),
            cpu: s.cpu,
        })
        .collect();
    let pick = choose(
        &cands,
        state.current,
        ACTIVE.load(Ordering::SeqCst),
        unit_random(),
    )
    .filter(|&i| eligible(&state.servers[i]))
    .or_else(|| state.servers.iter().position(eligible))?;
    let name = state.servers[pick].name();
    if state.current != Some(pick) {
        let cpu = state.servers[pick]
            .cpu
            .map_or("?".to_string(), |c| c.to_string());
        let total = state.servers.len();
        state.current = Some(pick);
        drop(state);
        crate::dns_forwarder::log_proxy(&format!(
            "Прокси из группы: сервер #{} из {} (CPU {}%)",
            pick + 1,
            total,
            cpu
        ));
    }
    Some((pick, name))
}

fn pick_gemini_server(key: &GroupKey, skip: &[String]) -> Option<(usize, String)> {
    ensure_pool(key);
    pick_gemini_server_from(group_state(), key, skip)
}

fn pick_gemini_server_from(
    pool: &Mutex<GroupState>,
    key: &GroupKey,
    skip: &[String],
) -> Option<(usize, String)> {
    let mut state = pool.lock().unwrap();
    if state.servers.is_empty() {
        return None;
    }
    let now = Instant::now();
    let eligible = |s: &Server| {
        !skip.iter().any(|x| x == &s.name()) && s.ok && s.tunnel_ready(now) && !s.benched()
    };
    let has_eu_nodes = state.servers.iter().any(|s| is_direct_egress_host(&s.host));
    let candidates: Vec<usize> = if has_eu_nodes {
        state
            .servers
            .iter()
            .enumerate()
            .filter(|(_, s)| is_direct_egress_host(&s.host) && eligible(s))
            .map(|(i, _)| i)
            .collect()
    } else {
        let bootstrap = (key.host.to_ascii_lowercase(), key.port);
        let non_bootstrap: Vec<usize> = state
            .servers
            .iter()
            .enumerate()
            .filter(|(_, s)| (s.host.clone(), s.port) != bootstrap && eligible(s))
            .map(|(i, _)| i)
            .collect();
        if !non_bootstrap.is_empty() {
            non_bootstrap
        } else {
            state
                .servers
                .iter()
                .enumerate()
                .filter(|(_, s)| eligible(s))
                .map(|(i, _)| i)
                .collect()
        }
    };
    if candidates.is_empty() {
        return None;
    }
    let pick = if let Some(sticky) = state.gemini_server.filter(|g| candidates.contains(g)) {
        sticky
    } else {
        let cands: Vec<Cand> = candidates
            .iter()
            .map(|&i| Cand {
                ok: true,
                cpu: state.servers[i].cpu,
            })
            .collect();
        let pos = choose(&cands, None, 0, unit_random())?;
        candidates[pos]
    };
    state.gemini_server = Some(pick);
    Some((pick, state.servers[pick].name()))
}

fn ensure_pool_discovered(key: &GroupKey) {
    if cfg!(test) {
        return;
    }
    let (lock, cvar) = pool_poll_gate();
    let deadline = Instant::now() + Duration::from_secs(5);
    let run_poll = {
        let mut in_flight = match lock.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if *in_flight {
            while *in_flight {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return;
                };
                in_flight = match cvar.wait_timeout(in_flight, rem) {
                    Ok((g, _)) => g,
                    Err(_) => return,
                };
            }
            false
        } else {
            let fresh = group_state()
                .lock()
                .ok()
                .and_then(|s| s.last_pool_poll)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(30));
            if fresh {
                false
            } else {
                *in_flight = true;
                true
            }
        }
    };
    if run_poll {
        let _guard = PoolPollGuard;
        poll_pool(key);
    }
}

fn ensure_pool_discovered_async(key: &GroupKey) {
    if cfg!(test) {
        return;
    }
    let due = group_state()
        .lock()
        .ok()
        .is_some_and(|s| {
            s.servers.len() <= 1
                && s.last_pool_poll
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
        });
    if !due {
        return;
    }
    let (lock, _) = pool_poll_gate();
    if let Ok(mut in_flight) = lock.lock() {
        if *in_flight {
            return;
        }
        *in_flight = true;
    } else {
        return;
    }
    let key = key.clone();
    if thread::Builder::new()
        .name("group-discover".into())
        .spawn(move || {
            let _guard = PoolPollGuard;
            poll_pool(&key);
        })
        .is_err()
    {
        drop(PoolPollGuard);
    }
}

/// True when FREE is enabled with a live key, the pool only has the bootstrap
/// node, and no poll ran recently.
pub fn needs_initial_poll() -> bool {
    if !settings::group_proxy_enabled() {
        return false;
    }
    if get_active_key().is_none_or(|k| paused(&k)) {
        return false;
    }
    group_state().lock().ok().is_some_and(|s| {
        s.servers.len() <= 1
            && s.last_pool_poll
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
    })
}

pub fn is_benched() -> bool {
    group_route().health.is_benched()
}

/// How long a server whose exit drew region-400 sits out of the walk.
const REGION_BENCH: Duration = Duration::from_secs(5 * 60);

/// Region-400 came through the group with no answer on it: bench the server new
/// tunnels were going to, so the next one lands on another. Returns whether
/// another server is left to try (with one server there is nothing to switch to).
pub fn bench_current_server() -> bool {
    let mut state = group_state().lock().unwrap();
    let Some(cur) = state.current.filter(|&c| c < state.servers.len()) else {
        return false;
    };
    // One host on two ports is one exit: both entries sit out together.
    let host = state.servers[cur].host.clone();
    let until = Instant::now() + REGION_BENCH;
    for srv in state.servers.iter_mut().filter(|s| s.host == host) {
        srv.benched_until = Some(until);
    }
    state.current = None;
    if state
        .gemini_server
        .and_then(|g| state.servers.get(g))
        .is_some_and(|s| s.host == host)
    {
        state.gemini_server = None;
    }
    drop(state);
    crate::dns_forwarder::log_proxy(&format!(
        "Прокси из группы: сервер #{} отдал region-400 — отложен на 5 мин, следующее соединение пойдёт на другой",
        cur + 1
    ));
    let now = Instant::now();
    group_state()
        .lock()
        .unwrap()
        .servers
        .iter()
        .any(|s| s.ok && s.tunnel_ready(now) && !s.benched())
}

fn set_tunnel_ok(name: &str, ok: bool) {
    let mut state = group_state().lock().unwrap();
    if let Some(s) = state.servers.iter_mut().find(|s| s.name() == name) {
        if ok {
            s.tunnel_ok = true;
            s.tunnel_bad_until = None;
        } else {
            s.tunnel_ok = false;
            s.tunnel_bad_until = Some(Instant::now() + TUNNEL_FAIL_COOLDOWN);
        }
    }
}

/// A message for the log with every pool host taken out: errors from TLS or
/// the resolver can carry the name, and logs name servers by number only (I46).
fn scrub(msg: &str) -> String {
    let hosts: Vec<String> = group_state()
        .lock()
        .unwrap()
        .servers
        .iter()
        .map(|s| s.host.clone())
        .collect();
    let mut out = msg.to_string();
    for h in hosts {
        if !h.is_empty() {
            out = out.replace(&h, "<сервер>");
        }
    }
    out
}

pub fn get_active_key() -> Option<GroupKey> {
    let settings_key = settings::group_key();
    if settings_key.is_empty() {
        return None;
    }
    {
        let state = group_state().lock().unwrap();
        if state.key_string == settings_key {
            return state.active_key();
        }
    }
    // A new key: parse it and read its saved pool outside the lock.
    let parsed = crate::group_key::parse_key(&settings_key).ok();
    let servers = parsed.as_ref().map(initial_servers).unwrap_or_default();
    let mut state = group_state().lock().unwrap();
    if state.key_string != settings_key {
        state.key_string = settings_key;
        state.parsed = parsed;
        state.servers = servers;
        state.current = None;
        state.gemini_server = None;
        state.last_pool_poll = None;
        state.refusals = 0;
        state.retry_at = None;
        state.retries = 0;
        state.retired = false;
    }
    state.active_key()
}

fn group_route() -> &'static Route {
    static ROUTE: OnceLock<Route> = OnceLock::new();
    ROUTE.get_or_init(|| {
        Route::new(
            Box::leak("Прокси из группы".into()),
            crate::routes::Kind::Group,
        )
    })
}

pub fn available() -> bool {
    get_active_key().is_some_and(|key| !paused(&key)) && group_route().usable()
}

fn agu2_config() -> std::sync::Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<std::sync::Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            obfstr::obfstr! { let alpn = "agu/2"; }
            config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
            std::sync::Arc::new(config)
        })
        .clone()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &b) in key.iter().enumerate().take(64) {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let inner = Sha256::new()
        .chain_update(&ipad)
        .chain_update(data)
        .finalize();
    let outer = Sha256::new()
        .chain_update(&opad)
        .chain_update(inner)
        .finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&outer);
    res
}

/// The server's name and addresses, resolved at most every 10 minutes.
fn server_addrs(server: &str, force_refresh: bool) -> Result<(String, Vec<SocketAddr>), String> {
    let (host, port) = valid_server_name(server).ok_or("нет сервера")?;
    // (addresses, fresh): a stale answer is kept to fall back on, never dropped.
    let cached = {
        let state = group_state().lock().unwrap();
        state
            .servers
            .iter()
            .find(|s| s.host == host && s.port == port)
            .and_then(|s| s.addrs.as_ref())
            .map(|(a, ts)| {
                (
                    a.clone(),
                    !force_refresh && ts.elapsed() < Duration::from_secs(600),
                )
            })
    };
    if let Some((a, true)) = &cached {
        return Ok((host, a.clone()));
    }
    // Outside the lock: a slow resolver must not stall every other tunnel.
    // The reference resolvers first, asked directly over UDP with a two-second
    // budget: the system resolver on a machine running this tool is the one
    // that is slow or lies, and the first connection to the group waited 16 s
    // for it (measured) while the server itself answered in half a second.
    let mut resolved: Vec<SocketAddr> = crate::resolvers::genuine_a(&host)
        .into_iter()
        .map(|ip| SocketAddr::from((ip, port)))
        .collect();
    if resolved.is_empty() {
        resolved = format!("{}:{}", host, port)
            .to_socket_addrs()
            .map(|it| it.filter(|a| a.is_ipv4()).collect())
            .unwrap_or_default();
    }
    if resolved.is_empty() {
        return match cached {
            Some((a, _)) => Ok((host, a)),
            None => Err("нет IPv4 адресов".to_string()),
        };
    }
    if let Some(s) = group_state()
        .lock()
        .unwrap()
        .servers
        .iter_mut()
        .find(|s| s.host == host && s.port == port)
    {
        s.addrs = Some((resolved.clone(), Instant::now()));
    }
    Ok((host, resolved))
}

thread_local! {
    /// Milliseconds the last `open_agu2` on this thread spent: name lookup,
    /// TCP connect, and TLS + CONNECT up to the server's `200`. Read by the
    /// probe so its log line says where the time went (numbers only, I46).
    static STAGES: Cell<[u64; 3]> = const { Cell::new([0; 3]) };
}

/// TCP + TLS (ALPN agu/2) to one pool server, within `budget`.
fn open_tls(
    server: &str,
    force_refresh: bool,
    budget: Duration,
) -> Result<(ClientConnection, TcpStream), String> {
    let t_dns = Instant::now();
    let (host, addrs) = server_addrs(server, force_refresh)?;
    let dns_ms = t_dns.elapsed().as_millis() as u64;
    let t_tcp = Instant::now();
    let deadline = Instant::now() + budget;
    let pin = crate::net::pin_interface();

    let connect_pass = |if_index: u32| -> Option<TcpStream> {
        let len = addrs.len();
        for (i, addr) in addrs.iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let left = (len - i) as u32;
            let slice = (remaining / left)
                .max(Duration::from_millis(800))
                .min(remaining);
            if let Ok(s) = crate::net::connect(*addr, slice, if_index) {
                return Some(s);
            }
        }
        None
    };

    let sock = connect_pass(pin).or_else(|| (pin != 0).then(|| connect_pass(0)).flatten());
    let Some(sock) = sock else {
        if let Some(s) = group_state()
            .lock()
            .unwrap()
            .servers
            .iter_mut()
            .find(|s| s.name() == server)
        {
            s.addrs = None;
        }
        return Err("не удалось подключиться".to_string());
    };
    let io_left = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(500));
    sock.set_read_timeout(Some(io_left)).map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(io_left)).map_err(|e| e.to_string())?;
    STAGES.with(|c| c.set([dns_ms, t_tcp.elapsed().as_millis() as u64, 0]));
    let name = ServerName::try_from(host).map_err(|_| "недопустимое имя сервера".to_string())?;
    let tls = ClientConnection::new(agu2_config(), name).map_err(|e| e.to_string())?;
    Ok((tls, sock))
}

fn fresh_nonce() -> Result<String, String> {
    let mut nonce = [0u8; 16];
    default_provider()
        .secure_random
        .fill(&mut nonce)
        .map_err(|_| "генератор случайных чисел отказал")?;
    Ok(hex::encode(nonce))
}

fn connect_reply(
    budget: Duration,
    mut read: impl FnMut(Duration, &mut [u8]) -> io::Result<usize>,
) -> Result<(Vec<u8>, usize), String> {
    let deadline = Instant::now() + budget;
    let mut acc = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("нет ответа вовремя".into());
        }
        // A blocking socket timeout may surface as WouldBlock on Unix.
        // Repeating that read indefinitely leaves a stalled handshake alive.
        let n = read(left, &mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("сервер группы отказал: соединение закрыто".into());
        }
        acc.extend_from_slice(&buf[..n]);
        if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos + 4 <= 4096 {
                return Ok((acc, pos + 4));
            }
        }
        if acc.len() >= 4096 {
            return Err("сервер группы отказал: ответ слишком велик".into());
        }
    }
}

fn open_agu2(
    key: &GroupKey,
    server: &str,
    force_refresh: bool,
    target_host: &str,
) -> Result<(ClientConnection, TcpStream, Vec<u8>), String> {
    if paused(key) {
        return Err("новые подключения временно приостановлены".into());
    }
    let budget = upstream::LIVE_OPEN_BUDGET;
    let (mut tls, mut sock) = open_tls(server, force_refresh, budget)?;

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let nonce_hex = fresh_nonce()?;

    // Signed with this PC's own code, never the one inside the key text.
    let auth_header =
        crate::group_key::auth_header(key, crate::hwid::pc_code(), ts, &nonce_hex, target_host);

    let req = format!(
        "CONNECT {}:443 HTTP/1.1\r\nHost: {}:443\r\nX-AGU2-Limits: 1\r\nProxy-Authorization: {}\r\n\r\n",
        target_host, target_host, auth_header
    );

    let t_connect = Instant::now();
    let mut stream = rustls::Stream::new(&mut tls, &mut sock);
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;

    let (acc, hdr_end) = connect_reply(budget, |left, buf| {
        sock.set_read_timeout(Some(left))?;
        rustls::Stream::new(&mut tls, &mut sock).read(buf)
    })?;

    let status = acc
        .split(|&b| b == b'\r' || b == b'\n')
        .next()
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .unwrap_or_default();

    if status.split_ascii_whitespace().nth(1) != Some("200") || !status.starts_with("HTTP/") {
        note_refusal(&String::from_utf8_lossy(&acc[..hdr_end]), key, server, &nonce_hex,
            status.starts_with("HTTP/") && crate::proxy::is_gate_host(target_host));
        return Err(format!("сервер группы отказал: {}", status));
    }
    group_state().lock().unwrap().note_open(key);
    set_tunnel_ok(server, true);
    crate::net::note_reached();

    STAGES.with(|c| {
        let mut v = c.get();
        v[2] = t_connect.elapsed().as_millis() as u64;
        c.set(v);
    });
    sock.set_read_timeout(None).map_err(|e| e.to_string())?;
    sock.set_write_timeout(None).map_err(|e| e.to_string())?;

    Ok((tls, sock, acc[hdr_end..].to_vec()))
}

const IDLE_PAYLOAD_LIMIT: Duration = Duration::from_secs(60);
const AWAITING_LIMIT: Duration = Duration::from_secs(10 * 60);

fn idle_expired(idle: Duration, awaiting: bool, idle_limit: Duration) -> bool {
    idle > if awaiting {
        AWAITING_LIMIT.max(idle_limit)
    } else {
        idle_limit
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PumpEnd {
    Client,
    Idle,
    Upstream,
    NoAnswer,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PumpOutcome {
    pub why: PumpEnd,
    pub to_client: u64,
    pub to_upstream: u64,
    pub duration: Duration,
    pub io_err: Option<String>,
}

/// `closed` is set when the server ended the stream cleanly (close_notify): rustls
/// then stops asking to read, so the socket never reports EOF by itself.
fn drain_tls_reader(conn: &mut ClientConnection, pending: &mut Vec<u8>, closed: &mut bool) -> bool {
    let mut moved = false;
    let mut buf = [0u8; 16 * 1024];
    loop {
        match conn.reader().read(&mut buf) {
            Ok(0) => {
                *closed = true;
                break;
            }
            Ok(n) => {
                pending.extend_from_slice(&buf[..n]);
                moved = true;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
    moved
}

pub(crate) fn tls_pump(
    client: TcpStream,
    conn: ClientConnection,
    upstream_sock: TcpStream,
    leftover: Vec<u8>,
    keep_open: impl FnMut() -> bool,
) {
    let _ = tls_pump_report(client, conn, upstream_sock, leftover, keep_open);
}

pub(crate) trait TunnelClient: Read + Write {
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()>;
    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()>;
}

impl TunnelClient for TcpStream {
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        TcpStream::set_nonblocking(self, nonblocking)
    }

    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        TcpStream::shutdown(self, how)
    }
}

#[cfg(target_os = "linux")]
impl TunnelClient for std::os::unix::net::UnixStream {
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        std::os::unix::net::UnixStream::set_nonblocking(self, nonblocking)
    }

    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        std::os::unix::net::UnixStream::shutdown(self, how)
    }
}

pub(crate) fn tls_pump_report(
    client: impl TunnelClient,
    conn: ClientConnection,
    upstream_sock: TcpStream,
    leftover: Vec<u8>,
    keep_open: impl FnMut() -> bool,
) -> PumpOutcome {
    tls_pump_report_with_idle(
        client,
        conn,
        upstream_sock,
        leftover,
        IDLE_PAYLOAD_LIMIT,
        keep_open,
    )
}

pub(crate) fn tls_pump_report_with_idle(
    mut client: impl TunnelClient,
    mut conn: ClientConnection,
    mut upstream_sock: TcpStream,
    leftover: Vec<u8>,
    idle_limit: Duration,
    mut keep_open: impl FnMut() -> bool,
) -> PumpOutcome {
    #[cfg(windows)]
    let _forwarded = crate::relay_traffic::track(&upstream_sock);
    client.set_nonblocking(true).ok();
    upstream_sock.set_nonblocking(true).ok();
    conn.set_buffer_limit(Some(256 * 1024));
    let started = Instant::now();
    let activity = crate::routes::serving_activity();
    let mut buf = [0u8; 16 * 1024];
    let mut pending: Vec<u8> = leftover;
    let mut pending_up: Vec<u8> = Vec::new();
    let mut idle = Duration::ZERO;
    let mut backoff = crate::proxy::PUMP_MIN_SLEEP;
    let mut client_eof = false;
    let mut client_fin_pending = false;
    let mut upstream_eof = false;
    let mut closed = false;
    let mut delivered: u64 = 0;
    let mut sent: u64 = 0;
    let mut awaiting = false;
    let mut why = PumpEnd::Client;
    let mut io_err: Option<String> = None;

    loop {
        if client_eof && pending_up.is_empty() && !client_fin_pending && upstream_eof && pending.is_empty() {
            break;
        }
        if !keep_open() {
            why = PumpEnd::Stopped;
            break;
        }
        let mut moved = false;
        let mut payload = false;

        if !upstream_eof && conn.wants_read() {
            match conn.read_tls(&mut upstream_sock) {
                Ok(0) => {
                    let _ = conn.process_new_packets();
                    let m = drain_tls_reader(&mut conn, &mut pending, &mut closed);
                    moved |= m;
                    if m {
                        payload = true;
                    }
                    if !closed && !client_eof {
                        io_err.get_or_insert_with(|| "tls_unexpected_eof".to_string());
                    }
                    upstream_eof = true;
                    if !client_eof {
                        why = PumpEnd::Upstream;
                    }
                }
                Ok(_) => match conn.process_new_packets() {
                    Ok(_) => moved = true,
                    Err(err) => {
                        let _ = drain_tls_reader(&mut conn, &mut pending, &mut closed);
                        client_eof = true;
                        upstream_eof = true;
                        why = PumpEnd::Upstream;
                        io_err.get_or_insert_with(|| format!("tls:{err}"));
                    }
                },
                Err(e) if crate::proxy::would_block(&e) => {}
                Err(e) => {
                    let _ = drain_tls_reader(&mut conn, &mut pending, &mut closed);
                    if !client_eof {
                        why = PumpEnd::Upstream;
                    }
                    client_eof = true;
                    upstream_eof = true;
                    io_err.get_or_insert_with(|| format!("upstream_read:{}", e.kind() as u32));
                }
            }
        }

        // Drain reader unconditionally if there are decrypted packets waiting
        if pending.is_empty() {
            let m = drain_tls_reader(&mut conn, &mut pending, &mut closed);
            if m {
                moved = true;
                payload = true;
                awaiting = false;
            }
            if closed && !upstream_eof {
                upstream_eof = true;
                if !client_eof {
                    why = PumpEnd::Upstream;
                }
            }
        }

        while !pending.is_empty() {
            match client.write(&pending) {
                Ok(0) => {
                    client_eof = true;
                    upstream_eof = true;
                    pending.clear();
                    why = PumpEnd::Client;
                }
                Ok(n) => {
                    pending.drain(..n);
                    delivered += n as u64;
                    if let Some(a) = &activity {
                        a.to_client(n as u64);
                    }
                    moved = true;
                    payload = true;
                }
                Err(e) if crate::proxy::would_block(&e) => break,
                Err(e) => {
                    client_eof = true;
                    upstream_eof = true;
                    pending.clear();
                    why = PumpEnd::Client;
                    if !matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::BrokenPipe
                    ) {
                        io_err.get_or_insert_with(|| format!("client_write:{}", e.kind() as u32));
                    }
                }
            }
        }
        if !pending_up.is_empty() {
            match conn.writer().write(&pending_up) {
                Ok(0) => {}
                Ok(k) => {
                    pending_up.drain(..k);
                    sent += k as u64;
                    if let Some(a) = &activity {
                        a.to_upstream(k as u64);
                    }
                    moved = true;
                    payload = true;
                    awaiting = true;
                }
                Err(e) if crate::proxy::would_block(&e) => {}
                Err(_) => {
                    pending_up.clear();
                    client_fin_pending = false;
                    if !client_eof {
                        why = PumpEnd::Upstream;
                    }
                    client_eof = true;
                    upstream_eof = true;
                    io_err.get_or_insert_with(|| "upstream_write".to_string());
                }
            }
        }
        if client_fin_pending && pending_up.is_empty() {
            conn.send_close_notify();
            client_fin_pending = false;
        }
        if !client_eof && pending_up.is_empty() && !conn.wants_write() {
            match client.read(&mut buf) {
                Ok(0) => {
                    client_eof = true;
                    why = PumpEnd::Client;
                    if pending_up.is_empty() {
                        conn.send_close_notify();
                    } else {
                        client_fin_pending = true;
                    }
                }
                Ok(n) => {
                    match conn.writer().write(&buf[..n]) {
                        Ok(k) => {
                            if k > 0 {
                                sent += k as u64;
                                if let Some(a) = &activity {
                                    a.to_upstream(k as u64);
                                }
                                moved = true;
                                payload = true;
                                awaiting = true;
                            }
                            if k < n {
                                pending_up.extend_from_slice(&buf[k..n]);
                            }
                        }
                        Err(e) if crate::proxy::would_block(&e) => {
                            pending_up.extend_from_slice(&buf[..n]);
                        }
                        Err(_) => {
                            pending_up.clear();
                            client_fin_pending = false;
                            client_eof = true;
                            upstream_eof = true;
                            why = PumpEnd::Upstream;
                            io_err.get_or_insert_with(|| "upstream_write".to_string());
                        }
                    }
                }
                Err(e) if crate::proxy::would_block(&e) => {}
                Err(e) => {
                    client_eof = true;
                    why = PumpEnd::Client;
                    if pending_up.is_empty() {
                        conn.send_close_notify();
                    } else {
                        client_fin_pending = true;
                    }
                    if !matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::BrokenPipe
                    ) {
                        io_err.get_or_insert_with(|| format!("client_read:{}", e.kind() as u32));
                    }
                }
            }
        }
        while conn.wants_write() {
            match conn.write_tls(&mut upstream_sock) {
                Ok(0) => break,
                Ok(_) => {
                    moved = true;
                    payload = true;
                }
                Err(e) if crate::proxy::would_block(&e) => break,
                Err(e) => {
                    pending_up.clear();
                    client_fin_pending = false;
                    if !client_eof {
                        why = PumpEnd::Upstream;
                    }
                    client_eof = true;
                    upstream_eof = true;
                    io_err.get_or_insert_with(|| format!("upstream_tls_write:{}", e.kind() as u32));
                    break;
                }
            }
        }

        if upstream_eof {
            // Plaintext rustls already decrypted is still owed to the client:
            // take all of it before calling the upstream finished.
            if drain_tls_reader(&mut conn, &mut pending, &mut closed) {
                moved = true;
            }
            if pending.is_empty() && !conn.wants_write() {
                break;
            }
        }

        if payload {
            idle = Duration::ZERO;
        }
        if moved {
            backoff = crate::proxy::PUMP_MIN_SLEEP;
            continue;
        }
        thread::sleep(backoff);
        idle += backoff;
        backoff = (backoff * 2).min(crate::proxy::PUMP_MAX_SLEEP);
        if idle_expired(idle, awaiting, idle_limit) {
            why = if awaiting {
                PumpEnd::NoAnswer
            } else {
                PumpEnd::Idle
            };
            break;
        }
    }

    conn.send_close_notify();
    let deadline = Instant::now() + crate::proxy::PUMP_MAX_SLEEP;
    while conn.wants_write() && Instant::now() < deadline {
        if conn.write_tls(&mut upstream_sock).is_err() {
            break;
        }
    }
    upstream_sock.flush().ok();
    upstream_sock.shutdown(std::net::Shutdown::Both).ok();

    client.shutdown(std::net::Shutdown::Write).ok();
    let deadline = Instant::now() + crate::proxy::PUMP_MAX_SLEEP;
    while Instant::now() < deadline {
        match client.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if crate::proxy::would_block(&e) => thread::sleep(crate::proxy::PUMP_MIN_SLEEP),
            Err(_) => break,
        }
    }

    PumpOutcome {
        why,
        to_client: delivered,
        to_upstream: sent,
        duration: started.elapsed(),
        io_err,
    }
}

fn enabled_for_host(host: &str) -> bool {
    if crate::settings::group_proxy_enabled() {
        return true;
    }
    !crate::proxy::is_gate_host(host)
        && crate::dns_forwarder::log_dir()
            .join("free-gemini-enabled")
            .is_file()
}

pub fn tunnel(client: TcpStream, host: &str, same_gemini_exit: bool) -> Result<(), TcpStream> {
    tunnel_when(client, host, same_gemini_exit, true, || enabled_for_host(host))
}

/// Only an explicit WSL Gemini FREE launch uses this path. Windows keeps the
/// licence, PC identity and the normal node authentication on the host.
#[cfg(windows)]
pub(crate) fn tunnel_wsl_gemini(client: TcpStream, host: &str) -> Result<(), TcpStream> {
    if crate::proxy::is_gate_host(host) || !crate::proxy::gemini_origin(host) {
        return Err(client);
    }
    tunnel_when(client, host, true, true, crate::settings::wsl_gemini_group_enabled)
}

/// The extension has its own explicit switch. Never include a browser
/// destination in the relay log or forward an unrelated site via FREE.
#[cfg(windows)]
pub(crate) fn tunnel_browser(
    client: TcpStream, host: &str, enabled: impl Fn() -> bool,
) -> Result<(), TcpStream> {
    if !crate::browser_web::free_host(host) {
        return Err(client);
    }
    tunnel_when(client, host, true, false, enabled)
}

fn tunnel_when(
    mut client: TcpStream, host: &str, same_gemini_exit: bool, record: bool, enabled: impl Fn() -> bool,
) -> Result<(), TcpStream> {
    let core = crate::proxy::is_gate_host(host);
    if !enabled() || (core && !available()) {
        return Err(client);
    }

    if let Some(key) = get_active_key().filter(|key| !paused(key)) {
        if same_gemini_exit {
            let needs_eu = {
                ensure_pool(&key);
                group_state()
                    .lock()
                    .ok()
                    .is_some_and(|s| !s.servers.iter().any(|srv| is_direct_egress_host(&srv.host)))
            };
            if needs_eu {
                ensure_pool_discovered(&key);
            }
        } else {
            ensure_pool_discovered_async(&key);
        }
        let route = group_route();
        let attempts = if same_gemini_exit {
            3
        } else if crate::proxy::is_antigravity_support_host(host) {
            4
        } else {
            3
        };
        let mut tried: Vec<String> = Vec::new();
        for _ in 0..attempts {
            if !enabled() {
                return Err(client);
            }
            let selected = if same_gemini_exit {
                pick_gemini_server(&key, &tried)
            } else {
                pick_server(&key, &tried)
            };
            let Some((idx, server)) = selected else {
                break;
            };
            match open_agu2(&key, &server, false, host) {
                Ok((tls, sock, leftover)) => {
                    if !enabled() {
                        return Err(client);
                    }
                    let _active = ActiveGuard::new();
                    if client.write_all(crate::proxy::RESP_ESTABLISHED).is_err() {
                        return Ok(());
                    }
                    crate::routes::note_used(crate::routes::Kind::Group);
                    #[cfg(not(target_os = "windows"))]
                    crate::routes::note_upstream_source(&sock);
                    if record {
                        crate::dns_forwarder::log_proxy(&format!(
                            "{} #{} -> {}",
                            route.label(),
                            idx + 1,
                            host
                        ));
                    }

                    let mut check_at = Instant::now();
                    tls_pump(client, tls, sock, leftover, || {
                        let now = Instant::now();
                        if now < check_at {
                            return true;
                        }
                        check_at = now + Duration::from_millis(250);
                        enabled()
                    });
                    return Ok(());
                }
                Err(why) => {
                    // A shared account limit follows this key across all nodes.
                    if paused(&key) {
                        return Err(client);
                    }
                    if record {
                        crate::dns_forwarder::log_proxy(&format!(
                            "{} #{}: {}",
                            route.label(),
                            idx + 1,
                            scrub(&why)
                        ));
                    }
                    if core || (same_gemini_exit && !why.contains(" 404")) {
                        set_tunnel_ok(&server, false);
                    }
                    tried.push(server);
                }
            }
        }
        if core {
            group_state().lock().unwrap().backoff(&key, Instant::now(), 350, unit_random());
            route.health.note(false);
        }
    }
    Err(client)
}

pub fn probe_health() {
    if !crate::settings::group_proxy_enabled() {
        return;
    }
    let key = match get_active_key().filter(|key| !paused(key)) {
        Some(k) => k,
        None => return,
    };

    poll_pool(&key);
    if !paused(&key) {
        let started = Instant::now();
        let result = probe_once(&key, true);
        // A signed quota refusal during a probe is neutral for route health.
        if !paused(&key) {
            group_route().record_probe(started, result);
        }
    }
}

/// What a server says about itself, signed with this user's key.
struct Status {
    cpu: i64,
    servers: Vec<String>,
    /// The whole pool's load as that server last saw it (`host:port`, CPU;
    /// -1 = unknown). Empty from a server that predates the pool summary.
    pool: Vec<(String, i64)>,
}

fn fetch_status(key: &GroupKey, server: &str) -> Result<Status, String> {
    obfstr::obfstr! {
        let status_host = "agu2.status";
        let path = "/agu2/status";
        let label = "AGU2-STATUS";
    }
    let budget = upstream::PROBE_BUDGET;
    let deadline = Instant::now() + budget;
    let (mut tls, mut sock) = open_tls(server, false, budget)?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let nonce_hex = fresh_nonce()?;
    let auth =
        crate::group_key::auth_header(key, crate::hwid::pc_code(), ts, &nonce_hex, status_host);
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: x\r\nX-AGU2-Limits: 1\r\nProxy-Authorization: {}\r\n\r\n",
        path, auth
    );
    rustls::Stream::new(&mut tls, &mut sock)
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        // One budget for the whole answer: a server trickling a byte at a time
        // must not hold the poll for a read timeout per byte.
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("нет ответа вовремя".to_string());
        }
        sock.set_read_timeout(Some(left)).ok();
        match rustls::Stream::new(&mut tls, &mut sock).read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 64 * 1024 {
                    return Err("ответ слишком велик".to_string());
                }
            }
            // A peer that closes without close_notify still sent its answer.
            Err(_) if !raw.is_empty() => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("нет ответа")?;
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let body = &raw[end + 4..];
    if head.lines().next().and_then(|l| l.split_ascii_whitespace().nth(1)) != Some("200") {
        note_refusal(&head, key, server, &nonce_hex, head.starts_with("HTTP/"));
        return Err("сервер отказал".to_string());
    }
    let sig = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("x-agu2-sig"))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default();
    let mut signed = format!("{}\n{}\n", label, nonce_hex).into_bytes();
    signed.extend_from_slice(body);
    let want = hex::encode(hmac_sha256(&key.user_key, &signed));
    if !crate::group_key::ct_eq(want.as_bytes(), sig.as_bytes()) {
        return Err("подпись не сходится".to_string());
    }
    group_state().lock().unwrap().note_accepted(key);
    crate::net::note_reached();
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    Ok(Status {
        cpu: v["cpu"].as_i64().unwrap_or(-1),
        servers: v["servers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(str::to_string))
            .collect(),
        pool: v["pool"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| {
                Some((
                    e["s"].as_str()?.to_string(),
                    e["cpu"].as_i64().unwrap_or(-1),
                ))
            })
            .collect(),
    })
}

/// Read a signed pool snapshot, then re-choose (sticky while tunnels are open).
fn poll_pool(key: &GroupKey) {
    ensure_pool(key);
    // Any one server reports the whole pool's load (servers pull it from each
    // other), so the current server is asked first and the next one only when
    // it does not answer — one request per poll, not one per server.
    let names: Vec<String> = {
        let state = group_state().lock().unwrap();
        let mut order: Vec<usize> = (0..state.servers.len()).collect();
        if let Some(c) = state.current.filter(|&c| c < order.len()) {
            order.retain(|&i| i != c);
            order.insert(0, c);
        }
        order.iter().map(|&i| state.servers[i].name()).collect()
    };
    let mut asked = Vec::new();
    let mut results = Vec::new();
    for name in names.into_iter().take(STATUS_TRIES) {
        if paused(key) {
            return;
        }
        let r = fetch_status(key, &name);
        if paused(key) {
            return;
        }
        let done = r.is_ok();
        asked.push(name);
        results.push(r);
        if done {
            break;
        }
    }
    let names = asked;

    let mut state = group_state().lock().unwrap();
    // Results belong to this key's pool; a key changed meanwhile has its own.
    if state.parsed.as_ref() != Some(key) {
        return;
    }
    let mut learned = false;
    let mut failed = Vec::new();
    for (name, r) in names.iter().zip(results) {
        let Some(i) = state.servers.iter().position(|s| &s.name() == name) else {
            continue;
        };
        match r {
            Ok(st) => {
                state.servers[i].ok = true;
                state.servers[i].cpu = Some(st.cpu);
                for (name, cpu) in &st.pool {
                    if let Some((h, p)) = valid_server_name(name) {
                        if let Some(s) = state
                            .servers
                            .iter_mut()
                            .find(|s| s.host == h && s.port == p)
                        {
                            s.cpu = (*cpu >= 0).then_some(*cpu);
                        }
                    }
                }
                // What the live servers list is the pool; a name an earlier run
                // saved that they no longer list is a server taken down.
                let listed: Vec<(String, u16)> = st
                    .servers
                    .iter()
                    .chain(st.pool.iter().map(|(n, _)| n))
                    .filter_map(|n| valid_server_name(n))
                    .collect();
                let bootstrap = (key.host.to_ascii_lowercase(), key.port);
                if prune_unlisted(&mut state.servers, &bootstrap, &listed) {
                    state.current = None;
                    state.gemini_server = None;
                    learned = true;
                }
                for name in st.servers.iter().chain(st.pool.iter().map(|(n, _)| n)) {
                    if let Some((h, p)) = valid_server_name(name) {
                        if state.servers.len() < MAX_SERVERS
                            && !state.servers.iter().any(|s| s.host == h && s.port == p)
                        {
                            let mut server = Server::new(h, p);
                            server.cpu = st.pool.iter().find(|(n, _)| n == name)
                                .map(|(_, cpu)| *cpu).filter(|cpu| *cpu >= 0);
                            state.servers.push(server);
                            learned = true;
                        }
                    }
                }
            }
            Err(why) => {
                state.servers[i].ok = false;
                failed.push((i + 1, why));
            }
        }
    }
    state.last_pool_poll = Some(Instant::now());
    let total = state.servers.len();
    let saved: Option<Vec<String>> =
        learned.then(|| state.servers.iter().map(Server::name).collect());
    // Servers that answer their status but failed a tunnel get one probe to
    // earn `tunnel_ok` back; nothing else sets it.
    let retry: Vec<String> = state
        .servers
        .iter()
        .filter(|s| s.ok && !s.tunnel_ok)
        .map(Server::name)
        .collect();
    drop(state);

    for (n, why) in failed {
        crate::dns_forwarder::log_proxy(&format!(
            "Прокси из группы #{}: статус: {}",
            n,
            scrub(&why)
        ));
    }
    if let Some(names) = saved {
        crate::dns_forwarder::log_proxy(&format!("Прокси из группы: серверов в пуле {}", total));
        save_servers(key, names);
    }
    for name in retry {
        if paused(key) {
            return;
        }
        let ok = probe_via(key, &name, false).is_ok();
        if !paused(key) {
            set_tunnel_ok(&name, ok);
        }
    }
    let _ = pick_server(key, &[]);
}

/// One request to Google through the group server: proof the tunnel carries
/// TLS end to end, not just that the CONNECT was accepted.
fn probe_once(key: &GroupKey, force_refresh: bool) -> Result<(), String> {
    let (_, server) = pick_server(key, &[]).ok_or("нет сервера группы")?;
    let r = probe_via(key, &server, force_refresh);
    if !paused(key) {
        set_tunnel_ok(&server, r.is_ok());
    }
    r.map_err(|e| scrub(&e))
}

fn probe_via(key: &GroupKey, server: &str, force_refresh: bool) -> Result<(), String> {
    {
        let target = "daily-cloudcode-pa.googleapis.com";
        let budget = upstream::PROBE_BUDGET;

        let mut tls = ClientConnection::new(
            crate::proxy::probe_config(),
            ServerName::try_from(target).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;

        let req = format!(
            "GET /v1internal:probe HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            target
        );
        let mut buf = [0u8; 64];

        let t_all = Instant::now();
        let (outer_tls, outer_sock, leftover) = open_agu2(key, server, force_refresh, target)?;
        let outer_ms = t_all.elapsed().as_millis() as u64;
        let [dns_ms, tcp_ms, connect_ms] = STAGES.with(|c| c.get());
        outer_sock.set_read_timeout(Some(budget)).ok();
        outer_sock.set_write_timeout(Some(budget)).ok();

        let mut stream_owned = rustls::StreamOwned::new(outer_tls, outer_sock);
        let mut stream = rustls::Stream::new(&mut tls, &mut stream_owned);

        if !leftover.is_empty() {
            return Err("неожиданные данные после CONNECT".to_string());
        }

        stream
            .write_all(req.as_bytes())
            .map_err(|e| e.to_string())?;
        let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
        if n > 0 && buf.starts_with(b"HTTP/") {
            let total = t_all.elapsed().as_millis() as u64;
            // The system resolver timed apart from the probe, for comparison.
            let t_sys = Instant::now();
            let _ = server.to_socket_addrs();
            crate::dns_forwarder::log_proxy(&format!(
                "замер группы: всего {} мс = имя {} + TCP {} + TLS/CONNECT {} + внутренний TLS и ответ {}; системный DNS для сервера {} мс",
                total,
                dns_ms,
                tcp_ms,
                connect_ms,
                total.saturating_sub(outer_ms),
                t_sys.elapsed().as_millis()
            ));
            Ok(())
        } else {
            Err("ответ не похож на HTTP".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opt-in smoke test for a single operator-selected member. Credentials
    /// never leave the normal client protocol. Never print a pool address.
    #[test]
    #[ignore = "requires a configured FREE client and AIU_TEST_FREE_NODE in the signed pool"]
    fn signed_member_serves_google_font() {
        let member = std::env::var("AIU_TEST_FREE_NODE").expect("FREE_NODE_REQUIRED");
        let settings = crate::settings::Settings::load();
        // The explicit probe must not require changing the desktop route.
        assert!(settings.group_proxy_configured(), "FREE_CONFIGURATION");
        let key = crate::group_key::parse_key(&settings.group_key)
            .ok()
            .expect("FREE_CONFIGURATION");
        ensure_pool(&key);
        let bootstrap = Server::new(key.host.clone(), key.port).name();
        let status = fetch_status(&key, &bootstrap).ok().expect("FREE_STATUS");
        assert!(
            valid_server_name(&member).is_some() && status.servers.contains(&member),
            "FREE_MEMBERSHIP"
        );
        let target = "fonts.gstatic.com";
        let (outer, sock, leftover) = open_agu2(&key, &member, true, target)
            .map_err(|e| {
                if e.contains(" 404") {
                    "FREE_DENIED"
                } else {
                    "FREE_CONNECT"
                }
            })
            .expect("FREE_TUNNEL");
        assert!(leftover.is_empty(), "FREE_UNEXPECTED_DATA");
        let budget = Some(Duration::from_secs(8));
        sock.set_read_timeout(budget).unwrap();
        sock.set_write_timeout(budget).unwrap();
        let mut tunnel = rustls::StreamOwned::new(outer, sock);
        let mut tls = ClientConnection::new(
            crate::proxy::probe_config(),
            ServerName::try_from(target).unwrap(),
        )
        .unwrap();
        let mut stream = rustls::Stream::new(&mut tls, &mut tunnel);
        stream
            .write_all(
                concat!(
                    "GET /s/materialicons/v145/flUhRq6tzZclQEJ-Vdg-IuiaDsNZ.ttf HTTP/1.1\r\n",
                    "Host: fonts.gstatic.com\r\nRange: bytes=0-63\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("FREE_FONT_TLS");
        let mut response = Vec::new();
        let mut buf = [0; 1024];
        loop {
            let n = stream.read(&mut buf).expect("FREE_FONT_READ");
            assert!(n > 0 && response.len() < 16384, "FREE_FONT_INCOMPLETE");
            response.extend_from_slice(&buf[..n]);
            if let Some(end) = response.windows(4).position(|w| w == b"\r\n\r\n") {
                if response.len() >= end + 8 {
                    assert!(
                        response.starts_with(b"HTTP/1.1 200 ")
                            || response.starts_with(b"HTTP/1.1 206 "),
                        "FREE_FONT_HTTP"
                    );
                    assert_eq!(
                        &response[end + 4..end + 8],
                        b"\0\x01\0\0",
                        "FREE_FONT_MAGIC"
                    );
                    println!("FREE_FONT_OK");
                    break;
                }
            }
        }
    }

    #[test]
    fn refusals_count_until_a_server_accepts_the_key() {
        let key = GroupKey {
            host: "h.example".into(),
            port: 443,
            tg: 777_001,
            code: "aaaaaaaa".into(),
            issued: 1,
            user_key: [0; 32],
        };
        let other = GroupKey { issued: 2, ..key.clone() };
        let mut state = GroupState {
            parsed: Some(key.clone()),
            ..Default::default()
        };
        state.note_refused(&key);
        state.note_refused(&other); // another key's refusal is not this key's
        assert_eq!(state.refusals, 1);
        state.note_refused(&key);
        assert!(state.refusals >= REJECT_AFTER);
        state.note_accepted(&other); // nor does another key's acceptance clear it
        assert!(state.refusals >= REJECT_AFTER);
        state.note_accepted(&key);
        assert_eq!(state.refusals, 0);
    }

    #[test]
    fn retirement_requires_a_fresh_authenticated_response() {
        let key = GroupKey {
            host: "h.example".into(), port: 443, tg: 12, code: "aaaaaaaa".into(),
            issued: 10, user_key: [7; 32],
        };
        let other = GroupKey { issued: 11, user_key: [8; 32], ..key.clone() };
        let make = |code: &str, reason: &str| {
            let proof = hex::encode(hmac_sha256(&key.user_key,
                format!("AGU2-REFUSAL\nonce\n{reason}").as_bytes()));
            format!("HTTP/1.1 {code} x\r\nX-AGU2-Reason: {reason}\r\nX-AGU2-Proof: {proof}\r\n")
        };
        let retired = make("409", "superseded");
        assert_eq!(signed_refusal(&retired, &key, "once"), Some("superseded"));
        assert_eq!(signed_refusal(&retired, &key, "later"), None);
        assert_eq!(signed_refusal(&retired, &other, "once"), None);
        assert_eq!(signed_refusal(&make("429", "superseded"), &key, "once"), None);
        assert_eq!(signed_refusal(&(retired + "X-AGU2-Proof: x\r\n"), &key, "once"), None);
        assert_eq!(signed_refusal(&make("429", "connections"), &key, "once"), Some("connections"));
        assert_eq!(signed_refusal(&make("429", "capacity"), &key, "once"), Some("capacity"));
        assert_eq!(signed_refusal(&make("429", "capacity"), &key, "another"), None);
        assert_eq!(signed_refusal("HTTP/1.1 404 Not Found\r\n", &key, "once"), None);

        let mut state = GroupState { parsed: Some(key.clone()), ..Default::default() };
        let now = Instant::now();
        assert!(!state.retire(&other));
        assert!(state.retire(&key));
        assert!(state.active_key().is_none());
        state.note_open(&key);
        assert!(state.paused(&key, now + Duration::from_secs(3600)));
        assert!(!state.paused(&other, now));
        assert!(state.refusals >= REJECT_AFTER);
    }

    #[test]
    fn quota_backoff_recovers_without_marking_the_key_dead() {
        let key = GroupKey {
            host: "h.example".into(), port: 443, tg: 12, code: "aaaaaaaa".into(),
            issued: 10, user_key: [7; 32],
        };
        let mut state = GroupState { parsed: Some(key.clone()), ..Default::default() };
        let now = Instant::now();
        state.backoff(&key, now, 1500, 0.0);
        state.backoff(&key, now, 1500, 1.0);
        assert!(state.active_key().as_ref() == Some(&key));
        assert!(state.paused(&key, now));
        assert!(!state.paused(&key, now + Duration::from_millis(1500)));
        state.backoff(&key, now + Duration::from_secs(2), 1500, 0.0);
        assert!(state.paused(&key, now + Duration::from_secs(4)));
        assert!(!state.paused(&key, now + Duration::from_secs(5)));
        assert!(!state.retired && state.refusals == 0);
    }

    #[test]
    fn capacity_moves_only_new_attempts_and_only_if_an_alternative_is_ready() {
        let key = GroupKey {
            host: "a.example".into(), port: 443, tg: 12, code: "aaaaaaaa".into(),
            issued: 10, user_key: [7; 32],
        };
        let other = GroupKey { issued: 11, ..key.clone() };
        let mut a = Server::new(key.host.clone(), 443);
        a.cpu = Some(5);
        let mut b = Server::new("b.example".into(), 443);
        b.cpu = Some(85);
        let mut s = GroupState {
            parsed: Some(key.clone()), servers: vec![a, b], current: Some(0), ..Default::default()
        };
        let now = Instant::now();
        s.note_limit(&other, "a.example:443", "capacity", now, 0.0);
        assert!(s.retry_at.is_none() && s.servers[0].capacity_until.is_none());
        s.note_limit(&key, "a.example:443", "capacity", now, 0.0);
        s.note_limit(&key, "b.example:443", "capacity", now, 0.0);
        assert!(s.paused(&key, now) && !s.paused(&key, now + Duration::from_secs(2)));
        assert_eq!(s.retries, 1);
        assert!(s.servers[1].capacity_until.is_none());
        assert!(s.active_key().is_some() && s.servers[0].tunnel_ok && !s.servers[0].benched());
        let pool = Mutex::new(s);
        assert_eq!(pick_server_from(&pool, &key, &[]).unwrap().0, 1);
        assert_eq!(pick_server_from(&pool, &key, &["b.example:443".into()]).unwrap().0, 0);
        {
            let mut s = pool.lock().unwrap();
            s.servers[1].tunnel_ok = false;
        }
        assert_eq!(pick_server_from(&pool, &key, &[]).unwrap().0, 0);
        {
            let mut s = pool.lock().unwrap();
            s.servers[0].capacity_until = Some(now);
            s.servers[1].tunnel_ok = true;
        }
        assert_eq!(pick_server_from(&pool, &key, &[]).unwrap().0, 0);
    }

    #[test]
    fn account_limits_do_not_trigger_a_server_walk() {
        let key = GroupKey {
            host: "a.example".into(), port: 443, tg: 1, code: "aaaaaaaa".into(),
            issued: 10, user_key: [2; 32],
        };
        for reason in ["connections", "networks", "frequency"] {
            let mut s = GroupState {
                parsed: Some(key.clone()), current: Some(0),
                servers: vec![Server::new(key.host.clone(), 443), Server::new("b.example".into(), 443)],
                ..Default::default()
            };
            let now = Instant::now();
            s.note_limit(&key, "a.example:443", reason, now, 0.0);
            assert!(s.paused(&key, now));
            assert_eq!(s.paused(&key, now + Duration::from_secs(2)), reason == "networks");
            assert!(s.servers.iter().all(|v| v.capacity_until.is_none()));
            assert_eq!(s.current, Some(0));
            assert!(s.active_key().is_some() && s.refusals == 0);
        }
    }

    #[test]
    fn connect_response_has_a_single_deadline_and_preserves_leftovers() {
        let budget = Duration::from_secs(2);
        let mut parts = [b"HTTP/1.1 200 OK\r\n\r".as_slice(), b"\nnext"].into_iter();
        let (data, end) = connect_reply(budget, |left, b| {
            assert!(!left.is_zero() && left <= budget);
            let part = parts.next().unwrap();
            b[..part.len()].copy_from_slice(part);
            Ok(part.len())
        }).unwrap();
        assert_eq!(&data[end..], b"next");
        for kind in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
            let mut calls = 0;
            assert!(connect_reply(budget, |_, _| {
                calls += 1;
                assert_eq!(calls, 1);
                Err(io::Error::from(kind))
            }).is_err());
        }
        assert!(connect_reply(Duration::ZERO, |_, _| panic!("expired read")).is_err());
        assert!(connect_reply(budget, |_, b| Ok(b.len())).is_err());
        assert!(connect_reply(budget, |_, _| Ok(0)).is_err());
    }

    #[test]
    fn a_server_the_pool_no_longer_lists_is_dropped() {
        let mut v = vec![
            Server::new("a.example".into(), 443),
            Server::new("b.example".into(), 8443),
            Server::new("c.example".into(), 443),
        ];
        let listed = vec![
            ("a.example".to_string(), 443),
            ("c.example".to_string(), 443),
        ];
        assert!(prune_unlisted(&mut v, &("a.example".into(), 443), &listed));
        assert_eq!(v.len(), 2);
        assert!(!prune_unlisted(&mut v, &("a.example".into(), 443), &listed));
        assert!(!prune_unlisted(&mut v, &("a.example".into(), 443), &[]));
    }

    #[test]
    fn benched_server_is_skipped_until_the_bench_ends() {
        let mut a = Server::new("a.example".into(), 443);
        assert!(!a.benched());
        a.benched_until = Some(Instant::now() + Duration::from_secs(60));
        assert!(a.benched());
        a.benched_until = Some(Instant::now() - Duration::from_secs(1));
        assert!(!a.benched());
        // A benched current server is not "ok", so a fresh pick leaves it.
        let cands = [
            Cand {
                ok: false,
                cpu: Some(0),
            },
            Cand {
                ok: true,
                cpu: Some(90),
            },
        ];
        assert_eq!(choose(&cands, Some(0), 0, 0.3), Some(1));
    }

    /// Live: this client against a running agate. The key is built from a test
    /// master (no baked secret); the address is seeded so the SNI/cert name and
    /// the dialled address can differ (an SSH-forwarded port).
    ///   AGU2_E2E_MASTER=<64 hex> AGU2_E2E_HOST=<cert name> AGU2_E2E_ADDR=127.0.0.1:18443
    ///   cargo test group::tests::live_tunnel_reaches_google -- --ignored
    #[test]
    #[ignore]
    fn live_tunnel_reaches_google() {
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{} not set", k));
        let master = hex::decode(env("AGU2_E2E_MASTER")).unwrap();
        let addr: SocketAddr = env("AGU2_E2E_ADDR").parse().unwrap();
        let code = crate::hwid::pc_code().to_string();
        let issued = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 10;
        let tg = 4242;
        let key = GroupKey {
            host: env("AGU2_E2E_HOST"),
            port: addr.port(),
            tg,
            code: code.clone(),
            issued,
            user_key: hmac_sha256(
                &master,
                format!("AGU2-UK\n{}\n{}\n{}", tg, code, issued).as_bytes(),
            ),
        };
        {
            let mut st = group_state().lock().unwrap();
            let mut a = Server::new(key.host.clone(), key.port);
            a.addrs = Some((vec![addr], Instant::now()));
            st.servers = vec![a];
            st.current = None;
            st.parsed = Some(key.clone());
        }
        probe_once(&key, false).expect("tunnel to Google");

        // Pool: the server's signed status is read and its listed peer learned.
        // AGU2_E2E_ADDR2 is where that peer is reachable from here.
        poll_pool(&key);
        if let Ok(addr2) = std::env::var("AGU2_E2E_ADDR2") {
            let addr2: SocketAddr = addr2.parse().unwrap();
            {
                let mut st = group_state().lock().unwrap();
                assert!(
                    st.servers[0].ok && st.servers[0].cpu.is_some(),
                    "status from #1"
                );
                assert_eq!(st.servers.len(), 2, "peer learned from the status");
                st.servers[1].addrs = Some((vec![addr2], Instant::now()));
            }
            poll_pool(&key);
            let st = group_state().lock().unwrap();
            assert!(
                st.servers[1].ok && st.servers[1].cpu.is_some(),
                "status from #2"
            );
            drop(st);
            // A tunnel through #2 directly.
            let second = group_state().lock().unwrap().servers[1].name();
            open_agu2(&key, &second, false, "daily-cloudcode-pa.googleapis.com")
                .expect("tunnel via #2");
        }

        // A key derived for another PC's code is refused by the server.
        let mut other = key.clone();
        other.user_key = hmac_sha256(
            &master,
            format!("AGU2-UK\n{}\nzzzzzzzz\n{}", tg, issued).as_bytes(),
        );
        let err = probe_once(&other, false).unwrap_err();
        assert!(err.contains("404"), "{}", err);
    }

    fn c(ok: bool, cpu: Option<i64>) -> Cand {
        Cand { ok, cpu }
    }

    #[test]
    fn a_fresh_pick_favours_the_idle_but_spreads() {
        let cands = [c(true, Some(80)), c(true, Some(10)), c(true, Some(40))];
        let mut hits = [0usize; 3];
        for k in 0..1000 {
            hits[choose(&cands, None, 0, k as f64 / 1000.0).unwrap()] += 1;
        }
        assert!(hits[1] > hits[2] && hits[2] > hits[0], "{:?}", hits);
        assert!(
            hits[0] > 0,
            "a busier server still gets some clients: {:?}",
            hits
        );
        assert!(
            hits[1] < 800,
            "not everyone piles onto the idle one: {:?}",
            hits
        );
    }

    #[test]
    fn open_tunnels_keep_the_current_server() {
        let cands = [c(true, Some(95)), c(true, Some(5))];
        assert_eq!(choose(&cands, Some(0), 3, 0.5), Some(0));
        assert_eq!(
            choose(&cands, Some(0), 0, 0.5),
            Some(1),
            "free to move once idle"
        );
    }

    #[test]
    fn a_dead_current_server_is_left_even_with_tunnels_open() {
        let cands = [c(false, Some(5)), c(true, Some(90))];
        assert_eq!(choose(&cands, Some(0), 3, 0.5), Some(1));
    }

    #[test]
    fn a_small_lead_does_not_move_the_route() {
        let cands = [c(true, Some(50)), c(true, Some(35))];
        assert_eq!(choose(&cands, Some(0), 0, 0.5), Some(0));
        let cands = [c(true, Some(50)), c(true, Some(29))];
        assert_eq!(choose(&cands, Some(0), 0, 0.5), Some(1));
    }

    #[test]
    fn unknown_load_counts_as_middling_and_nothing_alive_keeps_trying() {
        let cands = [c(true, None), c(true, Some(60))];
        assert_eq!(choose(&cands, None, 0, 0.0), Some(0));
        let cands = [c(false, None), c(false, None)];
        assert_eq!(choose(&cands, Some(1), 0, 0.5), Some(1));
        assert_eq!(choose(&cands, None, 0, 0.0), Some(0));
        assert_eq!(choose(&[], None, 0, 0.5), None);
    }

    #[test]
    fn only_plain_host_port_names_are_learned() {
        assert_eq!(
            valid_server_name("AG2.Example.com:443"),
            Some(("ag2.example.com".into(), 443))
        );
        for bad in [
            "ag2.example.com",
            "ag2.example.com:0",
            "a b:443",
            "-x.com:443",
            "x.com.:443",
            "x.com:99999",
            ":443",
        ] {
            assert_eq!(valid_server_name(bad), None, "{}", bad);
        }
    }

    #[test]
    fn pick_server_skips_all_tried_names() {
        let key = GroupKey {
            host: "ag1.example.com".into(),
            port: 443,
            tg: 1,
            code: "test".into(),
            issued: 0,
            user_key: [0u8; 32],
        };
        let mut s1 = Server::new("ag1.example.com".into(), 443);
        s1.cpu = Some(10);
        let mut s2 = Server::new("ag2.example.com".into(), 443);
        s2.cpu = Some(20);
        let pool = Mutex::new(GroupState {
            parsed: Some(key.clone()),
            servers: vec![s1, s2],
            ..Default::default()
        });
        let first = pick_server_from(&pool, &key, &[]).unwrap();
        let second = pick_server_from(&pool, &key, std::slice::from_ref(&first.1)).unwrap();
        assert_ne!(first.1, second.1);
        assert!(pick_server_from(&pool, &key, &[first.1, second.1]).is_none());
    }

    #[test]
    fn idle_expired_respects_custom_paid_idle_limit() {
        let paid_limit = Duration::from_secs(300);
        assert!(!idle_expired(Duration::from_secs(120), false, paid_limit));
        assert!(idle_expired(Duration::from_secs(301), false, paid_limit));
        assert!(idle_expired(Duration::from_secs(61), false, IDLE_PAYLOAD_LIMIT));
        assert!(!idle_expired(Duration::from_secs(301), true, paid_limit));
    }

    #[test]
    fn direct_egress_host_recognizes_eu_nodes_and_skips_ag0_to_ag3() {
        for ok in [
            "ag-proxy4.nova-app.eu",
            "ag-proxy5.nova-app.eu",
            "AG-PROXY9.NOVA-APP.EU",
            "ag-proxy11.nova-app.eu",
            "ag-proxy12.nova-app.eu.",
        ] {
            assert!(is_direct_egress_host(ok), "expected EU direct-egress: {ok}");
        }
        for no in [
            "ag-proxy.nova-app.eu",
            "ag-proxy0.nova-app.eu",
            "ag-proxy1.nova-app.eu",
            "ag-proxy2.nova-app.eu",
            "ag-proxy3.nova-app.eu",
            "ag-proxyX.nova-app.eu",
            "evil-ag-proxy4.nova-app.eu",
            "ag-proxy4.example.com",
        ] {
            assert!(!is_direct_egress_host(no), "must skip non-EU node: {no}");
        }
    }

    #[test]
    fn pick_gemini_server_sticks_to_eu_node_and_fails_over_when_skipped_or_benched() {
        let key = GroupKey {
            host: "ag-proxy.nova-app.eu".into(),
            port: 443,
            tg: 1,
            code: "testcode".into(),
            issued: 1,
            user_key: [1u8; 32],
        };
        let mut s1 = Server::new("ag-proxy.nova-app.eu".into(), 443);
        s1.cpu = Some(1);
        let mut s4 = Server::new("ag-proxy4.nova-app.eu".into(), 443);
        s4.cpu = Some(20);
        let mut s5 = Server::new("ag-proxy5.nova-app.eu".into(), 443);
        s5.cpu = Some(25);
        let pool = Mutex::new(GroupState {
            parsed: Some(key.clone()),
            servers: vec![s1, s4, s5],
            ..Default::default()
        });

        let first = pick_gemini_server_from(&pool, &key, &[]).unwrap();
        assert!(is_direct_egress_host(&first.1.split(':').next().unwrap()));
        // Sticky on subsequent calls while healthy.
        let again = pick_gemini_server_from(&pool, &key, &[]).unwrap();
        assert_eq!(first, again);
        // Fails over to the other EU node when the first is skipped.
        let second = pick_gemini_server_from(&pool, &key, std::slice::from_ref(&first.1)).unwrap();
        assert_ne!(first.1, second.1);
        assert!(is_direct_egress_host(&second.1.split(':').next().unwrap()));
        // Does not fall back to AG1 (non-EU) when all EU nodes are unavailable.
        assert!(pick_gemini_server_from(&pool, &key, &[first.1.clone(), second.1.clone()]).is_none());

        // Benched EU node is skipped even without `skip`.
        {
            let mut st = pool.lock().unwrap();
            st.servers[second.0].benched_until = Some(Instant::now() + Duration::from_secs(60));
        }
        let recovered = pick_gemini_server_from(&pool, &key, &[]).unwrap();
        assert_eq!(recovered.1, first.1);
    }

    #[test]
    fn tunnel_failure_cooldown_recovers_after_expiry() {
        let mut s = Server::new("ag-proxy4.nova-app.eu".into(), 443);
        let now = Instant::now();
        assert!(s.tunnel_ready(now));
        s.tunnel_ok = false;
        s.tunnel_bad_until = Some(now + TUNNEL_FAIL_COOLDOWN);
        assert!(!s.tunnel_ready(now));
        assert!(!s.tunnel_ready(now + TUNNEL_FAIL_COOLDOWN - Duration::from_secs(1)));
        assert!(s.tunnel_ready(now + TUNNEL_FAIL_COOLDOWN));
    }

    #[test]
    fn tls_pump_reports_upstream_on_upstream_io_error() {
        // Connect a loopback socket pair and abruptly reset the upstream end
        // while the client end remains open so `tls_pump_report` encounters an
        // upstream TLS/IO error before `client_eof`.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_sock = TcpStream::connect(addr).unwrap();
        let (server_client, _) = listener.accept().unwrap();
        drop(server_client);

        let up_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_sock = TcpStream::connect(up_addr).unwrap();
        let (mut up_peer, _) = up_listener.accept().unwrap();
        // Send garbage non-TLS bytes so rustls errors in `process_new_packets`.
        up_peer.write_all(b"NOT_TLS_RECORD_DATA_").unwrap();
        let _ = up_peer.shutdown(std::net::Shutdown::Both);

        let tls = ClientConnection::new(
            agu2_config(),
            ServerName::try_from("example.com".to_string()).unwrap(),
        )
        .unwrap();
        let outcome = tls_pump_report_with_idle(
            client_sock,
            tls,
            up_sock,
            Vec::new(),
            Duration::from_secs(2),
            || true,
        );
        assert_eq!(outcome.why, PumpEnd::Upstream);
        assert!(outcome.io_err.is_some());
    }
}
