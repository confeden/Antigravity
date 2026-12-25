use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection};

use crate::routes;
use crate::upstream;
use crate::utils::no_window;

// The fallback route: unblock the traffic instead of the name.
//
// The DNS layer can only help with a name some provider still substitutes, and
// it cannot help with how slow that provider's proxy is. `cloudcode-pa` is
// substituted by nobody (S9), and `daily-cloudcode-pa` only by slow proxies,
// which can take 1.4-14.8 s over a TLS handshake vs ~250 ms via a fast relay.
// (P6). So this is a second route, working at the traffic level rather than at
// the name.
//
// It is a loopback CONNECT proxy and nothing else. A gate host goes through the
// authenticated relay in the private `relay` module - a CONNECT tunnel whose TLS
// stays end to end with Google, so no certificate of ours is anywhere near it.
// Everything else, *including* every other `*.googleapis.com`, is a raw byte
// tunnel: sign-in, token refresh and every other program on the machine keep
// exactly the TLS they had before this tool existed.
//
// It used to terminate the client's TLS with a CA generated on this machine and
// carry blocked names in under an SNI the unblock proxies accept - they are
// SNI-whitelisted forwarders (N13), but Google's frontend routes
// `*.googleapis.com` on the HTTP **Host** header, so a carrier SNI reaches the
// right backend. That whole route is gone: the relay reaches the same backends
// with no CA at all, and intercepting the rest black-screened the Desktop app
// with `BadCertificate`. The CA helpers below survive for one purpose - removing
// a certificate an older version installed. Measurements: kb/dns.md.

/// Loopback only. The port is stable because the proxy variable is a static
/// string in the user's environment - an ephemeral port would need rewriting on
/// every relay start, and would be wrong for any process that read it earlier.
pub const LISTEN_IP: &str = "127.0.0.1";
/// The port the proxy starts on, and keeps for as long as it can have it.
pub const DEFAULT_PORT: u16 = 53129;
/// Dedicated loopback port for PAID application routing so FREE and PAID traffic stay isolated.
pub const DEFAULT_PAID_PORT: u16 = 53130;
/// Where it moves when it cannot (P26). 53129 is inside Windows' dynamic range
/// (49152-65535), which is where Hyper-V, WSL 2 and Docker reserve ports and
/// where every outgoing connection borrows one; these sit below it, where
/// neither happens on a default Windows.
pub(crate) const FALLBACK_PORTS: [u16; 6] = [43129, 44129, 45129, 46129, 47129, 48129];
const PAID_FALLBACK_PORTS: [u16; 6] = [43130, 44130, 45130, 46130, 47130, 48130];

/// The port this process bound, 0 until it has (the relay's own answer).
static PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
static PAID_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

/// The file the relay records a moved port in, beside `settings.json` - the one
/// place the window (another process, as the same user) and the relay agree on.
/// Absent while the proxy is on `DEFAULT_PORT`.
fn port_file() -> PathBuf {
    crate::dns_forwarder::log_dir().join("proxy_port")
}

fn paid_port_file() -> PathBuf {
    crate::dns_forwarder::log_dir().join("paid_proxy_port")
}

fn valid_slot_port(port: u16, default: u16, fallbacks: &[u16]) -> bool {
    port == default || fallbacks.contains(&port)
}

pub(crate) fn is_paid_port(port: u16) -> bool {
    valid_slot_port(port, DEFAULT_PAID_PORT, &PAID_FALLBACK_PORTS)
}

fn read_port_slot(
    atomic: &std::sync::atomic::AtomicU16,
    file: &PathBuf,
    default: u16,
    fallbacks: &[u16],
) -> u16 {
    match atomic.load(std::sync::atomic::Ordering::Relaxed) {
        0 => fs::read_to_string(file)
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|p| valid_slot_port(*p, default, fallbacks))
            .unwrap_or(default),
        p => p,
    }
}

fn adopt_port_slot(
    atomic: &std::sync::atomic::AtomicU16,
    file: &PathBuf,
    default: u16,
    port: u16,
) {
    atomic.store(port, std::sync::atomic::Ordering::Relaxed);
    // Never from a test: the file is the real user's, and the relay reads it.
    if cfg!(test) {
        return;
    }
    if port == default {
        fs::remove_file(file).ok();
    } else {
        if let Some(dir) = file.parent() {
            fs::create_dir_all(dir).ok();
        }
        fs::write(file, port.to_string()).ok();
    }
}

/// The port the local proxy listens on: the one this process bound, else the
/// one the relay recorded, else the default. Everything that names the proxy -
/// the variable, the door's hop, the egress probe - asks this.
pub fn port() -> u16 {
    read_port_slot(&PORT, &port_file(), DEFAULT_PORT, &FALLBACK_PORTS)
}

/// The port the dedicated PAID proxy listens on.
pub fn paid_port() -> u16 {
    read_port_slot(&PAID_PORT, &paid_port_file(), DEFAULT_PAID_PORT, &PAID_FALLBACK_PORTS)
}

/// Takes `port` as this machine's, in this process and on disk.
fn adopt(port: u16) {
    adopt_port_slot(&PORT, &port_file(), DEFAULT_PORT, port);
}

#[cfg(not(target_os = "linux"))]
fn adopt_paid(port: u16) {
    adopt_port_slot(&PAID_PORT, &paid_port_file(), DEFAULT_PAID_PORT, port);
}

pub fn paid_proxy_url() -> String {
    url_at(paid_port())
}

pub fn all_our_urls() -> Vec<String> {
    let mut urls = Vec::with_capacity(16);
    for p in std::iter::once(port())
        .chain(std::iter::once(DEFAULT_PORT))
        .chain(FALLBACK_PORTS.iter().copied())
        .chain(std::iter::once(paid_port()))
        .chain(std::iter::once(DEFAULT_PAID_PORT))
        .chain(PAID_FALLBACK_PORTS.iter().copied())
    {
        let u = url_at(p);
        if !urls.contains(&u) {
            urls.push(u);
        }
    }
    urls
}

pub fn all_paid_urls() -> Vec<String> {
    let mut urls = Vec::with_capacity(8);
    for p in std::iter::once(paid_port())
        .chain(std::iter::once(DEFAULT_PAID_PORT))
        .chain(PAID_FALLBACK_PORTS.iter().copied())
    {
        let u = url_at(p);
        if !urls.contains(&u) {
            urls.push(u);
        }
    }
    urls
}

/// Common name of the certificate authority older versions generated on this
/// machine. Nothing creates one any more; the name is kept so the three helpers
/// below can find and remove one that is still installed.
const CA_NAME: &str = "AG Unlocker local CA";

// The fast relay route's whole method - host, CONNECT-with-credential logic and
// the credential itself - lives in the gitignored `src/relay.rs`, compiled in
// only under `cfg(relay)` (set by build.rs when that file and `.relay_key` are
// both present). A build from the public source has neither, compiles the stub
// below, and runs the DNS route. `relay_available()` is the only symbol the rest
// of the crate needs; everything else stays private to that module.
#[cfg(relay)]
#[path = "relay.rs"]
mod relay;
// `relay_available` is used inside this module (`relay::relay_available()`); it is
// no longer re-exported because 2.11.0_1 stopped turning the carrier on from
// `main` by default (kb/rivals.md). `#[allow(unused_imports)]` keeps the stub
// build (cfg(not(relay))) honest without a second cfg arm.
#[cfg(relay)]
pub use relay::{note_answer as note_relay_answer, probe_relay, relay_is_benched};

#[cfg(not(relay))]
pub fn relay_available() -> bool {
    false
}

/// No relay route to check in a build that has no relay module.
#[cfg(not(relay))]
pub fn probe_relay() {}

#[cfg(not(relay))]
pub fn relay_is_benched() -> bool {
    false
}

/// No relay route to credit in a build that has no relay module.
#[cfg(not(relay))]
pub fn note_relay_answer() {}

// The built-in exits - third-party CONNECT proxies that already egress in a
// permitted region - live in the gitignored `src/exits.rs` with their address
// list in `.exits`, compiled in only under `cfg(exits)`. Same arrangement as the
// relay, for a different reason: the method here is not secret (it is the plain
// CONNECT `upstream.rs` already speaks in public source), the addresses are, and
// only because naming somebody else's free proxy in a public repository is how it
// stops being one.
#[cfg(exits)]
#[path = "exits.rs"]
mod exits;
#[cfg(exits)]
pub use exits::probe_health as probe_exits;

/// No built-in exits to check in a build that has no exits module.
#[cfg(not(exits))]
pub fn probe_exits() {}

/// The built-in exits' addresses, for the window to show (owner, 2.31.0). Empty
/// in a build without them.
#[cfg(exits)]
pub fn exit_addresses() -> Vec<String> {
    exits::addresses()
}

#[cfg(not(exits))]
pub fn exit_addresses() -> Vec<String> {
    Vec::new()
}

// The byte pump's timings, the upstream handshake and `would_block` below are
// the primitives the private relay module is built on, and its only users. A
// public build has no such module, so each is marked dead-code-allowed under
// `cfg(not(relay))` - a clone should compile without a wall of warnings, and
// silencing them one by one is honest about *why* they look unused.

/// How long the byte pump sleeps when both directions are idle. It starts at the
/// minimum and doubles to the maximum, so an active connection never sleeps and
/// an idle one costs a wakeup every 50 ms.
#[cfg_attr(not(relay), allow(dead_code))]
pub(crate) const PUMP_MIN_SLEEP: Duration = Duration::from_millis(1);
#[cfg_attr(not(relay), allow(dead_code))]
pub(crate) const PUMP_MAX_SLEEP: Duration = Duration::from_millis(50);
/// How long a freshly accepted socket may stay silent before it is dropped.
/// Long, because a pooling client legitimately opens sockets before it has
/// anything to send; bounded, so an abandoned one does not hold a thread.
const REQUEST_IDLE: Duration = Duration::from_secs(120);

/// Proxy status lines, kept as named constants rather than written inline.
///
/// The CRLF pairs in them are load-bearing and easy to lose: a tool that
/// normalises line endings turns the escape into a bare newline, rustc accepts
/// that without a word, and the result is a response no HTTP client will parse.
/// `status_lines_are_crlf_terminated` is what stops that reaching a release.
pub const RESP_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const RESP_BAD_GATEWAY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\n\r\n";
const RESP_NOT_ALLOWED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\n\r\n";

// Cleanup only, from here to `untrust_ca`. Up to 2.9.1_27 the fallback route
// terminated TLS and needed a per-machine CA; the relay route replaced it and
// needs none, so nothing here creates or signs anything. What is left finds the
// old certificate and takes it out, because a machine that ran an earlier build
// still has a root certificate in its user store and both undo paths (menu 4 and
// menu 5) have to remove it. Delete these only once no installed build can still
// have one.

/// Where an older build kept its CA. Beside the relay's log rather than beside
/// its exe: the relay runs unelevated and cannot write into the directory an
/// administrator installed it into (the same reason the log is there).
pub fn ca_dir() -> PathBuf {
    PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_default()).join("AGUnlocker")
}

pub fn ca_cert_path() -> PathBuf {
    ca_dir().join("ca.pem")
}

fn ca_key_path() -> PathBuf {
    ca_dir().join("ca.key")
}

/// The proxy URL that goes into the environment of the processes being routed.
pub fn proxy_url() -> String {
    url_at(port())
}

/// The URL naming the proxy on `port`.
pub fn url_at(port: u16) -> String {
    format!("http://{}:{}", LISTEN_IP, port)
}

/// Waits up to `budget` for **our** proxy to answer, and says on which port -
/// the one a variable written after this has to name (I53).
///
/// The port is read again on every try: the relay can move it while this waits
/// (P26), and a URL built from the port read before the wait named the one it
/// had just left - a dead port in `AG_LS_PROXY` that the watchdog, asking about
/// the new one, would never take back off. "Ours": in the relay, the listener
/// this process bound; elsewhere on Windows, a listener owned by the relay's exe,
/// because somebody else's program on the default port answers too and naming it
/// would route Antigravity into it. Linux has no table to ask, and there the
/// proxy never moves.
pub fn wait_for_our_listener(budget: Duration) -> Option<u16> {
    wait_for_listener_slot(budget, port, || {
        bound().then(|| PORT.load(std::sync::atomic::Ordering::Relaxed))
    })
}

pub fn wait_for_our_paid_listener(budget: Duration) -> Option<u16> {
    wait_for_listener_slot(budget, paid_port, || {
        paid_bound().then(|| PAID_PORT.load(std::sync::atomic::Ordering::Relaxed))
    })
}

fn wait_for_listener_slot(
    budget: Duration,
    read_port: fn() -> u16,
    bound_port: impl Fn() -> Option<u16>,
) -> Option<u16> {
    let deadline = Instant::now() + budget;
    loop {
        let p = read_port();
        if ours_answers_at(bound_port(), p) {
            return Some(p);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(POLL_FOR_LISTENER);
    }
}

fn ours_answers_at(bound_port: Option<u16>, port: u16) -> bool {
    if let Some(local) = bound_port {
        return local == port;
    }
    if !answers_at(addr_at(port)) {
        return false;
    }
    #[cfg(windows)]
    {
        let relay = crate::background::installed_exe();
        let mine = std::env::current_exe().ok();
        let names: Vec<String> = [Some(relay), mine]
            .into_iter()
            .flatten()
            .filter_map(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().to_ascii_lowercase())
            })
            .collect();
        // A name that cannot be read is given the benefit of the doubt: the
        // relay writes the variable itself anyway, and a refusal here would
        // only keep the window from doing it too.
        return crate::portcheck::listener_image(addr_at(port))
            .is_none_or(|n| names.contains(&n.to_ascii_lowercase()));
    }
    #[cfg(not(windows))]
    true
}

/// The address the listener holds, as a `SocketAddr`. The IP is a literal in
/// this file, so it cannot fail.
pub(crate) fn listen_addr() -> std::net::SocketAddr {
    addr_at(port())
}

fn addr_at(port: u16) -> std::net::SocketAddr {
    std::net::SocketAddr::from((LISTEN_IP.parse::<Ipv4Addr>().unwrap(), port))
}

/// Whether something accepts connections on the proxy's address right now.
///
/// This is the one precondition for `HTTPS_PROXY` naming this port. The variable
/// is user-wide, so a value pointing at a socket nobody holds does not merely
/// leave Antigravity unrouted - it takes every proxy-aware program on the machine
/// with it, the language server's own OAuth call included (G31). Nothing may set
/// that variable without asking this first.
pub fn listener_answers() -> bool {
    answers_at(listen_addr())
}

/// The check above, with the address given: the product asks about its own port,
/// and a test needs one nothing else on the machine can be holding. Waiting for
/// the listener to come up is `wait_for_our_listener`, which re-reads the port.
///
/// A refused connection means no listener and must read as `false`. Spelled out
/// because the version this replaces answered `true` on its own parse failure, so
/// a mistake there would have hidden a dead proxy rather than reported one.
fn answers_at(addr: std::net::SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
}

#[cfg(test)]
fn wait_at(addr: std::net::SocketAddr, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        if answers_at(addr) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(POLL_FOR_LISTENER);
    }
}

const POLL_FOR_LISTENER: Duration = Duration::from_millis(250);

/// Takes the CA back out of the trust store and deletes its key.
///
/// Deliberately best-effort and idempotent: revert must not stop half way and
/// leave a root certificate behind, so every step runs even if an earlier one
/// found nothing to do.
pub fn untrust_ca() {
    let mut cmd = std::process::Command::new("certutil");
    cmd.args(["-user", "-delstore", "Root", CA_NAME]);
    no_window(&mut cmd).output().ok();
    fs::remove_file(ca_cert_path()).ok();
    fs::remove_file(ca_key_path()).ok();
}

// There used to be a `ca_is_trusted()` here, to decide whether `untrust_ca` had
// anything to do. It was the gate on the revert, and the gate is what let a
// machine come out of a revert with its proxy variables still set. `untrust_ca`
// is idempotent and costs one `certutil` call, so asking first bought nothing
// and could only ever skip work that needed doing.

/// The same client configuration, for the resolver's handshake probe.
///
/// Shared deliberately: the probe has to negotiate what the real connection will
/// negotiate, or it measures something the client never does.
pub fn probe_config() -> Arc<ClientConfig> {
    upstream_config()
}

fn upstream_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let mut cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    })
    .clone()
}

/// What to put in a `CONNECT` to the proxy at `proxy_host` for `host`.
///
/// The name, except for a gate host through a proxy on this machine or the
/// local network while the loopback door is up: that proxy would resolve the
/// name through the system resolver, get our own loopback address, and dial
/// back into us (a loop with no end). It gets genuine Google's address instead
/// (`resolvers::genuine_a`), or the name when none is known.
pub fn connect_target(proxy_host: &str, host: &str) -> String {
    if !is_gate_host(host) || !crate::loopback::active() || !is_local_host(proxy_host) {
        return host.to_string();
    }
    crate::resolvers::genuine_a(host)
        .first()
        .map_or_else(|| host.to_string(), |ip| ip.to_string())
}

/// A host on this machine or on a private network - where a proxy resolves
/// names the way this machine does.
fn is_local_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback() || v6.is_unspecified(),
        // A name: a machine on the LAN by its hostname resolves like we do, and
        // a public proxy by name resolves remotely. Only the first loops, and a
        // bare single-label name is the shape it comes in.
        Err(_) => !h.contains('.'),
    }
}

/// The region-gated endpoints - the only names that ever need a route other
/// than a plain direct tunnel: the two CloudCode hosts, and `aicode`, which
/// carries the voice session (`[voice-rap]` in the client log, one lookup of it
/// per `voice_session_start`, measured 2026-11-06; revises D6). Everything else reaches genuine
/// Google unaided, so it is never sent through anybody's proxy.
///
/// Lives here rather than in the private relay module because it is policy, not
/// method: every route has to agree on which hosts it applies to, and a second
/// copy of a list like this drifts.
pub fn is_gate_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "cloudcode-pa.googleapis.com"
        || h == "daily-cloudcode-pa.googleapis.com"
        || h == "aicode.googleapis.com"
}

/// Browser / desktop Gemini & AI Studio hosts routed through FREE routes when
/// connected via the local proxy, excluding OAuth (`accounts.google.com`) and
/// general Google APIs (`www.googleapis.com`).
pub fn is_gemini_web_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        h.as_str(),
        "gemini.google.com"
            | "gemini.google"
            | "gemini.gstatic.com"
            | "bard.google.com"
            | "generativeai.google"
            | "aistudio.google.com"
            | "ai.studio"
            | "ai.google.dev"
            | "makersuite.google.com"
            | "waa-pa.clients6.google.com"
            | "aisandbox-pa.googleapis.com"
            | "generativelanguage.googleapis.com"
            | "notebooklm.google.com"
            | "notebooklm.google"
            | "jules.google.com"
            | "jules.google"
            | "deepmind.com"
            | "deepmind.google"
            | "aiplatform.googleapis.com"
            | "s-aiplatform.googleapis.com"
    ) || (h.starts_with("alkali") && h.ends_with(".clients6.google.com"))
}

fn is_google_country_accounts_host(host: &str) -> bool {
    let Some(rest) = host.strip_prefix("accounts.google.") else {
        return false;
    };
    let tail = rest
        .strip_prefix("co.")
        .or_else(|| rest.strip_prefix("com."))
        .unwrap_or(rest);
    let b = tail.as_bytes();
    b.len() == 2 && b.iter().all(|c| c.is_ascii_lowercase())
}

/// Auxiliary Google auth/account hosts needed by Gemini Desktop so session
/// checks leave through the same non-RU exit as `gemini.google.com` instead of
/// leaking RU location via direct tunnel (causing region error 1060).
pub fn is_gemini_auth_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    is_google_country_accounts_host(&h)
        || matches!(
            h.as_str(),
            "accounts.google.com"
                | "ogs.google.com"
                | "play.google.com"
                | "apis.google.com"
                | "people-pa.clients6.google.com"
                | "peoplestack-pa.clients6.google.com"
        )
}

/// All hosts that should be routed through the FREE gate-route table instead of
/// a plain direct ISP tunnel.
pub fn is_free_routed_host(host: &str) -> bool {
    is_gate_host(host) || is_gemini_web_host(host)
}

pub(crate) fn is_antigravity_support_host(host: &str) -> bool {
    [
        "accounts.google.com",
        "oauth2.googleapis.com",
        "www.googleapis.com",
        "www.gstatic.com",
        "storage.googleapis.com",
        "lh3.googleusercontent.com",
        "play.googleapis.com",
    ]
    .iter()
    .any(|name| host.eq_ignore_ascii_case(name))
}

fn free_gemini_active() -> bool {
    crate::dns_forwarder::log_dir()
        .join("free-gemini-enabled")
        .is_file()
}

fn is_google_domain(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    is_google_country_accounts_host(&h)
        || matches!(
            h.as_str(),
            "google.com"
                | "googleapis.com"
                | "gstatic.com"
                | "googleusercontent.com"
                | "withgoogle.com"
                | "ai.studio"
                | "ai.google.dev"
                | "generativeai.google"
                | "deepmind.com"
        )
        || h.ends_with(".google.com")
        || h.ends_with(".googleapis.com")
        || h.ends_with(".gstatic.com")
        || h.ends_with(".googleusercontent.com")
        || h.ends_with(".withgoogle.com")
        || h.ends_with(".google")
}

fn is_gemini_proxy_host(host: &str) -> bool {
    is_gemini_web_host(host) || (is_gemini_auth_host(host) && free_gemini_active())
}

#[cfg(windows)]
fn is_gemini_desktop_client(client: &TcpStream) -> bool {
    crate::portcheck::client_image(client).is_some_and(|img| {
        img.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("Gemini.exe"))
    })
}

#[cfg(not(windows))]
fn is_gemini_desktop_client(_client: &TcpStream) -> bool {
    false
}

#[cfg(windows)]
fn is_antigravity_group_client(client: &TcpStream) -> bool {
    crate::portcheck::client_image(client).is_some_and(|image| {
        if is_desktop_proxy_client(&image) {
            return true;
        }
        let name = image
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        name == "agy.exe"
            || (name.starts_with("language_server")
                && name.ends_with(".exe")
                && image.components().any(|part| {
                    part.as_os_str()
                        .to_str()
                        .is_some_and(|part| part.eq_ignore_ascii_case("antigravity"))
                }))
    })
}

#[cfg(not(windows))]
fn is_antigravity_group_client(_client: &TcpStream) -> bool {
    false
}

/// Sends a gate host through the user's own proxy, when they gave us one and it
/// is currently working. `Err` hands the client back untouched for the next
/// route to try - nothing has been said to it yet.
///
/// Health is judged by the warm loop's probe, not by what happens here, with one
/// exception: a proxy that will not even accept the `CONNECT` is unambiguously
/// down and says so immediately. Everything subtler - accepting tunnels and
/// cutting them at the handshake, which is exactly how the relay failed - is left
/// to the probe, because "bytes moved" is not the same question as "it worked"
/// and reading it that way once already let an outage run.
fn try_own_proxy(client: TcpStream, host: &str, port: u16) -> Result<(), TcpStream> {
    if port != 443
        || (!is_free_routed_host(host)
            && !is_antigravity_support_host(host)
            && !is_gemini_proxy_host(host)
            && !(free_gemini_active() && is_google_domain(host) && is_gemini_desktop_client(&client)))
        || !upstream::available()
    {
        return Err(client);
    }
    open_own_proxy(client, host, port)
}

fn open_own_proxy(mut client: TcpStream, host: &str, port: u16) -> Result<(), TcpStream> {
    let Some(up) = upstream::configured() else {
        return Err(client);
    };
    let upstream_sock = match upstream::open(&up, host, port, upstream::LIVE_OPEN_BUDGET) {
        Ok(sock) => sock,
        Err(why) => {
            // The route's name, never its address: this log goes into the report
            // users paste into a public chat, and the address carries their login
            // and their server. The window shows which proxy it is.
            crate::dns_forwarder::log_proxy(&format!("свой прокси: {}", why));
            upstream::OWN.health.note(false);
            return Err(client);
        }
    };
    // Committed: from here the client is talking to Google through their proxy.
    if client.write_all(RESP_ESTABLISHED).is_err() {
        return Ok(());
    }
    routes::note_used(routes::Kind::Own);
    crate::dns_forwarder::log_proxy(&format!("свой прокси -> {}", host));
    splice(client, upstream_sock);
    Ok(())
}

/// Longest the direct route may spend connecting to a gate host before the next
/// route deserves the client. Spread across every address the name resolves to,
/// so a black-holing first address does not spend it all (G7).
const DIRECT_OPEN_BUDGET: Duration = Duration::from_secs(4);
/// The same for a host that has no other route: long enough for a slow edge,
/// short enough that an abandoned socket does not hold a thread for Windows'
/// own 21 s per address.
const TUNNEL_OPEN_BUDGET: Duration = Duration::from_secs(10);

/// The direct route for a gate host: a plain tunnel to the address the relay's
/// own pool substituted for the name, pinned to the ISP link while a VPN holds
/// the default route (N25).
///
/// Not through the system resolver any more: with the loopback listener up
/// (`loopback`) the system resolver answers a gate host with *our own* address,
/// and a direct route that asked it would dial itself. The pool is in this
/// process and knows the substituted address anyway - it is the answer it has
/// been handing out all along.
///
/// A route like the others, not the floor under them: it fails *before* the
/// `200` when nothing answers inside its budget, and hands the client back for
/// the next route (I35). The old shape connected with the OS default timeout
/// and answered 502, which cost a client 21 s per dead address and then nothing.
fn try_direct(mut client: TcpStream, host: &str, port: u16) -> Result<(), TcpStream> {
    let upstream = match connect_gate_direct(host, port, DIRECT_OPEN_BUDGET) {
        Ok(sock) => sock,
        Err(why) => {
            crate::dns_forwarder::log_proxy(&format!("напрямую {}: {}", host, why));
            return Err(client);
        }
    };
    if client.write_all(RESP_ESTABLISHED).is_err() {
        return Ok(());
    }
    routes::note_used(routes::Kind::Direct);
    splice(client, upstream);
    Ok(())
}

/// The substituted address of a gate host, from the provider pool, and the
/// interface to reach it through.
///
/// Linux too, although it has no DNS layer: the pool is this process's own
/// code, not the relay's. It used to take the system resolver there, which on
/// most machines answers with Google itself - the region gate, from a Russian
/// address - so once the exits and the relay were benched, "напрямую" was a
/// route to 400s that the log called «the DNS route».
fn gate_direct_addrs(host: &str, port: u16) -> Result<(Vec<std::net::SocketAddr>, u32), String> {
    let if_index = crate::net::pin_interface();
    let addrs = crate::dns_route::addresses(host);
    if addrs.is_empty() {
        return Err("нет проверенных доступных DNS-прокси".into());
    }
    let addrs = addrs
        .into_iter()
        .map(|a| std::net::SocketAddr::from((a, port)))
        .collect();
    Ok((addrs, if_index))
}

fn connect_gate_direct(host: &str, port: u16, budget: Duration) -> Result<TcpStream, String> {
    let (addrs, pin) = gate_direct_addrs(host, port)?;
    connect_addrs(addrs, budget, pin)
}

/// Connects to `host:port` inside `budget`, walking every address the name
/// resolves to in system order and giving each a slice rather than the remainder.
fn connect_bounded(host: &str, port: u16, budget: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("имя не разрешается: {}", e))?
        .collect();
    connect_addrs(addrs, budget, 0)
}

/// Walks `addrs` inside `budget`, a slice each, leaving through `pin` when it is
/// not 0.
fn connect_addrs(
    addrs: Vec<std::net::SocketAddr>,
    budget: Duration,
    pin: u32,
) -> Result<TcpStream, String> {
    let deadline = Instant::now() + budget;
    if addrs.is_empty() {
        return Err("имя не разрешается".to_string());
    }
    // A slice per address, at least a second each, so three addresses get a
    // real attempt inside a four-second budget.
    let slice = (budget / addrs.len().max(1) as u32).max(Duration::from_secs(1));
    let mut last = "время вышло".to_string();
    for addr in addrs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match crate::net::connect(addr, slice.min(left), pin) {
            Ok(sock) => return Ok(sock),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("не подключиться: {}", last))
}

/// The user's own VPN as a route: genuine Google, through whatever the routing
/// table says - which, while a tunnel holds the default route, is that tunnel.
///
/// This is D13's "the VPN decides" turned into a row of the table instead of a
/// switch that took the whole bypass down (D25): when the tunnel exits
/// somewhere the gate does not apply it carries the traffic the way the user
/// set it up to, and when it does not, the refusal benches this row and the
/// next connection takes another.
fn try_vpn(mut client: TcpStream, host: &str, port: u16) -> Result<(), TcpStream> {
    let addrs: Vec<_> = crate::resolvers::genuine_a(host)
        .into_iter()
        .map(|a| std::net::SocketAddr::from((a, port)))
        .collect();
    let upstream = match connect_addrs(addrs, DIRECT_OPEN_BUDGET, 0) {
        Ok(sock) => sock,
        Err(why) => {
            crate::dns_forwarder::log_proxy(&format!("через VPN {}: {}", host, why));
            return Err(client);
        }
    };
    if client.write_all(RESP_ESTABLISHED).is_err() {
        return Ok(());
    }
    routes::note_used(routes::Kind::Vpn);
    splice(client, upstream);
    Ok(())
}

/// What the relay found out about the tunnel's exit: `Some(true)` for a
/// country the gate lets through, `Some(false)` for one it does not, `None`
/// before anything was measured. The `Vpn` row is only offered on `Some(true)`:
/// a tunnel exiting in Russia would hand the first request of every session to
/// the gate.
static VPN_EXIT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub fn set_vpn_exit(permitted: Option<bool>) {
    let v = match permitted {
        None => 0,
        Some(true) => 1,
        Some(false) => 2,
    };
    VPN_EXIT.store(v, std::sync::atomic::Ordering::Relaxed);
}

pub fn vpn_exit() -> Option<bool> {
    match VPN_EXIT.load(std::sync::atomic::Ordering::Relaxed) {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    }
}

fn vpn_usable() -> bool {
    crate::net::tunnel_up() && vpn_exit() == Some(true)
}

/// Whether `kind` is worth offering the next gate connection to. The route
/// table orders; this says who is in the running at all.
///
/// A region bench (`routes::is_penalised`) is deliberately **not** asked about
/// here, for any route. It is an ordering signal - `order_with` puts benched
/// routes last, soonest-to-expire first - and answering it here as well took
/// four of the five kinds out of the table altogether, leaving that branch to
/// run for `Exits` alone. A field report showed what the asymmetry costs: with
/// every other route benched out of existence, the table fell through to a
/// relay that carried nothing, while the benched built-in exit - the only one
/// answering - stayed in only because its arm never asked. Being last is the
/// punishment; disappearing is not.
///
/// What is asked about here is whether the route exists at all on this machine
/// right now: a proxy the user has not given us, a tunnel that is not up, a
/// pool with nothing in it, a name the DNS layer is not substituting.
pub fn route_usable(kind: routes::Kind, host: &str) -> bool {
    match kind {
        routes::Kind::Own => upstream::available(),
        routes::Kind::Group => {
            crate::group::available()
                && (crate::settings::group_proxy_enabled()
                    || ((is_gemini_proxy_host(host) || is_google_domain(host))
                        && free_gemini_active()))
        }
        // The window's switch, checked at the one place the route is offered
        // from. Off means the route is simply not usable, which the table
        // already knows how to deal with - it is the same answer an exit that
        // failed its probe gives.
        routes::Kind::Exits => exits_available(),
        routes::Kind::Relay => relay_usable(),
        routes::Kind::Direct => direct_usable(host),
        routes::Kind::Vpn => vpn_usable(),
    }
}

/// The direct tunnel reaches something useful when the relay last answered the
/// name with a substituted address, or when the client is inside a tunnel and
/// the tunnel decides (D13) - and in neither case while a region 400 just came
/// through it. An unanswered name gets the benefit of the doubt, as the rules
/// do (S37): a needless hop costs one connection, a missing route costs every
/// request.
fn direct_usable(host: &str) -> bool {
    !crate::dns_route::addresses(host).is_empty()
}

#[cfg(exits)]
fn exits_available() -> bool {
    exits::available()
}

#[cfg(not(exits))]
fn exits_available() -> bool {
    false
}

#[cfg(relay)]
fn relay_usable() -> bool {
    relay::relay_available() && !relay::relay_is_benched()
}

#[cfg(not(relay))]
fn relay_usable() -> bool {
    // The stub says false; asked through it so a public build keeps the one
    // symbol the rest of the crate is written against.
    relay_available()
}

/// The host the direct-route probe asks for: the one the IDE actually uses, so
/// the row measures the path a request takes.
const DIRECT_PROBE_HOST: &str = "daily-cloudcode-pa.googleapis.com";
/// Longest the probe's own request may take once connected.
const DIRECT_PROBE_BUDGET: Duration = Duration::from_secs(15);

/// Times the direct route the way the other routes are timed: connect, TLS to
/// Google, one small request, an answer. Feeds the `Direct` row of the route
/// table; run on the warm loop, never with a client's request (I38).
///
/// Resolves through the relay's own pool, so it measures the address a client
/// would be handed - a substituted proxy normally, the tunnel's genuine Google
/// while the relay stands down for a VPN.
pub(crate) fn probe_dns_endpoint(host: &str, ip: Ipv4Addr, pin: u32) -> crate::dns_route::Probe {
    let started = Instant::now();
    let probe = (|| {
        let mut sock = crate::net::connect((ip, 443).into(), Duration::from_secs(3), pin)
            .map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(Duration::from_secs(3))).map_err(|e| e.to_string())?;
        sock.set_write_timeout(Some(Duration::from_secs(3))).map_err(|e| e.to_string())?;
        let cutoff = sock.try_clone().map_err(|e| e.to_string())?;
        thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            scope.spawn(move || {
                if matches!(rx.recv_timeout(Duration::from_secs(6)), Err(std::sync::mpsc::RecvTimeoutError::Timeout)) {
                    let _ = cutoff.shutdown(std::net::Shutdown::Both);
                }
            });
            let result = (|| {
                let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
                let mut tls = ClientConnection::new(probe_config(), name).map_err(|e| e.to_string())?;
                let mut stream = rustls::Stream::new(&mut tls, &mut sock);
                if is_gemini_web_host(host) || host == "www.gstatic.com" {
                    let path = if host == "www.gstatic.com" { "/generate_204" } else { "/" };
                    write!(stream, "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
                        .map_err(dns_probe_io_error)?;
                    let response = read_head_probe(&mut stream)?;
                    classify_head_probe(host, &response, started.elapsed())
                } else {
                    write!(stream, "POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n{{}}")
                        .map_err(dns_probe_io_error)?;
                    let response = read_dns_probe(&mut stream)?;
                    classify_dns_probe(&response, started.elapsed())
                }
            })();
            // Cancels the deadline even on TLS/HTTP failure; no detached timers.
            let _ = tx.send(());
            result
        })
    })();
    probe.unwrap_or_else(crate::dns_route::Probe::Failed)
}

fn dns_probe_io_error(error: io::Error) -> String {
    // A certificate's SANs can identify a private upstream. Log the validation
    // failure without copying those names into a report or a public log.
    if matches!(error.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(_))) {
        "TLS certificate validation failed for the requested Google host".into()
    } else {
        error.to_string()
    }
}

/// Stop on the HTTP message boundary, not TLS close_notify: some proxies keep
/// the connection open or close TCP without a TLS shutdown after a whole reply.
fn read_dns_probe(reader: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    loop {
        if raw.len() >= 16 * 1024 { return Err("DNS probe response is too large".into()); }
        let mut buf = [0; 1024];
        let n = reader.read(&mut buf).map_err(dns_probe_io_error)?;
        raw.extend_from_slice(&buf[..n]);
        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
            let body = &raw[end + 4..];
            if head.lines().any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked")) {
                if let Some(decoded) = dns_probe_chunks(body)? {
                    let mut response = raw[..end + 4].to_vec();
                    response.extend(decoded);
                    return Ok(response);
                }
            } else if let Some(length) = head.lines().find_map(|l| l.strip_prefix("content-length:")) {
                let length: usize = length.trim().parse().map_err(|_| "invalid probe Content-Length")?;
                if length > 16 * 1024 { return Err("DNS probe body is too large".into()); }
                if body.len() >= length { return Ok(raw[..end + 4 + length].to_vec()); }
            } else if n == 0 {
                return Ok(raw);
            }
        }
        if n == 0 { return Err("truncated DNS probe response".into()); }
    }
}

fn dns_probe_chunks(mut raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    loop {
        let Some(end) = raw.windows(2).position(|w| w == b"\r\n") else { return Ok(None); };
        let line = std::str::from_utf8(&raw[..end]).map_err(|_| "invalid probe chunk")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "invalid probe chunk size")?;
        raw = &raw[end + 2..];
        if size == 0 {
            return Ok((raw.starts_with(b"\r\n") || raw.windows(4).any(|w| w == b"\r\n\r\n")).then_some(out));
        }
        let end = size.checked_add(2).filter(|n| *n <= 16 * 1024).ok_or("probe chunk too large")?;
        if raw.len() < end { return Ok(None); }
        if &raw[size..end] != b"\r\n" { return Err("invalid probe chunk boundary".into()); }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[end..];
    }
}

/// Reads only the HTTP status line and headers for a `HEAD` probe (no body).
fn read_head_probe(reader: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    loop {
        if raw.len() >= 16 * 1024 { return Err("DNS HEAD probe response is too large".into()); }
        let mut buf = [0; 1024];
        let n = reader.read(&mut buf).map_err(dns_probe_io_error)?;
        raw.extend_from_slice(&buf[..n]);
        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok(raw[..end + 4].to_vec());
        }
        if n == 0 {
            if raw.is_empty() {
                return Err("empty DNS HEAD probe response".into());
            }
            return Ok(raw);
        }
    }
}

fn classify_head_probe(host: &str, response: &[u8], latency: Duration) -> Result<crate::dns_route::Probe, String> {
    let text = String::from_utf8_lossy(response).to_ascii_lowercase();
    let status = text.lines().next().and_then(|line| {
        let mut parts = line.split_whitespace();
        parts.next().filter(|v| v.starts_with("http/"))?;
        parts.next()?.parse::<u16>().ok()
    }).ok_or("ответ не похож на HTTP")?;
    // The CDN has an exact, public health response. A redirect or a captive
    // portal page cannot establish that the edge can serve static resources.
    let reachable = if host == "www.gstatic.com" { status == 204 } else { status < 500 };
    if reachable {
        Ok(crate::dns_route::Probe::Reachable(latency))
    } else {
        Err(format!("Google HTTP {status}"))
    }
}

fn classify_dns_probe(response: &[u8], latency: Duration) -> Result<crate::dns_route::Probe, String> {
    let text = String::from_utf8_lossy(response).to_ascii_lowercase();
    let status = text.lines().next().and_then(|line| {
        let mut parts = line.split_whitespace();
        parts.next().filter(|v| v.starts_with("http/"))?;
        parts.next()?.parse::<u16>().ok()
    }).ok_or("ответ не похож на HTTP")?;
    if text.contains("user location is not supported") {
        return Ok(crate::dns_route::Probe::Refused);
    }
    match status {
        200..=299 | 401 | 403 | 404 => Ok(crate::dns_route::Probe::Reachable(latency)),
        _ => Err(format!("Google HTTP {status}")),
    }
}

#[cfg(test)]
mod dns_probe_tests {
    use super::*;

    #[test]
    fn static_cdn_needs_a_real_no_content_response() {
        let probe = |host, status| classify_head_probe(
            host, format!("HTTP/1.1 {status} test\r\n\r\n").as_bytes(), Duration::ZERO,
        );
        assert!(probe("www.gstatic.com", 204).is_ok());
        for status in [200, 302, 403, 503] {
            assert!(probe("www.gstatic.com", status).is_err());
        }
        assert!(probe("gemini.google.com", 302).is_ok());
        assert!(probe("gemini.google.com", 503).is_err());
    }

    #[test]
    fn reads_a_complete_reply_without_waiting_for_tls_shutdown() {
        struct Reply;
        impl Read for Reply {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let reply = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\n{}";
                if buf.len() < reply.len() { panic!("fixture buffer too small"); }
                buf[..reply.len()].copy_from_slice(reply);
                Ok(reply.len())
            }
        }
        let response = read_dns_probe(&mut Reply).unwrap();
        assert!(matches!(classify_dns_probe(&response, Duration::ZERO), Ok(crate::dns_route::Probe::Reachable(_))));
    }

    #[test]
    fn a_chunked_region_refusal_is_not_a_reachable_proxy() {
        let raw = b"HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\nc\r\nUser locatio\r\n12\r\nn is not supported\r\n0\r\n\r\n";
        let response = read_dns_probe(&mut &raw[..]).unwrap();
        assert!(matches!(classify_dns_probe(&response, Duration::ZERO), Ok(crate::dns_route::Probe::Refused)));
    }

    #[test]
    fn truncated_or_failing_http_is_not_accepted() {
        assert!(read_dns_probe(&mut &b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 8\r\n\r\n{}"[..]).is_err());
        assert!(read_dns_probe(&mut &b"HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\nffffffffff\r\n"[..]).is_err());
        assert!(classify_dns_probe(b"HTTP/1.1 503 Unavailable\r\n\r\n", Duration::ZERO).is_err());
    }
}

/// Times the user's VPN as a route, the same request as the others. Only while
/// a tunnel holds the default route and exits somewhere usable; otherwise the
/// row is simply unmeasured.
pub fn probe_vpn() {
    if !crate::net::tunnel_up() || vpn_exit() != Some(true) {
        routes::record_failure(routes::Kind::Vpn);
        return;
    }
    let started = Instant::now();
    let addrs: Vec<_> = crate::resolvers::genuine_a(DIRECT_PROBE_HOST)
        .into_iter()
        .map(|a| std::net::SocketAddr::from((a, 443)))
        .collect();
    let outcome = connect_addrs(addrs, DIRECT_OPEN_BUDGET, 0).and_then(probe_request);
    match outcome {
        Ok(()) => routes::record(routes::Kind::Vpn, started.elapsed()),
        Err(why) => {
            routes::probe_failed(routes::Kind::Vpn);
            crate::dns_forwarder::log_proxy(&format!("через VPN не отвечает: {}", why));
        }
    }
}

/// One small request over an open socket: TLS to the gate host, a `GET`, an
/// HTTP answer. What every route is timed by.
fn probe_request(mut sock: TcpStream) -> Result<(), String> {
    sock.set_read_timeout(Some(DIRECT_PROBE_BUDGET)).ok();
    sock.set_write_timeout(Some(DIRECT_PROBE_BUDGET)).ok();
    let name =
        rustls::pki_types::ServerName::try_from(DIRECT_PROBE_HOST).map_err(|e| e.to_string())?;
    let mut tls = ClientConnection::new(probe_config(), name).map_err(|e| e.to_string())?;
    let mut stream = rustls::Stream::new(&mut tls, &mut sock);
    let req = format!(
        "GET /v1internal:probe HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        DIRECT_PROBE_HOST
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("рукопожатие: {}", e))?;
    let mut buf = [0u8; 64];
    let n = stream
        .read(&mut buf)
        .map_err(|e| format!("ответа нет: {}", e))?;
    if n > 0 && buf.starts_with(b"HTTP/") {
        Ok(())
    } else {
        Err("ответ не похож на HTTP".to_string())
    }
}

/// `CONNECT host:port HTTP/1.1` and the headers after it, up to the blank line.
///
/// Returns the target. Anything that is not a CONNECT is refused rather than
/// guessed at: this proxy exists for one client and one method.
#[cfg(test)]
fn read_connect(sock: &mut TcpStream) -> Request {
    read_request(sock, false)
}

fn read_request(sock: &mut impl Read, paid: bool) -> Request {
    read_request_checked(sock, paid, |_| true)
}

fn read_request_checked(
    sock: &mut impl Read,
    paid: bool,
    accept_head: impl FnOnce(&str) -> bool,
) -> Request {
    let limit = 8 * 1024;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= limit {
            return Request::Malformed;
        }
        match sock.read(&mut byte) {
            // The client hung up, or never spoke inside REQUEST_IDLE. Neither is
            // a request to refuse, and answering one is worse than silence: a
            // pooling client - Node opens proxy sockets before it has anything
            // to send - would find a status line where its CONNECT response
            // belongs. That was the whole of "Proxy connection ended before
            // receiving CONNECT response": a 10 s timeout writing 405 into a
            // socket the client had not used yet.
            Ok(0) | Err(_) => return Request::Gone,
            Ok(_) => head.push(byte[0]),
        }
    }
    let head = String::from_utf8_lossy(&head);
    if !accept_head(&head) {
        return Request::Malformed;
    }
    if let Some((host, port)) = parse_connect(&head) {
        return Request::Connect(host, port);
    }
    if paid {
        if let Some((host, port, head)) = crate::paid::plain_http(&head) {
            return Request::Http(host, port, head);
        }
    }
    Request::Malformed
}

/// One private agy session. Check credentials locally before opening a gateway
/// connection. Neither the client's headers nor its proxy password go upstream.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn read_agy_connect(sock: &mut impl Read, expected: &str) -> Option<String> {
    let (host, port) = authenticated_connect(sock, expected)?;
    (port == 443 && (is_gate_host(&host) || is_antigravity_support_host(&host))).then_some(host)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn authenticated_connect(sock: &mut impl Read, expected: &str) -> Option<(String, u16)> {
    let request = read_request_checked(sock, false, |head| {
        let mut auth = head.lines().skip(1).filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("Proxy-Authorization").then(|| value.trim())
        });
        auth.next().is_some_and(|value| {
            !expected.is_empty() && crate::group_key::ct_eq(value.as_bytes(), expected.as_bytes())
        }) && auth.next().is_none()
    });
    match request {
        Request::Connect(host, port) => Some((host, port)),
        _ => None,
    }
}

/// What arrived on a freshly accepted socket.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    Connect(String, u16),
    Http(String, u16, Vec<u8>),
    /// Something that is not a CONNECT. Answered, because the client is there.
    Malformed,
    /// Nothing arrived. Closed in silence, because there is nobody to answer.
    Gone,
}

fn parse_connect(head: &str) -> Option<(String, u16)> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    if !parts.next()?.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let target = parts.next()?;
    let (host, port) = target.rsplit_once(':')?;
    // An IPv6 literal is bracketed; strip them so the name is usable as an SNI.
    let host = if host.starts_with('[') || host.ends_with(']') {
        let literal = host.strip_prefix('[')?.strip_suffix(']')?;
        literal.parse::<std::net::Ipv6Addr>().ok()?;
        literal
    } else {
        host
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?))
}

#[cfg_attr(not(relay), allow(dead_code))]
pub(crate) fn would_block(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

/// Raw byte tunnel, for everything this proxy has no business decrypting.
fn tunnel(mut client: TcpStream, host: &str, port: u16) {
    let Ok(upstream) = connect_bounded(host, port, TUNNEL_OPEN_BUDGET) else {
        // The client is still waiting for a status line; without one it sits
        // there until it gives up, which reads as "the proxy hung" rather than
        // "that host is unreachable".
        client.write_all(RESP_BAD_GATEWAY).ok();
        return;
    };
    if client.write_all(RESP_ESTABLISHED).is_err() {
        return;
    }
    splice(client, upstream);
}

/// A writer that records what it actually handed on, for the tunnel's own
/// activity stamp.
///
/// The *writer* and not the reader: bytes read from one socket may still be
/// sitting in this process, and a tunnel is carrying only what the far end has
/// taken. It costs `io::copy`'s fd-to-fd specialisation on Linux, which is a
/// trade this tunnel can afford - it moves a token stream, not a file.
struct Marked<'a, W: Write> {
    inner: &'a mut W,
    activity: Option<&'a routes::Activity>,
    to_client: bool,
}

impl<W: Write> Write for Marked<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            if let Some(a) = self.activity {
                if self.to_client {
                    a.to_client(n as u64);
                } else {
                    a.to_upstream(n as u64);
                }
            }
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Moves raw bytes between two sockets until one of them ends.
///
/// Split out of `tunnel` because a tunnel through the user's proxy is the same
/// splice with a socket that was opened differently - and a second copy of the
/// teardown discipline below would be a second place to get it wrong.
pub(crate) fn splice(mut client: TcpStream, mut upstream: TcpStream) {
    // A tunnel sets its own idle policy, whatever the two sockets were carrying
    // when they got here - the accept loop's silence limit on one, a CONNECT
    // reply budget on the other. Neither is a tunnel policy, and a stray one is
    // not harmless: `upstream::open`'s ten-second reply budget rode into the
    // splice and killed every pooled connection at 10.3 s of silence. `io::copy`
    // reads a timeout as the end of the stream, so the tunnel simply closed; the
    // language server saw its pooled connection die on the next write and
    // reconnected, over and over - 35 tunnels in 25 seconds, which is what a long
    // hang on "Authenticating" looks like from this side. Only the relay route
    // escaped it, because it pumps its own sockets (I37).
    //
    // None, rather than a reaper: expiring an idle tunnel is a real policy with a
    // real risk of cutting a live stream (P4), and it belongs with the payload
    // clock in the relay's pump, not smuggled in as a socket option.
    for s in [&client, &upstream] {
        s.set_read_timeout(None).ok();
        s.set_write_timeout(None).ok();
    }
    let Ok(mut client_w) = client.try_clone() else {
        return;
    };
    let Ok(mut upstream_w) = upstream.try_clone() else {
        return;
    };
    // Raw bytes need no shared TLS state, so the simple two-thread shape works
    // here even though the intercepted path cannot use it.
    //
    // A gate tunnel's upstream is handed to the route table, so a refused
    // route's tunnels can be closed on *both* sides (`routes::blame`, D26):
    // closing only the client side left the other direction in a blocking read
    // on an idle Google connection until Google closed it, minutes later (G52).
    routes::attach_upstream(&upstream);
    #[cfg(windows)]
    let _forwarded = crate::relay_traffic::track(&upstream);
    // What the tunnel is carrying, and when it last carried anything. The route
    // table reads it to tell an answer still streaming from a pooled connection
    // the client keeps feeding refused requests (D32). `None` for every tunnel
    // that is not a gate tunnel - `splice` carries those too.
    let activity = routes::serving_activity();
    let up_activity = activity.clone();
    let up = thread::spawn(move || {
        let moved = {
            let mut sink = Marked {
                inner: &mut upstream_w,
                activity: up_activity.as_deref(),
                to_client: false,
            };
            io::copy(&mut client, &mut sink)
        };
        match moved {
            // The client finished sending. Pass the half-close on rather than
            // tearing the socket down: a client that half-closes still wants
            // the answer, and the upstream closing its side in turn is what
            // ends the other direction.
            Ok(_) => {
                upstream_w.shutdown(std::net::Shutdown::Write).ok();
            }
            // Broken, or cut from outside: nobody will read anything more.
            Err(_) => {
                upstream_w.shutdown(std::net::Shutdown::Both).ok();
            }
        }
        moved
    });
    {
        let mut sink = Marked {
            inner: &mut client_w,
            activity: activity.as_deref(),
            to_client: true,
        };
        io::copy(&mut upstream, &mut sink).ok();
    }
    // FIN first, and only then the full shutdown that releases the thread still
    // reading from this socket. Going straight to `Both` closes it with whatever
    // the client had already sent still unread, and Windows answers unread bytes
    // with RST - which a pooling client reports as "An existing connection was
    // forcibly closed by the remote host" instead of quietly reconnecting.
    client_w.shutdown(std::net::Shutdown::Write).ok();
    thread::sleep(PUMP_MAX_SLEEP);
    client_w.shutdown(std::net::Shutdown::Both).ok();
    up.join().ok();
}

/// Longest one candidate address may take - connect *and* TLS together - before
/// the next one deserves the rest of the budget.
///
/// Sized so a pool of several is actually walked: the relay's whole-route budget
/// is 8 s, and at this slice three addresses get a real attempt instead of one
/// black-holing address consuming almost all of it.
#[cfg_attr(not(relay), allow(dead_code))]
pub const UPSTREAM_PROBE_BUDGET: Duration = Duration::from_millis(2500);

/// Drives `conn` to a completed handshake over `sock` before `deadline`, or gives
/// up.
///
/// Blocking with timeouts on purpose: this runs before the client has been told
/// anything, so waiting here is honest, and the alternative - discovering a dead
/// upstream halfway through a tunnel - has no way back.
#[cfg_attr(not(relay), allow(dead_code))]
fn handshake(
    conn: &mut ClientConnection,
    sock: &mut TcpStream,
    deadline: Instant,
) -> Result<(), String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("таймаут".to_string());
    }
    sock.set_nonblocking(false).ok();
    // The socket timeouts come from the caller's deadline, not from a constant of
    // our own. A fixed six seconds here is not a local decision: it is spent out of
    // whatever budget the caller is holding, and one address that completes TCP and
    // then black-holes TLS ate almost all of the relay pool's eight seconds, so the
    // address that actually worked was never reached (G7, one layer up).
    sock.set_read_timeout(Some(left)).ok();
    sock.set_write_timeout(Some(left)).ok();
    while conn.is_handshaking() {
        if Instant::now() >= deadline {
            return Err("таймаут".to_string());
        }
        if conn.wants_write() {
            conn.write_tls(sock).map_err(|e| e.to_string())?;
        }
        if conn.wants_read() {
            match conn.read_tls(sock) {
                Ok(0) => return Err("апстрим закрыл соединение".to_string()),
                Ok(_) => conn.process_new_packets().map_err(|e| e.to_string())?,
                Err(e) => return Err(e.to_string()),
            };
        }
    }
    Ok(())
}

/// Tries the fast relay route for a gate host, else hands the client straight
/// back so `serve` uses the direct tunnel. The only place the private relay
/// module is touched: a build compiled from the public source has no such module
/// (`cfg(not(relay))`) and always falls through to the DNS route.
#[cfg(relay)]
fn try_relay_route(client: TcpStream, host: &str, port: u16) -> Result<(), TcpStream> {
    if port == 443 && relay::relay_available() && is_free_routed_host(host) {
        relay::relay_tunnel(client, host, port)
    } else {
        Err(client)
    }
}

#[cfg(not(relay))]
fn try_relay_route(client: TcpStream, _host: &str, _port: u16) -> Result<(), TcpStream> {
    Err(client)
}

fn try_group(client: TcpStream, host: &str, port: u16) -> Result<(), TcpStream> {
    if port == 443
        && (is_free_routed_host(host)
            || is_gemini_proxy_host(host)
            || (free_gemini_active() && is_google_domain(host) && is_gemini_desktop_client(&client)))
        && crate::group::available()
    {
        crate::group::tunnel(client, host, !is_gate_host(host))
    } else {
        Err(client)
    }
}

/// Tries the built-in exits for a gate host, else hands the client straight back.
/// The only place the private exits module is touched; a build from the public
/// source has no such module and falls through to the relay and the DNS route.
#[cfg(exits)]
fn try_builtin_exit(client: TcpStream, host: &str, port: u16) -> Result<(), TcpStream> {
    if port == 443 && is_free_routed_host(host) && exits::available() {
        exits::tunnel(client, host, port)
    } else {
        Err(client)
    }
}

#[cfg(not(exits))]
fn try_builtin_exit(client: TcpStream, _host: &str, _port: u16) -> Result<(), TcpStream> {
    Err(client)
}

#[cfg(windows)]
fn normalize_windows_path(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_string))
        .unwrap_or_else(|| raw.into_owned());
    stripped.replace('/', "\\").to_ascii_lowercase()
}

#[cfg(windows)]
fn is_gemini_desktop_image(image: &std::path::Path) -> bool {
    let Some(name) = image.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name.eq_ignore_ascii_case("Gemini.exe") {
        return true;
    }
    if !name.to_ascii_lowercase().ends_with(".exe") {
        return false;
    }
    std::env::var_os("LOCALAPPDATA").is_some_and(|local| {
        let root = PathBuf::from(local).join(r"Google\Gemini");
        let prefix = format!("{}\\", normalize_windows_path(&root).trim_end_matches('\\'));
        normalize_windows_path(image).starts_with(&prefix)
    })
}

#[cfg(windows)]
fn is_antigravity_ide_image(image: &std::path::Path) -> bool {
    let Some(name) = image.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower == "antigravity ide.exe"
        || (lower == "antigravity.exe" && !is_desktop_proxy_client(image))
        || (!is_desktop_proxy_client(image)
            && lower.starts_with("language_server")
            && lower.ends_with(".exe")
            && image.components().any(|part| {
                part.as_os_str()
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("antigravity"))
            }))
}

#[cfg(windows)]
fn is_vscode_host_exe(image: &std::path::Path) -> bool {
    let Some(name) = image.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower == "code.exe" || lower == "code - insiders.exe"
}

#[cfg(windows)]
fn is_vscode_language_server_image(image: &std::path::Path) -> bool {
    let Some(name) = image.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("language_server") && lower.ends_with(".exe") {
        let norm = normalize_windows_path(image);
        return norm.contains("\\.vscode\\") || norm.contains("\\google.antigravity");
    }
    false
}

#[cfg(windows)]
fn is_shared_gemini_agy_image(image: &std::path::Path) -> bool {
    image
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("agy.exe"))
        && normalize_windows_path(image).contains("\\.gemini\\bin\\")
}

#[cfg(windows)]
fn is_wsl_bridge_image(image: &std::path::Path) -> bool {
    let norm = normalize_windows_path(image);
    if std::env::current_exe()
        .ok()
        .is_some_and(|exe| normalize_windows_path(&exe) == norm)
    {
        return true;
    }
    std::env::var_os("ProgramData").is_some_and(|pd| {
        let expected = PathBuf::from(pd).join(r"AntigravityUnlocker\ag_unlocker.exe");
        normalize_windows_path(&expected) == norm
    })
}

#[cfg(windows)]
fn is_cockpit_tools_image(image: &std::path::Path) -> bool {
    image
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("cockpit-tools.exe"))
}

#[cfg(windows)]
fn classify_paid_image(
    image: &std::path::Path,
    active: &[crate::paid::PaidApp],
) -> Option<crate::paid::PaidApp> {
    use crate::paid::PaidApp::{
        AntigravityCli, AntigravityCliWsl, AntigravityDesktop, AntigravityIde, AntigravityVscode,
        ChatGptDesktop, ClaudeCode, ClaudeDesktop, CodexCli, CodexVscode, GeminiDesktop,
    };
    if let Some(browser) = crate::paid_windows::browsers::by_name(image) {
        Some(browser)
    } else if is_desktop_proxy_client(image) {
        Some(AntigravityDesktop)
    } else if is_antigravity_cli_client(image) {
        Some(AntigravityCli)
    } else if is_shared_gemini_agy_image(image) {
        if active.contains(&AntigravityVscode) {
            Some(AntigravityVscode)
        } else if active.contains(&AntigravityIde) {
            Some(AntigravityIde)
        } else {
            Some(AntigravityVscode)
        }
    } else if is_antigravity_ide_image(image) {
        Some(AntigravityIde)
    } else if active.contains(&AntigravityVscode) && is_vscode_language_server_image(image) {
        Some(AntigravityVscode)
    } else if is_vscode_host_exe(image) && active.contains(&AntigravityVscode) {
        Some(AntigravityVscode)
    } else if is_vscode_host_exe(image) && active.contains(&CodexVscode) {
        Some(CodexVscode)
    } else if active.contains(&AntigravityCliWsl) && is_wsl_bridge_image(image) {
        Some(AntigravityCliWsl)
    } else if crate::paid_windows::is_chatgpt_desktop_image(image)
        || (active.contains(&ChatGptDesktop)
            && !active.contains(&CodexCli)
            && crate::paid_windows::is_chatgpt_shared_daemon_image(image))
    {
        Some(ChatGptDesktop)
    } else if crate::paid_windows::is_codex_vscode_image(image) {
        Some(CodexVscode)
    } else if crate::paid_windows::is_codex_cli_image(image) {
        Some(CodexCli)
    } else if crate::paid_windows::is_claude_desktop_image(image) {
        Some(ClaudeDesktop)
    } else if crate::paid_windows::is_claude_code_image(image)
        || (active.contains(&ClaudeCode)
            && image
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("node.exe")))
    {
        Some(ClaudeCode)
    } else if is_gemini_desktop_image(image) {
        Some(GeminiDesktop)
    } else if is_cockpit_tools_image(image) {
        [
            ChatGptDesktop,
            CodexCli,
            CodexVscode,
            AntigravityDesktop,
            AntigravityIde,
        ]
        .into_iter()
        .find(|app| active.contains(app))
    } else {
        None
    }
}

#[cfg(windows)]
fn detect_paid_app(
    client: &TcpStream,
    active: &[crate::paid::PaidApp],
) -> Option<crate::paid::PaidApp> {
    crate::portcheck::client_image(client).and_then(|image| classify_paid_image(&image, active))
}

#[cfg(not(windows))]
fn detect_paid_app(
    _client: &TcpStream,
    _active: &[crate::paid::PaidApp],
) -> Option<crate::paid::PaidApp> {
    None
}

fn should_route_free_port_to_paid(
    app: Option<crate::paid::PaidApp>,
    active: &[crate::paid::PaidApp],
) -> Option<crate::paid::PaidApp> {
    app.filter(|a| !a.is_browser() && active.contains(a))
}

fn parse_private_ipv4_host(host: &str) -> Option<std::net::Ipv4Addr> {
    host.parse::<std::net::Ipv4Addr>()
        .ok()
        .filter(|ip| ip.is_private())
}

pub(crate) fn should_bypass_paid_direct(host: &str, port: u16) -> bool {
    parse_private_ipv4_host(host).is_some() || crate::paid_bypass::matches_configured(host, port)
}

fn resolve_direct_bypass_addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(if ip.is_loopback() {
            Vec::new()
        } else {
            vec![SocketAddr::new(ip, port)]
        });
    }
    Ok((clean, port)
        .to_socket_addrs()?
        .filter(|addr| !addr.ip().is_loopback())
        .collect())
}

fn connect_direct_bypass(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs = resolve_direct_bypass_addrs(host, port)?;
    if addrs.is_empty() {
        return Err(io::Error::new(
            ErrorKind::AddrNotAvailable,
            "no eligible target address",
        ));
    }
    let deadline = Instant::now() + DIRECT_OPEN_BUDGET;
    let mut last_err = None;
    for (idx, addr) in addrs.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let left = (addrs.len() - idx) as u32;
        let budget = (remaining / left).max(Duration::from_millis(500)).min(remaining);
        match TcpStream::connect_timeout(addr, budget) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(ErrorKind::TimedOut, "connect budget exhausted")))
}

fn serve_paid_direct<T: crate::group::TunnelClient + Send + 'static>(
    client: &mut T,
    clone: fn(&T) -> io::Result<T>,
    read_timeout: fn(&T, Option<Duration>) -> io::Result<()>,
    write_timeout: fn(&T, Option<Duration>) -> io::Result<()>,
    host: &str,
    port: u16,
    http: Option<&[u8]>,
) -> io::Result<()> {
    let mut upstream = match connect_direct_bypass(host, port) {
        Ok(stream) => stream,
        Err(error) => {
            crate::dns_forwarder::log_proxy(&format!("PAID direct {host}:{port}: {error}"));
            let _ = client.write_all(RESP_BAD_GATEWAY);
            return Ok(());
        }
    };
    let write_res = match http {
        None => client.write_all(RESP_ESTABLISHED),
        Some(head) => upstream.write_all(head),
    };
    if let Err(error) = write_res {
        crate::dns_forwarder::log_proxy(&format!("PAID direct {host}:{port}: {error}"));
        let _ = client.write_all(RESP_BAD_GATEWAY);
        return Ok(());
    }
    read_timeout(client, None).ok();
    write_timeout(client, None).ok();
    upstream.set_read_timeout(None).ok();
    upstream.set_write_timeout(None).ok();

    let mut client_r = clone(client)?;
    let mut upstream_w = upstream.try_clone()?;
    let up = thread::spawn(move || {
        let moved = io::copy(&mut client_r, &mut upstream_w);
        match moved {
            Ok(_) => {
                upstream_w.shutdown(Shutdown::Write).ok();
            }
            Err(_) => {
                upstream_w.shutdown(Shutdown::Both).ok();
            }
        }
    });
    io::copy(&mut upstream, client).ok();
    client.shutdown(Shutdown::Write).ok();
    thread::sleep(PUMP_MAX_SLEEP);
    client.shutdown(Shutdown::Both).ok();
    up.join().ok();
    Ok(())
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn forward_paid(
    mut client: TcpStream,
    host: &str,
    port: u16,
    http: Option<&[u8]>,
    app: Option<crate::paid::PaidApp>,
    active: &[crate::paid::PaidApp],
) {
    #[cfg(windows)]
    if !crate::paid_windows::kill_switch_configured(active) {
        client.write_all(RESP_BAD_GATEWAY).ok();
        return;
    }
    #[cfg(not(windows))]
    let _ = active;
    client.set_read_timeout(None).ok();
    if should_bypass_paid_direct(host, port) {
        let _ = serve_paid_direct(
            &mut client,
            TcpStream::try_clone,
            TcpStream::set_read_timeout,
            TcpStream::set_write_timeout,
            host,
            port,
            http,
        );
        return;
    }
    if let Ok(peer) = client.try_clone() {
        if let Err(error) = crate::paid::serve(peer, host, port, http, || {
            cfg!(test) || app.map_or_else(crate::paid::enabled, crate::paid::is_app_active)
        }) {
            log_paid_error(&error);
            client.write_all(RESP_BAD_GATEWAY).ok();
        }
    } else {
        client.write_all(RESP_BAD_GATEWAY).ok();
    }
}

fn serve(mut client: TcpStream, _if_index: u32) {
    client.set_read_timeout(Some(REQUEST_IDLE)).ok();
    let (host, port) = match read_request(&mut client, false) {
        Request::Connect(host, port) => (host, port),
        Request::Http(_, _, _) | Request::Malformed => {
            client.write_all(RESP_NOT_ALLOWED).ok();
            return;
        }
        Request::Gone => return,
    };
    let active = crate::paid::active_apps();
    let app = detect_paid_app(&client, &active);
    if app.is_some_and(|app| app.is_browser() && active.contains(&app)) {
        client.write_all(RESP_BAD_GATEWAY).ok();
        return;
    }
    if let Some(paid_app) = should_route_free_port_to_paid(app, &active) {
        forward_paid(client, &host, port, None, Some(paid_app), &active);
        return;
    }
    serve_free_connect(client, &host, port);
}

/// The Linux web app owns this short-lived listener. Do not classify all Chrome
/// processes as Gemini or change routing for clients of the normal FREE port.
#[cfg(target_os = "linux")]
pub(crate) fn serve_gemini_free(mut client: TcpStream, session: &crate::gemini_linux::FreeSession) {
    client.set_read_timeout(Some(REQUEST_IDLE)).ok();
    let host = match read_request(&mut client, false) {
        Request::Connect(host, 443) if gemini_origin(&host) => host.trim_end_matches('.').to_ascii_lowercase(),
        Request::Gone => return,
        _ => {
            client.write_all(RESP_NOT_ALLOWED).ok();
            return;
        }
    };
    serve_gemini_free_host(client, host, session);
}

/// A regular Chrome profile shares its network stack with unrelated tabs.
/// Enforce the PAC's narrower host list independently at the loopback listener.
#[cfg(target_os = "linux")]
pub(crate) fn serve_gemini_tab(
    mut client: TcpStream,
    free: Option<&crate::gemini_linux::FreeSession>,
) -> io::Result<()> {
    client.set_read_timeout(Some(REQUEST_IDLE))?;
    client.set_write_timeout(Some(REQUEST_IDLE))?;
    let host = match read_request(&mut client, false) {
        Request::Connect(host, 443) => crate::gemini_linux::tab::destination(&host),
        Request::Gone => return Ok(()),
        _ => None,
    };
    let Some(host) = host else {
        return client.write_all(RESP_NOT_ALLOWED);
    };
    client.set_read_timeout(None)?;
    client.set_write_timeout(None)?;
    match free {
        Some(session) => serve_gemini_free_host(client, host.to_string(), session),
        None => {
            if crate::paid::serve(client.try_clone()?, host, 443, None, || true).is_err() {
                client.write_all(RESP_BAD_GATEWAY)?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn serve_gemini_free_host(
    mut client: TcpStream,
    host: String,
    session: &crate::gemini_linux::FreeSession,
) {
    client.set_read_timeout(None).ok();
    if let Some(bridge) = session.windows() {
        // This is an explicit FREE route. Never silently use a different
        // network when the user's Windows proxy or WSL interop is unavailable.
        if bridge.forward(&client, &host).is_err() {
            client.write_all(RESP_BAD_GATEWAY).ok();
        }
        return;
    }
    if upstream::available() {
        client = match open_own_proxy(client, &host, 443) {
            Ok(()) => return,
            Err(client) => client,
        };
    }
    if crate::settings::group_proxy_enabled() {
        // A configured group must carry the session and its sign-in together.
        if let Err(mut client) = crate::group::tunnel(client, &host, true) {
            client.write_all(RESP_BAD_GATEWAY).ok();
        }
        return;
    }
    if is_gate_host(&host) {
        // These three names may resolve to our own loopback listeners.
        serve_free_connect(client, &host, 443);
        return;
    }
    if host == crate::gemini_linux::STATIC_HOST {
        while session.asset().is_none() && session.warming() {
            thread::sleep(Duration::from_millis(50));
        }
        if let Some(ip) = session.asset() {
            if let Ok(stream) = crate::net::connect((ip, 443).into(), DIRECT_OPEN_BUDGET, 0) {
                if client.write_all(RESP_ESTABLISHED).is_ok() {
                    splice(client, stream);
                }
                return;
            }
            session.asset_failed(ip);
        }
    } else if is_gemini_web_host(&host) {
        while !direct_usable(&host) && session.warming() {
            thread::sleep(Duration::from_millis(50));
        }
        if direct_usable(&host) {
            client = match try_direct(client, &host, 443) {
                Ok(()) => return,
                Err(client) => client,
            };
        }
    }
    // A normal web origin can be reached over the user's network even if no
    // DNS provider substitutes it. This is FREE only, never a PAID fallback.
    tunnel(client, &host, 443);
}

#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn gemini_origin(host: &str) -> bool {
    let h = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if h.len() > 253 || !h.split('.').all(|label| {
        (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    }) {
        return false;
    }
    is_google_domain(&h)
        || is_gemini_web_host(&h)
        || ["recaptcha.net", "ytimg.com", "googlevideo.com", "youtube.com", "ggpht.com"]
            .iter()
            .any(|suffix| h == *suffix || h.ends_with(&format!(".{suffix}")))
}

fn serve_free_connect(mut client: TcpStream, host: &str, port: u16) {
    if port == 443
        && free_gemini_active()
        && (is_google_domain(host) || is_gemini_web_host(host))
        && is_gemini_desktop_client(&client)
    {
        // Respect D50: Own proxy always outranks Group when configured and usable.
        client = match try_own_proxy(client, host, port) {
            Ok(()) => return,
            Err(returned) => returned,
        };
        if crate::group::get_active_key().is_some() && !crate::group::key_rejected() {
            // Keep the Google page, sign-in and assets on the same egress.
            if let Err(mut client) = crate::group::tunnel(client, host, true) {
                crate::dns_forwarder::log_proxy(&format!(
                    "Gemini FREE: маршрут группы недоступен для {host}"
                ));
                client.write_all(RESP_BAD_GATEWAY).ok();
            }
            return;
        }
    }

    if port == 443 && is_antigravity_support_host(host) {
        let mut c = match try_own_proxy(client, host, port) {
            Ok(()) => return,
            Err(returned) => returned,
        };
        if crate::settings::group_proxy_enabled() {
            c = match crate::group::tunnel(c, host, false) {
                Ok(()) => return,
                Err(returned) => {
                    crate::dns_forwarder::log_proxy(&format!(
                        "Antigravity FREE: маршрут группы недоступен для {host} — пробуем напрямую"
                    ));
                    returned
                }
            };
        }
        c.set_read_timeout(None).ok();
        match connect_bounded(host, port, TUNNEL_OPEN_BUDGET) {
            Ok(upstream) => {
                if c.write_all(RESP_ESTABLISHED).is_ok() {
                    splice(c, upstream);
                }
            }
            Err(err) => {
                crate::dns_forwarder::log_proxy(&format!(
                    "Antigravity FREE: прямой туннель к {host}:{port} не открылся: {err}"
                ));
                c.write_all(RESP_BAD_GATEWAY).ok();
            }
        }
        return;
    }

    if port == 443
        && !is_free_routed_host(host)
        && is_google_domain(host)
        && crate::settings::group_proxy_enabled()
        && is_antigravity_group_client(&client)
    {
        // Let a newly allowed Google host use the group without a client update.
        // Hosts that the group still declines keep their ordinary direct route.
        client = match crate::group::tunnel(client, host, false) {
            Ok(()) => return,
            Err(client) => client,
        };
    }

    // Four routes for a gate host, each handing the client back untouched if it
    // cannot serve it, in the order the route table puts them (routes.rs):
    //
    //   - the user's own proxy, when they gave us one, always first. They typed
    //     it in by hand, it is theirs rather than a third party we chose for
    //     them, and silently overriding what somebody configured is not a speed
    //     optimisation.
    //   - the rest by measured speed: a plain direct tunnel to the address the
    //     DNS layer substituted (0.28 s when last measured), a built-in exit -
    //     somebody else's CONNECT proxy in a permitted region, which lifts the
    //     gate outright (S25) - and the relay, cert-free but revocable.
    //
    // The table, not a fixed ladder, because the ladder was a guess about speed
    // that the measurements contradicted (kb/rivals.md Fact 3); and a route
    // that just carried a region 400 goes to the back (ls_log). Nothing is
    // decided before `200 Connection Established` goes out, so falling from
    // one to the next costs the client nothing (I35), and a tunnel already
    // open keeps its route whatever the table says next.
    if port == 443 && is_free_routed_host(host) {
        let _gate = routes::begin_gate_connection(&client, host);
        serve_gate(client, host, port);
        return;
    }

    if port == 443
        && (is_gemini_proxy_host(host)
            || (free_gemini_active() && is_google_domain(host) && is_gemini_desktop_client(&client)))
    {
        let mut c = client;
        c = match try_own_proxy(c, host, port) {
            Ok(()) => return,
            Err(returned) => returned,
        };
        c = match try_group(c, host, port) {
            Ok(()) => return,
            Err(returned) => returned,
        };
        c.set_read_timeout(None).ok();
        tunnel(c, host, port);
        return;
    }

    // Everything that is not a gate host is a plain direct tunnel - including
    // every other `*.googleapis.com` (e.g. `storage.googleapis.com`, which the
    // Desktop app loads at startup). The proxy terminates no TLS and holds no CA:
    // MITMing those hosts with a certificate no client trusts is exactly what
    // black-screened the Desktop app with `BadCertificate`. The gate hosts are
    // reached cert-free through the routes above; nothing here needs a CA.
    client.set_read_timeout(None).ok();
    tunnel(client, host, port);
}

/// The most one gate connection may spend walking routes that fail to open.
/// A client that came in through the loopback door is already in its TLS
/// handshake timer (10 s in Go) while this runs; past this the connection is
/// given up, and the routes that failed on it have stepped aside
/// (`routes::stumble`), so the client's retry goes straight to one that opens.
const GATE_OPEN_BUDGET: Duration = Duration::from_secs(12);

/// Walks the route table for one gate connection.
fn serve_gate(client: TcpStream, host: &str, port: u16) {
    let started = Instant::now();
    let mut client = client;
    let mut tried_direct = false;
    let mut tried: Vec<&'static str> = Vec::new();
    for kind in routes::order(|k| route_usable(k, host)) {
        if started.elapsed() >= GATE_OPEN_BUDGET {
            break;
        }
        let attempt = match kind {
            routes::Kind::Own => try_own_proxy(client, host, port),
            routes::Kind::Group => try_group(client, host, port),
            routes::Kind::Exits => try_builtin_exit(client, host, port),
            routes::Kind::Relay => try_relay_route(client, host, port),
            routes::Kind::Direct => {
                tried_direct = true;
                try_direct(client, host, port)
            }
            routes::Kind::Vpn => try_vpn(client, host, port),
        };
        client = match attempt {
            Ok(()) => return,
            // Failed before any `200`: not the gate, just a route that would not
            // open. Out of the way of the next few connections.
            Err(returned) => {
                tried.push(kind.label());
                routes::stumble(kind);
                returned
            }
        };
    }
    // Every route refused. Where the direct route was left out of the table (a
    // passthrough answer, or benched), it is tried anyway as the last resort -
    // a genuine Google address that answers 400 still beats a client with no
    // status line at all, and the refusal it earns is what the watch learns
    // from. Through the relay's pool, never the system resolver: with the
    // loopback listener up, that one answers with our own address.
    if !tried_direct && started.elapsed() < GATE_OPEN_BUDGET {
        client.set_read_timeout(None).ok();
        if let Ok(upstream) = connect_gate_direct(host, port, DIRECT_OPEN_BUDGET) {
            if client.write_all(RESP_ESTABLISHED).is_ok() {
                routes::note_used(routes::Kind::Direct);
                splice(client, upstream);
            }
            return;
        }
        tried.push("напрямую (резерв)");
    }
    let tried_text = if tried.is_empty() {
        "нет доступных маршрутов".to_string()
    } else {
        tried.join(", ")
    };
    let vpn_state = match vpn_exit() {
        Some(true) => "ok",
        Some(false) => "blocked",
        None => "unknown",
    };
    crate::dns_forwarder::log_proxy(&format!(
        "gate {host}: 502 — ни один маршрут не открылся (пробовали: {tried_text}; tunnel={}, vpn_exit={vpn_state})",
        crate::net::tunnel_up()
    ));
    client.write_all(RESP_BAD_GATEWAY).ok();
}

/// Whether the proxy's listener is bound. The loopback listener hands its
/// connections to this one, so it is only worth answering DNS with a loopback
/// address while both are up.
static PROXY_BOUND: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static PAID_BOUND: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn bound() -> bool {
    PROXY_BOUND.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn paid_bound() -> bool {
    PAID_BOUND.load(std::sync::atomic::Ordering::Relaxed)
}

/// How long a taken port is given to come free, and how often it is retried.
/// Fifteen seconds: long enough for somebody's ephemeral socket to close, short
/// enough that a permanently reserved port is reported while the user is still
/// looking at the menu.
const BIND_TRIES: u32 = 6;
const BIND_RETRY_WAIT: Duration = Duration::from_secs(3);

/// Takes the fixed port, retrying while something else holds it.
///
/// 53129 is inside Windows' **default dynamic port range** (49152-65535), so it
/// can be sitting in somebody's ephemeral client socket at the moment the relay
/// starts - a race that resolves itself in seconds. It can also be inside a range
/// Hyper-V/WSL/Docker has reserved (`netsh int ipv4 show excludedportrange`),
/// which never resolves; the retries cost 15 s and the log line then says which
/// of the two it was. Either way the caller must not claim the route: without a
/// listener the `HTTPS_PROXY` naming it breaks the machine's proxy-aware traffic
/// (G31), which is why the variable is only set once this has succeeded.
///
/// Since `2.15.0_2` a port that cannot be had is diagnosed (`portcheck`) and,
/// unless the refusal is security software's (which follows this program to any
/// port), the proxy moves to one outside the dynamic range and records it
/// (`adopt`), so the variable written after it names the port that answers.
fn bind_listener() -> Result<TcpListener, crate::gate::Blocker> {
    bind_from_slot(port(), &FALLBACK_PORTS, "proxy", adopt)
}

#[cfg(test)]
fn bind_from(first: u16, fallbacks: &[u16]) -> Result<TcpListener, crate::gate::Blocker> {
    bind_from_slot(first, fallbacks, "proxy", adopt)
}

fn bind_from_slot(
    first: u16,
    fallbacks: &[u16],
    blocker_what: &str,
    adopt_fn: fn(u16),
) -> Result<TcpListener, crate::gate::Blocker> {
    let mut failed: Option<(std::io::Error, crate::portcheck::Cause)> = None;
    for attempt in 0..BIND_TRIES {
        match TcpListener::bind(addr_at(first)) {
            Ok(listener) => {
                if attempt > 0 {
                    crate::dns_forwarder::log_proxy(&format!(
                        "порт {} освободился с {}-й попытки",
                        first,
                        attempt + 1
                    ));
                }
                adopt_fn(first);
                return Ok(listener);
            }
            Err(e) => {
                // Looked at once: which of the causes it is does not change
                // between tries, and the look costs a `netsh`.
                let cause = match failed.take() {
                    Some((_, cause)) => cause,
                    None => crate::portcheck::diagnose(addr_at(first), &e),
                };
                // A reservation or another program's listener does not go away
                // in fifteen seconds; a borrowed ephemeral port does.
                let lasting = matches!(
                    cause,
                    crate::portcheck::Cause::Reserved | crate::portcheck::Cause::Held(_)
                );
                failed = Some((e, cause));
                if lasting {
                    break;
                }
                if attempt + 1 < BIND_TRIES {
                    thread::sleep(BIND_RETRY_WAIT);
                }
            }
        }
    }
    let Some((err, cause)) = failed else {
        unreachable!("BIND_TRIES is not zero")
    };
    if cause.another_port_helps() {
        for other in fallbacks.iter().copied().filter(|p| *p != first) {
            if let Ok(listener) = TcpListener::bind(addr_at(other)) {
                crate::dns_forwarder::log_proxy(&format!(
                    "порт {} недоступен ({}) — локальный прокси перенесён на {}",
                    first, err, other
                ));
                adopt_fn(other);
                return Ok(listener);
            }
        }
    }
    Err(cause.blocker(blocker_what, addr_at(first), &err))
}

/// How often a listener that could not be bound is tried again. A user who adds
/// the antivirus exception or closes the program holding the port gets the
/// bypass back within a minute, without a restart (P53).
pub const REBIND_EVERY: Duration = Duration::from_secs(60);

fn reclassify_wfp_blocker(blocker: &mut crate::gate::Blocker) {
    #[cfg(windows)]
    {
        if blocker.cause != "denied" {
            return;
        }
        let Some(port) = blocker
            .addr
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
        else {
            return;
        };
        match crate::paid_windows::diagnose_wfp_listener_block(port) {
            crate::paid_windows::WfpBlockDiagnosis::StaleAppId => {
                blocker.cause = "wfp_stale".to_string();
            }
            crate::paid_windows::WfpBlockDiagnosis::LegacyPolicyOnPort => {
                blocker.cause = "wfp_or_denied".to_string();
            }
            crate::paid_windows::WfpBlockDiagnosis::None => {}
        }
    }
    #[cfg(not(windows))]
    let _ = blocker;
}

fn blocker_cause_text(cause: &str, by: &str) -> String {
    match cause {
        "held" if !by.is_empty() => format!("порт занят программой {by}"),
        "held" => "порт занят другой программой".to_string(),
        "reserved" => "порт зарезервирован Windows".to_string(),
        "denied" => "доступ запрещён — антивирус или файрвол".to_string(),
        "wfp_stale" => "устарели правила PAID (сменился том Windows) — нажмите «Починить»".to_string(),
        "wfp_or_denied" => "доступ запрещён правилами PAID (WFP) или антивирусом — нажмите «Починить»".to_string(),
        _ => "причина не определена".to_string(),
    }
}

/// Runs the proxy until the process ends. Never returns while the socket holds;
/// while it cannot be had, says why (`gate::set_blocker`) and keeps trying.
pub fn run(if_index: u32) -> Result<(), String> {
    let mut said: Option<crate::gate::Blocker> = None;
    let listener = loop {
        match bind_listener() {
            Ok(listener) => {
                if said.is_some() {
                    crate::dns_forwarder::log_proxy(&format!(
                        "локальный прокси поднялся на порту {}",
                        port()
                    ));
                    crate::gate::set_blocker("proxy", None);
                }
                break listener;
            }
            Err(mut blocker) => {
                reclassify_wfp_blocker(&mut blocker);
                // Logged when the reason changes, not every minute.
                if said.as_ref() != Some(&blocker) {
                    crate::dns_forwarder::log_proxy(&format!(
                        "not started: не занять {} — {} ({})",
                        blocker.addr,
                        blocker.error,
                        blocker_cause_text(&blocker.cause, &blocker.by)
                    ));
                    said = Some(blocker.clone());
                }
                // Written every try, not only on a change: the record is dropped
                // as stale after `gate::STALE_AFTER`, and on Linux this is the
                // only thing that writes it - the card would go while the
                // problem stayed.
                crate::gate::set_blocker("proxy", Some(blocker));
                thread::sleep(REBIND_EVERY);
            }
        }
    };
    PROXY_BOUND.store(true, std::sync::atomic::Ordering::Relaxed);
    // Costs a loopback socket and nothing else: no key is generated, nothing is
    // put in a trust store, and a client that never points at this port never
    // notices it is here.

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        thread::spawn(move || serve(stream, if_index));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn run_paid() -> Result<(), String> {
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};

    fn listen() -> io::Result<(UnixListener, File)> {
        let uid = unsafe { libc::geteuid() };
        let dir = crate::paid_linux::runtime_dir()?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join("agunlocker-paid.lock"))?;
        if !lock.metadata()?.is_file() {
            return Err(io::Error::new(ErrorKind::InvalidData, "invalid PAID socket lock"));
        }
        lock.try_lock().map_err(io::Error::from)?;
        let path = dir.join("agunlocker-paid.sock");
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_socket() && metadata.uid() == uid => {
                match UnixStream::connect(&path) {
                    Ok(_) => {
                        return Err(io::Error::new(
                            ErrorKind::AddrInUse,
                            "PAID socket is already listening",
                        ))
                    }
                    Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                        std::fs::remove_file(&path)?;
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(_) => {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    "PAID socket path is occupied",
                ))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok((UnixListener::bind(path)?, lock))
    }

    fn serve(mut client: UnixStream) -> io::Result<()> {
        serve_paid_linux(
            &mut client,
            UnixStream::try_clone,
            UnixStream::set_read_timeout,
            UnixStream::set_write_timeout,
        )
    }

    let (listener, _lock) = listen().map_err(|error| error.to_string())?;
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                thread::spawn(move || {
                    if let Err(error) = serve(stream) {
                        if !matches!(error.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset) {
                            crate::dns_forwarder::log_proxy(&format!("PAID Unix socket: {error}"));
                        }
                    }
                });
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn serve_paid_linux<T: crate::group::TunnelClient + Send + 'static>(
    client: &mut T,
    clone: fn(&T) -> io::Result<T>,
    read_timeout: fn(&T, Option<Duration>) -> io::Result<()>,
    write_timeout: fn(&T, Option<Duration>) -> io::Result<()>,
) -> io::Result<()> {
    read_timeout(client, Some(REQUEST_IDLE))?;
    write_timeout(client, Some(REQUEST_IDLE))?;
    let (host, port, http) = match read_request(client, true) {
        Request::Connect(host, port) => (host, port, None),
        Request::Http(host, port, head) => (host, port, Some(head)),
        Request::Malformed => return client.write_all(RESP_NOT_ALLOWED),
        Request::Gone => return Ok(()),
    };
    read_timeout(client, None)?;
    if should_bypass_paid_direct(&host, port) {
        return serve_paid_direct(
            client,
            clone,
            read_timeout,
            write_timeout,
            &host,
            port,
            http.as_deref(),
        );
    }
    if let Err(error) = crate::paid::serve(clone(client)?, &host, port, http.as_deref(), || true) {
        log_paid_error(&error);
        client.write_all(RESP_BAD_GATEWAY)?;
    }
    Ok(())
}

/// The gateway and telemetry refusal paths already record their own diagnostics.
pub(crate) fn log_paid_error(error: &str) {
    if !error.starts_with("PAID отказ") && !error.starts_with("Телеметрия заблокирована") {
        crate::dns_forwarder::log_proxy(error);
    }
}

/// Runs the dedicated PAID loopback proxy on `paid_port()` (default 53130).
#[cfg(not(target_os = "linux"))]
pub fn run_paid() -> Result<(), String> {
    let mut said: Option<crate::gate::Blocker> = None;
    let listener = loop {
        #[cfg(windows)]
        let reserved_port = crate::paid_windows::protected_paid_port()
            .or_else(|| crate::paid::enabled().then(paid_port));
        #[cfg(not(windows))]
        let reserved_port: Option<u16> = None;
        // The persistent WFP rules and client settings point at the same socket.
        let fallbacks: &[u16] = if reserved_port.is_some() {
            &[]
        } else {
            &PAID_FALLBACK_PORTS
        };
        match bind_from_slot(
            reserved_port.unwrap_or_else(paid_port),
            fallbacks,
            "paid_proxy",
            adopt_paid,
        ) {
            Ok(listener) => {
                if said.is_some() {
                    crate::dns_forwarder::log_proxy(&format!(
                        "локальный прокси PAID поднялся на порту {}",
                        paid_port()
                    ));
                    crate::gate::set_blocker("paid_proxy", None);
                }
                break listener;
            }
            Err(mut blocker) => {
                reclassify_wfp_blocker(&mut blocker);
                let wait = if reserved_port.is_some() && blocker.cause == "held" {
                    Duration::from_secs(3)
                } else {
                    REBIND_EVERY
                };
                if said.as_ref() != Some(&blocker) {
                    crate::dns_forwarder::log_proxy(&format!(
                        "paid proxy not started: не занять {} — {} ({})",
                        blocker.addr,
                        blocker.error,
                        blocker_cause_text(&blocker.cause, &blocker.by)
                    ));
                    said = Some(blocker.clone());
                }
                crate::gate::set_blocker("paid_proxy", Some(blocker));
                thread::sleep(wait);
            }
        }
    };
    PAID_BOUND.store(true, std::sync::atomic::Ordering::Relaxed);
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        thread::spawn(move || serve_paid(stream));
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn is_antigravity_cli_client(image: &std::path::Path) -> bool {
    let Some(name) = image.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !name.eq_ignore_ascii_case("agy.exe") {
        return false;
    }
    let norm = image.to_string_lossy().to_ascii_lowercase();
    !norm.contains("\\.gemini\\bin\\")
}

#[cfg(windows)]
pub(crate) fn is_desktop_proxy_client(image: &std::path::Path) -> bool {
    let Some(name) = image.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some(parent) = image.parent() else {
        return false;
    };
    if name.eq_ignore_ascii_case("Antigravity.exe") {
        return parent.join("resources/bin/language_server.exe").is_file()
            && crate::install_label(parent) == "Antigravity 2.0";
    }
    let name = name.to_ascii_lowercase();
    name.starts_with("language_server")
        && name.ends_with(".exe")
        && parent.file_name().is_some_and(|name| name.eq_ignore_ascii_case("bin"))
        && parent
            .parent()
            .and_then(std::path::Path::file_name)
            .is_some_and(|name| name.eq_ignore_ascii_case("resources"))
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PaidClientDecision {
    Allow(crate::paid::PaidApp),
    FreeFallback,
    Deny,
}

#[cfg(windows)]
fn authorize_paid_pid_with<F>(
    pid: u32,
    active: &[crate::paid::PaidApp],
    mut lookup: F,
) -> PaidClientDecision
where
    F: FnMut(u32) -> Option<(PathBuf, Option<u32>, Option<u64>)>,
{
    use crate::paid::PaidApp::{AntigravityCli, AntigravityDesktop};
    if active.iter().all(|a| a.is_browser()) {
        return PaidClientDecision::Deny;
    }
    let Some((image, parent_pid, created)) = lookup(pid) else {
        return PaidClientDecision::Deny;
    };
    match classify_paid_image(&image, active) {
        Some(app) if app.is_browser() => return PaidClientDecision::Deny,
        Some(app) if active.contains(&app) => return PaidClientDecision::Allow(app),
        Some(AntigravityDesktop | AntigravityCli) => return PaidClientDecision::FreeFallback,
        Some(_) => return PaidClientDecision::Deny,
        None => {}
    }

    const MAX_ANCESTOR_DEPTH: usize = 12;
    let mut visited = std::collections::HashSet::new();
    visited.insert(pid);
    let mut next_pid = parent_pid;
    let mut child_created = created;
    for _ in 0..MAX_ANCESTOR_DEPTH {
        let Some(ppid) = next_pid.filter(|&p| p != 0) else {
            break;
        };
        if !visited.insert(ppid) {
            break;
        }
        let Some((p_image, p_parent, p_created)) = lookup(ppid) else {
            break;
        };
        if let (Some(pc), Some(cc)) = (p_created, child_created) {
            if pc > cc {
                break;
            }
        }
        match classify_paid_image(&p_image, active) {
            Some(app) if app.is_browser() => return PaidClientDecision::Deny,
            Some(app) if active.contains(&app) => return PaidClientDecision::Allow(app),
            Some(_) => return PaidClientDecision::Deny,
            None => {
                next_pid = p_parent;
                child_created = p_created;
            }
        }
    }
    PaidClientDecision::Deny
}

#[cfg(windows)]
fn authorize_paid_client(
    client: &TcpStream,
    active: &[crate::paid::PaidApp],
) -> (PaidClientDecision, Option<(u32, Option<PathBuf>)>) {
    use crate::paid::PaidApp::{AntigravityCli, AntigravityDesktop};
    let Some(pid) = crate::portcheck::client_pid(client) else {
        return (PaidClientDecision::Deny, None);
    };
    let image = crate::portcheck::process_image(pid);
    if active.iter().all(|a| a.is_browser()) {
        return (PaidClientDecision::Deny, Some((pid, image)));
    }
    let Some(ref img) = image else {
        return (PaidClientDecision::Deny, Some((pid, None)));
    };
    match classify_paid_image(img, active) {
        Some(app) if app.is_browser() => return (PaidClientDecision::Deny, Some((pid, image))),
        Some(app) if active.contains(&app) => {
            return (PaidClientDecision::Allow(app), Some((pid, image)));
        }
        Some(AntigravityDesktop | AntigravityCli) => {
            return (PaidClientDecision::FreeFallback, Some((pid, image)));
        }
        Some(_) => return (PaidClientDecision::Deny, Some((pid, image))),
        None => {}
    }

    let parents = crate::portcheck::parent_pid_map();
    let decision = authorize_paid_pid_with(pid, active, |id| {
        let img = if id == pid {
            image.clone()
        } else {
            crate::portcheck::process_image(id)
        }?;
        let ppid = parents.get(&id).copied();
        let created = crate::portcheck::process_creation_time(id);
        Some((img, ppid, created))
    });
    (decision, Some((pid, image)))
}

#[cfg(windows)]
fn log_blocked_paid_client(info: Option<(u32, Option<PathBuf>)>, host: &str, port: u16) {
    use std::collections::HashMap;
    use std::sync::Mutex;
    const BLOCKED_LOG_COOLDOWN: Duration = Duration::from_secs(60);
    const MAX_LOG_KEYS: usize = 128;
    static SEEN: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();

    let (pid_text, name, key) = match info {
        Some((pid, Some(path))) => {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            (pid.to_string(), name, normalize_windows_path(&path))
        }
        Some((pid, None)) => (pid.to_string(), "unknown".to_string(), "unknown".to_string()),
        None => ("?".to_string(), "unknown".to_string(), "unknown".to_string()),
    };

    let now = Instant::now();
    let map = SEEN.get_or_init(|| Mutex::new(HashMap::new()));
    let should_log = if let Ok(mut guard) = map.lock() {
        if let Some(prev) = guard.get(&key) {
            if now.duration_since(*prev) < BLOCKED_LOG_COOLDOWN {
                false
            } else {
                guard.insert(key, now);
                true
            }
        } else {
            if guard.len() >= MAX_LOG_KEYS {
                guard.retain(|_, ts| now.duration_since(*ts) < BLOCKED_LOG_COOLDOWN);
            }
            if guard.len() < MAX_LOG_KEYS {
                guard.insert(key, now);
            }
            true
        }
    } else {
        true
    };

    if should_log {
        crate::dns_forwarder::log_proxy(&format!(
            "PAID отказ: процесс не в списке разрешённых ({name}, pid={pid_text}) -> {host}:{port}"
        ));
    }
}

#[cfg(windows)]
fn serve_paid(mut client: TcpStream) {
    client.set_read_timeout(Some(REQUEST_IDLE)).ok();
    let (host, port, http) = match read_request(&mut client, true) {
        Request::Connect(host, port) => (host, port, None),
        Request::Http(host, port, head) => (host, port, Some(head)),
        Request::Malformed => {
            client.write_all(RESP_NOT_ALLOWED).ok();
            return;
        }
        Request::Gone => return,
    };
    let active = crate::paid::active_apps();
    let (decision, info) = authorize_paid_client(&client, &active);
    match decision {
        PaidClientDecision::Allow(app) => {
            forward_paid(client, &host, port, http.as_deref(), Some(app), &active);
        }
        PaidClientDecision::FreeFallback if http.is_none() => {
            serve_free_connect(client, &host, port);
        }
        PaidClientDecision::FreeFallback => {
            client.write_all(RESP_BAD_GATEWAY).ok();
        }
        PaidClientDecision::Deny => {
            log_blocked_paid_client(info, &host, port);
            client.write_all(RESP_BAD_GATEWAY).ok();
        }
    }
}

#[cfg(all(not(target_os = "linux"), not(windows)))]
fn serve_paid(mut client: TcpStream) {
    client.set_read_timeout(Some(REQUEST_IDLE)).ok();
    let (host, port, http) = match read_request(&mut client, true) {
        Request::Connect(host, port) => (host, port, None),
        Request::Http(host, port, head) => (host, port, Some(head)),
        Request::Malformed => {
            client.write_all(RESP_NOT_ALLOWED).ok();
            return;
        }
        Request::Gone => return,
    };
    use crate::paid::PaidApp::{
        AntigravityCli, AntigravityDesktop, ChatGptDesktop, ClaudeCode, ClaudeDesktop, CodexCli,
        CodexVscode,
    };
    // CLI and VS Code can keep the shared environment on this port after
    // Desktop opts out. The connecting process is what identifies Desktop/CLI.
    let active = crate::paid::active_apps();
    let app = detect_paid_app(&client, &active);
    let disabled_non_ag_client = matches!(
        app,
        Some(client @ (ClaudeCode | ClaudeDesktop | CodexCli | CodexVscode | ChatGptDesktop))
            if !active.contains(&client)
    );
    if active.iter().all(|a| a.is_browser()) || app.is_some_and(|a| a.is_browser()) || disabled_non_ag_client {
        client.write_all(RESP_BAD_GATEWAY).ok();
        return;
    }
    let free_fallback = matches!(app, Some(AntigravityDesktop | AntigravityCli))
        && app.is_some_and(|a| !active.contains(&a));
    if free_fallback && http.is_none() {
        serve_free_connect(client, &host, port);
        return;
    }
    if !free_fallback {
        forward_paid(client, &host, port, http.as_deref(), app, &active);
        return;
    }
    client.write_all(RESP_BAD_GATEWAY).ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_private_ipv4_host_matches_only_rfc1918() {
        for valid in ["10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.1.1"] {
            assert!(parse_private_ipv4_host(valid).is_some(), "{valid}");
        }
        for rejected in [
            "127.0.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "8.8.8.8",
            "sheets.googleapis.com",
        ] {
            assert!(parse_private_ipv4_host(rejected).is_none(), "{rejected}");
        }
    }

    #[test]
    fn should_bypass_paid_direct_covers_rfc1918_and_skips_loopback_or_public() {
        assert!(should_bypass_paid_direct("10.1.2.3", 22));
        assert!(should_bypass_paid_direct("192.168.1.50", 443));
        assert!(!should_bypass_paid_direct("127.0.0.1", 443));
        assert!(!should_bypass_paid_direct("::1", 443));
        assert!(!should_bypass_paid_direct("daily-cloudcode-pa.googleapis.com", 443));
    }

    #[test]
    fn resolve_direct_bypass_addrs_filters_loopback() {
        assert!(resolve_direct_bypass_addrs("127.0.0.1", 22).unwrap().is_empty());
        assert!(resolve_direct_bypass_addrs("::1", 22).unwrap().is_empty());
        assert!(resolve_direct_bypass_addrs("[::1]", 22).unwrap().is_empty());
        assert!(resolve_direct_bypass_addrs("localhost", 22).unwrap().is_empty());
        assert_eq!(
            resolve_direct_bypass_addrs("203.0.113.10", 22).unwrap(),
            vec![SocketAddr::from(([203, 0, 113, 10], 22))]
        );
        assert_eq!(
            resolve_direct_bypass_addrs("[2001:db8::1]", 443).unwrap(),
            vec![SocketAddr::new("2001:db8::1".parse().unwrap(), 443)]
        );
    }

    #[cfg(windows)]
    #[test]
    fn connect_addrs_preserves_address_family_order() {
        let ipv6 = TcpListener::bind("[::1]:0").unwrap();
        let ipv4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let v6 = ipv6.local_addr().unwrap();
        let v4 = ipv4.local_addr().unwrap();

        for addrs in [vec![v6, v4], vec![v4, v6]] {
            let first = addrs[0];
            let stream = connect_addrs(addrs, Duration::from_secs(2), 0).unwrap();
            assert_eq!(stream.peer_addr().unwrap(), first);
        }
    }

    #[test]
    fn paid_and_free_listener_state_cannot_select_the_other_route() {
        let file = std::env::temp_dir().join(format!("aiu-route-slot-{}.test", std::process::id()));
        let unbound = std::sync::atomic::AtomicU16::new(0);
        for port in std::iter::once(DEFAULT_PORT).chain(FALLBACK_PORTS) {
            std::fs::write(&file, port.to_string()).unwrap();
            assert!(!is_paid_port(port));
            assert_eq!(
                read_port_slot(&unbound, &file, DEFAULT_PORT, &FALLBACK_PORTS),
                port
            );
            assert_eq!(
                read_port_slot(&unbound, &file, DEFAULT_PAID_PORT, &PAID_FALLBACK_PORTS),
                DEFAULT_PAID_PORT
            );
        }
        for port in std::iter::once(DEFAULT_PAID_PORT).chain(PAID_FALLBACK_PORTS) {
            std::fs::write(&file, port.to_string()).unwrap();
            assert!(is_paid_port(port));
            assert_eq!(
                read_port_slot(&unbound, &file, DEFAULT_PAID_PORT, &PAID_FALLBACK_PORTS),
                port
            );
            assert_eq!(
                read_port_slot(&unbound, &file, DEFAULT_PORT, &FALLBACK_PORTS),
                DEFAULT_PORT
            );
        }
        std::fs::remove_file(file).unwrap();
    }

    #[test]
    fn free_port_routes_active_paid_app_to_paid() {
        use crate::paid::PaidApp::{
            AntigravityCli, AntigravityDesktop, ChatGptDesktop, ClaudeCode, ClaudeDesktop, CodexCli,
        };
        assert_eq!(
            should_route_free_port_to_paid(Some(AntigravityDesktop), &[AntigravityDesktop]),
            Some(AntigravityDesktop)
        );
        assert_eq!(
            should_route_free_port_to_paid(Some(AntigravityCli), &[AntigravityCli]),
            Some(AntigravityCli)
        );
        assert_eq!(
            should_route_free_port_to_paid(Some(ChatGptDesktop), &[ChatGptDesktop]),
            Some(ChatGptDesktop)
        );
        assert_eq!(
            should_route_free_port_to_paid(Some(ClaudeDesktop), &[ClaudeDesktop]),
            Some(ClaudeDesktop)
        );
        assert_eq!(
            should_route_free_port_to_paid(Some(ClaudeCode), &[ClaudeCode]),
            Some(ClaudeCode)
        );
        assert_eq!(
            should_route_free_port_to_paid(Some(ClaudeDesktop), &[ClaudeCode]),
            None
        );
        assert_eq!(
            should_route_free_port_to_paid(Some(AntigravityDesktop), &[CodexCli]),
            None
        );
        assert_eq!(
            should_route_free_port_to_paid(None, &[AntigravityDesktop]),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn desktop_proxy_client_matches_its_server_but_not_the_ide_or_cli() {
        use std::path::Path;
        assert!(is_desktop_proxy_client(Path::new(
            r"C:\Apps\Antigravity\Resources\bin\language_server.exe"
        )));
        assert!(!is_desktop_proxy_client(Path::new(
            r"C:\Apps\Antigravity IDE\resources\app\extensions\antigravity\bin\language_server.exe"
        )));
        assert!(!is_desktop_proxy_client(Path::new(
            r"C:\Users\User\.gemini\bin\agy.exe"
        )));
        assert!(is_antigravity_cli_client(Path::new(
            r"C:\Users\User\AppData\Local\agy\bin\agy.exe"
        )));
        assert!(!is_antigravity_cli_client(Path::new(
            r"C:\Users\User\.gemini\bin\agy.exe"
        )));
    }

    #[cfg(windows)]
    #[test]
    fn paid_client_authorization_covers_all_apps_children_and_blocks() {
        use crate::paid::PaidApp::{
            AntigravityCli, AntigravityCliWsl, AntigravityDesktop, AntigravityIde,
            AntigravityVscode, ChatGptDesktop, ClaudeCode, ClaudeDesktop, CodexCli, CodexVscode,
            GeminiDesktop,
        };
        use std::collections::HashMap;

        let all_non_browser = [
            AntigravityDesktop,
            AntigravityIde,
            AntigravityCli,
            AntigravityCliWsl,
            AntigravityVscode,
            ClaudeCode,
            ClaudeDesktop,
            CodexCli,
            CodexVscode,
            ChatGptDesktop,
            GeminiDesktop,
        ];
        let wsl_bridge = std::env::current_exe().unwrap_or_else(|_| {
            PathBuf::from(r"C:\ProgramData\AntigravityUnlocker\ag_unlocker.exe")
        });
        let codex_path = std::env::var_os("USERPROFILE")
            .map(|h| PathBuf::from(h).join(r".codex\packages\standalone\codex.exe"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Users\User\.codex\packages\standalone\codex.exe"));

        // All non-browser PaidApp variants allowed when active.
        let app_paths = [
            (
                AntigravityDesktop,
                PathBuf::from(r"C:\Apps\Antigravity\Resources\bin\language_server.exe"),
            ),
            (
                AntigravityIde,
                PathBuf::from(
                    r"C:\Apps\Antigravity IDE\resources\app\extensions\antigravity\bin\language_server.exe",
                ),
            ),
            (
                AntigravityCli,
                PathBuf::from(r"C:\Users\User\AppData\Local\agy\bin\agy.exe"),
            ),
            (AntigravityCliWsl, wsl_bridge),
            (
                AntigravityVscode,
                PathBuf::from(
                    r"C:\Users\User\.vscode\extensions\google.antigravity-1.0.0\bin\language_server.exe",
                ),
            ),
            (
                ClaudeCode,
                PathBuf::from(r"C:\Users\User\.local\bin\claude.exe"),
            ),
            (
                ClaudeDesktop,
                PathBuf::from(
                    r"C:\Program Files\WindowsApps\AnthropicPBC.Claude_1.0.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
                ),
            ),
            (CodexCli, codex_path.clone()),
            (
                CodexVscode,
                PathBuf::from(
                    r"C:\Users\User\.vscode\extensions\openai.chatgpt-26.51201.41126-win32-x64\bin\windows-x86_64\codex.exe",
                ),
            ),
            (
                CodexVscode,
                PathBuf::from(
                    r"C:\Users\User\.vscode\extensions\openai.chatgpt-26.51201.41126-win32-x64\bin\windows-x86_64\codex-code-mode-host.exe",
                ),
            ),
            (
                CodexVscode,
                PathBuf::from(
                    r"C:\Users\User\.vscode\extensions\openai.chatgpt-26.51201.41126-win32-x64\bin\windows-x86_64\codex-resources\voice\bin\codex-voice-host.exe",
                ),
            ),
            (
                ChatGptDesktop,
                PathBuf::from(
                    r"C:\Program Files\WindowsApps\OpenAI.ChatGPT-Desktop_1.0.0.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe",
                ),
            ),
            (
                GeminiDesktop,
                PathBuf::from(r"C:\Users\User\AppData\Local\Google\Gemini\Gemini.exe"),
            ),
        ];
        for (app, path) in &app_paths {
            let procs = HashMap::from([(100u32, (path.clone(), Some(10u32), Some(500u64)))]);
            assert_eq!(
                authorize_paid_pid_with(100, &all_non_browser, |pid| procs.get(&pid).cloned()),
                PaidClientDecision::Allow(*app),
                "expected Allow for {app:?} ({})",
                path.display()
            );
        }
        // CodexVscode inactive denies extension binaries.
        let vscode_codex = HashMap::from([(
            200u32,
            (
                PathBuf::from(
                    r"C:\Users\User\.vscode\extensions\openai.chatgpt-26.51201.41126-win32-x64\bin\windows-x86_64\codex.exe",
                ),
                Some(10u32),
                Some(500u64),
            ),
        )]);
        assert_eq!(
            authorize_paid_pid_with(200, &[CodexCli], |pid| vscode_codex.get(&pid).cloned()),
            PaidClientDecision::Deny
        );
        // Code.exe allowed for CodexVscode when only CodexVscode is active, denied when neither VS Code app is active.
        let code_exe = HashMap::from([(
            201u32,
            (
                PathBuf::from(r"D:\Programs\Microsoft VS Code\Code.exe"),
                Some(10u32),
                Some(500u64),
            ),
        )]);
        assert_eq!(
            authorize_paid_pid_with(201, &[CodexVscode], |pid| code_exe.get(&pid).cloned()),
            PaidClientDecision::Allow(CodexVscode)
        );
        assert_eq!(
            authorize_paid_pid_with(201, &[CodexCli], |pid| code_exe.get(&pid).cloned()),
            PaidClientDecision::Deny
        );
        // Antigravity language_server under .vscode must NOT be allowed when only CodexVscode is active.
        let ag_ls = HashMap::from([(
            202u32,
            (
                PathBuf::from(
                    r"C:\Users\User\.vscode\extensions\google.antigravity-1.0.0\bin\language_server.exe",
                ),
                Some(10u32),
                Some(500u64),
            ),
        )]);
        assert_eq!(
            authorize_paid_pid_with(202, &[CodexVscode], |pid| ag_ls.get(&pid).cloned()),
            PaidClientDecision::Deny
        );
        // npm Claude Code via node.exe when ClaudeCode is active.
        let node_proc = HashMap::from([(
            101u32,
            (
                PathBuf::from(r"C:\Program Files\nodejs\node.exe"),
                Some(10u32),
                Some(500u64),
            ),
        )]);
        assert_eq!(
            authorize_paid_pid_with(101, &[ClaudeCode], |pid| node_proc.get(&pid).cloned()),
            PaidClientDecision::Allow(ClaudeCode)
        );
        // Shared .gemini\bin\agy.exe picks AntigravityIde when only IDE is active.
        let shared_agy = HashMap::from([(
            102u32,
            (
                PathBuf::from(r"C:\Users\User\.gemini\bin\agy.exe"),
                Some(10u32),
                Some(500u64),
            ),
        )]);
        assert_eq!(
            authorize_paid_pid_with(102, &[AntigravityIde], |pid| shared_agy.get(&pid).cloned()),
            PaidClientDecision::Allow(AntigravityIde)
        );
        // Cockpit Tools helper maps to an active ChatGPT/Codex/Antigravity PAID app.
        let cockpit_proc = HashMap::from([(
            103u32,
            (
                PathBuf::from(r"C:\Users\User\AppData\Local\Cockpit Tools\cockpit-tools.exe"),
                Some(10u32),
                Some(500u64),
            ),
        )]);
        assert_eq!(
            authorize_paid_pid_with(103, &[ChatGptDesktop], |pid| cockpit_proc.get(&pid).cloned()),
            PaidClientDecision::Allow(ChatGptDesktop)
        );
        assert_eq!(
            authorize_paid_pid_with(103, &[CodexCli], |pid| cockpit_proc.get(&pid).cloned()),
            PaidClientDecision::Allow(CodexCli)
        );
        assert_eq!(
            authorize_paid_pid_with(103, &[ClaudeDesktop], |pid| cockpit_proc.get(&pid).cloned()),
            PaidClientDecision::Deny
        );

        // 2. Child & grandchild processes allowed when ancestor is an active PaidApp.
        let children = HashMap::from([
            (
                10u32,
                (
                    PathBuf::from(r"C:\Users\User\.local\bin\claude.exe"),
                    Some(1u32),
                    Some(100u64),
                ),
            ),
            (
                20u32,
                (
                    PathBuf::from(r"C:\Windows\System32\cmd.exe"),
                    Some(10u32),
                    Some(200u64),
                ),
            ),
            (
                30u32,
                (
                    PathBuf::from(r"C:\Python312\python.exe"),
                    Some(20u32),
                    Some(300u64),
                ),
            ),
            (
                40u32,
                (
                    PathBuf::from(r"C:\Apps\Antigravity IDE\Antigravity IDE.exe"),
                    Some(1u32),
                    Some(100u64),
                ),
            ),
            (
                41u32,
                (
                    PathBuf::from(r"C:\Program Files\Git\cmd\git.exe"),
                    Some(40u32),
                    Some(200u64),
                ),
            ),
        ]);
        assert_eq!(
            authorize_paid_pid_with(30, &[ClaudeCode], |pid| children.get(&pid).cloned()),
            PaidClientDecision::Allow(ClaudeCode)
        );
        assert_eq!(
            authorize_paid_pid_with(41, &[AntigravityIde], |pid| children.get(&pid).cloned()),
            PaidClientDecision::Allow(AntigravityIde)
        );

        // 3. PID-reuse guard: parent_created > child_created is denied.
        let reused_pid = HashMap::from([
            (
                10u32,
                (
                    PathBuf::from(r"C:\Users\User\.local\bin\claude.exe"),
                    Some(1u32),
                    Some(999u64),
                ),
            ),
            (
                30u32,
                (
                    PathBuf::from(r"C:\Python312\python.exe"),
                    Some(10u32),
                    Some(300u64),
                ),
            ),
        ]);
        assert_eq!(
            authorize_paid_pid_with(30, &[ClaudeCode], |pid| reused_pid.get(&pid).cloned()),
            PaidClientDecision::Deny
        );

        // 4. Browsers denied directly and when spawned as children of an active PaidApp.
        // 5. Child of a browser spawned by an active PaidApp is also denied.
        let browser_tree = HashMap::from([
            (
                10u32,
                (
                    PathBuf::from(r"C:\Apps\Antigravity IDE\Antigravity IDE.exe"),
                    Some(1u32),
                    Some(100u64),
                ),
            ),
            (
                50u32,
                (
                    PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
                    Some(10u32),
                    Some(200u64),
                ),
            ),
            (
                51u32,
                (
                    PathBuf::from(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
                    Some(10u32),
                    Some(200u64),
                ),
            ),
            (
                52u32,
                (
                    PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
                    Some(10u32),
                    Some(200u64),
                ),
            ),
            (
                53u32,
                (
                    PathBuf::from(r"C:\Tools\helper.exe"),
                    Some(50u32),
                    Some(300u64),
                ),
            ),
        ]);
        for browser_pid in [50u32, 51u32, 52u32, 53u32] {
            assert_eq!(
                authorize_paid_pid_with(browser_pid, &[AntigravityIde], |pid| {
                    browser_tree.get(&pid).cloned()
                }),
                PaidClientDecision::Deny
            );
        }

        // 6. Disabled known PaidApp and its children are denied.
        let disabled_tree = HashMap::from([
            (
                60u32,
                (
                    PathBuf::from(
                        r"C:\Program Files\WindowsApps\AnthropicPBC.Claude_1.0.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
                    ),
                    Some(1u32),
                    Some(100u64),
                ),
            ),
            (
                61u32,
                (
                    PathBuf::from(r"C:\Python312\python.exe"),
                    Some(60u32),
                    Some(200u64),
                ),
            ),
        ]);
        assert_eq!(
            authorize_paid_pid_with(60, &[CodexCli], |pid| disabled_tree.get(&pid).cloned()),
            PaidClientDecision::Deny
        );
        assert_eq!(
            authorize_paid_pid_with(61, &[CodexCli], |pid| disabled_tree.get(&pid).cloned()),
            PaidClientDecision::Deny
        );

        // 7. Disabled AntigravityDesktop / AntigravityCli returns FreeFallback.
        let disabled_ag = HashMap::from([
            (
                70u32,
                (
                    PathBuf::from(r"C:\Apps\Antigravity\Resources\bin\language_server.exe"),
                    Some(1u32),
                    Some(100u64),
                ),
            ),
            (
                71u32,
                (
                    PathBuf::from(r"C:\Users\User\AppData\Local\agy\bin\agy.exe"),
                    Some(1u32),
                    Some(100u64),
                ),
            ),
        ]);
        assert_eq!(
            authorize_paid_pid_with(70, &[CodexCli], |pid| disabled_ag.get(&pid).cloned()),
            PaidClientDecision::FreeFallback
        );
        assert_eq!(
            authorize_paid_pid_with(71, &[CodexCli], |pid| disabled_ag.get(&pid).cloned()),
            PaidClientDecision::FreeFallback
        );

        // 8. Unrelated third-party apps under explorer.exe are denied.
        let third_party = HashMap::from([
            (
                1u32,
                (
                    PathBuf::from(r"C:\Windows\explorer.exe"),
                    Some(0u32),
                    Some(50u64),
                ),
            ),
            (
                80u32,
                (
                    PathBuf::from(r"C:\Users\User\AppData\Roaming\Telegram Desktop\Telegram.exe"),
                    Some(1u32),
                    Some(100u64),
                ),
            ),
            (
                81u32,
                (
                    PathBuf::from(r"C:\Windows\System32\curl.exe"),
                    Some(1u32),
                    Some(100u64),
                ),
            ),
        ]);
        assert_eq!(
            authorize_paid_pid_with(80, &all_non_browser, |pid| third_party.get(&pid).cloned()),
            PaidClientDecision::Deny
        );
        assert_eq!(
            authorize_paid_pid_with(81, &all_non_browser, |pid| third_party.get(&pid).cloned()),
            PaidClientDecision::Deny
        );

        // 9. Parent-PID cycle terminates safely and returns Deny.
        let cyclic = HashMap::from([
            (
                90u32,
                (
                    PathBuf::from(r"C:\Tools\a.exe"),
                    Some(91u32),
                    Some(100u64),
                ),
            ),
            (
                91u32,
                (
                    PathBuf::from(r"C:\Tools\b.exe"),
                    Some(90u32),
                    Some(100u64),
                ),
            ),
        ]);
        assert_eq!(
            authorize_paid_pid_with(90, &all_non_browser, |pid| cyclic.get(&pid).cloned()),
            PaidClientDecision::Deny
        );
    }

    /// Live: what the direct route would dial for each gate host - on Linux the
    /// provider pool's substituted address, never the system resolver's Google.
    ///
    ///     cargo test the_direct_route_dials_a_substituted_address -- --ignored --nocapture
    #[test]
    #[ignore = "needs a live network from a gated region; run with --ignored"]
    fn the_direct_route_dials_a_substituted_address() {
        for host in [
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
        ] {
            match gate_direct_addrs(host, 443) {
                Ok((addrs, pin)) => println!("{host:<36} -> {addrs:?} (pin {pin})"),
                Err(why) => println!("{host:<36} -> refused: {why}"),
            }
        }
    }

    /// The listener check must answer about the socket, and a refused connection
    /// must read as "no listener".
    ///
    /// This is the gate in front of `HTTPS_PROXY` (G31, I53). The helper it
    /// replaces returned `true` when it could not parse its own URL, i.e. it
    /// reported a dead proxy as a live one - the exact direction of error that
    /// leaves a user-wide variable pointing at nothing.
    #[test]
    fn a_socket_nobody_holds_reads_as_no_listener() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("ephemeral port");
        let addr = listener.local_addr().expect("addr");

        assert!(answers_at(addr), "a bound port must answer");
        assert!(
            wait_at(addr, Duration::from_secs(1)),
            "waiting on a bound port must return at once"
        );

        drop(listener);
        assert!(!answers_at(addr), "a closed port must not answer");
    }

    /// And it must keep looking for the whole budget rather than deciding on one
    /// probe: the port can be held for a few seconds by somebody's ephemeral
    /// socket while `bind_listener` retries it.
    #[test]
    fn waiting_for_a_listener_that_never_comes_costs_the_budget_and_says_no() {
        // Port 1, not an ephemeral one just released: the OS hands those out
        // again, and any other test in this process that binds a listener while
        // this one is waiting made it fail for a reason that has nothing to do
        // with what it tests. Nothing listens on tcpmux on Windows.
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 1));

        let budget = Duration::from_millis(600);
        let started = Instant::now();
        assert!(!wait_at(addr, budget));
        assert!(
            started.elapsed() >= budget,
            "gave up after {:?}, before the budget was spent",
            started.elapsed()
        );
    }

    /// A status line that lost its carriage returns is still valid Rust and
    /// still compiles - it just produces a response no HTTP client accepts.
    /// Written as raw byte values so no tool can normalise the test itself.
    #[test]
    fn status_lines_are_crlf_terminated() {
        for line in [RESP_ESTABLISHED, RESP_BAD_GATEWAY, RESP_NOT_ALLOWED] {
            assert_eq!(&line[line.len() - 4..], &[13u8, 10, 13, 10], "{:?}", line);
            assert!(!line[..line.len() - 4].contains(&10u8), "{:?}", line);
        }
    }

    /// A tunnel must not be closed by a budget that was only ever meant to bound
    /// the CONNECT handshake.
    ///
    /// The regression this pins: `upstream::open` left its ten-second reply budget
    /// on the socket it returned, `splice` handed that socket to `io::copy`, and a
    /// timeout reads as end-of-stream - so every tunnel through the user's own
    /// proxy or a built-in exit died at 10.3 s of silence. A pooling client
    /// reconnects on the failed reuse, which showed up as a long hang on
    /// "Authenticating" and 35 tunnels in 25 seconds in the log.
    ///
    /// Sixteen seconds of silence, comfortably past the old ten, then the tunnel
    /// is used - a live client would fail here, not at the handshake.
    ///
    ///     cargo test an_idle_tunnel_outlives_the_connect_budget -- --ignored --nocapture
    #[test]
    #[ignore = "holds a tunnel open for 16 s against a real route; needs a live network"]
    fn an_idle_tunnel_outlives_the_connect_budget() {
        use rustls::pki_types::ServerName;
        use rustls::ClientConnection;
        use std::net::TcpListener;

        const HOST: &str = "daily-cloudcode-pa.googleapis.com";
        const IDLE: Duration = Duration::from_secs(16);

        let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
        let addr = listener.local_addr().expect("addr");
        thread::spawn(move || {
            let (sock, _) = listener.accept().expect("accepted");
            serve(sock, 0);
        });

        let mut client = TcpStream::connect(addr).expect("connected");
        client
            .write_all(
                format!("CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n").as_bytes(),
            )
            .expect("sent CONNECT");
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(client.read(&mut byte).expect("reply"), 1, "proxy hung up");
            head.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&head).contains(" 200"));

        let name = ServerName::try_from(HOST).expect("name");
        let mut tls = ClientConnection::new(probe_config(), name).expect("tls");
        let mut stream = rustls::Stream::new(&mut tls, &mut client);
        // Complete the handshake before going quiet, so the silence is measured on
        // an established tunnel - which is the state a pooled connection sits in.
        stream.flush().ok();

        thread::sleep(IDLE);

        stream
            .write_all(
                format!(
                    "GET /v1internal:probe HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("the tunnel was closed under an idle client");
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).expect("no answer after idling");
        assert!(
            buf[..n].starts_with(b"HTTP/"),
            "not an HTTP answer: {:?}",
            String::from_utf8_lossy(&buf[..n])
        );
        println!(
            "tunnel survived {} s idle and still carried a request",
            IDLE.as_secs()
        );
    }

    #[test]
    fn agy_session_checks_credentials_port_and_destination_before_forwarding() {
        let auth = "Basic fixture";
        let check = |line: &str, headers: &str| {
            let input = format!("{line} HTTP/1.1\r\n{headers}\r\n\r\nnext");
            let mut reader = input.as_bytes();
            let host = read_agy_connect(&mut reader, auth);
            assert_eq!(reader, b"next");
            host
        };
        let header = "proxy-authorization: Basic fixture";
        let connect = "CONNECT cloudcode-pa.googleapis.com:443";
        assert_eq!(check(connect, header).as_deref(), Some("cloudcode-pa.googleapis.com"));
        assert!(check("CONNECT oauth2.googleapis.com:443", header).is_some());
        assert!(check(connect, "Host: cloudcode-pa.googleapis.com").is_none());
        assert!(check(connect, "Proxy-Authorization: Basic other").is_none());
        assert!(check(connect, &format!("{header}\r\n{header}")).is_none());
        assert!(check("GET http://www.googleapis.com/", header).is_none());
        assert!(check("CONNECT accounts.google.com:80", header).is_none());
        assert!(check("CONNECT cloudcode-pa.googleapis.com.example.org:443", header).is_none());
        assert!(check("CONNECT 127.0.0.1:443", header).is_none());
        assert!(check("CONNECT [::1]:443", header).is_none());
    }

    #[test]
    fn reads_the_connect_target() {
        assert_eq!(
            parse_connect(
                "CONNECT jetski-webchannel.googleapis.com:443 HTTP/1.1\r\nHost: x\r\n\r\n"
            ),
            Some(("jetski-webchannel.googleapis.com".to_string(), 443))
        );
        assert_eq!(
            parse_connect("connect example.com:8443 HTTP/1.1\r\n\r\n"),
            Some(("example.com".to_string(), 8443))
        );
        assert_eq!(
            parse_connect("CONNECT [::1]:443 HTTP/1.1\r\n\r\n"),
            Some(("::1".to_string(), 443))
        );
    }

    /// The bug the IDE actually hit. A client that opens a proxy socket and has
    /// not spoken yet must be closed in silence: answering it puts a status line
    /// where its CONNECT response belongs, and the client reports only "Proxy
    /// connection ended before receiving CONNECT response".
    #[test]
    fn a_socket_that_says_nothing_is_closed_without_an_answer() {
        use std::net::TcpListener;

        fn ask(send: Option<&'static [u8]>) -> Request {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            // A refused loopback connect must fail the test, not strand accept().
            let mut c = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
            let writer = thread::spawn(move || {
                match send {
                    Some(bytes) => {
                        c.write_all(bytes).unwrap();
                        // Held open so the read cannot end on the socket closing
                        // instead of on the request being complete.
                        thread::sleep(Duration::from_millis(200));
                    }
                    None => drop(c),
                }
            });
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let got = read_connect(&mut sock);
            writer.join().unwrap();
            got
        }

        assert_eq!(ask(None), Request::Gone);
        assert_eq!(
            ask(Some(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")),
            Request::Malformed
        );
        assert_eq!(
            ask(Some(
                b"CONNECT a.googleapis.com:443 HTTP/1.1\r\nHost: a\r\n\r\n"
            )),
            Request::Connect("a.googleapis.com".to_string(), 443)
        );
    }

    /// Anything that is not a CONNECT is refused rather than guessed at.
    #[test]
    fn a_non_connect_request_is_refused() {
        assert_eq!(parse_connect("GET / HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_connect("CONNECT nohost HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_connect("CONNECT :443 HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_connect(""), None);
    }

    #[test]
    fn a_proxy_on_this_machine_or_the_lan_is_local_and_a_public_one_is_not() {
        for h in [
            "127.0.0.1",
            "localhost",
            "192.168.1.10",
            "10.0.0.2",
            "[::1]",
            "mybox",
        ] {
            assert!(is_local_host(h), "{h}");
        }
        for h in ["proxy.example.com", "203.0.113.5", "8.8.8.8"] {
            assert!(!is_local_host(h), "{h}");
        }
        // Not a gate host, or no loopback door: the name, always.
        assert_eq!(connect_target("127.0.0.1", "example.com"), "example.com");
        if !crate::loopback::active() {
            assert_eq!(
                connect_target("127.0.0.1", "daily-cloudcode-pa.googleapis.com"),
                "daily-cloudcode-pa.googleapis.com"
            );
        }
    }

    #[test]
    fn the_proxy_url_is_loopback() {
        assert!(proxy_url().starts_with("http://127.0.0.1:"));
    }

    /// P26: a port another program listens on is left at once - no fifteen
    /// seconds of retries for a holder that will not leave - and the proxy
    /// takes the next one, which becomes the port everything names.
    /// Windows only: on Linux the proxy never moves (`another_port_helps`).
    #[cfg(windows)]
    #[test]
    fn a_held_port_moves_the_proxy_to_the_next_one_at_once() {
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let held = holder.local_addr().unwrap().port();
        let free = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let started = Instant::now();
        let got = bind_from(held, &[free]).expect("moved to the free port");
        assert_eq!(got.local_addr().unwrap().port(), free);
        assert_eq!(port(), free);
        assert!(proxy_url().ends_with(&format!(":{free}")));
        assert!(started.elapsed() < BIND_RETRY_WAIT, "retried a held port");
    }

    /// With nowhere to go the failure is reported, naming who holds the port.
    #[test]
    fn a_held_port_with_nowhere_to_go_says_who_holds_it() {
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let held = holder.local_addr().unwrap().port();
        let b = bind_from(held, &[]).err().expect("nothing to move to");
        assert_eq!(b.what, "proxy");
        if cfg!(windows) {
            assert_eq!(b.cause, "held");
        }
        assert!(b.addr.ends_with(&format!(":{held}")));
    }

    #[test]
    fn antigravity_support_host_matches_oauth_and_rejects_unrelated() {
        assert!(is_antigravity_support_host("oauth2.googleapis.com"));
        assert!(is_antigravity_support_host("WWW.GOOGLEAPIS.COM"));
        assert!(is_antigravity_support_host("Accounts.Google.Com"));
        assert!(!is_antigravity_support_host("example.com"));
        assert!(!is_antigravity_support_host("cloudcode-pa.googleapis.com"));
    }

    #[test]
    fn country_google_accounts_hosts_match_gemini_auth_and_google_domain() {
        for host in [
            "accounts.google.ru",
            "accounts.google.de",
            "accounts.google.nl",
            "accounts.google.co.uk",
            "accounts.google.com.tr",
            "Accounts.Google.Ru.",
        ] {
            assert!(is_gemini_auth_host(host), "{host} should be auth host");
            assert!(is_google_domain(host), "{host} should be google domain");
        }
        for bad in [
            "accounts.google.evil.com",
            "accounts.google.12",
            "evil.accounts.google.ru",
            "accounts.google.com.evil",
            "www.google.ru",
        ] {
            assert!(!is_gemini_auth_host(bad), "{bad} must not be auth host");
            assert!(!is_google_domain(bad), "{bad} must not be google domain");
        }
    }
}
