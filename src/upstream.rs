//! "Bring your own exit" - the user's own proxy in a permitted region.
//!
//! Everything else in this tool exists to make Google see a request from a
//! region it allows: an NRPT rule, a substituted address, a relay somebody else
//! runs. A proxy that already egresses in such a region does that directly, and
//! it was proven end to end rather than assumed - through a Dutch CONNECT proxy
//! the language server got a correct answer out of the model while our own relay
//! log stayed empty and not one DNS rule was involved (kb/dns.md).
//!
//! So if a user has one, it is the best route available and it is theirs, not a
//! third party we chose for them. It is asked for once, in menu 1, and may be
//! skipped with Enter.
//!
//! HTTP CONNECT only. That is what proxy clients in this space overwhelmingly
//! speak, it is the one protocol the rest of this file already implements for
//! the relay, and guessing wrong about SOCKS would fail in a way a user cannot
//! read. The prompt says so plainly.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::ClientConnection;

use crate::health::Health;

/// How long `open` may spend reaching a proxy and reading its answer for the
/// region check - which asks a different question from route health, runs rarely,
/// and is worth waiting out rather than repeating.
const PROBE_OPEN_BUDGET: Duration = Duration::from_secs(15);
/// The same for every path a request can take, and for the health probe that
/// stands in for one.
///
/// Much shorter, and the reason is not impatience. Falling from one route to the
/// next is free in correctness - nothing is committed before the `200` (I35) - but
/// it is not free in time, and the two were confused. A route that has not
/// answered a `CONNECT` in three seconds is not going to save this request: the
/// route below it is already there, and whether the slow one is really down is a
/// question for the warm loop, not for the person waiting. With the probe limit on
/// this path a flapping exit cost 15 s per attempt and 30 s before its second
/// failure benched it, which is most of what a long "Authenticating" was.
pub const LIVE_OPEN_BUDGET: Duration = Duration::from_secs(3);
/// Longest a probe's own request may take once the tunnel is open.
pub(crate) const PROBE_BUDGET: Duration = Duration::from_secs(20);

/// The host a probe asks for: the one the IDE actually uses, so a probe measures
/// the path a request will take rather than a neighbouring one.
const PROBE_HOST: &str = "daily-cloudcode-pa.googleapis.com";

/// One route's standing, and the only place the two reasons a route stands down
/// are kept apart (I44).
///
/// `health` is timed: a route that stopped answering is benched and the bench
/// doubles, because waiting is the right response to an outage. `bad_exit` is not
/// timed at all - a proxy that surfaces in the blocked region is useless *at that
/// exit*, and no amount of waiting moves it, only a new address does. So that
/// verdict is pinned to the address and released the moment it changes.
///
/// One of these per route, not one shared: the user's own proxy and each built-in
/// exit fail independently, and a single pair of statics would have one dead exit
/// bench every other route along with it.
pub struct Route {
    pub health: Health,
    bad_exit: Mutex<Option<String>>,
    /// How this route is named in the log - never its address. A built-in exit is
    /// private, and a log file is the one thing users paste into public chats.
    label: &'static str,
    /// Which row of the route table a probe of this route feeds. The user's own
    /// proxy has a row of its own; every built-in exit feeds the one `Exits` row,
    /// because the proxy treats the pool as a single route.
    kind: crate::routes::Kind,
}

impl Route {
    pub const fn new(label: &'static str, kind: crate::routes::Kind) -> Self {
        Route {
            health: Health::new(label),
            bad_exit: Mutex::new(None),
            label,
            kind,
        }
    }

    /// Whether this route is worth trying for the next connection: answering, and
    /// coming out somewhere Google will accept.
    pub fn usable(&self) -> bool {
        self.bad_exit().is_none() && !self.health.is_benched()
    }

    /// How this route is named in the log. Only the built-in exits ask - every
    /// other route knows its own name at the call site - so a build without them
    /// is honest about it rather than carrying a warning.
    #[cfg_attr(not(exits), allow(dead_code))]
    pub fn label(&self) -> &'static str {
        self.label
    }

    /// The exit this route was last found unusable at, while it is standing down
    /// for that reason.
    fn bad_exit(&self) -> Option<String> {
        self.bad_exit.lock().ok().and_then(|g| g.clone())
    }

    /// Records that this exit is in a blocked region, so the route stands down
    /// until the address changes. Quiet when it is the same exit as last time -
    /// this runs on a timer and would otherwise repeat itself forever.
    fn note_blocked_exit(&self, ip: &str, loc: &str) {
        let Ok(mut pinned) = self.bad_exit.lock() else {
            return;
        };
        if pinned.as_deref() == Some(ip) {
            return;
        }
        *pinned = Some(ip.to_string());
        // The country, not the address: for the user's own proxy the exit is
        // their server, and for a built-in exit it is usually the exit itself -
        // neither belongs in a log that is pasted into a public chat.
        crate::dns_forwarder::log_proxy(&format!(
            "{} выходит в {} — это заблокированный регион, маршрут отключён до смены выхода",
            self.label, loc
        ));
    }

    /// Releases the pin, because the exit moved somewhere usable.
    fn note_usable_exit(&self, _ip: &str, loc: &str) {
        let Ok(mut pinned) = self.bad_exit.lock() else {
            return;
        };
        if pinned.is_none() {
            return;
        }
        *pinned = None;
        crate::dns_forwarder::log_proxy(&format!(
            "{} теперь выходит в {} — снова используем",
            self.label, loc
        ));
    }

    /// The warm loop's whole check for one route, run on our own time and never
    /// with somebody's request (I38).
    ///
    /// `check_region` is separate because the two halves cost differently. The
    /// carry probe is one tunnel to Google; the region check is another full TLS
    /// request, and for a built-in exit shared by every user of this tool that is
    /// load somebody else pays for. So the caller decides how often it is worth
    /// asking again where a route comes out.
    pub fn probe(&self, up: &Upstream, check_region: bool) {
        // Where it comes out is checked first, and separately, because it answers
        // a different question. A proxy can be perfectly responsive and still be
        // useless: if it surfaces in the blocked region Google refuses the request
        // with the very 400 this whole tool exists to remove - and that refusal is
        // invisible from here, because it arrives inside the client's own TLS. The
        // exit address is the one part of it we *can* see, so it is what the route
        // is judged on.
        if check_region {
            match exit_info(up) {
                Some((ip, loc)) if region_is_blocked(&loc) => {
                    self.note_blocked_exit(&ip, &loc);
                    // Nothing else is worth measuring: it is not coming back until
                    // the address changes, and this runs again shortly to see if
                    // it has.
                    return;
                }
                Some((ip, loc)) => self.note_usable_exit(&ip, &loc),
                // No trace host was reachable through it. That is a fault of its
                // own and the carry probe below will say so; it is not evidence
                // about the region, so an existing verdict is left standing.
                None => {}
            }
        }

        // Timed as a whole - reaching the proxy, its CONNECT, the TLS to Google
        // inside it and the answer - because that is what a request through it
        // costs, and the route table ranks routes by exactly that (routes.rs).
        self.probe_with(|| probe(up))
    }

    pub(crate) fn probe_with(&self, probe_fn: impl FnOnce() -> Result<(), String>) {
        let started = Instant::now();
        match probe_fn() {
            Ok(()) => {
                crate::routes::record(self.kind, started.elapsed());
                self.health.revive("проверка прошла");
            }
            Err(why) => {
                crate::dns_forwarder::log_proxy(&format!("{} не отвечает: {}", self.label, why));
                if self.kind != crate::routes::Kind::Exits && crate::routes::is_streaming(self.kind) { return; }
                if self.kind != crate::routes::Kind::Exits {
                    crate::routes::probe_failed(self.kind);
                }
                self.health.probe_failed();
            }
        }
    }
}

/// The user's own proxy, as a route. Built-in exits carry one of these each.
pub static OWN: Route = Route::new("свой прокси", crate::routes::Kind::Own);

/// A user-supplied HTTP CONNECT proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
    /// `user:pass`, already joined; `None` when the proxy needs no credential.
    pub auth: Option<String>,
}

impl Upstream {
    /// How it is shown back to the user - without the password, which they do
    /// not need to see again and which has no business being on screen or in a
    /// screenshot attached to a bug report.
    pub fn display(&self) -> String {
        match &self.auth {
            Some(a) => {
                let user = a.split(':').next().unwrap_or("");
                format!("{}:{}@{}:{}", user, "***", self.host, self.port)
            }
            None => format!("{}:{}", self.host, self.port),
        }
    }

    fn as_line(&self) -> String {
        match &self.auth {
            Some(a) => format!("{}@{}:{}", a, self.host, self.port),
            None => format!("{}:{}", self.host, self.port),
        }
    }
}

/// Reads what the user typed.
///
/// Deliberately forgiving about the shapes people actually paste - with or
/// without a scheme, with or without a credential - and strict about the one
/// thing that must be right, the port. A silently mis-parsed proxy would look
/// exactly like a proxy that is down.
pub fn parse(input: &str) -> Result<Upstream, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("пустая строка".to_string());
    }
    let rest = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
        .unwrap_or(raw);
    if rest.contains("://") {
        return Err("поддерживается только HTTP-прокси (http://…)".to_string());
    }
    // Split on the LAST '@': a password may contain one, a hostname may not.
    let (auth, hostport) = match rest.rsplit_once('@') {
        Some((a, hp)) => {
            if !a.contains(':') {
                return Err("логин без пароля — нужно логин:пароль@хост:порт".to_string());
            }
            (Some(a.to_string()), hp)
        }
        None => (None, rest),
    };
    let hostport = hostport.trim_end_matches('/');
    let (host, port) = hostport
        .rsplit_once(':')
        .ok_or_else(|| "не указан порт — нужно хост:порт".to_string())?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err("не указан адрес".to_string());
    }
    let port: u16 = port.parse().map_err(|_| "порт должен быть числом от 1 до 65535".to_string())?;
    if port == 0 {
        return Err("порт не может быть 0".to_string());
    }
    Ok(Upstream {
        host: host.to_string(),
        port,
        auth,
    })
}

/// Where the address is kept.
///
/// Beside the relay's log, because both processes have to reach it: menu 1 runs
/// as the user and writes it, and the relay - which is what actually opens the
/// connections - runs under an S4U principal for that same user and reads it.
/// A registry value or an environment variable would need a relay restart to
/// take effect; a file is picked up on the next connection.
pub fn config_path() -> PathBuf {
    crate::dns_forwarder::log_dir().join("upstream.txt")
}

pub fn save(up: &Upstream) -> Result<(), String> {
    let path = config_path();
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    fs::write(&path, up.as_line()).map_err(|e| e.to_string())
}

pub fn try_clear() -> std::io::Result<()> {
    match fs::remove_file(config_path()) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// The configured proxy, or `None` when the user skipped the question.
///
/// Read from disk every time rather than cached: the relay runs for weeks, and a
/// user who changes or removes their proxy in menu 1 should not have to restart
/// a background service for it to matter. One small read per connection is
/// nothing beside the handshake that follows it - the same reasoning the old CA
/// lookup used.
pub fn configured() -> Option<Upstream> {
    let raw = fs::read_to_string(config_path()).ok()?;
    parse(&raw).ok()
}

/// Whether the route should be tried for this connection.
///
/// Three things have to hold: the user gave us one, it is answering, and it
/// comes out somewhere Google will accept. The last is checked against a pinned
/// address rather than a clock - see `Route`.
pub fn available() -> bool {
    configured().is_some() && OWN.usable()
}

pub(crate) fn basic(auth: &str) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let data = auth.as_bytes();
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
            | (*chunk.get(2).unwrap_or(&0) as u32);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Reaches the proxy itself, inside `deadline` whatever shape its address is in.
///
/// A hostname has to be resolved before `connect_timeout` can be used at all,
/// and the obvious `parse().unwrap_or_else(|_| TcpStream::connect(..))` silently
/// drops the budget for exactly that case: a named proxy whose address black-holes
/// then hangs on the OS default - about 21 s on Windows - with a live client
/// waiting behind it. The budget is spent across every candidate address rather
/// than granted to each, so the whole step is bounded however many a name has.
fn connect_within_budget(host: &str, port: u16, deadline: Instant) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("адрес не разрешается: {}", e))?
        .collect();
    connect_proxy_addresses(addrs, || Ok(deadline.saturating_duration_since(Instant::now())))
}

fn connect_proxy_addresses(
    addrs: Vec<std::net::SocketAddr>,
    mut remaining: impl FnMut() -> Result<Duration, String>,
) -> Result<TcpStream, String> {
    if addrs.is_empty() {
        return Err("адрес не разрешается".to_string());
    }
    let mut last = String::from("время вышло");
    for addr in addrs {
        let left = remaining()?;
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, left) {
            Ok(sock) => return Ok(sock),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("недоступен: {}", last))
}

/// Opens a tunnel to `host:port` through the given proxy.
///
/// Everything that can fail happens here, before the caller has told its client
/// anything - the same rule the relay route follows (I35). An `Err` means the
/// caller still holds an untouched client socket and can take another route.
///
/// The error says only what went wrong, never which proxy it was: the caller
/// knows that and names the route itself, and a built-in exit must not put its
/// address in a log line (see `Route::label`).
///
/// `budget` covers the **whole** step - resolve, connect and read the answer -
/// because that is the thing a waiting client experiences. Bounding each part
/// separately is how three seconds of patience turns into fifteen (I43).
pub fn open(up: &Upstream, host: &str, port: u16, budget: Duration) -> Result<TcpStream, String> {
    let deadline = Instant::now() + budget;
    let mut sock = connect_within_budget(&up.host, up.port, deadline)?;
    let left = || deadline.saturating_duration_since(Instant::now());
    // A zero timeout means "block forever" to the OS, so a spent budget has to be
    // an error here rather than a socket option.
    if left().is_zero() {
        return Err("прокси не ответил вовремя".to_string());
    }
    sock.set_read_timeout(Some(left())).ok();
    sock.set_write_timeout(Some(left())).ok();

    // A proxy on this machine or the LAN (v2rayN, Privoxy, a router's proxy)
    // resolves the name itself, usually through the system resolver - which,
    // with the loopback door up, answers a gate host with *our* address. The
    // proxy would then dial us, we would dial it, and so on: an avalanche of
    // connections with no end (found in review before 2.14.0_1 shipped). Such a
    // proxy is handed Google's address instead of the name; the client's own
    // TLS still names the host, so nothing else changes.
    let target = crate::proxy::connect_target(up.host.as_str(), host);
    exchange_connect(&mut sock, &target, port, up.auth.as_deref(), deadline, false)?;
    release_connect_timeouts(&sock);
    Ok(sock)
}

#[cfg(windows)]
pub(crate) fn open_wsl(
    up: &Upstream,
    host: &str,
    port: u16,
    deadline: Instant,
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<TcpStream, String> {
    use std::sync::atomic::Ordering;
    let addresses = crate::net::resolve_system_hostname_until(&up.host, up.port, deadline, || {
        cancelled.load(Ordering::Acquire)
    }).map_err(|error| format!("адрес не разрешается: {error}"))?;
    let sock = connect_proxy_addresses(addresses, || {
        wsl_time_left(deadline, cancelled).map_err(|e| e.to_string())
    })?;
    let target = crate::proxy::connect_target_wsl(&up.host, host, deadline, cancelled)?;
    exchange_connect(
        &mut WslDeadlineSocket::new(&sock, deadline, cancelled), &target, port,
        up.auth.as_deref(), deadline, true,
    )?;
    wsl_time_left(deadline, cancelled).map_err(|e| e.to_string())?;
    release_connect_timeouts(&sock);
    Ok(sock)
}

fn exchange_connect(
    sock: &mut (impl Read + Write),
    host: &str,
    port: u16,
    auth: Option<&str>,
    deadline: Instant,
    strict_status: bool,
) -> Result<(), String> {
    let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if let Some(a) = auth {
        req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", basic(a)));
    }
    req.push_str("\r\n");
    sock.write_all(req.as_bytes())
        .map_err(|e| format!("не отправить CONNECT: {}", e))?;

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8 * 1024 {
            return Err("прокси ответил чем-то очень длинным".to_string());
        }
        // The socket timeout bounds one `read`; this bounds the loop, so a proxy
        // dribbling a byte at a time cannot outlast the budget by repeating.
        if deadline <= Instant::now() {
            return Err("прокси не ответил вовремя".to_string());
        }
        match sock.read(&mut byte) {
            Ok(0) => return Err("прокси закрыл соединение".to_string()),
            Ok(_) => head.push(byte[0]),
            // The read timeout expiring: `TimedOut` on Windows, `WouldBlock` on
            // Linux, where it reads «Resource temporarily unavailable (os error
            // 11)» - which says nothing to a user about a proxy that let us
            // connect and then never answered the CONNECT.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err("соединение принято, но на запрос прокси не ответил вовремя".to_string())
            }
            Err(e) => return Err(format!("нет ответа: {}", e)),
        }
    }
    check_connect_status(&head, host, strict_status)
}

fn check_connect_status(head: &[u8], host: &str, strict: bool) -> Result<(), String> {
    let status = crate::connect_wire::response_view(head);
    let matches = |code, legacy| {
        if strict { status.status == Some(code) } else { status.first_line.contains(legacy) }
    };
    // Not `starts_with("HTTP/1.1 200")`: a CONNECT proxy is free to answer on
    // HTTP/1.0, and tinyproxy - which is what the built-in exits run - does.
    if !matches(200, " 200") {
        // Two statuses are worth naming, because neither is an outage and neither
        // fixes itself however long the route is benched: 407 is a credential
        // problem, and 403 means this proxy filters by destination and does not
        // carry the host we asked for.
        if matches(407, " 407") {
            return Err("прокси требует логин и пароль".to_string());
        }
        if matches(403, " 403") {
            return Err(format!("прокси не пропускает этот хост: {}", host));
        }
        if strict {
            return Err(status.status.map_or_else(
                || "прокси вернул недопустимую строку статуса CONNECT".to_string(),
                |code| format!("прокси отказал: HTTP {code}"),
            ));
        }
        return Err(format!("прокси отказал: {}", status.first_line));
    }
    Ok(())
}

fn release_connect_timeouts(sock: &TcpStream) {
    // The budgets above bounded reaching the proxy and reading its answer. They
    // are mine, not the caller's, so the socket goes back clean - a caller that
    // wants one of its own (`probe`, `exit_info`) sets it immediately, and a
    // tunnel wants none (see `proxy::splice`, and I37).
    sock.set_read_timeout(None).ok();
    sock.set_write_timeout(None).ok();
}

/// A full request through the proxy: TLS to Google inside the tunnel, and an
/// answer back. What a probe has to prove is that the route *carries* something,
/// not merely that the proxy accepts a CONNECT - the relay taught that lesson by
/// accepting tunnels for an hour and cutting every one at the handshake.
pub fn probe(up: &Upstream) -> Result<(), String> {
    // Opened on the **live** budget, not the generous one. A probe exists to
    // predict what a request will meet, so the two must agree on what "reachable"
    // means: judge on 15 s and serve on 3 s and a merely-slow proxy flaps forever -
    // revived by every probe, benched by the next two requests. The generosity
    // belongs in the request below, which is measuring something else.
    let mut sock = open(up, PROBE_HOST, 443, LIVE_OPEN_BUDGET)?;
    sock.set_read_timeout(Some(PROBE_BUDGET)).ok();
    sock.set_write_timeout(Some(PROBE_BUDGET)).ok();
    let name = ServerName::try_from(PROBE_HOST).map_err(|e| e.to_string())?;
    let mut tls =
        ClientConnection::new(crate::proxy::probe_config(), name).map_err(|e| e.to_string())?;
    let mut stream = rustls::Stream::new(&mut tls, &mut sock);
    let req = format!(
        "GET /v1internal:probe HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        PROBE_HOST
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("рукопожатие: {}", e))?;
    let mut buf = [0u8; 64];
    let n = stream
        .read(&mut buf)
        .map_err(|e| format!("ответа нет: {}", e))?;
    // Any status line means the tunnel carried a request end to end; which status
    // it is says nothing, since the path is deliberately not a real API call.
    if n > 0 && buf.starts_with(b"HTTP/") {
        Ok(())
    } else {
        Err("ответ не похож на HTTP".to_string())
    }
}

/// Checked on the warm loop, so the route is judged on our time and never with
/// somebody's request. A no-op when the user never gave us a proxy.
///
/// Carry only, never the region: the user's proxy has its exit country checked
/// once, when it is added (`ops::set_own_proxy`), and after that the region-400
/// watch is what stands it down - it sees the refusal Google actually gave,
/// where the trace only guesses from Cloudflare's geolocation, and a benched
/// Own gives way like any route (G81). Owner's decision: no trace traffic to
/// third-party hosts through their proxy every two minutes.
pub fn probe_health() {
    let Some(up) = configured() else {
        return;
    };
    OWN.probe(&up, false);
}

/// The address the proxy comes out on, and the country Cloudflare puts it in.
///
/// The address matters as much as the country: a proxy that surfaces somewhere
/// blocked is unusable *at that exit*, and the way it becomes usable again is by
/// rotating to another one. Watching the address is how we notice that without
/// asking the user to press anything.
pub fn exit_info(up: &Upstream) -> Option<(String, String)> {
    TRACE_HOSTS.iter().find_map(|h| trace_through(up, h))
}

/// Hosts that will report an exit back, in the order they are tried.
///
/// `www.cloudflare.com` first: it is the canonical one, and it is not something a
/// user's own proxy is likely to have an opinion about. The rest exist because a
/// *filtering* proxy answers `403 Filtered` for it while carrying them perfectly
/// well - which is exactly what the built-in exits are, somebody's AI-unblocking
/// service with a whitelist. Measured through one: cloudflare.com refused, both
/// of the others return a full trace.
///
/// Getting this wrong is not a small thing. A `None` from here leaves the previous
/// region verdict standing, so a route whose exit had quietly moved into the
/// blocked region would keep taking traffic and keep failing inside the client's
/// own TLS, where none of it is visible to us.
const TRACE_HOSTS: &[&str] = &["www.cloudflare.com", "chatgpt.com", "claude.ai"];
const TRACE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn trace_through(up: &Upstream, host: &'static str) -> Option<(String, String)> {
    let mut sock = open(up, host, 443, PROBE_OPEN_BUDGET).ok()?;
    sock.set_read_timeout(Some(PROBE_BUDGET)).ok();
    sock.set_write_timeout(Some(PROBE_BUDGET)).ok();
    let name = ServerName::try_from(host).ok()?;
    let mut tls = ClientConnection::new(crate::proxy::probe_config(), name).ok()?;
    let mut stream = rustls::Stream::new(&mut tls, &mut sock);
    stream
        .write_all(
            format!(
                "GET /cdn-cgi/trace HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                host
            )
            .as_bytes(),
        )
        .ok()?;
    let mut body = Vec::new();
    let mut chunk = [0u8; 2048];
    while let Ok(n) = stream.read(&mut chunk) {
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > 8 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&body);
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name).map(|v| v.trim().to_string()))
            .filter(|v| !v.is_empty())
    };
    Some((field("ip=")?, field("loc=")?))
}

/// The machine's OWN egress, ip and Cloudflare's country for it, over the
/// default route (no proxy). This is the P16 primitive: menu 1 uses it to tell
/// the user whether their exit already lifts the gate, so the DNS layer is
/// insurance rather than load-bearing (G26). Advisory only - it never decides
/// what to install, because the 400 is invisible out of band and a permitted
/// exit is inferred, not proven.
///
/// Same trace hosts and parsing as `exit_info`, just dialed directly. Bounded so
/// a dead network cannot hang the menu.
#[allow(dead_code)]
pub fn machine_exit() -> Option<(String, String)> {
    TRACE_HOSTS.iter().find_map(|h| trace_direct(h))
}

#[allow(dead_code)]
fn trace_direct(host: &'static str) -> Option<(String, String)> {
    let addrs: Vec<_> = (host, 443u16).to_socket_addrs().ok()?.collect();
    let mut sock = None;
    for addr in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&addr, TRACE_CONNECT_TIMEOUT) {
            sock = Some(s);
            break;
        }
    }
    let mut sock = sock?;
    sock.set_read_timeout(Some(PROBE_BUDGET)).ok();
    sock.set_write_timeout(Some(PROBE_BUDGET)).ok();
    let body = direct_trace_response(&mut sock, host)?;
    trace_fields(&body)
}

fn direct_trace_response(sock: &mut (impl Read + Write), host: &'static str) -> Option<Vec<u8>> {
    let name = ServerName::try_from(host).ok()?;
    let mut tls = ClientConnection::new(crate::proxy::probe_config(), name).ok()?;
    let mut stream = rustls::Stream::new(&mut tls, sock);
    stream
        .write_all(
            format!(
                "GET /cdn-cgi/trace HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                host
            )
            .as_bytes(),
        )
        .ok()?;
    let mut body = Vec::new();
    let mut chunk = [0u8; 2048];
    while let Ok(n) = stream.read(&mut chunk) {
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > 8 * 1024 {
            break;
        }
    }
    Some(body)
}

fn trace_fields(body: &[u8]) -> Option<(String, String)> {
    let text = String::from_utf8_lossy(body);
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name).map(|v| v.trim().to_string()))
            .filter(|v| !v.is_empty())
    };
    Some((field("ip=")?, field("loc=")?))
}

/// The machine-exit observer for the WSL route. A result is bound to the
/// interface and IPv4 source the actual HTTPS socket used.
#[cfg(windows)]
pub(crate) fn machine_exit_on_tunnel(
    egress: &crate::windows_coordinator::TunnelEgress,
    deadline: Instant,
    cancelled: &std::sync::atomic::AtomicBool,
    checks: &crate::proxy::route_session::DirectChecks<'_>,
) -> Option<(crate::windows_coordinator::TunnelSource, String)> {
    for host in TRACE_HOSTS {
        wsl_time_left(deadline, cancelled).ok()?;
        let Ok(addresses) = crate::resolvers::genuine_a_owned(host, deadline, || {
            cancelled.load(std::sync::atomic::Ordering::Acquire)
        }) else {
            continue;
        };
        for addr in addresses {
            let Some(index) = egress.route_to(addr) else { continue };
            let budget = wsl_time_left(deadline, cancelled).ok()?.min(TRACE_CONNECT_TIMEOUT);
            let literal = (addr, 443).into();
            let Some(sock) = open_trace_candidate(
                literal, checks, |addr| TcpStream::connect_timeout(&addr, budget),
                TcpStream::peer_addr,
            ) else {
                continue;
            };
            let Some(source) = egress.source_for_socket(&sock).filter(|source| source.interface == index)
                else { continue };
            let response = direct_trace_response(&mut WslDeadlineSocket::new(&sock, deadline, cancelled), host);
            wsl_time_left(deadline, cancelled).ok()?;
            if egress.source_for_socket(&sock) == Some(source) {
                if let Some(country) = response.as_deref().and_then(tunnel_trace_country) {
                    return Some((source, country));
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn open_trace_candidate<S>(
    literal: std::net::SocketAddr,
    checks: &crate::proxy::route_session::DirectChecks<'_>,
    dial: impl FnOnce(std::net::SocketAddr) -> std::io::Result<S>,
    peer: impl FnOnce(&S) -> std::io::Result<std::net::SocketAddr>,
) -> Option<S> {
    if !(checks.address)(literal) {
        return None;
    }
    let socket = dial(literal).ok()?;
    (checks.peer)(literal, peer(&socket).ok()?).then_some(socket)
}

#[cfg(windows)]
fn tunnel_trace_country(response: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(response).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let mut status = head.lines().next()?.split_ascii_whitespace();
    if !status.next()?.starts_with("HTTP/1.") || status.next() != Some("200") {
        return None;
    }
    let (ip, country) = trace_fields(body.as_bytes())?;
    let _: std::net::IpAddr = ip.parse().ok()?;
    (country.len() == 2 && country.bytes().all(|b| b.is_ascii_alphabetic())
        && !country.eq_ignore_ascii_case("xx")).then_some(country)
}

#[cfg(windows)]
fn wsl_time_left(
    deadline: Instant,
    cancelled: &std::sync::atomic::AtomicBool,
) -> std::io::Result<Duration> {
    if cancelled.load(std::sync::atomic::Ordering::Acquire) {
        return Err(std::io::ErrorKind::ConnectionAborted.into());
    }
    deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())
        .ok_or_else(|| std::io::ErrorKind::TimedOut.into())
}

#[cfg(windows)]
pub(crate) struct WslDeadlineSocket<'a> {
    socket: &'a TcpStream,
    deadline: Instant,
    cancelled: &'a std::sync::atomic::AtomicBool,
}

#[cfg(windows)]
impl<'a> WslDeadlineSocket<'a> {
    pub(crate) fn new(
        socket: &'a TcpStream,
        deadline: Instant,
        cancelled: &'a std::sync::atomic::AtomicBool,
    ) -> Self {
        Self { socket, deadline, cancelled }
    }
}

#[cfg(windows)]
impl Read for WslDeadlineSocket<'_> {
    fn read(&mut self, data: &mut [u8]) -> std::io::Result<usize> {
        self.socket.set_read_timeout(Some(wsl_time_left(self.deadline, self.cancelled)?))?;
        self.socket.read(data)
    }
}

#[cfg(windows)]
impl Write for WslDeadlineSocket<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.socket.set_write_timeout(Some(wsl_time_left(self.deadline, self.cancelled)?))?;
        self.socket.write(data)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        wsl_time_left(self.deadline, self.cancelled)?;
        self.socket.flush()
    }
}

/// Regions where a proxy is pointless, because they are the ones being blocked.
/// Not a complete list and not meant to be - it exists to catch the common case
/// of someone pointing this at a VPN that surfaces next door.
/// Where the gate refuses. Russia and Belarus are the ones measured; the rest are
/// the countries Google lists no Gemini service for at all, which is the same
/// refusal for the same reason - and a VPN or proxy exiting in one of them must
/// not be offered as a way around it.
const BLOCKED_REGIONS: &[&str] = &["RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU"];

pub fn region_is_blocked(loc: &str) -> bool {
    BLOCKED_REGIONS.iter().any(|r| r.eq_ignore_ascii_case(loc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wsl_own_proxy_requires_an_exact_200_status() {
        let misleading = b"HTTP/1.1 407 Authentication Required (not 200)\r\n\r\n";
        assert!(check_connect_status(misleading, "example.test", false).is_ok());
        assert_eq!(
            check_connect_status(misleading, "example.test", true).unwrap_err(),
            "прокси требует логин и пароль"
        );
        assert!(check_connect_status(b"HTTP/1.0 200 OK\r\n\r\n", "example.test", true).is_ok());
        assert!(check_connect_status(b"HTTP/1.1 2000 OK\r\n\r\n", "example.test", true).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn wsl_own_proxy_refuses_an_expired_or_cancelled_lookup_before_dial() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let proxy = parse("proxy.test:8080").unwrap();
        let cancelled = AtomicBool::new(false);
        let expired = Instant::now();
        assert!(open_wsl(&proxy, "example.test", 443, expired, &cancelled)
            .unwrap_err().contains("lookup deadline elapsed"));
        cancelled.store(true, Ordering::Release);
        assert!(open_wsl(&proxy, "example.test", 443, expired + LIVE_OPEN_BUDGET, &cancelled)
            .unwrap_err().contains("lookup cancelled"));
    }

    #[cfg(windows)]
    #[test]
    fn wsl_vpn_trace_rejects_special_use_candidates_before_any_dial() {
        use crate::proxy::route_session::DirectChecks;
        use crate::wsl_direct_policy_binding::BoundPublicV1;
        use std::net::SocketAddr;

        let policy = BoundPublicV1::bundled().unwrap();
        let address = |literal| policy.check(literal).is_ok();
        let peer = |literal, actual| literal == actual && address(actual);
        let checks = DirectChecks { address: &address, peer: &peer };
        for denied in ["127.0.0.1:443", "169.254.169.254:443", "[::1]:443"] {
            let result = open_trace_candidate::<SocketAddr>(
                denied.parse().unwrap(), &checks,
                |_| panic!("a denied trace address was dialed"),
                |_| panic!("a denied trace peer was observed"),
            );
            assert!(result.is_none());
        }
        let allowed = "8.8.8.8:443".parse::<SocketAddr>().unwrap();
        assert_eq!(open_trace_candidate(allowed, &checks, Ok, |peer| Ok(*peer)), Some(allowed));
        assert!(open_trace_candidate(allowed, &checks, Ok, |_| Ok("8.8.4.4:443".parse().unwrap())).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn vpn_exit_trace_requires_an_affirmative_http_reply_with_a_known_country() {
        let response = |status, ip, country| {
            format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\nip={ip}\nloc={country}\n")
        };
        let country = |text: String| tunnel_trace_country(text.as_bytes());
        assert_eq!(country(response("200 OK", "192.0.2.132", "NL")).as_deref(), Some("NL"));
        assert!(region_is_blocked(&country(response("200 OK", "192.0.2.132", "RU")).unwrap()));
        for bad in [
            response("503 Unavailable", "192.0.2.132", "NL"),
            response("200 OK", "unknown", "NL"),
            response("200 OK", "192.0.2.132", "XX"),
            response("200 OK", "192.0.2.132", "T1"),
            response("200 OK", "192.0.2.132", ""),
        ] {
            assert!(country(bad).is_none());
        }
    }

    /// Live: the P16 primitive reaches Cloudflare directly and reads the exit
    /// country. Ignored (needs the network); the point is that the direct
    /// rustls path works, not the value.
    #[test]
    #[ignore = "needs a live network; run with --ignored"]
    fn machine_exit_reports_a_country() {
        let (ip, loc) = machine_exit().expect("a trace");
        println!("exit ip={} loc={}", ip, loc);
        assert!(!ip.is_empty() && loc.len() == 2, "ip={} loc={}", ip, loc);
    }

    #[test]
    fn reads_the_shapes_people_actually_paste() {
        let plain = Upstream {
            host: "127.0.0.1".into(),
            port: 1371,
            auth: None,
        };
        assert_eq!(parse("127.0.0.1:1371").unwrap(), plain);
        assert_eq!(parse("http://127.0.0.1:1371").unwrap(), plain);
        assert_eq!(parse("  http://127.0.0.1:1371/  ").unwrap(), plain);
        assert_eq!(
            parse("http://user:pw@proxy.example.com:8080").unwrap(),
            Upstream {
                host: "proxy.example.com".into(),
                port: 8080,
                auth: Some("user:pw".into())
            }
        );
        // A password may contain '@'; a hostname may not, so the last one wins.
        assert_eq!(
            parse("user:p@ss@proxy.example.com:8080").unwrap().auth,
            Some("user:p@ss".into())
        );
    }

    /// A mis-parsed proxy is indistinguishable from a proxy that is down, so
    /// anything ambiguous has to be refused while the user is still looking.
    #[test]
    fn refuses_what_it_cannot_be_sure_of() {
        for bad in [
            "",
            "   ",
            "proxy.example.com",
            "proxy.example.com:",
            "proxy.example.com:port",
            "proxy.example.com:0",
            "socks5://127.0.0.1:1080",
            "user@proxy.example.com:8080",
        ] {
            assert!(parse(bad).is_err(), "should have been refused: {:?}", bad);
        }
    }

    /// A password must not come back out onto the screen.
    #[test]
    fn the_password_is_never_displayed() {
        let up = parse("bob:hunter2@proxy.example.com:8080").unwrap();
        let shown = up.display();
        assert!(!shown.contains("hunter2"), "{}", shown);
        assert!(shown.contains("bob") && shown.contains("proxy.example.com:8080"));
    }

    /// Round-trip through the file format, since that is what the relay reads.
    #[test]
    fn survives_the_trip_through_the_config_line() {
        for raw in [
            "127.0.0.1:1371",
            "bob:hunter2@proxy.example.com:8080",
            "[::1]:3128",
        ] {
            let up = parse(raw).unwrap();
            assert_eq!(parse(&up.as_line()).unwrap(), up, "{}", raw);
        }
    }

    /// A blocked exit stands the route down, and only a *different* address
    /// brings it back - not a timer, because waiting does not move a proxy.
    ///
    /// On its own `Route` rather than a global, which is the point of there being
    /// one per route: two of these could now run in parallel without fighting.
    #[test]
    fn a_blocked_exit_stands_the_route_down_until_the_address_changes() {
        let r = Route::new("тест", crate::routes::Kind::Own);

        r.note_blocked_exit("203.0.113.7", "RU");
        assert_eq!(r.bad_exit().as_deref(), Some("203.0.113.7"));
        assert!(!r.usable(), "a blocked exit takes the route out of service");

        // Same exit seen again on the next pass: still down, and it must not
        // announce itself a second time.
        r.note_blocked_exit("203.0.113.7", "RU");
        assert_eq!(r.bad_exit().as_deref(), Some("203.0.113.7"));

        // Rotated, still blocked: down, now pinned to the new address.
        r.note_blocked_exit("198.51.100.4", "BY");
        assert_eq!(r.bad_exit().as_deref(), Some("198.51.100.4"));

        // Rotated somewhere usable: back in service.
        r.note_usable_exit("203.0.113.9", "NL");
        assert_eq!(r.bad_exit(), None);
        assert!(r.usable());
        r.note_usable_exit("203.0.113.9", "NL");
        assert_eq!(r.bad_exit(), None);
    }

    /// One route standing down must not take another with it. This is the whole
    /// reason `Route` exists rather than a pair of statics: with a shared pin, one
    /// dead built-in exit would have benched the user's own proxy too.
    #[test]
    fn routes_stand_down_independently() {
        let a = Route::new("тест A", crate::routes::Kind::Own);
        let b = Route::new("тест B", crate::routes::Kind::Own);
        a.note_blocked_exit("203.0.113.7", "RU");
        a.health.note(false);
        a.health.note(false);
        assert!(!a.usable());
        assert!(
            b.usable(),
            "B was never at fault and must still be in service"
        );
    }

    /// Live: the whole path against a real proxy, which is the only way to know
    /// the parser, the CONNECT and the probe agree with each other. Ignored by
    /// default - it needs an HTTP proxy on `127.0.0.1:1371` and a network.
    ///
    ///     cargo test upstream_route_works_against_a_real_proxy -- --ignored --nocapture
    #[test]
    #[ignore = "needs an HTTP proxy on 127.0.0.1:1371 and a live network"]
    fn upstream_route_works_against_a_real_proxy() {
        let up = parse("127.0.0.1:1371").expect("parsed");
        probe(&up).expect("the proxy carried a request to Google");
        let (_, loc) = exit_info(&up).expect("exit country");
        println!(
            "exit country: {} (blocked: {})",
            loc,
            region_is_blocked(&loc)
        );
        assert!(!loc.is_empty());
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(basic("f"), "Zg==");
        assert_eq!(basic("fo"), "Zm8=");
        assert_eq!(basic("foo"), "Zm9v");
        assert_eq!(basic("foobar"), "Zm9vYmFy");
    }

    /// The check that saves a user believing a same-region VPN will help.
    #[test]
    fn a_proxy_that_surfaces_in_the_blocked_region_is_recognised() {
        assert!(region_is_blocked("RU"));
        assert!(region_is_blocked("ru"));
        assert!(!region_is_blocked("NL"));
        assert!(!region_is_blocked(""));
    }
}
