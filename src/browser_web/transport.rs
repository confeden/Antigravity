//! One native port per extension profile. Each enabled generation owns a fresh
//! loopback listener. OFF and route changes revoke existing tunnels as well.
use super::{mode, network, sites, Browser, Mode, GOOGLE_CHECK};
use crate::paid_windows::browsers;
use mio::{Events, Interest, Poll, Token, Waker};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

const MAX_SOCKETS: usize = 96;
const CHECK_DURATION: Duration = Duration::from_secs(180);
const DENIED: &[u8] = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const FAILED: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

#[derive(Deserialize, Debug)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    Watch { version: u8 },
    Observe { id: u32, site: String, ip: IpAddr },
    Google { id: u32, port: u16, enable: bool },
}

fn receive(input: &mut impl Read) -> io::Result<Request> {
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix)?;
    let len = u32::from_le_bytes(prefix) as usize;
    if !(1..=1024).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; len];
    input.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn send(output: &mut impl Write, value: Value) -> io::Result<()> {
    let body = value.to_string();
    output.write_all(&(body.len() as u32).to_le_bytes())?;
    output.write_all(body.as_bytes())?;
    output.flush()
}

enum Event {
    Closed,
    Frame(Request),
    Failed(u16, &'static str),
    Proxy(u64, network::SystemProxy),
}

#[derive(Clone, Copy)]
enum Scope {
    Sites(Mode),
    GoogleCheck,
}

fn request(input: &mut impl Read, scope: Scope) -> Option<(&'static str, String)> {
    // Leave the TLS stream exactly where the browser starts it. No plain HTTP,
    // implicit ports, URL-style targets or IPv4/IPv6 literals.
    let mut header = Vec::new();
    let mut byte = [0; 1];
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= 16 * 1024 {
            return None;
        }
        input.read_exact(&mut byte).ok()?;
        header.push(byte[0]);
    }
    let mut fields = std::str::from_utf8(&header)
        .ok()?
        .lines()
        .next()?
        .split(' ');
    if fields.next()? != "CONNECT" {
        return None;
    }
    let target = fields.next()?.strip_suffix(":443")?;
    if !matches!(fields.next()?, "HTTP/1.1" | "HTTP/1.0") || fields.next().is_some() {
        return None;
    }
    let host = target
        .strip_suffix('.')
        .unwrap_or(target)
        .to_ascii_lowercase();
    let key = match scope {
        Scope::Sites(mode) => mode.site(&host)?.key.as_str(),
        Scope::GoogleCheck if host == GOOGLE_CHECK => "google",
        Scope::GoogleCheck => return None,
    };
    Some((key, host))
}

#[derive(Default)]
struct Sockets {
    closed: AtomicBool,
    clients: Mutex<Vec<Weak<TcpStream>>>,
}

impl Sockets {
    fn open(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    fn track(&self, client: &Arc<TcpStream>) -> bool {
        let Ok(mut clients) = self.clients.lock() else {
            return false;
        };
        clients.retain(|c| c.strong_count() > 0);
        if clients.len() >= MAX_SOCKETS || !self.open() {
            return false;
        }
        clients.push(Arc::downgrade(client));
        true
    }

    fn revoke(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(clients) = self.clients.lock() {
            for client in clients.iter().filter_map(Weak::upgrade) {
                let _ = client.shutdown(Shutdown::Both);
            }
        }
    }
}

struct Route {
    port: u16,
    sockets: Arc<Sockets>,
    stop: Waker,
    listener: Option<thread::JoinHandle<()>>,
}

struct GoogleCheck {
    id: u32,
    route: Route,
    until: Instant,
}

impl Drop for Route {
    fn drop(&mut self) {
        self.sockets.revoke();
        // A self-connect can be denied by Windows. Wake the poller directly
        // and release the port before reporting a route change to Chromium.
        if let Err(e) = self.stop.wake() {
            eprintln!("Could not wake browser listener: {e}");
            return;
        }
        if self.listener.take().is_some_and(|t| t.join().is_err()) {
            eprintln!("Browser listener panicked");
        }
    }
}

fn serve(
    mut client: &TcpStream,
    browser: Browser,
    scope: Scope,
    sockets: &Sockets,
    events: &mpsc::SyncSender<Event>,
    port: u16,
) -> io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(8)))?;
    if browsers::client(client) != Some(browser) {
        return client.write_all(DENIED);
    }
    let Some((site, host)) = request(&mut client, scope) else {
        return client.write_all(DENIED);
    };
    if !sockets.open() {
        return Ok(());
    }
    client.set_read_timeout(None)?;
    let stream = client.try_clone()?;
    let ok = match scope {
        Scope::Sites(Mode::Free) => {
            crate::group::tunnel_browser(stream, &host, || sockets.open()).is_ok()
        }
        Scope::Sites(Mode::Paid) | Scope::GoogleCheck => {
            crate::paid::serve_browser(stream, &host, || sockets.open()).is_ok()
        }
        Scope::Sites(Mode::Off) => false,
    };
    if !ok && sockets.open() {
        // Only a group identifier crosses the pipe, never a request, header or URL.
        let _ = events.try_send(Event::Failed(port, site));
        client.write_all(FAILED)?;
    }
    Ok(())
}

impl Route {
    fn start(browser: Browser, scope: Scope, events: mpsc::SyncSender<Event>) -> io::Result<Self> {
        let mut listener = mio::net::TcpListener::bind(([127, 0, 0, 1], 0).into())?;
        let port = listener.local_addr()?.port();
        let mut poll = Poll::new()?;
        poll.registry()
            .register(&mut listener, Token(0), Interest::READABLE)?;
        let stop = Waker::new(poll.registry(), Token(1))?;
        let sockets = Arc::new(Sockets::default());
        let pool = sockets.clone();
        let handle = thread::Builder::new()
            .name("web-listener".into())
            .spawn(move || {
                let mut ready = Events::with_capacity(2);
                while pool.open() {
                    // Drain accepts to WouldBlock. A wake also rechecks the
                    // pool, including when revocation races with the first poll.
                    let client = match listener.accept() {
                        Ok((tcp, _)) => Arc::new(TcpStream::from(tcp)),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            match poll.poll(&mut ready, None) {
                                Ok(()) => continue,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(e) => {
                                    eprintln!("Browser listener wait failed: {e}");
                                    break;
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            eprintln!("Browser listener accept failed: {e}");
                            break;
                        }
                    };
                    // Only the listener is asynchronous. CONNECT and the tunnel
                    // continue to use blocking sockets and their own timeouts.
                    if let Err(e) = client.set_nonblocking(false) {
                        eprintln!("Could not configure browser socket: {e}");
                        break;
                    }
                    if !pool.track(&client) {
                        continue;
                    }
                    let sockets = pool.clone();
                    let events = events.clone();
                    if thread::Builder::new()
                        .name("web-tunnel".into())
                        .spawn(move || {
                            // A closed browser socket or cancelled request ends this tunnel only.
                            let _ = serve(&client, browser, scope, &sockets, &events, port);
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                pool.revoke();
            })?;
        Ok(Self {
            port,
            sockets,
            stop,
            listener: Some(handle),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct State(Mode, &'static str, u16);

pub(super) fn watch() -> io::Result<()> {
    let browser = network::browser_parent().ok_or(io::ErrorKind::PermissionDenied)?;
    let mut input = io::stdin();
    if !matches!(receive(&mut input)?, Request::Watch { version: 1 }) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let _presence = super::web_event(browser, false, true);
    let settings = super::web_event(browser, true, true);
    let mut output = io::stdout().lock();
    let (sender, events) = mpsc::sync_channel(64);
    let controls = sender.clone();
    thread::spawn(move || {
        while let Ok(frame) = receive(&mut input) {
            if controls.send(Event::Frame(frame)).is_err() {
                return;
            }
        }
        let _ = controls.send(Event::Closed);
    });

    // WPAD discovery may block. Do not let it delay OFF, pipe closure or a revoked licence.
    let (check, checks) = mpsc::sync_channel(1);
    let results = sender.clone();
    thread::spawn(move || {
        let mut probe = network::ProxyCheck::default();
        while let Ok(generation) = checks.recv() {
            if results
                .send(Event::Proxy(generation, probe.read()))
                .is_err()
            {
                break;
            }
        }
    });
    let mut generation = 0u64;
    let mut selected = Mode::Off;
    let mut route: Option<Route> = None;
    // Chromium strips HTTPS paths before calling PAC. A separate listener
    // limits the user-requested exception to one origin and revokes live
    // sockets on timeout even if the extension stops sending messages.
    let mut google_check: Option<GoogleCheck> = None;
    let mut reported: Option<State> = None;
    let mut proxy = None;
    let mut probing = false;
    let mut read_at = Instant::now();
    let mut probe_at = read_at;
    let mut refresh = true;
    loop {
        let now = Instant::now();
        if refresh || now >= read_at {
            refresh = false;
            read_at = now + Duration::from_millis(750);
            if settings.as_ref().is_some_and(super::WebEvent::signalled) {
                send(&mut output, json!({"type":"settings"}))?;
            }
            let requested = mode();
            if requested != selected {
                route = None;
                selected = requested;
                proxy = None;
                generation = generation.wrapping_add(1);
                probe_at = now;
            }
            let reason = if selected == Mode::Off {
                "off"
            } else if crate::paid::active_apps().iter().any(|a| a.is_browser()) {
                "legacy"
            } else if !selected.available() {
                "license"
            } else {
                if !probing && now >= probe_at {
                    check
                        .send(generation)
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                    probing = true;
                    probe_at = now + Duration::from_secs(2);
                }
                match proxy {
                    Some(network::SystemProxy::Configured) => "system",
                    Some(network::SystemProxy::Unknown) => "unknown",
                    Some(network::SystemProxy::Direct) => "ready",
                    None => "pending",
                }
            };
            if reason != "ready" || route.as_ref().is_some_and(|r| !r.sockets.open()) {
                route = None;
            }
            let reason = if reason == "ready" && route.is_none() {
                match Route::start(browser, Scope::Sites(selected), sender.clone()) {
                    Ok(new_route) => {
                        route = Some(new_route);
                        "ready"
                    }
                    Err(_) => "listener",
                }
            } else {
                reason
            };
            let state = State(selected, reason, route.as_ref().map_or(0, |r| r.port));
            if reported != Some(state) {
                google_check = None;
                send(
                    &mut output,
                    json!({"type":"state", "version":1, "mode":selected.label(),
                    "reason":reason, "port":state.2, "googleCheck":true}),
                )?;
                reported = Some(state);
            }
            if let Some(expired) =
                google_check.take_if(|g| now >= g.until || !g.route.sockets.open())
            {
                let id = expired.id;
                drop(expired);
                send(
                    &mut output,
                    json!({"type":"google","id":id,"route":state.2,"port":0}),
                )?;
            }
        }
        match events.recv_timeout(read_at.saturating_duration_since(Instant::now())) {
            Ok(Event::Closed) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            Ok(Event::Frame(Request::Watch { .. })) => {
                return Err(io::ErrorKind::InvalidData.into())
            }
            Ok(Event::Frame(Request::Google { id, port, enable })) => {
                if selected != Mode::Paid
                    || !route
                        .as_ref()
                        .is_some_and(|r| r.port == port && r.sockets.open())
                {
                    continue;
                }
                if !enable {
                    drop(google_check.take_if(|g| g.id == id));
                    continue;
                }
                // Port zero also reports a failed start so the popup can offer a retry.
                google_check = Route::start(browser, Scope::GoogleCheck, sender.clone())
                    .ok()
                    .map(|route| GoogleCheck {
                        id,
                        route,
                        until: Instant::now() + CHECK_DURATION,
                    });
                let check_port = google_check.as_ref().map_or(0, |g| g.route.port);
                send(
                    &mut output,
                    json!({"type":"google","id":id,"route":port,"port":check_port}),
                )?;
            }
            Ok(Event::Frame(Request::Observe { id, site, ip })) => {
                if sites().iter().any(|s| s.key == site && selected.allows(s)) {
                    let link = network::browser_link(browser, ip);
                    let (vpn, product) = match link {
                        Some(crate::relay_traffic::Link::Vpn(product)) => (true, product),
                        _ => (false, None),
                    };
                    send(
                        &mut output,
                        json!({"type":"evidence","id":id,"site":site,"vpn":vpn,"product":product}),
                    )?;
                }
            }
            Ok(Event::Failed(port, site)) if route.as_ref().is_some_and(|r| r.port == port) => {
                send(
                    &mut output,
                    json!({"type":"failed","site":site,"port":port}),
                )?;
            }
            Ok(Event::Failed(..)) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Ok(Event::Proxy(id, result)) => {
                probing = false;
                if generation == id {
                    proxy = Some(result);
                }
                refresh = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn native_frames_accept_only_the_local_protocol() {
        let mut frame = vec![];
        send(&mut frame, json!({"op":"watch","version":1})).unwrap();
        assert!(matches!(
            receive(&mut frame.as_slice()).unwrap(),
            Request::Watch { version: 1 }
        ));
        frame.clear();
        send(
            &mut frame,
            json!({"op":"google","id":9,"enable":true,"port":48191}),
        )
        .unwrap();
        assert!(matches!(
            receive(&mut frame.as_slice()).unwrap(),
            Request::Google {
                id: 9,
                port: 48191,
                enable: true
            }
        ));
        for msg in [
            json!({"op":"watch", "version":1, "url":"https://example.org/"}),
            json!({"op":"route", "host":"example.org"}),
            json!({"op":"google","id":9,"enable":true,"port":48191,"host":"example.org"}),
            json!({"op":"google","id":9,"enable":true,"port":48191,"url":"https://www.google.com/sorry/"}),
            json!({"op":"google","id":9,"enable":true,"port":65536}),
            json!({"op":"google","enable":true,"port":48191}),
            json!({"op":"observe", "id":1, "site":"gemini", "ip":"example.org"}),
        ] {
            frame.clear();
            send(&mut frame, msg).unwrap();
            assert!(receive(&mut frame.as_slice()).is_err());
        }
        assert!(receive(&mut 1025u32.to_le_bytes().as_slice()).is_err());
    }

    #[test]
    fn accepts_only_an_exact_tiered_https_connect_and_preserves_tls_bytes() {
        let mut good =
            &b"CONNECT GEMINI.GOOGLE.COM.:443 HTTP/1.1\r\nHost: gemini.google.com:443\r\n\r\nTLS"[..];
        assert_eq!(
            request(&mut good, Scope::Sites(Mode::Free)).unwrap().1,
            "gemini.google.com"
        );
        assert_eq!(good, b"TLS");
        for (addr, free, paid) in [
            ("claude.ai:443", false, true),
            ("chatgpt.com:443", false, true),
            ("auth.openai.com:443", false, true),
            ("id-42.claudeusercontent.com:443", false, true),
            ("files.eu.oaiusercontent.com:443", false, true),
            ("notebook.google.com:443", false, true),
            ("notebooklm-pa.googleapis.com:443", false, true),
            ("flow.google.com:443", false, true),
            ("www.flowmusic.app:443", false, true),
            ("sb.flowmusic.app:443", false, true),
            ("media.flowmusic.app:443", false, true),
            ("other.flowmusic.app:443", false, false),
            (
                "aisandbox-pa-webchannel.clients6.google.com:443",
                false,
                true,
            ),
            ("aisandbox-pa.googleapis.com:443", true, true),
            ("x.claudeusercontent.com.evil.org:443", false, false),
            ("evil@cdn.oaistatic.com:443", false, false),
            ("x:443.foo.oaiusercontent.com:443", false, false),
            ("www.google.com:443", false, false),
            ("aistudio.google.com:443", true, true),
            ("example.org:443", false, false),
            ("gemini.google.com:80", false, false),
            ("gemini.google.com:443@evil.org:443", false, false),
            ("127.0.0.1:443", false, false),
            ("gemini.google.com:8443", false, false),
            ("gemini.google.com:443 extra", false, false),
        ] {
            let header = format!("CONNECT {addr} HTTP/1.1\r\n\r\n");
            assert_eq!(
                request(&mut header.as_bytes(), Scope::Sites(Mode::Free)).is_some(),
                free,
                "{addr}"
            );
            assert_eq!(
                request(&mut header.as_bytes(), Scope::Sites(Mode::Paid)).is_some(),
                paid,
                "{addr}"
            );
            assert!(request(&mut header.as_bytes(), Scope::Sites(Mode::Off)).is_none());
            assert_eq!(
                request(&mut header.as_bytes(), Scope::GoogleCheck).is_some(),
                addr == "www.google.com:443"
            );
        }
        let http = b"GET https://chatgpt.com/ HTTP/1.1\r\n\r\n";
        assert!(request(&mut http.as_slice(), Scope::Sites(Mode::Paid)).is_none());
        let large = format!(
            "CONNECT chatgpt.com:443 HTTP/1.1\r\nX: {}\r\n\r\n",
            "a".repeat(16_384)
        );
        assert!(request(&mut large.as_bytes(), Scope::Sites(Mode::Paid)).is_none());
    }

    #[test]
    fn dropping_an_idle_route_releases_its_port_without_a_client() {
        let (events, _rx) = mpsc::sync_channel(1);
        for scope in [Scope::Sites(Mode::Paid), Scope::GoogleCheck] {
            let route = Route::start(Browser::Yandex, scope, events.clone()).unwrap();
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], route.port));
            assert!(TcpListener::bind(addr).is_err());
            drop(route);
            TcpListener::bind(addr).expect("the idle listener must close before drop returns");
        }
    }

    #[test]
    fn a_local_non_browser_cannot_open_an_allowed_destination() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut local = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        assert_eq!(
            crate::portcheck::client_pid(&peer),
            Some(std::process::id())
        );
        local
            .write_all(b"CONNECT gemini.google.com:443 HTTP/1.1\r\n\r\n")
            .unwrap();
        let (tx, _) = mpsc::sync_channel(1);
        serve(
            &peer,
            Browser::Chrome,
            Scope::Sites(Mode::Free),
            &Sockets::default(),
            &tx,
            0,
        )
        .unwrap();
        let mut response = vec![0; DENIED.len()];
        local.read_exact(&mut response).unwrap();
        assert_eq!(response, DENIED);
    }

    #[test]
    fn switching_modes_shuts_down_live_sockets() {
        let pool = Sockets::default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut other = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        other
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let socket = Arc::new(listener.accept().unwrap().0);
        assert!(pool.track(&socket));
        pool.revoke();
        assert_eq!(other.read(&mut [0u8; 1]).unwrap(), 0);
        assert!(!pool.track(&socket));
    }
}
