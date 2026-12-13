//! Explicit FREE routes for Gemini on WSL: Windows FREE licence or HAPP.
//! A single stdio connection carries the window's tunnels. No LAN listener,
//! standard proxy environment variables, PAID credentials or shared profiles.

use super::{io, Duration, KIND_OPEN};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Group,
    Happ,
}

impl Route {
    fn ready(self) -> &'static [u8] {
        match self {
            Self::Group => b"AIU-GEMINI-FREE-1",
            Self::Happ => b"AIU-GEMINI-HAPP-1",
        }
    }

    fn accepts(self, host: &str) -> bool {
        crate::proxy::gemini_origin(host)
            && (self == Self::Happ || !crate::proxy::is_gate_host(host))
    }
}

#[cfg(test)]
#[test]
fn windows_free_is_scoped_to_gemini_and_has_a_distinct_handshake() {
    assert_ne!(Route::Group.ready(), Route::Happ.ready());
    for route in [Route::Group, Route::Happ] {
        assert!(route.accepts("gemini.google.com"));
        assert!(route.accepts("www.gstatic.com"));
        assert!(!route.accepts("example.org"));
        assert!(!route.accepts("127.0.0.1"));
        assert!(!route.accepts("user@accounts.google.com"));
    }
    assert!(!Route::Group.accepts("cloudcode-pa.googleapis.com"));
    assert!(!Route::Group.accepts("aicode.googleapis.com."));
}

#[cfg(windows)]
pub(crate) fn run(route: Route) -> i32 {
    use super::{Arc, Mutex, SocketAddr, TcpStream, Write};
    let address = SocketAddr::from(([127, 0, 0, 1], 10809));
    let connect = || TcpStream::connect_timeout(&address, Duration::from_secs(2));
    let available = match route {
        Route::Group => {
            crate::settings::wsl_gemini_group_enabled() && crate::group::get_active_key().is_some()
        }
        Route::Happ => connect().is_ok(),
    };
    if !available
        || super::write_frame(
            &Arc::new(Mutex::new(io::stdout())),
            0,
            KIND_OPEN,
            route.ready(),
        )
        .is_err()
    {
        return 1;
    }
    let serve = super::run_bridge_with(io::stdin(), io::stdout(), |target| {
        let host = std::str::from_utf8(target)
            .ok()
            .filter(|name| route.accepts(name))
            .ok_or_else(|| io::Error::other("invalid Gemini origin"))?;
        if route == Route::Group {
            return group_connection(host);
        }
        // A Windows gate name can point back to the local DNS relay.
        let host = if crate::proxy::is_gate_host(host) {
            crate::resolvers::genuine_a(host)
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("no genuine address"))?
                .to_string()
        } else {
            host.to_owned()
        };
        let mut socket = connect()?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        write!(
            socket,
            "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"
        )?;
        socket.set_write_timeout(None)?;
        // Let HAPP's response flow directly to Chrome. Waiting for the remote
        // server here would stall all the other connections on the same pipe.
        Ok(socket)
    });
    i32::from(serve.is_err())
}

#[cfg(windows)]
fn group_connection(host: &str) -> io::Result<std::net::TcpStream> {
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    // Both existing pumps take TCP streams. Create one private socket pair
    // for the hand-off and close the listening socket before opening a tunnel.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mux = TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(2))?;
    let (client, peer) = listener.accept()?;
    drop(listener);
    if peer != mux.local_addr()? {
        return Err(io::Error::other("unexpected local peer"));
    }
    let host = host.to_owned();
    std::thread::Builder::new()
        .name("gemini-free".into())
        .spawn(move || {
            if let Err(mut client) = crate::group::tunnel_wsl_gemini(client, &host) {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            }
        })?;
    Ok(mux)
}

#[cfg(target_os = "linux")]
pub(crate) use linux::Bridge;

#[cfg(target_os = "linux")]
mod linux {
    use super::super::{read_frame, write_frame, KIND_CLOSE, KIND_DATA, KIND_EOF};
    use super::*;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpStream};
    use std::path::Path;
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread;

    type Pipes = HashMap<u32, mpsc::SyncSender<Vec<u8>>>;

    pub(crate) struct Bridge {
        process: Child,
        tunnels: Tunnels<ChildStdin>,
    }

    struct Tunnels<W> {
        route: Route,
        input: Arc<Mutex<W>>,
        clients: Arc<Mutex<Option<Pipes>>>,
        next_id: AtomicU32,
    }

    impl Drop for Bridge {
        fn drop(&mut self) {
            // Close the helper even if a browser went away during startup.
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }

    impl Bridge {
        pub(crate) fn start(helper: &Path, route: Route) -> io::Result<Self> {
            if std::env::var_os("WSL_INTEROP").is_none()
                || !helper.is_absolute()
                || !helper.is_file()
                || helper
                    .extension()
                    .is_none_or(|s| !s.eq_ignore_ascii_case("exe"))
            {
                return Err(io::Error::other(
                    "Для FREE в WSL укажите полный путь к Windows-версии AI Unlocker.",
                ));
            }
            let mut process = Command::new(helper)
                .arg(match route {
                    Route::Group => "--wsl-gemini-free",
                    Route::Happ => "--wsl-gemini-happ",
                })
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            let input = process.stdin.take().expect("piped stdin");
            let output = process.stdout.take().expect("piped stdout");
            match Tunnels::start(input, output, route) {
                Ok(tunnels) => Ok(Self { process, tunnels }),
                Err(error) => {
                    let _ = process.kill();
                    let _ = process.wait();
                    Err(error)
                }
            }
        }

        pub(crate) fn forward(&self, client: &TcpStream, host: &str) -> io::Result<()> {
            self.tunnels.forward(client, host)
        }
    }

    impl<W: Write + Send> Tunnels<W> {
        fn start(
            input: W,
            mut output: impl Read + Send + 'static,
            route: Route,
        ) -> io::Result<Self> {
            let clients = Arc::new(Mutex::new(Some(Pipes::new())));
            let bridge = Self {
                route,
                input: Arc::new(Mutex::new(input)),
                clients: clients.clone(),
                next_id: AtomicU32::new(1),
            };
            let (ready, wait) = mpsc::channel();
            thread::spawn(move || {
                if matches!(read_frame(&mut output), Ok(Some((0, KIND_OPEN, ref data))) if data == route.ready())
                {
                    let _ = ready.send(());
                    while let Ok(Some((id, kind, data))) = read_frame(&mut output) {
                        let Ok(mut guard) = clients.lock() else { break };
                        let Some(pipes) = guard.as_mut() else { break };
                        if let Some(tx) = pipes.get(&id) {
                            // A stopped browser tab must never block the other tabs.
                            if kind != KIND_DATA || tx.try_send(data).is_err() {
                                pipes.remove(&id);
                            }
                        }
                    }
                }
                if let Ok(mut guard) = clients.lock() {
                    *guard = None;
                }
            });
            wait.recv_timeout(Duration::from_secs(8)).map_err(|_| io::Error::other(match route {
                Route::Happ => "Для FREE через HAPP проверьте HTTP-прокси Windows на 127.0.0.1:10809 и версию AI Unlocker.",
                Route::Group => "Проверьте, что в Windows подключена и включена лицензия FREE и установлена совместимая версия AI Unlocker.",
            }))?;
            Ok(bridge)
        }

        fn forward(&self, mut client: &TcpStream, host: &str) -> io::Result<()> {
            if !self.route.accepts(host) {
                return Err(io::Error::other("invalid Gemini origin"));
            }
            client.set_write_timeout(Some(Duration::from_secs(30)))?;
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = mpsc::sync_channel(64);
            {
                let mut guard = self
                    .clients
                    .lock()
                    .map_err(|_| io::Error::other("bridge lock"))?;
                let pipes = guard
                    .as_mut()
                    .ok_or_else(|| io::Error::other("bridge offline"))?;
                if id == 0 || pipes.len() >= 96 || pipes.contains_key(&id) {
                    return Err(io::Error::other("too many Gemini connections"));
                }
                pipes.insert(id, tx);
            }
            let opened = write_frame(&self.input, id, KIND_OPEN, host.as_bytes());
            if opened.is_ok() {
                thread::scope(|scope| {
                    let mut reader = &*client;
                    scope.spawn(move || {
                        let mut buf = [0; 32768];
                        loop {
                            match reader.read(&mut buf) {
                                Ok(0) => {
                                    // A TCP half-close still permits a response. Keep
                                    // the receiver registered until the helper ends it.
                                    if write_frame(&self.input, id, KIND_EOF, &[]).is_ok() {
                                        return;
                                    }
                                    break;
                                }
                                Ok(n)
                                    if write_frame(&self.input, id, KIND_DATA, &buf[..n])
                                        .is_ok() => {}
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                _ => break,
                            }
                        }
                        self.forget(id);
                    });
                    for data in rx {
                        if client.write_all(&data).is_err() {
                            break;
                        }
                    }
                    let _ = client.shutdown(Shutdown::Both);
                });
                let _ = write_frame(&self.input, id, KIND_CLOSE, &[]);
            }
            self.forget(id);
            // The helper relays the HTTP status. Never inject an error after it.
            opened
        }

        fn forget(&self, id: u32) {
            if let Ok(mut guard) = self.clients.lock() {
                if let Some(pipes) = guard.as_mut() {
                    pipes.remove(&id);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::net::TcpListener;
        use std::os::unix::net::UnixStream;

        #[test]
        fn half_close_keeps_reply_and_helper_loss_stops_the_route() {
            let (mut helper, io) = UnixStream::pair().unwrap();
            let tx = Arc::new(Mutex::new(helper.try_clone().unwrap()));
            let limit = Some(Duration::from_secs(3));
            helper.set_read_timeout(limit).unwrap();
            io.set_read_timeout(limit).unwrap();
            write_frame(&tx, 0, KIND_OPEN, Route::Happ.ready()).unwrap();
            let tunnels = Tunnels::start(io.try_clone().unwrap(), io, Route::Happ).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut browser = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            browser.set_read_timeout(limit).unwrap();
            let (client, _) = listener.accept().unwrap();
            thread::scope(|scope| {
                let task = scope.spawn(|| tunnels.forward(&client, "gemini.google.com"));
                assert_eq!(
                    read_frame(&mut helper).unwrap().unwrap(),
                    (1, KIND_OPEN, b"gemini.google.com".to_vec())
                );
                browser.write_all(b"request").unwrap();
                browser.shutdown(Shutdown::Write).unwrap();
                let mut request = Vec::new();
                loop {
                    let (id, kind, data) = read_frame(&mut helper).unwrap().unwrap();
                    assert_eq!(id, 1);
                    if kind == KIND_EOF {
                        break;
                    }
                    assert_eq!(kind, KIND_DATA);
                    request.extend(data);
                }
                assert_eq!(request, b"request");
                write_frame(&tx, 1, KIND_DATA, b"response").unwrap();
                helper.shutdown(Shutdown::Write).unwrap();
                let mut reply = Vec::new();
                browser.read_to_end(&mut reply).unwrap();
                assert_eq!(reply, b"response");
                task.join().unwrap().unwrap();
            });
            assert!(tunnels.forward(&client, "gemini.google.com").is_err());
        }
    }
}
