use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustls::ClientConnection;

use super::idle_expired;

pub(crate) struct GroupTransferOutcome {
    pub upload_eof: bool,
    pub download_eof: bool,
    pub error: Option<std::io::Error>,
    pub cancelled: bool,
    pub client_shutdown: std::io::Result<()>,
    pub upstream_shutdown: std::io::Result<()>,
}

/// `closed` is set when the server ended the stream cleanly (close_notify): rustls
/// then stops asking to read, so the socket never reports EOF by itself.
fn drain_tls_reader(
    conn: &mut ClientConnection,
    pending: &mut Vec<u8>,
    closed: &mut bool,
    failure: &mut Option<std::io::Error>,
) -> bool {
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
            Err(error) => {
                failure.get_or_insert(error);
                break;
            }
        }
    }
    moved
}

pub(super) fn transfer(
    mut client: TcpStream,
    mut conn: ClientConnection,
    mut upstream_sock: TcpStream,
    leftover: Vec<u8>,
    prefetched: Vec<u8>,
    stop: &AtomicBool,
) -> GroupTransferOutcome {
    let mut failure = None;
    let mut awaiting = false;
    let client_setup = client.set_nonblocking(true);
    let upstream_setup = upstream_sock.set_nonblocking(true);
    if let Err(error) = client_setup.and(upstream_setup) {
        return GroupTransferOutcome {
            upload_eof: false,
            download_eof: false,
            error: Some(error),
            cancelled: stop.load(Ordering::Acquire),
            client_shutdown: client.shutdown(Shutdown::Both),
            upstream_shutdown: upstream_sock.shutdown(Shutdown::Both),
        };
    }
    if let Err(error) = conn.writer().write_all(&prefetched) {
        failure = Some(error);
    } else if !prefetched.is_empty() {
        awaiting = true;
        if let Some(activity) = crate::routes::serving_activity() {
            activity.to_upstream(prefetched.len() as u64);
        }
    }
    let activity = crate::routes::serving_activity();
    let mut buf = [0u8; 16 * 1024];
    let mut pending: Vec<u8> = leftover;
    let mut idle = Duration::ZERO;
    let mut backoff = crate::proxy::PUMP_MIN_SLEEP;
    let mut client_eof = false;
    let mut upstream_eof = false;
    let mut closed = false;
    let mut clean_upload_eof = false;
    let mut clean_download_eof = false;
    let mut client_write_closed = false;
    let mut was_cancelled = false;

    while !(client_eof && upstream_eof && pending.is_empty() && !conn.wants_write()) {
        if stop.load(Ordering::Acquire) {
            was_cancelled = true;
            break;
        }
        if failure.is_some() {
            break;
        }
        let mut moved = false;
        let mut payload = false;

        if !upstream_eof && conn.wants_read() {
            match conn.read_tls(&mut upstream_sock) {
                Ok(0) => {
                    let _ = conn.process_new_packets();
                    let m = drain_tls_reader(&mut conn, &mut pending, &mut closed, &mut failure);
                    moved |= m;
                    if m {
                        payload = true;
                    }
                    upstream_eof = true;
                    clean_download_eof = closed;
                    if !closed {
                        failure.get_or_insert_with(|| {
                            std::io::Error::new(
                                ErrorKind::UnexpectedEof,
                                "group TLS ended without close notification",
                            )
                        });
                    }
                }
                Ok(_) => match conn.process_new_packets() {
                    Ok(_) => moved = true,
                    Err(error) => {
                        failure.get_or_insert_with(|| {
                            std::io::Error::new(ErrorKind::InvalidData, error)
                        });
                        let _ = drain_tls_reader(&mut conn, &mut pending, &mut closed, &mut failure);
                        client_eof = true;
                        upstream_eof = true;
                    }
                },
                Err(e) if crate::proxy::would_block(&e) => {}
                Err(error) => {
                    failure.get_or_insert(error);
                    let _ = drain_tls_reader(&mut conn, &mut pending, &mut closed, &mut failure);
                    client_eof = true;
                    upstream_eof = true;
                }
            }
        }

        // Drain reader unconditionally if there are decrypted packets waiting
        if pending.is_empty() {
            let m = drain_tls_reader(&mut conn, &mut pending, &mut closed, &mut failure);
            if m {
                moved = true;
                payload = true;
                awaiting = false;
            }
            if closed && !upstream_eof {
                upstream_eof = true;
                clean_download_eof = true;
            }
        }

        while !pending.is_empty() {
            match client.write(&pending) {
                Ok(0) => {
                    failure.get_or_insert_with(|| ErrorKind::WriteZero.into());
                    client_eof = true;
                    upstream_eof = true;
                    pending.clear();
                }
                Ok(n) => {
                    pending.drain(..n);
                    if let Some(a) = &activity {
                        a.to_client(n as u64);
                    }
                    moved = true;
                    payload = true;
                }
                Err(e) if crate::proxy::would_block(&e) => break,
                Err(error) => {
                    failure.get_or_insert(error);
                    client_eof = true;
                    upstream_eof = true;
                    pending.clear();
                }
            }
        }
        if !client_eof {
            match client.read(&mut buf) {
                Ok(0) => {
                    conn.send_close_notify();
                    client_eof = true;
                    clean_upload_eof = true;
                }
                Ok(n) => {
                    if let Err(error) = conn.writer().write_all(&buf[..n]) {
                        failure.get_or_insert(error);
                        client_eof = true;
                        upstream_eof = true;
                    } else {
                        if let Some(a) = &activity {
                            a.to_upstream(n as u64);
                        }
                        moved = true;
                        payload = true;
                        awaiting = true;
                    }
                }
                Err(e) if crate::proxy::would_block(&e) => {}
                Err(error) => {
                    failure.get_or_insert(error);
                    conn.send_close_notify();
                    client_eof = true;
                }
            }
        }
        while conn.wants_write() {
            match conn.write_tls(&mut upstream_sock) {
                Ok(0) => {
                    failure.get_or_insert_with(|| ErrorKind::WriteZero.into());
                    break;
                }
                Ok(_) => moved = true,
                Err(e) if crate::proxy::would_block(&e) => break,
                Err(error) => {
                    failure.get_or_insert(error);
                    client_eof = true;
                    upstream_eof = true;
                    break;
                }
            }
        }

        if upstream_eof {
            // Plaintext rustls already decrypted is still owed to the client:
            // take all of it before calling the upstream finished.
            if drain_tls_reader(&mut conn, &mut pending, &mut closed, &mut failure) {
                moved = true;
            }
            if pending.is_empty() && clean_download_eof && !client_write_closed {
                match client.shutdown(Shutdown::Write) {
                    Ok(()) => client_write_closed = true,
                    Err(error) => {
                        failure.get_or_insert(error);
                        break;
                    }
                }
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
        if idle_expired(idle, awaiting) {
            failure.get_or_insert_with(|| ErrorKind::TimedOut.into());
            break;
        }
    }

    if was_cancelled {
        return GroupTransferOutcome {
            upload_eof: clean_upload_eof,
            download_eof: clean_download_eof,
            error: failure,
            cancelled: true,
            client_shutdown: client.shutdown(Shutdown::Both),
            upstream_shutdown: upstream_sock.shutdown(Shutdown::Both),
        };
    }
    conn.send_close_notify();
    let deadline = Instant::now() + crate::proxy::PUMP_MAX_SLEEP;
    while conn.wants_write() && Instant::now() < deadline {
        match conn.write_tls(&mut upstream_sock) {
            Ok(0) => {
                failure.get_or_insert_with(|| ErrorKind::WriteZero.into());
                break;
            }
            Ok(_) => {}
            Err(error) => {
                failure.get_or_insert(error);
                break;
            }
        }
    }
    if conn.wants_write() {
        failure.get_or_insert_with(|| ErrorKind::TimedOut.into());
    }
    if let Err(error) = upstream_sock.flush() {
        failure.get_or_insert(error);
    }
    let upstream_shutdown = upstream_sock.shutdown(Shutdown::Both);
    let client_shutdown = if client_write_closed {
        Ok(())
    } else {
        client.shutdown(Shutdown::Write)
    };
    GroupTransferOutcome {
        upload_eof: clean_upload_eof,
        download_eof: clean_download_eof,
        error: failure,
        cancelled: false,
        client_shutdown,
        upstream_shutdown,
    }
}

#[cfg(test)]
#[path = "tls_test_fixture.rs"]
mod tls_test_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use std::sync::Arc;

    struct TestGroupWorker {
        handle: Option<thread::JoinHandle<GroupTransferOutcome>>,
        cancelled: Arc<AtomicBool>,
    }

    impl TestGroupWorker {
        fn join(mut self) -> thread::Result<GroupTransferOutcome> {
            self.handle.take().unwrap().join()
        }
    }

    impl Drop for TestGroupWorker {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                self.cancelled.store(true, Ordering::Release);
                let _ = handle.join();
            }
        }
    }

    struct TestServerWorker(Option<thread::JoinHandle<std::io::Result<Vec<u8>>>>);

    impl TestServerWorker {
        fn join(mut self) -> thread::Result<std::io::Result<Vec<u8>>> {
            self.0.take().unwrap().join()
        }
    }

    impl Drop for TestServerWorker {
        fn drop(&mut self) {
            if let Some(handle) = self.0.take() {
                let _ = handle.join();
            }
        }
    }

    fn tls_test_pair() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let a = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (b, _) = listener.accept().unwrap();
        for socket in [&a, &b] {
            socket
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(4)))
                .unwrap();
        }
        (a, b)
    }

    fn tls_test_configs() -> (rustls::ClientConfig, rustls::ServerConfig) {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
        let cert = CertificateDer::from(hex::decode(tls_test_fixture::CERT_DER_HEX).unwrap());
        let key = PrivatePkcs8KeyDer::from(hex::decode(tls_test_fixture::KEY_DER_HEX).unwrap());
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (client, server)
    }

    #[test]
    fn group_tls_download_fin_preserves_late_upload_and_both_prefixes() {
        let (client_config, server_config) = tls_test_configs();
        let mut connection = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let (mut peer, client) = tls_test_pair();
        let (mut upstream, server) = tls_test_pair();
        let cancelled = Arc::new(AtomicBool::new(false));
        let server_worker = TestServerWorker(Some(thread::spawn(move || -> std::io::Result<Vec<u8>> {
            let connection = rustls::ServerConnection::new(Arc::new(server_config))
                .map_err(std::io::Error::other)?;
            let mut stream = rustls::StreamOwned::new(connection, server);
            stream.write_all(b"body")?;
            stream.conn.send_close_notify();
            stream.flush()?;
            let mut upload = Vec::new();
            stream.read_to_end(&mut upload)?;
            Ok(upload)
        })));
        let handshake = (|| -> std::io::Result<()> {
            while connection.is_handshaking() {
                connection.complete_io(&mut upstream)?;
            }
            Ok(())
        })();
        if let Err(error) = handshake {
            let _ = upstream.shutdown(Shutdown::Both);
            let _ = server_worker.join();
            panic!("client TLS handshake failed: {error}");
        }
        assert!(!connection.is_handshaking());
        let flag = Arc::clone(&cancelled);
        let worker = TestGroupWorker {
            handle: Some(thread::spawn(move || {
                transfer(client, connection, upstream, b"prefix".to_vec(), b"first".to_vec(), &flag)
            })),
            cancelled: Arc::clone(&cancelled),
        };
        let mut downloaded = Vec::new();
        let download_result = peer.read_to_end(&mut downloaded);
        let late_result = peer.write_all(b"late");
        let _ = peer.shutdown(Shutdown::Write);
        let server_result = server_worker.join();
        if download_result.is_err() || late_result.is_err() || !matches!(&server_result, Ok(Ok(_))) {
            cancelled.store(true, Ordering::Release);
            let _ = peer.shutdown(Shutdown::Both);
        }
        let outcome = worker.join().unwrap();
        download_result.unwrap();
        late_result.unwrap();
        assert_eq!(downloaded, b"prefixbody", "upload_eof={} download_eof={} error={:?} cancelled={} client_shutdown={:?} upstream_shutdown={:?} server={:?}", outcome.upload_eof, outcome.download_eof, outcome.error, outcome.cancelled, outcome.client_shutdown, outcome.upstream_shutdown, server_result);
        assert_eq!(server_result.unwrap().unwrap(), b"firstlate");
        assert!(outcome.upload_eof && outcome.download_eof && outcome.error.is_none() && !outcome.cancelled);
        assert!(outcome.client_shutdown.is_ok() && outcome.upstream_shutdown.is_ok());
    }

    #[test]
    fn group_tls_upload_fin_keeps_download_open() {
        let (client_config, server_config) = tls_test_configs();
        let mut connection = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let (mut peer, client) = tls_test_pair();
        let (mut upstream, server) = tls_test_pair();
        let cancelled = Arc::new(AtomicBool::new(false));
        let server_worker = TestServerWorker(Some(thread::spawn(move || -> std::io::Result<Vec<u8>> {
            let connection = rustls::ServerConnection::new(Arc::new(server_config))
                .map_err(std::io::Error::other)?;
            let mut stream = rustls::StreamOwned::new(connection, server);
            let mut upload = Vec::new();
            stream.read_to_end(&mut upload)?;
            stream.write_all(b"body")?;
            stream.conn.send_close_notify();
            stream.flush()?;
            Ok(upload)
        })));
        let handshake = (|| -> std::io::Result<()> {
            while connection.is_handshaking() {
                connection.complete_io(&mut upstream)?;
            }
            Ok(())
        })();
        if let Err(error) = handshake {
            let _ = upstream.shutdown(Shutdown::Both);
            let _ = server_worker.join();
            panic!("client TLS handshake failed: {error}");
        }
        assert!(!connection.is_handshaking());
        let flag = Arc::clone(&cancelled);
        let worker = TestGroupWorker {
            handle: Some(thread::spawn(move || {
                transfer(client, connection, upstream, b"prefix".to_vec(), b"first".to_vec(), &flag)
            })),
            cancelled: Arc::clone(&cancelled),
        };
        let sent = peer.write_all(b"late").and_then(|_| peer.shutdown(Shutdown::Write));
        let mut downloaded = Vec::new();
        let download_result = peer.read_to_end(&mut downloaded);
        let server_result = server_worker.join();
        if sent.is_err() || download_result.is_err() || !matches!(&server_result, Ok(Ok(_))) {
            cancelled.store(true, Ordering::Release);
            let _ = peer.shutdown(Shutdown::Both);
        }
        let outcome = worker.join().unwrap();
        sent.unwrap();
        download_result.unwrap();
        assert_eq!(downloaded, b"prefixbody", "upload_eof={} download_eof={} error={:?} cancelled={} client_shutdown={:?} upstream_shutdown={:?} server={:?}", outcome.upload_eof, outcome.download_eof, outcome.error, outcome.cancelled, outcome.client_shutdown, outcome.upstream_shutdown, server_result);
        assert_eq!(server_result.unwrap().unwrap(), b"firstlate");
        assert!(outcome.upload_eof && outcome.download_eof && outcome.error.is_none() && !outcome.cancelled);
        assert!(outcome.client_shutdown.is_ok() && outcome.upstream_shutdown.is_ok());
    }
}
