//! A successful bind does not mean Windows will deliver UDP/53 to us.
//! Check the exact listener, independently of the DNS cache, hosts and upstreams.
use super::{dns_client, gate, log};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

fn probe(addr: SocketAddr, timeout: Duration) -> io::Result<()> {
    // own_answer always synthesises an empty AAAA response for this name,
    // even when the TCP loopback listeners are disabled.
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    client.set_read_timeout(Some(timeout))?;
    client.connect(addr)?;
    let id = client.local_addr()?.port();
    let query = dns_client::build_query_for_type("daily-cloudcode-pa.googleapis.com", id, 28);
    let expected = dns_client::synth_reply(&query, None, 0).expect("valid local query");
    client.send(&query)?;
    let mut reply = [0; 512];
    let len = client.recv(&mut reply)?;
    if reply[..len] != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected DNS reply",
        ));
    }
    Ok(())
}

#[derive(Default)]
struct Delivery {
    misses: u8,
}

impl Delivery {
    fn update(&mut self, success: bool) -> Option<bool> {
        let was_blocked = self.misses >= 3;
        self.misses = if success {
            0
        } else {
            self.misses.saturating_add(1)
        };
        let blocked = self.misses >= 3;
        (blocked != was_blocked).then_some(blocked)
    }
}

// One monitor per successful bind. Join it before rebinding so a late probe
// cannot overwrite a newer bind error. Never hold a clone of the listener.
pub(super) fn serve(sock: &UdpSocket, addr: SocketAddr) {
    std::thread::scope(|scope| {
        let (stop, rx) = mpsc::channel::<()>();
        scope.spawn(move || {
            let mut state = Delivery::default();
            let mut delay = Duration::from_secs(2);
            while let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(delay) {
                let result = probe(addr, Duration::from_secs(2));
                match (state.update(result.is_ok()), result) {
                    (Some(true), Err(err)) => {
                        let error = err.to_string();
                        log(&format!(
                            "DNS: нет ожидаемого ответа от {addr} по UDP: {error}"
                        ));
                        gate::set_blocker(
                            "dns",
                            Some(gate::Blocker {
                                what: "dns".into(),
                                addr: addr.to_string(),
                                cause: "udp_delivery".into(),
                                by: String::new(),
                                error,
                            }),
                        );
                    }
                    (Some(false), Ok(())) => {
                        log(&format!("DNS: ответы от {addr} по UDP восстановлены"));
                        gate::set_blocker("dns", None);
                    }
                    _ => {}
                }
                delay = Duration::from_secs(if matches!(state.misses, 1 | 2) { 3 } else { 30 });
            }
        });
        super::serve_queries(sock);
        drop(stop);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    // Run manually with the installed relay listening. A UDP/53 filter
    // should make this fail even when Get-NetUDPEndpoint shows the socket.
    #[test]
    #[ignore = "requires a running local DNS relay"]
    fn installed_relay_answers_on_loopback() -> io::Result<()> {
        probe(super::super::listen_addr(), Duration::from_secs(2))
    }

    #[test]
    fn only_sustained_failure_and_recovery_change_the_card() {
        let mut state = Delivery::default();
        let changes: Vec<_> = [false, false, true, false, false, false, false, true, true]
            .into_iter()
            .filter_map(|ok| state.update(ok))
            .collect();
        assert_eq!(changes, [true, false]);
    }

    #[test]
    fn probe_requires_our_answer_not_just_a_bound_socket() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = server.local_addr().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for corrupt in [false, true] {
                    let mut buf = [0; 512];
                    let (len, from) = server.recv_from(&mut buf).unwrap();
                    let q = &buf[..len];
                    let name = dns_client::question_name(q).unwrap();
                    let mut reply = super::super::own_answer(q, &name).unwrap();
                    if corrupt {
                        reply[0] ^= 1;
                    }
                    server.send_to(&reply, from).unwrap();
                }
            });
            probe(addr, Duration::from_secs(2)).unwrap();
            assert_eq!(
                probe(addr, Duration::from_secs(2)).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        });
        assert!(probe(addr, Duration::from_millis(100)).is_err());
    }
}
