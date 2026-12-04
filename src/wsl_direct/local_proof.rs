//! One finite proof of an authenticated local peer. The socket carries only
//! nonces and authentication tags, and exits before any application setup.

use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fd::AsFd;
use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use rustix::io::Errno;
use std::ffi::{OsStr, OsString};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[path = "local_proof_wire.rs"]
mod wire;
use wire::{transcript, Role, BOOTSTRAP_LEN, BUDGET, KEY_LEN, NONCE_LEN, RELAY_ENVIRONMENT, RELAY_OPTIONS, RELAY_RESPONSE, RELAY_SOCKET, TAG_LEN};

type Result<T> = std::result::Result<T, &'static str>;

pub(crate) fn run(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let deadline = Instant::now() + BUDGET;
    let port = proof_port(&mut args)?;
    let bootstrap = read_bootstrap(deadline)?;
    let (secret, session) = bootstrap.split_at(KEY_LEN);
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut guest_nonce = [0; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut guest_nonce)
        .map_err(|_| "local proof nonce unavailable")?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, remaining(deadline)?)
        .map_err(|_| "local proof connection failed")?;

    send_record(&mut stream, &guest_nonce, deadline)?;
    let mut host_reply = [0; NONCE_LEN + TAG_LEN];
    receive_record(&mut stream, &mut host_reply, deadline)?;
    let (host_nonce, host_tag) = host_reply.split_at(NONCE_LEN);
    hmac::verify(
        &key,
        &transcript(Role::Host, port, session, &guest_nonce, host_nonce),
        host_tag,
    )
    .map_err(|_| "local proof host authentication failed")?;

    let guest_tag = hmac::sign(
        &key,
        &transcript(Role::Guest, port, session, &guest_nonce, host_nonce),
    );
    send_record(&mut stream, guest_tag.as_ref(), deadline)?;
    let mut accept_tag = [0; TAG_LEN];
    receive_record(&mut stream, &mut accept_tag, deadline)?;
    hmac::verify(
        &key,
        &transcript(Role::Accept, port, session, &guest_nonce, host_nonce),
        &accept_tag,
    )
    .map_err(|_| "local proof acceptance authentication failed")?;
    remaining(deadline).map(|_| ())
}

fn proof_port(args: &mut impl Iterator<Item = OsString>) -> Result<u16> {
    let port = args.next().as_deref().and_then(port_argument).ok_or("invalid local proof port")?;
    if args.next().is_some() {
        return Err("unexpected local proof argument");
    }
    Ok(port)
}

pub(crate) fn port_argument(argument: &OsStr) -> Option<u16> {
    let text = argument.to_str()?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) { return None; }
    text.parse::<u16>().ok().filter(|&port| port != 0)
}

/// Hold the exact loopback socket silent until Windows receives its native
/// reverse tuple. The only on-socket bytes are a fixed nonforwarding request.
pub(crate) fn run_desktop_relay(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let deadline = Instant::now() + BUDGET;
    let port = proof_port(&mut args)?;
    let mut stdout = std::io::stdout().lock();
    if let Err(issue) = crate::desktop_relay_environment::receive(port) {
        let mut record = [0; 6];
        record[..4].copy_from_slice(&RELAY_ENVIRONMENT);
        record[5] = issue.wire();
        stdout.write_all(&record).and_then(|_| stdout.flush()).map_err(|_| "Desktop relay environment result delivery failed")?;
        return Err("Desktop relay environment is unconfirmed");
    }
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&endpoint, remaining(deadline)?)
        .map_err(|_| "Desktop relay loopback connection failed")?;
    let SocketAddr::V4(local) = stream.local_addr().map_err(|_| "Desktop relay socket unavailable")? else {
        return Err("Desktop relay socket is not IPv4");
    };
    if local.ip() != &Ipv4Addr::LOCALHOST || local.port() == port || local.port() == 0
        || stream.peer_addr().ok() != Some(endpoint) {
        return Err("Desktop relay socket tuple differs");
    }
    let mut ready = [0; 6];
    ready[..4].copy_from_slice(&RELAY_SOCKET);
    ready[4..].copy_from_slice(&local.port().to_be_bytes());
    stdout.write_all(&ready).and_then(|_| stdout.flush()).map_err(|_| "Desktop relay tuple delivery failed")?;
    let stdin = rustix::stdio::stdin();
    let mut go = [0];
    wait_for(&stdin, PollFlags::IN, deadline)?;
    if rustix::io::read(&stdin, &mut go).ok() != Some(1) || go != [1] {
        return Err("Desktop relay socket owner was not confirmed");
    }
    send_record(&mut stream, RELAY_OPTIONS, deadline)?;
    let mut response = [0; RELAY_RESPONSE.len()];
    receive_record(&mut stream, &mut response, deadline)?;
    if &response != RELAY_RESPONSE {
        return Err("Desktop relay did not return the expected local response");
    }
    remaining(deadline).map(|_| ())
}

fn read_bootstrap(deadline: Instant) -> Result<[u8; BOOTSTRAP_LEN]> {
    let stdin = rustix::stdio::stdin();
    let original = fcntl_getfl(&stdin).map_err(|_| "local proof bootstrap unavailable")?;
    fcntl_setfl(&stdin, original | OFlags::NONBLOCK)
        .map_err(|_| "local proof bootstrap unavailable")?;
    let mut record = [0; BOOTSTRAP_LEN];
    let mut received = 0;
    let result = (|| {
        loop {
            wait_for(&stdin, PollFlags::IN, deadline)?;
            let mut extra = [0; 1];
            let target = if received == BOOTSTRAP_LEN {
                &mut extra[..]
            } else {
                &mut record[received..]
            };
            match rustix::io::read(&stdin, target) {
                Ok(0) if received == BOOTSTRAP_LEN => break,
                Ok(0) => return Err("local proof bootstrap truncated"),
                Ok(_) if received == BOOTSTRAP_LEN => return Err("local proof bootstrap oversized"),
                Ok(count) => received += count,
                Err(Errno::INTR | Errno::AGAIN) => {}
                Err(_) => return Err("local proof bootstrap read failed"),
            }
        }
        remaining(deadline)?;
        Ok(record)
    })();
    let restored = fcntl_setfl(&stdin, original).map_err(|_| "local proof bootstrap release failed");
    let record = result?;
    restored?;
    Ok(record)
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or("local proof deadline expired")
}

fn wait_for(fd: &impl AsFd, events: PollFlags, deadline: Instant) -> Result<()> {
    let mut fds = [PollFd::new(fd, events)];
    loop {
        let budget = remaining(deadline)?;
        let timeout = Timespec {
            tv_sec: budget.as_secs() as _,
            tv_nsec: budget.subsec_nanos() as _,
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Ok(_) => {
                let received = fds[0].revents();
                if received.intersects(PollFlags::ERR | PollFlags::NVAL)
                    || !(received.contains(events)
                        || (events == PollFlags::IN && received.contains(PollFlags::HUP)))
                {
                    return Err("local proof I/O unavailable");
                }
                return remaining(deadline).map(|_| ());
            }
            Err(_) => return Err("local proof I/O unavailable"),
        }
    }
}

fn receive_record(stream: &mut TcpStream, mut record: &mut [u8], deadline: Instant) -> Result<()> {
    while !record.is_empty() {
        wait_for(stream, PollFlags::IN, deadline)?;
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| "local proof read unavailable")?;
        match stream.read(record) {
            Ok(0) => return Err("local proof peer record truncated"),
            Ok(count) => record = &mut record[count..],
            Err(error) if retry(&error) => {}
            Err(_) => return Err("local proof peer read failed"),
        }
    }
    remaining(deadline).map(|_| ())
}

fn send_record(stream: &mut TcpStream, mut record: &[u8], deadline: Instant) -> Result<()> {
    while !record.is_empty() {
        wait_for(stream, PollFlags::OUT, deadline)?;
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| "local proof write unavailable")?;
        match stream.write(record) {
            Ok(0) => return Err("local proof peer stopped receiving"),
            Ok(count) => record = &record[count..],
            Err(error) if retry(&error) => {}
            Err(_) => return Err("local proof peer write failed"),
        }
    }
    remaining(deadline).map(|_| ())
}

fn retry(error: &std::io::Error) -> bool {
    matches!(error.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut)
}
