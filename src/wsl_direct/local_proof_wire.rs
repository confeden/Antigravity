//! Fixed transcript shared by the two local WSL proof endpoints.

use std::time::Duration;

pub(super) const BUDGET: Duration = Duration::from_secs(15);
pub(super) const RELAY_SOCKET: [u8; 4] = *b"AGR1";
pub(super) const RELAY_ENVIRONMENT: [u8; 4] = *b"AGE1";
pub(super) const RELAY_OPTIONS: &[u8] = b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
pub(super) const RELAY_RESPONSE: &[u8; 35] = b"HTTP/1.1 405 Method Not Allowed\r\n\r\n";
const DOMAIN: &[u8] = b"ag-wsl-local-proof-v1\0";
pub(super) const KEY_LEN: usize = 32;
pub(super) const SESSION_LEN: usize = 16;
pub(super) const NONCE_LEN: usize = 32;
pub(super) const TAG_LEN: usize = 32;
pub(super) const BOOTSTRAP_LEN: usize = KEY_LEN + SESSION_LEN;
const TRANSCRIPT_LEN: usize = DOMAIN.len() + 1 + 2 + SESSION_LEN + 2 * NONCE_LEN;

#[repr(u8)]
pub(super) enum Role {
    Host = 1,
    Guest = 2,
    Accept = 3,
}

pub(super) fn transcript(
    role: Role,
    port: u16,
    session: &[u8],
    guest_nonce: &[u8; NONCE_LEN],
    host_nonce: &[u8],
) -> [u8; TRANSCRIPT_LEN] {
    let mut result = [0; TRANSCRIPT_LEN];
    let (domain, body) = result.split_at_mut(DOMAIN.len());
    domain.copy_from_slice(DOMAIN);
    body[0] = role as u8;
    body[1..3].copy_from_slice(&port.to_be_bytes());
    let (session_field, nonces) = body[3..].split_at_mut(SESSION_LEN);
    session_field.copy_from_slice(session);
    nonces[..NONCE_LEN].copy_from_slice(guest_nonce);
    nonces[NONCE_LEN..].copy_from_slice(host_nonce);
    result
}
