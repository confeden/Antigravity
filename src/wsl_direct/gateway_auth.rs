//! One private NAT gateway session's proxy credential.

use ring::{hmac, rand::{SecureRandom, SystemRandom}};
use std::io::{self, Read};
use std::net::SocketAddrV4;
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};

const BOOTSTRAP: &[u8] = b"AGWSLA1\0";
const SECRET_BYTES: usize = 32;
pub(crate) const FRAME_BYTES: usize = BOOTSTRAP.len() + SECRET_BYTES;
const USER: &str = "ag";
const BASIC_TOKEN_BYTES: usize = (USER.len() + 1 + 2 * SECRET_BYTES).div_ceil(3) * 4;
/// Structural minimum for any authenticated CONNECT, including the header terminator.
pub(crate) const MIN_CONNECT_HEADER_BYTES: usize =
    b"CONNECT a:1 HTTP/1.0\r\nProxy-Authorization:Basic ".len() + BASIC_TOKEN_BYTES + b"\r\n\r\n".len();

// Deliberately no Debug, Display, Clone or serialization.
pub(crate) struct GatewayCredential([u8; SECRET_BYTES]);

impl GatewayCredential {
    pub(crate) fn generate() -> Result<Self, &'static str> {
        let mut bytes = [0; SECRET_BYTES];
        SystemRandom::new().fill(&mut bytes).map_err(|_| "gateway credential entropy unavailable")?;
        Ok(Self(bytes))
    }

    pub(crate) fn frame(&self) -> [u8; FRAME_BYTES] {
        let mut frame = [0; FRAME_BYTES];
        frame[..BOOTSTRAP.len()].copy_from_slice(BOOTSTRAP);
        frame[BOOTSTRAP.len()..].copy_from_slice(&self.0);
        frame
    }

    pub(crate) fn receive(input: &mut impl Read) -> io::Result<Self> {
        for expected in BOOTSTRAP {
            let mut actual = [0];
            input.read_exact(&mut actual)?;
            if actual[0] != *expected {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid gateway bootstrap"));
            }
        }
        let mut bytes = [0; SECRET_BYTES];
        input.read_exact(&mut bytes)?;
        Ok(Self(bytes))
    }

    pub(crate) fn proxy_url(&self, endpoint: SocketAddrV4) -> String {
        format!("http://{USER}:{}@{endpoint}", hex::encode(self.0))
    }

    pub(crate) fn verifier(self, stop: Arc<AtomicBool>) -> ProxyVerifier {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.0);
        let expected = crate::upstream::basic(&format!("{USER}:{}", hex::encode(self.0)));
        let tag = hmac::sign(&key, expected.as_bytes());
        ProxyVerifier { key, tag, stop }
    }

    #[cfg(test)]
    pub(crate) fn fixture(value: u8) -> Self {
        Self([value; SECRET_BYTES])
    }
}

pub(crate) struct ProxyVerifier {
    key: hmac::Key,
    tag: hmac::Tag,
    stop: Arc<AtomicBool>,
}

impl ProxyVerifier {
    pub(crate) fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    pub(crate) fn accepts(&self, headers: &[httparse::Header<'_>]) -> bool {
        if self.is_stopped() {
            return false;
        }
        let mut auth = headers
            .iter()
            .filter(|header| header.name.eq_ignore_ascii_case("Proxy-Authorization"));
        let Some(header) = auth.next() else { return false; };
        if auth.next().is_some() {
            return false;
        }
        let Some(space) = header.value.iter().position(|&byte| byte == b' ') else { return false; };
        let (scheme, token) = header.value.split_at(space);
        scheme.eq_ignore_ascii_case(b"Basic")
            && hmac::verify(&self.key, &token[1..], self.tag.as_ref()).is_ok()
            && !self.is_stopped()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn bootstrap_is_exact_and_does_not_consume_hold() {
        let expected = GatewayCredential::fixture(b'H').frame();
        let mut stream = Cursor::new([expected.as_slice(), b"H"].concat());
        assert!(GatewayCredential::receive(&mut stream).unwrap().frame() == expected);
        let mut next = [0];
        stream.read_exact(&mut next).unwrap();
        assert_eq!(next, [b'H']);
        for size in 0..FRAME_BYTES {
            assert!(GatewayCredential::receive(&mut &expected[..size]).is_err());
        }
        let mut invalid = expected;
        invalid[0] = b'H';
        let mut invalid = Cursor::new(invalid);
        assert!(GatewayCredential::receive(&mut invalid).is_err());
        assert_eq!(invalid.position(), 1); // Reject a leading H without waiting for a remainder.
    }
}
