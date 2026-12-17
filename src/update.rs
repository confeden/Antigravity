//! New-version check against GitHub Releases and the nova.gratis mirror.
//!
//! Synchronous on purpose, like the rest of the crate: HTTP/1.1 over a rustls
//! stream, the same pattern `doh.rs` and `proxy.rs` already use. The GUI runs
//! checks and downloads on background threads and never on the paint loop.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const RELEASES_LATEST_URL: &str = "https://github.com/confeden/Antigravity/releases/latest";
pub const NOVA_DOWNLOAD_URL: &str = "https://nova.gratis/download/#aiunlocker";
pub const UPDATED_FLAG: &str = "--updated";
#[cfg(any(unix, test))]
pub const HANDOFF_FLAG: &str = "--finish-app-update";

const API_HOST: &str = "api.github.com";
const API_PATH: &str = "/repos/confeden/Antigravity/releases/latest";
const GITHUB_WEB_HOST: &str = "github.com";
const GITHUB_LATEST_PATH: &str = "/confeden/Antigravity/releases/latest";
const NOVA_HOST: &str = "nova.gratis";
const NOVA_MANIFEST_PATH: &str = "/download/releases.json";

const CHECK_INTERVAL: Duration = Duration::from_secs(4 * 60 * 60);
const ERROR_BACKOFF: &[Duration] = &[
    Duration::from_secs(15),
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    Duration::from_secs(60 * 60),
];

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const ADDR_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_IO_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_BODY: usize = 512 * 1024;
const PROGRESS_STEP_BYTES: u64 = 64 * 1024;

/// The version this binary shipped as, in the form the release tags use.
///
/// `CARGO_PKG_VERSION` only ever holds the three-digit part (`2.12.2`) because
/// `build_rust.py` deliberately keeps the fourth digit out of Cargo.toml — a
/// changed Cargo version re-salts every licence key (I2). So the full shipped
/// name (`2.12.2_3`) comes from build.rs instead. Without it a `_3` build would
/// compare itself against tag `v2.12.2_3` as if it were `2.12.2`, and claim an
/// update that does not exist.
pub fn current_version() -> &'static str {
    option_env!("AG_FULL_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

pub fn started_after_install() -> bool {
    std::env::args_os().any(|arg| arg == UPDATED_FLAG)
}

/// Information about a GitHub release asset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
    #[serde(default)]
    pub mirror_urls: Vec<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub digest: Option<String>,
}

/// Details of the latest release fetched from the GitHub API or mirror.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub html_url: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prefer_mirror: bool,
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

impl ReleaseInfo {
    /// Returns true if this release is strictly newer than the currently running binary.
    pub fn is_newer_than_current(&self) -> bool {
        !self.draft && !self.prerelease && is_newer_version(&self.tag_name, current_version())
    }

    /// Strips leading 'v' / 'V' and whitespace from tag name for display.
    pub fn display_version(&self) -> &str {
        self.tag_name
            .trim()
            .trim_start_matches(|c| c == 'v' || c == 'V')
    }
}

/// Progress update emitted while downloading an installer package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadProgress {
    pub downloaded: u64,
    pub total: u64,
    pub source: &'static str,
}

/// Current state of the background update checker.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CheckStatus {
    #[default]
    Checking,
    UpToDate,
    Available(String),
    Failed(String),
}

/// Message emitted from the background update watcher to the UI.
#[derive(Debug, Clone)]
pub struct UpdateEvent {
    pub release: Option<ReleaseInfo>,
    pub status: CheckStatus,
}

/// Handle allowing the UI to trigger an immediate update check.
pub struct UpdateWatcher {
    trigger: Option<std::sync::mpsc::Sender<()>>,
}

impl UpdateWatcher {
    pub fn inert() -> Self {
        Self { trigger: None }
    }

    pub fn check_now(&self) {
        if let Some(tx) = &self.trigger {
            let _ = tx.send(());
        }
    }
}

fn version_parts(version: &str) -> Option<[u64; 4]> {
    let clean = version.trim().strip_prefix(['v', 'V']).unwrap_or(version.trim());
    let (base, build) = clean
        .split_once('_')
        .map_or((clean, None), |(base, build)| (base, Some(build)));
    let mut parts = base.split('.');
    let mut numbers = [0; 4];
    let number = |value: &str| {
        value
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| value.parse::<u64>().ok())
            .flatten()
    };
    for field in &mut numbers[..3] {
        *field = number(parts.next()?)?;
    }
    match (parts.next(), build) {
        (Some(_), Some(_)) => return None,
        (Some(build), None) | (None, Some(build)) => numbers[3] = number(build)?,
        (None, None) => {}
    }
    (parts.next().is_none()).then_some(numbers)
}

pub fn is_newer_version(remote: &str, current: &str) -> bool {
    matches!((version_parts(remote), version_parts(current)), (Some(r), Some(c)) if r > c)
}

#[cfg(not(windows))]
pub fn same_version(first: &str, second: &str) -> bool {
    matches!((version_parts(first), version_parts(second)), (Some(a), Some(b)) if a == b)
}

pub fn asset_versions(release: &ReleaseInfo) -> Vec<String> {
    let tag = &release.tag_name;
    let version = release.display_version();
    if !release.is_newer_than_current() || tag.trim() != tag {
        return Vec::new();
    }
    if let Some((base, build)) = version.rsplit_once('_') {
        vec![version.to_owned(), format!("{base}.{build}")]
    } else if version.matches('.').count() == 3 {
        let (base, build) = version.rsplit_once('.').unwrap();
        vec![version.to_owned(), format!("{base}_{build}")]
    } else {
        vec![version.to_owned()]
    }
}

pub fn verified_asset<'a>(release: &'a ReleaseInfo, name: &str) -> Option<(&'a ReleaseAsset, &'a str)> {
    let releases = RELEASES_LATEST_URL.strip_suffix("/latest")?;
    let expected = format!("{releases}/download/{}/{name}", release.tag_name);
    let asset = release.assets.iter().find(|asset| {
        asset.name == name
            && asset.browser_download_url == expected
            && (1..=200 * 1024 * 1024).contains(&asset.size)
    })?;
    let digest = asset.digest.as_deref()?.strip_prefix("sha256:")?;
    (digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())).then_some((asset, digest))
}

pub fn valid_package(path: &Path, size: u64, digest: &str, magic: &[u8; 2]) -> io::Result<bool> {
    let mut file = fs::File::open(path)?;
    if file.metadata()?.len() != size {
        return Ok(false);
    }
    let mut header = [0; 2];
    file.read_exact(&mut header)?;
    if &header != magic {
        return Ok(false);
    }
    let mut sha = Sha256::new();
    sha.update(header);
    io::copy(&mut file, &mut sha)?;
    Ok(hex::encode(sha.finalize()).eq_ignore_ascii_case(digest))
}

pub fn staging_path_in(directory: &Path) -> Result<PathBuf, String> {
    let mut nonce = [0; 16];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut nonce)
        .map_err(|_| "Не удалось создать временный каталог обновления")?;
    Ok(directory.join(format!("ai-unlocker-update-{}", hex::encode(nonce))))
}

/// Client configuration for TLS. Reuses the project's standard pattern with WebPKI roots
/// and HTTP/1.1 ALPN protocol.
fn tls_config() -> Arc<ClientConfig> {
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

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[b2 & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProxyEndpoint {
    host: String,
    port: u16,
    auth: Option<String>,
}

fn is_local_gate_proxy(host: &str, port: u16) -> bool {
    let is_loopback = host == "127.0.0.1"
        || host.eq_ignore_ascii_case("localhost")
        || host == "::1";
    if !is_loopback {
        return false;
    }
    port == crate::proxy::port() || port == crate::proxy::paid_port()
}

fn parse_proxy_url(raw: &str) -> Option<ProxyEndpoint> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix("http://") {
        s = rest;
    } else if s.contains("://") {
        return None;
    }
    s = s.split('/').next().unwrap_or("").trim();
    if s.is_empty() {
        return None;
    }
    let (auth, host_port) = match s.rsplit_once('@') {
        Some((creds, hp)) if !creds.is_empty() => (Some(creds.to_string()), hp),
        Some((_, hp)) => (None, hp),
        None => (None, s),
    };
    let (host, port_str) = if let Some(rest) = host_port.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port_str = rest[end + 1..].strip_prefix(':')?;
        (host, port_str)
    } else {
        host_port.rsplit_once(':')?
    };
    let host = host.trim();
    let port: u16 = port_str.trim().parse().ok()?;
    if host.is_empty() || port == 0 || is_local_gate_proxy(host, port) {
        return None;
    }
    Some(ProxyEndpoint {
        host: host.to_string(),
        port,
        auth,
    })
}

#[cfg(windows)]
fn windows_system_proxy() -> Option<String> {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
        REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != 0 || hkey.is_null() {
        return None;
    }
    struct Guard(*mut c_void);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
    let _guard = Guard(hkey);

    let enable_name = wide("ProxyEnable");
    let mut reg_type = 0u32;
    let mut enable_val = 0u32;
    let mut len = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            enable_name.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            &mut enable_val as *mut u32 as *mut u8,
            &mut len,
        )
    };
    if rc != 0 || reg_type != REG_DWORD || enable_val == 0 {
        return None;
    }

    let server_name = wide("ProxyServer");
    let mut server_type = 0u32;
    let mut byte_len = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            server_name.as_ptr(),
            std::ptr::null(),
            &mut server_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if rc != 0 || server_type != REG_SZ || byte_len == 0 || byte_len > 4096 {
        return None;
    }
    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            server_name.as_ptr(),
            std::ptr::null(),
            &mut server_type,
            buf.as_mut_ptr() as *mut u8,
            &mut byte_len,
        )
    };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let raw = String::from_utf16_lossy(&buf[..end]).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    if !raw.contains('=') {
        return Some(raw);
    }
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("https=") {
            return Some(v.trim().to_string());
        }
    }
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("http=") {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn detect_proxy_candidates() -> Vec<ProxyEndpoint> {
    let mut out = Vec::new();
    let mut push = |p: ProxyEndpoint| {
        if !out.iter().any(|x: &ProxyEndpoint| x.host == p.host && x.port == p.port) {
            out.push(p);
        }
    };
    if let Some(up) = crate::upstream::configured() {
        if !is_local_gate_proxy(&up.host, up.port) {
            push(ProxyEndpoint {
                host: up.host,
                port: up.port,
                auth: up.auth,
            });
        }
    }
    for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(val) = std::env::var(name) {
            if let Some(ep) = parse_proxy_url(&val) {
                push(ep);
            }
        }
    }
    #[cfg(windows)]
    if let Some(raw) = windows_system_proxy() {
        if let Some(ep) = parse_proxy_url(&raw) {
            push(ep);
        }
    }
    out
}

/// Connects a TCP stream to `host:port`, preferring IPv4 addresses first so broken
/// IPv6 routes do not stall the connection for 10+ seconds.
fn connect_tcp_direct(host: &str, port: u16, io_timeout: Duration) -> Result<TcpStream, String> {
    let mut addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {}: {}", host, e))?
        .collect();
    addrs.sort_by_key(|a| u8::from(a.is_ipv6()));

    let per_addr = CONNECT_TIMEOUT.min(ADDR_CONNECT_TIMEOUT);
    let mut last_err = None;
    for addr in addrs.into_iter().take(4) {
        match TcpStream::connect_timeout(&addr, per_addr) {
            Ok(sock) => {
                sock.set_read_timeout(Some(io_timeout)).ok();
                sock.set_write_timeout(Some(io_timeout)).ok();
                return Ok(sock);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "could not connect to {}:{}: {}",
        host,
        port,
        last_err.map_or_else(|| "no address resolved".to_string(), |e| e.to_string())
    ))
}

fn connect_via_http_proxy(
    proxy: &ProxyEndpoint,
    target_host: &str,
    target_port: u16,
    io_timeout: Duration,
) -> Result<TcpStream, String> {
    let mut sock = connect_tcp_direct(&proxy.host, proxy.port, io_timeout)?;
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = &proxy.auth {
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(auth.as_bytes())
        ));
    }
    req.push_str("Proxy-Connection: keep-alive\r\n\r\n");
    sock.write_all(req.as_bytes())
        .map_err(|e| format!("proxy CONNECT write failed: {e}"))?;
    sock.flush()
        .map_err(|e| format!("proxy CONNECT flush failed: {e}"))?;

    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < 8192 {
        match sock.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("proxy CONNECT read failed: {e}")),
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let status_line = head.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if code != 200 {
        return Err(format!("proxy returned status: {status_line}"));
    }
    Ok(sock)
}

fn connect_stream(host: &str, port: u16, io_timeout: Duration) -> Result<TcpStream, String> {
    match connect_tcp_direct(host, port, io_timeout) {
        Ok(sock) => Ok(sock),
        Err(direct_err) => {
            for proxy in detect_proxy_candidates() {
                if let Ok(sock) = connect_via_http_proxy(&proxy, host, port, io_timeout) {
                    return Ok(sock);
                }
            }
            Err(direct_err)
        }
    }
}

fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| "only https:// URLs are allowed".to_string())?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid or disallowed authority in URL".to_string());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(end) = bracketed.find(']') else {
            return Err("invalid IPv6 host in URL".to_string());
        };
        let host = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let port = if after.is_empty() {
            443
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| "invalid port in URL".to_string())?
        } else {
            return Err("invalid authority suffix in URL".to_string());
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| "invalid port in URL".to_string())?;
        (h, port)
    } else {
        (authority, 443)
    };
    if host.is_empty() {
        return Err("empty host in URL".to_string());
    }
    let path = if path.is_empty() { "/" } else { path };
    Ok((host.to_ascii_lowercase(), port, path.to_string()))
}

fn resolve_redirect(base_host: &str, base_port: u16, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    if loc.starts_with("http://") {
        return Err("insecure http:// redirect rejected".to_string());
    }
    if loc.starts_with('/') {
        return Ok(if base_port == 443 {
            format!("https://{base_host}{loc}")
        } else {
            format!("https://{base_host}:{base_port}{loc}")
        });
    }
    Err(format!("unsupported redirect location: {loc}"))
}

/// Decodes HTTP chunked transfer encoding if present in response.
fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut cursor = 0;
    while cursor < raw.len() {
        let rem = &raw[cursor..];
        let Some(pos) = rem.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = std::str::from_utf8(&rem[..pos])
            .map_err(|e| format!("invalid chunk size encoding: {}", e))?
            .trim();
        let chunk_size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|e| format!("invalid chunk size hex '{}': {}", line, e))?;
        if chunk_size == 0 {
            break;
        }
        let chunk_start = cursor + pos + 2;
        // Checked: the size comes off the wire, and `chunk_start + chunk_size`
        // on a hostile or corrupt value overflows. `panic = "abort"` makes an
        // overflow panic a dead window rather than a caught error.
        let Some(chunk_end) = chunk_start.checked_add(chunk_size) else {
            return Err("chunk size out of range".to_string());
        };
        if chunk_end > raw.len() {
            return Err("truncated chunk data in HTTP response".to_string());
        }
        out.extend_from_slice(&raw[chunk_start..chunk_end]);
        cursor = chunk_end + 2; // skip trailing \r\n
    }
    Ok(out)
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    etag: Option<String>,
    location: Option<String>,
    body: Vec<u8>,
}

struct ParsedHeaders {
    status: u16,
    etag: Option<String>,
    location: Option<String>,
    is_chunked: bool,
    content_length: Option<u64>,
}

fn parse_http_headers(header_bytes: &[u8]) -> Result<ParsedHeaders, String> {
    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP status line: {status_line}"))?;

    let mut etag = None;
    let mut location = None;
    let mut is_chunked = false;
    let mut content_length = None;

    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        let val = value.trim();
        match lower.as_str() {
            "etag" if !val.is_empty() => etag = Some(val.to_string()),
            "location" if !val.is_empty() => location = Some(val.to_string()),
            "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                is_chunked = true;
            }
            "content-length" => {
                if let Ok(n) = val.parse::<u64>() {
                    content_length = Some(n);
                }
            }
            _ => {}
        }
    }

    Ok(ParsedHeaders {
        status,
        etag,
        location,
        is_chunked,
        content_length,
    })
}

fn host_header(host: &str, port: u16) -> String {
    if port == 443 {
        host.to_string()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn https_request(
    method: &str,
    start_url: &str,
    extra_headers: &[(&str, &str)],
    max_redirects: usize,
    max_body: usize,
    io_timeout: Duration,
) -> Result<HttpResponse, String> {
    let mut url = start_url.to_string();
    for hop in 0..=max_redirects {
        let (host, port, path) = parse_https_url(&url)?;
        let mut sock = connect_stream(&host, port, io_timeout)?;

        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| format!("invalid TLS server name {host}: {e}"))?;
        let mut conn = ClientConnection::new(tls_config(), server_name)
            .map_err(|e| format!("failed to initialize TLS client connection: {e}"))?;
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: ag_unlocker/{}\r\n",
            host_header(&host, port),
            current_version()
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("Connection: close\r\n\r\n");

        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("failed to write HTTP request: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("failed to flush request: {e}"))?;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut header_end = None;
        let mut parsed: Option<ParsedHeaders> = None;

        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos);
                            let h = parse_http_headers(&buf[..pos])?;
                            let body_len = buf.len() - (pos + 4);
                            let done_now = method == "HEAD"
                                || h.status == 304
                                || h.status == 204
                                || h.content_length.is_some_and(|cl| (body_len as u64) >= cl);
                            parsed = Some(h);
                            if done_now {
                                break;
                            }
                        } else if buf.len() > 32 * 1024 {
                            return Err("HTTP response headers exceeded limit".to_string());
                        }
                    } else if let Some(h) = &parsed {
                        let body_len = buf.len() - (header_end.unwrap() + 4);
                        if body_len > max_body {
                            return Err(format!("response body exceeded limit ({max_body} bytes)"));
                        }
                        if h.content_length.is_some_and(|cl| (body_len as u64) >= cl) {
                            break;
                        }
                        if h.is_chunked && buf[header_end.unwrap() + 4..].windows(5).any(|w| w == b"0\r\n\r\n") {
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(format!("error reading HTTPS response: {e}")),
            }
        }

        let Some(pos) = header_end else {
            return Err("missing header delimiter in HTTP response".to_string());
        };
        let headers = parsed.expect("headers parsed when header_end is Some");

        if matches!(headers.status, 301 | 302 | 303 | 307 | 308) {
            if hop < max_redirects {
                if let Some(loc) = headers.location.as_deref() {
                    url = resolve_redirect(&host, port, loc)?;
                    continue;
                }
            }
            return Ok(HttpResponse {
                status: headers.status,
                etag: headers.etag,
                location: headers.location,
                body: Vec::new(),
            });
        }

        if method == "HEAD" || headers.status == 304 || headers.status == 204 {
            return Ok(HttpResponse {
                status: headers.status,
                etag: headers.etag,
                location: headers.location,
                body: Vec::new(),
            });
        }

        let mut body_raw = &buf[pos + 4..];
        if let Some(cl) = headers.content_length {
            let want = cl.min(max_body as u64) as usize;
            if body_raw.len() > want {
                body_raw = &body_raw[..want];
            }
        }

        let body = if headers.is_chunked {
            decode_chunked(body_raw)?
        } else {
            body_raw.to_vec()
        };

        return Ok(HttpResponse {
            status: headers.status,
            etag: headers.etag,
            location: headers.location,
            body,
        });
    }

    Err("too many HTTP redirects".to_string())
}

fn stream_https_to_file(
    start_url: &str,
    expected_size: u64,
    dest: &Path,
    source: &'static str,
    on_progress: &dyn Fn(DownloadProgress),
) -> Result<(), String> {
    let mut url = start_url.to_string();
    let max_redirects = 6usize;

    for hop in 0..=max_redirects {
        let (host, port, path) = parse_https_url(&url)?;
        let mut sock = connect_stream(&host, port, DOWNLOAD_IO_TIMEOUT)?;

        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| format!("invalid TLS server name {host}: {e}"))?;
        let mut conn = ClientConnection::new(tls_config(), server_name)
            .map_err(|e| format!("failed to initialize TLS client connection: {e}"))?;
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);

        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: ag_unlocker/{}\r\n\
             Accept: */*\r\n\
             Connection: close\r\n\r\n",
            host_header(&host, port),
            current_version()
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("write request failed: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("flush failed: {e}"))?;

        let mut head_buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        let mut header_end = None;
        while header_end.is_none() {
            match stream.read(&mut chunk) {
                Ok(0) => return Err("connection closed before HTTP headers".to_string()),
                Ok(n) => {
                    head_buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos);
                    } else if head_buf.len() > 32 * 1024 {
                        return Err("HTTP response headers exceeded limit".to_string());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("read response headers failed: {e}")),
            }
        }

        let pos = header_end.unwrap();
        let headers = parse_http_headers(&head_buf[..pos])?;

        if matches!(headers.status, 301 | 302 | 303 | 307 | 308) {
            if hop < max_redirects {
                if let Some(loc) = headers.location.as_deref() {
                    url = resolve_redirect(&host, port, loc)?;
                    continue;
                }
            }
            return Err(format!("too many redirects ({})", headers.status));
        }

        if headers.status != 200 {
            return Err(format!("HTTP {}", headers.status));
        }
        if headers.is_chunked {
            return Err("chunked transfer encoding not supported for binary download".to_string());
        }
        if let Some(cl) = headers.content_length {
            if cl != expected_size {
                return Err(format!("unexpected size {cl} (expected {expected_size})"));
            }
        }

        let mut file = File::create(dest).map_err(|e| format!("create staging file failed: {e}"))?;
        let mut downloaded = 0u64;
        let mut last_reported = 0u64;
        on_progress(DownloadProgress {
            downloaded: 0,
            total: expected_size,
            source,
        });

        let write_slice = |file: &mut File,
                           data: &[u8],
                           downloaded: &mut u64,
                           last_reported: &mut u64|
         -> Result<bool, String> {
            let remaining = expected_size.saturating_sub(*downloaded);
            let take = (data.len() as u64).min(remaining) as usize;
            if data.len() as u64 > remaining {
                return Err("downloaded payload exceeded expected size".to_string());
            }
            if take > 0 {
                file.write_all(&data[..take])
                    .map_err(|e| format!("write staging file failed: {e}"))?;
                *downloaded += take as u64;
                if *downloaded - *last_reported >= PROGRESS_STEP_BYTES || *downloaded == expected_size {
                    *last_reported = *downloaded;
                    on_progress(DownloadProgress {
                        downloaded: *downloaded,
                        total: expected_size,
                        source,
                    });
                }
            }
            Ok(*downloaded >= expected_size)
        };

        let initial = &head_buf[pos + 4..];
        let mut complete = write_slice(&mut file, initial, &mut downloaded, &mut last_reported)?;
        while !complete {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    complete =
                        write_slice(&mut file, &chunk[..n], &mut downloaded, &mut last_reported)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && downloaded == expected_size => {
                    break;
                }
                Err(e) => return Err(format!("download read failed: {e}")),
            }
        }
        file.flush()
            .map_err(|e| format!("flush staging file failed: {e}"))?;
        if downloaded != expected_size {
            return Err(format!(
                "incomplete download ({downloaded} of {expected_size} bytes)"
            ));
        }
        return Ok(());
    }

    Err("too many redirects".to_string())
}

fn source_label(url: &str) -> &'static str {
    if parse_https_url(url).is_ok_and(|(host, _, _)| host == NOVA_HOST || host.ends_with(".nova-app.eu")) {
        "nova.gratis"
    } else {
        "GitHub"
    }
}

/// Downloads a verified release asset into `dest`, trying mirrors cleanly on failure,
/// and validates its exact size, magic bytes, and SHA-256 digest.
pub fn download_verified_asset(
    release: &ReleaseInfo,
    asset: &ReleaseAsset,
    digest: &str,
    magic: &[u8; 2],
    dest: &Path,
    on_progress: impl Fn(DownloadProgress),
) -> Result<(), String> {
    let mut urls: Vec<&str> = Vec::new();
    let ordered = if release.prefer_mirror {
        asset
            .mirror_urls
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(asset.browser_download_url.as_str()))
            .collect::<Vec<_>>()
    } else {
        std::iter::once(asset.browser_download_url.as_str())
            .chain(asset.mirror_urls.iter().map(String::as_str))
            .collect::<Vec<_>>()
    };
    for u in ordered {
        if u.starts_with("https://") && !urls.contains(&u) {
            urls.push(u);
        }
    }

    if urls.is_empty() {
        return Err("Нет доступных HTTPS-адресов для скачивания обновления".to_string());
    }

    let mut errors = Vec::new();
    for url in urls {
        let src = source_label(url);
        let _ = fs::remove_file(dest);
        match stream_https_to_file(url, asset.size, dest, src, &on_progress) {
            Ok(()) => match valid_package(dest, asset.size, digest, magic) {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    let _ = fs::remove_file(dest);
                    errors.push(format!("{src}: не сошёлся размер или SHA-256"));
                }
                Err(e) => {
                    let _ = fs::remove_file(dest);
                    errors.push(format!("{src}: ошибка проверки файла ({e})"));
                }
            },
            Err(e) => {
                let _ = fs::remove_file(dest);
                errors.push(format!("{src}: {e}"));
            }
        }
    }

    Err(format!(
        "Не удалось скачать обновление ни с одного зеркала ({}).",
        errors.join("; ")
    ))
}

enum SourceFetch {
    Updated {
        release: ReleaseInfo,
        etag: Option<String>,
    },
    NotModified,
}

fn fetch_github_api(etag: Option<&str>) -> Result<SourceFetch, String> {
    let url = format!("https://{API_HOST}{API_PATH}");
    let mut headers = vec![("Accept", "application/vnd.github.v3+json")];
    if let Some(tag) = etag {
        headers.push(("If-None-Match", tag));
    }
    let resp = https_request("GET", &url, &headers, 2, MAX_BODY, IO_TIMEOUT)?;
    if resp.status == 304 {
        return Ok(SourceFetch::NotModified);
    }
    if resp.status != 200 {
        return Err(format!("GitHub API HTTP {}", resp.status));
    }
    let release: ReleaseInfo = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("failed to deserialize release JSON: {e}"))?;
    Ok(SourceFetch::Updated {
        release,
        etag: resp.etag,
    })
}

#[derive(Debug, Deserialize)]
struct NovaReleasesManifest {
    #[serde(default)]
    products: Vec<NovaProduct>,
}

#[derive(Debug, Deserialize)]
struct NovaProduct {
    #[serde(default)]
    slug: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    published: String,
    #[serde(default)]
    release_url: String,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    files: Vec<NovaFile>,
}

#[derive(Debug, Deserialize)]
struct NovaFile {
    #[serde(default)]
    name: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    dl: String,
}

fn parse_nova_manifest(bytes: &[u8]) -> Result<ReleaseInfo, String> {
    let manifest: NovaReleasesManifest =
        serde_json::from_slice(bytes).map_err(|e| format!("nova.gratis JSON error: {e}"))?;
    let product = manifest
        .products
        .into_iter()
        .find(|p| p.slug == "antigravity")
        .ok_or_else(|| "antigravity entry missing in nova.gratis manifest".to_string())?;
    if product.state != "ok" || product.prerelease || product.tag.trim().is_empty() {
        return Err("antigravity entry is not a ready stable release".to_string());
    }
    let tag = product.tag.trim().to_string();
    if version_parts(&tag).is_none() {
        return Err(format!("invalid release tag in nova.gratis manifest: {tag}"));
    }
    let releases_base = RELEASES_LATEST_URL
        .strip_suffix("/latest")
        .unwrap_or("https://github.com/confeden/Antigravity/releases");
    let html_url = if product.release_url.starts_with("https://github.com/confeden/Antigravity/releases/") {
        product.release_url
    } else {
        format!("{releases_base}/tag/{tag}")
    };

    let mut assets = Vec::new();
    for file in product.files {
        let name = file.name.trim();
        let sha = file.sha256.trim().to_ascii_lowercase();
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || file.size == 0
            || sha.len() != 64
            || !sha.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let dl = file.dl.trim();
        let mirror_urls = if dl.starts_with("/dl/")
            && !dl.contains("..")
            && !dl.bytes().any(|b| b.is_ascii_whitespace())
        {
            vec![format!("https://{NOVA_HOST}{dl}")]
        } else {
            Vec::new()
        };
        assets.push(ReleaseAsset {
            name: name.to_string(),
            browser_download_url: format!("{releases_base}/download/{tag}/{name}"),
            mirror_urls,
            size: file.size,
            digest: Some(format!("sha256:{sha}")),
        });
    }

    Ok(ReleaseInfo {
        tag_name: tag.clone(),
        html_url,
        name: Some(format!("Релиз {tag}")),
        body: None,
        published_at: (!product.published.trim().is_empty()).then_some(product.published),
        prerelease: false,
        draft: false,
        prefer_mirror: false,
        assets,
    })
}

fn fetch_nova_manifest(etag: Option<&str>) -> Result<SourceFetch, String> {
    let url = format!("https://{NOVA_HOST}{NOVA_MANIFEST_PATH}");
    let mut headers = vec![("Accept", "application/json")];
    if let Some(tag) = etag {
        headers.push(("If-None-Match", tag));
    }
    let resp = https_request("GET", &url, &headers, 2, MAX_BODY, IO_TIMEOUT)?;
    if resp.status == 304 {
        return Ok(SourceFetch::NotModified);
    }
    if resp.status != 200 {
        return Err(format!("nova.gratis HTTP {}", resp.status));
    }
    let release = parse_nova_manifest(&resp.body)?;
    Ok(SourceFetch::Updated {
        release,
        etag: resp.etag,
    })
}

fn fetch_github_latest_redirect() -> Result<ReleaseInfo, String> {
    let url = format!("https://{GITHUB_WEB_HOST}{GITHUB_LATEST_PATH}");
    let resp = https_request("HEAD", &url, &[("Accept", "*/*")], 0, 16 * 1024, IO_TIMEOUT)?;
    let loc = resp
        .location
        .ok_or_else(|| format!("GitHub HEAD returned HTTP {} without Location", resp.status))?;
    let tag = loc
        .trim_end_matches('/')
        .rsplit_once("/releases/tag/")
        .map(|(_, t)| t.trim())
        .filter(|t| !t.is_empty() && version_parts(t).is_some())
        .ok_or_else(|| format!("unexpected GitHub redirect location: {loc}"))?
        .to_string();
    Ok(ReleaseInfo {
        tag_name: tag.clone(),
        html_url: loc,
        name: Some(format!("Релиз {tag}")),
        body: None,
        published_at: None,
        prerelease: false,
        draft: false,
        prefer_mirror: false,
        assets: Vec::new(),
    })
}

fn is_valid_stable(release: &ReleaseInfo) -> Option<[u64; 4]> {
    if release.draft || release.prerelease {
        return None;
    }
    version_parts(&release.tag_name)
}

fn merge_releases(
    github: Option<ReleaseInfo>,
    nova: Option<ReleaseInfo>,
    github_failed: bool,
) -> Option<ReleaseInfo> {
    let gh = github.filter(|r| is_valid_stable(r).is_some());
    let nv = nova.filter(|r| is_valid_stable(r).is_some());
    match (gh, nv) {
        (Some(mut gh_rel), Some(nv_rel)) => {
            let gh_ver = version_parts(&gh_rel.tag_name).unwrap();
            let nv_ver = version_parts(&nv_rel.tag_name).unwrap();
            if nv_ver > gh_ver {
                let mut chosen = nv_rel;
                chosen.prefer_mirror = github_failed;
                Some(chosen)
            } else if gh_ver > nv_ver {
                Some(gh_rel)
            } else {
                for asset in &mut gh_rel.assets {
                    if let Some(mirror_asset) = nv_rel.assets.iter().find(|m| {
                        m.name == asset.name
                            && m.size == asset.size
                            && m.digest.as_deref().zip(asset.digest.as_deref()).is_some_and(
                                |(a, b)| a.eq_ignore_ascii_case(b),
                            )
                    }) {
                        for url in &mirror_asset.mirror_urls {
                            if !asset.mirror_urls.contains(url) {
                                asset.mirror_urls.push(url.clone());
                            }
                        }
                    }
                }
                if gh_rel.assets.is_empty() && !nv_rel.assets.is_empty() {
                    gh_rel.assets = nv_rel.assets;
                }
                gh_rel.prefer_mirror = github_failed;
                Some(gh_rel)
            }
        }
        (Some(gh_rel), None) => Some(gh_rel),
        (None, Some(mut nv_rel)) => {
            nv_rel.prefer_mirror = github_failed;
            Some(nv_rel)
        }
        (None, None) => None,
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct UpdateCache {
    #[serde(default)]
    github_etag: Option<String>,
    #[serde(default)]
    nova_etag: Option<String>,
    #[serde(default)]
    github_release: Option<ReleaseInfo>,
    #[serde(default)]
    nova_release: Option<ReleaseInfo>,
}

fn cache_path() -> Option<PathBuf> {
    let dir = crate::dns_forwarder::log_dir();
    (!dir.as_os_str().is_empty()).then(|| dir.join("update-cache.json"))
}

fn load_cache() -> UpdateCache {
    let Some(path) = cache_path() else {
        return UpdateCache::default();
    };
    fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_cache(cache: &UpdateCache) {
    let Some(path) = cache_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let Ok(json) = serde_json::to_vec_pretty(cache) else {
        return;
    };
    let tmp = path.with_extension("json.tmp");
    if fs::write(&tmp, json).is_ok() {
        let _ = fs::rename(&tmp, &path);
    }
}

fn check_with_cache(cache: &mut UpdateCache) -> Result<ReleaseInfo, String> {
    let gh_etag = cache.github_etag.as_deref();
    let nv_etag = cache.nova_etag.as_deref();
    let (gh_res, nv_res) = std::thread::scope(|scope| {
        let gh = scope.spawn(move || fetch_github_api(gh_etag));
        let nv = scope.spawn(move || fetch_nova_manifest(nv_etag));
        (
            gh.join().unwrap_or_else(|_| Err("GitHub check panicked".into())),
            nv.join().unwrap_or_else(|_| Err("nova.gratis check panicked".into())),
        )
    });

    let mut any_ok = false;
    let mut github_failed = false;
    let mut errors = Vec::new();

    match gh_res {
        Ok(SourceFetch::Updated { release, etag }) => {
            any_ok = true;
            cache.github_release = Some(release);
            cache.github_etag = etag;
        }
        Ok(SourceFetch::NotModified) => {
            any_ok = true;
        }
        Err(e) => {
            github_failed = true;
            errors.push(e);
        }
    }

    match nv_res {
        Ok(SourceFetch::Updated { release, etag }) => {
            any_ok = true;
            cache.nova_release = Some(release);
            cache.nova_etag = etag;
        }
        Ok(SourceFetch::NotModified) => {
            any_ok = true;
        }
        Err(e) => {
            errors.push(e);
        }
    }

    if any_ok {
        if let Some(merged) = merge_releases(
            cache.github_release.clone(),
            cache.nova_release.clone(),
            github_failed,
        ) {
            save_cache(cache);
            return Ok(merged);
        }
    }

    // Both JSON sources failed or yielded no valid release: try lightweight HEAD redirect.
    match fetch_github_latest_redirect() {
        Ok(rel) => Ok(rel),
        Err(head_err) => {
            errors.push(head_err);
            Err(errors.join("; "))
        }
    }
}

/// Synchronously fetches the latest release across the GitHub API, nova.gratis mirror,
/// and the GitHub web redirect fallback.
pub fn fetch_latest_release() -> Result<ReleaseInfo, String> {
    let mut cache = UpdateCache::default();
    check_with_cache(&mut cache)
}

/// Check GitHub Releases & nova.gratis at startup, with exponential backoff on errors,
/// and every 4 hours while the UI is open.
pub fn spawn_watch_events(
    tx: std::sync::mpsc::Sender<UpdateEvent>,
    wake: Box<dyn Fn() + Send>,
) -> UpdateWatcher {
    let (trig_tx, trig_rx) = std::sync::mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("update-watch".to_string())
        .spawn(move || {
            let mut cache = load_cache();
            let mut current_release = merge_releases(
                cache.github_release.clone(),
                cache.nova_release.clone(),
                false,
            )
            .filter(ReleaseInfo::is_newer_than_current);

            if let Some(rel) = &current_release {
                let ver = rel.display_version().to_string();
                if tx
                    .send(UpdateEvent {
                        release: Some(rel.clone()),
                        status: CheckStatus::Available(ver),
                    })
                    .is_err()
                {
                    return;
                }
                wake();
            }

            let mut backoff_idx = 0usize;
            loop {
                if tx
                    .send(UpdateEvent {
                        release: current_release.clone(),
                        status: CheckStatus::Checking,
                    })
                    .is_err()
                {
                    return;
                }
                wake();

                let wait = match check_with_cache(&mut cache) {
                    Ok(release) => {
                        backoff_idx = 0;
                        let newer = release.is_newer_than_current().then_some(release);
                        current_release = newer.clone();
                        let status = match &current_release {
                            Some(rel) => CheckStatus::Available(rel.display_version().to_string()),
                            None => CheckStatus::UpToDate,
                        };
                        if tx
                            .send(UpdateEvent {
                                release: current_release.clone(),
                                status,
                            })
                            .is_err()
                        {
                            return;
                        }
                        wake();
                        CHECK_INTERVAL
                    }
                    Err(error) => {
                        #[cfg(debug_assertions)]
                        eprintln!("update check failed: {}", error);
                        let delay = ERROR_BACKOFF[backoff_idx.min(ERROR_BACKOFF.len() - 1)];
                        backoff_idx = (backoff_idx + 1).min(ERROR_BACKOFF.len() - 1);
                        if tx
                            .send(UpdateEvent {
                                release: current_release.clone(),
                                status: CheckStatus::Failed(error),
                            })
                            .is_err()
                        {
                            return;
                        }
                        wake();
                        delay
                    }
                };

                // Wait for scheduled time or manual trigger; drain extra queued clicks.
                match trig_rx.recv_timeout(wait) {
                    Ok(()) => {
                        backoff_idx = 0;
                        while trig_rx.try_recv().is_ok() {}
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                }
            }
        })
        .ok();
    UpdateWatcher {
        trigger: Some(trig_tx),
    }
}

/// Legacy release-only watcher wrapper kept for TUI.
pub fn spawn_watch(tx: std::sync::mpsc::Sender<Option<ReleaseInfo>>, wake: Box<dyn Fn() + Send>) {
    let (ev_tx, ev_rx) = std::sync::mpsc::channel::<UpdateEvent>();
    let _watcher = spawn_watch_events(ev_tx, Box::new(|| {}));
    std::thread::Builder::new()
        .name("update-watch-tui".to_string())
        .spawn(move || {
            let _keep = _watcher;
            let mut last_tag: Option<String> = None;
            while let Ok(ev) = ev_rx.recv() {
                if matches!(ev.status, CheckStatus::Checking) {
                    continue;
                }
                let next_tag = ev.release.as_ref().map(|r| r.tag_name.clone());
                if next_tag != last_tag {
                    last_tag = next_tag;
                    if tx.send(ev.release).is_err() {
                        return;
                    }
                    wake();
                }
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_current_version_not_empty() {
        assert!(!current_version().is_empty());
    }

    #[test]
    fn test_version_comparison() {
        assert!(is_newer_version("v2.36.0.1", "2.36.0"));
        assert!(!is_newer_version("v2.36.0_1", "2.36.0.1"));
        assert!(!is_newer_version("v2.36.1-rc.1", "2.36.0"));
        assert!(!is_newer_version("v2.36.0.1.2", "2.36.0"));
        assert!(is_newer_version("2.11.0_1", "2.11.0"));
        assert!(is_newer_version("v2.11.0_4", "2.11.0_1"));
        assert!(is_newer_version("2.12.0", "2.11.0_5"));
        assert!(is_newer_version("v3.0.0", "2.11.0"));
        assert!(!is_newer_version("2.11.0", "2.11.0"));
        assert!(!is_newer_version("v2.11.0", "2.11.0"));
        assert!(!is_newer_version("2.11.0_1", "2.11.0_4"));
        assert!(!is_newer_version("2.10.0", "2.11.0"));
        assert!(is_newer_version("v2.41.1", "2.40.0.3"));
    }

    #[test]
    fn test_release_json_deserialization() {
        let sample = r#"{
            "tag_name": "v2.11.0_4",
            "html_url": "https://github.com/confeden/Antigravity/releases/tag/v2.11.0_4",
            "name": "Релиз v2.11.0_4",
            "draft": false,
            "prerelease": false,
            "published_at": "2026-09-02T19:02:18Z",
            "body": "Release notes",
            "assets": [
                {
                    "name": "AG_2.11.0_4.exe",
                    "browser_download_url": "https://example.com/AG.exe",
                    "size": 12345
                }
            ]
        }"#;

        let rel: ReleaseInfo = serde_json::from_str(sample).expect("valid json");
        assert_eq!(rel.tag_name, "v2.11.0_4");
        assert_eq!(rel.display_version(), "2.11.0_4");
        assert_eq!(rel.assets.len(), 1);
        assert_eq!(rel.assets[0].name, "AG_2.11.0_4.exe");
    }

    #[test]
    fn test_parse_nova_manifest_and_merge() {
        let manifest = r#"{
            "products": [
                {"slug": "other", "state": "ok", "tag": "v1.0.0", "files": []},
                {
                    "slug": "antigravity",
                    "state": "ok",
                    "tag": "v999.0.0.2",
                    "published": "2026-12-17",
                    "release_url": "https://github.com/confeden/Antigravity/releases/tag/v999.0.0.2",
                    "prerelease": false,
                    "files": [
                        {
                            "name": "AI_Unlocker_setup-999.0.0.2.exe",
                            "size": 15122168,
                            "sha256": "F108530810BF119975DFD6EF8311C217E7833B0517E4D449BC86B668DE5899DC",
                            "dl": "/dl/aiunlocker"
                        }
                    ]
                }
            ]
        }"#;
        let nv = parse_nova_manifest(manifest.as_bytes()).expect("nova manifest parses");
        assert_eq!(nv.tag_name, "v999.0.0.2");
        assert_eq!(nv.assets.len(), 1);
        assert_eq!(
            nv.assets[0].mirror_urls,
            vec!["https://nova.gratis/dl/aiunlocker".to_string()]
        );
        let (asset, digest) =
            verified_asset(&nv, "AI_Unlocker_setup-999.0.0.2.exe").expect("verified asset");
        assert_eq!(asset.size, 15122168);
        assert_eq!(
            digest,
            "f108530810bf119975dfd6ef8311c217e7833b0517e4d449bc86b668de5899dc"
        );

        let gh: ReleaseInfo = serde_json::from_value(serde_json::json!({
            "tag_name": "v999.0.0.2",
            "html_url": "https://github.com/confeden/Antigravity/releases/tag/v999.0.0.2",
            "assets": [{
                "name": "AI_Unlocker_setup-999.0.0.2.exe",
                "browser_download_url": "https://github.com/confeden/Antigravity/releases/download/v999.0.0.2/AI_Unlocker_setup-999.0.0.2.exe",
                "size": 15122168,
                "digest": "sha256:f108530810bf119975dfd6ef8311c217e7833b0517e4d449bc86b668de5899dc"
            }]
        }))
        .unwrap();

        let merged = merge_releases(Some(gh), Some(nv.clone()), true).expect("merged");
        assert!(merged.prefer_mirror);
        assert_eq!(
            merged.assets[0].mirror_urls,
            vec!["https://nova.gratis/dl/aiunlocker".to_string()]
        );

        // Newer nova beats older github
        let mut older_gh = merged.clone();
        older_gh.tag_name = "v999.0.0.1".into();
        let chosen = merge_releases(Some(older_gh), Some(nv), false).expect("newer nova wins");
        assert_eq!(chosen.tag_name, "v999.0.0.2");
    }

    #[test]
    fn test_url_redirect_and_proxy_parsing() {
        assert_eq!(
            parse_https_url("https://nova.gratis/download/releases.json").unwrap(),
            (
                "nova.gratis".into(),
                443,
                "/download/releases.json".into()
            )
        );
        assert!(parse_https_url("http://nova.gratis/x").is_err());
        assert!(parse_https_url("https://user@nova.gratis/x").is_err());
        assert_eq!(
            resolve_redirect("github.com", 443, "/confeden/Antigravity/releases/tag/v2.41.1").unwrap(),
            "https://github.com/confeden/Antigravity/releases/tag/v2.41.1"
        );
        assert!(resolve_redirect("github.com", 443, "http://evil.example/x").is_err());

        let p = parse_proxy_url("http://alice:secret@10.0.0.2:3128/").unwrap();
        assert_eq!(p.host, "10.0.0.2");
        assert_eq!(p.port, 3128);
        assert_eq!(p.auth.as_deref(), Some("alice:secret"));
        assert!(parse_proxy_url("socks5://10.0.0.2:1080").is_none());
        assert!(parse_proxy_url(&format!("http://127.0.0.1:{}", crate::proxy::port())).is_none());
    }

    #[test]
    fn test_decode_chunked() {
        let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let decoded = decode_chunked(chunked).expect("chunked decode");
        assert_eq!(decoded, b"hello world");
    }

    #[test]
    fn test_tls_config_init() {
        let cfg = tls_config();
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    #[ignore = "performs real HTTPS request to api.github.com and nova.gratis; requires internet access"]
    fn test_live_fetch_latest_release() {
        let rel = fetch_latest_release().expect("live fetch succeeded");
        assert!(!rel.tag_name.is_empty());
        assert!(rel.html_url.contains("github.com"));
        assert!(
            rel.assets.iter().any(|a| !a.mirror_urls.is_empty()),
            "expected merged nova.gratis mirror URLs on live release"
        );
    }
}
