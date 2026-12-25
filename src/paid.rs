//! Paid gateway transport. Relay ports preserve each EU gateway's TLS identity via SNI.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection};
use serde::{Deserialize, Serialize};

const PAID_API_HOST: &str = "paid-api.nova-app.eu";
const ROUTE_DNS_NAME: &str = "_paid-gateways.nova-app.eu";
const RELAY_DNS_NAME: &str = "_paid-relays.nova-app.eu";
const ROUTE_RESOLVERS: [crate::doh::Endpoint; 3] = [
    crate::doh::Endpoint {
        host: "cloudflare-dns.com",
        path: "/dns-query",
        addrs: &["1.1.1.1", "1.0.0.1"],
    },
    crate::doh::Endpoint {
        host: "dns.google",
        path: "/dns-query",
        addrs: &["8.8.8.8", "8.8.4.4"],
    },
    crate::doh::Endpoint {
        host: "dns.quad9.net",
        path: "/dns-query",
        addrs: &["9.9.9.9", "149.112.112.112"],
    },
];
const ROUTE_UDP_RESOLVERS: [std::net::Ipv4Addr; 4] = [
    std::net::Ipv4Addr::new(77, 88, 8, 8),
    std::net::Ipv4Addr::new(77, 88, 8, 1),
    std::net::Ipv4Addr::new(8, 8, 8, 8),
    std::net::Ipv4Addr::new(1, 1, 1, 1),
];
const DNS_UDP_HEDGE: Duration = Duration::from_millis(250);
const PORTS: [u16; 2] = [443, 8443];
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IO_TIMEOUT: Duration = Duration::from_secs(8);
// The gateway can retry Store calls (2 * 4 s + 250 ms) plus semaphore wait.
const API_REPLY_TIMEOUT: Duration = Duration::from_secs(15);
const STOREFRONT_CONNECT_HOST: &str = "nova.gratis";
const STOREFRONT_CONNECT_PATH: &str = "/store/api/device/connect";
// The gateway can retry each of two Store calls (2 * 4 s + 250 ms per
// call), and the destination dial between them can take another 5 s.
const TUNNEL_REPLY_TIMEOUT: Duration = Duration::from_secs(25);
// ArgoLib's native libcurl OAuth client enforces a 6s connect timeout.
const FAST_TUNNEL_REPLY_TIMEOUT: Duration = Duration::from_secs(3);
// Matches gateway.py TUNNEL_IDLE_TIMEOUT (300s) so reasoning pauses do not drop active PAID streams at 60s.
const PAID_TUNNEL_IDLE_LIMIT: Duration = Duration::from_secs(300);
const ROUTE_DIR_READ_TIMEOUT: Duration = Duration::from_secs(4);
const ROUTE_DIR_DEFAULT_TTL: Duration = Duration::from_secs(60);
const ROUTE_DIR_FAIL_BACKOFF: Duration = Duration::from_secs(30);
const ROUTE_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(3);
const ROUTER_GRACE: Duration = Duration::from_millis(400);
const DIRECT_RECHECK_STEPS: [u64; 5] = [90, 150, 240, 360, 480];
const DIRECT_PROBE_BG_STAGGER: Duration = Duration::from_millis(40);
const ROUTER_TOP_NODES: usize = 8;
const BG_DIRECT_ALT_PORTS: usize = 8;
const RELAY_FALLBACK_DELAY: Duration = Duration::from_millis(450);
#[cfg(test)]
const ISP_DIRECT_FAIL_LIMIT: usize = 2;
#[cfg(test)]
const ISP_RELAY_FAIL_LIMIT: usize = 2;
#[cfg(test)]
const SYSTEM_FAIL_LIMIT_PER_PATH: usize = 2;
const PRIMARY_TLS_HEDGE: Duration = Duration::from_millis(600);
const RACE_BACKUP_STAGGER: Duration = Duration::from_millis(15);
const MAX_RACE_DIRECT_NODES: usize = 24;
const MAX_RACE_DIRECT_ALT_PORTS: usize = 6;
const MAX_RACE_RELAY_HOPS: usize = 9;
const MAX_RACE_ERROR_DETAILS: usize = 6;
const SYSTEM_FALLBACK_TTL: Duration = Duration::from_secs(90);
const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const AUTHORIZATION_REQUIRED: &str = "Откройте Витрину, чтобы обновить авторизацию";

pub enum DeviceError {
    Unreachable,
    Other(String),
}

impl From<String> for DeviceError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

impl From<&str> for DeviceError {
    fn from(message: &str) -> Self {
        Self::Other(message.into())
    }
}

impl From<DeviceError> for String {
    fn from(error: DeviceError) -> Self {
        match error {
            DeviceError::Unreachable => connection_note(),
            DeviceError::Other(message) => message,
        }
    }
}

pub fn connection_note() -> String {
    let message = "Связь с серверами PAID не установлена. Вероятно, ваш провайдер или VPN мешают соединению.";
    let mut paths = Vec::new();
    match std::env::current_exe() {
        Ok(exe) => paths.push(exe.display().to_string()),
        Err(error) => {
            return format!(
                "{message} Отключите VPN. Не удалось определить путь к программе: {error}"
            );
        }
    }
    #[cfg(windows)]
    {
        let relay = crate::background::installed_exe();
        let relay_str = relay.display().to_string();
        if !paths.iter().any(|p| p.eq_ignore_ascii_case(&relay_str)) {
            paths.push(relay_str);
        }
    }
    let hint = "\nПри раздельном туннелировании VPN можно также включить «Системная маршрутизация для PAID» в «Настройки» → «Дополнительные параметры сети».";
    format!(
        "{message} Отключите VPN или добавьте в его исключения:\n{}{hint}",
        paths.join("\n")
    )
}

static CONN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub fn next_conn_id() -> String {
    let mut bytes = [0u8; 6];
    if rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .is_ok()
    {
        return hex::encode(bytes);
    }
    let n = CONN_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("c{n:011x}")
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Device {
    pub code: String,
    proof: String,
}

#[derive(Serialize, Deserialize)]
struct StoredDevice {
    code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proof: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proof_dpapi: Option<String>,
}

#[cfg(windows)]
mod dpapi {
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            data_in: *const DataBlob,
            data_descr: *const u16,
            optional_entropy: *const DataBlob,
            reserved: *mut core::ffi::c_void,
            prompt_struct: *mut core::ffi::c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const DataBlob,
            data_descr: *mut *mut u16,
            optional_entropy: *const DataBlob,
            reserved: *mut core::ffi::c_void,
            prompt_struct: *mut core::ffi::c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x4;

    fn entropy_bytes() -> Vec<u8> {
        obfstr::obfstr! { let salt = "AIU-PAID-DPAPI-v1"; }
        format!("{salt}\n{}", crate::hwid::pc_code()).into_bytes()
    }

    pub(super) fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
        let mut entropy = entropy_bytes();
        let in_blob = DataBlob {
            cb_data: u32::try_from(plain.len()).map_err(|_| "DPAPI input too large")?,
            pb_data: plain.as_ptr() as *mut u8,
        };
        let ent_blob = DataBlob {
            cb_data: u32::try_from(entropy.len()).map_err(|_| "DPAPI entropy too large")?,
            pb_data: entropy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(format!(
                "DPAPI protect failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let out = if out_blob.cb_data > 0 && !out_blob.pb_data.is_null() {
            unsafe {
                std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec()
            }
        } else {
            Vec::new()
        };
        if !out_blob.pb_data.is_null() {
            unsafe {
                LocalFree(out_blob.pb_data.cast());
            }
        }
        Ok(out)
    }

    pub(super) fn unprotect(cipher: &[u8]) -> Result<Vec<u8>, String> {
        let mut entropy = entropy_bytes();
        let in_blob = DataBlob {
            cb_data: u32::try_from(cipher.len()).map_err(|_| "DPAPI input too large")?,
            pb_data: cipher.as_ptr() as *mut u8,
        };
        let ent_blob = DataBlob {
            cb_data: u32::try_from(entropy.len()).map_err(|_| "DPAPI entropy too large")?,
            pb_data: entropy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(format!(
                "DPAPI unprotect failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let out = if out_blob.cb_data > 0 && !out_blob.pb_data.is_null() {
            unsafe {
                std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec()
            }
        } else {
            Vec::new()
        };
        if !out_blob.pb_data.is_null() {
            unsafe {
                LocalFree(out_blob.pb_data.cast());
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseReason {
    DeviceLimit,
    Expired,
    Revoked,
    AuthorizationRequired,
    #[serde(other)]
    Unknown,
}

impl LicenseReason {
    pub fn user_message(self) -> Option<&'static str> {
        match self {
            Self::DeviceLimit => Some(
                "Все слоты лицензии заняты. Отключите одно из устройств в Витрине или добавьте слот.",
            ),
            Self::Expired => Some(
                "Срок действия вашей лицензии PAID закончился. Вы можете продлить её действие на любое число устройств.",
            ),
            Self::Revoked => Some(
                "Лицензия PAID отозвана. Проверьте статус заказа в личном кабинете Витрины.",
            ),
            Self::AuthorizationRequired => Some(AUTHORIZATION_REQUIRED),
            Self::Unknown => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct DeviceUsage {
    pub active_devices: u8,
    pub device_capacity: u8,
    pub primary_device: bool,
}

#[derive(Deserialize)]
pub struct ConnectCode {
    pub code: String,
    pub expires_at: u64,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct License {
    pub eligible: bool,
    #[serde(default)]
    pub started: bool,
    pub expires_at: Option<u64>,
    pub reason: Option<LicenseReason>,
    pub device_usage: Option<DeviceUsage>,
}

impl License {
    fn from_reply(reply: serde_json::Value) -> Result<Self, String> {
        let mut license: Self =
            serde_json::from_value(reply).map_err(|_| "Витрина вернула неизвестный статус")?;
        license.reason = license.reason.filter(|r| *r != LicenseReason::Unknown);
        Ok(license)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LicenseCache {
    pub device_code: String,
    pub checked_at: u64,
    pub eligible: bool,
    pub started: bool,
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub reason: Option<LicenseReason>,
    #[serde(default)]
    pub device_usage: Option<DeviceUsage>,
}

impl LicenseCache {
    pub fn license(&self) -> License {
        License {
            eligible: self.eligible,
            started: self.started,
            expires_at: self.expires_at,
            reason: self.reason,
            device_usage: self.device_usage,
        }
    }
}

fn license_cache_path() -> PathBuf {
    crate::dns_forwarder::log_dir().join("paid-license-cache.json")
}

pub fn has_saved_license() -> bool {
    license_cache_path().is_file()
}

pub fn load_license_cache(device_code: &str) -> Option<LicenseCache> {
    load_license_cache_from(&license_cache_path(), device_code)
}

fn load_license_cache_from(path: &std::path::Path, device_code: &str) -> Option<LicenseCache> {
    let data = fs::read(path).ok()?;
    let cache: LicenseCache = serde_json::from_slice(&data).ok()?;
    (cache.device_code == device_code).then_some(cache)
}

pub fn save_license_cache(cache: &LicenseCache) -> Result<(), String> {
    save_license_cache_to(&license_cache_path(), cache)
}

fn save_license_cache_to(path: &std::path::Path, cache: &LicenseCache) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let body = serde_json::to_vec(cache).map_err(|err| err.to_string())?;
    fs::write(&tmp, body).map_err(|err| err.to_string())?;
    if let Err(err) = fs::rename(&tmp, path) {
        fs::remove_file(&tmp).ok();
        return Err(err.to_string());
    }
    Ok(())
}

/// Formats a Unix timestamp in Moscow time (UTC+3, fixed offset) as `DD.MM.YYYY HH:MM МСК`.
pub fn format_moscow_expiry(unix_secs: u64) -> String {
    let msk = unix_secs.saturating_add(3 * 3600);
    let days = (msk / 86_400) as i64;
    let day_secs = msk % 86_400;
    let hour = day_secs / 3600;
    let minute = (day_secs % 3600) / 60;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    format!("{day:02}.{month:02}.{year:04} {hour:02}:{minute:02} МСК")
}

impl Device {
    fn generate() -> Result<Self, String> {
        let mut bytes = [0; 44];
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut bytes)
            .map_err(|_| "Не удалось создать код устройства")?;
        let code = bytes[..12]
            .iter()
            .map(|byte| CODE_ALPHABET[usize::from(byte & 31)] as char)
            .collect();
        Ok(Self {
            code,
            proof: hex::encode(&bytes[12..]),
        })
    }

    fn path() -> PathBuf {
        crate::dns_forwarder::log_dir().join("paid-device.json")
    }

    pub fn exists() -> bool {
        Self::path().try_exists().unwrap_or(true)
    }

    pub fn load() -> Result<Self, String> {
        Self::load_from(&Self::path())
    }

    fn is_valid_code(code: &str) -> bool {
        code.len() == 12 && code.bytes().all(|byte| CODE_ALPHABET.contains(&byte))
    }

    fn is_valid_proof(proof: &str) -> bool {
        proof.len() == 64
            && proof
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    fn encode_for_disk(&self) -> Result<Vec<u8>, String> {
        #[cfg(windows)]
        let stored = {
            let blob = dpapi::protect(self.proof.as_bytes())?;
            StoredDevice {
                code: self.code.clone(),
                proof: None,
                proof_dpapi: Some(hex::encode(blob)),
            }
        };
        #[cfg(not(windows))]
        let stored = StoredDevice {
            code: self.code.clone(),
            proof: Some(self.proof.clone()),
            proof_dpapi: None,
        };
        serde_json::to_vec(&stored).map_err(|err| err.to_string())
    }

    fn write_atomic_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let data = self.encode_for_disk()?;
        let tmp = path.with_extension(format!(
            "{}.{}.tmp",
            std::process::id(),
            &self.code[..self.code.len().min(4)]
        ));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&tmp).map_err(|err| err.to_string())?;
        let written = file.write_all(&data);
        drop(file);
        if let Err(error) = written {
            fs::remove_file(&tmp).ok();
            return Err(error.to_string());
        }
        if let Err(error) = fs::rename(&tmp, path) {
            fs::remove_file(&tmp).ok();
            return Err(error.to_string());
        }
        Ok(())
    }

    fn load_from(path: &Path) -> Result<Self, String> {
        let data = Self::read_identity(path)
            .map_err(|err| format!("Не удалось прочитать код устройства: {err}"))?;
        let stored: StoredDevice = serde_json::from_slice(&data).map_err(|err| err.to_string())?;
        if !Self::is_valid_code(&stored.code) {
            return Err("Сохранённый код устройства повреждён".into());
        }

        #[cfg(windows)]
        {
            if let Some(enc) = stored.proof_dpapi {
                let cipher = hex::decode(&enc)
                    .map_err(|_| "Сохранённый код устройства повреждён".to_string())?;
                let plain = dpapi::unprotect(&cipher).map_err(|_| {
                    "Сохранённый код устройства привязан к другому ПК или повреждён".to_string()
                })?;
                let proof = String::from_utf8(plain).map_err(|_| {
                    "Сохранённый код устройства привязан к другому ПК или повреждён".to_string()
                })?;
                if !Self::is_valid_proof(&proof) {
                    return Err("Сохранённый код устройства повреждён".into());
                }
                return Ok(Self {
                    code: stored.code,
                    proof,
                });
            }
            if let Some(proof) = stored.proof {
                if !Self::is_valid_proof(&proof) {
                    return Err("Сохранённый код устройства повреждён".into());
                }
                let device = Self {
                    code: stored.code,
                    proof,
                };
                // Best-effort silent migration of legacy plaintext paid-device.json to DPAPI.
                let _ = device.write_atomic_to(path);
                return Ok(device);
            }
            Err("Сохранённый код устройства повреждён".into())
        }

        #[cfg(not(windows))]
        {
            if let Some(proof) = stored.proof {
                if !Self::is_valid_proof(&proof) {
                    return Err("Сохранённый код устройства повреждён".into());
                }
                return Ok(Self {
                    code: stored.code,
                    proof,
                });
            }
            if stored.proof_dpapi.is_some() {
                return Err("Сохранённый код устройства привязан к другому ПК".into());
            }
            Err("Сохранённый код устройства повреждён".into())
        }
    }

    #[cfg(unix)]
    fn read_identity(path: &Path) -> io::Result<Vec<u8>> {
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid device file owner or type",
            ));
        }
        if metadata.mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        Ok(data)
    }

    #[cfg(not(unix))]
    fn read_identity(path: &Path) -> io::Result<Vec<u8>> {
        fs::read(path)
    }

    pub fn rotate() -> Result<Self, String> {
        Self::rotate_at(&Self::path())
    }

    fn rotate_at(path: &Path) -> Result<Self, String> {
        let device = Self::generate()?;
        device.write_atomic_to(path)?;
        Ok(device)
    }

    pub fn load_or_create() -> Result<Self, String> {
        Self::load_or_create_at(&Self::path())
    }

    fn load_or_create_at(path: &Path) -> Result<Self, String> {
        if path.try_exists().map_err(|err| err.to_string())? {
            return Self::load_from(path);
        }
        let device = Self::generate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let scratch = path.with_extension(format!("{}.{}.tmp", std::process::id(), device.code));
        let data = device.encode_for_disk()?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&scratch).map_err(|err| err.to_string())?;
        let written = file.write_all(&data);
        drop(file);
        if let Err(error) = written {
            fs::remove_file(scratch).map_err(|cleanup| format!("{error}; {cleanup}"))?;
            return Err(error.to_string());
        }
        if let Err(error) = fs::hard_link(&scratch, path) {
            fs::remove_file(scratch).map_err(|cleanup| format!("{error}; {cleanup}"))?;
            if error.kind() == io::ErrorKind::AlreadyExists {
                return Self::load_from(path);
            }
            return Err(error.to_string());
        }
        fs::remove_file(scratch).map_err(|err| err.to_string())?;
        Ok(device)
    }

    pub fn register(&self) -> Result<(), DeviceError> {
        self.api("register").map(|_| ())
    }

    pub fn check(&self) -> Result<License, DeviceError> {
        License::from_reply(self.api("status")?).map_err(DeviceError::from)
    }

    fn api(&self, action: &str) -> Result<serde_json::Value, DeviceError> {
        let conn_id = next_conn_id();
        let body = serde_json::to_vec(self).map_err(|err| err.to_string())?;
        let mut request = format!(
            "POST /v1/device/{action} HTTP/1.1\r\nHost: {PAID_API_HOST}\r\n\
            X-AIU-Conn-Id: {conn_id}\r\n\
            Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend(body);
        let mut reply = request_gateway(&request, API_REPLY_TIMEOUT).map_err(|err| {
            let msg = format!("PAID API /v1/device/{action} не удался: {err}");
            crate::dns_forwarder::log_proxy(&msg);
            crate::portable_log::write("paid-api", &msg);
            DeviceError::Unreachable
        })?;
        let length = reply.length.ok_or("Шлюз не указал размер ответа")?;
        if length > 8192 {
            return Err("Слишком большой ответ шлюза".into());
        }
        let mut data = vec![0; length];
        reply
            .stream()
            .read_exact(&mut data)
            .map_err(|err| {
                let msg = format!("PAID API /v1/device/{action} оборвался при чтении: {err}");
                crate::dns_forwarder::log_proxy(&msg);
                crate::portable_log::write("paid-api", &msg);
                DeviceError::Unreachable
            })?;
        let data: serde_json::Value =
            serde_json::from_slice(&data).map_err(|err| err.to_string())?;
        if reply.status == 200 {
            Ok(data)
        } else if action == "status" && reply.status == 403 {
            Ok(serde_json::json!({"eligible": false, "reason": "authorization_required"}))
        } else {
            Err(data["error"]
                .as_str()
                .unwrap_or("Шлюз отклонил запрос")
                .into())
        }
    }

    pub fn connect_with_pin(&self, raw_pin: &str) -> Result<License, DeviceError> {
        let pin = normalize_connect_pin(raw_pin)?;
        let raw = Self::storefront_connect_request(serde_json::json!({
            "pin": pin,
            "code": self.code,
            "proof": self.proof,
        }))?;
        parse_connect_http_response(&raw).map_err(DeviceError::from)
    }

    pub fn issue_connect_code(&self) -> Result<ConnectCode, DeviceError> {
        let raw = Self::storefront_connect_request(serde_json::json!({
            "action": "issue",
            "code": self.code,
            "proof": self.proof,
        }))?;
        let (status, data) = parse_storefront_http_response(&raw)?;
        if status != 200 {
            return Err(data["error"]
                .as_str()
                .unwrap_or("Не удалось получить код подключения")
                .into());
        }
        let pin: ConnectCode = serde_json::from_value(data)
            .map_err(|_| "Витрина вернула некорректный код подключения")?;
        if pin.code.len() != 8 || !pin.code.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Витрина вернула некорректный код подключения".into());
        }
        Ok(pin)
    }

    fn storefront_connect_request(payload: serde_json::Value) -> Result<Vec<u8>, DeviceError> {
        let mut addrs = (STOREFRONT_CONNECT_HOST, 443)
            .to_socket_addrs()
            .map_err(|_| DeviceError::Unreachable)?;
        let stream = addrs
            .find_map(|addr| TcpStream::connect_timeout(&addr, Duration::from_secs(10)).ok())
            .ok_or(DeviceError::Unreachable)?;
        stream
            .set_read_timeout(Some(API_REPLY_TIMEOUT))
            .map_err(|err| err.to_string())?;
        stream
            .set_write_timeout(Some(API_REPLY_TIMEOUT))
            .map_err(|err| err.to_string())?;

        let server_name = rustls::pki_types::ServerName::try_from(STOREFRONT_CONNECT_HOST)
            .map_err(|err| err.to_string())?;
        let conn = ClientConnection::new(tls_config(), server_name).map_err(|err| err.to_string())?;
        let mut tls = rustls::StreamOwned::new(conn, stream);

        let body = serde_json::to_vec(&payload).map_err(|err| err.to_string())?;
        let req = format!(
            "POST {STOREFRONT_CONNECT_PATH} HTTP/1.1\r\nHost: {STOREFRONT_CONNECT_HOST}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(req.as_bytes())
            .and_then(|()| tls.write_all(&body))
            .and_then(|()| tls.flush())
            .map_err(|_| DeviceError::Unreachable)?;

        let mut raw = Vec::with_capacity(4096);
        let mut buf = [0u8; 2048];
        loop {
            match tls.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len() + n > 16 * 1024 {
                        return Err("Слишком большой ответ Витрины".into());
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ) && !raw.is_empty() =>
                {
                    break;
                }
                Err(_) => return Err(DeviceError::Unreachable),
            }
        }
        if raw.is_empty() {
            return Err(DeviceError::Unreachable);
        }
        Ok(raw)
    }
}

#[cfg(unix)]
pub(crate) fn require_paid() -> Result<(), String> {
    let device = Device::load()?;
    let license = device.check().map_err(String::from)?;
    if let Err(error) = save_license_cache(&LicenseCache {
        device_code: device.code,
        checked_at: crate::gate::now_unix(),
        eligible: license.eligible,
        started: license.started,
        expires_at: license.expires_at,
        reason: license.reason,
        device_usage: license.device_usage,
    }) {
        crate::dns_forwarder::log_proxy(&format!("Не удалось сохранить статус PAID: {error}"));
    }
    if !license.eligible {
        return Err(license
            .reason
            .and_then(|reason| reason.user_message())
            .unwrap_or(AUTHORIZATION_REQUIRED)
            .into());
    }

    Ok(())
}

/// Non-blocking license status summary for the terminal UI.
#[cfg(unix)]
pub(crate) fn cached_license_summary() -> String {
    let Ok(device) = Device::load() else {
        return if Device::exists() {
            AUTHORIZATION_REQUIRED.into()
        } else {
            "не подключена".into()
        };
    };
    match load_license_cache(&device.code) {
        Some(cache) if cache.eligible => match cache.expires_at {
            Some(until) => format!("активна до {}", format_moscow_expiry(until)),
            None => "подключена".into(),
        },
        Some(cache) => cache
            .reason
            .and_then(|r| r.user_message())
            .unwrap_or("неактивна")
            .into(),
        None => "ожидает проверки (Enter — обновить)".into(),
    }
}

pub fn normalize_connect_pin(raw: &str) -> Result<String, String> {
    let digits: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if digits.len() == 8 && digits.bytes().all(|b| b.is_ascii_digit()) {
        Ok(digits)
    } else {
        Err("Код не найден, проверьте корректность (8 цифр)".into())
    }
}

fn decode_chunked_body(mut src: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = src.windows(2).position(|w| w == b"\r\n") else {
            return Err("Некорректный chunked-ответ Витрины".into());
        };
        let len_line = std::str::from_utf8(&src[..pos])
            .map_err(|_| "Некорректный chunked-ответ Витрины".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(len_line, 16)
            .map_err(|_| "Некорректный chunked-ответ Витрины".to_string())?;
        src = &src[pos + 2..];
        if size == 0 {
            return Ok(out);
        }
        if src.len() < size + 2 {
            return Err("Неполный ответ Витрины".into());
        }
        out.extend_from_slice(&src[..size]);
        src = &src[size + 2..];
    }
}

fn parse_storefront_http_response(raw: &[u8]) -> Result<(u16, serde_json::Value), String> {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("Витрина вернула неполный HTTP-ответ".into());
    };
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| "Некорректный заголовок ответа Витрины".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("Витрина вернула неизвестный статус")?;
    let chunked = lines.any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let raw_body = &raw[split + 4..];
    let body = if chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    let data: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| format!("Витрина вернула некорректный ответ ({status})"))?;
    Ok((status, data))
}

fn parse_connect_http_response(raw: &[u8]) -> Result<License, String> {
    let (status, data) = parse_storefront_http_response(raw)?;
    if status == 200 {
        License::from_reply(data)
    } else if status == 400 || status == 404 {
        Err("Код не найден, проверьте корректность (8 цифр)".into())
    } else {
        Err(data["error"]
            .as_str()
            .unwrap_or("Не удалось подключить устройство")
            .into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PaidGroup {
    Antigravity,
    Claude,
    Codex,
    Gemini,
    Browsers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PaidApp {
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
    Chrome,
    Firefox,
    Edge,
}

impl PaidApp {
    pub const ALL: [Self; 14] = [
        Self::AntigravityDesktop,
        Self::AntigravityIde,
        Self::AntigravityCli,
        Self::AntigravityCliWsl,
        Self::AntigravityVscode,
        Self::ClaudeCode,
        Self::ClaudeDesktop,
        Self::CodexCli,
        Self::CodexVscode,
        Self::ChatGptDesktop,
        Self::GeminiDesktop,
        Self::Chrome,
        Self::Firefox,
        Self::Edge,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::AntigravityDesktop => "antigravity-desktop",
            Self::AntigravityIde => "antigravity-ide",
            Self::AntigravityCli => "antigravity-cli",
            Self::AntigravityCliWsl => "antigravity-cli-wsl",
            Self::AntigravityVscode => "antigravity-vscode",
            Self::ClaudeCode => "claude-code",
            Self::ClaudeDesktop => "claude-desktop",
            Self::CodexCli => "codex-cli",
            Self::CodexVscode => "codex-vscode",
            Self::ChatGptDesktop => "chatgpt-desktop",
            Self::GeminiDesktop => "gemini-desktop",
            Self::Chrome => "google-chrome",
            Self::Firefox => "mozilla-firefox",
            Self::Edge => "microsoft-edge",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim() {
            "antigravity-desktop" => Some(Self::AntigravityDesktop),
            "antigravity-ide" => Some(Self::AntigravityIde),
            "antigravity-cli" => Some(Self::AntigravityCli),
            "antigravity-cli-wsl" => Some(Self::AntigravityCliWsl),
            "antigravity-vscode" => Some(Self::AntigravityVscode),
            "claude-code" => Some(Self::ClaudeCode),
            "claude-desktop" => Some(Self::ClaudeDesktop),
            "codex-cli" => Some(Self::CodexCli),
            "codex-vscode" => Some(Self::CodexVscode),
            "chatgpt-desktop" => Some(Self::ChatGptDesktop),
            "gemini-desktop" => Some(Self::GeminiDesktop),
            "google-chrome" => Some(Self::Chrome),
            "mozilla-firefox" => Some(Self::Firefox),
            "microsoft-edge" => Some(Self::Edge),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::AntigravityDesktop => "Antigravity 2.0",
            Self::AntigravityIde => "Antigravity IDE",
            Self::AntigravityCli => "Antigravity CLI",
            Self::AntigravityCliWsl => "Antigravity CLI (WSL)",
            Self::AntigravityVscode => "Antigravity для VS Code",
            Self::ClaudeCode => "Claude Code",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::CodexCli => "Codex CLI",
            Self::CodexVscode => "Codex для VS Code",
            Self::ChatGptDesktop => "ChatGPT Desktop",
            Self::GeminiDesktop => "Gemini",
            Self::Chrome => "Google Chrome",
            Self::Firefox => "Mozilla Firefox",
            Self::Edge => "Microsoft Edge",
        }
    }

    pub fn group(self) -> PaidGroup {
        match self {
            Self::AntigravityDesktop
            | Self::AntigravityIde
            | Self::AntigravityCli
            | Self::AntigravityCliWsl
            | Self::AntigravityVscode => PaidGroup::Antigravity,
            Self::ClaudeCode | Self::ClaudeDesktop => PaidGroup::Claude,
            Self::CodexCli | Self::CodexVscode | Self::ChatGptDesktop => PaidGroup::Codex,
            Self::GeminiDesktop => PaidGroup::Gemini,
            Self::Chrome | Self::Firefox | Self::Edge => PaidGroup::Browsers,
        }
    }

    pub fn is_antigravity(self) -> bool {
        self.group() == PaidGroup::Antigravity
    }

    pub fn is_browser(self) -> bool {
        self.group() == PaidGroup::Browsers
    }

    // The global PAID shortcut must never reroute ordinary browsing implicitly.
    pub fn include_in_bulk(self) -> bool {
        self.paid_implemented() && !self.is_browser()
    }

    pub fn supports_free(self) -> bool {
        self.is_antigravity() || self == Self::GeminiDesktop
    }

    pub fn paid_implemented(self) -> bool {
        match self {
            Self::AntigravityCliWsl | Self::CodexVscode | Self::Chrome | Self::Firefox | Self::Edge => cfg!(windows),
            Self::AntigravityDesktop
            | Self::AntigravityIde
            | Self::AntigravityCli
            | Self::AntigravityVscode
            | Self::ClaudeCode
            | Self::ClaudeDesktop
            | Self::CodexCli
            | Self::ChatGptDesktop
            | Self::GeminiDesktop => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaidAppStatus {
    pub app: PaidApp,
    pub found: bool,
    pub path_hint: Option<String>,
    pub active: bool,
}

#[derive(Serialize, Deserialize)]
struct MarkerV2 {
    #[serde(default = "marker_version")]
    version: u32,
    #[serde(default)]
    apps: Vec<String>,
}

fn marker_version() -> u32 {
    2
}

pub fn marker() -> PathBuf {
    crate::dns_forwarder::log_dir().join("paid-proxy-enabled")
}

pub fn ide_marker() -> PathBuf {
    crate::dns_forwarder::log_dir().join("paid-ide-enabled")
}

pub fn parse_marker(text: &str) -> Vec<PaidApp> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed == "ide-bootstrap-v1" {
        return vec![PaidApp::AntigravityIde];
    }
    let Ok(parsed) = serde_json::from_str::<MarkerV2>(trimmed) else {
        return Vec::new();
    };
    let mut apps = Vec::new();
    for id in parsed.apps {
        if let Some(app) = PaidApp::from_id(&id) {
            if !apps.contains(&app) {
                apps.push(app);
            }
        }
    }
    apps
}

pub fn format_marker(apps: &[PaidApp]) -> Result<String, String> {
    let mut ids = Vec::new();
    for &app in apps {
        let id = app.id().to_string();
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    serde_json::to_string_pretty(&MarkerV2 {
        version: 2,
        apps: ids,
    })
    .map_err(|err| err.to_string())
}

pub fn active_apps() -> Vec<PaidApp> {
    if !cfg!(windows) || cfg!(test) {
        return Vec::new();
    }
    match fs::read_to_string(marker()) {
        Ok(text) => parse_marker(&text),
        Err(_) => Vec::new(),
    }
}

pub fn is_app_active(app: PaidApp) -> bool {
    active_apps().contains(&app)
}

pub fn antigravity_enabled() -> bool {
    cfg!(windows) && active_apps().iter().any(|app| app.is_antigravity())
}

pub fn antigravity_env_paid() -> bool {
    cfg!(windows)
        && active_apps().iter().any(|app| {
            matches!(
                app,
                PaidApp::AntigravityDesktop | PaidApp::AntigravityCli | PaidApp::AntigravityVscode
            )
        })
}

pub fn enabled() -> bool {
    cfg!(windows) && !active_apps().is_empty()
}

fn tls_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let mut config = ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols.push(b"http/1.1".to_vec());
            Arc::new(config)
        })
        .clone()
}

struct Reply {
    tls: ClientConnection,
    socket: TcpStream,
    status: u16,
    length: Option<usize>,
    conn_id: Option<String>,
    route: String,
}

impl Reply {
    fn stream(&mut self) -> rustls::Stream<'_, ClientConnection, TcpStream> {
        rustls::Stream::new(&mut self.tls, &mut self.socket)
    }

    fn read_error_body(&mut self) -> Option<serde_json::Value> {
        let want = self.length.unwrap_or(2048).min(4096);
        if want == 0 {
            return None;
        }
        let mut buf = vec![0u8; want];
        let has_length = self.length.is_some();
        let mut stream = self.stream();
        if has_length {
            stream.read_exact(&mut buf).ok()?;
            return serde_json::from_slice(&buf).ok();
        }
        let mut total = 0;
        while total < want {
            match stream.read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(_) => break,
            }
        }
        serde_json::from_slice(&buf[..total]).ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RouteHop {
    connect_host: String,
    tls_sni: String,
    port: u16,
    via_relay: bool,
}

impl RouteHop {
    fn direct(host: &str, port: u16) -> Self {
        Self {
            connect_host: host.to_string(),
            tls_sni: host.to_string(),
            port,
            via_relay: false,
        }
    }

    fn relay_via(relay: &str, sni: &str, port: u16) -> Self {
        Self {
            connect_host: relay.to_string(),
            tls_sni: sni.to_string(),
            port,
            via_relay: true,
        }
    }

    fn label(&self) -> String {
        if self.via_relay {
            format!("{}:{}->{}", self.connect_host, self.port, self.tls_sni)
        } else {
            format!("{}:{}", self.connect_host, self.port)
        }
    }
}

#[derive(Serialize, Deserialize)]
struct PinnedRoute {
    host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
}

struct RouteState {
    pinned: Option<String>,
    pinned_port: Option<u16>,
    pinned_via_relay: bool,
    pinned_relay: Option<String>,
    direct_recheck_at: Option<Instant>,
    direct_probe_failures: u32,
    route_epoch: u64,
    cached_nodes: Vec<String>,
    cached_node_ports: HashMap<String, Vec<u16>>,
    cached_relays: Vec<String>,
    cache_expires_at: Option<Instant>,
    cooldowns: HashMap<String, Instant>,
    system_fallback_until: Option<Instant>,
    system_fallback_isp: u32,
}

fn random_unit_f64() -> f64 {
    let mut b = [0u8; 8];
    match rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut b)
    {
        Ok(()) => (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64,
        Err(_) => 0.5,
    }
}

fn next_direct_recheck_delay(failures: u32, r: f64) -> Duration {
    let idx = (failures as usize).min(DIRECT_RECHECK_STEPS.len() - 1);
    let base = DIRECT_RECHECK_STEPS[idx] as f64;
    let factor = 0.75 + 0.5 * r.clamp(0.0, 1.0);
    Duration::from_millis((base * 1000.0 * factor) as u64)
}

fn jitter_range_secs(min_s: u64, max_s: u64, r: f64) -> Duration {
    let span = max_s.saturating_sub(min_s) as f64;
    Duration::from_millis((min_s as f64 * 1000.0 + span * 1000.0 * r.clamp(0.0, 1.0)) as u64)
}

fn is_valid_relay_host(raw: &str) -> bool {
    let host = raw.trim();
    !host.is_empty()
        && host.len() <= 253
        && host.ends_with(".relay-aiu.nova-app.eu")
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        && !host.starts_with('.')
        && !host.contains("..")
}

fn is_valid_gateway_host(raw: &str) -> bool {
    let host = raw.trim();
    !host.is_empty()
        && host.len() <= 253
        && !host.ends_with(".relay-aiu.nova-app.eu")
        && host.ends_with(".nova-app.eu")
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        && !host.starts_with('.')
        && !host.contains("..")
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct StoredDirectory {
    #[serde(default)]
    nodes: Vec<String>,
    #[serde(default)]
    relays: Vec<String>,
    #[serde(default)]
    node_ports: HashMap<String, Vec<u16>>,
}

fn directory_cache_path() -> PathBuf {
    crate::dns_forwarder::log_dir().join("paid-directory.json")
}

fn load_directory_from(path: &Path) -> Option<StoredDirectory> {
    let data = fs::read(path).ok()?;
    let raw: StoredDirectory = serde_json::from_slice(&data).ok()?;
    let mut nodes = Vec::new();
    for host in raw.nodes {
        if is_valid_gateway_host(&host) && !nodes.contains(&host) {
            nodes.push(host);
        }
    }
    let mut relays = Vec::new();
    for host in raw.relays {
        if is_valid_relay_host(&host) && !relays.contains(&host) {
            relays.push(host);
        }
    }
    let mut node_ports = HashMap::new();
    for (host, ports) in raw.node_ports {
        if !is_valid_gateway_host(&host) {
            continue;
        }
        let mut clean = Vec::with_capacity(PORTS.len());
        for p in ports {
            if PORTS.contains(&p) && !clean.contains(&p) {
                clean.push(p);
            }
        }
        if !clean.is_empty() {
            for &p in &PORTS {
                if !clean.contains(&p) {
                    clean.push(p);
                }
            }
            node_ports.insert(host, clean);
        }
    }
    if nodes.is_empty() && relays.is_empty() {
        return None;
    }
    Some(StoredDirectory {
        nodes,
        relays,
        node_ports,
    })
}

fn save_directory_to(path: &Path, dir: &StoredDirectory) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let body = serde_json::to_vec(dir).map_err(|err| err.to_string())?;
    fs::write(&tmp, body).map_err(|err| err.to_string())?;
    if let Err(err) = fs::rename(&tmp, path) {
        fs::remove_file(&tmp).ok();
        return Err(err.to_string());
    }
    Ok(())
}

fn route_refresh_gate() -> &'static (Mutex<bool>, Condvar) {
    static GATE: OnceLock<(Mutex<bool>, Condvar)> = OnceLock::new();
    GATE.get_or_init(|| (Mutex::new(false), Condvar::new()))
}

fn pinned_route_path() -> PathBuf {
    crate::dns_forwarder::log_dir().join("paid-route.json")
}

fn load_pinned_route_from(path: &Path) -> Option<(String, Option<u16>)> {
    let data = fs::read(path).ok()?;
    let parsed: PinnedRoute = serde_json::from_slice(&data).ok()?;
    let port = parsed.port.filter(|p| PORTS.contains(p));
    is_valid_gateway_host(&parsed.host).then_some((parsed.host, port))
}

fn save_pinned_route_to(path: &Path, host: &str, port: Option<u16>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let body = serde_json::to_vec(&PinnedRoute {
        host: host.to_string(),
        port: port.filter(|p| PORTS.contains(p)),
    })
    .map_err(|err| err.to_string())?;
    fs::write(&tmp, body).map_err(|err| err.to_string())?;
    if let Err(err) = fs::rename(&tmp, path) {
        fs::remove_file(&tmp).ok();
        return Err(err.to_string());
    }
    Ok(())
}

fn route_state() -> &'static Mutex<RouteState> {
    static STATE: OnceLock<Mutex<RouteState>> = OnceLock::new();
    STATE.get_or_init(|| {
        let (pinned, pinned_port, cached_dir) = if cfg!(test) {
            (None, None, StoredDirectory::default())
        } else {
            let (pinned, pinned_port) = match load_pinned_route_from(&pinned_route_path()) {
                Some((host, port)) => (Some(host), port),
                None => (None, None),
            };
            let dir = load_directory_from(&directory_cache_path()).unwrap_or_default();
            (pinned, pinned_port, dir)
        };
        Mutex::new(RouteState {
            pinned,
            pinned_port,
            pinned_via_relay: false,
            pinned_relay: None,
            direct_recheck_at: None,
            direct_probe_failures: 0,
            route_epoch: 0,
            cached_nodes: cached_dir.nodes,
            cached_node_ports: cached_dir.node_ports,
            cached_relays: cached_dir.relays,
            cache_expires_at: None,
            cooldowns: HashMap::new(),
            system_fallback_until: None,
            system_fallback_isp: 0,
        })
    })
}

pub(crate) fn clear_system_fallback_latch() {
    if let Ok(mut state) = route_state().lock() {
        state.system_fallback_until = None;
        state.system_fallback_isp = 0;
        state.direct_probe_failures = 0;
        if state.pinned_via_relay {
            state.direct_recheck_at =
                Some(Instant::now() + jitter_range_secs(5, 15, random_unit_f64()));
        }
    }
}

fn system_fallback_latched(isp: u32, now: Instant) -> bool {
    let Ok(mut state) = route_state().lock() else {
        return false;
    };
    if state.system_fallback_isp == isp
        && state
            .system_fallback_until
            .is_some_and(|until| now < until)
    {
        return true;
    }
    if state.system_fallback_until.is_some() {
        state.system_fallback_until = None;
        state.system_fallback_isp = 0;
    }
    false
}

fn latch_system_fallback(isp: u32, now: Instant) {
    if isp == 0 {
        return;
    }
    if let Ok(mut state) = route_state().lock() {
        state.system_fallback_isp = isp;
        state.system_fallback_until = Some(now + SYSTEM_FALLBACK_TTL);
    }
}

type RouteDirectory = (Vec<String>, Duration);

struct ParsedRoutes {
    nodes: Vec<String>,
    node_ports: HashMap<String, Vec<u16>>,
    relays: Vec<String>,
    ttl: Duration,
}

fn normalize_node_ports(raw: Option<&serde_json::Value>) -> Vec<u16> {
    let mut ports = Vec::with_capacity(PORTS.len());
    if let Some(arr) = raw.and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(p) = item.as_u64().and_then(|n| u16::try_from(n).ok()) {
                if PORTS.contains(&p) && !ports.contains(&p) {
                    ports.push(p);
                }
            }
        }
    }
    for &p in &PORTS {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    ports
}

fn parse_routes_json_full(bytes: &[u8]) -> Option<ParsedRoutes> {
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if val.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    let arr = val.get("nodes")?.as_array()?;
    let mut healthy = Vec::new();
    let mut degraded = Vec::new();
    let mut node_ports = HashMap::new();
    for item in arr {
        let Some(host) = item.get("host").and_then(|v| v.as_str()) else {
            continue;
        };
        if !is_valid_gateway_host(host)
            || healthy.iter().any(|h| h == host)
            || degraded.iter().any(|h| h == host)
        {
            continue;
        }
        node_ports.insert(host.to_string(), normalize_node_ports(item.get("ports")));
        if item.get("healthy").and_then(|v| v.as_bool()).unwrap_or(false) {
            healthy.push(host.to_string());
        } else {
            degraded.push(host.to_string());
        }
    }
    healthy.extend(degraded);
    if healthy.is_empty() {
        return None;
    }
    let mut relays = Vec::new();
    if let Some(host) = val.pointer("/relay/host").and_then(|v| v.as_str()) {
        if is_valid_relay_host(host) && !relays.iter().any(|h| h == host) {
            relays.push(host.to_string());
        }
    }
    if let Some(items) = val.get("relays").and_then(|v| v.as_array()) {
        for item in items {
            let host = item
                .as_str()
                .or_else(|| item.get("host").and_then(|v| v.as_str()));
            if let Some(host) = host {
                if is_valid_relay_host(host) && !relays.iter().any(|h| h == host) {
                    relays.push(host.to_string());
                }
            }
        }
    }
    let ttl_secs = val
        .get("ttl_s")
        .and_then(|v| v.as_u64())
        .unwrap_or(ROUTE_DIR_DEFAULT_TTL.as_secs())
        .clamp(30, 300);
    Some(ParsedRoutes {
        nodes: healthy,
        node_ports,
        relays,
        ttl: Duration::from_secs(ttl_secs),
    })
}

#[cfg(test)]
fn parse_routes_json_with_relays(bytes: &[u8]) -> Option<(Vec<String>, Vec<String>, Duration)> {
    let parsed = parse_routes_json_full(bytes)?;
    Some((parsed.nodes, parsed.relays, parsed.ttl))
}

#[cfg(test)]
fn parse_routes_json(bytes: &[u8]) -> Option<RouteDirectory> {
    let (nodes, _, ttl) = parse_routes_json_with_relays(bytes)?;
    Some((nodes, ttl))
}

fn order_resolved_ips(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<IpAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in addrs {
        let ip = addr.ip();
        if ip.is_unspecified() {
            continue;
        }
        match ip {
            IpAddr::V4(_) if !v4.contains(&ip) => v4.push(ip),
            IpAddr::V6(_) if !v6.contains(&ip) => v6.push(ip),
            _ => {}
        }
    }
    v4.extend(v6);
    v4.truncate(4);
    v4
}

fn parse_dns_routes(query: &[u8], reply: &[u8]) -> Option<RouteDirectory> {
    let mut nodes = Vec::new();
    let mut ttl = 300;
    for (host, record_ttl) in crate::dns_client::answer_txt(query, reply)? {
        let Some(stem) = host.strip_suffix("-aiu.nova-app.eu") else {
            continue;
        };
        let split = stem.bytes().position(|b| b.is_ascii_digit());
        let valid_stem = split.is_some_and(|idx| {
            idx > 0
                && stem[..idx].bytes().all(|b| b.is_ascii_lowercase())
                && !stem[idx..].starts_with('0')
                && stem[idx..].bytes().all(|b| b.is_ascii_digit())
        });
        if !valid_stem || !is_valid_gateway_host(host) || nodes.iter().any(|node| node == host) {
            continue;
        }
        if nodes.len() == 64 {
            return None;
        }
        ttl = ttl.min(record_ttl);
        nodes.push(host.to_string());
    }
    if nodes.is_empty() {
        return None;
    }
    Some((nodes, Duration::from_secs(u64::from(ttl.clamp(30, 300)))))
}

fn parse_dns_relays(query: &[u8], reply: &[u8]) -> Option<Vec<String>> {
    let mut relays = Vec::new();
    for (host, _) in crate::dns_client::answer_txt(query, reply)? {
        if is_valid_relay_host(host) && !relays.iter().any(|r| r == host) {
            relays.push(host.to_string());
        }
        if relays.len() == 16 {
            break;
        }
    }
    (!relays.is_empty()).then_some(relays)
}

static DNS_TXID: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0x4149);

fn next_dns_txid() -> u16 {
    let id = DNS_TXID.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        DNS_TXID.fetch_add(1, Ordering::Relaxed)
    } else {
        id
    }
}

fn query_dns_over_doh<T: Send + 'static>(
    query: Vec<u8>,
    parser: impl Fn(&[u8], &[u8]) -> Option<T> + Send + Sync + 'static,
) -> Option<T> {
    let parser = Arc::new(parser);
    let (send, receive) = mpsc::channel();
    for endpoint in &ROUTE_RESOLVERS {
        let (send, query, parser) = (send.clone(), query.clone(), Arc::clone(&parser));
        std::thread::spawn(move || {
            let result = crate::doh::query(endpoint, &query, ROUTE_DISCOVERY_TIMEOUT)
                .ok()
                .and_then(|reply| parser(&query, &reply));
            let _ = send.send(result);
        });
    }
    drop(send);
    receive.into_iter().flatten().next()
}

fn query_dns_txt<T: Send + 'static>(
    name: &str,
    parser: impl Fn(&[u8], &[u8]) -> Option<T> + Send + Sync + 'static,
) -> Option<T> {
    let mut query = crate::dns_client::build_query_for_type(name, next_dns_txid(), 16);
    query[11] = 1; // EDNS OPT record for a directory larger than 512 bytes.
    query.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
    let parser = Arc::new(parser);
    let (send, receive) = mpsc::channel();
    for endpoint in &ROUTE_RESOLVERS {
        let (send, query, parser) = (send.clone(), query.clone(), Arc::clone(&parser));
        std::thread::spawn(move || {
            let result = crate::doh::query(endpoint, &query, ROUTE_DISCOVERY_TIMEOUT)
                .ok()
                .and_then(|reply| parser(&query, &reply));
            let _ = send.send(result);
        });
    }
    let deadline = Instant::now() + ROUTE_DISCOVERY_TIMEOUT;
    let hedge_wait = DNS_UDP_HEDGE.min(deadline.saturating_duration_since(Instant::now()));
    match receive.recv_timeout(hedge_wait) {
        Ok(Some(found)) => return Some(found),
        Ok(None) | Err(mpsc::RecvTimeoutError::Timeout) | Err(mpsc::RecvTimeoutError::Disconnected) => {}
    }
    // Hedge UDP DNS TXT resolvers if DoH has not answered yet (e.g. DoH filtered on ISP).
    for server in ROUTE_UDP_RESOLVERS {
        let (send, query, parser) = (send.clone(), query.clone(), Arc::clone(&parser));
        std::thread::spawn(move || {
            let result = crate::dns_client::query_raw_via(&query, server, 0, ROUTE_DISCOVERY_TIMEOUT)
                .ok()
                .and_then(|reply| parser(&query, &reply));
            let _ = send.send(result);
        });
    }
    drop(send);
    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        match receive.recv_timeout(rem) {
            Ok(Some(found)) => return Some(found),
            Ok(None) => continue,
            Err(_) => break,
        }
    }
    None
}

fn query_dns_a_addrs(host: &str) -> Option<(Vec<IpAddr>, Duration)> {
    query_dns_over_doh(crate::dns_client::build_query(host, 0), |_query, reply| {
        let ips = order_resolved_ips(
            crate::dns_client::answer_addrs(reply)
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 0)),
        );
        if ips.is_empty() {
            return None;
        }
        let ttl = crate::dns_client::answer_ttl(reply)
            .unwrap_or(300)
            .clamp(60, 300);
        Some((ips, Duration::from_secs(u64::from(ttl))))
    })
}

enum HostCacheEntry {
    InFlight,
    Ready {
        ips: Vec<IpAddr>,
        resolved_at: Instant,
        expires_at: Instant,
    },
}

struct GatewayHostCache {
    map: Mutex<HashMap<String, HostCacheEntry>>,
    cvar: Condvar,
}

impl GatewayHostCache {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            cvar: Condvar::new(),
        }
    }
}

fn gateway_host_cache() -> &'static GatewayHostCache {
    static CACHE: OnceLock<GatewayHostCache> = OnceLock::new();
    CACHE.get_or_init(GatewayHostCache::new)
}

const HOST_RESOLVE_WAIT: Duration = Duration::from_secs(12);
const SYSTEM_HOST_CACHE_TTL: Duration = Duration::from_secs(120);
const HOST_DOH_HEDGE: Duration = Duration::from_millis(200);
const HOST_INVALIDATE_MIN_AGE: Duration = Duration::from_secs(30);

fn race_host_lookup<F1, F2>(system_fn: F1, doh_fn: Option<F2>) -> io::Result<(Vec<IpAddr>, Duration)>
where
    F1: FnOnce() -> io::Result<(Vec<IpAddr>, Duration)> + Send + 'static,
    F2: FnOnce() -> Option<(Vec<IpAddr>, Duration)> + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let tx_sys = tx.clone();
    std::thread::spawn(move || {
        let _ = tx_sys.send(system_fn());
    });
    let Some(doh_fn) = doh_fn else {
        drop(tx);
        return rx
            .recv()
            .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS")));
    };
    let mut last_err = io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS");
    let mut remaining = 2usize;
    match rx.recv_timeout(HOST_DOH_HEDGE) {
        Ok(Ok((ips, ttl))) if !ips.is_empty() => return Ok((ips, ttl)),
        Ok(Ok(_)) => {
            remaining = 1;
        }
        Ok(Err(err)) => {
            last_err = err;
            remaining = 1;
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {}
        Err(mpsc::RecvTimeoutError::Disconnected) => return Err(last_err),
    }
    std::thread::spawn(move || {
        let res = doh_fn().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "DoH host lookup failed")
        });
        let _ = tx.send(res);
    });
    for _ in 0..remaining {
        match rx.recv() {
            Ok(Ok((ips, ttl))) if !ips.is_empty() => return Ok((ips, ttl)),
            Ok(Ok(_)) => {}
            Ok(Err(err)) => last_err = err,
            Err(_) => break,
        }
    }
    Err(last_err)
}

fn resolve_host_cached_with<F>(
    cache: &GatewayHostCache,
    host: &str,
    resolve_fn: F,
) -> io::Result<Vec<IpAddr>>
where
    F: FnOnce() -> io::Result<(Vec<IpAddr>, Duration)>,
{
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let mut guard = cache
        .map
        .lock()
        .map_err(|_| io::Error::other("gateway host cache poisoned"))?;
    let deadline = Instant::now() + HOST_RESOLVE_WAIT;
    loop {
        let now = Instant::now();
        match guard.get(host) {
            Some(HostCacheEntry::Ready { ips, expires_at, .. }) if now < *expires_at => {
                return Ok(ips.clone());
            }
            Some(HostCacheEntry::InFlight) => {
                let Some(rem) = deadline.checked_duration_since(now) else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "gateway DNS resolve timeout",
                    ));
                };
                let (next_guard, _) = cache
                    .cvar
                    .wait_timeout(guard, rem)
                    .map_err(|_| io::Error::other("gateway host cache poisoned"))?;
                guard = next_guard;
            }
            _ => break,
        }
    }
    guard.insert(host.to_string(), HostCacheEntry::InFlight);
    drop(guard);

    struct InFlightGuard<'a> {
        cache: &'a GatewayHostCache,
        host: &'a str,
        armed: bool,
    }
    impl Drop for InFlightGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                if let Ok(mut guard) = self.cache.map.lock() {
                    if matches!(guard.get(self.host), Some(HostCacheEntry::InFlight)) {
                        guard.remove(self.host);
                    }
                    self.cache.cvar.notify_all();
                }
            }
        }
    }

    let mut inflight = InFlightGuard {
        cache,
        host,
        armed: true,
    };
    let result = resolve_fn();
    inflight.armed = false;

    if let Ok(mut guard) = cache.map.lock() {
        match &result {
            Ok((ips, ttl)) if !ips.is_empty() => {
                let now = Instant::now();
                guard.insert(
                    host.to_string(),
                    HostCacheEntry::Ready {
                        ips: ips.clone(),
                        resolved_at: now,
                        expires_at: now + *ttl,
                    },
                );
            }
            _ => {
                if matches!(guard.get(host), Some(HostCacheEntry::InFlight)) {
                    guard.remove(host);
                }
            }
        }
        cache.cvar.notify_all();
    }
    result.map(|(ips, _)| ips)
}

fn resolve_gateway_host(host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
    let host_sys = host.to_string();
    let host_doh = host.to_string();
    let use_doh = !cfg!(test);
    resolve_host_cached_with(gateway_host_cache(), host, move || {
        let doh = use_doh.then(move || move || query_dns_a_addrs(&host_doh));
        race_host_lookup(
            move || {
                let ips = order_resolved_ips((host_sys.as_str(), port).to_socket_addrs()?);
                if ips.is_empty() {
                    Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS"))
                } else {
                    Ok((ips, SYSTEM_HOST_CACHE_TTL))
                }
            },
            doh,
        )
    })
}

#[cfg(test)]
fn invalidate_gateway_host_in(cache: &GatewayHostCache, host: &str) {
    if let Ok(mut guard) = cache.map.lock() {
        if matches!(guard.get(host), Some(HostCacheEntry::Ready { .. })) {
            guard.remove(host);
        }
    }
}

fn invalidate_gateway_host_if_stale_in(
    cache: &GatewayHostCache,
    host: &str,
    now: Instant,
    min_age: Duration,
) -> bool {
    let Ok(mut guard) = cache.map.lock() else {
        return false;
    };
    let stale = matches!(
        guard.get(host),
        Some(HostCacheEntry::Ready { resolved_at, .. })
            if now.saturating_duration_since(*resolved_at) >= min_age
    );
    if stale {
        guard.remove(host);
    }
    stale
}

fn invalidate_gateway_host(host: &str) {
    invalidate_gateway_host_if_stale_in(
        gateway_host_cache(),
        host,
        Instant::now(),
        HOST_INVALIDATE_MIN_AGE,
    );
}

fn fetch_routes_from_dns() -> Option<RouteDirectory> {
    query_dns_txt(ROUTE_DNS_NAME, parse_dns_routes)
}

fn fetch_relays_from_dns() -> Option<Vec<String>> {
    query_dns_txt(RELAY_DNS_NAME, parse_dns_relays)
}

fn discover_routes(
    router: impl FnOnce() -> Option<RouteDirectory> + Send + 'static,
    dns: impl FnOnce() -> Option<RouteDirectory> + Send + 'static,
) -> Option<RouteDirectory> {
    let (send, receive) = mpsc::channel();
    let send_router = send.clone();
    std::thread::spawn(move || {
        let _ = send_router.send((true, router()));
    });
    std::thread::spawn(move || {
        let _ = send.send((false, dns()));
    });
    let deadline = Instant::now() + ROUTE_DISCOVERY_TIMEOUT;
    match receive.recv_timeout(ROUTE_DISCOVERY_TIMEOUT).ok()? {
        (is_router, Some(first)) => {
            let wait = deadline.saturating_duration_since(Instant::now()).min(ROUTER_GRACE);
            let Some(second) = receive.recv_timeout(wait).ok().and_then(|(_, result)| result) else {
                return Some(first);
            };
            let ((mut ranked, router_ttl), (fallback, dns_ttl)) =
                if is_router { (first, second) } else { (second, first) };
            for host in fallback {
                if !ranked.contains(&host) {
                    ranked.push(host);
                }
            }
            Some((ranked, router_ttl.min(dns_ttl)))
        }
        (_, None) => receive.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .ok()
            .and_then(|(_, directory)| directory),
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

fn route_auth_header(device: &Device, now_secs: u64) -> Option<String> {
    use sha2::{Digest, Sha256};
    let proof_bytes = hex::decode(&device.proof).ok()?;
    let proof_hash = Sha256::digest(&proof_bytes);
    let msg = format!("routes\n{}\n{}", device.code, now_secs);
    let mac = hmac_sha256(&proof_hash, msg.as_bytes());
    Some(format!("{}.{}.{}", device.code, now_secs, &hex::encode(mac)[..32]))
}

fn query_single_relay_routes(
    relay: &str,
    auth_line: &str,
    if_index: u32,
) -> Option<ParsedRoutes> {
    let req = format!(
        "GET /v1/routes HTTP/1.1\r\nHost: {relay}\r\n{auth_line}Connection: close\r\n\r\n"
    );
    for port in PORTS {
        let Ok(addrs) = resolve_gateway_host(relay, port) else {
            continue;
        };
        for ip in addrs {
            let Ok(mut reply) = request_at_if(
                SocketAddr::new(ip, port),
                &format!("{relay}:{port}"),
                relay,
                req.as_bytes(),
                ROUTE_DIR_READ_TIMEOUT,
                if_index,
            ) else {
                continue;
            };
            if reply.status != 200 {
                continue;
            }
            let want = reply.length.unwrap_or(16384).min(16384);
            if want == 0 {
                continue;
            }
            let mut buf = vec![0u8; want];
            let has_len = reply.length.is_some();
            let mut total = 0usize;
            {
                let mut stream = reply.stream();
                if has_len {
                    if stream.read_exact(&mut buf).is_err() {
                        continue;
                    }
                    total = want;
                } else {
                    while total < want {
                        match stream.read(&mut buf[total..]) {
                            Ok(0) => break,
                            Ok(n) => total += n,
                            Err(_) => break,
                        }
                    }
                }
            }
            if let Some(parsed) = parse_routes_json_full(&buf[..total]) {
                return Some(parsed);
            }
        }
    }
    None
}

fn fetch_routes_from_router_with(relays: &[String]) -> Option<ParsedRoutes> {
    if relays.is_empty() {
        return None;
    }
    let auth_line = Device::load()
        .ok()
        .and_then(|d| route_auth_header(&d, crate::gate::now_unix()))
        .map(|tok| format!("X-AIU-Route-Token: {tok}\r\n"))
        .unwrap_or_default();
    let try_with_if = |if_index: u32| -> Option<ParsedRoutes> {
        if relays.len() <= 1 {
            return relays
                .first()
                .and_then(|r| query_single_relay_routes(r, &auth_line, if_index));
        }
        let (tx, rx) = mpsc::channel();
        for relay in relays.iter().cloned() {
            let tx = tx.clone();
            let auth_line = auth_line.clone();
            std::thread::spawn(move || {
                let _ = tx.send(query_single_relay_routes(&relay, &auth_line, if_index));
            });
        }
        drop(tx);
        let deadline = Instant::now() + ROUTE_DISCOVERY_TIMEOUT;
        while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
            match rx.recv_timeout(rem) {
                Ok(Some(parsed)) => return Some(parsed),
                Ok(None) => continue,
                Err(_) => break,
            }
        }
        None
    };
    let plan = active_paid_connect_plan();
    match plan {
        PaidConnectPlan::SystemOnly => try_with_if(0),
        PaidConnectPlan::PinnedThenSystem(isp) => {
            if let Some(parsed) = try_with_if(isp) {
                return Some(parsed);
            }
            let parsed = try_with_if(0)?;
            latch_system_fallback(isp, Instant::now());
            Some(parsed)
        }
    }
}

#[cfg(test)]
fn build_route_plan(
    pinned: Option<&str>,
    pinned_via_relay: bool,
    recheck_direct: bool,
    ordered_nodes: &[String],
) -> Vec<RouteHop> {
    build_route_plan_with_relays(pinned, pinned_via_relay, recheck_direct, ordered_nodes, &[])
}

fn build_route_plan_with_relays(
    pinned: Option<&str>,
    pinned_via_relay: bool,
    recheck_direct: bool,
    ordered_nodes: &[String],
    ordered_relays: &[String],
) -> Vec<RouteHop> {
    build_route_plan_with_ports(
        pinned,
        None,
        pinned_via_relay,
        recheck_direct,
        ordered_nodes,
        &HashMap::new(),
        ordered_relays,
    )
}

fn build_route_plan_with_ports(
    pinned: Option<&str>,
    pinned_port: Option<u16>,
    pinned_via_relay: bool,
    recheck_direct: bool,
    ordered_nodes: &[String],
    node_ports: &HashMap<String, Vec<u16>>,
    ordered_relays: &[String],
) -> Vec<RouteHop> {
    let mut nodes: Vec<String> = Vec::new();
    for host in ordered_nodes {
        if is_valid_gateway_host(host) && !nodes.iter().any(|h| h == host) {
            nodes.push(host.clone());
        }
    }
    let mut relays: Vec<String> = Vec::new();
    for host in ordered_relays {
        if is_valid_relay_host(host) && !relays.iter().any(|h| h == host) {
            relays.push(host.clone());
        }
    }
    let pinned_host = pinned.filter(|p| is_valid_gateway_host(p));
    let pinned_port = pinned_port.filter(|p| PORTS.contains(p));
    let ports_for = |host: &str| -> [u16; 2] {
        let preferred = if pinned_host == Some(host) {
            pinned_port
        } else {
            None
        }
        .or_else(|| {
            node_ports
                .get(host)
                .and_then(|list| list.first().copied())
                .filter(|p| PORTS.contains(p))
        })
        .unwrap_or(PORTS[0]);
        let alternate = if preferred == PORTS[0] {
            PORTS[1]
        } else {
            PORTS[0]
        };
        [preferred, alternate]
    };
    let others: Vec<&str> = nodes
        .iter()
        .map(String::as_str)
        .filter(|h| Some(*h) != pinned_host)
        .collect();
    let mut hops = Vec::new();
    if let Some(p) = pinned_host {
        if pinned_via_relay && !recheck_direct {
            for relay in &relays {
                for port in PORTS {
                    hops.push(RouteHop::relay_via(relay, p, port));
                }
            }
            for pass in 0..PORTS.len() {
                hops.push(RouteHop::direct(p, ports_for(p)[pass]));
                for other in &others {
                    hops.push(RouteHop::direct(other, ports_for(other)[pass]));
                }
            }
            for relay in &relays {
                for other in &others {
                    for port in PORTS {
                        hops.push(RouteHop::relay_via(relay, other, port));
                    }
                }
            }
            return hops;
        }
    }
    for pass in 0..PORTS.len() {
        if let Some(p) = pinned_host {
            hops.push(RouteHop::direct(p, ports_for(p)[pass]));
        }
        for other in &others {
            hops.push(RouteHop::direct(other, ports_for(other)[pass]));
        }
    }
    for relay in &relays {
        if let Some(p) = pinned_host {
            for port in PORTS {
                hops.push(RouteHop::relay_via(relay, p, port));
            }
        }
        for other in &others {
            for port in PORTS {
                hops.push(RouteHop::relay_via(relay, other, port));
            }
        }
    }
    hops
}

/// Applies freshly discovered router/DNS directory data into `RouteState`.
/// Returns `Some(dir)` if the persisted directory changed and should be written to disk.
/// Only unpins `state.pinned` when a full DNS TXT directory succeeded and no longer contains it
/// (never because a node sits outside the router's top-N `/v1/routes` payload).
fn apply_discovered_directory(
    state: &mut RouteState,
    router_parsed: Option<ParsedRoutes>,
    dns_nodes: Option<RouteDirectory>,
    dns_relays: Option<Vec<String>>,
    now: Instant,
) -> Option<StoredDirectory> {
    let prev_dir = StoredDirectory {
        nodes: state.cached_nodes.clone(),
        relays: state.cached_relays.clone(),
        node_ports: state.cached_node_ports.clone(),
    };

    let mut merged_nodes = Vec::new();
    let mut ttl: Option<Duration> = None;
    if let Some(ref parsed) = router_parsed {
        for host in &parsed.nodes {
            if is_valid_gateway_host(host) && !merged_nodes.contains(host) {
                merged_nodes.push(host.clone());
            }
        }
        ttl = Some(parsed.ttl);
        if !parsed.node_ports.is_empty() {
            state.cached_node_ports = parsed.node_ports.clone();
        }
    }
    if let Some((ref dns_list, dns_ttl)) = dns_nodes {
        for host in dns_list {
            if is_valid_gateway_host(host) && !merged_nodes.contains(host) {
                merged_nodes.push(host.clone());
            }
        }
        ttl = Some(ttl.map_or(dns_ttl, |t| t.min(dns_ttl)));
        if let Some(ref pinned) = state.pinned {
            if !dns_list.iter().any(|h| h == pinned) {
                state.pinned = None;
                state.pinned_port = None;
                state.pinned_via_relay = false;
                state.pinned_relay = None;
                state.direct_recheck_at = None;
                state.direct_probe_failures = 0;
                state.route_epoch = state.route_epoch.wrapping_add(1);
            }
        }
    }
    if !merged_nodes.is_empty() {
        let saw_new_node = merged_nodes.iter().any(|h| !prev_dir.nodes.contains(h));
        if state.pinned_via_relay && saw_new_node {
            state.direct_probe_failures = 0;
            let soon = now + jitter_range_secs(10, 30, random_unit_f64());
            state.direct_recheck_at = Some(state.direct_recheck_at.map_or(soon, |prev| prev.min(soon)));
        }
        state.cached_nodes = merged_nodes;
        state.cache_expires_at = Some(now + ttl.unwrap_or(ROUTE_DIR_DEFAULT_TTL));
    }

    let mut merged_relays = Vec::new();
    if let Some(ref parsed) = router_parsed {
        for r in &parsed.relays {
            if is_valid_relay_host(r) && !merged_relays.contains(r) {
                merged_relays.push(r.clone());
            }
        }
    }
    if let Some(ref dns_r) = dns_relays {
        for r in dns_r {
            if is_valid_relay_host(r) && !merged_relays.contains(r) {
                merged_relays.push(r.clone());
            }
        }
    }
    if !merged_relays.is_empty() {
        state.cached_relays = merged_relays;
    }

    let next_dir = StoredDirectory {
        nodes: state.cached_nodes.clone(),
        relays: state.cached_relays.clone(),
        node_ports: state.cached_node_ports.clone(),
    };
    (next_dir != prev_dir && (!next_dir.nodes.is_empty() || !next_dir.relays.is_empty()))
        .then_some(next_dir)
}

struct RefreshGateGuard;

impl Drop for RefreshGateGuard {
    fn drop(&mut self) {
        let (lock, cvar) = route_refresh_gate();
        if let Ok(mut in_flight) = lock.lock() {
            *in_flight = false;
            cvar.notify_all();
        }
    }
}

fn refresh_route_state_bg() {
    let _guard = RefreshGateGuard;
    let known_relays = route_state()
        .lock()
        .ok()
        .map(|s| s.cached_relays.clone())
        .unwrap_or_default();

    let (tx_nodes, rx_nodes) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx_nodes.send(fetch_routes_from_dns());
    });
    let (tx_relays, rx_relays) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx_relays.send(fetch_relays_from_dns());
    });

    let deadline = Instant::now() + ROUTE_DISCOVERY_TIMEOUT;
    let (router_parsed, dns_relays) = if !known_relays.is_empty() {
        let (tx_router, rx_router) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx_router.send(fetch_routes_from_router_with(&known_relays));
        });
        let router_parsed = rx_router
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .ok()
            .flatten();
        let dns_relays = rx_relays
            .recv_timeout(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(ROUTER_GRACE),
            )
            .ok()
            .flatten();
        (router_parsed, dns_relays)
    } else {
        // Cold start: wait for _paid-relays TXT first, then query the discovered router(s).
        let dns_relays = rx_relays
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .ok()
            .flatten();
        let router_parsed = dns_relays
            .as_deref()
            .filter(|r| !r.is_empty() && Instant::now() < deadline)
            .and_then(fetch_routes_from_router_with);
        (router_parsed, dns_relays)
    };
    let dns_nodes = rx_nodes
        .recv_timeout(
            deadline
                .saturating_duration_since(Instant::now())
                .min(ROUTER_GRACE),
        )
        .ok()
        .flatten();

    let to_save = route_state().lock().ok().and_then(|mut state| {
        apply_discovered_directory(
            &mut state,
            router_parsed,
            dns_nodes,
            dns_relays,
            Instant::now(),
        )
    });
    if let Some(dir) = to_save {
        if !cfg!(test) {
            let _ = save_directory_to(&directory_cache_path(), &dir);
        }
    }
}

pub fn warm_routes() {
    let should_refresh = {
        let Ok(mut state) = route_state().lock() else {
            return;
        };
        let now = Instant::now();
        let expired = state
            .cache_expires_at
            .map_or(true, |deadline| now >= deadline);
        if expired {
            // Stamp backoff optimistically so concurrent threads do not stampede routers/DNS.
            state.cache_expires_at = Some(now + ROUTE_DIR_FAIL_BACKOFF);
        }
        expired
    };
    if should_refresh && !cfg!(test) {
        let (lock, _) = route_refresh_gate();
        if let Ok(mut in_flight) = lock.lock() {
            if *in_flight {
                return;
            }
            *in_flight = true;
        }
        std::thread::spawn(refresh_route_state_bg);
    }
}

fn wait_for_cold_discovery(timeout: Duration) {
    let (lock, cvar) = route_refresh_gate();
    let deadline = Instant::now() + timeout;
    let Ok(mut in_flight) = lock.lock() else {
        return;
    };
    while *in_flight {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        let Ok((next, _)) = cvar.wait_timeout(in_flight, rem) else {
            break;
        };
        in_flight = next;
    }
}

static DIRECT_PROBE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct DirectProbeGuard;

impl Drop for DirectProbeGuard {
    fn drop(&mut self) {
        DIRECT_PROBE_IN_FLIGHT.store(false, Ordering::Release);
    }
}

fn build_bg_direct_recovery_hops(
    state: &RouteState,
    now: Instant,
    shuffle_r: impl Fn() -> f64,
) -> Vec<RouteHop> {
    let mut eligible: Vec<String> = state
        .cached_nodes
        .iter()
        .filter(|host| {
            is_valid_gateway_host(host)
                && !state.cooldowns.get(*host).is_some_and(|&until| now < until)
        })
        .cloned()
        .collect();
    if eligible.len() > ROUTER_TOP_NODES {
        let tail = &mut eligible[ROUTER_TOP_NODES..];
        for i in (1..tail.len()).rev() {
            let j = ((shuffle_r().clamp(0.0, 0.999_999) * (i + 1) as f64) as usize).min(i);
            tail.swap(i, j);
        }
    }
    let chosen: Vec<String> = eligible.into_iter().take(MAX_RACE_DIRECT_NODES).collect();
    let ports_for = |host: &str| -> [u16; 2] {
        let preferred = state
            .cached_node_ports
            .get(host)
            .and_then(|list| list.first().copied())
            .filter(|p| PORTS.contains(p))
            .unwrap_or(PORTS[0]);
        let alternate = if preferred == PORTS[0] {
            PORTS[1]
        } else {
            PORTS[0]
        };
        [preferred, alternate]
    };
    let mut hops = Vec::with_capacity(chosen.len() + BG_DIRECT_ALT_PORTS);
    for host in &chosen {
        hops.push(RouteHop::direct(host, ports_for(host)[0]));
    }
    for host in chosen.iter().take(BG_DIRECT_ALT_PORTS) {
        hops.push(RouteHop::direct(host, ports_for(host)[1]));
    }
    hops
}

fn apply_direct_recovery_in(
    state: &mut RouteState,
    host: &str,
    port: u16,
    clear_isp_fallback: bool,
) -> bool {
    if !state.pinned_via_relay || !is_valid_gateway_host(host) || !PORTS.contains(&port) {
        return false;
    }
    state.pinned = Some(host.to_string());
    state.pinned_port = Some(port);
    state.pinned_via_relay = false;
    state.pinned_relay = None;
    state.direct_recheck_at = None;
    state.direct_probe_failures = 0;
    state.route_epoch = state.route_epoch.wrapping_add(1);
    state.cooldowns.remove(host);
    if clear_isp_fallback {
        state.system_fallback_until = None;
        state.system_fallback_isp = 0;
    }
    true
}

fn apply_direct_recovery(host: &str, port: u16, clear_isp_fallback: bool) {
    let promoted = route_state()
        .lock()
        .ok()
        .is_some_and(|mut state| apply_direct_recovery_in(&mut state, host, port, clear_isp_fallback));
    if promoted {
        if !cfg!(test) {
            let _ = save_pinned_route_to(&pinned_route_path(), host, Some(port));
        }
        crate::dns_forwarder::log_proxy(
            "PAID: прямой путь снова доступен — новые соединения переключаются с релея",
        );
    }
}

fn record_direct_probe_failure_in(state: &mut RouteState, now: Instant, jitter: f64) {
    if !state.pinned_via_relay {
        return;
    }
    state.direct_probe_failures = state.direct_probe_failures.saturating_add(1);
    state.direct_recheck_at =
        Some(now + next_direct_recheck_delay(state.direct_probe_failures, jitter));
}

fn record_direct_probe_failure() {
    if let Ok(mut state) = route_state().lock() {
        record_direct_probe_failure_in(&mut state, Instant::now(), random_unit_f64());
    }
}

fn take_due_bg_direct_hops(state: &mut RouteState, now: Instant) -> Option<Vec<RouteHop>> {
    if !state.pinned_via_relay || !state.direct_recheck_at.is_some_and(|at| now >= at) {
        return None;
    }
    // Push deadline forward optimistically while the probe is in flight.
    state.direct_recheck_at =
        Some(now + next_direct_recheck_delay(state.direct_probe_failures, random_unit_f64()));
    let hops = build_bg_direct_recovery_hops(state, now, random_unit_f64);
    (!hops.is_empty()).then_some(hops)
}

fn spawn_direct_recovery_probe(hops: Vec<RouteHop>) {
    if !cfg!(test)
        && DIRECT_PROBE_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    {
        std::thread::spawn(move || probe_direct_recovery_bg(hops));
    }
}

pub(crate) fn maybe_probe_direct_recovery() {
    let hops = route_state()
        .lock()
        .ok()
        .and_then(|mut state| take_due_bg_direct_hops(&mut state, Instant::now()));
    if let Some(hops) = hops {
        spawn_direct_recovery_probe(hops);
    }
}

fn probe_direct_recovery_bg(direct_hops: Vec<RouteHop>) {
    let _guard = DirectProbeGuard;
    if direct_hops.is_empty() {
        return;
    }
    // Ignore the 90s system-fallback latch here so recovery also checks whether
    // the physical ISP link reaches EU directly again.
    let probe_if = match choose_paid_connect_plan(
        crate::settings::paid_system_route(),
        crate::dns_forwarder::cached_egress(),
    ) {
        PaidConnectPlan::SystemOnly => 0,
        PaidConnectPlan::PinnedThenSystem(isp) => isp,
    };
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let spawner_cancel = Arc::clone(&cancelled);
    let total = direct_hops.len();
    std::thread::spawn(move || {
        for (pos, hop) in direct_hops.into_iter().enumerate() {
            if spawner_cancel.load(Ordering::Relaxed) {
                break;
            }
            let worker_tx = tx.clone();
            let worker_cancel = Arc::clone(&spawner_cancel);
            std::thread::spawn(move || {
                let res = connect_tls_hop(&hop, probe_if, &worker_cancel).map(|conn| {
                    drop(conn);
                    (hop.tls_sni, hop.port)
                });
                let _ = worker_tx.send(res);
            });
            if pos + 1 < total {
                std::thread::sleep(DIRECT_PROBE_BG_STAGGER);
            }
        }
        drop(tx);
    });
    while let Ok(res) = rx.recv() {
        if let Ok((host, port)) = res {
            cancelled.store(true, Ordering::Release);
            while rx.try_recv().is_ok() {}
            apply_direct_recovery(&host, port, probe_if != 0);
            return;
        }
    }
    cancelled.store(true, Ordering::Release);
    record_direct_probe_failure();
}

fn current_route_plan() -> (Vec<RouteHop>, u64) {
    warm_routes();
    let cold = route_state()
        .lock()
        .ok()
        .is_some_and(|s| s.cached_nodes.is_empty() && s.pinned.is_none());
    if cold && !cfg!(test) {
        // First ever run with no persisted directory or pin: wait briefly for initial discovery.
        wait_for_cold_discovery(ROUTE_DISCOVERY_TIMEOUT);
    }
    let (plan, epoch, bg_direct_hops) = {
        let Ok(mut state) = route_state().lock() else {
            return (Vec::new(), 0);
        };
        let now = Instant::now();
        state.cooldowns.retain(|_, until| *until > now);
        let ordered_nodes = deprioritize_nodes(&state.cached_nodes, &state.cooldowns, now);
        let pinned_active: Option<String> = state
            .pinned
            .as_deref()
            .filter(|p| !state.cooldowns.contains_key(*p))
            .map(str::to_owned);
        let pinned_port = pinned_active.as_ref().and(state.pinned_port);
        let pinned_via_relay = pinned_active.is_some() && state.pinned_via_relay;
        let bg_direct_hops = take_due_bg_direct_hops(&mut state, now);
        let mut relays = state.cached_relays.clone();
        if let Some(ref pref) = state.pinned_relay {
            if let Some(pos) = relays.iter().position(|r| r == pref) {
                if pos > 0 {
                    let r = relays.remove(pos);
                    relays.insert(0, r);
                }
            }
        }
        // Keep foreground traffic on the working relay while direct recovery probes asynchronously.
        let plan = build_route_plan_with_ports(
            pinned_active.as_deref(),
            pinned_port,
            pinned_via_relay,
            false,
            &ordered_nodes,
            &state.cached_node_ports,
            &relays,
        );
        (plan, state.route_epoch, bg_direct_hops)
    };
    if let Some(hops) = bg_direct_hops {
        spawn_direct_recovery_probe(hops);
    }
    (plan, epoch)
}

const NODE_COOLDOWN: Duration = Duration::from_secs(90);

fn deprioritize_nodes(
    nodes: &[String],
    cooldowns: &HashMap<String, Instant>,
    now: Instant,
) -> Vec<String> {
    let mut healthy = Vec::with_capacity(nodes.len());
    let mut cooled = Vec::new();
    for host in nodes {
        if cooldowns.get(host).is_some_and(|&until| now < until) {
            cooled.push(host.clone());
        } else {
            healthy.push(host.clone());
        }
    }
    healthy.extend(cooled);
    healthy
}

fn note_route_cooldown(host: &str) {
    let Ok(mut state) = route_state().lock() else {
        return;
    };
    state
        .cooldowns
        .insert(host.to_string(), Instant::now() + NODE_COOLDOWN);
    if state.pinned.as_deref() == Some(host) {
        state.pinned = None;
        state.pinned_port = None;
        state.pinned_via_relay = false;
        state.pinned_relay = None;
        state.direct_recheck_at = None;
    }
}

#[cfg(debug_assertions)]
pub(crate) fn diagnostic_gateway_hosts(dns_only: bool) -> Option<Vec<String>> {
    if dns_only {
        return fetch_routes_from_dns().map(|(hosts, _)| hosts);
    }
    let mut hosts = Vec::new();
    let (plan, _) = current_route_plan();
    for hop in plan {
        if !hop.via_relay && !hosts.contains(&hop.connect_host) {
            hosts.push(hop.connect_host);
        }
    }
    Some(hosts)
}

fn record_route_success_in_with_epoch(
    state: &mut RouteState,
    hop: &RouteHop,
    now: Instant,
    plan_epoch: u64,
    jitter: f64,
) -> bool {
    // Do not let an in-flight relay response clobber a newer background direct EU recovery.
    if hop.via_relay && !state.pinned_via_relay && state.route_epoch != plan_epoch {
        state.cooldowns.remove(&hop.tls_sni);
        return false;
    }
    let next_port = (!hop.via_relay).then_some(hop.port);
    let changed =
        state.pinned.as_deref() != Some(hop.tls_sni.as_str()) || state.pinned_port != next_port;
    state.pinned = Some(hop.tls_sni.clone());
    state.pinned_port = next_port;
    state.pinned_via_relay = hop.via_relay;
    state.cooldowns.remove(&hop.tls_sni);
    if hop.via_relay {
        state.pinned_relay = Some(hop.connect_host.clone());
        // Preserve the existing direct-recheck deadline so continuous relay traffic never traps us on a relay.
        if state.direct_recheck_at.is_none() {
            state.direct_recheck_at =
                Some(now + next_direct_recheck_delay(state.direct_probe_failures, jitter));
        }
    } else {
        state.pinned_relay = None;
        state.direct_recheck_at = None;
        state.direct_probe_failures = 0;
    }
    changed
}

#[cfg(test)]
fn record_route_success_in(state: &mut RouteState, hop: &RouteHop, now: Instant) -> bool {
    let epoch = state.route_epoch;
    record_route_success_in_with_epoch(state, hop, now, epoch, 0.5)
}

fn record_route_success_with_epoch(hop: &RouteHop, plan_epoch: u64) {
    let next_port = (!hop.via_relay).then_some(hop.port);
    let persist = route_state().lock().ok().is_some_and(|mut state| {
        record_route_success_in_with_epoch(
            &mut state,
            hop,
            Instant::now(),
            plan_epoch,
            random_unit_f64(),
        )
    });
    if persist && !cfg!(test) {
        let _ = save_pinned_route_to(&pinned_route_path(), &hop.tls_sni, next_port);
    }
}

const GATEWAY_502_FAILOVER_BUDGET: Duration = Duration::from_secs(18);
const MAX_502_FAILOVERS: usize = 2;

#[cfg(test)]
fn first_reachable_hops(
    hops: &[RouteHop],
    mut attempt: impl FnMut(&RouteHop) -> io::Result<u16>,
) -> Result<u16, String> {
    execute_gateway_hops(hops, TUNNEL_REPLY_TIMEOUT, |hop, _| attempt(hop), |&val| val)
        .map(|(_, val)| val)
}

#[cfg(test)]
fn execute_gateway_hops<T>(
    hops: &[RouteHop],
    reply_timeout: Duration,
    attempt: impl FnMut(&RouteHop, Duration) -> io::Result<T>,
    status_of: impl Fn(&T) -> u16,
) -> Result<(usize, T), String> {
    let (idx, reply, _) = execute_gateway_hops_tracked(hops, reply_timeout, attempt, status_of)?;
    Ok((idx, reply))
}

#[cfg(test)]
fn execute_gateway_hops_tracked<T>(
    hops: &[RouteHop],
    reply_timeout: Duration,
    attempt: impl FnMut(&RouteHop, Duration) -> io::Result<T>,
    status_of: impl Fn(&T) -> u16,
) -> Result<(usize, T, Vec<String>), String> {
    execute_gateway_hops_with_limit(hops, reply_timeout, None, None, attempt, status_of)
        .map_err(|(msg, _)| msg)
}

#[cfg(test)]
fn execute_gateway_hops_with_limit<T>(
    hops: &[RouteHop],
    reply_timeout: Duration,
    max_direct_failures: Option<usize>,
    max_relay_failures: Option<usize>,
    mut attempt: impl FnMut(&RouteHop, Duration) -> io::Result<T>,
    status_of: impl Fn(&T) -> u16,
) -> Result<(usize, T, Vec<String>), (String, Vec<String>)> {
    let mut failover_started: Option<Instant> = None;
    let mut errors = Vec::new();
    let mut degraded_hosts: Vec<String> = Vec::new();
    let mut last_429: Option<(usize, T)> = None;
    let mut last_502: Option<(usize, T)> = None;
    let mut skipped_nodes: Vec<String> = Vec::new();
    let mut bad_upstream_count: usize = 0;
    let mut direct_failures: usize = 0;
    let mut relay_failures: usize = 0;
    let mut record_degraded = |host: &str| {
        if !degraded_hosts.iter().any(|h| h == host) {
            degraded_hosts.push(host.to_string());
        }
    };
    for (idx, hop) in hops.iter().enumerate() {
        // A 502 or 429 came from the exit node itself; retrying another port or
        // the relay leg to that exact same exit node hits the same degraded node.
        if skipped_nodes.iter().any(|n| n == &hop.tls_sni) {
            continue;
        }
        if !hop.via_relay && max_direct_failures.is_some_and(|limit| direct_failures >= limit) {
            continue;
        }
        if hop.via_relay && max_relay_failures.is_some_and(|limit| relay_failures >= limit) {
            continue;
        }
        if let Some(fs) = failover_started {
            if bad_upstream_count > MAX_502_FAILOVERS
                || fs.elapsed() >= GATEWAY_502_FAILOVER_BUDGET
            {
                break;
            }
        }
        let per_hop_timeout = if let Some(fs) = failover_started {
            reply_timeout.min(
                GATEWAY_502_FAILOVER_BUDGET
                    .saturating_sub(fs.elapsed())
                    .max(CONNECT_TIMEOUT),
            )
        } else {
            reply_timeout
        };
        match attempt(hop, per_hop_timeout) {
            Ok(reply) => match status_of(&reply) {
                429 => {
                    skipped_nodes.push(hop.tls_sni.clone());
                    record_degraded(&hop.tls_sni);
                    last_429 = Some((idx, reply));
                    errors.push(format!("{} — 429", hop.label()));
                }
                502 => {
                    skipped_nodes.push(hop.tls_sni.clone());
                    record_degraded(&hop.tls_sni);
                    bad_upstream_count += 1;
                    if failover_started.is_none() {
                        failover_started = Some(Instant::now());
                    }
                    if last_502.is_none() {
                        last_502 = Some((idx, reply));
                    }
                    errors.push(format!("{} — 502", hop.label()));
                }
                _ => return Ok((idx, reply, degraded_hosts)),
            },
            Err(error) => {
                if hop.via_relay {
                    relay_failures += 1;
                } else {
                    direct_failures += 1;
                }
                record_degraded(&hop.tls_sni);
                errors.push(format!("{} — {error}", hop.label()));
            }
        }
    }
    if let Some((idx, hit)) = last_502.or(last_429) {
        return Ok((idx, hit, degraded_hosts));
    }
    Err((
        format!("Нет связи с сервером PAID: {}", errors.join(", ")),
        degraded_hosts,
    ))
}

fn apply_gateway_failure(degraded_hosts: &[String]) {
    for host in degraded_hosts {
        note_route_cooldown(host);
    }
    clear_system_fallback_latch();
}

#[cfg(test)]
fn apply_gateway_outcome(plan: &[RouteHop], idx: usize, status: u16, degraded_hosts: &[String]) {
    let epoch = route_state().lock().map(|s| s.route_epoch).unwrap_or(0);
    apply_gateway_outcome_with_epoch(plan, idx, status, degraded_hosts, epoch);
}

fn apply_gateway_outcome_with_epoch(
    plan: &[RouteHop],
    idx: usize,
    status: u16,
    degraded_hosts: &[String],
    plan_epoch: u64,
) {
    let winner = &plan[idx];
    for host in degraded_hosts {
        if host != &winner.tls_sni {
            note_route_cooldown(host);
        }
    }
    if status == 200 {
        record_route_success_with_epoch(winner, plan_epoch);
    } else if matches!(status, 429 | 502) {
        note_route_cooldown(&winner.tls_sni);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PaidConnectPlan {
    /// Always use the system routing table (`if_index = 0`).
    SystemOnly,
    /// Try the detected ISP interface across direct + relay hops before falling back to system route.
    PinnedThenSystem(u32),
}

fn choose_paid_connect_plan(
    system_route_pref: bool,
    egress: Option<crate::egress::Egress>,
) -> PaidConnectPlan {
    if system_route_pref {
        return PaidConnectPlan::SystemOnly;
    }
    match egress {
        Some(e) if e.vpn_active && e.if_index != 0 => PaidConnectPlan::PinnedThenSystem(e.if_index),
        // No VPN active -> default route IS the ISP link.
        // No egress detected -> degrade to system route instead of failing with AddrNotAvailable.
        _ => PaidConnectPlan::SystemOnly,
    }
}

fn active_paid_connect_plan() -> PaidConnectPlan {
    match choose_paid_connect_plan(
        crate::settings::paid_system_route(),
        crate::dns_forwarder::cached_egress(),
    ) {
        PaidConnectPlan::PinnedThenSystem(isp) if system_fallback_latched(isp, Instant::now()) => {
            PaidConnectPlan::SystemOnly
        }
        other => other,
    }
}

#[cfg(test)]
fn execute_isp_then_system_plan<T>(
    plan: PaidConnectPlan,
    hops: &[RouteHop],
    reply_timeout: Duration,
    mut attempt: impl FnMut(&RouteHop, Duration, u32) -> io::Result<T>,
    status_of: impl Fn(&T) -> u16,
) -> Result<(usize, T, Vec<String>, bool), (String, Vec<String>)> {
    fn run_system<T>(
        sys_hops: &[RouteHop],
        reply_timeout: Duration,
        attempt: &mut impl FnMut(&RouteHop, Duration, u32) -> io::Result<T>,
        status_of: &impl Fn(&T) -> u16,
    ) -> Result<(usize, T, Vec<String>), (String, Vec<String>)> {
        // A blocked direct path says nothing about relay reachability (and vice versa).
        // Bound each path independently, including when a pinned relay comes first.
        execute_gateway_hops_with_limit(
            sys_hops,
            reply_timeout,
            Some(SYSTEM_FAIL_LIMIT_PER_PATH),
            Some(SYSTEM_FAIL_LIMIT_PER_PATH),
            |hop, hop_timeout| attempt(hop, hop_timeout, 0),
            status_of,
        )
    }
    match plan {
        PaidConnectPlan::SystemOnly => {
            let (idx, reply, degraded) = run_system(hops, reply_timeout, &mut attempt, &status_of)?;
            Ok((idx, reply, degraded, false))
        }
        PaidConnectPlan::PinnedThenSystem(isp) => {
            // Pass 1: try direct EU hops (capped at ISP_DIRECT_FAIL_LIMIT) and relay hops
            // (capped at ISP_RELAY_FAIL_LIMIT) strictly on `isp` so blocked direct EU nodes
            // never leak traffic through user's VPN and a dead relay cannot stall for minutes.
            match execute_gateway_hops_with_limit(
                hops,
                reply_timeout,
                Some(ISP_DIRECT_FAIL_LIMIT),
                Some(ISP_RELAY_FAIL_LIMIT),
                |hop, hop_timeout| attempt(hop, hop_timeout, isp),
                &status_of,
            ) {
                Ok((idx, reply, degraded)) => Ok((idx, reply, degraded, false)),
                Err((isp_err, mut degraded)) => {
                    // Pass 2: both direct and relay failed on ISP (e.g. VPN kill-switch).
                    match run_system(hops, reply_timeout, &mut attempt, &status_of) {
                        Ok((idx, reply, sys_degraded)) => Ok((idx, reply, sys_degraded, true)),
                        Err((_, sys_degraded)) => {
                            for host in sys_degraded {
                                if !degraded.iter().any(|h| h == &host) {
                                    degraded.push(host);
                                }
                            }
                            Err((isp_err, degraded))
                        }
                    }
                }
            }
        }
    }
}

fn select_race_candidates(hops: &[RouteHop]) -> Vec<usize> {
    if hops.is_empty() {
        return Vec::new();
    }
    let mut selected = vec![0];
    let mut seen_direct_hosts: Vec<&str> = Vec::new();
    let mut direct_alt_hosts: Vec<&str> = Vec::new();
    let mut direct_primary_port: HashMap<&str, u16> = HashMap::new();
    let mut relay_sni_seen: Vec<&str> = Vec::new();
    let mut relay_port_counts: HashMap<(&str, u16), usize> = HashMap::new();
    let mut relay_count = 0usize;

    let first = &hops[0];
    if first.via_relay {
        *relay_port_counts
            .entry((first.connect_host.as_str(), first.port))
            .or_insert(0) += 1;
        relay_sni_seen.push(first.tls_sni.as_str());
        relay_count = 1;
    } else {
        seen_direct_hosts.push(first.tls_sni.as_str());
        direct_primary_port.insert(first.tls_sni.as_str(), first.port);
    }

    let mut relay_indices: Vec<usize> = Vec::new();
    for (idx, hop) in hops.iter().enumerate().skip(1) {
        if !hop.via_relay {
            if !seen_direct_hosts.contains(&hop.tls_sni.as_str()) {
                if seen_direct_hosts.len() < MAX_RACE_DIRECT_NODES {
                    seen_direct_hosts.push(hop.tls_sni.as_str());
                    direct_primary_port.insert(hop.tls_sni.as_str(), hop.port);
                    selected.push(idx);
                }
            } else if direct_alt_hosts.len() < MAX_RACE_DIRECT_ALT_PORTS
                && !direct_alt_hosts.contains(&hop.tls_sni.as_str())
                && seen_direct_hosts
                    .iter()
                    .take(MAX_RACE_DIRECT_ALT_PORTS)
                    .any(|&h| h == hop.tls_sni.as_str())
                && direct_primary_port.get(hop.tls_sni.as_str()) != Some(&hop.port)
            {
                direct_alt_hosts.push(hop.tls_sni.as_str());
                selected.push(idx);
            }
            continue;
        }
        relay_indices.push(idx);
    }

    // Prioritize distinct EU tls_sni targets across all (relay_host, port) pairs so a single
    // shedding/pinned exit (e.g. eu7 returning 429) never consumes multiple relay race slots.
    if relay_count < MAX_RACE_RELAY_HOPS && !relay_indices.is_empty() {
        let mut relay_port_keys: Vec<(&str, u16)> = Vec::new();
        for &idx in &relay_indices {
            let h = &hops[idx];
            let k = (h.connect_host.as_str(), h.port);
            if !relay_port_keys.contains(&k) {
                relay_port_keys.push(k);
            }
        }
        let mut used_relay_indices: Vec<usize> = Vec::new();
        // Pass 1: fill one distinct tls_sni per (relay_host, port) pair.
        for &pk in &relay_port_keys {
            if relay_count >= MAX_RACE_RELAY_HOPS {
                break;
            }
            if relay_port_counts.get(&pk).copied().unwrap_or(0) > 0 {
                continue;
            }
            if let Some(&idx) = relay_indices.iter().find(|&&i| {
                let h = &hops[i];
                (h.connect_host.as_str(), h.port) == pk
                    && !relay_sni_seen.contains(&h.tls_sni.as_str())
            }) {
                let h = &hops[idx];
                relay_sni_seen.push(h.tls_sni.as_str());
                *relay_port_counts.entry(pk).or_insert(0) += 1;
                used_relay_indices.push(idx);
                selected.push(idx);
                relay_count += 1;
            }
        }
        // Pass 2: fill remaining relay budget with distinct tls_sni balanced across relay/port pairs.
        while relay_count < MAX_RACE_RELAY_HOPS {
            let mut best: Option<(usize, usize)> = None;
            for &idx in &relay_indices {
                if used_relay_indices.contains(&idx) {
                    continue;
                }
                let h = &hops[idx];
                if relay_sni_seen.contains(&h.tls_sni.as_str()) {
                    continue;
                }
                let cnt = relay_port_counts
                    .get(&(h.connect_host.as_str(), h.port))
                    .copied()
                    .unwrap_or(0);
                if best.map_or(true, |(_, best_cnt)| cnt < best_cnt) {
                    best = Some((idx, cnt));
                }
            }
            let Some((idx, _)) = best else {
                break;
            };
            let h = &hops[idx];
            relay_sni_seen.push(h.tls_sni.as_str());
            *relay_port_counts
                .entry((h.connect_host.as_str(), h.port))
                .or_insert(0) += 1;
            used_relay_indices.push(idx);
            selected.push(idx);
            relay_count += 1;
        }
        // Pass 3: if fewer distinct tls_sni existed than relay/port pairs, cover remaining pairs.
        for &pk in &relay_port_keys {
            if relay_count >= MAX_RACE_RELAY_HOPS {
                break;
            }
            if relay_port_counts.get(&pk).copied().unwrap_or(0) > 0 {
                continue;
            }
            if let Some(&idx) = relay_indices.iter().find(|&&i| {
                let h = &hops[i];
                (h.connect_host.as_str(), h.port) == pk && !used_relay_indices.contains(&i)
            }) {
                *relay_port_counts.entry(pk).or_insert(0) += 1;
                used_relay_indices.push(idx);
                selected.push(idx);
                relay_count += 1;
            }
        }
    }

    selected
}

fn connect_tls_hop(
    hop: &RouteHop,
    if_index: u32,
    cancelled: &AtomicBool,
) -> io::Result<(ClientConnection, TcpStream)> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "race cancelled"));
    }
    let addresses = resolve_gateway_host(&hop.connect_host, hop.port)?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let mut last = io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS");
    let mut last_v4_err: Option<io::Error> = None;
    for &ip in &addresses {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "race cancelled"));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            last = io::Error::new(io::ErrorKind::TimedOut, "connect budget exhausted");
            break;
        }
        let socket = match crate::net::connect(SocketAddr::new(ip, hop.port), rem, if_index) {
            Ok(sock) => sock,
            Err(error) => {
                if ip.is_ipv4() {
                    last_v4_err = Some(io::Error::new(error.kind(), error.to_string()));
                }
                last = error;
                continue;
            }
        };
        match open_tls_with_deadline(socket, &hop.tls_sni, tls_config(), deadline) {
            Ok(conn) => return Ok(conn),
            Err(error) => {
                if ip.is_ipv4() {
                    last_v4_err = Some(io::Error::new(error.kind(), error.to_string()));
                }
                last = error;
            }
        }
    }
    if !cancelled.load(Ordering::Relaxed) {
        invalidate_gateway_host(&hop.connect_host);
    }
    Err(last_v4_err.unwrap_or(last))
}

fn race_gateway_pass<C, T, FConnect, FSend, FStatus>(
    hops: &[RouteHop],
    if_index: u32,
    reply_timeout: Duration,
    hedge: Duration,
    stagger: Duration,
    connect_fn: Arc<FConnect>,
    send_fn: FSend,
    status_of: FStatus,
) -> Result<(usize, T, Vec<String>), (String, Vec<String>)>
where
    C: Send + 'static,
    FConnect: Fn(&RouteHop, u32, Arc<AtomicBool>) -> io::Result<C> + Send + Sync + 'static,
    FSend: FnMut(&RouteHop, C, Duration) -> io::Result<T>,
    FStatus: Fn(&T) -> u16,
{
    race_gateway_pass_with_relay_delay(
        hops,
        if_index,
        reply_timeout,
        hedge,
        stagger,
        Duration::ZERO,
        connect_fn,
        send_fn,
        status_of,
    )
}

#[allow(clippy::too_many_arguments)]
fn race_gateway_pass_with_relay_delay<C, T, FConnect, FSend, FStatus>(
    hops: &[RouteHop],
    if_index: u32,
    reply_timeout: Duration,
    hedge: Duration,
    stagger: Duration,
    relay_delay: Duration,
    connect_fn: Arc<FConnect>,
    mut send_fn: FSend,
    status_of: FStatus,
) -> Result<(usize, T, Vec<String>), (String, Vec<String>)>
where
    C: Send + 'static,
    FConnect: Fn(&RouteHop, u32, Arc<AtomicBool>) -> io::Result<C> + Send + Sync + 'static,
    FSend: FnMut(&RouteHop, C, Duration) -> io::Result<T>,
    FStatus: Fn(&T) -> u16,
{
    use std::sync::atomic::AtomicUsize;

    let candidates = select_race_candidates(hops);
    let Some(&primary_idx) = candidates.first() else {
        return Err(("Нет доступных шлюзов PAID".to_string(), Vec::new()));
    };

    let (tx, rx) = mpsc::channel::<(usize, io::Result<C>)>();
    let mut backup_tx = Some(tx.clone());
    let cancelled = Arc::new(AtomicBool::new(false));
    let direct_total = candidates.iter().filter(|&&i| !hops[i].via_relay).count();
    let direct_failed = Arc::new(AtomicUsize::new(0));
    let delay_relays = !relay_delay.is_zero() && direct_total > 0;

    let primary_hop = hops[primary_idx].clone();
    let primary_connect = Arc::clone(&connect_fn);
    let primary_cancel = Arc::clone(&cancelled);
    std::thread::spawn(move || {
        let res = primary_connect(&primary_hop, if_index, primary_cancel);
        let _ = tx.send((primary_idx, res));
    });

    let mut failover_started: Option<Instant> = None;
    let mut errors = Vec::new();
    let mut hidden_errors = 0usize;
    let mut degraded_hosts: Vec<String> = Vec::new();
    let mut last_429: Option<(usize, T)> = None;
    let mut last_502: Option<(usize, T)> = None;
    let mut skipped_nodes: Vec<String> = Vec::new();
    let mut bad_upstream_count: usize = 0;

    let record_degraded = |degraded: &mut Vec<String>, host: &str| {
        if !degraded.iter().any(|h| h == host) {
            degraded.push(host.to_string());
        }
    };
    let push_error = |errs: &mut Vec<String>, hidden: &mut usize, msg: String| {
        if errs.len() < MAX_RACE_ERROR_DETAILS {
            errs.push(msg);
        } else {
            *hidden += 1;
        }
    };

    let launch_backups = |btx_opt: &mut Option<mpsc::Sender<(usize, io::Result<C>)>>| {
        let Some(btx) = btx_opt.take() else {
            return;
        };
        if candidates.len() <= 1 {
            drop(btx);
            return;
        }
        let (direct_backups, relay_backups): (Vec<_>, Vec<_>) = candidates[1..]
            .iter()
            .map(|&idx| (idx, hops[idx].clone()))
            .partition(|(_, hop)| !hop.via_relay);
        let spawner_connect = Arc::clone(&connect_fn);
        let spawner_cancel = Arc::clone(&cancelled);
        let spawner_direct_failed = Arc::clone(&direct_failed);
        std::thread::spawn(move || {
            let spawn_batch = |batch: Vec<(usize, RouteHop)>| {
                let last_pos = batch.len().saturating_sub(1);
                for (pos, (idx, hop)) in batch.into_iter().enumerate() {
                    if spawner_cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    let worker_tx = btx.clone();
                    let worker_connect = Arc::clone(&spawner_connect);
                    let worker_cancel = Arc::clone(&spawner_cancel);
                    std::thread::spawn(move || {
                        let res = worker_connect(&hop, if_index, worker_cancel);
                        let _ = worker_tx.send((idx, res));
                    });
                    if pos < last_pos && !stagger.is_zero() {
                        if spawner_cancel.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(stagger);
                    }
                }
            };
            spawn_batch(direct_backups);
            if delay_relays && !relay_backups.is_empty() {
                let deadline = Instant::now() + relay_delay;
                while !spawner_cancel.load(Ordering::Relaxed)
                    && spawner_direct_failed.load(Ordering::Acquire) < direct_total
                {
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    std::thread::sleep(rem.min(Duration::from_millis(15)));
                }
            }
            if !spawner_cancel.load(Ordering::Relaxed) {
                spawn_batch(relay_backups);
            }
            drop(btx);
        });
    };

    enum StepOutcome<T> {
        Done(usize, T),
        Continue,
        Stop,
    }

    let mut handle_result = |idx: usize, res: io::Result<C>| -> StepOutcome<T> {
        if let Some(fs) = failover_started {
            if bad_upstream_count > MAX_502_FAILOVERS || fs.elapsed() >= GATEWAY_502_FAILOVER_BUDGET
            {
                return StepOutcome::Stop;
            }
        }
        let hop = &hops[idx];
        match res {
            Ok(conn) => {
                // A 502 or 429 came from the exit node itself; retrying another port or
                // the relay leg to that exact same exit node hits the same degraded node.
                if skipped_nodes.iter().any(|n| n == &hop.tls_sni) {
                    return StepOutcome::Continue;
                }
                let per_hop_timeout = if let Some(fs) = failover_started {
                    reply_timeout.min(
                        GATEWAY_502_FAILOVER_BUDGET
                            .saturating_sub(fs.elapsed())
                            .max(CONNECT_TIMEOUT),
                    )
                } else {
                    reply_timeout
                };
                match send_fn(hop, conn, per_hop_timeout) {
                    Ok(reply) => match status_of(&reply) {
                        429 => {
                            if !hop.via_relay {
                                direct_failed.fetch_add(1, Ordering::Release);
                            }
                            skipped_nodes.push(hop.tls_sni.clone());
                            record_degraded(&mut degraded_hosts, &hop.tls_sni);
                            last_429 = Some((idx, reply));
                            push_error(
                                &mut errors,
                                &mut hidden_errors,
                                format!("{} — 429", hop.label()),
                            );
                            StepOutcome::Continue
                        }
                        502 => {
                            if !hop.via_relay {
                                direct_failed.fetch_add(1, Ordering::Release);
                            }
                            skipped_nodes.push(hop.tls_sni.clone());
                            record_degraded(&mut degraded_hosts, &hop.tls_sni);
                            bad_upstream_count += 1;
                            let fs = *failover_started.get_or_insert_with(Instant::now);
                            if last_502.is_none() {
                                last_502 = Some((idx, reply));
                            }
                            push_error(
                                &mut errors,
                                &mut hidden_errors,
                                format!("{} — 502", hop.label()),
                            );
                            if bad_upstream_count > MAX_502_FAILOVERS
                                || fs.elapsed() >= GATEWAY_502_FAILOVER_BUDGET
                            {
                                StepOutcome::Stop
                            } else {
                                StepOutcome::Continue
                            }
                        }
                        _ => StepOutcome::Done(idx, reply),
                    },
                    Err(error) => {
                        if !hop.via_relay {
                            direct_failed.fetch_add(1, Ordering::Release);
                        }
                        record_degraded(&mut degraded_hosts, &hop.tls_sni);
                        push_error(
                            &mut errors,
                            &mut hidden_errors,
                            format!("{} — {error}", hop.label()),
                        );
                        StepOutcome::Continue
                    }
                }
            }
            Err(error) => {
                if !hop.via_relay {
                    direct_failed.fetch_add(1, Ordering::Release);
                }
                if !(cancelled.load(Ordering::Relaxed)
                    && error.kind() == io::ErrorKind::Interrupted)
                {
                    record_degraded(&mut degraded_hosts, &hop.tls_sni);
                    push_error(
                        &mut errors,
                        &mut hidden_errors,
                        format!("{} — {error}", hop.label()),
                    );
                }
                StepOutcome::Continue
            }
        }
    };

    // Stage 1: wait for the primary TCP+TLS handshake alone; healthy primary spawns zero backups.
    match rx.recv_timeout(hedge) {
        Ok((idx, res)) => match handle_result(idx, res) {
            StepOutcome::Done(win_idx, reply) => {
                cancelled.store(true, Ordering::Relaxed);
                drop(backup_tx);
                return Ok((win_idx, reply, degraded_hosts));
            }
            StepOutcome::Stop => {
                cancelled.store(true, Ordering::Relaxed);
                drop(backup_tx);
                return match last_502.or(last_429) {
                    Some((win_idx, hit)) => Ok((win_idx, hit, degraded_hosts)),
                    None => Err(("Нет связи с сервером PAID".to_string(), degraded_hosts)),
                };
            }
            StepOutcome::Continue => launch_backups(&mut backup_tx),
        },
        Err(mpsc::RecvTimeoutError::Timeout) => {
            launch_backups(&mut backup_tx);
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            drop(backup_tx);
        }
    }

    // Stage 2: race remaining candidates over TCP+TLS only; send request only on winning sockets.
    while let Ok((idx, res)) = rx.recv() {
        match handle_result(idx, res) {
            StepOutcome::Done(win_idx, reply) => {
                cancelled.store(true, Ordering::Relaxed);
                while rx.try_recv().is_ok() {}
                return Ok((win_idx, reply, degraded_hosts));
            }
            StepOutcome::Stop => {
                cancelled.store(true, Ordering::Relaxed);
                while rx.try_recv().is_ok() {}
                break;
            }
            StepOutcome::Continue => {}
        }
    }

    cancelled.store(true, Ordering::Relaxed);
    if let Some((idx, hit)) = last_502.or(last_429) {
        return Ok((idx, hit, degraded_hosts));
    }
    let summary = if hidden_errors > 0 {
        format!(
            "Нет связи с сервером PAID: {} (+{hidden_errors} more)",
            errors.join(", ")
        )
    } else {
        format!("Нет связи с сервером PAID: {}", errors.join(", "))
    };
    Err((summary, degraded_hosts))
}

fn execute_isp_then_system_race<C, T, FConnect, FSend, FStatus>(
    plan: PaidConnectPlan,
    hops: &[RouteHop],
    reply_timeout: Duration,
    hedge: Duration,
    stagger: Duration,
    connect_fn: Arc<FConnect>,
    mut send_fn: FSend,
    status_of: FStatus,
) -> Result<(usize, T, Vec<String>, bool), (String, Vec<String>)>
where
    C: Send + 'static,
    FConnect: Fn(&RouteHop, u32, Arc<AtomicBool>) -> io::Result<C> + Send + Sync + 'static,
    FSend: FnMut(&RouteHop, C, Duration) -> io::Result<T>,
    FStatus: Fn(&T) -> u16,
{
    match plan {
        PaidConnectPlan::SystemOnly => {
            let (idx, reply, degraded) = race_gateway_pass_with_relay_delay(
                hops,
                0,
                reply_timeout,
                hedge,
                stagger,
                RELAY_FALLBACK_DELAY,
                connect_fn,
                send_fn,
                status_of,
            )?;
            Ok((idx, reply, degraded, false))
        }
        PaidConnectPlan::PinnedThenSystem(isp) => {
            // Pass 1: strictly bound to `isp` so healthy direct/relay ISP hops never leak via VPN.
            match race_gateway_pass_with_relay_delay(
                hops,
                isp,
                reply_timeout,
                hedge,
                stagger,
                RELAY_FALLBACK_DELAY,
                Arc::clone(&connect_fn),
                &mut send_fn,
                &status_of,
            ) {
                Ok((idx, reply, degraded)) => Ok((idx, reply, degraded, false)),
                Err((isp_err, mut degraded)) => {
                    // Pass 2: every candidate failed on ISP (e.g. VPN kill-switch).
                    match race_gateway_pass_with_relay_delay(
                        hops,
                        0,
                        reply_timeout,
                        hedge,
                        stagger,
                        RELAY_FALLBACK_DELAY,
                        connect_fn,
                        &mut send_fn,
                        &status_of,
                    ) {
                        Ok((idx, reply, sys_degraded)) => Ok((idx, reply, sys_degraded, true)),
                        Err((_, sys_degraded)) => {
                            for host in sys_degraded {
                                if !degraded.iter().any(|h| h == &host) {
                                    degraded.push(host);
                                }
                            }
                            Err((isp_err, degraded))
                        }
                    }
                }
            }
        }
    }
}

fn request_at_if(
    addr: SocketAddr,
    route_label: &str,
    tls_sni: &str,
    request: &[u8],
    reply_timeout: Duration,
    if_index: u32,
) -> io::Result<Reply> {
    let connect_deadline = Instant::now() + CONNECT_TIMEOUT;
    let socket = crate::net::connect(addr, CONNECT_TIMEOUT, if_index)?;
    let (tls, socket) = open_tls_with_deadline(socket, tls_sni, tls_config(), connect_deadline)?;
    request_on_tls(tls, socket, route_label, request, reply_timeout)
}

fn request_gateway(request: &[u8], reply_timeout: Duration) -> Result<Reply, String> {
    let (plan, plan_epoch) = current_route_plan();
    let connect_fn = Arc::new(
        |hop: &RouteHop, if_index: u32, cancelled: Arc<AtomicBool>| {
            connect_tls_hop(hop, if_index, &cancelled)
        },
    );
    let send_fn = |hop: &RouteHop, (tls, socket): (ClientConnection, TcpStream), hop_timeout| {
        request_on_tls(tls, socket, &hop.label(), request, hop_timeout)
    };
    let (idx, reply, degraded_hosts) = {
        let connect_plan = active_paid_connect_plan();
        let (idx, reply, degraded_hosts, used_system_fallback) = match execute_isp_then_system_race(
            connect_plan,
            &plan,
            reply_timeout,
            PRIMARY_TLS_HEDGE,
            RACE_BACKUP_STAGGER,
            connect_fn,
            send_fn,
            |reply| reply.status,
        ) {
            Ok(ok) => ok,
            Err((err, degraded_hosts)) => {
                apply_gateway_failure(&degraded_hosts);
                return Err(err);
            }
        };
        if used_system_fallback {
            if let PaidConnectPlan::PinnedThenSystem(isp) = connect_plan {
                latch_system_fallback(isp, Instant::now());
            }
        }
        (idx, reply, degraded_hosts)
    };
    apply_gateway_outcome_with_epoch(&plan, idx, reply.status, &degraded_hosts, plan_epoch);
    Ok(reply)
}

#[cfg(test)]
fn request_at(
    addr: SocketAddr,
    route_label: &str,
    tls_sni: &str,
    request: &[u8],
    reply_timeout: Duration,
) -> io::Result<Reply> {
    request_at_if(addr, route_label, tls_sni, request, reply_timeout, 0)
}

#[cfg(test)]
fn request_with_config(
    addr: SocketAddr,
    route_label: &str,
    request: &[u8],
    config: Arc<ClientConfig>,
) -> io::Result<Reply> {
    let socket = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    let (tls, socket) = open_tls(socket, "eu1-aiu.nova-app.eu", config)?;
    request_on_tls(tls, socket, route_label, request, TUNNEL_REPLY_TIMEOUT)
}

#[cfg(test)]
fn open_tls(
    socket: TcpStream,
    tls_sni: &str,
    config: Arc<ClientConfig>,
) -> io::Result<(ClientConnection, TcpStream)> {
    open_tls_with_deadline(socket, tls_sni, config, Instant::now() + CONNECT_TIMEOUT)
}

fn open_tls_with_deadline(
    mut socket: TcpStream,
    tls_sni: &str,
    config: Arc<ClientConfig>,
    deadline: Instant,
) -> io::Result<(ClientConnection, TcpStream)> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TLS connect budget exhausted",
        ));
    }
    socket.set_read_timeout(Some(rem))?;
    socket.set_write_timeout(Some(rem))?;
    let name =
        rustls::pki_types::ServerName::try_from(tls_sni.to_string()).map_err(io::Error::other)?;
    let mut tls = ClientConnection::new(config, name).map_err(io::Error::other)?;
    while tls.is_handshaking() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake budget exhausted",
            ));
        }
        socket.set_read_timeout(Some(left))?;
        socket.set_write_timeout(Some(left))?;
        tls.complete_io(&mut socket)?;
    }
    Ok((tls, socket))
}

fn request_on_tls(
    mut tls: ClientConnection,
    mut socket: TcpStream,
    route_label: &str,
    request: &[u8],
    reply_timeout: Duration,
) -> io::Result<Reply> {
    socket.set_read_timeout(Some(reply_timeout))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut stream = rustls::Stream::new(&mut tls, &mut socket);
    stream.write_all(request)?;
    stream.flush()?;
    let mut header = Vec::new();
    let mut byte = [0];
    while !header.ends_with(b"\r\n\r\n") && header.len() < 8192 {
        stream.read_exact(&mut byte).map_err(|err| {
            io::Error::new(err.kind(), format!("Ожидание ответа шлюза PAID: {err}"))
        })?;
        header.push(byte[0]);
    }
    if !header.ends_with(b"\r\n\r\n") {
        return Err(io::Error::other("Слишком большой заголовок шлюза"));
    }
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    let text = std::str::from_utf8(&header).map_err(io::Error::other)?;
    let mut lines = text.lines();
    let status = lines
        .next()
        .and_then(|line| line.strip_prefix("HTTP/1.1 "))
        .and_then(|tail| tail.split_whitespace().next()?.parse().ok())
        .ok_or_else(|| io::Error::other("Некорректный статус шлюза"))?;
    let mut length = None;
    let mut conn_id = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("Content-Length") {
                length = value.trim().parse().ok();
            } else if name.eq_ignore_ascii_case("X-AIU-Conn-Id") {
                let v = value.trim();
                if !v.is_empty() {
                    conn_id = Some(v.to_string());
                }
            }
        }
    }
    Ok(Reply {
        tls,
        socket,
        status,
        length,
        conn_id,
        route: route_label.to_string(),
    })
}

fn sanitize_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect()
}

pub(crate) fn classify_gateway_refusal(
    conn_id: &str,
    host: &str,
    port: u16,
    _route: &str,
    status: u16,
    body: Option<&serde_json::Value>,
) -> (String, crate::gate::PaidFailure) {
    let conn = body
        .and_then(|v| v["conn_id"].as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(conn_id);
    let conn = sanitize_token(conn);
    let stage = body
        .and_then(|v| v["stage"].as_str())
        .map(sanitize_token)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "connect".to_string());
    let reason = body
        .and_then(|v| v["reason"].as_str())
        .map(sanitize_token)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("http_{status}"));
    let summary = if status == 503 || reason.starts_with("store_") {
        "Сбой проверки лицензии на Витрине (503)".to_string()
    } else if status == 403 && reason == "destination_forbidden" && is_blocked_telemetry_host(host) {
        "Телеметрия заблокирована сервером PAID (403)".to_string()
    } else if status == 403 && matches!(reason.as_str(), "destination_forbidden" | "non_public_destination") {
        "Хост запрещён политикой сервера PAID (403)".to_string()
    } else if status == 403 && reason == "device_limit" {
        LicenseReason::DeviceLimit
            .user_message()
            .expect("device_limit message")
            .to_string()
    } else if status == 403 && reason == "expired" {
        LicenseReason::Expired
            .user_message()
            .expect("expired message")
            .to_string()
    } else if status == 403 {
        "Лицензия PAID отклонена шлюзом (403)".to_string()
    } else if status == 502 || reason.starts_with("upstream_") {
        "Сервер PAID не смог подключиться к целевому серверу (502)".to_string()
    } else if status == 429 && (matches!(reason.as_str(), "max_handlers" | "max_tunnels") || reason.starts_with("load_shed_")) {
        "Сервер PAID перегружен (429)".to_string()
    } else if status == 429 {
        "Превышен лимит соединений сервера PAID (429)".to_string()
    } else {
        format!("Сервер PAID отклонил соединение ({status})")
    };
    let host_port = format!("{host}:{port}");
    let log_line = format!(
        "PAID отказ [conn={conn}] host={host_port} stage={stage} status={status} reason={reason} — {summary}"
    );
    let failure = crate::gate::PaidFailure {
        at: crate::gate::now_unix(),
        conn_id: conn,
        host: host_port,
        stage,
        status,
        reason,
        summary,
    };
    (log_line, failure)
}

fn log_and_record_paid_error(log_line: &str, failure: crate::gate::PaidFailure, is_gate: bool) {
    crate::dns_forwarder::log_proxy(log_line);
    if is_gate && !cfg!(test) {
        crate::gate::record_paid_error(failure);
    }
}

fn is_fast_connect_auth_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.');
    [
        "www.googleapis.com",
        "oauth2.googleapis.com",
        "accounts.google.com",
    ]
    .iter()
    .any(|target| h.eq_ignore_ascii_case(target))
}

fn tunnel_request(
    device: &Device, host: &str, port: u16, conn_id: &str,
) -> Result<Reply, String> {
    let request = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\
        X-AIU-Conn-Id: {conn_id}\r\n\
        Proxy-Authorization: Device {}.{}\r\n\r\n",
        device.code, device.proof
    );
    let reply_timeout = if is_fast_connect_auth_host(host) {
        FAST_TUNNEL_REPLY_TIMEOUT
    } else {
        TUNNEL_REPLY_TIMEOUT
    };
    let reply = request_gateway(request.as_bytes(), reply_timeout)?;
    crate::net::note_reached();
    Ok(reply)
}

/// Browser destinations belong only in the gateway request. Keep them out of
/// the on-disk diagnostics, model-route state and error strings.
#[cfg(windows)]
pub(crate) fn serve_browser(
    client: impl crate::group::TunnelClient,
    host: &str,
    mut keep_open: impl FnMut() -> bool,
) -> Result<(), &'static str> {
    if !crate::browser_web::paid_host(host) || is_blocked_telemetry_host(host) || !keep_open() {
        return Err("denied");
    }
    let conn_id = next_conn_id();
    let device = Device::load().map_err(|_| "device")?;
    let reply = tunnel_request(&device, host, 443, &conn_id).map_err(|_| "gateway")?;
    if !keep_open() {
        return Err("disabled");
    }
    serve_with_reply_impl(
        client, "browser", 443, None, keep_open, &conn_id, reply, |_| {}, |_, _, _| {},
    ).map_err(|_| "tunnel")
}

pub fn serve(
    client: impl crate::group::TunnelClient,
    host: &str,
    port: u16,
    http: Option<&[u8]>,
    keep_open: impl FnMut() -> bool,
) -> Result<(), String> {
    if is_blocked_telemetry_host(host) {
        let line = format!("Телеметрия заблокирована: {host}:{port}");
        crate::dns_forwarder::log_proxy(&line);
        return Err(line);
    }
    let conn_id = next_conn_id();
    let device = Device::load()?;
    let started = Instant::now();
    let reply = match tunnel_request(&device, host, port, &conn_id) {
        Ok(reply) => reply,
        Err(msg) => {
            let log_line = format!(
                "PAID отказ [conn={conn_id}] host={host}:{port} stage=connect status=0 reason=gateway_unreachable — {msg}"
            );
            let failure = crate::gate::PaidFailure {
                at: crate::gate::now_unix(),
                conn_id,
                host: format!("{host}:{port}"),
                stage: "connect".into(),
                status: 0,
                reason: "gateway_unreachable".into(),
                summary: "Нет связи с сервером PAID".into(),
            };
            log_and_record_paid_error(&log_line, failure, crate::proxy::is_gate_host(host));
            return Err(log_line);
        }
    };
    let setup_ms = started.elapsed().as_millis();
    serve_with_reply(client, host, port, http, keep_open, &conn_id, reply, Some(setup_ms))
}

fn serve_with_reply(
    client: impl crate::group::TunnelClient,
    host: &str,
    port: u16,
    http: Option<&[u8]>,
    keep_open: impl FnMut() -> bool,
    requested_conn_id: &str,
    reply: Reply,
    setup_ms: Option<u128>,
) -> Result<(), String> {
    serve_with_reply_with_setup(
        client,
        host,
        port,
        http,
        keep_open,
        requested_conn_id,
        reply,
        setup_ms,
        |line| crate::dns_forwarder::log_proxy(line),
        log_and_record_paid_error,
    )
}

/// Telemetry hosts that are never needed for a model answer. PAID refuses them
/// locally (no gateway round-trip) and the log shows that as a normal event.
/// `*.gitlab-o11y.com` is GitLab Observability, the OTLP ingest Antigravity
/// reports to (e.g. `67713089.otel.gitlab-o11y.com:14318`); the numeric prefix
/// is a per-project id, hence the mask. `play.googleapis.com` (Clearcut) is
/// deliberately not here: other routes treat it as a support host.
pub(crate) fn is_blocked_telemetry_host(host: &str) -> bool {
    is_blocked_telemetry_host_with(
        host,
        crate::settings::telemetry_disable_claude(),
        crate::settings::telemetry_disable_vscode(),
    )
}

pub(crate) fn is_blocked_telemetry_host_with(
    host: &str,
    disable_claude: bool,
    disable_vscode: bool,
) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    const ALWAYS_BLOCKED: &[&str] = &[
        "gitlab-o11y.com",
        "app-measurement.com",
        "google-analytics.com",
        "firebaselogging-pa.googleapis.com",
        "crashlyticsreports-pa.googleapis.com",
    ];
    const CLAUDE_TELEMETRY: &[&str] = &[
        "sentry.io",
        "datadoghq.com",
        "datadoghq.eu",
        "ddog-gov.com",
        "statsig.com",
        "statsigapi.net",
        "segment.io",
        "segment.com",
        "posthog.com",
        "honeycomb.io",
        "mixpanel.com",
        "amplitude.com",
        "intercom.io",
        "bugsnag.com",
        "rollbar.com",
        "nr-data.net",
    ];
    const VSCODE_TELEMETRY: &[&str] = &[
        "data.microsoft.com",
        "telemetry.microsoft.com",
        "watson.microsoft.com",
        "pipe.aria.microsoft.com",
        "applicationinsights.azure.com",
        "applicationinsights.microsoft.com",
        "applicationinsights.io",
        "in.ai.azure.com",
        "js.monitor.azure.com",
        "livediagnostics.monitor.azure.com",
        "dc.services.visualstudio.com",
        "dc-int.services.visualstudio.com",
        "rt.services.visualstudio.com",
        "exp-tas.com",
        "exp.enterprise.githubcopilot.com",
        "exp.business.githubcopilot.com",
        "hockeyapp.net",
        "in.appcenter.ms",
        "copilot-telemetry.githubusercontent.com",
        "telemetry.individual.githubcopilot.com",
        "telemetry.business.githubcopilot.com",
        "telemetry.enterprise.githubcopilot.com",
    ];
    let suffix_match = |list: &[&str]| {
        list.iter().any(|s| {
            h == *s || (h.len() > s.len() && h.ends_with(s) && h.as_bytes()[h.len() - s.len() - 1] == b'.')
        })
    };
    let is_datadog_hyphen = h.ends_with("-datadoghq.com")
        || h.ends_with("-datadoghq.eu")
        || h.ends_with("-ddog-gov.com");
    let is_mcp_connector = h.starts_with("mcp.") || h == "api.datadoghq.com";
    suffix_match(ALWAYS_BLOCKED)
        || (disable_claude
            && !is_mcp_connector
            && (suffix_match(CLAUDE_TELEMETRY) || is_datadog_hyphen))
        || (disable_vscode && suffix_match(VSCODE_TELEMETRY))
        || h.split('.').any(|label| label == "otel" || label == "otlp")
}

fn is_logged_paid_ai_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    [
        "gemini.google.com",
        "www.googleapis.com",
        "oauth2.googleapis.com",
        "accounts.google.com",
        "api.anthropic.com",
        "claude.ai",
        "downloads.claude.ai",
        "bridge.claudeusercontent.com",
        "mcp-proxy.anthropic.com",
        "platform.claude.com",
        "api.openai.com",
        "chatgpt.com",
    ]
    .iter()
    .any(|h| host.eq_ignore_ascii_case(h))
}

#[cfg(any(windows, test))]
fn serve_with_reply_impl(
    client: impl crate::group::TunnelClient,
    host: &str,
    port: u16,
    http: Option<&[u8]>,
    keep_open: impl FnMut() -> bool,
    requested_conn_id: &str,
    reply: Reply,
    on_info: impl FnMut(&str),
    on_error: impl FnMut(&str, crate::gate::PaidFailure, bool),
) -> Result<(), String> {
    serve_with_reply_with_setup(
        client,
        host,
        port,
        http,
        keep_open,
        requested_conn_id,
        reply,
        None,
        on_info,
        on_error,
    )
}

fn serve_with_reply_with_setup(
    mut client: impl crate::group::TunnelClient,
    host: &str,
    port: u16,
    http: Option<&[u8]>,
    mut keep_open: impl FnMut() -> bool,
    requested_conn_id: &str,
    mut reply: Reply,
    setup_ms: Option<u128>,
    mut on_info: impl FnMut(&str),
    mut on_error: impl FnMut(&str, crate::gate::PaidFailure, bool),
) -> Result<(), String> {
    let is_gate = port == 443 && crate::proxy::is_gate_host(host);
    if reply.status != 200 {
        let body = reply.read_error_body();
        let (log_line, failure) = classify_gateway_refusal(
            requested_conn_id,
            host,
            port,
            &reply.route,
            reply.status,
            body.as_ref(),
        );
        on_error(&log_line, failure, is_gate);
        return Err(log_line);
    }
    let conn_id = reply
        .conn_id
        .clone()
        .unwrap_or_else(|| requested_conn_id.to_string());
    let setup_suffix = match setup_ms {
        Some(ms) if ms >= 1500 || is_fast_connect_auth_host(host) => format!(" setup={ms}ms"),
        _ => String::new(),
    };
    let _paid_gate = is_gate.then(|| {
        on_info(&format!(
            "PAID -> {host}:{port} [conn={conn_id}]{setup_suffix}"
        ));
        crate::routes::begin_paid_gate_connection(host, &conn_id)
    });
    if !is_gate && port == 443 && is_logged_paid_ai_host(host) {
        on_info(&format!(
            "PAID -> {host}:{port} [conn={conn_id}]{setup_suffix}"
        ));
    }
    if let Some(head) = http {
        let mut stream = reply.stream();
        stream
            .write_all(head)
            .and_then(|()| stream.flush())
            .map_err(|err| err.to_string())?;
    } else if let Err(err) = client.write_all(crate::proxy::RESP_ESTABLISHED) {
        if matches!(
            err.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionAborted
        ) {
            on_info(&format!(
                "PAID клиент закрыл сокет до ответа [conn={conn_id}] host={host}:{port}"
            ));
            return Ok(());
        }
        return Err(err.to_string());
    }
    if is_gate {
        crate::routes::note_paid_used();
    }
    reply.socket.set_read_timeout(None).ok();
    reply.socket.set_write_timeout(None).ok();
    let mut verify_at = Instant::now();
    let outcome = crate::group::tls_pump_report_with_idle(
        client,
        reply.tls,
        reply.socket,
        Vec::new(),
        PAID_TUNNEL_IDLE_LIMIT,
        || {
            let now = Instant::now();
            if now < verify_at {
                return true;
            }
            verify_at = now + Duration::from_millis(250);
            keep_open()
        },
    );
    let why_code = match outcome.why {
        crate::group::PumpEnd::Client => "client_eof",
        crate::group::PumpEnd::Upstream => "upstream_eof",
        crate::group::PumpEnd::Idle => "idle_timeout",
        crate::group::PumpEnd::NoAnswer => "no_answer_timeout",
        crate::group::PumpEnd::Stopped => "paid_disabled",
    };
    if outcome.why == crate::group::PumpEnd::Idle && (is_gate || is_logged_paid_ai_host(host)) {
        on_info(&format!(
            "PAID таймаут простоя [conn={conn_id}] host={host}:{port} dur={}ms in={}B out={}B",
            outcome.duration.as_millis(),
            outcome.to_client,
            outcome.to_upstream
        ));
    }
    let dropped_mid_stream = outcome.io_err.is_some()
        || (is_gate
            && (outcome.why == crate::group::PumpEnd::NoAnswer
                || (outcome.to_upstream > 0
                    && outcome.to_client < 512
                    && outcome.why != crate::group::PumpEnd::Stopped)));
    if dropped_mid_stream {
        let err_suffix = outcome
            .io_err
            .as_deref()
            .map(|e| format!(" err={}", sanitize_token(e)))
            .unwrap_or_default();
        let line = format!(
            "PAID обрыв после CONNECT [conn={conn_id}] host={host}:{port} stage=tunnel reason={why_code}{err_suffix} dur={}ms in={}B out={}B",
            outcome.duration.as_millis(),
            outcome.to_client,
            outcome.to_upstream
        );
        let failure = crate::gate::PaidFailure {
            at: crate::gate::now_unix(),
            conn_id,
            host: format!("{host}:{port}"),
            stage: "tunnel".into(),
            status: 200,
            reason: why_code.into(),
            summary: "Соединение через сервер PAID оборвалось после CONNECT".into(),
        };
        on_error(&line, failure, is_gate);
    }
    Ok(())
}

pub fn plain_http(head: &str) -> Option<(String, u16, Vec<u8>)> {
    let (line, headers) = head.split_once("\r\n")?;
    let mut words = line.split(' ');
    let method = words.next()?;
    if method.is_empty() || !method.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    let absolute = words.next()?.strip_prefix("http://")?;
    if words.next()? != "HTTP/1.1" || words.next().is_some() {
        return None;
    }
    let split = absolute.find(['/', '?']).unwrap_or(absolute.len());
    let (authority, tail) = absolute.split_at(split);
    let (host, port) = authority.rsplit_once(':').unwrap_or((authority, "80"));
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
    {
        return None;
    }
    let port = port.parse().ok()?;
    let path = if tail.starts_with('/') {
        tail.to_string()
    } else {
        format!("/{tail}")
    };
    let fields: Vec<_> = headers
        .split("\r\n")
        .take_while(|line| !line.is_empty())
        .map(|line| line.split_once(':'))
        .collect::<Option<_>>()?;
    let excluded: Vec<_> = fields
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("Connection"))
        .flat_map(|(_, value)| value.split(',').map(str::trim))
        .collect();
    let mut forwarded =
        format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
    for (name, value) in &fields {
        if name.trim() != *name || name.is_empty() {
            return None;
        }
        if [
            "Host",
            "Connection",
            "Proxy-Connection",
            "Proxy-Authorization",
        ]
        .iter()
        .chain(excluded.iter())
        .any(|ignored| name.eq_ignore_ascii_case(ignored))
        {
            continue;
        }
        forwarded.push_str(name);
        forwarded.push(':');
        forwarded.push_str(value);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str("\r\n");
    Some((host.to_string(), port, forwarded.into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_RELAY: &str = "ru1.relay-aiu.nova-app.eu";
    const TEST_NODES: [&str; 6] = [
        "eu1-aiu.nova-app.eu",
        "eu2-aiu.nova-app.eu",
        "eu3-aiu.nova-app.eu",
        "eu4-aiu.nova-app.eu",
        "eu5-aiu.nova-app.eu",
        "eu6-aiu.nova-app.eu",
    ];

    fn test_nodes_vec() -> Vec<String> {
        TEST_NODES.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn tries_ports_on_primary_before_ports_on_relay() {
        let nodes = test_nodes_vec();
        let relays = vec![TEST_RELAY.to_string()];
        let plan = build_route_plan_with_relays(None, false, false, &nodes, &relays);
        let mut seen = Vec::new();
        let found = first_reachable_hops(&plan, |hop| {
            seen.push((hop.connect_host.clone(), hop.tls_sni.clone(), hop.port, hop.via_relay));
            if hop.via_relay && hop.tls_sni == *TEST_NODES.last().unwrap() && hop.port == 8443 {
                Ok(204)
            } else {
                Err(io::Error::other("down"))
            }
        });
        assert_eq!(found.unwrap(), 204);
        let direct = TEST_NODES.len() * PORTS.len();
        assert_eq!(seen.len(), direct * 2);
        assert!(seen[..direct].iter().all(|(_, _, _, relay)| !relay));
        assert!(seen[direct..].iter().all(|(conn, _, _, relay)| *relay && conn == TEST_RELAY));
    }

    #[test]
    fn an_http_response_stops_failover_even_when_authorization_is_denied() {
        let nodes = test_nodes_vec();
        let relays = vec![TEST_RELAY.to_string()];
        let plan = build_route_plan_with_relays(None, false, false, &nodes, &relays);
        let mut count = 0;
        let reply = first_reachable_hops(&plan, |_| {
            count += 1;
            Ok(403u16)
        })
        .unwrap();
        assert_eq!((reply, count), (403, 1));
    }

    #[test]
    fn gateway_502_fails_over_across_nodes_without_repeating_same_node() {
        let ordered = vec![
            "eu2-aiu.nova-app.eu".to_string(),
            "eu4-aiu.nova-app.eu".to_string(),
            "eu1-aiu.nova-app.eu".to_string(),
            "eu3-aiu.nova-app.eu".to_string(),
        ];
        let plan = build_route_plan(Some("eu2-aiu.nova-app.eu"), false, false, &ordered);
        let mut tried = Vec::new();
        let (idx, status) = execute_gateway_hops(
            &plan,
            TUNNEL_REPLY_TIMEOUT,
            |hop, _| {
                tried.push((hop.tls_sni.clone(), hop.port, hop.via_relay));
                Ok(if hop.tls_sni == "eu4-aiu.nova-app.eu" {
                    200u16
                } else {
                    502u16
                })
            },
            |&s| s,
        )
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(plan[idx].tls_sni, "eu4-aiu.nova-app.eu");
        assert_eq!(
            tried,
            vec![
                ("eu2-aiu.nova-app.eu".to_string(), 443, false),
                ("eu4-aiu.nova-app.eu".to_string(), 443, false),
            ]
        );

        let mut capped = Vec::new();
        let (_, all_bad) = execute_gateway_hops(
            &plan,
            TUNNEL_REPLY_TIMEOUT,
            |hop, _| {
                capped.push(hop.tls_sni.clone());
                Ok(502u16)
            },
            |&s| s,
        )
        .unwrap();
        assert_eq!(all_bad, 502);
        assert_eq!(capped.len(), 1 + MAX_502_FAILOVERS);
    }

    #[test]
    fn gateway_429_skips_remaining_hops_of_same_node() {
        let ordered = vec![
            "eu2-aiu.nova-app.eu".to_string(),
            "eu4-aiu.nova-app.eu".to_string(),
        ];
        let plan = build_route_plan(Some("eu2-aiu.nova-app.eu"), false, false, &ordered);
        let mut tried = Vec::new();
        let (idx, status) = execute_gateway_hops(
            &plan,
            TUNNEL_REPLY_TIMEOUT,
            |hop, _| {
                tried.push((hop.tls_sni.clone(), hop.port, hop.via_relay));
                Ok(if hop.tls_sni == "eu4-aiu.nova-app.eu" {
                    200u16
                } else {
                    429u16
                })
            },
            |&s| s,
        )
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(plan[idx].tls_sni, "eu4-aiu.nova-app.eu");
        assert_eq!(
            tried,
            vec![
                ("eu2-aiu.nova-app.eu".to_string(), 443, false),
                ("eu4-aiu.nova-app.eu".to_string(), 443, false),
            ]
        );
    }

    #[test]
    fn degraded_nodes_get_cooled_even_when_failover_succeeds() {
        let ordered = vec![
            "eu6-aiu.nova-app.eu".to_string(),
            "eu7-aiu.nova-app.eu".to_string(),
            "eu2-aiu.nova-app.eu".to_string(),
        ];
        let plan = build_route_plan(Some("eu6-aiu.nova-app.eu"), false, false, &ordered);
        let (idx, status, degraded) = execute_gateway_hops_tracked(
            &plan,
            TUNNEL_REPLY_TIMEOUT,
            |hop, _| match hop.tls_sni.as_str() {
                "eu6-aiu.nova-app.eu" => Err(io::Error::new(io::ErrorKind::TimedOut, "timeout")),
                "eu7-aiu.nova-app.eu" => Ok(429u16),
                _ => Ok(200u16),
            },
            |&s| s,
        )
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(plan[idx].tls_sni, "eu2-aiu.nova-app.eu");
        assert_eq!(
            degraded,
            vec![
                "eu6-aiu.nova-app.eu".to_string(),
                "eu7-aiu.nova-app.eu".to_string(),
            ]
        );
        apply_gateway_outcome(&plan, idx, status, &degraded);
        let state = route_state().lock().unwrap();
        assert!(state.cooldowns.contains_key("eu6-aiu.nova-app.eu"));
        assert!(state.cooldowns.contains_key("eu7-aiu.nova-app.eu"));
        assert!(!state.cooldowns.contains_key("eu2-aiu.nova-app.eu"));
        assert_eq!(state.pinned.as_deref(), Some("eu2-aiu.nova-app.eu"));
    }

    #[test]
    fn deprioritize_nodes_moves_cooled_nodes_to_end_until_expired() {
        let now = Instant::now();
        let nodes = vec![
            "eu1-aiu.nova-app.eu".to_string(),
            "eu2-aiu.nova-app.eu".to_string(),
            "eu3-aiu.nova-app.eu".to_string(),
        ];
        let mut cooldowns = HashMap::new();
        cooldowns.insert("eu1-aiu.nova-app.eu".to_string(), now + NODE_COOLDOWN);
        let ordered = deprioritize_nodes(&nodes, &cooldowns, now);
        assert_eq!(
            ordered,
            vec![
                "eu2-aiu.nova-app.eu".to_string(),
                "eu3-aiu.nova-app.eu".to_string(),
                "eu1-aiu.nova-app.eu".to_string(),
            ]
        );
        let after_expiry = deprioritize_nodes(&nodes, &cooldowns, now + NODE_COOLDOWN);
        assert_eq!(after_expiry, nodes);
    }

    #[test]
    fn build_route_plan_keeps_pinned_node_sticky_and_puts_relay_last() {
        let ordered = vec![
            "eu2-aiu.nova-app.eu".to_string(),
            "eu3-aiu.nova-app.eu".to_string(),
            "eu1-aiu.nova-app.eu".to_string(),
        ];

        // Pinned directly to eu3: stays on eu3:443 first, then other direct nodes on :443,
        // then direct :8443 across nodes, before ever falling back to relays.
        let relays = vec![TEST_RELAY.to_string()];
        let plan_direct =
            build_route_plan_with_relays(Some("eu3-aiu.nova-app.eu"), false, false, &ordered, &relays);
        assert_eq!(
            plan_direct[0..6]
                .iter()
                .map(|h| (h.connect_host.as_str(), h.tls_sni.as_str(), h.port, h.via_relay))
                .collect::<Vec<_>>(),
            vec![
                ("eu3-aiu.nova-app.eu", "eu3-aiu.nova-app.eu", 443, false),
                ("eu2-aiu.nova-app.eu", "eu2-aiu.nova-app.eu", 443, false),
                ("eu1-aiu.nova-app.eu", "eu1-aiu.nova-app.eu", 443, false),
                ("eu3-aiu.nova-app.eu", "eu3-aiu.nova-app.eu", 8443, false),
                ("eu2-aiu.nova-app.eu", "eu2-aiu.nova-app.eu", 8443, false),
                ("eu1-aiu.nova-app.eu", "eu1-aiu.nova-app.eu", 8443, false),
            ]
        );
        assert!(plan_direct[6].via_relay);
        assert_eq!(plan_direct[6].connect_host, TEST_RELAY);
        assert_eq!(plan_direct[6].tls_sni, "eu3-aiu.nova-app.eu");

        // Pinned via relay between direct rechecks: tries relays->eu3 first, then direct EU, then other relays.
        let plan_relay =
            build_route_plan_with_relays(Some("eu3-aiu.nova-app.eu"), true, false, &ordered, &relays);
        let first_relay_hops = relays.len() * PORTS.len();
        assert!(plan_relay[0].via_relay);
        assert_eq!(plan_relay[0].connect_host, TEST_RELAY);
        assert_eq!(plan_relay[0].tls_sni, "eu3-aiu.nova-app.eu");
        assert!(!plan_relay[first_relay_hops].via_relay);
        assert_eq!(plan_relay[first_relay_hops].connect_host, "eu3-aiu.nova-app.eu");

        // When recheck_direct is due, direct EU nodes go back to the front.
        let plan_recheck =
            build_route_plan_with_relays(Some("eu3-aiu.nova-app.eu"), true, true, &ordered, &relays);
        assert!(!plan_recheck[0].via_relay);
        assert_eq!(plan_recheck[0].connect_host, "eu3-aiu.nova-app.eu");
    }

    #[test]
    fn parse_routes_json_ranks_healthy_filters_invalid_without_hardcoded_defaults() {
        let raw = serde_json::json!({
            "ok": true,
            "ttl_s": 45,
            "nodes": [
                {"host": "eu4-aiu.nova-app.eu", "healthy": false},
                {"host": "evil.example.com", "healthy": true},
                {"host": "ru1.relay-aiu.nova-app.eu", "healthy": true},
                {"host": "eu3-aiu.nova-app.eu", "healthy": true},
                {"host": "eu2-aiu.nova-app.eu", "healthy": true}
            ]
        })
        .to_string();
        let (nodes, ttl) = parse_routes_json(raw.as_bytes()).expect("parsed");
        assert_eq!(ttl, Duration::from_secs(45));
        assert_eq!(
            nodes,
            vec![
                "eu3-aiu.nova-app.eu".to_string(),
                "eu2-aiu.nova-app.eu".to_string(),
                "eu4-aiu.nova-app.eu".to_string(),
            ]
        );
    }

    #[test]
    fn route_directory_discovers_multiple_relays_from_json_and_dns() {
        let raw = serde_json::json!({
            "ok": true,
            "ttl_s": 60,
            "relay": {"host": "ru1.relay-aiu.nova-app.eu"},
            "relays": ["ru2.relay-aiu.nova-app.eu", {"host": "evil.example.com"}],
            "nodes": [{"host": "eu8-aiu.nova-app.eu", "healthy": true}]
        })
        .to_string();
        let (_, relays, _) = parse_routes_json_with_relays(raw.as_bytes()).expect("parsed");
        assert_eq!(
            relays,
            vec![
                "ru1.relay-aiu.nova-app.eu",
                "ru2.relay-aiu.nova-app.eu",
            ]
        );
        let plan = build_route_plan_with_relays(
            Some("eu8-aiu.nova-app.eu"),
            false,
            false,
            &["eu8-aiu.nova-app.eu".into()],
            &relays,
        );
        assert_eq!(plan.len(), 6);
        assert_eq!(plan[2].connect_host, "ru1.relay-aiu.nova-app.eu");
        assert_eq!(plan[4].connect_host, "ru2.relay-aiu.nova-app.eu");
    }

    #[test]
    fn a_new_activation_can_discover_a_future_gateway_without_ru1() {
        let query = crate::dns_client::build_query_for_type(ROUTE_DNS_NAME, 0, 16);
        let mut reply = query.clone();
        reply[2..4].copy_from_slice(&[0x81, 0x80]);
        reply[6..8].copy_from_slice(&3u16.to_be_bytes());
        let future = "eu103-aiu.nova-app.eu";
        for host in [future, "store.nova-app.eu", future] {
            reply.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0]);
            reply.extend_from_slice(&[(host.len() + 1) as u8, host.len() as u8]);
            reply.extend_from_slice(host.as_bytes());
        }
        let directory = parse_dns_routes(&query, &reply).unwrap();
        assert_eq!(directory.0, [future]);
        assert_eq!(directory.1, Duration::from_secs(60));
        reply[2] |= 0x02;
        assert!(parse_dns_routes(&query, &reply).is_none());
        assert!(parse_dns_routes(&query, &query).is_none());

        let (unblock_router, blocked) = mpsc::channel();
        let (nodes, _) = discover_routes(
            move || { let _ = blocked.recv(); None },
            move || Some(directory),
        ).unwrap();
        unblock_router.send(()).unwrap();
        let plan = build_route_plan(None, false, false, &nodes);
        assert_eq!(plan[0], RouteHop::direct(future, 443));
    }

    #[test]
    fn merges_new_dns_nodes_with_ru1_ranking() {
        let known = "eu7-aiu.nova-app.eu".to_string();
        let future = "eu103-aiu.nova-app.eu".to_string();
        let ranked = vec![known.clone()];
        let fallback = vec![future.clone(), known.clone()];
        let (nodes, ttl) = discover_routes(
            move || Some((ranked, Duration::from_secs(60))),
            move || Some((fallback, Duration::from_secs(30))),
        ).unwrap();
        assert_eq!(nodes, [known, future]);
        assert_eq!(ttl, Duration::from_secs(30));
    }

    #[test]
    #[ignore = "uses public DNS and live PAID gateways"]
    fn live_dns_discovery_reaches_paid_gateways_without_ru1() {
        let (nodes, ttl) = fetch_routes_from_dns().expect("DNS gateways directory");
        let relays = fetch_relays_from_dns().expect("DNS relays directory");
        println!("discovered {} nodes (ttl={ttl:?}): {nodes:?}", nodes.len());
        println!("discovered {} relays: {relays:?}", relays.len());
        assert!(!nodes.is_empty());
        assert!(!relays.is_empty());
        assert!(nodes.iter().all(|n| is_valid_gateway_host(n)));
        assert!(relays.iter().all(|r| is_valid_relay_host(r)));
    }

    #[test]
    fn pinned_route_round_trips_and_validates_host() {
        let dir = std::env::temp_dir().join(format!(
            "ag-unlocker-paid-route-{}",
            std::process::id()
        ));
        let path = dir.join("paid-route.json");
        save_pinned_route_to(&path, "eu3-aiu.nova-app.eu", Some(8443)).unwrap();
        assert_eq!(
            load_pinned_route_from(&path),
            Some(("eu3-aiu.nova-app.eu".to_string(), Some(8443)))
        );
        // Backwards-compatible legacy JSON without "port".
        fs::write(&path, br#"{"host":"eu4-aiu.nova-app.eu"}"#).unwrap();
        assert_eq!(
            load_pinned_route_from(&path),
            Some(("eu4-aiu.nova-app.eu".to_string(), None))
        );
        save_pinned_route_to(&path, "ru1.relay-aiu.nova-app.eu", Some(443)).unwrap();
        assert!(load_pinned_route_from(&path).is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn parse_routes_json_full_normalizes_per_node_ports() {
        let raw = serde_json::json!({
            "ok": true,
            "ttl_s": 60,
            "nodes": [
                {"host": "eu8-aiu.nova-app.eu", "ports": [8443, 9999, 8443, 443], "healthy": true},
                {"host": "eu4-aiu.nova-app.eu", "healthy": true},
                {"host": "eu6-aiu.nova-app.eu", "ports": [8443], "healthy": true}
            ]
        })
        .to_string();
        let parsed = parse_routes_json_full(raw.as_bytes()).expect("parsed");
        assert_eq!(parsed.node_ports.get("eu8-aiu.nova-app.eu"), Some(&vec![8443, 443]));
        assert_eq!(parsed.node_ports.get("eu4-aiu.nova-app.eu"), Some(&vec![443, 8443]));
        assert_eq!(parsed.node_ports.get("eu6-aiu.nova-app.eu"), Some(&vec![8443, 443]));
    }

    #[test]
    fn build_route_plan_with_ports_honors_per_node_and_pinned_port() {
        let ordered = vec![
            "eu8-aiu.nova-app.eu".to_string(),
            "eu4-aiu.nova-app.eu".to_string(),
        ];
        let mut node_ports = HashMap::new();
        node_ports.insert("eu8-aiu.nova-app.eu".to_string(), vec![8443, 443]);
        node_ports.insert("eu4-aiu.nova-app.eu".to_string(), vec![443, 8443]);

        // Pass 1 dials preferred port per node (eu8:8443, eu4:443), Pass 2 dials alternates.
        let plan = build_route_plan_with_ports(None, None, false, false, &ordered, &node_ports, &[]);
        assert_eq!(
            plan[0..4]
                .iter()
                .map(|h| (h.tls_sni.as_str(), h.port, h.via_relay))
                .collect::<Vec<_>>(),
            vec![
                ("eu8-aiu.nova-app.eu", 8443, false),
                ("eu4-aiu.nova-app.eu", 443, false),
                ("eu8-aiu.nova-app.eu", 443, false),
                ("eu4-aiu.nova-app.eu", 8443, false),
            ]
        );

        // Pinned port overrides the pinned node's preferred port even if node_ports says [443, 8443].
        let pinned_plan = build_route_plan_with_ports(
            Some("eu4-aiu.nova-app.eu"),
            Some(8443),
            false,
            false,
            &ordered,
            &node_ports,
            &[],
        );
        assert_eq!(
            pinned_plan[0..4]
                .iter()
                .map(|h| (h.tls_sni.as_str(), h.port, h.via_relay))
                .collect::<Vec<_>>(),
            vec![
                ("eu4-aiu.nova-app.eu", 8443, false),
                ("eu8-aiu.nova-app.eu", 8443, false),
                ("eu4-aiu.nova-app.eu", 443, false),
                ("eu8-aiu.nova-app.eu", 443, false),
            ]
        );
    }

    #[test]
    fn paid_http_rewrites_origin_form_and_drops_proxy_headers() {
        let (host, port, headers) = plain_http(
            "GET http://example.org/?x=1 HTTP/1.1\r\nHost: wrong.test\r\n\
             Proxy-Authorization: private\r\nConnection: Foo\r\nFoo: bar\r\n\r\n",
        )
        .unwrap();
        assert_eq!((host.as_str(), port), ("example.org", 80));
        assert_eq!(
            headers,
            b"GET /?x=1 HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn marker_v2_round_trips_and_parses_legacy_v1() {
        assert_eq!(parse_marker("ide-bootstrap-v1\n"), vec![PaidApp::AntigravityIde]);
        let encoded = format_marker(&[
            PaidApp::AntigravityIde,
            PaidApp::ClaudeCode,
            PaidApp::AntigravityIde,
        ])
        .unwrap();
        assert_eq!(
            parse_marker(&encoded),
            vec![PaidApp::AntigravityIde, PaidApp::ClaudeCode]
        );
        assert!(parse_marker("").is_empty());
        assert!(parse_marker("not-json").is_empty());
    }

    #[test]
    fn paid_app_capabilities_match_free_and_implementation_status() {
        assert!(PaidApp::AntigravityDesktop.is_antigravity());
        assert!(PaidApp::AntigravityIde.supports_free());
        assert!(PaidApp::GeminiDesktop.supports_free());
        assert!(!PaidApp::ClaudeCode.is_antigravity());
        assert!(!PaidApp::ClaudeCode.supports_free());
        assert!(PaidApp::ClaudeCode.paid_implemented());
        assert!(PaidApp::ClaudeDesktop.paid_implemented());
        assert_eq!(PaidApp::ChatGptDesktop.label(), "ChatGPT Desktop");
        assert!(PaidApp::ChatGptDesktop.paid_implemented());
        assert!(!PaidApp::ChatGptDesktop.supports_free());
        assert!(PaidApp::CodexCli.paid_implemented());
        for app in [PaidApp::Chrome, PaidApp::Firefox, PaidApp::Edge] {
            assert!(app.is_browser());
            assert_eq!(app.paid_implemented(), cfg!(windows));
            assert!(!app.supports_free());
            assert!(!app.include_in_bulk());
            assert_eq!(parse_marker(&format_marker(&[app]).unwrap()), [app]);
        }
        assert!(PaidApp::GeminiDesktop.include_in_bulk());
    }

    #[test]
    fn moscow_expiry_formats_day_rollover_and_leap_day() {
        assert_eq!(format_moscow_expiry(0), "01.01.1970 03:00 МСК");
        // 2024-02-29 22:15:00 UTC -> 2024-03-01 01:15 МСК
        assert_eq!(format_moscow_expiry(1_709_244_900), "01.03.2024 01:15 МСК");
        // 2024-02-29 12:34:00 UTC -> 2024-02-29 15:34 МСК
        assert_eq!(format_moscow_expiry(1_709_210_040), "29.02.2024 15:34 МСК");
    }

    #[test]
    fn device_keeps_existing_identity_when_opened_after_update() {
        let dir = std::env::temp_dir().join(format!("ag-paid-device-{}", next_conn_id()));
        let path = dir.join("paid-device.json");
        fs::create_dir_all(&dir).unwrap();
        let old = serde_json::json!({"code": "7G9KD3KW3N67", "proof": "1".repeat(64)});
        let bytes = serde_json::to_vec(&old).unwrap();
        fs::write(&path, &bytes).unwrap();

        let device = Device::load_or_create_at(&path).unwrap();
        assert_eq!(serde_json::to_value(&device).unwrap(), old);
        #[cfg(windows)]
        {
            let on_disk = fs::read_to_string(&path).unwrap();
            assert!(on_disk.contains("\"proof_dpapi\""), "expected DPAPI migration: {on_disk}");
            assert!(!on_disk.contains(&"1".repeat(64)));
        }
        #[cfg(not(windows))]
        assert_eq!(fs::read(&path).unwrap(), bytes);
        #[cfg(unix)]
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o077, 0);

        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn new_device_is_private_and_retains_its_identity() {
        let dir = std::env::temp_dir().join(format!("ag-paid-device-{}", next_conn_id()));
        let path = dir.join("paid-device.json");
        let device = Device::load_or_create_at(&path).unwrap();
        let saved = Device::load_from(&path).unwrap();
        assert_eq!(saved.code, device.code);
        assert!(saved.proof == device.proof);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o077, 0);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn device_refuses_symlinks_and_non_regular_files() {
        let dir = std::env::temp_dir().join(format!("ag-paid-link-{}", next_conn_id()));
        let original = dir.join("original.json");
        let link = dir.join("paid-device.json");
        let device = Device::load_or_create_at(&original).unwrap();
        std::os::unix::fs::symlink(&original, &link).unwrap();
        assert!(Device::load_or_create_at(&link).is_err());
        assert!(Device::load_from(&dir).is_err());
        assert_eq!(Device::load_from(&original).unwrap().code, device.code);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn license_cache_round_trips_and_checks_device_code() {
        let dir = std::env::temp_dir().join(format!(
            "ag-unlocker-paid-cache-{}",
            std::process::id()
        ));
        let path = dir.join("paid-license-cache.json");
        let cache = LicenseCache {
            device_code: "7G9KD3KW3N67".into(),
            checked_at: 1_795_721_247,
            eligible: true,
            started: true,
            expires_at: Some(1_798_313_247),
            reason: Some(LicenseReason::DeviceLimit),
            device_usage: Some(DeviceUsage {
                active_devices: 2,
                device_capacity: 4,
                primary_device: false,
            }),
        };
        save_license_cache_to(&path, &cache).unwrap();
        assert_eq!(
            load_license_cache_from(&path, "7G9KD3KW3N67").as_ref(),
            Some(&cache)
        );
        assert_eq!(
            serde_json::from_str::<LicenseReason>("\"device_limit\"").unwrap(),
            LicenseReason::DeviceLimit
        );
        assert_eq!(
            serde_json::from_str::<LicenseReason>("\"expired\"").unwrap(),
            LicenseReason::Expired
        );
        assert_eq!(
            serde_json::from_str::<LicenseReason>("\"other\"").unwrap(),
            LicenseReason::Unknown
        );
        assert!(load_license_cache_from(&path, "OTHER0000000").is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn gateway_refusal_maps_device_limit_and_expired_messages() {
        let lim = serde_json::json!({"reason": "device_limit", "conn_id": "lim1"});
        let (line_lim, fail_lim) = classify_gateway_refusal(
            "cli1",
            "daily-cloudcode-pa.googleapis.com",
            443,
            "eu1-aiu.nova-app.eu:443",
            403,
            Some(&lim),
        );
        assert!(
            line_lim.contains("Все слоты лицензии заняты"),
            "{line_lim}"
        );
        assert!(fail_lim.summary.contains("Отключите одно из устройств в Витрине или добавьте слот"));

        let exp = serde_json::json!({"reason": "expired", "conn_id": "exp1"});
        let (line_exp, fail_exp) = classify_gateway_refusal(
            "cli2",
            "daily-cloudcode-pa.googleapis.com",
            443,
            "eu1-aiu.nova-app.eu:443",
            403,
            Some(&exp),
        );
        assert!(line_exp.contains("Срок действия вашей лицензии PAID закончился"), "{line_exp}");
        assert!(fail_exp.summary.contains("Вы можете продлить её действие на любое число устройств."));
    }

    #[test]
    fn gateway_refusal_distinguishes_store_503_license_403_and_dial_502_without_secrets() {
        let body_503 = serde_json::json!({
            "error": "Store unavailable",
            "stage": "pre_connect_status",
            "reason": "store_timeout",
            "conn_id": "srv503aa"
        });
        let (line_503, fail_503) = classify_gateway_refusal(
            "cli0001",
            "daily-cloudcode-pa.googleapis.com",
            443,
            "eu1-aiu.nova-app.eu:443",
            503,
            Some(&body_503),
        );
        assert!(line_503.contains("conn=srv503aa"), "{line_503}");
        assert!(line_503.contains("reason=store_timeout"), "{line_503}");
        assert!(line_503.contains("host=daily-cloudcode-pa.googleapis.com:443"), "{line_503}");
        assert_eq!(fail_503.stage, "pre_connect_status");
        assert_eq!(fail_503.status, 503);
        assert_eq!(fail_503.reason, "store_timeout");

        let body_403 = serde_json::json!({
            "error": "License required",
            "stage": "pre_connect_status",
            "reason": "license_denied",
            "conn_id": "srv403bb"
        });
        let (line_403, fail_403) = classify_gateway_refusal(
            "cli0002",
            "daily-cloudcode-pa.googleapis.com",
            443,
            "eu1-aiu.nova-app.eu:443",
            403,
            Some(&body_403),
        );
        assert!(line_403.contains("Лицензия PAID отклонена шлюзом (403)"), "{line_403}");
        assert_eq!(fail_403.reason, "license_denied");

        let body_502 = serde_json::json!({
            "error": "Destination unavailable",
            "stage": "dial",
            "reason": "upstream_dial_timeout",
            "conn_id": "srv502cc"
        });
        let (line_502, fail_502) = classify_gateway_refusal(
            "cli0003",
            "cloudcode-pa.googleapis.com",
            443,
            "ru1.relay-aiu.nova-app.eu:443",
            502,
            Some(&body_502),
        );
        assert!(line_502.contains("не смог подключиться"), "{line_502}");
        assert_eq!(fail_502.stage, "dial");
        assert_eq!(fail_502.reason, "upstream_dial_timeout");

        for (reason, expected) in [
            ("max_handlers", "Сервер PAID перегружен (429)"),
            ("max_tunnels", "Сервер PAID перегружен (429)"),
            ("load_shed_tunnels", "Сервер PAID перегружен (429)"),
            ("per_device_limit", "Превышен лимит соединений сервера PAID (429)"),
        ] {
            let body_429 = serde_json::json!({
                "error": "Gateway busy",
                "stage": "limit",
                "reason": reason,
                "conn_id": "srv429dd"
            });
            let (line_429, fail_429) = classify_gateway_refusal(
                "cli0004",
                "daily-cloudcode-pa.googleapis.com",
                443,
                "eu1-aiu.nova-app.eu:443",
                429,
                Some(&body_429),
            );
            assert!(line_429.contains(expected), "{line_429}");
            assert_eq!(fail_429.status, 429);
            assert_eq!(fail_429.reason, reason);
        }

        let id1 = next_conn_id();
        let id2 = next_conn_id();
        assert_eq!(id1.len(), 12);
        assert_ne!(id1, id2);
    }

    fn loopback_tls_configs() -> (Arc<ClientConfig>, Arc<rustls::ServerConfig>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::ServerConfig;

        const TEST_CERT_HEX: &str = "3082014d3081f3a003020102020101300a06082a8648ce3d040302301e311c301a06035504030c136575312d6169752e6e6f76612d6170702e6575301e170d3236313132353232333634315a170d3336313132333232333634315a301e311c301a06035504030c136575312d6169752e6e6f76612d6170702e65753059301306072a8648ce3d020106082a8648ce3d030107034200042d4d6662fc70a94c33c31cd3c200310cb097725761455899ed9d6c35ff28e5296215352b675839855fb792c8bf19689750ea2da2600164c933534483c8f11036a3223020301e0603551d110417301582136575312d6169752e6e6f76612d6170702e6575300a06082a8648ce3d0403020349003046022100c1fe3df96371d1742ff2eb0c96dedd96b4b8cb6bc097b5add55072be77055bc0022100c04b8fbddb0cd5e4429e5aa44f71429f3f2225fbd8060e02c7d3a63ef4c10275";
        const TEST_KEY_HEX: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104207e0bc63c517b27162d1c14a49d35bcb90e113faf43a476fd27decbaaddbb3c34a144034200042d4d6662fc70a94c33c31cd3c200310cb097725761455899ed9d6c35ff28e5296215352b675839855fb792c8bf19689750ea2da2600164c933534483c8f11036";

        let cert_bytes = hex::decode(TEST_CERT_HEX).expect("cert hex");
        let key_bytes = hex::decode(TEST_KEY_HEX).expect("key hex");
        let cert = CertificateDer::from(cert_bytes);

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).expect("add test root");
        let client_cfg = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let server_cfg = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes)),
                )
                .expect("server tls cfg"),
        );
        (client_cfg, server_cfg)
    }

    #[test]
    fn tls_socket_reproduces_pre_connect_503_and_post_connect_drop() {
        use rustls::ServerConnection;
        use std::net::TcpListener;

        let (client_cfg, server_cfg) = loopback_tls_configs();

        let fake_code = "DEVSECRET999";
        let fake_proof = "PROOFSECRET999";

        // 1. A Store retry can return a structured 503 after the usual I/O timeout.
        let gw = TcpListener::bind(("127.0.0.1", 0)).expect("bind gw1");
        let gw_addr = gw.local_addr().expect("gw1 addr");
        let srv_cfg = server_cfg.clone();
        let gw1_thread = std::thread::spawn(move || {
            let (mut sock, _) = gw.accept().expect("accept gw1");
            let mut tls = ServerConnection::new(srv_cfg).expect("srv conn 1");
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 256];
            {
                let mut stream = rustls::Stream::new(&mut tls, &mut sock);
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut tmp).expect("read connect req");
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                }
                std::thread::sleep(IO_TIMEOUT + Duration::from_millis(250));
                let body = r#"{"error":"Store unavailable","stage":"pre_connect_status","reason":"store_timeout","conn_id":"gwref503"}"#;
                let resp = format!(
                    "HTTP/1.1 503 Service Unavailable\r\nX-AIU-Conn-Id: gwref503\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).expect("write 503");
                stream.flush().expect("flush 503");
            }
            tls.send_close_notify();
            tls.write_tls(&mut sock).ok();
        });

        let client_listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind cli1");
        let _cli1 = TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
        let (cli1_srv, _) = client_listener.accept().unwrap();

        let connect_req_503 = format!(
            "CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com:443\r\nX-AIU-Conn-Id: clireq01\r\nProxy-Authorization: Device {fake_code}.{fake_proof}\r\n\r\n"
        );
        let reply_503 = request_with_config(
            gw_addr,
            "eu1-aiu.nova-app.eu:443",
            connect_req_503.as_bytes(),
            client_cfg.clone(),
        )
        .expect("reply 503");
        let mut errors1 = Vec::new();
        let err = serve_with_reply_impl(
            cli1_srv,
            "daily-cloudcode-pa.googleapis.com",
            443,
            None,
            || true,
            "clireq01",
            reply_503,
            |_| {},
            |line, failure, is_gate| errors1.push((line.to_string(), failure, is_gate)),
        )
        .expect_err("503 should fail");
        gw1_thread.join().expect("gw1 join");
        assert!(err.contains("conn=gwref503"), "{err}");
        assert!(err.contains("stage=pre_connect_status"), "{err}");
        assert!(err.contains("reason=store_timeout"), "{err}");
        assert!(!err.contains(fake_code) && !err.contains(fake_proof), "{err}");
        let (line1, snap1, is_gate1) = errors1.pop().expect("paid error 1");
        assert!(is_gate1);
        assert!(line1.contains("conn=gwref503"), "{line1}");
        assert_eq!(snap1.conn_id, "gwref503");
        assert_eq!(snap1.status, 503);
        assert_eq!(snap1.reason, "store_timeout");

        // 2. Post-CONNECT 200 followed by abrupt upstream TCP drop (no close_notify)
        let gw2 = TcpListener::bind(("127.0.0.1", 0)).expect("bind gw2");
        let gw2_addr = gw2.local_addr().expect("gw2 addr");
        let srv_cfg2 = server_cfg.clone();
        let gw2_thread = std::thread::spawn(move || {
            let (mut sock, _) = gw2.accept().expect("accept gw2");
            let mut tls = ServerConnection::new(srv_cfg2).expect("srv conn 2");
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 256];
            {
                let mut stream = rustls::Stream::new(&mut tls, &mut sock);
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut tmp).expect("read connect 2");
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 Connection Established\r\nX-AIU-Conn-Id: gwdrop01\r\n\r\n",
                    )
                    .expect("write 200");
                stream.flush().expect("flush 200");
                let _ = stream.read(&mut tmp);
                stream.write_all(b"partial").expect("write partial");
                stream.flush().expect("flush partial");
            }
            // Drop socket abruptly without TLS close_notify.
            drop(sock);
        });

        let client2_listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind cli2");
        let mut cli2_far = TcpStream::connect(client2_listener.local_addr().unwrap()).unwrap();
        cli2_far.set_read_timeout(Some(Duration::from_secs(3))).ok();
        let (cli2_srv, _) = client2_listener.accept().unwrap();

        let connect_req_200 = format!(
            "CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com:443\r\nX-AIU-Conn-Id: clireq02\r\nProxy-Authorization: Device {fake_code}.{fake_proof}\r\n\r\n"
        );
        let reply_200 = request_with_config(
            gw2_addr,
            "eu1-aiu.nova-app.eu:443",
            connect_req_200.as_bytes(),
            client_cfg.clone(),
        )
        .expect("reply 200");

        let cli2_driver = std::thread::spawn(move || {
            let mut head = vec![0u8; crate::proxy::RESP_ESTABLISHED.len()];
            cli2_far.read_exact(&mut head).expect("read 200");
            cli2_far.write_all(b"POST /stream").expect("write req");
            cli2_far.flush().ok();
            let mut body = [0u8; 32];
            let _ = cli2_far.read(&mut body);
            std::thread::sleep(Duration::from_millis(50));
        });

        let mut infos2 = Vec::new();
        let mut errors2 = Vec::new();
        serve_with_reply_impl(
            cli2_srv,
            "daily-cloudcode-pa.googleapis.com",
            443,
            None,
            || true,
            "clireq02",
            reply_200,
            |info| infos2.push(info.to_string()),
            |line, failure, is_gate| errors2.push((line.to_string(), failure, is_gate)),
        )
        .expect("tunnel pump completes");
        gw2_thread.join().expect("gw2 join");
        cli2_driver.join().expect("cli2 join");

        assert!(
            infos2.iter().any(|s| s.contains("PAID -> daily-cloudcode-pa.googleapis.com:443 [conn=gwdrop01]")),
            "{infos2:?}"
        );
        assert!(
            infos2.iter().all(|s| !s.contains("via=") && !s.contains(&gw2_addr.to_string())),
            "PAID info log must not expose gateway host: {infos2:?}"
        );
        let (line2, snap2, is_gate2) = errors2.pop().expect("paid error 2");
        assert!(is_gate2);
        assert!(line2.contains("PAID обрыв после CONNECT [conn=gwdrop01]"), "{line2}");
        assert!(!line2.contains("via=") && !line2.contains(&gw2_addr.to_string()), "{line2}");
        let (refusal_line, _) = classify_gateway_refusal(
            "r1",
            "daily-cloudcode-pa.googleapis.com",
            443,
            "eu3-aiu.nova-app.eu:443",
            502,
            None,
        );
        assert!(
            !refusal_line.contains("via=") && !refusal_line.contains("eu3-aiu.nova-app.eu"),
            "{refusal_line}"
        );
        assert_eq!(snap2.conn_id, "gwdrop01");
        assert_eq!(snap2.host, "daily-cloudcode-pa.googleapis.com:443");
        assert_eq!(snap2.stage, "tunnel");
        assert_eq!(snap2.status, 200);
        assert_eq!(snap2.reason, "upstream_eof");
        assert!(!snap2.summary.contains(fake_code) && !snap2.summary.contains(fake_proof));

        // 3. Post-CONNECT 200 with full >=512B response + clean TLS close_notify must NOT be flagged as error
        let gw3 = TcpListener::bind(("127.0.0.1", 0)).expect("bind gw3");
        let gw3_addr = gw3.local_addr().expect("gw3 addr");
        let gw3_thread = std::thread::spawn(move || {
            let (mut sock, _) = gw3.accept().expect("accept gw3");
            let mut tls = ServerConnection::new(server_cfg).expect("srv conn 3");
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 256];
            {
                let mut stream = rustls::Stream::new(&mut tls, &mut sock);
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut tmp).expect("read connect 3");
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 Connection Established\r\nX-AIU-Conn-Id: gwok0001\r\n\r\n",
                    )
                    .expect("write 200 ok");
                stream.flush().expect("flush 200 ok");
                let _ = stream.read(&mut tmp);
                stream.write_all(&vec![b'X'; 1024]).expect("write 1KB");
                stream.flush().expect("flush 1KB");
            }
            tls.send_close_notify();
            tls.write_tls(&mut sock).ok();
        });

        let client3_listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind cli3");
        let mut cli3_far = TcpStream::connect(client3_listener.local_addr().unwrap()).unwrap();
        cli3_far.set_read_timeout(Some(Duration::from_secs(3))).ok();
        let (cli3_srv, _) = client3_listener.accept().unwrap();

        let connect_req_ok = format!(
            "CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com:443\r\nX-AIU-Conn-Id: clireq03\r\nProxy-Authorization: Device {fake_code}.{fake_proof}\r\n\r\n"
        );
        let reply_ok = request_with_config(
            gw3_addr,
            "eu1-aiu.nova-app.eu:443",
            connect_req_ok.as_bytes(),
            client_cfg,
        )
        .expect("reply ok");

        let cli3_driver = std::thread::spawn(move || {
            let mut head = vec![0u8; crate::proxy::RESP_ESTABLISHED.len()];
            cli3_far.read_exact(&mut head).expect("read 200 ok");
            cli3_far.write_all(b"POST /generate").expect("write req ok");
            cli3_far.flush().ok();
            let mut body = vec![0u8; 1024];
            let _ = cli3_far.read_exact(&mut body);
        });

        let mut errors3 = Vec::new();
        serve_with_reply_impl(
            cli3_srv,
            "daily-cloudcode-pa.googleapis.com",
            443,
            None,
            || true,
            "clireq03",
            reply_ok,
            |_| {},
            |line, failure, is_gate| errors3.push((line.to_string(), failure, is_gate)),
        )
        .expect("clean tunnel completes");
        gw3_thread.join().expect("gw3 join");
        cli3_driver.join().expect("cli3 join");
        assert!(errors3.is_empty(), "clean >=512B close must not emit error: {errors3:?}");
    }

    #[test]
    fn serve_with_reply_ignores_client_reset_after_data() {
        use rustls::ServerConnection;
        use std::net::{Shutdown, TcpListener};

        let (client_cfg, server_cfg) = loopback_tls_configs();
        let gw = TcpListener::bind(("127.0.0.1", 0)).expect("bind gw");
        let gw_addr = gw.local_addr().expect("gw addr");
        let gw_thread = std::thread::spawn(move || {
            let (mut sock, _) = gw.accept().expect("accept gw");
            let mut tls = ServerConnection::new(server_cfg).expect("srv conn");
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 256];
            let mut stream = rustls::Stream::new(&mut tls, &mut sock);
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut tmp).expect("read connect");
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
            }
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\nX-AIU-Conn-Id: clirst01\r\n\r\n")
                .expect("write 200");
            stream.flush().expect("flush 200");
            let _ = stream.read(&mut tmp);
            stream.write_all(&vec![b'Y'; 1024]).expect("write 1KB");
            stream.flush().expect("flush 1KB");
            // Wait until client closes/resets, then close TLS.
            let _ = stream.read(&mut tmp);
        });

        #[cfg(target_os = "linux")]
        let (mut cli_far, cli_srv) = std::os::unix::net::UnixStream::pair().unwrap();
        #[cfg(not(target_os = "linux"))]
        let (mut cli_far, cli_srv) = {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind cli");
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            (client, listener.accept().unwrap().0)
        };
        cli_far.set_read_timeout(Some(Duration::from_secs(3))).ok();

        let connect_req = "CONNECT aicode.googleapis.com:443 HTTP/1.1\r\nHost: aicode.googleapis.com:443\r\nX-AIU-Conn-Id: clireq04\r\nProxy-Authorization: Device ABCD1234EFGH.0000000000000000000000000000000000000000000000000000000000000000\r\n\r\n";
        let reply = request_with_config(
            gw_addr,
            "eu1-aiu.nova-app.eu:443",
            connect_req.as_bytes(),
            client_cfg,
        )
        .expect("reply ok");

        let cli_driver = std::thread::spawn(move || {
            let mut head = vec![0u8; crate::proxy::RESP_ESTABLISHED.len()];
            cli_far.read_exact(&mut head).expect("read 200");
            cli_far.write_all(b"POST /voice").expect("write req");
            cli_far.flush().ok();
            let mut body = vec![0u8; 1024];
            cli_far.read_exact(&mut body).expect("read tunneled bytes");
            assert!(body.iter().all(|&byte| byte == b'Y'));
            // Simulate client-side abrupt close/reset (SO_LINGER=0 or shutdown+drop).
            let _ = cli_far.shutdown(Shutdown::Both);
            drop(cli_far);
        });

        let mut errors = Vec::new();
        serve_with_reply_impl(
            cli_srv,
            "aicode.googleapis.com",
            443,
            None,
            || true,
            "clireq04",
            reply,
            |_| {},
            |line, failure, is_gate| errors.push((line.to_string(), failure, is_gate)),
        )
        .expect("client close completes cleanly");
        gw_thread.join().expect("gw join");
        cli_driver.join().expect("cli join");
        assert!(errors.is_empty(), "client reset after data must not emit error: {errors:?}");
    }

    #[test]
    fn serve_with_reply_handles_early_client_close_cleanly() {
        use rustls::ServerConnection;
        use std::net::TcpListener;

        let (client_cfg, server_cfg) = loopback_tls_configs();
        let gw = TcpListener::bind(("127.0.0.1", 0)).expect("bind gw");
        let gw_addr = gw.local_addr().expect("gw addr");
        let gw_thread = std::thread::spawn(move || {
            let (mut sock, _) = gw.accept().expect("accept gw");
            let mut tls = ServerConnection::new(server_cfg).expect("srv conn");
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 256];
            {
                let mut stream = rustls::Stream::new(&mut tls, &mut sock);
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut tmp).expect("read connect");
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                }
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\nX-AIU-Conn-Id: cliearly\r\n\r\n")
                    .expect("write 200");
                stream.flush().expect("flush 200");
            }
            tls.send_close_notify();
            tls.write_tls(&mut sock).ok();
        });

        let client_listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind cli");
        let cli_far = TcpStream::connect(client_listener.local_addr().unwrap()).unwrap();
        let (cli_srv, _) = client_listener.accept().unwrap();

        let connect_req = "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\nX-AIU-Conn-Id: cliearly\r\nProxy-Authorization: Device ABCD1234EFGH.0000000000000000000000000000000000000000000000000000000000000000\r\n\r\n";
        let reply = request_with_config(
            gw_addr,
            "eu1-aiu.nova-app.eu:443",
            connect_req.as_bytes(),
            client_cfg,
        )
        .expect("reply ok");

        // Abort client socket with SO_LINGER=0 before proxy writes 200 Connection Established.
        let sock = socket2::Socket::from(cli_far);
        sock.set_linger(Some(Duration::ZERO)).unwrap();
        drop(sock);
        std::thread::sleep(Duration::from_millis(20));
        let mut infos = Vec::new();
        let mut errors = Vec::new();
        serve_with_reply_impl(
            cli_srv,
            "api.anthropic.com",
            443,
            None,
            || true,
            "cliearly",
            reply,
            |info| infos.push(info.to_string()),
            |line, failure, is_gate| errors.push((line.to_string(), failure, is_gate)),
        )
        .expect("early client close must not fail");
        gw_thread.join().expect("gw join");
        assert!(errors.is_empty(), "early client close must not emit error: {errors:?}");
        assert!(
            infos.iter().any(|s| s.contains("PAID клиент закрыл сокет до ответа [conn=cliearly]")),
            "{infos:?}"
        );
    }

    #[test]
    fn tls_pump_handles_256kb_upload_under_backpressure() {
        use rustls::ServerConnection;
        use std::net::TcpListener;

        const UPLOAD_BYTES: usize = 262_144;
        let (client_cfg, server_cfg) = loopback_tls_configs();
        let gw = TcpListener::bind(("127.0.0.1", 0)).expect("bind gw");
        let gw_addr = gw.local_addr().expect("gw addr");
        let gw_thread = std::thread::spawn(move || {
            let (mut sock, _) = gw.accept().expect("accept gw");
            let mut tls = ServerConnection::new(server_cfg).expect("srv conn");
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 4096];
            {
                let mut stream = rustls::Stream::new(&mut tls, &mut sock);
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut tmp).expect("read connect");
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 Connection Established\r\nX-AIU-Conn-Id: gw256kb1\r\n\r\n",
                    )
                    .expect("write 200");
                stream.flush().expect("flush 200");
                let mut uploaded = 0usize;
                while uploaded < UPLOAD_BYTES {
                    let n = stream.read(&mut tmp).expect("read upload chunk");
                    if n == 0 {
                        break;
                    }
                    uploaded += n;
                    std::thread::sleep(Duration::from_millis(1));
                }
                assert_eq!(uploaded, UPLOAD_BYTES, "server must receive full 256 KiB upload");
                stream.write_all(&vec![b'Z'; 1024]).expect("write reply");
                stream.flush().expect("flush reply");
            }
            tls.send_close_notify();
            tls.write_tls(&mut sock).ok();
        });

        let cli_listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind cli");
        let mut cli_far = TcpStream::connect(cli_listener.local_addr().unwrap()).unwrap();
        cli_far.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let (cli_srv, _) = cli_listener.accept().unwrap();

        let connect_req = "CONNECT play.googleapis.com:443 HTTP/1.1\r\nHost: play.googleapis.com:443\r\nX-AIU-Conn-Id: cli256k1\r\nProxy-Authorization: Device DEV000000001.0000\r\n\r\n";
        let reply = request_with_config(
            gw_addr,
            "eu1-aiu.nova-app.eu:443",
            connect_req.as_bytes(),
            client_cfg,
        )
        .expect("reply 200");

        let cli_driver = std::thread::spawn(move || {
            let mut head = vec![0u8; crate::proxy::RESP_ESTABLISHED.len()];
            cli_far.read_exact(&mut head).expect("read 200");
            cli_far.write_all(&vec![b'A'; UPLOAD_BYTES]).expect("write 256 KiB");
            cli_far.flush().ok();
            cli_far.shutdown(std::net::Shutdown::Write).ok();
            let mut body = vec![0u8; 1024];
            cli_far.read_exact(&mut body).expect("read 1KB reply");
            assert!(body.iter().all(|&b| b == b'Z'));
        });

        let mut errors = Vec::new();
        serve_with_reply_impl(
            cli_srv,
            "play.googleapis.com",
            443,
            None,
            || true,
            "cli256k1",
            reply,
            |_| {},
            |line, failure, is_gate| errors.push((line.to_string(), failure, is_gate)),
        )
        .expect("256 KiB upload completes");
        gw_thread.join().expect("gw join");
        cli_driver.join().expect("cli join");
        assert!(errors.is_empty(), "256 KiB upload must not error: {errors:?}");
    }

    #[test]
    fn telemetry_mask_matches_o11y_and_otel_only() {
        assert!(is_blocked_telemetry_host("67713089.otel.gitlab-o11y.com"));
        assert!(is_blocked_telemetry_host("GITLAB-O11Y.com."));
        assert!(is_blocked_telemetry_host_with("o1.ingest.sentry.io", true, false));
        assert!(is_blocked_telemetry_host("otel.example.org"));
        assert!(!is_blocked_telemetry_host("evilsentry.io"));
        assert!(!is_blocked_telemetry_host("daily-cloudcode-pa.googleapis.com"));
        assert!(!is_blocked_telemetry_host("oauth2.googleapis.com"));
        assert!(!is_blocked_telemetry_host("play.googleapis.com"));
        let (line, _) = classify_gateway_refusal(
            "c1", "67713089.otel.gitlab-o11y.com", 14318, "r", 403,
            Some(&serde_json::json!({"reason": "destination_forbidden"})),
        );
        assert!(line.contains("Телеметрия заблокирована"));
        assert_eq!(
            crate::gate::classify_forwarder_line(&line).map(|(l, _)| l),
            Some(crate::ops::Level::Ok)
        );
    }

    #[test]
    fn claude_telemetry_hosts_respect_toggle() {
        for host in [
            "browser-intake-us5-datadoghq.com",
            "browser-intake-datadoghq.com",
            "browser-intake-eu1-datadoghq.com",
            "http-intake.logs.us5.datadoghq.com",
            "o33249.ingest.us.sentry.io",
            "events.statsigapi.net",
            "api.segment.io",
            "us.i.posthog.com",
            "api.honeycomb.io",
            "sessions.bugsnag.com",
        ] {
            assert!(
                is_blocked_telemetry_host_with(host, true, false),
                "expected {host} blocked when enabled"
            );
        }
        for host in [
            "api.anthropic.com",
            "claude.ai",
            "downloads.claude.ai",
            "bridge.claudeusercontent.com",
            "platform.claude.com",
            "mcp-proxy.anthropic.com",
            "api.datadoghq.com",
            "mcp.amplitude.com",
            "mcp.intercom.com",
            "mcp.sentry.dev",
        ] {
            assert!(
                !is_blocked_telemetry_host_with(host, true, false),
                "must never block {host}"
            );
        }
        assert!(!is_blocked_telemetry_host_with("browser-intake-us5-datadoghq.com", false, false));
        assert!(!is_blocked_telemetry_host_with("http-intake.logs.us5.datadoghq.com", false, false));
        assert!(!is_blocked_telemetry_host_with("o33249.ingest.us.sentry.io", false, false));
        assert!(is_blocked_telemetry_host_with("67713089.otel.gitlab-o11y.com", false, false));
    }

    #[test]
    fn vscode_telemetry_hosts_respect_toggle_and_preserve_essential_services() {
        for host in [
            "mobile.events.data.microsoft.com",
            "eu-mobile.events.data.microsoft.com",
            "browser.events.data.microsoft.com",
            "self.events.data.microsoft.com",
            "v10.events.data.microsoft.com",
            "v20.events.data.microsoft.com",
            "vortex.data.microsoft.com",
            "umwatsonc.events.data.microsoft.com",
            "settings-win.data.microsoft.com",
            "watson.telemetry.microsoft.com",
            "oca.telemetry.microsoft.com",
            "sqm.telemetry.microsoft.com",
            "watson.microsoft.com",
            "browser.pipe.aria.microsoft.com",
            "westeurope-5.in.applicationinsights.azure.com",
            "westus-0.in.applicationinsights.azure.com",
            "dc.applicationinsights.azure.com",
            "dc.applicationinsights.microsoft.com",
            "breeze.aimon.applicationinsights.io",
            "in.ai.azure.com",
            "js.monitor.azure.com",
            "livediagnostics.monitor.azure.com",
            "dc.services.visualstudio.com",
            "dc-int.services.visualstudio.com",
            "rt.services.visualstudio.com",
            "default.exp-tas.com",
            "exp.enterprise.githubcopilot.com",
            "exp.business.githubcopilot.com",
            "rink.hockeyapp.net",
            "in.appcenter.ms",
            "copilot-telemetry.githubusercontent.com",
            "telemetry.individual.githubcopilot.com",
            "telemetry.business.githubcopilot.com",
            "telemetry.enterprise.githubcopilot.com",
        ] {
            assert!(
                is_blocked_telemetry_host_with(host, false, true),
                "expected {host} blocked when vscode telemetry disabled"
            );
            assert!(
                !is_blocked_telemetry_host_with(host, false, false),
                "expected {host} allowed when vscode telemetry toggle is off"
            );
        }
        for host in [
            "update.code.visualstudio.com",
            "code.visualstudio.com",
            "marketplace.visualstudio.com",
            "ms-python.gallerycdn.vsassets.io",
            "main.vscode-cdn.net",
            "www.vscode-unpkg.net",
            "api.github.com",
            "api.githubcopilot.com",
            "login.microsoftonline.com",
            "management.azure.com",
            "portal.azure.com",
            "api.openai.com",
            "chatgpt.com",
        ] {
            assert!(
                !is_blocked_telemetry_host_with(host, true, true),
                "must never block essential host {host}"
            );
        }
    }
    #[test]
    fn is_logged_paid_ai_host_matches_gemini_claude_openai() {
        assert!(is_logged_paid_ai_host("gemini.google.com"));
        assert!(is_logged_paid_ai_host("GEMINI.GOOGLE.COM."));
        assert!(is_logged_paid_ai_host("www.googleapis.com"));
        assert!(is_logged_paid_ai_host("oauth2.googleapis.com"));
        assert!(is_logged_paid_ai_host("accounts.google.com"));
        assert!(is_logged_paid_ai_host("claude.ai"));
        assert!(is_logged_paid_ai_host("api.anthropic.com"));
        assert!(is_logged_paid_ai_host("downloads.claude.ai"));
        assert!(is_logged_paid_ai_host("bridge.claudeusercontent.com"));
        assert!(is_logged_paid_ai_host("mcp-proxy.anthropic.com"));
        assert!(is_logged_paid_ai_host("platform.claude.com"));
        assert!(is_logged_paid_ai_host("api.openai.com"));
        assert!(is_logged_paid_ai_host("chatgpt.com"));
        assert!(!is_logged_paid_ai_host("play.googleapis.com"));
        assert!(!is_logged_paid_ai_host("evil-gemini.google.com"));
    }

    #[test]
    fn is_fast_connect_auth_host_matches_oauth_hosts_only() {
        assert!(is_fast_connect_auth_host("www.googleapis.com"));
        assert!(is_fast_connect_auth_host("WWW.GOOGLEAPIS.COM."));
        assert!(is_fast_connect_auth_host("oauth2.googleapis.com"));
        assert!(is_fast_connect_auth_host("accounts.google.com"));
        assert!(!is_fast_connect_auth_host("daily-cloudcode-pa.googleapis.com"));
        assert!(!is_fast_connect_auth_host("gemini.google.com"));
    }

    #[test]
    fn open_tls_with_deadline_times_out_immediately_when_expired() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let _server = listener.accept().unwrap();
        let err = open_tls_with_deadline(
            client,
            "example.com",
            tls_config(),
            Instant::now() - Duration::from_millis(1),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn normalize_connect_pin_accepts_digits_with_spaces_or_dashes() {
        assert_eq!(normalize_connect_pin("1234-5678").unwrap(), "12345678");
        assert_eq!(normalize_connect_pin(" 1234 5678 ").unwrap(), "12345678");
        assert_eq!(
            normalize_connect_pin("1234567").unwrap_err(),
            "Код не найден, проверьте корректность (8 цифр)"
        );
        assert_eq!(
            normalize_connect_pin("1234abcd").unwrap_err(),
            "Код не найден, проверьте корректность (8 цифр)"
        );
    }

    #[test]
    fn parse_connect_http_response_handles_plain_chunked_and_error() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"eligible\":true,\"started\":false,\"expires_at\":1770000000}";
        let lic = parse_connect_http_response(plain).expect("plain 200");
        assert!(lic.eligible);
        assert!(!lic.started);
        assert_eq!(lic.expires_at, Some(1770000000));

        let body = b"{\"eligible\":true,\"started\":true,\"expires_at\":1770000123}";
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        let lic2 = parse_connect_http_response(chunked.as_bytes()).expect("chunked 200");
        assert!(lic2.eligible);
        assert!(lic2.started);
        assert_eq!(lic2.expires_at, Some(1770000123));

        for not_found in [
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\r\n{\"error\":\"invalid pin\"}" as &[u8],
            b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n{\"error\":\"not found\"}" as &[u8],
        ] {
            assert_eq!(
                parse_connect_http_response(not_found).unwrap_err(),
                "Код не найден, проверьте корректность (8 цифр)"
            );
        }

        let err_resp = b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\n\r\n{\"error\":\"Too fast\"}";
        assert_eq!(
            parse_connect_http_response(err_resp).unwrap_err(),
            "Too fast"
        );
    }

    #[test]
    fn order_resolved_ips_prefers_ipv4_and_filters_unspecified() {
        let addrs: Vec<SocketAddr> = vec![
            "[::]:443".parse().unwrap(),
            "[2a0a:2b41:5:e436::]:443".parse().unwrap(),
            "0.0.0.0:443".parse().unwrap(),
            "185.218.0.129:443".parse().unwrap(),
            "185.218.0.129:443".parse().unwrap(),
            "2.26.99.131:443".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
        ];
        let ordered = order_resolved_ips(addrs);
        assert_eq!(
            ordered,
            vec![
                "185.218.0.129".parse::<IpAddr>().unwrap(),
                "2.26.99.131".parse::<IpAddr>().unwrap(),
                "2a0a:2b41:5:e436::".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn resolve_host_cache_hits_and_invalidates() {
        let cache = GatewayHostCache::new();
        assert_eq!(
            resolve_host_cached_with(&cache, "127.0.0.1", || panic!("must bypass DNS"))
                .unwrap(),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );

        let ip1: IpAddr = "48.103.187.55".parse().unwrap();
        let ip2: IpAddr = "48.103.187.56".parse().unwrap();
        let mut calls = 0usize;
        let first = resolve_host_cached_with(&cache, "eu1-aiu.nova-app.eu", || {
            calls += 1;
            Ok((vec![ip1], Duration::from_secs(60)))
        })
        .unwrap();
        let second = resolve_host_cached_with(&cache, "eu1-aiu.nova-app.eu", || {
            calls += 1;
            Ok((vec![ip2], Duration::from_secs(60)))
        })
        .unwrap();
        assert_eq!(first, vec![ip1]);
        assert_eq!(second, vec![ip1]);
        assert_eq!(calls, 1);

        invalidate_gateway_host_in(&cache, "eu1-aiu.nova-app.eu");
        let third = resolve_host_cached_with(&cache, "eu1-aiu.nova-app.eu", || {
            calls += 1;
            Ok((vec![ip2], Duration::from_secs(60)))
        })
        .unwrap();
        assert_eq!(third, vec![ip2]);
        assert_eq!(calls, 2);
    }

    #[test]
    fn race_host_lookup_returns_doh_before_slow_system_dns() {
        let expected: IpAddr = "48.103.187.55".parse().unwrap();
        let started = Instant::now();
        let (ips, ttl) = race_host_lookup(
            || {
                std::thread::sleep(Duration::from_secs(2));
                Err(io::Error::new(io::ErrorKind::TimedOut, "slow system dns"))
            },
            Some(move || Some((vec![expected], Duration::from_secs(300)))),
        )
        .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "expected DoH result immediately, elapsed {:?}",
            started.elapsed()
        );
        assert_eq!(ips, vec![expected]);
        assert_eq!(ttl, Duration::from_secs(300));
    }

    #[test]
    fn race_host_lookup_skips_doh_when_system_dns_answers_fast() {
        let sys_ip: IpAddr = "48.103.187.60".parse().unwrap();
        let doh_called = Arc::new(AtomicBool::new(false));
        let doh_flag = Arc::clone(&doh_called);
        let (ips, ttl) = race_host_lookup(
            move || Ok((vec![sys_ip], Duration::from_secs(120))),
            Some(move || {
                doh_flag.store(true, Ordering::SeqCst);
                None
            }),
        )
        .unwrap();
        assert_eq!(ips, vec![sys_ip]);
        assert_eq!(ttl, Duration::from_secs(120));
        assert!(!doh_called.load(Ordering::SeqCst));
    }

    #[test]
    fn invalidate_gateway_host_if_stale_respects_min_age() {
        let cache = GatewayHostCache::new();
        let ip: IpAddr = "48.103.187.70".parse().unwrap();
        let _ = resolve_host_cached_with(&cache, "eu1-aiu.nova-app.eu", || {
            Ok((vec![ip], Duration::from_secs(120)))
        })
        .unwrap();
        let now = Instant::now();
        assert!(!invalidate_gateway_host_if_stale_in(
            &cache,
            "eu1-aiu.nova-app.eu",
            now,
            HOST_INVALIDATE_MIN_AGE,
        ));
        assert!(invalidate_gateway_host_if_stale_in(
            &cache,
            "eu1-aiu.nova-app.eu",
            now + HOST_INVALIDATE_MIN_AGE,
            HOST_INVALIDATE_MIN_AGE,
        ));
    }

    #[test]
    fn device_rotate_replaces_identity_with_new_code_and_proof() {
        let dir = std::env::temp_dir().join(format!("ag-paid-rotate-{}", next_conn_id()));
        let path = dir.join("paid-device.json");
        let first = Device::load_or_create_at(&path).unwrap();
        let second = Device::rotate_at(&path).unwrap();
        assert_ne!(first.code, second.code);
        assert_ne!(first.proof, second.proof);
        let reloaded = Device::load_from(&path).unwrap();
        assert_eq!(reloaded.code, second.code);
        assert_eq!(reloaded.proof, second.proof);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_protect_roundtrip_and_rejects_tamper() {
        let plain = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut cipher = dpapi::protect(plain).unwrap();
        assert_ne!(cipher.as_slice(), plain);
        assert_eq!(dpapi::unprotect(&cipher).unwrap(), plain);
        cipher[0] ^= 0xff;
        assert!(dpapi::unprotect(&cipher).is_err());
    }

    #[test]
    fn route_auth_header_produces_valid_format_and_hmac() {
        let device = Device {
            code: "7G9KD3KW3N67".to_string(),
            proof: "0123456789abcdef".repeat(4),
        };
        let tok1 = route_auth_header(&device, 1_800_000_000).unwrap();
        let tok2 = route_auth_header(&device, 1_800_000_001).unwrap();
        let parts: Vec<&str> = tok1.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "7G9KD3KW3N67");
        assert_eq!(parts[1], "1800000000");
        assert_eq!(parts[2].len(), 32);
        assert!(parts[2].bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(tok1, tok2);
    }

    #[test]
    fn choose_paid_connect_plan_covers_system_route_and_vpn_modes() {
        use crate::egress::Egress;

        let vpn_eg = Egress {
            if_index: 12,
            vpn_active: true,
        };
        assert_eq!(
            choose_paid_connect_plan(true, Some(vpn_eg)),
            PaidConnectPlan::SystemOnly
        );
        assert_eq!(
            choose_paid_connect_plan(false, None),
            PaidConnectPlan::SystemOnly
        );
        assert_eq!(
            choose_paid_connect_plan(
                false,
                Some(Egress {
                    if_index: 12,
                    vpn_active: false,
                })
            ),
            PaidConnectPlan::SystemOnly
        );
        assert_eq!(
            choose_paid_connect_plan(
                false,
                Some(Egress {
                    if_index: 0,
                    vpn_active: true,
                })
            ),
            PaidConnectPlan::SystemOnly
        );
        assert_eq!(
            choose_paid_connect_plan(false, Some(vpn_eg)),
            PaidConnectPlan::PinnedThenSystem(12)
        );
    }

    #[test]
    fn execute_isp_then_system_plan_prefers_ru1_over_isp_before_vpn_fallback() {
        let hops = vec![
            RouteHop::direct("eu1-aiu.nova-app.eu", 443),
            RouteHop::direct("eu2-aiu.nova-app.eu", 443),
            RouteHop::direct("eu3-aiu.nova-app.eu", 443),
            RouteHop::direct("eu4-aiu.nova-app.eu", 443),
            RouteHop::direct("eu5-aiu.nova-app.eu", 443),
            RouteHop::relay_via("ru1.relay-aiu.nova-app.eu", "eu1-aiu.nova-app.eu", 443),
        ];

        // Case 1: Direct EU blocked on ISP, RU1 reachable on ISP -> wins on RU1 over ISP, if_index=0 never called.
        let mut calls = Vec::new();
        let (idx, _, _, used_fb) = execute_isp_then_system_plan(
            PaidConnectPlan::PinnedThenSystem(20),
            &hops,
            Duration::from_secs(5),
            |hop, _, if_idx| {
                calls.push((hop.label(), if_idx));
                if hop.via_relay && if_idx == 20 {
                    Ok(200u16)
                } else {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "isp blocked direct"))
                }
            },
            |&s| s,
        )
        .unwrap();
        assert_eq!(idx, 5);
        assert!(!used_fb);
        assert!(calls.iter().all(|(_, if_idx)| *if_idx == 20));
        // After ISP_DIRECT_FAIL_LIMIT (2) direct failures, eu3..eu5 are skipped straight to RU1.
        assert_eq!(
            calls.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>(),
            [
                "eu1-aiu.nova-app.eu:443",
                "eu2-aiu.nova-app.eu:443",
                "ru1.relay-aiu.nova-app.eu:443->eu1-aiu.nova-app.eu",
            ]
        );

        // Case 2: Both direct EU and RU1 blocked on ISP (VPN kill-switch) -> falls back to Pass 2 (if_index=0).
        let mut calls2 = Vec::new();
        let (idx2, _, _, used_fb2) = execute_isp_then_system_plan(
            PaidConnectPlan::PinnedThenSystem(20),
            &hops,
            Duration::from_secs(5),
            |hop, _, if_idx| {
                calls2.push((hop.label(), if_idx));
                if if_idx == 0 {
                    Ok(200u16)
                } else {
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, "kill-switch"))
                }
            },
            |&s| s,
        )
        .unwrap();
        assert_eq!(idx2, 0);
        assert!(used_fb2);
        assert_eq!(calls2.last().unwrap().1, 0);

        // Case 3: SystemOnly caps dead direct nodes but still tries the relay.
        let mut calls3 = Vec::new();
        let (err, degraded3) = execute_isp_then_system_plan(
            PaidConnectPlan::SystemOnly,
            &hops,
            Duration::from_secs(5),
            |hop, _, if_idx| {
                calls3.push((hop.label(), if_idx));
                Err::<u16, _>(io::Error::new(io::ErrorKind::TimedOut, "dead sys"))
            },
            |&s| s,
        )
        .unwrap_err();
        assert!(!err.is_empty());
        assert!(degraded3.contains(&"eu1-aiu.nova-app.eu".to_string()));
        assert!(degraded3.contains(&"eu2-aiu.nova-app.eu".to_string()));
        assert_eq!(calls3.len(), 3);
        assert_eq!(calls3[2].0, hops[5].label());
        assert!(calls3.iter().all(|(_, if_idx)| *if_idx == 0));
    }

    #[test]
    fn execute_isp_then_system_plan_caps_dead_relay_and_returns_degraded_hosts() {
        let hops = vec![
            RouteHop::relay_via("ru1.relay-aiu.nova-app.eu", "eu5-aiu.nova-app.eu", 443),
            RouteHop::relay_via("ru1.relay-aiu.nova-app.eu", "eu5-aiu.nova-app.eu", 8443),
            RouteHop::relay_via("ru1.relay-aiu.nova-app.eu", "eu1-aiu.nova-app.eu", 443),
            RouteHop::relay_via("ru1.relay-aiu.nova-app.eu", "eu2-aiu.nova-app.eu", 443),
            RouteHop::direct("eu5-aiu.nova-app.eu", 443),
            RouteHop::direct("eu1-aiu.nova-app.eu", 443),
            RouteHop::direct("eu13-aiu.nova-app.eu", 443),
        ];
        let mut isp_relays = 0usize;
        let mut isp_directs = 0usize;
        let (_, degraded) = execute_isp_then_system_plan(
            PaidConnectPlan::PinnedThenSystem(20),
            &hops,
            Duration::from_secs(5),
            |hop, _, if_idx| {
                if if_idx == 20 {
                    if hop.via_relay {
                        isp_relays += 1;
                    } else {
                        isp_directs += 1;
                    }
                }
                Err::<u16, _>(io::Error::new(io::ErrorKind::TimedOut, "timeout"))
            },
            |&s| s,
        )
        .unwrap_err();
        assert_eq!(isp_relays, ISP_RELAY_FAIL_LIMIT);
        assert_eq!(isp_directs, ISP_DIRECT_FAIL_LIMIT);
        assert!(degraded.contains(&"eu5-aiu.nova-app.eu".to_string()));
        assert!(degraded.contains(&"eu1-aiu.nova-app.eu".to_string()));
    }

    #[test]
    fn apply_gateway_failure_unpins_dead_host_and_clears_system_fallback_latch() {
        {
            let mut state = route_state().lock().unwrap();
            state.pinned = Some("eu5-aiu.nova-app.eu".to_string());
            state.pinned_port = Some(443);
            state.pinned_via_relay = true;
            state.system_fallback_isp = 20;
            state.system_fallback_until = Some(Instant::now() + SYSTEM_FALLBACK_TTL);
        }
        apply_gateway_failure(&["eu5-aiu.nova-app.eu".to_string()]);
        let state = route_state().lock().unwrap();
        assert!(state.pinned.is_none());
        assert!(!state.pinned_via_relay);
        assert!(state.cooldowns.contains_key("eu5-aiu.nova-app.eu"));
        assert!(state.system_fallback_until.is_none());
        assert_eq!(state.system_fallback_isp, 0);
    }

    #[test]
    fn system_route_falls_back_between_direct_and_relay_after_timeouts() {
        let direct = RouteHop::direct("eu1-aiu.nova-app.eu", 443);
        let relay = RouteHop::relay_via("ru1.relay-aiu.nova-app.eu", "eu1-aiu.nova-app.eu", 443);
        for (blocked, reachable) in [(&direct, &relay), (&relay, &direct)] {
            let hops = [blocked.clone(), blocked.clone(), blocked.clone(), reachable.clone()];
            let mut attempts = Vec::new();
            let (idx, _, degraded, fallback) = execute_isp_then_system_plan(
                PaidConnectPlan::SystemOnly,
                &hops,
                Duration::from_secs(5),
                |hop, _, if_idx| {
                    assert_eq!(if_idx, 0);
                    attempts.push(hop.via_relay);
                    if hop.via_relay == blocked.via_relay {
                        Err(io::Error::from(io::ErrorKind::TimedOut))
                    } else {
                        Ok(200u16)
                    }
                },
                |&s| s,
            )
            .unwrap();
            assert_eq!(idx, 3);
            assert_eq!(attempts, [blocked.via_relay, blocked.via_relay, reachable.via_relay]);
            assert!(degraded.contains(&"eu1-aiu.nova-app.eu".to_string()));
            assert!(!fallback);
        }
    }

    #[test]
    fn select_race_candidates_dedupes_direct_and_caps_relays() {
        let mut nodes = Vec::new();
        for i in 1..=23 {
            if i != 11 {
                nodes.push(format!("eu{i}-aiu.nova-app.eu"));
            }
        }
        let hops = build_route_plan_with_ports(
            Some("eu10-aiu.nova-app.eu"),
            Some(443),
            false,
            false,
            &nodes,
            &HashMap::new(),
            &["ru1.relay-aiu.nova-app.eu".to_string()],
        );
        let candidates = select_race_candidates(&hops);
        assert_eq!(candidates[0], 0);
        let chosen: Vec<&RouteHop> = candidates.iter().map(|&i| &hops[i]).collect();
        let direct_hosts: Vec<&str> = chosen
            .iter()
            .filter(|h| !h.via_relay)
            .map(|h| h.tls_sni.as_str())
            .collect();
        assert_eq!(direct_hosts[0], "eu10-aiu.nova-app.eu");
        assert!(direct_hosts.contains(&"eu17-aiu.nova-app.eu"));
        // 22 distinct direct hosts + alt ports for up to MAX_RACE_DIRECT_ALT_PORTS top direct hosts.
        assert_eq!(
            chosen
                .iter()
                .filter(|h| !h.via_relay && h.tls_sni == "eu10-aiu.nova-app.eu")
                .count(),
            2
        );
        assert_eq!(direct_hosts.len(), 22 + MAX_RACE_DIRECT_ALT_PORTS);
        let relay_count = chosen.iter().filter(|h| h.via_relay).count();
        assert!(relay_count <= MAX_RACE_RELAY_HOPS && relay_count >= 2);
    }

    #[test]
    fn select_race_candidates_uses_distinct_eu_snis_across_multiple_relays() {
        let nodes: Vec<String> = (1..=12)
            .map(|i| format!("eu{i}-aiu.nova-app.eu"))
            .collect();
        let relays = vec![
            "ru1.relay-aiu.nova-app.eu".to_string(),
            "p-ru1.relay-aiu.nova-app.eu".to_string(),
        ];
        let hops = build_route_plan_with_ports(
            Some("eu7-aiu.nova-app.eu"),
            Some(443),
            true,
            false,
            &nodes,
            &HashMap::new(),
            &relays,
        );
        let candidates = select_race_candidates(&hops);
        let relay_hops: Vec<&RouteHop> = candidates
            .iter()
            .map(|&i| &hops[i])
            .filter(|h| h.via_relay)
            .collect();
        assert_eq!(relay_hops.len(), MAX_RACE_RELAY_HOPS);
        let distinct_snis: std::collections::HashSet<&str> =
            relay_hops.iter().map(|h| h.tls_sni.as_str()).collect();
        assert_eq!(distinct_snis.len(), MAX_RACE_RELAY_HOPS);
        let distinct_relays: std::collections::HashSet<&str> =
            relay_hops.iter().map(|h| h.connect_host.as_str()).collect();
        assert_eq!(distinct_relays.len(), 2);
        let distinct_ports: std::collections::HashSet<u16> =
            relay_hops.iter().map(|h| h.port).collect();
        assert_eq!(distinct_ports.len(), 2);
    }

    #[test]
    fn directory_cache_round_trips_and_filters_invalid_entries() {
        let dir = std::env::temp_dir().join(format!(
            "ag-unlocker-paid-dir-{}",
            std::process::id()
        ));
        let path = dir.join("paid-directory.json");
        let mut node_ports = HashMap::new();
        node_ports.insert("eu3-aiu.nova-app.eu".to_string(), vec![8443, 9999]);
        node_ports.insert("evil.example.com".to_string(), vec![443]);
        let input = StoredDirectory {
            nodes: vec![
                "eu3-aiu.nova-app.eu".to_string(),
                "evil.example.com".to_string(),
                "eu3-aiu.nova-app.eu".to_string(),
                "ru1.relay-aiu.nova-app.eu".to_string(),
            ],
            relays: vec![
                "ru1.relay-aiu.nova-app.eu".to_string(),
                "bad.example.com".to_string(),
                "p-ru1.relay-aiu.nova-app.eu".to_string(),
            ],
            node_ports,
        };
        save_directory_to(&path, &input).unwrap();
        let loaded = load_directory_from(&path).expect("loaded directory");
        assert_eq!(loaded.nodes, vec!["eu3-aiu.nova-app.eu"]);
        assert_eq!(
            loaded.relays,
            vec!["ru1.relay-aiu.nova-app.eu", "p-ru1.relay-aiu.nova-app.eu"]
        );
        assert_eq!(
            loaded.node_ports.get("eu3-aiu.nova-app.eu"),
            Some(&vec![8443, 443])
        );
        assert!(!loaded.node_ports.contains_key("evil.example.com"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retired_pinned_node_is_unpinned_only_when_absent_from_full_dns_directory() {
        let mut state = RouteState {
            pinned: Some("eu9-aiu.nova-app.eu".to_string()),
            pinned_port: Some(8443),
            pinned_via_relay: false,
            pinned_relay: None,
            direct_recheck_at: None,
            direct_probe_failures: 0,
            route_epoch: 0,
            cached_nodes: vec!["eu1-aiu.nova-app.eu".to_string()],
            cached_node_ports: HashMap::new(),
            cached_relays: Vec::new(),
            cache_expires_at: None,
            cooldowns: HashMap::new(),
            system_fallback_until: None,
            system_fallback_isp: 0,
        };
        // Router top-N omits eu9, but DNS did not answer -> keep pin intact.
        let router_only = ParsedRoutes {
            nodes: vec!["eu1-aiu.nova-app.eu".to_string(), "eu2-aiu.nova-app.eu".to_string()],
            node_ports: HashMap::new(),
            relays: vec!["ru1.relay-aiu.nova-app.eu".to_string()],
            ttl: Duration::from_secs(60),
        };
        let saved = apply_discovered_directory(&mut state, Some(router_only), None, None, Instant::now());
        assert!(saved.is_some());
        assert_eq!(state.pinned.as_deref(), Some("eu9-aiu.nova-app.eu"));
        assert_eq!(state.pinned_port, Some(8443));

        // Full DNS TXT returns only eu1/eu2 (eu9 retired) -> unpin eu9.
        let dns_full = (
            vec!["eu1-aiu.nova-app.eu".to_string(), "eu2-aiu.nova-app.eu".to_string()],
            Duration::from_secs(60),
        );
        let dns_relays = Some(vec!["p-ru1.relay-aiu.nova-app.eu".to_string()]);
        let saved2 = apply_discovered_directory(&mut state, None, Some(dns_full), dns_relays, Instant::now());
        assert!(saved2.is_some());
        assert!(state.pinned.is_none());
        assert!(state.pinned_port.is_none());
        assert_eq!(state.cached_relays, vec!["p-ru1.relay-aiu.nova-app.eu"]);
    }

    #[test]
    fn no_hardcoded_nodes_or_relays_when_inputs_empty() {
        let hops = build_route_plan_with_ports(None, None, false, false, &[], &HashMap::new(), &[]);
        assert!(hops.is_empty());
    }

    #[test]
    fn race_gateway_pass_fast_primary_spawns_zero_backups() {
        use std::sync::atomic::AtomicUsize;

        let hops = vec![
            RouteHop::direct("eu17-aiu.nova-app.eu", 443),
            RouteHop::direct("eu19-aiu.nova-app.eu", 443),
            RouteHop::direct("eu20-aiu.nova-app.eu", 443),
        ];
        let connects = Arc::new(AtomicUsize::new(0));
        let connects_c = Arc::clone(&connects);
        let (idx, status, degraded) = race_gateway_pass(
            &hops,
            0,
            Duration::from_secs(5),
            Duration::from_millis(250),
            Duration::from_millis(10),
            Arc::new(move |hop: &RouteHop, _, _| {
                connects_c.fetch_add(1, Ordering::SeqCst);
                Ok(hop.tls_sni.clone())
            }),
            |_, _, _| Ok(200u16),
            |&s| s,
        )
        .unwrap();
        assert_eq!(idx, 0);
        assert_eq!(status, 200);
        assert!(degraded.is_empty());
        assert_eq!(connects.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn race_gateway_pass_dead_primary_finds_late_healthy_node_fast() {
        let mut hops: Vec<RouteHop> = (0..16)
            .map(|i| RouteHop::direct(&format!("eu{}-aiu.nova-app.eu", i + 1), 443))
            .collect();
        hops.push(RouteHop::direct("eu17-aiu.nova-app.eu", 443));

        let started = Instant::now();
        let (idx, status, _degraded) = race_gateway_pass(
            &hops,
            0,
            Duration::from_secs(5),
            Duration::from_millis(40),
            Duration::from_millis(5),
            Arc::new(|hop: &RouteHop, _, _| {
                if hop.tls_sni == "eu17-aiu.nova-app.eu" {
                    std::thread::sleep(Duration::from_millis(15));
                    Ok(hop.tls_sni.clone())
                } else {
                    std::thread::sleep(Duration::from_millis(1500));
                    Err(io::Error::new(io::ErrorKind::TimedOut, "dead node"))
                }
            }),
            |_, _, _| Ok(200u16),
            |&s| s,
        )
        .unwrap();
        assert_eq!(idx, 16);
        assert_eq!(status, 200);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "expected fast parallel failover, elapsed {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn race_gateway_pass_429_and_502_immediately_uses_next_tls_winner() {
        for bad_status in [429u16, 502u16] {
            let hops = vec![
                RouteHop::direct("eu1-aiu.nova-app.eu", 443),
                RouteHop::direct("eu1-aiu.nova-app.eu", 8443),
                RouteHop::direct("eu2-aiu.nova-app.eu", 443),
            ];
            let sent_hosts = Arc::new(Mutex::new(Vec::<String>::new()));
            let sent_hosts_c = Arc::clone(&sent_hosts);
            let (idx, status, degraded) = race_gateway_pass(
                &hops,
                0,
                Duration::from_secs(5),
                Duration::from_millis(200),
                Duration::from_millis(5),
                Arc::new(|hop: &RouteHop, _, _| Ok(hop.tls_sni.clone())),
                move |hop, _, _| {
                    sent_hosts_c.lock().unwrap().push(hop.label());
                    if hop.tls_sni == "eu1-aiu.nova-app.eu" {
                        Ok(bad_status)
                    } else {
                        Ok(200u16)
                    }
                },
                |&s| s,
            )
            .unwrap();
            assert_eq!(idx, 2);
            assert_eq!(status, 200);
            assert_eq!(degraded, vec!["eu1-aiu.nova-app.eu".to_string()]);
            let sent = sent_hosts.lock().unwrap();
            assert!(
                !sent.iter().any(|l| l == "eu1-aiu.nova-app.eu:8443"),
                "must not retry degraded exit on alternate port: {sent:?}"
            );
        }
    }

    #[test]
    fn execute_isp_then_system_race_preserves_isp_before_system_fallback() {
        let hops = vec![
            RouteHop::direct("eu1-aiu.nova-app.eu", 443),
            RouteHop::relay_via("ru1.relay-aiu.nova-app.eu", "eu1-aiu.nova-app.eu", 443),
        ];

        // Case 1: direct blocked on ISP, relay works on ISP -> never touches if_index = 0.
        let ifs = Arc::new(Mutex::new(Vec::<u32>::new()));
        let ifs_c = Arc::clone(&ifs);
        let (idx, status, _, used_fb) = execute_isp_then_system_race(
            PaidConnectPlan::PinnedThenSystem(20),
            &hops,
            Duration::from_secs(5),
            Duration::from_millis(40),
            Duration::from_millis(5),
            Arc::new(move |hop: &RouteHop, if_idx, _| {
                ifs_c.lock().unwrap().push(if_idx);
                if hop.via_relay && if_idx == 20 {
                    Ok(())
                } else {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "blocked"))
                }
            }),
            |_, _, _| Ok(200u16),
            |&s| s,
        )
        .unwrap();
        assert_eq!(idx, 1);
        assert_eq!(status, 200);
        assert!(!used_fb);
        assert!(ifs.lock().unwrap().iter().all(|&i| i == 20));

        // Case 2: everything blocked on ISP -> falls back to if_index = 0.
        let (idx2, status2, _, used_fb2) = execute_isp_then_system_race(
            PaidConnectPlan::PinnedThenSystem(20),
            &hops,
            Duration::from_secs(5),
            Duration::from_millis(40),
            Duration::from_millis(5),
            Arc::new(|hop: &RouteHop, if_idx, _| {
                if if_idx == 0 && !hop.via_relay {
                    Ok(())
                } else {
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, "kill-switch"))
                }
            }),
            |_, _, _| Ok(200u16),
            |&s| s,
        )
        .unwrap();
        assert_eq!(idx2, 0);
        assert_eq!(status2, 200);
        assert!(used_fb2);
    }

    fn empty_route_state() -> RouteState {
        RouteState {
            pinned: None,
            pinned_port: None,
            pinned_via_relay: false,
            pinned_relay: None,
            direct_recheck_at: None,
            direct_probe_failures: 0,
            route_epoch: 0,
            cached_nodes: Vec::new(),
            cached_node_ports: HashMap::new(),
            cached_relays: Vec::new(),
            cache_expires_at: None,
            cooldowns: HashMap::new(),
            system_fallback_until: None,
            system_fallback_isp: 0,
        }
    }

    #[test]
    fn relay_success_does_not_push_back_direct_recheck_deadline() {
        let mut state = empty_route_state();
        let t0 = Instant::now();
        let relay1 = RouteHop::relay_via("ru2.relay-aiu.nova-app.eu", "eu6-aiu.nova-app.eu", 443);
        let relay2 = RouteHop::relay_via("ru3.relay-aiu.nova-app.eu", "eu8-aiu.nova-app.eu", 8443);
        assert!(record_route_success_in(&mut state, &relay1, t0));
        let first_deadline = state.direct_recheck_at.expect("must schedule recheck");
        assert_eq!(state.pinned_relay.as_deref(), Some("ru2.relay-aiu.nova-app.eu"));

        // Subsequent relay successes must keep the original deadline so users don't get stuck.
        let t1 = t0 + Duration::from_secs(60);
        record_route_success_in(&mut state, &relay2, t1);
        assert_eq!(state.direct_recheck_at, Some(first_deadline));
        assert_eq!(state.pinned_relay.as_deref(), Some("ru3.relay-aiu.nova-app.eu"));
    }

    #[test]
    fn direct_recovery_promotes_eu_host_only_when_pinned_via_relay() {
        let mut state = empty_route_state();
        assert!(!apply_direct_recovery_in(&mut state, "eu6-aiu.nova-app.eu", 443, false));

        state.pinned = Some("eu4-aiu.nova-app.eu".into());
        state.pinned_via_relay = true;
        state.pinned_relay = Some("ru1.relay-aiu.nova-app.eu".into());
        state.direct_recheck_at = Some(Instant::now() + Duration::from_secs(10));
        state.direct_probe_failures = 3;
        state.system_fallback_isp = 7;
        state.system_fallback_until = Some(Instant::now() + Duration::from_secs(60));
        state
            .cooldowns
            .insert("eu6-aiu.nova-app.eu".into(), Instant::now() + Duration::from_secs(60));

        assert!(!apply_direct_recovery_in(&mut state, "ru1.relay-aiu.nova-app.eu", 443, true));
        assert!(apply_direct_recovery_in(&mut state, "eu6-aiu.nova-app.eu", 8443, true));
        assert_eq!(state.pinned.as_deref(), Some("eu6-aiu.nova-app.eu"));
        assert_eq!(state.pinned_port, Some(8443));
        assert!(!state.pinned_via_relay);
        assert!(state.pinned_relay.is_none());
        assert!(state.direct_recheck_at.is_none());
        assert_eq!(state.direct_probe_failures, 0);
        assert_eq!(state.route_epoch, 1);
        assert!(state.system_fallback_until.is_none());
        assert_eq!(state.system_fallback_isp, 0);
        assert!(!state.cooldowns.contains_key("eu6-aiu.nova-app.eu"));
    }

    #[test]
    fn in_flight_relay_success_does_not_overwrite_fresh_direct_recovery() {
        let mut state = empty_route_state();
        let t0 = Instant::now();
        let relay = RouteHop::relay_via("ru2.relay-aiu.nova-app.eu", "eu4-aiu.nova-app.eu", 443);
        let plan_epoch = state.route_epoch;
        assert!(record_route_success_in_with_epoch(&mut state, &relay, t0, plan_epoch, 0.5));
        assert!(state.pinned_via_relay);

        // Background recovery promotes direct EU while the relay request was still in flight.
        assert!(apply_direct_recovery_in(&mut state, "eu16-aiu.nova-app.eu", 8443, false));
        assert_eq!(state.route_epoch, plan_epoch + 1);

        // Stale in-flight relay success completes later: must NOT revert pin to relay.
        assert!(!record_route_success_in_with_epoch(
            &mut state,
            &relay,
            t0 + Duration::from_secs(2),
            plan_epoch,
            0.5
        ));
        assert_eq!(state.pinned.as_deref(), Some("eu16-aiu.nova-app.eu"));
        assert_eq!(state.pinned_port, Some(8443));
        assert!(!state.pinned_via_relay);
        assert!(state.pinned_relay.is_none());
    }

    #[test]
    fn bg_direct_recovery_skips_cooled_down_nodes_and_includes_alt_ports() {
        let mut state = empty_route_state();
        let now = Instant::now();
        state.cached_nodes = vec![
            "eu1-aiu.nova-app.eu".into(),
            "eu2-aiu.nova-app.eu".into(),
            "eu3-aiu.nova-app.eu".into(),
        ];
        state
            .cached_node_ports
            .insert("eu2-aiu.nova-app.eu".into(), vec![8443, 443]);
        // eu1 is shedding / cooled down and must never reclaim the pin via a bare TLS check.
        state
            .cooldowns
            .insert("eu1-aiu.nova-app.eu".into(), now + Duration::from_secs(60));

        let hops = build_bg_direct_recovery_hops(&state, now, || 0.5);
        assert!(hops.iter().all(|h| !h.via_relay));
        assert!(hops.iter().all(|h| h.tls_sni != "eu1-aiu.nova-app.eu"));
        assert!(hops.iter().any(|h| h.tls_sni == "eu2-aiu.nova-app.eu" && h.port == 8443));
        assert!(hops.iter().any(|h| h.tls_sni == "eu2-aiu.nova-app.eu" && h.port == 443));
        assert!(hops.iter().any(|h| h.tls_sni == "eu3-aiu.nova-app.eu" && h.port == 443));
        assert!(hops.iter().any(|h| h.tls_sni == "eu3-aiu.nova-app.eu" && h.port == 8443));
    }

    #[test]
    fn direct_recheck_backoff_grows_with_jitter_and_resets_on_recovery() {
        assert_eq!(next_direct_recheck_delay(0, 0.5), Duration::from_secs(90));
        assert_eq!(next_direct_recheck_delay(0, 0.0), Duration::from_millis(67_500));
        assert_eq!(next_direct_recheck_delay(0, 1.0), Duration::from_millis(112_500));
        assert_eq!(next_direct_recheck_delay(1, 0.5), Duration::from_secs(150));
        assert_eq!(next_direct_recheck_delay(99, 0.5), Duration::from_secs(480));

        let mut state = empty_route_state();
        state.pinned = Some("eu4-aiu.nova-app.eu".into());
        state.pinned_via_relay = true;
        let t0 = Instant::now();
        record_direct_probe_failure_in(&mut state, t0, 0.5);
        assert_eq!(state.direct_probe_failures, 1);
        assert_eq!(state.direct_recheck_at, Some(t0 + Duration::from_secs(150)));
        assert!(apply_direct_recovery_in(&mut state, "eu6-aiu.nova-app.eu", 443, false));
        assert_eq!(state.direct_probe_failures, 0);
        assert!(state.direct_recheck_at.is_none());
    }

    #[test]
    fn race_prefers_direct_eu_when_pinned_relay_fails() {
        let hops = vec![
            RouteHop::relay_via("ru1.relay-aiu.nova-app.eu", "eu4-aiu.nova-app.eu", 443),
            RouteHop::direct("eu6-aiu.nova-app.eu", 443),
            RouteHop::relay_via("ru2.relay-aiu.nova-app.eu", "eu7-aiu.nova-app.eu", 443),
        ];
        let (idx, status, _) = race_gateway_pass_with_relay_delay(
            &hops,
            0,
            Duration::from_secs(5),
            Duration::from_millis(20),
            Duration::from_millis(5),
            Duration::from_millis(250),
            Arc::new(|hop: &RouteHop, _, _| {
                if hop.via_relay && hop.connect_host == "ru1.relay-aiu.nova-app.eu" {
                    Err(io::Error::new(io::ErrorKind::ConnectionReset, "primary relay down"))
                } else if hop.via_relay {
                    Ok(())
                } else {
                    std::thread::sleep(Duration::from_millis(80));
                    Ok(())
                }
            }),
            |_, _, _| Ok(200u16),
            |&s| s,
        )
        .unwrap();
        assert_eq!(idx, 1, "must prefer reachable direct EU over backup relay when pinned relay fails");
        assert_eq!(status, 200);
    }

    #[test]
    fn newly_discovered_eu_node_expedites_direct_recheck_when_pinned_via_relay() {
        let mut state = empty_route_state();
        let now = Instant::now();
        state.pinned = Some("eu4-aiu.nova-app.eu".into());
        state.pinned_via_relay = true;
        state.cached_nodes = vec!["eu4-aiu.nova-app.eu".into()];
        state.direct_probe_failures = 4;
        state.direct_recheck_at = Some(now + Duration::from_secs(400));

        let parsed = ParsedRoutes {
            nodes: vec!["eu4-aiu.nova-app.eu".into(), "eu16-aiu.nova-app.eu".into()],
            node_ports: HashMap::new(),
            relays: vec!["ru1.relay-aiu.nova-app.eu".into()],
            ttl: Duration::from_secs(60),
        };
        let saved = apply_discovered_directory(&mut state, Some(parsed), None, None, now);
        assert!(saved.is_some());
        assert_eq!(state.direct_probe_failures, 0);
        let recheck = state.direct_recheck_at.expect("must keep recheck scheduled");
        assert!(
            recheck <= now + Duration::from_secs(31),
            "expected expedited recheck within 30s, got {:?}",
            recheck.duration_since(now)
        );
    }

    #[test]
    fn race_prefers_reachable_direct_eu_over_faster_relay() {
        let hops = vec![
            RouteHop::direct("eu1-aiu.nova-app.eu", 443),
            RouteHop::direct("eu6-aiu.nova-app.eu", 443),
            RouteHop::relay_via("ru1.relay-aiu.nova-app.eu", "eu4-aiu.nova-app.eu", 443),
        ];
        let (idx, status, _) = race_gateway_pass_with_relay_delay(
            &hops,
            0,
            Duration::from_secs(5),
            Duration::from_millis(20),
            Duration::from_millis(5),
            Duration::from_millis(250),
            Arc::new(|hop: &RouteHop, _, _| {
                if hop.tls_sni == "eu1-aiu.nova-app.eu" {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "blocked"))
                } else if hop.via_relay {
                    // Relay would be instant if launched concurrently.
                    Ok(())
                } else {
                    // Direct EU responds slower than relay, yet within the grace window.
                    std::thread::sleep(Duration::from_millis(80));
                    Ok(())
                }
            }),
            |_, _, _| Ok(200u16),
            |&s| s,
        )
        .unwrap();
        assert_eq!(idx, 1, "must prefer reachable direct EU over relay");
        assert_eq!(status, 200);
    }

    #[test]
    fn race_falls_back_to_relay_immediately_when_all_direct_fail() {
        let hops = vec![
            RouteHop::direct("eu1-aiu.nova-app.eu", 443),
            RouteHop::relay_via("ru2.relay-aiu.nova-app.eu", "eu4-aiu.nova-app.eu", 443),
        ];
        let started = Instant::now();
        let (idx, status, _) = race_gateway_pass_with_relay_delay(
            &hops,
            0,
            Duration::from_secs(5),
            Duration::from_millis(20),
            Duration::from_millis(5),
            Duration::from_secs(5),
            Arc::new(|hop: &RouteHop, _, _| {
                if hop.via_relay {
                    Ok(())
                } else {
                    Err(io::Error::new(io::ErrorKind::ConnectionRefused, "blocked"))
                }
            }),
            |_, _, _| Ok(200u16),
            |&s| s,
        )
        .unwrap();
        assert_eq!(idx, 1);
        assert_eq!(status, 200);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "must wake relay immediately after all direct hops fail, took {:?}",
            started.elapsed()
        );
    }
}
