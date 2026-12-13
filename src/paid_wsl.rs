//! WSL interop. The CLI PAID route and optional Gemini FREE route share only framing.

#[cfg(any(windows, target_os = "linux"))]
#[path = "gemini_wsl.rs"]
pub(crate) mod gemini;

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

pub const WSL_BRIDGE_FLAG: &str = "--wsl-paid-bridge";
const WSL_CLI_MARK: &str = "#!/bin/sh\n# AI Unlocker WSL PAID CLI\n";
const CLI_BACKUP: &str = ".agy-agunlocker-original";

#[cfg(windows)]
const LAUNCHER_PY: &str = include_str!("wsl_paid_launcher.py");
#[cfg(windows)]
const INNER_PY: &str = include_str!("wsl_paid_inner.py");

const KIND_OPEN: u8 = 1;
const KIND_DATA: u8 = 2;
const KIND_EOF: u8 = 3;
const KIND_CLOSE: u8 = 4;
const MAX_FRAME: usize = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WslAgyInstall {
    pub distro: String,
    pub linux_user: String,
    pub linux_dir: String,
    pub unc_dir: PathBuf,
    #[serde(default)]
    pub wrapped: bool,
}

/// Decodes UTF-16LE output from `wsl.exe --list --quiet` into non-empty distro names.
pub(crate) fn decode_wsl_utf16(bytes: &[u8]) -> Vec<String> {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let text = String::from_utf16_lossy(&units);
    text.lines()
        .map(|line| line.trim_matches(|c: char| c == '\u{feff}' || c == '\0' || c.is_whitespace()))
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

pub(crate) fn is_wsl_path(path: &Path) -> bool {
    parse_wsl_unc(path).is_some()
}

/// Parses `\\wsl.localhost\<distro>\...` or `\\wsl$\<distro>\...` into `(distro, "/...")`.
pub(crate) fn parse_wsl_unc(path: &Path) -> Option<(String, String)> {
    let raw = path.to_string_lossy();
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\"))?;
    let rest = stripped
        .strip_prefix("wsl.localhost\\")
        .or_else(|| stripped.strip_prefix("wsl$\\"))?;
    let mut parts = rest.splitn(2, '\\');
    let distro = parts.next()?.trim();
    if distro.is_empty() {
        return None;
    }
    let tail = parts.next().unwrap_or("");
    let linux = if tail.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", tail.replace('\\', "/").trim_start_matches('/'))
    };
    Some((distro.to_string(), linux))
}

/// Converts a Windows drive path (`C:\Users\...`) to `/mnt/c/Users/...`.
pub(crate) fn windows_path_to_wsl_mnt(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = trimmed[3..].replace('\\', "/");
        Some(format!("/mnt/{drive}/{rest}"))
    } else {
        None
    }
}

pub(crate) fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn read_frame(reader: &mut impl Read) -> io::Result<Option<(u32, u8, Vec<u8>)>> {
    let mut hdr = [0u8; 9];
    match reader.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let conn_id = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let kind = hdr[4];
    let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WSL bridge frame too large",
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload)?;
    }
    Ok(Some((conn_id, kind, payload)))
}

fn write_frame<W: Write>(writer: &Arc<Mutex<W>>, conn_id: u32, kind: u8, payload: &[u8]) -> io::Result<()> {
    let mut hdr = [0u8; 9];
    hdr[0..4].copy_from_slice(&conn_id.to_be_bytes());
    hdr[4] = kind;
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    hdr[5..9].copy_from_slice(&len.to_be_bytes());
    let mut guard = writer
        .lock()
        .map_err(|_| io::Error::other("bridge writer poisoned"))?;
    guard.write_all(&hdr)?;
    if !payload.is_empty() {
        guard.write_all(payload)?;
    }
    guard.flush()
}

enum OutMsg {
    Data(Vec<u8>),
    Eof,
}

struct ConnHandle {
    tx: mpsc::SyncSender<OutMsg>,
    stream: TcpStream,
}

/// Runs the binary mux bridge over `reader`/`writer`, forwarding connections to `target`.
pub(crate) fn run_bridge_over<R: Read, W: Write + Send + 'static>(
    reader: R,
    writer: W,
    target: SocketAddr,
) -> io::Result<()> {
    run_bridge_with(reader, writer, |_| {
        TcpStream::connect_timeout(&target, Duration::from_secs(3))
    })
}

fn run_bridge_with<R: Read, W: Write + Send + 'static>(
    mut reader: R,
    writer: W,
    open: impl Fn(&[u8]) -> io::Result<TcpStream>,
) -> io::Result<()> {
    let writer = Arc::new(Mutex::new(writer));
    let conns: Arc<Mutex<HashMap<u32, ConnHandle>>> = Arc::new(Mutex::new(HashMap::new()));

    while let Some((conn_id, kind, payload)) = read_frame(&mut reader)? {
        match kind {
            KIND_OPEN => {
                let Ok(stream) = open(&payload) else {
                    let _ = write_frame(&writer, conn_id, KIND_CLOSE, &[]);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let Ok(mut read_stream) = stream.try_clone() else {
                    let _ = write_frame(&writer, conn_id, KIND_CLOSE, &[]);
                    continue;
                };
                let Ok(mut write_stream) = stream.try_clone() else {
                    let _ = write_frame(&writer, conn_id, KIND_CLOSE, &[]);
                    continue;
                };
                let (tx, rx) = mpsc::sync_channel::<OutMsg>(64);
                {
                    let mut map = conns.lock().unwrap_or_else(|e| e.into_inner());
                    map.insert(conn_id, ConnHandle { tx, stream });
                }

                // TCP writer thread
                let conns_w = Arc::clone(&conns);
                let writer_w = Arc::clone(&writer);
                thread::spawn(move || {
                    for msg in rx {
                        match msg {
                            OutMsg::Data(data) => {
                                if write_stream.write_all(&data).is_err() {
                                    let _ = write_frame(&writer_w, conn_id, KIND_CLOSE, &[]);
                                    conns_w.lock().unwrap_or_else(|e| e.into_inner()).remove(&conn_id);
                                    break;
                                }
                            }
                            OutMsg::Eof => {
                                let _ = write_stream.shutdown(Shutdown::Write);
                                break;
                            }
                        }
                    }
                });

                // TCP reader thread
                let conns_r = Arc::clone(&conns);
                let writer_r = Arc::clone(&writer);
                thread::spawn(move || {
                    let mut buf = [0u8; 32768];
                    loop {
                        match read_stream.read(&mut buf) {
                            Ok(0) => {
                                let _ = write_frame(&writer_r, conn_id, KIND_EOF, &[]);
                                break;
                            }
                            Ok(n) => {
                                if write_frame(&writer_r, conn_id, KIND_DATA, &buf[..n]).is_err() {
                                    break;
                                }
                            }
                            Err(_) => {
                                let _ = write_frame(&writer_r, conn_id, KIND_CLOSE, &[]);
                                conns_r.lock().unwrap_or_else(|e| e.into_inner()).remove(&conn_id);
                                break;
                            }
                        }
                    }
                });
            }
            KIND_DATA => {
                let tx = conns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&conn_id)
                    .map(|h| h.tx.clone());
                if let Some(tx) = tx {
                    if tx.send(OutMsg::Data(payload)).is_err() {
                        conns.lock().unwrap_or_else(|e| e.into_inner()).remove(&conn_id);
                    }
                }
            }
            KIND_EOF => {
                let tx = conns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&conn_id)
                    .map(|h| h.tx.clone());
                if let Some(tx) = tx {
                    let _ = tx.send(OutMsg::Eof);
                }
            }
            KIND_CLOSE => {
                if let Some(handle) = conns.lock().unwrap_or_else(|e| e.into_inner()).remove(&conn_id) {
                    let _ = handle.stream.shutdown(Shutdown::Both);
                }
            }
            _ => {}
        }
    }

    let mut map = conns.lock().unwrap_or_else(|e| e.into_inner());
    for (_, handle) in map.drain() {
        let _ = handle.stream.shutdown(Shutdown::Both);
    }
    Ok(())
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::process::{Command, Stdio};

    fn cache_path() -> PathBuf {
        crate::dns_forwarder::log_dir().join("wsl-agy-cache.json")
    }

    fn load_cache() -> Vec<WslAgyInstall> {
        fs::read(cache_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn save_cache(items: &[WslAgyInstall]) {
        let path = cache_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
        if let Ok(bytes) = serde_json::to_vec(items) {
            if fs::write(&tmp, bytes).is_ok() {
                if fs::rename(&tmp, &path).is_err() {
                    let _ = fs::remove_file(&tmp);
                }
            }
        }
    }

    fn wsl_exe() -> Option<PathBuf> {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let path = PathBuf::from(root).join("System32").join("wsl.exe");
        path.is_file().then_some(path)
    }

    pub fn wsl_available() -> bool {
        wsl_exe().is_some()
    }

    fn list_distros(running_only: bool) -> Vec<String> {
        let Some(exe) = wsl_exe() else {
            return Vec::new();
        };
        let mut cmd = Command::new(exe);
        cmd.arg("--list").arg("--quiet");
        if running_only {
            cmd.arg("--running");
        }
        cmd.stdin(Stdio::null());
        crate::utils::no_window(&mut cmd);
        let Some(out) = crate::utils::bounded_output(&mut cmd, Duration::from_secs(3)) else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        decode_wsl_utf16(&out.stdout)
    }

    fn distro_root(distro: &str) -> Option<PathBuf> {
        let primary = PathBuf::from(format!(r"\\wsl.localhost\{distro}"));
        if primary.is_dir() {
            return Some(primary);
        }
        let fallback = PathBuf::from(format!(r"\\wsl$\{distro}"));
        fallback.is_dir().then_some(fallback)
    }

    fn is_wsl_wrapper(path: &Path) -> bool {
        let mut buf = [0u8; WSL_CLI_MARK.len()];
        OpenOptions::new()
            .read(true)
            .open(path)
            .is_ok_and(|mut f| f.read_exact(&mut buf).is_ok() && buf == WSL_CLI_MARK.as_bytes())
    }

    pub fn native_cli(path: PathBuf) -> PathBuf {
        if is_wsl_path(&path) && is_wsl_wrapper(&path) {
            path.with_file_name(CLI_BACKUP)
        } else {
            path
        }
    }

    fn has_agy_in_dir(dir: &Path) -> bool {
        dir.join("agy").is_file() || dir.join(CLI_BACKUP).is_file()
    }

    fn scan_distro(distro: &str) -> Vec<WslAgyInstall> {
        let Some(root) = distro_root(distro) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        let home_dir = root.join("home");
        if let Ok(users) = fs::read_dir(&home_dir) {
            for entry in users.flatten() {
                if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                    continue;
                }
                let user = entry.file_name().to_string_lossy().to_string();
                let user_home = entry.path();
                for rel in [
                    ".local/bin",
                    ".agy/bin",
                    ".agy",
                    ".local/share/agy/bin",
                    ".gemini/bin",
                ] {
                    let unc_dir = rel.split('/').fold(user_home.clone(), |p, seg| p.join(seg));
                    if has_agy_in_dir(&unc_dir) {
                        let wrapped = is_wsl_wrapper(&unc_dir.join("agy"));
                        found.push(WslAgyInstall {
                            distro: distro.to_string(),
                            linux_user: user.clone(),
                            linux_dir: format!("/home/{user}/{rel}"),
                            unc_dir,
                            wrapped,
                        });
                    }
                }
            }
        }
        found
    }

    pub fn discover_installs_fast() -> Vec<WslAgyInstall> {
        if !wsl_available() {
            return Vec::new();
        }
        let running = list_distros(true);
        let mut cache = load_cache();
        if running.is_empty() && cache.is_empty() {
            return Vec::new();
        }
        let installed = list_distros(false);
        cache.retain(|item| installed.iter().any(|d| d == &item.distro));

        let mut result = Vec::new();
        for distro in &running {
            result.extend(scan_distro(distro));
        }
        for cached in &cache {
            if !running.iter().any(|d| d == &cached.distro) {
                result.push(cached.clone());
            }
        }

        // Update cache with fresh running-distro state.
        let mut new_cache = result.clone();
        new_cache.sort_by(|a, b| (&a.distro, &a.linux_dir).cmp(&(&b.distro, &b.linux_dir)));
        new_cache.dedup_by(|a, b| a.distro == b.distro && a.linux_dir == b.linux_dir);
        if new_cache != load_cache() {
            save_cache(&new_cache);
        }
        new_cache
    }

    pub fn scan_all_distros() -> Vec<WslAgyInstall> {
        if !wsl_available() {
            return Vec::new();
        }
        let installed = list_distros(false);
        let mut result = Vec::new();
        for distro in &installed {
            result.extend(scan_distro(distro));
        }
        result.sort_by(|a, b| (&a.distro, &a.linux_dir).cmp(&(&b.distro, &b.linux_dir)));
        result.dedup_by(|a, b| a.distro == b.distro && a.linux_dir == b.linux_dir);
        save_cache(&result);
        result
    }

    pub fn discover_status() -> (bool, Option<String>) {
        let installs = discover_installs_fast();
        if let Some(first) = installs.first() {
            (true, Some(format!("{}: {}", first.distro, first.linux_dir)))
        } else {
            (false, None)
        }
    }

    pub fn has_any_install() -> bool {
        !discover_installs_fast().is_empty() || !scan_all_distros().is_empty()
    }

    fn run_wsl_script(distro: &str, user: Option<&str>, script: &str, stdin_data: Option<&[u8]>) -> Result<(), String> {
        let exe = wsl_exe().ok_or("wsl.exe не найден")?;
        let mut cmd = Command::new(exe);
        cmd.arg("-d").arg(distro);
        if let Some(u) = user {
            cmd.arg("-u").arg(u);
        }
        cmd.args(["--", "/bin/sh", "-c", script]);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        crate::utils::no_window(&mut cmd);
        let mut child = cmd.spawn().map_err(|e| format!("WSL {distro}: {e}"))?;
        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(data)
                    .map_err(|e| format!("WSL {distro}: {e}"))?;
            }
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if status.success() {
                        return Ok(());
                    }
                    let mut err = String::new();
                    if let Some(mut stderr) = child.stderr.take() {
                        let _ = stderr.read_to_string(&mut err);
                    }
                    let msg = err.trim();
                    return Err(if msg.is_empty() {
                        format!("WSL {distro}: команда завершилась со статусом {status}")
                    } else {
                        format!("WSL {distro}: {msg}")
                    });
                }
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(format!("WSL {distro}: превышено время ожидания"));
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(format!("WSL {distro}: {e}")),
            }
        }
    }

    pub fn ensure_executable(path: &Path) -> Result<(), String> {
        let Some((distro, linux_path)) = parse_wsl_unc(path) else {
            return Ok(());
        };
        let cmd = format!("chmod 0755 {}", shell_single_quote(&linux_path));
        run_wsl_script(&distro, None, &cmd, None)
    }

    pub fn ensure_patched() -> Result<(), String> {
        let installs = {
            let fast = discover_installs_fast();
            if fast.is_empty() {
                scan_all_distros()
            } else {
                fast
            }
        };
        if installs.is_empty() {
            return Err("Antigravity CLI (WSL) не найден в дистрибутивах WSL.".into());
        }
        for inst in &installs {
            let before = crate::patch_binary::inspect_install(&inst.unc_dir);
            let unpatched = before
                .files
                .iter()
                .any(|(_, state)| *state == crate::patch_binary::FileState::Unpatched);
            if unpatched {
                let summary = crate::patch_binary::patch_all_binaries(&inst.unc_dir);
                let after = crate::patch_binary::inspect_install(&inst.unc_dir);
                if after
                    .files
                    .iter()
                    .any(|(_, state)| *state == crate::patch_binary::FileState::Unpatched)
                {
                    let detail = summary.last_error.unwrap_or_else(|| {
                        "не удалось применить патч к WSL-бинарнику agy".into()
                    });
                    return Err(format!("Antigravity CLI (WSL {}): {detail}", inst.distro));
                }
            }
            let real_bin = native_cli(inst.unc_dir.join("agy"));
            if real_bin.is_file() {
                let _ = crate::patch_binary::ensure_proxy_patch(&real_bin, false);
                ensure_executable(&real_bin)?;
            }
        }
        Ok(())
    }

    fn deploy_helper_scripts(distro: &str, user: &str) -> Result<(), String> {
        let launcher = LAUNCHER_PY.replace("\r\n", "\n");
        let inner = INNER_PY.replace("\r\n", "\n");
        run_wsl_script(
            distro,
            Some(user),
            "mkdir -p \"$HOME/.local/share/ai-unlocker\" && chmod 0700 \"$HOME/.local/share/ai-unlocker\" && cat > \"$HOME/.local/share/ai-unlocker/wsl_paid_launcher.py\" && chmod 0755 \"$HOME/.local/share/ai-unlocker/wsl_paid_launcher.py\"",
            Some(launcher.as_bytes()),
        )?;
        run_wsl_script(
            distro,
            Some(user),
            "cat > \"$HOME/.local/share/ai-unlocker/wsl_paid_inner.py\" && chmod 0755 \"$HOME/.local/share/ai-unlocker/wsl_paid_inner.py\"",
            Some(inner.as_bytes()),
        )?;
        Ok(())
    }

    pub fn enable_all() -> Result<(), String> {
        let mut installs = discover_installs_fast();
        if installs.is_empty() {
            installs = scan_all_distros();
        }
        if installs.is_empty() {
            return Err("Antigravity CLI (WSL) не найден в дистрибутивах WSL.".into());
        }
        let installed = crate::background::installed_exe();
        let win_exe = if installed.is_file() {
            installed
        } else {
            std::env::current_exe().map_err(|e| e.to_string())?
        };
        let win_exe_wsl = windows_path_to_wsl_mnt(&win_exe)
            .ok_or("Не удалось преобразовать путь AI Unlocker для WSL.")?;

        for inst in &mut installs {
            let expected_prefix = format!("/home/{}/", inst.linux_user);
            if !inst.linux_dir.starts_with(&expected_prefix) {
                return Err(
                    "Для переключения режима agy в WSL нужна установка CLI в домашнем каталоге пользователя."
                        .into(),
                );
            }
            deploy_helper_scripts(&inst.distro, &inst.linux_user)?;
            let agy_q = shell_single_quote(&format!("{}/agy", inst.linux_dir));
            let bak_q = shell_single_quote(&format!("{}/{CLI_BACKUP}", inst.linux_dir));
            let tmp_q = shell_single_quote(&format!(
                "{}/agy.aglaunch-{}",
                inst.linux_dir,
                crate::paid::next_conn_id()
            ));
            let win_exe_q = shell_single_quote(&win_exe_wsl);
            let wrapper = format!(
                "{WSL_CLI_MARK}DIR=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\n\
                 exec /usr/bin/python3 \"$HOME/.local/share/ai-unlocker/wsl_paid_launcher.py\" {win_exe_q} \"$DIR/{CLI_BACKUP}\" \"$0\" -- \"$@\"\n"
            );
            let script = format!(
                "if [ ! -e {bak_q} ]; then (ln -f {agy_q} {bak_q} 2>/dev/null || cp -p {agy_q} {bak_q}); fi && \
                 cat > {tmp_q} && chmod 0755 {tmp_q} && mv -f {tmp_q} {agy_q}"
            );
            run_wsl_script(
                &inst.distro,
                Some(&inst.linux_user),
                &script,
                Some(wrapper.as_bytes()),
            )?;
            inst.wrapped = true;
        }
        save_cache(&installs);
        Ok(())
    }

    pub fn disable_all() -> Result<(), String> {
        let mut installs = discover_installs_fast();
        for cached in load_cache() {
            if !installs
                .iter()
                .any(|item| item.distro == cached.distro && item.linux_dir == cached.linux_dir)
            {
                installs.push(cached);
            }
        }
        let installed_distros = list_distros(false);
        installs.retain(|item| installed_distros.iter().any(|d| d == &item.distro));

        for inst in &mut installs {
            let agy_unc = inst.unc_dir.join("agy");
            let bak_unc = inst.unc_dir.join(CLI_BACKUP);
            if is_wsl_wrapper(&agy_unc) && bak_unc.is_file() {
                let agy_q = shell_single_quote(&format!("{}/agy", inst.linux_dir));
                let bak_q = shell_single_quote(&format!("{}/{CLI_BACKUP}", inst.linux_dir));
                let script = format!("mv -f {bak_q} {agy_q} && chmod 0755 {agy_q}");
                run_wsl_script(&inst.distro, Some(&inst.linux_user), &script, None)?;
            }
            inst.wrapped = false;
        }
        save_cache(&installs);
        Ok(())
    }

    fn bridge_allowed() -> bool {
        let active = crate::paid::active_apps();
        active.contains(&crate::paid::PaidApp::AntigravityCliWsl)
            && crate::paid_windows::kill_switch_configured(&active)
    }

    pub fn run_bridge() -> i32 {
        let mut stdout = io::stdout();
        let active = crate::paid::active_apps();
        if !active.contains(&crate::paid::PaidApp::AntigravityCliWsl) {
            let _ = writeln!(
                stdout,
                "ERR:Режим PAID для Antigravity CLI (WSL) отключён в AI Unlocker."
            );
            let _ = stdout.flush();
            return 1;
        }
        if !crate::paid_windows::kill_switch_configured(&active) {
            let _ = writeln!(
                stdout,
                "ERR:Защита PAID на Windows не активна. Переключите режим в AI Unlocker."
            );
            let _ = stdout.flush();
            return 1;
        }
        let port = crate::proxy::paid_port();
        let target = SocketAddr::from(([127, 0, 0, 1], port));
        if TcpStream::connect_timeout(&target, Duration::from_secs(2)).is_err() {
            let _ = writeln!(
                stdout,
                "ERR:Локальный прокси PAID на Windows не запущен. Откройте AI Unlocker."
            );
            let _ = stdout.flush();
            return 1;
        }
        if writeln!(stdout, "READY").is_err() || stdout.flush().is_err() {
            return 1;
        }
        thread::spawn(|| loop {
            thread::sleep(Duration::from_secs(2));
            if !bridge_allowed() {
                std::process::exit(0);
            }
        });
        match run_bridge_over(io::stdin(), io::stdout(), target) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    }
}

#[cfg(windows)]
pub use win::{
    disable_all, discover_installs_fast, discover_status, enable_all, ensure_executable,
    ensure_patched, has_any_install, native_cli, run_bridge, scan_all_distros, wsl_available,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn wsl_paid_app_id_roundtrips() {
        assert_eq!(
            crate::paid::PaidApp::from_id("antigravity-cli-wsl"),
            Some(crate::paid::PaidApp::AntigravityCliWsl)
        );
        assert_eq!(
            crate::paid::PaidApp::AntigravityCliWsl.label(),
            "Antigravity CLI (WSL)"
        );
    }

    #[test]
    fn decode_wsl_utf16_handles_bom_and_crlf() {
        let raw = "\u{feff}Ubuntu-26.04\r\n\r\nUbuntu-22.04\r\n";
        let bytes: Vec<u8> = raw.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(
            decode_wsl_utf16(&bytes),
            vec!["Ubuntu-26.04".to_string(), "Ubuntu-22.04".to_string()]
        );
    }

    #[test]
    fn parse_wsl_unc_supports_both_prefixes() {
        assert_eq!(
            parse_wsl_unc(Path::new(r"\\wsl.localhost\Ubuntu-26.04\home\justin\.local\bin\agy")),
            Some((
                "Ubuntu-26.04".to_string(),
                "/home/justin/.local/bin/agy".to_string()
            ))
        );
        assert_eq!(
            parse_wsl_unc(Path::new(r"\\wsl$\Ubuntu-22.04\usr\local\bin\agy")),
            Some((
                "Ubuntu-22.04".to_string(),
                "/usr/local/bin/agy".to_string()
            ))
        );
        assert_eq!(parse_wsl_unc(Path::new(r"C:\Users\justin\agy.exe")), None);
    }

    #[test]
    fn windows_path_to_wsl_mnt_converts_drive_letters() {
        assert_eq!(
            windows_path_to_wsl_mnt(Path::new(r"C:\Users\Justin\AppData\Local\ag_unlocker.exe")),
            Some("/mnt/c/Users/Justin/AppData/Local/ag_unlocker.exe".to_string())
        );
        assert_eq!(
            windows_path_to_wsl_mnt(Path::new(r"\\?\D:\Documents\Coding\Unlocker\ag.exe")),
            Some("/mnt/d/Documents/Coding/Unlocker/ag.exe".to_string())
        );
    }

    #[test]
    fn mux_bridge_forwards_tcp_echo_roundtrip() {
        let srv = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = srv.local_addr().unwrap();
        thread::spawn(move || {
            let (mut sock, _) = srv.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).unwrap();
            sock.write_all(&buf[..n]).unwrap();
        });

        let mut input = Vec::new();
        let push = |buf: &mut Vec<u8>, conn_id: u32, kind: u8, payload: &[u8]| {
            buf.extend_from_slice(&conn_id.to_be_bytes());
            buf.push(kind);
            buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            buf.extend_from_slice(payload);
        };
        push(&mut input, 1, KIND_OPEN, &[]);
        push(&mut input, 1, KIND_DATA, b"hello-wsl");
        push(&mut input, 1, KIND_EOF, &[]);

        struct PipeWriter(mpsc::Sender<Vec<u8>>);
        impl Write for PipeWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.send(buf.to_vec()).map_err(|_| io::Error::other("closed"))?;
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        struct ChanReader {
            rx: mpsc::Receiver<Vec<u8>>,
            buf: Vec<u8>,
            pos: usize,
        }
        impl Read for ChanReader {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                while self.pos >= self.buf.len() {
                    match self.rx.recv() {
                        Ok(chunk) => {
                            self.buf = chunk;
                            self.pos = 0;
                        }
                        Err(_) => return Ok(0),
                    }
                }
                let n = (self.buf.len() - self.pos).min(out.len());
                out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        let (tx_in, rx_in) = mpsc::channel();
        let (tx_out, rx_out) = mpsc::channel();
        tx_in.send(input).unwrap();

        let reader = ChanReader {
            rx: rx_in,
            buf: Vec::new(),
            pos: 0,
        };
        let handle = thread::spawn(move || {
            run_bridge_over(reader, PipeWriter(tx_out), addr).unwrap();
        });

        let mut collected = Vec::new();
        let mut echoed = Vec::new();
        let mut saw_eof = false;
        while !saw_eof {
            let chunk = rx_out.recv_timeout(Duration::from_secs(3)).unwrap();
            collected.extend_from_slice(&chunk);
            let mut cursor = io::Cursor::new(collected.clone());
            let mut parsed_up_to = 0usize;
            while let Ok(Some((cid, kind, payload))) = read_frame(&mut cursor) {
                parsed_up_to = cursor.position() as usize;
                assert_eq!(cid, 1);
                if kind == KIND_DATA {
                    echoed.extend_from_slice(&payload);
                } else if kind == KIND_EOF {
                    saw_eof = true;
                }
            }
            if parsed_up_to > 0 {
                collected.drain(..parsed_up_to);
            }
        }
        drop(tx_in);
        handle.join().unwrap();
        assert_eq!(echoed, b"hello-wsl");
        assert!(saw_eof);
    }
}
