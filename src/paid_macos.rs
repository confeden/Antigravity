//! Opt-in Antigravity CLI launch. No shell wrappers, global proxy or persistent port.
//! The child inherits a network restriction. Only the parent opens PAID tunnels.
use crate::paid::{self, PaidApp};
use crate::patch_binary::{self, FileState};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::Duration;

pub(crate) const LAUNCH_FLAG: &str = "--paid-launch";
const SANDBOX: &str = "/usr/bin/sandbox-exec";

pub(crate) fn launch_command(exe: &Path) -> String {
    format!(
        "{} {LAUNCH_FLAG} {} --",
        crate::elevate::shell_quote(&exe.to_string_lossy()),
        PaidApp::AntigravityCli.id()
    )
}

pub(crate) fn run() -> i32 {
    let mut args = std::env::args_os().skip(2).peekable();
    if args.next().as_deref() != Some(PaidApp::AntigravityCli.id().as_ref()) {
        eprintln!("На macOS для PAID используйте {LAUNCH_FLAG} antigravity-cli -- [аргументы agy]");
        return 2;
    }
    args.next_if(|arg| arg == "--");
    let args: Vec<_> = args.collect();
    if requests_shared_server(&args) {
        eprintln!("PAID запускает отдельный сеанс agy. Общий сервер не поддерживается.");
        return 2;
    }
    match launch(args) {
        Ok(status) => status,
        Err(error) => {
            eprintln!("Antigravity CLI · PAID: {error}");
            1
        }
    }
}

fn requests_shared_server(args: &[OsString]) -> bool {
    args.first().is_some_and(|arg| arg == "server")
        || args.iter().take_while(|arg| *arg != "--").any(|arg| {
            let flag = arg.as_encoded_bytes();
            flag == b"--server"
                || flag.starts_with(b"--server=")
                || flag.starts_with(b"--no-server=")
        })
}

fn agy_target() -> Result<(PathBuf, Vec<(String, String)>), String> {
    let install = crate::ops::collect_install_rows_fast()
        .into_iter()
        .find(|row| row.label == PaidApp::AntigravityCli.label())
        .and_then(|row| row.path)
        .or_else(crate::find_agy_dir)
        .filter(|dir| dir.is_absolute())
        .ok_or("Не найден agy. Укажите путь к Antigravity CLI в «Интеграции».")?;
    let entry = install.join("agy");
    entry.canonicalize().map_err(|e| format!("agy: {e}"))?;
    let (exe, wrapper_env) = patch_binary::resolve_cli_wrapper_with_env(&entry);
    let mut magic = [0; 4];
    if !exe.is_file()
        || fs::File::open(&exe)
            .and_then(|mut file| file.read_exact(&mut magic))
            .is_err()
        || !crate::macos::is_macho(&magic)
    {
        return Err("Нужен нативный исполняемый файл agy для macOS.".into());
    }
    match patch_binary::inspect_file(&exe) {
        FileState::Patched => {}
        FileState::Unreadable(error) => return Err(error),
        FileState::Unpatched => {
            return Err("Сначала примените патч Antigravity CLI в «Интеграции».".into());
        }
        FileState::SignatureMissing => return Err("Эта версия agy не распознана.".into()),
    }
    match patch_binary::inspect_proxy_var(&exe) {
        FileState::Patched => Ok((exe, wrapper_env)),
        FileState::Unreadable(error) => Err(error),
        FileState::Unpatched => Err(
            "В «Интеграции» отмените старый патч Antigravity CLI и примените его заново.".into(),
        ),
        FileState::SignatureMissing => Err("Версия agy без поддержки прокси сессии.".into()),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn agy_path() -> Result<PathBuf, String> {
    agy_target().map(|(exe, _)| exe)
}

fn launch(args: Vec<OsString>) -> Result<i32, String> {
    if !paid::Device::exists() {
        return Err("Подключите устройство к PAID в настройках AI Unlocker.".into());
    }
    if !Path::new(SANDBOX).is_file() {
        return Err("В этой версии macOS недоступна сетевая изоляция. Запуск отменён.".into());
    }
    if crate::endpoint::foreign_proxy(&crate::proxy::proxy_url()).is_some() {
        return Err(
            "Обнаружен сторонний HTTPS-прокси. Настройки не изменены, запуск отменён.".into(),
        );
    }
    let (exe, wrapper_env) = agy_target()?;
    // A cached license is for display only. Never start the CLI on a stale grant.
    paid::require_paid()?;
    let session =
        Session::bind().map_err(|e| format!("Не удалось открыть локальный прокси: {e}"))?;
    let mut command = session
        .agy_command(&exe, &crate::dns_forwarder::log_dir())
        .map_err(|e| format!("Не удалось подготовить изоляцию: {e}"))?;
    for (k, v) in wrapper_env {
        if k.starts_with("AGY_") && k != crate::endpoint::PROXY_ENV_VAR {
            command.env(k, v);
        }
    }
    let mut child = command
        .args(args)
        .spawn()
        .map_err(|e| format!("Не удалось запустить agy в изоляции: {e}"))?;
    session.wait(&mut child).map_err(|error| {
        // The relay cannot continue. Do not retry the launch without the sandbox.
        if child.kill().is_ok() {
            let _ = child.wait();
        }
        format!("Сеанс прерван: {error}")
    })
}

struct Session {
    listener: TcpListener,
    url: String,
    authorization: Arc<str>,
}

fn sandbox_profile(port: u16) -> String {
    // Allow loopback TCP so agy's embedded local server (and OAuth callbacks)
    // can bind and connect to 127.0.0.1:0 even with --no-server, while keeping
    // external TCP, all UDP, and the local FREE relay ports blocked.
    // Seatbelt evaluates rules last-match-wins, so allow the session port last.
    let mut profile = String::from(
        "(version 1)\n\
         (allow default)\n\
         (deny network*)\n\
         (allow network-bind (local tcp \"localhost:*\"))\n\
         (allow network-inbound (local tcp \"localhost:*\"))\n\
         (allow network-outbound (remote tcp \"localhost:*\"))\n",
    );
    for free_port in std::iter::once(crate::proxy::DEFAULT_PORT)
        .chain(crate::proxy::FALLBACK_PORTS.iter().copied())
    {
        if free_port != port {
            profile.push_str(&format!(
                "(deny network-outbound (remote tcp \"localhost:{free_port}\"))\n"
            ));
        }
    }
    profile.push_str(&format!(
        "(allow network-outbound (remote tcp \"localhost:{port}\"))\n\
         (deny file-read* file-write* (subpath (param \"PRIVATE_DIR\")))"
    ));
    profile
}

impl Session {
    fn bind() -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let mut bytes = [0u8; 32];
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut bytes)
            .map_err(|_| io::Error::other("не удалось создать пароль сеанса"))?;
        let login = format!("agy:{}", hex::encode(bytes));
        Ok(Self {
            listener,
            url: format!("http://{login}@127.0.0.1:{port}"),
            authorization: format!("Basic {}", crate::upstream::basic(&login)).into(),
        })
    }

    fn agy_command(&self, exe: &Path, private_dir: &Path) -> io::Result<Command> {
        // agy 1.6 can attach to a server started outside this session.
        let mut command = self.command(exe, private_dir)?;
        command.arg("--no-server");
        Ok(command)
    }

    fn command(&self, exe: &Path, private_dir: &Path) -> io::Result<Command> {
        let port = self.listener.local_addr()?.port();
        // Only a kernel-assigned port enters the profile. Pass the canonical
        // directory as data so quotes and parentheses in a home path are safe.
        let profile = sandbox_profile(port);
        let mut private = OsString::from("PRIVATE_DIR=");
        private.push(private_dir.canonicalize()?);
        let mut command = Command::new(SANDBOX);
        command
            .arg("-D")
            .arg(private)
            .arg("-p")
            .arg(profile)
            .arg(exe);
        for name in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "NO_PROXY",
            "no_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            command.env_remove(name);
        }
        command.env(crate::endpoint::PROXY_ENV_VAR, &self.url);
        Ok(command)
    }

    fn wait(self, child: &mut Child) -> io::Result<i32> {
        // Client threads hold only weak references. Dropping the owner revokes
        // pending handshakes and the existing PAID pump checks live tunnels.
        let owner = Arc::new(());
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)));
            }
            match self.listener.accept() {
                Ok((client, _)) => {
                    if Arc::weak_count(&owner) >= 64 {
                        continue;
                    }
                    let authorization = self.authorization.clone();
                    let alive = Arc::downgrade(&owner);
                    thread::Builder::new()
                        .name("agy-paid".into())
                        .spawn(move || {
                            if let Err(error) = serve(client, &authorization, alive) {
                                if !matches!(
                                    error.kind(),
                                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                                ) {
                                    eprintln!("Antigravity CLI · PAID: {error}");
                                }
                            }
                        })?;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

fn serve(mut client: TcpStream, authorization: &str, alive: Weak<()>) -> io::Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    client.set_write_timeout(Some(Duration::from_secs(10)))?;
    let Some(host) = crate::proxy::read_agy_connect(&mut client, authorization) else {
        return client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
    };
    if alive.strong_count() == 0 {
        return Ok(());
    }
    client.set_read_timeout(None)?;
    // No direct exceptions, HTTP forwarding or FREE fallback on this listener.
    if let Err(error) = paid::serve(client.try_clone()?, &host, 443, None, || {
        alive.strong_count() != 0
    }) {
        crate::proxy::log_paid_error(&error);
        client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, UdpSocket};
    use std::time::Instant;

    #[test]
    fn shared_server_cannot_replace_the_isolated_session() {
        for flag in ["server", "--server", "--server=true", "--no-server=false"] {
            assert!(requests_shared_server(&[flag.into()]));
        }
        assert!(!requests_shared_server(&["-p".into(), "server".into()]));
        assert!(!requests_shared_server(&["--".into(), "--server".into()]));
    }

    #[test]
    fn terminal_command_quotes_the_app_and_forwards_argv() {
        let exe = Path::new("/Users/O'Brien/AI Unlocker.app/Contents/MacOS/ag_unlocker");
        let shown = launch_command(exe);
        assert_eq!(
            shown,
            r#"'/Users/O'\''Brien/AI Unlocker.app/Contents/MacOS/ag_unlocker' --paid-launch antigravity-cli --"#
        );
    }

    #[test]
    fn sandbox_profile_allows_loopback_tcp_and_blocks_free_proxy_and_external() {
        let profile = sandbox_profile(54321);
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(allow network-bind (local tcp \"localhost:*\"))"));
        assert!(profile.contains("(allow network-inbound (local tcp \"localhost:*\"))"));
        assert!(profile.contains("(allow network-outbound (remote tcp \"localhost:*\"))"));
        assert!(profile.contains("(deny file-read* file-write* (subpath (param \"PRIVATE_DIR\")))"));
        let allow_line = "(allow network-outbound (remote tcp \"localhost:54321\"))";
        let allow_pos = profile.find(allow_line).expect("session port must be allowed");
        for free_port in std::iter::once(crate::proxy::DEFAULT_PORT)
            .chain(crate::proxy::FALLBACK_PORTS.iter().copied())
        {
            let deny_line = format!("(deny network-outbound (remote tcp \"localhost:{free_port}\"))");
            let deny_pos = profile
                .find(&deny_line)
                .unwrap_or_else(|| panic!("FREE port {free_port} must be denied"));
            assert!(
                deny_pos < allow_pos,
                "FREE port {free_port} deny must precede session port allow"
            );
        }

        let default_port = crate::proxy::DEFAULT_PORT;
        let same_port_profile = sandbox_profile(default_port);
        assert!(!same_port_profile.contains(&format!(
            "(deny network-outbound (remote tcp \"localhost:{default_port}\"))"
        )));
        assert!(same_port_profile.contains(&format!(
            "(allow network-outbound (remote tcp \"localhost:{default_port}\"))"
        )));
    }

    #[test]
    fn session_authorization_is_unique_and_not_a_command_argument() {
        let a = Session::bind().unwrap();
        let b = Session::bind().unwrap();
        assert!(a.authorization != b.authorization);
        let cmd = a
            .command(Path::new("/usr/bin/true"), &std::env::temp_dir())
            .unwrap();
        assert_eq!(cmd.get_program(), SANDBOX);
        assert!(cmd
            .get_args()
            .all(|arg| !arg.to_string_lossy().contains(&a.url)));
    }

    fn accept_fixture(session: &Session) -> TcpStream {
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            match session.listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    return socket;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("no sandbox connection: {e}"),
            }
        }
    }

    #[test]
    #[ignore = "requires the disposable patched CLI from tests/macos_agy.sh"]
    fn native_agy_uses_the_authenticated_session() {
        let Some(fixture) = std::env::var_os("AIU_MACOS_AGY_FIXTURE") else {
            eprintln!("Run tests/macos_agy.sh to supply the pinned CLI.");
            return;
        };
        let exe = agy_path().unwrap();
        assert_eq!(exe, fs::canonicalize(fixture).unwrap());
        assert!(!paid::Device::exists());
        let session = Session::bind().unwrap();
        let private = crate::dns_forwarder::log_dir();
        fs::create_dir_all(&private).unwrap();
        let mut version = session.agy_command(&exe, &private).unwrap();
        version.arg("--version");
        let output = crate::utils::bounded_output(&mut version, Duration::from_secs(10)).unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("1.6.0"));

        // agy update needs no account. Stop at the CONNECT header, before
        // reaching the updater or opening a real PAID tunnel.
        let mut cmd = session.agy_command(&exe, &private).unwrap();
        cmd.arg("update");
        let server = thread::spawn(move || {
            let mut socket = accept_fixture(&session);
            let target = crate::proxy::authenticated_connect(&mut socket, &session.authorization);
            socket
                .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                .unwrap();
            assert!(
                matches!(target, Some((_, 443))),
                "agy did not authenticate CONNECT"
            );
        });
        let result = crate::utils::bounded_output(&mut cmd, Duration::from_secs(16));
        server.join().unwrap();
        result.expect("agy did not exit after the mock proxy denied its update");
        println!("Native agy authenticated CONNECT observed");

        // Use the production listener in this same empty, isolated HOME. The
        // valid request reaches Device::load and cannot contact a gateway.
        assert!(!paid::Device::exists());
        let session = Session::bind().unwrap();
        let address = session.listener.local_addr().unwrap();
        let mut cmd = session
            .command(Path::new("/usr/bin/python3"), &private)
            .unwrap();
        let mut child = cmd
            .args([
                "-I",
                "-c",
                include_str!("../tests/macos_sandbox.py"),
                "--no-device",
            ])
            .spawn()
            .unwrap();
        assert_eq!(session.wait(&mut child).unwrap(), 23);
        assert_eq!(
            TcpStream::connect_timeout(&address, Duration::from_secs(2))
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionRefused,
        );
        assert!(!paid::Device::exists());
        println!("Session rejected invalid requests and closed its listener");
    }

    #[test]
    #[ignore = "requires macOS sandbox-exec and Xcode Python"]
    fn sandbox_restricts_sockets_and_private_files_even_after_relay_loss() {
        let private = std::env::temp_dir().join(format!("AIU (private) {}", paid::next_conn_id()));
        fs::create_dir(&private).unwrap();
        let identity = private.join("paid-device.json");
        fs::write(&identity, b"fixture").unwrap();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let udp6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let session = Session::bind().unwrap();
        let session_port = session.listener.local_addr().unwrap().port();
        let denied_free_port = if session_port == crate::proxy::DEFAULT_PORT {
            crate::proxy::FALLBACK_PORTS[0]
        } else {
            crate::proxy::DEFAULT_PORT
        };
        let mut cmd = session
            .command(Path::new("/usr/bin/python3"), &private)
            .unwrap();
        cmd.args(["-I", "-c", include_str!("../tests/macos_sandbox.py")])
            .arg(denied_free_port.to_string())
            .arg(udp.local_addr().unwrap().port().to_string())
            .arg(udp6.local_addr().unwrap().port().to_string())
            .arg(&identity);

        let server = thread::spawn(move || {
            let mut socket = accept_fixture(&session);
            let host = crate::proxy::read_agy_connect(&mut socket, &session.authorization);
            assert_eq!(host.as_deref(), Some("cloudcode-pa.googleapis.com"));
            drop(session);
            socket.write_all(crate::proxy::RESP_ESTABLISHED).unwrap();
        });
        let result = crate::utils::bounded_output(&mut cmd, Duration::from_secs(20)).unwrap();
        let unchanged = fs::read(&identity).unwrap() == b"fixture";
        fs::remove_dir_all(&private).unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, b"isolated\n");
        assert!(unchanged);
        server.join().unwrap();
    }
}
