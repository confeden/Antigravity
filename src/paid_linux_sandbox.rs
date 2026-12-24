//! Linux PAID launch isolation. The sandbox has loopback and one PAID socket.

use crate::paid::PaidApp;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

pub(crate) const INNER_FLAG: &str = "--paid-linux-sandbox";
const SOCKET: &str = "/run/agunlocker-paid/proxy.sock";
const SESSION_BUS: &str = "/run/agunlocker-paid/session-bus";
const DISPLAY_SOCKET: &str = "/run/agunlocker-paid/wayland-0";
const BWRAP: &str = "/usr/bin/bwrap";
const DBUS_PROXY: &str = "/usr/bin/xdg-dbus-proxy";
const WAIT: Duration = Duration::from_millis(15);
const SYSTEM_MOUNTS: [&str; 7] = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt"];
const PRIVATE_MOUNTS: [&str; 6] = ["/proc", "/dev", "/sys", "/tmp", "/run", "/var/tmp"];

struct Session {
    dir: PathBuf,
    bus: Option<(UnixStream, Child)>,
}

impl Session {
    fn new() -> io::Result<Self> {
        let dir = crate::paid_linux::runtime_dir()?
            .join(format!("agunlocker-paid-{}", crate::paid::next_conn_id()));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self { dir, bus: None })
    }

    fn start_bus(&mut self) -> io::Result<PathBuf> {
        let path = self.dir.join("session-bus");
        let bus = crate::paid_linux::runtime_dir()?.join("bus");
        let address = format!("unix:path={}", bus.display());
        if !Path::new(DBUS_PROXY).is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Установите пакет xdg-dbus-proxy.",
            ));
        }
        let (mut readiness, peer) = UnixStream::pair()?;
        readiness.set_read_timeout(Some(Duration::from_secs(3)))?;
        let child = Command::new(DBUS_PROXY)
            .arg("--fd=0")
            .arg(address)
            .arg(&path)
            .args([
                "--filter",
                "--talk=org.freedesktop.secrets",
                "--talk=org.kde.kwalletd6",
            ])
            .stdin(Stdio::from(OwnedFd::from(peer)))
            .spawn()?;
        let outcome = readiness.read_exact(&mut [0]);
        self.bus = Some((readiness, child));
        outcome?;
        Ok(path)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some((lifetime, mut child)) = self.bus.take() {
            drop(lifetime);
            let _ = child.kill();
            let _ = child.wait();
        }
        for file in ["proxy.sock", "session-bus"] {
            let _ = fs::remove_file(self.dir.join(file));
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

fn is_socket(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket())
}

fn bind(command: &mut Command, source: &Path, dest: &Path, read_only: bool) {
    command
        .arg(if read_only { "--ro-bind" } else { "--bind" })
        .arg(source)
        .arg(dest);
}

fn sandbox_command(app: PaidApp, session: &mut Session, socket: &Path) -> io::Result<Command> {
    let mut command = Command::new(BWRAP);
    let home = fs::canonicalize(
        std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME is not set"))?,
    )?;
    let cwd = fs::canonicalize(std::env::current_dir()?)?;
    if !home.is_dir()
        || PRIVATE_MOUNTS
            .iter()
            .chain(&SYSTEM_MOUNTS)
            .any(|path| home.starts_with(path) || Path::new(path).starts_with(&home))
    {
        return Err(io::Error::other("Неверный домашний каталог."));
    }
    // Use an empty mount tree. In particular, the host's /run, /tmp, /proc,
    // D-Bus, DNS/Name Service Cache sockets and WSL interop are absent.
    command.args([
        "--unshare-user",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/var/tmp",
        "--perms",
        "0700",
        "--dir",
        "/run/agunlocker-paid",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/run/agunlocker-paid",
    ]);
    for path in SYSTEM_MOUNTS {
        let path = Path::new(path);
        if path.exists() {
            bind(&mut command, path, path, true);
        }
    }
    if !crate::paid_linux::is_cli(app) && Path::new("/dev/dri").exists() {
        command.args(["--dev-bind", "/dev/dri", "/dev/dri"]);
        for sys in ["/sys/dev/char", "/sys/devices", "/sys/class/drm", "/sys/bus/pci"] {
            let path = Path::new(sys);
            if path.exists() {
                bind(&mut command, path, path, true);
            }
        }
    }
    bind(&mut command, &home, &home, false);
    command.arg("--setenv").arg("HOME").arg(&home);
    let cwd = if cwd.starts_with(&home) {
        cwd
    } else if !crate::paid_linux::is_cli(app) {
        home.clone()
    } else if ["/mnt", "/media", "/srv", "/work"]
        .iter()
        .any(|root| cwd.starts_with(root) && cwd != Path::new(root))
    {
        bind(&mut command, &cwd, &cwd, false);
        cwd
    } else {
        return Err(io::Error::other(
            "Запустите CLI из домашнего каталога или примонтированного каталога проекта.",
        ));
    };
    command.arg("--chdir").arg(&cwd);
    let runtime = fs::canonicalize(crate::paid_linux::runtime_dir()?)?;
    for path in [runtime.clone(), crate::dns_forwarder::log_dir()] {
        let path = match fs::canonicalize(path) {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if home.starts_with(&path) || cwd.starts_with(&path) {
            return Err(io::Error::other(
                "Домашний каталог и каталог проекта должны находиться вне каталога данных или сессии AI Unlocker.",
            ));
        }
        if path.starts_with(&home)
            || path.starts_with(&cwd)
            || SYSTEM_MOUNTS.iter().any(|mount| path.starts_with(mount))
        {
            command.arg("--tmpfs").arg(path);
        }
    }
    if let Ok(env_conf) = crate::endpoint::environment_d_path() {
        if let Ok(env_conf) = fs::canonicalize(env_conf) {
            if env_conf.is_file() && (env_conf.starts_with(&home) || env_conf.starts_with(&cwd)) {
                bind(&mut command, Path::new("/dev/null"), &env_conf, true);
            }
        }
    }
    bind(&mut command, socket, Path::new(SOCKET), true);
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "DBUS_SYSTEM_BUS_ADDRESS",
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_DISPLAY",
        "WAYLAND_SOCKET",
        "SSH_AUTH_SOCK",
        "WSL_INTEROP",
        "PULSE_SERVER",
        "VSCODE_IPC_HOOK_CLI",
        "GIT_ASKPASS",
        "GTK_USE_PORTAL",
        "TMPDIR",
        crate::endpoint::PROXY_ENV_VAR,
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
    ] {
        command.args(["--unsetenv", key]);
    }
    if !crate::paid_linux::is_cli(app) {
        let display = std::env::var_os("WAYLAND_DISPLAY")
            .filter(|display| !display.is_empty())
            .ok_or_else(|| {
                io::Error::other("Для изолированного запуска через PAID нужна сессия Wayland (на X11 включите «Прямая сеть для инструментов PAID» в Настройках).")
            })?;
        let source = runtime.join(display);
        if !is_socket(&source) {
            return Err(io::Error::other("Сокет Wayland не найден."));
        }
        bind(&mut command, &source, Path::new(DISPLAY_SOCKET), true);
        command.args(["--setenv", "WAYLAND_DISPLAY", "wayland-0"]);
    }
    if is_socket(&runtime.join("bus")) {
        let bus = session.start_bus()?;
        bind(&mut command, &bus, Path::new(SESSION_BUS), true);
        command.args([
            "--setenv",
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/run/agunlocker-paid/session-bus",
        ]);
    }
    Ok(command)
}

pub(crate) fn launch(app: PaidApp, executable: &Path, args: Vec<OsString>) -> Result<i32, String> {
    launch_isolated(app, executable, args)
        .map_err(|error| format!("{}: изолированный запуск PAID — {error}", app.label()))
}

fn launch_isolated(app: PaidApp, executable: &Path, args: Vec<OsString>) -> io::Result<i32> {
    if !Path::new(BWRAP).is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Установите пакет bubblewrap.",
        ));
    }
    let mut session = Session::new()?;
    let socket = session.dir.join("proxy.sock");
    let listener = UnixListener::bind(&socket)?;
    listener.set_nonblocking(true)?;
    let mut command = sandbox_command(app, &mut session, &socket)?;
    let this_exe = fs::canonicalize(std::env::current_exe()?)?;
    // Support the portable executable regardless of the launcher's location.
    let inner = Path::new("/run/agunlocker-paid/unlocker");
    bind(&mut command, &this_exe, inner, true);
    let executable = fs::canonicalize(executable)?;
    let namespace = fs::read_link("/proc/self/ns/net")?;
    let mut child = command
        .arg("--")
        .arg(inner)
        .arg(INNER_FLAG)
        .arg(namespace)
        .arg(app.id())
        .arg(executable)
        .args(args)
        .spawn()?;
    let exit = serve_until_exit(&listener, &mut child);
    if exit.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    exit
}

fn serve_until_exit(listener: &UnixListener, child: &mut Child) -> io::Result<i32> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.code().unwrap_or(1));
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                thread::spawn(move || {
                    if let Err(error) = crate::proxy::serve_paid_linux(
                        &mut stream,
                        UnixStream::try_clone,
                        UnixStream::set_read_timeout,
                        UnixStream::set_write_timeout,
                    ) {
                        log_connection_error(&error);
                    }
                });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(WAIT),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn log_connection_error(error: &io::Error) {
    if !matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    ) {
        crate::dns_forwarder::log_proxy(&format!("PAID sandbox proxy: {error}"));
    }
}

pub(crate) fn run_inner() -> i32 {
    match run_inside() {
        Ok(status) => status,
        Err(error) => {
            eprintln!("Изолированный запуск PAID — {error}");
            1
        }
    }
}

fn run_inside() -> io::Result<i32> {
    let mut args = std::env::args_os().skip(2);
    let namespace = args
        .next()
        .ok_or_else(|| io::Error::other("network namespace is missing"))?;
    if fs::read_link("/proc/self/ns/net")?.as_os_str() == namespace {
        return Err(io::Error::other(
            "Отдельное сетевое пространство не создано.",
        ));
    }
    let app = args
        .next()
        .and_then(|id| PaidApp::from_id(id.to_str()?))
        .filter(|app| crate::paid_linux::APPS.contains(app))
        .ok_or_else(|| io::Error::other("unknown PAID application"))?;
    let executable = args
        .next()
        .ok_or_else(|| io::Error::other("executable is missing"))?;
    if !is_socket(Path::new(SOCKET)) {
        return Err(io::Error::other("Сокет PAID недоступен."));
    }
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let proxy = format!("http://{}", listener.local_addr()?);
    listener.set_nonblocking(true)?;
    restrict_socket_families()?;
    let mut child = crate::paid_linux::command_in_sandbox(app, executable, &proxy, args)?.spawn()?;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.code().unwrap_or(1));
        }
        match listener.accept() {
            Ok((client, _)) => {
                thread::spawn(move || {
                    if let Err(error) = bridge(client) {
                        log_connection_error(&error);
                    }
                });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(WAIT),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn bridge(mut client: TcpStream) -> io::Result<()> {
    let mut upstream = UnixStream::connect(SOCKET)?;
    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    let send = thread::spawn(move || {
        let copied = io::copy(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown(Shutdown::Write);
        copied
    });
    let result = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Both);
    let _ = send.join();
    result.map(|_| ())
}

// The network namespace covers IP and abstract Unix sockets. Limit other
// families (including AF_VSOCK) before the sandbox helper or its child opens
// sockets. No new capabilities can be acquired by a protected child.
#[cfg(target_arch = "x86_64")]
fn restrict_socket_families() -> io::Result<()> {
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
    const DENY: u32 = libc::SECCOMP_RET_ERRNO | libc::EAFNOSUPPORT as u32;
    const KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;
    let load = |offset| libc::sock_filter {
        code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: offset,
    };
    let equals = |value, yes, no| libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt: yes,
        jf: no,
        k: value,
    };
    let result = |value| libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: value,
    };
    let mut filter = [
        load(4),
        equals(AUDIT_ARCH_X86_64, 1, 0),
        result(KILL),
        load(0),
        libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        },
        result(KILL),
        // io_uring can submit socket operations without a socket syscall.
        equals(libc::SYS_io_uring_setup as u32, 0, 1),
        result(DENY),
        equals(libc::SYS_socket as u32, 2, 0),
        equals(libc::SYS_socketpair as u32, 1, 0),
        result(ALLOW),
        load(16),
        equals(libc::AF_UNIX as u32, 4, 0),
        equals(libc::AF_INET as u32, 3, 0),
        equals(libc::AF_INET6 as u32, 2, 0),
        equals(libc::AF_NETLINK as u32, 1, 0),
        result(DENY),
        result(ALLOW),
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: the program points to a live BPF instruction array for the call.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_arch = "x86_64"))]
fn restrict_socket_families() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux PAID requires x86-64.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires bwrap, network namespaces, and python3 on Linux"]
    fn paid_sandbox_exposes_the_proxy_without_host_network_or_ipc() {
        let mut session = Session::new().unwrap();
        let endpoint = session.dir.join("proxy.sock");
        let local = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let host_port = local.local_addr().unwrap().port().to_string();
        let unix = UnixListener::bind(&endpoint).unwrap();
        let echo = thread::spawn(move || {
            let (mut stream, _) = unix.accept().unwrap();
            std::io::Write::write_all(&mut stream, b"paid").unwrap();
        });
        let success = sandbox_command(PaidApp::AntigravityCli, &mut session, &endpoint)
            .unwrap()
            .args(["--", "/usr/bin/python3", "-c"])
            .arg(
                r#"
import pathlib, socket, sys
assert not pathlib.Path('/run/systemd/resolve/io.systemd.Resolve').exists()
assert not pathlib.Path('/run/dbus/system_bus_socket').exists()
assert not pathlib.Path('/var/run/nscd/socket').exists()
assert not pathlib.Path('/proc/1/root/run/systemd/resolve/io.systemd.Resolve').exists()
for family, address in [(socket.AF_INET, ("192.0.2.1", 443)),
                        (socket.AF_INET6, ("2001:db8::1", 443))]:
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(family, kind) as client:
            client.settimeout(1)
            try:
                client.connect(address)
            except OSError:
                pass
            else:
                raise RuntimeError("a direct route exists")
with socket.socket() as client:
    client.settimeout(1)
    assert client.connect_ex(("127.0.0.1", int(sys.argv[1]))) != 0
with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(1)
    client.connect("/run/agunlocker-paid/proxy.sock")
    assert client.recv(4) == b"paid"
"#,
            )
            .arg(host_port)
            .status()
            .unwrap()
            .success();
        assert!(success);
        echo.join().unwrap();
    }

    #[test]
    fn sandbox_command_unsets_free_proxy_var() {
        let mut session = Session::new().unwrap();
        let endpoint = session.dir.join("proxy.sock");
        let cmd = sandbox_command(PaidApp::AntigravityCli, &mut session, &endpoint).unwrap();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--unsetenv" && w[1] == crate::endpoint::PROXY_ENV_VAR),
            "expected --unsetenv {} in bwrap args",
            crate::endpoint::PROXY_ENV_VAR
        );
    }

    #[test]
    fn sandbox_command_allows_agent_clis_without_wayland() {
        for app in [PaidApp::ClaudeCode, PaidApp::CodexCli] {
            let mut session = Session::new().unwrap();
            let endpoint = session.dir.join("proxy.sock");
            let cmd = sandbox_command(app, &mut session, &endpoint).unwrap();
            let args: Vec<String> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            assert!(
                !args.windows(2).any(|w| w[0] == "--setenv" && w[1] == "WAYLAND_DISPLAY"),
                "CLI {app:?} must not require or bind WAYLAND_DISPLAY"
            );
        }
    }
}
