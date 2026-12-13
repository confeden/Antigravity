//! Optional Linux Gemini tab. A Chrome native messaging port owns one
//! short-lived loopback listener. The isolated window has a separate launcher.
use super::{desktop_path, read_entry, FreeSession, Route, APP, ENTRY};
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;

#[path = "gemini_tab_files.rs"]
mod files;

const HOST_NAME: &str = "eu.nova_app.ai_unlocker.gemini";
const ORIGIN: &str = "chrome-extension://hdabeponmmcajdnbjbfpniiefogcmpbh/";
const NEED_ENTRY: &str = "Добавьте Gemini в меню на вкладке «Интеграция» в AI Unlocker.";
const PROXY_CONFLICT: &str = "Не удалось подтвердить, что системный прокси отключён. Сохранены ваши настройки. Используйте отдельное окно Gemini (AI Unlocker).";

// Avoid routing general Google sign-in, fonts, search or unrelated AI apps
// for the entire profile. Both PAC generation and CONNECT use this one list.
const HOSTS: &[&str] = &[
    "gemini.google.com",
    "gemini.google",
    "gemini.gstatic.com",
    "geminiweb-pa.clients6.google.com",
];

pub(crate) fn destination(host: &str) -> Option<&'static str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    HOSTS.iter().copied().find(|h| h.eq_ignore_ascii_case(host))
}

pub(crate) fn installed() -> bool {
    files::Files::locate().is_ok_and(|f| f.manifest.is_file())
}

pub(crate) fn install() -> io::Result<PathBuf> {
    let _lock = crate::paid_linux::lock_launch(APP).map_err(io::Error::other)?;
    if read_entry(&desktop_path(ENTRY)?)?.is_none() {
        return Err(io::Error::other(NEED_ENTRY));
    }
    let files = files::Files::locate()?;
    files.install(&fs::canonicalize(std::env::current_exe()?)?)?;
    Ok(files.dir)
}

pub(crate) fn remove() -> io::Result<()> {
    let _lock = crate::paid_linux::lock_launch(APP).map_err(io::Error::other)?;
    remove_locked()
}

pub(super) fn remove_locked() -> io::Result<()> {
    files::Files::locate()?.remove()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    op: String,
    system: bool,
}

fn request(input: &mut impl Read) -> io::Result<Open> {
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let len = u32::from_ne_bytes(length) as usize;
    if !(1..=512).contains(&len) {
        return Err(io::Error::other("Invalid Gemini tab frame"));
    }
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes)?;
    let msg: Open = serde_json::from_slice(&bytes)?;
    if msg.op != "open" {
        return Err(io::Error::other("Invalid Gemini tab request"));
    }
    Ok(msg)
}

fn send(output: &mut impl Write, msg: &Value) -> io::Result<()> {
    let payload = serde_json::to_vec(msg)?;
    output.write_all(&(payload.len() as u32).to_ne_bytes())?;
    output.write_all(&payload)?;
    output.flush()
}

fn chrome_parent() -> bool {
    // Chrome starts the executable directly with the authorized origin. Reject
    // an ordinary terminal launch, an unrelated parent and proxy command flags.
    let parent = PathBuf::from(format!("/proc/{}", unsafe { libc::getppid() }));
    if !fs::metadata(&parent).is_ok_and(|m| m.uid() == unsafe { libc::geteuid() }) {
        return false;
    }
    let Ok(exe) = fs::read_link(parent.join("exe")) else {
        return false;
    };
    let stable = exe == Path::new(super::CHROME);
    let testing = cfg!(debug_assertions) && exe.ends_with("chrome-linux64/chrome");
    if !stable && !testing {
        return false;
    }
    fs::read(parent.join("cmdline")).is_ok_and(|args| {
        !args.split(|&v| v == 0).any(|arg| {
            matches!(
                arg.split(|&c| c == b'=').next().unwrap_or_default(),
                b"--proxy-server" | b"--proxy-pac-url" | b"--proxy-auto-detect"
            )
        })
    })
}

fn system_is_direct() -> bool {
    // A PAC must return a route for unrelated hosts too. DIRECT is only
    // appropriate if it preserves the user's existing network configuration.
    if std::env::vars_os().any(|(key, value)| {
        !value.is_empty()
            && matches!(
                key.to_string_lossy().to_ascii_lowercase().as_str(),
                "http_proxy"
                    | "https_proxy"
                    | "all_proxy"
                    | "ftp_proxy"
                    | "auto_proxy"
                    | "socks_proxy"
            )
    }) {
        return false;
    }
    let desktop = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if std::env::var_os("KDE_FULL_SESSION").is_some() || desktop.contains("kde") {
        return false;
    }
    Command::new("/usr/bin/gsettings")
        .args(["get", "org.gnome.system.proxy", "mode"])
        .output()
        .is_ok_and(|output| {
            output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "'none'"
        })
}

fn same_user(client: &TcpStream) -> io::Result<bool> {
    // Linux TCP has no SO_PEERCRED. Match the reciprocal loopback socket's
    // owner, without collecting process names, browsing data or destinations.
    let peer = client.peer_addr()?;
    let local = client.local_addr()?;
    if peer.ip() != Ipv4Addr::LOCALHOST || local.ip() != Ipv4Addr::LOCALHOST {
        return Ok(false);
    }
    let from = format!("0100007F:{:04X}", peer.port());
    let to = format!("0100007F:{:04X}", local.port());
    let table = io::BufReader::new(fs::File::open("/proc/self/net/tcp")?);
    for line in table.lines().skip(1) {
        let line = line?;
        let mut fields = line.split_ascii_whitespace().skip(1);
        if fields.next() == Some(&from) && fields.next() == Some(&to) && fields.next() == Some("01")
        {
            return Ok(fields.nth(3).and_then(|v| v.parse::<u32>().ok())
                == Some(unsafe { libc::geteuid() }));
        }
    }
    Ok(false)
}

fn serve(listener: TcpListener, free: Option<Arc<FreeSession>>) -> io::Result<()> {
    // A closed native port must end the process even if Chrome retains pooled
    // CONNECT sockets. A second command never extends or changes a session.
    let mut fds = [libc::STDIN_FILENO, listener.as_raw_fd()].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    let slots = Arc::new(());
    loop {
        // SAFETY: both entries remain initialized and alive over this call.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, -1) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if fds[0].revents != 0 {
            return Ok(());
        }
        if fds[1].revents != libc::POLLIN {
            return Err(io::Error::other("Listener closed"));
        }
        let (client, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue
            }
            Err(e) => return Err(e),
        };
        if Arc::strong_count(&slots) > 64 {
            continue;
        }
        let slot = slots.clone();
        let free = free.clone();
        thread::Builder::new().spawn(move || {
            let _slot = slot;
            match same_user(&client) {
                Ok(true) => {
                    if let Err(e) = crate::proxy::serve_gemini_tab(client, free.as_deref()) {
                        eprintln!("Gemini tab connection: {}", e.kind());
                    }
                }
                Ok(false) => eprintln!("Gemini tab: unconfirmed local client"),
                Err(e) => eprintln!("Gemini tab client check: {}", e.kind()),
            }
        })?;
    }
}

fn start(msg: Open) -> Result<(fs::File, Option<Arc<FreeSession>>, TcpListener), String> {
    if msg.system && !system_is_direct() {
        return Err(PROXY_CONFLICT.into());
    }
    let lock = crate::paid_linux::lock_launch(APP)?;
    let entry = desktop_path(ENTRY)
        .and_then(|path| read_entry(&path))
        .map_err(|_| NEED_ENTRY)?
        .ok_or(NEED_ENTRY)?;
    let free = if entry.paid {
        crate::paid_linux::require_paid()?;
        None
    } else if let Some(helper) = entry.windows_free {
        Some(
            FreeSession::via_windows(&helper, Route::Group).map_err(|_| {
                "Проверьте FREE в AI Unlocker для Windows и путь к нему в настройках WSL."
            })?,
        )
    } else {
        Some(FreeSession::start())
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| "Не удалось открыть локальное подключение для Chrome.")?;
    Ok((lock, free, listener))
}

fn native() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(ORIGIN)) || args.next().is_some() {
        return Err(io::Error::other("Unexpected native origin"));
    }
    let msg = request(&mut io::stdin().lock())?;
    if !chrome_parent() {
        return send(
            &mut io::stdout(),
            &json!({"error":"Запустите расширение в Google Chrome Stable для Linux без параметров прокси."}),
        );
    }
    let (_lock, free, listener) = match start(msg) {
        Ok(session) => session,
        Err(error) => return send(&mut io::stdout(), &json!({"error":error})),
    };
    listener.set_nonblocking(true)?;
    let route = if free.is_some() { "FREE" } else { "PAID" };
    let port = listener.local_addr()?.port();
    send(
        &mut io::stdout(),
        &json!({"route":route, "port":port, "hosts":HOSTS}),
    )?;
    serve(listener, free)
}

pub(crate) fn native_main() -> i32 {
    match native() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("Gemini native messaging: {}", error.kind());
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_route_is_exact_and_excludes_shared_google_origins() {
        assert_eq!(destination("GEMINI.GOOGLE.COM."), Some("gemini.google.com"));
        for &host in HOSTS {
            assert_eq!(destination(host), Some(host));
            assert!(crate::proxy::gemini_origin(host));
        }
        for host in [
            "accounts.google.com",
            "www.gstatic.com",
            "fonts.gstatic.com",
            "aistudio.google.com",
            "notebooklm.google.com",
            "jules.google.com",
            "gemini.google.com..",
            "gemini.google.com.example",
            "sub.gemini.google.com",
            "gemini.google.com:443",
            "127.0.0.1",
            "",
        ] {
            assert_eq!(destination(host), None, "{host}");
        }
    }

    #[test]
    fn native_frames_accept_only_a_bounded_route_independent_open() {
        let frame = |value: Value| {
            let mut raw = Vec::new();
            send(&mut raw, &value).unwrap();
            raw
        };
        let mut valid = frame(json!({"op":"open","system":true}));
        assert_eq!(
            valid.len() - 4,
            u32::from_ne_bytes(valid[..4].try_into().unwrap()) as usize
        );
        assert!(request(&mut valid.as_slice()).unwrap().system);
        valid.pop();
        for data in [
            valid,
            vec![0; 4],
            u32::MAX.to_ne_bytes().to_vec(),
            frame(json!({"op":"open","system":false,"route":"FREE"})),
            frame(json!({"op":"open","system":true,"port":443})),
            frame(json!({"op":"open","system":false,"hosts":["example.org"]})),
            frame(json!({"op":"connect","system":true})),
            frame(json!({"op":"open"})),
        ] {
            assert!(request(&mut data.as_slice()).is_err());
        }
    }

    #[test]
    fn tab_listener_denies_other_targets_and_plain_http_before_routing() {
        for line in [
            "CONNECT example.org:443 HTTP/1.1",
            "CONNECT accounts.google.com:443 HTTP/1.1",
            "CONNECT gemini.google.com:8443 HTTP/1.1",
            "GET http://gemini.google.com/ HTTP/1.1",
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (client, _) = listener.accept().unwrap();
            assert!(same_user(&client).unwrap());
            write!(peer, "{line}\r\n\r\n").unwrap();
            crate::proxy::serve_gemini_tab(client, None).unwrap();
            let mut response = String::new();
            peer.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 405"), "{line}");
        }
    }
}
