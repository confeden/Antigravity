//! Opt-in transport checks. They never write policies or use personal profiles.
//! Only the named test origin may use the real, already paired PAID device.

use super::*;
use crate::paid::{Device, PaidApp};
use crate::paid_windows::browsers;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

const PAGE: &str = r#"<!doctype html><meta charset=utf-8><title>Proxy test</title>
<img src="/wait" alt=""><script>
fetch("https://api.ipify.org?format=json", {cache:"no-store", credentials:"omit"})
.then(r => { if (!r.ok) throw Error(); return r.json() })
.then(data => {
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(data.ip)) throw Error();
  return fetch("/ok");
}).catch(() => fetch("/failed"));
</script>"#;

#[derive(Default)]
struct State {
    page: AtomicBool,
    waited: AtomicBool,
    proxy_seen: AtomicBool,
    identified: AtomicBool,
    failed: AtomicBool,
    matched: AtomicBool,
    tunnel: AtomicBool,
    success: AtomicBool,
    stop: AtomicBool,
}

fn local_page(mut stream: TcpStream, state: &State) {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut request = Vec::new();
    let mut buffer = [0; 4096];
    while request.len() < 64 * 1024 && !request.windows(4).any(|s| s == b"\r\n\r\n") {
        let Ok(count) = stream.read(&mut buffer) else {
            return;
        };
        if count == 0 {
            return;
        }
        request.extend_from_slice(&buffer[..count]);
    }
    let body = if request.starts_with(b"GET / HTTP/") {
        state.page.store(true, Ordering::SeqCst);
        PAGE
    } else {
        if request.starts_with(b"GET /ok ") {
            state.success.store(true, Ordering::SeqCst);
        }
        if request.starts_with(b"GET /failed ") {
            state.failed.store(true, Ordering::SeqCst);
        }
        // Keep the headless page alive until its anonymous CORS request finishes.
        if request.starts_with(b"GET /wait ") {
            state.waited.store(true, Ordering::SeqCst);
            let until = Instant::now() + Duration::from_secs(25);
            while Instant::now() < until
                && !state.success.load(Ordering::SeqCst)
                && !state.stop.load(Ordering::SeqCst)
                && !state.failed.load(Ordering::SeqCst)
            {
                thread::sleep(Duration::from_millis(40));
            }
        }
        ""
    };
    let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
}

fn exercise(app: PaidApp, enabled: bool) {
    let path = browsers::installations(app)
        .into_iter()
        .next()
        .expect("standard installation");
    crate::paid_firewall::verify_app_ids(std::slice::from_ref(&path)).unwrap();
    if enabled {
        let license = Device::load()
            .expect("paired test device")
            .check()
            .ok()
            .expect("PAID service");
        assert!(license.eligible, "PAID required");
    }
    // A separate operator-run test can supply the native policy. Never
    // create it here or launch elevated browsers to exercise that path.
    let policy = std::env::var_os("AIU_TEST_BROWSER_POLICY").map(|value| {
        let value = value.to_str().expect("expected browser-id:port");
        let (id, port) = value.split_once(':').expect("expected browser-id:port");
        assert_eq!(id, app.id(), "native policy belongs to another browser");
        port.parse::<u16>().expect("invalid browser test port")
    });
    if let Some(port) = policy {
        assert!(is_paid_port(port) && !crate::utils::is_admin());
    }
    let proxy = TcpListener::bind(browsers::address(policy.unwrap_or(0))).unwrap();
    let endpoint = proxy.local_addr().unwrap();
    let web = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", web.local_addr().unwrap());
    proxy.set_nonblocking(true).unwrap();
    web.set_nonblocking(true).unwrap();
    let state = Arc::new(State::default());
    let owner = state.clone();
    let service = thread::spawn(move || {
        while !owner.stop.load(Ordering::SeqCst) {
            if let Ok((stream, _)) = web.accept() {
                let state = owner.clone();
                thread::spawn(move || local_page(stream, &state));
            }
            if let Ok((stream, _)) = proxy.accept() {
                owner.proxy_seen.store(true, Ordering::SeqCst);
                let state = owner.clone();
                thread::spawn(move || {
                    let mut checked = false;
                    serve_browser_with(stream, |actual, host, port| {
                        state.identified.store(true, Ordering::SeqCst);
                        if actual.app != app || host != "api.ipify.org" || port != 443 {
                            return false;
                        }
                        state.matched.store(true, Ordering::SeqCst);
                        if checked {
                            state.tunnel.store(true, Ordering::SeqCst);
                        }
                        checked = true;
                        enabled && !state.stop.load(Ordering::SeqCst)
                    });
                });
            }
            thread::sleep(Duration::from_millis(5));
        }
    });
    let parent = std::env::temp_dir();
    let profile = parent.join(format!("aiu-browser-test-{}", crate::paid::next_conn_id()));
    fs::create_dir(&profile).unwrap();
    let mut command = Command::new(&path);
    if app == PaidApp::Firefox {
        let port = endpoint.port();
        let prefs = format!(
            r#"user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", "127.0.0.2");
user_pref("network.proxy.http_port", {port});
user_pref("network.proxy.ssl", "127.0.0.2");
user_pref("network.proxy.ssl_port", {port});
user_pref("network.proxy.no_proxies_on", "localhost,127.0.0.1");
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.page", 0);
"#
        );
        if policy.is_none() {
            fs::write(profile.join("user.js"), prefs).unwrap();
        }
        command
            .args(["-no-remote", "-headless", "-profile"])
            .arg(&profile)
            .arg("-screenshot")
            .arg(profile.join("page.png"))
            .arg(url);
    } else {
        command
            .args([
                "--headless",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-quic",
                "--disable-sync",
            ])
            .arg(format!("--user-data-dir={}", profile.display()));
        if policy.is_none() {
            command.arg(format!("--proxy-server=http://{endpoint}"));
        }
        command.arg("--dump-dom").arg(url);
    }
    if let Some(port) = policy {
        let until = Instant::now() + Duration::from_secs(60);
        while !browsers::test_policy_ready(app, port) {
            assert!(
                Instant::now() < until,
                "operator did not apply the test policy"
            );
            thread::sleep(Duration::from_millis(750));
        }
        eprintln!("Verified native browser policy before starting clean profile.");
    }
    let result = crate::utils::bounded_output(
        crate::utils::no_window(&mut command),
        Duration::from_secs(45),
    );
    state.stop.store(true, Ordering::SeqCst);
    service.join().unwrap();
    let status = result.as_ref().is_some_and(|r| r.status.success());
    if let Some(output) = &result {
        let dom = String::from_utf8_lossy(&output.stdout);
        let error = dom.split_whitespace().find(|word| {
            word.starts_with("ERR_")
                && word.len() < 64
                && word.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
        });
        eprintln!("page={} waiting={} failure={} proxy_seen={} identified={} dom_bytes={} page_error={:?}",
            state.page.load(Ordering::SeqCst), state.waited.load(Ordering::SeqCst), state.failed.load(Ordering::SeqCst),
            state.proxy_seen.load(Ordering::SeqCst), state.identified.load(Ordering::SeqCst), dom.len(), error);
    }
    let observed = (
        state.matched.load(Ordering::SeqCst),
        state.tunnel.load(Ordering::SeqCst),
        state.success.load(Ordering::SeqCst),
    );
    eprintln!(
        "{}: clean exit={status}, recognized={}, gateway reply={}, IP check={}",
        app.label(),
        observed.0,
        observed.1,
        observed.2
    );
    // Only the fresh, uniquely named profile directly under the system temp dir.
    if status
        && profile.canonicalize().unwrap().parent()
            == Some(parent.canonicalize().unwrap().as_path())
    {
        for _ in 0..30 {
            if fs::remove_dir_all(&profile).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            !profile.exists(),
            "browser still holds its temporary profile"
        );
    }
    assert!(status && observed == (true, enabled, enabled));
    assert_eq!(state.failed.load(Ordering::SeqCst), !enabled);
}

#[test]
#[ignore = "requires paired PAID, installed Chrome and network access"]
fn chrome_authenticated_web() {
    exercise(PaidApp::Chrome, true);
}

#[test]
#[ignore = "requires paired PAID, installed Firefox and network access"]
fn firefox_authenticated_web() {
    exercise(PaidApp::Firefox, true);
}

#[test]
#[ignore = "requires paired PAID, installed Edge and network access"]
fn edge_authenticated_web() {
    exercise(PaidApp::Edge, true);
}

#[test]
#[ignore = "requires installed browsers and isolated test profiles"]
fn disabled_routes_do_not_fall_back_to_direct_access() {
    for app in browsers::BROWSERS {
        exercise(app, false);
    }
}

#[test]
#[ignore = "requires a paired PAID device and public HTTP access"]
fn plain_http_over_the_authenticated_gateway() {
    let (host, port, Some(head)) = browser_request(read_request(
        &mut &b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
        true,
    ))
    .unwrap() else {
        panic!("HTTP request expected")
    };
    let loopback = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut reader = TcpStream::connect(loopback.local_addr().unwrap()).unwrap();
    reader
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let (client, _) = loopback.accept().unwrap();
    let gateway = thread::spawn(move || {
        crate::paid::serve_browser(client, &host, port, Some(&head), || true)
    });
    let mut response = Vec::new();
    reader.read_to_end(&mut response).unwrap();
    gateway.join().unwrap().expect("HTTP tunnel");
    let status = response
        .split(|&b| b == b' ')
        .nth(1)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.parse::<u16>().ok());
    eprintln!("Plain HTTP response status {status:?}");
    assert!(matches!(status, Some(200..=399)));
}
