//! The connected worker can open the built-in manager directly. On first
//! install Windows Chromium drops internal URLs from command-line arguments.
//! Request navigation only in a dedicated local guide created for this click.
use super::Browser;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NAVIGATE: &str = include_str!("open_extensions.ps1");
const MANUAL: &str =
    "Скопируйте адрес страницы расширений ниже и вставьте его в адресную строку браузера.";

pub(crate) fn setup_page(app: Browser) -> &'static str {
    match app {
        Browser::Chrome => "chrome://extensions/",
        Browser::Edge => "edge://extensions/",
        Browser::Yandex => "browser://extensions/",
    }
}

fn guide_html(app: Browser) -> String {
    let address = setup_page(app);
    format!(
        r#"<!doctype html><html lang="ru"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>AI Unlocker · Подключение расширения</title>
<style>
:root{{color-scheme:light dark}}body{{font:16px/1.5 "Segoe UI",sans-serif;max-width:540px;margin:12vh auto;padding:24px}}
h1{{font-size:24px}}code{{display:block;user-select:all;padding:12px 16px;border:1px solid #8295b4;border-radius:10px}}
</style><h1>AI Unlocker</h1><p>Открываем страницу расширений. Если она не открылась, вставьте этот адрес в адресную строку.</p>
<code>{address}</code><p>Включите «Режим разработчика» и нажмите «Загрузить распакованное расширение». Скопируйте путь к папке в AI Unlocker и вставьте его в окно выбора папки.</p></html>"#
    )
}

pub(crate) fn open_settings(app: Browser) -> Result<(), String> {
    if super::request_settings(app) {
        return Ok(());
    }
    if crate::utils::is_admin() {
        return Err(format!(
            "Браузер следует открыть без прав администратора. {MANUAL}"
        ));
    }
    let exe = app
        .installations()
        .into_iter()
        .next()
        .ok_or("Браузер не найден. Проверьте установку.")?;
    let tick = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let guide =
        std::env::temp_dir().join(format!("AI-Unlocker-{}-{tick}.html", std::process::id()));
    let mut file = std::fs::File::create_new(&guide).map_err(|_| MANUAL)?;
    let result = file.write_all(guide_html(app).as_bytes());
    drop(file);
    let opened = result
        .map_err(|_| MANUAL.to_owned())
        .and_then(|_| open_guide(app, &exe, &guide));
    if let Err(e) = std::fs::remove_file(&guide) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(format!(
                "Не удалось удалить временную страницу настройки. {e}"
            ));
        }
    }
    opened
}

fn open_guide(app: Browser, exe: &Path, guide: &Path) -> Result<(), String> {
    Command::new(exe)
        .arg("--new-window")
        .arg(guide)
        .spawn()
        .map_err(|_| MANUAL)?;
    let mut command = Command::new("powershell.exe");
    command
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            NAVIGATE.trim_start_matches('\u{feff}'),
        ])
        .env("AIU_SETUP_EXE", exe)
        .env("AIU_SETUP_GUIDE", guide)
        .env("AIU_SETUP_ADDRESS", setup_page(app));
    let output = crate::utils::bounded_output(
        crate::utils::no_window(&mut command),
        Duration::from_secs(14),
    );
    if output.is_some_and(|o| o.status.success()) {
        Ok(())
    } else {
        Err(MANUAL.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_targets_are_internal_and_the_guide_is_offline() {
        assert_eq!(
            Browser::ALL.map(setup_page),
            [
                "chrome://extensions/",
                "edge://extensions/",
                "browser://extensions/"
            ]
        );
        for app in Browser::ALL {
            let html = guide_html(app);
            assert!(html.contains(setup_page(app)));
            assert!(html.contains("default-src 'none'"));
            assert!(!html.contains("<script"));
            assert!(NAVIGATE.contains(setup_page(app)));
        }
    }
}
