//! Windows extension setup is per browser. The route switch is shared by
//! connected profiles and independent of desktop integration and WFP.
use super::{theme, widgets};
use crate::browser_web::{self, Mode};
use crate::paid::{PaidApp, PaidAppStatus};
use crate::paid_windows::browsers;
use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Panel {
    selected: Mode,
    checked: Option<Instant>,
    connected: Vec<PaidApp>,
    setup: Option<(PaidApp, PathBuf, bool)>,
    pending: Option<Receiver<Result<(), String>>>,
    error: Option<String>,
}

fn setup_page(app: PaidApp) -> &'static str {
    match app {
        PaidApp::Chrome => "chrome://extensions/",
        PaidApp::Edge => "edge://extensions/",
        PaidApp::Firefox => "about:debugging#/runtime/this-firefox",
        _ => unreachable!("not a browser"),
    }
}

fn prepare(app: PaidApp) -> Result<(PaidApp, PathBuf, bool), String> {
    let dir = browser_web::prepare(app)?;
    let target = if app == PaidApp::Firefox {
        dir.join("manifest.json")
    } else {
        dir
    };
    let copied = crate::utils::set_clipboard_text(&target.display().to_string());
    Ok((app, target, copied))
}

fn open_setup_page(app: PaidApp) -> Result<(), String> {
    // Never launch the user's browser as administrator. The instructions also
    // show the exact page for installs which reject internal command-line URLs.
    if !crate::utils::is_admin() {
        let path = browsers::installations(app)
            .into_iter()
            .next()
            .ok_or("Браузер не найден. Проверьте установку.")?;
        std::process::Command::new(path)
            .arg(setup_page(app))
            .spawn()
            .map_err(|e| format!("Откройте {} вручную. {e}", setup_page(app)))?;
    }
    Ok(())
}

impl Panel {
    fn switch(&mut self, next: Mode, ctx: &egui::Context) {
        self.error = None;
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        let result = std::thread::Builder::new()
            .name("web-mode".into())
            .spawn(move || {
                let _ = tx.send(browser_web::set_mode(next));
                ctx.request_repaint();
            });
        match result {
            Ok(_) => self.pending = Some(rx),
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    pub(super) fn selected(&self) -> Mode {
        self.selected
    }

    pub(super) fn invalidate(&mut self) {
        self.checked = None;
    }

    pub(super) fn busy(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn poll(&mut self) {
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(result) => self.error = result.err(),
                Err(TryRecvError::Disconnected) => {
                    self.error = Some("Переключение прервано.".into())
                }
                Err(TryRecvError::Empty) => return,
            }
            self.pending = None;
            self.checked = None;
        }
        if self
            .checked
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            self.selected = browser_web::mode();
            self.connected = browsers::BROWSERS
                .into_iter()
                .filter(|&app| browser_web::connected(app))
                .collect();
            self.checked = Some(Instant::now());
        }
    }

    /// True asks the normal PAID transition flow to remove a legacy selection.
    pub(super) fn show(&mut self, ui: &mut egui::Ui, rows: &[PaidAppStatus], idle: bool) -> bool {
        ui.ctx().request_repaint_after(Duration::from_secs(1));
        let colors = theme::palette(ui);
        if rows.iter().any(|r| r.app.is_browser() && r.active) {
            widgets::hint(
                ui,
                "Включён прежний маршрут всех сайтов. Снимите его перед подключением расширения.",
            );
            return ui
                .add_enabled(idle, egui::Button::new("Снять прежние настройки браузеров"))
                .clicked();
        }
        let idle = idle && self.pending.is_none();
        ui.horizontal_wrapped(|ui| {
            ui.label("AI Unlocker");
            for (route, label) in [
                (Mode::Off, "Выкл."),
                (Mode::Free, "FREE"),
                (Mode::Paid, "PAID"),
            ] {
                let active = route == self.selected;
                if ui
                    .add_enabled(idle, egui::Button::selectable(active, label))
                    .clicked()
                    && !active
                {
                    self.switch(route, ui.ctx());
                }
            }
            if self.pending.is_some() {
                ui.add(egui::Spinner::new().size(14.0));
                widgets::hint(ui, "Проверяем подключение…");
            }
        });
        widgets::hint(
            ui,
            "FREE — Gemini и Google AI Studio. PAID добавляет ChatGPT и Claude.",
        );
        widgets::hint(
            ui,
            "Режим действует в профилях с расширением. Остальные сайты открываются как обычно.",
        );
        let mut found = false;
        ui.horizontal_wrapped(|ui| {
            for app in [PaidApp::Chrome, PaidApp::Edge, PaidApp::Firefox] {
                if !rows.iter().any(|row| row.app == app && row.found) { continue; }
                found = true;
                let connected = self.connected.contains(&app);
                let name = match app {
                    PaidApp::Chrome => "Chrome",
                    PaidApp::Edge => "Edge",
                    _ => "Firefox",
                };
                let label = if connected { format!("{name} · на связи") } else { format!("Подключить {name}") };
                let text = egui::RichText::new(label).color(if connected { colors.ok } else { colors.text });
                if ui.add_enabled(idle, egui::Button::new(text))
                    .on_hover_text("Подготовить расширение, скопировать путь и открыть страницу расширений браузера")
                    .clicked() {
                    self.setup = None;
                    match prepare(app) {
                        Ok(prepared) => {
                            // Keep the copied path and the manual steps even if
                            // Windows cannot open the browser's settings page.
                            self.setup = Some(prepared);
                            self.error = open_setup_page(app).err();
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
            }
        });
        if !found {
            widgets::hint(
                ui,
                "Установите Google Chrome, Microsoft Edge или Mozilla Firefox.",
            );
        } else if self.connected.is_empty() && self.setup.is_none() {
            widgets::hint(ui, "Сначала подключите расширение в нужном браузере.");
        }
        if let Some((app, target, copied)) = &self.setup {
            if self.connected.contains(app) {
                ui.colored_label(
                    colors.ok,
                    format!(
                        "{} подключён. После обновления перезагрузите расширение.",
                        app.label()
                    ),
                );
            } else {
                let page = setup_page(*app);
                let what = if *app == PaidApp::Firefox {
                    format!("На {page} нажмите «Загрузить временное дополнение» и выберите manifest.json. До подписания Mozilla подключение действует до перезапуска Firefox.")
                } else {
                    format!("На {page} включите «Режим разработчика». Нажмите «Загрузить распакованное расширение», вставьте путь и выберите папку.")
                };
                widgets::hint(ui, &what);
            }
            ui.horizontal_wrapped(|ui| {
                widgets::hint(
                    ui,
                    if *copied {
                        "Путь скопирован"
                    } else {
                        "Путь к расширению"
                    },
                );
                if ui.small_button("Копировать путь").clicked() {
                    ui.ctx().copy_text(target.display().to_string());
                }
                widgets::hint(ui, &target.display().to_string());
            });
        }
        if let Some(error) = &self.error {
            ui.colored_label(colors.bad, error);
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(legacy: bool) -> Vec<String> {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let rows = browsers::BROWSERS.map(|app| PaidAppStatus {
            app,
            active: legacy && app == PaidApp::Chrome,
            found: true,
            path_hint: None,
        });
        let mut panel = Panel::default();
        let output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(540.0, 390.0),
                )),
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default().show(root, |ui| {
                    assert!(!panel.show(ui, &rows, true));
                });
            },
        );
        let text = output
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        output.drop_without_applying_deltas();
        text
    }

    #[test]
    fn one_switch_for_all_connected_profiles_with_separate_setup_buttons() {
        let labels = labels(false);
        for expected in [
            "Выкл.",
            "FREE",
            "PAID",
            "Подключить Chrome",
            "Подключить Firefox",
            "Подключить Edge",
        ] {
            assert_eq!(
                labels.iter().filter(|s| *s == expected).count(),
                1,
                "{labels:?}"
            );
        }
        assert!(labels.iter().all(|s| !s.contains("все найденные браузеры")));
    }

    #[test]
    fn old_policy_is_removed_before_offering_extension_activation() {
        let labels = labels(true);
        assert!(labels
            .iter()
            .any(|s| s == "Снять прежние настройки браузеров"));
        assert!(!labels
            .iter()
            .any(|s| s == "Подключить Chrome" || s == "PAID"));
    }
}
