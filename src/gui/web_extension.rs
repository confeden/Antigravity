//! Windows extension setup is per browser. The route switch is shared by
//! connected profiles and independent of desktop integration and WFP.
use super::{theme, widgets};
use crate::browser_web::{self, setup_page, Browser, Mode};
use crate::paid::PaidAppStatus;
use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Panel {
    selected: Mode,
    checked: Option<Instant>,
    connected: Vec<Browser>,
    installed: Vec<Browser>,
    last_scan: Option<Instant>,
    setup: Option<(Browser, PathBuf)>,
    copied: Option<(CopyTarget, Instant)>,
    pending: Option<Receiver<Result<(), String>>>,
    error: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CopyTarget {
    Settings,
    Folder,
}

fn copy_link(ui: &mut egui::Ui, value: &str, tip: &str) -> egui::Response {
    let link = ui
        .link(egui::RichText::new(value).size(12.5))
        .on_hover_text(tip);
    if link.clicked() {
        ui.ctx().copy_text(value.to_owned());
    }
    link
}

fn route_switch(ui: &mut egui::Ui, selected: Mode, enabled: bool) -> Option<Mode> {
    let modes = [Mode::Off, Mode::Free, Mode::Paid];
    let index = modes.iter().position(|&mode| mode == selected).unwrap();
    widgets::three_way_switch(ui, ["Выкл.", "FREE", "PAID"], index, enabled).map(|pos| modes[pos])
}

impl Panel {
    fn run(
        &mut self,
        ctx: &egui::Context,
        job: impl FnOnce() -> Result<(), String> + Send + 'static,
    ) {
        self.error = None;
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        let result = std::thread::Builder::new()
            .name("browser-integration".into())
            .spawn(move || {
                let _ = tx.send(job());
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
            self.connected = Browser::ALL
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
        if self
            .last_scan
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
        {
            self.installed = Browser::ALL
                .into_iter()
                .filter(|browser| !browser.installations().is_empty())
                .collect();
            self.last_scan = Some(Instant::now());
        }
        ui.horizontal(|ui| {
            ui.set_min_height(32.0);
            ui.label("Режим расширения");
            if self.pending.is_some() {
                ui.add(egui::Spinner::new().size(14.0));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let Some(next) = route_switch(ui, self.selected, idle) {
                    self.run(ui.ctx(), move || browser_web::set_mode(next));
                }
            });
        });
        widgets::hint(
            ui,
            "FREE — Gemini и Google AI Studio. PAID добавляет ChatGPT и Claude.",
        );
        widgets::hint(
            ui,
            "Режим действует в профилях с расширением. Остальные сайты открываются как обычно.",
        );
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            for app in Browser::ALL {
                if !self.installed.contains(&app) {
                    continue;
                }
                let connected = self.connected.contains(&app);
                let name = app.label();
                let label = if connected {
                    format!("{name} · на связи")
                } else {
                    format!("Подключить {name}")
                };
                let text = egui::RichText::new(label).color(if connected {
                    colors.ok
                } else {
                    colors.text
                });
                if ui
                    .add_enabled(idle, egui::Button::new(text))
                    .on_hover_text(
                        "Открыть страницу расширений и скопировать путь к папке AI Unlocker",
                    )
                    .clicked()
                {
                    self.setup = None;
                    self.copied = None;
                    match browser_web::prepare(app) {
                        Ok(dir) => {
                            if crate::utils::set_clipboard_text(&dir.display().to_string()) {
                                self.copied = Some((CopyTarget::Folder, Instant::now()));
                            }
                            self.setup = Some((app, dir));
                            self.run(ui.ctx(), move || browser_web::open_settings(app));
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
            }
        });
        if self.installed.is_empty() {
            widgets::hint(
                ui,
                "Установите Google Chrome, Microsoft Edge или Яндекс Браузер.",
            );
        } else if self.connected.is_empty() && self.setup.is_none() {
            widgets::hint(ui, "Сначала подключите расширение в нужном браузере.");
        }
        if let Some((app, target)) = &self.setup {
            ui.add_space(4.0);
            if self.connected.contains(app) {
                widgets::hint(
                    ui,
                    "На карточке AI Unlocker нажмите «Обновить» ↻, чтобы применить новую версию.",
                );
            } else {
                widgets::hint(
                    ui,
                    "Включите «Режим разработчика» и нажмите «Загрузить распакованное расширение».",
                );
                let folder_copied = matches!(self.copied, Some((CopyTarget::Folder, _)));
                widgets::hint(
                    ui,
                    if folder_copied {
                        "Путь к папке скопирован. Вставьте его в окно выбора папки (Ctrl+V)."
                    } else {
                        "Нажмите на путь к папке ниже и вставьте его в окно выбора папки (Ctrl+V)."
                    },
                );
            }
            let folder = target.display().to_string();
            for (kind, label, value, tip) in [
                (
                    CopyTarget::Settings,
                    "Страница расширений",
                    setup_page(*app),
                    "Скопировать адрес страницы расширений",
                ),
                (
                    CopyTarget::Folder,
                    "Папка расширения",
                    folder.as_str(),
                    "Скопировать путь к папке расширения",
                ),
            ] {
                ui.horizontal_wrapped(|ui| {
                    widgets::hint(ui, label);
                    if copy_link(ui, value, tip).clicked() {
                        self.copied = Some((kind, Instant::now()));
                    }
                    if self.copied.is_some_and(|(item, t)| {
                        item == kind && t.elapsed() < Duration::from_secs(4)
                    }) {
                        ui.label(
                            egui::RichText::new("Скопировано")
                                .color(colors.ok)
                                .size(12.0),
                        );
                    }
                });
            }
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

    fn click(pos: egui::Pos2, pressed: bool) -> Vec<egui::Event> {
        vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            },
        ]
    }

    #[test]
    fn each_position_selects_its_own_mode_and_disabled_switch_ignores_clicks() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut current = Mode::Off;
        let frame = |current: &mut Mode, enabled, events| {
            let mut centers = Vec::new();
            let output = ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |root| {
                    egui::CentralPanel::default().show(root, |ui| {
                        ui.horizontal(|ui| {
                            ui.set_width(370.0);
                            ui.label("Режим расширения");
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if let Some(mode) = route_switch(ui, *current, enabled) {
                                        *current = mode;
                                    }
                                },
                            );
                        });
                    });
                },
            );
            for shape in &output.shapes {
                if let egui::Shape::Text(t) = &shape.shape {
                    if ["Выкл.", "FREE", "PAID"].contains(&t.galley.text()) {
                        centers.push(t.pos + t.galley.size() * 0.5);
                    }
                }
            }
            output.drop_without_applying_deltas();
            centers
        };
        let centers = frame(&mut current, true, vec![]);
        assert_eq!(centers.len(), 3);
        assert!(centers[0].x < centers[1].x && centers[1].x < centers[2].x);
        for (index, enabled, expected) in [
            (1, true, Mode::Free),
            (2, true, Mode::Paid),
            (0, false, Mode::Paid),
            (0, true, Mode::Off),
        ] {
            // egui hit-tests input against the previously painted frame.
            frame(&mut current, enabled, vec![]);
            for pressed in [true, false] {
                frame(&mut current, enabled, click(centers[index], pressed));
            }
            assert_eq!(current, expected);
        }
    }

    #[test]
    fn left_click_copies_only_the_exact_internal_address_or_folder() {
        for text in Browser::ALL
            .map(setup_page)
            .into_iter()
            .chain([r"C:\User folder\AI Unlocker\chromium"])
        {
            let ctx = egui::Context::default();
            let mut point = egui::Pos2::ZERO;
            let mut copied = Vec::new();
            for press in [None, Some(true), Some(false)] {
                let events = press.map(|down| click(point, down)).unwrap_or_default();
                let output = ctx.run_ui(
                    egui::RawInput {
                        events,
                        ..Default::default()
                    },
                    |root| {
                        egui::CentralPanel::default().show(root, |ui| {
                            point = copy_link(ui, text, "Copy").rect.center();
                        });
                    },
                );
                for cmd in &output.platform_output.commands {
                    match cmd {
                        egui::OutputCommand::CopyText(value) => copied.push(value.clone()),
                        egui::OutputCommand::OpenUrl(_) => panic!("A copy link must not navigate"),
                        _ => {}
                    }
                }
                output.drop_without_applying_deltas();
            }
            assert_eq!(copied, [text]);
        }
    }

    fn labels(legacy: bool) -> Vec<String> {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        use crate::paid::PaidApp;
        let rows = crate::paid_windows::browsers::LEGACY.map(|app| PaidAppStatus {
            app,
            active: legacy && app == PaidApp::Chrome,
            found: true,
            path_hint: None,
        });
        let mut panel = Panel {
            installed: Browser::ALL.to_vec(),
            last_scan: Some(Instant::now()),
            ..Default::default()
        };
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
            "Подключить Яндекс Браузер",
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
