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
    outdated: Vec<Browser>,
    installed: Vec<Browser>,
    last_scan: Option<Instant>,
    setup: Option<(Browser, PathBuf)>,
    uac_blocked: Option<PathBuf>,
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
        .link(widgets::text_icon(
            value,
            widgets::COPY,
            theme::palette(ui).accent_text,
        ))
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

    pub(super) fn repair(&mut self, ctx: &egui::Context) {
        if self.pending.is_some() {
            return;
        }
        self.run(ctx, browser_web::repair_native_host);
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
            self.outdated = Browser::ALL
                .into_iter()
                .filter(|&app| browser_web::outdated(app))
                .collect();
            self.uac_blocked = browser_web::uac_blocked_native_host();
            self.checked = Some(Instant::now());
        }
    }

    fn copy_target(&mut self, ui: &mut egui::Ui, kind: CopyTarget, value: &str) {
        let tip = match kind {
            CopyTarget::Settings => "Скопировать адрес страницы расширений",
            CopyTarget::Folder => "Скопировать путь к папке расширения",
        };
        if copy_link(ui, value, tip).clicked() {
            self.copied = Some((kind, Instant::now()));
        }
        if self
            .copied
            .is_some_and(|(item, t)| item == kind && t.elapsed() < Duration::from_secs(4))
        {
            ui.label(
                egui::RichText::new("Скопировано")
                    .color(theme::palette(ui).ok)
                    .size(12.0),
            );
        }
    }

    fn instructions(&mut self, ui: &mut egui::Ui, app: Browser, folder: &str) {
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(4.0, 4.0);
            ui.spacing_mut().interact_size.y = 18.0;
            ui.horizontal_wrapped(|ui| {
                widgets::hint(ui, "Инструкция: откройте в браузере страницу расширений");
                self.copy_target(ui, CopyTarget::Settings, setup_page(app));
            });
            widgets::hint(ui, "и активируйте переключатель «Режим разработчика». Затем загрузите распакованное расширение,");
            ui.horizontal_wrapped(|ui| {
                widgets::hint(ui, "указав путь к папке:");
                self.copy_target(ui, CopyTarget::Folder, folder);
            });
        });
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
            ui.label("Расширение в браузере");
            if self.pending.is_some() {
                ui.add(egui::Spinner::new().size(14.0));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let Some(next) = route_switch(ui, self.selected, idle) {
                    self.run(ui.ctx(), move || browser_web::set_mode(next));
                }
            });
        });
        widgets::hint(ui, "FREE: Gemini + Google AI Studio.");
        widgets::hint(
            ui,
            "PAID: всё из FREE, а также Notebook, Google Flow, Google Flow Music, ChatGPT и Claude.",
        );
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            for app in Browser::ALL {
                if !self.installed.contains(&app) {
                    continue;
                }
                let connected = self.connected.contains(&app);
                let outdated = self.outdated.contains(&app);
                let name = app.label();
                let label = if outdated {
                    format!("{name} · устарело")
                } else if connected {
                    format!("{name} · на связи")
                } else {
                    format!("Подключить {name}")
                };
                let text = egui::RichText::new(label).color(if outdated {
                    colors.warn
                } else if connected {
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
                            let masked = crate::utils::mask_path(&dir.to_string_lossy());
                            if crate::utils::set_clipboard_text(&masked) {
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
        if !self.outdated.is_empty() {
            let names = self
                .outdated
                .iter()
                .map(|b| b.label())
                .collect::<Vec<_>>()
                .join(", ");
            ui.add_space(4.0);
            ui.colored_label(
                colors.warn,
                format!(
                    "Обнаружена устаревшая версия расширения ({names}). Откройте страницу расширений в браузере и нажмите кнопку обновления (↻) на карточке AI Unlocker."
                ),
            );
            let target_browser = self.outdated[0];
            if ui
                .add_enabled(idle, egui::Button::new("Открыть страницу расширений"))
                .clicked()
            {
                self.setup = None;
                self.copied = None;
                match browser_web::prepare(target_browser) {
                    Ok(dir) => {
                        self.setup = Some((target_browser, dir));
                        self.run(ui.ctx(), move || browser_web::open_settings(target_browser));
                    }
                    Err(e) => self.error = Some(e),
                }
            }
        }
        if self.installed.is_empty() {
            widgets::hint(
                ui,
                "Установите Google Chrome, Microsoft Edge или Яндекс Браузер.",
            );
        } else {
            ui.add_space(4.0);
            let (app, folder) = self
                .setup
                .clone()
                .unwrap_or_else(|| (self.installed[0], browser_web::root().join("chromium")));
            let masked = crate::utils::mask_path(&folder.to_string_lossy());
            self.instructions(ui, app, &masked);
        }
        if let Some(blocked_path) = self.uac_blocked.clone() {
            let name = blocked_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("ag_unlocker.exe");
            ui.add_space(4.0);
            ui.colored_label(
                colors.bad,
                format!(
                    "Для {name} включён запуск от имени администратора — Windows UAC блокирует расширение и спамит запросами. Нажмите «Починить связь» или снимите галочку в свойствах файла → «Совместимость»."
                ),
            );
            if ui
                .add_enabled(idle, egui::Button::new("Починить связь"))
                .clicked()
            {
                self.run(ui.ctx(), browser_web::repair_native_host);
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
                            ui.label("Расширение в браузере");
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
    fn clicking_text_or_icon_copies_just_the_value_and_confirms_it() {
        let folder = r"C:\User folder\AI Unlocker\chromium";
        for app in Browser::ALL {
            for (target, value) in [
                (CopyTarget::Settings, setup_page(app)),
                (CopyTarget::Folder, folder),
            ] {
                for icon in [false, true] {
                    check_copy(app, folder, target, value, icon);
                }
            }
        }
    }

    fn check_copy(app: Browser, folder: &str, target: CopyTarget, value: &str, icon: bool) {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut panel = Panel::default();
        let mut point = None;
        let mut copied = Vec::new();
        for press in [None, Some(true), Some(false)] {
            let events = press
                .map(|down| click(point.unwrap(), down))
                .unwrap_or_default();
            let output = ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |root| {
                    egui::CentralPanel::default().show(root, |ui| {
                        ui.set_width(710.0);
                        panel.instructions(ui, app, folder);
                    });
                },
            );
            let mut confirmed = false;
            for shape in &output.shapes {
                if let egui::Shape::Text(t) = &shape.shape {
                    if t.galley.text() == format!("{value}{}", widgets::COPY) {
                        // A wrapped galley starts at the left edge of the instruction.
                        // Click a painted glyph, excluding the label's leading space.
                        let row = &t.galley.rows[0];
                        let index = if icon {
                            row.glyphs.len() - 1
                        } else {
                            row.glyphs.len() / 2
                        };
                        let glyph = row.glyphs[index].logical_rect();
                        point = Some(t.pos + row.pos.to_vec2() + glyph.center().to_vec2());
                    }
                    confirmed |= t.galley.text() == "Скопировано";
                }
            }
            assert_eq!(confirmed, press == Some(false), "{value}, icon={icon}");
            for cmd in &output.platform_output.commands {
                match cmd {
                    egui::OutputCommand::CopyText(text) => copied.push(text.clone()),
                    egui::OutputCommand::OpenUrl(_) => panic!("A copy link must not navigate"),
                    _ => {}
                }
            }
            output.drop_without_applying_deltas();
        }
        assert_eq!(copied, [value]);
        assert!(panel.copied.is_some_and(|(kind, _)| kind == target));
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
            "Расширение в браузере",
            "FREE: Gemini + Google AI Studio.",
            "PAID: всё из FREE, а также Notebook, Google Flow, Google Flow Music, ChatGPT и Claude.",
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
        assert!(labels.iter().all(|s| !s.contains("ниже")));
        assert!(labels.iter().any(|s| s.contains("Инструкция:")));
        let links = labels
            .iter()
            .filter(|s| s.ends_with(widgets::COPY))
            .collect::<Vec<_>>();
        assert_eq!(links.len(), 2);
        assert!(links[0].starts_with(setup_page(Browser::Chrome)));
        let expected_folder =
            crate::utils::mask_path(&browser_web::root().join("chromium").to_string_lossy());
        assert!(links[1].starts_with(&expected_folder));
        #[cfg(target_os = "windows")]
        if std::env::var_os("LOCALAPPDATA").is_some() {
            assert!(links[1].starts_with("%LOCALAPPDATA%"));
        }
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

    #[test]
    fn outdated_extension_shows_update_button_instruction() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let rows = crate::paid_windows::browsers::LEGACY.map(|app| PaidAppStatus {
            app,
            active: false,
            found: true,
            path_hint: None,
        });
        let mut panel = Panel {
            installed: Browser::ALL.to_vec(),
            connected: vec![Browser::Chrome],
            outdated: vec![Browser::Chrome],
            last_scan: Some(Instant::now()),
            ..Default::default()
        };
        let output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(540.0, 460.0),
                )),
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default().show(root, |ui| {
                    assert!(!panel.show(ui, &rows, true));
                });
            },
        );
        let texts: Vec<String> = output
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        output.drop_without_applying_deltas();
        assert!(
            texts.iter().any(|s| s.contains("устаревшая версия расширения")),
            "{texts:?}"
        );
        assert!(
            texts.iter().any(|s| s.contains("кнопку обновления")),
            "{texts:?}"
        );
        assert!(
            texts.iter().any(|s| s == "Открыть страницу расширений"),
            "{texts:?}"
        );
    }
}
