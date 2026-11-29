//! Navigation and pages for the main window.

use eframe::egui;
use std::time::{Duration, Instant};

use super::status::{self, Action, Tone};
use super::{theme, widgets, App, DONATE_URL, TELEGRAM_GROUP_URL, TELEGRAM_KEYS_URL};
use crate::ops::{Cap, Cmd, InstallRow, Level, State};

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, Debug)]
enum Page {
    #[default]
    Overview,
    Integration,
    Settings,
    Log,
}

impl Page {
    const ALL: [Self; 4] = [Self::Overview, Self::Integration, Self::Settings, Self::Log];

    fn label(self) -> std::borrow::Cow<'static, str> {
        match self {
            Self::Overview => tr!("Overview", "Обзор", "نمای کلی"),
            Self::Integration => tr!("Integration", "Интеграция", "یکپارچه‌سازی"),
            Self::Settings => tr!("Settings", "Настройки", "تنظیمات"),
            Self::Log => tr!("Log", "Журнал", "گزارش"),
        }
    }

    fn icon(self) -> &'static str {
        match self {
            Self::Overview => widgets::OVERVIEW,
            Self::Integration => widgets::INTEGRATION,
            Self::Settings => widgets::SETTINGS,
            Self::Log => widgets::LOG,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Setup {
    OwnAddress,
    GroupCopy,
    GroupTelegram,
    GroupCode,
}

impl Setup {
    fn cap(self) -> Cap {
        match self {
            Self::OwnAddress => Cap::OwnProxy,
            Self::GroupCopy | Self::GroupTelegram | Self::GroupCode => Cap::GroupProxy,
        }
    }
}

#[derive(Default)]
pub(super) struct ViewState {
    page: Page,
    setup: Option<Setup>,
    focus_setup: bool,
    saving_proxy: Option<Cap>,
    proxy_saved: Option<(Cap, Result<(), String>)>,
    free_cmd_copied: bool,
    relay_path_copied: Option<Instant>,
    log_copied: Option<(Instant, bool)>,
    confirm_deactivation: bool,
    product_icons: std::collections::HashMap<crate::paid::PaidGroup, egui::TextureHandle>,
}

impl ViewState {
    fn open(&mut self, page: Page) {
        self.page = page;
        self.setup = None;
        self.focus_setup = false;
    }

    fn begin_setup(&mut self, setup: Setup) {
        self.open(Page::Settings);
        self.proxy_saved = None;
        self.highlight(setup);
    }

    fn highlight(&mut self, setup: Setup) {
        self.setup = Some(setup);
        self.focus_setup = true;
    }

    fn focus(&mut self, step: Setup, response: &egui::Response) {
        if self.setup == Some(step) && self.focus_setup {
            self.focus_setup = false;
            response.request_focus();
            response.scroll_to_me(Some(egui::Align::Center));
        }
    }

    fn is_setting_up(&self, cap: Cap) -> bool {
        self.setup.is_some_and(|step| step.cap() == cap)
    }

    pub(super) fn proxy_saved(&mut self, cap: Cap, result: Result<(), String>) {
        if self.saving_proxy != Some(cap) {
            return;
        }
        self.saving_proxy = None;
        if result.is_ok() && self.is_setting_up(cap) {
            self.open(Page::Overview);
        }
        self.proxy_saved = Some((cap, result));
    }
}

pub fn view(app: &mut App, ui: &mut egui::Ui) {
    let colors = theme::palette(ui);
    footer_panel(colors).show(ui, |ui| footer(app, ui));

    if let Some(progress) = progress_message(app) {
        egui::Panel::bottom("main-progress")
            .exact_size(34.0)
            .frame(strip_frame(colors).fill(colors.accent))
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.add(egui::Spinner::new().size(21.0).color(colors.on_accent));
                    ui.label(egui::RichText::new(progress).size(14.0).strong().color(colors.on_accent));
                });
            });
    }

    egui::Panel::left("main-nav")
        .exact_size(172.0)
        .resizable(false)
        .frame(
            egui::Frame::new()
                .fill(colors.chrome)
                .inner_margin(egui::Margin::symmetric(10, 16)),
        )
        .show_separator_line(true)
        .show(ui, |ui| navigation(app, ui));

    egui::CentralPanel::default()
        .frame(egui::Frame::new().fill(colors.bg))
        .show(ui, |ui| {
            if app.main_view.page == Page::Log {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(24, 20))
                    .show(ui, |ui| page_content(app, ui));
                return;
            }
                egui::ScrollArea::vertical()
                    .id_salt(("main-page", app.main_view.page))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Frame::new()
                            .inner_margin(egui::Margin::symmetric(24, 14))
                            .show(ui, |ui| page_content(app, ui));
                    });
        });
    deactivation_dialog(app, ui.ctx());
}

fn strip_frame(colors: &theme::Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(colors.chrome)
        .inner_margin(egui::Margin::symmetric(16, 5))
}

fn footer_panel(colors: &theme::Palette) -> egui::Panel {
    egui::Panel::bottom("main-footer")
        .exact_size(44.0)
        .frame(strip_frame(colors))
        .show_separator_line(true)
}

fn navigation(app: &mut App, ui: &mut egui::Ui) {
    let colors = theme::palette(ui);
    ui.spacing_mut().item_spacing.y = 4.0;
    for page in Page::ALL {
        let selected = page == app.main_view.page;
        let color = if selected {
            colors.accent_text
        } else {
            colors.text
        };
        let label = page.label();
        let button = egui::Button::selectable(
            selected,
            widgets::icon_text(page.icon(), label.as_ref(), color),
        )
        .fill(if selected { colors.soft } else { colors.card })
        .stroke(egui::Stroke::NONE)
        .min_size(egui::vec2(ui.available_width(), 36.0));
        if ui.add(button).clicked() && !selected {
            app.main_view.open(page);
            app.log_all_selected = false;
        }
    }
    ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
        if ui
            .link(widgets::text_icon(
                tr!("Donate", "Поддержать", "حمایت مالی").as_ref(),
                widgets::HEART,
                colors.accent_text,
            ))
            .clicked()
        {
            crate::utils::open_url_as_user(DONATE_URL);
        }
        if ui
            .link(widgets::text_icon(
                tr!("Telegram Group", "Группа в ТГ", "گروه تلگرام").as_ref(),
                widgets::SEND,
                colors.accent_text,
            ))
            .clicked()
        {
            crate::utils::open_url_as_user(TELEGRAM_GROUP_URL);
        }
        ui.add_space(4.0);
        language_selector_compact(app, ui);
    });
}

fn language_selector_compact(app: &mut App, ui: &mut egui::Ui) {
    let colors = theme::palette(ui);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for lang in crate::i18n::Language::ALL {
            let selected = app.language == lang;
            let short = match lang {
                crate::i18n::Language::En => "EN",
                crate::i18n::Language::Ru => "RU",
                crate::i18n::Language::Fa => "FA",
            };
            let btn = egui::Button::selectable(
                selected,
                egui::RichText::new(short)
                    .size(11.5)
                    .color(if selected { colors.accent_text } else { colors.muted }),
            )
            .fill(if selected { colors.soft } else { colors.chrome })
            .min_size(egui::vec2(32.0, 22.0));
            if ui
                .add(btn)
                .on_hover_text(lang.gui_name().as_ref())
                .clicked()
                && !selected
            {
                app.language = lang;
                crate::i18n::set(lang);
                app.worker.send(Cmd::SetLanguage(lang));
            }
        }
    });
}

fn page_content(app: &mut App, ui: &mut egui::Ui) {
    match app.main_view.page {
        Page::Overview => {
            title(app, ui, Page::Overview.label().as_ref());
            license(app, ui);
            #[cfg(debug_assertions)]
            if let Some(activation) = &mut app.store_test {
                activation.view(ui);
            }
            overview(app, ui);
        }
        Page::Integration => {
            title(app, ui, Page::Integration.label().as_ref());
            integration(app, ui);
        }
        Page::Settings => {
            title(app, ui, Page::Settings.label().as_ref());
            settings(app, ui);
        }
        Page::Log => journal(app, ui),
    }
}

fn license_header(ui: &mut egui::Ui, label: &str, active: bool) {
    let colors = theme::palette(ui);
    let (fill, ink, pad_x) = if active {
        (colors.soft, colors.accent_text, 7)
    } else {
        (egui::Color32::TRANSPARENT, colors.text, 0)
    };
    egui::Frame::new()
        .fill(fill)
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(pad_x, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(label).strong().color(ink));
        });
}

fn license(app: &mut App, ui: &mut egui::Ui) {
    let paid = crate::paid::enabled();
    let colors = theme::palette(ui);
    let group = app.status.as_ref().map(|status| status.group_proxy.clone());
    let saved = proxy_configured(app, Cap::GroupProxy);
    let free_rejected = saved && matches!(group.as_ref(), Some(State::Partial(_)));
    let free_active = saved && !free_rejected;
    #[cfg(windows)]
    let found_paid: Vec<crate::paid::PaidApp> = app
        .status
        .as_ref()
        .map(|status| {
            status
                .paid_apps
                .iter()
                .filter(|row| row.found && row.app.paid_implemented())
                .map(|row| row.app)
                .collect()
        })
        .unwrap_or_default();

    egui::Frame::new()
        .fill(colors.card)
        .corner_radius(egui::CornerRadius::same(theme::RADIUS))
        .inner_margin(egui::Margin::symmetric(14, 6))
        .stroke(egui::Stroke::new(1.0, colors.line))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            #[cfg(windows)]
            {
                let total_w = ui.available_width();
                let gap = 16.0;
                let item_gap = ui.spacing().item_spacing.x;
                let spacer = (gap - item_gap).max(0.0);
                let left_w = ((total_w - gap) * 0.5).floor().max(200.0);
                let right_w = (total_w - gap - left_w).max(200.0);
                let painter = ui.painter().clone();
                let (left_rect, right_rect) = ui
                    .horizontal_top(|ui| {
                        let left_rect = ui
                            .allocate_ui_with_layout(
                                egui::vec2(left_w, 0.0),
                                egui::Layout::top_down(egui::Align::LEFT),
                                |ui| {
                                    ui.set_min_width(left_w);
                                    ui.set_max_width(left_w);
                                    free_license_block(app, ui, free_active, free_rejected);
                                },
                            )
                            .response
                            .rect;
                        ui.add_space(spacer);
                        let right_rect = ui
                            .allocate_ui_with_layout(
                                egui::vec2(right_w, 0.0),
                                egui::Layout::top_down(egui::Align::LEFT),
                                |ui| {
                                    ui.set_min_width(right_w);
                                    ui.set_max_width(right_w);
                                    paid_license_block(app, ui, paid, &found_paid);
                                },
                            )
                            .response
                            .rect;
                        (left_rect, right_rect)
                    })
                    .inner;
                let divider_x = (left_rect.right() + right_rect.left()) / 2.0;
                let top = left_rect.top().min(right_rect.top());
                let bottom = left_rect.bottom().max(right_rect.bottom());
                painter.vline(
                    divider_x,
                    top..=bottom,
                    egui::Stroke::new(1.0, colors.line),
                );
            }
            #[cfg(not(windows))]
            let _ = paid;
            #[cfg(not(windows))]
            free_license_block(app, ui, free_active, free_rejected);

            if !free_active {
                let free_msg = match &app.main_view.proxy_saved {
                    Some((Cap::GroupProxy, Err(error))) => {
                        Some((colors.bad, crate::i18n::display(error)))
                    }
                    _ if app.main_view.free_cmd_copied => Some((
                        colors.ok,
                        tr!(
                            "License activation command copied. Send it to the Telegram group.",
                            "Команда для активации лицензии скопирована. Отправьте её в Телеграм группу.",
                            "دستور فعال‌سازی مجوز کپی شد. آن را به گروه تلگرام بفرستید."
                        ),
                    )),
                    _ => None,
                };
                if let Some((color, text)) = free_msg {
                    ui.add_space(3.0);
                    ui.add(
                        egui::Label::new(egui::RichText::new(text.as_ref()).size(12.0).color(color))
                            .wrap(),
                    );
                }
            }
        });
    ui.add_space(4.0);
}

fn free_license_block(
    app: &mut App,
    ui: &mut egui::Ui,
    free_active: bool,
    free_rejected: bool,
) {
    let colors = theme::palette(ui);
    license_header(ui, "FREE", free_active);
    ui.add_space(3.0);
    if free_active {
        ui.colored_label(
            colors.ok,
            tr!(
                "FREE license: active",
                "Лицензия FREE: активна",
                "مجوز FREE: فعال"
            )
            .as_ref(),
        );
        return;
    }

    if free_rejected {
        ui.colored_label(
            colors.bad,
            tr!("FREE code rejected", "Код FREE отклонён", "کد FREE رد شد").as_ref(),
        );
        ui.add_space(2.0);
    }

    let enabled = !app.is_busy() && app.main_view.saving_proxy.is_none();
    let mut enter = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if ui
            .add_enabled(
                enabled,
                egui::Button::new(tr!("Get FREE", "Получить FREE", "دریافت FREE").as_ref()),
            )
            .on_hover_text(
                tr!(
                    "Get FREE license: copy bot command and open Telegram group",
                    "Получить лицензию FREE: скопировать команду для бота и открыть Telegram-группу",
                    "دریافت مجوز FREE: کپی دستور ربات و باز کردن گروه تلگرام"
                )
                .as_ref(),
            )
            .clicked()
        {
            let command = format!("/ag+{}", crate::hwid::pc_code());
            if !crate::utils::set_clipboard_text(&command) {
                ui.ctx().copy_text(command);
            }
            crate::utils::open_url_as_user(TELEGRAM_KEYS_URL);
            app.main_view.free_cmd_copied = true;
            if app
                .main_view
                .proxy_saved
                .as_ref()
                .is_some_and(|(cap, _)| *cap == Cap::GroupProxy)
            {
                app.main_view.proxy_saved = None;
            }
        }
        let field = egui::TextEdit::singleline(&mut app.group_key_input)
            .hint_text(
                tr!(
                    "paste code from TG",
                    "вставьте код из ТГ",
                    "کد تلگرام را وارد کنید"
                )
                .as_ref(),
            )
            .desired_width(ui.available_width().max(100.0))
            .margin(egui::Margin::symmetric(7, 3))
            .background_color(colors.sunken);
        let response = ui.add_enabled(enabled, field).on_hover_text(
            tr!(
                "Paste the code from Telegram. Right-click to paste from clipboard",
                "Вставьте код из Telegram. Правый клик — вставить из буфера",
                "کد تلگرام را وارد کنید. راست‌کلیک برای چسباندن از کلیپ‌بورد"
            )
            .as_ref(),
        );
        if response.secondary_clicked() && enabled {
            if let Some(text) = crate::utils::clipboard_text() {
                app.group_key_input = text.trim().to_string();
            }
        }
        enter = response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
    });
    ui.add_space(3.0);
    let can_activate = enabled && !app.group_key_input.trim().is_empty();
    let clicked = ui
        .add_enabled(
            can_activate,
            egui::Button::new(
                tr!(
                    "Activate license",
                    "Активировать лицензию",
                    "فعال‌سازی مجوز"
                )
                .as_ref(),
            ),
        )
        .clicked();
    if clicked || (can_activate && enter) {
        let text = app.group_key_input.trim().to_string();
        app.main_view.saving_proxy = Some(Cap::GroupProxy);
        app.main_view.proxy_saved = None;
        app.main_view.free_cmd_copied = false;
        app.worker.send(Cmd::SetGroupKey { text, enable: true });
    }
}

#[cfg(windows)]
fn paid_license_block(
    app: &mut App,
    ui: &mut egui::Ui,
    paid: bool,
    found_paid: &[crate::paid::PaidApp],
) {
    let colors = theme::palette(ui);
    let paid_active =
        paid && !(app.paid_activation.checked_once() && !app.paid_activation.eligible());
    license_header(ui, "PAID", paid_active);
    ui.add_space(3.0);
    app.paid_activation.view_compact(ui, found_paid);
    if let Some((color, text)) = paid_status_line(app, colors, paid) {
        ui.add_space(3.0);
        ui.add(egui::Label::new(egui::RichText::new(text).size(12.0).color(color)).wrap());
    }
}

#[cfg(windows)]
fn paid_status_line(
    app: &App,
    colors: &theme::Palette,
    paid: bool,
) -> Option<(egui::Color32, String)> {
    if paid {
        if app.paid_activation.checked_once() && !app.paid_activation.eligible() {
            Some((
                colors.bad,
                app.paid_activation
                    .reason()
                    .and_then(crate::paid::LicenseReason::user_message)
                    .unwrap_or_else(|| {
                        tr_raw!(
                            "PAID license is inactive or revoked — disable PAID",
                            "Лицензия PAID неактивна или отозвана — отключите PAID",
                            "مجوز PAID غیرفعال یا لغو شده است — PAID را غیرفعال کنید"
                        )
                    })
                    .to_string(),
            ))
        } else if let Some(until) = app.paid_activation.expires_at() {
            Some((
                colors.ok,
                trf_raw!(
                    "License valid until {}",
                    "Лицензия действует до {}",
                    "مجوز تا {} معتبر است",
                    crate::paid::format_moscow_expiry(until)
                ),
            ))
        } else if app.paid_activation.license_started() {
            Some((
                colors.ok,
                tr_raw!("License is active", "Лицензия действует", "مجوز فعال است").to_string(),
            ))
        } else {
            Some((
                colors.ok,
                tr_raw!(
                    "PAID routing enabled",
                    "Маршрутизация PAID включена",
                    "مسیریابی PAID فعال است"
                )
                .to_string(),
            ))
        }
    } else if app.paid_activation.eligible() {
        let msg = if let Some(until) = app.paid_activation.expires_at() {
            trf_raw!(
                "PAID license issued, not enabled · until {}",
                "Лицензия PAID выдана, не включена · до {}",
                "مجوز PAID صادر شده، غیرفعال · تا {}",
                crate::paid::format_moscow_expiry(until)
            )
        } else {
            tr_raw!(
                "PAID license issued, not enabled",
                "Лицензия PAID выдана, не включена",
                "مجوز PAID صادر شده، اما فعال نیست"
            )
            .into()
        };
        Some((colors.ok, msg))
    } else if let Some(msg) = app
        .paid_activation
        .reason()
        .and_then(crate::paid::LicenseReason::user_message)
    {
        Some((colors.bad, msg.to_string()))
    } else if app.paid_activation.has_device() {
        Some((
            colors.muted,
            tr_raw!(
                "Awaiting PAID issuance",
                "Ожидается выдача PAID",
                "در انتظار صدور PAID"
            )
            .to_string(),
        ))
    } else {
        None
    }
}

#[cfg(windows)]
fn elevate_button(app: &mut App, ui: &mut egui::Ui) {
    if !app.status.as_ref().is_some_and(|s| !s.admin) {
        return;
    }
    if widgets::command(
        ui,
        widgets::KEY,
        tr!(
            "Restart as administrator",
            "Перезапустить от имени администратора",
            "راه‌اندازی مجدد با دسترسی مدیر"
        )
        .as_ref(),
        false,
        !app.is_busy(),
    )
    .clicked()
    {
        app.request_elevation();
    }
}

fn title(app: &mut App, ui: &mut egui::Ui, text: &str) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(text).size(24.0).strong());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            theme_toggle(app, ui);
            super::update_controls::update_button(app, ui);
            #[cfg(windows)]
            elevate_button(app, ui);
        });
    });
    ui.add_space(4.0);
}

fn theme_toggle(app: &mut App, ui: &mut egui::Ui) {
    if let (_, Some(next)) = theme_toggle_button(app.theme, ui) {
        app.theme = next;
        theme::set_preference(ui.ctx(), next);
        app.worker.send(Cmd::SetTheme(next));
    }
}

fn theme_toggle_button(
    current: crate::settings::ThemeMode,
    ui: &mut egui::Ui,
) -> (egui::Response, Option<crate::settings::ThemeMode>) {
    let colors = theme::palette(ui);
    let dark = ui.visuals().dark_mode;
    let icon = if dark { widgets::SUN } else { widgets::MOON };
    let mut hint = if dark {
        tr_raw!(
            "Switch to light theme",
            "Переключить на светлую тему",
            "تغییر به پوسته روشن"
        )
        .to_string()
    } else {
        tr_raw!(
            "Switch to dark theme",
            "Переключить на тёмную тему",
            "تغییر به پوسته تاریک"
        )
        .to_string()
    };
    if current != crate::settings::ThemeMode::System {
        hint.push('\n');
        hint.push_str(tr_raw!(
            "Right-click — system theme",
            "Правый клик — системная тема",
            "راست‌کلیک — پوسته سیستم"
        ));
    }
    let resp = ui
        .add(
            egui::Button::new(
                egui::RichText::new(icon)
                    .font(theme::icon_font(17.0))
                    .color(colors.muted),
            )
            .frame_when_inactive(false)
            .min_size(egui::vec2(32.0, 32.0)),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(crate::i18n::display(&hint).as_ref());
    let next = if resp.clicked() {
        Some(if dark {
            crate::settings::ThemeMode::Light
        } else {
            crate::settings::ThemeMode::Dark
        })
    } else if resp.secondary_clicked() && current != crate::settings::ThemeMode::System {
        Some(crate::settings::ThemeMode::System)
    } else {
        None
    };
    (resp, next)
}

/// Everything the verdict is made of, read off the window's own state.
fn facts(app: &App) -> Option<status::Facts> {
    let s = app.status.as_ref()?;
    Some(status::Facts::read(s, &app.gate, app.gate_at.elapsed()))
}

fn status_card(app: &mut App, ui: &mut egui::Ui) {
    let colors = theme::palette(ui);
    let Some(f) = facts(app) else {
        widgets::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(16.0));
                ui.label(
                    egui::RichText::new(
                        tr!(
                            "Checking system…",
                            "Проверяю систему…",
                            "در حال بررسی سیستم…"
                        )
                        .as_ref(),
                    )
                    .size(15.0),
                );
            });
        });
        return;
    };
    let h = status::headline(&f);
    let (icon, accent, fill) = match h.tone {
        Tone::Ok => (widgets::ANSWER, colors.accent_text, colors.soft),
        Tone::Wait => (widgets::WAIT, colors.accent_text, colors.soft),
        Tone::Fixing => (widgets::REPAIR, colors.warn, colors.card),
        Tone::Action => (widgets::ALERT, colors.bad, colors.card),
        Tone::Off => (widgets::POWER, colors.muted, colors.card),
    };
    // Ages on the card count up on their own; without a repaint «минуту назад»
    // would stay «минуту назад» until the mouse moved.
    if f.refusal.is_some() || f.answer.is_some() || f.dropped.is_some() || f.verify.is_some() {
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }

    let busy = app.is_busy();
    let mut pressed: Option<Action> = None;
    let mut copy = false;
    let mut reveal: Option<std::path::PathBuf> = None;
    egui::Frame::new()
        .fill(fill)
        .corner_radius(egui::CornerRadius::same(theme::RADIUS))
        .inner_margin(egui::Margin::symmetric(16, 11))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(34.0, 34.0), egui::Sense::hover());
                ui.painter().rect_filled(rect, egui::CornerRadius::same(6), colors.bg);
                ui.painter().text(
                    rect.center(), egui::Align2::CENTER_CENTER, icon, theme::icon_font(19.0), accent,
                );
                if h.tone == Tone::Ok {
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new(
                                tr!(
                                    "Model replied",
                                    "Модель ответила",
                                    "مدل پاسخ داد"
                                )
                                .as_ref(),
                            )
                            .size(22.0)
                            .strong(),
                        );
                        if let Some(ago) = f.answer {
                            ui.label(
                                egui::RichText::new(trf!(
                                    "Last reply {}",
                                    "Последний ответ {}",
                                    "آخرین پاسخ {}",
                                    status::ago_text(ago)
                                ))
                                .size(12.5)
                                .color(colors.muted),
                            );
                        }
                    });
                    if let Some(route) = f.route.as_deref().filter(|r| !r.is_empty()) {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            route_badge_box(ui, route, colors);
                        });
                    }
                } else {
                    ui.label(
                        egui::RichText::new(crate::i18n::display(&h.title).as_ref())
                            .size(22.0)
                            .strong(),
                    );
                }
            });
            if h.tone != Tone::Ok {
                ui.label(
                    egui::RichText::new(crate::i18n::display(&h.detail).as_ref())
                        .size(13.5)
                        .color(colors.text),
                );
            }
            let exclusion_path = status::exclusion_path(&f, &h);
            if h.action.is_some() || exclusion_path.is_some() {
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    if let Some(action) = h.action {
                        if widgets::primary(ui, action.label().as_ref(), !busy).clicked() {
                            pressed = Some(action);
                        }
                    }
                    if let Some(path) = &exclusion_path {
                        let copied = app
                            .main_view
                            .relay_path_copied
                            .is_some_and(|at| at.elapsed() < Duration::from_secs(4));
                        let label = if copied {
                            tr!("Path copied", "Путь скопирован", "مسیر کپی شد")
                        } else {
                            tr!("Copy path", "Скопировать путь", "کپی مسیر")
                        };
                        if widgets::command(ui, widgets::COPY, label.as_ref(), false, true)
                            .on_hover_text(trf!(
                                "Copy path {path} to add to antivirus, firewall, or VPN exclusions",
                                "Скопировать путь {path} для добавления в исключения антивируса, файрвола или VPN",
                                "کپی مسیر {path} برای افزودن به استثناهای آنتی‌ویروس، فایروال یا VPN"
                            ))
                            .clicked()
                        {
                            if !crate::utils::set_clipboard_text(path) {
                                ui.ctx().copy_text(path.clone());
                            }
                            app.main_view.relay_path_copied = Some(Instant::now());
                        }
                        if copied {
                            ui.ctx().request_repaint_after(Duration::from_millis(500));
                        }
                    }
                });
            }
            if super::report::ENABLED {
                ui.add_space(6.0);
                let saved = app
                    .report_saved
                    .clone()
                    .filter(|(at, _)| at.elapsed() < REPORT_SHOWN_FOR);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(
                                egui::RichText::new(
                                    tr!("Save report", "Сохранить отчёт", "ذخیره گزارش").as_ref(),
                                )
                                .size(12.5),
                            ),
                        )
                        .on_hover_text(
                            tr!(
                                "Everything needed to see why Antigravity is or isn't replying — in one file on your Desktop: attach it to your message",
                                "Всё, что нужно, чтобы понять, почему Antigravity отвечает или нет — одним файлом на рабочем столе: приложите его к сообщению",
                                "تمام اطلاعات لازم برای بررسی وضعیت Antigravity — در یک فایل روی دسکتاپ: آن را به پیام خود پیوست کنید"
                            )
                            .as_ref(),
                        )
                        .clicked()
                    {
                        copy = true;
                    }
                    if let Some((_, path)) = &saved {
                        if ui
                            .add(egui::Button::new(
                                egui::RichText::new(
                                    tr!("Show file", "Показать файл", "نمایش فایل").as_ref(),
                                )
                                .size(12.5),
                            ))
                            .on_hover_text(
                                tr!(
                                    "Open folder with report",
                                    "Открыть папку с отчётом",
                                    "باز کردن پوشه گزارش"
                                )
                                .as_ref(),
                            )
                            .clicked()
                        {
                            reveal = Some(path.clone());
                        }
                    }
                });
                if let Some((_, path)) = &saved {
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(trf!(
                            "Report saved to Desktop: \"{}\". Attach this file to your message.",
                            "Отчёт сохранён на рабочий стол: «{}». Приложите этот файл к сообщению.",
                            "گزارش در دسکتاپ ذخیره شد: «{}». این فایل را به پیام خود پیوست کنید.",
                            path.file_name()
                                .map(|f| f.to_string_lossy().into_owned())
                                .unwrap_or_default()
                        ))
                        .size(12.5)
                        .color(theme::palette(ui).ok),
                    );
                    ui.ctx().request_repaint_after(Duration::from_millis(500));
                }
                if app
                    .report_clipboard_at
                    .is_some_and(|at| at.elapsed() < REPORT_SHOWN_FOR)
                {
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(
                            tr!(
                                "Could not save file — report copied, paste it into your message.",
                                "Файл сохранить не удалось — отчёт скопирован, вставьте его в сообщение.",
                                "ذخیره فایل ممکن نشد — گزارش کپی شد، آن را در پیام خود جای‌گذاری کنید."
                            )
                            .as_ref(),
                        )
                        .size(12.5)
                        .color(theme::palette(ui).warn),
                    );
                    ui.ctx().request_repaint_after(Duration::from_millis(500));
                }
            }
        });

    match pressed {
        Some(Action::EnableAll) => app.worker.send(Cmd::EnableAll),
        Some(Action::Repair) => app.worker.send(Cmd::Repair),
        Some(Action::Elevate) => app.request_elevation(),
        Some(Action::Verify) => {
            if let Some((_, url)) = &f.verify {
                crate::utils::open_url_as_user(url);
            }
        }
        None => {}
    }
    if copy {
        let text = super::report::build(app.status.as_ref(), &app.gate);
        // The clipboard as well, always: it costs nothing and a user who would
        // rather paste still can.
        ui.ctx().copy_text(text.clone());
        let now = std::time::Instant::now();
        match crate::utils::desktop_dir()
            .and_then(|dir| crate::utils::save_text_file(&dir, crate::utils::REPORT_FILE, &text))
        {
            Some(path) => {
                app.report_saved = Some((now, path));
                app.report_clipboard_at = None;
            }
            None => {
                app.report_saved = None;
                app.report_clipboard_at = Some(now);
            }
        }
    }
    if let Some(path) = reveal {
        crate::utils::reveal_in_explorer(&path);
    }
    if f.relay_uses_vpn {
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(status::vpn_traffic_notice().as_ref())
                .color(theme::palette(ui).warn),
        );
        vpn_exclusion_button(app, ui, &f);
    }
}

fn route_badge_box(ui: &mut egui::Ui, route: &str, colors: &theme::Palette) -> egui::Rect {
    let title = egui::RichText::new(tr!("Route", "Маршрут", "مسیر").as_ref())
        .size(11.5)
        .color(colors.muted);
    let value = egui::RichText::new(crate::i18n::display(route).as_ref())
        .size(13.5)
        .strong();
    let title_galley = egui::WidgetText::from(title).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Small,
    );
    let value_galley = egui::WidgetText::from(value).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Body,
    );
    let title_size = title_galley.size();
    let value_size = value_galley.size();
    let inner_w = title_size.x.max(value_size.x);
    let line_gap = 2.0;
    let inner_h = title_size.y + line_gap + value_size.y;
    egui::Frame::new()
        .fill(colors.bg)
        .stroke(egui::Stroke::new(1.0, colors.line))
        .corner_radius(egui::CornerRadius::same(theme::RADIUS_SMALL))
        .inner_margin(egui::Margin::symmetric(12, 6))
        .show(ui, |ui| {
            let (rect, _) =
                ui.allocate_exact_size(egui::vec2(inner_w, inner_h), egui::Sense::hover());
            let painter = ui.painter();
            painter.galley(rect.min, title_galley, colors.muted);
            painter.galley(
                egui::pos2(rect.left(), rect.top() + title_size.y + line_gap),
                value_galley,
                colors.text,
            );
        })
        .response
        .rect
}

/// How long the card goes on saying where the report was saved. Four seconds
/// was right for «скопировано»; this one is an instruction to go and find a
/// file and attach it, and the user is in another window by then.
const REPORT_SHOWN_FOR: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Antigravity: the three switches anyone needs, and the installs
// ---------------------------------------------------------------------------

fn overview(app: &mut App, ui: &mut egui::Ui) {
    status_card(app, ui);
    ui.add_space(6.0);
    if ui.available_width() >= 620.0 {
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.x = 24.0;
            let painter = ui.painter().clone();
            ui.columns(2, |columns| {
                account_controls(app, &mut columns[0]);
                network_controls(app, &mut columns[1]);
                let left = columns[0].min_rect();
                let right = columns[1].min_rect();
                painter.vline(
                    (left.right() + right.left()) / 2.0,
                    left.top()..=left.bottom().max(right.bottom()),
                    egui::Stroke::new(1.0, theme::palette(&columns[0]).line),
                );
            });
        });
    } else {
        account_controls(app, ui);
        ui.add_space(8.0);
        network_controls(app, ui);
    }
}

fn section_title(ui: &mut egui::Ui, label: &str) {
    ui.label(egui::RichText::new(label).size(15.0).strong());
}

fn account_controls(app: &mut App, ui: &mut egui::Ui) {
    section_title(ui, tr!("Controls", "Управление", "کنترل‌ها").as_ref());
    cap_row(app, ui, Cap::ClientPatch);
    ui.separator();
    bypass_master(app, ui);
    ui.separator();
    cap_row(app, ui, Cap::Watchdog);
    #[cfg(windows)]
    {
        ui.separator();
        app.startup.view(ui);
    }
}

fn network_controls(app: &mut App, ui: &mut egui::Ui) {
    section_title(
        ui,
        tr!("Network & proxy", "Сеть и прокси", "شبکه و پروکسی").as_ref(),
    );
    let caps = [Cap::Dns, Cap::LocalProxy, Cap::OwnProxy];
    for (index, cap) in caps.into_iter().enumerate() {
        if index > 0 {
            ui.separator();
        }
        cap_row(app, ui, cap);
    }
}

fn control_label(ui: &mut egui::Ui, icon: &str, title: &str, hint: &str) {
    let colors = theme::palette(ui);
    ui.add(egui::Label::new(widgets::icon_text(
        icon,
        title,
        colors.text,
    )))
    .on_hover_text(hint);
}

fn bypass_master(app: &mut App, ui: &mut egui::Ui) {
    let ag_paid = crate::paid::antigravity_enabled();
    let mut on = !ag_paid && app.status.as_ref().is_some_and(|s| s.bypass_on());
    let enabled = !ag_paid && app.status.is_some() && !app.is_busy();
    let bypass_title = tr!(
        "Bypass error 400",
        "Обход ошибки 400",
        "دور زدن خطای 400"
    );
    let flipped = widgets::switch_row(ui, &mut on, enabled, bypass_title.as_ref(), |ui| {
        let desc = if ag_paid {
            tr!(
                "Disabled while PAID mode is active for Antigravity.",
                "Отключено, пока для Antigravity включён режим PAID.",
                "تا زمانی که حالت PAID برای Antigravity فعال است، غیرفعال است."
            )
        } else {
            crate::i18n::display(status::bypass_text().1)
        };
        control_label(ui, widgets::ROUTE, bypass_title.as_ref(), desc.as_ref());
        if ag_paid {
            ui.label(
                egui::RichText::new(
                    tr!(
                        "Disabled: Antigravity PAID is active",
                        "Отключено: активен Antigravity PAID",
                        "غیرفعال: Antigravity PAID فعال است"
                    )
                    .as_ref(),
                )
                .size(12.0)
                .color(theme::palette(ui).muted),
            );
        }
    });
    if flipped {
        let group_configured = app
            .status
            .as_ref()
            .is_some_and(|s| s.group_proxy_configured);
        for cap in crate::ops::bypass_order(on, group_configured) {
            app.worker.send(Cmd::Set(cap, on));
        }
    }
}

fn integration(app: &mut App, ui: &mut egui::Ui) {
    let Some(status) = app.status.as_ref() else {
        ui.horizontal(|ui| {
            ui.add(egui::Spinner::new().size(14.0));
            widgets::hint(
                ui,
                tr!("Searching…", "Идёт поиск…", "در حال جستجو…").as_ref(),
            );
        });
        return;
    };
    let rows = status.installs.clone();
    let paid_apps = status.paid_apps.clone();
    let colors = theme::palette(ui);
    #[cfg(windows)]
    let (paid_active, paid_protected) = {
        let active = crate::paid::active_apps();
        (
            !active.is_empty(),
            !active.is_empty() && crate::paid_windows::kill_switch_configured(&active),
        )
    };
    #[cfg(not(windows))]
    let (paid_active, paid_protected) = (false, false);
    #[cfg(windows)]
    let paid_eligible = app.paid_activation.eligible();
    #[cfg(not(windows))]
    let paid_eligible = false;
    #[cfg(windows)]
    let paid_busy = app.paid_activation.busy();
    #[cfg(not(windows))]
    let paid_busy = false;
    egui::Frame::new()
        .fill(colors.card)
        .corner_radius(egui::CornerRadius::same(theme::RADIUS))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .stroke(egui::Stroke::new(1.0, colors.line))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if paid_protected {
                ui.colored_label(
                    colors.ok,
                    tr!(
                        "PAID mode protects traffic against leaks.",
                        "Режим PAID защищает трафик от утечек.",
                        "حالت PAID از نشت ترافیک جلوگیری می‌کند."
                    )
                    .as_ref(),
                );
            } else if paid_active {
                ui.colored_label(
                    colors.muted,
                    tr!(
                        "PAID protection not yet confirmed. See Log for details.",
                        "Защита PAID ещё не подтверждена. Подробности в журнале.",
                        "محافظت PAID هنوز تأیید نشده است. جزئیات در گزارش."
                    )
                    .as_ref(),
                );
            } else if paid_eligible {
                ui.colored_label(
                    colors.ok,
                    tr!(
                        "PAID license ready — select IDEs using the switches below.",
                        "Лицензия PAID готова — выберите нужные IDE переключателями ниже.",
                        "مجوز PAID آماده است — IDEهای مورد نظر را با کلیدهای زیر انتخاب کنید."
                    )
                    .as_ref(),
                );
            } else {
                widgets::hint(
                    ui,
                    tr!(
                        "FREE is supported only for Antigravity. For other IDEs and PAID routing, activate PAID on the Overview tab.",
                        "FREE поддерживается только для Antigravity. Для остальных IDE и маршрута PAID активируйте PAID на вкладке «Обзор».",
                        "حالت FREE فقط برای Antigravity پشتیبانی می‌شود. برای سایر IDEها و مسیر PAID، مجوز PAID را در تب «نمای کلی» فعال کنید."
                    )
                    .as_ref(),
                );
            }
            #[cfg(windows)]
            if let Some(msg) = app.paid_activation.status_message() {
                ui.label(
                    egui::RichText::new(crate::i18n::display(msg).as_ref())
                        .size(12.5)
                        .color(colors.muted),
                );
            }
        });
    ui.add_space(10.0);

    let mut toggle_app: Option<(crate::paid::PaidApp, bool)> = None;
    integration_group(
        app,
        ui,
        "Antigravity",
        &rows,
        &paid_apps,
        paid_eligible,
        paid_busy,
        &mut toggle_app,
    );
    ui.add_space(12.0);
    let idle = !app.is_busy() && !paid_busy;
    paid_group_section(
        &mut app.main_view,
        ui,
        "Claude",
        crate::paid::PaidGroup::Claude,
        &paid_apps,
        idle,
        paid_eligible,
        &mut toggle_app,
    );
    ui.add_space(12.0);
    paid_group_section(
        &mut app.main_view,
        ui,
        "ChatGPT",
        crate::paid::PaidGroup::Codex,
        &paid_apps,
        idle,
        paid_eligible,
        &mut toggle_app,
    );

    #[cfg(windows)]
    if let Some((toggled, turn_on)) = toggle_app {
        let mut next = crate::paid::active_apps();
        if turn_on {
            if !next.contains(&toggled) {
                next.push(toggled);
            }
        } else {
            next.retain(|item| *item != toggled);
        }
        app.paid_activation.request_apps(next, ui.ctx());
    }
    #[cfg(not(windows))]
    let _ = toggle_app;
}

fn paid_app_for_label(label: &str) -> Option<crate::paid::PaidApp> {
    match label {
        "Antigravity 2.0" => Some(crate::paid::PaidApp::AntigravityDesktop),
        "Antigravity IDE" => Some(crate::paid::PaidApp::AntigravityIde),
        "Antigravity CLI" => Some(crate::paid::PaidApp::AntigravityCli),
        "Antigravity для VS Code"
        | "Antigravity for VS Code"
        | "Antigravity برای VS Code" => Some(crate::paid::PaidApp::AntigravityVscode),
        _ => None,
    }
}

fn integration_group(
    app: &mut App,
    ui: &mut egui::Ui,
    name: &str,
    rows: &[InstallRow],
    paid_apps: &[crate::paid::PaidAppStatus],
    paid_eligible: bool,
    paid_busy: bool,
    toggle_app: &mut Option<(crate::paid::PaidApp, bool)>,
) {
    let colors = theme::palette(ui);
    ui.horizontal(|ui| {
        product_icon(&mut app.main_view, ui, crate::paid::PaidGroup::Antigravity);
        section_title(ui, name);
        widgets::badge(ui, "FREE", colors.chrome, colors.muted);
        widgets::badge(ui, "PAID", colors.soft, colors.accent_text);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let found = rows.iter().filter(|row| row.path.is_some()).count();
            ui.label(
                egui::RichText::new(trf!(
                    "Found {found} of {}",
                    "Найдено {found} из {}",
                    "یافت شد: {found} از {}",
                    rows.len()
                ))
                .size(12.5)
                .color(colors.muted),
            );
        });
    });
    ui.separator();
    for (index, row) in rows.iter().enumerate() {
        if index > 0 {
            ui.separator();
        }
        let paid_status = paid_app_for_label(row.label)
            .and_then(|kind| paid_apps.iter().find(|item| item.app == kind));
        ui.push_id(index, |ui| {
            integration_row(
                app,
                ui,
                row,
                paid_status,
                paid_eligible,
                paid_busy,
                toggle_app,
            )
        });
    }
}

fn integration_row(
    app: &mut App,
    ui: &mut egui::Ui,
    row: &InstallRow,
    paid_status: Option<&crate::paid::PaidAppStatus>,
    paid_eligible: bool,
    paid_busy: bool,
    toggle_app: &mut Option<(crate::paid::PaidApp, bool)>,
) {
    let colors = theme::palette(ui);
    let enabled = !app.is_busy();
    ui.horizontal(|ui| {
        let label = ui.label(crate::i18n::display(row.label).as_ref());
        if let Some(path) = &row.path {
            label.on_hover_text(path.display().to_string());
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if let Some(status) = paid_status {
                let mut paid_on = status.active;
                let can_toggle = cfg!(windows)
                    && !app.is_busy()
                    && !paid_busy
                    && row.path.is_some()
                    && status.app.paid_implemented()
                    && (paid_eligible || paid_on);
                let tip = if row.path.is_none() {
                    tr!(
                        "Application not found",
                        "Приложение не найдено",
                        "برنامه یافت نشد"
                    )
                } else if !paid_eligible && !status.active {
                    tr!(
                        "An issued PAID license is required",
                        "Нужна выданная лицензия PAID",
                        "مجوز PAID صادرشده لازم است"
                    )
                } else if status.active {
                    tr!(
                        "Disable PAID for this app",
                        "Отключить PAID для этого приложения",
                        "غیرفعال کردن PAID برای این برنامه"
                    )
                } else {
                    tr!(
                        "Enable PAID for this app",
                        "Включить PAID для этого приложения",
                        "فعال کردن PAID برای این برنامه"
                    )
                };
                if route_switch(ui, status.app, &mut paid_on, can_toggle, tip.as_ref()).changed() {
                    *toggle_app = Some((status.app, paid_on));
                }
            }
            let edit = ui.add_enabled(
                enabled,
                egui::Button::new(widgets::icon_text(widgets::FOLDER, "", colors.muted))
                    .frame_when_inactive(false)
                    .min_size(egui::vec2(32.0, 28.0)),
            );
            if edit
                .on_hover_text(
                    tr!(
                        "Specify path manually",
                        "Указать путь вручную",
                        "تعیین دستی مسیر"
                    )
                    .as_ref(),
                )
                .clicked()
            {
                app.path_dialog = Some(
                    row.path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                );
            }
            if let Some(path) = &row.path {
                if row.manual
                    && ui
                        .add_enabled(
                            enabled,
                            egui::Button::new(
                                tr!("Remove", "Отключить", "حذف").as_ref(),
                            ),
                        )
                        .clicked()
                {
                    app.worker.send(Cmd::ForgetPath(path.clone()));
                }
                if row.patched == Some(false)
                    && widgets::command(
                        ui,
                        widgets::REPAIR,
                        tr!("Patch", "Пропатчить", "اعمال پچ").as_ref(),
                        false,
                        enabled,
                    )
                    .clicked()
                {
                    app.worker.send(Cmd::PatchInstall(path.clone()));
                }
            }
            let (icon, text, color) = match (&row.path, row.patched) {
                (None, _) => ("", tr!("Not found", "Не найден", "یافت نشد"), colors.muted),
                (Some(_), Some(true)) => (
                    widgets::CHECK,
                    tr!("Patched", "Патч применён", "پچ اعمال شده"),
                    colors.ok,
                ),
                (Some(_), Some(false)) => (
                    "",
                    tr!("Not patched", "Без патча", "بدون پچ"),
                    colors.muted,
                ),
                (Some(_), None) => (
                    "",
                    tr!("Not checked", "Патч не проверен", "بررسی نشده"),
                    colors.muted,
                ),
            };
            ui.label(widgets::icon_text(icon, text.as_ref(), color));
        });
    });
}

fn product_icon(state: &mut ViewState, ui: &mut egui::Ui, group: crate::paid::PaidGroup) {
    let texture = state.product_icons.entry(group).or_insert_with(|| {
        ui.ctx().load_texture(
            format!("{group:?}-group-icon"),
            super::icon::product_image(group),
            egui::TextureOptions::LINEAR,
        )
    });
    let mut icon = egui::Image::new((texture.id(), egui::vec2(20.0, 20.0)));
    if group == crate::paid::PaidGroup::Codex {
        icon = icon.tint(theme::palette(ui).text);
    }
    ui.add(icon);
}

fn route_switch(
    ui: &mut egui::Ui,
    app: crate::paid::PaidApp,
    paid: &mut bool,
    enabled: bool,
    tip: &str,
) -> egui::Response {
    let colors = theme::palette(ui);
    // The action column is laid out from the right.
    ui.label(egui::RichText::new("PAID").size(11.5).color(if *paid {
        colors.accent_text
    } else {
        colors.muted
    }));
    let ordinary = if app.supports_free() {
        std::borrow::Cow::Borrowed("FREE")
    } else {
        tr!("Normal", "Обычный", "عادی")
    };
    let label = trf!(
        "Route {} — {ordinary} / PAID",
        "Маршрут {} — {ordinary} / PAID",
        "مسیر {} — {ordinary} / PAID",
        app.label()
    );
    let response = widgets::switch(ui, paid, enabled, &label).on_hover_text(tip);
    ui.label(egui::RichText::new(ordinary.as_ref()).size(11.5).color(if *paid {
        colors.muted
    } else {
        colors.text
    }));
    response
}

fn paid_group_section(
    state: &mut ViewState,
    ui: &mut egui::Ui,
    title: &str,
    group: crate::paid::PaidGroup,
    paid_apps: &[crate::paid::PaidAppStatus],
    idle: bool,
    paid_eligible: bool,
    toggle_app: &mut Option<(crate::paid::PaidApp, bool)>,
) {
    let colors = theme::palette(ui);
    let items: Vec<&crate::paid::PaidAppStatus> = paid_apps
        .iter()
        .filter(|item| item.app.group() == group)
        .collect();
    if items.is_empty() {
        return;
    }
    let found = items.iter().filter(|item| item.found).count();
    ui.horizontal(|ui| {
        product_icon(state, ui, group);
        section_title(ui, title);
        widgets::badge(ui, "PAID", colors.soft, colors.accent_text);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                egui::RichText::new(trf!(
                    "Found {found} of {}",
                    "Найдено {found} из {}",
                    "یافت شد: {found} از {}",
                    items.len()
                ))
                .size(12.5)
                .color(colors.muted),
            );
        });
    });
    ui.separator();
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            ui.separator();
        }
        ui.push_id((title, index), |ui| {
            ui.horizontal(|ui| {
                let label = ui.label(item.app.label());
                if let Some(hint) = &item.path_hint {
                    label.on_hover_text(hint);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut on = item.active;
                    let implemented = item.app.paid_implemented();
                    let can_toggle = cfg!(windows)
                        && idle
                        && item.found
                        && implemented
                        && (paid_eligible || on);
                    let tip = if let Some(reason) = item.app.unavailable_reason() {
                        crate::i18n::display(reason)
                    } else if !item.found {
                        tr!(
                            "Application not found",
                            "Приложение не найдено",
                            "برنامه یافت نشد"
                        )
                    } else if !paid_eligible && !item.active {
                        tr!(
                            "An issued PAID license is required",
                            "Нужна выданная лицензия PAID",
                            "مجوز PAID صادرشده لازم است"
                        )
                    } else if item.active {
                        tr!(
                            "Disable PAID for this app",
                            "Отключить PAID для этого приложения",
                            "غیرفعال کردن PAID برای این برنامه"
                        )
                    } else if item.app == crate::paid::PaidApp::CodexCli {
                        tr!(
                            "Enable PAID for Codex CLI in new PowerShell sessions",
                            "Включить PAID для Codex CLI в новых сеансах PowerShell",
                            "فعال کردن PAID برای Codex CLI در نشست‌های جدید PowerShell"
                        )
                    } else {
                        tr!(
                            "Enable PAID for this app",
                            "Включить PAID для этого приложения",
                            "فعال کردن PAID برای این برنامه"
                        )
                    };
                    if route_switch(ui, item.app, &mut on, can_toggle, tip.as_ref()).changed() {
                        *toggle_app = Some((item.app, on));
                    }
                    if !item.found {
                        ui.label(
                            egui::RichText::new(
                                tr!("Not found", "Не найден", "یافت نشد").as_ref(),
                            )
                            .size(13.0)
                            .color(colors.muted),
                        );
                    } else if let Some(reason) = item.app.unavailable_reason() {
                        ui.label(
                            egui::RichText::new(crate::i18n::display(reason).as_ref())
                                .size(13.0)
                                .color(colors.muted),
                        );
                    }
                });
            });
        });
    }
}

/// Debug builds can unfold network diagnostics on start.
fn dev_open() -> bool {
    cfg!(debug_assertions) && std::env::var_os("AG_UNLOCKER_DEV_OPEN").is_some()
}

fn advanced_network(app: &mut App, ui: &mut egui::Ui) {
    let facts = facts(app);
    let relay_uses_vpn = facts.as_ref().is_some_and(|f| f.relay_uses_vpn);
    network_facts(app, ui, relay_uses_vpn);
    if let Some(facts) = facts.as_ref().filter(|f| !f.relay_uses_vpn) {
        vpn_exclusion_button(app, ui, facts);
    }
    ui.separator();
    providers_list(app, ui);
}

/// A small «i» that opens or closes the text kept under `key`. Returns whether
/// the text is showing.
fn info_toggle(ui: &mut egui::Ui, key: &str) -> bool {
    let id = egui::Id::new(key);
    let mut open = ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
    if widgets::info_button(ui, open).clicked() {
        open = !open;
    }
    ui.data_mut(|d| d.insert_temp(id, open));
    open
}

fn info_open(ui: &egui::Ui, key: &str) -> bool {
    ui.data(|d| d.get_temp::<bool>(egui::Id::new(key)))
        .unwrap_or(false)
}

fn vpn_exclusion_path(facts: &status::Facts) -> std::io::Result<std::path::PathBuf> {
    match (facts.relay_running, facts.relay_exe.as_str()) {
        (true, "") => Ok(crate::background::installed_exe()),
        (true, path) => Ok(path.into()),
        (false, _) => std::env::current_exe(),
    }
}

/// Copies the executable path needed by per-app split tunnelling.
fn vpn_exclusion_button(app: &mut App, ui: &mut egui::Ui, facts: &status::Facts) {
    let copied = app
        .vpn_path_copied
        .is_some_and(|at| at.elapsed() < Duration::from_secs(5));
    let label = if copied {
        tr!("Path copied", "Путь скопирован", "مسیر کپی شد")
    } else {
        tr!(
            "Copy path for VPN exclusion",
            "Скопировать путь для исключения VPN",
            "کپی مسیر برای استثنای VPN"
        )
    };
    ui.horizontal(|ui| {
        if ui
            .add(egui::Button::new(egui::RichText::new(label.as_ref()).size(13.0)))
            .clicked()
        {
            if let Ok(exe) = vpn_exclusion_path(facts) {
                let path = exe.display().to_string();
                if crate::utils::set_clipboard_text(&path) {
                    app.vpn_path_copied = Some(std::time::Instant::now());
                } else {
                    ui.ctx().copy_text(path);
                }
            }
        }
        info_toggle(ui, "vpn-info");
    });
    if info_open(ui, "vpn-info") {
        widgets::hint(
            ui,
            tr!(
                "Copies the path to the running bypass service or to AI Unlocker itself if the service is off. Paste it into your VPN's exclusion list.",
                "Копирует путь к запущенной службе обхода или к самому анлокеру, если служба \
                 выключена. Вставьте путь в список исключений VPN.",
                "مسیر سرویس در حال اجرا یا خود برنامه آنلاکر را کپی می‌کند. آن را در فهرست استثناهای VPN قرار دهید."
            )
            .as_ref(),
        );
    }
    if copied {
        ui.ctx().request_repaint_after(Duration::from_millis(500));
    }
}

/// What the relay says about the network right now: the VPN, where it comes
/// out, and the path in use. Facts, not advice - there is nothing here the
/// user has to act on, which is why it sits in the folded section.
fn network_facts(app: &App, ui: &mut egui::Ui, relay_uses_vpn: bool) {
    let Some(r) = app.gate.relay.as_ref() else {
        return;
    };
    let vpn = if !r.tunnel {
        tr!(
            "VPN not detected.",
            "VPN не обнаружен.",
            "VPN شناسایی نشد."
        )
    } else if r.vpn_exit.is_empty() {
        tr!(
            "VPN is on — service connections to unblocking providers bypass it.",
            "VPN включён — соединения службы с сервисами разблокировки идут мимо него.",
            "VPN روشن است — اتصال‌های سرویس به ارائه‌دهندگان رفع محدودیت از آن عبور نمی‌کنند."
        )
    } else if crate::upstream::region_is_blocked(&r.vpn_exit) {
        std::borrow::Cow::Owned(trf!(
            "VPN is on, exit: {} — error 400 occurs there, so connections bypass it.",
            "VPN включён, выход: {} — там ошибка 400, поэтому соединения идут мимо него.",
            "VPN روشن است، خروجی: {} — آنجا خطای 400 رخ می‌دهد، بنابراین اتصال‌ها از آن عبور نمی‌کنند.",
            r.vpn_exit
        ))
    } else {
        std::borrow::Cow::Owned(trf!(
            "VPN is on, exit: {} — used as one of the routes.",
            "VPN включён, выход: {} — используется как один из путей.",
            "VPN روشن است، خروجی: {} — به‌عنوان یکی از مسیرها استفاده می‌شود.",
            r.vpn_exit
        ))
    };
    if !relay_uses_vpn {
        widgets::hint(ui, vpn.as_ref());
    }
    if !r.route.is_empty() {
        widgets::hint(
            ui,
            &trf!(
                "First route now: {}.",
                "Первый путь сейчас: {}.",
                "مسیر اول اکنون: {}.",
                r.route
            ),
        );
    }
    if !r.loopback {
        widgets::hint(
            ui,
            tr!(
                "Service is not intercepting Google server hostnames yet — Antigravity only goes through them if restarted after enabling the bypass.",
                "Служба ещё не перехватывает имена серверов Google — Antigravity идёт через них, \
                 только если перезапущен после включения обхода.",
                "سرویس هنوز نام سرورهای گوگل را رهگیری نمی‌کند — Antigravity فقط در صورت راه‌اندازی مجدد پس از فعال‌سازی از آن‌ها عبور می‌کند."
            )
            .as_ref(),
        );
    }
    ui.add_space(8.0);
    ui.separator();
    ui.add_space(8.0);
}

/// How a provider's name is written in the list.
///
/// The pool stores them the way they are typed as hostnames — all lower case —
/// which reads as sloppy in a list of proper names. An acronym stays an acronym
/// (`dns-ai.ru` → `DNS-AI.RU`); everything else just gets its first letter.
/// Presentation only: the stored name is what every switch, the deny-list and
/// the saved order are keyed by, and it never changes.
fn providers_list(app: &mut App, ui: &mut egui::Ui) {
    // Copied out before anything is drawn: the rows below need `&mut app` for
    // the rotation switch, and holding a borrow of `app.status` across that is
    // what the borrow checker (rightly) refuses.
    let Some((dns_on, rotating)) = app
        .status
        .as_ref()
        .map(|s| (s.dns.is_on(), s.dns_rotation.is_on()))
    else {
        return;
    };
    // Drawn from the window's own copy, which a drag rearranges immediately; the
    // worker's snapshot is adopted back into it whenever no drag is in flight.
    let providers = app.providers_local.clone();
    if providers.is_empty() {
        return;
    }
    let mut flip: Option<(String, bool)> = None;
    // (from, to) — set the moment the pointer passes over another row, not on
    // release: the row has to follow the cursor while the button is still down.
    let mut moved: Option<(usize, usize)> = None;
    let mut dropped = false;

    egui::CollapsingHeader::new(
        egui::RichText::new(
            tr!(
                "Which DNS providers to use",
                "Какие DNS использовать",
                "کدام سرورهای DNS استفاده شوند"
            )
            .as_ref(),
        )
        .size(12.5)
        .color(theme::palette(ui).muted),
    )
    .id_salt("providers")
    .default_open(true)
    .show(ui, |ui| {
        let first_on = providers.iter().position(|p| p.enabled);
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(
                    tr!(
                        "Order — drag by \"≡\"",
                        "Порядок — перетаскиванием за «≡»",
                        "ترتیب — با کشیدن «≡»"
                    )
                    .as_ref(),
                )
                .size(12.0)
                .color(theme::palette(ui).muted),
            );
            info_toggle(ui, "providers-info");
        });
        if info_open(ui, "providers-info") {
            widgets::hint(
                ui,
                tr!(
                    "Hold the bars on the left and drag. The first in the list is queried first.",
                    "Зажмите полоски слева и перетащите. Первый в списке спрашивается первым.",
                    "خطوط سمت چپ را بگیرید و بکشید. اولین مورد در فهرست ابتدا پرس‌وجو می‌شود."
                )
                .as_ref(),
            );
        }
        ui.add_space(4.0);

        for (i, p) in providers.iter().enumerate() {
            let row = ui
                .horizontal(|ui| {
                    ui.add_space(6.0);
                    // Only the grip drags. Making the whole row a drag source
                    // put a drag sense over the switch too, so aiming at the
                    // switch and moving a pixel dragged the row instead of
                    // toggling it.
                    //
                    // The id is keyed by name, not by index: an id tied to the
                    // position would follow the slot rather than the row.
                    let id = egui::Id::new(("dns-provider", p.name.as_str()));
                    ui.dnd_drag_source(id, i, |ui| {
                        ui.label(
                            egui::RichText::new("≡")
                                .size(15.0)
                                .color(theme::palette(ui).muted),
                        );
                    })
                    .response
                    .on_hover_cursor(egui::CursorIcon::Grab);

                    // Not tied to `busy`: a provider switch is a settings write
                    // and answers at once, so it must not wait behind whatever
                    // the worker is doing for another switch.
                    let mut on = p.enabled;
                    if widgets::switch(ui, &mut on, dns_on && p.available, &p.name).changed() {
                        flip = Some((p.name.clone(), on));
                    }
                    // Without rotation only the first enabled one is ever asked,
                    // so the rest are drawn as what they are: on, but not in use.
                    let idle = !rotating && p.enabled && first_on != Some(i);
                    let text = egui::RichText::new(status::provider_name(&p.name)).size(13.0);
                    ui.label(if idle || !p.available {
                        text.color(theme::palette(ui).muted)
                    } else {
                        text
                    });
                    if !p.available {
                        widgets::hint(
                            ui,
                            tr!("— not set", "— не задан", "— تنظیم نشده").as_ref(),
                        );
                    } else if idle {
                        widgets::hint(
                            ui,
                            tr!("— unused", "— не используется", "— استفاده نمی‌شود").as_ref(),
                        );
                    }
                })
                .response;

            // The whole row is the drop target, not just the grip: aiming at a
            // 15 px glyph to finish a drag is not something anyone should have
            // to do.
            // Hover, not release: the list rearranges under the pointer while
            // the button is still down, which is what makes a drag feel like
            // moving a thing rather than aiming at a slot.
            if let Some(from) = row.dnd_hover_payload::<usize>() {
                if *from != i {
                    moved = Some((*from, i));
                }
            }
            if row.dnd_release_payload::<usize>().is_some() {
                dropped = true;
            }
        }

        ui.add_space(6.0);
        ui.separator();
        ui.add_space(4.0);
        cap_row(app, ui, Cap::DnsRotation);
    });

    if let Some((name, on)) = flip {
        // The row flips under the pointer this frame; the worker's snapshot
        // confirms (or, for the last provider, takes it back) a moment later.
        if let Some(row) = app.providers_local.iter_mut().find(|r| r.name == name) {
            row.enabled = on;
        }
        app.worker.send(Cmd::SetProvider(name, on));
    }
    if let Some((from, to)) = moved {
        if from < app.providers_local.len() && to < app.providers_local.len() {
            let row = app.providers_local.remove(from);
            app.providers_local.insert(to, row);
            // The payload has to follow the row to its new index, or the next
            // frame would think it is still being dragged from the old slot and
            // move it straight back.
            egui::DragAndDrop::set_payload(ui.ctx(), to);
            app.providers_reordering = true;
        }
    }

    // Saved once, when the button comes up. Writing on every hover would be a
    // file write per frame of a drag.
    if dropped && app.providers_reordering {
        app.providers_reordering = false;
        let order: Vec<String> = app.providers_local.iter().map(|p| p.name.clone()).collect();
        app.worker.send(Cmd::ReorderProviders(order));
    }
    // A drag abandoned outside the list (or one that changed nothing) must not
    // leave the window refusing the worker's snapshots for ever.
    if app.providers_reordering && ui.input(|i| i.pointer.any_released()) {
        app.providers_reordering = false;
        let order: Vec<String> = app.providers_local.iter().map(|p| p.name.clone()).collect();
        app.worker.send(Cmd::ReorderProviders(order));
    }
}

fn settings(app: &mut App, ui: &mut egui::Ui) {
    language_settings_row(app, ui);
    ui.add_space(4.0);
    ui.separator();
    proxy_heading(app, ui, Cap::OwnProxy);
    proxy_field(app, ui, Cap::OwnProxy);
    ui.add_space(4.0);
    ui.separator();
    custom_dns_field(app, ui);
    ui.add_space(4.0);
    ui.separator();
    ui.add_space(4.0);
    egui::CollapsingHeader::new(
        tr!(
            "Advanced network settings",
            "Дополнительные параметры сети",
            "تنظیمات پیشرفته شبکه"
        )
        .as_ref(),
    )
    .default_open(dev_open())
    .show(ui, |ui| advanced_network(app, ui));
}

fn language_settings_row(app: &mut App, ui: &mut egui::Ui) {
    let colors = theme::palette(ui);
    section_title(ui, tr!("Language", "Язык", "زبان").as_ref());
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        for lang in crate::i18n::Language::ALL {
            let selected = app.language == lang;
            let btn = egui::Button::selectable(
                selected,
                egui::RichText::new(lang.gui_name().as_ref()).color(if selected {
                    colors.accent_text
                } else {
                    colors.text
                }),
            )
            .fill(if selected { colors.soft } else { colors.card });
            if ui.add(btn).clicked() && !selected {
                app.language = lang;
                crate::i18n::set(lang);
                app.worker.send(Cmd::SetLanguage(lang));
            }
        }
    });
}

fn proxy_configured(app: &App, cap: Cap) -> bool {
    app.status.as_ref().is_some_and(|s| match cap {
        Cap::OwnProxy => s.own_proxy_configured,
        Cap::GroupProxy => s.group_proxy_configured,
        _ => false,
    })
}

fn proxy_heading(app: &App, ui: &mut egui::Ui, cap: Cap) {
    let colors = theme::palette(ui);
    let on = app.status.as_ref().is_some_and(|s| s.get(cap).is_on());
    let (text, color) = if on {
        (tr!("Enabled", "Включён", "فعال"), colors.ok)
    } else if proxy_configured(app, cap) {
        (tr!("Disabled", "Выключен", "غیرفعال"), colors.muted)
    } else {
        (tr!("Not configured", "Не настроен", "تنظیم نشده"), colors.muted)
    };
    ui.horizontal(|ui| {
        section_title(ui, crate::i18n::display(status::switch_text(cap).0).as_ref());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(egui::RichText::new(text.as_ref()).size(12.0).color(color));
        });
    });
}

fn proxy_field(app: &mut App, ui: &mut egui::Ui, cap: Cap) {
    let own = cap == Cap::OwnProxy;
    let enabled = !app.is_busy() && app.main_view.saving_proxy.is_none();
    let enabling = app.main_view.is_setting_up(cap);
    let step = if own {
        Setup::OwnAddress
    } else {
        Setup::GroupCode
    };
    let color = theme::palette(ui);
    let (name, hint, value): (_, _, &mut String) = if own {
        (
            tr!("Proxy address", "Адрес прокси", "آدرس پروکسی"),
            tr!(
                "user:password@address:port",
                "user:password@address:port",
                "user:password@address:port"
            ),
            &mut app.own_proxy_input,
        )
    } else {
        (
            tr!("Group code", "Код из группы", "کد گروه"),
            tr!("Code from Telegram", "Код из Telegram", "کد از تلگرام"),
            &mut app.group_key_input,
        )
    };
    let label = ui.label(egui::RichText::new(name.as_ref()).size(12.5).color(color.muted));
    let mut submitted = false;
    ui.horizontal(|ui| {
        let button_width = if enabling { 186.0 } else { 128.0 };
        let available = (ui.available_width() - button_width).max(80.0);
        let selected = app.main_view.setup == Some(step);
        let field = egui::TextEdit::singleline(value)
            .hint_text(hint.as_ref())
            .desired_width(available)
            .margin(egui::Margin::symmetric(9, 7))
            .background_color(if selected { color.soft } else { color.sunken });
        let hover = if own {
            tr!(
                "user:password@address:port or address:port",
                "user:password@address:port или address:port",
                "user:password@address:port یا address:port"
            )
        } else {
            tr!(
                "Right-click — paste code from clipboard",
                "Правый клик — вставить код из буфера",
                "راست‌کلیک — چسباندن کد از کلیپ‌بورد"
            )
        };
        let response = ui
            .add_enabled(enabled, field)
            .labelled_by(label.id)
            .on_hover_text(hover.as_ref());
        app.main_view.focus(step, &response);
        if !own && response.secondary_clicked() && enabled {
            if let Some(text) = crate::utils::clipboard_text() {
                *value = text.trim().to_string();
            }
        }
        let can_save = enabled && ((!enabling && own) || !value.trim().is_empty());
        let save_text = if enabling {
            tr!(
                "Save and enable",
                "Сохранить и включить",
                "ذخیره و فعال‌سازی"
            )
        } else {
            tr!("Save", "Сохранить", "ذخیره")
        };
        let enter = response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
        submitted = widgets::command(ui, widgets::CHECK, save_text.as_ref(), false, can_save)
            .clicked()
            || (can_save && enter);
    });
    if submitted {
        let text = value.trim().to_string();
        app.main_view.saving_proxy = Some(cap);
        app.main_view.proxy_saved = None;
        app.worker.send(if own {
            Cmd::SetOwnProxy {
                text,
                enable: enabling,
            }
        } else {
            Cmd::SetGroupKey { text, enable: true }
        });
    }
    if let Some((saved_cap, result)) = &app.main_view.proxy_saved {
        if *saved_cap == cap {
            let (text, ink) = match result {
                Ok(()) => (tr!("Saved", "Сохранено", "ذخیره شد"), color.ok),
                Err(error) => (crate::i18n::display(error), color.bad),
            };
            ui.label(egui::RichText::new(text.as_ref()).size(12.5).color(ink));
        }
    }
}

/// User DNS joins the existing provider pool.
fn custom_dns_field(app: &mut App, ui: &mut egui::Ui) {
    section_title(ui, tr!("Custom DNS", "Свой DNS", "DNS شخصی").as_ref());
    let colors = theme::palette(ui);
    let enabled = !app.is_busy();
    let label = ui.label(
        egui::RichText::new(tr!("DNS address", "Адрес DNS", "آدرس DNS").as_ref())
            .size(12.5)
            .color(colors.muted),
    );
    ui.horizontal(|ui| {
        let response = ui
            .add_enabled(
                enabled,
                egui::TextEdit::singleline(&mut app.custom_dns_input)
                    .hint_text(tr!("IPv4, DoH or DoT", "IPv4, DoH или DoT", "IPv4، DoH یا DoT").as_ref())
                    .desired_width((ui.available_width() - 128.0).max(80.0))
                    .margin(egui::Margin::symmetric(9, 7)),
            )
            .labelled_by(label.id)
            .on_hover_text(
                tr!(
                    "Multiple addresses can be separated by spaces. Examples: 77.88.8.8, https://dns.example.com/dns-query, tls://dns.example.com.",
                    "Несколько адресов можно разделить пробелами. Примеры: 77.88.8.8, https://dns.example.com/dns-query, tls://dns.example.com.",
                    "چند آدرس را می‌توانید با فاصله جدا کنید. مثال: 77.88.8.8, https://dns.example.com/dns-query, tls://dns.example.com."
                )
                .as_ref(),
            );
        let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if widgets::command(
            ui,
            widgets::CHECK,
            tr!("Save", "Сохранить", "ذخیره").as_ref(),
            false,
            enabled,
        )
        .clicked()
            || (enabled && enter)
        {
            app.worker
                .send(Cmd::SetCustomDns(app.custom_dns_input.clone()));
        }
    });
}

fn cap_row(app: &mut App, ui: &mut egui::Ui, cap: Cap) {
    let (title, icon, setup) = match cap {
        Cap::ClientPatch => (
            tr!(
                "Sign-in unlock",
                "Разблокировка входа",
                "رفع محدودیت ورود"
            ),
            widgets::KEY,
            None,
        ),
        Cap::Watchdog => (
            tr!("Auto-patch", "Автопатч", "پچ خودکار"),
            widgets::REFRESH,
            None,
        ),
        Cap::Dns => (
            tr!("DNS-AI bypass", "Обход через DNS-AI", "دور زدن با DNS-AI"),
            widgets::DNS,
            None,
        ),
        Cap::LocalProxy => (
            tr!("Local proxy", "Локальный прокси", "پروکسی محلی"),
            widgets::SERVER,
            None,
        ),
        Cap::OwnProxy => (
            tr!("Custom HTTP proxy", "Свой HTTP-прокси", "پروکسی HTTP شخصی"),
            widgets::PROXY,
            Some(Setup::OwnAddress),
        ),
        Cap::GroupProxy => (
            tr!("FREE License", "Лицензия FREE", "مجوز FREE"),
            widgets::GROUP,
            Some(Setup::GroupCopy),
        ),
        Cap::DnsRotation => (
            crate::i18n::display(status::switch_text(cap).0),
            widgets::REFRESH,
            None,
        ),
    };
    let (_, hint) = status::switch_text(cap);
    let state = app
        .status
        .as_ref()
        .map(|s| s.get(cap))
        .unwrap_or(&State::Off);
    let mut on = state.is_on();
    let blocked = matches!(state, State::Blocked(_));
    let needs_admin_now = cap.needs_admin() && app.status.as_ref().is_some_and(|s| !s.admin);
    let enabled = app.status.is_some() && !app.is_busy() && !blocked && !needs_admin_now;
    let new_setup = setup.filter(|_| !on && !proxy_configured(app, cap));
    let colors = theme::palette(ui);
    let mut want_elevate = false;

    let flipped = widgets::switch_row(ui, &mut on, enabled, title.as_ref(), |ui| {
        control_label(
            ui,
            icon,
            title.as_ref(),
            crate::i18n::display(hint).as_ref(),
        );
        if needs_admin_now {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(
                        state
                            .note()
                            .map(crate::i18n::display)
                            .unwrap_or_else(|| {
                                tr!(
                                    "Administrator rights required",
                                    "Нужны права администратора",
                                    "دسترسی مدیر لازم است"
                                )
                            })
                            .as_ref(),
                    )
                    .size(12.0)
                    .color(colors.warn),
                );
                if ui
                    .link(
                        egui::RichText::new(
                            tr!("Restart", "Перезапустить", "راه‌اندازی مجدد").as_ref(),
                        )
                        .size(12.0)
                        .color(colors.accent_text),
                    )
                    .on_hover_text(
                        tr!(
                            "Restart as administrator",
                            "Перезапустить от имени администратора",
                            "راه‌اندازی مجدد با دسترسی مدیر"
                        )
                        .as_ref(),
                    )
                    .clicked()
                {
                    want_elevate = true;
                }
            });
        } else {
            let note = state.note().map(crate::i18n::display).or_else(|| {
                if new_setup.is_some() {
                    Some(tr!("Not configured", "Не настроен", "تنظیم نشده"))
                } else {
                    None
                }
            });
            if let Some(note) = note {
                ui.label(
                    egui::RichText::new(note.as_ref())
                        .size(12.0)
                        .color(if blocked { colors.warn } else { colors.muted }),
                );
            }
        }
    });
    if want_elevate {
        app.request_elevation();
    }
    if flipped {
        if let Some(step) = new_setup {
            app.main_view.begin_setup(step);
        } else {
            app.worker.send(Cmd::Set(cap, on));
        }
    }
}

/// One log line as it is drawn — and as it is copied, so what lands on the
/// clipboard is what was on screen.
fn log_line(level: Level, line: &str) -> String {
    if level == Level::Step {
        format!("— {line}")
    } else {
        line.to_string()
    }
}

fn journal_text(log: &[(Level, String)]) -> String {
    log.iter()
        .map(|(level, line)| log_line(*level, line))
        .collect::<Vec<_>>()
        .join("\n")
}

fn journal(app: &mut App, ui: &mut egui::Ui) {
    // Consume select-all/copy before egui's per-label selection sees the event.
    log_keys(app, ui);
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(Page::Log.label().as_ref()).size(24.0).strong());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            theme_toggle(app, ui);
            super::update_controls::update_button(app, ui);
            #[cfg(windows)]
            elevate_button(app, ui);
            if widgets::command(
                ui,
                widgets::COPY,
                tr!("Copy log", "Скопировать журнал", "کپی گزارش").as_ref(),
                false,
                !app.log.is_empty(),
            )
            .clicked()
            {
                let copied = crate::utils::set_clipboard_text(&journal_text(&app.log));
                app.main_view.log_copied = Some((Instant::now(), copied));
            }
            if let Some((at, copied)) = app.main_view.log_copied {
                let show_for = Duration::from_secs(4);
                if at.elapsed() < show_for {
                    let colors = theme::palette(ui);
                    let (text, color) = if copied {
                        (
                            tr!("Log copied", "Журнал скопирован", "گزارش کپی شد"),
                            colors.ok,
                        )
                    } else {
                        (
                            tr!("Copy failed", "Не удалось скопировать", "کپی ناموفق بود"),
                            colors.bad,
                        )
                    };
                    ui.label(egui::RichText::new(text.as_ref()).size(12.0).color(color));
                    ui.ctx()
                        .request_repaint_after(show_for.saturating_sub(at.elapsed()));
                }
            }
        });
    });
    ui.separator();
    egui::ScrollArea::vertical()
        .id_salt("journal-lines")
        .stick_to_bottom(true)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if app.log.is_empty() {
                widgets::hint(ui, tr!("Empty", "Пусто", "خالی").as_ref());
            }
            let colors = theme::palette(ui);
            let fill = ui.visuals().selection.bg_fill;
            for (level, line) in &app.log {
                let color = match level {
                    Level::Ok => colors.ok,
                    Level::Warn => colors.warn,
                    Level::Err => colors.bad,
                    Level::Step => colors.text,
                    Level::Info => colors.muted,
                };
                let line_text = log_line(*level, line);
                let mut text = egui::RichText::new(crate::i18n::display(&line_text).as_ref())
                    .color(color)
                    .size(13.0);
                if *level == Level::Step {
                    text = text.strong();
                }
                if app.log_all_selected {
                    text = text.background_color(fill);
                }
                ui.label(text);
            }
        });
}

/// Ctrl+A over the journal, then Ctrl+C.
///
/// Both work on a Russian layout, and that is not an accident of this code:
/// egui-winit resolves a key as `logical.or(physical)`, so with a Cyrillic
/// layout the logical key («ф», «с») maps to nothing and the *physical* A and C
/// are used instead. What this adds is the select-all, which egui has no notion
/// of across a pile of separate labels — so it is our own flag, drawn as a
/// selection behind every line and copied as one block.
fn log_keys(app: &mut App, ui: &mut egui::Ui) {
    // While a text field has the keyboard, Ctrl+A belongs to that field.
    let typing = ui.memory(|m| m.focused()).is_some();

    if !typing && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::A)) {
        app.log_all_selected = !app.log.is_empty();
    }

    if app.log_all_selected {
        // Only while our own selection is up, so a selection made with the mouse
        // is still copied by egui's label machinery rather than overwritten with
        // the whole journal.
        let copy = ui.input_mut(|i| {
            let asked = i
                .events
                .iter()
                .any(|e| matches!(e, egui::Event::Copy | egui::Event::Cut));
            if asked {
                i.events
                    .retain(|e| !matches!(e, egui::Event::Copy | egui::Event::Cut));
            }
            asked
        });
        if copy {
            ui.ctx().copy_text(journal_text(&app.log));
        }
        // Any click, or Escape, gives the selection up — otherwise the next
        // Ctrl+C anywhere in the window would still copy the journal.
        let dismissed = ui.input(|i| i.pointer.any_pressed() || i.key_pressed(egui::Key::Escape));
        if dismissed {
            app.log_all_selected = false;
        }
    }
}

fn progress_message(app: &App) -> Option<std::borrow::Cow<'_, str>> {
    #[cfg(windows)]
    {
        if let Some(message) = app.paid_activation.progress_message() {
            return Some(message);
        }
        if app.startup.applying() {
            return Some(tr!(
                "Applying autostart setting…",
                "Применяем настройку автозапуска…",
                "در حال اعمال تنظیم اجرای خودکار…"
            ));
        }
    }
    if let Some(message) = app.app_update.progress() {
        return Some(message);
    }
    if let Some(message) = app.busy.as_deref() {
        return Some(crate::i18n::display(message));
    }
    app.main_view.saving_proxy.map(|cap| match cap {
        Cap::OwnProxy => tr!(
            "Checking proxy…",
            "Проверяем прокси…",
            "در حال بررسی پروکسی…"
        ),
        Cap::GroupProxy => tr!("Checking key…", "Проверяем ключ…", "در حال بررسی کلید…"),
        _ => tr!(
            "Applying setting…",
            "Применяем настройку…",
            "در حال اعمال تنظیم…"
        ),
    })
}

fn footer(app: &mut App, ui: &mut egui::Ui) {
    let colors = theme::palette(ui);
    ui.horizontal(|ui| {
        let (label, color) = match app.status.as_ref() {
            Some(s) if s.relay_outdated => (
                tr!("Service outdated", "Служба устарела", "سرویس قدیمی است"),
                colors.warn,
            ),
            Some(s) if s.relay_running => (
                tr!("Service running", "Служба запущена", "سرویس در حال اجراست"),
                colors.ok,
            ),
            Some(_) => (
                tr!("Service stopped", "Служба остановлена", "سرویس متوقف است"),
                colors.muted,
            ),
            None => (
                tr!("Checking service…", "Проверка службы…", "در حال بررسی سرویس…"),
                colors.muted,
            ),
        };
        widgets::dot(ui, color);
        ui.label(egui::RichText::new(label.as_ref()).size(12.5).color(colors.muted));
        if app.main_view.page == Page::Overview {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if deactivation_button(ui, !app.is_busy()).clicked() {
                    app.main_view.confirm_deactivation = true;
                }
            });
        } else {
            ui.allocate_space(egui::vec2(0.0, 32.0));
        }
    });
}

fn deactivation_button(ui: &mut egui::Ui, enabled: bool) -> egui::Response {
    let colors = theme::palette(ui);
    ui.add_enabled(
        enabled,
        egui::Button::new(widgets::icon_text(
            widgets::POWER,
            tr!(
                "Full deactivation",
                "Полная деактивация",
                "غیرفعال‌سازی کامل"
            )
            .as_ref(),
            colors.muted,
        ))
        .frame_when_inactive(false)
        .min_size(egui::vec2(0.0, 32.0)),
    )
    .on_hover_text(
        tr!(
            "Remove patches, disable error 400 bypass, and remove background services",
            "Снять патчи, выключить обход ошибки 400 и удалить фоновые службы",
            "حذف پچ‌ها، خاموش کردن دور زدن خطای 400 و حذف سرویس‌های پس‌زمینه"
        )
        .as_ref(),
    )
}

fn deactivation_dialog(app: &mut App, ctx: &egui::Context) {
    if !app.main_view.confirm_deactivation {
        return;
    }
    let dialog = egui::Modal::new(egui::Id::new("confirm-deactivation")).show(ctx, |ui| {
        ui.set_max_width(420.0);
        section_title(
            ui,
            tr!(
                "Full deactivation",
                "Полная деактивация",
                "غیرفعال‌سازی کامل"
            )
            .as_ref(),
        );
        ui.label(
            tr!(
                "Antigravity will be closed. Patches will be removed, bypass disabled, and background services and unlocker data deleted.",
                "Antigravity будет закрыт. Патчи будут сняты, обход выключен, фоновые службы и данные анлокера удалены.",
                "Antigravity بسته می‌شود. پچ‌ها حذف، دور زدن غیرفعال و سرویس‌ها و داده‌های آنلاکر پاک می‌شوند."
            )
            .as_ref(),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let confirm = widgets::command(
                ui,
                widgets::POWER,
                tr!("Deactivate", "Деактивировать", "غیرفعال کردن").as_ref(),
                false,
                !app.is_busy(),
            )
            .clicked();
            let cancel = ui
                .button(tr!("Cancel", "Отмена", "لغو").as_ref())
                .clicked();
            (confirm, cancel)
        })
        .inner
    });
    let (confirm, cancel) = dialog.inner;
    if confirm {
        app.busy = Some(
            tr_raw!(
                "Full deactivation",
                "Полная деактивация",
                "غیرفعال‌سازی کامل"
            )
            .into(),
        );
        app.worker.send(Cmd::Deactivate);
    }
    if confirm || cancel || dialog.should_close() {
        app.main_view.confirm_deactivation = false;
    }
}

/// The pencil dialog: type or paste a folder, we resolve it to an install root.
pub fn path_dialog(app: &mut App, ctx: &egui::Context) {
    let Some(mut text) = app.path_dialog.take() else {
        return;
    };
    let mut keep_open = true;
    let mut submit = false;

    egui::Window::new(
        tr!(
            "Antigravity path",
            "Путь к Antigravity",
            "مسیر Antigravity"
        )
        .as_ref(),
    )
    .collapsible(false)
    .resizable(false)
    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
    .show(ctx, |ui| {
        ui.set_min_width(420.0);
        widgets::hint(
            ui,
            tr!(
                "Antigravity, IDE, or CLI installation folder. You can select a subfolder — the root will be found automatically.",
                "Папка установки Antigravity, IDE или CLI. Можно указать вложенную — \
                 корень будет найден сам.",
                "پوشه نصب Antigravity، IDE یا CLI. می‌توانید زیرپوشه را هم انتخاب کنید — ریشه به‌طور خودکار پیدا می‌شود."
            )
            .as_ref(),
        );
        ui.add_space(8.0);
        ui.add(
            egui::TextEdit::singleline(&mut text)
                .desired_width(f32::INFINITY)
                .hint_text("C:\\Users\\...\\Programs\\Antigravity"),
        );
        if let Some(err) = &app.path_dialog_error {
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(crate::i18n::display(err).as_ref())
                    .color(theme::palette(ui).bad)
                    .size(12.5),
            );
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if widgets::primary(
                ui,
                tr!("Add", "Добавить", "افزودن").as_ref(),
                !text.trim().is_empty(),
            )
            .clicked()
            {
                submit = true;
            }
            if widgets::ghost(ui, tr!("Cancel", "Отмена", "لغو").as_ref()).clicked() {
                keep_open = false;
            }
        });
    });

    if submit {
        let cleaned = crate::clean_input_path(&text);
        match crate::ops::resolve_manual_path(std::path::Path::new(&cleaned)) {
            Some(root) => {
                app.worker.send(Cmd::AddPath(root));
                app.path_dialog_error = None;
                keep_open = false;
            }
            None => {
                app.path_dialog_error = Some(
                    tr_raw!(
                        "No Antigravity installation found at this path.",
                        "По этому пути установка Antigravity не найдена.",
                        "نصب Antigravity در این مسیر یافت نشد."
                    )
                    .into(),
                );
            }
        }
    }

    if keep_open {
        app.path_dialog = Some(text);
    } else {
        app.path_dialog_error = None;
    }
}

#[cfg(test)]
mod vpn_exclusion_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn copies_the_running_service_path_without_a_vpn_warning() {
        let relay_exe = PathBuf::from("custom-install").join("relay");
        let mut facts = status::Facts {
            relay_running: true,
            relay_exe: relay_exe.display().to_string(),
            ..Default::default()
        };
        assert_eq!(vpn_exclusion_path(&facts).unwrap(), relay_exe);

        facts.relay_uses_vpn = true;
        assert_eq!(vpn_exclusion_path(&facts).unwrap(), relay_exe);

        facts.relay_running = false;
        assert_eq!(
            vpn_exclusion_path(&facts).unwrap(),
            std::env::current_exe().unwrap()
        );
    }

    #[test]
    fn uses_the_installed_service_path_before_the_first_report() {
        let facts = status::Facts {
            relay_running: true,
            ..Default::default()
        };
        assert_eq!(
            vpn_exclusion_path(&facts).unwrap(),
            crate::background::installed_exe()
        );
    }
}

#[cfg(test)]
mod panel_tests {
    use super::*;

    #[test]
    fn chatgpt_icon_uses_readable_theme_color_before_the_group() {
        use crate::paid::{PaidApp, PaidAppStatus, PaidGroup};
        use crate::settings::ThemeMode;

        for mode in [ThemeMode::Light, ThemeMode::Dark] {
            let ctx = egui::Context::default();
            theme::apply(&ctx);
            theme::set_preference(&ctx, mode);
            let mut state = ViewState::default();
            let mut expected_color = egui::Color32::TRANSPARENT;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(760.0, 400.0),
                )),
                ..Default::default()
            };
            let output = ctx.run_ui(input, |root| {
                egui::CentralPanel::default().show(root, |ui| {
                    expected_color = theme::palette(ui).text;
                    paid_group_section(
                        &mut state, ui, "ChatGPT", PaidGroup::Codex,
                        &[PaidAppStatus {
                            app: PaidApp::ChatGptDesktop,
                            found: false,
                            path_hint: None,
                            active: false,
                        }],
                        true, false, &mut None,
                    );
                });
            });
            let texture = state.product_icons[&PaidGroup::Codex].id();
            let title = output.shapes.iter().find_map(|item| match &item.shape {
                egui::Shape::Text(text) if text.galley.text() == "ChatGPT" => Some(text.pos.x),
                _ => None,
            });
            let primitives = ctx.tessellate(output.shapes.clone(), output.pixels_per_point);
            output.drop_without_applying_deltas();
            let icon = primitives.iter().find_map(|item| match &item.primitive {
                egui::epaint::Primitive::Mesh(mesh) if mesh.texture_id == texture => Some(mesh),
                _ => None,
            }).expect("ChatGPT group icon");
            let title = title.expect("ChatGPT group title");
            assert!(icon.vertices.iter().any(|vertex| vertex.color == expected_color));
            assert!(icon.vertices.iter().all(|vertex| vertex.pos.x < title));
        }
    }

    #[test]
    fn paid_group_section_hides_found_and_powershell_labels_and_shows_unavailable_reason() {
        use crate::paid::{PaidApp, PaidAppStatus, PaidGroup};
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut state = ViewState::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(760.0, 500.0),
            )),
            ..Default::default()
        };
        let items = [
            PaidAppStatus {
                app: PaidApp::ClaudeCode,
                found: true,
                path_hint: Some(r"C:\Users\Test\.local\bin\claude.exe".into()),
                active: false,
            },
            PaidAppStatus {
                app: PaidApp::ClaudeDesktop,
                found: false,
                path_hint: None,
                active: false,
            },
            PaidAppStatus {
                app: PaidApp::CodexCli,
                found: true,
                path_hint: Some(r"C:\Users\Test\AppData\Local\Programs\OpenAI\Codex\bin\codex.exe".into()),
                active: false,
            },
            PaidAppStatus {
                app: PaidApp::ChatGptDesktop,
                found: true,
                path_hint: Some("OpenAI.Codex_26.1120.6357.0_x64__2p2nqsd0c76g0".into()),
                active: false,
            },
        ];
        let output = ctx.run_ui(input, |root| {
            egui::CentralPanel::default().show(root, |ui| {
                paid_group_section(
                    &mut state,
                    ui,
                    "Claude",
                    PaidGroup::Claude,
                    &items,
                    true,
                    true,
                    &mut None,
                );
                paid_group_section(
                    &mut state,
                    ui,
                    "ChatGPT",
                    PaidGroup::Codex,
                    &items,
                    true,
                    true,
                    &mut None,
                );
            });
        });
        let texts: Vec<String> = output
            .shapes
            .iter()
            .filter_map(|item| match &item.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_string()),
                _ => None,
            })
            .collect();
        output.drop_without_applying_deltas();
        assert!(!texts.iter().any(|t| t == "Найден"), "{texts:?}");
        assert!(!texts.iter().any(|t| t == "PowerShell"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Не найден"), "{texts:?}");
        assert!(
            texts.iter().any(|t| t == "Режим PAID пока недоступен"),
            "{texts:?}"
        );
    }

    #[test]
    fn integration_route_reads_free_switch_paid() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut switch = None;
        let output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(940.0, 650.0))),
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default().show(root, |ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let response = route_switch(ui, crate::paid::PaidApp::AntigravityIde, &mut false, true, "");
                        switch = Some(response.rect);
                    });
                });
            },
        );
        let position = |label| {
            output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => Some(text.pos.x),
                _ => None,
            }).expect("route label")
        };
        let switch = switch.unwrap();
        assert!(position("FREE") < switch.left());
        assert!(switch.right() < position("PAID"));
        output.drop_without_applying_deltas();
    }

    #[test]
    fn deactivation_stays_in_the_footer_while_the_page_scrolls() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut previous = None;
        for offset in [0.0, 500.0] {
            let size = egui::vec2(940.0, 650.0);
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            };
            let output = ctx.run_ui(input, |root| {
                let colors = theme::palette(root);
                let button = footer_panel(colors)
                    .show(root, |ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            deactivation_button(ui, true).rect
                        })
                        .inner
                    })
                    .inner;
                assert!(button.right() >= size.x - 20.0);
                assert!(button.bottom() >= size.y - 12.0);
                if let Some(previous) = previous {
                    assert_eq!(button, previous);
                }
                previous = Some(button);
                egui::CentralPanel::default().show(root, |ui| {
                    let scroll = egui::ScrollArea::vertical()
                        .vertical_scroll_offset(offset)
                        .show(ui, |ui| {
                            ui.label("Scrollable body");
                            ui.add_space(2000.0);
                        });
                    assert!(scroll.inner_rect.bottom() < button.top());
                    assert_eq!(scroll.state.offset.y, offset);
                });
            });
            output.drop_without_applying_deltas();
        }
    }

    #[test]
    fn guided_proxy_setup_waits_for_its_own_successful_save() {
        let mut view = ViewState::default();
        view.begin_setup(Setup::GroupCopy);
        assert_eq!(view.page, Page::Settings);
        view.highlight(Setup::GroupTelegram);
        view.highlight(Setup::GroupCode);
        view.saving_proxy = Some(Cap::GroupProxy);
        view.proxy_saved(Cap::OwnProxy, Ok(()));
        assert_eq!(view.saving_proxy, Some(Cap::GroupProxy));
        view.proxy_saved(Cap::GroupProxy, Err("invalid".into()));
        assert_eq!(view.page, Page::Settings);
        assert_eq!(view.setup, Some(Setup::GroupCode));
        assert!(view.saving_proxy.is_none());
        view.saving_proxy = Some(Cap::GroupProxy);
        view.proxy_saved(Cap::GroupProxy, Ok(()));
        assert_eq!(view.page, Page::Overview);
        assert!(view.setup.is_none());
    }

    #[test]
    fn journal_copy_includes_every_line_in_display_order() {
        let log = [
            (Level::Step, "First".into()),
            (Level::Info, "Middle".into()),
            (Level::Err, "Last".into()),
        ];
        assert_eq!(journal_text(&log), "— First\nMiddle\nLast");
    }

    #[test]
    fn theme_toggle_switches_between_dark_and_light_and_resets_to_system() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut mode = crate::settings::ThemeMode::System;

        let initial_dark = ctx.theme() == egui::Theme::Dark;
        let expected_next = if initial_dark {
            crate::settings::ThemeMode::Light
        } else {
            crate::settings::ThemeMode::Dark
        };

        let size = egui::vec2(200.0, 80.0);
        let mut time = 0.0;
        let run_step = |ctx: &egui::Context,
                        time: &mut f64,
                        mode: &mut crate::settings::ThemeMode,
                        events: Vec<egui::Event>| {
            *time += 0.1;
            let mut center = egui::Pos2::ZERO;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                time: Some(*time),
                events,
                ..Default::default()
            };
            let out = ctx.run_ui(input, |root| {
                egui::CentralPanel::default().show(root, |ui| {
                    let (resp, next) = theme_toggle_button(*mode, ui);
                    center = resp.rect.center();
                    if let Some(next) = next {
                        *mode = next;
                        theme::set_preference(ui.ctx(), next);
                    }
                });
            });
            out.drop_without_applying_deltas();
            center
        };

        let button_center = run_step(&ctx, &mut time, &mut mode, Vec::new());
        for pressed in [true, false] {
            run_step(
                &ctx,
                &mut time,
                &mut mode,
                vec![
                    egui::Event::PointerMoved(button_center),
                    egui::Event::PointerButton {
                        pos: button_center,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        assert_eq!(mode, expected_next);
        assert_eq!(
            ctx.theme(),
            match expected_next {
                crate::settings::ThemeMode::Dark => egui::Theme::Dark,
                crate::settings::ThemeMode::Light => egui::Theme::Light,
                crate::settings::ThemeMode::System => unreachable!(),
            }
        );

        for pressed in [true, false] {
            run_step(
                &ctx,
                &mut time,
                &mut mode,
                vec![
                    egui::Event::PointerMoved(button_center),
                    egui::Event::PointerButton {
                        pos: button_center,
                        button: egui::PointerButton::Secondary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        assert_eq!(mode, crate::settings::ThemeMode::System);
    }

    #[test]
    fn route_badge_sits_on_the_right_and_is_separated_from_headline() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let size = egui::vec2(720.0, 120.0);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        };
        let out = ctx.run_ui(input, |root| {
            let colors = theme::palette(root);
            egui::CentralPanel::default().show(root, |ui| {
                let row_right = ui.available_rect_before_wrap().right();
                let mut headline_rect = egui::Rect::NOTHING;
                let mut badge_rect = egui::Rect::NOTHING;
                egui::Frame::new()
                    .fill(colors.soft)
                    .inner_margin(egui::Margin::same(16))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            headline_rect = ui
                                .vertical(|ui| {
                                    ui.label(
                                        egui::RichText::new("Модель ответила")
                                            .size(22.0)
                                            .strong(),
                                    );
                                    ui.label("Последний ответ только что");
                                })
                                .response
                                .rect;
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    badge_rect = route_badge_box(ui, "прокси из группы", colors);
                                },
                            );
                        });
                    });
                assert!(
                    badge_rect.left() > headline_rect.right() + 40.0,
                    "route badge {:?} should sit separately from headline {:?}",
                    badge_rect,
                    headline_rect
                );
                assert!(
                    badge_rect.right() >= row_right - 24.0,
                    "route badge {:?} should hug the right edge ({row_right})",
                    badge_rect
                );
            });
        });
        out.drop_without_applying_deltas();
    }

    #[test]
    fn compact_overview_fits_window_height_without_scrolling() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let size = egui::vec2(940.0, 650.0);
        let (worker, _worker_rx) = crate::ops::test_worker();
        let status_snapshot = crate::ops::Status {
            admin: true,
            installs: Vec::new(),
            client_patch: State::On,
            watchdog: State::On,
            dns: State::On,
            local_proxy: State::On,
            own_proxy: State::Off,
            group_proxy: State::On,
            own_proxy_configured: false,
            group_proxy_configured: true,
            dns_rotation: State::On,
            vpn: None,
            own_proxy_text: String::new(),
            custom_dns_text: String::new(),
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            relay_egress: None,
        };
        crate::i18n::set(crate::i18n::Language::Ru);
        let mut app = App {
            screen: super::super::Screen::Main,
            #[cfg(windows)]
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_rx: std::sync::mpsc::channel().1,
            app_update: super::super::update_controls::Update::default(),
            #[cfg(windows)]
            startup: super::super::windows_controls::Startup::default(),
            worker,
            events: std::sync::mpsc::channel().1,
            status: Some(status_snapshot.clone()),
            gate: crate::gate::View {
                answered: Some(crate::ls_log::Sighting {
                    ago: Duration::from_secs(5),
                    count: 1,
                }),
                ..Default::default()
            },
            gate_at: Instant::now(),
            gate_rx: std::sync::mpsc::channel().1,
            log: Vec::new(),
            log_all_selected: false,
            busy: None,
            main_view: ViewState::default(),
            own_proxy_input: String::new(),
            custom_dns_input: String::new(),
            group_key_input: String::new(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            language: crate::i18n::Language::Ru,
        };
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        };
        let mut content_bottom = 0.0f32;
        let mut panel_bottom = 0.0f32;
        let out = ctx.run_ui(input, |root| {
            let colors = theme::palette(root);
            footer_panel(colors).show(root, |ui| footer(&mut app, ui));
            egui::Panel::left("main-nav-test")
                .exact_size(172.0)
                .show(root, |ui| navigation(&mut app, ui));
            egui::CentralPanel::default().show(root, |ui| {
                panel_bottom = ui.available_rect_before_wrap().bottom();
                content_bottom = egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(24, 14))
                    .show(ui, |ui| page_content(&mut app, ui))
                    .response
                    .rect
                    .bottom();
            });
        });
        out.drop_without_applying_deltas();
        assert!(
            content_bottom <= panel_bottom,
            "Overview content ({content_bottom}) must fit within panel ({panel_bottom}) without scrolling"
        );
    }

    #[cfg(windows)]
    #[test]
    fn non_admin_overview_shows_elevate_button_and_fits_window_height() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let size = egui::vec2(940.0, 650.0);
        let (worker, _worker_rx) = crate::ops::test_worker();
        let status_snapshot = crate::ops::Status {
            admin: false,
            installs: Vec::new(),
            client_patch: State::On,
            watchdog: State::Blocked("нужны права администратора".into()),
            dns: State::Blocked("нужны права администратора".into()),
            local_proxy: State::On,
            own_proxy: State::Off,
            group_proxy: State::On,
            own_proxy_configured: false,
            group_proxy_configured: true,
            dns_rotation: State::On,
            vpn: None,
            own_proxy_text: String::new(),
            custom_dns_text: String::new(),
            relay_outdated: false,
            relay_running: true,
            rules: false,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            relay_egress: None,
        };
        crate::i18n::set(crate::i18n::Language::Ru);
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_rx: std::sync::mpsc::channel().1,
            app_update: super::super::update_controls::Update::default(),
            startup: super::super::windows_controls::Startup::default(),
            worker,
            events: std::sync::mpsc::channel().1,
            status: Some(status_snapshot),
            gate: crate::gate::View {
                answered: Some(crate::ls_log::Sighting {
                    ago: Duration::from_secs(5),
                    count: 1,
                }),
                ..Default::default()
            },
            gate_at: Instant::now(),
            gate_rx: std::sync::mpsc::channel().1,
            log: Vec::new(),
            log_all_selected: false,
            busy: None,
            main_view: ViewState::default(),
            own_proxy_input: String::new(),
            custom_dns_input: String::new(),
            group_key_input: String::new(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            language: crate::i18n::Language::Ru,
        };
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        };
        let mut content_bottom = 0.0f32;
        let mut panel_bottom = 0.0f32;
        let out = ctx.run_ui(input, |root| {
            let colors = theme::palette(root);
            footer_panel(colors).show(root, |ui| footer(&mut app, ui));
            egui::Panel::left("main-nav-nonadmin-test")
                .exact_size(172.0)
                .show(root, |ui| navigation(&mut app, ui));
            egui::CentralPanel::default().show(root, |ui| {
                panel_bottom = ui.available_rect_before_wrap().bottom();
                content_bottom = egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(24, 14))
                    .show(ui, |ui| page_content(&mut app, ui))
                    .response
                    .rect
                    .bottom();
            });
        });
        let has_elevate_button = out.shapes.iter().any(|s| match &s.shape {
            egui::epaint::Shape::Text(text) => text
                .galley
                .text()
                .contains("Перезапустить от имени администратора"),
            _ => false,
        });
        out.drop_without_applying_deltas();
        assert!(
            has_elevate_button,
            "header should render 'Перезапустить от имени администратора' when admin == false"
        );
        assert!(
            content_bottom <= panel_bottom,
            "Overview content ({content_bottom}) must fit within panel ({panel_bottom}) without scrolling"
        );
    }

    #[cfg(windows)]
    #[test]
    fn paid_and_free_license_card_states_match_requirements() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let size = egui::vec2(940.0, 650.0);
        let (worker, _worker_rx) = crate::ops::test_worker();
        let status_snapshot = crate::ops::Status {
            admin: true,
            installs: Vec::new(),
            client_patch: State::On,
            watchdog: State::On,
            dns: State::On,
            local_proxy: State::On,
            own_proxy: State::Off,
            group_proxy: State::On,
            own_proxy_configured: false,
            group_proxy_configured: true,
            dns_rotation: State::On,
            vpn: None,
            own_proxy_text: String::new(),
            custom_dns_text: String::new(),
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            relay_egress: None,
        };
        let mut paid_activation = super::super::paid_activation::PaidActivation::default();
        paid_activation.set_test_license(crate::paid::License {
            eligible: true,
            started: true,
            expires_at: Some(1_798_313_247),
            reason: None,
        });
        crate::i18n::set(crate::i18n::Language::Ru);
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation,
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_rx: std::sync::mpsc::channel().1,
            app_update: super::super::update_controls::Update::default(),
            startup: super::super::windows_controls::Startup::default(),
            worker,
            events: std::sync::mpsc::channel().1,
            status: Some(status_snapshot),
            gate: crate::gate::View::default(),
            gate_at: Instant::now(),
            gate_rx: std::sync::mpsc::channel().1,
            log: Vec::new(),
            log_all_selected: false,
            busy: None,
            main_view: ViewState::default(),
            own_proxy_input: String::new(),
            custom_dns_input: String::new(),
            group_key_input: "agk1.test".into(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            language: crate::i18n::Language::Ru,
        };
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        };
        let out = ctx.run_ui(input, |root| {
            let colors = theme::palette(root);
            footer_panel(colors).show(root, |ui| footer(&mut app, ui));
            egui::Panel::left("main-nav-paid-card-test")
                .exact_size(172.0)
                .show(root, |ui| navigation(&mut app, ui));
            egui::CentralPanel::default().show(root, |ui| {
                egui::Frame::new()
                    .inner_margin(egui::Margin::symmetric(24, 14))
                    .show(ui, |ui| page_content(&mut app, ui));
            });
        });
        let texts: Vec<String> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        let joined = texts.join("\n");
        assert!(
            joined.contains("Лицензия PAID выдана, не включена"),
            "{joined}"
        );
        assert!(joined.contains("Включить PAID"), "{joined}");
        assert!(joined.contains("Открыть Витрину"), "{joined}");
        assert!(!joined.contains("Скопировать код PAID"), "{joined}");
        assert!(!joined.contains("Код FREE"), "{joined}");
        assert!(joined.contains("МСК"), "{joined}");

        app.status.as_mut().unwrap().group_proxy = State::Off;
        app.status.as_mut().unwrap().group_proxy_configured = false;
        let out_no_free = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default().show(root, |ui| {
                    page_content(&mut app, ui);
                });
            },
        );
        let texts_no_free: Vec<String> = out_no_free
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect();
        out_no_free.drop_without_applying_deltas();
        let joined_no_free = texts_no_free.join("\n");
        assert!(!joined_no_free.contains("Код FREE"), "{joined_no_free}");

        for (reason, expected) in [
            (
                crate::paid::LicenseReason::DeviceLimit,
                "Превышено число устройств по вашей лицензии. Вы можете расширить лицензию, чтобы использовать PAID на дополнительном устройстве",
            ),
            (
                crate::paid::LicenseReason::Expired,
                "Срок действия вашей лицензии PAID закончился. Вы можете продлить её действие на любое число устройств.",
            ),
        ] {
            app.paid_activation.set_test_license(crate::paid::License {
                eligible: false,
                started: true,
                expires_at: Some(1_798_313_247),
                reason: Some(reason),
            });
            let mut content_bottom = 0.0f32;
            let mut panel_bottom = 0.0f32;
            let out_reason = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                },
                |root| {
                    let colors = theme::palette(root);
                    footer_panel(colors).show(root, |ui| footer(&mut app, ui));
                    egui::Panel::left("main-nav-reason-test")
                        .exact_size(172.0)
                        .show(root, |ui| navigation(&mut app, ui));
                    egui::CentralPanel::default().show(root, |ui| {
                        panel_bottom = ui.available_rect_before_wrap().bottom();
                        content_bottom = egui::Frame::new()
                            .inner_margin(egui::Margin::symmetric(24, 14))
                            .show(ui, |ui| page_content(&mut app, ui))
                            .response
                            .rect
                            .bottom();
                    });
                },
            );
            let joined_reason: String = out_reason
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            out_reason.drop_without_applying_deltas();
            assert!(joined_reason.contains(expected), "{joined_reason}");
            assert!(
                content_bottom <= panel_bottom,
                "Reason card ({content_bottom}) must fit within panel ({panel_bottom})"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn free_left_paid_right_license_card_and_copy_feedback_fit_window() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let size = egui::vec2(940.0, 650.0);
        let (worker, _worker_rx) = crate::ops::test_worker();
        let status_snapshot = crate::ops::Status {
            admin: true,
            installs: Vec::new(),
            client_patch: State::On,
            watchdog: State::On,
            dns: State::On,
            local_proxy: State::On,
            own_proxy: State::Off,
            group_proxy: State::Off,
            own_proxy_configured: false,
            group_proxy_configured: false,
            dns_rotation: State::On,
            vpn: None,
            own_proxy_text: String::new(),
            custom_dns_text: String::new(),
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            relay_egress: None,
        };
        let mut main_view = ViewState::default();
        main_view.free_cmd_copied = true;
        crate::i18n::set(crate::i18n::Language::Ru);
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_rx: std::sync::mpsc::channel().1,
            app_update: super::super::update_controls::Update::default(),
            startup: super::super::windows_controls::Startup::default(),
            worker,
            events: std::sync::mpsc::channel().1,
            status: Some(status_snapshot),
            gate: crate::gate::View::default(),
            gate_at: Instant::now(),
            gate_rx: std::sync::mpsc::channel().1,
            log: Vec::new(),
            log_all_selected: false,
            busy: None,
            main_view,
            own_proxy_input: String::new(),
            custom_dns_input: String::new(),
            group_key_input: String::new(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            language: crate::i18n::Language::Ru,
        };
        let mut content_bottom = 0.0f32;
        let mut panel_bottom = 0.0f32;
        let out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            },
            |root| {
                let colors = theme::palette(root);
                footer_panel(colors).show(root, |ui| footer(&mut app, ui));
                egui::Panel::left("main-nav-free-paid-test")
                    .exact_size(172.0)
                    .show(root, |ui| navigation(&mut app, ui));
                egui::CentralPanel::default().show(root, |ui| {
                    panel_bottom = ui.available_rect_before_wrap().bottom();
                    content_bottom = egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(24, 14))
                        .show(ui, |ui| page_content(&mut app, ui))
                        .response
                        .rect
                        .bottom();
                });
            },
        );
        let text_bounds = |needle: &str| {
            out.shapes.iter().find_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) if t.galley.text() == needle => {
                    let r = s.shape.visual_bounding_rect();
                    Some((r.left(), r.top(), r.right(), r.bottom()))
                }
                _ => None,
            })
        };
        let free_hdr_inactive = text_bounds("FREE").expect("FREE header");
        let paid_hdr_inactive = text_bounds("PAID").expect("PAID header");
        let free_btn = text_bounds("Получить FREE").expect("FREE button");
        let activate_btn = text_bounds("Активировать лицензию").expect("Activate button");
        let storefront_btn = text_bounds("Открыть Витрину").expect("Storefront button");
        let texts: Vec<String> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        let joined = texts.join("\n");
        assert!(!joined.contains("Лицензия AI Unlocker:"), "{joined}");
        assert!(joined.contains("вставьте код из ТГ"), "{joined}");
        assert!(
            joined.contains(
                "Команда для активации лицензии скопирована. Отправьте её в Телеграм группу."
            ),
            "{joined}"
        );
        assert!(
            activate_btn.1 > free_btn.3 - 2.0,
            "Activate button {activate_btn:?} must be on row below Получить FREE {free_btn:?}"
        );
        assert!(
            storefront_btn.0 > free_btn.2 && storefront_btn.0 > activate_btn.2,
            "PAID button {storefront_btn:?} must be to the right of FREE {free_btn:?} / {activate_btn:?}"
        );
        assert!(
            content_bottom <= panel_bottom,
            "Overview with copied feedback ({content_bottom}) must fit within panel ({panel_bottom})"
        );
        let span_inactive = paid_hdr_inactive.0 - free_hdr_inactive.0;

        app.status.as_mut().unwrap().group_proxy_configured = true;
        app.status.as_mut().unwrap().group_proxy = State::On;
        let out_active = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            },
            |root| {
                let colors = theme::palette(root);
                footer_panel(colors).show(root, |ui| footer(&mut app, ui));
                egui::Panel::left("main-nav-free-paid-active-test")
                    .exact_size(172.0)
                    .show(root, |ui| navigation(&mut app, ui));
                egui::CentralPanel::default().show(root, |ui| {
                    egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(24, 14))
                        .show(ui, |ui| page_content(&mut app, ui));
                });
            },
        );
        let active_bounds = |needle: &str| {
            out_active.shapes.iter().find_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) if t.galley.text() == needle => {
                    let r = s.shape.visual_bounding_rect();
                    Some((r.left(), r.top(), r.right(), r.bottom()))
                }
                _ => None,
            })
        };
        let free_hdr_active = active_bounds("FREE").expect("FREE active header");
        let paid_hdr_active = active_bounds("PAID").expect("PAID header");
        let active_joined: String = out_active
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        out_active.drop_without_applying_deltas();
        assert!(!active_joined.contains("Получить FREE"), "{active_joined}");
        assert!(
            !active_joined.contains("вставьте код из ТГ"),
            "{active_joined}"
        );
        assert!(
            !active_joined.contains("Активировать лицензию"),
            "{active_joined}"
        );
        assert!(
            !active_joined.contains("Бессрочный код активен"),
            "{active_joined}"
        );
        assert!(
            active_joined.contains("Лицензия FREE: активна"),
            "{active_joined}"
        );
        // Active FREE header adds 7 px left frame padding; column start remains 50/50 equal.
        let span_active = paid_hdr_active.0 - (free_hdr_active.0 - 7.0);
        assert!(
            (span_active - span_inactive).abs() <= 2.0,
            "FREE/PAID 50/50 split must stay equal (inactive span={span_inactive}, active span={span_active})"
        );
    }

    #[cfg(windows)]
    #[test]
    fn own_proxy_field_shows_full_format_hint_and_cut_off_shows_copy_path_button() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let size = egui::vec2(940.0, 650.0);
        let (worker, _worker_rx) = crate::ops::test_worker();
        let now = crate::gate::now_unix();
        let status_snapshot = crate::ops::Status {
            admin: true,
            installs: Vec::new(),
            client_patch: State::On,
            watchdog: State::On,
            dns: State::On,
            local_proxy: State::On,
            own_proxy: State::Off,
            group_proxy: State::Off,
            own_proxy_configured: false,
            group_proxy_configured: false,
            dns_rotation: State::On,
            vpn: None,
            own_proxy_text: String::new(),
            custom_dns_text: String::new(),
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            relay_egress: None,
        };
        let mut main_view = ViewState::default();
        main_view.open(Page::Settings);
        crate::i18n::set(crate::i18n::Language::Ru);
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_rx: std::sync::mpsc::channel().1,
            app_update: super::super::update_controls::Update::default(),
            startup: super::super::windows_controls::Startup::default(),
            worker,
            events: std::sync::mpsc::channel().1,
            status: Some(status_snapshot),
            gate: crate::gate::View {
                relay: Some(crate::gate::Report {
                    version: 65,
                    started_at: now - 600,
                    reached_at: 0,
                    free_probes_paused: false,
                    exe: r"C:\ProgramData\AGUnlocker\ag_dns.exe".into(),
                    ..Default::default()
                }),
                net_ok: Some(true),
                ..Default::default()
            },
            gate_at: Instant::now(),
            gate_rx: std::sync::mpsc::channel().1,
            log: Vec::new(),
            log_all_selected: false,
            busy: None,
            main_view,
            own_proxy_input: String::new(),
            custom_dns_input: String::new(),
            group_key_input: String::new(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            language: crate::i18n::Language::Ru,
        };
        let settings_out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default().show(root, |ui| page_content(&mut app, ui));
            },
        );
        let settings_joined: String = settings_out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        settings_out.drop_without_applying_deltas();
        assert!(
            settings_joined.contains("user:password@address:port"),
            "{settings_joined}"
        );
        assert!(
            !settings_joined.contains("адрес:порт"),
            "{settings_joined}"
        );

        app.main_view.open(Page::Overview);
        let overview_out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default().show(root, |ui| page_content(&mut app, ui));
            },
        );
        let overview_joined: String = overview_out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        overview_out.drop_without_applying_deltas();
        assert!(
            overview_joined.contains("Антивирус или файрвол не пропускает обход"),
            "{overview_joined}"
        );
        assert!(overview_joined.contains("Починить"), "{overview_joined}");
        assert!(
            overview_joined.contains("Скопировать путь"),
            "{overview_joined}"
        );
    }
}
