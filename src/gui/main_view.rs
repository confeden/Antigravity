//! Navigation and pages for the main window.

use eframe::egui;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::status::{self, Action, Tone};
use super::{theme, widgets, App, DONATE_URL, TELEGRAM_GROUP_URL, TELEGRAM_KEYS_URL};
use crate::ops::{Cap, Cmd, InstallRow, Level, State};

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, Debug)]
enum Page {
    #[default]
    Overview,
    Integration,
    Tariffs,
    Settings,
    Log,
}

impl Page {
    const ALL: [Self; 5] = [
        Self::Overview,
        Self::Integration,
        Self::Tariffs,
        Self::Settings,
        Self::Log,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Overview => "Обзор",
            Self::Integration => "Интеграция",
            Self::Tariffs => "FREE или PAID?",
            Self::Settings => "Настройки",
            Self::Log => "Журнал",
        }
    }

    fn icon(self) -> &'static str {
        match self {
            Self::Overview => widgets::OVERVIEW,
            Self::Integration => widgets::INTEGRATION,
            Self::Tariffs => widgets::ROUTE,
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
    custom_dns_saved: Option<Result<String, String>>,
    paid_direct_bypass_saved: Option<Result<String, String>>,
    free_cmd_copied: bool,
    free_manual_activate: bool,
    free_last_auto_key: Option<String>,
    free_clipboard_checked_at: Option<Instant>,
    #[cfg(target_os = "linux")]
    gemini_tab_message: Option<String>,
    #[cfg(target_os = "linux")]
    linux_paid_waiting: Option<(bool, Option<(Level, String)>)>,
    #[cfg(target_os = "linux")]
    linux_paid_notice: Option<(Level, String)>,
    #[cfg(windows)]
    pub(super) web: super::web_extension::Panel,
    relay_path_copied: Option<Instant>,
    log_copied: Option<(Instant, bool)>,
    confirm_deactivation: bool,
    confirm_force_patch: Option<(PathBuf, String)>,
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

    pub(super) fn prompt_force_patch(&mut self, path: PathBuf, label: String) {
        self.confirm_force_patch = Some((path, label));
    }

    #[cfg(target_os = "linux")]
    fn begin_linux_paid_action(&mut self, last_log: Option<(Level, String)>) {
        self.linux_paid_notice = None;
        self.linux_paid_waiting = Some((false, last_log));
    }

    #[cfg(target_os = "linux")]
    fn poll_linux_paid_notice(&mut self, busy: bool, last_log: Option<&(Level, String)>) {
        if let Some((saw_busy, prev)) = &mut self.linux_paid_waiting {
            if busy {
                *saw_busy = true;
            } else if last_log != prev.as_ref() {
                self.linux_paid_notice = last_log.cloned();
                self.linux_paid_waiting = None;
            } else if *saw_busy {
                self.linux_paid_waiting = None;
            }
        }
    }

    pub(super) fn proxy_saved(&mut self, cap: Cap, result: Result<(), String>) {
        if self.saving_proxy != Some(cap) {
            return;
        }
        self.saving_proxy = None;
        if cap == Cap::GroupProxy {
            match &result {
                Ok(()) => {
                    self.free_manual_activate = false;
                    self.free_cmd_copied = false;
                    self.free_last_auto_key = None;
                }
                Err(_) => {
                    self.free_manual_activate = true;
                }
            }
        }
        if result.is_ok() && self.is_setting_up(cap) {
            self.open(Page::Overview);
        }
        self.proxy_saved = Some((cap, result));
    }

    pub(super) fn custom_dns_saved(&mut self, result: Result<String, String>) {
        self.custom_dns_saved = Some(result);
    }

    pub(super) fn paid_direct_bypass_saved(&mut self, result: Result<String, String>) {
        self.paid_direct_bypass_saved = Some(result);
    }
}

pub fn view(app: &mut App, ui: &mut egui::Ui) {
    #[cfg(windows)]
    app.main_view.web.poll();
    if app.main_view.page != Page::Overview {
        app.paid_activation.dismiss_device_popup();
    }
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
    force_patch_dialog(app, ui.ctx());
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
        let button = egui::Button::selectable(
            selected,
            widgets::icon_text(page.icon(), page.label(), color),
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
                "Благодарности",
                widgets::HEART,
                colors.accent_text,
            ))
            .clicked()
        {
            crate::utils::open_url_as_user(DONATE_URL);
        }
        if ui
            .link(widgets::text_icon(
                "Группа в ТГ",
                widgets::SEND,
                colors.accent_text,
            ))
            .clicked()
        {
            crate::utils::open_url_as_user(TELEGRAM_GROUP_URL);
        }
    });
}

fn page_content(app: &mut App, ui: &mut egui::Ui) {
    match app.main_view.page {
        Page::Overview => {
            title(app, ui, Page::Overview.label());
            license(app, ui);
            #[cfg(debug_assertions)]
            if let Some(activation) = &mut app.store_test {
                activation.view(ui);
            }
            overview(app, ui);
        }
        Page::Integration => {
            title(app, ui, Page::Integration.label());
            integration(app, ui);
        }
        Page::Tariffs => {
            title(app, ui, Page::Tariffs.label());
            let mv = &mut app.main_view;
            tariffs_page(ui, &mut mv.page, &mut mv.product_icons);
        }
        Page::Settings => {
            title(app, ui, Page::Settings.label());
            settings(app, ui);
        }
        Page::Log => journal(app, ui),
    }
}

const TARIFFS_JSON: &str = include_str!("../../tariffs.json");

#[derive(serde::Deserialize)]
struct TariffLink {
    prefix: String,
    link_text: String,
    suffix: String,
    url: String,
}

#[derive(serde::Deserialize)]
struct TariffChip {
    label: String,
    icon: String,
}

#[derive(serde::Deserialize)]
struct TariffChipGroup {
    heading: String,
    items: Vec<TariffChip>,
}

#[derive(serde::Deserialize)]
struct TariffSection {
    title: String,
    #[serde(default)]
    badge: Option<String>,
    subtitle: String,
    points: Vec<String>,
    #[serde(default)]
    app_groups: Vec<TariffChipGroup>,
    #[serde(default)]
    support_note: Option<TariffLink>,
    #[serde(default)]
    os_note: Option<String>,
}

#[derive(serde::Deserialize)]
struct TariffsDoc {
    title: String,
    intro: String,
    free: TariffSection,
    paid: TariffSection,
    outro: String,
}

fn tariffs_doc() -> &'static TariffsDoc {
    static DOC: std::sync::OnceLock<TariffsDoc> = std::sync::OnceLock::new();
    DOC.get_or_init(|| serde_json::from_str(TARIFFS_JSON).expect("valid tariffs.json"))
}

#[derive(Debug, PartialEq, Eq)]
enum InlineSegment<'a> {
    Plain(&'a str),
    Bold(&'a str),
    Link { label: &'a str, url: &'a str },
}

fn parse_inline_links(text: &str) -> Vec<InlineSegment<'_>> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let next_link = rest.find('[');
        let next_bold = rest.find("**");
        if let Some(l) = next_link.filter(|&l| next_bold.is_none_or(|b| l < b)) {
            if let Some(mid) = rest[l + 1..].find("](") {
                let label_end = l + 1 + mid;
                let url_start = label_end + 2;
                if let Some(close) = rest[url_start..].find(')') {
                    let url_end = url_start + close;
                    let url = &rest[url_start..url_end];
                    if url.starts_with("https://") {
                        if l > 0 {
                            out.push(InlineSegment::Plain(&rest[..l]));
                        }
                        out.push(InlineSegment::Link {
                            label: &rest[l + 1..label_end],
                            url,
                        });
                        rest = &rest[url_end + 1..];
                        continue;
                    }
                }
            }
            out.push(InlineSegment::Plain(&rest[..l + 1]));
            rest = &rest[l + 1..];
        } else if let Some(b) = next_bold {
            if let Some(end) = rest[b + 2..].find("**") {
                if b > 0 {
                    out.push(InlineSegment::Plain(&rest[..b]));
                }
                let inner = &rest[b + 2..b + 2 + end];
                if !inner.is_empty() {
                    out.push(InlineSegment::Bold(inner));
                }
                rest = &rest[b + 2 + end + 2..];
                continue;
            }
            out.push(InlineSegment::Plain(&rest[..b + 2]));
            rest = &rest[b + 2..];
        } else {
            out.push(InlineSegment::Plain(rest));
            break;
        }
    }
    out
}

fn split_word_tokens(text: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start = 0;
    let bytes = text.as_bytes();
    while start < bytes.len() {
        let mut end = start;
        while end < bytes.len() && bytes[end] != b' ' {
            end += 1;
        }
        while end < bytes.len() && bytes[end] == b' ' {
            end += 1;
        }
        tokens.push(&text[start..end]);
        start = end;
    }
    tokens
}

fn render_inline_text(ui: &mut egui::Ui, text: &str, size: f32, color: egui::Color32) {
    let segments = parse_inline_links(text);
    if !segments.iter().any(|s| matches!(s, InlineSegment::Link { .. })) {
        let mut job = egui::text::LayoutJob::default();
        for seg in segments {
            match seg {
                InlineSegment::Plain(s) => {
                    egui::RichText::new(s)
                        .size(size)
                        .color(color)
                        .append_to(&mut job, ui.style(), egui::FontSelection::Default, egui::Align::LEFT);
                }
                InlineSegment::Bold(s) => {
                    egui::RichText::new(s)
                        .size(size)
                        .strong()
                        .color(color)
                        .append_to(&mut job, ui.style(), egui::FontSelection::Default, egui::Align::LEFT);
                }
                InlineSegment::Link { .. } => {}
            }
        }
        ui.add(egui::Label::new(job).wrap());
        return;
    }
    let colors = theme::palette(ui);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(0.0, 0.0);
        for seg in segments {
            match seg {
                InlineSegment::Plain(s) => {
                    for token in split_word_tokens(s) {
                        ui.add(
                            egui::Label::new(egui::RichText::new(token).size(size).color(color))
                                .wrap_mode(egui::TextWrapMode::Extend),
                        );
                    }
                }
                InlineSegment::Bold(s) => {
                    for token in split_word_tokens(s) {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(token).size(size).strong().color(color),
                            )
                            .wrap_mode(egui::TextWrapMode::Extend),
                        );
                    }
                }
                InlineSegment::Link { label, url } => {
                    for token in split_word_tokens(label) {
                        let resp = ui
                            .add(
                                egui::Label::new(
                                    egui::RichText::new(token)
                                        .size(size)
                                        .color(colors.accent_text)
                                        .underline(),
                                )
                                .wrap_mode(egui::TextWrapMode::Extend)
                                .sense(egui::Sense::click()),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if resp.clicked() {
                            crate::utils::open_url_as_user(url);
                        }
                    }
                }
            }
        }
    });
}

fn tariff_chip_group(icon: &str) -> Option<crate::paid::PaidGroup> {
    use crate::paid::PaidGroup;
    match icon {
        "antigravity" => Some(PaidGroup::Antigravity),
        "claude" => Some(PaidGroup::Claude),
        "codex" => Some(PaidGroup::Codex),
        "gemini" => Some(PaidGroup::Gemini),
        "browsers" => Some(PaidGroup::Browsers),
        _ => None,
    }
}

fn tariff_chip(
    ui: &mut egui::Ui,
    chip: &TariffChip,
    fill: egui::Color32,
    icons: &mut std::collections::HashMap<crate::paid::PaidGroup, egui::TextureHandle>,
) {
    let colors = theme::palette(ui);
    let pad_x = 8.0;
    let pad_y = 3.0;
    let icon_size = 14.0;
    let icon_gap = 5.0;
    let paid_group = tariff_chip_group(&chip.icon);

    let galley = egui::WidgetText::from(
        egui::RichText::new(&chip.label)
            .size(12.0)
            .strong()
            .color(colors.text),
    )
    .into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Body,
    );

    let text_size = galley.size();
    let icon_w = if paid_group.is_some() {
        icon_size + icon_gap
    } else {
        0.0
    };
    let content_h = text_size.y.max(if paid_group.is_some() { icon_size } else { 0.0 });
    let chip_size = egui::vec2(pad_x * 2.0 + icon_w + text_size.x, pad_y * 2.0 + content_h);
    let (rect, _) = ui.allocate_exact_size(chip_size, egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }

    ui.painter().rect(
        rect,
        egui::CornerRadius::same(12),
        fill,
        egui::Stroke::new(1.0, colors.line),
        egui::StrokeKind::Inside,
    );

    let mut x = rect.left() + pad_x;
    if let Some(group) = paid_group {
        let texture_id = product_icon_texture(icons, ui.ctx(), group);
        let icon_rect = egui::Rect::from_min_size(
            egui::pos2(x, rect.center().y - icon_size * 0.5),
            egui::vec2(icon_size, icon_size),
        );
        let tint = if group == crate::paid::PaidGroup::Codex {
            colors.text
        } else {
            egui::Color32::WHITE
        };
        ui.painter().image(
            texture_id,
            icon_rect,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            tint,
        );
        x += icon_size + icon_gap;
    }

    let text_pos = egui::pos2(x, rect.center().y - text_size.y * 0.5);
    ui.painter().galley(text_pos, galley, colors.text);
}

fn tariff_card(
    ui: &mut egui::Ui,
    section: &TariffSection,
    highlight: bool,
    page: &mut Page,
    icons: &mut std::collections::HashMap<crate::paid::PaidGroup, egui::TextureHandle>,
) {
    let colors = theme::palette(ui);
    let fill = if highlight { colors.soft } else { colors.card };
    let title_color = if highlight { colors.accent_text } else { colors.text };
    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, colors.line))
        .corner_radius(egui::CornerRadius::same(theme::RADIUS))
        .inner_margin(egui::Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                ui.horizontal(|ui| {
                    if let Some(badge) = &section.badge {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let (b_fill, b_ink) = if highlight {
                                (colors.card, colors.accent_text)
                            } else {
                                (colors.chrome, colors.muted)
                            };
                            widgets::badge(ui, badge, b_fill, b_ink);
                            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&section.title)
                                            .size(15.5)
                                            .strong()
                                            .color(title_color),
                                    )
                                    .wrap(),
                                );
                            });
                        });
                    } else {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&section.title)
                                    .size(15.5)
                                    .strong()
                                    .color(title_color),
                            )
                            .wrap(),
                        );
                    }
                });
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(&section.subtitle)
                            .size(13.0)
                            .color(colors.muted),
                    )
                    .wrap(),
                );
                ui.add_space(10.0);
                for point in &section.points {
                    let bullet = format!("• {point}");
                    render_inline_text(ui, &bullet, 13.5, colors.text);
                    ui.add_space(6.0);
                }
                for group in &section.app_groups {
                    ui.add_space(2.0);
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(&group.heading)
                                .size(12.5)
                                .strong()
                                .color(colors.muted),
                        )
                        .wrap(),
                    );
                    ui.add_space(3.0);
                    let chip_fill = if highlight { colors.card } else { colors.chrome };
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                        for chip in &group.items {
                            tariff_chip(ui, chip, chip_fill, icons);
                        }
                    });
                    ui.add_space(6.0);
                }
                if let Some(note) = &section.support_note {
                    ui.add_space(4.0);
                    let combined = format!(
                        "{}[{}]({}){}",
                        note.prefix, note.link_text, note.url, note.suffix
                    );
                    render_inline_text(ui, &combined, 13.5, colors.text);
                }
                if let Some(os_note) = &section.os_note {
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .fill(colors.card)
                        .stroke(egui::Stroke::new(1.0, colors.line))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(egui::Margin::symmetric(10, 7))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            render_inline_text(ui, os_note, 12.5, colors.text);
                        });
                }
                if highlight && !crate::paid::enabled() {
                    ui.add_space(8.0);
                    if ui.button("Перейти к подключению PAID").clicked() {
                        *page = Page::Overview;
                    }
                }
            });
        });
}

fn tariffs_page(
    ui: &mut egui::Ui,
    page: &mut Page,
    icons: &mut std::collections::HashMap<crate::paid::PaidGroup, egui::TextureHandle>,
) {
    let doc = tariffs_doc();
    let colors = theme::palette(ui);
    ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
        ui.add(egui::Label::new(egui::RichText::new(&doc.intro).size(13.5).color(colors.text)).wrap());
        ui.add_space(12.0);
        ui.columns(2, |cols| {
            tariff_card(&mut cols[0], &doc.free, false, page, icons);
            tariff_card(&mut cols[1], &doc.paid, true, page, icons);
        });
        ui.add_space(12.0);
        ui.add(egui::Label::new(egui::RichText::new(&doc.outro).size(13.5).color(colors.muted)).wrap());
        ui.add_space(8.0);
    });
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
    #[cfg(windows)]
    let paid = paid || app.main_view.web.selected() == crate::browser_web::Mode::Paid;
    #[cfg(target_os = "linux")]
    let paid = paid
        || app
            .status
            .as_ref()
            .is_some_and(|s| s.paid_apps.iter().any(|row| row.active));
    let colors = theme::palette(ui);
    let group = app.status.as_ref().map(|status| status.group_proxy.clone());
    let saved = proxy_configured(app, Cap::GroupProxy);
    let free_rejected = saved && matches!(group.as_ref(), Some(State::Partial(_)));
    let found_paid: Vec<crate::paid::PaidApp> = app
        .status
        .as_ref()
        .map(|status| {
            status
                .paid_apps
                .iter()
                .filter(|row| row.found && row.app.include_in_bulk())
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
                                    free_license_block(app, ui, saved, group.as_ref());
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
                                    paid_license_block(
                                        app,
                                        ui,
                                        paid,
                                        &found_paid,
                                    );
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

            if !saved || free_rejected {
                let free_status_checked =
                    app.status.is_some() && app.main_view.saving_proxy != Some(Cap::GroupProxy);
                let free_msg = match &app.main_view.proxy_saved {
                    Some((Cap::GroupProxy, Err(error))) => Some((colors.bad, error.as_str())),
                    _ if app.main_view.free_cmd_copied => Some((
                        colors.ok,
                        "Команда скопирована: вставьте и отправьте её в группе Telegram, затем нажмите кнопку в ответе бота — FREE активируется сам.",
                    )),
                    _ if free_status_checked && !app.main_view.free_manual_activate => Some((
                        colors.muted,
                        "Откроется группа Telegram — вставьте команду и нажмите кнопку бота.",
                    )),
                    _ => None,
                };
                if let Some((color, text)) = free_msg {
                    ui.add_space(3.0);
                    ui.add(egui::Label::new(egui::RichText::new(text).size(12.0).color(color)).wrap());
                }
            }
        });
    ui.add_space(4.0);
}

const BOT_CMD_ERROR: &str = "Команду для бота нужно отправить в Телеграм";
const FREE_CLIPBOARD_POLL_INTERVAL: Duration = Duration::from_millis(800);

fn is_bot_command(text: &str) -> bool {
    let bytes = text.trim().as_bytes();
    (bytes.len() >= 5 && bytes[..4].eq_ignore_ascii_case(b"/ag+"))
        || (bytes.len() >= 7 && bytes[..6].eq_ignore_ascii_case(b"/free+"))
}

fn reject_bot_command_if_present(app: &mut App) -> bool {
    if is_bot_command(&app.group_key_input) {
        app.group_key_input.clear();
        app.main_view.proxy_saved = Some((Cap::GroupProxy, Err(BOT_CMD_ERROR.to_string())));
        true
    } else {
        false
    }
}

fn submit_group_key(app: &mut App, text: String) {
    app.main_view.saving_proxy = Some(Cap::GroupProxy);
    app.main_view.proxy_saved = None;
    app.main_view.free_cmd_copied = false;
    app.worker.send(Cmd::SetGroupKey { text, enable: true });
}

fn maybe_auto_activate_free_from_text(app: &mut App, text: &str) -> bool {
    if app.main_view.free_manual_activate
        || app.is_busy()
        || app.main_view.saving_proxy.is_some()
    {
        return false;
    }
    let Some(key) = crate::group_key::looks_like_key(text) else {
        return false;
    };
    if app.main_view.free_last_auto_key.as_deref() == Some(key.as_str()) {
        return false;
    }
    app.main_view.free_last_auto_key = Some(key.clone());
    app.group_key_input = key.clone();
    submit_group_key(app, key);
    true
}

fn free_license_block(
    app: &mut App,
    ui: &mut egui::Ui,
    saved: bool,
    state: Option<&State>,
) {
    let colors = theme::palette(ui);
    let desktop_free = saved && matches!(state, Some(State::On));
    #[cfg(windows)]
    let web_free = saved && app.main_view.web.selected() == crate::browser_web::Mode::Free;
    #[cfg(not(windows))]
    let web_free = false;
    let free_active = desktop_free || web_free;
    let free_rejected = saved && matches!(state, Some(State::Partial(_)));
    let enabled = !app.is_busy() && app.main_view.saving_proxy.is_none();
    ui.horizontal(|ui| {
        ui.set_min_height(28.0);
        license_header(ui, "FREE", free_active);
    });
    ui.add_space(3.0);
    if saved && !free_rejected {
        app.main_view.free_cmd_copied = false;
        app.main_view.free_manual_activate = false;
        app.main_view.free_last_auto_key = None;
        #[cfg(windows)]
        let paid_in_use = crate::paid::antigravity_enabled()
            && !(app.paid_activation.checked_once() && !app.paid_activation.eligible());
        #[cfg(not(windows))]
        let paid_in_use = false;
        let (status, color) = if web_free && !desktop_free {
            ("В браузерах выбран FREE", colors.ok)
        } else if free_active {
            ("Лицензия FREE: активна", colors.ok)
        } else if paid_in_use {
            ("Не используется: активен PAID", colors.ok)
        } else if let Some(State::Blocked(note)) = state {
            (note.as_str(), colors.warn)
        } else if let Some(State::OffNote(note)) = state {
            (note.as_str(), colors.muted)
        } else {
            ("Лицензия FREE: отключена", colors.muted)
        };
        ui.horizontal_wrapped(|ui| {
            ui.set_min_height(ui.spacing().interact_size.y);
            if matches!(state, Some(State::On | State::Off)) {
                let action = if free_active {
                    "Отключить FREE"
                } else {
                    "Включить FREE"
                };
                if ui.add_enabled(enabled, egui::Button::new(action)).clicked() {
                    #[cfg(windows)]
                    if web_free {
                        if let Err(error) = crate::browser_web::set_mode(crate::browser_web::Mode::Off) {
                            app.main_view.proxy_saved = Some((Cap::GroupProxy, Err(error)));
                            return;
                        }
                        app.main_view.web.invalidate();
                        if !desktop_free {
                            return;
                        }
                    }
                    app.worker.send(Cmd::Set(Cap::GroupProxy, !free_active));
                }
            }
        });
        ui.add_space(3.0);
        ui.add(egui::Label::new(egui::RichText::new(status).size(14.0).color(color)).wrap());
        return;
    }

    if free_rejected {
        ui.colored_label(colors.bad, "Код FREE отклонён");
        ui.add_space(2.0);
    }

    #[cfg(not(test))]
    if !app.main_view.free_manual_activate && enabled {
        if app
            .main_view
            .free_clipboard_checked_at
            .is_none_or(|at| at.elapsed() >= FREE_CLIPBOARD_POLL_INTERVAL)
        {
            app.main_view.free_clipboard_checked_at = Some(Instant::now());
            if let Some(clip) = crate::utils::clipboard_text() {
                maybe_auto_activate_free_from_text(app, &clip);
            }
        }
        if app.main_view.free_cmd_copied {
            ui.ctx().request_repaint_after(FREE_CLIPBOARD_POLL_INTERVAL);
        }
    }

    let mut enter = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if !app.main_view.free_cmd_copied {
            if get_free_button(ui, enabled && app.main_view.saving_proxy.is_none())
                .on_hover_text("Скопировать команду и открыть группу Telegram")
                .clicked()
            {
                let command = format!("/free+{}", crate::hwid::pc_code());
                if crate::utils::set_clipboard_text(&command) {
                    app.main_view.free_cmd_copied = true;
                    app.main_view.free_clipboard_checked_at = Some(Instant::now());
                    if app
                        .main_view
                        .proxy_saved
                        .as_ref()
                        .is_some_and(|(cap, _)| *cap == Cap::GroupProxy)
                    {
                        app.main_view.proxy_saved = None;
                    }
                    crate::utils::open_url_as_user(TELEGRAM_KEYS_URL);
                } else {
                    ui.ctx().copy_text(command);
                    app.main_view.free_manual_activate = true;
                    app.main_view.proxy_saved = Some((
                        Cap::GroupProxy,
                        Err("Не удалось скопировать команду в буфер обмена".into()),
                    ));
                }
            }
        } else if ui
            .add_enabled(enabled, egui::Button::new("Открыть Telegram"))
            .on_hover_text("Открыть Telegram-группу и отправить скопированную команду боту")
            .clicked()
        {
            let command = format!("/free+{}", crate::hwid::pc_code());
            let should_recopy = crate::utils::clipboard_text().as_deref().is_none_or(|clip| {
                clip.trim() != command && crate::group_key::looks_like_key(clip).is_none()
            });
            if should_recopy {
                let _ = crate::utils::set_clipboard_text(&command);
            }
            crate::utils::open_url_as_user(TELEGRAM_KEYS_URL);
        }
        if app.main_view.free_manual_activate {
            let field = egui::TextEdit::singleline(&mut app.group_key_input)
                .hint_text("вставьте код из ТГ")
                .desired_width(ui.available_width().max(100.0))
                .margin(egui::Margin::symmetric(7, 3))
                .background_color(colors.sunken);
            let response = ui
                .add_enabled(enabled, field)
                .on_hover_text("Вставьте код из Telegram. Правый клик — вставить из буфера");
            if response.secondary_clicked() && enabled {
                if let Some(text) = crate::utils::clipboard_text() {
                    app.group_key_input = text.trim().to_string();
                }
            }
            reject_bot_command_if_present(app);
            enter =
                response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
        }
    });
    if app.main_view.free_manual_activate {
        ui.add_space(3.0);
        let can_activate = enabled && !app.group_key_input.trim().is_empty();
        let clicked = ui
            .add_enabled(can_activate, egui::Button::new("Активировать лицензию"))
            .clicked();
        if clicked || (can_activate && enter) {
            let text = app.group_key_input.trim().to_string();
            submit_group_key(app, text);
        }
    }
}

fn get_free_button(ui: &mut egui::Ui, enabled: bool) -> egui::Response {
    widgets::green_compact_accent(ui, "Получить FREE", enabled)
}

fn paid_license_block(
    app: &mut App,
    ui: &mut egui::Ui,
    paid: bool,
    found_paid: &[crate::paid::PaidApp],
) {
    let colors = theme::palette(ui);
    let paid_active =
        paid && !(app.paid_activation.checked_once() && !app.paid_activation.eligible());
    ui.horizontal_wrapped(|ui| {
        ui.set_min_height(28.0);
        license_header(ui, "PAID", paid_active);
        app.paid_activation.view_device_usage(ui);
    });
    ui.add_space(3.0);
    #[cfg(windows)]
    app.paid_activation.view_compact(ui, found_paid, &mut app.main_view.web);
    #[cfg(target_os = "macos")]
    {
        let _ = found_paid;
        ui.horizontal_wrapped(|ui| {
            app.paid_activation.view_storefront(ui);
            widgets::beta_badge(ui);
        });
        widgets::hint(ui, "На Mac через PAID можно запускать Antigravity CLI. Команда — в «Интеграции».");
    }
    #[cfg(target_os = "linux")]
    {
        app.main_view
            .poll_linux_paid_notice(app.is_busy(), app.log.last());
        let idle = !app.is_busy() && !app.paid_activation.busy();
        ui.horizontal_wrapped(|ui| {
            if paid {
                if ui
                    .add_enabled(idle, egui::Button::new("Отключить PAID"))
                    .clicked()
                {
                    app.main_view
                        .begin_linux_paid_action(app.log.last().cloned());
                    app.worker.send(Cmd::SetAllLinuxPaidRoutes(false));
                }
            } else if app.paid_activation.eligible()
                && ui
                    .add_enabled(
                        idle,
                        egui::Button::new(
                            egui::RichText::new("Включить PAID").color(egui::Color32::WHITE),
                        )
                        .fill(egui::Color32::from_rgb(28, 106, 63)),
                    )
                    .clicked()
            {
                let _ = found_paid;
                app.main_view
                    .begin_linux_paid_action(app.log.last().cloned());
                app.worker.send(Cmd::SetAllLinuxPaidRoutes(true));
            }
            app.paid_activation.view_storefront(ui);
        });
    }
    if let Some((color, text)) = paid_status_line(app, colors, paid) {
        ui.add_space(3.0);
        let font_size = if color == colors.bad { 12.0 } else { 14.0 };
        ui.add(egui::Label::new(egui::RichText::new(text).size(font_size).color(color)).wrap());
    }
    if let Some(msg) = app.paid_activation.status_message() {
        ui.add(egui::Label::new(egui::RichText::new(msg).size(14.0).color(colors.muted)).wrap());
    }
    #[cfg(target_os = "linux")]
    if let Some((level, msg)) = &app.main_view.linux_paid_notice {
        let color = match level {
            Level::Err => colors.bad,
            Level::Warn => colors.warn,
            Level::Ok => colors.ok,
            _ => colors.muted,
        };
        ui.add(egui::Label::new(egui::RichText::new(msg).size(12.5).color(color)).wrap());
    }
}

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
                    .unwrap_or("Лицензия PAID неактивна или отозвана — отключите PAID")
                    .to_string(),
            ))
        } else if let Some(until) = app.paid_activation.expires_at() {
            Some((
                colors.ok,
                format!(
                    "Лицензия PAID действует до {}",
                    crate::paid::format_moscow_expiry(until)
                ),
            ))
        } else if app.paid_activation.license_started() {
            Some((colors.muted, "Уточняем срок действия лицензии PAID".to_string()))
        } else {
            Some((
                colors.muted,
                "Срок действия PAID появится после первого подключения".to_string(),
            ))
        }
    } else if app.paid_activation.eligible() {
        #[cfg(windows)]
        let status = "Лицензия PAID выдана, не включена";
        #[cfg(not(windows))]
        let status = "Лицензия PAID подключена";
        let msg = if let Some(until) = app.paid_activation.expires_at() {
            format!(
                "{status} · до {}",
                crate::paid::format_moscow_expiry(until)
            )
        } else {
            status.into()
        };
        Some((colors.ok, msg))
    } else if let Some(msg) = app
        .paid_activation
        .reason()
        .and_then(crate::paid::LicenseReason::user_message)
    {
        Some((colors.bad, msg.to_string()))
    } else if app.paid_activation.has_device() {
        Some((colors.muted, "Ожидается выдача PAID".to_string()))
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
        "Перезапустить от имени администратора",
        false,
        !app.is_busy(),
    )
    .on_hover_text(crate::utils::ELEVATION_PROFILE_NOTE)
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
        "Переключить на светлую тему".to_string()
    } else {
        "Переключить на тёмную тему".to_string()
    };
    if current != crate::settings::ThemeMode::System {
        hint.push_str("\nПравый клик — системная тема");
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
        .on_hover_text(hint);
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
                ui.label(egui::RichText::new("Проверяю систему…").size(15.0));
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
                        ui.label(egui::RichText::new("Модель ответила").size(22.0).strong());
                        if let Some(ago) = f.answer {
                            let label = app
                                .gate
                                .answered_stamp
                                .map(crate::utils::format_hms)
                                .or_else(|| crate::utils::local_hms_ago(ago))
                                .map_or_else(|| status::ago_text(ago), |t| format!("в {t}"));
                            ui.label(egui::RichText::new(label).size(12.5).color(colors.muted));
                        }
                    });
                    if let Some(route) = f.route.as_deref().filter(|r| !r.is_empty()) {
                        ui.add_space(16.0);
                        route_badge_box(ui, route, colors);
                    }
                } else {
                    ui.label(egui::RichText::new(&h.title).size(22.0).strong());
                }
            });
            if let Some(detail) = h.detail.strip_suffix(status::GOOGLE_ONE_LABEL)
                .filter(|_| h.action == Some(Action::GoogleOne))
            {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(detail.trim_end()).size(13.5).color(colors.text));
                    if ui.link(egui::RichText::new(status::GOOGLE_ONE_LABEL).size(13.5)).clicked() {
                        pressed = Some(Action::GoogleOne);
                    }
                });
            } else if h.tone != Tone::Ok {
                ui.label(egui::RichText::new(&h.detail).size(13.5).color(colors.text));
            }
            let exclusion_path = status::exclusion_path(&f, &h);
            let button_action = h.action.filter(|a| *a != Action::GoogleOne);
            if button_action.is_some() || exclusion_path.is_some() {
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    if let Some(action) = button_action {
                        if widgets::primary(ui, action.label(), !busy).clicked() {
                            pressed = Some(action);
                        }
                    }
                    if let Some(path) = &exclusion_path {
                        let copied = app
                            .main_view
                            .relay_path_copied
                            .is_some_and(|at| at.elapsed() < Duration::from_secs(4));
                        let label = if copied {
                            "Путь скопирован"
                        } else {
                            "Скопировать путь"
                        };
                        if widgets::command(ui, widgets::COPY, label, false, true)
                            .on_hover_text(format!(
                                "Скопировать путь {path} для добавления в исключения антивируса, файрвола или VPN"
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
                // The saved file is named on a line of its own, under the buttons.
                // A report the size of these is pasted into a chat as a wall of
                // text nobody reads and half of them arrive truncated, so the file
                // *is* the deliverable and its name is what the user has to act on;
                // the path is not shown, because «рабочий стол» plus «Показать» is
                // what actually gets them to it.
                let saved = app
                    .report_saved
                    .clone()
                    .filter(|(at, _)| at.elapsed() < REPORT_SHOWN_FOR);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!busy, egui::Button::new(egui::RichText::new("Сохранить отчёт").size(12.5)))
                        .on_hover_text("Всё, что нужно, чтобы понять, почему Antigravity отвечает или нет — одним файлом на рабочем столе: приложите его к сообщению")
                        .clicked()
                    {
                        copy = true;
                    }
                    if let Some((_, path)) = &saved {
                        if ui
                            .add(egui::Button::new(egui::RichText::new("Показать файл").size(12.5)))
                            .on_hover_text("Открыть папку с отчётом")
                            .clicked()
                        {
                            reveal = Some(path.clone());
                        }
                    }
                });
                if let Some((_, path)) = &saved {
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "Отчёт сохранён на рабочий стол: «{}». Приложите этот файл к сообщению.",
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
                            "Файл сохранить не удалось — отчёт скопирован, вставьте его в сообщение.",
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
        Some(Action::GoogleOne) => {
            crate::utils::open_url_as_user(status::GOOGLE_ONE_URL);
        }
        Some(Action::FixPaidRestart) => app.worker.send(Cmd::FixPaidRestart),
        Some(Action::SwitchDesktopFromWsl) => app.worker.send(Cmd::SwitchDesktopFromWsl),
        Some(Action::FixWebExtension) => {
            #[cfg(windows)]
            {
                app.main_view.web.repair(ui.ctx());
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
        ui.label(egui::RichText::new(status::vpn_traffic_notice(&app.gate).as_ref()).color(theme::palette(ui).warn));
        vpn_exclusion_button(app, ui, &f);
    }
}

fn route_badge_box(
    ui: &mut egui::Ui,
    route: &str,
    colors: &theme::Palette,
) -> egui::Rect {
    let target_w = ui.available_width().max(220.0);
    egui::Frame::new()
        .fill(colors.bg)
        .stroke(egui::Stroke::new(1.0, colors.line))
        .corner_radius(egui::CornerRadius::same(theme::RADIUS_SMALL))
        .inner_margin(egui::Margin::symmetric(14, 6))
        .show(ui, |ui| {
            ui.set_min_width((target_w - 28.0).max(180.0));
            ui.vertical(|ui| {
                ui.label(egui::RichText::new("Активный маршрут").size(11.5).color(colors.muted));
                ui.label(egui::RichText::new(route).size(14.5).strong().color(colors.text));
            });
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
    telemetry_offer_card(app, ui);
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
    account_controls_for(app, ui, crate::paid::antigravity_enabled());
}

fn account_controls_for(app: &mut App, ui: &mut egui::Ui, ag_paid: bool) {
    section_title(ui, "Управление");
    cap_row(app, ui, Cap::ClientPatch);
    if !ag_paid {
        ui.separator();
        bypass_master(app, ui);
    }
    ui.separator();
    cap_row(app, ui, Cap::Watchdog);
}

fn network_controls(app: &mut App, ui: &mut egui::Ui) {
    network_controls_for(app, ui, crate::paid::antigravity_enabled());
}

fn network_controls_for(app: &mut App, ui: &mut egui::Ui, ag_paid: bool) {
    section_title(ui, "Сеть и прокси");
    if !ag_paid {
        cap_row(app, ui, Cap::Dns);
        ui.separator();
    }
    cap_row(app, ui, Cap::OwnProxy);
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
    let flipped = widgets::switch_row(ui, &mut on, enabled, "Обход ошибки 400", |ui| {
        control_label(
            ui,
            widgets::ROUTE,
            "Обход ошибки 400",
            if ag_paid {
                "Отключено, пока для Antigravity включён режим PAID."
            } else {
                status::BYPASS_TEXT.1
            },
        );
        if ag_paid {
            ui.label(
                egui::RichText::new("Не требуется: активен PAID")
                    .size(12.0)
                    .color(theme::palette(ui).warn),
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
            widgets::hint(ui, "Идёт поиск…");
        });
        return;
    };
    let rows = status.installs.clone();
    let paid_apps = status.paid_apps.clone();
    let paid_cli_warnings = status.paid_cli_warnings.clone();
    let colors = theme::palette(ui);
    #[cfg(windows)]
    let (paid_active, paid_protected) = {
        let active = crate::paid::active_apps();
        (
            !active.is_empty(),
            !active.is_empty() && crate::paid_windows::kill_switch_status(&active),
        )
    };
    #[cfg(not(windows))]
    let (paid_active, paid_protected) = (false, false);
    let paid_eligible = app.paid_activation.eligible();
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
            if cfg!(target_os = "macos") {
                widgets::hint(ui, "Для PAID примените патч Antigravity CLI и запустите команду в Терминале. Обычная команда agy не включает PAID.");
                #[cfg(target_os = "macos")]
                ui.horizontal_wrapped(|ui| {
                    match std::env::current_exe() {
                        Ok(exe) => {
                            if ui.button("Скопировать команду PAID для agy").clicked() {
                                ui.ctx().copy_text(crate::paid_macos::launch_command(&exe));
                            }
                        }
                        Err(_) => widgets::hint(ui, "Не удалось определить путь к AI Unlocker."),
                    }
                    widgets::beta_badge(ui);
                    if !paid_eligible {
                        widgets::hint(ui, "Подключите PAID на вкладке «Обзор» или в «Настройках».");
                    }
                });
            } else if paid_protected {
                ui.colored_label(
                    colors.ok,
                    "Для выбранных приложений настроена защита PAID.",
                );
            } else if paid_active {
                ui.colored_label(colors.muted, "Защита PAID ещё не подтверждена. Подробности в журнале.");
            } else if cfg!(target_os = "linux") && paid_eligible {
                widgets::hint(ui, "Маршрут применяется при следующем запуске приложения.");
            } else if paid_eligible {
                ui.colored_label(
                    colors.ok,
                    "Лицензия PAID готова. Выберите приложения ниже.",
                );
            } else {
                widgets::hint(
                    ui,
                    if cfg!(windows) {
                        "FREE доступен для Antigravity, Gemini и Google AI Studio. Подключить PAID можно на вкладке «Обзор»."
                    } else {
                        "FREE доступен для Antigravity и Gemini. Подключить PAID можно на вкладке «Обзор»."
                    },
                );
            }
            if let Some(msg) = app.paid_activation.status_message() {
                ui.label(egui::RichText::new(msg).size(12.5).color(colors.muted));
            }
            #[cfg(target_os = "linux")]
            {
                app.main_view
                    .poll_linux_paid_notice(app.is_busy(), app.log.last());
                if let Some(busy) = app.busy.as_deref().filter(|b| {
                    matches!(
                        *b,
                        "Меняю маршрут приложения" | "Включаю PAID" | "Отключаю PAID"
                    )
                }) {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(13.0));
                        ui.label(
                            egui::RichText::new(format!("{busy}…"))
                                .size(12.5)
                                .color(colors.muted),
                        );
                    });
                } else if let Some((level, msg)) = &app.main_view.linux_paid_notice {
                    let color = match level {
                        Level::Err => colors.bad,
                        Level::Warn => colors.warn,
                        Level::Ok => colors.ok,
                        _ => colors.muted,
                    };
                    ui.add(
                        egui::Label::new(egui::RichText::new(msg).size(12.5).color(color)).wrap(),
                    );
                }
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
        &paid_cli_warnings,
        paid_eligible,
        paid_busy,
        &mut toggle_app,
    );
    ui.add_space(12.0);
    let idle = !app.is_busy() && !paid_busy;
    paid_group_section(
        &mut app.main_view,
        ui,
        "Gemini",
        crate::paid::PaidGroup::Gemini,
        &paid_apps,
        &paid_cli_warnings,
        idle,
        paid_eligible,
        &mut toggle_app,
    );
    ui.add_space(12.0);
    paid_group_section(
        &mut app.main_view,
        ui,
        "Claude",
        crate::paid::PaidGroup::Claude,
        &paid_apps,
        &paid_cli_warnings,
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
        &paid_cli_warnings,
        idle,
        paid_eligible,
        &mut toggle_app,
    );

    #[cfg(windows)]
    {
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            product_icon(&mut app.main_view, ui, crate::paid::PaidGroup::Browsers);
            section_title(ui, "Браузеры");
            widgets::badge(ui, "FREE", colors.chrome, colors.muted);
            widgets::badge(ui, "PAID", colors.soft, colors.accent_text);
        });
        ui.separator();
        if app.main_view.web.show(ui, &paid_apps, idle) {
            app.paid_activation.request_apps(without_legacy_browsers(&crate::paid::active_apps()), ui.ctx());
        }
    }
    #[cfg(windows)]
    if let Some((toggled, turn_on)) = toggle_app {
        let next = next_paid_apps_after_toggle(
            &crate::paid::active_apps(),
            &paid_apps,
            toggled,
            turn_on,
        );
        app.paid_activation.request_apps(next, ui.ctx());
    }
    #[cfg(target_os = "linux")]
    if let Some((kind, paid)) = toggle_app {
        let install = crate::paid_linux_entries::preferred_install_for(kind, &rows);
        app.main_view
            .begin_linux_paid_action(app.log.last().cloned());
        app.worker.send(Cmd::SetLinuxPaidRoute(kind, paid, install));
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = toggle_app;
}

#[cfg(any(windows, test))]
fn without_legacy_browsers(active: &[crate::paid::PaidApp]) -> Vec<crate::paid::PaidApp> {
    active.iter().copied().filter(|app| !app.is_browser()).collect()
}

#[cfg(any(windows, test))]
fn next_paid_apps_after_toggle(
    active: &[crate::paid::PaidApp],
    paid_apps: &[crate::paid::PaidAppStatus],
    toggled: crate::paid::PaidApp,
    turn_on: bool,
) -> Vec<crate::paid::PaidApp> {
    let mut next: Vec<crate::paid::PaidApp> = active
        .iter()
        .copied()
        .filter(|item| {
            *item == toggled || !paid_apps.iter().any(|status| status.app == *item && !status.found)
        })
        .collect();
    if turn_on {
        if !next.contains(&toggled) {
            next.push(toggled);
        }
    } else {
        next.retain(|item| *item != toggled);
    }
    next
}

fn paid_app_for_label(label: &str) -> Option<crate::paid::PaidApp> {
    match label {
        "Antigravity 2.0" => Some(crate::paid::PaidApp::AntigravityDesktop),
        "Antigravity IDE" => Some(crate::paid::PaidApp::AntigravityIde),
        "Antigravity CLI" => Some(crate::paid::PaidApp::AntigravityCli),
        "Antigravity CLI (WSL)" => Some(crate::paid::PaidApp::AntigravityCliWsl),
        "Antigravity для VS Code" => Some(crate::paid::PaidApp::AntigravityVscode),
        _ => None,
    }
}

fn integration_group(
    app: &mut App,
    ui: &mut egui::Ui,
    name: &str,
    rows: &[InstallRow],
    paid_apps: &[crate::paid::PaidAppStatus],
    paid_cli_warnings: &[(crate::paid::PaidApp, String)],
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
                egui::RichText::new(format!("Найдено {found} из {}", rows.len()))
                    .size(12.5)
                    .color(colors.muted),
            );
        });
    });
    ui.separator();
    let mut shown_warnings: Vec<crate::paid::PaidApp> = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if index > 0 {
            ui.separator();
        }
        let kind = paid_app_for_label(row.label);
        let paid_status = kind.and_then(|kind| paid_apps.iter().find(|item| item.app == kind));
        ui.push_id(index, |ui| {
            integration_row(
                app,
                ui,
                row,
                paid_status,
                paid_eligible,
                paid_busy,
                toggle_app,
            );
            if let Some(kind) = kind {
                if !shown_warnings.contains(&kind) {
                    if let Some((_, warn)) = paid_cli_warnings.iter().find(|(a, _)| *a == kind) {
                        shown_warnings.push(kind);
                        ui.add(
                            egui::Label::new(egui::RichText::new(warn).size(12.0).color(colors.warn))
                                .wrap(),
                        );
                    }
                }
            }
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
        ui.set_min_height(32.0);
        let label = ui.label(row.label);
        if let Some(path) = &row.path {
            label.on_hover_text(path.display().to_string());
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if let Some(status) = paid_status {
                let mut paid_on = status.active;
                let can_toggle = cfg!(any(windows, target_os = "linux"))
                    && !app.is_busy()
                    && !paid_busy
                    && (status.found || paid_on)
                    && status.app.paid_implemented()
                    && (paid_eligible || paid_on);
                let tip = if !status.found && !status.active {
                    if row.path.is_some() {
                        if cfg!(target_os = "linux") {
                            "Исполняемый файл для PAID не найден"
                        } else {
                            "Сетевые компоненты для PAID не найдены"
                        }
                    } else {
                        "Приложение не найдено"
                    }
                } else if !paid_eligible && !status.active {
                    "Нужна выданная лицензия PAID"
                } else if status.active {
                    "Отключить PAID для этого приложения"
                } else {
                    "Включить PAID для этого приложения"
                };
                if route_switch(ui, status.app, &mut paid_on, can_toggle, tip).changed() {
                    *toggle_app = Some((status.app, paid_on));
                }
            } else if cfg!(target_os = "linux") && row.label == "Antigravity для VS Code" {
                ui.label(egui::RichText::new("FREE").size(11.5).color(colors.muted));
            }
            let edit = ui.add_enabled(
                enabled,
                egui::Button::new(widgets::icon_text(widgets::FOLDER, "", colors.muted))
                    .frame_when_inactive(false)
                    .min_size(egui::vec2(32.0, 28.0)),
            );
            if edit.on_hover_text("Указать путь вручную").clicked() {
                app.path_dialog = Some(
                    row.path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                );
            }
            if let Some(path) = &row.path {
                if row.patched == Some(false)
                    && widgets::command(ui, widgets::REPAIR, "Пропатчить", false, enabled).clicked()
                {
                    app.worker.send(Cmd::PatchInstall(path.clone()));
                }
            } else if cfg!(windows) && row.label == "Antigravity CLI (WSL)" {
                #[cfg(windows)]
                if widgets::command(ui, widgets::REFRESH, "Найти в WSL", false, enabled).clicked() {
                    app.worker.send(Cmd::ScanWsl);
                }
            }
            match (&row.path, row.patched) {
                (Some(path), Some(true)) => {
                    let (slot_rect, _) =
                        ui.allocate_exact_size(egui::vec2(132.0, 32.0), egui::Sense::hover());
                    let hovered = enabled && ui.rect_contains_pointer(slot_rect);
                    let dark = ui.visuals().dark_mode;
                    let (btn_fill, btn_hover, btn_stroke, btn_text) = if dark {
                        (
                            egui::Color32::from_rgb(0x7c, 0x35, 0x2e),
                            egui::Color32::from_rgb(0x8f, 0x3f, 0x37),
                            egui::Color32::from_rgb(0xa3, 0x4c, 0x42),
                            egui::Color32::from_rgb(0xfb, 0xf2, 0xf0),
                        )
                    } else {
                        (
                            egui::Color32::from_rgb(0x8e, 0x3b, 0x32),
                            egui::Color32::from_rgb(0x7a, 0x30, 0x28),
                            egui::Color32::from_rgb(0x6e, 0x2a, 0x23),
                            egui::Color32::WHITE,
                        )
                    };
                    ui.scope_builder(
                        egui::UiBuilder::new()
                            .max_rect(slot_rect)
                            .layout(egui::Layout::right_to_left(egui::Align::Center)),
                        |ui| {
                            if hovered {
                                let w = &mut ui.visuals_mut().widgets;
                                w.inactive.weak_bg_fill = btn_fill;
                                w.inactive.bg_fill = btn_fill;
                                w.inactive.bg_stroke = egui::Stroke::new(1.0, btn_stroke);
                                w.hovered.weak_bg_fill = btn_hover;
                                w.hovered.bg_fill = btn_hover;
                                w.hovered.bg_stroke = egui::Stroke::new(1.0, btn_stroke);
                                w.active.weak_bg_fill = btn_hover;
                                w.active.bg_fill = btn_hover;
                                w.active.bg_stroke = egui::Stroke::new(1.0, btn_stroke);
                                if ui
                                    .add_enabled(
                                        enabled,
                                        egui::Button::new(
                                            egui::RichText::new("Отменить патч").color(btn_text),
                                        )
                                        .fill(btn_fill)
                                        .stroke(egui::Stroke::new(1.0, btn_stroke)),
                                    )
                                    .clicked()
                                {
                                    app.worker.send(Cmd::UnpatchInstall(path.clone()));
                                }
                            } else {
                                ui.label(widgets::icon_text(
                                    widgets::CHECK,
                                    "Патч применён",
                                    colors.ok,
                                ));
                            }
                        },
                    );
                }
                (None, _) => {
                    ui.label(widgets::icon_text("", "Не найден", colors.muted));
                }
                (Some(_), Some(false)) => {
                    ui.label(widgets::icon_text("", "Без патча", colors.muted));
                }
                (Some(_), None) => {
                    ui.label(widgets::icon_text("", "Патч не проверен", colors.muted));
                }
            }
        });
    });
}

fn product_icon(state: &mut ViewState, ui: &mut egui::Ui, group: crate::paid::PaidGroup) {
    product_icon_sized(&mut state.product_icons, ui, group, 20.0);
}

fn product_icon_texture(
    icons: &mut std::collections::HashMap<crate::paid::PaidGroup, egui::TextureHandle>,
    ctx: &egui::Context,
    group: crate::paid::PaidGroup,
) -> egui::TextureId {
    icons
        .entry(group)
        .or_insert_with(|| {
            ctx.load_texture(
                format!("{group:?}-group-icon"),
                super::icon::product_image(group),
                egui::TextureOptions::LINEAR,
            )
        })
        .id()
}

fn product_icon_sized(
    icons: &mut std::collections::HashMap<crate::paid::PaidGroup, egui::TextureHandle>,
    ui: &mut egui::Ui,
    group: crate::paid::PaidGroup,
    size: f32,
) {
    let texture_id = product_icon_texture(icons, ui.ctx(), group);
    let mut icon = egui::Image::new((texture_id, egui::vec2(size, size)));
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
    let label = if app.supports_free() {
        format!("Маршрут {} — FREE / PAID", app.label())
    } else {
        format!("Маршрут {} — PAID", app.label())
    };
    let response = widgets::switch(ui, paid, enabled, &label).on_hover_text(tip);
    if app.supports_free() {
        ui.label(egui::RichText::new("FREE").size(11.5).color(if *paid {
            colors.muted
        } else {
            colors.text
        }));
    }
    response
}

fn paid_group_section(
    state: &mut ViewState,
    ui: &mut egui::Ui,
    title: &str,
    group: crate::paid::PaidGroup,
    paid_apps: &[crate::paid::PaidAppStatus],
    paid_cli_warnings: &[(crate::paid::PaidApp, String)],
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
        if group == crate::paid::PaidGroup::Gemini {
            widgets::badge(ui, "FREE", colors.chrome, colors.muted);
            widgets::badge(ui, "PAID", colors.soft, colors.accent_text);
        } else {
            widgets::badge(ui, "PAID", colors.soft, colors.accent_text);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                egui::RichText::new(format!("Найдено {found} из {}", items.len()))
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
                let web = cfg!(target_os = "linux") && item.app == crate::paid::PaidApp::GeminiDesktop;
                let label = ui.label(if web { "Gemini Web" } else { item.app.label() });
                if let Some(hint) = &item.path_hint {
                    label.on_hover_text(hint);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut on = item.active;
                    let implemented = item.app.paid_implemented();
                    if web && !item.active && !item.found && item.path_hint.is_some() {
                        widgets::hint(ui, "Проверьте ярлык и установку Chrome");
                        return;
                    }
                    if web && !item.active && item.path_hint.is_none() {
                        if item.found {
                            if ui.add_enabled(idle, egui::Button::new("Добавить в меню")).clicked() {
                                *toggle_app = Some((item.app, false));
                            }
                        } else {
                            widgets::hint(ui, "Нужен Google Chrome Stable");
                        }
                        return;
                    }
                    let can_toggle = cfg!(any(windows, target_os = "linux"))
                        && idle
                        && (item.found || on)
                        && implemented
                        && (paid_eligible || on);
                    let tip = if !item.found && !item.active {
                        "Приложение не найдено"
                    } else if !paid_eligible && !item.active {
                        if item.app.supports_free() {
                            "Нужна выданная лицензия PAID (сейчас используется FREE)"
                        } else {
                            "Нужна выданная лицензия PAID"
                        }
                    } else if item.active {
                        if item.app.supports_free() {
                            "Переключить на маршрут FREE"
                        } else {
                            "Отключить PAID для этого приложения"
                        }
                    } else if cfg!(windows) && item.app == crate::paid::PaidApp::CodexCli {
                        "Включить PAID для Codex CLI в новых сеансах PowerShell"
                    } else if cfg!(windows) && item.app == crate::paid::PaidApp::CodexVscode {
                        "Включить PAID для расширения Codex в VS Code (после включения перезагрузите окно VS Code)"
                    } else {
                        "Включить PAID для этого приложения"
                    };
                    if route_switch(ui, item.app, &mut on, can_toggle, tip).changed() {
                        *toggle_app = Some((item.app, on));
                    }
                    if !item.found {
                        ui.label(egui::RichText::new("Не найден").size(13.0).color(colors.muted));
                    }
                });
            });
            if item.app == crate::paid::PaidApp::ChatGptDesktop && item.active {
                widgets::hint(ui, "Запуск через меню «Пуск» → «ChatGPT (PAID)».");
            }
            #[cfg(target_os = "linux")]
            if item.app == crate::paid::PaidApp::GeminiDesktop {
                widgets::hint(ui, "Ярлык «Gemini (AI Unlocker)» открывает отдельное окно Chrome со своим профилем. Для изоляции PAID нужны Wayland и bubblewrap.");
                if item.found && item.path_hint.is_some() {
                    gemini_tab_options(state, ui, idle);
                }
            }
            if let Some((_, warn)) = paid_cli_warnings.iter().find(|(a, _)| *a == item.app) {
                ui.add(
                    egui::Label::new(egui::RichText::new(warn).size(12.0).color(colors.warn))
                        .wrap(),
                );
            }
        });
    }
}

#[cfg(target_os = "linux")]
fn gemini_tab_options(state: &mut ViewState, ui: &mut egui::Ui, idle: bool) {
    use crate::gemini_linux::tab;
    ui.collapsing("Обычная вкладка Chrome", |ui| {
        widgets::hint(ui, "Вкладка использует текущий аккаунт Chrome. Пока она открыта, выбранный маршрут действует для адресов Gemini во всём профиле. Строгая сетевая изоляция PAID доступна только в отдельном окне.");
        let installed = tab::installed();
        let label = if installed {
            "Обновить и скопировать путь"
        } else {
            "Подготовить и скопировать путь"
        };
        if ui.add_enabled(idle, egui::Button::new(label)).clicked() {
            state.gemini_tab_message = Some(match tab::install() {
                Ok(dir) => {
                    let path = dir.display().to_string();
                    ui.ctx().copy_text(path.clone());
                    format!("Путь к папке скопирован\n{path}")
                }
                Err(e) => format!("Не удалось подготовить расширение. {e}"),
            });
        }
        if let Some(message) = &state.gemini_tab_message {
            widgets::hint(ui, message);
        }
        widgets::hint(ui, "В Chrome для Linux откройте chrome://extensions, включите режим разработчика и выберите «Загрузить распакованное расширение». Нажмите Ctrl+L и вставьте путь к папке. После обновления перезагрузите расширение.");
        widgets::hint(ui, "Закрепите «AI Unlocker» на панели Chrome. Нажмите значок, чтобы открыть Gemini. Для смены режима закройте все открытые через него вкладки.");
        if installed && ui.add_enabled(idle, egui::Button::new("Убрать подключение к Chrome")).clicked() {
            state.gemini_tab_message = Some(match tab::remove() {
                Ok(()) => "Связь с Chrome отключена. Удалите расширение на странице chrome://extensions.".into(),
                Err(e) => format!("Не удалось убрать подключение. {e}"),
            });
        }
    });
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
    {
        ui.separator();
        let hint = if cfg!(windows) {
            "Использовать таблицу маршрутов Windows вместо привязки к физическому адаптеру (для split tunneling VPN или жёсткого Kill Switch)."
        } else {
            "Использовать системную таблицу маршрутов вместо привязки к физическому интерфейсу (для split tunneling VPN или жёсткого Kill Switch)."
        };
        let colors = theme::palette(ui);
        if widgets::switch_row(
            ui,
            &mut app.paid_system_route,
            true,
            "Системная маршрутизация для PAID",
            |ui| {
                ui.horizontal(|ui| {
                    control_label(
                        ui,
                        widgets::ROUTE,
                        "Системная маршрутизация для PAID",
                        hint,
                    );
                    #[cfg(target_os = "macos")]
                    widgets::beta_badge(ui);
                });
                ui.label(egui::RichText::new(hint).size(12.0).color(colors.muted));
            },
        ) {
            app.worker
                .send(Cmd::SetPaidSystemRoute(app.paid_system_route));
        }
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
        "Путь скопирован"
    } else {
        "Скопировать путь для исключения VPN"
    };
    ui.horizontal(|ui| {
        if ui
            .add(egui::Button::new(egui::RichText::new(label).size(13.0)))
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
            "Копирует путь к запущенной службе обхода или к самому анлокеру, если служба \
             выключена. Вставьте путь в список исключений VPN.",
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
        "VPN не обнаружен.".to_string()
    } else if r.physical_traffic {
        "VPN включён. Активные соединения приложений через службу используют физический сетевой адаптер.".to_string()
    } else if r.vpn_exit.is_empty() {
        "VPN включён. Маршрут запросов приложений пока не определён.".to_string()
    } else if crate::upstream::region_is_blocked(&r.vpn_exit) {
        format!(
            "VPN включён, выход: {}. Для этого выхода обнаружена ошибка 400.",
            r.vpn_exit
        )
    } else {
        format!(
            "VPN включён, выход: {}. Это один из доступных маршрутов.",
            r.vpn_exit
        )
    };
    if !relay_uses_vpn {
        widgets::hint(ui, &vpn);
    }
    if !r.route.is_empty() {
        widgets::hint(ui, &format!("Первый путь сейчас: {}.", r.route));
    }
    if !r.loopback {
        widgets::hint(
            ui,
            "Служба ещё не перехватывает имена серверов Google — Antigravity идёт через них, \
             только если перезапущен после включения обхода.",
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
        egui::RichText::new("Какие DNS использовать")
            .size(12.5)
            .color(theme::palette(ui).muted),
    )
    .id_salt("providers")
    .default_open(true)
    .show(ui, |ui| {
        let first_on = providers.iter().position(|p| p.enabled);
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new("Порядок — перетаскиванием за «≡»")
                    .size(12.0)
                    .color(theme::palette(ui).muted),
            );
            info_toggle(ui, "providers-info");
        });
        if info_open(ui, "providers-info") {
            widgets::hint(
                ui,
                "Зажмите полоски слева и перетащите. Первый в списке спрашивается первым.",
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
                        widgets::hint(ui, "— не задан");
                    } else if idle {
                        widgets::hint(ui, "— не используется");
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

fn update_settings_section(app: &mut App, ui: &mut egui::Ui) {
    let colors = theme::palette(ui);
    section_title(ui, "Обновления");
    ui.horizontal_wrapped(|ui| {
        ui.label(
            egui::RichText::new(format!(
                "Текущая версия: {}",
                crate::update::current_version()
            ))
            .size(12.5)
            .color(colors.muted),
        );
        ui.label(egui::RichText::new("·").size(12.5).color(colors.muted));
        match &app.update_status {
            crate::update::CheckStatus::Checking => {
                ui.add(egui::Spinner::new().size(12.0));
                ui.label(
                    egui::RichText::new("Проверяем обновления…")
                        .size(12.5)
                        .color(colors.muted),
                );
            }
            crate::update::CheckStatus::UpToDate => {
                ui.label(
                    egui::RichText::new("Установлена актуальная версия")
                        .size(12.5)
                        .color(colors.ok),
                );
            }
            crate::update::CheckStatus::Available(ver) => {
                ui.label(
                    egui::RichText::new(format!("Доступна версия {ver}"))
                        .size(12.5)
                        .color(colors.ok),
                );
            }
            crate::update::CheckStatus::Failed(err) => {
                ui.label(
                    egui::RichText::new(format!("Не удалось проверить ({err})"))
                        .size(12.0)
                        .color(colors.warn),
                );
            }
        }
    });
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        let can_check = !app.is_busy()
            && !matches!(app.update_status, crate::update::CheckStatus::Checking);
        if ui
            .add_enabled(can_check, egui::Button::new("Проверить обновления"))
            .clicked()
        {
            app.update_status = crate::update::CheckStatus::Checking;
            app.update_watcher.check_now();
        }
        super::update_controls::update_button(app, ui);
    });
}

fn settings(app: &mut App, ui: &mut egui::Ui) {
    #[cfg(windows)]
    {
        section_title(ui, "Автозапуск");
        app.startup.view(ui);
        ui.add_space(4.0);
        ui.separator();
    }
    update_settings_section(app, ui);
    ui.add_space(4.0);
    ui.separator();
    {
        let color = theme::palette(ui);
        section_title(ui, "Подключить устройство к действующей лицензии");
        ui.label(
            egui::RichText::new("Введите код из 8 цифр для подключения к действующей лицензии")
                .size(12.5)
                .color(color.muted),
        );
        app.paid_activation.view_connect_pin(ui);
        ui.add_space(4.0);
        ui.separator();
    }
    proxy_heading(app, ui, Cap::OwnProxy);
    proxy_field(app, ui, Cap::OwnProxy);
    ui.add_space(4.0);
    ui.separator();
    custom_dns_field(app, ui);
    ui.add_space(4.0);
    ui.separator();
    #[cfg(not(target_os = "macos"))]
    {
        paid_network_settings(app, ui);
        ui.add_space(4.0);
        ui.separator();
    }
    telemetry_settings_section(app, ui);
    ui.add_space(4.0);
    ui.separator();
    ui.add_space(4.0);
    egui::CollapsingHeader::new("Дополнительные параметры сети")
        .default_open(dev_open())
        .show(ui, |ui| advanced_network(app, ui));
}

const CLAUDE_TELEMETRY_INFO: &str = "Claude Code и Claude Desktop: отключает отчёты об ошибках и опросы, включает политику disableEssentialTelemetry в Desktop, блокирует сторонние хосты телеметрии в PAID, сбрасывает счётчики и некритичные ID, затирает sentry/Crashpad и блокирует запись в ~/.claude/telemetry. Удалённый доступ и автообновления сохраняются.\n\nПримечание: на полноту и эффективность отключения телеметрии не распространяется никаких гарантий — поведение и адреса сторонних приложений могут меняться с обновлениями.";

const VSCODE_TELEMETRY_INFO: &str = "VS Code (Stable и Insiders): отключает телеметрию, опросы и A/B-эксперименты в settings.json, отключает отправку краш-дампов в argv.json, включает политики TelemetryLevel=off и EnableFeedback=0 в Windows, блокирует официальные домены телеметрии Microsoft/VS Code/Application Insights/AppCenter/Copilot в PAID и очищает очередь Crashpad. Обновления VS Code, Marketplace, авторизация и расширения сохраняются.\n\nПримечание: на полноту и эффективность отключения телеметрии не распространяется никаких гарантий — поведение и адреса сторонних приложений могут меняться с обновлениями.";

fn telemetry_offer_card(app: &mut App, ui: &mut egui::Ui) {
    let claude_offer = app.status.as_ref().is_some_and(|s| s.claude_telemetry_offer);
    let vscode_offer = app.status.as_ref().is_some_and(|s| s.vscode_telemetry_offer);
    if !claude_offer && !vscode_offer {
        return;
    }
    let colors = theme::palette(ui);
    let enabled = !app.is_busy();
    if claude_offer {
        ui.add_space(6.0);
        widgets::card(ui, |ui| {
            ui.label(
                egui::RichText::new(
                    "Обнаружен установленный Claude (Code / Desktop). Отключить телеметрию?",
                )
                .size(13.5)
                .strong(),
            );
            ui.label(
                egui::RichText::new("Удалённый доступ и автообновления сохраняются.")
                    .size(12.0)
                    .color(colors.muted),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if widgets::primary(ui, "Отключить телеметрию", enabled).clicked() {
                    app.worker.send(Cmd::SetTelemetryDisableClaude(true));
                }
                if ui
                    .add_enabled(enabled, egui::Button::new("Не напоминать"))
                    .clicked()
                {
                    app.worker.send(Cmd::DismissTelemetryOfferClaude);
                }
            });
        });
    }
    if vscode_offer {
        ui.add_space(6.0);
        widgets::card(ui, |ui| {
            ui.label(
                egui::RichText::new("Обнаружен установленный VS Code. Отключить телеметрию?")
                    .size(13.5)
                    .strong(),
            );
            ui.label(
                egui::RichText::new("Обновления VS Code, Marketplace и расширения сохраняются.")
                    .size(12.0)
                    .color(colors.muted),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if widgets::primary(ui, "Отключить телеметрию", enabled).clicked() {
                    app.worker.send(Cmd::SetTelemetryDisableVscode(true));
                }
                if ui
                    .add_enabled(enabled, egui::Button::new("Не напоминать"))
                    .clicked()
                {
                    app.worker.send(Cmd::DismissTelemetryOfferVscode);
                }
            });
        });
    }
}

fn telemetry_settings_section(app: &mut App, ui: &mut egui::Ui) {
    section_title(ui, "Отключить телеметрию");
    let enabled = !app.is_busy();
    if widgets::switch_row(
        ui,
        &mut app.telemetry_disable_claude,
        enabled,
        "Claude (Code и Desktop)",
        |ui| {
            ui.horizontal(|ui| {
                control_label(
                    ui,
                    widgets::SETTINGS,
                    "Claude (Code и Desktop)",
                    CLAUDE_TELEMETRY_INFO,
                );
                widgets::tooltip_button(ui, CLAUDE_TELEMETRY_INFO);
            });
        },
    ) {
        app.worker
            .send(Cmd::SetTelemetryDisableClaude(app.telemetry_disable_claude));
    }
    ui.add_space(4.0);
    if widgets::switch_row(
        ui,
        &mut app.telemetry_disable_vscode,
        enabled,
        "VS Code",
        |ui| {
            ui.horizontal(|ui| {
                control_label(ui, widgets::SETTINGS, "VS Code", VSCODE_TELEMETRY_INFO);
                widgets::tooltip_button(ui, VSCODE_TELEMETRY_INFO);
            });
        },
    ) {
        app.worker
            .send(Cmd::SetTelemetryDisableVscode(app.telemetry_disable_vscode));
    }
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
        ("Включён", colors.ok)
    } else if proxy_configured(app, cap) {
        ("Выключен", colors.muted)
    } else {
        ("Не настроен", colors.muted)
    };
    ui.horizontal(|ui| {
        section_title(ui, status::switch_text(cap).0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(egui::RichText::new(text).size(12.0).color(color));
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
    let (name, hint) = if own {
        ("Адрес прокси", "user:password@address:port")
    } else {
        ("Код из группы", "Код из Telegram")
    };
    let label = ui.label(egui::RichText::new(name).size(12.5).color(color.muted));
    let mut submitted = false;
    ui.horizontal(|ui| {
        let button_width = if enabling { 186.0 } else { 128.0 };
        let available = (ui.available_width() - button_width).max(80.0);
        let selected = app.main_view.setup == Some(step);
        let value = if own {
            &mut app.own_proxy_input
        } else {
            &mut app.group_key_input
        };
        let field = egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(available)
            .margin(egui::Margin::symmetric(9, 7))
            .background_color(if selected { color.soft } else { color.sunken });
        let response = ui
            .add_enabled(enabled, field)
            .labelled_by(label.id)
            .on_hover_text(if own {
                "user:password@address:port или address:port"
            } else {
                "Правый клик — вставить код из буфера"
            });
        app.main_view.focus(step, &response);
        if !own && response.secondary_clicked() && enabled {
            if let Some(text) = crate::utils::clipboard_text() {
                app.group_key_input = text.trim().to_string();
            }
        }
        let bot_cmd_rejected = !own && reject_bot_command_if_present(app);
        let value = if own {
            &mut app.own_proxy_input
        } else {
            &mut app.group_key_input
        };
        let can_save = enabled
            && !bot_cmd_rejected
            && ((!enabling && own) || !value.trim().is_empty());
        let save_text = if enabling {
            "Сохранить и включить"
        } else {
            "Сохранить"
        };
        let enter = response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
        submitted = widgets::command(ui, widgets::CHECK, save_text, false, can_save).clicked()
            || (can_save && enter);
    });
    if submitted {
        let text = if own {
            app.own_proxy_input.trim().to_string()
        } else {
            app.group_key_input.trim().to_string()
        };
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
                Ok(()) => ("Сохранено", color.ok),
                Err(error) => (error.as_str(), color.bad),
            };
            ui.label(egui::RichText::new(text).size(12.5).color(ink));
        }
    }
}

/// User DNS joins the existing provider pool.
fn custom_dns_field(app: &mut App, ui: &mut egui::Ui) {
    section_title(ui, "Свой DNS");
    let colors = theme::palette(ui);
    let enabled = !app.is_busy();
    let label = ui.label(
        egui::RichText::new("Адрес DNS")
            .size(12.5)
            .color(colors.muted),
    );
    ui.horizontal(|ui| {
        let response = ui.add_enabled(
            enabled,
            egui::TextEdit::singleline(&mut app.custom_dns_input)
                .hint_text("IPv4, DoH или DoT")
                .desired_width((ui.available_width() - 128.0).max(80.0))
                .margin(egui::Margin::symmetric(9, 7)),
        ).labelled_by(label.id).on_hover_text(
            "Несколько адресов можно разделить пробелами. Примеры: 77.88.8.8, https://dns.example.com/dns-query, tls://dns.example.com.",
        );
        if response.changed() {
            app.main_view.custom_dns_saved = None;
        }
        let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if widgets::command(ui, widgets::CHECK, "Сохранить", false, enabled).clicked() || (enabled && enter) {
            app.main_view.custom_dns_saved = None;
            app.worker.send(Cmd::SetCustomDns(app.custom_dns_input.clone()));
        }
    });
    if let Some(result) = &app.main_view.custom_dns_saved {
        let (text, ink) = match result {
            Ok(msg) => (msg.as_str(), colors.ok),
            Err(err) => (err.as_str(), colors.bad),
        };
        ui.label(egui::RichText::new(text).size(12.5).color(ink));
    }
}

fn paid_network_settings(app: &mut App, ui: &mut egui::Ui) {
    section_title(ui, "Управление трафиком PAID");
    let colors = theme::palette(ui);
    let enabled = !app.is_busy();
    #[cfg(target_os = "linux")]
    {
        let hint = "Запускать Antigravity, Claude Code и Codex CLI без песочницы bwrap: SSH, SCP, rsync, Docker и localhost работают напрямую, через PAID идёт только трафик целевых приложений. При падении прокси нет изоляции на уровне ядра. Применяется при следующем запуске.";
        if widgets::switch_row(
            ui,
            &mut app.paid_linux_direct_net,
            enabled,
            "Прямая сеть для инструментов PAID",
            |ui| {
                ui.horizontal(|ui| {
                    control_label(
                        ui,
                        widgets::ROUTE,
                        "Прямая сеть для инструментов PAID",
                        hint,
                    );
                });
                ui.label(egui::RichText::new(hint).size(12.0).color(colors.muted));
            },
        ) {
            app.worker
                .send(Cmd::SetPaidLinuxDirectNet(app.paid_linux_direct_net));
        }
        ui.add_space(4.0);
    }
    let label = ui.label(
        egui::RichText::new("Исключения PAID (напрямую)")
            .size(12.5)
            .color(colors.muted),
    );
    ui.horizontal(|ui| {
        let response = ui
            .add_enabled(
                enabled,
                egui::TextEdit::singleline(&mut app.paid_direct_bypass_input)
                    .hint_text("IP, CIDR, домены (можно с :порт)")
                    .desired_width((ui.available_width() - 128.0).max(80.0))
                    .margin(egui::Margin::symmetric(9, 7)),
            )
            .labelled_by(label.id)
            .on_hover_text(
                "Запросы через прокси PAID к этим адресам пойдут напрямую. Локальные сети (10/8, 172.16/12, 192.168/16) уже идут напрямую. Примеры: 203.0.113.10:22, 10.20.0.0/16, git.company.local:443.",
            );
        if response.changed() {
            app.main_view.paid_direct_bypass_saved = None;
        }
        let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if widgets::command(ui, widgets::CHECK, "Сохранить", false, enabled).clicked()
            || (enabled && enter)
        {
            app.main_view.paid_direct_bypass_saved = None;
            app.worker
                .send(Cmd::SetPaidDirectBypass(app.paid_direct_bypass_input.clone()));
        }
    });
    ui.label(
        egui::RichText::new(
            "Запросы через прокси PAID к этим адресам пойдут напрямую (через пробел или запятую). Локальные сети 10/8, 172.16/12, 192.168/16 уже идут напрямую.",
        )
        .size(12.0)
        .color(colors.muted),
    );
    if let Some(result) = &app.main_view.paid_direct_bypass_saved {
        let (text, ink) = match result {
            Ok(msg) => (msg.as_str(), colors.ok),
            Err(err) => (err.as_str(), colors.bad),
        };
        ui.label(egui::RichText::new(text).size(12.5).color(ink));
    }
}

fn cap_row(app: &mut App, ui: &mut egui::Ui, cap: Cap) {
    let (title, icon, setup) = match cap {
        Cap::ClientPatch => ("Разблокировка входа", widgets::KEY, None),
        Cap::Watchdog => ("Автопатч", widgets::REFRESH, None),
        Cap::Dns => ("Обход через DNS-AI", widgets::DNS, None),
        Cap::LocalProxy => ("Локальный прокси", widgets::SERVER, None),
        Cap::OwnProxy => ("Свой HTTP-прокси", widgets::PROXY, Some(Setup::OwnAddress)),
        Cap::GroupProxy => ("Лицензия FREE", widgets::GROUP, Some(Setup::GroupCopy)),
        Cap::DnsRotation => (status::switch_text(cap).0, widgets::REFRESH, None),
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

    let flipped = widgets::switch_row(ui, &mut on, enabled, title, |ui| {
        control_label(ui, icon, title, hint);
        if needs_admin_now {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(state.note().unwrap_or("Нужны права администратора"))
                        .size(12.0)
                        .color(colors.warn),
                );
                if ui
                    .link(
                        egui::RichText::new("Перезапустить")
                            .size(12.0)
                            .color(colors.accent_text),
                    )
                    .on_hover_text("Перезапустить от имени администратора")
                    .clicked()
                {
                    want_elevate = true;
                }
            });
        } else {
            let note = state.note().or(if new_setup.is_some() {
                Some("Не настроен")
            } else {
                None
            });
            if let Some(note) = note {
                ui.label(egui::RichText::new(note).size(12.0).color(if blocked {
                    colors.warn
                } else {
                    colors.muted
                }));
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
        ui.label(egui::RichText::new(Page::Log.label()).size(24.0).strong());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            theme_toggle(app, ui);
            super::update_controls::update_button(app, ui);
            #[cfg(windows)]
            elevate_button(app, ui);
            if widgets::command(
                ui,
                widgets::COPY,
                "Скопировать журнал",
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
                        ("Журнал скопирован", colors.ok)
                    } else {
                        ("Не удалось скопировать", colors.bad)
                    };
                    ui.label(egui::RichText::new(text).size(12.0).color(color));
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
                widgets::hint(ui, "Пусто");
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
                let mut text = egui::RichText::new(log_line(*level, line))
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

fn progress_message(app: &App) -> Option<&str> {
    if let Some(message) = app.paid_activation.progress_message() {
        return Some(message);
    }
    #[cfg(windows)]
    if app.startup.applying() {
        return Some("Применяем настройку автозапуска…");
    }
    if let Some(message) = app.app_update.progress() {
        return Some(message);
    }
    if let Some(message) = app.busy.as_deref() {
        return Some(message);
    }
    app.main_view.saving_proxy.map(|cap| match cap {
        Cap::OwnProxy => "Проверяем прокси…",
        Cap::GroupProxy => "Проверяем ключ…",
        _ => "Применяем настройку…",
    })
}

fn footer(app: &mut App, ui: &mut egui::Ui) {
    let colors = theme::palette(ui);
    ui.horizontal(|ui| {
        let (label, color) = match app.status.as_ref() {
            Some(s) if s.relay_outdated => ("Служба устарела", colors.warn),
            Some(s) if s.relay_running => ("Служба запущена", colors.ok),
            Some(_) => ("Служба остановлена", colors.muted),
            None => ("Проверка службы…", colors.muted),
        };
        widgets::dot(ui, color);
        ui.label(egui::RichText::new(label).size(12.5).color(colors.muted));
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
            "Полная деактивация",
            colors.muted,
        ))
        .frame_when_inactive(false)
        .min_size(egui::vec2(0.0, 32.0)),
    )
    .on_hover_text("Снять патчи, выключить обход ошибки 400 и удалить фоновые службы")
}

fn deactivation_dialog(app: &mut App, ctx: &egui::Context) {
    if !app.main_view.confirm_deactivation {
        return;
    }
    let dialog = egui::Modal::new(egui::Id::new("confirm-deactivation")).show(ctx, |ui| {
        ui.set_max_width(420.0);
        section_title(ui, "Полная деактивация");
        ui.label("Antigravity будет закрыт. Патчи будут сняты, обход выключен, фоновые службы и данные анлокера удалены.");
        #[cfg(windows)]
        if crate::browser_web::root().is_dir() {
            ui.label("Расширение AI Unlocker останется в браузере с выключенным маршрутом.");
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let confirm = widgets::command(ui, widgets::POWER, "Деактивировать", false, !app.is_busy()).clicked();
            let cancel = ui.button("Отмена").clicked();
            (confirm, cancel)
        }).inner
    });
    let (confirm, cancel) = dialog.inner;
    if confirm {
        app.busy = Some("Полная деактивация".into());
        app.worker.send(Cmd::Deactivate);
    }
    if confirm || cancel || dialog.should_close() {
        app.main_view.confirm_deactivation = false;
    }
}

fn force_patch_dialog(app: &mut App, ctx: &egui::Context) {
    let Some((path, label)) = app.main_view.confirm_force_patch.clone() else {
        return;
    };
    let dialog = egui::Modal::new(egui::Id::new("confirm-force-patch")).show(ctx, |ui| {
        ui.set_max_width(420.0);
        section_title(ui, "Antigravity запущен");
        ui.label(format!(
            "{label} сейчас запущен и удерживает файлы, поэтому патч нельзя записать. Закрыть принудительно, чтобы продолжить?"
        ));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let confirm = widgets::command(
                ui,
                widgets::POWER,
                "Закрыть принудительно",
                false,
                !app.is_busy(),
            )
            .clicked();
            let cancel = ui.button("Отмена").clicked();
            (confirm, cancel)
        })
        .inner
    });
    let (confirm, cancel) = dialog.inner;
    if confirm {
        app.busy = Some("Патч".into());
        app.worker.send(Cmd::ForcePatchInstall(path));
    }
    if confirm || cancel || dialog.should_close() {
        app.main_view.confirm_force_patch = None;
    }
}

/// The pencil dialog: type or paste a folder, we resolve it to an install root.
pub fn path_dialog(app: &mut App, ctx: &egui::Context) {
    let Some(mut text) = app.path_dialog.take() else {
        return;
    };
    let mut keep_open = true;
    let mut submit = false;

    egui::Window::new("Путь к Antigravity")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(420.0);
            widgets::hint(
                ui,
                "Папка установки Antigravity, IDE или CLI. Можно указать вложенную — \
                 корень будет найден сам.",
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
                    egui::RichText::new(err)
                        .color(theme::palette(ui).bad)
                        .size(12.5),
                );
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if widgets::primary(ui, "Добавить", !text.trim().is_empty()).clicked() {
                    submit = true;
                }
                if widgets::ghost(ui, "Отмена").clicked() {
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
                app.path_dialog_error =
                    Some("По этому пути установка Antigravity не найдена.".into());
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
    fn idle_free_button_does_not_schedule_repaint() {
        for theme in [egui::Theme::Light, egui::Theme::Dark] {
            let ctx = egui::Context::default();
            ctx.set_theme(theme);
            for frame in 0..4 {
                let input = egui::RawInput {
                    time: Some(f64::from(frame) / 60.0),
                    ..Default::default()
                };
                let output = ctx.run_ui(input, |ui| {
                    let button = get_free_button(ui, true);
                    assert!(ui.is_rect_visible(button.rect));
                });
                let delay = output.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
                output.drop_without_applying_deltas();
                if frame == 3 {
                    assert_eq!(delay, Duration::MAX);
                }
            }
        }
    }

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
                        &[],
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
    fn paid_group_section_shows_the_protected_chatgpt_launch_entry() {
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
                active: true,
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
                    &[],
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
                    &[],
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
            texts.iter().any(|t| t.contains("ChatGPT (PAID)")),
            "{texts:?}"
        );
        #[cfg(any(windows, target_os = "linux"))]
        assert!(!texts.iter().any(|t| t == "BETA"), "{texts:?}");
    }

    #[test]
    fn paid_group_section_shows_cli_path_shadow_warning() {
        use crate::paid::{PaidApp, PaidAppStatus, PaidGroup};
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut state = ViewState::default();
        let warning = "В PATH раньше найден /usr/bin/claude — команда claude пойдёт мимо PAID";
        let items = [PaidAppStatus {
            app: PaidApp::ClaudeCode,
            found: true,
            path_hint: Some("/home/test/.local/bin/claude".into()),
            active: true,
        }];
        let warnings = [(PaidApp::ClaudeCode, warning.to_string())];
        let output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(720.0, 420.0),
                )),
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default().show(root, |ui| {
                    paid_group_section(
                        &mut state,
                        ui,
                        "Claude",
                        PaidGroup::Claude,
                        &items,
                        &warnings,
                        true,
                        true,
                        &mut None,
                    );
                });
            },
        );
        let texts: Vec<String> = output
            .shapes
            .iter()
            .filter_map(|item| match &item.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_string()),
                _ => None,
            })
            .collect();
        output.drop_without_applying_deltas();
        assert!(
            texts.iter().any(|t| t.contains("/usr/bin/claude") && t.contains("PAID")),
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
                            ui.add_space(16.0);
                            badge_rect = route_badge_box(ui, "прокси из группы", colors);
                        });
                    });
                assert!(
                    badge_rect.left() > headline_rect.right() + 10.0,
                    "route badge {:?} should sit separately from headline {:?}",
                    badge_rect,
                    headline_rect
                );
                assert!(
                    badge_rect.right() >= row_right - 24.0,
                    "route badge {:?} should hug the right edge ({row_right})",
                    badge_rect
                );
                assert!(
                    badge_rect.width() >= 220.0,
                    "route badge {:?} should use available width",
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
            paid_linux_direct_net: false,
            paid_direct_bypass: String::new(),
            telemetry_disable_claude: true,
            claude_telemetry_offer: false,
            telemetry_disable_vscode: true,
            vscode_telemetry_offer: false,
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_cli_warnings: Vec::new(),
            paid_restart_needed: Vec::new(),
            desktop_wsl_distro: None,
            relay_egress: None,
        };
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_watcher: crate::update::UpdateWatcher::inert(),
            update_rx: std::sync::mpsc::channel().1,
            update_status: crate::update::CheckStatus::UpToDate,
            last_update_error: None,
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
            paid_direct_bypass_input: String::new(),
            group_key_input: String::new(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            last_paid_restart_check: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            paid_system_route: false,
            paid_linux_direct_net: false,
            telemetry_disable_claude: true,
            telemetry_disable_vscode: true,
            last_icon_dark: None,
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
            paid_linux_direct_net: false,
            paid_direct_bypass: String::new(),
            telemetry_disable_claude: true,
            claude_telemetry_offer: false,
            telemetry_disable_vscode: true,
            vscode_telemetry_offer: false,
            relay_outdated: false,
            relay_running: true,
            rules: false,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_cli_warnings: Vec::new(),
            paid_restart_needed: Vec::new(),
            desktop_wsl_distro: None,
            relay_egress: None,
        };
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_watcher: crate::update::UpdateWatcher::inert(),
            update_rx: std::sync::mpsc::channel().1,
            update_status: crate::update::CheckStatus::UpToDate,
            last_update_error: None,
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
            paid_direct_bypass_input: String::new(),
            group_key_input: String::new(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            last_paid_restart_check: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            paid_system_route: false,
            paid_linux_direct_net: false,
            telemetry_disable_claude: true,
            telemetry_disable_vscode: true,
            last_icon_dark: None,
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
            paid_linux_direct_net: false,
            paid_direct_bypass: String::new(),
            telemetry_disable_claude: true,
            claude_telemetry_offer: false,
            telemetry_disable_vscode: true,
            vscode_telemetry_offer: false,
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_cli_warnings: Vec::new(),
            paid_restart_needed: Vec::new(),
            desktop_wsl_distro: None,
            relay_egress: None,
        };
        let mut paid_activation = super::super::paid_activation::PaidActivation::default();
        paid_activation.set_test_license(crate::paid::License {
            eligible: true,
            started: true,
            expires_at: Some(1_798_313_247),
            reason: None,
            device_usage: Some(crate::paid::DeviceUsage {
                active_devices: 2,
                device_capacity: 4,
                primary_device: false,
            }),
        });
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation,
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_watcher: crate::update::UpdateWatcher::inert(),
            update_rx: std::sync::mpsc::channel().1,
            update_status: crate::update::CheckStatus::UpToDate,
            last_update_error: None,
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
            paid_direct_bypass_input: String::new(),
            group_key_input: "agk1.test".into(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            last_paid_restart_check: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            paid_system_route: false,
            paid_linux_direct_net: false,
            telemetry_disable_claude: true,
            telemetry_disable_vscode: true,
            last_icon_dark: None,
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
        let find_text = |prefix: &str| {
            out.shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::epaint::Shape::Text(text) if text.galley.text().starts_with(prefix) => {
                        Some(text)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing label {prefix}"))
        };
        let free_status = find_text("Лицензия FREE: активна");
        let paid_status = find_text("Лицензия PAID выдана");
        let free_action = find_text("Отключить FREE");
        assert!(
            (free_status.pos.y - paid_status.pos.y).abs() <= 1.0,
            "FREE y={}, PAID y={}",
            free_status.pos.y,
            paid_status.pos.y
        );
        assert_eq!(
            free_status.galley.job.sections[0].format.font_id,
            paid_status.galley.job.sections[0].format.font_id,
        );
        assert!(free_action.pos.y < free_status.pos.y);
        assert!((free_action.pos.x - free_status.pos.x).abs() <= 10.0);
        out.drop_without_applying_deltas();
        let joined = texts.join("\n");
        assert!(
            joined.contains("Лицензия PAID выдана, не включена"),
            "{joined}"
        );
        assert!(joined.contains("Включить PAID"), "{joined}");
        assert!(joined.contains("Подключено 2/4 устройств"), "{joined}");
        assert!(joined.contains("Открыть Витрину"), "{joined}");
        assert!(!joined.contains("Скопировать код PAID"), "{joined}");
        assert!(!joined.contains("Код FREE"), "{joined}");
        assert!(joined.contains("МСК"), "{joined}");
        assert!(joined.contains("Отключить FREE"), "{joined}");

        app.status.as_mut().unwrap().group_proxy = State::Off;
        let out_disabled = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            },
            |root| {
                let colors = theme::palette(root);
                let (_, text) = paid_status_line(&app, colors, true).expect("PAID expiry");
                assert!(text.starts_with("Лицензия PAID действует до "), "{text}");
                assert!(text.ends_with("МСК"), "{text}");
                egui::CentralPanel::default().show(root, |ui| license(&mut app, ui));
            },
        );
        let labels: Vec<_> = out_disabled
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect();
        assert!(labels.contains(&"Включить FREE"), "{labels:?}");
        assert!(!labels.contains(&"Получить FREE"), "{labels:?}");
        out_disabled.drop_without_applying_deltas();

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
                "Все слоты лицензии заняты. Отключите одно из устройств в Витрине или добавьте слот.",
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
                device_usage: None,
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
            paid_linux_direct_net: false,
            paid_direct_bypass: String::new(),
            telemetry_disable_claude: true,
            claude_telemetry_offer: false,
            telemetry_disable_vscode: true,
            vscode_telemetry_offer: false,
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_cli_warnings: Vec::new(),
            paid_restart_needed: Vec::new(),
            desktop_wsl_distro: None,
            relay_egress: None,
        };
        let main_view = ViewState::default();
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_watcher: crate::update::UpdateWatcher::inert(),
            update_rx: std::sync::mpsc::channel().1,
            update_status: crate::update::CheckStatus::UpToDate,
            last_update_error: None,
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
            paid_direct_bypass_input: String::new(),
            group_key_input: String::new(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            last_paid_restart_check: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            paid_system_route: false,
            paid_linux_direct_net: false,
            telemetry_disable_claude: true,
            telemetry_disable_vscode: true,
            last_icon_dark: None,
        };
        let run_overview = |app: &mut App| {
            let mut content_bottom = 0.0f32;
            let mut panel_bottom = 0.0f32;
            let out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                },
                |root| {
                    let colors = theme::palette(root);
                    footer_panel(colors).show(root, |ui| footer(app, ui));
                    egui::Panel::left("main-nav-free-paid-test")
                        .exact_size(172.0)
                        .show(root, |ui| navigation(app, ui));
                    egui::CentralPanel::default().show(root, |ui| {
                        panel_bottom = ui.available_rect_before_wrap().bottom();
                        content_bottom = egui::Frame::new()
                            .inner_margin(egui::Margin::symmetric(24, 14))
                            .show(ui, |ui| page_content(app, ui))
                            .response
                            .rect
                            .bottom();
                    });
                },
            );
            let texts: Vec<String> = out
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect();
            (out, texts, content_bottom, panel_bottom)
        };
        let bounds_in = |out: &egui::FullOutput, needle: &str| {
            out.shapes.iter().find_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) if t.galley.text() == needle => {
                    let r = s.shape.visual_bounding_rect();
                    Some((r.left(), r.top(), r.right(), r.bottom()))
                }
                _ => None,
            })
        };

        // Unchecked state: do not show the Telegram hint before status/license check finishes.
        let saved_status = app.status.take();
        let (out_unchecked, unchecked_texts, _, _) = run_overview(&mut app);
        let unchecked_joined = unchecked_texts.join("\n");
        assert!(
            !unchecked_joined.contains("Откроется группа Telegram — вставьте команду и нажмите кнопку бота."),
            "{unchecked_joined}"
        );
        out_unchecked.drop_without_applying_deltas();

        app.status = saved_status;
        app.main_view.saving_proxy = Some(Cap::GroupProxy);
        let (out_verifying, verifying_texts, _, _) = run_overview(&mut app);
        let verifying_joined = verifying_texts.join("\n");
        assert!(
            !verifying_joined.contains("Откроется группа Telegram — вставьте команду и нажмите кнопку бота."),
            "{verifying_joined}"
        );
        out_verifying.drop_without_applying_deltas();
        app.main_view.saving_proxy = None;

        // Initial state: "Получить FREE", no code input field or manual button.
        let (out_init, init_texts, _, _) = run_overview(&mut app);
        let init_joined = init_texts.join("\n");
        assert!(bounds_in(&out_init, "Получить FREE").is_some(), "{init_joined}");
        assert!(bounds_in(&out_init, "Открыть Telegram").is_none(), "{init_joined}");
        assert!(bounds_in(&out_init, "Открыть Витрину").is_some(), "{init_joined}");
        assert!(
            init_joined.contains("Откроется группа Telegram — вставьте команду и нажмите кнопку бота."),
            "{init_joined}"
        );
        assert!(!init_joined.contains("Локальный прокси"), "{init_joined}");
        assert!(!init_joined.contains("Автозапуск оболочки AI Unlocker"), "{init_joined}");
        assert!(!init_joined.contains("вставьте код из ТГ"), "{init_joined}");
        assert!(!init_joined.contains("Подключить по коду"), "{init_joined}");
        assert!(!init_joined.contains("Активировать лицензию"), "{init_joined}");
        out_init.drop_without_applying_deltas();

        // After command copy: "Открыть Telegram" and instruction, still no input field or manual button.
        app.main_view.free_cmd_copied = true;
        let (out_copied, copied_texts, copied_bottom, copied_panel_bottom) = run_overview(&mut app);
        let copied_joined = copied_texts.join("\n");
        let tg_btn = bounds_in(&out_copied, "Открыть Telegram").expect("TG button");
        assert!(bounds_in(&out_copied, "Получить FREE").is_none(), "{copied_joined}");
        assert!(!copied_joined.contains("вставьте код из ТГ"), "{copied_joined}");
        assert!(!copied_joined.contains("Активировать лицензию"), "{copied_joined}");
        assert!(
            copied_joined.contains(
                "Команда скопирована: вставьте и отправьте её в группе Telegram, затем нажмите кнопку в ответе бота — FREE активируется сам."
            ),
            "{copied_joined}"
        );
        assert!(
            copied_bottom <= copied_panel_bottom,
            "Overview with copied feedback ({copied_bottom}) must fit within panel ({copied_panel_bottom})"
        );
        out_copied.drop_without_applying_deltas();

        // Manual fallback state after failed auto-activation: shows "Активировать лицензию".
        app.main_view.free_manual_activate = true;
        app.main_view.proxy_saved = Some((Cap::GroupProxy, Err("Ключ повреждён".into())));
        let (out, texts, content_bottom, panel_bottom) = run_overview(&mut app);
        let free_hdr_inactive = bounds_in(&out, "FREE").expect("FREE header");
        let paid_hdr_inactive = bounds_in(&out, "PAID").expect("PAID header");
        let activate_btn = bounds_in(&out, "Активировать лицензию").expect("Activate button");
        let storefront_btn = bounds_in(&out, "Открыть Витрину").expect("Storefront button");
        out.drop_without_applying_deltas();
        let joined = texts.join("\n");
        assert!(!joined.contains("Лицензия AI Unlocker:"), "{joined}");
        assert!(joined.contains("вставьте код из ТГ"), "{joined}");
        assert!(joined.contains("Ключ повреждён"), "{joined}");
        assert!(
            activate_btn.1 > tg_btn.3 - 2.0,
            "Activate button {activate_btn:?} must be on row below TG button {tg_btn:?}"
        );
        assert!(
            storefront_btn.0 > tg_btn.2 && storefront_btn.0 > activate_btn.2,
            "PAID button {storefront_btn:?} must be to the right of FREE {tg_btn:?} / {activate_btn:?}"
        );
        assert!(
            content_bottom <= panel_bottom,
            "Overview with error ({content_bottom}) must fit within panel ({panel_bottom})"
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
            paid_linux_direct_net: false,
            paid_direct_bypass: String::new(),
            telemetry_disable_claude: true,
            claude_telemetry_offer: false,
            telemetry_disable_vscode: true,
            vscode_telemetry_offer: false,
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_cli_warnings: Vec::new(),
            paid_restart_needed: Vec::new(),
            desktop_wsl_distro: None,
            relay_egress: None,
        };
        let mut main_view = ViewState::default();
        main_view.open(Page::Settings);
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_watcher: crate::update::UpdateWatcher::inert(),
            update_rx: std::sync::mpsc::channel().1,
            update_status: crate::update::CheckStatus::UpToDate,
            last_update_error: None,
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
            paid_direct_bypass_input: String::new(),
            group_key_input: String::new(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            last_paid_restart_check: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            paid_system_route: false,
            paid_linux_direct_net: false,
            telemetry_disable_claude: true,
            telemetry_disable_vscode: true,
            last_icon_dark: None,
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

    #[cfg(windows)]
    #[test]
    fn free_bot_command_and_auto_activation_flow_behave_as_expected() {
        let (worker, worker_rx) = crate::ops::test_worker();
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_watcher: crate::update::UpdateWatcher::inert(),
            update_rx: std::sync::mpsc::channel().1,
            update_status: crate::update::CheckStatus::UpToDate,
            last_update_error: None,
            app_update: super::super::update_controls::Update::default(),
            startup: super::super::windows_controls::Startup::default(),
            worker,
            events: std::sync::mpsc::channel().1,
            status: None,
            gate: crate::gate::View::default(),
            gate_at: Instant::now(),
            gate_rx: std::sync::mpsc::channel().1,
            log: Vec::new(),
            log_all_selected: false,
            busy: None,
            main_view: ViewState::default(),
            own_proxy_input: String::new(),
            custom_dns_input: String::new(),
            paid_direct_bypass_input: String::new(),
            group_key_input: " /ag+dy9wcn21 ".into(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            last_paid_restart_check: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            paid_system_route: false,
            paid_linux_direct_net: false,
            telemetry_disable_claude: true,
            telemetry_disable_vscode: true,
            last_icon_dark: None,
        };

        assert!(reject_bot_command_if_present(&mut app));
        assert!(app.group_key_input.is_empty());
        assert_eq!(
            app.main_view.proxy_saved,
            Some((Cap::GroupProxy, Err(BOT_CMD_ERROR.to_string())))
        );

        app.group_key_input = "/AG+abcd1234".into();
        assert!(reject_bot_command_if_present(&mut app));
        assert!(app.group_key_input.is_empty());

        app.group_key_input = "/free+abcd1234".into();
        assert!(reject_bot_command_if_present(&mut app));
        assert!(app.group_key_input.is_empty());

        // Non-key clipboard text is ignored.
        assert!(!maybe_auto_activate_free_from_text(&mut app, "hello world"));
        assert!(worker_rx.try_recv().is_err());

        // Valid-looking key auto-fills and sends Cmd::SetGroupKey once.
        let sample_key = format!("agk1.{}", "A".repeat(60));
        assert!(maybe_auto_activate_free_from_text(&mut app, &format!("  {sample_key}  ")));
        assert_eq!(app.group_key_input, sample_key);
        assert_eq!(app.main_view.saving_proxy, Some(Cap::GroupProxy));
        match worker_rx.try_recv() {
            Ok(Cmd::SetGroupKey { text, enable }) => {
                assert_eq!(text, sample_key);
                assert!(enable);
            }
            _ => panic!("expected SetGroupKey"),
        }

        // Failed activation reveals the manual button; duplicate clipboard key does not re-fire.
        app.main_view
            .proxy_saved(Cap::GroupProxy, Err("Ключ повреждён".into()));
        assert!(app.main_view.free_manual_activate);
        assert!(!maybe_auto_activate_free_from_text(&mut app, &sample_key));
        assert!(worker_rx.try_recv().is_err());

        // Successful activation resets manual mode.
        app.main_view.saving_proxy = Some(Cap::GroupProxy);
        app.main_view.proxy_saved(Cap::GroupProxy, Ok(()));
        assert!(!app.main_view.free_manual_activate);
        assert!(!app.main_view.free_cmd_copied);
    }

    #[test]
    fn tariffs_json_parses_and_avoids_forbidden_word() {
        assert!(!TARIFFS_JSON
            .to_lowercase()
            .split(|c: char| !c.is_alphabetic())
            .any(|w| w.starts_with("платн")));
        let doc = tariffs_doc();
        assert!(!doc.title.is_empty());
        assert!(!doc.intro.is_empty());
        assert!(!doc.free.points.is_empty());
        assert!(!doc.paid.points.is_empty());
        assert_eq!(
            doc.free.support_note.as_ref().map(|n| n.link_text.as_str()),
            Some("Благодарностей")
        );
        assert!(TARIFFS_JSON.contains("https://t.me/nova_txt/582434/584142"));
        assert!(!doc.outro.is_empty());
        assert!(doc.free.badge.is_some());
        assert!(doc.paid.badge.is_some());
        assert!(doc.paid.os_note.is_some());

        let segs = parse_inline_links("Текст **жирный** и [ссылка](https://example.com) конец.");
        assert_eq!(
            segs,
            vec![
                InlineSegment::Plain("Текст "),
                InlineSegment::Bold("жирный"),
                InlineSegment::Plain(" и "),
                InlineSegment::Link {
                    label: "ссылка",
                    url: "https://example.com",
                },
                InlineSegment::Plain(" конец."),
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    fn ide_row_patched_hides_disable_and_shows_applied_status() {
        let (worker, _rx) = crate::ops::test_worker();
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_watcher: crate::update::UpdateWatcher::inert(),
            update_rx: std::sync::mpsc::channel().1,
            update_status: crate::update::CheckStatus::UpToDate,
            last_update_error: None,
            app_update: super::super::update_controls::Update::default(),
            startup: super::super::windows_controls::Startup::default(),
            worker,
            events: std::sync::mpsc::channel().1,
            status: None,
            gate: crate::gate::View::default(),
            gate_at: std::time::Instant::now(),
            gate_rx: std::sync::mpsc::channel().1,
            log: Vec::new(),
            log_all_selected: false,
            busy: None,
            main_view: ViewState::default(),
            own_proxy_input: String::new(),
            custom_dns_input: String::new(),
            paid_direct_bypass_input: String::new(),
            group_key_input: String::new(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            last_paid_restart_check: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            paid_system_route: false,
            paid_linux_direct_net: false,
            telemetry_disable_claude: true,
            telemetry_disable_vscode: true,
            last_icon_dark: None,
        };
        let row = InstallRow {
            label: "Antigravity IDE",
            path: Some(std::path::PathBuf::from(r"C:\Program Files\Antigravity")),
            patched: Some(true),
            manual: true,
        };
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(720.0, 200.0),
                )),
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default().show(root, |ui| {
                    let mut toggle = None;
                    integration_row(&mut app, ui, &row, None, true, false, &mut toggle);
                });
            },
        );
        let texts: Vec<String> = output
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect();
        output.drop_without_applying_deltas();
        assert!(texts.iter().any(|t| t.contains("Патч применён")), "{texts:?}");
        assert!(!texts.iter().any(|t| t == "Отключить"), "{texts:?}");
    }

    #[test]
    fn migrating_browser_policies_preserves_selected_desktop_apps() {
        use crate::paid::PaidApp::*;
        let active = [CodexCli, Chrome, Edge, ClaudeDesktop, Firefox];
        assert_eq!(without_legacy_browsers(&active), [CodexCli, ClaudeDesktop]);
        assert!(without_legacy_browsers(&[Chrome]).is_empty());
    }

    #[test]
    fn toggling_gpt_drops_stale_missing_antigravity_desktop() {
        use crate::paid::{PaidApp, PaidAppStatus};

        let active = vec![PaidApp::AntigravityDesktop];
        let statuses = vec![
            PaidAppStatus {
                app: PaidApp::AntigravityDesktop,
                found: false,
                path_hint: None,
                active: true,
            },
            PaidAppStatus {
                app: PaidApp::ChatGptDesktop,
                found: true,
                path_hint: Some("OpenAI.ChatGPT-Desktop".into()),
                active: false,
            },
        ];
        assert_eq!(
            next_paid_apps_after_toggle(&active, &statuses, PaidApp::ChatGptDesktop, true),
            vec![PaidApp::ChatGptDesktop]
        );
        assert_eq!(
            next_paid_apps_after_toggle(&active, &statuses, PaidApp::AntigravityDesktop, false),
            Vec::<PaidApp>::new()
        );
    }

    #[test]
    fn tariffs_page_renders_without_nested_scroll_or_overlap() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut page = Page::Tariffs;
        let mut icons = std::collections::HashMap::new();
        let panel_w = 768.0; // WIN_W (940) - nav (172)
        let margin_x = 24;
        let output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(panel_w, 1600.0),
                )),
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::NONE)
                    .show(root, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt(("main-page", page))
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                egui::Frame::new()
                                    .inner_margin(egui::Margin::symmetric(margin_x, 14))
                                    .show(ui, |ui| {
                                        tariffs_page(ui, &mut page, &mut icons);
                                    });
                            });
                    });
            },
        );

        let mut output = output;
        let shapes = std::mem::take(&mut output.shapes);
        output.drop_without_applying_deltas();

        let content_right = panel_w - margin_x as f32;
        let mut card_rects = Vec::new();
        let mut texts = Vec::new();
        let mut ag_pos = None;
        let mut chatgpt_pos = None;
        let mut outro_rows = None;

        for clipped in &shapes {
            let bounds = clipped.shape.visual_bounding_rect();
            assert!(
                bounds.right() <= panel_w + 1.0,
                "shape overflowed panel right edge: {bounds:?}"
            );
            match &clipped.shape {
                egui::epaint::Shape::Rect(r)
                    if r.fill != egui::Color32::TRANSPARENT
                        && r.rect.width() > 200.0
                        && r.rect.height() > 200.0 =>
                {
                    assert!(
                        r.rect.right() <= content_right + 1.0,
                        "card overflowed content right edge: {:?}",
                        r.rect
                    );
                    card_rects.push(r.rect);
                }
                egui::epaint::Shape::Text(t) => {
                    assert!(
                        bounds.right() <= content_right + 1.0,
                        "text overflowed content right edge: {:?} ({})",
                        bounds,
                        t.galley.text()
                    );
                    let text = t.galley.text();
                    if text == "Antigravity 2.0" && ag_pos.is_none() {
                        ag_pos = Some(t.pos);
                    }
                    if text == "ChatGPT Desktop" {
                        chatgpt_pos = Some(t.pos);
                    }
                    if text.contains("Если для ваших задач достаточно FREE") {
                        outro_rows = Some(t.galley.rows.len());
                    }
                    texts.push(text.to_string());
                }
                _ => {}
            }
        }

        assert_eq!(card_rects.len(), 2, "expected FREE and PAID card rects");
        card_rects.sort_by(|a, b| a.left().total_cmp(&b.left()));
        assert!(
            card_rects[0].right() <= card_rects[1].left() + 1.0,
            "FREE and PAID cards overlapped horizontally: {:?} vs {:?}",
            card_rects[0],
            card_rects[1]
        );
        let ag_y = ag_pos.expect("Antigravity 2.0 chip").y;
        let chatgpt_y = chatgpt_pos.expect("ChatGPT Desktop chip").y;
        assert!(
            chatgpt_y > ag_y,
            "expected chips to wrap onto multiple rows: ag_y={ag_y}, chatgpt_y={chatgpt_y}"
        );
        assert!(
            outro_rows.expect("outro text") > 1,
            "expected outro text to wrap across multiple lines"
        );
        assert!(texts.iter().any(|t| t.contains("выделенные европейские серверы")));
        assert!(texts.iter().any(|t| t.contains("Полный доступ")));
        assert!(texts.iter().any(|t| t.contains("Antigravity IDE")));
        assert!(texts.iter().any(|t| t.contains("ChatGPT Desktop")));
    }

    #[cfg(windows)]
    #[test]
    fn overview_hides_local_proxy_moves_autostart_to_settings_and_hides_dns_bypass_in_paid() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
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
            paid_linux_direct_net: false,
            paid_direct_bypass: String::new(),
            telemetry_disable_claude: true,
            claude_telemetry_offer: false,
            telemetry_disable_vscode: true,
            vscode_telemetry_offer: false,
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_cli_warnings: Vec::new(),
            paid_restart_needed: Vec::new(),
            desktop_wsl_distro: None,
            relay_egress: None,
        };
        let mut app = App {
            screen: super::super::Screen::Main,
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_watcher: crate::update::UpdateWatcher::inert(),
            update_rx: std::sync::mpsc::channel().1,
            update_status: crate::update::CheckStatus::UpToDate,
            last_update_error: None,
            app_update: super::super::update_controls::Update::default(),
            startup: super::super::windows_controls::Startup::with_enabled(false),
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
            paid_direct_bypass_input: String::new(),
            group_key_input: String::new(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            last_paid_restart_check: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            paid_system_route: false,
            paid_linux_direct_net: false,
            telemetry_disable_claude: true,
            telemetry_disable_vscode: true,
            last_icon_dark: None,
        };

        let render_controls = |app: &mut App, ag_paid: bool| -> String {
            let out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(820.0, 600.0),
                    )),
                    ..Default::default()
                },
                |root| {
                    egui::CentralPanel::default().show(root, |ui| {
                        account_controls_for(app, ui, ag_paid);
                        network_controls_for(app, ui, ag_paid);
                    });
                },
            );
            let joined = out
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            out.drop_without_applying_deltas();
            joined
        };

        let free_controls = render_controls(&mut app, false);
        assert!(free_controls.contains("Разблокировка входа"), "{free_controls}");
        assert!(free_controls.contains("Обход ошибки 400"), "{free_controls}");
        assert!(free_controls.contains("Автопатч"), "{free_controls}");
        assert!(free_controls.contains("Обход через DNS-AI"), "{free_controls}");
        assert!(free_controls.contains("Свой HTTP-прокси"), "{free_controls}");
        assert!(!free_controls.contains("Локальный прокси"), "{free_controls}");
        assert!(!free_controls.contains("Автозапуск оболочки AI Unlocker"), "{free_controls}");

        let paid_controls = render_controls(&mut app, true);
        assert!(paid_controls.contains("Разблокировка входа"), "{paid_controls}");
        assert!(paid_controls.contains("Автопатч"), "{paid_controls}");
        assert!(paid_controls.contains("Свой HTTP-прокси"), "{paid_controls}");
        assert!(!paid_controls.contains("Обход ошибки 400"), "{paid_controls}");
        assert!(!paid_controls.contains("Обход через DNS-AI"), "{paid_controls}");
        assert!(!paid_controls.contains("Локальный прокси"), "{paid_controls}");

        let out_settings = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(820.0, 900.0),
                )),
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default().show(root, |ui| {
                    settings(&mut app, ui);
                });
            },
        );
        let settings_texts = out_settings
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        out_settings.drop_without_applying_deltas();
        assert!(settings_texts.contains("Автозапуск"), "{settings_texts}");
        assert!(
            settings_texts.contains("Автозапуск оболочки AI Unlocker"),
            "{settings_texts}"
        );
        assert!(settings_texts.contains("Обновления"), "{settings_texts}");
        assert!(
            settings_texts.contains("Проверить обновления"),
            "{settings_texts}"
        );
    }

    fn force_patch_test_app() -> (App, std::sync::mpsc::Receiver<Cmd>) {
        let (worker, rx) = crate::ops::test_worker();
        let app = App {
            screen: super::super::Screen::Main,
            paid_activation: super::super::paid_activation::PaidActivation::default(),
            #[cfg(debug_assertions)]
            store_test: None,
            update: None,
            update_watcher: crate::update::UpdateWatcher::inert(),
            update_rx: std::sync::mpsc::channel().1,
            update_status: crate::update::CheckStatus::UpToDate,
            last_update_error: None,
            app_update: super::super::update_controls::Update::default(),
            #[cfg(windows)]
            startup: super::super::windows_controls::Startup::default(),
            worker,
            events: std::sync::mpsc::channel().1,
            status: None,
            gate: crate::gate::View::default(),
            gate_at: Instant::now(),
            gate_rx: std::sync::mpsc::channel().1,
            log: Vec::new(),
            log_all_selected: false,
            busy: None,
            main_view: ViewState::default(),
            own_proxy_input: String::new(),
            custom_dns_input: String::new(),
            paid_direct_bypass_input: String::new(),
            group_key_input: String::new(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            last_paid_restart_check: None,
            frames: 4,
            theme: crate::settings::ThemeMode::System,
            paid_system_route: false,
            paid_linux_direct_net: false,
            telemetry_disable_claude: true,
            telemetry_disable_vscode: true,
            last_icon_dark: None,
        };
        (app, rx)
    }

    fn run_force_patch_modal_frame(
        ctx: &egui::Context,
        app: &mut App,
        time: &mut f64,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Rect)> {
        *time += 0.1;
        let out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(820.0, 600.0),
                )),
                time: Some(*time),
                events,
                ..Default::default()
            },
            |root| {
                egui::CentralPanel::default().show(root, |_| {});
                force_patch_dialog(app, root);
            },
        );
        let rects = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some((
                    t.galley.text().to_string(),
                    egui::Rect::from_min_size(t.pos, t.galley.size()),
                )),
                _ => None,
            })
            .collect();
        out.drop_without_applying_deltas();
        rects
    }

    fn click_force_patch_button(
        ctx: &egui::Context,
        app: &mut App,
        time: &mut f64,
        pos: egui::Pos2,
    ) {
        for pressed in [true, false] {
            run_force_patch_modal_frame(
                ctx,
                app,
                time,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
    }

    #[test]
    fn force_patch_dialog_hidden_when_not_prompted() {
        let (mut app, _rx) = force_patch_test_app();
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut time = 0.0;
        let texts = run_force_patch_modal_frame(&ctx, &mut app, &mut time, Vec::new());
        assert!(texts.is_empty(), "{texts:?}");
    }

    #[test]
    fn force_patch_dialog_confirm_sends_force_patch_cmd_and_closes() {
        let (mut app, rx) = force_patch_test_app();
        let target = PathBuf::from(r"C:\Users\Test\AppData\Local\Programs\antigravity");
        app.main_view
            .prompt_force_patch(target.clone(), "Antigravity Desktop".into());

        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut time = 0.0;
        let _ = run_force_patch_modal_frame(&ctx, &mut app, &mut time, Vec::new());
        let texts = run_force_patch_modal_frame(&ctx, &mut app, &mut time, Vec::new());
        assert!(
            texts.iter().any(|(t, _)| t.contains("Antigravity запущен")),
            "{texts:?}"
        );
        let btn_center = texts
            .iter()
            .find(|(t, _)| t.ends_with("Закрыть принудительно"))
            .map(|(_, r)| r.center())
            .expect("force close button");

        click_force_patch_button(&ctx, &mut app, &mut time, btn_center);

        assert!(app.main_view.confirm_force_patch.is_none());
        match rx.try_recv() {
            Ok(Cmd::ForcePatchInstall(p)) => assert_eq!(p, target),
            other => panic!("expected Cmd::ForcePatchInstall, got {}", other.is_ok()),
        }
    }

    #[test]
    fn force_patch_dialog_cancel_closes_without_sending_cmd() {
        let (mut app, rx) = force_patch_test_app();
        app.main_view.prompt_force_patch(
            PathBuf::from(r"C:\Users\Test\AppData\Local\Programs\antigravity"),
            "Antigravity Desktop".into(),
        );

        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut time = 0.0;
        let _ = run_force_patch_modal_frame(&ctx, &mut app, &mut time, Vec::new());
        let texts = run_force_patch_modal_frame(&ctx, &mut app, &mut time, Vec::new());
        let cancel_center = texts
            .iter()
            .find(|(t, _)| t == "Отмена")
            .map(|(_, r)| r.center())
            .expect("cancel button");

        click_force_patch_button(&ctx, &mut app, &mut time, cancel_center);

        assert!(app.main_view.confirm_force_patch.is_none());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn settings_renders_telemetry_section_with_claude_enabled_by_default() {
        let (mut app, rx) = force_patch_test_app();
        assert!(app.telemetry_disable_claude);

        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let run_settings = |app: &mut App, events: Vec<egui::Event>, time: f64| {
            let mut texts = Vec::new();
            let mut rects = Vec::new();
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(940.0, 1400.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |root| {
                    egui::CentralPanel::default().show(root, |ui| {
                        settings(app, ui);
                    });
                },
            );
            for shape in &out.shapes {
                match &shape.shape {
                    egui::epaint::Shape::Text(text) => {
                        texts.push((text.galley.job.text.clone(), text.visual_bounding_rect()));
                    }
                    egui::epaint::Shape::Rect(rect) => {
                        rects.push(rect.rect);
                    }
                    _ => {}
                }
            }
            out.textures_delta.clear();
            (texts, rects)
        };

        let _ = run_settings(&mut app, Vec::new(), 0.1);
        let (texts, rects) = run_settings(&mut app, Vec::new(), 0.2);
        assert!(
            texts.iter().any(|(t, _)| t.contains("Отключить телеметрию")),
            "missing section heading: {texts:?}"
        );
        let label_rect = texts
            .iter()
            .find(|(t, _)| t.contains("Claude (Code и Desktop)"))
            .map(|(_, r)| *r)
            .expect("missing Claude telemetry row");
        // No text-symbol "(i)" button; hover-only tooltip button never expands inline below.
        assert!(
            !texts.iter().any(|(t, _)| t.trim() == "(i)"),
            "expected styled tooltip button instead of (i) symbol: {texts:?}"
        );
        assert!(
            !texts
                .iter()
                .any(|(t, _)| t.contains("не распространяется никаких гарантий")),
            "disclaimer should not appear inline: {texts:?}"
        );
        let vscode_label_rect = texts
            .iter()
            .find(|(t, _)| t.trim() == "VS Code")
            .map(|(_, r)| *r)
            .expect("missing VS Code telemetry row");

        // Clicking right beside the label (where the tooltip button sits) must NOT expand inline text.
        let tooltip_click_pos = egui::pos2(label_rect.right() + 14.0, label_rect.center().y);
        let _ = run_settings(
            &mut app,
            vec![
                egui::Event::PointerMoved(tooltip_click_pos),
                egui::Event::PointerButton {
                    pos: tooltip_click_pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            0.22,
        );
        let _ = run_settings(
            &mut app,
            vec![
                egui::Event::PointerMoved(tooltip_click_pos),
                egui::Event::PointerButton {
                    pos: tooltip_click_pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            0.24,
        );
        let (after_click_texts, _) = run_settings(&mut app, Vec::new(), 0.26);
        assert!(
            !after_click_texts
                .iter()
                .any(|(t, _)| t.contains("не распространяется никаких гарантий")),
            "clicking tooltip button must not expand inline spoiler: {after_click_texts:?}"
        );
        assert!(
            !after_click_texts
                .iter()
                .any(|(t, _)| t.contains("disableEssentialTelemetry")),
            "clicking tooltip button must not expand inline text: {after_click_texts:?}"
        );

        let row_top = label_rect.top() - 6.0;
        let row_bottom = label_rect.bottom() + 6.0;
        let click_pos = rects
            .iter()
            .find(|r| {
                r.width() >= 28.0
                    && r.width() <= 48.0
                    && r.height() >= 14.0
                    && r.height() <= 28.0
                    && r.center().x > 800.0
                    && r.center().y >= row_top
                    && r.center().y <= row_bottom
            })
            .map(|r| r.center())
            .expect("missing Claude telemetry toggle switch");

        let _ = run_settings(
            &mut app,
            vec![
                egui::Event::PointerMoved(click_pos),
                egui::Event::PointerButton {
                    pos: click_pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            0.3,
        );
        let _ = run_settings(
            &mut app,
            vec![
                egui::Event::PointerMoved(click_pos),
                egui::Event::PointerButton {
                    pos: click_pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            0.4,
        );

        assert!(!app.telemetry_disable_claude);
        match rx.try_recv() {
            Ok(Cmd::SetTelemetryDisableClaude(false)) => {}
            other => panic!("expected Cmd::SetTelemetryDisableClaude(false), got {}", other.is_ok()),
        }

        // Toggle VS Code switch as well.
        let v_top = vscode_label_rect.top() - 6.0;
        let v_bottom = vscode_label_rect.bottom() + 6.0;
        let v_click_pos = rects
            .iter()
            .find(|r| {
                r.width() >= 28.0
                    && r.width() <= 48.0
                    && r.height() >= 14.0
                    && r.height() <= 28.0
                    && r.center().x > 800.0
                    && r.center().y >= v_top
                    && r.center().y <= v_bottom
            })
            .map(|r| r.center())
            .expect("missing VS Code telemetry toggle switch");

        let _ = run_settings(
            &mut app,
            vec![
                egui::Event::PointerMoved(v_click_pos),
                egui::Event::PointerButton {
                    pos: v_click_pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            0.5,
        );
        let _ = run_settings(
            &mut app,
            vec![
                egui::Event::PointerMoved(v_click_pos),
                egui::Event::PointerButton {
                    pos: v_click_pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            0.6,
        );
        assert!(!app.telemetry_disable_vscode);
        match rx.try_recv() {
            Ok(Cmd::SetTelemetryDisableVscode(false)) => {}
            other => panic!("expected Cmd::SetTelemetryDisableVscode(false), got {}", other.is_ok()),
        }
    }

    #[test]
    fn overview_shows_claude_telemetry_offer_only_when_flag_is_set() {
        let (mut app, rx) = force_patch_test_app();
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let run_card = |app: &mut App, events: Vec<egui::Event>, time: f64| {
            let mut texts = Vec::new();
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(940.0, 400.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |root| {
                    egui::CentralPanel::default().show(root, |ui| {
                        telemetry_offer_card(app, ui);
                    });
                },
            );
            for shape in &out.shapes {
                if let egui::epaint::Shape::Text(text) = &shape.shape {
                    texts.push((text.galley.job.text.clone(), text.visual_bounding_rect()));
                }
            }
            out.textures_delta.clear();
            texts
        };

        // Hidden when flag is false.
        let hidden = run_card(&mut app, Vec::new(), 0.1);
        assert!(hidden.is_empty(), "expected hidden card: {hidden:?}");

        // Visible when flag is true.
        app.status = Some(crate::ops::Status {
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
            paid_linux_direct_net: false,
            paid_direct_bypass: String::new(),
            telemetry_disable_claude: false,
            claude_telemetry_offer: true,
            telemetry_disable_vscode: false,
            vscode_telemetry_offer: false,
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_cli_warnings: Vec::new(),
            paid_restart_needed: Vec::new(),
            desktop_wsl_distro: None,
            relay_egress: None,
        });
        let _ = run_card(&mut app, Vec::new(), 0.2);
        let shown = run_card(&mut app, Vec::new(), 0.3);
        let enable_pos = shown
            .iter()
            .find(|(t, _)| t == "Отключить телеметрию")
            .map(|(_, r)| r.center())
            .expect("missing enable button");
        let dismiss_pos = shown
            .iter()
            .find(|(t, _)| t == "Не напоминать")
            .map(|(_, r)| r.center())
            .expect("missing dismiss button");

        for (pos, t) in [(enable_pos, 0.4), (dismiss_pos, 0.6)] {
            let _ = run_card(
                &mut app,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                t,
            );
            let _ = run_card(
                &mut app,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: false,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                t + 0.1,
            );
        }

        assert!(matches!(
            rx.try_recv(),
            Ok(Cmd::SetTelemetryDisableClaude(true))
        ));
        assert!(matches!(
            rx.try_recv(),
            Ok(Cmd::DismissTelemetryOfferClaude)
        ));
    }

    #[test]
    fn overview_shows_vscode_telemetry_offer_and_dispatches_cmds() {
        let (mut app, rx) = force_patch_test_app();
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let run_card = |app: &mut App, events: Vec<egui::Event>, time: f64| {
            let mut texts = Vec::new();
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(940.0, 400.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |root| {
                    egui::CentralPanel::default().show(root, |ui| {
                        telemetry_offer_card(app, ui);
                    });
                },
            );
            for shape in &out.shapes {
                if let egui::epaint::Shape::Text(text) = &shape.shape {
                    texts.push((text.galley.job.text.clone(), text.visual_bounding_rect()));
                }
            }
            out.textures_delta.clear();
            texts
        };

        app.status = Some(crate::ops::Status {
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
            paid_linux_direct_net: false,
            paid_direct_bypass: String::new(),
            telemetry_disable_claude: true,
            claude_telemetry_offer: false,
            telemetry_disable_vscode: false,
            vscode_telemetry_offer: true,
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_cli_warnings: Vec::new(),
            paid_restart_needed: Vec::new(),
            desktop_wsl_distro: None,
            relay_egress: None,
        });
        let _ = run_card(&mut app, Vec::new(), 0.2);
        let shown = run_card(&mut app, Vec::new(), 0.3);
        assert!(shown.iter().any(|(t, _)| t.contains("VS Code")));
        let enable_pos = shown
            .iter()
            .find(|(t, _)| t == "Отключить телеметрию")
            .map(|(_, r)| r.center())
            .expect("missing enable button");
        let dismiss_pos = shown
            .iter()
            .find(|(t, _)| t == "Не напоминать")
            .map(|(_, r)| r.center())
            .expect("missing dismiss button");

        for (pos, t) in [(enable_pos, 0.4), (dismiss_pos, 0.6)] {
            let _ = run_card(
                &mut app,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                t,
            );
            let _ = run_card(
                &mut app,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: false,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                t + 0.1,
            );
        }

        assert!(matches!(
            rx.try_recv(),
            Ok(Cmd::SetTelemetryDisableVscode(true))
        ));
        assert!(matches!(
            rx.try_recv(),
            Ok(Cmd::DismissTelemetryOfferVscode)
        ));
    }
}
