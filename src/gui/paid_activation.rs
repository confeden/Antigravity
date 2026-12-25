//! Storefront pairing and explicit PAID routing changes.

use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui;

use crate::paid::{connection_note, DeviceError};
#[cfg(windows)]
use crate::paid::PaidApp;

const STOREFRONT_BASE_URL: &str = "https://nova.gratis/store/";
const STOREFRONT_EXTEND_URL: &str = "https://nova.gratis/store/#extend=1";
const STATUS_CHECK_EVERY: Duration = Duration::from_secs(240 * 60);
const DEVICE_USAGE_CHECK_EVERY: Duration = Duration::from_secs(20);
const AWAITING_ISSUE_CHECK_EVERY: Duration = Duration::from_secs(3);
const AWAITING_ISSUE_WINDOW: Duration = Duration::from_secs(15 * 60);
const POST_ENABLE_TIMER_CHECK_DELAY: Duration = Duration::from_secs(15);
const FOCUS_RECHECK_COOLDOWN: Duration = Duration::from_secs(5);

fn storefront_url_with_code(code: &str) -> String {
    format!("{STOREFRONT_BASE_URL}#code={code}")
}

fn should_rotate_device(
    reason: Option<crate::paid::LicenseReason>,
    has_device: bool,
    file_exists: bool,
) -> bool {
    reason == Some(crate::paid::LicenseReason::AuthorizationRequired)
        || (!has_device && file_exists)
}

fn registration_note(open_store: bool) -> &'static str {
    if open_store {
        "Витрина открыта в браузере."
    } else {
        "Устройство зарегистрировано."
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Clone, Copy)]
enum Action {
    Register,
    ConnectPin,
    IssuePin,
    Check,
    #[cfg(windows)]
    Inspect,
    #[cfg(windows)]
    Apply,
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WebTransition {
    Keep,
    EnablePaid,
    DisablePaid,
}

#[cfg(windows)]
#[derive(Clone)]
struct Transition {
    desired: Vec<PaidApp>,
    inspect_apps: Vec<PaidApp>,
    enable_mode: bool,
    web: WebTransition,
}

#[cfg(windows)]
fn merge_warnings(first: Option<String>, second: Option<String>) -> Option<String> {
    match (first, second) {
        (Some(a), Some(b)) => Some(format!("{a}\n{b}")),
        (a, b) => a.or(b),
    }
}

#[cfg(windows)]
fn execute_apply(
    apply_apps: &[PaidApp],
    web: WebTransition,
    had_new_apps: bool,
    run_apps: impl FnOnce(&[PaidApp]) -> Result<Option<String>, String>,
    enable_web_full: impl FnOnce() -> Result<(), String>,
    enable_web_verified: impl FnOnce() -> Result<(), String>,
    disable_web: impl FnOnce() -> Result<(), String>,
) -> Result<Option<String>, String> {
    match web {
        WebTransition::EnablePaid if apply_apps.is_empty() => {
            enable_web_full()?;
            Ok(None)
        }
        WebTransition::EnablePaid => {
            let desktop_warning = run_apps(apply_apps)?;
            let web_result = if had_new_apps {
                enable_web_verified()
            } else {
                enable_web_full()
            };
            let web_warning = web_result
                .err()
                .map(|err| format!("Расширение в браузере: {err}"));
            Ok(merge_warnings(desktop_warning, web_warning))
        }
        WebTransition::DisablePaid => {
            let desktop_warning = run_apps(apply_apps)?;
            let web_warning = disable_web()
                .err()
                .map(|err| format!("Расширение в браузере: {err}"));
            Ok(merge_warnings(desktop_warning, web_warning))
        }
        WebTransition::Keep => run_apps(apply_apps),
    }
}

enum ResultValue {
    Registered,
    Connected(crate::paid::Device, crate::paid::License),
    ConnectCode(crate::paid::ConnectCode),
    License(crate::paid::License),
    #[cfg(windows)]
    Inspected(Vec<&'static str>),
    #[cfg(windows)]
    Applied(Option<String>),
}

#[derive(Default)]
pub(super) struct PaidActivation {
    device: Option<crate::paid::Device>,
    license: crate::paid::License,
    pending: Option<(Action, Receiver<Result<ResultValue, DeviceError>>)>,
    #[cfg(windows)]
    pending_transition: Option<Transition>,
    #[cfg(windows)]
    confirm: Option<(Transition, Vec<&'static str>)>,
    next_check: Option<Instant>,
    last_check: Option<Instant>,
    was_focused: bool,
    checked_once: bool,
    awaiting_issue_until: Option<Instant>,
    open_store_after_register: bool,
    pin_input: String,
    pending_pin: Option<String>,
    pin_note: Option<(bool, String)>,
    device_popup_open: bool,
    issued_pin: Option<Result<crate::paid::ConnectCode, String>>,
    note: Option<String>,
    gateway_note: Option<String>,
    pending_logs: Vec<String>,
    #[cfg(windows)]
    applied: bool,
}

impl PaidActivation {
    pub(super) fn new() -> Self {
        if !crate::paid::Device::exists() {
            if crate::paid::has_saved_license() {
                return Self {
                    note: Some(crate::paid::AUTHORIZATION_REQUIRED.into()),
                    ..Self::default()
                };
            }
            return Self::default();
        }
        match crate::paid::Device::load() {
            Ok(device) => {
                let mut license = crate::paid::License::default();
                if let Some(cache) = crate::paid::load_license_cache(&device.code) {
                    license = cache.license();
                }
                Self {
                    device: Some(device),
                    license,
                    next_check: Some(Instant::now()),
                    ..Self::default()
                }
            }
            Err(error) => Self {
                note: Some(crate::paid::AUTHORIZATION_REQUIRED.into()),
                pending_logs: vec![error],
                ..Self::default()
            },
        }
    }

    pub(super) fn busy(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|(action, _)| !matches!(action, Action::Check))
    }

    pub(super) fn eligible(&self) -> bool {
        self.license.eligible
    }

    pub(super) fn checked_once(&self) -> bool {
        self.checked_once
    }

    pub(super) fn has_device(&self) -> bool {
        self.device.is_some()
    }

    pub(super) fn license_started(&self) -> bool {
        self.license.started
    }

    pub(super) fn expires_at(&self) -> Option<u64> {
        self.license.expires_at
    }

    fn waiting_for_expiry(&self) -> bool {
        #[cfg(windows)]
        let active =
            crate::paid::enabled() || crate::browser_web::mode() == crate::browser_web::Mode::Paid;
        #[cfg(not(windows))]
        let active = crate::paid::enabled();
        self.license.expires_at.is_none()
            && (!self.checked_once || self.license.eligible)
            && active
    }

    fn status_check_interval(&self) -> Duration {
        if self.waiting_for_expiry() {
            POST_ENABLE_TIMER_CHECK_DELAY
        } else if (self.license.eligible && self.license.device_usage.is_some())
            || self.license.reason == Some(crate::paid::LicenseReason::DeviceLimit)
        {
            DEVICE_USAGE_CHECK_EVERY
        } else {
            STATUS_CHECK_EVERY
        }
    }

    pub(super) fn reason(&self) -> Option<crate::paid::LicenseReason> {
        self.license.reason
    }

    #[cfg(all(test, windows))]
    pub(super) fn set_test_license(&mut self, license: crate::paid::License) {
        self.license = license;
    }

    pub(super) fn take_logs(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_logs)
    }

    pub(super) fn open_storefront(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        let rotate = should_rotate_device(
            self.license.reason,
            self.device.is_some(),
            crate::paid::Device::exists(),
        );
        let res = if rotate {
            crate::paid::Device::rotate()
        } else {
            crate::paid::Device::load_or_create()
        };
        match res {
            Ok(device) => {
                if rotate {
                    self.license = crate::paid::License::default();
                }
                self.device = Some(device);
                self.note = None;
                self.awaiting_issue_until = Some(Instant::now() + AWAITING_ISSUE_WINDOW);
                self.open_store_after_register = true;
                self.launch(Action::Register, ctx);
            }
            Err(error) => {
                self.pending_logs.push(error);
                self.note = Some(crate::paid::AUTHORIZATION_REQUIRED.into());
            }
        }
    }

    pub(super) fn progress_message(&self) -> Option<&str> {
        if let Some((action, _)) = &self.pending {
            match action {
                Action::Register => return Some("Открываем Витрину…"),
                Action::ConnectPin => return Some("Подключаем устройство к лицензии…"),
                Action::IssuePin => return Some("Получаем код подключения…"),
                #[cfg(windows)]
                Action::Inspect => return Some("Проверяем открытые IDE…"),
                #[cfg(windows)]
                Action::Apply => {
                    let enabling = self
                        .pending_transition
                        .as_ref()
                        .is_none_or(|t| t.enable_mode);
                    return Some(if enabling {
                        "Применяем маршрутизацию PAID…"
                    } else {
                        "Отключаем маршрутизацию PAID…"
                    });
                }
                Action::Check => {}
            }
        }
        None
    }

    pub(super) fn status_message(&self) -> Option<&str> {
        self.gateway_note.as_deref().or(self.note.as_deref())
    }

    #[cfg(windows)]
    pub(super) fn take_applied(&mut self) -> bool {
        std::mem::take(&mut self.applied)
    }

    #[cfg(windows)]
    pub(super) fn request_apps(&mut self, desired: Vec<PaidApp>, ctx: &egui::Context) {
        self.request_routes(desired, WebTransition::Keep, ctx);
    }

    #[cfg(windows)]
    fn request_routes(&mut self, desired: Vec<PaidApp>, web: WebTransition, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        self.note = None;
        let current = crate::paid::active_apps();
        let added: Vec<PaidApp> = desired
            .iter()
            .copied()
            .filter(|app| !current.contains(app))
            .collect();
        let removed: Vec<PaidApp> = current
            .iter()
            .copied()
            .filter(|app| !desired.contains(app))
            .collect();
        let (inspect_apps, enable_mode) = if !added.is_empty() {
            (added, true)
        } else if !removed.is_empty() {
            (removed, false)
        } else {
            (
                Vec::new(),
                !desired.is_empty() || web == WebTransition::EnablePaid,
            )
        };
        let skip_inspect = inspect_apps.is_empty();
        self.pending_transition = Some(Transition {
            desired,
            inspect_apps,
            enable_mode,
            web,
        });
        self.launch(
            if skip_inspect {
                Action::Apply
            } else {
                Action::Inspect
            },
            ctx,
        );
    }

    pub(super) fn connect_with_pin(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        self.pin_note = None;
        let pin = match crate::paid::normalize_connect_pin(&self.pin_input) {
            Ok(pin) => pin,
            Err(err) => {
                self.pin_note = Some((true, err));
                return;
            }
        };
        let rotate = should_rotate_device(
            self.license.reason,
            self.device.is_some(),
            crate::paid::Device::exists(),
        );
        let res = if rotate {
            crate::paid::Device::rotate()
        } else {
            crate::paid::Device::load_or_create()
        };
        match res {
            Ok(device) => {
                if rotate {
                    self.license = crate::paid::License::default();
                }
                self.device = Some(device);
                self.pending_pin = Some(pin);
                self.launch(Action::ConnectPin, ctx);
            }
            Err(error) => {
                self.pending_logs.push(error);
                self.pin_note = Some((true, crate::paid::AUTHORIZATION_REQUIRED.into()));
            }
        }
    }

    fn launch(&mut self, action: Action, ctx: &egui::Context) {
        let device = self.device.clone();
        let pin = self.pending_pin.take();
        #[cfg(windows)]
        let inspect_apps = self
            .pending_transition
            .as_ref()
            .map(|t| t.inspect_apps.clone())
            .unwrap_or_default();
        #[cfg(windows)]
        let apply_apps = self
            .pending_transition
            .as_ref()
            .map(|t| t.desired.clone())
            .unwrap_or_default();
        #[cfg(windows)]
        let web_transition = self
            .pending_transition
            .as_ref()
            .map_or(WebTransition::Keep, |t| t.web);
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        let thread = std::thread::Builder::new()
            .name("paid-activation".into())
            .spawn(move || {
                let result = match action {
                    #[cfg(windows)]
                    Action::Inspect => crate::paid_windows::running_for(&inspect_apps)
                        .map(ResultValue::Inspected)
                        .map_err(DeviceError::from),
                    #[cfg(windows)]
                    Action::Apply => {
                        let current_active = crate::paid::active_apps();
                        let had_new_apps = apply_apps
                            .iter()
                            .any(|app| app.include_in_bulk() && !current_active.contains(app));
                        execute_apply(
                            &apply_apps,
                            web_transition,
                            had_new_apps,
                            crate::paid_windows::transition_apps_with_report,
                            || crate::browser_web::set_mode(crate::browser_web::Mode::Paid),
                            crate::browser_web::enable_paid_verified,
                            crate::browser_web::disable_paid,
                        )
                        .map(ResultValue::Applied)
                        .map_err(DeviceError::from)
                    }
                    Action::Register => device
                        .ok_or_else(|| DeviceError::from("Сначала получите код устройства"))
                        .and_then(|device| device.register().map(|()| ResultValue::Registered)),
                    Action::ConnectPin => match (device, pin) {
                        (Some(device), Some(pin)) => device
                            .connect_with_pin(&pin)
                            .map(|license| ResultValue::Connected(device, license)),
                        _ => Err("Не удалось подготовить подключение".into()),
                    },
                    Action::Check => device
                        .ok_or_else(|| DeviceError::from(crate::paid::AUTHORIZATION_REQUIRED))
                        .and_then(|device| device.check().map(ResultValue::License)),
                    Action::IssuePin => device
                        .ok_or_else(|| DeviceError::from(crate::paid::AUTHORIZATION_REQUIRED))
                        .and_then(|device| device.issue_connect_code().map(ResultValue::ConnectCode)),
                };
                let _ = tx.send(result);
                ctx.request_repaint();
            });
        match thread {
            Ok(_) => self.pending = Some((action, rx)),
            Err(error) => {
                #[cfg(windows)]
                {
                    self.pending_transition = None;
                }
                if matches!(action, Action::IssuePin) {
                    self.issued_pin = Some(Err("Не удалось запросить код подключения".into()));
                    self.pending_logs.push(error.to_string());
                } else {
                    self.note = Some(error.to_string());
                }
            }
        }
    }

    pub(super) fn tick(&mut self, ctx: &egui::Context) {
        if let Some((action, rx)) = &self.pending {
            let action = *action;
            let result = match rx.try_recv() {
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => Err("Операция прервалась".into()),
                Ok(result) => result,
            };
            self.pending = None;
            let now = Instant::now();
            match result {
                Ok(ResultValue::License(license)) => {
                    self.gateway_note = None;
                    if license.device_usage != self.license.device_usage || !license.eligible {
                        self.issued_pin = None;
                        self.device_popup_open = false;
                    }
                    self.license = license;
                    self.checked_once = true;
                    self.last_check = Some(now);
                    if let Some(device) = &self.device {
                        let _ = crate::paid::save_license_cache(&crate::paid::LicenseCache {
                            device_code: device.code.clone(),
                            checked_at: now_unix(),
                            eligible: license.eligible,
                            started: license.started,
                            expires_at: license.expires_at,
                            reason: license.reason,
                            device_usage: license.device_usage,
                        });
                    }
                    if license.eligible {
                        self.awaiting_issue_until = None;
                        self.next_check = Some(now + self.status_check_interval());
                    } else if self.awaiting_issue_until.is_some_and(|until| until > now) {
                        self.next_check = Some(now + AWAITING_ISSUE_CHECK_EVERY);
                    } else {
                        self.awaiting_issue_until = None;
                        self.next_check = Some(now + STATUS_CHECK_EVERY);
                    }
                }
                Ok(ResultValue::ConnectCode(pin)) => {
                    self.issued_pin = Some(Ok(pin));
                }
                Ok(ResultValue::Registered) => {
                    self.gateway_note = None;
                    let open_store = std::mem::take(&mut self.open_store_after_register);
                    self.note = self.device.as_ref().map(|device| {
                        let _ = crate::utils::set_clipboard_text(&device.code);
                        if open_store {
                            crate::utils::open_url_as_user(&storefront_url_with_code(&device.code));
                        }
                        registration_note(open_store).to_string()
                    });
                    self.next_check = Some(now + Duration::from_secs(2));
                }
                Ok(ResultValue::Connected(device, license)) => {
                    let _ = crate::paid::save_license_cache(&crate::paid::LicenseCache {
                        device_code: device.code.clone(),
                        checked_at: now_unix(),
                        eligible: license.eligible,
                        started: license.started,
                        expires_at: license.expires_at,
                        reason: license.reason,
                        device_usage: license.device_usage,
                    });
                    self.device = Some(device);
                    self.license = license;
                    self.checked_once = true;
                    self.last_check = Some(now);
                    self.awaiting_issue_until = None;
                    self.next_check = Some(now + self.status_check_interval());
                    self.pin_input.clear();
                    self.pin_note = Some((false, "Устройство подключено к лицензии PAID.".into()));
                    self.note = None;
                }
                #[cfg(windows)]
                Ok(ResultValue::Inspected(running)) => {
                    if running.is_empty() {
                        self.launch(Action::Apply, ctx);
                        return;
                    }
                    if let Some(transition) = self.pending_transition.take() {
                        self.confirm = Some((transition, running));
                    }
                }
                #[cfg(windows)]
                Ok(ResultValue::Applied(warning)) => {
                    self.pending_transition = None;
                    if let Some(msg) = &warning {
                        crate::portable_log::write("paid-ui", msg);
                        self.pending_logs.push(msg.clone());
                    }
                    self.note = warning;
                    self.applied = true;
                    if self.waiting_for_expiry() {
                        self.next_check = Some(now + POST_ENABLE_TIMER_CHECK_DELAY);
                    }
                }
                Err(DeviceError::Unreachable) => match action {
                    Action::Check => {
                        self.last_check = Some(now);
                        self.next_check = Some(now + self.status_check_interval());
                        self.gateway_note.get_or_insert_with(connection_note);
                    }
                    Action::Register => {
                        self.open_store_after_register = false;
                        self.gateway_note.get_or_insert_with(connection_note);
                    }
                    Action::ConnectPin => self.pin_note = Some((true, connection_note())),
                    Action::IssuePin => {
                        self.issued_pin = Some(Err(connection_note()));
                        self.next_check = Some(now);
                    }
                    #[cfg(windows)]
                    Action::Inspect | Action::Apply => unreachable!(),
                },
                Err(DeviceError::Other(error)) if matches!(action, Action::Check) => {
                    self.gateway_note = None;
                    self.last_check = Some(now);
                    self.next_check = Some(now + self.status_check_interval());
                    crate::dns_forwarder::log_proxy(&format!(
                        "Проверка срока лицензии PAID не удалась: {error}"
                    ));
                    crate::portable_log::write(
                        "paid-ui",
                        &format!("Проверка срока лицензии PAID не удалась: {error}"),
                    );
                    self.pending_logs
                        .push(format!("Проверка срока лицензии PAID: {error}"));
                }
                Err(DeviceError::Other(error)) if matches!(action, Action::IssuePin) => {
                    self.issued_pin = Some(Err(error));
                    self.next_check = Some(now);
                }
                Err(DeviceError::Other(error)) => {
                    if matches!(action, Action::Register) {
                        self.open_store_after_register = false;
                    }
                    #[cfg(windows)]
                    {
                        if matches!(action, Action::Inspect | Action::Apply) {
                            self.pending_transition = None;
                        }
                        if matches!(action, Action::Apply) {
                            self.next_check = Some(now);
                        }
                    }
                    crate::portable_log::write("paid-ui", &error);
                    self.pending_logs.push(error.clone());
                    if matches!(action, Action::ConnectPin) {
                        self.pin_note = Some((true, error));
                    } else {
                        self.gateway_note = None;
                        self.note = Some(error);
                    }
                }
            }
        }
        let focused = ctx.input(|input| input.focused);
        let regained = focused && !self.was_focused;
        self.was_focused = focused;
        let now = Instant::now();
        let awaiting = self.awaiting_issue_until.is_some_and(|until| until > now);
        #[cfg(windows)]
        if self.confirm.is_some() {
            return;
        }
        if self.device.is_some()
            && self.pending.is_none()
            && (focused || awaiting || self.waiting_for_expiry()
                || (self.license.eligible && self.license.device_usage.is_some()))
        {
            let should_check = if regained && awaiting {
                true
            } else if regained {
                self.last_check
                    .is_none_or(|t| now.duration_since(t) >= FOCUS_RECHECK_COOLDOWN)
            } else {
                self.next_check.is_none_or(|until| until <= now)
            };
            if should_check {
                self.launch(Action::Check, ctx);
            } else if let Some(next) = self.next_check {
                ctx.request_repaint_after(next.saturating_duration_since(now));
            }
        }
    }

    pub(super) fn dismiss_device_popup(&mut self) {
        self.device_popup_open = false;
    }

    pub(super) fn view_device_usage(&mut self, ui: &mut egui::Ui) {
        let Some(usage) = self.license.device_usage.filter(|_| self.license.eligible) else {
            return;
        };
        let colors = crate::gui::theme::palette(ui);
        ui.label(
            egui::RichText::new(format!(
                "Подключено {}/{} устройств",
                usage.active_devices, usage.device_capacity,
            ))
            .color(colors.ok),
        );
        let may_issue = usage.primary_device || usage.active_devices == 1;
        let can_issue = may_issue && usage.active_devices < usage.device_capacity;
        let expand = usage.device_capacity == 1 || (may_issue && !can_issue);
        let label = if expand {
            "Расширить лицензию"
        } else {
            "Подключить устройство"
        };
        let button = ui.add(
            egui::Button::new("")
                .small()
                .fill(colors.soft)
                .stroke(egui::Stroke::new(1.0, colors.ok))
                .min_size(egui::vec2(22.0, 24.0)),
        );
        button.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
        let painter = ui.painter();
        let center = button.rect.center();
        let plus = egui::Stroke::new(1.5, colors.ok);
        painter.hline((center.x - 4.0)..=(center.x + 4.0), center.y, plus);
        painter.vline(center.x, (center.y - 4.0)..=(center.y + 4.0), plus);
        let inner = (button.rect.left() + 4.0)..=(button.rect.right() - 4.0);
        painter.hline(
            inner.clone(),
            button.rect.top() + 2.0,
            egui::Stroke::new(1.0, colors.card),
        );
        painter.hline(
            inner,
            button.rect.bottom() - 2.0,
            egui::Stroke::new(1.0, colors.ok.gamma_multiply(0.35)),
        );
        let button = button
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(label);
        if button.clicked() {
            if expand {
                crate::utils::open_url_as_user(STOREFRONT_EXTEND_URL);
                self.next_check = Some(Instant::now());
            } else {
                self.device_popup_open = !self.device_popup_open;
                if self.device_popup_open && can_issue && !self.busy() {
                    self.issued_pin = None;
                    self.launch(Action::IssuePin, ui.ctx());
                }
            }
        }
        egui::Popup::from_response(&button)
            .open_bool(&mut self.device_popup_open)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                ui.set_max_width(300.0);
                if !may_issue {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Получить код подключения можно на основном или единственном подключённом устройстве, либо в");
                        if ui.link("Витрине").clicked() {
                            crate::utils::open_url_as_user(STOREFRONT_BASE_URL);
                        }
                    });
                } else {
                    match &self.issued_pin {
                        Some(Ok(pin)) if pin.expires_at > now_unix() => {
                            ui.horizontal(|ui| {
                                ui.add(egui::Label::new(egui::RichText::new(&pin.code).monospace()).selectable(true));
                                if ui.button("Копировать").clicked() {
                                    ui.ctx().copy_text(pin.code.clone());
                                }
                            });
                            ui.label(
                                "Введите этот код в Настройках AI Unlocker на другом устройстве, \
                                 чтобы подключить его к вашей лицензии. Код сменяется в полночь по МСК.",
                            );
                        }
                        Some(Ok(_)) => { ui.label("Код истёк. Запросите новый код."); }
                        Some(Err(error)) => { ui.label(error); }
                        None if matches!(self.pending, Some((Action::IssuePin, _))) => {
                            ui.label("Получаем код подключения…");
                        }
                        None => { ui.label("Повторите запрос через несколько секунд."); }
                    }
                }
            });
    }

    #[cfg(windows)]
    pub(super) fn view_compact(
        &mut self,
        ui: &mut egui::Ui,
        found_paid_apps: &[PaidApp],
        web: &mut super::web_extension::Panel,
    ) {
        let selected = crate::paid::enabled();
        let web_paid = web.selected() == crate::browser_web::Mode::Paid;
        let idle = !self.busy() && !web.busy();
        ui.horizontal_wrapped(|ui| {
            if selected {
                if ui
                    .add_enabled(idle, egui::Button::new("Отключить PAID"))
                    .clicked()
                {
                    self.request_routes(Vec::new(), WebTransition::DisablePaid, ui.ctx());
                }
            } else if self.license.eligible
                && ui
                    .add_enabled(
                        idle,
                        egui::Button::new(
                            egui::RichText::new(if web_paid { "Включить PAID для приложений" } else { "Включить PAID" })
                                .color(egui::Color32::WHITE),
                        )
                        .fill(egui::Color32::from_rgb(28, 106, 63)),
                    )
                    .clicked()
            {
                let enable_web =
                    crate::browser_web::should_enable_paid_in_bulk(&crate::paid::active_apps());
                if found_paid_apps.is_empty() && !enable_web {
                    self.note = Some("Приложения для общей активации не найдены. Расширение для браузеров доступно на вкладке «Интеграция».".into());
                } else {
                    let web_transition = if enable_web {
                        WebTransition::EnablePaid
                    } else {
                        WebTransition::Keep
                    };
                    self.request_routes(found_paid_apps.to_vec(), web_transition, ui.ctx());
                }
            }
            if !selected && web_paid
                && ui.add_enabled(idle, egui::Button::new("Отключить PAID в браузерах")).clicked()
            {
                self.note = crate::browser_web::disable_paid().err();
                web.invalidate();
            }
            self.view_storefront(ui);
        });
    }

    pub(super) fn view_storefront(&mut self, ui: &mut egui::Ui) {
        if ui
            .add_enabled(!self.busy(), egui::Button::new("Открыть Витрину"))
            .clicked()
        {
            self.open_storefront(ui.ctx());
        }
    }

    pub(super) fn view_connect_pin(&mut self, ui: &mut egui::Ui) {
        let idle = !self.busy();
        let mut submitted = false;
        ui.horizontal(|ui| {
            let available = (ui.available_width() - 128.0).max(80.0);
            let field = egui::TextEdit::singleline(&mut self.pin_input)
                .hint_text("12345678")
                .desired_width(available)
                .margin(egui::Margin::symmetric(9, 7));
            let response = ui.add_enabled(idle, field);
            if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submitted = true;
            }
            if ui
                .add_enabled(idle, egui::Button::new("Подключить"))
                .clicked()
            {
                submitted = true;
            }
        });
        if submitted {
            self.connect_with_pin(ui.ctx());
        }
        let colors = crate::gui::theme::palette(ui);
        if matches!(self.pending, Some((Action::ConnectPin, _))) {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new("Подключаем устройство к лицензии…")
                    .size(12.5)
                    .color(colors.muted),
            );
        } else if let Some((is_err, msg)) = &self.pin_note {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(msg)
                    .size(12.5)
                    .color(if *is_err { colors.bad } else { colors.ok }),
            );
        }
    }

    #[cfg(windows)]
    pub(super) fn dialog(&mut self, ctx: &egui::Context) {
        let Some((transition, names)) = &self.confirm else {
            return;
        };
        let transition = transition.clone();
        let enable_mode = transition.enable_mode;
        let dialog = egui::Modal::new(egui::Id::new("paid-routing-confirmation")).show(ctx, |ui| {
            ui.set_max_width(430.0);
            let browser_running = crate::paid_windows::browsers::LEGACY
                .iter().any(|app| names.contains(&app.label()));
            let only_browsers = names.iter().all(|name| crate::paid_windows::browsers::LEGACY
                .iter().any(|app| app.label() == *name));
            ui.heading(if only_browsers {
                "Маршрут браузеров"
            } else if enable_mode {
                "Активировать лицензию PAID"
            } else {
                "Отключить маршрутизацию PAID"
            });
            let chatgpt_running = names.contains(&PaidApp::ChatGptDesktop.label());
            let cli_running = names.iter().any(|name| {
                matches!(*name, "Antigravity CLI" | "Claude Code" | "Codex CLI")
            });
            let only_cli = !names.is_empty()
                && names.iter().all(|name| {
                    matches!(*name, "Antigravity CLI" | "Claude Code" | "Codex CLI")
                });
            ui.label(if only_browsers {
                "AI Unlocker снимет прежние настройки для всех сайтов. Затем можно подключить расширение для нейросетей."
            } else if chatgpt_running {
                "Для переключения маршрута полностью закройте ChatGPT Desktop и Codex Desktop, включая значок в трее."
            } else if enable_mode {
                "Рекомендуется вручную закрыть следующие программы перед активацией:"
            } else if names.contains(&PaidApp::ClaudeDesktop.label()) {
                "Перед отключением PAID выйдите из Claude Desktop через значок в трее."
            } else {
                "Следующие приложения перестанут использовать серверы PAID."
            });
            for name in names {
                ui.label(*name);
            }
            if browser_running {
                ui.label("Вкладки останутся открыты. После снятия старых настроек перезапустите затронутые браузеры.");
            }
            if chatgpt_running && enable_mode {
                ui.label("После включения откройте «ChatGPT (PAID)» из меню «Пуск».");
            } else if chatgpt_running && names.contains(&PaidApp::ClaudeDesktop.label()) {
                ui.label("Перед отключением PAID также выйдите из Claude Desktop через значок в трее.");
            } else if enable_mode && !only_browsers {
                if cli_running {
                    ui.label("Для CLI после активации полностью закройте все окна терминала (Windows Terminal / PowerShell / cmd) и откройте заново — перезапуск в том же окне не подхватит настройки PAID.");
                }
                if !only_cli {
                    ui.label(if names.contains(&PaidApp::ClaudeDesktop.label()) {
                        "Выйдите из Claude через трей и снова откройте его из меню «Пуск»."
                    } else {
                        "Если IDE останется открытой, запустите её заново, чтобы применить настройки."
                    });
                }
            }
            ui.horizontal(|ui| {
                (
                    ui.button(if only_browsers {
                        "Снять прежние настройки"
                    } else if enable_mode {
                        "Продолжить активацию"
                    } else {
                        "Отключить PAID"
                    })
                    .clicked(),
                    ui.button("Отмена").clicked(),
                )
            })
            .inner
        });
        if dialog.inner.0 {
            self.confirm = None;
            self.pending_transition = Some(transition);
            self.launch(Action::Apply, ctx);
        } else if dialog.inner.1 || dialog.should_close() {
            self.confirm = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_gateway_shows_executable_path_without_journal_entries() {
        let ctx = egui::Context::default();
        let exe = std::env::current_exe().unwrap();
        let mut activation = PaidActivation::default();
        for action in [Action::Register, Action::Check, Action::Check] {
            let (tx, rx) = mpsc::channel();
            assert!(tx.send(Err(DeviceError::Unreachable)).is_ok());
            activation.pending = Some((action, rx));
            activation.tick(&ctx);

            let note = activation.status_message().unwrap();
            assert!(note.starts_with("Связь с серверами PAID не установлена."));
            assert!(note.lines().any(|line| line == exe.to_string_lossy().as_ref()));
            #[cfg(windows)]
            assert!(note.lines().any(|line| {
                line == crate::background::installed_exe().to_string_lossy().as_ref()
            }));
            assert!(note.contains("Системная маршрутизация для PAID"));
            assert!(activation.take_logs().is_empty());
        }

        let (tx, rx) = mpsc::channel();
        assert!(tx.send(Ok(ResultValue::License(crate::paid::License::default()))).is_ok());
        activation.pending = Some((Action::Check, rx));
        activation.tick(&ctx);
        assert!(activation.status_message().is_none());
    }

    #[test]
    fn registration_status_note_does_not_expose_device_code() {
        let code = "NH4JKVMNEK92";
        let device: crate::paid::Device =
            serde_json::from_str(&format!(r#"{{"code":"{code}","proof":"{}"}}"#, "0".repeat(64)))
                .unwrap();
        let (tx, rx) = mpsc::channel();
        tx.send(Ok(ResultValue::Registered)).unwrap();
        let mut activation = PaidActivation {
            device: Some(device),
            pending: Some((Action::Register, rx)),
            open_store_after_register: false,
            ..PaidActivation::default()
        };
        let ctx = egui::Context::default();
        activation.tick(&ctx);
        let note = activation.status_message().unwrap_or_default();
        assert!(!note.contains(code), "note must not show device code: {note}");
        assert_eq!(note, "Устройство зарегистрировано.");
        assert_eq!(registration_note(true), "Витрина открыта в браузере.");
        assert!(!registration_note(true).contains(code));
    }

    #[test]
    fn should_rotate_device_only_on_auth_required_or_unreadable_file() {
        use crate::paid::LicenseReason;
        assert!(should_rotate_device(Some(LicenseReason::AuthorizationRequired), true, true));
        assert!(should_rotate_device(None, false, true));
        assert!(!should_rotate_device(None, false, false));
        assert!(!should_rotate_device(None, true, true));
        assert!(!should_rotate_device(Some(LicenseReason::DeviceLimit), true, true));
        assert!(!should_rotate_device(Some(LicenseReason::Expired), true, true));
    }

    #[cfg(windows)]
    #[test]
    fn execute_apply_coordinates_desktop_and_extension_paid() {
        use std::cell::Cell;

        // 1. New desktop apps + EnablePaid uses verified fast path (no duplicate check).
        let full_called = Cell::new(false);
        let verified_called = Cell::new(false);
        let res = execute_apply(
            &[PaidApp::AntigravityDesktop],
            WebTransition::EnablePaid,
            true,
            |_| Ok(None),
            || {
                full_called.set(true);
                Ok(())
            },
            || {
                verified_called.set(true);
                Ok(())
            },
            || panic!("disable_web must not be called"),
        );
        assert_eq!(res, Ok(None));
        assert!(verified_called.get());
        assert!(!full_called.get());

        // 2. Failing desktop apps does NOT invoke web enable.
        let full_called = Cell::new(false);
        let verified_called = Cell::new(false);
        let res = execute_apply(
            &[PaidApp::AntigravityDesktop],
            WebTransition::EnablePaid,
            true,
            |_| Err("uac cancelled".into()),
            || {
                full_called.set(true);
                Ok(())
            },
            || {
                verified_called.set(true);
                Ok(())
            },
            || panic!("disable_web must not be called"),
        );
        assert_eq!(res, Err("uac cancelled".into()));
        assert!(!verified_called.get());
        assert!(!full_called.get());

        // 3. Empty desktop apps + EnablePaid calls enable_web_full without calling run_apps.
        let run_called = Cell::new(false);
        let full_called = Cell::new(false);
        let res = execute_apply(
            &[],
            WebTransition::EnablePaid,
            false,
            |_| {
                run_called.set(true);
                Ok(None)
            },
            || {
                full_called.set(true);
                Ok(())
            },
            || panic!("enable_web_verified must not be called"),
            || panic!("disable_web must not be called"),
        );
        assert_eq!(res, Ok(None));
        assert!(!run_called.get());
        assert!(full_called.get());

        // 4. Non-empty desktop apps with had_new_apps == false falls back to enable_web_full.
        let full_called = Cell::new(false);
        let verified_called = Cell::new(false);
        let res = execute_apply(
            &[PaidApp::AntigravityDesktop],
            WebTransition::EnablePaid,
            false,
            |_| Ok(None),
            || {
                full_called.set(true);
                Ok(())
            },
            || {
                verified_called.set(true);
                Ok(())
            },
            || panic!("disable_web must not be called"),
        );
        assert_eq!(res, Ok(None));
        assert!(!verified_called.get());
        assert!(full_called.get());

        // 5. Web error after desktop success merges into Ok(Some(warning)) preserving desktop warning.
        let res = execute_apply(
            &[PaidApp::AntigravityDesktop],
            WebTransition::EnablePaid,
            true,
            |_| Ok(Some("desktop warn".into())),
            || panic!("enable_web_full must not be called"),
            || Err("file locked".into()),
            || panic!("disable_web must not be called"),
        );
        assert_eq!(
            res,
            Ok(Some("desktop warn\nРасширение в браузере: file locked".into()))
        );
    }
}
