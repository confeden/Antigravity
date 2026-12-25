//! The desktop GUI.
//!
//! The settings window sends system actions to the `ops` worker and receives
//! status snapshots and log lines.

mod icon;
mod main_view;
mod paid_activation;
pub(crate) mod renderer;
pub(crate) mod report;
pub(crate) mod status;
#[cfg(debug_assertions)]
mod store_test;
mod theme;
mod widgets;
#[cfg(windows)]
mod web_extension;
#[cfg(windows)]
mod windows_controls;
mod update_controls;

use eframe::egui;
use std::sync::mpsc::{channel, Receiver};

use crate::gate;
use crate::ops::{self, Cmd, Event, Level, Status, Worker};
use crate::settings::Settings;
use crate::update::{self, ReleaseInfo};

pub const TELEGRAM_GROUP_URL: &str = "https://t.me/nova_txt";
pub const TELEGRAM_KEYS_URL: &str = "https://t.me/nova_txt/69864";
pub const DONATE_URL: &str = "https://nova.gratis/donate/";

const WIN_W: f32 = 940.0;
const WIN_H: f32 = 650.0;

/// How many log lines are kept. The window can stay open for days; an unbounded
/// Vec of every line a re-patch loop produced is a slow leak.
const LOG_LIMIT: usize = 400;

enum Screen {
    Main,
    Deactivated,
}

pub struct App {
    screen: Screen,
    paid_activation: paid_activation::PaidActivation,
    #[cfg(debug_assertions)]
    store_test: Option<store_test::Activation>,
    /// Raised when a newer release is available.
    update: Option<ReleaseInfo>,
    update_watcher: update::UpdateWatcher,
    update_rx: Receiver<update::UpdateEvent>,
    update_status: update::CheckStatus,
    last_update_error: Option<String>,
    app_update: update_controls::Update,
    #[cfg(windows)]
    startup: windows_controls::Startup,

    worker: Worker,
    events: Receiver<Event>,
    status: Option<Status>,

    /// What the gate watcher last found: the client's own region-400s, and the
    /// relay's record of what it did about them.
    gate: gate::View,
    /// When that arrived. The watcher sends an age measured at its own tick and
    /// then stays quiet while nothing changes (waking the UI three times a
    /// minute to redraw the same line is not worth it), so the window ages its
    /// copy itself from here.
    gate_at: std::time::Instant,
    gate_rx: Receiver<gate::Signal>,
    log: Vec<(Level, String)>,
    /// Ctrl+A over the journal. Our own, because egui's label selection is per
    /// galley and the journal is one label per line.
    log_all_selected: bool,
    busy: Option<String>,
    main_view: main_view::ViewState,

    own_proxy_input: String,
    custom_dns_input: String,
    paid_direct_bypass_input: String,
    group_key_input: String,
    /// The provider list as the window is drawing it right now.
    ///
    /// Kept beside the worker's snapshot so a drag can reorder it on the spot.
    /// Waiting for the round trip — save, re-read, push a new status — makes the
    /// row snap back under the pointer and the drag feel broken, which is
    /// exactly what it looked like.
    providers_local: Vec<crate::ops::ProviderRow>,
    /// True between picking a row up and the worker acknowledging the new order.
    providers_reordering: bool,
    /// When «Добавить анлокер в исключения VPN» last copied the path: the
    /// button says so for a few seconds.
    vpn_path_copied: Option<std::time::Instant>,
    path_dialog: Option<String>,
    path_dialog_error: Option<String>,
    /// The report file the button last wrote, and when — for as long as the
    /// card keeps telling the user where it is. Longer than a toast on purpose:
    /// this is an instruction to go and attach a file, not an acknowledgement.
    report_saved: Option<(std::time::Instant, std::path::PathBuf)>,
    /// Set instead when there was nowhere to write it and the text went to the
    /// clipboard alone.
    report_clipboard_at: Option<std::time::Instant>,
    /// Last time running PAID processes were checked for missing proxy env.
    last_paid_restart_check: Option<std::time::Instant>,
    /// Frames drawn so far, up to the few it takes to call the renderer proven
    /// (`renderer::confirm`).
    frames: u8,
    theme: crate::settings::ThemeMode,
    paid_system_route: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    paid_linux_direct_net: bool,
    telemetry_disable_claude: bool,
    telemetry_disable_vscode: bool,
    last_icon_dark: Option<bool>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply(&cc.egui_ctx);
        if let Some(rs) = cc.wgpu_render_state.as_ref() {
            renderer::watch_device(&rs.device);
        }

        let (up_tx, update_rx) = channel();
        let up_ctx = cc.egui_ctx.clone();
        let update_watcher = update::spawn_watch_events(up_tx, Box::new(move || up_ctx.request_repaint()));

        // The worker wakes the UI itself: egui sleeps until something asks it to
        // repaint, so an event that only lands in a channel is an event the user
        // never sees.
        let (ev_tx, events) = channel();
        let ctx = cc.egui_ctx.clone();
        let worker = ops::spawn(ev_tx, Box::new(move || ctx.request_repaint()));

        // Its own thread and its own channel rather than a command on the
        // worker's queue: the worker can be minutes deep in a patch run, and
        // "is Antigravity hitting the gate right now" is exactly the question
        // that must still answer while it is.
        let (gate_tx, gate_rx) = channel();
        let gate_ctx = cc.egui_ctx.clone();
        gate::spawn_watch(gate_tx, Box::new(move || gate_ctx.request_repaint()));

        // Read once, only to pre-fill the two fields. The worker owns the file
        // from here on — two writers each saving the whole thing meant whichever
        // saved last silently reverted the other.
        let settings = Settings::load();
        theme::set_preference(&cc.egui_ctx, settings.theme);
        #[cfg(windows)]
        let _ = std::thread::Builder::new()
            .name("web-host-sync".into())
            .spawn(crate::browser_web::refresh_registered_host);
        Self {
            screen: Screen::Main,
            #[cfg(debug_assertions)]
            store_test: store_test::Activation::from_env(),
            paid_activation: paid_activation::PaidActivation::new(),
            update: None,
            update_watcher,
            update_rx,
            update_status: update::CheckStatus::Checking,
            last_update_error: None,
            app_update: update_controls::Update::default(),
            #[cfg(windows)]
            startup: windows_controls::Startup::default(),
            worker,
            events,
            status: None,
            gate: gate::View::default(),
            gate_at: std::time::Instant::now(),
            gate_rx,
            log: Vec::new(),
            log_all_selected: false,
            busy: None,
            main_view: main_view::ViewState::default(),
            own_proxy_input: settings.own_proxy.clone(),
            custom_dns_input: settings.custom_dns.clone(),
            paid_direct_bypass_input: settings.paid_direct_bypass.clone(),
            // The saved code stays in the field across restarts and updates,
            // where it can be seen and replaced.
            group_key_input: settings.group_key.clone(),
            providers_local: Vec::new(),
            providers_reordering: false,
            vpn_path_copied: None,
            path_dialog: None,
            path_dialog_error: None,
            report_saved: None,
            report_clipboard_at: None,
            last_paid_restart_check: None,
            frames: 0,
            theme: settings.theme,
            paid_system_route: settings.paid_system_route,
            paid_linux_direct_net: settings.paid_linux_direct_net,
            telemetry_disable_claude: settings.telemetry_disable_claude,
            telemetry_disable_vscode: settings.telemetry_disable_vscode,
            last_icon_dark: None,
        }
    }

    fn is_busy(&self) -> bool {
        #[cfg(windows)]
        if self.startup.applying() || self.main_view.web.busy() {
            return true;
        }
        if self.paid_activation.busy() {
            return true;
        }
        self.busy.is_some()
    }

    /// Re-launches this exe elevated and closes the current window.
    ///
    /// The privileged half cannot be acquired in place — elevation is per
    /// process on Windows and eframe owns the message loop — so the only honest
    /// button is one that starts again. If the user dismisses the UAC prompt
    /// nothing happens and the window stays as it was.
    fn request_elevation(&self) {
        #[cfg(target_os = "windows")]
        {
            let elevated = if update::started_after_install() {
                crate::utils::relaunch_elevated_with(update::UPDATED_FLAG)
            } else {
                crate::utils::relaunch_elevated()
            };
            if elevated {
                std::process::exit(0);
            }
        }
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.update_rx.try_recv() {
            self.update = ev.release;
            match &ev.status {
                update::CheckStatus::Failed(msg) => {
                    if self.last_update_error.as_deref() != Some(msg.as_str()) {
                        self.last_update_error = Some(msg.clone());
                        if self.log.len() >= LOG_LIMIT {
                            self.log.remove(0);
                        }
                        self.log
                            .push((Level::Warn, format!("Проверка обновлений: {msg}")));
                    }
                }
                update::CheckStatus::UpToDate | update::CheckStatus::Available(_) => {
                    self.last_update_error = None;
                }
                update::CheckStatus::Checking => {}
            }
            self.update_status = ev.status;
        }
        while let Ok(signal) = self.gate_rx.try_recv() {
            match signal {
                gate::Signal::Gate(view) => {
                    self.gate = view;
                    self.gate_at = std::time::Instant::now();
                }
                // The watcher decides *when* it is worth re-measuring; the
                // worker is the only thing that may take the measurement, so the
                // request passes through here rather than going around it.
                gate::Signal::MeasureVpn => self.worker.send(Cmd::RemeasureVpn),
                gate::Signal::ProxyLog(entries) => {
                    for (level, line) in entries {
                        if self.log.last().is_some_and(|(_, prev)| prev == &line) {
                            continue;
                        }
                        if self.log.len() >= LOG_LIMIT {
                            self.log.remove(0);
                        }
                        self.log.push((level, line));
                    }
                }
            }
        }
        while let Ok(ev) = self.events.try_recv() {
            match ev {
                Event::Log(level, line) => {
                    if self.log.len() >= LOG_LIMIT {
                        self.log.remove(0);
                    }
                    self.log.push((level, line));
                }
                Event::Status(status) => {
                    // The field is only refilled when the user is not mid-typing,
                    // otherwise a status push landing between keystrokes would
                    // overwrite what they are entering.
                    if self.custom_dns_input.is_empty() && !status.custom_dns_text.is_empty() {
                        self.custom_dns_input = status.custom_dns_text.clone();
                    }
                    self.paid_linux_direct_net = status.paid_linux_direct_net;
                    self.telemetry_disable_claude = status.telemetry_disable_claude;
                    self.telemetry_disable_vscode = status.telemetry_disable_vscode;
                    if self.paid_direct_bypass_input.is_empty()
                        && !status.paid_direct_bypass.is_empty()
                    {
                        self.paid_direct_bypass_input = status.paid_direct_bypass.clone();
                    }
                    // A snapshot that arrives mid-drag must not overwrite the
                    // order under the pointer; the worker's copy is adopted
                    // again as soon as the drag is over.
                    if !self.providers_reordering {
                        self.providers_local = status.providers.clone();
                    }
                    self.status = Some(*status);
                }
                Event::Busy(what) => self.busy = what,
                Event::ProxySaved(cap, result) => self.main_view.proxy_saved(cap, result),
                Event::CustomDnsSaved(result) => self.main_view.custom_dns_saved(result),
                Event::PaidDirectBypassSaved(result) => {
                    self.main_view.paid_direct_bypass_saved(result);
                }
                Event::PaidRestartNeeded(list) => {
                    if let Some(status) = &mut self.status {
                        status.paid_restart_needed = list;
                    }
                }
                Event::PatchLocked { path, label } => {
                    self.main_view.prompt_force_patch(path, label);
                }
                Event::Deactivated => {
                    self.busy = None;
                    self.screen = Screen::Deactivated;
                }
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // By the third pass two frames have been presented, which is where a
        // renderer that was going to fail at the swap chain has failed. egui
        // would otherwise sleep after the first one, so it is asked for more.
        if self.frames < 3 {
            if self.frames == 1 {
                renderer::dev_break_frame();
            }
            self.frames += 1;
            ui.ctx().request_repaint();
        } else if self.frames == 3 {
            self.frames += 1;
            renderer::confirm();
        }
        self.drain_events();

        let dark = ui.visuals().dark_mode;
        if self.last_icon_dark != Some(dark) {
            self.last_icon_dark = Some(dark);
            if let Some(ico) = icon::window_icon_for_theme(dark) {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Icon(Some(
                    std::sync::Arc::new(ico),
                )));
            }
        }

        match self.screen {
            Screen::Main => {
                #[cfg(windows)]
                self.startup.tick();
                {
                    self.paid_activation.tick(ui.ctx());
                    for line in self.paid_activation.take_logs() {
                        if self.log.len() >= LOG_LIMIT {
                            self.log.remove(0);
                        }
                        self.log.push((Level::Warn, line));
                    }
                }
                #[cfg(windows)]
                {
                    if self.paid_activation.take_applied() {
                        self.last_paid_restart_check = None;
                        self.main_view.web.invalidate();
                        self.worker.send(Cmd::RefreshSystem);
                    }
                    let should_poll_restart = crate::paid::enabled()
                        || self
                            .status
                            .as_ref()
                            .is_some_and(|s| !s.paid_restart_needed.is_empty());
                    if should_poll_restart {
                        let due = self.last_paid_restart_check.is_none_or(|at| {
                            at.elapsed() >= std::time::Duration::from_secs(2)
                        });
                        if due {
                            self.last_paid_restart_check = Some(std::time::Instant::now());
                            self.worker.send(Cmd::RefreshPaidRestart);
                        }
                        ui.ctx()
                            .request_repaint_after(std::time::Duration::from_secs(2));
                    }
                }
                #[cfg(debug_assertions)]
                if let Some(activation) = &mut self.store_test {
                    activation.tick(ui.ctx());
                }
                main_view::view(self, ui);
                main_view::path_dialog(self, &ui.ctx().clone());
                #[cfg(windows)]
                {
                    self.paid_activation.dialog(ui.ctx());
                }
                update_controls::update_dialog(self, ui.ctx());
            }
            Screen::Deactivated => {
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.heading("Анлокер полностью деактивирован");
                    ui.label("Патчи, обход ошибки 400 и фоновые службы удалены.");
                    if ui.button("Закрыть").clicked() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            }
        }
    }
}

/// Opens the window. Returns only when the user closes it.
///
/// Renderers are tried down `renderer::CHAIN` — on Windows DirectX 12, then
/// DirectX 12 on the software rasteriser, then OpenGL — starting from whatever
/// the last start on this machine learned (`renderer::first`). An error moves
/// to the next one in this process; a panic or a crash inside a driver moves to
/// it on the next start (see `renderer`). Falling back costs nothing at runtime
/// and is the difference between "it starts on other PCs" and a support thread.
pub fn run() -> Result<(), String> {
    crate::portable_log::init();
    fn options(kind: renderer::Kind) -> eframe::NativeOptions {
        eframe::NativeOptions {
            viewport: {
                let mut vp = egui::ViewportBuilder::default()
                    .with_inner_size([WIN_W, WIN_H])
                    // Width is fixed: the layout is built for one width, and
                    // only the height is the user's to change.
                    .with_min_inner_size([WIN_W, 570.0])
                    .with_max_inner_size([WIN_W, 4000.0])
                    .with_maximize_button(false)
                    .with_title(title());
                // On macOS eframe sets NSApp.applicationIconImage from this
                // runtime icon, overriding the bundle's AppIcon.icns; it needs
                // the 856 pt-grid artwork. Elsewhere the exe resource covers
                // Explorer and the taskbar, and this puts the same picture in
                // the title bar and Alt-Tab.
                #[cfg(target_os = "macos")]
                let runtime_icon = icon::macos_icon();
                #[cfg(not(target_os = "macos"))]
                let runtime_icon = icon::window_icon();
                if let Some(ico) = runtime_icon {
                    vp = vp.with_icon(ico);
                }
                vp
            },
            renderer: kind.renderer(),
            wgpu_options: kind.wgpu_options(),
            ..Default::default()
        }
    }

    renderer::install();
    let mut failures: Vec<String> = Vec::new();
    let mut kind = Some(renderer::first());
    while let Some(k) = kind {
        renderer::attempting(k);
        match eframe::run_native(
            &title(),
            options(k),
            Box::new(|cc| Ok(Box::new(App::new(cc)))),
        ) {
            Ok(()) => return Ok(()),
            // No display to open a window on at all: no X server or Wayland
            // compositor, or one this user may not use (`sudo` — "Authorization
            // required"). Not a renderer's failure, so the next one would fail
            // the same way, and winit would refuse it anyway: an event loop
            // cannot be created twice in one process ("EventLoop can't be
            // recreated", which is all the second attempt used to report).
            Err(e @ eframe::Error::WinitEventLoop(_)) => {
                renderer::forget();
                return Err(format!(
                    "нет доступа к графическому дисплею: {}",
                    without_source_location(&e.to_string())
                ));
            }
            Err(e) => failures.push(format!("{}: {e}", k.label())),
        }
        kind = k.next();
    }
    // Nothing opened, and every renderer said why rather than crashing: that
    // says more about this start (a session with no desktop) than about the
    // machine, so the next start gets the whole chain again.
    renderer::forget();
    Err(format!("не удалось открыть окно ({})", failures.join("; ")))
}

/// winit's `os error at <file>.rs:<line>: <what>` is for its own developers;
/// the user gets `<what>`.
fn without_source_location(msg: &str) -> &str {
    msg.find(".rs:")
        .and_then(|i| msg[i..].find(": ").map(|j| &msg[i + j + 2..]))
        .unwrap_or(msg)
}

fn title() -> String {
    format!("{} {}", crate::APP_NAME, update::current_version())
}

#[cfg(test)]
mod tests {
    use super::without_source_location;

    #[test]
    fn a_winit_error_loses_the_build_machine_path_and_keeps_what_happened() {
        assert_eq!(
            without_source_location(
                "os error at /cargo/registry/src/index.crates.io-1949cf8c6b5b557f/winit-0.30.13/src/platform_impl/linux/mod.rs:788: Failed to open connection to X server"
            ),
            "Failed to open connection to X server"
        );
        assert_eq!(without_source_location("no display"), "no display");
    }
}
