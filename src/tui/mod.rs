//! The terminal front end: the same switches as the window, for a machine that
//! cannot or should not open one — a server over SSH, a desktop whose graphics
//! driver draws nothing, a user who would rather type.
//!
//! Nothing here decides anything. The verdict on top is `gui::status` (the pure
//! function the window's card calls), every action is an `ops` command, the
//! report is `gui::report`. Only the drawing and the keys belong to this file,
//! so the two front ends cannot drift into saying different things.
//!
//! Where it runs (`main`): `--tui` anywhere; on Linux also any start with no
//! graphical session but a terminal (a server over SSH); on Windows also when no
//! renderer could open the window at all. On Windows the exe is a GUI-subsystem
//! program, which cmd and PowerShell do not wait for — sharing their console
//! would split every keystroke between the shell's prompt and this screen — so
//! it gets a console of its own, except over SSH where there is no desktop to
//! put one on (see `console`).

use std::io::Write as _;
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{
    self, Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers,
};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap,
};
use ratatui::{DefaultTerminal, Frame};

use crate::gate;
use crate::gui::status::{self, Action, Facts, Tone};
use crate::ops::{self, Cap, Cmd, Event, Level, State, Status, Worker};
use crate::update::{self, ReleaseInfo};

/// How many log lines are kept, as in the window.
const LOG_LIMIT: usize = 400;
/// Below this the layout cannot hold the card, the list and the journal.
const MIN_W: u16 = 50;
const MIN_H: u16 = 18;

/// `--tui` (or `tui`, any number of dashes) anywhere on the command line.
pub fn requested() -> bool {
    std::env::args()
        .skip(1)
        .any(|a| a.trim_start_matches('-').eq_ignore_ascii_case("tui"))
}

/// Linux: a terminal and nothing to draw a window into — a server over SSH.
#[cfg(target_os = "macos")]
pub fn only_terminal() -> bool {
    use std::io::IsTerminal;
    // No DISPLAY on a Mac: the window server is always there, unless this is
    // a shell reached over SSH.
    (std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_TTY").is_some())
        && std::io::stdin().is_terminal()
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn only_terminal() -> bool {
    use std::io::IsTerminal;
    std::env::var_os("DISPLAY").is_none()
        && std::env::var_os("WAYLAND_DISPLAY").is_none()
        && std::io::stdin().is_terminal()
}

/// Runs until the user quits. `note` is shown first in the journal — why the
/// window did not open, when that is why we are here.
pub fn run(note: Option<String>) -> Result<(), String> {
    #[cfg(windows)]
    {
        console::open()?;
        // A console this process opened closes with it, and the panic text with
        // it. Replaces the window's hook too, if the window was tried first: its
        // relaunch-on-the-next-renderer has nothing left to do here. ratatui's
        // own hook (below) puts the terminal back before this runs.
        let _ = std::panic::take_hook();
        std::panic::set_hook(Box::new(|info| {
            crate::utils::message_box(
                crate::APP_NAME,
                &format!("Программа аварийно завершилась.\n\n{info}"),
            );
        }));
    }

    let mut terminal = ratatui::try_init().map_err(|e| format!("терминал недоступен: {e}"))?;
    // Bracketed paste makes a pasted key one event instead of 25 keystrokes.
    // Windows' console has no such mode; there a paste arrives as keys, which
    // the key field takes just as well.
    #[cfg(not(windows))]
    let _ = ratatui::crossterm::execute!(
        std::io::stdout(),
        ratatui::crossterm::event::EnableBracketedPaste
    );

    let result = App::new(note).run(&mut terminal);

    #[cfg(not(windows))]
    let _ = ratatui::crossterm::execute!(
        std::io::stdout(),
        ratatui::crossterm::event::DisableBracketedPaste
    );
    ratatui::restore();
    result
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// A line being typed into, drawn as a box over the list.
enum Input {
    Path { text: String, error: Option<String> },
    OwnProxy { text: String },
    CustomDns { text: String },
    PaidDirectBypass { text: String },
    #[cfg(unix)]
    PaidPin { text: String },
    GroupKey { text: String },
}

/// One selectable line of the main list.
#[derive(Clone, Copy, PartialEq)]
enum Row {
    /// The status card's one action, when it has one.
    Action(Action),
    Cap(Cap),
    /// The bypass master switch (`ops::bypass_order`).
    Bypass,
    Install(usize),
    #[cfg(target_os = "linux")]
    PaidApp(crate::paid::PaidApp),
    /// The fold over «Настройки для опытных».
    Advanced,
    Provider(usize),
    OwnProxyText,
    CustomDnsText,
    PaidSystemRoute,
    #[cfg(unix)]
    PaidLicenseStatus,
    #[cfg(unix)]
    PaidConnectPin,
    #[cfg(unix)]
    PaidOpenStorefront,
    #[cfg(target_os = "linux")]
    PaidLinuxDirectNet,
    PaidDirectBypassText,
    TelemetryDisableClaude,
    TelemetryDisableVscode,
    GroupProxyText,
    GroupProxyOpenRoom,
    GroupProxyCopy,
    GroupProxyPaste,
    Report,
}

struct App {
    update: Option<ReleaseInfo>,
    update_rx: Receiver<Option<ReleaseInfo>>,

    worker: Worker,
    events: Receiver<Event>,
    status: Option<Status>,
    gate: gate::View,
    gate_at: Instant,
    gate_rx: Receiver<gate::Signal>,
    log: Vec<(Level, String)>,
    busy: Option<String>,

    list: ListState,
    /// The row the cursor is on, by what it is rather than where: rows come and
    /// go under it (the card's action appears and disappears, installs are
    /// found), and an index would then point a keystroke at the row that slid
    /// into its place - a different switch than the one on screen.
    selected: Row,
    advanced: bool,
    input: Option<Input>,
    /// A line in place of the key hints for a few seconds: what just happened.
    toast: Option<(String, Instant)>,
    quit: bool,
}

impl App {
    fn new(note: Option<String>) -> Self {
        let (up_tx, update_rx) = channel();
        update::spawn_watch(up_tx, Box::new(|| {}));
        // The loop below polls every 200 ms, so nothing needs waking.
        let (ev_tx, events) = channel();
        let worker = ops::spawn(ev_tx, Box::new(|| {}));
        let (gate_tx, gate_rx) = channel();
        gate::spawn_watch(gate_tx, Box::new(|| {}));

        let mut log = Vec::new();
        if let Some(note) = note {
            log.push((Level::Warn, note));
        }
        // `sudo ./ag_unlocker`: everything here is per user (the installs under
        // ~/.local/share, the systemd user unit, environment.d), and under sudo
        // "the user" is root. A server where root is the user sets no SUDO_USER.
        #[cfg(not(windows))]
        if let Some(user) = std::env::var("SUDO_USER").ok().filter(|u| !u.is_empty()) {
            if crate::utils::is_admin() {
                log.push((
                    Level::Warn,
                    format!(
                        "Запущено через sudo: Antigravity ищется в домашней папке root, а не {user}. \
                         Запустите без sudo — права root не нужны."
                    ),
                ));
            }
        }
        let mut list = ListState::default();
        list.select(Some(0));
        Self {
            update: None,
            update_rx,
            worker,
            events,
            status: None,
            gate: gate::View::default(),
            gate_at: Instant::now(),
            gate_rx,
            log,
            busy: None,
            list,
            selected: Row::Cap(Cap::ClientPatch),
            advanced: false,
            input: None,
            toast: None,
            quit: false,
        }
    }

    fn run(mut self, terminal: &mut DefaultTerminal) -> Result<(), String> {
        let mut drawn_at: Option<Instant> = None;
        let mut dirty = true;
        while !self.quit {
            dirty |= self.drain();
            // Ages on the card count up by themselves, so a quiet screen is
            // still redrawn once a second.
            if dirty || drawn_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                terminal
                    .draw(|f| self.draw(f))
                    .map_err(|e| format!("терминал: {e}"))?;
                drawn_at = Some(Instant::now());
                dirty = false;
            }
            if event::poll(Duration::from_millis(200)).map_err(|e| format!("терминал: {e}"))?
            {
                match event::read().map_err(|e| format!("терминал: {e}"))? {
                    // Windows reports releases too; only a press is a keystroke.
                    TermEvent::Key(k) if k.kind != KeyEventKind::Release => self.on_key(k),
                    TermEvent::Paste(text) => self.on_paste(&text),
                    _ => {}
                }
                dirty = true;
            }
        }
        Ok(())
    }

    /// Takes in everything the worker and the watchers sent. True when anything
    /// arrived.
    fn drain(&mut self) -> bool {
        let mut any = false;
        while let Ok(rel) = self.update_rx.try_recv() {
            self.update = rel;
            any = true;
        }
        while let Ok(signal) = self.gate_rx.try_recv() {
            match signal {
                gate::Signal::Gate(view) => {
                    self.gate = view;
                    self.gate_at = Instant::now();
                }
                // The worker owns that measurement (I59), as in the window.
                gate::Signal::MeasureVpn => self.worker.send(Cmd::RemeasureVpn),
                gate::Signal::ProxyLog(_) => {}
            }
            any = true;
        }
        while let Ok(ev) = self.events.try_recv() {
            match ev {
                Event::Log(level, line) => {
                    if self.log.len() >= LOG_LIMIT {
                        self.log.remove(0);
                    }
                    self.log.push((level, line));
                }
                Event::Status(s) => self.status = Some(*s),
                Event::Busy(what) => self.busy = what,
                Event::ProxySaved(_, _) | Event::CustomDnsSaved(_) => {}
                Event::PaidDirectBypassSaved(result) => match result {
                    Ok(msg) => self.toast(msg),
                    Err(err) => self.toast(format!("Ошибка: {err}")),
                },
                Event::PaidRestartNeeded(list) => {
                    if let Some(status) = &mut self.status {
                        status.paid_restart_needed = list;
                    }
                }
                Event::PatchLocked { label, .. } => {
                    self.toast(format!("{label} запущен — закройте его и повторите патч"));
                }
                Event::Deactivated => self.busy = None,
            }
            any = true;
        }
        any
    }

    fn facts(&self) -> Option<Facts> {
        let s = self.status.as_ref()?;
        Some(Facts::read(s, &self.gate, self.gate_at.elapsed()))
    }

    fn toast(&mut self, text: impl Into<String>) {
        self.toast = Some((text.into(), Instant::now()));
    }

    // -----------------------------------------------------------------------
    // Keys
    // -----------------------------------------------------------------------

    fn on_key(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        // Raw mode turns Ctrl+C into a key; it still means "leave".
        if ctrl && matches!(k.code, KeyCode::Char('c') | KeyCode::Char('C')) {
            self.quit = true;
            return;
        }
        if self.input.is_some() {
            self.on_input_key(k, ctrl);
        } else {
            self.on_main_key(k);
        }
    }

    fn on_paste(&mut self, text: &str) {
        let text = text.trim();
        if let Some(
            Input::Path { text: t, .. }
            | Input::OwnProxy { text: t }
            | Input::CustomDns { text: t }
            | Input::PaidDirectBypass { text: t }
            | Input::GroupKey { text: t },
        ) = &mut self.input
        {
            t.push_str(text);
        }
        #[cfg(unix)]
        if let Some(Input::PaidPin { text: t }) = &mut self.input {
            t.push_str(text);
        }
    }

    fn on_input_key(&mut self, k: KeyEvent, ctrl: bool) {
        let Some(input) = &mut self.input else { return };
        let text = match input {
            Input::Path { text, .. }
            | Input::OwnProxy { text }
            | Input::CustomDns { text }
            | Input::PaidDirectBypass { text }
            | Input::GroupKey { text } => text,
            #[cfg(unix)]
            Input::PaidPin { text } => text,
        };
        match k.code {
            KeyCode::Esc => self.input = None,
            KeyCode::Enter => self.submit_input(),
            KeyCode::Backspace => {
                text.pop();
            }
            KeyCode::Char('u') if ctrl => text.clear(),
            KeyCode::Char(c) if !ctrl => text.push(c),
            _ => {}
        }
    }

    fn submit_input(&mut self) {
        match self.input.take() {
            Some(Input::Path { text, .. }) => {
                let cleaned = crate::clean_input_path(&text);
                if cleaned.is_empty() {
                    return;
                }
                match ops::resolve_manual_path(std::path::Path::new(&cleaned)) {
                    Some(root) => self.worker.send(Cmd::AddPath(root)),
                    None => {
                        self.input = Some(Input::Path {
                            text,
                            error: Some("По этому пути установка Antigravity не найдена.".into()),
                        })
                    }
                }
            }
            Some(Input::OwnProxy { text }) => {
                self.worker.send(Cmd::SetOwnProxy {
                    text: text.trim().to_string(),
                    enable: true,
                })
            }
            Some(Input::CustomDns { text }) => {
                self.worker.send(Cmd::SetCustomDns(text.trim().to_string()))
            }
            Some(Input::PaidDirectBypass { text }) => {
                self.worker.send(Cmd::SetPaidDirectBypass(text.trim().to_string()))
            }
            #[cfg(unix)]
            Some(Input::PaidPin { text }) => {
                let pin = text.trim().to_string();
                if !pin.is_empty() {
                    self.worker.send(Cmd::ConnectPaidPin(pin));
                }
            }
            Some(Input::GroupKey { text }) => {
                let key = text.trim().to_string();
                if !key.is_empty() {
                    self.worker.send(Cmd::SetGroupKey { text: key, enable: true });
                }
            }
            None => {}
        }
    }

    /// Where the cursor's row is now, and whether it is still there at all. When
    /// it is gone the cursor stays at the same height, on whatever row is there.
    fn cursor(&mut self, rows: &[Row]) -> (usize, bool) {
        let last = rows.len().saturating_sub(1);
        match rows.iter().position(|r| *r == self.selected) {
            Some(at) => (at, true),
            None => {
                let at = self.list.selected().unwrap_or(0).min(last);
                if let Some(r) = rows.get(at) {
                    self.selected = *r;
                }
                (at, false)
            }
        }
    }

    fn go(&mut self, rows: &[Row], at: usize) {
        if let Some(r) = rows.get(at) {
            self.selected = *r;
            self.list.select(Some(at));
        }
    }

    fn on_main_key(&mut self, k: KeyEvent) {
        let rows = self.rows();
        let last = rows.len().saturating_sub(1);
        let (at, still_there) = self.cursor(&rows);
        let row = rows.get(at).copied();
        // The row that was on screen under the cursor has just gone: a key that
        // acts on a row was aimed at it, not at its replacement.
        let acts_on_row = matches!(
            k.code,
            KeyCode::Enter
                | KeyCode::Char(' ')
                | KeyCode::Char('x')
                | KeyCode::Delete
                | KeyCode::Char('+')
                | KeyCode::Char('-')
        );
        if acts_on_row && !still_there {
            self.go(&rows, at);
            return;
        }
        match k.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Up | KeyCode::Char('k') => self.go(&rows, at.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => self.go(&rows, (at + 1).min(last)),
            KeyCode::PageUp => self.go(&rows, at.saturating_sub(8)),
            KeyCode::PageDown => self.go(&rows, (at + 8).min(last)),
            KeyCode::Home => self.go(&rows, 0),
            KeyCode::End => self.go(&rows, last),
            KeyCode::Enter | KeyCode::Char(' ') => {
                if let Some(row) = row {
                    self.activate(row);
                }
            }
            // Only what the card offers right now, as in the window: «Включить
            // всё» closes Antigravity, and neither belongs to a stray keystroke
            // when the card says there is nothing to do.
            KeyCode::Char('a') => self.act_if_offered(Action::EnableAll),
            KeyCode::Char('r') => self.act_if_offered(Action::Repair),
            KeyCode::Char('v') => self.act_if_offered(Action::Verify),
            KeyCode::Char('g') => self.act_if_offered(Action::GoogleOne),
            KeyCode::Char('o') if crate::gui::report::ENABLED => self.save_report(),
            KeyCode::Char('x') | KeyCode::Delete => {
                if let Some(Row::Install(i)) = row {
                    self.forget_install(i);
                }
            }
            KeyCode::Char('+') | KeyCode::Char('-') => {
                if let Some(Row::Provider(i)) = row {
                    self.move_provider(i, k.code == KeyCode::Char('-'));
                }
            }
            _ => {}
        }
    }

    fn busy_refusal(&mut self) -> bool {
        if let Some(what) = self.busy.clone() {
            self.toast(format!("Подождите — идёт: {what}"));
            return true;
        }
        false
    }

    fn activate(&mut self, row: Row) {
        match row {
            Row::Action(a) => self.act(a),
            Row::Cap(cap) => {
                if self.busy_refusal() {
                    return;
                }
                let state = self
                    .status
                    .as_ref()
                    .map(|s| s.get(cap).clone())
                    .unwrap_or(State::Off);
                if let State::Blocked(why) = &state {
                    self.toast(format!("Не включается: {why}"));
                    return;
                }
                if cap == Cap::OwnProxy
                    && !state.is_on()
                    && !self.status.as_ref().is_some_and(|s| s.own_proxy_configured)
                {
                    self.input = Some(Input::OwnProxy {
                        text: String::new(),
                    });
                    return;
                }
                if cap == Cap::GroupProxy
                    && !state.is_on()
                    && !self.status.as_ref().is_some_and(|s| s.group_proxy_configured)
                {
                    self.input = Some(Input::GroupKey { text: String::new() });
                    return;
                }
                self.worker.send(Cmd::Set(cap, !state.is_on()));
            }
            Row::Bypass => {
                if self.busy_refusal() {
                    return;
                }
                let on = !self.status.as_ref().is_some_and(|s| s.bypass_on());
                let group_configured = self.status.as_ref().is_some_and(|s| s.group_proxy_configured);
                for cap in ops::bypass_order(on, group_configured) {
                    self.worker.send(Cmd::Set(cap, on));
                }
            }
            Row::Install(i) => {
                let text = self.install_path(i).unwrap_or_default();
                self.input = Some(Input::Path { text, error: None });
            }
            #[cfg(target_os = "linux")]
            Row::PaidApp(app) => {
                if self.busy_refusal() {
                    return;
                }
                let active = self
                    .status
                    .as_ref()
                    .and_then(|s| s.paid_apps.iter().find(|item| item.app == app))
                    .is_some_and(|item| item.active);
                if !active && !crate::paid::Device::exists() {
                    self.input = Some(Input::PaidPin { text: String::new() });
                    self.toast("Подключите лицензию PAID кодом из 8 цифр (или через Витрину в настройках).");
                    return;
                }
                let install = self
                    .status
                    .as_ref()
                    .and_then(|s| crate::paid_linux_entries::preferred_install_for(app, &s.installs));
                self.worker.send(Cmd::SetLinuxPaidRoute(app, !active, install));
            }
            Row::Advanced => self.advanced = !self.advanced,
            Row::Provider(i) => {
                if self.busy_refusal() {
                    return;
                }
                if let Some(p) = self.status.as_ref().and_then(|s| s.providers.get(i)) {
                    if !p.available {
                        self.toast("Свой DNS не задан — добавьте сервер в поле ниже.");
                        return;
                    }
                    self.worker
                        .send(Cmd::SetProvider(p.name.clone(), !p.enabled));
                }
            }
            Row::GroupProxyOpenRoom => {
                crate::utils::open_url("https://t.me/nova_txt/69864");
                self.toast("Открыто в браузере: https://t.me/nova_txt/69864");
            }
            Row::GroupProxyCopy => {
                let cmd = format!("/ag+{}", crate::hwid::pc_code());
                let message = if crate::utils::set_clipboard_text(&cmd) {
                    "Команда скопирована — вставьте её в Telegram."
                } else if copy_to_terminal(&cmd).is_ok() {
                    "Если вставка не сработает, выделите команду в списке."
                } else {
                    "Не удалось скопировать — выделите команду в списке."
                };
                self.toast(message);
            }
            Row::GroupProxyPaste => {
                // Over SSH (or with no display) there is no clipboard to read:
                // the key is then typed or pasted into a field, which the
                // terminal delivers as a bracketed paste.
                match crate::utils::clipboard_text().filter(|t| !t.trim().is_empty()) {
                    Some(text) => self.worker.send(Cmd::SetGroupKey { text, enable: true }),
                    None => {
                        self.input = Some(Input::GroupKey {
                            text: String::new(),
                        })
                    }
                }
            }
            Row::GroupProxyText => {}
            Row::OwnProxyText => {
                self.input = Some(Input::OwnProxy {
                    text: crate::settings::Settings::load().own_proxy,
                })
            }
            Row::CustomDnsText => {
                self.input = Some(Input::CustomDns {
                    text: self.custom_dns_text(),
                })
            }
            Row::PaidSystemRoute => {
                if self.busy_refusal() {
                    return;
                }
                let on = crate::settings::paid_system_route();
                self.worker.send(Cmd::SetPaidSystemRoute(!on));
            }
            #[cfg(unix)]
            Row::PaidLicenseStatus => {
                if self.busy_refusal() {
                    return;
                }
                self.worker.send(Cmd::CheckPaidLicense);
            }
            #[cfg(unix)]
            Row::PaidConnectPin => {
                if self.busy_refusal() {
                    return;
                }
                let prefill = crate::utils::clipboard_text()
                    .and_then(|t| crate::paid::normalize_connect_pin(&t).ok())
                    .unwrap_or_default();
                self.input = Some(Input::PaidPin { text: prefill });
            }
            #[cfg(unix)]
            Row::PaidOpenStorefront => {
                if self.busy_refusal() {
                    return;
                }
                self.worker.send(Cmd::OpenPaidStorefront);
            }
            #[cfg(target_os = "linux")]
            Row::PaidLinuxDirectNet => {
                if self.busy_refusal() {
                    return;
                }
                let on = self
                    .status
                    .as_ref()
                    .is_some_and(|s| s.paid_linux_direct_net);
                self.worker.send(Cmd::SetPaidLinuxDirectNet(!on));
            }
            Row::PaidDirectBypassText => {
                self.input = Some(Input::PaidDirectBypass {
                    text: self.paid_direct_bypass_text(),
                })
            }
            Row::TelemetryDisableClaude => {
                if self.busy_refusal() {
                    return;
                }
                let on = crate::settings::telemetry_disable_claude();
                self.worker.send(Cmd::SetTelemetryDisableClaude(!on));
            }
            Row::TelemetryDisableVscode => {
                if self.busy_refusal() {
                    return;
                }
                let on = crate::settings::telemetry_disable_vscode();
                self.worker.send(Cmd::SetTelemetryDisableVscode(!on));
            }
            Row::Report => self.save_report(),
        }
    }

    fn act_if_offered(&mut self, action: Action) {
        let offered = self.facts().and_then(|f| status::headline(&f).action);
        match offered {
            Some(a) if a == action => self.act(action),
            Some(a) => self.toast(format!("Сейчас нужно другое: {}.", a.label())),
            None => self.toast(format!("«{}» сейчас не нужно.", action.label())),
        }
    }

    fn act(&mut self, action: Action) {
        if self.busy_refusal() {
            return;
        }
        match action {
            Action::EnableAll => self.worker.send(Cmd::EnableAll),
            Action::Repair => self.worker.send(Cmd::Repair),
            Action::Elevate => {
                #[cfg(windows)]
                if crate::utils::relaunch_elevated_with("--tui") {
                    self.quit = true;
                    return;
                }
                self.toast("Права администратора не получены.");
            }
            // Opened, and also shown: a terminal with no desktop behind it has
            // no browser to open, and the link is then copied from here.
            Action::Verify => {
                if let Some((_, url)) = self.facts().and_then(|f| f.verify) {
                    crate::utils::open_url_as_user(&url);
                    self.toast(format!(
                        "Если браузер не открылся, откройте ссылку вручную: {url}"
                    ));
                }
            }
            Action::GoogleOne => {
                crate::utils::open_url_as_user(status::GOOGLE_ONE_URL);
            }
            Action::FixPaidRestart => self.worker.send(Cmd::FixPaidRestart),
            Action::SwitchDesktopFromWsl => self.worker.send(Cmd::SwitchDesktopFromWsl),
            Action::FixWebExtension => {
                #[cfg(windows)]
                if let Err(e) = crate::browser_web::repair_native_host() {
                    self.toast = Some((e, std::time::Instant::now()));
                }
            }
        }
    }

    fn install_path(&self, i: usize) -> Option<String> {
        let row = self.status.as_ref()?.installs.get(i)?;
        row.path.as_ref().map(|p| p.display().to_string())
    }

    fn forget_install(&mut self, i: usize) {
        let Some(row) = self.status.as_ref().and_then(|s| s.installs.get(i)) else {
            return;
        };
        match (&row.path, row.manual) {
            (Some(p), true) => {
                let p = p.clone();
                self.worker.send(Cmd::ForgetPath(p));
            }
            _ => self.toast("Убрать можно только путь, указанный вручную."),
        }
    }

    fn move_provider(&mut self, i: usize, up: bool) {
        let Some(s) = self.status.as_ref() else {
            return;
        };
        let mut order: Vec<String> = s.providers.iter().map(|p| p.name.clone()).collect();
        let j = if up {
            i.checked_sub(1)
        } else {
            Some(i + 1).filter(|j| *j < order.len())
        };
        let Some(j) = j else { return };
        order.swap(i, j);
        // Moved locally too, so the selection can follow the row before the
        // worker's snapshot comes back with the same order.
        if let Some(s) = self.status.as_mut() {
            s.providers.swap(i, j);
        }
        self.selected = Row::Provider(j);
        self.worker.send(Cmd::ReorderProviders(order));
    }

    fn custom_dns_text(&self) -> String {
        self.status
            .as_ref()
            .map(|s| s.custom_dns_text.clone())
            .unwrap_or_default()
    }

    fn own_proxy_text(&self) -> String {
        self.status
            .as_ref()
            .map(|s| s.own_proxy_text.clone())
            .unwrap_or_default()
    }

    fn paid_direct_bypass_text(&self) -> String {
        self.status
            .as_ref()
            .map(|s| s.paid_direct_bypass.clone())
            .unwrap_or_default()
    }

    /// The window's «Сохранить отчёт». The file is the deliverable - a report
    /// pasted into a chat is a wall of text that arrives truncated - so it goes
    /// to the Desktop, and to the state directory when there is no Desktop to
    /// write to (a server). It is also offered to the terminal (OSC 52: Windows
    /// Terminal, iTerm2, kitty, WezTerm, tmux pass it on to the clipboard of the
    /// machine the user sits at), which is the only clipboard an SSH session has.
    fn save_report(&mut self) {
        let text = crate::gui::report::build(self.status.as_ref(), &self.gate);
        let saved = crate::utils::desktop_dir()
            .and_then(|dir| crate::utils::save_text_file(&dir, crate::utils::REPORT_FILE, &text))
            .or_else(|| {
                let dir = crate::dns_forwarder::log_dir();
                std::fs::create_dir_all(&dir).ok();
                crate::utils::save_text_file(&dir, crate::utils::REPORT_FILE, &text)
            });
        let copied = copy_out(&text);
        let msg = match (saved, copied) {
            (Some(path), Copied::Clipboard) => {
                format!("Отчёт сохранён: {} (и скопирован)", path.display())
            }
            (Some(path), Copied::Terminal) => format!(
                "Отчёт сохранён: {} (и передан терминалу для буфера обмена)",
                path.display()
            ),
            (None, Copied::Clipboard) => {
                "Файл сохранить не удалось — отчёт скопирован в буфер обмена.".to_string()
            }
            (None, Copied::Terminal) => {
                "Файл сохранить не удалось — отчёт передан терминалу для буфера обмена.".to_string()
            }
        };
        self.toast(msg);
    }

    // -----------------------------------------------------------------------
    // Rows
    // -----------------------------------------------------------------------

    fn rows(&self) -> Vec<Row> {
        let ag_paid = crate::paid::antigravity_enabled();
        let mut rows = Vec::new();
        if let Some(a) = self.facts().and_then(|f| status::headline(&f).action) {
            rows.push(Row::Action(a));
        }
        rows.push(Row::Cap(Cap::ClientPatch));
        if !ag_paid {
            rows.push(Row::Bypass);
        }
        rows.push(Row::Cap(Cap::Watchdog));
        let installs = self.status.as_ref().map_or(0, |s| s.installs.len());
        rows.extend((0..installs).map(Row::Install));
        #[cfg(target_os = "linux")]
        if let Some(s) = self.status.as_ref() {
            for item in &s.paid_apps {
                if item.found || item.active {
                    rows.push(Row::PaidApp(item.app));
                }
            }
        }
        rows.push(Row::Advanced);
        if self.advanced {
            if !ag_paid {
                rows.push(Row::Cap(Cap::Dns));
            }
            let providers = self.status.as_ref().map_or(0, |s| s.providers.len());
            rows.extend((0..providers).map(Row::Provider));
            if providers > 0 {
                rows.push(Row::Cap(Cap::DnsRotation));
            }
            rows.push(Row::CustomDnsText);
            rows.push(Row::Cap(Cap::GroupProxy));
            rows.push(Row::GroupProxyText);
            rows.push(Row::GroupProxyOpenRoom);
            rows.push(Row::GroupProxyCopy);
            rows.push(Row::GroupProxyPaste);
            rows.push(Row::Cap(Cap::OwnProxy));
            rows.push(Row::OwnProxyText);
            rows.push(Row::PaidSystemRoute);
            #[cfg(unix)]
            {
                rows.push(Row::PaidLicenseStatus);
                rows.push(Row::PaidConnectPin);
                rows.push(Row::PaidOpenStorefront);
                #[cfg(target_os = "linux")]
                rows.push(Row::PaidLinuxDirectNet);
            }
            #[cfg(not(target_os = "macos"))]
            rows.push(Row::PaidDirectBypassText);
            rows.push(Row::TelemetryDisableClaude);
            rows.push(Row::TelemetryDisableVscode);
        }
        if crate::gui::report::ENABLED {
            rows.push(Row::Report);
        }
        rows
    }

    /// What the selected row does, for the line under the list.
    fn row_hint(&self, row: Row) -> String {
        match row {
            Row::Action(a) => format!("Enter — {}.", a.label()),
            Row::Cap(cap) => status::switch_text(cap).1.to_string(),
            Row::Bypass => status::BYPASS_TEXT.1.to_string(),
            Row::Install(i) => {
                let manual = self
                    .status
                    .as_ref()
                    .and_then(|s| s.installs.get(i))
                    .is_some_and(|r| r.manual);
                let full = self.install_path(i).unwrap_or_default();
                let mut s = "Enter — указать путь вручную".to_string();
                if manual {
                    s.push_str(", x — убрать указанный путь");
                }
                if !full.is_empty() {
                    s.push_str(&format!(". {full}"));
                }
                s
            }
            #[cfg(target_os = "linux")]
            Row::PaidApp(app) => {
                if app.supports_free() {
                    "Enter/Пробел — переключить маршрут этого приложения между FREE и PAID.".into()
                } else {
                    "Enter/Пробел — включить или выключить запуск этого приложения через PAID.".into()
                }
            }
            Row::Advanced => "Детали обхода: DNS-серверы, прокси, выходы.".into(),
            Row::Provider(_) => "Пробел — включить или выключить сервер, +/- — выше или ниже в списке.".into(),
            Row::GroupProxyText => "Команда для Telegram и состояние ключа.".into(),
            Row::GroupProxyOpenRoom => "Открыть Telegram-комнату для получения ключа.".into(),
            Row::GroupProxyCopy => "Скопировать команду для получения ключа.".into(),
            Row::GroupProxyPaste => "Вставить полученный ключ (из буфера обмена или в поле ввода).".into(),
            Row::CustomDnsText => "Enter — задать свой DNS: IPv4, https://… (DoH) или tls://… (DoT) через пробел.".into(),
            Row::OwnProxyText => {
                "Enter — изменить адрес: логин:пароль@адрес:порт (или адрес:порт без пароля).".into()
            }
            Row::PaidSystemRoute => {
                "Использовать системную таблицу маршрутов для PAID вместо привязки к физическому интерфейсу (split tunneling VPN / Kill Switch).".into()
            }
            #[cfg(unix)]
            Row::PaidLicenseStatus => "Enter — проверить статус и срок действия лицензии PAID.".into(),
            #[cfg(unix)]
            Row::PaidConnectPin => "Enter — ввести 8-значный код подключения с основного устройства или Витрины.".into(),
            #[cfg(unix)]
            Row::PaidOpenStorefront => "Enter — зарегистрировать устройство и открыть Витрину PAID в браузере.".into(),
            #[cfg(target_os = "linux")]
            Row::PaidLinuxDirectNet => {
                "Запуск Antigravity, Claude Code и Codex CLI без bwrap: SSH, Docker и localhost работают напрямую, через PAID идёт только трафик целевых приложений.".into()
            }
            Row::PaidDirectBypassText => {
                "Enter — задать IP, CIDR или домены (можно с :порт), которые прокси PAID пропускает напрямую.".into()
            }
            Row::TelemetryDisableClaude => {
                "Claude Code и Desktop: безопасное отключение отчётов об ошибках/опросов, хостов телеметрии в PAID, сброс счётчиков/некритичных ID, затирание и блокировка ~/.claude/telemetry. Без гарантий полноты и эффективности — поведение сторонних приложений может меняться.".into()
            }
            Row::TelemetryDisableVscode => {
                "VS Code (Stable и Insiders): отключает телеметрию/опросы/эксперименты в settings.json, краш-репорты в argv.json, политики TelemetryLevel=off и EnableFeedback=0, домены телеметрии в PAID и очищает Crashpad. Обновления и Marketplace сохраняются. Без гарантий полноты и эффективности — поведение сторонних приложений может меняться.".into()
            }
            Row::Report => {
                "Всё, что нужно, чтобы понять, почему Antigravity отвечает или нет — одним текстом для группы.".into()
            }
        }
    }

    fn row_item(&self, row: Row, width: u16) -> ListItem<'static> {
        let busy = self.busy.is_some();
        match row {
            Row::Action(a) => ListItem::new(Line::from(vec![
                Span::styled("▶ ", Style::new().fg(Color::Cyan)),
                Span::styled(
                    a.label().to_string(),
                    Style::new().add_modifier(Modifier::BOLD),
                ),
            ])),
            Row::Cap(cap) => {
                let state = self
                    .status
                    .as_ref()
                    .map(|s| s.get(cap).clone())
                    .unwrap_or(State::Off);
                let indent = if matches!(cap, Cap::ClientPatch | Cap::Watchdog) {
                    ""
                } else {
                    "  "
                };
                switch_line(indent, status::switch_text(cap).0, &state, busy, width)
            }
            Row::Bypass => {
                let on = self.status.as_ref().is_some_and(|s| s.bypass_on());
                let state = if on { State::On } else { State::Off };
                switch_line("", status::BYPASS_TEXT.0, &state, busy, width)
            }
            Row::Install(i) => {
                let Some(r) = self.status.as_ref().and_then(|s| s.installs.get(i)) else {
                    return ListItem::new("");
                };
                let (dot, color, what) = match (&r.path, r.patched) {
                    (None, _) => (
                        "○",
                        Color::DarkGray,
                        "не найдено — Enter: указать путь".to_string(),
                    ),
                    (Some(p), patched) => (
                        "●",
                        match patched {
                            Some(true) => Color::Green,
                            Some(false) => Color::Gray,
                            None => Color::DarkGray,
                        },
                        crate::utils::mask_path(&p.display().to_string()),
                    ),
                };
                let tail = match (&r.path, r.patched) {
                    (Some(_), Some(true)) => " · пропатчен",
                    (Some(_), Some(false)) => " · не пропатчен",
                    (Some(_), None) => " · проверяю…",
                    (None, _) => "",
                };
                ListItem::new(Line::from(vec![
                    Span::raw("    "),
                    Span::styled(format!("{dot} "), Style::new().fg(color)),
                    Span::raw(format!("{}  ", r.label)),
                    Span::styled(what, Style::new().fg(Color::DarkGray)),
                    Span::styled(tail, Style::new().fg(color)),
                ]))
            }
            #[cfg(target_os = "linux")]
            Row::PaidApp(app) => {
                let item = self
                    .status
                    .as_ref()
                    .and_then(|s| s.paid_apps.iter().find(|i| i.app == app));
                let active = item.is_some_and(|i| i.active);
                let name = if app == crate::paid::PaidApp::GeminiDesktop {
                    "Gemini Web"
                } else {
                    app.label()
                };
                let warning = self.status.as_ref().and_then(|s| {
                    s.paid_cli_warnings
                        .iter()
                        .find(|(a, _)| *a == app)
                        .map(|(_, w)| w.as_str())
                });
                let state = if active {
                    if let Some(warn) = warning {
                        State::Partial(warn.to_string())
                    } else {
                        State::On
                    }
                } else if app.supports_free() {
                    State::OffNote("маршрут FREE".into())
                } else {
                    State::Off
                };
                switch_line_tagged("    ", &format!("PAID: {name}"), None, &state, busy, width)
            }
            Row::Advanced => ListItem::new(Line::styled(
                format!(
                    "{} Настройки для опытных",
                    if self.advanced { "▾" } else { "▸" }
                ),
                Style::new().fg(Color::Gray),
            )),
            Row::Provider(i) => {
                let Some(p) = self.status.as_ref().and_then(|s| s.providers.get(i)) else {
                    return ListItem::new("");
                };
                let state = if p.enabled { State::On } else { State::Off };
                let name = format!("{}. {}", i + 1, status::provider_name(&p.name));
                switch_line("      ", &name, &state, busy, width)
            }
            Row::GroupProxyText => {
                let pc = crate::hwid::pc_code();
                let key_text = if crate::settings::group_key().is_empty() {
                    "ключа нет"
                } else if crate::group::key_rejected() {
                    "код перестал работать - получите новый в группе"
                } else {
                    "ключ есть"
                };
                ListItem::new(Line::from(vec![
                    Span::raw("      Команда: "),
                    Span::styled(
                        format!("/ag+{pc} - {key_text}"),
                        Style::new().fg(Color::Gray),
                    ),
                ]))
            }
            Row::GroupProxyOpenRoom => ListItem::new(Line::from(vec![Span::styled(
                "      > Открыть комнату группы",
                Style::new().fg(Color::Cyan),
            )])),
            Row::GroupProxyCopy => ListItem::new(Line::from(vec![Span::styled(
                "      > Скопировать команду",
                Style::new().fg(Color::Cyan),
            )])),
            Row::GroupProxyPaste => ListItem::new(Line::from(vec![Span::styled(
                "      > Вставить ключ из буфера",
                Style::new().fg(Color::Cyan),
            )])),
            Row::CustomDnsText => {
                let text = self.custom_dns_text();
                let shown = if text.is_empty() {
                    "не задан".to_string()
                } else {
                    text
                };
                ListItem::new(Line::from(vec![
                    Span::raw("      Свой DNS: "),
                    Span::styled(shown, Style::new().fg(Color::Gray)),
                ]))
            }
            Row::OwnProxyText => {
                let text = self.own_proxy_text();
                let shown = if text.is_empty() {
                    "не задан".to_string()
                } else {
                    text
                };
                ListItem::new(Line::from(vec![
                    Span::raw("      Адрес прокси: "),
                    Span::styled(shown, Style::new().fg(Color::Gray)),
                ]))
            }
            Row::PaidSystemRoute => {
                let state = if crate::settings::paid_system_route() {
                    State::On
                } else {
                    State::Off
                };
                switch_line_tagged(
                    "      ",
                    "Системная маршрутизация для PAID",
                    cfg!(target_os = "macos").then_some("BETA"),
                    &state,
                    busy,
                    width,
                )
            }
            #[cfg(unix)]
            Row::PaidLicenseStatus => {
                let summary = crate::paid::cached_license_summary();
                let mut spans = vec![Span::raw("      Лицензия PAID")];
                if cfg!(target_os = "macos") {
                    spans.push(Span::styled(" [BETA]", Style::new().fg(Color::Yellow)));
                }
                spans.push(Span::raw(": "));
                spans.push(Span::styled(summary, Style::new().fg(Color::Gray)));
                ListItem::new(Line::from(spans))
            }
            #[cfg(unix)]
            Row::PaidConnectPin => {
                let mut spans = vec![Span::styled(
                    "      > Подключить устройство по коду (8 цифр)",
                    Style::new().fg(Color::Cyan),
                )];
                if cfg!(target_os = "macos") {
                    spans.push(Span::styled(" [BETA]", Style::new().fg(Color::Yellow)));
                }
                ListItem::new(Line::from(spans))
            }
            #[cfg(unix)]
            Row::PaidOpenStorefront => ListItem::new(Line::from(vec![Span::styled(
                "      > Открыть Витрину PAID",
                Style::new().fg(Color::Cyan),
            )])),
            #[cfg(target_os = "linux")]
            Row::PaidLinuxDirectNet => {
                let on = self
                    .status
                    .as_ref()
                    .is_some_and(|s| s.paid_linux_direct_net);
                let state = if on { State::On } else { State::Off };
                switch_line_tagged(
                    "      ",
                    "Прямая сеть для инструментов PAID (без bwrap)",
                    None,
                    &state,
                    busy,
                    width,
                )
            }
            Row::PaidDirectBypassText => {
                let text = self.paid_direct_bypass_text();
                let shown = if text.is_empty() {
                    "не заданы".to_string()
                } else {
                    text
                };
                ListItem::new(Line::from(vec![
                    Span::raw("      Исключения PAID: "),
                    Span::styled(shown, Style::new().fg(Color::Gray)),
                ]))
            }
            Row::TelemetryDisableClaude => {
                let state = if crate::settings::telemetry_disable_claude() {
                    State::On
                } else {
                    State::Off
                };
                switch_line(
                    "      ",
                    "Отключить телеметрию: Claude (Code и Desktop)",
                    &state,
                    busy,
                    width,
                )
            }
            Row::TelemetryDisableVscode => {
                let state = if crate::settings::telemetry_disable_vscode() {
                    State::On
                } else {
                    State::Off
                };
                switch_line(
                    "      ",
                    "Отключить телеметрию: VS Code",
                    &state,
                    busy,
                    width,
                )
            }
            Row::Report => ListItem::new(Line::from(vec![
                Span::styled("⎘ ", Style::new().fg(Color::Cyan)),
                Span::raw("Сохранить отчёт"),
            ])),
        }
    }

    // -----------------------------------------------------------------------
    // Drawing
    // -----------------------------------------------------------------------

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        if area.width < MIN_W || area.height < MIN_H {
            f.render_widget(
                Paragraph::new(format!(
                    "Окно терминала слишком маленькое: нужно хотя бы {MIN_W}×{MIN_H} (сейчас {}×{}).",
                    area.width, area.height
                ))
                .wrap(Wrap { trim: true }),
                area,
            );
            return;
        }
        self.draw_main(f, area);
    }

    fn title_line(&self) -> Line<'static> {
        let mut spans = vec![Span::styled(
            format!(" {} v{} ", crate::APP_NAME, update::current_version()),
            Style::new().add_modifier(Modifier::BOLD),
        )];
        if let Some(rel) = &self.update {
            spans.push(Span::styled(
                format!(
                    " ⬆ новая версия {}: {} ",
                    rel.display_version(),
                    update::RELEASES_LATEST_URL
                ),
                Style::new().fg(Color::Black).bg(Color::Yellow),
            ));
        }
        Line::from(spans)
    }

    fn draw_main(&mut self, f: &mut Frame, area: Rect) {
        let facts = self.facts();
        let headline = facts.as_ref().map(status::headline);

        // The card's height follows its text, so a long detail is never cut.
        let inner_w = area.width.saturating_sub(4);
        let card_h = match &headline {
            Some(h) => 2 + 1 + wrapped_height(&h.detail, inner_w) + u16::from(self.busy.is_some()),
            None => 3,
        }
        .min(area.height / 3);
        let vpn_notice = status::vpn_traffic_notice(&self.gate);
        let vpn_h = if facts.as_ref().is_some_and(|f| f.relay_uses_vpn) {
            wrapped_height(&vpn_notice, area.width)
        } else {
            0
        };
        let log_h = if area.height >= 32 { 9 } else { 6 };
        let log_h = log_h.min(area.height.saturating_sub(8 + card_h + vpn_h));
        let [top, card, vpn, list, hint, journal, keys] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(card_h),
            Constraint::Length(vpn_h),
            Constraint::Min(4),
            Constraint::Length(2),
            Constraint::Length(log_h),
            Constraint::Length(1),
        ])
        .areas(area);

        f.render_widget(Paragraph::new(self.title_line()), top);
        self.draw_card(f, card, headline.as_ref());
        if vpn_h != 0 {
            f.render_widget(
                Paragraph::new(vpn_notice.as_ref())
                    .style(Style::new().fg(Color::Yellow))
                    .wrap(Wrap { trim: true }),
                vpn,
            );
        }

        let rows = self.rows();
        let (at, _) = self.cursor(&rows);
        self.list.select(Some(at));
        let items: Vec<ListItem> = rows.iter().map(|r| self.row_item(*r, list.width)).collect();
        let list_widget = List::new(items)
            .highlight_style(Style::new().add_modifier(Modifier::REVERSED))
            .highlight_symbol("› ");
        f.render_stateful_widget(list_widget, list, &mut self.list);

        let selected = self.list.selected().and_then(|i| rows.get(i).copied());
        let hint_text = selected.map(|r| self.row_hint(r)).unwrap_or_default();
        f.render_widget(
            Paragraph::new(hint_text)
                .style(Style::new().fg(Color::DarkGray))
                .wrap(Wrap { trim: true }),
            hint,
        );

        self.draw_journal(f, journal);
        self.draw_keys(f, keys);

        if self.input.is_some() {
            self.draw_input(f, area);
        }
    }

    fn draw_card(&self, f: &mut Frame, area: Rect, headline: Option<&status::Headline>) {
        let Some(h) = headline else {
            f.render_widget(
                Paragraph::new("Проверяю систему…").block(Block::new().borders(Borders::ALL)),
                area,
            );
            return;
        };
        let color = match h.tone {
            Tone::Ok => Color::Green,
            Tone::Wait => Color::Cyan,
            Tone::Fixing => Color::Yellow,
            Tone::Action => Color::Red,
            Tone::Off => Color::Gray,
        };
        let mut lines = vec![Line::from(vec![
            Span::styled("● ", Style::new().fg(color)),
            Span::styled(h.title.clone(), Style::new().add_modifier(Modifier::BOLD)),
        ])];
        lines.push(Line::raw(h.detail.clone()));
        if let Some(what) = &self.busy {
            lines.push(Line::styled(
                format!("⏳ {what}"),
                Style::new().fg(Color::Yellow),
            ));
        }
        f.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: true }).block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::new().fg(color)),
            ),
            area,
        );
    }

    fn draw_journal(&self, f: &mut Frame, area: Rect) {
        let block = Block::new()
            .borders(Borders::TOP)
            .title(Span::styled(" Журнал ", Style::new().fg(Color::Gray)))
            .border_style(Style::new().fg(Color::DarkGray));
        let inner = block.inner(area);
        f.render_widget(block, area);
        // Newest at the bottom; only as many as fit once wrapped.
        let mut lines: Vec<Line> = Vec::new();
        let mut used = 0u16;
        for (level, text) in self.log.iter().rev() {
            let shown = if *level == Level::Step {
                format!("— {text}")
            } else {
                text.clone()
            };
            let h = wrapped_height(&shown, inner.width);
            if used + h > inner.height {
                break;
            }
            used += h;
            let color = match level {
                Level::Ok => Color::Green,
                Level::Warn => Color::Yellow,
                Level::Err => Color::Red,
                Level::Step => Color::Cyan,
                Level::Info => Color::Reset,
            };
            lines.push(Line::styled(shown, Style::new().fg(color)));
        }
        lines.reverse();
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
    }

    fn draw_keys(&mut self, f: &mut Frame, area: Rect) {
        if let Some((text, at)) = &self.toast {
            if at.elapsed() < Duration::from_secs(6) {
                f.render_widget(
                    Paragraph::new(text.clone()).style(Style::new().fg(Color::Cyan)),
                    area,
                );
                return;
            }
            self.toast = None;
        }
        let offered = match self.facts().and_then(|f| status::headline(&f).action) {
            Some(Action::EnableAll) => " · a — включить всё",
            Some(Action::Repair) => " · r — починить",
            Some(Action::Verify) => " · v — пройти верификацию",
            Some(Action::GoogleOne) => " · g — открыть one.google.com",
            _ => "",
        };
        let report = if crate::gui::report::ENABLED {
            " · o — отчёт"
        } else {
            ""
        };
        let keys = format!("↑↓ выбор · Пробел/Enter — вкл/выкл{offered}{report} · q — выход");
        f.render_widget(
            Paragraph::new(keys).style(Style::new().fg(Color::DarkGray)),
            area,
        );
    }

    fn draw_input(&self, f: &mut Frame, area: Rect) {
        let (title, hint, text, error) = match &self.input {
            Some(Input::Path { text, error }) => (
                " Путь к Antigravity ",
                "Папка установки Antigravity, IDE или CLI. Можно указать вложенную — корень будет найден сам.",
                text,
                error.as_deref(),
            ),
            Some(Input::CustomDns { text }) => (
                " Свой DNS ",
                "IPv4-адреса DNS-серверов через пробел. Сервер участвует в пуле наравне с остальными, ответ сверяется с эталонным. Пустая строка — убрать.",
                text,
                None,
            ),
            Some(Input::PaidDirectBypass { text }) => (
                " Исключения PAID (напрямую) ",
                "IP, CIDR или домены (можно с :порт) через пробел или запятую, например: 203.0.113.10:22 10.20.0.0/16 git.company.local:443. Пустая строка — очистить.",
                text,
                None,
            ),
            #[cfg(unix)]
            Some(Input::PaidPin { text }) => (
                " Код подключения PAID (8 цифр) ",
                "Введите 8-значный код подключения с основного устройства или из Витрины PAID.",
                text,
                None,
            ),
            Some(Input::OwnProxy { text }) => (
                " Свой HTTP-прокси ",
                "Формат: логин:пароль@адрес:порт — или просто адрес:порт, если пароля нет. \
                 Например ivan:secret@203.0.113.9:3128. Только HTTP-прокси. \
                 Пустая строка — убрать прокси.",
                text,
                None,
            ),
            Some(Input::GroupKey { text }) => (
                " Ключ группового прокси ",
                "Буфер обмена недоступен или пуст. Вставьте ключ сюда (Ctrl+Shift+V или правая кнопка мыши в терминале) или наберите его.",
                text,
                None,
            ),
            None => return,
        };
        let w = area.width.saturating_sub(8).min(90);
        // Borders, the wrapped hint, a blank line, the field, the error, the keys.
        let h = 2 + wrapped_height(hint, w.saturating_sub(2)) + 3 + u16::from(error.is_some());
        let popup = Rect {
            x: area.x + (area.width - w) / 2,
            y: area.y + area.height.saturating_sub(h) / 2,
            width: w,
            height: h,
        };
        let shown = match &self.input {
            Some(Input::OwnProxy { .. }) => match text.rsplit_once('@') {
                Some((_, address)) => format!("••••@{address}"),
                None => text.clone(),
            },
            _ => text.clone(),
        };
        let mut lines = vec![
            Line::styled(hint, Style::new().fg(Color::Gray)),
            Line::raw(""),
            Line::from(vec![
                Span::raw("› "),
                Span::raw(shown),
                Span::styled("▏", Style::new().fg(Color::Cyan)),
            ]),
        ];
        if let Some(e) = error {
            lines.push(Line::styled(e.to_string(), Style::new().fg(Color::Red)));
        }
        lines.push(Line::styled(
            "Enter — применить · Esc — отмена",
            Style::new().fg(Color::DarkGray),
        ));
        f.render_widget(Clear, popup);
        f.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: false }).block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .title(title),
            ),
            popup,
        );
    }
}

/// One switch as a line: `[вкл ] Title — note`.
fn switch_line(
    indent: &str,
    title: &str,
    state: &State,
    busy: bool,
    width: u16,
) -> ListItem<'static> {
    switch_line_tagged(indent, title, None, state, busy, width)
}

#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
fn switch_line_tagged(
    indent: &str,
    title: &str,
    tag: Option<&str>,
    state: &State,
    busy: bool,
    width: u16,
) -> ListItem<'static> {
    let (badge, color) = match state {
        State::On => ("[вкл ]", Color::Green),
        State::Partial(_) => ("[вкл~]", Color::Yellow),
        State::Off | State::OffNote(_) => ("[выкл]", Color::DarkGray),
        State::Blocked(_) => ("[ -- ]", Color::Yellow),
    };
    let color = if busy { Color::DarkGray } else { color };
    let mut spans = vec![
        Span::raw(indent.to_string()),
        Span::styled(badge, Style::new().fg(color)),
        Span::raw(format!(" {title}")),
    ];
    if let Some(tag) = tag {
        let tag_color = if busy { Color::DarkGray } else { Color::Yellow };
        spans.push(Span::styled(format!(" [{tag}]"), Style::new().fg(tag_color)));
    }
    if let Some(note) = state.note() {
        let tag_len = tag.map_or(0, |t| t.chars().count() + 3);
        let used = (indent.chars().count() + 7 + title.chars().count() + tag_len + 3) as u16;
        let room = width.saturating_sub(used + 2) as usize;
        if room > 8 {
            let note: String = if note.chars().count() > room {
                note.chars()
                    .take(room - 1)
                    .chain(std::iter::once('…'))
                    .collect()
            } else {
                note.to_string()
            };
            let note_color = if matches!(state, State::Blocked(_)) {
                Color::Yellow
            } else {
                Color::Gray
            };
            spans.push(Span::styled(
                format!(" — {note}"),
                Style::new().fg(note_color),
            ));
        }
    }
    ListItem::new(Line::from(spans))
}

/// Lines `text` takes when wrapped to `width` columns — close enough to what
/// `Paragraph` does to size a box around it.
fn wrapped_height(text: &str, width: u16) -> u16 {
    let width = usize::from(width.max(1));
    text.split('\n')
        .map(|line| {
            let n = line.chars().count();
            (n.max(1) + width - 1) / width
        })
        .sum::<usize>()
        .min(usize::from(u16::MAX)) as u16
}

enum Copied {
    Clipboard,
    Terminal,
}

/// Windows has a clipboard of its own to put the text on. Anywhere else this
/// may be a server with none, so the text goes to the terminal as OSC 52, which
/// a terminal that supports it copies on the machine the user sits at.
fn copy_out(text: &str) -> Copied {
    #[cfg(windows)]
    if crate::utils::set_clipboard_text(text) {
        return Copied::Clipboard;
    }
    let _ = copy_to_terminal(text);
    Copied::Terminal
}

fn copy_to_terminal(text: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    write!(out, "\x1b]52;c;{}\x07", base64(text.as_bytes()))?;
    out.flush()
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Windows: a console to draw in
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod console {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn AllocConsole() -> i32;
        fn AttachConsole(pid: u32) -> i32;
        fn FreeConsole() -> i32;
        fn SetStdHandle(which: u32, handle: *mut c_void) -> i32;
        fn SetConsoleTitleW(title: *const u16) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut c_void,
            disposition: u32,
            flags: u32,
            template: *mut c_void,
        ) -> *mut c_void;
    }

    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const OPEN_EXISTING: u32 = 3;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A console for the terminal UI.
    ///
    /// Its own window, normally: this is a GUI-subsystem exe, so the shell that
    /// started it has already gone back to its prompt, and sharing that console
    /// would hand every other keystroke to the shell.
    ///
    /// The console it was started from, when the caller says it waits
    /// (`--inline`: `tui.ps1` runs `Start-Process -Wait -NoNewWindow`, cmd
    /// `start /b /wait`), and over SSH, where there is no desktop for a window
    /// to appear on at all — there, too, the shell has to be told to wait.
    pub fn open() -> Result<(), String> {
        let over_ssh = std::env::var_os("SSH_CONNECTION").is_some()
            || std::env::var_os("SSH_CLIENT").is_some();
        let inline = over_ssh
            || std::env::args()
                .skip(1)
                .any(|a| a.trim_start_matches('-').eq_ignore_ascii_case("inline"));
        unsafe {
            let attached = inline && AttachConsole(ATTACH_PARENT_PROCESS) != 0;
            if !attached {
                FreeConsole();
                if AllocConsole() == 0 {
                    return Err("не удалось открыть консоль для терминального режима".into());
                }
            }
            // Whatever handles we inherited (none, for a GUI process, or a pipe
            // someone redirected) are pointed at this console: Rust's stdout
            // writes through WriteConsoleW when its handle is a console, which is
            // what keeps Cyrillic intact whatever the code page.
            for (which, name) in [
                (STD_INPUT_HANDLE, "CONIN$"),
                (STD_OUTPUT_HANDLE, "CONOUT$"),
                (STD_ERROR_HANDLE, "CONOUT$"),
            ] {
                let name = wide(name);
                let h = CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null_mut(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                );
                if !h.is_null() && h != (-1isize) as *mut c_void {
                    SetStdHandle(which, h);
                }
            }
            let title = wide(crate::APP_NAME);
            SetConsoleTitleW(title.as_ptr());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_standard_alphabet_and_padding() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64("ключ".as_bytes()), "0LrQu9GO0Yc=");
    }

    #[test]
    fn a_wrapped_line_counts_every_row_it_takes() {
        assert_eq!(wrapped_height("", 10), 1);
        assert_eq!(wrapped_height("abcdefghij", 10), 1);
        assert_eq!(wrapped_height("abcdefghijk", 10), 2);
        assert_eq!(wrapped_height("ab\ncd", 10), 2);
        // Cyrillic is one column per letter, not one per byte.
        assert_eq!(wrapped_height("ключключкл", 10), 1);
    }
}
