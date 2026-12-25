//! The switch layer: every capability the window can turn on or off, and the
//! one worker thread that does it.
//!
//! The console build expressed this as numbered menu items, each a script that
//! printed as it went. A switch needs three things a menu item never did: an
//! honest *enable*, an *undo* that is its exact mirror, and a read-only *state*
//! query so the switch can be drawn where the system actually is rather than
//! where the user last left it.
//!
//! ## What is load-bearing here
//!
//! The order of the steps, not the steps. Every sequence below is a documented
//! bug fix and is marked with the invariant it encodes:
//!
//! * **I5** — the relay comes up *before* the NRPT rules, because the rules name
//!   it as the first nameserver.
//! * **I20** — nothing may be re-patching while an unpatch runs, so both
//!   watchdogs stop first and are put back afterwards.
//! * **I39** — the legacy CA comes out *last*, and only once the relay is
//!   current; pulling it from under an old relay kills every gate request.
//! * **I45** — an undo path has no fast exit. Every step runs, each is judged on
//!   its own, failures are collected. `?` between undo steps is the bug.
//! * **I52/I53/I54** — the proxy variable is written only after the legacy pair
//!   is gone, no foreign proxy exists, the rename landed, and something actually
//!   answers on the port.
//!
//! ## Threading
//!
//! One worker, one queue, for everything that touches the system. Not for
//! tidiness: `setup_dns_nrpt` is remove-then-add with no lock, `enable`/`disable`
//! both drive the same image name, and two patch runs race the same files. A
//! second worker would interleave them into a half-installed state.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use crate::settings::Settings;
use crate::utils::is_admin;
use crate::{background, dns, endpoint, patch_binary, proxy, upstream};

/// Everything the UI can flip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cap {
    /// Switch 1: the client patch that lifts the account-region block.
    ClientPatch,
    /// Re-applies the patch after Antigravity updates itself.
    Watchdog,
    /// The DNS half of the 400 bypass: local relay + NRPT rules.
    Dns,
    /// Our own CONNECT proxy, named by the private env var the patch installs.
    LocalProxy,
    /// The user's own HTTP proxy.
    OwnProxy,
    GroupProxy,
    /// Whether the DNS pool rotates, or only its first enabled member answers.
    DnsRotation,
    // `VpnDetect` is gone (D25): the layer no longer stands down for a tunnel,
    // so there is nothing left for that switch to decide. `settings.vpn_detect`
    // stays in the file so an older build reading it still finds the field.
}

impl Cap {
    /// Windows gates the DNS layer behind UAC. Without admin these do not fail —
    /// the cmdlets carry `-ErrorAction SilentlyContinue` — they quietly do
    /// nothing, which is exactly the way a switch ends up lying.
    pub fn needs_admin(self) -> bool {
        cfg!(target_os = "windows") && matches!(self, Cap::Dns | Cap::Watchdog)
    }

    pub fn title(self) -> &'static str {
        match self {
            Cap::ClientPatch => "Разблокировать вход в аккаунт",
            Cap::Watchdog => "Автопатч Antigravity",
            Cap::Dns => "Обход через DNS",
            Cap::LocalProxy => "Локальный прокси",
            Cap::OwnProxy => "Свой HTTP-прокси",
            Cap::GroupProxy => "Лицензия FREE",
            Cap::DnsRotation => "Ротация DNS-серверов",
        }
    }
}

/// Where a capability actually is, as opposed to where the user put the switch.
#[derive(Debug, Clone, PartialEq)]
pub enum State {
    On,
    Off,
    /// On, but not the whole way — some installs patched and some not, or rules
    /// present with the relay down.
    Partial(String),
    /// **Off**, with a line saying what being off costs. Draws as an off switch.
    ///
    /// Not a flavour of `Partial`, and the difference is a bug that shipped:
    /// `is_on()` is true for `Partial`, so a switch whose off state was described
    /// with one drew itself back **on** the moment the worker's snapshot landed —
    /// «Сверять TLS» and «Ротация» could not be turned off at all, while the log
    /// said they had been. A note is a note; whether the thing is on is a
    /// separate question and now has a separate variant.
    OffNote(String),
    /// Cannot be turned on right now, and the reason is not the user's mistake:
    /// no admin, a foreign proxy that outranks ours, a VPN the layer stood down
    /// for. Drawn as an off switch with the reason next to it.
    Blocked(String),
}

impl State {
    pub fn is_on(&self) -> bool {
        matches!(self, State::On | State::Partial(_))
    }
    pub fn note(&self) -> Option<&str> {
        match self {
            State::Partial(s) | State::Blocked(s) | State::OffNote(s) => Some(s),
            _ => None,
        }
    }
}

/// One Antigravity *kind*, as the paths list draws it.
///
/// There is a row per kind rather than per found install, and it survives the
/// kind not being installed: an empty row with a pencil is how a user says
/// "it is here, you missed it". A list that only shows what was found gives
/// them nowhere to say it.
#[derive(Debug, Clone)]
pub struct InstallRow {
    /// `None` when this kind was neither found nor pointed at by hand.
    pub path: Option<PathBuf>,
    pub label: &'static str,
    /// `None` while it has not been inspected yet — inspecting reads the whole
    /// Language Server binary, so it is not done on the drawing thread.
    pub patched: Option<bool>,
    /// Added by hand through the pencil, rather than found by the scan.
    pub manual: bool,
}

/// What the VPN measurement found, as the indicator draws it.
///
/// The distinction is the whole point and it is a measured one, not a guess: a
/// tunnel being up says nothing about whether *Antigravity* is inside it. Per-app
/// split tunnelling made "a VPN is connected" mean the opposite of what it looks
/// like, and reading it as "skip the rules" left the client in the blocked region
/// with no bypass at all (G29).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnSeen {
    /// No tunnel on the machine.
    None,
    /// A tunnel is up, but Antigravity's own sockets do not leave through it.
    NotCarryingClient,
    /// Measured: Antigravity's sockets leave through the tunnel.
    CarryingClient,
    /// Measured: some of them do and some do not — two language servers on
    /// different sides of a split tunnel, or sockets that outlived a rule
    /// change. The half inside faces the gate from wherever the tunnel exits.
    PartlyCarryingClient,
    /// A tunnel is up, and Antigravity's own traffic goes to **our** proxy — so
    /// the socket that faces the gate is the relay's, not the client's.
    ///
    /// The ordinary state for a patched client with the local-proxy route on,
    /// and the one the tool's own success created: excluding `language_server`
    /// from a VPN stopped meaning anything the moment it stopped making gate
    /// connections. Whether the *relay* is in the tunnel is a question this
    /// measurement does not answer (P34).
    ViaLocalProxy,
    /// A tunnel is up and there was nothing to read: Antigravity is not running,
    /// or has not dialled out yet.
    ///
    /// Its own variant because it used to be folded into `NotCarryingClient`,
    /// and that is the same mistake the tool forbids itself elsewhere — treating
    /// an absence of evidence as evidence (the resolver rule in CLAUDE.md). The
    /// window opens before Antigravity is started far more often than not, so
    /// the message every VPN user got was the confident and usually wrong «VPN
    /// активен, но Antigravity идёт мимо него». What the layer *does* is
    /// unchanged: no measurement still means the rules go in (S37).
    Unmeasured,
}

#[derive(Debug, Clone)]
pub struct ProviderRow {
    pub name: String,
    pub enabled: bool,
    /// False only for the «свой DNS» slot while the user has put nothing in it:
    /// drawn off and not switchable.
    pub available: bool,
}

/// A whole-system snapshot. Produced on the worker, rendered on the UI thread.
#[derive(Debug, Clone)]
pub struct Status {
    pub admin: bool,
    pub installs: Vec<InstallRow>,
    pub client_patch: State,
    pub watchdog: State,
    pub dns: State,
    pub local_proxy: State,
    pub own_proxy: State,
    pub group_proxy: State,
    pub own_proxy_configured: bool,
    pub group_proxy_configured: bool,
    pub dns_rotation: State,
    /// What the last measurement saw. `None` means it has not been taken yet;
    /// taking it spawns PowerShell, so it is not done on every refresh.
    pub vpn: Option<VpnSeen>,
    pub own_proxy_text: String,
    pub custom_dns_text: String,
    #[allow(dead_code)]
    pub paid_linux_direct_net: bool,
    pub paid_direct_bypass: String,
    pub telemetry_disable_claude: bool,
    pub claude_telemetry_offer: bool,
    pub telemetry_disable_vscode: bool,
    pub vscode_telemetry_offer: bool,
    pub relay_outdated: bool,
    /// Whether the relay task is registered *and* running. The raw fact, kept
    /// beside the `dns` row that already folds it into a verdict: the gate strip
    /// has to say "there is nobody to catch the next 400" without re-deriving it
    /// from a string meant for a switch.
    pub relay_running: bool,
    /// Whether our NRPT rules are in. The raw fact, beside `relay_running`, for
    /// the same reason: a running service with no rules is a bypass nobody's
    /// queries ever reach, and the status card has to be able to say so.
    pub rules: bool,
    pub providers: Vec<ProviderRow>,
    pub paid_apps: Vec<crate::paid::PaidAppStatus>,
    pub paid_cli_warnings: Vec<(crate::paid::PaidApp, String)>,
    pub paid_restart_needed: Vec<String>,
    pub desktop_wsl_distro: Option<String>,
    /// Where **our own** service's connections leave. `None` when there was
    /// nothing to read, or no tunnel to read it against.
    ///
    /// The half the client stopped being able to answer (G46), and the one that
    /// decides whether a provider serving only Russian addresses will serve us
    /// at all. Reported, never acted on: the stand-down decision is still the
    /// client's (D13, P34).
    pub relay_egress: Option<crate::egress::ClientEgress>,
}

impl Status {
    pub fn get(&self, cap: Cap) -> &State {
        match cap {
            Cap::ClientPatch => &self.client_patch,
            Cap::Watchdog => &self.watchdog,
            Cap::Dns => &self.dns,
            Cap::LocalProxy => &self.local_proxy,
            Cap::OwnProxy => &self.own_proxy,
            Cap::GroupProxy => &self.group_proxy,
            Cap::DnsRotation => &self.dns_rotation,
        }
    }

    /// The bypass master switch. Derived, never stored: it is on when any part
    /// of the bypass is, which keeps one truth instead of two.
    pub fn bypass_on(&self) -> bool {
        self.dns.is_on()
            || self.local_proxy.is_on()
            || self.group_proxy.is_on()
            || self.own_proxy.is_on()
    }
}

/// The parts of the bypass, in the order the master switch sends them.
///
/// Not the same in both directions. ON: the relay has to be answering before the
/// proxy variable may name it (I53) â€” the worker runs these in order, so DNS
/// finishes first. OFF: the variable comes off *before* the listener it names
/// goes away, or a sign-in that lands in between dials a dead port (G31).
pub fn bypass_order(on: bool, group_configured: bool) -> Vec<Cap> {
    if on {
        // The user's own proxy is theirs to switch on: it needs an address.
        let mut caps = vec![Cap::Dns, Cap::LocalProxy];
        if group_configured {
            caps.push(Cap::GroupProxy);
        }
        caps
    } else {
        vec![Cap::LocalProxy, Cap::OwnProxy, Cap::GroupProxy, Cap::Dns]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Step,
    Info,
    Ok,
    Warn,
    Err,
}

/// Worker → UI.
pub enum Event {
    Log(Level, String),
    Status(Box<Status>),
    /// `Some(what)` while an action runs, `None` when the queue drains. The UI
    /// dims the switches in between so a second click cannot queue a race.
    Busy(Option<String>),
    ProxySaved(Cap, Result<(), String>),
    CustomDnsSaved(Result<String, String>),
    PaidDirectBypassSaved(Result<String, String>),
    PaidRestartNeeded(Vec<String>),
    PatchLocked { path: PathBuf, label: String },
    Deactivated,
}

/// UI → worker.
pub enum Cmd {
    /// Persist the user's UI theme preference.
    SetTheme(crate::settings::ThemeMode),
    /// Persist whether PAID gateway connections skip IP_UNICAST_IF pinning.
    SetPaidSystemRoute(bool),
    /// Persist whether Linux PAID apps launch without `bwrap --unshare-net`.
    #[allow(dead_code)]
    SetPaidLinuxDirectNet(bool),
    /// Validate and persist direct-bypass destinations for the PAID proxy.
    SetPaidDirectBypass(String),
    /// Toggle safe telemetry disabling for Claude (Code and Desktop).
    SetTelemetryDisableClaude(bool),
    /// Dismiss the one-time Overview offer to disable telemetry for a newly installed Claude.
    DismissTelemetryOfferClaude,
    /// Background completion of `telemetry::sync_claude_async`.
    TelemetrySynced {
        enabled: bool,
        report: crate::telemetry::ClaudeSyncReport,
        explicit: bool,
    },
    /// Toggle safe telemetry disabling for VS Code (Stable & Insiders).
    SetTelemetryDisableVscode(bool),
    /// Dismiss the one-time Overview offer to disable telemetry for a newly installed VS Code.
    DismissTelemetryOfferVscode,
    /// Background completion of `telemetry::sync_vscode_async`.
    VscodeTelemetrySynced {
        enabled: bool,
        report: crate::telemetry::VscodeSyncReport,
        explicit: bool,
    },
    /// Ask the system again where the client's traffic leaves.
    ///
    /// Its own command because it is the one measurement that goes stale on its
    /// own — a user connects a VPN, or starts Antigravity, and nothing in this
    /// window was touched. Sent by the gate watcher, which knows when it is
    /// worth paying for (`gate`), and answered here because `ops` owns the
    /// measurement the DNS layer's decision is made from (I59).
    RemeasureVpn,
    /// The answer to the above, coming back from the thread it was taken on.
    ///
    /// It carries the relay's liveness too, because that is the other fact the
    /// gate strip shows and the other one that goes stale on its own — a relay
    /// can die while the window sits open, and until this arrived nothing
    /// re-read it short of the user flipping a switch. Both probes are cheap
    /// process spawns and neither belongs on the worker's queue.
    Probed {
        vpn: VpnSeen,
        relay: bool,
        relay_egress: Option<crate::egress::ClientEgress>,
    },
    /// Re-read the system *including* whether each install is patched, which
    /// means reading every Language Server binary end to end.
    #[allow(dead_code)]
    DeepRefresh,
    /// Re-read system state cheaply without re-scanning full Language Server binaries.
    RefreshSystem,
    /// Re-read running PAID processes to check whether any still need restart.
    RefreshPaidRestart,
    /// Repair Antigravity PAID configuration and restart stale Antigravity windows.
    FixPaidRestart,
    /// Switch Antigravity 2.0 Desktop from WSL backend back to Windows and relaunch it.
    SwitchDesktopFromWsl,
    #[cfg(target_os = "linux")]
    SetLinuxPaidRoute(crate::paid::PaidApp, bool, Option<PathBuf>),
    #[cfg(target_os = "linux")]
    SetAllLinuxPaidRoutes(bool),
    #[cfg(unix)]
    ConnectPaidPin(String),
    #[cfg(unix)]
    CheckPaidLicense,
    #[cfg(unix)]
    OpenPaidStorefront,
    #[cfg(windows)]
    ScanWsl,
    Set(Cap, bool),
    AddPath(PathBuf),
    #[allow(dead_code)]
    ForgetPath(PathBuf),
    /// The «Пропатчить» button of one install row.
    PatchInstall(PathBuf),
    /// Force-close processes holding an install's binaries and then patch it.
    ForcePatchInstall(PathBuf),
    /// The «Отменить патч» hover button of one install row.
    UnpatchInstall(PathBuf),
    SetOwnProxy { text: String, enable: bool },
    SetCustomDns(String),
    SetGroupKey { text: String, enable: bool },
    SetProvider(String, bool),
    /// The whole pool in the order the user dragged it into.
    ReorderProviders(Vec<String>),
    /// Everything on, in the order that works: the patch, auto-patch, then the
    /// bypass. The one button a user who is not a programmer needs.
    EnableAll,
    /// Puts the service back the way the switches say it should be: reinstalls
    /// the relay when it is missing, stopped or older than this build, rewrites
    /// the rules, restores the proxy variable.
    Repair,
    Deactivate,
    #[allow(dead_code)]
    Stop,
}

pub struct Worker {
    tx: Sender<Cmd>,
}

#[cfg(test)]
pub(crate) fn test_worker() -> (Worker, Receiver<Cmd>) {
    let (tx, rx) = mpsc::channel();
    (Worker { tx }, rx)
}

impl Worker {
    pub fn send(&self, cmd: Cmd) {
        // A closed worker means the app is going down; there is nothing useful
        // to do about it and nothing to tell the user.
        let _ = self.tx.send(cmd);
    }
}

/// Starts the worker. `wake` is called after every event so the UI thread
/// repaints — egui sleeps until something asks it not to.
pub fn spawn(events: Sender<Event>, wake: Box<dyn Fn() + Send>) -> Worker {
    let (tx, rx) = mpsc::channel::<Cmd>();
    // The worker keeps a sender of its own, for the one job it hands to a
    // thread and gets an answer back from (`RemeasureVpn`). It means the
    // channel never disconnects, so the loop does not end when the window drops
    // its `Worker` — which costs nothing here, because the window closing is the
    // process exiting.
    let own = tx.clone();
    std::thread::Builder::new()
        .name("ops".to_string())
        .spawn(move || run_worker(rx, own, events, wake))
        .ok();
    Worker { tx }
}

// ---------------------------------------------------------------------------
// The worker loop
// ---------------------------------------------------------------------------

struct Ctx {
    events: Sender<Event>,
    wake: Box<dyn Fn() + Send>,
    settings: Settings,
    /// Whether the *proxy variable* rename landed in this session's patch run.
    ///
    /// Not a process-wide flag: the console build died after one run, so a
    /// sticky "it landed" atomic was harmless there. A window that patches
    /// twice would inherit the first run's verdict and keep writing a variable
    /// that nothing reads any more. Reset on every patch.
    proxy_var_carried: Option<bool>,
    proxy_var_retryable: bool,
    /// What the last deep pass found, per install.
    ///
    /// A shallow refresh must not throw this away: reading a 150 MB binary is
    /// what makes the answer expensive, and without a memory every cheap refresh
    /// would blank the switch back to "not checked yet" — which reads as the
    /// patch having come undone.
    patched_seen: HashMap<PathBuf, bool>,
    /// Last VPN measurement. `egress::detect` drives PowerShell and is capped at
    /// a minute, so it is taken on the deep pass and after anything that could
    /// change it — never on a plain refresh.
    vpn: Option<VpnSeen>,
    /// Taken with it: where our own service's sockets sit.
    relay_egress: Option<crate::egress::ClientEgress>,
    /// The last snapshot that was actually asked of the system.
    ///
    /// What makes `Scan::Settings` possible: a switch that only writes a field of
    /// `settings.json` cannot have changed a scheduled task, an NRPT rule or an
    /// environment variable, so re-asking Windows about all three is pure latency
    /// — and it was about two seconds of it per flip, which is what «слишком
    /// много времени» was.
    last: Option<Status>,
    /// The raw pair `read_dns` needs, kept from the last system scan so the DNS
    /// row can be recomputed for a new `vpn_detect` without going near PowerShell.
    dns_probe: (bool, bool),
    /// `ensure_route_carrier` switched the local-proxy wish on, rather than the
    /// user: only then does letting go of the last route switch it off again.
    carrier_set_proxy: bool,
}

/// How much of the system a refresh is allowed to ask about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    /// Everything, including reading every Language Server binary end to end and
    /// re-measuring where the client's traffic leaves.
    Deep,
    /// Everything the system can be asked cheaply: tasks, rules, the proxy
    /// variable. Not the binaries.
    System,
    /// Nothing from the system. The last snapshot with the settings-derived
    /// fields recomputed — instant, and correct exactly for the switches that
    /// change nothing but a line in `settings.json`.
    Settings,
}

impl Ctx {
    fn log(&self, level: Level, msg: impl Into<String>) {
        let msg = msg.into();
        crate::portable_log::write("ops", &msg);
        let _ = self.events.send(Event::Log(level, msg));
        (self.wake)();
    }
    fn busy(&self, what: Option<&str>) {
        let _ = self.events.send(Event::Busy(what.map(|s| s.to_string())));
        (self.wake)();
    }
}

/// True while a VPN measurement is out at a thread. One at a time: the watcher
/// can ask again before the last answer is back, and two PowerShell probes
/// racing produce the same answer twice at twice the cost.
static MEASURING_VPN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn run_worker(
    rx: Receiver<Cmd>,
    own: Sender<Cmd>,
    events: Sender<Event>,
    wake: Box<dyn Fn() + Send>,
) {
    let mut ctx = Ctx {
        events,
        wake,
        settings: Settings::load(),
        proxy_var_carried: None,
        proxy_var_retryable: false,
        patched_seen: HashMap::new(),
        vpn: None,
        relay_egress: None,
        last: None,
        dns_probe: (false, false),
        carrier_set_proxy: false,
    };

    settle_decline(&mut ctx);
    push_status(&mut ctx, Scan::Deep);
    ctx.busy(None);

    let claude_installed = ctx
        .last
        .as_ref()
        .is_some_and(|s| claude_is_installed(&s.paid_apps));
    let vscode_installed = ctx
        .last
        .as_ref()
        .is_some_and(|s| vscode_is_installed(&s.paid_apps));
    let settled_claude = settle_telemetry_defaults_for(&mut ctx.settings, claude_installed);
    let settled_vscode = settle_vscode_telemetry_defaults_for(&mut ctx.settings, vscode_installed);
    if settled_claude || settled_vscode {
        ctx.settings.save();
        push_status(&mut ctx, Scan::Settings);
    }
    if ctx.settings.telemetry_disable_claude {
        let back = own.clone();
        crate::telemetry::sync_claude_async(true, move |enabled, report| {
            let _ = back.send(Cmd::TelemetrySynced {
                enabled,
                report,
                explicit: false,
            });
        });
    }
    if ctx.settings.telemetry_disable_vscode {
        let back = own.clone();
        crate::telemetry::sync_vscode_async(true, move |enabled, report| {
            let _ = back.send(Cmd::VscodeTelemetrySynced {
                enabled,
                report,
                explicit: false,
            });
        });
    }

    let housekeeping_changed = startup_housekeeping(&mut ctx);
    finish_startup_auto_patch(&mut ctx, housekeeping_changed);

    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::Stop => return,
            Cmd::SetTheme(mode) => {
                if ctx.settings.theme != mode {
                    ctx.settings.theme = mode;
                    ctx.settings.save();
                }
            }
            Cmd::SetPaidSystemRoute(on) => {
                if ctx.settings.paid_system_route != on {
                    ctx.settings.paid_system_route = on;
                    ctx.settings.save();
                    crate::paid::clear_system_fallback_latch();
                    push_status(&mut ctx, Scan::Settings);
                }
            }
            Cmd::SetPaidLinuxDirectNet(on) => {
                if ctx.settings.paid_linux_direct_net != on {
                    ctx.settings.paid_linux_direct_net = on;
                    ctx.settings.save();
                    let label = if on {
                        "Linux PAID: включён прямой доступ для инструментов (без bwrap)"
                    } else {
                        "Linux PAID: включена строгая песочница (bwrap)"
                    };
                    ctx.log(Level::Info, label);
                    push_status(&mut ctx, Scan::Settings);
                }
            }
            Cmd::SetPaidDirectBypass(text) => {
                let result = match crate::paid_bypass::normalize(&text) {
                    Ok(normalized) => {
                        ctx.settings.paid_direct_bypass = normalized.clone();
                        ctx.settings.save();
                        push_status(&mut ctx, Scan::Settings);
                        Ok(if normalized.is_empty() {
                            "Список исключений очищен".to_string()
                        } else {
                            "Сохранено".to_string()
                        })
                    }
                    Err(err) => Err(err),
                };
                let _ = ctx.events.send(Event::PaidDirectBypassSaved(result));
                (ctx.wake)();
            }
            Cmd::SetTelemetryDisableClaude(on) => {
                let changed = ctx.settings.telemetry_disable_claude != on
                    || ctx.settings.telemetry_claude_init
                        != crate::settings::TelemetryInit::Settled;
                if changed {
                    ctx.settings.telemetry_disable_claude = on;
                    ctx.settings.telemetry_claude_init =
                        crate::settings::TelemetryInit::Settled;
                    ctx.settings.save();
                    push_status(&mut ctx, Scan::Settings);
                    let back = own.clone();
                    crate::telemetry::sync_claude_async(on, move |enabled, report| {
                        let _ = back.send(Cmd::TelemetrySynced {
                            enabled,
                            report,
                            explicit: true,
                        });
                    });
                }
            }
            Cmd::DismissTelemetryOfferClaude => {
                if ctx.settings.telemetry_claude_init
                    != crate::settings::TelemetryInit::Settled
                {
                    ctx.settings.telemetry_claude_init =
                        crate::settings::TelemetryInit::Settled;
                    ctx.settings.save();
                    push_status(&mut ctx, Scan::Settings);
                }
            }
            Cmd::TelemetrySynced {
                enabled,
                report,
                explicit,
            } => {
                if let Some(summary) = report.summary(enabled) {
                    ctx.log(Level::Ok, summary);
                } else if explicit {
                    ctx.log(
                        Level::Info,
                        if enabled {
                            "Отключение телеметрии Claude включено"
                        } else {
                            "Отключение телеметрии Claude выключено"
                        },
                    );
                }
                for warning in report.warnings {
                    ctx.log(Level::Warn, format!("Телеметрия Claude: {warning}"));
                }
            }
            Cmd::SetTelemetryDisableVscode(on) => {
                let changed = ctx.settings.telemetry_disable_vscode != on
                    || ctx.settings.telemetry_vscode_init
                        != crate::settings::TelemetryInit::Settled;
                if changed {
                    ctx.settings.telemetry_disable_vscode = on;
                    ctx.settings.telemetry_vscode_init =
                        crate::settings::TelemetryInit::Settled;
                    ctx.settings.save();
                    push_status(&mut ctx, Scan::Settings);
                    let back = own.clone();
                    crate::telemetry::sync_vscode_async(on, move |enabled, report| {
                        let _ = back.send(Cmd::VscodeTelemetrySynced {
                            enabled,
                            report,
                            explicit: true,
                        });
                    });
                }
            }
            Cmd::DismissTelemetryOfferVscode => {
                if ctx.settings.telemetry_vscode_init
                    != crate::settings::TelemetryInit::Settled
                {
                    ctx.settings.telemetry_vscode_init =
                        crate::settings::TelemetryInit::Settled;
                    ctx.settings.save();
                    push_status(&mut ctx, Scan::Settings);
                }
            }
            Cmd::VscodeTelemetrySynced {
                enabled,
                report,
                explicit,
            } => {
                if let Some(summary) = report.summary(enabled) {
                    ctx.log(Level::Ok, summary);
                } else if explicit {
                    ctx.log(
                        Level::Info,
                        if enabled {
                            "Отключение телеметрии VS Code включено"
                        } else {
                            "Отключение телеметрии VS Code выключено"
                        },
                    );
                }
                for warning in report.warnings {
                    ctx.log(Level::Warn, format!("Телеметрия VS Code: {warning}"));
                }
            }
            // Off the queue, not on it. The measurement drives PowerShell and
            // takes seconds; on the queue, a user flipping a switch in the
            // middle of one would watch it snap back until it finished — G42's
            // lesson, applied to a job nobody asked for. No `busy` marker
            // either, for the same reason: nothing the user is waiting on is
            // running.
            Cmd::RemeasureVpn => {
                use std::sync::atomic::Ordering;
                if !MEASURING_VPN.swap(true, Ordering::SeqCst) {
                    let back = own.clone();
                    let spawned = std::thread::Builder::new()
                        .name("vpn-probe".to_string())
                        .spawn(move || {
                            let (vpn, relay_egress) = measure_vpn();
                            let relay = background::is_enabled()
                                && background::is_running()
                                && relay_reporting();
                            MEASURING_VPN.store(false, Ordering::SeqCst);
                            let _ = back.send(Cmd::Probed {
                                vpn,
                                relay,
                                relay_egress,
                            });
                        });
                    if spawned.is_err() {
                        // Or the flag would stay raised and this window would
                        // never measure again.
                        MEASURING_VPN.store(false, Ordering::SeqCst);
                    }
                }
            }
            Cmd::Probed {
                vpn,
                relay,
                relay_egress,
            } => {
                let before = ctx.vpn;
                ctx.vpn = Some(vpn);
                ctx.relay_egress = relay_egress;
                if before.is_some() && before != ctx.vpn {
                    if let Some(line) = vpn_change_line(vpn) {
                        ctx.log(Level::Info, line);
                    }
                }
                // The raw half of `dns_probe`, refreshed without re-asking
                // Windows about rules: the relay is the one of the two that
                // stops on its own.
                ctx.dns_probe.1 = relay;
                push_status(&mut ctx, Scan::Settings);
            }
            Cmd::DeepRefresh => {
                ctx.busy(Some("Проверка установок"));
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            Cmd::RefreshSystem => {
                push_status(&mut ctx, Scan::System);
            }
            Cmd::RefreshPaidRestart => {
                #[cfg(windows)]
                let list = crate::paid_windows::paid_apps_needing_restart()
                    .into_iter()
                    .map(str::to_string)
                    .collect();
                #[cfg(not(windows))]
                let list = Vec::new();
                let _ = ctx.events.send(Event::PaidRestartNeeded(list));
                (ctx.wake)();
            }
            Cmd::FixPaidRestart => {
                ctx.busy(Some("Чиню и перезапускаю Antigravity"));
                #[cfg(windows)]
                match crate::paid_windows::restart_paid_antigravity_for_user() {
                    Ok((restarted, remaining)) => {
                        if !restarted.is_empty() {
                            ctx.log(
                                Level::Ok,
                                format!("Перезапущено для PAID: {}", restarted.join(", ")),
                            );
                        } else if remaining.is_empty() {
                            ctx.log(
                                Level::Ok,
                                "Параметры PAID проверены и синхронизированы.",
                            );
                        }
                        if !remaining.is_empty() {
                            let has_cli = remaining.iter().any(|name| {
                                matches!(
                                    name.as_str(),
                                    "Antigravity CLI" | "Claude Code" | "Codex CLI"
                                )
                            });
                            let suffix = if has_cli {
                                " (для CLI полностью закройте все окна терминала и откройте заново)"
                            } else {
                                ""
                            };
                            ctx.log(
                                Level::Warn,
                                format!(
                                    "Перезапустите вручную для PAID: {}{suffix}",
                                    remaining.join(", ")
                                ),
                            );
                        }
                        let _ = ctx.events.send(Event::PaidRestartNeeded(remaining));
                    }
                    Err(error) => ctx.log(Level::Err, format!("Не удалось починить PAID: {error}")),
                }
                push_status(&mut ctx, Scan::System);
                ctx.busy(None);
            }
            Cmd::SwitchDesktopFromWsl => {
                ctx.busy(Some("Переключаю Antigravity на Windows"));
                #[cfg(windows)]
                match crate::paid_windows::switch_antigravity_desktop_to_windows() {
                    Ok(Some(distro)) => ctx.log(
                        Level::Ok,
                        format!(
                            "Antigravity переключён с WSL ({distro}) на Windows и перезапущен."
                        ),
                    ),
                    Ok(None) => ctx.log(
                        Level::Ok,
                        "WSL-режим Antigravity отключён, приложение перезапущено на Windows.",
                    ),
                    Err(error) => ctx.log(
                        Level::Err,
                        format!("Не удалось переключить Antigravity на Windows: {error}"),
                    ),
                }
                push_status(&mut ctx, Scan::Settings);
                ctx.busy(None);
            }
            Cmd::Set(cap, on) => {
                ctx.busy(Some(cap.title()));
                let relay_before = ctx.dns_probe.1;
                let lp_before = ctx.settings.local_proxy;
                apply(&mut ctx, cap, on);
                ctx.settings.save();
                let scan = if cap == Cap::GroupProxy
                    && (ctx.settings.local_proxy != lp_before
                        || (!relay_before && on)
                        || (!ctx.settings.dns && !on))
                {
                    Scan::System
                } else {
                    scan_after(cap)
                };
                push_status(&mut ctx, scan);
                // Turning auto-patch on is asking for Antigravity to be patched;
                // waiting for the watchdog's next poll would show the switch on
                // and the install still grey.
                if cap == Cap::Watchdog && on && auto_patch_found(&mut ctx) {
                    push_status(&mut ctx, Scan::Deep);
                }
                ctx.busy(None);
            }
            Cmd::AddPath(p) => {
                if !ctx.settings.manual_paths.contains(&p) {
                    ctx.settings.manual_paths.push(p);
                    ctx.settings.save();
                }
                #[cfg(windows)]
                if is_admin()
                    && ctx.settings.auto_patch_wanted()
                    && background::is_watchdog_enabled()
                {
                    let _ = crate::launch_guard::uninstall();
                }
                ctx.busy(Some("Проверка установок"));
                push_status(&mut ctx, Scan::Deep);
                // The path the user just pointed at is an install found at last.
                if auto_patch_found(&mut ctx) {
                    push_status(&mut ctx, Scan::Deep);
                }
                ctx.busy(None);
            }
            Cmd::PatchInstall(p) => {
                let label = crate::install_label(&p);
                if has_locked_binary(&p) {
                    let _ = ctx.events.send(Event::PatchLocked {
                        path: p,
                        label: label.to_string(),
                    });
                    (ctx.wake)();
                    continue;
                }
                ctx.busy(Some("Патч"));
                let wrote = patch_found(&mut ctx, vec![(label, p.clone())], true);
                if !wrote && has_locked_binary(&p) {
                    let _ = ctx.events.send(Event::PatchLocked {
                        path: p,
                        label: label.to_string(),
                    });
                } else if !wrote {
                    ctx.log(Level::Warn, format!("{}: патч не записан, см. выше", label));
                }
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            Cmd::ForcePatchInstall(p) => {
                ctx.busy(Some("Патч"));
                let label = crate::install_label(&p);
                force_close_install(&p);
                if !patch_found(&mut ctx, vec![(label, p)], true) {
                    ctx.log(Level::Warn, format!("{}: патч не записан, см. выше", label));
                }
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            Cmd::UnpatchInstall(p) => {
                ctx.busy(Some("Снятие патча"));
                unpatch_single_install(&mut ctx, &p);
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            Cmd::ForgetPath(p) => {
                ctx.settings.manual_paths.retain(|x| x != &p);
                ctx.settings.save();
                push_status(&mut ctx, Scan::System);
            }
            Cmd::SetOwnProxy { text, enable } => {
                ctx.busy(Some("Проверка прокси"));
                let enable = enable
                    || ctx.settings.own_proxy_enabled
                    || ctx.last.as_ref().is_some_and(|status| status.own_proxy.is_on());
                let result = set_own_proxy(&mut ctx, &text, enable);
                push_status(&mut ctx, Scan::System);
                proxy_saved(&ctx, Cap::OwnProxy, result);
                ctx.busy(None);
            }
            Cmd::SetCustomDns(text) => {
                let result = set_custom_dns(&mut ctx, &text);
                if result.is_ok() {
                    ctx.settings.save();
                    push_status(&mut ctx, Scan::Settings);
                }
                let _ = ctx.events.send(Event::CustomDnsSaved(result));
                (ctx.wake)();
            }
            Cmd::SetGroupKey { text, enable } => {
                ctx.busy(Some("Проверка ключа"));
                let relay_before = ctx.dns_probe.1;
                let lp_before = ctx.settings.local_proxy;
                let result = set_group_key(&mut ctx, &text, enable);
                if result.is_ok() {
                    let scan = if ctx.settings.local_proxy != lp_before
                        || (!relay_before && ctx.settings.group_proxy_wanted())
                    {
                        Scan::System
                    } else {
                        scan_after(Cap::GroupProxy)
                    };
                    push_status(&mut ctx, scan);
                }
                proxy_saved(&ctx, Cap::GroupProxy, result);
                ctx.busy(None);
            }
            Cmd::EnableAll => {
                ctx.busy(Some("Включаю"));
                enable_all(&mut ctx);
                ctx.settings.save();
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            #[cfg(target_os = "linux")]
            Cmd::SetLinuxPaidRoute(app, paid, install) => {
                ctx.busy(Some("Меняю маршрут приложения"));
                if paid && app != crate::paid::PaidApp::GeminiDesktop {
                    if let Err(error) = crate::paid::require_paid() {
                        let message = format!("{}: {error}", app.label());
                        ctx.log(Level::Err, &message);
                        push_status(&mut ctx, Scan::System);
                        ctx.busy(None);
                        continue;
                    }
                }
                match crate::paid_linux_entries::set(app, install.as_deref(), paid) {
                    Ok(()) => {
                        if paid {
                            if let Some(warn) =
                                crate::paid_linux_entries::path_shadow_warning(app, install.as_deref())
                            {
                                ctx.log(Level::Warn, format!("{}: {warn}", app.label()));
                            } else {
                                ctx.log(
                                    Level::Ok,
                                    format!("{}: PAID со следующего запуска.", app.label()),
                                );
                            }
                        } else {
                            let mode = if app.supports_free() {
                                "FREE"
                            } else {
                                "PAID отключён"
                            };
                            ctx.log(
                                Level::Ok,
                                format!("{}: {mode} со следующего запуска.", app.label()),
                            );
                        }
                    }
                    Err(error) => {
                        let message = format!("{}: {error}", app.label());
                        ctx.log(Level::Err, &message);
                    }
                }
                push_status(&mut ctx, Scan::System);
                ctx.busy(None);
            }
            #[cfg(target_os = "linux")]
            Cmd::SetAllLinuxPaidRoutes(paid) => {
                ctx.busy(Some(if paid { "Включаю PAID" } else { "Отключаю PAID" }));
                if paid {
                    if let Err(error) = crate::paid::require_paid() {
                        ctx.log(Level::Err, format!("PAID: {error}"));
                        push_status(&mut ctx, Scan::System);
                        ctx.busy(None);
                        continue;
                    }
                }
                let installs = collect_install_rows_fast();
                let statuses = crate::paid_linux_entries::statuses(&installs);
                if paid {
                    let targets: Vec<_> = statuses
                        .iter()
                        .filter(|s| s.found && s.app.include_in_bulk() && !s.active)
                        .collect();
                    if targets.is_empty() && !statuses.iter().any(|s| s.active) {
                        ctx.log(
                            Level::Warn,
                            "Приложения для общей активации PAID не найдены.",
                        );
                    }
                    for s in targets {
                        let install =
                            crate::paid_linux_entries::preferred_install_for(s.app, &installs);
                        match crate::paid_linux_entries::set(s.app, install.as_deref(), true) {
                            Ok(()) => {
                                if let Some(warn) = crate::paid_linux_entries::path_shadow_warning(
                                    s.app,
                                    install.as_deref(),
                                ) {
                                    ctx.log(Level::Warn, format!("{}: {warn}", s.app.label()));
                                } else {
                                    ctx.log(
                                        Level::Ok,
                                        format!("{}: PAID со следующего запуска.", s.app.label()),
                                    );
                                }
                            }
                            Err(error) => ctx.log(
                                Level::Err,
                                format!("{}: {error}", s.app.label()),
                            ),
                        }
                    }
                } else {
                    for s in statuses.iter().filter(|s| s.active) {
                        let install =
                            crate::paid_linux_entries::preferred_install_for(s.app, &installs);
                        match crate::paid_linux_entries::set(s.app, install.as_deref(), false) {
                            Ok(()) => {
                                let mode = if s.app.supports_free() {
                                    "FREE"
                                } else {
                                    "PAID отключён"
                                };
                                ctx.log(
                                    Level::Ok,
                                    format!("{}: {mode} со следующего запуска.", s.app.label()),
                                );
                            }
                            Err(error) => ctx.log(
                                Level::Err,
                                format!("{}: {error}", s.app.label()),
                            ),
                        }
                    }
                }
                push_status(&mut ctx, Scan::System);
                ctx.busy(None);
            }
            #[cfg(unix)]
            Cmd::ConnectPaidPin(raw_pin) => {
                ctx.busy(Some("Подключение к лицензии PAID"));
                let res = (|| -> Result<(), String> {
                    let pin = crate::paid::normalize_connect_pin(&raw_pin)?;
                    let device = load_or_rotate_paid_device()?;
                    let license = device.connect_with_pin(&pin).map_err(String::from)?;
                    if let Err(error) = crate::paid::save_license_cache(&crate::paid::LicenseCache {
                        device_code: device.code,
                        checked_at: crate::gate::now_unix(),
                        eligible: license.eligible,
                        started: license.started,
                        expires_at: license.expires_at,
                        reason: license.reason,
                        device_usage: license.device_usage,
                    }) {
                        ctx.log(Level::Warn, format!("Не удалось сохранить статус PAID: {error}"));
                    }
                    Ok(())
                })();
                match res {
                    Ok(()) => {
                        ctx.log(Level::Ok, "Устройство подключено к лицензии PAID.");
                        push_status(&mut ctx, Scan::Settings);
                    }
                    Err(error) => ctx.log(Level::Err, format!("PAID: {error}")),
                }
                ctx.busy(None);
            }
            #[cfg(unix)]
            Cmd::CheckPaidLicense => {
                ctx.busy(Some("Проверка лицензии PAID"));
                match crate::paid::require_paid() {
                    Ok(()) => ctx.log(
                        Level::Ok,
                        format!(
                            "Лицензия PAID: {}.",
                            crate::paid::cached_license_summary()
                        ),
                    ),
                    Err(error) => ctx.log(Level::Warn, format!("Лицензия PAID: {error}")),
                }
                push_status(&mut ctx, Scan::Settings);
                ctx.busy(None);
            }
            #[cfg(unix)]
            Cmd::OpenPaidStorefront => {
                ctx.busy(Some("Открываем Витрину PAID"));
                let res = (|| -> Result<String, String> {
                    let device = load_or_rotate_paid_device()?;
                    device.register().map_err(String::from)?;
                    Ok(device.code)
                })();
                match res {
                    Ok(code) => {
                        let _ = crate::utils::set_clipboard_text(&code);
                        crate::utils::open_url_as_user(&format!(
                            "https://nova.gratis/store/#code={code}"
                        ));
                        ctx.log(
                            Level::Info,
                            "Витрина открыта в браузере (для терминала по SSH используйте 8-значный код подключения с основного устройства).",
                        );
                    }
                    Err(error) => ctx.log(Level::Err, format!("PAID: {error}")),
                }
                push_status(&mut ctx, Scan::Settings);
                ctx.busy(None);
            }
            #[cfg(windows)]
            Cmd::ScanWsl => {
                ctx.busy(Some("Поиск agy в WSL"));
                let found = crate::paid_wsl::scan_all_distros();
                if found.is_empty() {
                    ctx.log(Level::Warn, "Antigravity CLI (agy) не найден в дистрибутивах WSL.");
                } else {
                    for inst in &found {
                        ctx.log(
                            Level::Ok,
                            format!("WSL {}: найден agy в {}", inst.distro, inst.linux_dir),
                        );
                    }
                }
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            Cmd::Deactivate => {
                ctx.busy(Some("Полная деактивация"));
                if cfg!(windows) && !is_admin() {
                    ctx.log(Level::Err, "Для полной деактивации запустите анлокер от администратора.");
                    ctx.busy(None);
                    continue;
                }
                ctx.settings.client_patch = false;
                ctx.settings.auto_patch = false;
                ctx.settings.patch_declined = true;
                ctx.settings.dns = false;
                ctx.settings.local_proxy = false;
                ctx.settings.group_proxy = false;
                ctx.settings.own_proxy_enabled = false;
                if !ctx.settings.save() {
                    ctx.log(Level::Err, "Не удалось сохранить отключение автопатча; откат не начат.");
                    ctx.busy(None);
                    continue;
                }
                let mut errors = crate::deactivate::run(&ctx.settings.manual_paths);
                #[cfg(windows)]
                if let Err(error) = crate::windows_shell::startup(Some(false)) {
                    errors.push(format!("Автозапуск AI Unlocker: {error}"));
                }
                if errors.is_empty() {
                    let _ = ctx.events.send(Event::Deactivated);
                    (ctx.wake)();
                    return;
                }
                for error in errors {
                    ctx.log(Level::Err, error);
                }
                ctx.log(Level::Warn, "Деактивация не завершена. Устраните ошибки и повторите.");
                push_status(&mut ctx, Scan::Deep);
                ctx.busy(None);
            }
            Cmd::Repair => {
                ctx.busy(Some("Чиню службу обхода"));
                repair(&mut ctx);
                ctx.settings.save();
                push_status(&mut ctx, Scan::System);
                ctx.busy(None);
            }
            Cmd::ReorderProviders(order) => {
                ctx.settings.provider_order = order;
                ctx.settings.save();
                ctx.log(
                    Level::Info,
                    match first_enabled_provider(&ctx.settings) {
                        Some(n) => format!("Порядок DNS изменён, первый — {}", n),
                        None => "Порядок DNS изменён.".to_string(),
                    },
                );
                // The order is ours alone — nothing on the machine changed, so
                // there is nothing on the machine to re-read.
                push_status(&mut ctx, Scan::Settings);
            }
            Cmd::SetProvider(name, on) => {
                ctx.settings.set_provider_enabled(&name, on);
                // Never let the last one go: an empty pool is a dead DNS layer
                // that still draws as installed.
                if all_providers_disabled(&ctx.settings) {
                    ctx.settings.set_provider_enabled(&name, true);
                    ctx.log(
                        Level::Warn,
                        "Нельзя отключить все DNS-серверы — хотя бы один должен остаться.",
                    );
                } else {
                    ctx.log(
                        Level::Info,
                        format!(
                            "DNS-сервер {} {}",
                            name,
                            if on {
                                "включён"
                            } else {
                                "отключён"
                            }
                        ),
                    );
                }
                ctx.settings.save();
                // The switch is shown as flipped **now**: the file is written and
                // the relay re-reads it within seconds. Rewriting the NRPT rules
                // is PowerShell and takes a second or more, so it comes after,
                // and only when the flipped provider is one of the addresses
                // those rules list (a DoH or user-typed server is not).
                push_status(&mut ctx, Scan::Settings);
                let in_rules = crate::resolvers::udp_provider_names()
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&name));
                if in_rules && reapply_dns_rules(&mut ctx) {
                    // Only when the rules were actually rewritten is there
                    // anything new on the machine to read back.
                    push_status(&mut ctx, Scan::System);
                }
            }
        }
    }
}

#[cfg(unix)]
fn load_or_rotate_paid_device() -> Result<crate::paid::Device, String> {
    if crate::paid::Device::exists() {
        match crate::paid::Device::load() {
            Ok(device) => {
                let auth_required = crate::paid::load_license_cache(&device.code)
                    .and_then(|c| c.reason)
                    == Some(crate::paid::LicenseReason::AuthorizationRequired);
                if auth_required {
                    crate::paid::Device::rotate()
                } else {
                    Ok(device)
                }
            }
            Err(_) => crate::paid::Device::rotate(),
        }
    } else {
        crate::paid::Device::load_or_create()
    }
}

/// The one thing that runs on its own, before the user has touched anything.
///
/// `refresh_pinned_hosts` exists because the host routes that keep our queries
/// off a VPN survive a reboot only while the network stays the same. It is also
/// the one call that can turn a switch off by itself: with the client measured
/// inside a tunnel it strips the rules outright (G29). In a console that was
/// invisible and harmless; in a window it reads as the tool spontaneously
/// disabling itself, so the flip is watched for and explained.
fn startup_housekeeping(ctx: &mut Ctx) -> bool {
    let mut changed = false;
    #[cfg(windows)]
    let _ = crate::launch_guard::uninstall();
    #[cfg(windows)]
    let paid_startup = {
        let apps = crate::paid::active_apps();
        if apps.is_empty()
            || (crate::paid_windows::verify_kill_switch(&apps).is_ok()
                && !background::relay_is_outdated())
        {
            false
        } else {
            ctx.busy(Some("Настраиваем защиту PAID…"));
            match crate::paid_windows::transition_apps_with_report(&apps) {
                Ok(warning) => {
                    ctx.settings = Settings::load();
                    ctx.log(Level::Ok, "Защита PAID применена автоматически.");
                    if let Some(msg) = warning {
                        ctx.log(Level::Warn, msg);
                    }
                }
                Err(error) => ctx.log(
                    Level::Err,
                    format!("Автоматическая настройка защиты PAID: {error}"),
                ),
            }
            ctx.busy(None);
            true
        }
    };
    #[cfg(not(windows))]
    let paid_startup = false;
    if paid_startup {
        changed = true;
    }
    if crate::update::started_after_install() && !paid_startup && refresh_installed_services(ctx) {
        changed = true;
    }
    if !cfg!(target_os = "windows") || !is_admin() {
        return changed;
    }
    #[cfg(windows)]
    if matches!(crate::launch_guard::updater_busy(&crate::watchdog::updater_dirs()), Ok(false)) {
        if ctx.settings.auto_patch_wanted()
            && background::relay_is_outdated()
            && background::is_watchdog_enabled()
        {
            set_watchdog(ctx, true);
            changed = true;
        }
        match crate::sidecar::reap_orphans() {
            Ok(n) if n > 0 => ctx.log(Level::Info, format!("Закрыто осиротевших процессов Antigravity: {n}")),
            Ok(_) => {},
            Err(e) => ctx.log(Level::Warn, format!("Не удалось убрать фоновые процессы: {e}")),
        }
    }
    let before = dns::is_nrpt_applied();
    dns::refresh_pinned_hosts();
    dns::invalidate_cache();
    let after = dns::is_nrpt_applied();
    if before != after {
        changed = true;
    }
    if before && !after {
        ctx.log(
            Level::Warn,
            "Antigravity идёт через активный VPN — правила DNS сняты, чтобы не перебивать \
             ваш туннель. Выключите VPN и включите «Обход через DNS» заново.",
        );
    }
    changed
}

fn refresh_installed_services(ctx: &mut Ctx) -> bool {
    let relay = background::is_enabled();
    let watchdog = background::is_watchdog_enabled();
    if !relay && !watchdog {
        return false;
    }
    #[cfg(windows)]
    if !is_admin() {
        ctx.log(Level::Info, "Для обновления фоновых служб перезапустите AI Unlocker от имени администратора.");
        return false;
    }
    let result = if relay {
        background::ensure_running()
    } else {
        background::enable_watchdog()
    };
    if let Err(error) = result {
        ctx.log(Level::Warn, format!("Не удалось обновить фоновую службу: {error}"));
    }
    true
}

/// Whether the provider can be asked at all: everything can, except the user's
/// own slot while it is empty.
fn provider_available(s: &Settings, name: &str) -> bool {
    name != crate::resolvers::CUSTOM_NAME || !s.custom_dns.trim().is_empty()
}

/// What the window draws: switched on **and** there is something to ask.
fn provider_on(s: &Settings, name: &str) -> bool {
    s.provider_enabled(name) && provider_available(s, name)
}

fn all_providers_disabled(s: &Settings) -> bool {
    crate::resolvers::provider_names()
        .iter()
        .all(|n| !provider_on(s, n))
}

/// The one that answers when rotation is off: first in pool order that the user
/// has not switched off. Pool order is by measured substitution, so its head is
/// the one most likely to still be substituting.
fn first_enabled_provider(s: &Settings) -> Option<&'static str> {
    crate::resolvers::ordered_provider_names()
        .into_iter()
        .find(|n| provider_on(s, n))
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// How much of the system has to be re-read after `cap` was flipped.
///
/// The rule is "what could this switch have changed", not "how important is it":
/// `VerifyTls`, `VpnDetect` and `GroupProxy` write one field of `settings.json`
/// and nothing else, so asking Windows about scheduled tasks, NRPT rules and the
/// user environment afterwards is two seconds of latency buying a byte-identical
/// answer.
fn scan_after(cap: Cap) -> Scan {
    match cap {
        // The one action that changes what is *inside* the binaries, so the one
        // that has to pay for re-reading them.
        Cap::ClientPatch => Scan::Deep,
        Cap::Watchdog | Cap::Dns | Cap::LocalProxy | Cap::OwnProxy | Cap::DnsRotation => {
            Scan::System
        }
        Cap::GroupProxy => Scan::Settings,
    }
}

fn push_status(ctx: &mut Ctx, scan: Scan) {
    // The measurement answers "do the client's own sockets leave through a
    // tunnel", which no switch in this window changes — only what we then do
    // about it. So it is taken on the deep pass and when it has never been
    // taken, and a settings flip inherits it rather than paying a PowerShell
    // round trip to be told the same thing.
    if scan == Scan::Deep || ctx.vpn.is_none() {
        let (vpn, relay_egress) = measure_vpn();
        ctx.vpn = Some(vpn);
        ctx.relay_egress = relay_egress;
    }

    let status = match scan {
        Scan::Settings => match ctx.last.clone() {
            Some(prev) => settings_only_status(ctx, prev),
            // Nothing to reuse yet (a flip before the first snapshot landed):
            // ask properly rather than invent a snapshot.
            None => read_status(ctx, false),
        },
        Scan::System => read_status(ctx, false),
        Scan::Deep => read_status(ctx, true),
    };

    if scan == Scan::Deep {
        ctx.patched_seen = status
            .installs
            .iter()
            .filter_map(|r| match (&r.path, r.patched) {
                (Some(p), Some(v)) => Some((p.clone(), v)),
                _ => None,
            })
            .collect();
    }
    ctx.last = Some(status.clone());
    let _ = ctx.events.send(Event::Status(Box::new(status)));
    (ctx.wake)();
}

/// The last snapshot with every settings-derived field recomputed, and nothing
/// asked of the machine.
///
/// The DNS row is included because it is settings-derived *in part*: whether a
/// measured tunnel blocks it depends on `vpn_detect`. It is rebuilt from the raw
/// pair the last system scan kept, so a settings-only flip updates the row
/// it governs without going near a scheduled task.
fn settings_only_status(ctx: &Ctx, prev: Status) -> Status {
    let (rules, relay) = ctx.dns_probe;
    Status {
        dns: dns_state(
            prev.admin,
            rules,
            relay,
            ctx.vpn,
            ctx.settings.vpn_detect,
            ctx.settings.dns,
        ),
        // Not `..prev`: `Cmd::Probed` refreshes this behind the window's back,
        // and a row carried forward from the last system scan would say a relay
        // that died an hour ago is still running.
        relay_running: relay,
        rules,
        own_proxy_text: own_proxy_display(&ctx.settings),
        vpn: ctx.vpn,
        relay_egress: ctx.relay_egress,
        ..prev
    }
    .with_settings_switches(&ctx.settings)
}

impl Status {
    /// The switches that are nothing but a field of `settings.json`, plus
    /// the provider list they order. Written once so `read_status` and
    /// `settings_only_status` cannot drift apart — the bug that would produce is
    /// a switch that answers differently depending on which path drew it.
    fn with_settings_switches(mut self, s: &Settings) -> Self {
        // On, but the pool refuses this key (replaced by a newer one, or the PC
        // changed): said on the switch itself, where the user looks.
        self.own_proxy_configured = self.own_proxy.is_on() || upstream::parse(&s.own_proxy).is_ok();
        self.group_proxy_configured = s.group_proxy_configured();
        let active_paid = crate::paid::active_apps();
        #[cfg(windows)]
        for row in &mut self.paid_apps {
            row.active = active_paid.contains(&row.app);
        }
        // Linux selects the route at launch, so FREE remains available for the
        // other clients while a per-user PAID entry is enabled.
        let ag_paid = cfg!(windows) && active_paid.iter().any(|app| app.is_antigravity());
        if ag_paid {
            self.dns = State::Blocked("Активен Antigravity PAID".into());
            self.local_proxy = State::Blocked("Активен Antigravity PAID".into());
            self.group_proxy = State::Blocked("Не требуется: активен PAID".into());
        } else {
            self.group_proxy = if s.group_proxy_wanted() && crate::group::key_rejected() {
                State::Partial(crate::group::KEY_DEAD_NOTE.into())
            } else {
                on_off(s.group_proxy_wanted())
            };
        }
        self.custom_dns_text = s.custom_dns.clone();
        self.paid_linux_direct_net = s.paid_linux_direct_net;
        self.paid_direct_bypass.clone_from(&s.paid_direct_bypass);
        self.telemetry_disable_claude = s.telemetry_disable_claude;
        self.claude_telemetry_offer =
            s.should_offer_claude_telemetry(claude_is_installed(&self.paid_apps));
        self.telemetry_disable_vscode = s.telemetry_disable_vscode;
        self.vscode_telemetry_offer =
            s.should_offer_vscode_telemetry(vscode_is_installed(&self.paid_apps));
        self.dns_rotation = if s.rotate_providers {
            State::On
        } else {
            // Naming the one that will answer is the whole point of switching
            // rotation off, so the switch says which it is rather than leaving
            // the user to count down the list.
            State::OffNote(match first_enabled_provider(s) {
                Some(name) => format!("используется только {}", name),
                None => "ни один сервер не включён".to_string(),
            })
        };
        self.providers = crate::resolvers::ordered_provider_names()
            .iter()
            .map(|n| ProviderRow {
                name: (*n).to_string(),
                enabled: provider_on(s, n),
                available: provider_available(s, n),
            })
            .collect();
        self
    }
}

fn claude_is_installed(paid_apps: &[crate::paid::PaidAppStatus]) -> bool {
    crate::telemetry::is_claude_present_real()
        || paid_apps.iter().any(|r| {
            matches!(
                r.app,
                crate::paid::PaidApp::ClaudeCode | crate::paid::PaidApp::ClaudeDesktop
            ) && r.found
        })
}

fn vscode_is_installed(paid_apps: &[crate::paid::PaidAppStatus]) -> bool {
    crate::telemetry::is_vscode_present_real()
        || paid_apps.iter().any(|r| {
            matches!(
                r.app,
                crate::paid::PaidApp::AntigravityVscode | crate::paid::PaidApp::CodexVscode
            ) && r.found
        })
}

fn settle_telemetry_defaults_for(settings: &mut Settings, claude_installed: bool) -> bool {
    if settings.telemetry_claude_init != crate::settings::TelemetryInit::Unsettled {
        return false;
    }
    if claude_installed {
        settings.telemetry_disable_claude = true;
        settings.telemetry_claude_init = crate::settings::TelemetryInit::Settled;
    } else {
        settings.telemetry_disable_claude = false;
        settings.telemetry_claude_init = crate::settings::TelemetryInit::AbsentAtInit;
    }
    true
}

fn settle_vscode_telemetry_defaults_for(settings: &mut Settings, vscode_installed: bool) -> bool {
    if settings.telemetry_vscode_init != crate::settings::TelemetryInit::Unsettled {
        return false;
    }
    if vscode_installed {
        settings.telemetry_disable_vscode = true;
        settings.telemetry_vscode_init = crate::settings::TelemetryInit::Settled;
    } else {
        settings.telemetry_disable_vscode = false;
        settings.telemetry_vscode_init = crate::settings::TelemetryInit::AbsentAtInit;
    }
    true
}

fn on_off(v: bool) -> State {
    if v {
        State::On
    } else {
        State::Off
    }
}

fn read_status(ctx: &mut Ctx, deep: bool) -> Status {
    let admin = is_admin();

    // Every probe below spawns a helper process — two scheduled-task queries, a
    // tasklist, up to three reads of the user environment — and they are
    // independent of one another. Run in series they added up to seconds per
    // switch; run at once the refresh costs the slowest one. They only read, so
    // there is nothing here for them to race over.
    let settings = &ctx.settings;
    let patched_seen = &ctx.patched_seen;
    #[cfg(windows)]
    let (
        installs,
        watchdog,
        dns_probe,
        local_proxy,
        own_proxy,
        own_proxy_text,
        relay_outdated,
        msix,
        paid_restart_needed,
        desktop_wsl_distro,
    ) = std::thread::scope(|scope| {
        let installs = scope.spawn(move || collect_installs(settings, deep, patched_seen));
        let watchdog = scope.spawn(move || read_watchdog(admin));
        let dns_probe = scope.spawn(probe_dns);
        let local_proxy = scope.spawn(move || read_local_proxy(settings));
        let own_proxy = scope.spawn(read_own_proxy);
        let own_proxy_text = scope.spawn(move || own_proxy_display(settings));
        let relay_outdated = scope.spawn(background::relay_is_outdated);
        let msix = scope.spawn(crate::paid_windows::discover_msix_packages);
        let paid_restart_needed = scope.spawn(|| {
            crate::paid_windows::paid_apps_needing_restart()
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
        });
        let desktop_wsl_distro = scope.spawn(crate::paid_windows::antigravity_desktop_wsl_distro);
        (
            installs.join().unwrap_or_default(),
            watchdog.join().unwrap_or(State::Off),
            dns_probe.join().unwrap_or((false, false)),
            local_proxy.join().unwrap_or(State::Off),
            own_proxy.join().unwrap_or(State::Off),
            own_proxy_text.join().unwrap_or_default(),
            relay_outdated.join().unwrap_or(false),
            msix.join().unwrap_or_default(),
            paid_restart_needed.join().unwrap_or_default(),
            desktop_wsl_distro.join().unwrap_or(None),
        )
    });
    #[cfg(not(windows))]
    let (installs, watchdog, dns_probe, local_proxy, own_proxy, own_proxy_text, relay_outdated) =
        std::thread::scope(|scope| {
            let installs = scope.spawn(move || collect_installs(settings, deep, patched_seen));
            let watchdog = scope.spawn(move || read_watchdog(admin));
            let dns_probe = scope.spawn(probe_dns);
            let local_proxy = scope.spawn(move || read_local_proxy(settings));
            let own_proxy = scope.spawn(read_own_proxy);
            let own_proxy_text = scope.spawn(move || own_proxy_display(settings));
            let relay_outdated = scope.spawn(background::relay_is_outdated);
            (
                installs.join().unwrap_or_default(),
                watchdog.join().unwrap_or(State::Off),
                dns_probe.join().unwrap_or((false, false)),
                local_proxy.join().unwrap_or(State::Off),
                own_proxy.join().unwrap_or(State::Off),
                own_proxy_text.join().unwrap_or_default(),
                relay_outdated.join().unwrap_or(false),
            )
        });
    ctx.dns_probe = dns_probe;

    let patched: Vec<bool> = installs.iter().filter_map(|i| i.patched).collect();
    let client_patch = if patched.is_empty() {
        // Not inspected yet, or nothing found. Fall back to what the user asked
        // for rather than claiming knowledge we do not have.
        if ctx.settings.client_patch {
            State::Partial("состояние ещё не проверено".into())
        } else {
            State::Off
        }
    } else if patched.iter().all(|p| *p) {
        State::On
    } else if patched.iter().any(|p| *p) {
        State::Partial("пропатчены не все установки".into())
    } else {
        State::Off
    };

    #[cfg(windows)]
    let paid_apps = crate::paid_windows::discover_apps_with_msix(&installs, msix);
    #[cfg(target_os = "linux")]
    let paid_apps = crate::paid_linux_entries::statuses(&installs);
    #[cfg(target_os = "linux")]
    let paid_cli_warnings = crate::paid_linux_entries::path_warnings(&installs);
    #[cfg(not(target_os = "linux"))]
    let paid_cli_warnings = Vec::new();
    #[cfg(not(any(windows, target_os = "linux")))]
    let paid_apps = Vec::new();
    #[cfg(not(windows))]
    let paid_restart_needed = Vec::new();
    #[cfg(not(windows))]
    let desktop_wsl_distro = None;

    Status {
        admin,
        client_patch,
        watchdog,
        dns: dns_state(
            admin,
            dns_probe.0,
            dns_probe.1,
            ctx.vpn,
            ctx.settings.vpn_detect,
            ctx.settings.dns,
        ),
        local_proxy,
        own_proxy,
        own_proxy_text,
        custom_dns_text: ctx.settings.custom_dns.clone(),
        paid_linux_direct_net: false,
        paid_direct_bypass: String::new(),
        telemetry_disable_claude: true,
        claude_telemetry_offer: false,
        telemetry_disable_vscode: true,
        vscode_telemetry_offer: false,
        group_proxy: State::Off,
        own_proxy_configured: false,
        group_proxy_configured: false,
        vpn: ctx.vpn,
        dns_rotation: State::Off,
        relay_outdated,
        relay_running: dns_probe.1,
        rules: dns_probe.0,
        relay_egress: ctx.relay_egress,
        providers: Vec::new(),
        paid_apps,
        paid_cli_warnings,
        paid_restart_needed,
        installs,
        desktop_wsl_distro,
    }
    .with_settings_switches(&ctx.settings)
}

/// Measure the relay even when a split tunnel does not own the default route.
/// The client verdict still uses the default-route check shared with DNS.
#[cfg(target_os = "windows")]
fn measure_vpn() -> (VpnSeen, Option<crate::egress::ClientEgress>) {
    use crate::egress::ClientEgress;
    let egress = crate::egress::detect();
    let reading = crate::egress::read();
    if !egress.as_ref().is_some_and(|e| e.vpn_active) {
        return (VpnSeen::None, Some(reading.relay));
    }
    // One reading, both halves — the same call `egress::vpn_verdict` makes for
    // the DNS layer, so the row this colours and the decision that layer takes
    // cannot be looking at different data. What is *reported* is the
    // measurement itself, not the verdict derived from it: "stand the layer
    // down" and "the client is outside the tunnel" are different questions, and
    // reading the first as the second is what made the indicator claim a
    // measurement nobody had taken.
    let client = match reading.client {
        ClientEgress::Tunnel => VpnSeen::CarryingClient,
        ClientEgress::Mixed => VpnSeen::PartlyCarryingClient,
        ClientEgress::Physical => VpnSeen::NotCarryingClient,
        ClientEgress::ViaLocalProxy => VpnSeen::ViaLocalProxy,
        ClientEgress::Unknown => VpnSeen::Unmeasured,
    };
    (client, Some(reading.relay))
}

#[cfg(not(target_os = "windows"))]
fn measure_vpn() -> (VpnSeen, Option<crate::egress::ClientEgress>) {
    let vpn = if crate::egress::detect().is_some_and(|e| e.vpn_active) {
        VpnSeen::Unmeasured
    } else {
        VpnSeen::None
    };
    // The relay reports its own connections through gate.json.
    (vpn, None)
}

/// The one line the journal gets when the answer changes. An `Unmeasured` is
/// not a change worth a line: it says only that Antigravity stopped running.
fn vpn_change_line(now: VpnSeen) -> Option<&'static str> {
    match now {
        VpnSeen::None => Some("VPN отключён — обход снова работает сам."),
        VpnSeen::CarryingClient => Some(
            "Antigravity пошёл через VPN — снятие ошибки 400 теперь зависит от вашего сервера.",
        ),
        VpnSeen::NotCarryingClient => Some("Трафик Antigravity идёт мимо VPN — обход применяется."),
        VpnSeen::ViaLocalProxy => Some(
            "Antigravity ходит через локальный прокси — до серверов Google \
             соединение открывает служба обхода, а не он сам.",
        ),
        VpnSeen::PartlyCarryingClient => {
            Some("Часть трафика Antigravity пошла через VPN, часть идёт мимо.")
        }
        VpnSeen::Unmeasured => None,
    }
}

/// Windows registers the watcher as a machine task, which takes UAC; on Linux
/// it is a user unit and anyone may have it. Without this the «Включить всё»
/// path and the patch switch skipped auto-patch for every non-root user, and the
/// row stayed off for good.
fn watchdog_allowed(admin: bool) -> bool {
    admin || !cfg!(target_os = "windows")
}

fn read_watchdog(admin: bool) -> State {
    if background::is_watchdog_enabled() {
        State::On
    } else if !admin && cfg!(target_os = "windows") {
        State::Blocked("нужны права администратора".into())
    } else {
        State::Off
    }
}

/// The two facts about the DNS layer that only the machine can answer: are our
/// NRPT rules in, and is the relay task both registered and running.
///
/// Split from the verdict below so a settings-only refresh can rebuild the row
/// from the last measurement instead of asking Windows again (`Scan::Settings`).
fn probe_dns() -> (bool, bool) {
    let rules = dns::is_nrpt_applied();
    let relay = background::is_enabled() && background::is_running() && relay_reporting();
    (rules, relay)
}

/// Whether the relay itself is alive, and not only a process of its name.
///
/// `is_running` matches `ag_dns.exe` in the task list, and the watchdog is a
/// second process with that same image name - so a relay that died on startup
/// still read as running for as long as its watchdog lived (P54). A field
/// report printed both halves of that contradiction in one paste: «Служба:
/// запущена» over «Записи нет — служба не запущена или старая». The relay
/// writes `gate.json` from its first moment (`gate::note_started`) and on every
/// warm pass; the watchdog never writes it.
///
/// Windows only. The Linux proxy writes that file solely to record a blocker,
/// so there the systemd unit being active is all there is to go on.
fn relay_reporting() -> bool {
    !cfg!(target_os = "windows") || crate::gate::read().is_some_and(|r| !r.is_stale())
}

fn dns_state(
    admin: bool,
    rules: bool,
    relay: bool,
    vpn: Option<VpnSeen>,
    detect_on: bool,
    wanted: bool,
) -> State {
    // No VPN branch any more (D25): the layer does not stand down for a tunnel,
    // so a client measured inside one says nothing about whether the rules are
    // doing their job. The parameters stay so the callers keep one signature.
    let _ = (vpn, detect_on);
    match (rules, relay) {
        (true, true) => State::On,
        // The rules name the relay first (I5). Rules without it resolve through
        // the fallback providers only, which works but is not what was asked
        // for — and it is exactly what a crashed relay looks like.
        (true, false) => State::Partial("правила стоят, служба не запущена".into()),
        // A service that runs for the sake of a route (own proxy, group, exits)
        // is not a half-installed DNS layer: the DNS switch is off, and drawing
        // it as `Partial` - which reads as on - made it impossible to switch off
        // while any route kept the service up.
        (false, true) if !wanted => {
            if !admin && cfg!(target_os = "windows") {
                State::Blocked("нужны права администратора".into())
            } else {
                State::Off
            }
        }
        (false, true) => {
            if cfg!(target_os = "windows") {
                State::Partial("служба работает, правил нет".into())
            } else {
                State::On
            }
        }
        (false, false) => {
            if !admin && cfg!(target_os = "windows") {
                State::Blocked("нужны права администратора".into())
            } else {
                State::Off
            }
        }
    }
}

/// The local-proxy switch: what the user asked for, and whether the variable
/// has caught up with it.
///
/// Both halves, because the two readers of this route are not the same process.
/// The relay obeys `settings.local_proxy` and nothing else; the window used to
/// draw the switch from the environment alone, so a variable that outlived a
/// failed removal made the window say «вкл» in the same minute the service
/// logged «выключена в настройках», with nothing on screen to explain it or
/// any way for the user to act on it (G74, two field reports on `2.15.1`).
fn read_local_proxy(settings: &Settings) -> State {
    let url = proxy::proxy_url();
    if let Some(foreign) = endpoint::foreign_proxy(&url) {
        // Measured (G33): ours wins over theirs inside the patched server, so
        // leaving both set silently hijacks a proxy the user configured on
        // purpose. Theirs means ours stays off - whatever the setting says.
        let _ = foreign;
        return State::Blocked("в системе задан свой прокси".into());
    }
    local_proxy_state(settings.local_proxy, endpoint::proxy_env_is_ours())
}

/// The switch itself, away from the machine it reads.
///
/// The invariant, and the whole point of the split: the switch **never reads as
/// on while the setting is off**, because the setting is the only thing the
/// relay obeys. Anything else is a window that disagrees with the service and
/// leaves the user nothing to act on (G74).
fn local_proxy_state(wanted: bool, ours: bool) -> State {
    match (wanted, ours) {
        (true, true) => State::On,
        // Asked for, not written yet: the relay writes it once its listener
        // answers, and `repair` does the same while the window is open. An
        // on-ish state, so `Partial` and never `OffNote` - the switch has to
        // stay switchable (G41).
        (true, false) => State::Partial("переменная ещё не выставлена".into()),
        // Off, and the variable is still there: a removal that did not land.
        // The relay takes it off within a minute now; saying so beats a switch
        // that contradicts the service's own log.
        (false, true) => State::OffNote("переменная ещё не снята".into()),
        (false, false) => State::Off,
    }
}

fn read_own_proxy() -> State {
    if upstream::configured().is_some() {
        State::On
    } else {
        State::Off
    }
}

fn own_proxy_display(settings: &Settings) -> String {
    upstream::configured()
        .or_else(|| upstream::parse(&settings.own_proxy).ok())
        .map(|proxy| proxy.display())
        .unwrap_or_default()
}

/// The kinds, in the order the window lists them. VS Code is the Antigravity
/// extension's backend in `~/.gemini/bin` (`install_label`).
const INSTALL_KINDS: [&str; 4] = [
    "Antigravity 2.0",
    "Antigravity IDE",
    "Antigravity CLI",
    "Antigravity для VS Code",
];

pub fn collect_install_rows_fast() -> Vec<InstallRow> {
    collect_installs(&Settings::load(), false, &HashMap::new())
}

fn collect_installs(
    settings: &Settings,
    deep: bool,
    seen: &HashMap<PathBuf, bool>,
) -> Vec<InstallRow> {
    // A path the user pointed at wins over one the scan found: pointing at it is
    // what they do when the scan picked the wrong copy.
    let mut chosen: Vec<(PathBuf, bool)> = settings
        .manual_paths
        .iter()
        .map(|p| (p.clone(), true))
        .collect();
    for path in crate::discover_installs_fast() {
        if !chosen.iter().any(|(p, _)| p == &path) {
            chosen.push((path, false));
        }
    }

    let mut rows: Vec<InstallRow> = Vec::new();
    for label in INSTALL_KINDS {
        let hit = chosen
            .iter()
            .find(|(p, _)| crate::install_label(p) == label)
            .cloned();
        rows.push(match hit {
            Some((path, manual)) => InstallRow {
                label,
                patched: None,
                manual,
                path: Some(path),
            },
            None => InstallRow {
                label,
                patched: None,
                manual: false,
                path: None,
            },
        });
    }
    #[cfg(windows)]
    if crate::paid_wsl::wsl_available() {
        let wsl_installs = crate::paid_wsl::discover_installs_fast();
        if !rows.iter().any(|r| r.label == "Antigravity CLI (WSL)") {
            rows.push(InstallRow {
                label: "Antigravity CLI (WSL)",
                patched: None,
                manual: false,
                path: wsl_installs.first().map(|i| i.unc_dir.clone()),
            });
        }
    }
    // Anything the user pointed at that does not answer to one of the three
    // names still gets a row - it is theirs, and dropping it silently would look
    // like the pencil did nothing.
    for (path, manual) in chosen {
        if !manual || rows.iter().any(|r| r.path.as_ref() == Some(&path)) {
            continue;
        }
        rows.push(InstallRow {
            label: crate::install_label(&path),
            patched: None,
            manual: true,
            path: Some(path),
        });
    }

    if deep {
        let inspected: Vec<Option<bool>> = std::thread::scope(|scope| {
            let handles: Vec<_> = rows
                .iter()
                .map(|row| {
                    let path = row.path.as_deref();
                    scope.spawn(move || {
                        let path = path?;
                        let state = patch_binary::inspect_install(path);
                        (!state.is_empty()).then(|| state.fully_patched())
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or(None))
                .collect()
        });
        for (row, patched) in rows.iter_mut().zip(inspected) {
            row.patched = patched;
        }
    } else {
        for row in &mut rows {
            if let Some(path) = &row.path {
                row.patched = seen.get(path).copied();
            }
        }
    }
    rows
}

// ---------------------------------------------------------------------------
// Applying a switch
// ---------------------------------------------------------------------------

fn apply(ctx: &mut Ctx, cap: Cap, on: bool) {
    if cap.needs_admin() && !is_admin() {
        ctx.log(
            Level::Err,
            "Нужны права администратора. Нажмите «Перезапустить от имени администратора».",
        );
        return;
    }

    match (cap, on) {
        (Cap::ClientPatch, true) => {
            // From the click, unlike the line below: the user wants the patch
            // whether or not an install was found to take it, and auto-patch
            // puts it on whatever turns up later (D27).
            ctx.settings.patch_declined = false;
            // Set from the result, not from the click: a run that found no
            // install patched nothing, and persisting `true` there would leave
            // the switch reading On for ever on a machine with no Antigravity.
            ctx.settings.client_patch = enable_client_patch(ctx);
            // Switching the patch off took the watchdog task down with it. The
            // relay's own watchdog thread acts again the moment the decline is
            // gone, so without the task back the switch would read off while
            // patching went on. `set_watchdog` no longer starts the relay, so
            // this does not depend on the bypass being wanted.
            if watchdog_allowed(is_admin())
                && ctx.settings.auto_patch_wanted()
                && !background::is_watchdog_enabled()
            {
                set_watchdog(ctx, true);
            }
        }
        (Cap::ClientPatch, false) => {
            ctx.settings.client_patch = false;
            // The one wish auto-patch has to respect (G38). Saved before
            // anything is unpatched, so a watchdog reading the file mid-run
            // already sees it.
            ctx.settings.patch_declined = true;
            if !ctx.settings.save() {
                ctx.log(
                    Level::Warn,
                    "Настройки не сохранились (файл занят?) — автопатч может вернуть патч. Выключите и «Автопатч».",
                );
            }
            disable_client_patch(ctx);
        }
        (Cap::Watchdog, on) => {
            ctx.settings.auto_patch = on;
            // Auto-patch switched on is the newer wish, and it means "keep
            // Antigravity patched" - a patch declined earlier would otherwise
            // leave the switch on and the watchdog doing nothing.
            if on {
                ctx.settings.patch_declined = false;
            }
            set_watchdog(ctx, on);
        }
        (Cap::Dns, on) => {
            ctx.settings.dns = on;
            if on {
                enable_dns(ctx)
            } else {
                disable_dns(ctx)
            }
        }
        (Cap::LocalProxy, on) => {
            ctx.settings.local_proxy = on;
            if on {
                enable_local_proxy(ctx)
            } else {
                disable_local_proxy(ctx)
            }
        }
        (Cap::OwnProxy, on) => {
            if on {
                let text = ctx.settings.own_proxy.clone();
                let result = if text.trim().is_empty() {
                    Err("Укажите адрес своего прокси в настройках.".into())
                } else {
                    set_own_proxy(ctx, &text, true)
                };
                if let Err(error) = result {
                    ctx.log(Level::Err, error);
                }
            } else {
                match upstream::try_clear() {
                    Ok(()) => {
                        ctx.settings.own_proxy_enabled = false;
                        ctx.log(Level::Ok, "Свой прокси отключён.");
                        release_route_carrier(ctx);
                    }
                    Err(error) => ctx.log(Level::Err, format!("Свой прокси не отключён: {error}")),
                }
            }
        }
        (Cap::DnsRotation, on) => {
            ctx.settings.rotate_providers = on;
            ctx.settings.save();
            reapply_dns_rules(ctx);
            ctx.log(
                Level::Ok,
                if on {
                    "Ротация включена — запрос идёт ко всем включённым серверам, ответ сверяется с эталонным."
                        .to_string()
                } else {
                    match first_enabled_provider(&ctx.settings) {
                        Some(name) => format!(
                            "Ротация выключена — используется только {}. Запасных серверов не будет.",
                            name
                        ),
                        None => "Ротация выключена, но все серверы отключены.".to_string(),
                    }
                },
            );
        }
        (Cap::GroupProxy, on) => {
            if on && !ctx.settings.group_proxy_configured() {
                ctx.log(Level::Warn, "Добавьте код для прокси из группы.");
                return;
            }
            if ctx.settings.group_proxy != on {
                let mut settings = ctx.settings.clone();
                settings.group_proxy = on;
                if !settings.save() {
                    ctx.log(Level::Err, "Не удалось сохранить состояние FREE.");
                    return;
                }
                ctx.settings = settings;
            }
            ctx.log(
                Level::Ok,
                if on {
                    "Прокси из группы включён."
                } else {
                    "Прокси из группы выключен."
                },
            );
            if on {
                ensure_route_carrier(ctx);
            } else {
                release_route_carrier(ctx);
            }
        }
    }
}

// --- the two buttons --------------------------------------------------------

/// «Включить всё». Each part only if it is not on already, and in the order the
/// switches themselves need: the patch first (it closes Antigravity, so nothing
/// is holding a file), then the relay (I5 - the rules name it), the proxy
/// variable only once something answers on its port (I53), and auto-patch last,
/// because it runs out of the relay's install directory.
fn enable_all(ctx: &mut Ctx) {
    let admin = is_admin() || !cfg!(target_os = "windows");
    // "Everything" includes the patch on installs that do not exist yet.
    ctx.settings.patch_declined = false;
    // Only when it is not already on everywhere: patching closes Antigravity,
    // and closing it for a no-op is exactly the kind of surprise this button
    // must not have.
    if !patch_is_on(ctx) {
        apply(ctx, Cap::ClientPatch, true);
    }
    if crate::paid::antigravity_enabled() {
        if watchdog_allowed(admin) && !background::is_watchdog_enabled() {
            apply(ctx, Cap::Watchdog, true);
        }
        ctx.log(
            Level::Ok,
            "Готово. Для Antigravity активен режим PAID.",
        );
        return;
    }
    let dns_on = if cfg!(target_os = "windows") {
        dns::is_nrpt_applied() && background::is_running() && !background::relay_is_outdated()
    } else {
        ctx.settings.dns && background::is_running() && !background::relay_is_outdated()
    };
    if !dns_on {
        if !admin {
            // Said only when it is actually missing: the card offers this button
            // for a patch that is off too, with the bypass already running.
            ctx.log(
                Level::Warn,
                "Обход ошибки 400 не включён: нужны права администратора. Нажмите «Перезапустить от имени администратора».",
            );
            return;
        }
        apply(ctx, Cap::Dns, true);
    }
    // A proxy the user set up themselves stays theirs (G33): `enable_local_proxy`
    // says so and leaves ours off, which also keeps the loopback door shut.
    if !endpoint::proxy_env_is_ours() {
        apply(ctx, Cap::LocalProxy, true);
    }
    // Whether or not the patch found anything to patch: auto-patch is what
    // patches the Antigravity installed after this click (D27).
    if watchdog_allowed(admin) && !background::is_watchdog_enabled() {
        apply(ctx, Cap::Watchdog, true);
    }
    ctx.log(
        Level::Ok,
        "Готово. Откройте Antigravity и напишите что-нибудь в чат — здесь появится подтверждение, что модель ответила.",
    );
}

fn patch_is_on(ctx: &Ctx) -> bool {
    ctx.last
        .as_ref()
        .is_some_and(|s| s.client_patch == State::On)
}

/// «Починить». The service is the part that can stop on its own - a crash the
/// task's restart policy gave up on, a relay older than this build, an antivirus
/// that ate the copy in `%ProgramData%` - and every one of those is fixed by
/// installing it again and putting its rules and variable back.
fn repair(ctx: &mut Ctx) {
    if cfg!(target_os = "windows") && !is_admin() {
        ctx.log(
            Level::Err,
            "Нужны права администратора. Нажмите «Перезапустить от имени администратора».",
        );
        return;
    }
    // `ensure_running` reinstalls only a copy that differs from this build;
    // a relay that is merely stopped or outdated needs the full `enable`.
    if let Err(e) = background::enable() {
        ctx.log(Level::Err, format!("Служба обхода не запустилась: {}", e));
        return;
    }
    ctx.log(Level::Ok, "Служба обхода переустановлена и запущена.");
    #[cfg(windows)]
    {
        let mut apps = crate::paid::active_apps();
        if !apps.is_empty() {
            let installs = collect_install_rows_fast();
            let discovered = crate::paid_windows::discover_apps(&installs);
            let missing: Vec<_> = apps
                .iter()
                .copied()
                .filter(|app| discovered.iter().any(|row| row.app == *app && !row.found))
                .collect();
            if !missing.is_empty() {
                let names: Vec<_> = missing.iter().map(|app| app.label()).collect();
                ctx.log(
                    Level::Warn,
                    format!(
                        "Пропускаю отсутствующие приложения в PAID: {}",
                        names.join(", ")
                    ),
                );
                apps.retain(|app| !missing.contains(app));
            }
            match crate::paid_windows::apply_apps_with_report(&apps) {
                Ok(warning) => {
                    ctx.log(Level::Ok, "Защита PAID применена.");
                    if let Some(msg) = warning {
                        ctx.log(Level::Warn, msg);
                    }
                }
                Err(error) => ctx.log(Level::Err, format!("Не удалось применить защиту PAID: {error}")),
            }
            if apps.iter().any(|app| app.is_antigravity()) {
                return;
            }
        }
    }
    // DNS is put back only when it was wanted, or when nothing else is: a user
    // running just their own proxy must not get DNS rules from a repair.
    let with_dns = ctx.settings.dns || !routes_want_relay(&ctx.settings);
    if with_dns {
        ctx.settings.dns = true;
    }
    if with_dns {
        enable_dns(ctx);
    } else {
        ensure_route_carrier(ctx);
    }
}

// --- client patch ----------------------------------------------------------

/// Settles `patch_declined` for a settings file an older build wrote (D27).
///
/// Before D27 a patch switched off by hand left two traces: `client_patch`
/// false, and the standalone watchdog task removed (`disable_client_patch`).
/// `parse` could only read the first and so took every patch-off file as
/// declined. The task is the second trace, and only this side can ask for it:
/// with it still registered the user saw auto-patch *on*, and it may act -
/// which is the owner's own machine (G55). Written back at once, so the relay
/// reads the settled answer and this runs once per machine.
fn settle_decline(ctx: &mut Ctx) {
    if !ctx.settings.decline_unrecorded {
        return;
    }
    ctx.settings.patch_declined = !ctx.settings.client_patch && !background::is_watchdog_enabled();
    ctx.settings.decline_unrecorded = false;
    ctx.settings.save();
}

/// Auto-patch from the window (D27): every install the last deep scan found
/// unpatched is patched now, without a click, while auto-patch is on and the
/// patch was not switched off by hand. True when something was written, so the
/// caller knows the dots need a deep re-read.
///
/// The watchdog's own primitive, not `enable_client_patch`: that one closes
/// every Antigravity process up front, which is right for a button the user
/// pressed and wrong for something nobody asked for this second. This one
/// closes a process only when a binary it holds cannot be written otherwise -
/// and Desktop restarts its language server by itself and reloads the window,
/// which is what brings a black window back to life.
fn has_locked_binary(inst: &Path) -> bool {
    #[cfg(windows)]
    {
        crate::patch_binary::binary_targets(inst)
            .iter()
            .any(|t| crate::patch_binary::is_image_locked(t))
    }
    #[cfg(not(windows))]
    {
        let _ = inst;
        false
    }
}

fn force_close_install(inst: &Path) {
    #[cfg(windows)]
    {
        let targets = crate::patch_binary::binary_targets(inst);
        let mut apps: Vec<PathBuf> = Vec::new();
        for t in &targets {
            if let Some(app) = crate::patch_binary::owner_app(t) {
                if !apps.contains(&app) {
                    apps.push(app);
                }
            }
        }
        for app in &apps {
            crate::patch_binary::quit_app(app);
        }
        for t in &targets {
            crate::patch_binary::kill_holder(t);
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while has_locked_binary(inst) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    #[cfg(not(windows))]
    {
        let _ = inst;
    }
}

fn finish_startup_auto_patch(ctx: &mut Ctx, housekeeping_changed: bool) {
    if auto_patch_found(ctx) {
        push_status(ctx, Scan::Deep);
    } else if housekeeping_changed {
        push_status(ctx, Scan::System);
    }
    ctx.busy(None);
}

fn auto_patch_found(ctx: &mut Ctx) -> bool {
    // Only while the switch is drawn on («при включенной опции»). Its state is
    // the standalone task, which a user without admin rights cannot have and
    // which `disable_dns` takes down with the relay («вернётся вместе с
    // обходом»); patching behind a switch that reads off is the surprise the
    // switch exists to rule out.
    let switch_on = ctx.last.as_ref().is_some_and(|s| s.watchdog.is_on());
    if !switch_on || !ctx.settings.auto_patch_wanted() {
        return false;
    }
    let found: Vec<(&'static str, PathBuf)> = ctx
        .last
        .as_ref()
        .map(|s| {
            s.installs
                .iter()
                .filter(|r| r.patched == Some(false))
                .filter_map(|r| Some((r.label, r.path.clone()?)))
                .collect()
        })
        .unwrap_or_default();
    patch_found(ctx, found, false)
}

/// Patches the given installs without closing anything. The shared body of
/// auto-patch and of the row's «Пропатчить» button, which is what a user is left
/// with when the automatic pass could not write.
fn patch_found(ctx: &mut Ctx, found: Vec<(&'static str, PathBuf)>, interactive: bool) -> bool {
    if found.is_empty() {
        return false;
    }

    if !interactive {
        ctx.busy(Some("Автопатч"));
    }
    let mut wrote = false;
    for (label, inst) in found {
        // Never a password prompt nobody asked for: the automatic pass leaves a
        // root-owned install to the button, which asks.
        if crate::elevate::needs_root(&inst) {
            if interactive {
                let where_ = crate::utils::mask_path(&inst.display().to_string());
                ctx.log(
                    Level::Step,
                    format!("{where_} принадлежит root — запрашиваю пароль для записи патча"),
                );
                match crate::elevate::patch_as_root(&inst) {
                    Ok(done) => {
                        wrote = true;
                        if done.proxy_var {
                            ctx.proxy_var_carried = Some(true);
                        }
                        if done.proxy_var_retryable {
                            ctx.proxy_var_retryable = true;
                        }
                        ctx.log(Level::Ok, format!("{} — {}", done.label, where_));
                        for w in done.warnings {
                            ctx.log(Level::Warn, w);
                        }
                    }
                    Err(e) => ctx.log(Level::Err, format!("{where_} — {e}")),
                }
            } else {
                ctx.log(
                    Level::Warn,
                    format!(
                        "Автопатч: {} — установка принадлежит root. Нажмите «Пропатчить» в «Интеграции» или «Включить всё» и введите пароль.",
                        label
                    ),
                );
            }
            continue;
        }
        let mut patched = 0usize;
        let mut unknown = 0usize;
        let mut failed: Option<String> = None;
        for (_, outcome) in crate::watchdog::patch_now(&inst) {
            match outcome {
                patch_binary::RepatchOutcome::Repatched(_) => patched += 1,
                patch_binary::RepatchOutcome::AlreadyPatched => {}
                patch_binary::RepatchOutcome::SignatureMissing => unknown += 1,
                patch_binary::RepatchOutcome::Failed(e)
                | patch_binary::RepatchOutcome::Deferred(e) => failed = Some(e),
            }
        }
        let where_ = crate::utils::mask_path(&inst.display().to_string());
        if patched > 0 {
            wrote = true;
            ctx.log(
                Level::Ok,
                format!("Автопатч: {} — патч наложен ({})", label, where_),
            );
        }
        if let Some(e) = failed {
            ctx.log(
                Level::Warn,
                format!(
                    "Автопатч: {} — не удалось записать ({}). Закройте Antigravity и нажмите «Включить всё».",
                    label, e
                ),
            );
        } else if unknown > 0 && patched == 0 {
            // The watchdog's rule (I19): a build this patcher does not know is
            // left exactly as it is, so Antigravity shows its own error.
            ctx.log(
                Level::Warn,
                format!(
                    "Автопатч: {} — эта сборка Antigravity анлокеру ещё не знакома, файлы не тронуты. Нужна новая версия анлокера. [{}]",
                    label,
                    patch_binary::describe_targets(&inst)
                ),
            );
        }
    }
    if wrote {
        // What the switch falls back to before the next deep read, and what an
        // older build reading this file takes as the user's wish.
        ctx.settings.client_patch = true;
        ctx.settings.save();
    }
    // Left raised: every caller re-reads the installs next and lowers it after.
    wrote
}

fn enable_client_patch(ctx: &mut Ctx) -> bool {
    ctx.log(Level::Step, "Патч клиента Antigravity");
    patch_binary::kill_affected_processes();

    let installs = crate::find_all_installs();
    let manual: Vec<PathBuf> = ctx.settings.manual_paths.clone();
    let mut targets = installs;
    for p in manual {
        if !targets.contains(&p) {
            targets.push(p);
        }
    }

    if targets.is_empty() {
        ctx.log(
            Level::Err,
            "Установки Antigravity не найдены. Укажите путь вручную (карандаш).",
        );
        return false;
    }

    // Recomputed every run: see Ctx::proxy_var_carried.
    ctx.proxy_var_carried = Some(false);
    ctx.proxy_var_retryable = false;

    let mut ok = 0usize;
    for inst in &targets {
        // A root-owned Linux install: only this write is done as root, behind
        // the desktop's password prompt (`elevate`).
        if crate::elevate::needs_root(inst) {
            let where_ = crate::utils::mask_path(&inst.display().to_string());
            ctx.log(
                Level::Step,
                format!("{where_} принадлежит root — запрашиваю пароль для записи патча"),
            );
            match crate::elevate::patch_as_root(inst) {
                Ok(done) => {
                    ok += 1;
                    if done.proxy_var {
                        ctx.proxy_var_carried = Some(true);
                    }
                    if done.proxy_var_retryable {
                        ctx.proxy_var_retryable = true;
                    }
                    ctx.log(Level::Ok, format!("{} — {}", done.label, where_));
                    for w in done.warnings {
                        ctx.log(Level::Warn, w);
                    }
                }
                Err(e) => ctx.log(Level::Err, format!("{where_} — {e}")),
            }
            continue;
        }
        match crate::process_install(inst) {
            Ok(outcome) => {
                ok += 1;
                if outcome.summary.proxy_var > 0 {
                    ctx.proxy_var_carried = Some(true);
                }
                if outcome.summary.proxy_var_retryable {
                    ctx.proxy_var_retryable = true;
                }
                ctx.log(
                    Level::Ok,
                    format!(
                        "{} — {}",
                        outcome.label,
                        crate::utils::mask_path(&inst.display().to_string())
                    ),
                );
                for w in outcome.warnings {
                    ctx.log(Level::Warn, w);
                }
            }
            Err(e) => ctx.log(
                Level::Err,
                format!(
                    "{} — {}",
                    crate::utils::mask_path(&inst.display().to_string()),
                    e
                ),
            ),
        }
    }

    if ok == 0 {
        ctx.log(Level::Err, "Ни одна установка не пропатчена.");
        return false;
    }

    // I39: the legacy CA comes out last, and `remove_legacy_ca` itself refuses
    // while the relay is still an older build.
    crate::remove_legacy_ca_quiet();

    ctx.log(Level::Ok, format!("Пропатчено установок: {}", ok));
    true
}

fn disable_client_patch(ctx: &mut Ctx) {
    ctx.log(Level::Step, "Снятие патча клиента");

    // I20: a live watchdog treats an unpatch as an update and puts the patch
    // straight back. Both of them stop first — the standalone task and the one
    // that runs inside the relay — and are restored below to whatever the user
    // still has switched on.
    // The relay comes back if the user still wants the DNS bypass. The watchdog
    // does NOT: a watchdog is a process whose whole job is to put the patch back.
    // Restoring it here undid the unpatch about four seconds later and flipped
    // the switch on again. The relay's own watchdog thread comes back with the
    // relay and stays idle, because `patch_declined` is already on disk - the
    // caller saved it before calling this, and the relay reads the file fresh
    // when it starts (a save after the relay was up would lose the race to its
    // first two polls). `settings.auto_patch` keeps its value, so the watchdog
    // returns the moment the patch does.
    let want_relay = ctx.settings.dns;
    background::disable_watchdog();
    if let Err(e) = background::disable() {
        ctx.log(Level::Warn, format!("Служба DNS не остановлена: {}", e));
    }

    patch_binary::kill_affected_processes();

    let mut targets = crate::find_all_installs();
    for p in ctx.settings.manual_paths.clone() {
        if !targets.contains(&p) {
            targets.push(p);
        }
    }

    // I45: every step runs, each judged on its own. No `?` between them.
    for inst in &targets {
        let where_ = crate::utils::mask_path(&inst.display().to_string());
        // Each file is judged on its own (I45), and a failure is said out loud:
        // a count alone turned "one of two files could not be written" into a
        // clean revert, and the user kept a half-patched install. A root-owned
        // install (`/opt`) is reverted through pkexec, as it was patched: written
        // from here it only ever failed with `Permission denied`.
        // Asked only when there is something to take off: a clean root-owned
        // install does not deserve a password prompt.
        let patched_here = patch_binary::inspect_install(inst)
            .files
            .iter()
            .any(|(_, st)| *st == patch_binary::FileState::Patched);
        let done = if patched_here && crate::elevate::needs_root(inst) {
            ctx.log(
                Level::Info,
                format!("{} — установка принадлежит root, запрашиваю пароль", where_),
            );
            match crate::elevate::unpatch_as_root(inst) {
                Ok(d) => d,
                Err(e) => {
                    ctx.log(Level::Err, format!("{} — {}", where_, e));
                    continue;
                }
            }
        } else {
            crate::elevate::revert_files(inst)
        };
        for e in &done.errors {
            ctx.log(Level::Err, format!("{} — {}", where_, e));
        }
        for w in &done.warnings {
            ctx.log(Level::Warn, format!("{} — {}", where_, w));
        }
        let reverted = done.files;
        if let Err(e) = endpoint::remove_ide(inst) {
            ctx.log(Level::Warn, format!("Оверрайд эндпоинта не снят: {}", e));
        }
        ctx.log(
            Level::Ok,
            format!("{} — возвращено файлов: {}", where_, reverted),
        );
    }
    if let Err(e) = endpoint::remove_cli() {
        ctx.log(Level::Warn, format!("Переменная CLI не снята: {}", e));
    }

    // The proxy variable is only read by a patched binary, so an unpatched
    // machine must not keep it: it would sit in the user environment forever,
    // naming a port nothing listens on.
    disable_local_proxy(ctx);
    ctx.proxy_var_carried = Some(false);

    if want_relay {
        if let Err(e) = background::ensure_running() {
            ctx.log(
                Level::Warn,
                format!("Служба DNS не поднялась обратно: {}", e),
            );
        }
    }
}

fn unpatch_single_install(ctx: &mut Ctx, inst: &Path) {
    let where_ = crate::utils::mask_path(&inst.display().to_string());
    ctx.log(Level::Step, format!("Снятие патча: {}", where_));

    // Keep the watchdog from immediately re-patching this install (I20).
    ctx.settings.patch_declined = true;
    ctx.settings.save();

    let want_relay = ctx.settings.dns;
    background::disable_watchdog();
    if let Err(e) = background::disable() {
        ctx.log(Level::Warn, format!("Служба DNS не остановлена: {}", e));
    }

    patch_binary::kill_affected_processes();

    let patched_here = patch_binary::inspect_install(inst)
        .files
        .iter()
        .any(|(_, st)| *st == patch_binary::FileState::Patched);
    let done = if patched_here && crate::elevate::needs_root(inst) {
        ctx.log(
            Level::Info,
            format!("{} — установка принадлежит root, запрашиваю пароль", where_),
        );
        match crate::elevate::unpatch_as_root(inst) {
            Ok(d) => d,
            Err(e) => {
                ctx.log(Level::Err, format!("{} — {}", where_, e));
                if want_relay {
                    if let Err(err) = background::ensure_running() {
                        ctx.log(Level::Warn, format!("Служба DNS не перезапущена: {}", err));
                    }
                }
                return;
            }
        }
    } else {
        crate::elevate::revert_files(inst)
    };
    for e in &done.errors {
        ctx.log(Level::Err, format!("{} — {}", where_, e));
    }
    for w in &done.warnings {
        ctx.log(Level::Warn, format!("{} — {}", where_, w));
    }
    if let Err(e) = endpoint::remove_ide(inst) {
        ctx.log(Level::Warn, format!("Оверрайд эндпоинта не снят: {}", e));
    }
    ctx.log(
        Level::Ok,
        format!("{} — возвращено файлов: {}", where_, done.files),
    );

    if want_relay {
        if let Err(e) = background::ensure_running() {
            ctx.log(
                Level::Warn,
                format!("Служба DNS не перезапущена: {}", e),
            );
        }
    }
}

// --- watchdog --------------------------------------------------------------

fn set_watchdog(ctx: &mut Ctx, on: bool) {
    if !on {
        background::disable_watchdog();
        ctx.log(Level::Ok, "Автовосстановление патча отключено.");
        return;
    }
    // The task launches the copy in %ProgramData%, so it has to be there - but
    // only the file: starting the relay here switched the 400 bypass on for a
    // user who asked for auto-patch alone.
    if let Err(e) = background::ensure_installed() {
        ctx.log(
            Level::Warn,
            format!("Не удалось установить копию для автопатча: {}", e),
        );
    }
    match background::enable_watchdog() {
        Ok(()) => ctx.log(Level::Ok, "Автовосстановление патча включено."),
        Err(e) => ctx.log(Level::Err, format!("Не удалось включить: {}", e)),
    }
}

// --- DNS -------------------------------------------------------------------

fn enable_dns(ctx: &mut Ctx) {
    ctx.log(Level::Step, "Обход через DNS");

    // I5: the rules name the relay as their first nameserver, so it has to be
    // answering before they are written.
    if let Err(e) = background::ensure_running() {
        ctx.log(Level::Err, format!("Служба DNS не запустилась: {}", e));
        return;
    }
    ctx.log(Level::Ok, "Локальная служба DNS запущена.");

    #[cfg(windows)]
    if !crate::paid::is_app_active(crate::paid::PaidApp::GeminiDesktop) {
        if let Err(e) = crate::paid_windows::configure_gemini_desktop_free(
            true,
            crate::proxy::port(),
        ) {
            ctx.log(Level::Warn, format!("Gemini Desktop (FREE): {e}"));
        }
    }

    // System NRPT rules exist on Windows only; on macOS/Linux `ag_proxy`
    // resolves gate hosts through its DoH/DoT pool without port-53 rules.
    if cfg!(target_os = "windows") {
        match dns::setup_dns_nrpt() {
            Ok(outcome) => {
                dns::invalidate_cache();
                // The rules are in; what the client cached before them is not ours
                // to keep (G75). The relay does the same at its own start.
                dns::flush_client_cache();
                if outcome.stood_down_for_vpn {
                    // Not a failure, and not "on" either: with the client measured
                    // inside a tunnel the rules would override the resolver the user
                    // turned on, and the substituted address is reached through the
                    // tunnel anyway (D13, G26, G29).
                    ctx.log(
                        Level::Warn,
                        "Обнаружен активный VPN, через который идёт Antigravity — \
                         правила DNS не создавались. Выключите VPN и включите переключатель заново.",
                    );
                } else {
                    ctx.log(Level::Ok, "Правила DNS установлены.");
                }
                if let Some(note) = dns::outcome_note(&outcome) {
                    ctx.log(Level::Info, strip_ansi(&note));
                }
            }
            Err(e) => ctx.log(Level::Err, format!("Правила DNS не установлены: {}", e)),
        }
    }

    // Local proxy is always kept active alongside bypass methods, and auto-patch
    // returns when wanted.
    ctx.settings.local_proxy = true;
    if !endpoint::proxy_env_is_ours() {
        enable_local_proxy(ctx);
    }
    if ctx.settings.auto_patch_wanted() && !background::is_watchdog_enabled() {
        set_watchdog(ctx, true);
    }
}

fn disable_dns(ctx: &mut Ctx) {
    ctx.log(Level::Step, "Отключение обхода через DNS");

    // The relay is also the carrier of every route (local proxy, own proxy,
    // group, exits): it stays while any of them is wanted, and only the rules
    // come off.
    let keep_relay = routes_want_relay(&ctx.settings);

    // First, because the listener is about to stop existing: the local proxy
    // runs *inside* the relay, so stopping the relay leaves `AG_LS_PROXY`
    // naming a port nothing answers on, and Antigravity loses its sign-in with
    // `dial tcp 127.0.0.1: ... actively refused` (I53, G31). The user's wish for
    // the proxy is kept in settings, so it comes back when the relay does.
    if !keep_relay && endpoint::proxy_env_is_ours() {
        disable_local_proxy(ctx);
    }

    // I45: both steps run regardless of what the first one did.
    if cfg!(target_os = "windows") {
        dns::remove_dns_nrpt();
        dns::invalidate_cache();
        ctx.log(Level::Ok, "Правила DNS сняты.");
    }
    if keep_relay {
        ctx.log(
            Level::Info,
            "Служба осталась запущенной: она нужна включённым прокси и выходам.",
        );
    } else {
        stop_relay(ctx);
        // Again, after: the relay's own maintainer re-reads the settings on a
        // timer and may have put the variable back between the removal above and
        // the stop, leaving it on a port nothing answers (the window's switch
        // read off while Antigravity still died on `actively refused`).
        if endpoint::proxy_env_is_ours() {
            disable_local_proxy(ctx);
        }
        // The listener is gone now, and the registry no longer names it - but a
        // running Antigravity got its copy of the variable at launch and keeps
        // handing it to its language server, so the next request dies on
        // `proxyconnect … actively refused` until it is restarted.
        restart_stale_holders(ctx);
    }
}

/// Image names of the Antigravity shells: restarting one is what gives its
/// language server an environment without `AG_LS_PROXY`.
const AG_SHELLS: [&str; 2] = ["Antigravity.exe", "Antigravity IDE.exe"];

/// Editors the Antigravity extension runs in (S95): its `agy` backend inherits
/// the editor's environment, so the editor is what has to be restarted. Not
/// closed for the user - unsaved work there is not ours to risk. Everything else
/// started at logon holds the variable too (measured: dozens of processes) and
/// never reads it, so it is not worth a line.
const EXTENSION_HOSTS: [&str; 6] = [
    "Code.exe",
    "Code - Insiders.exe",
    "Cursor.exe",
    "Windsurf.exe",
    "VSCodium.exe",
    "Orca.exe",
];

/// Restarts the Antigravity windows whose environment still names the proxy
/// that was just switched off, and names every other program that holds it.
fn restart_stale_holders(ctx: &mut Ctx) {
    let holders = crate::stale_env::holders(endpoint::PROXY_ENV_VAR);
    if holders.is_empty() {
        return;
    }
    let mut shells: Vec<std::path::PathBuf> = Vec::new();
    let mut others: Vec<String> = Vec::new();
    for h in &holders {
        if AG_SHELLS.iter().any(|s| s.eq_ignore_ascii_case(&h.name)) {
            if let Some(p) = &h.path {
                if !shells.contains(p) {
                    shells.push(p.clone());
                }
            }
        } else if EXTENSION_HOSTS
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&h.name))
            && !others.contains(&h.name)
        {
            others.push(h.name.clone());
        }
    }
    if !shells.is_empty() {
        ctx.log(
            Level::Step,
            "Перезапуск Antigravity: он запомнил адрес выключенного прокси",
        );
        patch_binary::kill_affected_processes();
        for path in &shells {
            launch_clean(path, endpoint::PROXY_ENV_VAR);
        }
        ctx.log(
            Level::Ok,
            "Antigravity перезапущен и обращается к Google напрямую.",
        );
    }
    // Only when the extension's backend is actually running: every editor
    // started while the bypass was on holds the variable, used or not.
    let agy_runs = holders
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("agy.exe"));
    if agy_runs && !others.is_empty() {
        ctx.log(
            Level::Info,
            format!(
                "Расширение Antigravity помнит адрес выключенного прокси — перезапустите {}.",
                others.join(", ")
            ),
        );
    }
}

/// Starts `path` without `var` in its environment. From an elevated window it
/// goes through `explorer.exe`, so it runs unelevated with the user's current
/// environment, which no longer has the variable.
fn launch_clean(path: &std::path::Path, var: &str) {
    #[cfg(target_os = "windows")]
    if is_admin() {
        let mut cmd = std::process::Command::new("explorer.exe");
        cmd.arg(path);
        if crate::utils::no_window(&mut cmd).spawn().is_ok() {
            return;
        }
    }
    let mut cmd = std::process::Command::new(path);
    cmd.env_remove(var);
    let _ = cmd.spawn();
}

/// Takes the relay service down for good, with auto-patch kept.
///
/// The standalone watchdog task launches the copy of this exe that
/// `background::disable` is about to delete. It is taken down first and put
/// back after, on a copy of its own: auto-patch is not part of the bypass,
/// and switching the bypass off must not switch it off too.
fn stop_relay(ctx: &mut Ctx) {
    let restore_watchdog = ctx.settings.auto_patch_wanted();
    if restore_watchdog {
        background::disable_watchdog();
    }
    match background::disable() {
        Ok(()) => ctx.log(Level::Ok, "Локальная служба DNS остановлена."),
        Err(e) => ctx.log(
            Level::Warn,
            format!("Служба остановлена не полностью: {}", e),
        ),
    }
    if restore_watchdog {
        set_watchdog(ctx, true);
    }
}

/// Whether something other than the DNS rules needs the relay running: the
/// proxy listener and every route it serves live inside it.
fn routes_want_relay(s: &Settings) -> bool {
    s.local_proxy || routes_want_relay_without_proxy_var(s) || crate::paid::enabled()
}

/// A route that was switched on by itself has to have something to ride on.
///
/// The routes (own proxy, group, exits) are chosen by the local proxy, which
/// lives in the relay, and the client reaches that proxy by its variable or by
/// the loopback door. With DNS off neither exists, so a route switched on alone
/// carried nothing - which is exactly how «свой прокси» "did not work" with the
/// other ways off. Starts the service and points the client at it; the DNS
/// rules are not touched.
fn ensure_route_carrier(ctx: &mut Ctx) {
    if cfg!(target_os = "windows") && !is_admin() {
        ctx.log(
            Level::Warn,
            "Служба обхода не запущена: нужны права администратора. Нажмите «Перезапустить от имени администратора».",
        );
        return;
    }
    if let Err(e) = background::ensure_running() {
        ctx.log(Level::Err, format!("Служба обхода не запустилась: {}", e));
        return;
    }
    // Wanted, whatever `enable_local_proxy` manages below: the relay writes the
    // variable itself once its listener answers, and the door opens only while
    // this is set (`loopback::is_up`).
    if !ctx.settings.local_proxy {
        ctx.carrier_set_proxy = true;
    }
    ctx.settings.local_proxy = true;
    ctx.settings.save();
    if !endpoint::proxy_env_is_ours() {
        enable_local_proxy(ctx);
    }
}

/// The counterpart: a route went off, and if nothing else wants the service it
/// goes too. Not while DNS is on - then it is the DNS layer's.
fn release_route_carrier(ctx: &mut Ctx) {
    if ctx.settings.dns
        || routes_want_relay_without_proxy_var(&ctx.settings)
        || crate::paid::enabled()
    {
        return;
    }
    if cfg!(target_os = "windows") && !is_admin() {
        return;
    }
    if ctx.carrier_set_proxy {
        ctx.carrier_set_proxy = false;
        ctx.settings.local_proxy = false;
        if endpoint::proxy_env_is_ours() {
            disable_local_proxy(ctx);
        }
    }
    // The local proxy switched on by the user keeps the service.
    if ctx.settings.local_proxy {
        return;
    }
    stop_relay(ctx);
    // Same as `disable_dns`: the relay may have put the variable back before it
    // stopped, and a running Antigravity still holds the old copy.
    if endpoint::proxy_env_is_ours() {
        disable_local_proxy(ctx);
    }
    restart_stale_holders(ctx);
}

/// `routes_want_relay` minus the proxy variable's own wish: a route's carrier
/// sets that wish itself, so it must not count against letting go of it.
fn routes_want_relay_without_proxy_var(s: &Settings) -> bool {
    s.own_proxy_enabled || s.group_proxy_wanted()
}

/// Re-writes the NRPT rules when the pool they name has changed.
///
/// A rule lists one address per enabled provider, so switching a provider off —
/// or turning rotation off, which narrows the list to one — changes what Windows
/// is pointed at. Without this the switch looks like it did nothing: the pool
/// stops asking that provider, but the machine keeps it as a nameserver until
/// the DNS switch is toggled off and on again.
/// Returns whether it actually went near the system — the caller uses that to
/// decide whether the following refresh has anything new to read.
fn reapply_dns_rules(ctx: &mut Ctx) -> bool {
    if !dns::is_nrpt_applied() {
        return false;
    }
    if !is_admin() && cfg!(target_os = "windows") {
        ctx.log(
            Level::Warn,
            "Список DNS сохранён, но правила не переписаны — нужны права администратора.",
        );
        return false;
    }
    match dns::setup_dns_nrpt() {
        Ok(_) => {
            dns::invalidate_cache();
            dns::flush_client_cache();
            ctx.log(Level::Ok, "Правила DNS переписаны под новый список.");
        }
        Err(e) => ctx.log(Level::Warn, format!("Правила DNS не переписаны: {}", e)),
    }
    true
}

// --- local proxy -----------------------------------------------------------

fn enable_local_proxy(ctx: &mut Ctx) {
    ctx.log(Level::Step, "Локальный прокси");
    let url = proxy::proxy_url();

    // 1. The user-wide pair that builds up to 2.11.0_4 wrote. It goes first:
    //    leaving it puts the whole machine through loopback (D19).
    match endpoint::remove_legacy_proxy_env(&url) {
        Ok(true) => ctx.log(Level::Ok, "Прежняя общесистемная HTTPS_PROXY снята."),
        Ok(false) => {}
        Err(e) => {
            ctx.log(Level::Err, format!("Прежняя HTTPS_PROXY не снята: {}", e));
            return;
        }
    }

    // 2. Measured (G33): ours outranks theirs inside the patched server. A user
    //    who configured their own proxy must keep it, so ours comes off — this
    //    is not a "skip".
    if endpoint::foreign_proxy(&url).is_some() {
        match endpoint::remove_proxy(&url, "") {
            Ok(()) => {
                ctx.log(
                    Level::Warn,
                    "В системе задан свой прокси — наш не включаем, чтобы не перехватывать чужой.",
                );
                ctx.settings.local_proxy = false;
            }
            // Swallowed by a `let _ =` until `2.15.1_2`, and that is one way the
            // two readers came apart: the setting went off while the variable
            // stayed set, so the relay stopped writing it and the window went on
            // drawing it as on (G74). A removal that did not happen must not be
            // recorded as a switch that did.
            Err(e) => ctx.log(
                Level::Err,
                format!(
                    "В системе задан свой прокси, но нашу переменную снять не удалось: {}",
                    e
                ),
            ),
        }
        return;
    }

    // 3. The variable has a private name that only a patched binary reads. If
    //    the rename did not land, writing it is writing into nothing.
    if ctx.proxy_var_carried == Some(false) {
        ctx.log(
            Level::Err,
            if ctx.proxy_var_retryable {
                "Файл был занят — закройте Antigravity полностью и включите переключатель заново."
            } else {
                "В этой сборке Antigravity нет места для переменной прокси — \
                 вероятно, вышла новая версия и нужен более новый анлокер."
            },
        );
        return;
    }

    // 4. I53/G31: never name a listener that is not there. A variable pointing
    //    at a dead port takes the sign-in down with it.
    //    Named by the port that answered, not the one read above: the relay can
    //    move the proxy while this waits (P26), and a URL for the port it left
    //    would be a dead one no watchdog takes back off.
    let Some(port) = proxy::wait_for_our_listener(Duration::from_secs(3)) else {
        ctx.log(
            Level::Err,
            "Локальный прокси не отвечает — сначала включите «Обход через DNS».",
        );
        return;
    };
    let url = proxy::url_at(port);

    match endpoint::apply_proxy(&url, "") {
        Ok(_) => {
            #[cfg(windows)]
            match crate::paid_windows::configure_gemini_desktop_free(true, port) {
                Ok(()) => {}
                Err(e) => ctx.log(Level::Warn, format!("Gemini Desktop (FREE): {e}")),
            }
            ctx.log(Level::Ok, "Локальный прокси включён.");
        }
        Err(e) => ctx.log(Level::Err, format!("Не удалось включить: {}", e)),
    }
}

fn disable_local_proxy(ctx: &mut Ctx) {
    let url = proxy::proxy_url();
    #[cfg(windows)]
    if let Err(e) = crate::paid_windows::configure_gemini_desktop_free(false, 0) {
        ctx.log(Level::Warn, format!("Gemini Desktop (FREE): {e}"));
    }
    // I45 again: `remove_proxy` collects its own failures and joins them, so a
    // half-failed removal still takes off everything it can.
    match endpoint::remove_proxy(&url, "") {
        Ok(()) => ctx.log(Level::Ok, "Локальный прокси отключён."),
        Err(e) => ctx.log(Level::Warn, format!("Снято не полностью: {}", e)),
    }
}

// --- own proxy -------------------------------------------------------------

/// Saves the user's own DNS server(s): IPv4 addresses, `https://` (DoH) and
/// `tls://` (DoT) servers. Anything else is refused with the reason, and the
/// slot stays as it was.
fn set_custom_dns(ctx: &mut Ctx, text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.is_empty() {
        ctx.settings.custom_dns.clear();
        let msg = "Свой DNS убран.".to_string();
        ctx.log(Level::Ok, &msg);
        return Ok(msg);
    }
    let found = match crate::resolvers::parse_custom_dns(text) {
        Ok(found) if !found.is_empty() => found,
        Ok(_) => return Ok(String::new()),
        Err(e) => {
            let msg = if e.contains("не поддерживается") {
                e
            } else {
                format!(
                    "{} Принимаются IPv4-адрес (77.88.8.8), DoH (https://dns.example.com/dns-query) и DoT (tls://dns.example.com), через пробел.",
                    e
                )
            };
            ctx.log(Level::Err, &msg);
            return Err(msg);
        }
    };
    ctx.settings.custom_dns = found.iter().map(|s| s.text()).collect::<Vec<_>>().join(" ");
    ctx.settings
        .set_provider_enabled(crate::resolvers::CUSTOM_NAME, true);
    ctx.log(
        Level::Ok,
        format!(
            "Свой DNS сохранён ({}). Он участвует в пуле наравне с остальными: ответ сверяется с эталонным.",
            ctx.settings.custom_dns
        ),
    );
    Ok(format!("Сохранено: {}", ctx.settings.custom_dns))
}

fn proxy_saved(ctx: &Ctx, cap: Cap, result: Result<(), String>) {
    if let Err(error) = &result {
        ctx.log(Level::Err, error);
    }
    let _ = ctx.events.send(Event::ProxySaved(cap, result));
    (ctx.wake)();
}

fn set_group_key(ctx: &mut Ctx, text: &str, enable: bool) -> Result<(), String> {
    crate::group_key::parse_key(text).map_err(|error| error.to_string())?;
    let mut settings = ctx.settings.clone();
    settings.group_proxy = enable || settings.group_proxy_wanted();
    settings.group_key = text.trim().to_string();
    settings.group_key_at = crate::gate::now_unix();
    if !settings.save() {
        return Err("Не удалось сохранить код из группы.".into());
    }
    ctx.settings = settings;
    if ctx.settings.group_proxy_wanted() {
        apply(ctx, Cap::GroupProxy, true);
    }
    ctx.log(Level::Ok, "Ключ принят.");
    Ok(())
}

fn set_own_proxy(ctx: &mut Ctx, text: &str, enable: bool) -> Result<(), String> {
    let text = text.trim();
    let mut settings = ctx.settings.clone();
    settings.own_proxy = text.to_string();
    settings.own_proxy_enabled = enable && !text.is_empty();
    if text.is_empty() {
        upstream::try_clear().map_err(|error| format!("Не удалось убрать свой прокси: {error}"))?;
        ctx.settings = settings;
        if !ctx.settings.save() {
            return Err("Свой прокси отключён, но не удалось удалить его адрес из настроек.".into());
        }
        ctx.log(Level::Ok, "Свой прокси убран.");
        release_route_carrier(ctx);
        return Ok(());
    }

    let up = upstream::parse(text).map_err(|error| format!("Адрес не разобран: {error}"))?;
    if !enable {
        if !settings.save() {
            return Err("Не удалось сохранить адрес своего прокси.".into());
        }
        ctx.settings = settings;
        ctx.log(Level::Ok, "Адрес своего прокси сохранён.");
        return Ok(());
    }

    // Saved and switched on whatever the network probe says: the user typed it in,
    // and the route table is what decides whether it carries anything - a proxy
    // that does not open is stepped around on the connection that finds out, and
    // one that draws a region 400 is benched by the watch (G81). Refusing to save
    // it made the user keep a proxy they wanted out of the table altogether.
    upstream::save(&up).map_err(|error| format!("Прокси не сохранён: {error}"))?;
    settings.own_proxy_at = crate::gate::now_unix();
    ctx.settings = settings;
    let saved = ctx.settings.save();
    ctx.log(Level::Ok, format!("Свой прокси включён: {}", up.display()));
    // Alone it needs the service and the variable; DNS is not part of it.
    ensure_route_carrier(ctx);

    // Whether it carries a request to Google, and nothing else. Its exit country
    // is never traced (D34): through the user's proxy the only traffic is to
    // Google, and the region is judged by the refusal Google actually gives -
    // Cloudflare's geolocation only guessed at it, and no unsigned Google call
    // can tell (401/403 from any exit, measured).
    ctx.log(Level::Info, "Проверяю прокси…");
    match upstream::probe(&up) {
        Ok(()) => ctx.log(Level::Ok, "Прокси отвечает."),
        Err(e) => {
            ctx.log(
                Level::Warn,
                format!(
                    "Прокси не отвечает: {} — сохранён всё равно; пока он не отвечает, запросы пойдут другими маршрутами.",
                    e
                ),
            );
        }
    }
    if saved {
        Ok(())
    } else {
        Err("Свой прокси включён, но не удалось сохранить адрес в настройках.".into())
    }
}

/// Strips SGR escapes from a string built for a terminal.
///
/// `dns::outcome_note` returns text with colour codes baked in — it was written
/// to be printed. Rendering it in a window would show the raw `ESC[33m`.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // Drop until the final byte of the sequence (a letter).
            for c2 in chars.by_ref() {
                if c2.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether a path looks like an install root, for the manual "pencil" dialog.
pub fn resolve_manual_path(raw: &Path) -> Option<PathBuf> {
    crate::resolve_install_root(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_colours_do_not_reach_the_window() {
        let coloured = "\x1b[33mвнимание\x1b[0m\x1b[92m: правило";
        assert_eq!(strip_ansi(coloured), "внимание: правило");
    }

    #[test]
    fn a_capability_that_edits_system_policy_asks_for_admin_on_windows() {
        // The trap this guards: without elevation `remove_dns_nrpt` and
        // `background::disable` do not fail, they silently do nothing — so an
        // unelevated OFF switch would render as off while the rules stayed.
        assert_eq!(Cap::Dns.needs_admin(), cfg!(target_os = "windows"));
        assert!(!Cap::ClientPatch.needs_admin(), "the patch needs no UAC");
        assert!(!Cap::OwnProxy.needs_admin());
    }

    /// G74: the window drew the local-proxy switch from the environment alone,
    /// so a variable that outlived a failed removal showed «вкл» while the relay
    /// logged «выключена в настройках» in the same minute. The setting is what
    /// the relay obeys, so the setting is what the switch may never contradict.
    #[test]
    fn the_local_proxy_switch_never_reads_on_while_the_setting_is_off() {
        for ours in [true, false] {
            assert!(
                !local_proxy_state(false, ours).is_on(),
                "switch on with the setting off (variable present: {ours})"
            );
        }
        assert_eq!(local_proxy_state(true, true), State::On);
        assert_eq!(local_proxy_state(false, false), State::Off);
        // Both mismatches say which way round they are, rather than going quiet.
        assert!(local_proxy_state(true, false).note().is_some());
        assert!(local_proxy_state(false, true).note().is_some());
        // And each stays switchable the other way (G41): asked-for reads as on
        // so it can be turned off, left-over reads as off so it can be turned on.
        assert!(local_proxy_state(true, false).is_on());
        assert!(!local_proxy_state(false, true).is_on());
    }

    #[test]
    fn with_rotation_off_the_one_that_answers_is_the_first_one_left_on() {
        let names = crate::resolvers::provider_names();
        assert!(names.len() >= 2, "the test needs a pool to narrow");

        let mut s = Settings::default();
        assert_eq!(first_enabled_provider(&s), Some(names[0]));

        // Turning the head off must move the choice down the list, not leave it
        // pointing at a provider that is switched off.
        s.set_provider_enabled(names[0], false);
        assert_eq!(first_enabled_provider(&s), None, "an empty custom slot cannot answer");
        s.custom_dns = "192.0.2.53".into();
        assert_eq!(first_enabled_provider(&s), Some(crate::resolvers::CUSTOM_NAME));

        for n in &names {
            s.set_provider_enabled(n, false);
        }
        assert_eq!(first_enabled_provider(&s), None);
        assert!(all_providers_disabled(&s));
    }

    #[test]
    fn a_partial_state_still_reads_as_on() {
        // Half-patched must not draw as off: the user would flip it on and get
        // a no-op on the installs that are already done.
        assert!(State::Partial("x".into()).is_on());
        assert!(!State::Blocked("нет прав".into()).is_on());
        assert!(!State::Off.is_on());
    }

    /// The bug this pins: «Сверять TLS» and «Ротация» described their *off*
    /// state with a note, the note was a `Partial`, and `Partial` reads as on —
    /// so the switch sprang back the moment the worker's snapshot arrived and
    /// neither could be turned off, while the log said they had been.
    #[test]
    fn a_switch_that_is_off_with_a_note_is_off() {
        let mut s = Settings::default();
        s.rotate_providers = false;
        let st = blank_status().with_settings_switches(&s);

        assert!(!st.dns_rotation.is_on());
        // The note itself must survive — it is what the row says underneath.
        assert!(st.dns_rotation.note().is_some());

        let on = blank_status().with_settings_switches(&Settings::default());
        assert!(on.dns_rotation.is_on());
    }

    /// A settings-only refresh must produce the same switches a full one does,
    /// or a flip would answer differently depending on which path drew it.
    #[test]
    fn the_cheap_refresh_and_the_full_one_agree_about_the_settings_switches() {
        let mut s = Settings::default();
        s.rotate_providers = false;
        let a = blank_status().with_settings_switches(&s);
        let b = blank_status().with_settings_switches(&s);
        assert_eq!(a.dns_rotation, b.dns_rotation);
        assert_eq!(a.providers.len(), crate::resolvers::provider_names().len());
    }

    /// A switch that only writes `settings.json` must not send the worker back
    /// to Windows for scheduled tasks and environment variables.
    #[test]
    fn only_the_switches_that_touch_the_system_pay_for_a_system_scan() {
        assert_eq!(scan_after(Cap::GroupProxy), Scan::Settings);
        assert_eq!(scan_after(Cap::Dns), Scan::System);
        assert_eq!(scan_after(Cap::LocalProxy), Scan::System);
        assert_eq!(scan_after(Cap::ClientPatch), Scan::Deep);
    }

    /// Any single way can be the only one on: the master switch follows it
    /// instead of reading off (which is what unset it under the user's own proxy).
    #[test]
    fn any_single_way_keeps_the_master_switch_on() {
        let blank = blank_status();
        assert!(!blank.bypass_on());
        for set in [
            |s: &mut Status| s.own_proxy = State::On,
            |s: &mut Status| s.group_proxy = State::On,
            |s: &mut Status| s.local_proxy = State::On,
            |s: &mut Status| s.dns = State::On,
        ] {
            let mut s = blank_status();
            set(&mut s);
            assert!(s.bypass_on());
        }
    }

    /// The master switch off lets go of every way, DNS last (the service dies
    /// with it) and the user's own proxy included, or it would draw itself on again.
    #[test]
    fn master_off_takes_every_way_down_and_on_never_picks_the_users_proxy() {
        let off = bypass_order(false, false);
        assert_eq!(off.last(), Some(&Cap::Dns));
        assert!(off.contains(&Cap::OwnProxy) && off.contains(&Cap::GroupProxy));
        assert!(!bypass_order(true, false).contains(&Cap::OwnProxy));
        assert!(!bypass_order(true, false).contains(&Cap::GroupProxy));
        assert!(bypass_order(true, true).contains(&Cap::GroupProxy));
    }

    /// A service kept up for a route is not a half-installed DNS layer: with the
    /// DNS switch off it reads off, with it on it is still a fault.
    #[test]
    fn a_service_running_for_a_route_does_not_pin_the_dns_switch_on() {
        let off = dns_state(true, false, true, None, true, false);
        assert!(!off.is_on());
        let wanted = dns_state(true, false, true, None, true, true);
        assert!(wanted.is_on());
        if cfg!(target_os = "windows") {
            assert_eq!(wanted, State::Partial("служба работает, правил нет".into()));
        } else {
            assert_eq!(wanted, State::On);
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn dns_without_admin_is_blocked_even_when_relay_runs_for_routes() {
        assert_eq!(
            dns_state(false, false, true, None, true, false),
            State::Blocked("нужны права администратора".into())
        );
        assert_eq!(dns_state(true, false, true, None, true, false), State::Off);
    }

    #[test]
    fn the_service_is_wanted_while_any_route_is() {
        let mut s = Settings::default();
        s.local_proxy = false;
        s.group_proxy = false;
        s.own_proxy_enabled = false;
        assert!(!routes_want_relay(&s));
        s.own_proxy_enabled = true;
        assert!(routes_want_relay(&s));
    }

    /// Live: what a switch actually costs, which is the complaint this was built
    /// to answer («слишком много времени»). Prints, asserts only the shape.
    ///
    ///     cargo test what_a_refresh_costs -- --ignored --nocapture
    #[test]
    #[ignore = "times real helper processes; run on Windows with --ignored"]
    fn what_a_refresh_costs() {
        let (tx, _rx) = mpsc::channel();
        let mut ctx = Ctx {
            events: tx,
            wake: Box::new(|| {}),
            settings: Settings::load(),
            proxy_var_carried: None,
            proxy_var_retryable: false,
            patched_seen: HashMap::new(),
            vpn: Some(VpnSeen::None),
            relay_egress: None,
            last: None,
            dns_probe: (false, false),
            carrier_set_proxy: false,
        };

        let t = std::time::Instant::now();
        let full = read_status(&mut ctx, false);
        let system = t.elapsed();
        ctx.last = Some(full);

        let t = std::time::Instant::now();
        let _ = settings_only_status(&ctx, ctx.last.clone().unwrap());
        let settings = t.elapsed();

        println!("Scan::System   {:?}", system);
        println!("Scan::Settings {:?}", settings);
        assert!(
            settings < system,
            "the cheap path is not cheaper: {:?} vs {:?}",
            settings,
            system
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn settings_refresh_tracks_both_directions_of_linux_paid_direct_net() {
        let mut settings = Settings::default();
        settings.paid_linux_direct_net = true;
        settings.paid_direct_bypass = "203.0.113.10:22".into();
        let on = blank_status().with_settings_switches(&settings);
        assert!(on.paid_linux_direct_net);
        assert_eq!(on.paid_direct_bypass, settings.paid_direct_bypass);

        let off = on.with_settings_switches(&Settings::default());
        assert!(!off.paid_linux_direct_net);
        assert!(off.paid_direct_bypass.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn settings_refresh_keeps_linux_paid_route_and_free_proxy() {
        let mut status = blank_status();
        status.local_proxy = State::On;
        status.paid_apps.push(crate::paid::PaidAppStatus {
            app: crate::paid::PaidApp::AntigravityDesktop,
            found: true,
            path_hint: None,
            active: true,
        });
        let status = status.with_settings_switches(&Settings::default());
        assert!(status.paid_apps[0].active);
        assert_eq!(status.local_proxy, State::On);
    }

    fn blank_status() -> Status {
        Status {
            admin: true,
            installs: Vec::new(),
            client_patch: State::Off,
            watchdog: State::Off,
            dns: State::Off,
            local_proxy: State::Off,
            own_proxy: State::Off,
            group_proxy: State::Off,
            own_proxy_configured: false,
            group_proxy_configured: false,
            dns_rotation: State::Off,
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
            relay_running: false,
            rules: false,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_cli_warnings: Vec::new(),
            paid_restart_needed: Vec::new(),
            desktop_wsl_distro: None,
            relay_egress: None,
        }
    }

    /// The regression the `Unmeasured` variant exists for: a tunnel is up and
    /// the client has not dialled out, which is what a window opened before
    /// Antigravity almost always sees. Reading that as "the client is outside
    /// the tunnel" is the indicator claiming a measurement nobody took.
    #[test]
    fn a_tunnel_with_nothing_to_read_is_not_a_client_outside_it() {
        use crate::egress::ClientEgress;
        let seen = |client| match client {
            ClientEgress::Tunnel => VpnSeen::CarryingClient,
            ClientEgress::Mixed => VpnSeen::PartlyCarryingClient,
            ClientEgress::Physical => VpnSeen::NotCarryingClient,
            ClientEgress::ViaLocalProxy => VpnSeen::ViaLocalProxy,
            ClientEgress::Unknown => VpnSeen::Unmeasured,
        };
        assert_eq!(seen(ClientEgress::Unknown), VpnSeen::Unmeasured);
        assert_ne!(seen(ClientEgress::Unknown), VpnSeen::NotCarryingClient);
        // The state the proxy route puts a patched client in: measured, and not
        // the same answer as "nothing to read".
        assert_eq!(seen(ClientEgress::ViaLocalProxy), VpnSeen::ViaLocalProxy);
        assert_ne!(seen(ClientEgress::ViaLocalProxy), VpnSeen::Unmeasured);
        // And an unmeasured tunnel must not block the DNS row: it takes evidence
        // to stand down, not the absence of it (S37).
        assert_eq!(
            dns_state(true, true, true, Some(VpnSeen::Unmeasured), true, true),
            State::On
        );
        // A client in a tunnel no longer blocks the row either (D25).
        assert_eq!(
            dns_state(true, true, true, Some(VpnSeen::CarryingClient), true, true),
            State::On
        );
    }

    #[test]
    fn set_custom_dns_saves_valid_servers_and_keeps_prior_on_error() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let mut settings = Settings::default();
        settings.disabled_providers.push(crate::resolvers::CUSTOM_NAME.into());
        let mut ctx = Ctx {
            settings,
            events: tx,
            wake: Box::new(|| {}),
            proxy_var_carried: None,
            proxy_var_retryable: false,
            patched_seen: HashMap::new(),
            vpn: None,
            relay_egress: None,
            last: None,
            dns_probe: (false, false),
            carrier_set_proxy: false,
        };

        let ok = set_custom_dns(&mut ctx, "1.1.1.1 https://dns.google/dns-query tls://dns.quad9.net")
            .expect("valid servers should save");
        assert!(ok.contains("1.1.1.1"));
        assert_eq!(
            ctx.settings.custom_dns,
            "1.1.1.1 https://dns.google/dns-query tls://dns.quad9.net"
        );
        assert!(!ctx
            .settings
            .disabled_providers
            .iter()
            .any(|d| d.eq_ignore_ascii_case(crate::resolvers::CUSTOM_NAME)));

        let err = set_custom_dns(&mut ctx, "not-a-server").expect_err("invalid input should fail");
        assert!(!err.is_empty());
        assert_eq!(
            ctx.settings.custom_dns,
            "1.1.1.1 https://dns.google/dns-query tls://dns.quad9.net"
        );

        let cleared = set_custom_dns(&mut ctx, "   ").expect("empty input should clear");
        assert!(cleared.contains("убран"));
        assert!(ctx.settings.custom_dns.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn has_locked_binary_detects_exclusive_open() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = std::env::temp_dir().join(format!("ag-lock-test-{}", std::process::id()));
        let bin_dir = dir.join("resources").join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin = bin_dir.join("language_server.exe");
        std::fs::write(&bin, b"test").unwrap();

        assert!(!has_locked_binary(&dir));

        let guard = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&bin)
            .unwrap();
        assert!(has_locked_binary(&dir));

        drop(guard);
        assert!(!has_locked_binary(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_auto_patch_always_clears_busy_even_when_patch_writes_nothing() {
        let dir = std::env::temp_dir().join(format!(
            "ag-startup-busy-{}-{}",
            std::process::id(),
            crate::paid::next_conn_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let agy_name = if cfg!(windows) { "agy.exe" } else { "agy" };
        std::fs::write(dir.join(agy_name), b"unknown binary without signature").unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let mut settings = Settings::default();
        settings.auto_patch = true;
        settings.patch_declined = false;
        let mut status = blank_status();
        status.watchdog = State::On;
        status.installs = vec![InstallRow {
            path: Some(dir.clone()),
            label: "Antigravity CLI",
            patched: Some(false),
            manual: false,
        }];
        let mut ctx = Ctx {
            settings,
            events: tx,
            wake: Box::new(|| {}),
            proxy_var_carried: None,
            proxy_var_retryable: false,
            patched_seen: HashMap::new(),
            vpn: None,
            relay_egress: None,
            last: Some(status),
            dns_probe: (false, false),
            carrier_set_proxy: false,
        };

        finish_startup_auto_patch(&mut ctx, false);

        let busy_events: Vec<Option<String>> = rx
            .try_iter()
            .filter_map(|ev| match ev {
                Event::Busy(what) => Some(what),
                _ => None,
            })
            .collect();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            busy_events.iter().any(|w| w.as_deref() == Some("Автопатч")),
            "expected startup auto-patch to set Busy(Автопатч), got {busy_events:?}"
        );
        assert_eq!(
            busy_events.last(),
            Some(&None),
            "expected startup auto-patch to clear Busy(None), got {busy_events:?}"
        );
    }

    #[test]
    fn settle_telemetry_defaults_enables_only_when_claude_installed() {
        let mut s_present = Settings::default();
        assert!(settle_telemetry_defaults_for(&mut s_present, true));
        assert!(s_present.telemetry_disable_claude);
        assert_eq!(
            s_present.telemetry_claude_init,
            crate::settings::TelemetryInit::Settled
        );
        // Subsequent runs (e.g. app updates) never change settled state.
        assert!(!settle_telemetry_defaults_for(&mut s_present, false));
        assert!(s_present.telemetry_disable_claude);

        let mut s_absent = Settings::default();
        assert!(settle_telemetry_defaults_for(&mut s_absent, false));
        assert!(!s_absent.telemetry_disable_claude);
        assert_eq!(
            s_absent.telemetry_claude_init,
            crate::settings::TelemetryInit::AbsentAtInit
        );
        // Already settled as AbsentAtInit: must stay false and offer instead of flipping on.
        assert!(!settle_telemetry_defaults_for(&mut s_absent, true));
        assert!(!s_absent.telemetry_disable_claude);
        assert!(s_absent.should_offer_claude_telemetry(true));
    }

    #[test]
    fn claude_telemetry_offer_triggers_only_for_new_install_never_on_update_or_after_settle() {
        let mut s = Settings::default();
        s.telemetry_disable_claude = false;
        s.telemetry_claude_init = crate::settings::TelemetryInit::AbsentAtInit;
        assert!(!s.should_offer_claude_telemetry(false));
        assert!(s.should_offer_claude_telemetry(true));

        let mut settled = Settings::default();
        settled.telemetry_disable_claude = false;
        settled.telemetry_claude_init = crate::settings::TelemetryInit::Settled;
        assert!(!settled.should_offer_claude_telemetry(true));

        let mut enabled = Settings::default();
        enabled.telemetry_disable_claude = true;
        enabled.telemetry_claude_init = crate::settings::TelemetryInit::Settled;
        assert!(!enabled.should_offer_claude_telemetry(true));
    }

    #[test]
    fn settle_vscode_telemetry_defaults_enables_only_when_installed() {
        let mut s_present = Settings::default();
        assert!(settle_vscode_telemetry_defaults_for(&mut s_present, true));
        assert!(s_present.telemetry_disable_vscode);
        assert_eq!(
            s_present.telemetry_vscode_init,
            crate::settings::TelemetryInit::Settled
        );
        assert!(!settle_vscode_telemetry_defaults_for(&mut s_present, false));
        assert!(s_present.telemetry_disable_vscode);

        let mut s_absent = Settings::default();
        assert!(settle_vscode_telemetry_defaults_for(&mut s_absent, false));
        assert!(!s_absent.telemetry_disable_vscode);
        assert_eq!(
            s_absent.telemetry_vscode_init,
            crate::settings::TelemetryInit::AbsentAtInit
        );
        assert!(!settle_vscode_telemetry_defaults_for(&mut s_absent, true));
        assert!(!s_absent.telemetry_disable_vscode);
        assert!(s_absent.should_offer_vscode_telemetry(true));
    }
}
