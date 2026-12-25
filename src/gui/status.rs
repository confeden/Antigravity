//! The one line at the top of the window: is it working, and if not, what now.
//!
//! Everything below it is mechanism - which DNS answers, which route, which
//! switch - and a user who is not a programmer should not have to read any of
//! it to know whether Antigravity will answer. So the window's whole verdict is
//! derived here, as a pure function of facts the window already has, and it is
//! tested cell by cell: this is the sentence a user acts on.
//!
//! The rules that shaped it, each one a bug that shipped before:
//!
//! * **"Работает" needs proof.** Only a model answer in the client's own log
//!   turns the card green. Silence after a refusal used to read as "fixed" -
//!   and silence is also exactly what a user who gave up produces (G50).
//! * **One action at most, and a real one.** A card that says what is wrong
//!   carries the button that fixes it, or says plainly that there is nothing
//!   to press.
//! * **What was done is said by the side that did it** (the relay's record),
//!   never inferred from a switch being on (I58).

use std::time::Duration;

use crate::gate::View;
use crate::ops::{Cap, Status};

pub const VPN_TRAFFIC_NOTICE: &str = "Служба передаёт запросы приложений через интерфейс VPN.\n\
    Если возникают ошибки, проверьте маршрут службы в настройках VPN (в режиме TUN адаптер может отображаться и при исключении службы).";
/// The relay reports only a known product on the actual forwarding adapter.
/// Older relay reports and mixed or anonymous tunnels keep the generic text.
pub fn vpn_traffic_notice(gate: &View) -> std::borrow::Cow<'static, str> {
    let name = gate.relay.as_ref().filter(|r| r.vpn_traffic)
        .and_then(|r| r.vpn_product.as_deref()).filter(|name| !name.is_empty());
    match name {
        Some(name) => format!(
            "Служба передаёт запросы приложений через {name}.\nЕсли возникают ошибки, проверьте маршрут службы в настройках {name} (в режиме TUN адаптер может отображаться и при исключении службы)."
        ).into(),
        None => VPN_TRAFFIC_NOTICE.into(),
    }
}

pub const GOOGLE_ONE_LABEL: &str = "one.google.com";
pub const GOOGLE_ONE_URL: &str = "https://one.google.com/";

/// How the card is coloured, and how loud it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Proven working.
    Ok,
    /// Set up, nothing proven yet: waiting for the user's next message.
    Wait,
    /// A refusal was seen and is being dealt with.
    Fixing,
    /// Something only the user can do.
    Action,
    /// Switched off, or nothing to work on.
    Off,
}

/// The one button a card may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Turn everything on.
    EnableAll,
    /// Restart this program elevated.
    Elevate,
    /// Reinstall and restart the service.
    Repair,
    /// Open Google's verification page (`Facts::verify`) in the browser.
    Verify,
    GoogleOne,
    /// Repair PAID Antigravity configuration and restart stale Antigravity windows.
    FixPaidRestart,
    /// Switch Antigravity 2.0 Desktop from WSL backend back to Windows and relaunch it.
    SwitchDesktopFromWsl,
    /// Repair the Windows browser extension Native Messaging host (e.g. UAC / RUNASADMIN).
    FixWebExtension,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::EnableAll => "Включить всё",
            Action::Elevate => "Перезапустить от имени администратора",
            Action::Repair => "Починить",
            Action::Verify => "Пройти верификацию в браузере",
            Action::GoogleOne => GOOGLE_ONE_LABEL,
            Action::FixPaidRestart => "Исправить и перезапустить",
            Action::SwitchDesktopFromWsl => "Переключить на Windows",
            Action::FixWebExtension => "Починить связь",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headline {
    pub tone: Tone,
    pub title: String,
    pub detail: String,
    pub action: Option<Action>,
}

/// What the relay said it did about the last refusal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answered {
    pub acted: String,
    /// The route the refusal was pinned on (`routes::Kind::label()`), empty if bypassed.
    pub route: String,
    /// No tunnel of ours carried it: the client went to Google by itself.
    pub bypassed: bool,
}

impl Answered {
    pub fn via_free(&self) -> bool {
        self.route == crate::routes::Kind::Group.label()
    }
}

/// Everything the verdict is made of. Plain values, so a test can build any
/// state the window can be in.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// Windows and elevated (or not Windows, where nothing needs it).
    pub admin: bool,
    /// At least one Antigravity install was found.
    pub installs_found: bool,
    /// The account patch is on everywhere it can be.
    pub patch_on: bool,
    /// The 400 bypass is on: its DNS half, which everything else rides on - the
    /// local proxy lives in the same service, and the loopback door only opens
    /// once the relay answers the gate hosts.
    pub bypass_on: bool,
    pub relay_running: bool,
    pub relay_uses_vpn: bool,
    pub relay_outdated: bool,
    /// Our DNS rules are in. Without them nothing on the machine asks the
    /// service anything, however healthy it is.
    pub rules: bool,
    /// The relay's record is fresh, i.e. it is alive and saying what it does.
    pub relay_reporting: bool,
    /// The newest refusal in a client log (over the same twelve hours as
    /// `answer`): how long ago, and how many lines in the last ten minutes.
    pub refusal: Option<(Duration, usize)>,
    /// The newest model answer in a client log, how long ago.
    pub answer: Option<Duration>,
    /// The newest model generation connection drop, how long ago.
    pub dropped: Option<Duration>,
    /// The newest PAID gateway refusal or post-CONNECT drop, without secrets.
    pub paid_error: Option<(Duration, crate::gate::PaidFailure)>,
    /// The relay's answer to that refusal, when it wrote one after it.
    pub answered: Option<Answered>,
    /// The route the relay credited with the last answer.
    pub route: Option<String>,
    /// What keeps the local proxy from listening, as the relay diagnosed it.
    pub proxy_blocked: Option<crate::gate::Blocker>,
    /// What keeps the dedicated PAID proxy from listening, as the relay diagnosed it.
    pub paid_proxy_blocked: Option<crate::gate::Blocker>,
    /// True when Windows changed volume numbering and saved PAID WFP rules no longer match the relay App ID.
    pub paid_wfp_stale: bool,
    /// What keeps the gate hosts' door on `:443` shut, the same way.
    pub door_blocked: Option<crate::gate::Blocker>,
    /// What keeps the DNS relay off `127.0.0.53:53`. Unlike the other two this
    /// listener cannot be moved - the NRPT rules name an address, not a port -
    /// so naming the holder is the whole of what can be done about it.
    pub dns_blocked: Option<crate::gate::Blocker>,
    /// The relay has run for minutes and nothing on the internet answered it.
    pub cut_off: bool,
    /// Whether this window itself reaches the internet - asked only while the
    /// relay is cut off, and what tells "no internet" from "something blocks
    /// the relay alone".
    pub net_ok: Option<bool>,
    /// The relay's own exe: the file an antivirus exception has to name.
    pub relay_exe: String,
    /// The newest time Google asked for the account to be verified: how long
    /// ago, and the page it gave. `headline` decides whether it still stands.
    pub verify: Option<(Duration, String)>,
    /// The newest non-regional request rejection in the last ten minutes:
    /// how long ago, kind, and the model it named (empty if none).
    pub overloaded: Option<(Duration, crate::ls_log::OverloadKind, String)>,
    /// The newest 401 in the last ten minutes: how long ago, and how many.
    pub unauthorized: Option<(Duration, usize)>,
    pub account_location: Option<Duration>,
    /// Whether FREE license (`Cap::GroupProxy`) is active and accepted.
    pub free_active: bool,
    /// Whether Antigravity is currently routed via PAID.
    pub paid_antigravity: bool,
    /// Running PAID apps that were started without the PAID proxy env var.
    pub paid_restart_needed: Vec<String>,
    /// Newest direct-dial socket block (WFP error 10013) while PAID is active.
    pub direct_blocked_10013: Option<Duration>,
    /// Newest third-party local endpoint/unlocker error on port 8047.
    pub third_party_8047: Option<Duration>,
    /// WSL distro name if Antigravity 2.0 Desktop is configured to run its server in WSL.
    pub desktop_wsl_distro: Option<String>,
    /// Native Messaging host path blocked by Windows RUNASADMIN / UAC.
    pub web_uac_blocked: Option<String>,
}

/// One 401 can be a token refreshed a moment late; a credential Google stopped
/// accepting fails every call, hundreds of times (G11).
const UNAUTH_LINES: usize = 2;

/// How long a verification demand stays on the card with no answer after it.
/// The page carries a one-time token; past this the client has usually asked
/// again and logged a fresh one, and an old link is more likely to fail than
/// help.
const VERIFY_FOR: Duration = Duration::from_secs(30 * 60);

/// About three refused turns (each writes four lines) with no answer in
/// between: past that, "send it again" has been tried and did not help.
const STUCK_LINES: usize = 12;

/// How long a refusal is "happening now" and the card says «Чиним». After it,
/// with no answer since, the card asks for a check instead: nothing is being
/// fixed any more, and nothing has been shown to work either.
const FIXING_FOR: Duration = Duration::from_secs(10 * 60);

/// How far *before* a refusal the relay's note may be stamped and still be an
/// answer to it: the whole-second quantisation both stamps carry, and nothing
/// more. A note stamped earlier is an answer to something else (I58).
const EPISODE_SLACK: u64 = 3;

/// Margin before `answer_at` for the relay's `last_ok` proof: `watch_client_logs`
/// polls on its own cadence and `answer_at` is quantized to whole seconds.
const ROUTE_PROOF_SLACK: u64 = 15;

/// Whether the relay's note answers a refusal stamped at `refusal_at`.
fn answers(episode_at: u64, refusal_at: u64) -> bool {
    episode_at.saturating_add(EPISODE_SLACK) >= refusal_at
}

impl Facts {
    /// Read off a status snapshot and the gate watcher's last view, which is
    /// `gate_age` old: the watcher sends an age measured at its own tick and
    /// then stays quiet while nothing changes, so the front end ages its copy.
    /// Both front ends (window and terminal) call this, so they cannot answer
    /// differently.
    pub fn read(s: &Status, gate: &View, gate_age: Duration) -> Facts {
        let aged = |ago: Duration| ago + gate_age;
        // Newest over twelve hours, so an old refusal still outranks an older
        // answer; counted over the last ten minutes, which is what "it keeps
        // happening" means.
        let refusal = gate
            .refused_long
            .map(|x| (aged(x.ago), gate.seen.map_or(0, |s| s.count)));
        let answer = gate.answered.map(|x| aged(x.ago));
        // The relay's record is only worth anything while the relay runs: a record
        // outlives its writer by up to `STALE_AFTER`, and "обход перехватил" about a
        // dead service is the worst sentence this card could say (I58).
        let relay = gate.relay.as_ref().filter(|_| s.relay_running);
        let answered = refusal.and_then(|(ago, _)| {
            if ago > crate::gate::RECENT {
                return None;
            }
            let refusal_at = crate::gate::now_unix().saturating_sub(ago.as_secs());
            relay
                .and_then(|r| r.last_400.as_ref())
                .filter(|e| answers(e.at, refusal_at))
                .map(|e| Answered {
                    acted: e.acted.clone(),
                    route: e.route.clone(),
                    bypassed: e.bypassed,
                })
        });
        let paid_antigravity = crate::paid::antigravity_enabled();
        let paid_error = relay.and_then(|r| r.last_paid_error.as_ref()).and_then(|err| {
            let now = crate::gate::now_unix();
            let err_ago = Duration::from_secs(now.saturating_sub(err.at));
            (err_ago <= crate::gate::RECENT).then(|| (err_ago, err.clone()))
        });
        let route = answer.and_then(|ago| {
            let answer_at = crate::gate::now_unix().saturating_sub(ago.as_secs());
            let proof = relay?.last_ok.as_ref()?;
            // Do not reject `proof.at > answer_at`: when a newer answer lands,
            // the relay updates `last_ok` before `gate::watch` rescans the log.
            (proof.at.saturating_add(ROUTE_PROOF_SLACK) >= answer_at
                && !proof.route.is_empty())
            .then(|| proof.route.clone())
        });
        Facts {
            admin: s.admin || !cfg!(target_os = "windows"),
            installs_found: s.installs.iter().any(|r| r.path.is_some()),
            patch_on: s.client_patch.is_on(),
            bypass_on: paid_antigravity || s.bypass_on(),
            relay_running: s.relay_running,
            // The process-wide sample also includes probes and background checks.
            // Only a live relay can attest that it is forwarding application data.
            relay_uses_vpn: relay.is_some_and(|r| r.vpn_traffic),
            relay_outdated: s.relay_outdated,
            // Rules are only owed while the DNS switch is on: a route running alone
            // (own proxy, group, exits) has none by design.
            rules: paid_antigravity || s.rules || !s.dns.is_on() || !cfg!(target_os = "windows"),
            relay_reporting: relay.is_some(),
            refusal,
            answer,
            dropped: gate.dropped.map(|s| aged(s.ago)),
            paid_error,
            answered,
            route,
            proxy_blocked: blocker(relay, "proxy"),
            paid_proxy_blocked: blocker(relay, "paid_proxy"),
            paid_wfp_stale: {
                #[cfg(windows)]
                {
                    crate::paid_windows::wfp_listener_app_id_stale()
                }
                #[cfg(not(windows))]
                {
                    false
                }
            },
            door_blocked: blocker(relay, "door"),
            dns_blocked: blocker(relay, "dns"),
            cut_off: !crate::dns_forwarder::free_checks_paused()
                && relay.is_some_and(crate::gate::Report::cut_off),
            net_ok: gate.net_ok,
            relay_exe: relay.map(|r| r.exe.clone()).unwrap_or_default(),
            verify: gate.verify.as_ref().map(|v| (aged(v.ago), v.url.clone())),
            overloaded: gate
                .overloaded
                .as_ref()
                .map(|o| (aged(o.ago), o.kind.clone(), o.model.clone())),
            unauthorized: gate.unauthorized.map(|u| (aged(u.ago), u.count)),
            account_location: gate.account_location.map(|s| aged(s.ago)),
            free_active: matches!(s.group_proxy, crate::ops::State::On),
            paid_antigravity,
            paid_restart_needed: s.paid_restart_needed.clone(),
            direct_blocked_10013: gate.direct_blocked_10013.map(|d| aged(d.ago)),
            third_party_8047: gate.third_party_8047.map(|d| aged(d.ago)),
            desktop_wsl_distro: s.desktop_wsl_distro.clone(),
            web_uac_blocked: {
                #[cfg(windows)]
                {
                    crate::browser_web::uac_blocked_native_host()
                        .map(|p| p.display().to_string())
                }
                #[cfg(not(windows))]
                {
                    None
                }
            },
        }
    }
}

fn blocker(relay: Option<&crate::gate::Report>, what: &str) -> Option<crate::gate::Blocker> {
    relay?.blockers.iter().find(|b| b.what == what).cloned()
}

/// A provider's name as it is shown: an acronym stays one, anything else gets
/// one capital.
pub fn provider_name(name: &str) -> String {
    // Keep the built-in provider name as its owner writes it.
    match name {
        "dns-ai.ru" => return "DNS-AI.ru".to_string(),
        _ => {}
    }
    let lead: String = name.chars().take_while(|c| c.is_alphabetic()).collect();
    if lead.eq_ignore_ascii_case("dns") {
        return name.to_uppercase();
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// The master switch of the bypass: what it is called and what it does.
pub const BYPASS_TEXT: (&str, &str) = (
    "Снять ошибку 400 в чате с ИИ",
    "Сам находит рабочий путь до серверов Google и переключается, если путь \
     перестал работать — с VPN и без.",
);

/// What a switch is called and what it does, in both front ends.
pub fn switch_text(cap: Cap) -> (&'static str, &'static str) {
    match cap {
        Cap::ClientPatch => (
            "Вход в аккаунт из-под санкций",
            "Снимает блокировку входа в Google-аккаунт из санкционного региона.",
        ),
        Cap::Watchdog => (
            "Автопатч",
            "Сам накладывает патч на найденный Antigravity — сразу после установки и после каждого обновления, которое его стирает.",
        ),
        Cap::Dns => (
            "Обход через DNS",
            "Служба на этом компьютере отвечает на имена двух серверов Google и держит их \
             разрешающимися через сервисы разблокировки. Без неё обход не работает.",
        ),
        Cap::LocalProxy => (
            "Локальный прокси",
            "Соединения Antigravity с этими двумя серверами идут через посредника внутри \
             вашего компьютера: он выбирает путь, который реально работает, и переключается \
             сам. Содержимое не расшифровывается — посредник только передаёт байты.",
        ),
        Cap::GroupProxy => (
            "Лицензия FREE",
            "Выделенный сервер группы: через него идут только запросы к моделям.",
        ),
        Cap::OwnProxy => (
            "Свой HTTP-прокси",
            "Ваш собственный прокси в разрешённой стране — он всегда пробуется первым. \
             Формат: логин:пароль@адрес:порт — или просто адрес:порт, если пароля нет, \
             например ivan:secret@203.0.113.9:3128. Только HTTP-прокси, SOCKS не \
             подойдёт. Google может не принять прокси из дата-центра даже там.",
        ),
        Cap::DnsRotation => (
            "Ротация между серверами",
            "Включено: запрос идёт ко всем включённым серверам, ответ сверяется \
             с эталонным резолвером. Выключено: используется только первый \
             включённый в списке, запасных не будет.",
        ),
    }
}

/// The card for a listener the relay could not bind, by what stopped it.
///
/// Every text ends in something the user can do; the relay retries each minute,
/// so the fixes that need no restart say so.
fn blocked(b: &crate::gate::Blocker, exe: &str) -> Headline {
    if b.what == "dns" && b.cause == "udp_delivery" {
        return Headline {
            tone: Tone::Action,
            title: "Нет ответа от локального DNS".into(),
            detail: format!(
                "Служба заняла {}, но три проверки по UDP не получили ожидаемого ответа. \
                 Из-за этого список моделей может быть пустым. Проверьте, разрешают ли VPN \
                 и сетевой фильтр локальные DNS-запросы. Проверка повторится автоматически.",
                b.addr
            ),
            action: None,
        };
    }
    let port = b.addr.rsplit(':').next().unwrap_or(&b.addr);
    let effect = match b.what.as_str() {
        "door" => "Antigravity обращается к Google мимо обхода и получает ошибку 400",
        "dns" => "подмена адресов не работает и запросы к Google идут медленнее",
        "paid_proxy" => "локальный прокси PAID не запущен",
        _ => "обход ошибки 400 работает не полностью",
    };
    // Port 53 held by a service is the one case where the image name is worse
    // than useless: it is `svchost.exe`, which the user cannot act on. What
    // actually holds it is nearly always Internet Connection Sharing, started
    // behind the user's back by the Hyper-V default switch, the mobile hotspot
    // or a virtual machine - so that is what the card says instead.
    let system_holder = b.by.is_empty() || b.by.eq_ignore_ascii_case("svchost.exe");
    if b.what == "dns" && b.cause == "held" && system_holder {
        return Headline {
            tone: Tone::Action,
            title: format!("Порт {port} занят системной службой"),
            detail: format!(
                "Порт {port} держит системная служба Windows, поэтому {effect}. Обычно это \
                 «Общий доступ к подключению к Интернету (ICS)» — его включают Hyper-V, \
                 мобильный хот-спот и виртуальные машины. Откройте «Службы», остановите \
                 «Общий доступ к подключению к Интернету (ICS)» и поставьте тип запуска \
                 «Отключена». Обход займёт порт сам в течение минуты."
            ),
            action: Some(Action::Repair),
        };
    }
    let (title, detail) = match b.cause.as_str() {
        "held" => {
            let who = if b.by.is_empty() {
                "другая программа".to_string()
            } else {
                format!("программа «{}»", b.by)
            };
            (
                format!("Порт {port} занят другой программой"),
                format!(
                    "Порт {port} на этом компьютере занимает {who}, поэтому {effect}. Закройте её \
                     или отключите в ней веб-сервер — обход сам займёт порт в течение минуты. \
                     Или нажмите «Починить»."
                ),
            )
        }
        "reserved" => (
            format!("Windows закрыла порт {port}"),
            format!(
                "Порт {port} зарезервирован системой — так делают Hyper-V, WSL и Docker, — \
                 поэтому {effect}. Откройте командную строку от имени администратора, выполните \
                 «net stop winnat», затем «net start winnat» и нажмите «Починить»."
            ),
        ),
        "wfp_stale" => (
            "Правила PAID устарели после обновления Windows".to_string(),
            format!(
                "После обновления Windows или изменения дисков изменился системный путь службы обхода, \
                 поэтому собственные правила PAID (WFP) блокируют порт {port} (ошибка 10013). \
                 Антивирус тут ни при чём — нажмите «Починить», чтобы обновить правила PAID."
            ),
        ),
        "wfp_or_denied" => (
            format!("Порт {port} заблокирован правилами PAID или антивирусом"),
            format!(
                "Службе обхода отказано в открытии порта {port} (ошибка 10013), поэтому {effect}. \
                 Чаще всего это происходит из-за устаревших правил PAID (WFP) после обновления \
                 Windows, реже — из-за антивируса. Сначала нажмите «Починить» (обновит правила PAID); \
                 если не поможет — добавьте в исключения антивируса файл {}.",
                exe_or_default(exe)
            ),
        ),
        "denied" => (
            "Антивирус блокирует обход".to_string(),
            format!(
                "Антивирус или файрвол не даёт службе обхода открыть порт {port}, поэтому \
                 {effect}. Добавьте в исключения антивируса файл {} — обход заработает сам в \
                 течение минуты. Или нажмите «Починить».",
                exe_or_default(exe)
            ),
        ),
        _ => (
            format!("Порт {port} недоступен"),
            format!(
                "Служба обхода не может открыть порт {port} ({}), поэтому {effect}. Нажмите \
                 «Починить»; не помогло — {}",
                b.error,
                super::report::when_stuck()
            ),
        ),
    };
    Headline {
        tone: Tone::Action,
        title,
        detail,
        action: Some(Action::Repair),
    }
}

/// The relay's exe as it reported it, or where it is installed by default.
fn exe_or_default(exe: &str) -> String {
    if !exe.is_empty() {
        exe.to_string()
    } else if cfg!(target_os = "windows") {
        r"C:\ProgramData\AGUnlocker\ag_dns.exe".to_string()
    } else {
        "~/.local/share/agunlocker/ag_proxy".to_string()
    }
}

pub fn exclusion_path(f: &Facts, h: &Headline) -> Option<String> {
    let exe = exe_or_default(&f.relay_exe);
    h.detail.contains(&exe).then_some(exe)
}

/// One blocker as a line of the report: what, where, why.
pub fn blocker_line(b: &crate::gate::Blocker) -> String {
    let what = match b.what.as_str() {
        "door" => "локальные адреса гейт-хостов",
        "dns" => "DNS-релей",
        "paid_proxy" => "локальный прокси PAID",
        _ => "локальный прокси",
    };
    let why = match b.cause.as_str() {
        "udp_delivery" => "нет ожидаемого ответа по UDP после успешного запуска".to_string(),
        "held" if !b.by.is_empty() => format!("порт занят программой «{}»", b.by),
        "held" => "порт занят другой программой".to_string(),
        "reserved" => "порт зарезервирован Windows (Hyper-V/WSL/Docker)".to_string(),
        "wfp_stale" => "устарели правила PAID (сменился том Windows)".to_string(),
        "wfp_or_denied" => "доступ запрещён правилами PAID (WFP) или антивирусом".to_string(),
        "denied" => "доступ запрещён — антивирус или файрвол".to_string(),
        _ => "причина не определена".to_string(),
    };
    format!("{what} ({}): {why} — {}", b.addr, b.error)
}

fn is_cli_paid_label(name: &str) -> bool {
    matches!(name, "Antigravity CLI" | "Claude Code" | "Codex CLI")
}

fn can_auto_restart_paid_label(name: &str) -> bool {
    matches!(name, "Antigravity 2.0" | "Antigravity IDE")
}

pub fn headline(f: &Facts) -> Headline {
    // Nothing to work on. Said first: every other card assumes Antigravity is
    // installed, and a button that patches nothing is not an action.
    if !f.installs_found && !f.patch_on && !f.bypass_on {
        return Headline {
            tone: Tone::Off,
            title: "Antigravity не найден".into(),
            detail: "Установите Antigravity или укажите папку с ним ниже — карандаш рядом с нужной строкой."
                .into(),
            action: None,
        };
    }

    // Google itself stopped the account until it is verified. Above everything
    // the bypass says: no route and no switch changes this, only the user in a
    // browser - and the client does not always offer the button for it.
    // Only while nothing has answered since: an answer after it means the
    // account was verified, whatever the log still says.
    let verify_due = f
        .verify
        .as_ref()
        .filter(|(ago, _)| *ago <= VERIFY_FOR && f.answer.is_none_or(|a| a > *ago));
    if let Some((ago, _)) = verify_due {
        return Headline {
            tone: Tone::Action,
            title: "Нужна верификация аккаунта Google".into(),
            detail: format!(
                "Google попросил подтвердить аккаунт — {}. Antigravity не всегда показывает \
                 для этого кнопку. Нажмите кнопку ниже: страница Google откроется в браузере \
                 по умолчанию — в нём должен быть выполнен вход в этот же аккаунт. После \
                 подтверждения отправьте сообщение в Antigravity ещё раз.",
                ago_text(*ago)
            ),
            action: Some(Action::Verify),
        };
    }

    // Google errors the bypass cannot fix and must not be blamed for: both mean
    // the request got past the gate. Only while nothing has answered since.
    let unanswered = |ago: Duration| f.answer.is_none_or(|a| a > ago);
    if f.account_location.is_some_and(|ago| {
        ago <= crate::ls_log::ACCOUNT_LOCATION_RECENT
            && unanswered(ago)
            && f.refusal.is_none_or(|(r, _)| r >= ago)
    }) {
        return Headline {
            tone: Tone::Action,
            title: "Вход для личного аккаунта недоступен".into(),
            detail: format!(
                "Google сообщает об отсутствии AI подписки - без неё не будет работать вход в \
                 Antigravity. Проверьте наличие подписки на {GOOGLE_ONE_LABEL}"
            ),
            action: Some(Action::GoogleOne),
        };
    }
    let unauthorized = f
        .unauthorized
        .filter(|(ago, n)| *ago <= crate::gate::RECENT && *n >= UNAUTH_LINES && unanswered(*ago));
    if let Some((ago, _)) = unauthorized {
        return Headline {
            tone: Tone::Action,
            title: "Antigravity нужно перезайти в аккаунт".into(),
            detail: format!(
                "Google отвечает ошибкой 401 — {}: учётные данные Antigravity перестали \
                 совпадать. Выйдите из аккаунта в Antigravity и войдите заново. Обход эту \
                 ошибку не исправит.",
                ago_text(ago)
            ),
            action: None,
        };
    }
    // A newer region refusal or connection drop belongs to a later turn.
    let overloaded = f.overloaded.as_ref().filter(|(ago, _, _)| {
        *ago <= crate::gate::RECENT
            && unanswered(*ago)
            && f.refusal.is_none_or(|(r, _)| r > *ago)
            && f.dropped.is_none_or(|d| d > *ago)
    });
    if let Some((ago, kind, model)) = overloaded {
        let which = if model.is_empty() {
            String::new()
        } else {
            format!(" для модели «{model}»")
        };
        return match kind {
            crate::ls_log::OverloadKind::Capacity => Headline {
                tone: Tone::Action,
                title: "Серверы Google перегружены".into(),
                detail: format!(
                    "Google отвечает ошибкой 503 — {}: нет свободных мощностей{which}. Обход тут ни \
                     при чём — запрос до Google дошёл. Рекомендуется выбрать в Antigravity другую \
                     модель или повторить позже.",
                    ago_text(*ago)
                ),
                action: None,
            },
            crate::ls_log::OverloadKind::Quota => Headline {
                tone: Tone::Action,
                title: "Закончился лимит токенов".into(),
                detail: format!(
                    "Google отвечает ошибкой 429 — {}: исчерпан лимит токенов или кредитов \
                     аккаунта{which}. Обход тут ни при чём — запрос до Google дошёл. Выберите в \
                     Antigravity другую модель, смените аккаунт или дождитесь обновления лимита.",
                    ago_text(*ago)
                ),
                action: None,
            },
            crate::ls_log::OverloadKind::MessageTooLarge { bytes, limit_mb } => {
                let size_mb = format!("{:.3}", *bytes as f64 / 1_000_000.0);
                let size = size_mb
                    .trim_end_matches('0')
                    .trim_end_matches('.')
                    .replace('.', ",");
                let limit = limit_mb.replace('.', ",");
                Headline {
                    tone: Tone::Action,
                    title: "Запрос к модели слишком большой".into(),
                    detail: format!(
                        "Google отклонил запрос размером {size} МБ при лимите {limit} МБ \
                         (ошибка 400, {}). Начните новый чат, сократите сообщение или отправьте \
                         вложения по частям. Настройки Unlocker менять не нужно.",
                        ago_text(*ago)
                    ),
                    action: None,
                }
            }
            crate::ls_log::OverloadKind::Safety => Headline {
                tone: Tone::Action,
                title: "Ответ заблокирован фильтром безопасности Google".into(),
                detail: format!(
                    "Фильтр безопасности Google отклонил запрос или ответ (unsafe / prohibited \
                     content){which} — {}. Анлокер и сервер PAID тут ни при чём: запрос дошёл до \
                     Google и сработало ограничение контента. Измените формулировку или начните новый чат.",
                    ago_text(*ago)
                ),
                action: None,
            },
            crate::ls_log::OverloadKind::NotFound404 => Headline {
                tone: Tone::Action,
                title: "Временная ошибка 404 на стороне Google".into(),
                detail: format!(
                    "Google отвечает ошибкой 404 (Requested entity was not found){which} — {}. \
                     Обход тут ни при чём — запрос до Google дошёл, но сервер Google временно не \
                     нашёл запрошенную сущность или модель. Повторите запрос или выберите другую модель.",
                    ago_text(*ago)
                ),
                action: None,
            },
        };
    }

    if let Some(ago) = f
        .third_party_8047
        .filter(|ago| *ago <= crate::gate::RECENT && unanswered(*ago))
    {
        return Headline {
            tone: Tone::Action,
            title: "Обнаружен сторонний анлокер (порт 8047)".into(),
            detail: format!(
                "Antigravity пытается подключаться через сторонний локальный шлюз 127.0.0.1:8047 \
                 (например, Antigravity Client) ({}) — некоторые сторонние программы ломают доступ к \
                 Antigravity. Чтобы AI Unlocker заработал, полностью удалите сторонние анлокеры и клиенты, \
                 скачайте и установите последнюю версию Antigravity и повторите попытку.",
                ago_text(ago)
            ),
            action: None,
        };
    }

    // The bypass needs an administrator to install and to repair. Asked for
    // only when there is something it would install or repair.
    let service_broken = f.bypass_on && (!f.relay_running || f.relay_outdated || !f.rules);
    if !f.admin && (!f.bypass_on || service_broken) {
        return Headline {
            tone: Tone::Action,
            title: "Нужны права администратора".into(),
            detail: format!(
                "Права нужны для установки и восстановления обхода ошибки 400. {}",
                crate::utils::ELEVATION_PROFILE_NOTE
            ),
            action: Some(Action::Elevate),
        };
    }

    if !f.patch_on || !f.bypass_on {
        let what = match (f.patch_on, f.bypass_on) {
            (false, false) => "Разблокировка входа и обход ошибки 400 выключены.",
            (false, true) => "Разблокировка входа выключена.",
            _ => "Обход ошибки 400 выключен.",
        };
        let closes = if f.patch_on {
            ""
        } else {
            " Antigravity закроется на пару секунд."
        };
        return Headline {
            tone: Tone::Off,
            title: "Включено не всё".into(),
            detail: format!("{what}{closes}"),
            action: Some(Action::EnableAll),
        };
    }

    if service_broken {
        return Headline {
            tone: Tone::Action,
            title: if !f.relay_running {
                "Служба обхода не работает".into()
            } else if f.relay_outdated {
                "Служба обхода устарела".into()
            } else {
                "Служба обхода работает не полностью".into()
            },
            detail: "Без неё ошибка 400 не обходится. Кнопка переустановит и запустит её.".into(),
            action: Some(Action::Repair),
        };
    }

    // Something on this machine keeps part of the relay down (P53). Said with
    // the thing to do about it - the 400 it causes says nothing of the sort.
    if let Some(b) = f.paid_proxy_blocked.as_ref().or(f.proxy_blocked.as_ref()) {
        return blocked(b, &f.relay_exe);
    }
    // The DNS listener is the other half the relay cannot open by itself. Below
    // the proxy because the proxy carries everything while it is up, and above
    // "cut off" because a dead `:53` is a named, fixable cause and being cut
    // off is a guess.
    if let Some(b) = &f.dns_blocked {
        return blocked(b, &f.relay_exe);
    }
    if f.paid_wfp_stale {
        return Headline {
            tone: Tone::Action,
            title: "Правила PAID устарели после обновления Windows".into(),
            detail: "После обновления Windows или изменения дисков изменился системный путь \
                     службы обхода, поэтому часть правил PAID (WFP) больше не совпадает с \
                     приложением. Нажмите «Починить», чтобы обновить защиту PAID."
                .into(),
            action: Some(Action::Repair),
        };
    }
    if f.cut_off {
        match f.net_ok {
            Some(true) => {
                return Headline {
                    tone: Tone::Action,
                    title: "Антивирус или файрвол не пропускает обход".into(),
                    detail: format!(
                        "Служба обхода уже несколько минут не может соединиться ни с одним \
                         сервером, хотя у других программ интернет есть. Так бывает, когда её \
                         блокирует антивирус или файрвол. Добавьте в исключения антивируса, \
                         файрвола или VPN файл {} и нажмите «Починить».",
                        exe_or_default(&f.relay_exe)
                    ),
                    action: Some(Action::Repair),
                }
            }
            Some(false) => {
                return Headline {
                    tone: Tone::Off,
                    title: "Нет подключения к интернету".into(),
                    detail: "Ни служба обхода, ни анлокер не могут соединиться с серверами в \
                             интернете. Проверьте подключение. Если интернет есть — антивирус \
                             или файрвол мог заблокировать обе программы: добавьте их в \
                             исключения."
                        .into(),
                    action: None,
                }
            }
            None => {}
        }
    }

    if f.bypass_on {
        if let Some(distro) = &f.desktop_wsl_distro {
            return Headline {
                tone: Tone::Action,
                title: format!("Antigravity работает в WSL ({distro})"),
                detail: format!(
                    "Antigravity 2.0 запускает сервер внутри WSL ({distro}), поэтому Windows-обход и режим PAID его не видят — трафик идёт мимо. Нажмите кнопку ниже, чтобы переключить Antigravity на обычный режим Windows и перезапустить его."
                ),
                action: Some(Action::SwitchDesktopFromWsl),
            };
        }
    }

    if !f.paid_restart_needed.is_empty() {
        let apps = f.paid_restart_needed.join(", ");
        let has_auto_ag = f
            .paid_restart_needed
            .iter()
            .any(|name| can_auto_restart_paid_label(name));
        let has_cli = f
            .paid_restart_needed
            .iter()
            .any(|name| is_cli_paid_label(name));
        let only_cli = f
            .paid_restart_needed
            .iter()
            .all(|name| is_cli_paid_label(name));
        let action = has_auto_ag.then_some(Action::FixPaidRestart);
        let title = if only_cli {
            format!("Требуется перезапуск терминала для {apps}")
        } else {
            format!("Требуется перезапуск {apps}")
        };
        let detail = if only_cli {
            format!(
                "Для активации режима PAID в {apps} полностью закройте все окна терминала (Windows Terminal, PowerShell, cmd или редактора, если запускаете из него) и откройте терминал заново — простого перезапуска внутри того же окна недостаточно, иначе системный фильтр блокирует сеть с ошибкой 10013."
            )
        } else if has_cli {
            format!(
                "Требуется перезапуск {apps} для активации режима PAID (иначе системный фильтр блокирует сеть с ошибкой 10013). Для CLI полностью закройте все окна терминала и откройте заново — перезапуск в том же окне не обновляет переменные среды."
            )
        } else {
            format!(
                "Требуется перезапуск {apps} для активации режима PAID (иначе системный фильтр блокирует сеть с ошибкой 10013)."
            )
        };
        return Headline {
            tone: Tone::Action,
            title,
            detail,
            action,
        };
    }

    if f.paid_antigravity {
        if let Some(ago) = f
            .direct_blocked_10013
            .filter(|ago| *ago <= crate::gate::RECENT && unanswered(*ago))
        {
            return Headline {
                tone: Tone::Action,
                title: "Соединение Antigravity заблокировано без PAID (10013)".into(),
                detail: format!(
                    "Antigravity обратился напрямую мимо прокси PAID ({}) — системный фильтр заблокировал сокет (ошибка 10013 / access permissions). Нажмите кнопку ниже, чтобы восстановить настройки и перезапустить Antigravity; для Antigravity CLI полностью закройте все окна терминала и откройте заново.",
                    ago_text(ago)
                ),
                action: Some(Action::FixPaidRestart),
            };
        }
    }

    if let Some(ago) = f
        .dropped
        .filter(|ago| unanswered(*ago) && f.refusal.is_none_or(|(r, _)| r > *ago))
    {
        let extra = f
            .paid_error
            .as_ref()
            .filter(|(err_ago, _)| unanswered(*err_ago))
            .map(|(_, err)| {
                format!(
                    " {} ({}, ID {}). Подробности — во вкладке «Журнал».",
                    err.summary, err.host, err.conn_id
                )
            })
            .unwrap_or_default();
        return Headline {
            tone: Tone::Action,
            title: "Запрос к модели оборвался".into(),
            detail: format!(
                "Antigravity потерял соединение {}.{extra} Отправьте сообщение ещё раз, чтобы проверить подключение.",
                ago_text(ago)
            ),
            action: None,
        };
    }

    if let Some((err_ago, err)) = f
        .paid_error
        .as_ref()
        .filter(|(ago, _)| unanswered(*ago) && f.refusal.is_none_or(|(r, _)| r > *ago))
    {
        return Headline {
            tone: Tone::Action,
            title: "Сбой сервера PAID".into(),
            detail: format!(
                "{} ({}, ID {}) — {}. Подробности — во вкладке «Журнал».",
                err.summary,
                err.host,
                err.conn_id,
                ago_text(*err_ago)
            ),
            action: None,
        };
    }

    // A refusal newer than the newest answer is the live problem.
    let refused_last = match (f.refusal, f.answer) {
        (Some((r, _)), Some(a)) => r < a,
        (Some(_), None) => true,
        _ => false,
    };
    if refused_last {
        // With the door shut, Antigravity's calls go around the bypass: that
        // is the cause, and «Чиним» would promise a fix the relay cannot make.
        if let Some(b) = &f.door_blocked {
            return blocked(b, &f.relay_exe);
        }
        let (ago, lines) = f.refusal.unwrap_or_default();
        if f.paid_antigravity
            && ago <= FIXING_FOR
            && f.answered.as_ref().is_none_or(|a| a.bypassed)
        {
            return Headline {
                tone: Tone::Action,
                title: "Antigravity обратился мимо PAID".into(),
                detail: format!(
                    "Отказ по региону — {}, но трафик не попал в прокси PAID. Отключите сторонний VPN (если включён) и нажмите кнопку ниже, чтобы синхронизировать настройки и перезапустить Antigravity.",
                    ago_text(ago)
                ),
                action: Some(Action::FixPaidRestart),
            };
        }
        let via_free = f.answered.as_ref().is_some_and(Answered::via_free);
        let suggest_free = !via_free && !f.free_active && !f.paid_antigravity;
        let free_hint = if suggest_free {
            " Рекомендуется получить лицензию FREE — через неё обход работает стабильнее."
        } else {
            ""
        };
        if ago > FIXING_FOR {
            return Headline {
                tone: Tone::Wait,
                title: "Нужна проверка".into(),
                detail: format!(
                    "Последний раз была ошибка 400 — {}, и после неё модель не отвечала. \
                     Напишите что-нибудь в Antigravity: если ошибка повторится, обход её поймает \
                     и сам сменит путь.{free_hint}",
                    ago_text(ago)
                ),
                action: None,
            };
        }
        if lines >= STUCK_LINES {
            let detail = if via_free {
                format!(
                    "Последняя — {}. Ошибка 400 получена через маршрут FREE — перезапустите \
                     Antigravity и отправьте сообщение ещё раз. Не помогло — {}",
                    ago_text(ago),
                    super::report::when_stuck()
                )
            } else {
                format!(
                    "Последняя — {}. Обход перебирает пути сам, но ни один пока не сработал.{free_hint} \
                     Если у вас включён VPN или прокси, попробуйте выключить его или сменить сервер, \
                     и отправьте сообщение ещё раз. Не помогло — {}",
                    ago_text(ago),
                    super::report::when_stuck()
                )
            };
            return Headline {
                tone: Tone::Action,
                title: "Ошибка 400 повторяется".into(),
                detail,
                action: None,
            };
        }
        let detail = match &f.answered {
            Some(a) if a.via_free() => {
                if !a.acted.is_empty() {
                    format!(
                        "Ошибка 400 — {}. {}. Перезапустите Antigravity и отправьте сообщение ещё раз.",
                        ago_text(ago),
                        capitalise(&a.acted)
                    )
                } else {
                    format!(
                        "Ошибка 400 — {} (маршрут FREE). Перезапустите Antigravity и отправьте сообщение ещё раз.",
                        ago_text(ago)
                    )
                }
            }
            Some(a) if a.bypassed => format!(
                "Ошибка 400 — {}. Antigravity обратился к Google мимо обхода; через минуту его \
                 запросы пойдут через обход. Отправьте сообщение ещё раз — не помогло, \
                 перезапустите Antigravity.{free_hint}",
                ago_text(ago)
            ),
            Some(a) if !a.acted.is_empty() => format!(
                "Ошибка 400 — {}. {}. Отправьте сообщение ещё раз.{free_hint}",
                ago_text(ago),
                capitalise(&a.acted)
            ),
            _ => format!(
                "Ошибка 400 — {}. Обход её видит и перестраивается. Отправьте сообщение ещё раз.{free_hint}",
                ago_text(ago)
            ),
        };
        return Headline {
            tone: Tone::Fixing,
            title: "Чиним".into(),
            detail,
            action: None,
        };
    }

    if let Some(path) = &f.web_uac_blocked {
        let name = std::path::Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("ag_unlocker.exe");
        return Headline {
            tone: Tone::Action,
            title: "UAC блокирует расширение браузера".into(),
            detail: format!(
                "Для {name} включён запуск от имени администратора, из-за чего Windows UAC \
                 блокирует связь расширения браузера с приложением и постоянно показывает запросы. \
                 Нажмите «Починить связь» или снимите галочку «Запускать эту программу от имени \
                 администратора» в свойствах файла (вкладка «Совместимость»)."
            ),
            action: Some(Action::FixWebExtension),
        };
    }

    if let Some(ago) = f.answer {
        let route = f
            .route
            .as_deref()
            .filter(|r| !r.is_empty())
            .map(|r| format!(" · путь: {r}"))
            .unwrap_or_default();
        return Headline {
            tone: Tone::Ok,
            title: "Работает".into(),
            detail: format!("Модель ответила {}{route}.", ago_text(ago)),
            action: None,
        };
    }

    if !f.relay_reporting {
        return Headline {
            tone: Tone::Wait,
            title: "Служба запускается".into(),
            detail: "Это занимает до минуты. Потом напишите что-нибудь в Antigravity.".into(),
            action: None,
        };
    }

    Headline {
        tone: Tone::Wait,
        title: "Всё включено".into(),
        detail: "Напишите что-нибудь в чат Antigravity — здесь появится подтверждение, что модель \
                 ответила."
            .into(),
        action: None,
    }
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// «только что», «22 секунды назад», «3 минуты назад», «2 часа назад».
pub fn ago_text(d: Duration) -> String {
    let secs = d.as_secs();
    if secs < 15 {
        return "только что".to_string();
    }
    if secs < 60 {
        return format!(
            "{} {} назад",
            secs,
            plural(secs, "секунду", "секунды", "секунд")
        );
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!(
            "{} {} назад",
            mins,
            plural(mins, "минуту", "минуты", "минут")
        );
    }
    let hours = mins / 60;
    format!("{} {} назад", hours, plural(hours, "час", "часа", "часов"))
}

/// Russian counts in three forms.
pub fn plural(n: u64, one: &'static str, few: &'static str, many: &'static str) -> &'static str {
    if n % 100 / 10 == 1 {
        return many;
    }
    match n % 10 {
        1 => one,
        2..=4 => few,
        _ => many,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn working() -> Facts {
        Facts {
            admin: true,
            installs_found: true,
            patch_on: true,
            bypass_on: true,
            relay_running: true,
            relay_outdated: false,
            rules: true,
            relay_reporting: true,
            ..Facts::default()
        }
    }

    #[test]
    fn silent_dns_is_not_a_port_conflict() {
        let mut b = blocker("dns", "udp_delivery", "");
        b.addr = "127.0.0.53:53".into();
        let f = Facts {
            dns_blocked: Some(b.clone()),
            ..working()
        };
        let h = headline(&f);
        assert!(h.detail.contains(&b.addr));
        assert!(h.action.is_none());
        assert!(exclusion_path(&f, &h).is_none());
        assert!(blocker_line(&b).contains("UDP"));
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn account_location_refusal_offers_google_one_until_expired_or_superseded() {
        let mut facts = Facts {
            account_location: Some(secs(15 * 60)),
            ..working()
        };
        assert_eq!(headline(&facts).action, Some(Action::GoogleOne));
        facts.refusal = Some((secs(30), 1));
        assert_ne!(headline(&facts).action, Some(Action::GoogleOne));
        facts.refusal = None;
        facts.answer = Some(secs(45));
        assert_ne!(headline(&facts).action, Some(Action::GoogleOne));
        facts.answer = None;
        facts.account_location = Some(secs(20 * 60 + 1));
        assert_ne!(headline(&facts).action, Some(Action::GoogleOne));
    }

    /// G50, the report that started this: a refusal, then quiet. Quiet is not
    /// proof - the card must not turn green without a model answer after it.
    #[test]
    fn silence_after_a_refusal_is_not_working() {
        let f = Facts {
            refusal: Some((secs(300), 4)),
            answered: Some(Answered {
                acted: "адреса серверов Google подбираются заново".into(),
                route: String::new(),
                bypassed: false,
            }),
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.tone, Tone::Fixing);
        assert!(
            h.detail.contains("Отправьте сообщение ещё раз"),
            "{}",
            h.detail
        );
    }

    #[test]
    fn an_answer_after_the_refusal_is_working_and_says_by_which_path() {
        let f = Facts {
            refusal: Some((secs(300), 4)),
            answer: Some(secs(60)),
            route: Some("встроенный выход".into()),
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.tone, Tone::Ok);
        assert_eq!(h.title, "Работает");
        assert!(h.detail.contains("1 минуту назад"), "{}", h.detail);
        assert!(h.detail.contains("встроенный выход"), "{}", h.detail);
    }

    /// Found live: an answer, then a refusal, then quiet. Once the refusal is
    /// older than the fixing window the card must not fall back to the answer
    /// before it and say «Работает».
    #[test]
    fn an_old_refusal_after_the_last_answer_asks_for_a_check_not_a_green_card() {
        let f = Facts {
            refusal: Some((secs(13 * 60), 0)),
            answer: Some(secs(14 * 60)),
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.tone, Tone::Wait);
        assert_eq!(h.title, "Нужна проверка");
        // And an answer after that same refusal is working again.
        let f = Facts {
            refusal: Some((secs(13 * 60), 0)),
            answer: Some(secs(60)),
            ..working()
        };
        assert_eq!(headline(&f).tone, Tone::Ok);
    }

    #[test]
    fn a_refusal_after_the_last_answer_is_the_live_problem() {
        let f = Facts {
            refusal: Some((secs(20), 4)),
            answer: Some(secs(600)),
            ..working()
        };
        assert_eq!(headline(&f).tone, Tone::Fixing);
    }

    #[test]
    fn set_up_and_unproven_asks_for_a_message_and_claims_nothing() {
        let h = headline(&working());
        assert_eq!(h.tone, Tone::Wait);
        assert!(!h.detail.contains("работает"), "{}", h.detail);
        assert_eq!(h.action, None);
    }

    #[test]
    fn a_client_that_went_around_us_is_told_so_and_what_to_do() {
        let f = Facts {
            refusal: Some((secs(10), 4)),
            answered: Some(Answered {
                acted: String::new(),
                route: String::new(),
                bypassed: true,
            }),
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.tone, Tone::Fixing);
        assert!(h.detail.contains("мимо обхода"), "{}", h.detail);
        assert!(
            h.detail.contains("перезапустите Antigravity"),
            "{}",
            h.detail
        );
    }

    #[test]
    fn many_refusals_with_no_answer_stop_promising_and_say_what_to_try() {
        let f = Facts {
            refusal: Some((secs(10), STUCK_LINES)),
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.tone, Tone::Action);
        assert_eq!(
            h.detail.contains("Сохранить отчёт"),
            super::super::report::ENABLED,
            "{}",
            h.detail
        );
    }

    #[test]
    fn switched_off_offers_the_one_button_and_warns_when_it_closes_antigravity() {
        let f = Facts {
            patch_on: false,
            bypass_on: false,
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.action, Some(Action::EnableAll));
        assert!(h.detail.contains("закроется"), "{}", h.detail);
        // Only the bypass off: nothing gets closed.
        let f = Facts {
            bypass_on: false,
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.action, Some(Action::EnableAll));
        assert!(!h.detail.contains("закроется"), "{}", h.detail);
    }

    #[test]
    fn without_admin_the_button_is_elevation_but_only_when_there_is_work_for_it() {
        let f = Facts {
            admin: false,
            bypass_on: false,
            ..working()
        };
        assert_eq!(headline(&f).action, Some(Action::Elevate));
        // Everything is installed and running: an unelevated window has nothing
        // to ask for.
        let f = Facts {
            admin: false,
            answer: Some(secs(30)),
            ..working()
        };
        assert_eq!(headline(&f).tone, Tone::Ok);
    }

    #[test]
    fn a_dead_or_old_service_is_repaired_by_one_button() {
        let f = Facts {
            relay_running: false,
            ..working()
        };
        let h = headline(&f);
        assert_eq!((h.tone, h.action), (Tone::Action, Some(Action::Repair)));
        let f = Facts {
            relay_outdated: true,
            ..working()
        };
        assert_eq!(headline(&f).title, "Служба обхода устарела");
        // Running, current, and still useless: nothing asks it anything.
        let f = Facts {
            rules: false,
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.action, Some(Action::Repair));
        assert_eq!(h.title, "Служба обхода работает не полностью");
    }

    #[test]
    fn nothing_installed_is_said_without_a_button() {
        let f = Facts {
            installs_found: false,
            patch_on: false,
            bypass_on: false,
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.tone, Tone::Off);
        assert_eq!(h.action, None);
    }

    #[test]
    fn russian_counts_in_three_forms() {
        let minutes = |n| plural(n, "минуту", "минуты", "минут");
        assert_eq!(minutes(1), "минуту");
        assert_eq!(minutes(2), "минуты");
        assert_eq!(minutes(5), "минут");
        assert_eq!(minutes(11), "минут");
        assert_eq!(minutes(21), "минуту");
        assert_eq!(minutes(22), "минуты");
        assert_eq!(minutes(0), "минут");
    }

    #[test]
    fn an_age_reads_as_a_person_would_say_it() {
        assert_eq!(ago_text(secs(3)), "только что");
        assert_eq!(ago_text(secs(22)), "22 секунды назад");
        assert_eq!(ago_text(secs(61)), "1 минуту назад");
        assert_eq!(ago_text(secs(9 * 60)), "9 минут назад");
        assert_eq!(ago_text(secs(2 * 3600 + 5)), "2 часа назад");
        assert_eq!(ago_text(secs(5 * 3600)), "5 часов назад");
    }

    #[test]
    fn an_acronym_stays_an_acronym_and_everything_else_gets_one_capital() {
        assert_eq!(provider_name("dns-ai.ru"), "DNS-AI.ru");
        assert_eq!(provider_name("свой DNS"), "Свой DNS");
        assert_eq!(provider_name("dns.example"), "DNS.EXAMPLE");
        // Must not panic on a name the pool could grow later.
        assert_eq!(provider_name(""), "");
        assert_eq!(provider_name("1.1.1.1"), "1.1.1.1");
    }

    #[test]
    fn only_a_note_written_after_the_refusal_answers_it() {
        assert!(answers(1_000, 1_000));
        assert!(answers(1_015, 1_000));
        assert!(answers(998, 1_000));
        assert!(!answers(940, 1_000));
        assert!(!answers(0, 1_000));
        assert!(answers(u64::MAX, 1_000));
        assert!(!answers(0, u64::MAX));
    }

    fn blocker(what: &str, cause: &str, by: &str) -> crate::gate::Blocker {
        crate::gate::Blocker {
            what: what.into(),
            addr: if what == "door" {
                "127.65.71.1:443"
            } else {
                "127.0.0.1:53129"
            }
            .into(),
            cause: cause.into(),
            by: by.into(),
            error: "os error 10013".into(),
        }
    }

    /// P53: a proxy the relay cannot bind is said with the fix, even while the
    /// model still answers through what is left of the bypass.
    #[test]
    fn a_blocked_proxy_says_what_to_add_to_the_antivirus() {
        let f = Facts {
            answer: Some(secs(5)),
            proxy_blocked: Some(blocker("proxy", "denied", "")),
            relay_exe: r"C:\ProgramData\AGUnlocker\ag_dns.exe".into(),
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.tone, Tone::Action);
        assert_eq!(h.title, "Антивирус блокирует обход");
        assert!(
            h.detail.contains(r"C:\ProgramData\AGUnlocker\ag_dns.exe"),
            "{}",
            h.detail
        );
        assert!(h.detail.contains("53129"), "{}", h.detail);
        assert_eq!(h.action, Some(Action::Repair));
    }

    /// The door matters when the 400 is happening: then it is the reason, named
    /// with the program holding the port. While answers come, it is not news.
    #[test]
    fn a_shut_door_is_the_reason_for_a_refusal_and_names_who_holds_443() {
        let door = Some(blocker("door", "held", "vmware-hostd.exe"));
        let refused = Facts {
            refusal: Some((secs(20), 4)),
            door_blocked: door.clone(),
            ..working()
        };
        let h = headline(&refused);
        assert_eq!(h.tone, Tone::Action);
        assert_eq!(h.title, "Порт 443 занят другой программой");
        assert!(h.detail.contains("«vmware-hostd.exe»"), "{}", h.detail);
        let answering = Facts {
            answer: Some(secs(5)),
            refusal: Some((secs(60), 4)),
            door_blocked: door,
            ..working()
        };
        assert_eq!(headline(&answering).tone, Tone::Ok);
    }

    #[test]
    fn a_reserved_port_asks_for_winnat_to_be_restarted() {
        let f = Facts {
            refusal: Some((secs(20), 4)),
            door_blocked: Some(blocker("door", "reserved", "")),
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.title, "Windows закрыла порт 443");
        assert!(h.detail.contains("net stop winnat"), "{}", h.detail);
    }

    /// A relay nothing answers: blocked if this window gets out, offline if it
    /// does not, and no verdict before the window has asked.
    #[test]
    fn a_cut_off_relay_is_told_apart_from_a_machine_with_no_internet() {
        let blocked = Facts {
            cut_off: true,
            net_ok: Some(true),
            ..working()
        };
        let h = headline(&blocked);
        assert_eq!(h.title, "Антивирус или файрвол не пропускает обход");
        assert_eq!(h.action, Some(Action::Repair));
        assert!(exclusion_path(&blocked, &h).is_some());
        let denied = Facts {
            dns_blocked: Some(crate::gate::Blocker {
                what: "dns".into(),
                addr: "127.0.0.1:53".into(),
                cause: "denied".into(),
                by: String::new(),
                error: "access denied".into(),
            }),
            ..working()
        };
        let hd = headline(&denied);
        assert!(exclusion_path(&denied, &hd).is_some());
        let ok = working();
        assert!(exclusion_path(&ok, &headline(&ok)).is_none());
        let offline = Facts {
            cut_off: true,
            net_ok: Some(false),
            ..working()
        };
        assert_eq!(headline(&offline).title, "Нет подключения к интернету");
        let unasked = Facts {
            cut_off: true,
            net_ok: None,
            ..working()
        };
        assert_eq!(headline(&unasked).title, "Всё включено");
    }

    /// Google stopped the account: the card says so above everything, red, with
    /// the one button that helps - even with the bypass switched off, which has
    /// nothing to do with it.
    #[test]
    fn a_verification_demand_tops_the_card_until_an_answer_follows() {
        let url = "https://accounts.google.com/signin/continue?a=1&b=2".to_string();
        let asked = Facts {
            verify: Some((secs(120), url.clone())),
            answer: Some(secs(900)),
            bypass_on: false,
            ..working()
        };
        let h = headline(&asked);
        assert_eq!(h.tone, Tone::Action);
        assert_eq!(h.action, Some(Action::Verify));

        let answered_since = Facts {
            verify: Some((secs(120), url.clone())),
            answer: Some(secs(30)),
            ..working()
        };
        assert_ne!(headline(&answered_since).action, Some(Action::Verify));

        let stale = Facts {
            verify: Some((VERIFY_FOR + secs(1), url)),
            ..working()
        };
        assert_ne!(headline(&stale).action, Some(Action::Verify));
    }

    /// A 503 is Google out of capacity, not the bypass: the card says to pick
    /// another model, and lets go once a model answers or a 400 comes after it.
    #[test]
    fn a_503_asks_for_another_model_until_an_answer_follows() {
        let busy = Facts {
            overloaded: Some((
                secs(60),
                crate::ls_log::OverloadKind::Capacity,
                "gemini-3.8-flash-high".into(),
            )),
            answer: Some(secs(900)),
            ..working()
        };
        let h = headline(&busy);
        assert_eq!(h.title, "Серверы Google перегружены");
        assert!(h.detail.contains("gemini-3.8-flash-high"), "{}", h.detail);
        assert!(h.detail.contains("другую"), "{}", h.detail);

        let answered = Facts {
            overloaded: Some((
                secs(60),
                crate::ls_log::OverloadKind::Capacity,
                String::new(),
            )),
            answer: Some(secs(10)),
            ..working()
        };
        assert_ne!(headline(&answered).title, "Серверы Google перегружены");

        let refused_after = Facts {
            overloaded: Some((
                secs(300),
                crate::ls_log::OverloadKind::Capacity,
                String::new(),
            )),
            refusal: Some((secs(30), 4)),
            ..working()
        };
        assert_ne!(headline(&refused_after).title, "Серверы Google перегружены");
    }

    #[test]
    fn a_429_reports_token_limit_exhausted() {
        let quota = Facts {
            overloaded: Some((secs(45), crate::ls_log::OverloadKind::Quota, String::new())),
            answer: Some(secs(900)),
            ..working()
        };
        let h = headline(&quota);
        assert_eq!(h.title, "Закончился лимит токенов");
        assert!(h.detail.contains("429"), "{}", h.detail);
        assert!(h.detail.contains("лимит токенов"), "{}", h.detail);

        let answered = Facts {
            answer: Some(secs(10)),
            ..quota.clone()
        };
        assert_ne!(headline(&answered).title, "Закончился лимит токенов");

        let refused_after = Facts {
            refusal: Some((secs(20), 4)),
            ..quota
        };
        assert_ne!(headline(&refused_after).title, "Закончился лимит токенов");
    }

    #[test]
    fn message_size_status_shows_the_google_limit_until_superseded_or_expired() {
        let view = View {
            overloaded: Some(crate::ls_log::Overload {
                ago: secs(30),
                count: 1,
                kind: crate::ls_log::OverloadKind::MessageTooLarge {
                    bytes: 37_529_697,
                    limit_mb: "31.457".into(),
                },
                model: String::new(),
            }),
            ..View::default()
        };
        let status = status_with_live_relay();
        let mut f = Facts::read(&status, &view, Duration::ZERO);
        f.answer = Some(secs(120));
        let h = headline(&f);
        assert_eq!(h.tone, Tone::Action);
        assert_eq!(h.title, "Запрос к модели слишком большой");
        assert!(h.detail.contains("37,53 МБ при лимите 31,457 МБ"));
        assert!(h.detail.contains("новый чат"));
        assert_eq!(h.action, None);

        f.refusal = Some((secs(10), 1));
        assert_ne!(headline(&f).title, h.title);
        f.refusal = None;
        f.answer = Some(secs(5));
        assert_eq!(headline(&f).tone, Tone::Ok);
        let expired = Facts::read(&status, &view, crate::gate::RECENT);
        assert_ne!(headline(&expired).title, h.title);
    }

    #[test]
    fn a_safety_block_explains_google_filter_not_unlocker_or_paid() {
        let safety = Facts {
            overloaded: Some((secs(30), crate::ls_log::OverloadKind::Safety, String::new())),
            answer: Some(secs(900)),
            ..working()
        };
        let h = headline(&safety);
        assert_eq!(h.title, "Ответ заблокирован фильтром безопасности Google");
        assert!(h.detail.contains("PAID"), "{}", h.detail);
        assert!(h.detail.contains("unsafe"), "{}", h.detail);

        let answered = Facts {
            answer: Some(secs(5)),
            ..safety
        };
        assert_ne!(
            headline(&answered).title,
            "Ответ заблокирован фильтром безопасности Google"
        );
    }

    #[test]
    fn a_not_found_404_explains_google_side_error_and_clears_after_answer() {
        let not_found = Facts {
            overloaded: Some((
                secs(30),
                crate::ls_log::OverloadKind::NotFound404,
                String::new(),
            )),
            answer: Some(secs(900)),
            ..working()
        };
        let h = headline(&not_found);
        assert_eq!(h.tone, Tone::Action);
        assert_eq!(h.title, "Временная ошибка 404 на стороне Google");
        assert!(h.detail.contains("404"), "{}", h.detail);
        assert!(h.detail.contains("Обход тут ни при чём"), "{}", h.detail);
        assert_eq!(h.action, None);

        let answered = Facts {
            answer: Some(secs(10)),
            ..not_found
        };
        let h_ok = headline(&answered);
        assert_eq!(h_ok.tone, Tone::Ok);
    }

    #[test]
    fn a_dropped_generation_supersedes_an_old_answer() {
        let mut f = Facts {
            answer: Some(secs(2100)),
            dropped: Some(secs(30)),
            ..working()
        };
        assert_eq!(headline(&f).title, "Запрос к модели оборвался");
        f.answer = Some(secs(5));
        assert_eq!(headline(&f).tone, Tone::Ok);
    }

    /// A 401 that keeps coming is a credential Google no longer accepts: the
    /// card asks for a re-login; a single one is a token refreshed late.
    #[test]
    fn repeated_401_asks_to_sign_in_again() {
        let bad = Facts {
            unauthorized: Some((secs(30), 12)),
            ..working()
        };
        let h = headline(&bad);
        assert_eq!(h.title, "Antigravity нужно перезайти в аккаунт");
        assert!(h.detail.contains("Выйдите"), "{}", h.detail);

        let once = Facts {
            unauthorized: Some((secs(30), 1)),
            ..working()
        };
        assert_ne!(headline(&once).title, h.title);

        let answered = Facts {
            unauthorized: Some((secs(30), 12)),
            answer: Some(secs(5)),
            ..working()
        };
        assert_ne!(headline(&answered).title, h.title);
    }

    #[test]
    fn paid_error_and_dropped_with_cause_surface_conn_id_and_summary() {
        let err = crate::gate::PaidFailure {
            at: crate::gate::now_unix().saturating_sub(15),
            conn_id: "c778899".into(),
            host: "daily-cloudcode-pa.googleapis.com:443".into(),
            stage: "pre_connect_status".into(),
            status: 503,
            reason: "store_timeout".into(),
            summary: "Сбой проверки лицензии на Витрине (503)".into(),
        };
        let f_only = Facts {
            paid_error: Some((secs(15), err.clone())),
            answer: Some(secs(600)),
            ..working()
        };
        let h_only = headline(&f_only);
        assert_eq!(h_only.tone, Tone::Action);
        assert_eq!(h_only.title, "Сбой сервера PAID");
        assert!(h_only.detail.contains("c778899"), "{}", h_only.detail);
        assert!(h_only.detail.contains("Витрине (503)"), "{}", h_only.detail);

        let f_drop = Facts {
            dropped: Some(secs(10)),
            paid_error: Some((secs(12), err)),
            answer: Some(secs(600)),
            ..working()
        };
        let h_drop = headline(&f_drop);
        assert_eq!(h_drop.title, "Запрос к модели оборвался");
        assert!(h_drop.detail.contains("c778899"), "{}", h_drop.detail);
        assert!(h_drop.detail.contains("Журнал"), "{}", h_drop.detail);

        let recovered = Facts {
            answer: Some(secs(2)),
            ..f_drop
        };
        assert_eq!(headline(&recovered).tone, Tone::Ok);
    }

    fn status_with_live_relay() -> Status {
        let mut s = Status {
            admin: true,
            installs: Vec::new(),
            client_patch: crate::ops::State::On,
            watchdog: crate::ops::State::On,
            dns: crate::ops::State::On,
            local_proxy: crate::ops::State::On,
            own_proxy: crate::ops::State::Off,
            group_proxy: crate::ops::State::Off,
            own_proxy_configured: false,
            group_proxy_configured: false,
            dns_rotation: crate::ops::State::Off,
            vpn: None,
            own_proxy_text: String::new(),
            custom_dns_text: String::new(),
            paid_linux_direct_net: false,
            paid_direct_bypass: String::new(),
            telemetry_disable_claude: true,
            claude_telemetry_offer: false,
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_restart_needed: Vec::new(),
            desktop_wsl_distro: None,
            relay_egress: None,
        };
        s.installs.push(crate::ops::InstallRow {
            label: "Antigravity 2.0",
            path: Some("C:\\AG".into()),
            patched: Some(true),
            manual: false,
        });
        s
    }

    #[test]
    fn vpn_notice_names_only_a_confirmed_product() {
        let mut view = View::default();
        view.relay = Some(crate::gate::Report {
            vpn_product: Some("HAPP".into()), ..Default::default()
        });
        assert_eq!(vpn_traffic_notice(&view), VPN_TRAFFIC_NOTICE);
        view.relay.as_mut().unwrap().vpn_traffic = true;
        let happ_notice = vpn_traffic_notice(&view);
        assert!(happ_notice.contains("через HAPP"));
        assert!(happ_notice.contains("TUN"));
        assert!(VPN_TRAFFIC_NOTICE.contains("TUN"));
        view.relay.as_mut().unwrap().vpn_product = None;
        assert_eq!(vpn_traffic_notice(&view), VPN_TRAFFIC_NOTICE);
    }

    #[test]
    fn vpn_notice_requires_confirmed_forwarding_by_a_live_relay() {
        use crate::egress::ClientEgress;
        let mut s = status_with_live_relay();
        let mut view = View::default();
        for sample in [ClientEgress::Mixed, ClientEgress::Tunnel] {
            s.relay_egress = Some(sample);
            assert!(!Facts::read(&s, &view, Duration::ZERO).relay_uses_vpn);
            view.relay = Some(crate::gate::Report::default());
            assert!(!Facts::read(&s, &view, Duration::ZERO).relay_uses_vpn);
        }
        s.relay_egress = None;
        view.relay.as_mut().unwrap().vpn_traffic = true;
        assert!(Facts::read(&s, &view, Duration::ZERO).relay_uses_vpn);
        s.relay_running = false;
        assert!(!Facts::read(&s, &view, Duration::ZERO).relay_uses_vpn);
    }

    #[test]
    fn facts_read_requires_relay_last_ok_proof_for_route_badge() {
        let s = status_with_live_relay();
        let now = crate::gate::now_unix();
        let no_proof_view = View {
            answered: Some(crate::ls_log::Sighting {
                ago: secs(10),
                count: 1,
            }),
            relay: Some(crate::gate::Report {
                at: now,
                last_ok: None,
                ..Default::default()
            }),
            ..Default::default()
        };
        let facts_no_proof = Facts::read(&s, &no_proof_view, Duration::ZERO);
        assert_eq!(facts_no_proof.route, None);

        let paid_proof_view = View {
            answered: Some(crate::ls_log::Sighting {
                ago: secs(2),
                count: 1,
            }),
            relay: Some(crate::gate::Report {
                at: now,
                last_ok: Some(crate::gate::Proof {
                    at: now.saturating_sub(2),
                    route: crate::routes::PAID_LABEL.into(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let facts_paid_proof = Facts::read(&s, &paid_proof_view, Duration::ZERO);
        assert_eq!(
            facts_paid_proof.route.as_deref(),
            Some(crate::routes::PAID_LABEL)
        );

        // Newer proof recorded by relay while gate watcher still holds an
        // older answered sighting must keep the route badge visible.
        let ahead_proof_view = View {
            answered: Some(crate::ls_log::Sighting {
                ago: secs(30),
                count: 1,
            }),
            relay: Some(crate::gate::Report {
                at: now,
                last_ok: Some(crate::gate::Proof {
                    at: now,
                    route: crate::routes::PAID_LABEL.into(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let facts_ahead = Facts::read(&s, &ahead_proof_view, Duration::ZERO);
        assert_eq!(
            facts_ahead.route.as_deref(),
            Some(crate::routes::PAID_LABEL)
        );
    }

    #[test]
    fn non_free_400_advises_getting_free_only_when_free_is_inactive() {
        let fixing_no_free = Facts {
            refusal: Some((secs(20), 4)),
            answered: Some(Answered {
                acted: "маршрут «встроенный выход» отложен на 5 мин".into(),
                route: crate::routes::Kind::Exits.label().into(),
                bypassed: false,
            }),
            free_active: false,
            ..working()
        };
        let h_fixing = headline(&fixing_no_free);
        assert_eq!(h_fixing.tone, Tone::Fixing);
        assert!(
            h_fixing.detail.contains("получить лицензию FREE"),
            "{}",
            h_fixing.detail
        );
        assert!(
            !h_fixing.detail.contains("Перезапустите Antigravity"),
            "{}",
            h_fixing.detail
        );

        let stuck_no_free = Facts {
            refusal: Some((secs(20), STUCK_LINES)),
            ..fixing_no_free.clone()
        };
        let h_stuck = headline(&stuck_no_free);
        assert_eq!(h_stuck.tone, Tone::Action);
        assert!(
            h_stuck.detail.contains("получить лицензию FREE"),
            "{}",
            h_stuck.detail
        );

        let fixing_with_free = Facts {
            free_active: true,
            ..fixing_no_free.clone()
        };
        let h_with_free = headline(&fixing_with_free);
        assert!(
            !h_with_free.detail.contains("FREE"),
            "{}",
            h_with_free.detail
        );

        let fixing_with_paid = Facts {
            paid_antigravity: true,
            ..fixing_no_free
        };
        let h_with_paid = headline(&fixing_with_paid);
        assert!(
            !h_with_paid.detail.contains("FREE"),
            "{}",
            h_with_paid.detail
        );
    }

    #[test]
    fn free_400_advises_restarting_antigravity_without_suggesting_free() {
        let free_route = crate::routes::Kind::Group.label().to_string();
        let fixing_free = Facts {
            refusal: Some((secs(15), 4)),
            answered: Some(Answered {
                acted: "маршрут «прокси из группы» отложен на 5 мин".into(),
                route: free_route.clone(),
                bypassed: false,
            }),
            free_active: true,
            ..working()
        };
        let h_fixing = headline(&fixing_free);
        assert_eq!(h_fixing.tone, Tone::Fixing);
        assert!(
            h_fixing.detail.contains("Перезапустите Antigravity"),
            "{}",
            h_fixing.detail
        );
        assert!(
            !h_fixing.detail.contains("получить лицензию FREE"),
            "{}",
            h_fixing.detail
        );

        let fixing_free_no_acted = Facts {
            answered: Some(Answered {
                acted: String::new(),
                route: free_route,
                bypassed: false,
            }),
            ..fixing_free.clone()
        };
        let h_no_acted = headline(&fixing_free_no_acted);
        assert!(
            h_no_acted.detail.contains("Перезапустите Antigravity"),
            "{}",
            h_no_acted.detail
        );

        let stuck_free = Facts {
            refusal: Some((secs(15), STUCK_LINES)),
            ..fixing_free
        };
        let h_stuck = headline(&stuck_free);
        assert_eq!(h_stuck.tone, Tone::Action);
        assert!(
            h_stuck.detail.contains("перезапустите Antigravity"),
            "{}",
            h_stuck.detail
        );
        assert!(
            !h_stuck.detail.contains("получить лицензию FREE"),
            "{}",
            h_stuck.detail
        );
    }

    #[test]
    fn facts_read_tracks_last_400_route_and_free_active_state() {
        let mut s = Status {
            admin: true,
            installs: Vec::new(),
            client_patch: crate::ops::State::On,
            watchdog: crate::ops::State::On,
            dns: crate::ops::State::On,
            local_proxy: crate::ops::State::On,
            own_proxy: crate::ops::State::Off,
            group_proxy: crate::ops::State::On,
            own_proxy_configured: false,
            group_proxy_configured: true,
            dns_rotation: crate::ops::State::Off,
            vpn: None,
            own_proxy_text: String::new(),
            custom_dns_text: String::new(),
            paid_linux_direct_net: false,
            paid_direct_bypass: String::new(),
            telemetry_disable_claude: true,
            claude_telemetry_offer: false,
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            paid_restart_needed: Vec::new(),
            desktop_wsl_distro: None,
            relay_egress: None,
        };
        let now = crate::gate::now_unix();
        let view = View {
            refused_long: Some(crate::ls_log::Sighting {
                ago: secs(5),
                count: 4,
            }),
            seen: Some(crate::ls_log::Sighting {
                ago: secs(5),
                count: 4,
            }),
            relay: Some(crate::gate::Report {
                at: now,
                last_400: Some(crate::gate::Episode {
                    at: now.saturating_sub(4),
                    count: 4,
                    acted: "маршрут отложен".into(),
                    route: crate::routes::Kind::Group.label().into(),
                    bypassed: false,
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let f_on = Facts::read(&s, &view, Duration::ZERO);
        assert!(f_on.free_active);
        assert!(f_on.answered.as_ref().is_some_and(Answered::via_free));

        for inactive in [
            crate::ops::State::Off,
            crate::ops::State::Partial("отклонён".into()),
            crate::ops::State::OffNote("отключён".into()),
        ] {
            s.group_proxy = inactive;
            assert!(!Facts::read(&s, &view, Duration::ZERO).free_active);
        }
    }

    #[test]
    fn paid_restart_needed_asks_user_to_restart_specific_apps() {
        let f1 = Facts {
            paid_restart_needed: vec!["Antigravity 2.0".into()],
            ..working()
        };
        let h1 = headline(&f1);
        assert_eq!(h1.tone, Tone::Action);
        assert_eq!(h1.title, "Требуется перезапуск Antigravity 2.0");
        assert!(h1.detail.contains("Требуется перезапуск Antigravity 2.0 для активации режима PAID"));

        let f2 = Facts {
            paid_restart_needed: vec!["Antigravity 2.0".into(), "Codex CLI".into()],
            ..working()
        };
        let h2 = headline(&f2);
        assert_eq!(h2.tone, Tone::Action);
        assert_eq!(h2.title, "Требуется перезапуск Antigravity 2.0, Codex CLI");
        assert!(h2.detail.contains("Antigravity 2.0, Codex CLI"));
        assert!(h2.detail.contains("все окна терминала"));
        assert_eq!(h2.action, Some(Action::FixPaidRestart));

        let f_cli = Facts {
            paid_restart_needed: vec!["Antigravity CLI".into()],
            ..working()
        };
        let h_cli = headline(&f_cli);
        assert_eq!(h_cli.tone, Tone::Action);
        assert_eq!(
            h_cli.title,
            "Требуется перезапуск терминала для Antigravity CLI"
        );
        assert!(h_cli.detail.contains("все окна терминала"));
        assert!(h_cli.detail.contains("10013"));
        assert_eq!(h_cli.action, None);

        let f_clear = working();
        assert_eq!(headline(&f_clear).tone, Tone::Wait);
        assert_eq!(h1.action, Some(Action::FixPaidRestart));

        let f_10013 = Facts {
            paid_antigravity: true,
            direct_blocked_10013: Some(secs(30)),
            ..working()
        };
        let h_10013 = headline(&f_10013);
        assert_eq!(h_10013.tone, Tone::Action);
        assert_eq!(
            h_10013.title,
            "Соединение Antigravity заблокировано без PAID (10013)"
        );
        assert!(h_10013.detail.contains("все окна терминала"));
        assert_eq!(h_10013.action, Some(Action::FixPaidRestart));

        let mut f_8047 = Facts {
            third_party_8047: Some(secs(25)),
            ..working()
        };
        let h_8047 = headline(&f_8047);
        assert_eq!(h_8047.tone, Tone::Action);
        assert_eq!(h_8047.title, "Обнаружен сторонний анлокер (порт 8047)");
        assert!(h_8047.detail.contains("127.0.0.1:8047"));
        assert!(h_8047.detail.contains("удалите сторонние анлокеры"));

        f_8047.answer = Some(secs(10));
        assert_ne!(
            headline(&f_8047).title,
            "Обнаружен сторонний анлокер (порт 8047)"
        );

        let wsl_on = Facts {
            bypass_on: true,
            desktop_wsl_distro: Some("Ubuntu".into()),
            ..working()
        };
        let h_wsl = headline(&wsl_on);
        assert_eq!(h_wsl.tone, Tone::Action);
        assert_eq!(h_wsl.title, "Antigravity работает в WSL (Ubuntu)");
        assert_eq!(h_wsl.action, Some(Action::SwitchDesktopFromWsl));

        let wsl_off = Facts {
            bypass_on: false,
            desktop_wsl_distro: Some("Ubuntu".into()),
            ..working()
        };
        assert_ne!(
            headline(&wsl_off).title,
            "Antigravity работает в WSL (Ubuntu)"
        );

        let paid_bypass = Facts {
            paid_antigravity: true,
            refusal: Some((secs(20), 2)),
            answer: None,
            answered: None,
            ..working()
        };
        let h_paid_bypass = headline(&paid_bypass);
        assert_eq!(h_paid_bypass.tone, Tone::Action);
        assert_eq!(h_paid_bypass.title, "Antigravity обратился мимо PAID");
        assert_eq!(h_paid_bypass.action, Some(Action::FixPaidRestart));
        assert!(!h_paid_bypass.detail.contains("FREE"));
    }

    #[test]
    fn stale_wfp_blocker_points_to_repair_instead_of_antivirus() {
        let mut paid_blocker = blocker("paid_proxy", "wfp_stale", "");
        paid_blocker.addr = "127.0.0.1:53130".into();
        let f_stale = Facts {
            paid_antigravity: true,
            paid_proxy_blocked: Some(paid_blocker.clone()),
            paid_wfp_stale: true,
            relay_exe: r"C:\ProgramData\AGUnlocker\ag_dns.exe".into(),
            ..working()
        };
        let h_stale = headline(&f_stale);
        assert_eq!(h_stale.tone, Tone::Action);
        assert_eq!(h_stale.title, "Правила PAID устарели после обновления Windows");
        assert!(!h_stale.title.contains("Антивирус"), "{}", h_stale.title);
        assert!(h_stale.detail.contains("53130"), "{}", h_stale.detail);
        assert!(h_stale.detail.contains("10013"), "{}", h_stale.detail);
        assert_eq!(exclusion_path(&f_stale, &h_stale), None);
        assert_eq!(h_stale.action, Some(Action::Repair));
        assert!(blocker_line(&paid_blocker).contains("устарели правила PAID"));

        let f_legacy = Facts {
            paid_antigravity: true,
            proxy_blocked: Some(blocker("proxy", "wfp_or_denied", "")),
            relay_exe: r"C:\ProgramData\AGUnlocker\ag_dns.exe".into(),
            ..working()
        };
        let h_legacy = headline(&f_legacy);
        assert_eq!(h_legacy.tone, Tone::Action);
        assert!(h_legacy.title.contains("правилами PAID или антивирусом"), "{}", h_legacy.title);
        assert!(h_legacy.detail.contains("Починить"), "{}", h_legacy.detail);
        assert!(
            h_legacy.detail.contains(r"C:\ProgramData\AGUnlocker\ag_dns.exe"),
            "{}",
            h_legacy.detail
        );
        assert_eq!(h_legacy.action, Some(Action::Repair));

        let f_stale_only = Facts {
            paid_antigravity: true,
            paid_wfp_stale: true,
            ..working()
        };
        let h_stale_only = headline(&f_stale_only);
        assert_eq!(h_stale_only.tone, Tone::Action);
        assert_eq!(h_stale_only.title, "Правила PAID устарели после обновления Windows");
        assert_eq!(h_stale_only.action, Some(Action::Repair));
    }

    #[test]
    fn web_uac_blocker_shows_actionable_uac_guidance() {
        let f = Facts {
            web_uac_blocked: Some(r"C:\Users\Test\AppData\Local\Programs\AI Unlocker\ag_unlocker.exe".into()),
            ..working()
        };
        let h = headline(&f);
        assert_eq!(h.tone, Tone::Action);
        assert_eq!(h.title, "UAC блокирует расширение браузера");
        assert_eq!(h.action, Some(Action::FixWebExtension));
        assert!(h.detail.contains("ag_unlocker.exe"), "{}", h.detail);
        assert!(h.detail.contains("Совместимость"), "{}", h.detail);
        assert!(h.detail.contains("Починить связь"), "{}", h.detail);
    }
}
