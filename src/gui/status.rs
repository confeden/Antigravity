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

pub fn vpn_traffic_notice() -> std::borrow::Cow<'static, str> {
    tr!(
        "Unlocker traffic goes through VPN.\n\
         If errors occur, add AI Unlocker to your VPN app exclusions.",
        "Трафик анлокера идёт через VPN.\n\
         Если возникают ошибки, добавьте анлокер в исключения приложения VPN.",
        "ترافیک آنلاکر از VPN عبور می‌کند.\n\
         در صورت بروز خطا، آنلاکر را به استثناهای برنامه VPN اضافه کنید."
    )
}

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
}

impl Action {
    pub fn label(self) -> std::borrow::Cow<'static, str> {
        match self {
            Action::EnableAll => tr!("Enable all", "Включить всё", "فعال‌سازی همه"),
            Action::Elevate => tr!(
                "Restart as administrator",
                "Перезапустить от имени администратора",
                "راه‌اندازی مجدد با دسترسی مدیر"
            ),
            Action::Repair => tr!("Repair", "Починить", "تعمیر"),
            Action::Verify => tr!(
                "Verify in browser",
                "Пройти верификацию в браузере",
                "تأیید هویت در مرورگر"
            ),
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
    /// No tunnel of ours carried it: the client went to Google by itself.
    pub bypassed: bool,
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
    /// The newest 503 "no capacity" or 429 token/credit exhaustion in the last ten minutes:
    /// how long ago, kind, and the model it named (empty if none).
    pub overloaded: Option<(Duration, crate::ls_log::OverloadKind, String)>,
    /// The newest 401 in the last ten minutes: how long ago, and how many.
    pub unauthorized: Option<(Duration, usize)>,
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
            (proof.at.saturating_add(EPISODE_SLACK) >= answer_at
                && proof.at <= answer_at.saturating_add(10)
                && !proof.route.is_empty())
            .then(|| proof.route.clone())
        });
        Facts {
            admin: s.admin || !cfg!(target_os = "windows"),
            installs_found: s.installs.iter().any(|r| r.path.is_some()),
            patch_on: s.client_patch.is_on(),
            bypass_on: paid_antigravity || s.bypass_on(),
            relay_running: s.relay_running,
            relay_uses_vpn: s.relay_running
                && (relay.is_some_and(|r| r.vpn_traffic)
                    || matches!(
                        s.relay_egress,
                        Some(crate::egress::ClientEgress::Tunnel | crate::egress::ClientEgress::Mixed)
                    )),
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
                .map(|o| (aged(o.ago), o.kind, o.model.clone())),
            unauthorized: gate.unauthorized.map(|u| (aged(u.ago), u.count)),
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
pub fn bypass_text() -> (&'static str, &'static str) {
    (
        tr_raw!(
            "Bypass error 400 in AI chat",
            "Снять ошибку 400 в чате с ИИ",
            "رفع خطای 400 در گفت‌وگو با هوش مصنوعی"
        ),
        tr_raw!(
            "Automatically finds a working path to Google servers and switches if a path stops working — with or without VPN.",
            "Сам находит рабочий путь до серверов Google и переключается, если путь \
             перестал работать — с VPN и без.",
            "به‌طور خودکار مسیر سالم به سرورهای گوگل را پیدا می‌کند و در صورت اختلال تغییر مسیر می‌دهد — با VPN یا بدون آن."
        ),
    )
}

/// What a switch is called and what it does, in both front ends.
pub fn switch_text(cap: Cap) -> (&'static str, &'static str) {
    match cap {
        Cap::ClientPatch => (
            tr_raw!(
                "Account sign-in under sanctions",
                "Вход в аккаунт из-под санкций",
                "ورود به حساب کاربری در شرایط تحریم"
            ),
            tr_raw!(
                "Removes the regional Google account sign-in block.",
                "Снимает блокировку входа в Google-аккаунт из санкционного региона.",
                "محدودیت منطقه‌ای ورود به حساب گوگل را برطرف می‌کند."
            ),
        ),
        Cap::Watchdog => (
            tr_raw!("Auto-patch", "Автопатч", "پچ خودکار"),
            tr_raw!(
                "Automatically patches detected Antigravity installations — right after install and after any update that overwrites it.",
                "Сам накладывает патч на найденный Antigravity — сразу после установки и после каждого обновления, которое его стирает.",
                "به‌طور خودکار پچ را روی Antigravity یافت‌شده اعمال می‌کند — بلافاصله پس از نصب و پس از هر به‌روزرسانی."
            ),
        ),
        Cap::Dns => (
            tr_raw!("DNS bypass", "Обход через DNS", "دور زدن از طریق DNS"),
            tr_raw!(
                "A local service answers requests for the two Google server hostnames and resolves them through unblocking providers. Without it, the bypass does not work.",
                "Служба на этом компьютере отвечает на имена двух серверов Google и держит их \
                 разрешающимися через сервисы разблокировки. Без неё обход не работает.",
                "سرویس محلی روی این رایانه نام دو سرور گوگل را از طریق سرویس‌های رفع محدودیت پاسخ می‌دهد. بدون آن دور زدن کار نمی‌کند."
            ),
        ),
        Cap::LocalProxy => (
            tr_raw!("Local proxy", "Локальный прокси", "پروکسی محلی"),
            tr_raw!(
                "Antigravity connections to these two servers go through a local relay on your PC: it picks a working route and switches automatically. Traffic is not decrypted — it only forwards bytes.",
                "Соединения Antigravity с этими двумя серверами идут через посредника внутри \
                 вашего компьютера: он выбирает путь, который реально работает, и переключается \
                 сам. Содержимое не расшифровывается — посредник только передаёт байты.",
                "اتصال‌های Antigravity به این دو سرور از طریق واسط محلی روی رایانه شما عبور می‌کند: مسیر سالم را انتخاب و خودکار تعویض می‌کند. محتوا رمزگشایی نمی‌شود."
            ),
        ),
        Cap::GroupProxy => (
            tr_raw!("FREE License", "Лицензия FREE", "مجوز FREE"),
            tr_raw!(
                "Dedicated group server: only model requests go through it.",
                "Выделенный сервер группы: через него идут только запросы к моделям.",
                "سرور اختصاصی گروه: فقط درخواست‌های مدل از طریق آن ارسال می‌شوند."
            ),
        ),
        Cap::OwnProxy => (
            tr_raw!("Custom HTTP proxy", "Свой HTTP-прокси", "پروکسی HTTP شخصی"),
            tr_raw!(
                "Your own proxy in an allowed country — it is always tried first. Format: user:pass@host:port or host:port (e.g. user:secret@203.0.113.9:3128). HTTP proxy only; SOCKS is not supported. Google may reject datacenter proxies.",
                "Ваш собственный прокси в разрешённой стране — он всегда пробуется первым. \
                 Формат: логин:пароль@адрес:порт — или просто адрес:порт, если пароля нет, \
                 например ivan:secret@203.0.113.9:3128. Только HTTP-прокси, SOCKS не \
                 подойдёт. Google может не принять прокси из дата-центра даже там.",
                "پروکسی شخصی شما در کشور مجاز — همیشه در اولویت اول است. قالب: user:pass@host:port یا host:port (مثلاً user:secret@203.0.113.9:3128). فقط پروکسی HTTP؛ SOCKS پشتیبانی نمی‌شود."
            ),
        ),
        Cap::DnsRotation => (
            tr_raw!(
                "Provider rotation",
                "Ротация между серверами",
                "چرخش بین سرورهای DNS"
            ),
            tr_raw!(
                "On: queries are sent to all enabled providers and verified against a reference resolver. Off: only the first enabled provider is used, with no fallback.",
                "Включено: запрос идёт ко всем включённым серверам, ответ сверяется \
                 с эталонным резолвером. Выключено: используется только первый \
                 включённый в списке, запасных не будет.",
                "روشن: درخواست به همه سرورهای فعال ارسال و با مرجع بررسی می‌شود. خاموش: فقط اولین سرور فعال بدون پشتیبان استفاده می‌شود."
            ),
        ),
    }
}

/// The card for a listener the relay could not bind, by what stopped it.
///
/// Every text ends in something the user can do; the relay retries each minute,
/// so the fixes that need no restart say so.
fn blocked(b: &crate::gate::Blocker, exe: &str) -> Headline {
    let port = b.addr.rsplit(':').next().unwrap_or(&b.addr);
    let effect = match b.what.as_str() {
        "door" => tr_raw!(
            "Antigravity reaches Google bypassing the unlocker and gets error 400",
            "Antigravity обращается к Google мимо обхода и получает ошибку 400",
            "برنامه Antigravity بدون عبور از آنلاکر به گوگل متصل می‌شود و خطای 400 می‌گیرد"
        ),
        "dns" => tr_raw!(
            "address substitution does not work and Google requests are slower",
            "подмена адресов не работает и запросы к Google идут медленнее",
            "جایگزینی آدرس کار نمی‌کند و درخواست‌ها به گوگل کندتر هستند"
        ),
        _ => tr_raw!(
            "the 400 error bypass is only partially working",
            "обход ошибки 400 работает не полностью",
            "دور زدن خطای 400 به‌صورت کامل کار نمی‌کند"
        ),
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
            title: trf_raw!(
                "Port {port} is used by a system service",
                "Порт {port} занят системной службой",
                "پورت {port} توسط یک سرویس سیستمی اشغال شده است"
            ),
            detail: trf_raw!(
                "Port {port} is held by a Windows system service, so {effect}. Usually this is \
                 \"Internet Connection Sharing (ICS)\" — enabled by Hyper-V, mobile hotspot, \
                 or virtual machines. Open \"Services\", stop \"Internet Connection Sharing (ICS)\", \
                 and set its startup type to \"Disabled\". The bypass will claim the port within a minute.",
                "Порт {port} держит системная служба Windows, поэтому {effect}. Обычно это \
                 «Общий доступ к подключению к Интернету (ICS)» — его включают Hyper-V, \
                 мобильный хот-спот и виртуальные машины. Откройте «Службы», остановите \
                 «Общий доступ к подключению к Интернету (ICS)» и поставьте тип запуска \
                 «Отключена». Обход займёт порт сам в течение минуты.",
                "پورت {port} در اختیار یک سرویس ویندوز است، بنابراین {effect}. معمولاً سرویس \
                 «Internet Connection Sharing (ICS)» است. بخش Services را باز کنید، این سرویس را متوقف و روی Disabled بگذارید."
            ),
            action: Some(Action::Repair),
        };
    }
    let (title, detail) = match b.cause.as_str() {
        "held" => {
            let who = if b.by.is_empty() {
                tr_raw!(
                    "another program",
                    "другая программа",
                    "برنامه‌ای دیگر"
                )
                .to_string()
            } else {
                trf_raw!(
                    "program \"{}\"",
                    "программа «{}»",
                    "برنامه «{}»",
                    b.by
                )
            };
            (
                trf_raw!(
                    "Port {port} is used by another program",
                    "Порт {port} занят другой программой",
                    "پورت {port} توسط برنامه دیگری اشغال شده است"
                ),
                trf_raw!(
                    "Port {port} on this PC is held by {who}, so {effect}. Close it or disable \
                     its web server — the bypass will claim the port within a minute. Or click \"Repair\".",
                    "Порт {port} на этом компьютере занимает {who}, поэтому {effect}. Закройте её \
                     или отключите в ней веб-сервер — обход сам займёт порт в течение минуты. \
                     Или нажмите «Починить».",
                    "پورت {port} توسط {who} اشغال شده است، بنابراین {effect}. آن را ببندید یا دکمه «تعمیر» را بزنید."
                ),
            )
        }
        "reserved" => (
            trf_raw!(
                "Windows reserved port {port}",
                "Windows закрыла порт {port}",
                "ویندوز پورت {port} را رزرو کرده است"
            ),
            trf_raw!(
                "Port {port} is reserved by the system (Hyper-V, WSL, or Docker), so {effect}. \
                 Open an administrator command prompt, run \"net stop winnat\" then \"net start winnat\", \
                 and click \"Repair\".",
                "Порт {port} зарезервирован системой — так делают Hyper-V, WSL и Docker, — \
                 поэтому {effect}. Откройте командную строку от имени администратора, выполните \
                 «net stop winnat», затем «net start winnat» и нажмите «Починить».",
                "پورت {port} توسط سیستم (Hyper-V، WSL یا Docker) رزرو شده است، بنابراین {effect}. در CMD مدیر «net stop winnat» و سپس «net start winnat» را اجرا کرده و «تعمیر» را بزنید."
            ),
        ),
        "denied" => (
            tr_raw!(
                "Antivirus is blocking the bypass",
                "Антивирус блокирует обход",
                "آنتی‌ویروس مانع دور زدن می‌شود"
            )
            .to_string(),
            trf_raw!(
                "Antivirus or firewall prevents the bypass service from opening port {port}, so {effect}. \
                 Add {} to your antivirus exclusions — it will start working within a minute. Or click \"Repair\".",
                "Антивирус или файрвол не даёт службе обхода открыть порт {port}, поэтому \
                 {effect}. Добавьте в исключения антивируса файл {} — обход заработает сам в \
                 течение минуты. Или нажмите «Починить».",
                "آنتی‌ویروس یا فایروال اجازه باز کردن پورت {port} را نمی‌دهد، بنابراین {effect}. فایل {} را به استثناهای آنتی‌ویروس اضافه کنید یا «تعمیر» را بزنید.",
                exe_or_default(exe)
            ),
        ),
        _ => (
            trf_raw!(
                "Port {port} is unavailable",
                "Порт {port} недоступен",
                "پورت {port} در دسترس نیست"
            ),
            trf_raw!(
                "The bypass service cannot open port {port} ({}), so {effect}. Click \"Repair\"; if that didn't help — {}",
                "Служба обхода не может открыть порт {port} ({}), поэтому {effect}. Нажмите \
                 «Починить»; не помогло — {}",
                "سرویس نمی‌تواند پورت {port} را باز کند ({})، بنابراین {effect}. روی «تعمیر» کلیک کنید؛ اگر حل نشد — {}",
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
        "door" => tr_raw!(
            "local gate-host addresses",
            "локальные адреса гейт-хостов",
            "آدرس‌های محلی میزبان‌های درگاه"
        ),
        "dns" => tr_raw!("DNS relay", "DNS-релей", "رله DNS"),
        _ => tr_raw!("local proxy", "локальный прокси", "پروکسی محلی"),
    };
    let why = match b.cause.as_str() {
        "held" if !b.by.is_empty() => trf_raw!(
            "port used by \"{}\"",
            "порт занят программой «{}»",
            "پورت توسط «{}» اشغال شده",
            b.by
        ),
        "held" => tr_raw!(
            "port used by another program",
            "порт занят другой программой",
            "پورت توسط برنامه دیگری اشغال شده"
        )
        .to_string(),
        "reserved" => tr_raw!(
            "port reserved by Windows (Hyper-V/WSL/Docker)",
            "порт зарезервирован Windows (Hyper-V/WSL/Docker)",
            "پورت توسط ویندوز رزرو شده (Hyper-V/WSL/Docker)"
        )
        .to_string(),
        "denied" => tr_raw!(
            "access denied — antivirus or firewall",
            "доступ запрещён — антивирус или файрвол",
            "دسترسی رد شد — آنتی‌ویروس یا فایروال"
        )
        .to_string(),
        _ => tr_raw!(
            "unknown reason",
            "причина не определена",
            "دلیل نامشخص"
        )
        .to_string(),
    };
    format!("{what} ({}): {why} — {}", b.addr, b.error)
}

pub fn headline(f: &Facts) -> Headline {
    // Nothing to work on. Said first: every other card assumes Antigravity is
    // installed, and a button that patches nothing is not an action.
    if !f.installs_found && !f.patch_on && !f.bypass_on {
        return Headline {
            tone: Tone::Off,
            title: tr_raw!(
                "Antigravity not found",
                "Antigravity не найден",
                "برنامه Antigravity یافت نشد"
            )
            .into(),
            detail: tr_raw!(
                "Install Antigravity or specify its folder below — using the pencil icon next to the row.",
                "Установите Antigravity или укажите папку с ним ниже — карандаш рядом с нужной строкой.",
                "برنامه Antigravity را نصب کنید یا پوشه آن را در پایین با آیکون مداد مشخص کنید."
            )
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
            title: tr_raw!(
                "Google account verification required",
                "Нужна верификация аккаунта Google",
                "تأیید هویت حساب گوگل لازم است"
            )
            .into(),
            detail: trf_raw!(
                "Google asked to verify your account — {}. Antigravity does not always show a button for this. \
                 Click the button below: Google's page will open in your default browser — make sure you are signed \
                 into the same account. After verifying, send a message in Antigravity again.",
                "Google попросил подтвердить аккаунт — {}. Antigravity не всегда показывает \
                 для этого кнопку. Нажмите кнопку ниже: страница Google откроется в браузере \
                 по умолчанию — в нём должен быть выполнен вход в этот же аккаунт. После \
                 подтверждения отправьте сообщение в Antigravity ещё раз.",
                "گوگل درخواست تأیید حساب داده است — {}. دکمه زیر را بزنید تا صفحه در مرورگر باز شود (با همان حساب وارد شوید). پس از تأیید، دوباره در Antigravity پیام بفرستید.",
                ago_text(*ago)
            ),
            action: Some(Action::Verify),
        };
    }

    // Google errors the bypass cannot fix and must not be blamed for: both mean
    // the request got past the gate. Only while nothing has answered since.
    let unanswered = |ago: Duration| f.answer.is_none_or(|a| a > ago);
    let unauthorized = f
        .unauthorized
        .filter(|(ago, n)| *ago <= crate::gate::RECENT && *n >= UNAUTH_LINES && unanswered(*ago));
    if let Some((ago, _)) = unauthorized {
        return Headline {
            tone: Tone::Action,
            title: tr_raw!(
                "Antigravity needs to sign in again",
                "Antigravity нужно перезайти в аккаунт",
                "نیاز به ورود مجدد در Antigravity"
            )
            .into(),
            detail: trf_raw!(
                "Google returned error 401 — {}: Antigravity credentials no longer match. \
                 Sign out of your account in Antigravity and sign in again. The bypass cannot fix this error.",
                "Google отвечает ошибкой 401 — {}: учётные данные Antigravity перестали \
                 совпадать. Выйдите из аккаунта в Antigravity и войдите заново. Обход эту \
                 ошибку не исправит.",
                "گوگل خطای 401 برگرداند — {}: اطلاعات ورود Antigravity همخوانی ندارد. از حساب خارج شده و دوباره وارد شوید.",
                ago_text(ago)
            ),
            action: None,
        };
    }
    // A refusal newer than the 503/429 is the news; the 503/429 was an earlier turn.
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
            trf_raw!(
                " for model \"{}\"",
                " для модели «{}»",
                " برای مدل «{}»",
                model
            )
        };
        return match kind {
            crate::ls_log::OverloadKind::Capacity => Headline {
                tone: Tone::Action,
                title: tr_raw!(
                    "Google servers are overloaded",
                    "Серверы Google перегружены",
                    "سرورهای گوگل شلوغ هستند"
                )
                .into(),
                detail: trf_raw!(
                    "Google returned error 503 — {}: no capacity available{which}. The bypass is not at fault — \
                     the request reached Google. Choose another model in Antigravity or try again later.",
                    "Google отвечает ошибкой 503 — {}: нет свободных мощностей{which}. Обход тут ни \
                     при чём — запрос до Google дошёл. Рекомендуется выбрать в Antigravity другую \
                     модель или повторить позже.",
                    "گوگل خطای 503 برگرداند — {}: ظرفیت خالی وجود ندارد{which}. درخواست به گوگل رسیده است؛ مدل دیگری انتخاب کنید یا بعداً تلاش کنید.",
                    ago_text(*ago)
                ),
                action: None,
            },
            crate::ls_log::OverloadKind::Quota => Headline {
                tone: Tone::Action,
                title: tr_raw!(
                    "Token limit reached",
                    "Закончился лимит токенов",
                    "سهمیه توکن به پایان رسید"
                )
                .into(),
                detail: trf_raw!(
                    "Google returned error 429 — {}: token or credit quota exhausted{which}. The bypass is not at fault — \
                     the request reached Google. Choose another model, switch accounts, or wait for the quota reset.",
                    "Google отвечает ошибкой 429 — {}: исчерпан лимит токенов или кредитов \
                     аккаунта{which}. Обход тут ни при чём — запрос до Google дошёл. Выберите в \
                     Antigravity другую модель, смените аккаунт или дождитесь обновления лимита.",
                    "گوگل خطای 429 برگرداند — {}: سقف توکن یا اعتبار حساب پر شده{which}. مدل دیگری انتخاب کنید، حساب را عوض کنید یا منتظر تمدید سهمیه بمانید.",
                    ago_text(*ago)
                ),
                action: None,
            },
        };
    }

    // The bypass needs an administrator to install and to repair. Asked for
    // only when there is something it would install or repair.
    let service_broken = f.bypass_on && (!f.relay_running || f.relay_outdated || !f.rules);
    if !f.admin && (!f.bypass_on || service_broken) {
        return Headline {
            tone: Tone::Action,
            title: tr_raw!(
                "Administrator rights required",
                "Нужны права администратора",
                "دسترسی مدیر لازم است"
            )
            .into(),
            detail: tr_raw!(
                "Without them, the 400 error bypass cannot be installed or repaired. Sign-in unlock works without them.",
                "Без них обход ошибки 400 не установить и не починить. Разблокировка входа \
                 работает и так.",
                "بدون دسترسی مدیر، نصب یا تعمیر دور زدن خطای 400 ممکن نیست. رفع محدودیت ورود بدون آن هم کار می‌کند."
            )
            .into(),
            action: Some(Action::Elevate),
        };
    }

    if !f.patch_on || !f.bypass_on {
        let what = match (f.patch_on, f.bypass_on) {
            (false, false) => tr_raw!(
                "Sign-in unlock and 400 error bypass are off.",
                "Разблокировка входа и обход ошибки 400 выключены.",
                "رفع محدودیت ورود و دور زدن خطای 400 خاموش هستند."
            ),
            (false, true) => tr_raw!(
                "Sign-in unlock is off.",
                "Разблокировка входа выключена.",
                "رفع محدودیت ورود خاموش است."
            ),
            _ => tr_raw!(
                "400 error bypass is off.",
                "Обход ошибки 400 выключен.",
                "دور زدن خطای 400 خاموش است."
            ),
        };
        let closes = if f.patch_on {
            ""
        } else {
            tr_raw!(
                " Antigravity will close for a couple of seconds.",
                " Antigravity закроется на пару секунд.",
                " برنامه Antigravity برای چند ثانیه بسته می‌شود."
            )
        };
        return Headline {
            tone: Tone::Off,
            title: tr_raw!(
                "Not everything is enabled",
                "Включено не всё",
                "همه موارد فعال نیستند"
            )
            .into(),
            detail: format!("{what}{closes}"),
            action: Some(Action::EnableAll),
        };
    }

    if service_broken {
        return Headline {
            tone: Tone::Action,
            title: if !f.relay_running {
                tr_raw!(
                    "Bypass service is not running",
                    "Служба обхода не работает",
                    "سرویس دور زدن فعال نیست"
                )
                .into()
            } else if f.relay_outdated {
                tr_raw!(
                    "Bypass service is outdated",
                    "Служба обхода устарела",
                    "سرویس دور زدن قدیمی است"
                )
                .into()
            } else {
                tr_raw!(
                    "Bypass service is partially running",
                    "Служба обхода работает не полностью",
                    "سرویس دور زدن به‌صورت ناقص کار می‌کند"
                )
                .into()
            },
            detail: tr_raw!(
                "Error 400 cannot be bypassed without it. The button will reinstall and start it.",
                "Без неё ошибка 400 не обходится. Кнопка переустановит и запустит её.",
                "بدون آن خطای 400 دور زده نمی‌شود. این دکمه آن را مجدداً نصب و اجرا می‌کند."
            )
            .into(),
            action: Some(Action::Repair),
        };
    }

    // Something on this machine keeps part of the relay down (P53). Said with
    // the thing to do about it - the 400 it causes says nothing of the sort.
    if let Some(b) = &f.proxy_blocked {
        return blocked(b, &f.relay_exe);
    }
    // The DNS listener is the other half the relay cannot open by itself. Below
    // the proxy because the proxy carries everything while it is up, and above
    // "cut off" because a dead `:53` is a named, fixable cause and being cut
    // off is a guess.
    if let Some(b) = &f.dns_blocked {
        return blocked(b, &f.relay_exe);
    }
    if f.cut_off {
        match f.net_ok {
            Some(true) => {
                return Headline {
                    tone: Tone::Action,
                    title: tr_raw!(
                        "Antivirus or firewall is blocking the bypass",
                        "Антивирус или файрвол не пропускает обход",
                        "آنتی‌ویروس یا فایروال مانع اتصال است"
                    )
                    .into(),
                    detail: trf_raw!(
                        "The bypass service has not been able to reach any server for several minutes, \
                         even though other programs have internet access. Add {} to your antivirus, \
                         firewall, or VPN exclusions and click \"Repair\".",
                        "Служба обхода уже несколько минут не может соединиться ни с одним \
                         сервером, хотя у других программ интернет есть. Так бывает, когда её \
                         блокирует антивирус или файрвол. Добавьте в исключения антивируса, \
                         файрвола или VPN файл {} и нажмите «Починить».",
                        "سرویس چند دقیقه است به هیچ سروری متصل نمی‌شود در حالی که سایر برنامه‌ها اینترنت دارند. فایل {} را به استثناهای آنتی‌ویروس، فایروال یا VPN اضافه کرده و «تعمیر» را بزنید.",
                        exe_or_default(&f.relay_exe)
                    ),
                    action: Some(Action::Repair),
                }
            }
            Some(false) => {
                return Headline {
                    tone: Tone::Off,
                    title: tr_raw!(
                        "No internet connection",
                        "Нет подключения к интернету",
                        "اتصال اینترنت برقرار نیست"
                    )
                    .into(),
                    detail: tr_raw!(
                        "Neither the bypass service nor AI Unlocker can reach servers on the internet. \
                         Check your connection. If internet works, an antivirus or firewall may be blocking \
                         both programs: add them to exclusions.",
                        "Ни служба обхода, ни анлокер не могут соединиться с серверами в \
                         интернете. Проверьте подключение. Если интернет есть — антивирус \
                         или файрвол мог заблокировать обе программы: добавьте их в \
                         исключения.",
                        "نه سرویس و نه آنلاکر به اینترنت دسترسی ندارند. اتصال خود را بررسی کنید؛ در صورت وجود اینترنت، آنتی‌ویروس یا فایروال را بررسی کنید."
                    )
                    .into(),
                    action: None,
                }
            }
            None => {}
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
                trf_raw!(
                    " {} ({}, ID {}). Details are in the \"Log\" tab.",
                    " {} ({}, ID {}). Подробности — во вкладке «Журнал».",
                    " {} ({}، شناسه {}). جزئیات در تب «گزارش».",
                    err.summary, err.host, err.conn_id
                )
            })
            .unwrap_or_default();
        return Headline {
            tone: Tone::Action,
            title: tr_raw!(
                "Model request dropped",
                "Запрос к модели оборвался",
                "درخواست به مدل قطع شد"
            )
            .into(),
            detail: trf_raw!(
                "Antigravity lost connection {}.{extra} Send a message again to test the connection.",
                "Antigravity потерял соединение {}.{extra} Отправьте сообщение ещё раз, чтобы проверить подключение.",
                "اتصال Antigravity قطع شد ({}).{extra} برای بررسی اتصال، دوباره پیام بفرستید.",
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
            title: tr_raw!(
                "PAID server error",
                "Сбой сервера PAID",
                "خطای سرور PAID"
            )
            .into(),
            detail: trf_raw!(
                "{} ({}, ID {}) — {}. Details are in the \"Log\" tab.",
                "{} ({}, ID {}) — {}. Подробности — во вкладке «Журнал».",
                "{} ({}، شناسه {}) — {}. جزئیات در تب «گزارش».",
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
        if ago > FIXING_FOR {
            return Headline {
                tone: Tone::Wait,
                title: tr_raw!(
                    "Check needed",
                    "Нужна проверка",
                    "نیاز به بررسی"
                )
                .into(),
                detail: trf_raw!(
                    "Last error 400 was {} with no model reply since. Write something in Antigravity: \
                     if the error repeats, the bypass will catch it and switch routes automatically.",
                    "Последний раз была ошибка 400 — {}, и после неё модель не отвечала. \
                     Напишите что-нибудь в Antigravity: если ошибка повторится, обход её поймает \
                     и сам сменит путь.",
                    "آخرین خطای 400 مربوط به {} بود و بعد از آن پاسخی دریافت نشد. پیامی در Antigravity بفرستید؛ در صورت تکرار، مسیر به‌طور خودکار تغییر می‌کند.",
                    ago_text(ago)
                ),
                action: None,
            };
        }
        if lines >= STUCK_LINES {
            return Headline {
                tone: Tone::Action,
                title: tr_raw!(
                    "Error 400 keeps repeating",
                    "Ошибка 400 повторяется",
                    "خطای 400 تکرار می‌شود"
                )
                .into(),
                detail: trf_raw!(
                    "Last one — {}. The bypass is trying routes automatically, but none worked yet. \
                     If you use a VPN or proxy, try turning it off or switching servers, then send a message again. \
                     If that didn't help — {}",
                    "Последняя — {}. Обход перебирает пути сам, но ни один пока не сработал. \
                     Если у вас включён VPN или прокси, попробуйте выключить его или сменить сервер, \
                     и отправьте сообщение ещё раз. Не помогло — {}",
                    "آخرین مورد — {}. مسیرها در حال آزمایش هستند اما هنوز نتیجه‌ای نداده. اگر VPN یا پروکسی دارید، آن را خاموش یا سرور را عوض کنید. اگر حل نشد — {}",
                    ago_text(ago),
                    super::report::when_stuck()
                ),
                action: None,
            };
        }
        let detail = match &f.answered {
            Some(a) if a.bypassed => trf_raw!(
                "Error 400 — {}. Antigravity reached Google bypassing the unlocker; within a minute its \
                 requests will go through the bypass. Send a message again — if that fails, restart Antigravity.",
                "Ошибка 400 — {}. Antigravity обратился к Google мимо обхода; через минуту его \
                 запросы пойдут через обход. Отправьте сообщение ещё раз — не помогло, \
                 перезапустите Antigravity.",
                "خطای 400 — {}. Antigravity بدون عبور از آنلاکر به گوگل متصل شد؛ تا یک دقیقه دیگر درخواست‌ها از آنلاکر عبور می‌کنند. دوباره پیام بفرستید یا Antigravity را ری‌استارت کنید.",
                ago_text(ago)
            ),
            Some(a) if !a.acted.is_empty() => trf_raw!(
                "Error 400 — {}. {}. Send a message again.",
                "Ошибка 400 — {}. {}. Отправьте сообщение ещё раз.",
                "خطای 400 — {}. {}. دوباره پیام بفرستید.",
                ago_text(ago),
                capitalise(&a.acted)
            ),
            _ => trf_raw!(
                "Error 400 — {}. The bypass sees it and is reconfiguring. Send a message again.",
                "Ошибка 400 — {}. Обход её видит и перестраивается. Отправьте сообщение ещё раз.",
                "خطای 400 — {}. آنلاکر آن را تشخیص داده و در حال تغییر مسیر است. دوباره پیام بفرستید.",
                ago_text(ago)
            ),
        };
        return Headline {
            tone: Tone::Fixing,
            title: tr_raw!("Fixing", "Чиним", "در حال رفع مشکل").into(),
            detail,
            action: None,
        };
    }

    if let Some(ago) = f.answer {
        let route = f
            .route
            .as_deref()
            .filter(|r| !r.is_empty())
            .map(|r| {
                trf_raw!(
                    " · route: {}",
                    " · путь: {}",
                    " · مسیر: {}",
                    r
                )
            })
            .unwrap_or_default();
        return Headline {
            tone: Tone::Ok,
            title: tr_raw!("Working", "Работает", "کار می‌کند").into(),
            detail: trf_raw!(
                "Model replied {}{route}.",
                "Модель ответила {}{route}.",
                "مدل پاسخ داد: {}{route}.",
                ago_text(ago)
            ),
            action: None,
        };
    }

    if !f.relay_reporting {
        return Headline {
            tone: Tone::Wait,
            title: tr_raw!(
                "Service is starting",
                "Служба запускается",
                "سرویس در حال راه‌اندازی است"
            )
            .into(),
            detail: tr_raw!(
                "This takes up to a minute. Then write something in Antigravity.",
                "Это занимает до минуты. Потом напишите что-нибудь в Antigravity.",
                "این کار تا یک دقیقه طول می‌کشد. سپس پیامی در Antigravity بنویسید."
            )
            .into(),
            action: None,
        };
    }

    Headline {
        tone: Tone::Wait,
        title: tr_raw!(
            "Everything is enabled",
            "Всё включено",
            "همه چیز فعال است"
        )
        .into(),
        detail: tr_raw!(
            "Write something in Antigravity chat — confirmation that the model replied will appear here.",
            "Напишите что-нибудь в чат Antigravity — здесь появится подтверждение, что модель \
             ответила.",
            "پیامی در گفت‌وگوی Antigravity بنویسید — تأییدیه پاسخ مدل اینجا نمایش داده می‌شود."
        )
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
        return tr_raw!("just now", "только что", "هم‌اکنون").to_string();
    }
    if secs < 60 {
        return match crate::i18n::current() {
            crate::i18n::Language::En => format!("{secs}s ago"),
            crate::i18n::Language::Ru => format!(
                "{} {} назад",
                secs,
                plural(secs, "секунду", "секунды", "секунд")
            ),
            crate::i18n::Language::Fa => format!("{secs} ثانیه پیش"),
        };
    }
    let mins = secs / 60;
    if mins < 60 {
        return match crate::i18n::current() {
            crate::i18n::Language::En => format!("{mins}m ago"),
            crate::i18n::Language::Ru => format!(
                "{} {} назад",
                mins,
                plural(mins, "минуту", "минуты", "минут")
            ),
            crate::i18n::Language::Fa => format!("{mins} دقیقه پیش"),
        };
    }
    let hours = mins / 60;
    match crate::i18n::current() {
        crate::i18n::Language::En => format!("{hours}h ago"),
        crate::i18n::Language::Ru => format!(
            "{} {} назад",
            hours,
            plural(hours, "час", "часа", "часов")
        ),
        crate::i18n::Language::Fa => format!("{hours} ساعت پیش"),
    }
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
        crate::i18n::set(crate::i18n::Language::Ru);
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

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// G50, the report that started this: a refusal, then quiet. Quiet is not
    /// proof - the card must not turn green without a model answer after it.
    #[test]
    fn silence_after_a_refusal_is_not_working() {
        let f = Facts {
            refusal: Some((secs(300), 4)),
            answered: Some(Answered {
                acted: "адреса серверов Google подбираются заново".into(),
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
        crate::i18n::set(crate::i18n::Language::Ru);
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

    #[test]
    fn facts_read_requires_relay_last_ok_proof_for_route_badge() {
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
            relay_outdated: false,
            relay_running: true,
            rules: true,
            providers: Vec::new(),
            paid_apps: Vec::new(),
            relay_egress: None,
        };
        s.installs.push(crate::ops::InstallRow {
            label: "Antigravity 2.0",
            path: Some("C:\\AG".into()),
            patched: Some(true),
            manual: false,
        });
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
    }
}
