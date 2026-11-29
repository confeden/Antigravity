//! «Сохранить отчёт»: everything needed to say why Antigravity is or is not
//! answering, in one paste.
//!
//! «Поставил анлокер, но не помогает что-то» plus a screenshot of a green card
//! was undiagnosable (G50): the one fact that mattered - the client was not
//! going through us at all - was nowhere on screen. This puts every fact the
//! window and the relay have into plain text a user can send to the group.
//!
//! Nothing secret goes in: paths are masked the way the window shows them, the
//! built-in exits are named only as «встроенный выход» (I46), and the relay's
//! log - which is included - never names an address of ours in the first place.

use std::fmt::Write as _;

use crate::gate::{Report, View};
use crate::ops::{State, Status};
use crate::utils::mask_path;

/// The report exists in development builds only (owner, 2026-11-03: «создавать
/// отчёты больше не надо»). Release builds show no button, no TUI row and no
/// `o` key, and no message sends a user to «Сохранить отчёт»; the relay's logs
/// are untouched.
pub const ENABLED: bool = cfg!(debug_assertions);

/// The tail of a «what to try» message: the report when it can be made, the
/// group otherwise.
pub fn when_stuck() -> &'static str {
    if ENABLED {
        tr_raw!(
            "click \"Save report\" and send the file from your desktop to the group.",
            "нажмите «Сохранить отчёт» и пришлите файл с рабочего стола в группу.",
            "روی «ذخیره گزارش» کلیک کنید و فایل را از دسکتاپ به گروه بفرستید."
        )
    } else {
        tr_raw!(
            "write about it in the group.",
            "напишите об этом в группу.",
            "در گروه درباره آن بنویسید."
        )
    }
}

/// How much of the relay's own log goes in: enough to cover the last few
/// minutes of a busy session, short enough to paste into a chat.
const LOG_LINES: usize = 60;

pub fn build(status: Option<&Status>, view: &View) -> String {
    let mut out = String::new();
    let now = crate::utils::local_clock().map_or_else(String::new, |c| c.hms());
    let _ = writeln!(
        out,
        "{}",
        trf_raw!(
            "{} v{} — report {}",
            "{} v{} — отчёт {}",
            "{} v{} — گزارش {}",
            crate::APP_NAME,
            crate::update::current_version(),
            now
        )
    );

    match status {
        Some(s) => status_part(&mut out, s),
        None => {
            let _ = writeln!(
                out,
                "{}",
                tr_raw!(
                    "System state has not been read yet.",
                    "Состояние системы ещё не прочитано.",
                    "وضعیت سیستم هنوز خوانده نشده است."
                )
            );
        }
    }

    let _ = writeln!(
        out,
        "{}",
        tr_raw!(
            "\n— Antigravity (its own logs)",
            "\n— Antigravity (его собственные логи)",
            "\n— Antigravity (لاگ‌های داخلی)"
        )
    );
    match view.answered {
        Some(a) => {
            let _ = writeln!(
                out,
                "{}",
                trf_raw!(
                    "Last model reply: {} (in 12h: {})",
                    "Последний ответ модели: {} (за 12 ч: {})",
                    "آخرین پاسخ مدل: {} (در ۱۲ ساعت: {})",
                    super::status::ago_text(a.ago),
                    a.count
                )
            );
        }
        None => {
            let _ = writeln!(
                out,
                "{}",
                tr_raw!(
                    "No model replies in logs over the last 12h.",
                    "Ответов модели за 12 ч в логах нет.",
                    "هیچ پاسخی از مدل در ۱۲ ساعت گذشته ثبت نشده است."
                )
            );
        }
    }
    match view.refused_long {
        Some(r) => {
            let _ = writeln!(
                out,
                "{}",
                trf_raw!(
                    "Last error 400: {} (lines in 10m: {})",
                    "Последняя ошибка 400: {} (строк за 10 мин: {})",
                    "آخرین خطای 400: {} (تعداد در ۱۰ دقیقه: {})",
                    super::status::ago_text(r.ago),
                    view.seen.map_or(0, |s| s.count)
                )
            );
        }
        None => {
            let _ = writeln!(
                out,
                "{}",
                tr_raw!(
                    "No error 400 in logs over the last 12h.",
                    "Ошибок 400 за 12 ч в логах нет.",
                    "هیچ خطای 400 در ۱۲ ساعت گذشته ثبت نشده است."
                )
            );
        }
    }
    if let Some(o) = &view.overloaded {
        let model = if o.model.is_empty() {
            String::new()
        } else {
            trf_raw!(
                ", model {}",
                ", модель {}",
                "، مدل {}",
                o.model
            )
        };
        let label = match o.kind {
            crate::ls_log::OverloadKind::Capacity => tr_raw!(
                "Error 503 (Google out of capacity",
                "Ошибка 503 (нет мощностей у Google",
                "خطای 503 (کمبود ظرفیت گوگل"
            ),
            crate::ls_log::OverloadKind::Quota => tr_raw!(
                "Error 429 (token quota exhausted",
                "Ошибка 429 (исчерпан лимит токенов",
                "خطای 429 (سهمیه توکن تمام شد"
            ),
        };
        let _ = writeln!(
            out,
            "{}",
            trf_raw!(
                "{label}{model}): {}, lines in 10m: {}",
                "{label}{model}): {}, строк за 10 мин: {}",
                "{label}{model}): {}، تعداد در ۱۰ دقیقه: {}",
                super::status::ago_text(o.ago),
                o.count
            )
        );
    }
    if let Some(e) = &view.server_errors {
        let _ = writeln!(
            out,
            "{}",
            trf_raw!(
                "Google server errors (503/429/500) in 12h: {}, last {}",
                "Ошибки на стороне Google (503/429/500) за 12 ч: {}, последняя {}",
                "خطاهای سرور گوگل (503/429/500) در ۱۲ ساعت: {}، آخرین {}",
                e.count,
                super::status::ago_text(e.ago)
            )
        );
    }
    if let Some(u) = &view.unauthorized {
        let _ = writeln!(
            out,
            "{}",
            trf_raw!(
                "Error 401 (credentials rejected): {}, lines in 10m: {}",
                "Ошибка 401 (учётные данные не приняты): {}, строк за 10 мин: {}",
                "خطای 401 (اطلاعات ورود رد شد): {}، تعداد در ۱۰ دقیقه: {}",
                super::status::ago_text(u.ago),
                u.count
            )
        );
    }
    // When, and on which host - never the link: it carries a one-time token,
    // and the report is made to be sent to someone else.
    if let Some(v) = &view.verify {
        let host = v
            .url
            .strip_prefix("https://")
            .and_then(|r| r.split(['/', '?', '#']).next())
            .unwrap_or("");
        let _ = writeln!(
            out,
            "{}",
            trf_raw!(
                "Google requested account verification: {} ({host})",
                "Google просил верификацию аккаунта: {} ({host})",
                "گوگل درخواست تأیید حساب داد: {} ({host})",
                super::status::ago_text(v.ago)
            )
        );
    }

    // Fresh from the file, not the window's copy: the route table's ages move
    // every pass and the watcher does not wake the window for them.
    let _ = writeln!(
        out,
        "{}",
        tr_raw!(
            "\n— Bypass service (its record)",
            "\n— Служба обхода (её запись)",
            "\n— سرویس دور زدن (گزارش داخلی)"
        )
    );
    match crate::gate::read() {
        Some(r) => relay_part(&mut out, &r),
        None => {
            let _ = writeln!(
                out,
                "{}",
                tr_raw!(
                    "No record — service is not running or outdated.",
                    "Записи нет — служба не запущена или старая.",
                    "رکوردی وجود ندارد — سرویس در حال اجرا نیست یا قدیمی است."
                )
            );
        }
    }

    let _ = writeln!(
        out,
        "{}",
        tr_raw!(
            "\n— Service log (latest lines)",
            "\n— Журнал службы (последние строки)",
            "\n— گزارش سرویس (آخرین خطوط)"
        )
    );
    let log = std::fs::read_to_string(crate::dns_forwarder::log_path()).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    let from = lines.len().saturating_sub(LOG_LINES);
    let own = crate::upstream::configured().map(|u| u.display());
    for line in &lines[from..] {
        let _ = writeln!(out, "{}", mask_addresses(line, own.as_deref()));
    }
    if lines.is_empty() {
        let _ = writeln!(out, "{}", tr_raw!("(empty)", "(пусто)", "(خالی)"));
    }
    out
}

fn onoff(s: &State) -> String {
    match s {
        State::On => tr_raw!("on", "вкл", "روشن").to_string(),
        State::Off => tr_raw!("off", "выкл", "خاموش").to_string(),
        State::Partial(n) => trf_raw!("partial ({n})", "частично ({n})", "ناقص ({n})"),
        State::OffNote(n) => trf_raw!("off ({n})", "выкл ({n})", "خاموش ({n})"),
        State::Blocked(n) => trf_raw!("unavailable ({n})", "недоступно ({n})", "غیرقابل دسترس ({n})"),
    }
}

fn status_part(out: &mut String, s: &Status) {
    let _ = writeln!(
        out,
        "{}",
        trf_raw!(
            "Administrator rights: {}",
            "Права администратора: {}",
            "دسترسی مدیر: {}",
            if s.admin {
                tr_raw!("yes", "да", "بله")
            } else {
                tr_raw!("no", "нет", "خیر")
            }
        )
    );
    let _ = writeln!(
        out,
        "{}",
        tr_raw!("\n— Installations", "\n— Установки", "\n— نصب‌ها")
    );
    for row in &s.installs {
        let path = row
            .path
            .as_ref()
            .map(|p| mask_path(&p.display().to_string()))
            .unwrap_or_else(|| {
                tr_raw!("not found", "не найдена", "یافت نشد").to_string()
            });
        let patched = match row.patched {
            Some(true) => tr_raw!("patched", "пропатчена", "پچ شده"),
            Some(false) => tr_raw!("NOT patched", "НЕ пропатчена", "پچ نشده"),
            None => tr_raw!("not checked", "не проверена", "بررسی نشده"),
        };
        let _ = writeln!(out, "{}: {} — {}", row.label, path, patched);
    }
    let _ = writeln!(
        out,
        "{}",
        tr_raw!("\n— Switches", "\n— Переключатели", "\n— کلیدها")
    );
    let _ = writeln!(
        out,
        "{}: {}",
        tr_raw!("Sign-in unlock", "Разблокировка входа", "رفع محدودیت ورود"),
        onoff(&s.client_patch)
    );
    let _ = writeln!(
        out,
        "{}: {}",
        tr_raw!("Auto-patch", "Автопатч", "پچ خودکار"),
        onoff(&s.watchdog)
    );
    let _ = writeln!(
        out,
        "{}: {}",
        tr_raw!("DNS bypass", "Обход через DNS", "دور زدن DNS"),
        onoff(&s.dns)
    );
    let _ = writeln!(
        out,
        "{}: {}",
        tr_raw!("Local proxy", "Локальный прокси", "پروکسی محلی"),
        onoff(&s.local_proxy)
    );
    let key_present = if crate::settings::group_key().is_empty() {
        tr_raw!("none", "нет", "ندارد")
    } else if crate::group::key_rejected() {
        tr_raw!(
            "present, but rejected by server (stopped working)",
            "есть, но сервер его не принимает (перестал работать)",
            "موجود است، اما سرور آن را رد کرد"
        )
    } else {
        tr_raw!("present", "есть", "موجود")
    };
    let _ = writeln!(
        out,
        "{}",
        trf_raw!(
            "Group proxy: {}, key: {}, PC code: {}",
            "Прокси из группы: {}, ключ: {}, код ПК: {}",
            "پروکسی گروه: {}، کلید: {}، کد رایانه: {}",
            onoff(&s.group_proxy),
            key_present,
            crate::hwid::pc_code()
        )
    );
    let _ = writeln!(
        out,
        "{}: {}",
        tr_raw!("Custom proxy", "Свой прокси", "پروکسی شخصی"),
        onoff(&s.own_proxy)
    );
    let _ = writeln!(
        out,
        "{}",
        trf_raw!(
            "Service: {}{}; DNS rules: {}",
            "Служба: {}{}; правила DNS: {}",
            "سرویس: {}{}؛ قوانین DNS: {}",
            if s.relay_running {
                tr_raw!("running", "запущена", "در حال اجرا")
            } else {
                tr_raw!("NOT running", "НЕ запущена", "متوقف")
            },
            if s.relay_outdated {
                tr_raw!(", outdated", ", устарела", "، قدیمی")
            } else {
                ""
            },
            if s.rules {
                tr_raw!("present", "есть", "موجود")
            } else {
                tr_raw!("NONE", "НЕТ", "ندارد")
            }
        )
    );
    if let Some(vpn) = s.vpn {
        let _ = writeln!(
            out,
            "{}: {:?}",
            tr_raw!(
                "VPN (by Antigravity sockets)",
                "VPN (по сокетам Antigravity)",
                "VPN (بر اساس سوکت‌های Antigravity)"
            ),
            vpn
        );
    }
    if let Some(eg) = s.relay_egress {
        let _ = writeln!(
            out,
            "{}: {:?}",
            tr_raw!("Service sockets", "Сокеты службы", "سوکت‌های سرویس"),
            eg
        );
    }
}

fn relay_part(out: &mut String, r: &Report) {
    let _ = writeln!(
        out,
        "{}",
        trf_raw!(
            "Service version: {} (expected {}), record {}s ago",
            "Версия службы: {} (эта программа ждёт {}), запись {} с назад",
            "نسخه سرویس: {} (مورد انتظار {})، ثبت‌شده {} ثانیه پیش",
            r.version,
            crate::dns_forwarder::RELAY_VERSION,
            r.age().as_secs()
        )
    );
    let _ = writeln!(
        out,
        "{}: {}",
        tr_raw!(
            "Gate hosts via local addresses",
            "Гейт-хосты через локальные адреса",
            "میزبان‌های درگاه از طریق آدرس‌های محلی"
        ),
        if r.loopback {
            tr_raw!("yes", "да", "بله")
        } else {
            tr_raw!("no", "нет", "خیر")
        }
    );
    for b in &r.blockers {
        let _ = writeln!(
            out,
            "{}: {}",
            tr_raw!("Blocked by", "Мешает обходу", "مسدود شده توسط"),
            super::status::blocker_line(b)
        );
    }
    if crate::proxy::port() != crate::proxy::DEFAULT_PORT {
        let _ = writeln!(
            out,
            "{}",
            trf_raw!(
                "Local proxy port: {} (moved from default {})",
                "Порт локального прокси: {} (перенесён со стандартного {})",
                "پورت پروکسی محلی: {} (منتقل‌شده از پیش‌فرض {})",
                crate::proxy::port(),
                crate::proxy::DEFAULT_PORT
            )
        );
    }
    if r.started_at != 0 {
        let _ = writeln!(
            out,
            "{}: {}",
            tr_raw!(
                "Last internet response received by service",
                "Ответ из интернета служба получала",
                "آخرین پاسخ اینترنتی دریافتی سرویس"
            ),
            if r.reached_at == 0 {
                tr_raw!(
                    "never since start",
                    "ни разу с запуска",
                    "هرگز از زمان شروع"
                )
                .to_string()
            } else {
                trf_raw!(
                    "{}s ago",
                    "{} с назад",
                    "{} ثانیه پیش",
                    crate::gate::now_unix().saturating_sub(r.reached_at)
                )
            }
        );
    }
    let _ = writeln!(
        out,
        "{}",
        trf_raw!(
            "VPN holds default route: {}{}",
            "VPN держит маршрут по умолчанию: {}{}",
            "VPN مسیر پیش‌فرض را در اختیار دارد: {}{}",
            if r.tunnel {
                tr_raw!("yes", "да", "بله")
            } else {
                tr_raw!("no", "нет", "خیر")
            },
            if r.vpn_exit.is_empty() {
                String::new()
            } else {
                trf_raw!(
                    ", exit: {}",
                    ", выход: {}",
                    "، خروجی: {}",
                    r.vpn_exit
                )
            }
        )
    );
    let first = r
        .routes
        .iter()
        .find(|row| row.usable)
        .map(|row| row.label.as_str())
        .unwrap_or(r.route.as_str());
    let _ = writeln!(
        out,
        "{}: {}",
        tr_raw!("First route now", "Первый маршрут сейчас", "مسیر اول اکنون"),
        non_empty(first)
    );
    if let Some(ok) = &r.last_ok {
        let _ = writeln!(
            out,
            "{}",
            trf_raw!(
                "Last model reply seen by service: {}s ago, route: {}",
                "Последний ответ модели, который видела служба: {} с назад, маршрут: {}",
                "آخرین پاسخ مدل مشاهده‌شده توسط سرویس: {} ثانیه پیش، مسیر: {}",
                crate::gate::now_unix().saturating_sub(ok.at),
                non_empty(&ok.route)
            )
        );
    }
    if let Some(err) = &r.last_paid_error {
        let _ = writeln!(
            out,
            "{}",
            trf_raw!(
                "Last PAID error: {}s ago, host={}, stage={}, status={}, reason={}, conn={} — {}",
                "Последний сбой PAID: {} с назад, host={}, stage={}, status={}, reason={}, conn={} — {}",
                "آخرین خطای PAID: {} ثانیه پیش، host={}, stage={}, status={}, reason={}, conn={} — {}",
                crate::gate::now_unix().saturating_sub(err.at),
                err.host,
                err.stage,
                err.status,
                err.reason,
                err.conn_id,
                err.summary
            )
        );
    }
    if let Some(e) = &r.last_400 {
        let _ = writeln!(
            out,
            "{}",
            trf_raw!(
                "Last error 400 seen by service: {}s ago, lines: {}, route: {}{}",
                "Последняя ошибка 400, которую видела служба: {} с назад, строк: {}, маршрут: {}{}",
                "آخرین خطای 400 مشاهده‌شده توسط سرویس: {} ثانیه پیش، خطوط: {}، مسیر: {}{}",
                crate::gate::now_unix().saturating_sub(e.at),
                e.count,
                non_empty(&e.route),
                if e.bypassed {
                    tr_raw!(" (bypassed)", " (мимо обхода)", " (خارج از آنلاکر)")
                } else {
                    ""
                }
            )
        );
        if !e.acted.is_empty() {
            let _ = writeln!(
                out,
                "{}: {}",
                tr_raw!("Action taken", "Что сделано", "اقدام انجام‌شده"),
                e.acted
            );
        }
    }
    let _ = writeln!(
        out,
        "{}",
        tr_raw!(
            "Routes (in selection order):",
            "Маршруты (в порядке выбора):",
            "مسیرها (به ترتیب اولویت):"
        )
    );
    for row in &r.routes {
        let mut parts: Vec<String> = Vec::new();
        parts.push(match (row.usable, row.bench_left) {
            (false, _) => tr_raw!(
                "not currently used",
                "сейчас не используется",
                "اکنون استفاده نمی‌شود"
            )
            .to_string(),
            (true, Some(b)) => trf_raw!(
                "deferred for {}m more, but queued",
                "отложен ещё на {} мин, но в очереди",
                "برای {} دقیقه دیگر به تعویق افتاده، اما در صف است",
                b / 60 + 1
            ),
            (true, None) => tr_raw!("available", "доступен", "در دسترس").to_string(),
        });
        if let Some(ms) = row.latency_ms {
            parts.push(trf_raw!("{ms} ms", "{ms} мс", "{ms} میلی‌ثانیه"));
        }
        if row.proven {
            parts.push(
                tr_raw!(
                    "verified by model reply",
                    "проверен ответом модели",
                    "تأییدشده با پاسخ مدل"
                )
                .to_string(),
            );
        }
        if let Some(a) = row.ok_ago {
            parts.push(trf_raw!("reply {a}s ago", "ответ {a} с назад", "پاسخ {a} ثانیه پیش"));
        }
        if let Some(a) = row.refused_ago {
            parts.push(trf_raw!(
                "error 400 {a}s ago",
                "ошибка 400 {a} с назад",
                "خطای 400 {a} ثانیه پیش"
            ));
        }
        if row.answers > 0 || row.refusals > 0 {
            parts.push(trf_raw!(
                "replies {}, refusals {}",
                "ответов {}, отказов {}",
                "پاسخ‌ها {}، ردها {}",
                row.answers,
                row.refusals
            ));
        }
        if let Some(b) = row.bench_left.filter(|_| !row.usable) {
            parts.push(trf_raw!(
                "deferred for {}m more",
                "отложен ещё на {} мин",
                "به تعویق افتاده برای {} دقیقه دیگر",
                b / 60 + 1
            ));
        }
        if row.open > 0 {
            parts.push(trf_raw!(
                "open connections: {}",
                "открытых соединений: {}",
                "اتصال‌های باز: {}",
                row.open
            ));
        }
        let _ = writeln!(out, "  {} — {}", row.label, parts.join(", "));
    }
}

/// One line of the relay's log with the user's own proxy, and any route's exit
/// address, taken out.
///
/// Since `2.15.0_1` the relay no longer writes that address at all, but a log
/// written by an older build is still in the file after the upgrade, and it did:
/// `свой прокси user:***@host:port: <why>` - their login and their server, on
/// the way into a public chat. Matching only the proxy configured *now* missed
/// every line from one they had before or had since removed, so this goes by
/// shape: any `…:***@…` credential token, and the address right after
/// «свой прокси», whatever it is. The configured value is masked too, for any
/// line that names it some other way.
fn mask_addresses(line: &str, configured: Option<&str>) -> String {
    const MASK: &str = "<ваш прокси>";
    const LABEL: &str = "свой прокси ";
    let mut out: String = line
        .split(' ')
        .map(|token| {
            if token.contains(":***@") {
                // Keep the colon that separated the address from the reason.
                if token.ends_with(':') {
                    format!("{MASK}:")
                } else {
                    MASK.to_string()
                }
            } else {
                token.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    // `свой прокси host:port: why` from before the credential form existed: an
    // address token is the one that still has a colon inside it (`host:port`).
    if let Some(at) = out.find(LABEL) {
        let rest = &out[at + LABEL.len()..];
        let token = rest.split(' ').next().unwrap_or("");
        let bare = token.strip_suffix(':').unwrap_or(token);
        if bare.contains(':') && bare != MASK {
            let masked = if token.ends_with(':') {
                format!("{MASK}:")
            } else {
                MASK.to_string()
            };
            out = format!(
                "{}{}{}",
                &out[..at + LABEL.len()],
                masked,
                &rest[token.len()..]
            );
        }
    }
    // Older builds also named a route's exit address when it moved: for the
    // user's own proxy that is their server, for a built-in exit usually the
    // exit itself (I46). The country after it stays - it is what the line says.
    for phrase in ["выходит через ", "сменил выход на "] {
        if let Some(at) = out.find(phrase) {
            let start = at + phrase.len();
            let len = out[start..].find(' ').unwrap_or(out.len() - start);
            out.replace_range(start..start + len, "<адрес>");
        }
    }
    match configured {
        Some(own) if !own.is_empty() => out.replace(own, MASK),
        _ => out,
    }
}

fn non_empty(s: &str) -> &str {
    if s.is_empty() {
        "—"
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    /// What «Сохранить отчёт» writes to the file on this machine, minus the
    /// system scan the window adds. Reads, never asserts content.
    ///
    ///     cargo test prints_the_report -- --ignored --nocapture
    #[test]
    #[ignore = "reads the live relay record and log; run with --ignored"]
    fn prints_the_report() {
        let text = super::build(None, &crate::gate::View::default());
        println!("{text}");
        assert!(text.contains("отчёт"));
    }

    /// The line that says whether a route half-works. Two timestamps read the
    /// same for a route answering nine times in ten and one answering once in
    /// fifty, and three field reports (2026-09-21) turned on telling them
    /// apart.
    #[test]
    fn a_route_row_says_how_often_it_answered_and_how_often_it_was_refused() {
        let relay = crate::gate::Report {
            at: crate::gate::now_unix(),
            routes: vec![crate::routes::Row {
                label: "напрямую".into(),
                usable: true,
                latency_ms: Some(479),
                proven: true,
                ok_ago: Some(34),
                refused_ago: Some(14),
                answers: 21,
                refusals: 30,
                open: 2,
                ..Default::default()
            }],
            ..Default::default()
        };
        // `relay_part`, not `build`: the report reads the live record off the
        // disk on purpose (the table's ages move every pass and nothing wakes
        // the window for them), so a synthesised one only reaches this half.
        let mut text = String::new();
        super::relay_part(&mut text, &relay);
        assert!(
            text.contains("ответов 21, отказов 30"),
            "the tally is missing:\n{text}"
        );
        // …and the refusal is still shown, which is the half the split of
        // `bad_at`/`refused_at` must not have cost (G76).
        assert!(text.contains("ошибка 400 14 с назад"), "{text}");
    }

    use super::mask_addresses as mask;

    /// A line an older relay wrote about a proxy the user has since changed
    /// keeps nothing of it: not the login, not the server.
    #[test]
    fn an_old_credential_line_is_masked_whatever_is_configured_now() {
        let line = "12:00:01 proxy        свой прокси ivan:***@my.server.example:3128: недоступен: время вышло";
        for now in [None, Some("other:***@elsewhere.example:8080")] {
            let got = mask(line, now);
            assert!(
                !got.contains("ivan") && !got.contains("my.server.example"),
                "{got}"
            );
            assert!(
                got.contains("свой прокси <ваш прокси>: недоступен: время вышло"),
                "{got}"
            );
        }
    }

    /// The same from before credentials were masked in the display: a bare
    /// `host:port` after the label.
    #[test]
    fn an_old_bare_address_line_is_masked() {
        let got = mask(
            "12:00:01 proxy        свой прокси 10.0.0.5:1080: прокси закрыл соединение",
            None,
        );
        assert_eq!(
            got,
            "12:00:01 proxy        свой прокси <ваш прокси>: прокси закрыл соединение"
        );
    }

    /// Lines about the route by name stay readable: nothing there is an address.
    #[test]
    fn route_lines_are_left_alone() {
        for line in [
            "12:00:01 proxy        свой прокси -> daily-cloudcode-pa.googleapis.com",
            "12:00:01 proxy        свой прокси: недоступен: время вышло",
            "12:00:01 proxy        маршрут гейт-хостов: свой прокси (378 мс), было напрямую (325 мс)",
            "12:00:01 proxy        встроенный выход #1 не отвечает: недоступен: время вышло",
        ] {
            assert_eq!(mask(line, None), line);
        }
    }

    /// An older relay's exit-change lines keep the country, lose the address.
    #[test]
    fn an_old_exit_address_is_masked_and_the_country_kept() {
        assert_eq!(
            mask("12:00:01 proxy        свой прокси выходит через 203.0.113.9 (RU) — это заблокированный регион", None),
            "12:00:01 proxy        свой прокси выходит через <адрес> (RU) — это заблокированный регион"
        );
        assert_eq!(
            mask("12:00:01 proxy        встроенный выход #1 сменил выход на 203.0.113.9 (NL) — снова используем", None),
            "12:00:01 proxy        встроенный выход #1 сменил выход на <адрес> (NL) — снова используем"
        );
    }

    /// The proxy configured now is masked wherever it appears.
    #[test]
    fn the_configured_proxy_is_masked_anywhere() {
        let got = mask("что-то про 127.0.0.1:1371 и дальше", Some("127.0.0.1:1371"));
        assert_eq!(got, "что-то про <ваш прокси> и дальше");
    }
}
