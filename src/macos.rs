//! What macOS needs that Linux does not (P7, S80).
//!
//! The patch itself is the same string rename as everywhere else; four things
//! around it are not:
//! - **Signatures.** An edited Mach-O carries page hashes that no longer match,
//!   and Apple Silicon kills it at exec («Code Signature Invalid»). Every binary
//!   the patcher writes is re-signed ad hoc *before* it is renamed into place, so
//!   the name never points at a file the kernel would refuse.
//! - **Bundles.** Installs are `.app` bundles in `/Applications` or
//!   `~/Applications`; the install root is `<bundle>/Contents`, whose `Resources`
//!   is capitalised (`Antigravity.app/Contents/Resources/bin/language_server`,
//!   measured from the 2.29.0 arm64 dmg). A patched bundle no longer matches its
//!   outer seal, so its quarantine flag is taken off: a still-quarantined bundle
//!   would be assessed by Gatekeeper on first launch and called damaged.
//! - **Services.** launchd user agents in `~/Library/LaunchAgents`, in place of
//!   systemd user units.
//! - **Environment.** `launchctl setenv` is what an app started from the Dock or
//!   Finder inherits; a RunAtLoad agent sets it again after a reboot.

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Label prefix of every launchd job this tool owns.
pub const LABEL_PREFIX: &str = "com.agunlocker";

/// The job that re-sets the proxy variable at every login.
pub const ENV_LABEL: &str = "com.agunlocker.env";

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_default())
}

/// `~/Library/Application Support` - where an Electron app keeps its profile
/// (`Antigravity/logs`, `Antigravity/User/settings.json`).
pub fn application_support() -> PathBuf {
    home().join("Library").join("Application Support")
}

/// The `Resources` directory of an install root, whichever case it is spelled
/// in. A bundle has `Contents/Resources`; on the default case-insensitive APFS
/// `resources` reaches it too, but a case-sensitive volume would not.
pub fn resources_dir(inst: &Path) -> PathBuf {
    let upper = inst.join("Resources");
    if upper.is_dir() {
        upper
    } else {
        inst.join("resources")
    }
}

/// Every Antigravity bundle in the two Applications folders, as install roots
/// (`<bundle>/Contents`).
pub fn app_bundles() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in [PathBuf::from("/Applications"), home().join("Applications")] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if name.ends_with(".app") && name.contains("antigravity") {
                let contents = e.path().join("Contents");
                if contents.is_dir() {
                    out.push(contents);
                }
            }
        }
    }
    out
}

/// The `.app` directory `path` lives in, if any.
pub fn bundle_of(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")))
        .map(Path::to_path_buf)
}

/// Whether `data` is a Mach-O image (thin 64-bit, thin 32-bit or universal).
pub fn is_macho(data: &[u8]) -> bool {
    matches!(
        data.get(..4),
        Some([0xcf, 0xfa, 0xed, 0xfe])
            | Some([0xce, 0xfa, 0xed, 0xfe])
            | Some([0xca, 0xfe, 0xba, 0xbe])
            | Some([0xca, 0xfe, 0xba, 0xbf])
    )
}

/// Signs `path` ad hoc, keeping the identifier it had. Without the hardened
/// runtime flag, so the vendor's runtime entitlements (`allow-jit`, measured on
/// the 2.29.0 language server) are not needed; restricted ones would make AMFI
/// kill an ad-hoc binary, which is why entitlements are not carried over.
pub fn resign(path: &Path) -> Result<(), String> {
    let run = |preserve: bool| {
        let mut cmd = Command::new("/usr/bin/codesign");
        cmd.args(["--force", "--sign", "-"]);
        if preserve {
            cmd.arg("--preserve-metadata=identifier");
        }
        cmd.arg(path).stdout(Stdio::null()).output()
    };
    match run(true) {
        Ok(o) if o.status.success() => return Ok(()),
        _ => {}
    }
    // A binary that was never signed has no identifier to preserve.
    match run(false) {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "codesign: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Err(format!("codesign не запустился: {e}")),
    }
}

/// Takes the quarantine flag off `path` (recursively for a directory) via
/// `removexattr(..., XATTR_NOFOLLOW)` so system attributes like
/// `com.apple.macl` / `provenance` are untouched.
pub fn strip_quarantine(path: &Path) {
    const XATTR_NOFOLLOW: libc::c_int = 0x0001;
    fn remove_one(p: &Path) {
        let Ok(c_path) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else {
            return;
        };
        let attr = c"com.apple.quarantine";
        // SAFETY: both pointers are NUL-terminated C strings; XATTR_NOFOLLOW avoids
        // following symlinks out of the bundle.
        unsafe {
            libc::removexattr(c_path.as_ptr(), attr.as_ptr(), XATTR_NOFOLLOW);
        }
    }
    remove_one(path);
    if path.is_dir() {
        let mut stack = vec![path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                remove_one(&p);
                if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                    stack.push(p);
                }
            }
        }
    }
}

/// External backup path in `~/Library/Application Support/AGUnlocker/patch-backups/`
/// so `.ag_backup` files are never written inside signed `.app` bundles.
pub fn backup_path(target: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    let canonical = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let digest = Sha256::digest(canonical.as_os_str().as_encoded_bytes());
    let name: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    application_support()
        .join("AGUnlocker")
        .join("patch-backups")
        .join(format!("{name}.ag_backup"))
}

/// Safely terminates processes matching `exact_path` (if `Some`) or any of
/// `name_patterns` (by executable path) using XNU `proc_listallpids` +
/// `proc_pidpath`, never killing the current process or any of its ancestors
/// (e.g. an IDE/terminal that launched the unlocker).
pub fn kill_processes(exact_path: Option<&Path>, name_patterns: &[&str]) {
    const PROC_PIDTBSDINFO: libc::c_int = 3;
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    #[repr(C)]
    struct ProcBsdInfo {
        pbi_flags: u32,
        pbi_status: u32,
        pbi_xstatus: u32,
        pbi_pid: u32,
        pbi_ppid: u32,
        _rest: [u8; 116],
    }

    extern "C" {
        fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    fn pid_path(pid: libc::c_int) -> Option<PathBuf> {
        let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
        let len = unsafe {
            proc_pidpath(
                pid,
                buf.as_mut_ptr().cast(),
                PROC_PIDPATHINFO_MAXSIZE as u32,
            )
        };
        if len <= 0 {
            return None;
        }
        buf.truncate(len as usize);
        Some(PathBuf::from(String::from_utf8_lossy(&buf).into_owned()))
    }

    fn parent_pid(pid: libc::c_int) -> Option<libc::c_int> {
        let mut info = std::mem::MaybeUninit::<ProcBsdInfo>::zeroed();
        let size = std::mem::size_of::<ProcBsdInfo>() as libc::c_int;
        let ret = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if ret < 20 {
            return None;
        }
        let info = unsafe { info.assume_init() };
        Some(info.pbi_ppid as libc::c_int)
    }

    let mut protected = std::collections::HashSet::new();
    let mut cur = unsafe { libc::getpid() };
    for _ in 0..64 {
        if cur <= 1 || !protected.insert(cur) {
            break;
        }
        let Some(ppid) = parent_pid(cur) else {
            break;
        };
        cur = ppid;
    }

    let needed = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return;
    }
    let mut pids = vec![0i32; (needed as usize) + 64];
    let bytes = unsafe {
        proc_listallpids(
            pids.as_mut_ptr().cast(),
            (pids.len() * std::mem::size_of::<i32>()) as libc::c_int,
        )
    };
    if bytes <= 0 {
        return;
    }
    let count = (bytes as usize) / std::mem::size_of::<i32>();
    let target_canon = exact_path.map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));

    let mut matched = Vec::new();
    for &pid in &pids[..count.min(pids.len())] {
        if pid <= 1 || protected.contains(&pid) {
            continue;
        }
        let Some(exe) = pid_path(pid) else {
            continue;
        };
        let is_match = if let Some(ref target) = target_canon {
            fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone()) == *target
        } else {
            let s = exe.to_string_lossy();
            name_patterns.iter().any(|pat| s.contains(pat))
        };
        if is_match {
            matched.push((pid, exe));
        }
    }

    for (pid, _) in &matched {
        unsafe {
            libc::kill(*pid, libc::SIGTERM);
        }
    }
    if matched.is_empty() {
        return;
    }
    std::thread::sleep(std::time::Duration::from_millis(600));
    for (pid, exe) in &matched {
        if pid_path(*pid).as_ref() == Some(exe) {
            unsafe {
                libc::kill(*pid, libc::SIGKILL);
            }
        }
    }
}

/// The hint for a write into a bundle that macOS refused. Since Ventura a
/// signed app's bundle is protected: only a process with «Управление
/// приложениями» (App Management) may change it, even when the files are the
/// user's own - and the error is a plain EPERM.
pub fn app_management_hint(path: &Path, err: &str) -> String {
    if bundle_of(path).is_some()
        && (err.contains("Operation not permitted") || err.contains("os error 1)"))
    {
        format!(
            "{err}. macOS не дал изменить приложение: Системные настройки → \
             Конфиденциальность и безопасность → Управление приложениями → \
             включите Терминал (или программу, из которой запущен разблокировщик), \
             затем повторите"
        )
    } else {
        err.to_string()
    }
}

// ---------------------------------------------------------------------------
// launchd
// ---------------------------------------------------------------------------

extern "C" {
    fn getuid() -> u32;
}

fn gui_domain() -> String {
    // SAFETY: getuid has no preconditions and cannot fail.
    format!("gui/{}", unsafe { getuid() })
}

fn launchctl(args: &[&str]) -> Option<std::process::Output> {
    Command::new("/bin/launchctl")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .ok()
}

pub fn agent_plist_path(label: &str) -> PathBuf {
    home()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{label}.plist"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A user agent's plist. `keep_alive` restarts it when it exits (a service);
/// without it the job runs once per login (the environment setter).
pub fn agent_plist(
    label: &str,
    args: &[String],
    env: &[(&str, String)],
    keep_alive: bool,
) -> String {
    let mut s = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n",
    );
    s.push_str(&format!(
        "  <key>Label</key>\n  <string>{}</string>\n",
        xml_escape(label)
    ));
    s.push_str("  <key>ProgramArguments</key>\n  <array>\n");
    for a in args {
        s.push_str(&format!("    <string>{}</string>\n", xml_escape(a)));
    }
    s.push_str("  </array>\n");
    if !env.is_empty() {
        s.push_str("  <key>EnvironmentVariables</key>\n  <dict>\n");
        for (k, v) in env {
            s.push_str(&format!(
                "    <key>{}</key>\n    <string>{}</string>\n",
                xml_escape(k),
                xml_escape(v)
            ));
        }
        s.push_str("  </dict>\n");
    }
    s.push_str("  <key>RunAtLoad</key>\n  <true/>\n");
    if keep_alive {
        s.push_str("  <key>KeepAlive</key>\n  <true/>\n");
        s.push_str("  <key>ThrottleInterval</key>\n  <integer>5</integer>\n");
    }
    s.push_str("</dict>\n</plist>\n");
    s
}

/// Whether launchd has the job loaded in this user's GUI domain.
pub fn agent_is_loaded(label: &str) -> bool {
    launchctl(&["print", &format!("{}/{label}", gui_domain())]).is_some_and(|o| o.status.success())
}

/// Whether the job's process is up right now.
pub fn agent_is_running(label: &str) -> bool {
    launchctl(&["print", &format!("{}/{label}", gui_domain())]).is_some_and(|o| {
        o.status.success() && String::from_utf8_lossy(&o.stdout).contains("state = running")
    })
}

/// Writes the plist and (re)loads the job. A job whose plist changed, or that
/// is not loaded, is booted out and bootstrapped again so launchd reads the
/// new file; one already loaded from the same file is left running.
pub fn agent_install(label: &str, plist: &str) -> Result<bool, String> {
    let path = agent_plist_path(label);
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("не создать {}: {e}", dir.display()))?;
    }
    let changed = fs::read_to_string(&path).map_or(true, |old| old != plist);
    if changed {
        fs::write(&path, plist).map_err(|e| format!("не записать {}: {e}", path.display()))?;
    }
    let loaded = agent_is_loaded(label);
    if changed && loaded {
        launchctl(&["bootout", &format!("{}/{label}", gui_domain())]);
    }
    if changed || !loaded {
        let p = path.display().to_string();
        let ok = launchctl(&["bootstrap", &gui_domain(), &p]).is_some_and(|o| o.status.success())
            // Older launchctl, or a session where bootstrap is refused.
            || launchctl(&["load", "-w", &p]).is_some_and(|o| o.status.success());
        if !ok && !agent_is_loaded(label) {
            return Err(format!("launchd не загрузил {label}"));
        }
    }
    Ok(changed)
}

/// Kills and restarts the job's process (it keeps its plist).
pub fn agent_restart(label: &str) -> bool {
    launchctl(&["kickstart", "-k", &format!("{}/{label}", gui_domain())])
        .is_some_and(|o| o.status.success())
}

/// Unloads the job and removes its plist. Quiet when there was none.
pub fn agent_remove(label: &str) {
    launchctl(&["bootout", &format!("{}/{label}", gui_domain())]);
    let _ = fs::remove_file(agent_plist_path(label));
}

pub fn agent_exists(label: &str) -> bool {
    agent_plist_path(label).exists()
}

// ---------------------------------------------------------------------------
// The launchd environment
// ---------------------------------------------------------------------------

/// A variable as launchd hands it to apps started from now on.
pub fn getenv(name: &str) -> Option<String> {
    let out = launchctl(&["getenv", name])?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}

pub fn setenv(name: &str, value: &str) -> bool {
    launchctl(&["setenv", name, value]).is_some_and(|o| o.status.success())
}

pub fn unsetenv(name: &str) -> bool {
    launchctl(&["unsetenv", name]).is_some_and(|o| o.status.success())
}

/// The value the login agent sets `name` to, read back from its plist.
pub fn persisted_env(name: &str) -> Option<String> {
    let text = fs::read_to_string(agent_plist_path(ENV_LABEL)).ok()?;
    let needle = format!("<string>{}</string>", xml_escape(name));
    let rest = &text[text.find(&needle)? + needle.len()..];
    let start = rest.find("<string>")? + "<string>".len();
    let end = rest[start..].find("</string>")? + start;
    let v = rest[start..end]
        .replace("&quot;", "\"")
        .replace("&gt;", ">")
        .replace("&lt;", "<")
        .replace("&amp;", "&");
    (!v.trim().is_empty()).then_some(v)
}

/// Sets `name` now and at every later login. Returns whether anything changed.
pub fn persist_env(name: &str, value: &str) -> Result<bool, String> {
    let plist = agent_plist(
        ENV_LABEL,
        &[
            "/bin/launchctl".to_string(),
            "setenv".to_string(),
            name.to_string(),
            value.to_string(),
        ],
        &[],
        false,
    );
    let changed = agent_install(ENV_LABEL, &plist)?;
    let live = getenv(name).as_deref() == Some(value);
    if !live && !setenv(name, value) {
        return Err(format!("launchctl setenv {name} не удался"));
    }
    Ok(changed || !live)
}

/// Takes `name` off now and drops the login agent. Returns whether either was there.
pub fn unpersist_env(name: &str) -> bool {
    let had_file = agent_exists(ENV_LABEL);
    if had_file {
        agent_remove(ENV_LABEL);
    }
    let had_live = getenv(name).is_some();
    if had_live {
        unsetenv(name);
    }
    had_file || had_live
}

/// The real binary behind a Homebrew cask command wrapper. Casks symlink
/// `agy` to `.homebrew-command-wrappers/agy`, a generated script around the
/// real Mach-O (`ENV="true" exec "/…/antigravity" "$@"`). The field
/// signatures live in the binary, so patching the script can only end in
/// «signature gone»; resolve the `exec` target instead. Mirrors the Linux
/// (`paid_linux_entries::native_cli`) and Windows (`paid_wsl::native_cli`)
/// resolvers that `binary_targets` already wires in.
pub fn native_cli(agy: PathBuf) -> PathBuf {
    exec_target_of(&agy).unwrap_or(agy)
}

/// The `exec` target of a Homebrew cask command wrapper, recognized only in
/// the one unambiguous shape Homebrew generates: a `#!` shebang followed by
/// exactly one non-comment statement line
/// `(VAR=value)* exec "<literal absolute target>" "$@"`. Anything else — a
/// function body, a line continuation, a heredoc, a dead branch, a second
/// statement, or a target carrying shell metacharacters — resolves to `None`
/// (the caller keeps the path it was given). Ambiguous scripts are discarded,
/// not guessed, so a mis-parse can never aim a patch at a stranger.
fn exec_target_of(path: &Path) -> Option<PathBuf> {
    // Читаем только начало файла: обёртка — скрипт, а не огромный Mach-O.
    let file = fs::File::open(path).ok()?;
    let mut head = Vec::new();
    if file.take(4096).read_to_end(&mut head).is_err() || !head.starts_with(b"#!") {
        return None;
    }

    // Точная минимальная форма: shebang + РОВНО одна не-коммент-строка-инструкция.
    // Вторая строка (тело функции, \-перенос, here-doc, мёртвая ветка, несколько
    // команд) делает форму неоднозначной — отбрасываем.
    let mut statement: Option<String> = None;
    for line in head.split(|b| *b == b'\n').skip(1) {
        // Битый UTF-8 не пропускаем, а отклоняем весь скрипт: иначе битая
        // строка спрятала бы `exec` в мёртвой ветке за невалидным байтом.
        let Ok(text) = String::from_utf8(line.to_vec()) else {
            return None;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            // Комментарий, заканчивающийся на `\`, в shell продлевается на
            // следующую строку — последующий `exec` «съедается» комментарием и
            // не исполняется. Чтобы не угадывать съеденные строки, отклоняем
            // весь скрипт.
            if trimmed.ends_with('\\') {
                return None;
            }
            continue;
        }
        if statement.is_some() {
            return None;
        }
        statement = Some(trimmed.to_string());
    }
    let statement = statement?;

    // Незакрытая кавычка в инструкции — shell посчитал бы строку синтаксически
    // некорректной (или продолжением), а не чистым лаунчером: отклоняем скрипт.
    if has_unterminated_quote(&statement) {
        return None;
    }

    // Единственная инструкция: (VAR=value)* exec <таргет> "$@" — exec встречается
    // один раз, перед ним только присваивания, за таргетом лишь passthrough «$@».
    let tokens = shell_tokens(&statement);
    let Some(pos) = tokens.iter().position(|t| t == "exec") else {
        return None;
    };
    if !tokens[..pos]
        .iter()
        .all(|t| t.split_once('=').is_some_and(|(k, _)| is_env_key(k)))
    {
        return None;
    }
    let after = &tokens[pos + 1..];
    if after.len() != 2 || after[1] != "$@" {
        return None;
    }
    let target = &after[0];
    // Таргет — литеральный абсолютный путь: любой shell-метасимвол ($, backtick,
    // brace, glob) раскрылся бы в другой путь, а не в этот файл.
    if !target.starts_with('/') || has_shell_metachar(target) {
        return None;
    }

    // Symlink-таргет канонизируем: патчер атомарно переименует поверх пути, так
    // что без канонализации заменился бы сам симлинк, а не его конечная цель.
    let raw = PathBuf::from(target);
    let candidate = if raw.is_symlink() {
        fs::canonicalize(&raw).ok()?
    } else {
        raw
    };
    if !candidate.is_file() {
        return None;
    }
    // Таргет должен нести бит исполняемости: неисполняемый Mach-O — не таргет
    // лаунчера, сохраняем данный путь вместо патча постороннего файла.
    let md = fs::metadata(&candidate).ok()?;
    if md.permissions().mode() & 0o111 == 0 {
        return None;
    }
    let mut magic = [0u8; 4];
    let mut f = fs::File::open(&candidate).ok()?;
    if f.read_exact(&mut magic).is_err() {
        return None;
    }
    if is_macho(&magic) {
        return Some(candidate);
    }
    None
}

/// Shell metacharacters that make a word expand (variable / command
/// substitution, brace, glob) instead of naming one literal file.
fn has_shell_metachar(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '$' | '`' | '{' | '}' | '*' | '?' | '[' | ']' | '\\' | ';' | '|' | '&' | '>' | '<'
                | '(' | ')'
        )
    })
}

/// True, если в строке осталась незакрытая кавычка (`"` или `'`): shell
/// посчитал бы такую строку синтаксической ошибкой либо продолжением, а не
/// чистым лаунчером. Логика кавычек зеркалит shell_tokens.
fn has_unterminated_quote(s: &str) -> bool {
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            None if c == '"' || c == '\'' => quote = Some(c),
            _ => {}
        }
    }
    quote.is_some()
}

/// Split one launcher line into words the way a shell would: quotes group,
/// so an `exec` target stays one word even when the path holds spaces (a
/// Homebrew Caskroom under a user dir, a CI `Test User` home, ...).
/// Ключ присваивания VAR=value: буква/подчёркивание, далее буквы/цифры/подчёркивание.
fn is_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn shell_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut has = false;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                has = true;
            }
            None if c.is_whitespace() => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            None => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod wrapper_tests {
    use super::*;

    #[test]
    fn native_cli_resolves_homebrew_cask_wrappers() {
        let dir = std::env::temp_dir().join(format!("ag-cask-wrapper-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".homebrew-command-wrappers")).unwrap();
        let real = dir.join("Caskroom-antigravity");
        fs::write(&real, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let wrapper = dir.join(".homebrew-command-wrappers").join("agy");
        fs::write(
            &wrapper,
            format!(
                "#!/bin/bash\nAGY_CLI_DISABLE_AUTO_UPDATE=\"true\" exec \"{}\"  \"$@\"\n",
                real.display()
            ),
        )
        .unwrap();
        assert_eq!(native_cli(wrapper.clone()), real);
        // A native binary is returned untouched…
        assert_eq!(native_cli(real.clone()), real);
        // …as is a script whose `exec` target is missing or not a Mach-O.
        let plain = dir.join("plain.sh");
        fs::write(&plain, "#!/bin/bash\necho hi\n").unwrap();
        assert_eq!(native_cli(plain.clone()), plain);
        let fake = dir.join("not-macho");
        fs::write(&fake, b"#!/bin/bash\n").unwrap();
        let w2 = dir.join("w2.sh");
        fs::write(&w2, format!("#!/bin/bash\nexec \"{}\"\n", fake.display())).unwrap();
        assert_eq!(native_cli(w2.clone()), w2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn commented_or_arg_exec_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-commented-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real");
        fs::write(&real, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();

        // Закомментированный exec и «exec» как аргумент другой команды — не лаунчер.
        let wrapper = dir.join("agy");
        fs::write(
            &wrapper,
            format!(
                "#!/bin/bash\n# exec \"{}\"\ngrep exec \"{}\"\n",
                real.display(),
                real.display()
            ),
        )
        .unwrap();
        assert_eq!(native_cli(wrapper.clone()), wrapper);

        // Форма Homebrew (VAR=value перед exec) резолвится.
        let w2 = dir.join("w2.sh");
        fs::write(
            &w2,
            format!(
                "#!/bin/bash\nAGY_CLI_DISABLE_AUTO_UPDATE=\"true\" exec \"{}\"  \"$@\"\n",
                real.display()
            ),
        )
        .unwrap();
        assert_eq!(native_cli(w2), real);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ambiguous_wrappers_fall_back() {
        let dir = std::env::temp_dir().join(format!("agy-ambiguous-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let macho = || [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat();
        let other = dir.join("other-macho");
        fs::write(&other, macho()).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
        let noexec = dir.join("noexec-macho");
        fs::write(&noexec, macho()).unwrap();
        fs::set_permissions(&noexec, fs::Permissions::from_mode(0o644)).unwrap();

        // Here-doc: «exec» внутри него — данные, а не команда — отбрасываем.
        let hd = dir.join("heredoc.sh");
        fs::write(
            &hd,
            format!("#!/bin/bash\ncat <<EOF\nexec \"{}\" \"$@\"\nEOF\n", other.display()),
        )
        .unwrap();
        assert_eq!(native_cli(hd.clone()), hd);

        // Мёртвая ветка: exec с отступом (вложен в блок) — не top-level лаунчер,
        // отбрасываем даже при валидном Mach-O-таргете.
        let db = dir.join("deadbranch.sh");
        fs::write(
            &db,
            format!(
                "#!/bin/bash\nif false; then\n  AGY=x exec \"{}\" \"$@\"\nfi\nAGY=y exec \"{}\" \"$@\"\n",
                other.display(),
                dir.join("real").display()
            ),
        )
        .unwrap();
        assert_eq!(native_cli(db.clone()), db);

        // Две top-level exec-строки — неоднозначно — отбрасываем.
        let two = dir.join("two-exec.sh");
        fs::write(
            &two,
            format!(
                "#!/bin/bash\nAGY=x exec \"{}\" \"$@\"\nAGY=y exec \"{}\" \"$@\"\n",
                other.display(),
                dir.join("real").display()
            ),
        )
        .unwrap();
        assert_eq!(native_cli(two.clone()), two);

        // Неисполняемый Mach-O-таргет — не таргет лаунчера — сохраняем путь.
        let w = dir.join("noexec-wrapper.sh");
        fs::write(
            &w,
            format!("#!/bin/bash\nAGY=x exec \"{}\" \"$@\"\n", noexec.display()),
        )
        .unwrap();
        assert_eq!(native_cli(w.clone()), w);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bare_exec_with_passthrough_resolves() {
        let dir = std::env::temp_dir().join(format!("agy-bare-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real");
        fs::write(&real, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        // «exec "<abs>" "$@"» без VAR=-префикса — всё ещё чистая форма Homebrew.
        let w = dir.join("bare.sh");
        fs::write(&w, format!("#!/bin/bash\nexec \"{}\" \"$@\"\n", real.display())).unwrap();
        assert_eq!(native_cli(w.clone()), real);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn column_zero_dead_branch_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-col0-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let macho = || [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat();
        let other = dir.join("other-macho");
        fs::write(&other, macho()).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();

        // exec at column 0 inside if/then/fi — control-flow guard must catch it.
        let w = dir.join("col0.sh");
        fs::write(
            &w,
            format!("#!/bin/bash\nif false; then\nexec \"{}\" \"$@\"\nfi\n", other.display()),
        )
        .unwrap();
        assert_eq!(native_cli(w.clone()), w);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn variable_expansion_target_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-var-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let macho = || [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat();
        let real = dir.join("real");
        fs::write(&real, macho()).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();

        // Target with $VAR — shell will expand it, literal path is not what runs.
        let w = dir.join("var.sh");
        fs::write(
            &w,
            format!("#!/bin/bash\nexec \"/tmp/$TARGET\" \"$@\"\n"),
        )
        .unwrap();
        assert_eq!(native_cli(w.clone()), w);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn function_body_exec_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-fnbody-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let other = dir.join("other-macho");
        fs::write(&other, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();

        // Тело объявленной функции (exec в колонке 0, без control-flow ключевых
        // слов) — три строки-инструкции, а не одна: отбрасываем. \-перенос разбивает
        // лаунчер на две строки — тот же механизм « больше одной инструкции».
        let w = dir.join("fnbody.sh");
        fs::write(
            &w,
            format!("#!/bin/bash\nf() {{\nexec \"{}\" \"$@\"\n}}\n", other.display()),
        )
        .unwrap();
        assert_eq!(native_cli(w.clone()), w);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn brace_glob_expansion_target_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-brace-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Brace/glob-таргет раскрылся бы shell'ом в другие пути — отбрасываем.
        let w = dir.join("brace.sh");
        fs::write(&w, "#!/bin/bash\nexec \"/tmp/{a,b}\" \"$@\"\n").unwrap();
        assert_eq!(native_cli(w.clone()), w);

        let g = dir.join("glob.sh");
        fs::write(&g, "#!/bin/bash\nexec \"/tmp/agy*\" \"$@\"\n").unwrap();
        assert_eq!(native_cli(g.clone()), g);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn symlinked_exec_target_resolves_to_real() {
        let dir = std::env::temp_dir().join(format!("agy-symlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real");
        fs::write(&real, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        // Симлинк к настоящему Mach-O: резолвер отдаёт патчеру настоящий путь,
        // а не саму ссылку (иначе атомарный rename заменил бы симлинк).
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let w = dir.join("wrapper.sh");
        fs::write(&w, format!("#!/bin/bash\nexec \"{}\" \"$@\"\n", link.display())).unwrap();
        assert_eq!(native_cli(w.clone()), fs::canonicalize(&real).unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn line_continuation_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-cont-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let other = dir.join("other-macho");
        fs::write(&other, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();

        // \-перенос разбивает лаунчер на две строки-инструкции — не минимальная форма.
        let w = dir.join("cont.sh");
        fs::write(
            &w,
            format!("#!/bin/bash\nexec \\\n\"{}\" \"$@\"\n", other.display()),
        )
        .unwrap();
        assert_eq!(native_cli(w.clone()), w);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn crlf_wrapper_resolves() {
        let dir = std::env::temp_dir().join(format!("agy-crlf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real");
        fs::write(&real, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();

        // CRLF: trim снимает \r, минимальная форма резолвится.
        let w = dir.join("crlf.sh");
        fs::write(&w, format!("#!/bin/bash\r\nexec \"{}\" \"$@\"\r\n", real.display())).unwrap();
        assert_eq!(native_cli(w.clone()), real);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn truncated_at_4096_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-trunc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real");
        fs::write(&real, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();

        // Огромный комментарий выталкивает exec за окно чтения 4096 байт:
        // лаунчер не попадает в head — скрипт откатывается.
        let w = dir.join("trunc.sh");
        let mut content = b"#!/bin/bash\n#".to_vec();
        content.extend(std::iter::repeat(b'#').take(5000));
        content.extend_from_slice(format!("\nexec \"{}\" \"$@\"\n", real.display()).as_bytes());
        fs::write(&w, content).unwrap();
        assert_eq!(native_cli(w.clone()), w);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn invalid_utf8_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-utf8-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let other = dir.join("other-macho");
        fs::write(&other, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();

        // Битый UTF-8 (0xff) в строке — не пропуск, а отказ всего скрипта:
        // иначе exec прячется в «мёртвой ветке» за невалидным байтом.
        let mut content = b"#!/bin/bash\nif false; then # \xff\n".to_vec();
        content.extend_from_slice(format!("exec \"{}\" \"$@\"\nfi\n", other.display()).as_bytes());
        let w = dir.join("utf8.sh");
        fs::write(&w, content).unwrap();
        assert_eq!(native_cli(w.clone()), w);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn shell_operator_target_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-op-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Shell-операторы (; | & >) внутри таргета — не часть литерального пути,
        // shell разбил бы / перенаправил: отбрасываем.
        for (name, body) in [
            ("semi", "#!/bin/bash\nexec \"/tmp/a;b\" \"$@\"\n"),
            ("pipe", "#!/bin/bash\nexec \"/tmp/a|b\" \"$@\"\n"),
            ("amp", "#!/bin/bash\nexec \"/tmp/a&b\" \"$@\"\n"),
            ("redir", "#!/bin/bash\nexec \"/tmp/a>b\" \"$@\"\n"),
        ] {
            let w = dir.join(format!("op-{name}.sh"));
            fs::write(&w, body).unwrap();
            assert_eq!(native_cli(w.clone()), w);
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn comment_continuation_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-cc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let other = dir.join("other-macho");
        fs::write(&other, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();

        // `# harmless \` продлевает комментарий на следующую строку: в bash
        // exec «съедается» комментарием и не исполняется. Комментарий на `\`
        // отклоняет весь скрипт.
        let w = dir.join("cc.sh");
        fs::write(
            &w,
            format!("#!/bin/bash\n# harmless \\\nexec \"{}\" \"$@\"\n", other.display()),
        )
        .unwrap();
        assert_eq!(native_cli(w.clone()), w);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unclosed_quote_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-uq-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real");
        fs::write(&real, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();

        // Незакрытая кавычка (`"$@` без закрывающей `"`): строка синтаксически
        // некорректна для shell — отклоняем скрипт.
        let w = dir.join("uq.sh");
        fs::write(&w, format!("#!/bin/bash\nexec \"{}\" \"$@\n", real.display())).unwrap();
        assert_eq!(native_cli(w.clone()), w);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn shell_operator_glued_to_existing_target_falls_back() {
        let dir = std::env::temp_dir().join(format!("agy-opglue-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Настоящий Mach-O по литеральному пути с `;` в имени + оператор без
        // кавычек: без фикса парсер взял бы `{dir}/real;` таргетом, а shell
        // исполнил бы `{dir}/real` (`;` — разделитель команд).
        let victim = dir.join("real;");
        fs::write(&victim, [&[0xcfu8, 0xfa, 0xed, 0xfe][..], &[0u8; 32][..]].concat()).unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o755)).unwrap();

        let w = dir.join("op.sh");
        fs::write(&w, format!("#!/bin/bash\nexec {} \"$@\"\n", victim.display())).unwrap();
        // `;` теперь метасимвол → таргет отклонён → фолбэк на путь обёртки.
        assert_eq!(native_cli(w.clone()), w);

        fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "loads a temporary LaunchAgent in a disposable macOS login session"]
    fn launch_agent_installs_restarts_and_unloads() {
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                agent_remove(&self.0);
            }
        }
        let label = format!("{LABEL_PREFIX}.test.{}", crate::paid::next_conn_id());
        assert!(!agent_exists(&label) && !agent_is_loaded(&label));
        let cleanup = Cleanup(label.clone());
        let plist = agent_plist(
            &label,
            &["/bin/sleep".into(), "90".into()],
            &[("AIU_TEST", "spaces & <xml>".into())],
            true,
        );
        assert!(agent_install(&label, &plist).unwrap());
        let running = || {
            for _ in 0..100 {
                if agent_is_running(&label) {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            false
        };
        assert!(running(), "RunAtLoad did not start the agent");
        assert!(!agent_install(&label, &plist).unwrap());
        assert!(agent_restart(&label));
        assert!(running(), "kickstart did not restart the agent");
        drop(cleanup);
        assert!(!agent_exists(&label) && !agent_is_loaded(&label));
    }

    #[test]
    fn macho_magics_are_recognised() {
        assert!(is_macho(&[0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0, 0, 1]));
        assert!(is_macho(&[0xca, 0xfe, 0xba, 0xbe]));
        assert!(!is_macho(b"\x7fELF"));
        assert!(!is_macho(b"MZ"));
    }

    #[test]
    fn a_plist_escapes_what_xml_would_choke_on() {
        let p = agent_plist(
            "com.agunlocker.x",
            &["/a b/c&d".into()],
            &[("K", "<v>".into())],
            true,
        );
        assert!(p.contains("<string>/a b/c&amp;d</string>"));
        assert!(p.contains("<string>&lt;v&gt;</string>"));
        assert!(p.contains("<key>KeepAlive</key>"));
    }

    #[test]
    fn the_bundle_of_a_language_server_is_its_app() {
        let p = Path::new("/Applications/Antigravity.app/Contents/Resources/bin/language_server");
        assert_eq!(
            bundle_of(p),
            Some(PathBuf::from("/Applications/Antigravity.app"))
        );
        assert_eq!(bundle_of(Path::new("/Users/x/.gemini/bin/agy")), None);
    }
}
