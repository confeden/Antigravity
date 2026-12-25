use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

/// All writers (window, relay and standalone watchdog) share one transaction.
/// A second watchdog must re-read the winner's patched file, not kill the LS
/// to commit an obsolete copy it read before the first writer finished.
#[cfg(windows)]
struct PatchLock(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl PatchLock {
    fn acquire(path: &Path) -> Result<Self, String> {
        use sha2::{Digest, Sha256};
        use windows_sys::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
        let absolute = fs::canonicalize(path).map_err(|e| e.to_string())?;
        let id = hex::encode(Sha256::digest(
            absolute.to_string_lossy().to_lowercase().as_bytes(),
        ));
        let name: Vec<_> = format!("Global\\AGUnlocker.Patch.{id}")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let waited = unsafe { WaitForSingleObject(handle, 15_000) };
        if waited == 0 || waited == 0x80 {
            return Ok(Self(handle));
        }
        let error = if waited == 258 {
            "another patch writer is still busy".into()
        } else {
            std::io::Error::last_os_error().to_string()
        };
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(handle);
        }
        Err(error)
    }
}

#[cfg(windows)]
impl Drop for PatchLock {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::System::Threading::ReleaseMutex(self.0);
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

// Two edits are made to the native binaries, both same-length renames of a
// string literal. Same length means offsets, relocations and the PE layout are
// untouched, and the revert is byte-exact.
//
// 1. The protobuf field name `ineligible` (and `ineligible_tiers`) becomes a
//    same-length nonsense word. Both the descriptor and the matching Go struct
//    tag are rewritten, so they stay consistent; the JSON the client receives no
//    longer carries the field it gates on. This one is the patch - without it
//    nothing works, so a build where it does not match is a failure.
//
// 2. The environment variable the language server reads its proxy from is
//    renamed to a private name (`PROXY_VAR_*` below). This one is additive: a
//    build where it does not match still unlocks, it just has no local-proxy
//    route, so it is counted and reported, never fatal.
//
// The literals live inside obfstr! blocks so they don't show up as plain
// strings in this binary.

fn replace_all(data: &mut [u8], from: &[u8], to: &[u8]) -> usize {
    debug_assert_eq!(from.len(), to.len());
    if data.len() < from.len() {
        return 0;
    }
    let mut count = 0;
    let mut i = 0;
    while i + from.len() <= data.len() {
        if &data[i..i + from.len()] == from {
            data[i..i + to.len()].copy_from_slice(to);
            count += 1;
            i += from.len();
        } else {
            i += 1;
        }
    }
    count
}

fn count_occurrences(data: &[u8], needle: &[u8]) -> usize {
    if data.len() < needle.len() {
        return 0;
    }
    (0..=data.len() - needle.len())
        .filter(|&i| &data[i..i + needle.len()] == needle)
        .count()
}

fn is_locked_write_error(e: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        matches!(e.raw_os_error(), Some(5 | 32 | 33))
    }
    #[cfg(not(windows))]
    {
        let _ = e;
        false
    }
}

/// Writes the binary back atomically: a sibling temp on the same directory, then
/// a rename over the target. A crash or power loss mid-write leaves either the
/// old binary or the new one, never a truncated 135 MB executable that would fail
/// to launch. A running executable is locked on Windows, so the owning process is
/// killed and the write retried only if the first attempt actually fails.
fn write_binary(bin_path: &Path, data: &[u8]) -> Result<(), String> {
    let res = match write_atomic(bin_path, data) {
        Ok(()) => Ok(()),
        Err(e) if is_locked_write_error(&e) => {
            kill_holder(bin_path);
            thread::sleep(Duration::from_millis(500));
            write_atomic(bin_path, data).map_err(|e| e.to_string())
        }
        Err(e) => Err(e.to_string()),
    };
    #[cfg(windows)]
    let res = match res {
        Ok(()) => {
            if crate::paid_wsl::is_wsl_path(bin_path) {
                crate::paid_wsl::ensure_executable(bin_path)
            } else {
                Ok(())
            }
        }
        Err(e) => Err(e),
    };
    // macOS: a bundle changed under a quarantine flag is "damaged" to
    // Gatekeeper on its first launch, so the flag goes with the patch; a
    // refused write into a bundle says which switch macOS wants.
    #[cfg(target_os = "macos")]
    let res = match res {
        Ok(()) => {
            if let Some(app) = crate::macos::bundle_of(bin_path) {
                crate::macos::strip_quarantine(&app);
            }
            Ok(())
        }
        Err(e) => Err(crate::macos::app_management_hint(bin_path, &e)),
    };
    res
}

/// Zero-I/O probe for whether a Windows process currently holds the image open.
#[cfg(windows)]
pub(crate) fn is_image_locked(path: &Path) -> bool {
    match fs::OpenOptions::new().write(true).open(path) {
        Ok(_) => false,
        Err(e) => matches!(e.raw_os_error(), Some(5 | 32 | 33)),
    }
}

/// Kills whatever process holds `bin_path` open so the write can be retried.
/// Windows locks a running image; Linux does not (a rename-over succeeds while
/// the old inode keeps running), so this is a belt-and-braces retry helper there.
#[cfg(target_os = "windows")]
pub fn kill_holder(bin_path: &Path) {
    let file_name = bin_path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let mut cmd = Command::new("taskkill");
    cmd.args(["/F", "/IM", &file_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::utils::no_window(&mut cmd).output().ok();
}

#[cfg(target_os = "macos")]
pub fn kill_holder(bin_path: &Path) {
    crate::macos::kill_processes(Some(bin_path), &[]);
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
pub fn kill_holder(bin_path: &Path) {
    let name = bin_path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    if !name.is_empty() {
        Command::new("pkill")
            .args(["-f", &name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok();
    }
}

/// The Antigravity app that owns a language server: the first directory above
/// `target` (at most six levels) holding the Desktop or IDE executable. `None`
/// for a CLI `agy` and anything else with no app around it.
///
/// Killing the server alone does not release the file for long: the app starts
/// it again within two seconds, the new process takes the lock, and after three
/// such restarts it stops trying and is left open with no server at all (seen
/// 2026-11-11 on the 2.31.1 update, G92). Closing the app is what makes the
/// release stick.
pub fn owner_app(target: &Path) -> Option<PathBuf> {
    const APPS: [&str; 2] = ["Antigravity.exe", "Antigravity IDE.exe"];
    target
        .ancestors()
        .skip(1)
        .take(6)
        .find_map(|dir| APPS.iter().map(|n| dir.join(n)).find(|p| p.is_file()))
}

/// Closes the app and everything it started. Windows only; elsewhere the
/// server kill is all there is.
#[cfg(target_os = "windows")]
pub fn quit_app(app: &Path) {
    let name = app
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let mut cmd = Command::new("taskkill");
    cmd.args(["/F", "/T", "/IM", &name])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::utils::no_window(&mut cmd).output().ok();
}

#[cfg(not(target_os = "windows"))]
pub fn quit_app(_app: &Path) {}

/// True when this process runs in Windows session 0 - the non-interactive one
/// the S4U tasks (watchdog, relay) live in. Anything started from there has no
/// desktop to draw on.
#[cfg(target_os = "windows")]
fn in_service_session() -> bool {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    let mut sid: u32 = u32::MAX;
    // SAFETY: plain out-parameter call with a valid pointer.
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
    ok != 0 && sid == 0
}

/// Splits a Windows command line following `CommandLineToArgvW` quoting rules.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn split_windows_args(cmdline: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut in_arg = false;
    let mut chars = cmdline.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let mut slashes = 1usize;
            while chars.peek() == Some(&'\\') {
                chars.next();
                slashes += 1;
            }
            if chars.peek() == Some(&'"') {
                chars.next();
                for _ in 0..(slashes / 2) {
                    current.push('\\');
                }
                if slashes % 2 == 1 {
                    current.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
            } else {
                for _ in 0..slashes {
                    current.push('\\');
                }
            }
            in_arg = true;
            continue;
        }
        if c == '"' {
            in_quotes = !in_quotes;
            in_arg = true;
            continue;
        }
        if !in_quotes && c.is_whitespace() {
            if in_arg {
                args.push(std::mem::take(&mut current));
                in_arg = false;
            }
            continue;
        }
        current.push(c);
        in_arg = true;
    }
    if in_arg {
        args.push(current);
    }
    args
}

/// Returns true when `args` (excluding `argv[0]`) look like a Chromium/Electron
/// child process or Node worker rather than the main GUI window.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_child_process_args(args: &[String]) -> bool {
    args.iter().any(|arg| {
        let lower = arg.to_ascii_lowercase();
        lower == "--type"
            || lower.starts_with("--type=")
            || lower == "--ms-enable-electron-run-as-node"
            || lower.starts_with("--import=")
            || lower.starts_with("--inspect-port=")
            || lower.starts_with("--crashpad-handler")
            || lower.starts_with("--utility-sub-type=")
            || lower.starts_with("--service-sandbox-type=")
            || lower.ends_with("bootstrap-fork.js")
            || lower.ends_with("main.mjs")
    })
}

/// Keeps only safe, persistent user launch flags from `args` (excluding `argv[0]`).
/// Proxy overrides, deep links, one-shot updater flags, positional paths, and
/// internal Electron flags are intentionally dropped.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn filter_relaunch_args(args: &[String]) -> Vec<String> {
    const BOOL_FLAGS: &[&str] = &[
        "--remote-debugging-pipe",
        "--disable-gpu",
        "--disable-gpu-sandbox",
        "--disable-gpu-compositing",
        "--disable-software-rasterizer",
        "--in-process-gpu",
        "--disable-extensions",
        "--no-sandbox",
    ];
    const VALUE_FLAGS: &[&str] = &[
        "--remote-debugging-port",
        "--remote-debugging-address",
        "--remote-allow-origins",
        "--user-data-dir",
        "--extensions-dir",
        "--profile",
        "--profile-directory",
        "--use-gl",
        "--use-angle",
        "--force-device-scale-factor",
        "--high-dpi-support",
        "--enable-features",
        "--disable-features",
        "--locale",
        "--log",
    ];

    let has_ctrl = |s: &str| s.chars().any(|c| matches!(c, '\r' | '\n' | '\0'));
    let valid_value = |flag: &str, val: &str| {
        if val.is_empty() || has_ctrl(val) {
            return false;
        }
        if flag == "--remote-debugging-port" {
            return val.parse::<u16>().is_ok_and(|p| p > 0);
        }
        true
    };

    let mut out = Vec::new();
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        if has_ctrl(arg) {
            continue;
        }
        let lower = arg.to_ascii_lowercase();
        if BOOL_FLAGS.contains(&lower.as_str()) {
            out.push(arg.clone());
            continue;
        }
        if let Some((flag, val)) = lower.split_once('=') {
            if VALUE_FLAGS.contains(&flag) && valid_value(flag, val) {
                out.push(arg.clone());
            }
            continue;
        }
        if VALUE_FLAGS.contains(&lower.as_str()) {
            if let Some(next) = iter.peek() {
                if !next.starts_with('-') && valid_value(&lower, next) {
                    let val = iter.next().unwrap();
                    out.push(arg.clone());
                    out.push(val.clone());
                }
            }
        }
    }
    out
}

/// Quotes a single argument using Microsoft C runtime / `CommandLineToArgvW` rules.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn format_windows_args(args: &[String]) -> String {
    args.iter()
        .map(|arg| quote_windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(target_os = "windows")]
fn normalize_win_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    let stripped = match raw.strip_prefix(r"\\?\") {
        Some(rest) if !rest.to_ascii_lowercase().starts_with(r"unc\") => rest,
        _ => raw.as_str(),
    };
    stripped.to_ascii_lowercase()
}

#[cfg(target_os = "windows")]
fn process_cmdline_query(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: windows_sys::Win32::Foundation::HANDLE,
            process_information_class: u32,
            process_information: *mut std::ffi::c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;

    let mut buf = vec![0u8; 4096];
    let mut ret_len = 0u32;
    let mut status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            buf.len() as u32,
            &mut ret_len,
        )
    };
    if (status == STATUS_INFO_LENGTH_MISMATCH || status == STATUS_BUFFER_TOO_SMALL)
        && (ret_len as usize) > buf.len()
        && ret_len <= 128 * 1024
    {
        buf.resize(ret_len as usize, 0);
        status = unsafe {
            NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                buf.len() as u32,
                &mut ret_len,
            )
        };
    }
    if status != 0 || buf.len() < std::mem::size_of::<UnicodeString>() {
        return None;
    }
    let us = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const UnicodeString) };
    let base = buf.as_ptr() as usize;
    let offset = (us.buffer as usize).checked_sub(base)?;
    let byte_len = us.length as usize;
    let slice = buf.get(offset..offset.checked_add(byte_len)?)?;
    let wide: Vec<u16> = slice
        .chunks_exact(2)
        .map(|c| u16::from_ne_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&wide))
}

/// Captures safe, persistent launch flags from the oldest running root process
/// matching `app`. Returns an empty list if none is running or querying fails.
#[cfg(target_os = "windows")]
pub fn capture_launch_args(app: &Path) -> Vec<String> {
    use std::collections::HashSet;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    let Some(target_name) = app.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase())
    else {
        return Vec::new();
    };
    let target_norm = normalize_win_path(app);
    let own_pid = std::process::id();

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let snap = OwnedHandle(snap);

    let mut matching = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap.0, &mut entry) } != 0 {
        loop {
            let pid = entry.th32ProcessID;
            let parent_pid = entry.th32ParentProcessID;
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
            if pid != 0 && pid != own_pid && name == target_name {
                let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if !handle.is_null() {
                    let handle = OwnedHandle(handle);
                    let mut path_buf = [0u16; 1024];
                    let mut path_len = path_buf.len() as u32;
                    let ok = unsafe {
                        QueryFullProcessImageNameW(
                            handle.0,
                            0,
                            path_buf.as_mut_ptr(),
                            &mut path_len,
                        )
                    } != 0;
                    if ok {
                        let image_path = PathBuf::from(std::ffi::OsString::from_wide(
                            &path_buf[..path_len as usize],
                        ));
                        if normalize_win_path(&image_path) == target_norm {
                            let cmdline = process_cmdline_query(handle.0);
                            let mut created = FILETIME {
                                dwLowDateTime: 0,
                                dwHighDateTime: 0,
                            };
                            let mut dummy = created;
                            let created_ticks = if unsafe {
                                GetProcessTimes(
                                    handle.0,
                                    &mut created,
                                    &mut dummy,
                                    &mut dummy,
                                    &mut dummy,
                                )
                            } != 0
                            {
                                ((created.dwHighDateTime as u64) << 32)
                                    | (created.dwLowDateTime as u64)
                            } else {
                                u64::MAX
                            };
                            matching.push((pid, parent_pid, created_ticks, cmdline));
                        }
                    }
                }
            }
            if unsafe { Process32NextW(snap.0, &mut entry) } == 0 {
                break;
            }
        }
    }

    let same_exe_pids: HashSet<u32> = matching.iter().map(|(pid, _, _, _)| *pid).collect();
    matching
        .into_iter()
        .filter_map(|(pid, parent_pid, created_ticks, cmdline)| {
            if same_exe_pids.contains(&parent_pid) {
                return None;
            }
            let raw = cmdline?;
            let parsed = split_windows_args(&raw);
            let tail = parsed.get(1..)?;
            if is_child_process_args(tail) {
                return None;
            }
            Some((created_ticks, pid, filter_relaunch_args(tail)))
        })
        .min_by_key(|(created_ticks, pid, _)| (*created_ticks, *pid))
        .map(|(_, _, args)| args)
        .unwrap_or_default()
}

#[cfg(not(target_os = "windows"))]
pub fn capture_launch_args(_app: &Path) -> Vec<String> {
    Vec::new()
}

/// Starts the app in the user's own session through a one-shot Interactive
/// scheduled task (no password, no SeTcb privilege needed; the user must be
/// signed in, which they are when there is something to reopen). Succeeds only
/// when the app's process is seen in a session other than 0.
#[cfg(target_os = "windows")]
fn launch_in_user_session(app: &Path, args: &[String]) -> std::io::Result<()> {
    let q = |p: &Path| p.to_string_lossy().replace('\'', "''");
    let stem = app
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .replace('\'', "''");
    let arg_part = if args.is_empty() {
        String::new()
    } else {
        format!(" -Argument '{}'", format_windows_args(args).replace('\'', "''"))
    };
    let script = format!(
        "$ErrorActionPreference='Stop'; $n='AG Unlocker Reopen'; \
         $a=New-ScheduledTaskAction -Execute '{exe}'{arg_part} -WorkingDirectory '{dir}'; \
         $p=New-ScheduledTaskPrincipal -UserId \"$env:USERDOMAIN\\$env:USERNAME\" \
              -LogonType Interactive -RunLevel Limited; \
         $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries \
              -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew \
              -ExecutionTimeLimit ([TimeSpan]::Zero); \
         Register-ScheduledTask -TaskName $n -Action $a -Principal $p -Settings $s \
              -Description 'AI Unlocker: reopen the app in the user session' \
              -Force | Out-Null; \
         Start-ScheduledTask -TaskName $n; \
         for ($i=0; $i -lt 20; $i++) {{ \
           if (Get-Process -Name '{stem}' -ErrorAction SilentlyContinue \
                 | Where-Object {{ $_.SessionId -ne 0 }}) {{ exit 0 }}; \
           Start-Sleep -Milliseconds 500 }}; \
         [Console]::Error.WriteLine('process not seen in a user session'); exit 1",
        exe = q(app),
        arg_part = arg_part,
        dir = q(app.parent().unwrap_or(Path::new("."))),
        stem = stem,
    );
    let out = crate::utils::powershell_within(&script, std::time::Duration::from_secs(45))
        .ok_or_else(|| std::io::Error::other("powershell did not answer"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ))
    }
}

/// Starts the app again with the given safe arguments, detached from whoever asks.
///
/// From session 0 (the watchdog is an S4U task) a plain spawn starts the app on
/// no desktop: no window, yet it holds Electron's single-instance lock, so every
/// later launch by the user is silently forwarded to it and nothing appears
/// (G96, seen after the 2.32.1 update). There the app is started through the
/// user's own session instead, and never by a plain spawn.
#[cfg(target_os = "windows")]
pub fn launch_app_with_args(app: &Path, args: &[String]) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    // Keep the client at user integrity even when the patch window is elevated.
    // Otherwise its orphaned sidecars cannot be reaped by the Limited agent.
    if in_service_session() || crate::utils::is_admin() {
        return launch_in_user_session(app, args);
    }
    let mut cmd = Command::new(app);
    cmd.args(args)
        .current_dir(app.parent().unwrap_or(Path::new(".")))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    crate::launch_guard::configure_launch_proxy_env(&mut cmd);
    cmd.spawn().map(|_| ())
}

#[cfg(not(target_os = "windows"))]
pub fn launch_app_with_args(_app: &Path, _args: &[String]) -> std::io::Result<()> {
    Ok(())
}

/// Starts the app again, detached from whoever asks (the watchdog's task).
#[allow(dead_code)]
pub fn launch_app(app: &Path) -> std::io::Result<()> {
    launch_app_with_args(app, &[])
}

/// Where a patched copy of `target` is written before it is renamed over it.
pub(crate) fn temp_path(target: &Path) -> PathBuf {
    let mut tmp = target.as_os_str().to_os_string();
    tmp.push(format!(".{}{}", std::process::id(), TEMP_SUFFIX));
    PathBuf::from(tmp)
}

/// The tail every patch temp carries, so a directory scan can tell one from the
/// file it is a copy of.
pub(crate) const TEMP_SUFFIX: &str = ".agtmp";

/// Removes the patch temps a writer killed mid-write left beside `target` -
/// `<target>.<pid>.agtmp`, and the single `<target>.agtmp` builds before D27
/// used. A shared name was overwritten by the next write; one per process is
/// not, and the relay is `taskkill`ed on every upgrade, possibly mid-patch.
///
/// Only temps older than any write takes: a younger one may be another
/// patcher's, being written this second.
pub(crate) fn sweep_stale_temps(target: &Path) {
    const STALE: Duration = Duration::from_secs(10 * 60);
    let (Some(dir), Some(name)) = (target.parent(), target.file_name().and_then(|n| n.to_str()))
    else {
        return;
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let prefix = format!("{}.", name);
    for entry in entries.flatten() {
        let file = entry.file_name();
        let Some(file) = file.to_str() else { continue };
        if !(file.starts_with(&prefix) && file.ends_with(TEMP_SUFFIX)) {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > STALE);
        if stale {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Temp-on-same-dir + rename. The temp sits beside the target so the rename is a
/// same-volume move (atomic), not a cross-volume copy.
///
/// The temp is named per process. Up to three patchers can meet on one file -
/// the relay's watchdog thread, the standalone watchdog task and the window's
/// auto-patch (D27) - and with one shared name a second writer truncating the
/// temp while the first renamed it over the target could leave a torn 150 MB
/// binary in place. Separate temps make every rename a whole file.
pub(crate) fn write_atomic(bin_path: &Path, data: &[u8]) -> std::io::Result<()> {
    sweep_stale_temps(bin_path);
    let tmp = temp_path(bin_path);
    if let Err(e) = fs::write(&tmp, data) {
        // A full disk leaves a partial 150 MB copy; nothing else would remove it.
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // On Unix a fresh temp file is created 0644, and renaming it over the language
    // server would strip the execute bit - a non-executable binary the app then
    // cannot launch. Copy the original's mode onto the temp before the rename so
    // the patched file stays exactly as runnable as the one it replaces. No-op on
    // Windows, where executability is not a file-mode bit.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(bin_path)
            .map(|m| m.permissions().mode())
            .unwrap_or(0o755);
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    }
    // macOS: the edited Mach-O no longer matches its signature and Apple
    // Silicon would kill it at exec. The temp is re-signed before the rename,
    // so the name never points at a binary the kernel refuses (S80). The
    // rename also gives it a fresh vnode - an in-place write would keep the
    // kernel's cached signature of the old one.
    #[cfg(target_os = "macos")]
    if crate::macos::is_macho(data) {
        if let Err(e) = crate::macos::resign(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(std::io::Error::other(e));
        }
        crate::macos::strip_quarantine(&tmp);
    }
    match fs::rename(&tmp, bin_path) {
        Ok(()) => {
            invalidate_inspect_cache(bin_path);
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// The field name rewrites stored in obfuscated literals.
pub(crate) fn field_signatures() -> ([u8; 10], [u8; 10]) {
    obfstr::obfstr! {
        let from = "ineligible";
        let to = "inexigible";
    }
    let mut f = [0u8; 10];
    let mut t = [0u8; 10];
    f.copy_from_slice(from.as_bytes());
    t.copy_from_slice(to.as_bytes());
    (f, t)
}

/// The original proxy variable name stored in an obfuscated literal.
pub(crate) fn proxy_var_original() -> [u8; 11] {
    obfstr::obfstr! {
        let proxy_from = "https_proxy";
    }
    let mut p = [0u8; 11];
    p.copy_from_slice(proxy_from.as_bytes());
    p
}

fn rewrite(bin_path: &Path, from: &[u8], to: &[u8]) -> Result<usize, String> {
    #[cfg(windows)]
    let _transaction = PatchLock::acquire(bin_path)?;
    let mut data = fs::read(bin_path).map_err(|e| e.to_string())?;
    let replaced = replace_all(&mut data, from, to);
    if replaced == 0 {
        // Nothing to do - report whether the target state is already in place.
        return if count_occurrences(&data, to) > 0 {
            Ok(0)
        } else {
            Err("Сигнатура не найдена".to_string())
        };
    }
    write_binary(bin_path, &data)?;
    Ok(replaced)
}

/// What each patch target of an install is, for the line that says a build is
/// not known: its kind (ELF / script / PE / other), size, and where a symlink
/// really points. A report of "не знакома" without this cannot tell a changed
/// binary from a launcher stub or a symlink to the real file elsewhere.
pub fn describe_targets(inst: &Path) -> String {
    let mut parts = Vec::new();
    for bin in binary_targets(inst) {
        let Ok(meta) = fs::symlink_metadata(&bin) else {
            continue;
        };
        let mut head = [0u8; 4];
        let n = fs::File::open(&bin)
            .and_then(|mut f| std::io::Read::read(&mut f, &mut head))
            .unwrap_or(0);
        let kind = match &head[..n] {
            [0x7f, b'E', b'L', b'F'] => "ELF",
            [b'#', b'!', ..] => "скрипт",
            [b'M', b'Z', ..] => "PE",
            [0xcf | 0xca, 0xfa | 0xfe, ..] => "Mach-O",
            _ => "другое",
        };
        let name = bin.file_name().unwrap_or_default().to_string_lossy();
        let link = if meta.file_type().is_symlink() {
            match fs::canonicalize(&bin) {
                Ok(t) => format!(
                    ", ссылка → {}",
                    crate::utils::mask_path(&t.display().to_string())
                ),
                Err(_) => ", битая ссылка".to_string(),
            }
        } else {
            String::new()
        };
        let size = fs::metadata(&bin).map(|m| m.len()).unwrap_or(0);
        parts.push(format!("{name}: {kind}, {} КБ{link}", size / 1024));
    }
    parts.join("; ")
}

pub fn patch_binary(_inst: &Path, bin_path: &Path) -> Result<usize, String> {
    let (old_bytes, new_bytes) = field_signatures();
    rewrite(bin_path, &old_bytes, &new_bytes)
}

pub fn unpatch_binary(bin_path: &Path) -> Result<usize, String> {
    let (old_bytes, new_bytes) = field_signatures();
    rewrite(bin_path, &new_bytes, &old_bytes)
}

/// The name the patched language server reads its proxy URL from, in place of
/// the standard lower-case `https_proxy`.
///
/// **Why this exists.** The local gate proxy is only useful if the language
/// server points at it, and the only channel a Go program offers is a proxy
/// variable in its environment. Nothing spawns the server for us - the IDE and
/// the Desktop shell do - so up to `2.11.0_4` the tool wrote `HTTPS_PROXY` into
/// the *user* environment, and every program on the machine that honours it
/// went through `127.0.0.1:53129` as well: shells, git, npm, package managers.
/// That breadth is what D14 accepted as a cost and what the owner rejected on
/// 2026-09-07 ("мешает в системе"). It is also what made a dead listener a
/// machine-wide outage (G20, G31) rather than an Antigravity one.
///
/// **Why a rename is the whole fix.** `golang.org/x/net/http/httpproxy` reads
/// `getEnvAny("HTTPS_PROXY", "https_proxy")` - two literals, both present in the
/// binary, and the language server carries a second copy of the pair in its own
/// code. Renaming the **lower-case** one hands this tool a channel that nothing
/// else on the machine reads. Windows environment lookups are case-insensitive
/// (`GetEnvironmentVariable`), so the upper-case literal still answers for either
/// spelling and a user's own `HTTPS_PROXY` keeps working untouched.
///
/// **Measured, not assumed** (`tools/proxyvar_probe.py`, 2026-09-07, LS 1.11.0).
/// The server logs the proxy it dialled per request, so all five runs are read
/// off `cloudcode-pa.googleapis.com` itself rather than off whichever telemetry
/// client happened to fire first:
///
/// | binary  | variables set              | gate host went via |
/// |---------|----------------------------|--------------------|
/// | stock   | `HTTPS_PROXY`              | that proxy         |
/// | stock   | `AG_LS_PROXY`              | direct - inert     |
/// | patched | `AG_LS_PROXY`              | **ours**           |
/// | patched | `HTTPS_PROXY`              | theirs - unbroken  |
/// | patched | both                       | **ours**           |
///
/// The last row corrects the reasoning this was built on. The order in
/// `getEnvAny` suggested `HTTPS_PROXY` would win when both are set; it does not,
/// because the copy that actually resolves the gate client's proxy consults the
/// lower-case name first. So the rename does not merely add a channel, it takes
/// **precedence** over a proxy the user set. That makes `foreign_proxy` load
/// bearing rather than cosmetic: `reconcile_gate_proxy` and `ensure_proxy_env`
/// must remove ours whenever one of theirs appears, and both do.
///
/// On Linux, where the environment is case-sensitive, a user who sets *only* the
/// lower-case `https_proxy` loses it inside the language server. That is the one
/// accepted regression.
///
/// Same length as the name it replaces, so this is the same class of edit as the
/// eligibility rename: no relocation moves, no size change, byte-exact revert.
pub const PROXY_VAR_NEW: &str = "AG_LS_PROXY";

mod plugin_proxy_patch {
    const PE_MACHINE_AMD64: u16 = 0x8664;
    const PE_MACHINE_ARM64: u16 = 0xaa64;
    const PE32_PLUS_MAGIC: u16 = 0x020b;
    const GOPCLNTAB_MAGIC: [u8; 8] = [0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08];
    const GOPCLNTAB_MAGIC_ARM64: [u8; 8] = [0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x04, 0x08];
    const PROXY_STUB_LEN: usize = 27;
    const AX_PROXY_STUB_LEN: usize = 24;
    const LEGACY_PROXY_STUB_LEN: usize = 24;
    const DIAL_STUB_LEN: usize = 70;
    const ARM64_PROXY_STUB_LEN: usize = 24;
    const ARM64_DIAL_STUB_LEN: usize = 88;
    const DEFAULT_TRANSPORT_PROXY_OFF: u32 = 0x80;
    // Candidate ModRM base registers for `*Proxy` in `proxy.New` (`rcx`, `rdx`, `rbx`, `rsi`, `rdi`).
    const PROXY_REGS: [u8; 5] = [6, 7, 3, 1, 2];
    const AX_RET_SEQ: [u8; 6] = [0x31, 0xdb, 0x31, 0xc9, 0xc9, 0xc3];

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum PeArch {
        Amd64,
        Arm64,
    }

    #[derive(Clone, Copy)]
    struct Section {
        virtual_size: u32,
        virtual_address: u32,
        raw_size: u32,
        raw_ptr: u32,
    }

    struct ProxyNewLayout {
        fn_fo: usize,
        fn_size: usize,
        fn_va: u64,
        funcval_va: u64,
        proxy_field_off: u32,
        cave: Option<(usize, u64)>,
    }

    struct SafeDialLayout {
        fn_fo: usize,
        fn_size: usize,
        fn_va: u64,
        is_blocked_ip_va: u64,
        parse_addr_port_va: u64,
        cave_fo: usize,
        cave_va: u64,
        slack_len: usize,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) enum PartStatus {
        Patched,
        Already,
        NotApplicable,
        Failed(&'static str),
    }

    impl std::fmt::Display for PartStatus {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Patched => f.write_str("patched"),
                Self::Already => f.write_str("already"),
                Self::NotApplicable => f.write_str("n/a"),
                Self::Failed(reason) => write!(f, "failed({reason})"),
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(crate) struct Diag {
        pub(crate) arch: &'static str,
        pub(crate) slack_len: usize,
        pub(crate) proxy_new: PartStatus,
        pub(crate) safe_dial: PartStatus,
    }

    struct TargetLayouts {
        arch: PeArch,
        slack_len: usize,
        proxy_new: Option<ProxyNewLayout>,
        proxy_err: Option<&'static str>,
        safe_dial: Option<SafeDialLayout>,
        dial_err: Option<&'static str>,
    }

    fn read_u16(data: &[u8], off: usize) -> Option<u16> {
        let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(u16::from_le_bytes(bytes))
    }

    fn read_u32(data: &[u8], off: usize) -> Option<u32> {
        let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    fn read_i32(data: &[u8], off: usize) -> Option<i32> {
        let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(i32::from_le_bytes(bytes))
    }

    fn read_u64(data: &[u8], off: usize) -> Option<u64> {
        let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    fn find_pe64_sections(data: &[u8]) -> Option<(PeArch, u64, Section, Section)> {
        if !data.starts_with(b"MZ") {
            return None;
        }
        let pe_off = read_u32(data, 0x3c)? as usize;
        if data.get(pe_off..pe_off.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        let coff_off = pe_off.checked_add(4)?;
        let arch = match read_u16(data, coff_off)? {
            PE_MACHINE_AMD64 => PeArch::Amd64,
            PE_MACHINE_ARM64 => PeArch::Arm64,
            _ => return None,
        };
        let num_sections = read_u16(data, coff_off + 2)? as usize;
        let opt_size = read_u16(data, coff_off + 16)? as usize;
        let opt_off = coff_off.checked_add(20)?;
        if opt_size < 32 || read_u16(data, opt_off)? != PE32_PLUS_MAGIC {
            return None;
        }
        let image_base = read_u64(data, opt_off + 24)?;
        let sec_table_off = opt_off.checked_add(opt_size)?;
        let mut text = None;
        let mut rdata = None;
        for idx in 0..num_sections {
            let hdr = sec_table_off.checked_add(idx.checked_mul(40)?)?;
            let raw_name = data.get(hdr..hdr.checked_add(8)?)?;
            let name_len = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = &raw_name[..name_len];
            let virtual_size = read_u32(data, hdr + 8)?;
            let virtual_address = read_u32(data, hdr + 12)?;
            let raw_size = read_u32(data, hdr + 16)?;
            let raw_ptr = read_u32(data, hdr + 20)?;
            let raw_end = (raw_ptr as usize).checked_add(raw_size as usize)?;
            if raw_end > data.len() {
                return None;
            }
            let sec = Section {
                virtual_size,
                virtual_address,
                raw_size,
                raw_ptr,
            };
            if name == b".text" {
                text = Some(sec);
            } else if name == b".rdata" {
                rdata = Some(sec);
            }
        }
        Some((arch, image_base, text?, rdata?))
    }

    fn va_to_text_fo(image_base: u64, text: Section, va: u64, size: usize, data_len: usize) -> Option<usize> {
        let fn_rva = va.checked_sub(image_base)?;
        let rel_in_text = fn_rva.checked_sub(text.virtual_address as u64)?;
        if rel_in_text.checked_add(size as u64)? > text.raw_size as u64 {
            return None;
        }
        let fn_fo = (text.raw_ptr as usize).checked_add(usize::try_from(rel_in_text).ok()?)?;
        if fn_fo.checked_add(size)? > data_len {
            return None;
        }
        Some(fn_fo)
    }

    fn locate_targets(data: &[u8]) -> Option<TargetLayouts> {
        let (arch, image_base, text, rdata) = find_pe64_sections(data)?;
        let rdata_start = rdata.raw_ptr as usize;
        let rdata_end = rdata_start.checked_add(rdata.raw_size as usize)?;
        let rdata_bytes = data.get(rdata_start..rdata_end)?;
        let pcln_magic = match arch {
            PeArch::Amd64 => &GOPCLNTAB_MAGIC,
            PeArch::Arm64 => &GOPCLNTAB_MAGIC_ARM64,
        };

        let text_slack = |align: usize| -> Option<(usize, u64, usize)> {
            let align_pad = (align - (text.virtual_size as usize % align)) % align;
            let cave_base_rel = (text.virtual_size as usize).checked_add(align_pad)?;
            let slack_len = (text.raw_size as usize).checked_sub(cave_base_rel)?;
            let cave_base_fo = (text.raw_ptr as usize).checked_add(cave_base_rel)?;
            let cave_base_va = image_base
                .checked_add(text.virtual_address as u64)?
                .checked_add(cave_base_rel as u64)?;
            (cave_base_fo.checked_add(slack_len)? <= data.len())
                .then_some((cave_base_fo, cave_base_va, slack_len))
        };
        let section_slack = match arch {
            PeArch::Amd64 => text_slack(1),
            PeArch::Arm64 => text_slack(4),
        };

        let mut search_from = 0usize;
        while let Some(rel) = rdata_bytes[search_from..]
            .windows(pcln_magic.len())
            .position(|w| w == pcln_magic)
        {
            let pcln_off = rdata_start + search_from + rel;
            search_from += rel + 1;
            let Some(nfunc) = read_u64(data, pcln_off + 8) else {
                continue;
            };
            if nfunc == 0 || nfunc >= 5_000_000 {
                continue;
            }
            let nfunc = nfunc as usize;
            let text_start = read_u64(data, pcln_off + 24)?;
            let funcname_rel = usize::try_from(read_u64(data, pcln_off + 32)?).ok()?;
            let pcln_rel = usize::try_from(read_u64(data, pcln_off + 64)?).ok()?;
            let funcnametab = pcln_off.checked_add(funcname_rel)?;
            let ftab = pcln_off.checked_add(pcln_rel)?;
            let ftab_end = ftab.checked_add(nfunc.checked_add(1)?.checked_mul(8)?)?;
            if funcnametab >= data.len() || ftab_end > data.len() {
                continue;
            }
            let base_va = if text_start != 0 {
                text_start
            } else {
                image_base.checked_add(text.virtual_address as u64)?
            };

            let mut proxy_new_fn: Option<(u64, usize)> = None;
            let mut pfe_va: Option<u64> = None;
            let mut cmfr_fn: Option<(u64, usize)> = None;
            let mut safe_dial_fn: Option<(u64, usize)> = None;
            let mut is_blocked_ip_va: Option<u64> = None;
            let mut parse_addr_port_va: Option<u64> = None;
            for i in 0..nfunc {
                let entry_off = read_u32(data, ftab + i * 8)?;
                let func_off = read_u32(data, ftab + i * 8 + 4)? as usize;
                let name_off = read_i32(data, ftab.checked_add(func_off)?.checked_add(4)?)?;
                if name_off < 0 {
                    continue;
                }
                let name_start = funcnametab.checked_add(name_off as usize)?;
                let rest = data.get(name_start..)?;
                let nul = rest.iter().position(|&b| b == 0)?;
                let name = &rest[..nul];
                if name == b"google3/devtools/ai/sandbox/proxy.New" {
                    let next_entry_off = read_u32(data, ftab + (i + 1) * 8)?;
                    let fn_size = usize::try_from(next_entry_off.checked_sub(entry_off)?).ok()?;
                    let fn_va = base_va.checked_add(entry_off as u64)?;
                    proxy_new_fn = Some((fn_va, fn_size));
                } else if name == b"net/http.ProxyFromEnvironment" {
                    pfe_va = Some(base_va.checked_add(entry_off as u64)?);
                } else if name == b"net/http.(*Transport).connectMethodForRequest" {
                    let next_entry_off = read_u32(data, ftab + (i + 1) * 8)?;
                    let fn_size = usize::try_from(next_entry_off.checked_sub(entry_off)?).ok()?;
                    let fn_va = base_va.checked_add(entry_off as u64)?;
                    cmfr_fn = Some((fn_va, fn_size));
                } else if name == b"google3/devtools/ai/sandbox/proxy.safeDialControl" {
                    let next_entry_off = read_u32(data, ftab + (i + 1) * 8)?;
                    let fn_size = usize::try_from(next_entry_off.checked_sub(entry_off)?).ok()?;
                    let fn_va = base_va.checked_add(entry_off as u64)?;
                    safe_dial_fn = Some((fn_va, fn_size));
                } else if name == b"google3/devtools/ai/sandbox/proxy.isBlockedIP" {
                    is_blocked_ip_va = Some(base_va.checked_add(entry_off as u64)?);
                } else if name == b"net/netip.ParseAddrPort" {
                    parse_addr_port_va = Some(base_va.checked_add(entry_off as u64)?);
                }
                if proxy_new_fn.is_some()
                    && pfe_va.is_some()
                    && cmfr_fn.is_some()
                    && safe_dial_fn.is_some()
                    && is_blocked_ip_va.is_some()
                    && parse_addr_port_va.is_some()
                {
                    break;
                }
            }

            let mut proxy_new_err: Option<&'static str> = None;
            let proxy_new = if let Some((fn_va, fn_size)) = proxy_new_fn {
                (|| {
                    let Some(pfe_va) = pfe_va else {
                        proxy_new_err = Some("no_funcval");
                        return None;
                    };
                    let needle = pfe_va.to_le_bytes();
                    let mut funcval_rel: Option<usize> = None;
                    let mut offset = 0usize;
                    while offset + 8 <= rdata_bytes.len() {
                        if rdata_bytes[offset..offset + 8] == needle {
                            if funcval_rel.is_some() {
                                funcval_rel = None;
                                break;
                            }
                            funcval_rel = Some(offset);
                        }
                        offset += 8;
                    }
                    let Some(funcval_rel) = funcval_rel else {
                        proxy_new_err = Some("no_funcval");
                        return None;
                    };
                    let funcval_va = image_base
                        .checked_add(rdata.virtual_address as u64)?
                        .checked_add(funcval_rel as u64)?;
                    let Some(fn_fo) = va_to_text_fo(image_base, text, fn_va, fn_size, data.len()) else {
                        proxy_new_err = Some("no_pattern");
                        return None;
                    };
                    let proxy_field_off = match cmfr_fn {
                        Some((cmfr_va, cmfr_size)) => {
                            let Some(cmfr_fo) =
                                va_to_text_fo(image_base, text, cmfr_va, cmfr_size, data.len())
                            else {
                                proxy_new_err = Some("no_proxy_off");
                                return None;
                            };
                            let cmfr_bytes = &data[cmfr_fo..cmfr_fo + cmfr_size];
                            let detected = match arch {
                                PeArch::Amd64 => detect_transport_proxy_offset_amd64(cmfr_bytes),
                                PeArch::Arm64 => detect_transport_proxy_offset_arm64(cmfr_bytes),
                            };
                            match detected {
                                Some(off) => off,
                                None => {
                                    proxy_new_err = Some("no_proxy_off");
                                    return None;
                                }
                            }
                        }
                        None => DEFAULT_TRANSPORT_PROXY_OFF,
                    };
                    let (dial_len, proxy_len) = match arch {
                        PeArch::Amd64 => (DIAL_STUB_LEN, PROXY_STUB_LEN),
                        PeArch::Arm64 => (ARM64_DIAL_STUB_LEN, ARM64_PROXY_STUB_LEN),
                    };
                    let Some((base_fo, base_va, slack_len)) = section_slack else {
                        proxy_new_err = Some("no_slack");
                        return None;
                    };
                    if slack_len < dial_len + proxy_len {
                        proxy_new_err = Some("no_slack");
                        return None;
                    }
                    Some(ProxyNewLayout {
                        fn_fo,
                        fn_size,
                        fn_va,
                        funcval_va,
                        proxy_field_off,
                        cave: Some((base_fo + dial_len, base_va + dial_len as u64)),
                    })
                })()
            } else {
                None
            };

            let mut safe_dial_err: Option<&'static str> = None;
            let safe_dial = if let Some((fn_va, fn_size)) = safe_dial_fn {
                (|| {
                    let (Some(is_blocked_ip_va), Some(parse_addr_port_va)) =
                        (is_blocked_ip_va, parse_addr_port_va)
                    else {
                        safe_dial_err = Some("no_pattern");
                        return None;
                    };
                    let Some(fn_fo) = va_to_text_fo(image_base, text, fn_va, fn_size, data.len()) else {
                        safe_dial_err = Some("no_pattern");
                        return None;
                    };
                    let dial_len = match arch {
                        PeArch::Amd64 => DIAL_STUB_LEN,
                        PeArch::Arm64 => ARM64_DIAL_STUB_LEN,
                    };
                    let Some((cave_fo, cave_va, slack_len)) = section_slack else {
                        safe_dial_err = Some("no_slack");
                        return None;
                    };
                    if slack_len < dial_len {
                        safe_dial_err = Some("no_slack");
                        return None;
                    }
                    Some(SafeDialLayout {
                        fn_fo,
                        fn_size,
                        fn_va,
                        is_blocked_ip_va,
                        parse_addr_port_va,
                        cave_fo,
                        cave_va,
                        slack_len,
                    })
                })()
            } else {
                None
            };

            if proxy_new.is_some()
                || safe_dial.is_some()
                || proxy_new_err.is_some()
                || safe_dial_err.is_some()
            {
                return Some(TargetLayouts {
                    arch,
                    slack_len: section_slack.map_or(0, |s| s.2),
                    proxy_new,
                    proxy_err: proxy_new_err,
                    safe_dial,
                    dial_err: safe_dial_err,
                });
            }
        }
        None
    }

    fn skip_x86_nops(bytes: &[u8]) -> usize {
        let mut pos = 0usize;
        while pos < bytes.len() {
            if bytes[pos] == 0x90 {
                pos += 1;
            } else if bytes.get(pos..pos + 2) == Some(&[0x66, 0x90][..]) {
                pos += 2;
            } else if bytes.get(pos..pos + 3) == Some(&[0x0f, 0x1f, 0x00][..]) {
                pos += 3;
            } else if bytes.get(pos..pos + 4) == Some(&[0x0f, 0x1f, 0x40, 0x00][..]) {
                pos += 4;
            } else if bytes.get(pos..pos + 5) == Some(&[0x0f, 0x1f, 0x44, 0x00, 0x00][..]) {
                pos += 5;
            } else if bytes.get(pos..pos + 6)
                == Some(&[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00][..])
            {
                pos += 6;
            } else if bytes.get(pos..pos + 3) == Some(&[0x0f, 0x1f, 0x80][..])
                && pos + 7 <= bytes.len()
            {
                pos += 7;
            } else if bytes.get(pos..pos + 3) == Some(&[0x0f, 0x1f, 0x84][..])
                && pos + 8 <= bytes.len()
            {
                pos += 8;
            } else {
                break;
            }
        }
        pos
    }

    pub(super) fn detect_transport_proxy_offset_amd64(fn_bytes: &[u8]) -> Option<u32> {
        let mut found: Option<u32> = None;
        for i in 0..fn_bytes.len() {
            if !matches!(fn_bytes[i], 0x48 | 0x49) {
                continue;
            }
            if fn_bytes.get(i + 1) != Some(&0x8b) {
                continue;
            }
            let Some(&modrm) = fn_bytes.get(i + 2) else {
                break;
            };
            let (off, after) = if (modrm & 0xf8) == 0x50 && modrm != 0x54 {
                let Some(&disp) = fn_bytes.get(i + 3) else {
                    break;
                };
                (disp as i8 as i32, i + 4)
            } else if (modrm & 0xf8) == 0x90 && modrm != 0x94 {
                let Some(bytes) = fn_bytes.get(i + 3..i + 7) else {
                    break;
                };
                (i32::from_le_bytes(bytes.try_into().ok()?), i + 7)
            } else {
                continue;
            };
            if off <= 0 || off > 0x1000 || off % 8 != 0 {
                continue;
            }
            let test_at = after + skip_x86_nops(&fn_bytes[after..]);
            let has_test = fn_bytes.get(test_at..test_at + 3) == Some(&[0x48, 0x85, 0xd2][..]);
            if has_test {
                let off = off as u32;
                if let Some(prev) = found {
                    if prev != off {
                        return None;
                    }
                } else {
                    found = Some(off);
                }
            }
        }
        found
    }

    pub(super) fn detect_transport_proxy_offset_arm64(fn_bytes: &[u8]) -> Option<u32> {
        if fn_bytes.len() < 8 {
            return None;
        }
        let mut found: Option<u32> = None;
        for i in (0..=fn_bytes.len() - 8).step_by(4) {
            let Some(w0) = read_u32(fn_bytes, i) else {
                continue;
            };
            let Some(w1) = read_u32(fn_bytes, i + 4) else {
                continue;
            };
            if (w0 & 0xffc0_001f) == 0xf940_001a && (w1 & 0xfe00_001f) == 0xb400_001a {
                let off = ((w0 >> 10) & 0xfff) * 8;
                if off == 0 || off > 0x1000 {
                    continue;
                }
                if let Some(prev) = found {
                    if prev != off {
                        return None;
                    }
                } else {
                    found = Some(off);
                }
            }
        }
        found
    }

    fn proxy_ret_seq(reg: u8) -> [u8; 9] {
        [0x48, 0x89, 0xc0 | (reg << 3), 0x31, 0xdb, 0x31, 0xc9, 0xc9, 0xc3]
    }

    fn stores_transport_at_0x20(fn_bytes: &[u8], base_reg: u8) -> bool {
        fn_bytes.windows(4).any(|w| {
            matches!(w[0], 0x48 | 0x4c)
                && w[1] == 0x89
                && (w[2] & 0xc7) == (0x40 | base_reg)
                && w[3] == 0x20
        })
    }

    fn build_proxy_stub(reg: u8, lea_disp32: i32, proxy_field_off: u32) -> [u8; PROXY_STUB_LEN] {
        let mut stub = [0u8; PROXY_STUB_LEN];
        stub[0..4].copy_from_slice(&[0x48, 0x8b, 0x50 | reg, 0x20]);
        stub[4..7].copy_from_slice(&[0x48, 0x8d, 0x05]);
        stub[7..11].copy_from_slice(&lea_disp32.to_le_bytes());
        stub[11..14].copy_from_slice(&[0x48, 0x89, 0x82]);
        stub[14..18].copy_from_slice(&proxy_field_off.to_le_bytes());
        stub[18..27].copy_from_slice(&proxy_ret_seq(reg));
        stub
    }

    fn build_ax_proxy_stub(lea_disp32: i32, proxy_field_off: u32) -> [u8; AX_PROXY_STUB_LEN] {
        let mut stub = [0u8; AX_PROXY_STUB_LEN];
        stub[0..4].copy_from_slice(&[0x48, 0x8b, 0x50, 0x20]); // mov rdx, [rax+0x20]
        stub[4..7].copy_from_slice(&[0x48, 0x8d, 0x0d]); // lea rcx, [rip+disp32]
        stub[7..11].copy_from_slice(&lea_disp32.to_le_bytes());
        stub[11..14].copy_from_slice(&[0x48, 0x89, 0x8a]); // mov [rdx+proxy_field_off], rcx
        stub[14..18].copy_from_slice(&proxy_field_off.to_le_bytes());
        stub[18..24].copy_from_slice(&AX_RET_SEQ);
        stub
    }

    fn build_legacy_proxy_stub(reg: u8, lea_disp32: i32) -> [u8; LEGACY_PROXY_STUB_LEN] {
        let mut stub = [0u8; LEGACY_PROXY_STUB_LEN];
        stub[0..4].copy_from_slice(&[0x48, 0x8b, 0x50 | reg, 0x20]);
        stub[4..7].copy_from_slice(&[0x48, 0x8d, 0x05]);
        stub[7..11].copy_from_slice(&lea_disp32.to_le_bytes());
        stub[11..15].copy_from_slice(&[0x48, 0x89, 0x42, 0x48]);
        stub[15..24].copy_from_slice(&proxy_ret_seq(reg));
        stub
    }

    fn references_funcval(fn_bytes: &[u8], fn_va: u64, funcval_va: u64) -> bool {
        if fn_bytes.len() < 7 {
            return false;
        }
        for i in 0..=fn_bytes.len() - 7 {
            if fn_bytes[i] == 0x48 && fn_bytes[i + 1] == 0x8d && (fn_bytes[i + 2] & 0xc7) == 0x05
            {
                let disp = i32::from_le_bytes([
                    fn_bytes[i + 3],
                    fn_bytes[i + 4],
                    fn_bytes[i + 5],
                    fn_bytes[i + 6],
                ]);
                let target = (fn_va as i128) + (i as i128) + 7 + (disp as i128);
                if target == funcval_va as i128 {
                    return true;
                }
            }
        }
        false
    }

    fn is_proxy_new_patched_amd64(data: &[u8], layout: &ProxyNewLayout) -> bool {
        let fn_bytes = &data[layout.fn_fo..layout.fn_fo + layout.fn_size];
        if references_funcval(fn_bytes, layout.fn_va, layout.funcval_va) {
            return true;
        }
        if fn_bytes.len() < 6 {
            return false;
        }
        for i in 0..=fn_bytes.len() - 6 {
            if i + 9 <= fn_bytes.len()
                && fn_bytes[i] == 0xe9
                && fn_bytes[i + 5..i + 9] == [0x31, 0xc9, 0xc9, 0xc3]
            {
                let rel32 = i32::from_le_bytes([
                    fn_bytes[i + 1],
                    fn_bytes[i + 2],
                    fn_bytes[i + 3],
                    fn_bytes[i + 4],
                ]);
                let ret_va = layout.fn_va + i as u64;
                let target_va = (ret_va as i128) + 5 + (rel32 as i128);
                if let Some((cave_fo, cave_va)) = layout.cave {
                    if target_va == cave_va as i128 {
                        if let Ok(lea_disp32) =
                            i32::try_from((layout.funcval_va as i128) - (cave_va as i128 + 11))
                        {
                            for reg in PROXY_REGS {
                                let expected =
                                    build_proxy_stub(reg, lea_disp32, layout.proxy_field_off);
                                if data[cave_fo..cave_fo + PROXY_STUB_LEN] == expected {
                                    return true;
                                }
                            }
                        }
                    }
                }
                let cave_rel_i = (i as isize) + 5 + (rel32 as isize);
                if cave_rel_i >= 0 {
                    let cave_rel = cave_rel_i as usize;
                    if cave_rel + LEGACY_PROXY_STUB_LEN <= fn_bytes.len() && i + 9 <= cave_rel {
                        let legacy_va = layout.fn_va + cave_rel as u64;
                        if let Ok(lea_disp32) =
                            i32::try_from((layout.funcval_va as i128) - (legacy_va as i128 + 11))
                        {
                            for reg in PROXY_REGS {
                                let expected = build_legacy_proxy_stub(reg, lea_disp32);
                                if fn_bytes[cave_rel..cave_rel + LEGACY_PROXY_STUB_LEN] == expected {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
            if fn_bytes[i] == 0xe9 && fn_bytes[i + 5] == 0xc3 {
                let rel32 = i32::from_le_bytes([
                    fn_bytes[i + 1],
                    fn_bytes[i + 2],
                    fn_bytes[i + 3],
                    fn_bytes[i + 4],
                ]);
                let ret_va = layout.fn_va + i as u64;
                let target_va = (ret_va as i128) + 5 + (rel32 as i128);
                if let Some((cave_fo, cave_va)) = layout.cave {
                    if target_va == cave_va as i128 {
                        if let Ok(lea_disp32) =
                            i32::try_from((layout.funcval_va as i128) - (cave_va as i128 + 11))
                        {
                            let expected = build_ax_proxy_stub(lea_disp32, layout.proxy_field_off);
                            if data[cave_fo..cave_fo + AX_PROXY_STUB_LEN] == expected {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    fn patch_proxy_new(data: &mut [u8], layout: &ProxyNewLayout) -> PartStatus {
        if is_proxy_new_patched_amd64(data, layout) {
            return PartStatus::Already;
        }
        let Some((cave_fo, cave_va)) = layout.cave else {
            return PartStatus::Failed("no_slack");
        };
        let fn_bytes = &data[layout.fn_fo..layout.fn_fo + layout.fn_size];
        let mut matched: Option<(u8, usize)> = None;
        for reg in PROXY_REGS {
            if !stores_transport_at_0x20(fn_bytes, reg) {
                continue;
            }
            let ret_seq = proxy_ret_seq(reg);
            let mut reg_ret: Option<usize> = None;
            for (i, win) in fn_bytes.windows(ret_seq.len()).enumerate() {
                if win == ret_seq {
                    if reg_ret.is_some() {
                        return PartStatus::Failed("no_pattern");
                    }
                    reg_ret = Some(i);
                }
            }
            if let Some(pos) = reg_ret {
                if matched.is_some() {
                    return PartStatus::Failed("no_pattern");
                }
                matched = Some((reg, pos));
            }
        }
        if matched.is_none() && stores_transport_at_0x20(fn_bytes, 0) {
            let mut ax_ret: Option<usize> = None;
            for (i, win) in fn_bytes.windows(AX_RET_SEQ.len()).enumerate() {
                if win == AX_RET_SEQ {
                    if ax_ret.is_some() {
                        return PartStatus::Failed("no_pattern");
                    }
                    ax_ret = Some(i);
                }
            }
            if let Some(pos) = ax_ret {
                matched = Some((0, pos));
            }
        }
        let Some((reg, ret_rel)) = matched else {
            return PartStatus::Failed("no_pattern");
        };
        let stub_len = if reg == 0 {
            AX_PROXY_STUB_LEN
        } else {
            PROXY_STUB_LEN
        };
        if !data[cave_fo..cave_fo + stub_len]
            .iter()
            .all(|&b| b == 0xcc)
        {
            return PartStatus::Failed("no_cave_fill");
        }
        let ret_va = layout.fn_va + ret_rel as u64;
        let Ok(jmp_rel32) = i32::try_from((cave_va as i128) - (ret_va as i128 + 5)) else {
            return PartStatus::Failed("no_pattern");
        };
        let Ok(lea_disp32) = i32::try_from((layout.funcval_va as i128) - (cave_va as i128 + 11))
        else {
            return PartStatus::Failed("no_pattern");
        };
        if reg == 0 {
            let stub = build_ax_proxy_stub(lea_disp32, layout.proxy_field_off);
            data[cave_fo..cave_fo + AX_PROXY_STUB_LEN].copy_from_slice(&stub);
        } else {
            let stub = build_proxy_stub(reg, lea_disp32, layout.proxy_field_off);
            data[cave_fo..cave_fo + PROXY_STUB_LEN].copy_from_slice(&stub);
        }
        let patch_at = layout.fn_fo + ret_rel;
        data[patch_at] = 0xe9;
        data[patch_at + 1..patch_at + 5].copy_from_slice(&jmp_rel32.to_le_bytes());
        PartStatus::Patched
    }

    fn unpatch_proxy_new(data: &mut [u8], layout: &ProxyNewLayout) -> bool {
        let fn_bytes = &data[layout.fn_fo..layout.fn_fo + layout.fn_size];
        if fn_bytes.len() < 6 {
            return false;
        }
        for i in 0..=fn_bytes.len() - 6 {
            if i + 9 <= fn_bytes.len()
                && fn_bytes[i] == 0xe9
                && fn_bytes[i + 5..i + 9] == [0x31, 0xc9, 0xc9, 0xc3]
            {
                let rel32 = i32::from_le_bytes([
                    fn_bytes[i + 1],
                    fn_bytes[i + 2],
                    fn_bytes[i + 3],
                    fn_bytes[i + 4],
                ]);
                let ret_va = layout.fn_va + i as u64;
                let target_va = (ret_va as i128) + 5 + (rel32 as i128);
                if let Some((cave_fo, cave_va)) = layout.cave {
                    if target_va == cave_va as i128 {
                        if let Ok(lea_disp32) =
                            i32::try_from((layout.funcval_va as i128) - (cave_va as i128 + 11))
                        {
                            for reg in PROXY_REGS {
                                let expected =
                                    build_proxy_stub(reg, lea_disp32, layout.proxy_field_off);
                                if data[cave_fo..cave_fo + PROXY_STUB_LEN] == expected {
                                    data[layout.fn_fo + i..layout.fn_fo + i + 5].copy_from_slice(&[
                                        0x48,
                                        0x89,
                                        0xc0 | (reg << 3),
                                        0x31,
                                        0xdb,
                                    ]);
                                    data[cave_fo..cave_fo + PROXY_STUB_LEN].fill(0xcc);
                                    return true;
                                }
                            }
                        }
                    }
                }
                // Fallback for legacy 24-byte in-function stubs.
                let cave_rel_i = (i as isize) + 5 + (rel32 as isize);
                if cave_rel_i >= 0 {
                    let cave_rel = cave_rel_i as usize;
                    if cave_rel + LEGACY_PROXY_STUB_LEN <= fn_bytes.len() && i + 9 <= cave_rel {
                        let legacy_va = layout.fn_va + cave_rel as u64;
                        if let Ok(lea_disp32) =
                            i32::try_from((layout.funcval_va as i128) - (legacy_va as i128 + 11))
                        {
                            for reg in PROXY_REGS {
                                let expected = build_legacy_proxy_stub(reg, lea_disp32);
                                if fn_bytes[cave_rel..cave_rel + LEGACY_PROXY_STUB_LEN] == expected {
                                    data[layout.fn_fo + i..layout.fn_fo + i + 5].copy_from_slice(&[
                                        0x48,
                                        0x89,
                                        0xc0 | (reg << 3),
                                        0x31,
                                        0xdb,
                                    ]);
                                    data[layout.fn_fo + cave_rel
                                        ..layout.fn_fo + cave_rel + LEGACY_PROXY_STUB_LEN]
                                        .fill(0xcc);
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
            if fn_bytes[i] == 0xe9 && fn_bytes[i + 5] == 0xc3 {
                let rel32 = i32::from_le_bytes([
                    fn_bytes[i + 1],
                    fn_bytes[i + 2],
                    fn_bytes[i + 3],
                    fn_bytes[i + 4],
                ]);
                let ret_va = layout.fn_va + i as u64;
                let target_va = (ret_va as i128) + 5 + (rel32 as i128);
                if let Some((cave_fo, cave_va)) = layout.cave {
                    if target_va == cave_va as i128 {
                        if let Ok(lea_disp32) =
                            i32::try_from((layout.funcval_va as i128) - (cave_va as i128 + 11))
                        {
                            let expected = build_ax_proxy_stub(lea_disp32, layout.proxy_field_off);
                            if data[cave_fo..cave_fo + AX_PROXY_STUB_LEN] == expected {
                                data[layout.fn_fo + i..layout.fn_fo + i + 5]
                                    .copy_from_slice(&[0x31, 0xdb, 0x31, 0xc9, 0xc9]);
                                data[cave_fo..cave_fo + AX_PROXY_STUB_LEN].fill(0xcc);
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    fn find_call_in_fn(fn_bytes: &[u8], fn_va: u64, target_va: u64) -> Option<usize> {
        if fn_bytes.len() < 5 {
            return None;
        }
        let mut found: Option<usize> = None;
        for i in 0..=fn_bytes.len() - 5 {
            if fn_bytes[i] == 0xe8 {
                let disp = i32::from_le_bytes([
                    fn_bytes[i + 1],
                    fn_bytes[i + 2],
                    fn_bytes[i + 3],
                    fn_bytes[i + 4],
                ]);
                if (fn_va as i128) + (i as i128) + 5 + (disp as i128) == target_va as i128 {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(i);
                }
            }
        }
        found
    }

    fn push_bytes(buf: &mut [u8], pos: &mut usize, bytes: &[u8]) -> usize {
        let at = *pos;
        buf[at..at + bytes.len()].copy_from_slice(bytes);
        *pos += bytes.len();
        at
    }

    /// Allows `127.0.0.1` ONLY on AI Unlocker proxy ports (`53129..=53130` and
    /// `43129..=48130` pairs); every other loopback/private address still chains
    /// into `isBlockedIP` untouched.
    fn build_dial_stub(cave_va: u64, is_blocked_ip_va: u64) -> Option<[u8; DIAL_STUB_LEN]> {
        const LOOPBACK_V4_MAPPED: u64 = 0x0000_ffff_7f00_0001;
        let mut code = [0u8; DIAL_STUB_LEN];
        let mut n = 0usize;

        // 0..3: testq %rax, %rax; 3..5: jne orig
        push_bytes(&mut code, &mut n, &[0x48, 0x85, 0xc0]);
        let j1_off = push_bytes(&mut code, &mut n, &[0x75, 0x00]);
        // 5..15: movabs $0x0000ffff7f000001, %r8
        push_bytes(&mut code, &mut n, &[0x49, 0xb8]);
        push_bytes(&mut code, &mut n, &LOOPBACK_V4_MAPPED.to_le_bytes());
        // 15..18: cmpq %r8, %rbx; 18..20: jne orig
        push_bytes(&mut code, &mut n, &[0x49, 0x39, 0xd8]);
        let j2_off = push_bytes(&mut code, &mut n, &[0x75, 0x00]);
        // 20..27: leal -53129(%rdi), %r8d; 27..31: cmpl $1, %r8d; 31..33: jbe allow
        push_bytes(&mut code, &mut n, &[0x44, 0x8d, 0x87]);
        push_bytes(&mut code, &mut n, &(-53129i32).to_le_bytes());
        push_bytes(&mut code, &mut n, &[0x41, 0x83, 0xf8, 0x01]);
        let j3_off = push_bytes(&mut code, &mut n, &[0x76, 0x00]);
        // 33..40: leal -43129(%rdi), %r8d; 40..45: movl $6, %edx
        push_bytes(&mut code, &mut n, &[0x44, 0x8d, 0x87]);
        push_bytes(&mut code, &mut n, &(-43129i32).to_le_bytes());
        push_bytes(&mut code, &mut n, &[0xba]);
        push_bytes(&mut code, &mut n, &6u32.to_le_bytes());
        // loop (45..62): cmpl $1, %r8d; jbe allow; subl $1000, %r8d; decl %edx; jne loop
        let loop_off = push_bytes(&mut code, &mut n, &[0x41, 0x83, 0xf8, 0x01]);
        let j4_off = push_bytes(&mut code, &mut n, &[0x76, 0x00]);
        push_bytes(&mut code, &mut n, &[0x41, 0x81, 0xe8]);
        push_bytes(&mut code, &mut n, &1000i32.to_le_bytes());
        push_bytes(&mut code, &mut n, &[0xff, 0xca]);
        let back = (loop_off as isize - (n as isize + 2)) as i8;
        push_bytes(&mut code, &mut n, &[0x75, back as u8]);
        // orig (62..67): jmp isBlockedIP
        let orig_off = n;
        let jmp_rel = i32::try_from((is_blocked_ip_va as i128) - ((cave_va as i128) + (orig_off as i128) + 5)).ok()?;
        push_bytes(&mut code, &mut n, &[0xe9]);
        push_bytes(&mut code, &mut n, &jmp_rel.to_le_bytes());
        // allow (67..70): xorl %eax, %eax; retq
        let allow_off = push_bytes(&mut code, &mut n, &[0x31, 0xc0, 0xc3]);

        debug_assert_eq!(n, DIAL_STUB_LEN);
        code[j1_off + 1] = (orig_off - (j1_off + 2)) as u8;
        code[j2_off + 1] = (orig_off - (j2_off + 2)) as u8;
        code[j3_off + 1] = (allow_off - (j3_off + 2)) as u8;
        code[j4_off + 1] = (allow_off - (j4_off + 2)) as u8;
        Some(code)
    }

    fn patch_safe_dial(data: &mut [u8], layout: &SafeDialLayout) -> PartStatus {
        if layout.slack_len < DIAL_STUB_LEN {
            return PartStatus::Failed("no_slack");
        }
        let Some(stub) = build_dial_stub(layout.cave_va, layout.is_blocked_ip_va) else {
            return PartStatus::Failed("no_pattern");
        };
        if data[layout.cave_fo..layout.cave_fo + DIAL_STUB_LEN] == stub {
            return PartStatus::Already;
        }
        if !data[layout.cave_fo..layout.cave_fo + DIAL_STUB_LEN]
            .iter()
            .all(|&b| b == 0xcc)
        {
            return PartStatus::Failed("no_cave_fill");
        }
        let fn_bytes = &mut data[layout.fn_fo..layout.fn_fo + layout.fn_size];
        let Some(parse_pos) = find_call_in_fn(fn_bytes, layout.fn_va, layout.parse_addr_port_va)
        else {
            return PartStatus::Failed("no_pattern");
        };
        let Some(call_pos) = find_call_in_fn(fn_bytes, layout.fn_va, layout.is_blocked_ip_va)
        else {
            return PartStatus::Failed("no_pattern");
        };
        if parse_pos >= call_pos || fn_bytes.get(call_pos + 5..call_pos + 7) != Some(&[0x84, 0xc0][..]) {
            return PartStatus::Failed("no_pattern");
        }
        let Ok(call_rel) =
            i32::try_from((layout.cave_va as i128) - ((layout.fn_va as i128) + (call_pos as i128) + 5))
        else {
            return PartStatus::Failed("no_pattern");
        };
        fn_bytes[call_pos + 1..call_pos + 5].copy_from_slice(&call_rel.to_le_bytes());
        data[layout.cave_fo..layout.cave_fo + DIAL_STUB_LEN].copy_from_slice(&stub);
        PartStatus::Patched
    }

    fn unpatch_safe_dial(data: &mut [u8], layout: &SafeDialLayout) -> bool {
        if layout.slack_len < DIAL_STUB_LEN {
            return false;
        }
        let Some(expected) = build_dial_stub(layout.cave_va, layout.is_blocked_ip_va) else {
            return false;
        };
        if data[layout.cave_fo..layout.cave_fo + DIAL_STUB_LEN] != expected {
            return false;
        }
        let fn_bytes = &mut data[layout.fn_fo..layout.fn_fo + layout.fn_size];
        let Some(call_pos) = find_call_in_fn(fn_bytes, layout.fn_va, layout.cave_va) else {
            return false;
        };
        if fn_bytes.get(call_pos + 5..call_pos + 7) != Some(&[0x84, 0xc0][..]) {
            return false;
        }
        let Ok(orig_rel) = i32::try_from(
            (layout.is_blocked_ip_va as i128) - ((layout.fn_va as i128) + (call_pos as i128) + 5),
        ) else {
            return false;
        };
        fn_bytes[call_pos + 1..call_pos + 5].copy_from_slice(&orig_rel.to_le_bytes());
        data[layout.cave_fo..layout.cave_fo + DIAL_STUB_LEN].fill(0xcc);
        true
    }

    fn encode_b_arm64(from_va: u64, to_va: u64, link: bool) -> Option<u32> {
        let diff = (to_va as i128).checked_sub(from_va as i128)?;
        if diff % 4 != 0 {
            return None;
        }
        let imm26 = i32::try_from(diff >> 2).ok()?;
        if !(-(1 << 25)..(1 << 25)).contains(&imm26) {
            return None;
        }
        let op = if link { 0x9400_0000u32 } else { 0x1400_0000u32 };
        Some(op | ((imm26 as u32) & 0x03ff_ffff))
    }

    fn encode_adrp_arm64(rd: u8, from_va: u64, target_va: u64) -> Option<u32> {
        let diff_pages = ((target_va >> 12) as i128) - ((from_va >> 12) as i128);
        let imm21 = i32::try_from(diff_pages).ok()?;
        if !(-(1 << 20)..(1 << 20)).contains(&imm21) {
            return None;
        }
        let imm = (imm21 as u32) & 0x1f_ffff;
        let immlo = imm & 3;
        let immhi = (imm >> 2) & 0x7_ffff;
        Some(0x9000_0000 | (immlo << 29) | (immhi << 5) | (rd as u32))
    }

    fn encode_add_imm_arm64(rd: u8, rn: u8, imm12: u16) -> u32 {
        debug_assert!(imm12 < 4096);
        0x9100_0000 | ((imm12 as u32) << 10) | ((rn as u32) << 5) | (rd as u32)
    }

    fn references_funcval_arm64(fn_bytes: &[u8], fn_va: u64, funcval_va: u64) -> bool {
        if fn_bytes.len() < 8 {
            return false;
        }
        for i in (0..=fn_bytes.len() - 8).step_by(4) {
            let Some(w0) = read_u32(fn_bytes, i) else {
                continue;
            };
            let Some(w1) = read_u32(fn_bytes, i + 4) else {
                continue;
            };
            if (w0 & 0x9f00_0000) == 0x9000_0000 && (w1 & 0xffc0_0000) == 0x9100_0000 {
                let rd = (w0 & 0x1f) as u8;
                let rn = ((w1 >> 5) & 0x1f) as u8;
                if rd >= 31 || rn != rd {
                    continue;
                }
                let immlo = (w0 >> 29) & 3;
                let immhi = (w0 >> 5) & 0x7_ffff;
                let imm21 = (((immhi << 2) | immlo) as i32) << 11 >> 11;
                let page = (((fn_va + i as u64) & !0xfff) as i128) + ((imm21 as i128) << 12);
                let imm12 = ((w1 >> 10) & 0xfff) as i128;
                if page + imm12 == funcval_va as i128 {
                    return true;
                }
            }
        }
        false
    }

    fn build_proxy_stub_arm64(
        reg: u8,
        cave_va: u64,
        funcval_va: u64,
        return_va: u64,
        proxy_field_off: u32,
    ) -> Option<[u8; ARM64_PROXY_STUB_LEN]> {
        if proxy_field_off % 8 != 0 || (proxy_field_off / 8) >= 4096 {
            return None;
        }
        let str_proxy = 0xf900_0000u32 | ((proxy_field_off / 8) << 10) | (17 << 5) | 16;
        let insns = [
            0xf940_1011u32 | ((reg as u32) << 5),
            encode_adrp_arm64(16, cave_va + 4, funcval_va)?,
            encode_add_imm_arm64(16, 16, (funcval_va & 0xfff) as u16),
            str_proxy,
            0xaa00_03e0u32 | ((reg as u32) << 16),
            encode_b_arm64(cave_va + 20, return_va, false)?,
        ];
        let mut stub = [0u8; ARM64_PROXY_STUB_LEN];
        for (idx, insn) in insns.into_iter().enumerate() {
            stub[idx * 4..(idx + 1) * 4].copy_from_slice(&insn.to_le_bytes());
        }
        Some(stub)
    }

    fn is_proxy_new_patched_arm64(data: &[u8], layout: &ProxyNewLayout) -> bool {
        let fn_bytes = &data[layout.fn_fo..layout.fn_fo + layout.fn_size];
        if fn_bytes.len() >= 8 && references_funcval_arm64(fn_bytes, layout.fn_va, layout.funcval_va) {
            return true;
        }
        let Some((cave_fo, cave_va)) = layout.cave else {
            return false;
        };
        if fn_bytes.len() < 12 {
            return false;
        }
        for i in (0..=fn_bytes.len() - 12).step_by(4) {
            let ret_va = layout.fn_va + i as u64;
            if read_u32(fn_bytes, i + 4) == Some(0xaa1f_03e1)
                && read_u32(fn_bytes, i + 8) == Some(0xaa1f_03e2)
                && read_u32(fn_bytes, i) == encode_b_arm64(ret_va, cave_va, false)
            {
                for reg in (1u8..=15).chain(19..=27) {
                    if let Some(expected) = build_proxy_stub_arm64(
                        reg,
                        cave_va,
                        layout.funcval_va,
                        ret_va + 4,
                        layout.proxy_field_off,
                    ) {
                        if data[cave_fo..cave_fo + ARM64_PROXY_STUB_LEN] == expected {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn patch_proxy_new_arm64(data: &mut [u8], layout: &ProxyNewLayout) -> PartStatus {
        if is_proxy_new_patched_arm64(data, layout) {
            return PartStatus::Already;
        }
        let Some((cave_fo, cave_va)) = layout.cave else {
            return PartStatus::Failed("no_slack");
        };
        if !data[cave_fo..cave_fo + ARM64_PROXY_STUB_LEN]
            .iter()
            .all(|&b| b == 0)
        {
            return PartStatus::Failed("no_cave_fill");
        }
        let fn_bytes = &data[layout.fn_fo..layout.fn_fo + layout.fn_size];
        if fn_bytes.len() < 16 {
            return PartStatus::Failed("no_pattern");
        }
        let mut matched: Option<(u8, usize)> = None;
        for reg in (1u8..=15).chain(19..=27) {
            let store_pat = 0xf900_1000u32 | ((reg as u32) << 5);
            let has_store = (0..=fn_bytes.len() - 4)
                .step_by(4)
                .any(|i| read_u32(fn_bytes, i).is_some_and(|w| (w & 0xffff_ffe0) == store_pat));
            if !has_store {
                continue;
            }
            let mov_x0 = 0xaa00_03e0u32 | ((reg as u32) << 16);
            let mut reg_ret: Option<usize> = None;
            for i in (0..=fn_bytes.len() - 16).step_by(4) {
                if read_u32(fn_bytes, i) == Some(mov_x0)
                    && read_u32(fn_bytes, i + 4) == Some(0xaa1f_03e1)
                    && read_u32(fn_bytes, i + 8) == Some(0xaa1f_03e2)
                {
                    let has_ret = (1..=4).any(|k| {
                        let off = i + 8 + k * 4;
                        off + 4 <= fn_bytes.len() && read_u32(fn_bytes, off) == Some(0xd65f_03c0)
                    });
                    if has_ret {
                        if reg_ret.is_some() {
                            return PartStatus::Failed("no_pattern");
                        }
                        reg_ret = Some(i);
                    }
                }
            }
            if let Some(pos) = reg_ret {
                if matched.is_some() {
                    return PartStatus::Failed("no_pattern");
                }
                matched = Some((reg, pos));
            }
        }
        let Some((reg, ret_rel)) = matched else {
            return PartStatus::Failed("no_pattern");
        };
        let ret_va = layout.fn_va + ret_rel as u64;
        let Some(stub) = build_proxy_stub_arm64(
            reg,
            cave_va,
            layout.funcval_va,
            ret_va + 4,
            layout.proxy_field_off,
        ) else {
            return PartStatus::Failed("no_pattern");
        };
        let Some(b_insn) = encode_b_arm64(ret_va, cave_va, false) else {
            return PartStatus::Failed("no_pattern");
        };
        data[cave_fo..cave_fo + ARM64_PROXY_STUB_LEN].copy_from_slice(&stub);
        data[layout.fn_fo + ret_rel..layout.fn_fo + ret_rel + 4]
            .copy_from_slice(&b_insn.to_le_bytes());
        PartStatus::Patched
    }

    fn unpatch_proxy_new_arm64(data: &mut [u8], layout: &ProxyNewLayout) -> bool {
        let Some((cave_fo, cave_va)) = layout.cave else {
            return false;
        };
        let fn_bytes = &data[layout.fn_fo..layout.fn_fo + layout.fn_size];
        if fn_bytes.len() < 12 {
            return false;
        }
        for i in (0..=fn_bytes.len() - 12).step_by(4) {
            let ret_va = layout.fn_va + i as u64;
            if read_u32(fn_bytes, i + 4) == Some(0xaa1f_03e1)
                && read_u32(fn_bytes, i + 8) == Some(0xaa1f_03e2)
                && read_u32(fn_bytes, i) == encode_b_arm64(ret_va, cave_va, false)
            {
                for reg in (1u8..=15).chain(19..=27) {
                    if let Some(expected) = build_proxy_stub_arm64(
                        reg,
                        cave_va,
                        layout.funcval_va,
                        ret_va + 4,
                        layout.proxy_field_off,
                    ) {
                        if data[cave_fo..cave_fo + ARM64_PROXY_STUB_LEN] == expected {
                            let orig = 0xaa00_03e0u32 | ((reg as u32) << 16);
                            data[layout.fn_fo + i..layout.fn_fo + i + 4]
                                .copy_from_slice(&orig.to_le_bytes());
                            data[cave_fo..cave_fo + ARM64_PROXY_STUB_LEN].fill(0);
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn find_bl_in_fn_arm64(fn_bytes: &[u8], fn_va: u64, target_va: u64) -> Option<usize> {
        if fn_bytes.len() < 4 {
            return None;
        }
        let mut found: Option<usize> = None;
        for i in (0..=fn_bytes.len() - 4).step_by(4) {
            let w = read_u32(fn_bytes, i)?;
            if (w & 0xfc00_0000) == 0x9400_0000 {
                let imm26 = ((w & 0x03ff_ffff) as i32) << 6 >> 6;
                if (fn_va as i128) + (i as i128) + ((imm26 as i128) << 2) == target_va as i128 {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(i);
                }
            }
        }
        found
    }

    fn is_w0_zero_branch_arm64(insn: u32) -> bool {
        // tbz w0, #0, ... or cbz w0, ...
        (insn & 0xfff8_001f) == 0x3600_0000 || (insn & 0xff00_001f) == 0x3400_0000
    }

    fn build_dial_stub_arm64(cave_va: u64, is_blocked_ip_va: u64) -> Option<[u8; ARM64_DIAL_STUB_LEN]> {
        let b_orig = encode_b_arm64(cave_va + 19 * 4, is_blocked_ip_va, false)?;
        let insns: [u32; 22] = [
            0xb500_0260, // cbnz x0, +19 -> orig
            0xd280_0030, // movz x16, #0x0001
            0xf2af_e010, // movk x16, #0x7f00, lsl #16
            0xf2df_fff0, // movk x16, #0xffff, lsl #32
            0xeb10_003f, // cmp x1, x16
            0x5400_01c1, // b.ne +14 -> orig
            0x5300_3c71, // uxth w17, w3
            0x5280_0000 | (53129 << 5) | 16, // movz w16, #53129
            0x4b10_0230, // sub w16, w17, w16
            0x7100_061f, // cmp w16, #1
            0x5400_0149, // b.ls +10 -> allow
            0x5280_0000 | (43129 << 5) | 16, // movz w16, #43129
            0x4b10_0230, // sub w16, w17, w16
            0x5280_00c9, // movz w9, #6
            0x7100_061f, // cmp w16, #1
            0x5400_00a9, // b.ls +5 -> allow
            0x5100_0000 | (1000 << 10) | (16 << 5) | 16, // sub w16, w16, #1000
            0x7100_0529, // subs w9, w9, #1
            0x54ff_ff81, // b.ne -4 -> loop
            b_orig,      // b isBlockedIP
            0x5280_0000, // movz w0, #0
            0xd65f_03c0, // ret
        ];
        let mut code = [0u8; ARM64_DIAL_STUB_LEN];
        for (idx, insn) in insns.into_iter().enumerate() {
            code[idx * 4..(idx + 1) * 4].copy_from_slice(&insn.to_le_bytes());
        }
        Some(code)
    }

    fn patch_safe_dial_arm64(data: &mut [u8], layout: &SafeDialLayout) -> PartStatus {
        if layout.slack_len < ARM64_DIAL_STUB_LEN {
            return PartStatus::Failed("no_slack");
        }
        let Some(stub) = build_dial_stub_arm64(layout.cave_va, layout.is_blocked_ip_va) else {
            return PartStatus::Failed("no_pattern");
        };
        if data[layout.cave_fo..layout.cave_fo + ARM64_DIAL_STUB_LEN] == stub {
            return PartStatus::Already;
        }
        if !data[layout.cave_fo..layout.cave_fo + ARM64_DIAL_STUB_LEN]
            .iter()
            .all(|&b| b == 0)
        {
            return PartStatus::Failed("no_cave_fill");
        }
        let fn_bytes = &data[layout.fn_fo..layout.fn_fo + layout.fn_size];
        let Some(parse_pos) =
            find_bl_in_fn_arm64(fn_bytes, layout.fn_va, layout.parse_addr_port_va)
        else {
            return PartStatus::Failed("no_pattern");
        };
        let Some(call_pos) =
            find_bl_in_fn_arm64(fn_bytes, layout.fn_va, layout.is_blocked_ip_va)
        else {
            return PartStatus::Failed("no_pattern");
        };
        if parse_pos >= call_pos
            || !read_u32(fn_bytes, call_pos + 4).is_some_and(is_w0_zero_branch_arm64)
        {
            return PartStatus::Failed("no_pattern");
        }
        let Some(bl_cave) =
            encode_b_arm64(layout.fn_va + call_pos as u64, layout.cave_va, true)
        else {
            return PartStatus::Failed("no_pattern");
        };
        data[layout.fn_fo + call_pos..layout.fn_fo + call_pos + 4]
            .copy_from_slice(&bl_cave.to_le_bytes());
        data[layout.cave_fo..layout.cave_fo + ARM64_DIAL_STUB_LEN].copy_from_slice(&stub);
        PartStatus::Patched
    }

    fn unpatch_safe_dial_arm64(data: &mut [u8], layout: &SafeDialLayout) -> bool {
        if layout.slack_len < ARM64_DIAL_STUB_LEN {
            return false;
        }
        let Some(expected) = build_dial_stub_arm64(layout.cave_va, layout.is_blocked_ip_va) else {
            return false;
        };
        if data[layout.cave_fo..layout.cave_fo + ARM64_DIAL_STUB_LEN] != expected {
            return false;
        }
        let fn_bytes = &data[layout.fn_fo..layout.fn_fo + layout.fn_size];
        let Some(call_pos) = find_bl_in_fn_arm64(fn_bytes, layout.fn_va, layout.cave_va) else {
            return false;
        };
        if !read_u32(fn_bytes, call_pos + 4).is_some_and(is_w0_zero_branch_arm64) {
            return false;
        }
        let Some(orig_bl) =
            encode_b_arm64(layout.fn_va + call_pos as u64, layout.is_blocked_ip_va, true)
        else {
            return false;
        };
        data[layout.fn_fo + call_pos..layout.fn_fo + call_pos + 4]
            .copy_from_slice(&orig_bl.to_le_bytes());
        data[layout.cave_fo..layout.cave_fo + ARM64_DIAL_STUB_LEN].fill(0);
        true
    }

    #[cfg(test)]
    pub(super) fn patch_bytes_parts(data: &mut [u8]) -> (bool, bool) {
        let (_, Some(diag)) = patch_bytes_with_diag(data) else {
            return (false, false);
        };
        (
            diag.proxy_new == PartStatus::Patched,
            diag.safe_dial == PartStatus::Patched,
        )
    }

    pub(crate) fn patch_bytes_with_diag(data: &mut [u8]) -> (bool, Option<Diag>) {
        let Some(layouts) = locate_targets(data) else {
            return (false, None);
        };
        let arch = match layouts.arch {
            PeArch::Amd64 => "amd64",
            PeArch::Arm64 => "arm64",
        };
        let proxy_new = match (&layouts.proxy_new, layouts.proxy_err) {
            (Some(l), _) => match layouts.arch {
                PeArch::Amd64 => patch_proxy_new(data, l),
                PeArch::Arm64 => patch_proxy_new_arm64(data, l),
            },
            (None, Some(err)) => PartStatus::Failed(err),
            (None, None) => PartStatus::NotApplicable,
        };
        let safe_dial = match (&layouts.safe_dial, layouts.dial_err) {
            (Some(l), _) => match layouts.arch {
                PeArch::Amd64 => patch_safe_dial(data, l),
                PeArch::Arm64 => patch_safe_dial_arm64(data, l),
            },
            (None, Some(err)) => PartStatus::Failed(err),
            (None, None) => PartStatus::NotApplicable,
        };
        let changed = proxy_new == PartStatus::Patched || safe_dial == PartStatus::Patched;
        (
            changed,
            Some(Diag {
                arch,
                slack_len: layouts.slack_len,
                proxy_new,
                safe_dial,
            }),
        )
    }

    pub(crate) fn patch_bytes(data: &mut [u8]) -> bool {
        patch_bytes_with_diag(data).0
    }

    pub(crate) fn unpatch_bytes(data: &mut [u8]) -> bool {
        let Some(layouts) = locate_targets(data) else {
            return false;
        };
        let p1 = layouts.proxy_new.as_ref().is_some_and(|l| match layouts.arch {
            PeArch::Amd64 => unpatch_proxy_new(data, l),
            PeArch::Arm64 => unpatch_proxy_new_arm64(data, l),
        });
        let p2 = layouts.safe_dial.as_ref().is_some_and(|l| match layouts.arch {
            PeArch::Amd64 => unpatch_safe_dial(data, l),
            PeArch::Arm64 => unpatch_safe_dial_arm64(data, l),
        });
        p1 || p2
    }
}

pub(crate) fn patch_plugin_proxy_bytes(data: &mut [u8]) -> bool {
    plugin_proxy_patch::patch_bytes(data)
}

fn patch_plugin_proxy_logged(bin_path: &Path, data: &mut [u8]) -> bool {
    let (changed, diag) = plugin_proxy_patch::patch_bytes_with_diag(data);
    if let Some(diag) = diag {
        let has_failure = matches!(diag.proxy_new, plugin_proxy_patch::PartStatus::Failed(_))
            || matches!(diag.safe_dial, plugin_proxy_patch::PartStatus::Failed(_));
        if changed || has_failure {
            let name = bin_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("binary");
            crate::watchdog::log(&format!(
                "plugin_proxy: {} arch={} slack={} proxy_new={} safe_dial={}",
                name, diag.arch, diag.slack_len, diag.proxy_new, diag.safe_dial
            ));
        }
    }
    changed
}

pub(crate) fn unpatch_plugin_proxy_bytes(data: &mut [u8]) -> bool {
    plugin_proxy_patch::unpatch_bytes(data)
}

/// Points the language server's proxy lookup at [`PROXY_VAR_NEW`] and ensures
/// the embedded plugin credential proxy honors environment proxy variables.
///
/// Additive, so unlike `patch_binary` a miss is not fatal - `Ok(0)` when the
/// binary is already renamed, `Err` only when neither name is present, which
/// callers report rather than treat as a failed patch.
pub fn patch_proxy_var(bin_path: &Path) -> Result<usize, String> {
    patch_proxy_var_with(bin_path, true)
}

#[cfg(windows)]
pub(crate) fn ensure_proxy_patch(bin_path: &Path, kill_locked: bool) -> Result<bool, String> {
    let old_bytes = proxy_var_original();
    let _transaction = PatchLock::acquire(bin_path)?;
    let mut data = fs::read(bin_path).map_err(|e| e.to_string())?;
    let replaced = replace_all(&mut data, &old_bytes, PROXY_VAR_NEW.as_bytes());
    let plugin_changed = patch_plugin_proxy_logged(bin_path, &mut data);
    if replaced == 0 && !plugin_changed {
        return Ok(false);
    }
    if kill_locked {
        write_binary(bin_path, &data)?;
    } else {
        write_atomic(bin_path, &data).map_err(|e| e.to_string())?;
    }
    Ok(true)
}

pub(crate) fn patch_proxy_var_with(bin_path: &Path, kill_locked: bool) -> Result<usize, String> {
    let old_bytes = proxy_var_original();
    #[cfg(windows)]
    let _transaction = PatchLock::acquire(bin_path)?;
    let mut data = fs::read(bin_path).map_err(|e| e.to_string())?;
    let replaced = replace_all(&mut data, &old_bytes, PROXY_VAR_NEW.as_bytes());
    if replaced == 0 && count_occurrences(&data, PROXY_VAR_NEW.as_bytes()) == 0 {
        return Err("Сигнатура не найдена".to_string());
    }
    let plugin_changed = patch_plugin_proxy_logged(bin_path, &mut data);
    if replaced > 0 || plugin_changed {
        if kill_locked {
            write_binary(bin_path, &data)?;
        } else {
            write_atomic(bin_path, &data).map_err(|e| e.to_string())?;
        }
    }
    Ok(replaced)
}

/// Puts the standard name back and reverts the plugin proxy patch.
pub fn unpatch_proxy_var(bin_path: &Path) -> Result<usize, String> {
    let old_bytes = proxy_var_original();
    #[cfg(windows)]
    let _transaction = PatchLock::acquire(bin_path)?;
    let mut data = fs::read(bin_path).map_err(|e| e.to_string())?;
    let replaced = replace_all(&mut data, PROXY_VAR_NEW.as_bytes(), &old_bytes);
    let plugin_changed = unpatch_plugin_proxy_bytes(&mut data);
    if replaced == 0 && !plugin_changed {
        return if count_occurrences(&data, &old_bytes) > 0 {
            Ok(0)
        } else {
            Err("Сигнатура не найдена".to_string())
        };
    }
    write_binary(bin_path, &data)?;
    Ok(replaced)
}

/// What re-patching one binary found. The background watchdog needs to tell
/// these outcomes apart where menu 1 only needs success/failure:
///
/// - `SignatureMissing` is deliberately distinct from `Failed`. A signature
///   that is simply gone means a new or broken build this patcher does not
///   understand, and the right thing is to **leave it alone** so Antigravity
///   launches and shows its own error - that is the user's cue to fetch a newer
///   patcher. A `Failed` is transient (the file was locked mid-update) and is
///   worth retrying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepatchOutcome {
    /// Already patched; nothing was done.
    AlreadyPatched,
    /// Was reverted (typically by an app auto-update) and is now patched again.
    Repatched(usize),
    /// The signature is absent - do not touch it, let the app show its error.
    SignatureMissing,
    /// A transient failure, usually a file locked mid-update. Retry later.
    Failed(String),
    /// An additive edit is locked; retry without ever killing a working LS.
    Deferred(String),
}

/// Re-applies the rename to a binary that may have been reverted by an update.
///
/// Unlike `patch_binary`, this never conflates "nothing to patch because the
/// signature is gone" with "already patched": that distinction is the whole
/// point of the watchdog. `write_binary` still kills a process holding the file
/// open and retries, so a running-but-unpatched Language Server is replaced in
/// the same step - which is what enforces "no unpatched server keeps running"
/// without ever touching the editor shell.
pub fn repatch_if_needed(bin_path: &Path) -> RepatchOutcome {
    repatch_with(bin_path, true)
}

#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn repatch_before_launch(bin_path: &Path) -> RepatchOutcome {
    repatch_with(bin_path, false)
}

fn repatch_with(bin_path: &Path, kill_locked: bool) -> RepatchOutcome {
    #[cfg(windows)]
    let _transaction = match PatchLock::acquire(bin_path) {
        Ok(lock) => lock,
        Err(e) => return RepatchOutcome::Failed(e),
    };
    #[cfg(windows)]
    let updater_dirs = crate::watchdog::updater_dirs();
    #[cfg(windows)]
    if let Some(outcome) = defer_for_updater(&updater_dirs) {
        return outcome;
    }
    let (from, to) = field_signatures();
    let proxy_from = proxy_var_original();
    let mut data = match fs::read(bin_path) {
        Ok(d) => d,
        Err(e) => return RepatchOutcome::Failed(e.to_string()),
    };
    let replaced = replace_all(&mut data, &from, &to);
    // Both renames ride in one read and one write. An update restores both at
    // once, and a machine upgrading from a build that only knew the first one
    // gets the second here without a second pass over 150 MB.
    let proxy = replace_all(&mut data, &proxy_from, PROXY_VAR_NEW.as_bytes());
    let plugin_proxy = patch_plugin_proxy_logged(bin_path, &mut data);
    #[cfg(windows)]
    if replaced > 0 || proxy > 0 || plugin_proxy {
        if let Some(outcome) = defer_for_updater(&updater_dirs) {
            return outcome;
        }
    }
    if replaced == 0 {
        if count_occurrences(&data, &to) == 0 {
            return RepatchOutcome::SignatureMissing;
        }
        // The patch is in place; only the proxy channel was missing. Write for
        // that alone, but report what the watchdog cares about: nothing about
        // the unlock itself changed.
        //
        // `write_atomic`, deliberately not `write_binary`: the latter answers a
        // locked file by killing whatever holds it, and this edit is additive -
        // the server is unlocked and working, it just has no local-proxy route
        // yet. Killing a running language server mid-session for that is a worse
        // outcome than waiting; the file settles and the next poll retries.
        if proxy > 0 || plugin_proxy {
            if let Err(e) = write_atomic(bin_path, &data) {
                return RepatchOutcome::Deferred(e.to_string());
            }
        }
        return RepatchOutcome::AlreadyPatched;
    }
    let written = if kill_locked {
        write_binary(bin_path, &data)
    } else {
        write_atomic(bin_path, &data).map_err(|e| e.to_string())
    };
    match written {
        Ok(()) => RepatchOutcome::Repatched(replaced),
        Err(e) => RepatchOutcome::Failed(e),
    }
}

#[cfg(windows)]
fn defer_for_updater(dirs: &[PathBuf]) -> Option<RepatchOutcome> {
    let reason = match crate::launch_guard::updater_busy(dirs) {
        Ok(false) => return None,
        Ok(true) => "Antigravity update is still running".into(),
        Err(e) => format!("could not check Antigravity updater: {e}"),
    };
    Some(RepatchOutcome::Deferred(reason))
}

/// Parses a POSIX `#!` exec wrapper (such as Homebrew cask `.homebrew-command-wrappers/agy`)
/// and returns its absolute executable target plus any leading `KEY=VALUE` assignments.
/// Leaves our own Linux PAID CLI wrapper untouched so `paid_linux_entries::native_cli` owns it.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn parse_exec_wrapper(script: &str) -> Option<(PathBuf, Vec<(String, String)>)> {
    if script.contains("# AI Unlocker PAID CLI") {
        return None;
    }
    let mut lines = script.lines();
    if !lines.next()?.starts_with("#!") {
        return None;
    }

    fn take_token(mut rest: &str) -> Option<(String, &str)> {
        rest = rest.trim_start();
        if rest.is_empty() {
            return None;
        }
        let mut out = String::new();
        let mut chars = rest.char_indices();
        let mut quote: Option<char> = None;
        while let Some((idx, ch)) = chars.next() {
            match quote {
                Some('\'') => {
                    if ch == '\'' {
                        quote = None;
                    } else {
                        out.push(ch);
                    }
                }
                Some('"') => {
                    if ch == '"' {
                        quote = None;
                    } else if ch == '\\' {
                        let (_, escaped) = chars.next()?;
                        out.push(escaped);
                    } else {
                        out.push(ch);
                    }
                }
                None => {
                    if ch.is_whitespace() {
                        return Some((out, &rest[idx..]));
                    } else if ch == '\'' || ch == '"' {
                        quote = Some(ch);
                    } else if ch == '\\' {
                        let (_, escaped) = chars.next()?;
                        out.push(escaped);
                    } else {
                        out.push(ch);
                    }
                }
                Some(_) => unreachable!(),
            }
        }
        if quote.is_some() {
            return None;
        }
        Some((out, ""))
    }

    fn split_env_assignment(raw: &str) -> Option<(String, String)> {
        let (key, val) = raw.split_once('=')?;
        let mut chars = key.chars();
        let first = chars.next()?;
        if !(first.is_ascii_alphabetic() || first == '_') {
            return None;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        Some((key.to_string(), val.to_string()))
    }

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut rest = trimmed;
        let mut envs = Vec::new();
        let mut saw_exec = false;
        while let Some((tok, next)) = take_token(rest) {
            if tok == "exec" {
                saw_exec = true;
                rest = next;
                break;
            }
            if let Some(pair) = split_env_assignment(&tok) {
                envs.push(pair);
                rest = next;
                continue;
            }
            break;
        }
        if !saw_exec {
            continue;
        }
        let mut exec_rest = rest;
        let target = loop {
            let (tok, next) = take_token(exec_rest)?;
            if tok == "-a" {
                let (_, after_arg0) = take_token(next)?;
                exec_rest = after_arg0;
                continue;
            }
            if tok == "--" {
                exec_rest = next;
                break take_token(exec_rest)?.0;
            }
            break tok;
        };
        if target.starts_with('/') {
            return Some((PathBuf::from(target), envs));
        }
    }
    None
}

/// Resolves symlinks and unwraps small POSIX `#!` exec wrapper scripts (e.g. Homebrew cask
/// `command_wrapper`) to the real underlying binary and its wrapper env assignments.
#[cfg(unix)]
pub(crate) fn resolve_cli_wrapper_with_env(path: &Path) -> (PathBuf, Vec<(String, String)>) {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let Ok(meta) = fs::metadata(&canon) else {
        return (canon, Vec::new());
    };
    if !meta.is_file() || meta.len() > 8192 {
        return (canon, Vec::new());
    }
    let Ok(text) = fs::read_to_string(&canon) else {
        return (canon, Vec::new());
    };
    if let Some((target, envs)) = parse_exec_wrapper(&text) {
        if target.is_file() {
            let target = fs::canonicalize(&target).unwrap_or(target);
            if target != canon {
                return (target, envs);
            }
        }
    }
    (canon, Vec::new())
}

#[cfg(unix)]
pub(crate) fn resolve_cli_wrapper(path: &Path) -> PathBuf {
    resolve_cli_wrapper_with_env(path).0
}

/// Returns the backend binaries Antigravity IDE / VS Code keeps under `<home>/.gemini/bin`,
/// unwrapping any CLI wrapper so IDE patching always targets the real binary.
fn ide_gemini_bin_targets(home: &Path) -> Vec<PathBuf> {
    let bin = home.join(".gemini").join("bin");
    let mut out = Vec::new();
    for name in ["agy.exe", "agy"] {
        let p = bin.join(name);
        #[cfg(target_os = "linux")]
        let p = if name == "agy" {
            crate::paid_linux_entries::native_cli(p)
        } else {
            p
        };
        #[cfg(windows)]
        let p = if name == "agy" {
            crate::paid_wsl::native_cli(p)
        } else {
            p
        };
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Native binaries that carry the eligibility check, for a given install root.
///
/// The list is cross-platform on purpose: a Windows install never has the Linux
/// names and vice versa, and everything is filtered by `exists()`, so one list
/// serves both. On Linux the language-server filename carries a
/// `_linux_x64`-style platform suffix that can drift between builds, so instead
/// of hardcoding it the two `bin` directories are globbed for any
/// `language_server*` file - whatever the exact suffix, the signature scan then
/// decides whether it is really a target.
pub fn binary_targets(inst: &Path) -> Vec<PathBuf> {
    let resources = crate::resources_dir(inst);
    let resources_bin = resources.join("bin");
    let ext_bin = resources
        .join("app")
        .join("extensions")
        .join("antigravity")
        .join("bin");

    let agy = inst.join("agy");
    #[cfg(target_os = "linux")]
    let agy = crate::paid_linux_entries::native_cli(agy);
    #[cfg(windows)]
    let agy = crate::paid_wsl::native_cli(agy);
    let mut targets: Vec<PathBuf> = vec![
        // CLI: `agy.exe` on Windows, bare `agy` on Linux/macOS.
        inst.join("agy.exe"),
        agy,
        // Desktop's own language server.
        resources_bin.join("language_server.exe"),
        resources_bin.join("language_server"),
        // IDE's bundled language server, Windows-named.
        ext_bin.join("language_server_windows_x64.exe"),
        ext_bin.join("language_server.exe"),
    ];

    // Any other `language_server*` in the two bin dirs - catches the Linux/macOS
    // platform-suffixed names (`language_server_linux_x64`, `..._darwin_arm64`, …)
    // without pinning the exact spelling.
    for dir in [&ext_bin, &resources_bin] {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                // Never a patch temp: `language_server_linux_x64.<pid>.agtmp`
                // matches the prefix for the second or so it exists.
                let is_ls = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("language_server") && !n.ends_with(TEMP_SUFFIX));
                if is_ls && path.is_file() && !targets.contains(&path) {
                    targets.push(path);
                }
            }
        }
    }

    // IDE 2.6.0 carries no language server of its own: its `agy` extension
    // downloads the backend into the user's `~/.gemini/bin`. That file is the
    // IDE's, so the IDE's row reads and patches it (G85).
    if resources
        .join("app")
        .join("extensions")
        .join("agy")
        .is_dir()
    {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from);
        if let Some(home) = home {
            for p in ide_gemini_bin_targets(&home) {
                if !targets.contains(&p) {
                    targets.push(p);
                }
            }
        }
    }

    targets.retain(|p| p.exists());

    // On Unix a CLI like `agy` is frequently a symlink in a PATH dir pointing at
    // the real binary (or a Homebrew cask `.homebrew-command-wrappers/agy` script
    // that `exec`s it); resolve it so the patch edits the actual file, and dedup
    // by the resolved path so the same file reached two ways is not patched twice.
    #[cfg(unix)]
    {
        let mut seen = std::collections::HashSet::new();
        targets = targets
            .into_iter()
            .map(|p| resolve_cli_wrapper(&p))
            .filter(|p| seen.insert(p.clone()))
            .collect();
    }

    targets.dedup();
    targets
}

/// Closes Antigravity before a patch run.
///
/// Silent: the only caller left is the window's worker thread, which has no
/// console to print to and reports the step in the log pane itself. The one
/// second afterwards is functional, not cosmetic — `taskkill` returns before the
/// image handle is actually released.
pub fn kill_affected_processes() {
    kill_platform_processes();
    thread::sleep(Duration::from_millis(1000));
}

/// Stops the language server / CLI so their files can be replaced. Never the
/// editor shell itself - that would lose the user's unsaved work (D9).
#[cfg(target_os = "windows")]
fn kill_platform_processes() {
    let processes = [
        "Antigravity.exe",
        "Antigravity CLI.exe",
        "Antigravity IDE.exe",
        "agy.exe",
        "language_server.exe",
        "language_server_windows_x64.exe",
    ];
    for p in processes.iter() {
        let mut cmd = Command::new("taskkill");
        cmd.args(["/F", "/IM", p])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        crate::utils::no_window(&mut cmd).output().ok();
    }
}

/// The Linux/macOS side. The language server is the process holding the file
/// open; it is matched by the binary's basename via `pkill -f` so whatever the
/// platform suffix is (`language_server_linux_x64`), it is caught. The `agy` CLI
/// and the two language-server basenames are killed; the editor shell is left
/// running, same rule as Windows.
#[cfg(target_os = "macos")]
fn kill_platform_processes() {
    crate::macos::kill_processes(None, &["language_server", "/agy"]);
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
fn kill_platform_processes() {
    // -f matches against the whole command line, so a full install path still
    // matches; the patterns are the binary basenames the patcher targets.
    let patterns = ["language_server", "/agy"];
    for pat in patterns.iter() {
        Command::new("pkill")
            .args(["-f", pat])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok();
    }
}

/// Outcome of patching the native binaries of one install.
pub struct BinarySummary {
    /// Binaries that are now in the patched state (freshly patched or already so).
    pub ok: usize,
    /// Binaries where the signature could not be found or written.
    pub failed: usize,
    /// The last failure, so the caller can name it without this module printing.
    pub last_error: Option<String>,
    /// Binaries that now read the private proxy variable ([`PROXY_VAR_NEW`]).
    ///
    /// Tracked separately because it is the precondition for writing that
    /// variable at all: a build whose proxy literal this patcher does not
    /// recognise would otherwise get a variable no process ever reads, and the
    /// local-proxy route would be silently dead rather than reported.
    pub proxy_var: usize,
    /// True when a proxy-var rename failed for a reason that is **not** "the
    /// literal is not in this build".
    ///
    /// The two need telling apart because they need opposite advice. A missing
    /// literal means a new Antigravity this patcher does not understand: the
    /// user needs a newer unlocker. A locked file - antivirus holding
    /// `language_server.exe`, a denied write - means "close Antigravity and run
    /// it again". Reporting the second as the first sends the user looking for
    /// an update that does not exist.
    pub proxy_var_retryable: bool,
}

impl BinarySummary {
    pub fn total(&self) -> usize {
        self.ok + self.failed
    }
}

pub fn patch_all_binaries(inst: &Path) -> BinarySummary {
    let mut summary = BinarySummary {
        ok: 0,
        failed: 0,
        last_error: None,
        proxy_var: 0,
        proxy_var_retryable: false,
    };
    for bin in binary_targets(inst) {
        let label = bin
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        // Deliberately silent. The caller prints one progress line per install
        // and then its result on the same row; a line from here lands in the
        // middle of it and pushes the result onto its own. Failures are not
        // lost - they are counted here and named by `binary_failure_message`.
        match patch_binary(inst, &bin) {
            Ok(_) => summary.ok += 1,
            Err(e) => {
                summary.failed += 1;
                summary.last_error = Some(format!("{}: {}", label, e));
            }
        }
        // Additive and separately judged: a binary whose proxy literal is not
        // where this build expects it is still unlocked, so it never touches
        // `failed`. `Ok(0)` is "already renamed", which counts as carrying it.
        match patch_proxy_var(&bin) {
            Ok(_) => summary.proxy_var += 1,
            // `rewrite` says "Сигнатура не найдена" for a literal that is not
            // there and anything else for an I/O problem. Only the second is
            // worth telling the user to retry.
            Err(e) if !e.contains("Сигнатура") => summary.proxy_var_retryable = true,
            Err(_) => {}
        }
    }
    summary
}

/// What a read-only look at one install found. Nothing here writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileState {
    /// The patched name is present - this file is done.
    Patched,
    /// The original name is present and the patched one is not.
    Unpatched,
    /// Neither name is there: a build we do not know how to patch.
    SignatureMissing,
    /// Could not be read at all (missing file, permissions).
    Unreadable(String),
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallState {
    pub files: Vec<(std::path::PathBuf, FileState)>,
}

#[allow(dead_code)]
impl InstallState {
    /// True only when every native binary we know about is patched.
    pub fn fully_patched(&self) -> bool {
        !self.files.is_empty()
            && self
                .files
                .iter()
                .all(|(_, state)| *state == FileState::Patched)
    }

    /// True when some are patched and some are not - what an interrupted run
    /// or a half-finished auto-update leaves behind.
    pub fn partially_patched(&self) -> bool {
        let has_patched = self
            .files
            .iter()
            .any(|(_, state)| *state == FileState::Patched);
        let has_not_patched = self
            .files
            .iter()
            .any(|(_, state)| *state != FileState::Patched);
        has_patched && has_not_patched
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

const INSPECT_CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB stream buffer

fn contains_subslice(data: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if data.len() < needle.len() {
        return false;
    }
    // First-byte skip rather than `windows(k).any(..)`. The Language Server is
    // ~150 MB and this runs over the whole of it twice per install, so the naive
    // form costs a comparison per byte per needle; anchoring on the first byte
    // turns almost all of them into one.
    let first = needle[0];
    let last = data.len() - needle.len();
    let mut i = 0;
    while i <= last {
        match data[i..=last].iter().position(|b| *b == first) {
            Some(off) => {
                let at = i + off;
                if &data[at..at + needle.len()] == needle {
                    return true;
                }
                i = at + 1;
            }
            None => return false,
        }
    }
    false
}

const INSPECT_CACHE_SETTLE: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum CachedVerdict {
    Patched,
    Unpatched,
    SignatureMissing,
}

impl From<CachedVerdict> for FileState {
    fn from(v: CachedVerdict) -> Self {
        match v {
            CachedVerdict::Patched => FileState::Patched,
            CachedVerdict::Unpatched => FileState::Unpatched,
            CachedVerdict::SignatureMissing => FileState::SignatureMissing,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct CachedInspect {
    size: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    verdict: CachedVerdict,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct InspectCacheData {
    entries: std::collections::HashMap<String, CachedInspect>,
}

fn inspect_cache_path() -> Option<PathBuf> {
    let dir = crate::dns_forwarder::log_dir();
    (!dir.as_os_str().is_empty()).then(|| dir.join("inspect-cache.json"))
}

fn inspect_cache() -> &'static std::sync::Mutex<InspectCacheData> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<InspectCacheData>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        let data = inspect_cache_path()
            .and_then(|p| fs::read(&p).ok())
            .and_then(|bytes| serde_json::from_slice::<InspectCacheData>(&bytes).ok())
            .unwrap_or_default();
        std::sync::Mutex::new(data)
    })
}

fn save_inspect_cache(data: &InspectCacheData) {
    let Some(path) = inspect_cache_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec(data) {
        let tmp = path.with_extension("json.tmp");
        if fs::write(&tmp, bytes).is_ok() {
            let _ = fs::rename(&tmp, &path);
        }
    }
}

fn invalidate_inspect_cache(bin_path: &Path) {
    let key = bin_path.to_string_lossy().into_owned();
    if let Ok(mut guard) = inspect_cache().lock() {
        if guard.entries.remove(&key).is_some() {
            save_inspect_cache(&guard);
        }
    }
}

fn settled_stamp(bin_path: &Path, now: std::time::SystemTime) -> Option<(u64, u64, u32)> {
    let meta = fs::metadata(bin_path).ok()?;
    let mtime = meta.modified().ok()?;
    let age = now.duration_since(mtime).ok()?;
    if age < INSPECT_CACHE_SETTLE {
        return None;
    }
    let since_epoch = mtime.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some((meta.len(), since_epoch.as_secs(), since_epoch.subsec_nanos()))
}

fn inspect_file_cached_in(
    bin_path: &Path,
    cache: &mut InspectCacheData,
    now: std::time::SystemTime,
    persist: bool,
) -> FileState {
    let key = bin_path.to_string_lossy().into_owned();
    let stamp = settled_stamp(bin_path, now);
    if let Some((size, secs, nanos)) = stamp {
        if let Some(hit) = cache.entries.get(&key) {
            if hit.size == size && hit.mtime_secs == secs && hit.mtime_nanos == nanos {
                return hit.verdict.into();
            }
        }
    }
    let state = inspect_file_stream(bin_path, INSPECT_CHUNK_SIZE);
    if let Some((size, secs, nanos)) = stamp {
        let verdict = match state {
            FileState::Patched => Some(CachedVerdict::Patched),
            FileState::Unpatched => Some(CachedVerdict::Unpatched),
            FileState::SignatureMissing => Some(CachedVerdict::SignatureMissing),
            FileState::Unreadable(_) => None,
        };
        if let Some(verdict) = verdict {
            cache.entries.insert(
                key,
                CachedInspect {
                    size,
                    mtime_secs: secs,
                    mtime_nanos: nanos,
                    verdict,
                },
            );
            if cache.entries.len() > 128 {
                cache.entries.clear();
            }
            if persist {
                save_inspect_cache(cache);
            }
        }
    }
    state
}

/// Inspects one binary file on disk in a streaming manner using a 1 MiB buffer
/// with overlap to prevent missing matches at buffer boundaries, using a safe
/// settled `(size, mtime)` cache for unchanged files.
#[allow(dead_code)]
pub fn inspect_file(bin_path: &Path) -> FileState {
    let now = std::time::SystemTime::now();
    if let Ok(mut guard) = inspect_cache().lock() {
        inspect_file_cached_in(bin_path, &mut guard, now, true)
    } else {
        inspect_file_stream(bin_path, INSPECT_CHUNK_SIZE)
    }
}

fn inspect_file_stream(bin_path: &Path, chunk_size: usize) -> FileState {
    let (unpatched, patched) = field_signatures();
    inspect_rename(bin_path, chunk_size, &unpatched, &patched)
}

/// Older installs may have the eligibility rename but no private proxy lookup.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn inspect_proxy_var(bin_path: &Path) -> FileState {
    inspect_rename(
        bin_path,
        INSPECT_CHUNK_SIZE,
        &proxy_var_original(),
        PROXY_VAR_NEW.as_bytes(),
    )
}

fn inspect_rename(
    bin_path: &Path,
    chunk_size: usize,
    unpatched: &[u8],
    patched: &[u8],
) -> FileState {
    let max_needle = unpatched.len().max(patched.len());
    let overlap_len = max_needle.saturating_sub(1);

    let mut file = match fs::File::open(bin_path) {
        Ok(f) => f,
        Err(e) => return FileState::Unreadable(e.to_string()),
    };

    use std::io::Read;
    let mut buf = vec![0u8; chunk_size.max(max_needle)];
    let mut overlap = 0;
    let mut found_unpatched = false;

    loop {
        let mut bytes_read = 0;
        while overlap + bytes_read < buf.len() {
            match file.read(&mut buf[overlap + bytes_read..]) {
                Ok(0) => break,
                Ok(n) => bytes_read += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return FileState::Unreadable(e.to_string()),
            }
        }

        if bytes_read == 0 {
            break;
        }

        let valid_len = overlap + bytes_read;
        let slice = &buf[..valid_len];
        if contains_subslice(slice, patched) {
            return FileState::Patched;
        }
        if !found_unpatched && contains_subslice(slice, unpatched) {
            found_unpatched = true;
        }

        if overlap + bytes_read < buf.len() {
            break;
        }

        overlap = overlap_len.min(valid_len);
        buf.copy_within(valid_len - overlap..valid_len, 0);
    }

    if found_unpatched {
        FileState::Unpatched
    } else {
        FileState::SignatureMissing
    }
}

/// Reads every native binary of one install and reports whether each carries the
/// patched name. Read-only: opens files for reading, writes nothing, spawns no
/// child process, kills no process.
#[allow(dead_code)]
pub fn inspect_install(install: &std::path::Path) -> InstallState {
    let targets = binary_targets(install);
    let mut files = Vec::with_capacity(targets.len());
    for target in targets {
        let state = inspect_file(&target);
        files.push((target, state));
    }
    InstallState { files }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_rename_is_independent_of_the_eligibility_marker() {
        let path = std::env::temp_dir().join(format!("agy-proxy-{}", crate::paid::next_conn_id()));
        fs::write(&path, b"..inexigible..https_proxy..").unwrap();
        assert_eq!(inspect_file(&path), FileState::Patched);
        assert_eq!(inspect_proxy_var(&path), FileState::Unpatched);
        fs::write(&path, b"..inexigible..AG_LS_PROXY..").unwrap();
        assert_eq!(inspect_proxy_var(&path), FileState::Patched);
        fs::write(&path, b"..inexigible..").unwrap();
        assert_eq!(inspect_proxy_var(&path), FileState::SignatureMissing);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn filter_relaunch_args_keeps_cdp_and_safe_user_flags_and_drops_unsafe() {
        let input: Vec<String> = [
            "--remote-debugging-port=9222",
            "--remote-debugging-port",
            "9223",
            "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-pipe",
            r"--user-data-dir=C:\Users\O'Brien\My Data",
            "--disable-gpu",
            "--proxy-server=http://evil:1234",
            "--no-proxy-server",
            "--host-resolver-rules=bad",
            "--open-url",
            "antigravity://oauth?code=123",
            "--updated",
            "--squirrel-firstrun",
            r"D:\proj",
            "--remote-debugging-port=abc",
            "--remote-debugging-port=0",
            "--remote-debugging-port",
            "0",
            "--user-data-dir=C:\\bad\npath",
            "--locale=en\r-US",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let filtered = filter_relaunch_args(&input);
        assert_eq!(
            filtered,
            vec![
                "--remote-debugging-port=9222",
                "--remote-debugging-port",
                "9223",
                "--remote-debugging-address=127.0.0.1",
                "--remote-debugging-pipe",
                r"--user-data-dir=C:\Users\O'Brien\My Data",
                "--disable-gpu",
            ]
        );
    }

    #[test]
    fn is_child_process_args_detects_chromium_and_node_workers() {
        let to_vec = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(is_child_process_args(&to_vec(&["--type=renderer"])));
        assert!(is_child_process_args(&to_vec(&["--type=gpu-process"])));
        assert!(is_child_process_args(&to_vec(&[
            "--ms-enable-electron-run-as-node"
        ])));
        assert!(is_child_process_args(&to_vec(&[
            "--import=file:///C:/sdk/sidecar_sdk/register_loader.js"
        ])));
        assert!(is_child_process_args(&to_vec(&[
            r"C:\app\resources\app\out\bootstrap-fork.js"
        ])));
        assert!(!is_child_process_args(&to_vec(&[])));
        assert!(!is_child_process_args(&to_vec(&[
            "--remote-debugging-port=9222",
            "--disable-gpu",
        ])));
    }

    #[test]
    fn windows_arg_quoting_round_trips_spaces_quotes_and_backslashes() {
        let args: Vec<String> = [
            "--remote-debugging-port=9222",
            r"--user-data-dir=C:\Users\O'Brien\My Data\",
            r#"--enable-features=Foo"Bar"#,
            r"trailing\",
            "plain",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let formatted = format_windows_args(&args);
        assert_eq!(split_windows_args(&formatted), args);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn capture_launch_args_reads_live_process_without_crashing() {
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let cmdline = process_cmdline_query(unsafe { GetCurrentProcess() })
            .expect("NtQueryInformationProcess should read current process command line");
        assert!(!cmdline.trim().is_empty());
        assert!(capture_launch_args(Path::new(r"C:\definitely-missing\Antigravity.exe")).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn competing_writers_wait_then_read_the_committed_patch() {
        let path =
            std::env::temp_dir().join(format!("ag_patch_transaction_{}.bin", std::process::id()));
        fs::write(&path, b"..ineligible..https_proxy..").unwrap();
        let lock = PatchLock::acquire(&path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let other = path.clone();
        let worker = std::thread::spawn(move || {
            tx.send(repatch_before_launch(&other)).unwrap();
        });
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(150)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        assert_eq!(fs::read(&path).unwrap(), b"..ineligible..https_proxy..");
        drop(lock);
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            RepatchOutcome::Repatched(1)
        );
        worker.join().unwrap();
        assert_eq!(repatch_before_launch(&path), RepatchOutcome::AlreadyPatched);
        assert_eq!(fs::read(&path).unwrap(), b"..inexigible..AG_LS_PROXY..");
        fs::remove_file(path).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_locked_proxy_only_edit_is_deferred_and_retried() {
        use std::os::windows::fs::OpenOptionsExt;
        let path =
            std::env::temp_dir().join(format!("ag_proxy_deferred_{}.bin", std::process::id()));
        fs::write(&path, b"..inexigible..https_proxy..").unwrap();
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        assert!(matches!(
            repatch_if_needed(&path),
            RepatchOutcome::Deferred(_)
        ));
        assert_eq!(fs::read(&path).unwrap(), b"..inexigible..https_proxy..");
        drop(reader);
        assert_eq!(repatch_if_needed(&path), RepatchOutcome::AlreadyPatched);
        assert_eq!(fs::read(&path).unwrap(), b"..inexigible..AG_LS_PROXY..");
        fs::remove_file(path).unwrap();
    }

    /// What this machine's installs look like right now, read-only.
    ///
    /// The one question a new Antigravity release asks: are both renames still
    /// there to make? `SignatureMissing` on a fresh install means the proto
    /// field moved and the patcher needs a new signature before the version is
    /// shipped (kb/patch.md); `Unpatched` means it is simply not applied yet.
    /// Reads and prints, asserts nothing about the answer - all four states are
    /// legitimate depending on what the user has done.
    ///
    ///     cargo test inspects_the_installs_on_this_machine -- --ignored --nocapture
    #[test]
    #[ignore = "reads the real installs on this machine; run with --ignored"]
    fn inspects_the_installs_on_this_machine() {
        let installs = crate::discover_installs_fast();
        println!("установок найдено: {}", installs.len());
        for install in &installs {
            println!(
                "\n{} — {}",
                crate::install_label(install),
                install.display()
            );
            for (path, state) in inspect_install(install).files {
                // The second rename is not part of `FileState` (it is not what
                // decides eligibility), and it is the half a new build is just
                // as free to move. Read straight off the bytes.
                let bytes = fs::read(&path).unwrap_or_default();
                let proxy = if contains_subslice(&bytes, PROXY_VAR_NEW.as_bytes()) {
                    "AG_LS_PROXY"
                } else if contains_subslice(&bytes, &proxy_var_original()) {
                    "не переименован"
                } else {
                    "ЛИТЕРАЛА НЕТ"
                };
                println!(
                    "  {:?}  прокси-переменная: {}  — {}",
                    state,
                    proxy,
                    path.file_name().unwrap_or_default().to_string_lossy()
                );
            }
        }
    }

    #[test]
    fn replaces_every_occurrence() {
        let mut data = b"xxineligibleyyineligible".to_vec();
        assert_eq!(replace_all(&mut data, b"ineligible", b"inexigible"), 2);
        assert_eq!(&data, b"xxinexigibleyyinexigible");
    }

    #[test]
    fn matches_at_the_very_end_of_the_buffer() {
        // The previous implementation used `0..len - needle.len()`, which
        // silently skipped a match sitting at the last possible offset.
        let mut data = b"padineligible".to_vec();
        assert_eq!(replace_all(&mut data, b"ineligible", b"inexigible"), 1);
        assert_eq!(&data, b"padinexigible");
    }

    #[test]
    fn shorter_than_needle_is_not_a_panic() {
        let mut data = b"abc".to_vec();
        assert_eq!(replace_all(&mut data, b"ineligible", b"inexigible"), 0);
        assert_eq!(count_occurrences(&data, b"ineligible"), 0);
    }

    /// The watchdog's four outcomes, on real files. The signature strings are
    /// obfuscated in the binary but plain here in the test fixtures - the point
    /// is the classification, not the literals.
    #[test]
    fn repatch_classifies_each_case() {
        let dir = std::env::temp_dir().join("ag_repatch_test");
        fs::create_dir_all(&dir).expect("temp dir");

        // Reverted by an update: contains the original field name → re-patched.
        let reverted = dir.join("reverted.bin");
        fs::write(&reverted, b"..ineligible..ineligible..").unwrap();
        assert_eq!(repatch_if_needed(&reverted), RepatchOutcome::Repatched(2));
        // And now it reads back as patched, so a second pass is a no-op.
        assert_eq!(repatch_if_needed(&reverted), RepatchOutcome::AlreadyPatched);

        // A build whose signature is gone entirely: left untouched on purpose.
        let unknown = dir.join("unknown.bin");
        fs::write(&unknown, b"a totally different binary layout").unwrap();
        assert_eq!(
            repatch_if_needed(&unknown),
            RepatchOutcome::SignatureMissing
        );
        // Crucially it was NOT modified - the app must run and show its error.
        assert_eq!(
            fs::read(&unknown).unwrap(),
            b"a totally different binary layout"
        );

        // A path that does not exist is a failure, not a missing signature:
        // "retry", never "give up and hide the error".
        match repatch_if_needed(&dir.join("nope.bin")) {
            RepatchOutcome::Failed(_) => {}
            other => panic!("expected Failed, got {:?}", other),
        }

        fs::remove_dir_all(&dir).ok();
    }

    /// End-to-end check against the installed Language Server: patch a copy,
    /// confirm the signature is found, the file size is untouched and the
    /// revert is byte-exact. Heavy (copies ~140 MB), so run it explicitly:
    ///   cargo test --bin ag_unlocker -- --ignored
    ///
    /// The copy is reverted to stock first. Any machine that has actually run
    /// this tool has an already-patched Language Server, and without that step
    /// the test only ever passed on a pristine install - which is the machine
    /// least likely to be running it.
    #[test]
    #[ignore]
    fn patches_and_reverts_the_installed_language_server() {
        let Ok(local) = std::env::var("LOCALAPPDATA") else {
            return;
        };
        let src = Path::new(&local)
            .join("Programs")
            .join("Antigravity")
            .join("resources")
            .join("bin")
            .join("language_server.exe");
        if !src.exists() {
            return;
        }

        let tmp = std::env::temp_dir().join("ag_unlocker_ls_patch_test.exe");
        fs::copy(&src, &tmp).expect("copy language server");
        unpatch_proxy_var(&tmp).ok();
        unpatch_binary(&tmp).ok();
        let original = fs::read(&tmp).expect("read stock copy");
        assert!(
            count_occurrences(&original, b"ineligible") > 0,
            "could not get the copy back to stock"
        );

        let patched = patch_binary(Path::new(""), &tmp).expect("signature found");
        assert!(patched > 0, "no occurrences replaced");
        let after = fs::read(&tmp).expect("read patched");
        assert_eq!(after.len(), original.len(), "patch changed the file size");
        assert_eq!(count_occurrences(&after, b"ineligible"), 0);
        assert_eq!(count_occurrences(&after, b"inexigible"), patched);

        // The proxy channel, on the real Go binary: the lower-case literal that
        // `httpproxy.getEnvAny` reads second is renamed, the upper-case one it
        // reads first is left for the user, and nothing else moves.
        let proxied = patch_proxy_var(&tmp).expect("proxy literal found");
        assert!(proxied > 0, "no proxy literal replaced");
        let after = fs::read(&tmp).expect("read patched");
        assert_eq!(after.len(), original.len(), "proxy rename changed the size");
        assert_eq!(count_occurrences(&after, b"https_proxy"), 0);
        assert_eq!(
            count_occurrences(&after, b"HTTPS_PROXY"),
            count_occurrences(&original, b"HTTPS_PROXY"),
            "the user's own variable name must be untouched"
        );

        // Re-running must be a no-op, not an error.
        assert_eq!(patch_binary(Path::new(""), &tmp).expect("idempotent"), 0);
        assert_eq!(patch_proxy_var(&tmp).expect("idempotent"), 0);

        assert_eq!(unpatch_proxy_var(&tmp).expect("revert proxy"), proxied);
        assert_eq!(unpatch_binary(&tmp).expect("revert"), patched);
        assert_eq!(fs::read(&tmp).expect("read reverted"), original);

        let _ = fs::remove_file(&tmp);
    }

    /// The whole edit rests on the two names being the same length: a byte
    /// longer and every offset after it in a 150 MB PE moves. Cheap to assert,
    /// impossible to notice by eye when someone renames the variable.
    #[test]
    fn the_private_proxy_name_is_the_same_length_as_the_one_it_replaces() {
        assert_eq!(PROXY_VAR_NEW.len(), "https_proxy".len());
        // Upper-case `HTTPS_PROXY` stays untouched on purpose: it is looked up
        // first, so a proxy the user set themselves still wins (I54). The name
        // the tool writes is this same constant by definition
        // (`endpoint::PROXY_ENV_VAR`), so the two cannot drift apart.
        assert_ne!(PROXY_VAR_NEW, "HTTPS_PROXY");
        assert_ne!(PROXY_VAR_NEW, crate::endpoint::LEGACY_PROXY_ENV_VAR);
    }

    /// Both renames on one buffer, and back. The proxy rename must not disturb
    /// the eligibility one, and the revert must be byte-exact - the file is a
    /// signed-by-nobody 150 MB executable and a stray byte is unlaunchable.
    #[test]
    fn the_proxy_rename_round_trips_beside_the_eligibility_one() {
        let dir = std::env::temp_dir().join("ag_proxyvar_test");
        fs::create_dir_all(&dir).expect("temp dir");
        let bin = dir.join("both.bin");
        let original = b"..ineligible..https_proxy..HTTPS_PROXY..https_proxy..".to_vec();
        fs::write(&bin, &original).unwrap();

        assert_eq!(patch_binary(Path::new(""), &bin).expect("gate"), 1);
        assert_eq!(patch_proxy_var(&bin).expect("proxy var"), 2);
        let after = fs::read(&bin).unwrap();
        assert_eq!(after.len(), original.len(), "size changed");
        assert_eq!(count_occurrences(&after, b"https_proxy"), 0);
        assert_eq!(
            count_occurrences(&after, b"HTTPS_PROXY"),
            1,
            "the user's own variable name must survive"
        );
        // Re-running either one is a no-op, not an error.
        assert_eq!(patch_proxy_var(&bin).expect("idempotent"), 0);

        assert_eq!(unpatch_proxy_var(&bin).expect("revert proxy"), 2);
        assert_eq!(unpatch_binary(&bin).expect("revert gate"), 1);
        assert_eq!(fs::read(&bin).unwrap(), original);

        fs::remove_dir_all(&dir).ok();
    }

    /// A build whose proxy literal is missing is not a failed patch: the unlock
    /// still applies, only the local-proxy route is unavailable, and the caller
    /// has to be able to tell those apart to avoid writing a dead variable.
    #[test]
    fn a_missing_proxy_literal_is_an_error_not_a_silent_success() {
        let dir = std::env::temp_dir().join("ag_proxyvar_missing_test");
        fs::create_dir_all(&dir).expect("temp dir");
        let bin = dir.join("gate_only.bin");
        fs::write(&bin, b"..ineligible..").unwrap();

        assert!(patch_binary(Path::new(""), &bin).is_ok());
        assert!(patch_proxy_var(&bin).is_err());

        fs::remove_dir_all(&dir).ok();
    }

    /// The watchdog's job after an update that restored both names, and after an
    /// upgrade from a build that only knew the eligibility one.
    #[test]
    fn repatch_restores_the_proxy_name_too() {
        let dir = std::env::temp_dir().join("ag_repatch_proxy_test");
        fs::create_dir_all(&dir).expect("temp dir");

        // An update put the stock binary back: both names are stock again.
        let updated = dir.join("updated.bin");
        fs::write(&updated, b"..ineligible..https_proxy..").unwrap();
        assert_eq!(repatch_if_needed(&updated), RepatchOutcome::Repatched(1));
        assert_eq!(
            count_occurrences(&fs::read(&updated).unwrap(), b"https_proxy"),
            0
        );

        // Patched by <= 2.11.0_4: unlocked, but on the stock proxy channel. The
        // unlock is unchanged, so the outcome stays `AlreadyPatched`, and the
        // proxy name is fixed up in the same pass.
        let legacy = dir.join("legacy.bin");
        fs::write(&legacy, b"..inexigible..https_proxy..").unwrap();
        assert_eq!(repatch_if_needed(&legacy), RepatchOutcome::AlreadyPatched);
        let after = fs::read(&legacy).unwrap();
        assert_eq!(count_occurrences(&after, b"https_proxy"), 0);
        assert_eq!(count_occurrences(&after, PROXY_VAR_NEW.as_bytes()), 1);
        // And a second pass writes nothing more.
        assert_eq!(repatch_if_needed(&legacy), RepatchOutcome::AlreadyPatched);
        assert_eq!(fs::read(&legacy).unwrap(), after);

        fs::remove_dir_all(&dir).ok();
    }

    /// A temp a killed writer left behind goes on the next write; one young
    /// enough to be another patcher's, and anything that is not a temp of this
    /// file, stay.
    #[test]
    fn a_stale_temp_is_swept_and_a_fresh_one_is_not() {
        let dir = std::env::temp_dir().join("ag_sweep_temps");
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("language_server.exe");
        fs::write(&target, b"x").unwrap();
        let stale = dir.join("language_server.exe.1234.agtmp");
        let fresh = dir.join("language_server.exe.5678.agtmp");
        let other = dir.join("webm_encoder.exe.1234.agtmp");
        for f in [&stale, &fresh, &other] {
            fs::write(f, b"partial").unwrap();
        }
        let old = std::time::SystemTime::now() - Duration::from_secs(3600);
        for f in [&stale, &other] {
            fs::File::options()
                .write(true)
                .open(f)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        sweep_stale_temps(&target);
        assert!(!stale.exists(), "an hour-old temp of this file is swept");
        assert!(fresh.exists(), "a young one may be another writer's");
        assert!(other.exists(), "another file's temp is not ours to judge");
        assert!(target.exists());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn round_trip_restores_the_original_bytes() {
        let original = b"a ineligible b ineligible_tiers c".to_vec();
        let mut data = original.clone();
        replace_all(&mut data, b"ineligible", b"inexigible");
        assert_ne!(data, original);
        replace_all(&mut data, b"inexigible", b"ineligible");
        assert_eq!(data, original);
    }

    #[test]
    fn inspect_matches_across_buffer_boundary() {
        let dir = std::env::temp_dir().join("ag_inspect_boundary_test");
        fs::create_dir_all(&dir).expect("temp dir");

        let chunk_size = 1024 * 1024;
        let file_len = chunk_size + 100;
        let mut data = vec![b'x'; file_len];

        let offset = chunk_size - 5;
        data[offset..offset + 10].copy_from_slice(b"inexigible");

        let bin = dir.join("boundary_patched.bin");
        fs::write(&bin, &data).expect("write file");
        assert_eq!(inspect_file(&bin), FileState::Patched);

        data[offset..offset + 10].copy_from_slice(b"ineligible");
        let bin_unpatched = dir.join("boundary_unpatched.bin");
        fs::write(&bin_unpatched, &data).expect("write file");
        assert_eq!(inspect_file(&bin_unpatched), FileState::Unpatched);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn inspect_missing_signature_when_neither_present() {
        let dir = std::env::temp_dir().join("ag_inspect_missing_test");
        fs::create_dir_all(&dir).expect("temp dir");
        let bin = dir.join("neither.bin");
        fs::write(&bin, b"some content without any known signatures").expect("write");

        assert_eq!(inspect_file(&bin), FileState::SignatureMissing);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn inspect_unreadable_on_nonexistent_path() {
        let missing = PathBuf::from("this_file_definitely_does_not_exist_xyz_12345.exe");
        match inspect_file(&missing) {
            FileState::Unreadable(reason) => {
                assert!(!reason.is_empty(), "reason should not be empty");
            }
            other => panic!("expected FileState::Unreadable, got {:?}", other),
        }
    }

    #[test]
    fn install_state_evaluates_fully_and_partially_patched() {
        // Empty
        let empty = InstallState { files: vec![] };
        assert!(empty.is_empty());
        assert!(!empty.fully_patched());
        assert!(!empty.partially_patched());

        // All patched
        let all_patched = InstallState {
            files: vec![
                (PathBuf::from("a.exe"), FileState::Patched),
                (PathBuf::from("b.exe"), FileState::Patched),
            ],
        };
        assert!(!all_patched.is_empty());
        assert!(all_patched.fully_patched());
        assert!(!all_patched.partially_patched());

        // None patched (all unpatched)
        let all_unpatched = InstallState {
            files: vec![
                (PathBuf::from("a.exe"), FileState::Unpatched),
                (PathBuf::from("b.exe"), FileState::Unpatched),
            ],
        };
        assert!(!all_unpatched.fully_patched());
        assert!(!all_unpatched.partially_patched());

        // Some patched, some unpatched
        let mixed = InstallState {
            files: vec![
                (PathBuf::from("a.exe"), FileState::Patched),
                (PathBuf::from("b.exe"), FileState::Unpatched),
            ],
        };
        assert!(!mixed.fully_patched());
        assert!(mixed.partially_patched());

        // Some patched, some signature missing
        let mixed_missing = InstallState {
            files: vec![
                (PathBuf::from("a.exe"), FileState::Patched),
                (PathBuf::from("b.exe"), FileState::SignatureMissing),
            ],
        };
        assert!(!mixed_missing.fully_patched());
        assert!(mixed_missing.partially_patched());

        // Some patched, some unreadable
        let mixed_unreadable = InstallState {
            files: vec![
                (PathBuf::from("a.exe"), FileState::Patched),
                (
                    PathBuf::from("b.exe"),
                    FileState::Unreadable("locked".to_string()),
                ),
            ],
        };
        assert!(!mixed_unreadable.fully_patched());
        assert!(mixed_unreadable.partially_patched());
    }

    #[test]
    fn parse_exec_wrapper_handles_homebrew_cask_command_wrapper() {
        let brew = "#!/bin/bash\nAGY_CLI_DISABLE_AUTO_UPDATE=\"true\" exec \"/opt/homebrew/Caskroom/antigravity-cli/1.6.1,5833254750781440/antigravity\"  \"$@\"\n";
        assert_eq!(
            parse_exec_wrapper(brew),
            Some((
                PathBuf::from(
                    "/opt/homebrew/Caskroom/antigravity-cli/1.6.1,5833254750781440/antigravity"
                ),
                vec![("AGY_CLI_DISABLE_AUTO_UPDATE".to_string(), "true".to_string())],
            ))
        );

        let single_quoted = "#!/bin/sh\n# wrapper comment\nexec '/usr/local/Caskroom/antigravity-cli/1.6.1/antigravity' \"$@\"\n";
        assert_eq!(
            parse_exec_wrapper(single_quoted),
            Some((
                PathBuf::from("/usr/local/Caskroom/antigravity-cli/1.6.1/antigravity"),
                Vec::new(),
            ))
        );

        let unquoted = "#!/bin/sh\nexec /opt/agy/antigravity \"$@\"\n";
        assert_eq!(
            parse_exec_wrapper(unquoted),
            Some((PathBuf::from("/opt/agy/antigravity"), Vec::new()))
        );

        let ours = "#!/bin/sh\n# AI Unlocker PAID CLI\nexec '/opt/ag_unlocker' --paid-launch antigravity-cli -- \"$@\"\n";
        assert_eq!(parse_exec_wrapper(ours), None);

        assert_eq!(parse_exec_wrapper("#!/bin/sh\nexec ./relative \"$@\"\n"), None);
        assert_eq!(parse_exec_wrapper("\x7fELFnot-a-script"), None);
    }

    #[cfg(unix)]
    #[test]
    fn binary_targets_unwraps_homebrew_agy_wrapper_and_patches_real_binary() {
        let root = std::env::temp_dir().join(format!(
            "ag_brew_wrapper_{}_{}",
            std::process::id(),
            crate::paid::next_conn_id()
        ));
        let bin_dir = root.join("bin");
        let cask_ver = root.join("Caskroom/antigravity-cli/1.6.1,123");
        let wrapper_dir = cask_ver.join(".homebrew-command-wrappers");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&wrapper_dir).unwrap();

        let real_bin = cask_ver.join("antigravity");
        fs::write(&real_bin, b"header..ineligible..https_proxy..tail").unwrap();
        let wrapper = wrapper_dir.join("agy");
        let script = format!(
            "#!/bin/bash\nAGY_CLI_DISABLE_AUTO_UPDATE=\"true\" exec \"{}\"  \"$@\"\n",
            real_bin.display()
        );
        fs::write(&wrapper, &script).unwrap();
        std::os::unix::fs::symlink(&wrapper, bin_dir.join("agy")).unwrap();

        let real_canon = fs::canonicalize(&real_bin).unwrap();
        assert_eq!(binary_targets(&bin_dir), vec![real_canon.clone()]);
        assert!(!inspect_install(&bin_dir).fully_patched());
        assert_eq!(repatch_if_needed(&real_canon), RepatchOutcome::Repatched(1));
        assert_eq!(fs::read_to_string(&wrapper).unwrap(), script);
        assert!(inspect_install(&bin_dir).fully_patched());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ide_gemini_bin_targets_unwraps_wrapped_agy() {
        let root = std::env::temp_dir().join(format!(
            "ag_ide_gemini_unwrap_{}_{}",
            std::process::id(),
            crate::paid::next_conn_id()
        ));
        let gemini_bin = root.join(".gemini/bin");
        fs::create_dir_all(&gemini_bin).unwrap();
        let wrapper = gemini_bin.join("agy");
        let backup = gemini_bin.join(".agy-agunlocker-original");
        fs::write(&wrapper, b"#!/bin/sh\n# AI Unlocker PAID CLI\nexec /bin/false\n").unwrap();
        fs::write(&backup, b"\x7fELFfake-backend").unwrap();

        let targets = ide_gemini_bin_targets(&root);
        assert!(targets.contains(&backup), "targets={targets:?}");
        assert!(!targets.contains(&wrapper), "targets={targets:?}");

        let _ = fs::remove_dir_all(&root);
    }
}

/// Reverses the binary patch so an install can be returned to stock without
/// reinstalling.
/// Reverts every native binary of one install and reports each outcome.
///
/// Returns results rather than a count, and prints nothing: a count cannot say
/// that one file failed, and the caller used to read "reverted 1 of 2" as a
/// clean revert. The window has no console for the difference to appear on
/// either.
pub fn unpatch_all_binaries(inst: &Path) -> Vec<(String, Result<usize, String>)> {
    let mut results = Vec::new();
    for bin in binary_targets(inst) {
        let label = bin
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        // The proxy rename first: it is the one that stops the binary reading
        // our variable, and a revert that failed halfway should at least leave
        // the language server on the stock proxy channel. Silent - a build that
        // never carried it is not an error to report.
        unpatch_proxy_var(&bin).ok();
        results.push((label, unpatch_binary(&bin)));
    }
    results
}

#[cfg(test)]
mod owner_app_tests {
    use super::*;

    #[test]
    fn a_server_inside_an_install_has_the_install_s_app_and_a_lone_agy_has_none() {
        let root = std::env::temp_dir().join(format!("ag_owner_{}", std::process::id()));
        let bin = root.join("resources").join("bin");
        fs::create_dir_all(&bin).unwrap();
        let ls = bin.join("language_server.exe");
        fs::write(&ls, b"x").unwrap();
        assert_eq!(owner_app(&ls), None, "no app beside it yet");
        let app = root.join("Antigravity.exe");
        fs::write(&app, b"x").unwrap();
        assert_eq!(owner_app(&ls), Some(app));

        let lone = std::env::temp_dir().join(format!("ag_lone_{}", std::process::id()));
        fs::create_dir_all(&lone).unwrap();
        let agy = lone.join("agy.exe");
        fs::write(&agy, b"x").unwrap();
        assert_eq!(owner_app(&agy), None);
        fs::remove_dir_all(&root).ok();
        fs::remove_dir_all(&lone).ok();
    }

    #[cfg(windows)]
    #[test]
    fn image_lock_probe_detects_held_files() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = std::env::temp_dir().join(format!("ag_lock_probe_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("language_server.exe");
        fs::write(&file, b"payload").unwrap();

        assert!(!is_image_locked(&file), "unlocked file must report false");
        {
            let _holder = fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&file)
                .unwrap();
            assert!(is_image_locked(&file), "shared-read holder must lock write");
        }
        assert!(
            !is_image_locked(&file),
            "file must report unlocked once handle drops"
        );
        fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod plugin_proxy_tests {
    use super::*;

    fn put_u16(buf: &mut [u8], off: usize, val: u16) {
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn put_i32(buf: &mut [u8], off: usize, val: i32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn put_u64(buf: &mut [u8], off: usize, val: u64) {
        buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    fn synthetic_pe64(reg: u8, include_safe_dial: bool) -> Vec<u8> {
        synthetic_pe64_arch(false, reg, include_safe_dial)
    }

    fn synthetic_pe64_arm64(reg: u8, include_safe_dial: bool) -> Vec<u8> {
        synthetic_pe64_arch(true, reg, include_safe_dial)
    }

    fn synthetic_pe64_arch(arm64: bool, reg: u8, include_safe_dial: bool) -> Vec<u8> {
        const IMAGE_BASE: u64 = 0x1_4000_0000;
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        put_u32(&mut pe, 0x3c, 0x80);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        // COFF header at 0x84
        put_u16(&mut pe, 0x84, if arm64 { 0xaa64 } else { 0x8664 });
        put_u16(&mut pe, 0x86, 2); // NumberOfSections
        put_u16(&mut pe, 0x94, 0xf0); // SizeOfOptionalHeader
        // Optional header at 0x98
        put_u16(&mut pe, 0x98, 0x020b); // PE32+
        put_u64(&mut pe, 0x98 + 24, IMAGE_BASE);
        // Section headers at 0x188
        pe[0x188..0x18d].copy_from_slice(b".text");
        put_u32(&mut pe, 0x188 + 8, 0x100); // virtual_size (leaves 0x100 slack before raw_size)
        put_u32(&mut pe, 0x188 + 12, 0x1000);
        put_u32(&mut pe, 0x188 + 16, 0x200); // raw_size
        put_u32(&mut pe, 0x188 + 20, 0x200); // raw_ptr

        pe[0x1b0..0x1b6].copy_from_slice(b".rdata");
        put_u32(&mut pe, 0x1b0 + 8, 0x400);
        put_u32(&mut pe, 0x1b0 + 12, 0x2000);
        put_u32(&mut pe, 0x1b0 + 16, 0x400);
        put_u32(&mut pe, 0x1b0 + 20, 0x400);

        // .text (0x200..0x400):
        // 0x00..0x20: net/http.ProxyFromEnvironment
        // 0x20..0x60: google3/devtools/ai/sandbox/proxy.New
        // 0x60..0x80: net/netip.ParseAddrPort
        // 0x80..0xa0: google3/devtools/ai/sandbox/proxy.isBlockedIP
        // 0xa0..0x100: google3/devtools/ai/sandbox/proxy.safeDialControl
        // 0x100..0x200: .text trailing slack (0xcc on AMD64, 0x00 on ARM64)
        let fn_fo = 0x220;
        if arm64 {
            // str x0, [x{reg}, #0x20]
            put_u32(&mut pe, fn_fo, 0xf900_1000 | ((reg as u32) << 5));
            // mov x0, x{reg}; mov x1, xzr; mov x2, xzr; ret
            put_u32(&mut pe, fn_fo + 16, 0xaa00_03e0 | ((reg as u32) << 16));
            put_u32(&mut pe, fn_fo + 20, 0xaa1f_03e1);
            put_u32(&mut pe, fn_fo + 24, 0xaa1f_03e2);
            put_u32(&mut pe, fn_fo + 28, 0xd65f_03c0);
            if include_safe_dial {
                let sd_fo = 0x2a0;
                // bl net/netip.ParseAddrPort (0x1060 from 0x10a0 -> -0x40 bytes = -16 insns)
                put_u32(&mut pe, sd_fo, 0x9400_0000 | (((-16i32) as u32) & 0x03ff_ffff));
                // bl google3/devtools/ai/sandbox/proxy.isBlockedIP (0x1080 from 0x10b0 -> -0x30 = -12 insns)
                put_u32(&mut pe, sd_fo + 16, 0x9400_0000 | (((-12i32) as u32) & 0x03ff_ffff));
                // tbz w0, #0, +0x10
                put_u32(&mut pe, sd_fo + 20, 0x3600_0080);
            }
        } else {
            if reg == 0 {
                pe[fn_fo..fn_fo + 4].copy_from_slice(&[0x48, 0x89, 0x70, 0x20]); // mov [rax+0x20], rsi
                pe[fn_fo + 16..fn_fo + 22].copy_from_slice(&[0x31, 0xdb, 0x31, 0xc9, 0xc9, 0xc3]);
            } else {
                pe[fn_fo..fn_fo + 4].copy_from_slice(&[0x48, 0x89, 0x40 | reg, 0x20]); // mov [reg+0x20], rax
                pe[fn_fo + 16..fn_fo + 25].copy_from_slice(&[
                    0x48,
                    0x89,
                    0xc0 | (reg << 3),
                    0x31,
                    0xdb,
                    0x31,
                    0xc9,
                    0xc9,
                    0xc3,
                ]);
            }
            pe[0x300..0x400].fill(0xcc);

            if include_safe_dial {
                let sd_fo = 0x2a0;
                // call net/netip.ParseAddrPort (0x1060 from 0x10a0 -> rel = 0x1060 - 0x10a5 = -0x45)
                pe[sd_fo] = 0xe8;
                put_i32(&mut pe, sd_fo + 1, -0x45);
                // call google3/devtools/ai/sandbox/proxy.isBlockedIP (0x1080 from 0x10b0 -> rel = 0x1080 - 0x10b5 = -0x35)
                pe[sd_fo + 16] = 0xe8;
                put_i32(&mut pe, sd_fo + 17, -0x35);
                pe[sd_fo + 21..sd_fo + 23].copy_from_slice(&[0x84, 0xc0]); // test %al, %al
            }
        }

        // .rdata (0x400..0x800):
        // funcval at 0x400 -> VA of net/http.ProxyFromEnvironment (IMAGE_BASE + 0x1000)
        put_u64(&mut pe, 0x400, IMAGE_BASE + 0x1000);

        // gopclntab at 0x420
        let pcln = 0x420;
        let min_lc = if arm64 { 0x04 } else { 0x01 };
        pe[pcln..pcln + 8].copy_from_slice(&[0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, min_lc, 0x08]);
        let nfunc = if include_safe_dial { 5u64 } else { 2u64 };
        put_u64(&mut pe, pcln + 8, nfunc);
        put_u64(&mut pe, pcln + 24, 0); // textStart = 0 (use image_base + .text VA)
        put_u64(&mut pe, pcln + 32, 0x48); // funcnameOffset -> 0x468
        put_u64(&mut pe, pcln + 64, 0x140); // pclnOffset -> 0x560

        let names: [&[u8]; 5] = [
            b"net/http.ProxyFromEnvironment\0",
            b"google3/devtools/ai/sandbox/proxy.New\0",
            b"net/netip.ParseAddrPort\0",
            b"google3/devtools/ai/sandbox/proxy.isBlockedIP\0",
            b"google3/devtools/ai/sandbox/proxy.safeDialControl\0",
        ];
        let mut name_offs = [0i32; 5];
        let mut cur = 0usize;
        for idx in 0..nfunc as usize {
            name_offs[idx] = cur as i32;
            pe[0x468 + cur..0x468 + cur + names[idx].len()].copy_from_slice(names[idx]);
            cur += names[idx].len();
        }

        // ftab at 0x560
        let ftab = 0x560usize;
        let entries: [(u32, u32); 6] = [
            (0x00, 0x30),
            (0x20, 0x38),
            (0x60, 0x40),
            (0x80, 0x48),
            (0xa0, 0x50),
            (0x100, 0),
        ];
        for idx in 0..nfunc as usize {
            let (entry_off, func_rel) = entries[idx];
            put_u32(&mut pe, ftab + idx * 8, entry_off);
            put_u32(&mut pe, ftab + idx * 8 + 4, func_rel);
            put_i32(&mut pe, ftab + func_rel as usize + 4, name_offs[idx]);
        }
        let end_entry = if include_safe_dial { 0x100 } else { 0x60 };
        put_u32(&mut pe, ftab + (nfunc as usize) * 8, end_entry);

        pe
    }

    #[test]
    fn patches_and_reverts_synthetic_pe64_idempotently() {
        for (reg, include_safe_dial) in [
            (0u8, false),
            (0u8, true),
            (6u8, false),
            (6u8, true),
            (7u8, true),
        ] {
            let original = synthetic_pe64(reg, include_safe_dial);
            let mut data = original.clone();

            assert!(patch_plugin_proxy_bytes(&mut data), "reg={reg} dial={include_safe_dial}");
            assert_ne!(data, original);
            // Second call must be an idempotent no-op.
            assert!(!patch_plugin_proxy_bytes(&mut data), "reg={reg} dial={include_safe_dial}");

            assert!(unpatch_plugin_proxy_bytes(&mut data), "reg={reg} dial={include_safe_dial}");
            assert_eq!(data, original, "reg={reg} dial={include_safe_dial}");
            assert!(!unpatch_plugin_proxy_bytes(&mut data), "reg={reg} dial={include_safe_dial}");
        }
    }

    #[test]
    fn patches_and_reverts_synthetic_pe64_arm64_idempotently() {
        for (reg, include_safe_dial) in [(5u8, false), (5u8, true), (19u8, true)] {
            let original = synthetic_pe64_arm64(reg, include_safe_dial);
            let mut data = original.clone();

            assert!(
                patch_plugin_proxy_bytes(&mut data),
                "arm64 reg={reg} dial={include_safe_dial}"
            );
            assert_ne!(data, original);
            assert!(
                !patch_plugin_proxy_bytes(&mut data),
                "arm64 second patch reg={reg} dial={include_safe_dial}"
            );

            assert!(
                unpatch_plugin_proxy_bytes(&mut data),
                "arm64 unpatch reg={reg} dial={include_safe_dial}"
            );
            assert_eq!(data, original, "arm64 revert reg={reg} dial={include_safe_dial}");
            assert!(
                !unpatch_plugin_proxy_bytes(&mut data),
                "arm64 second unpatch reg={reg} dial={include_safe_dial}"
            );
        }
    }

    #[test]
    fn skips_non_pe_and_already_wired_binaries() {
        let mut garbage = b"not a PE executable".to_vec();
        assert!(!patch_plugin_proxy_bytes(&mut garbage));
        assert_eq!(garbage, b"not a PE executable");

        let mut already = synthetic_pe64(6, false);
        // Simulate upstream already emitting `lea rax, [rip + disp]` targeting funcval (0x140002000)
        // from 0x140001028 (end = 0x14000102f, disp = 0xfd1).
        already[0x228..0x22f].copy_from_slice(&[0x48, 0x8d, 0x05, 0xd1, 0x0f, 0x00, 0x00]);
        let snapshot = already.clone();
        assert!(!patch_plugin_proxy_bytes(&mut already));
        assert_eq!(already, snapshot);

        let mut already_arm64 = synthetic_pe64_arm64(5, false);
        // Simulate upstream already emitting `adrp x16, 0x140002000; add x16, x16, #0` at 0x140001028.
        put_u32(&mut already_arm64, 0x228, 0xb000_0010);
        put_u32(&mut already_arm64, 0x22c, 0x9100_0210);
        let snapshot_arm64 = already_arm64.clone();
        assert!(!patch_plugin_proxy_bytes(&mut already_arm64));
        assert_eq!(already_arm64, snapshot_arm64);
    }

    #[test]
    fn plugin_proxy_diag_reports_patched_already_and_no_slack() {
        use plugin_proxy_patch::{patch_bytes_with_diag, Diag, PartStatus};

        for (arm64, expected_arch, reg) in [(false, "amd64", 6u8), (true, "arm64", 5u8)] {
            let mut data = synthetic_pe64_arch(arm64, reg, true);
            assert_eq!(
                patch_bytes_with_diag(&mut data),
                (
                    true,
                    Some(Diag {
                        arch: expected_arch,
                        slack_len: 0x100,
                        proxy_new: PartStatus::Patched,
                        safe_dial: PartStatus::Patched,
                    })
                ),
                "first pass {expected_arch}"
            );
            assert_eq!(
                patch_bytes_with_diag(&mut data),
                (
                    false,
                    Some(Diag {
                        arch: expected_arch,
                        slack_len: 0x100,
                        proxy_new: PartStatus::Already,
                        safe_dial: PartStatus::Already,
                    })
                ),
                "second pass {expected_arch}"
            );

            let mut short_slack = synthetic_pe64_arch(arm64, reg, true);
            // Set .text virtual_size to 0x1e0 so slack_len = 0x200 - 0x1e0 = 0x20 (< dial_len + proxy_len).
            put_u32(&mut short_slack, 0x188 + 8, 0x1e0);
            let snapshot = short_slack.clone();
            assert_eq!(
                patch_bytes_with_diag(&mut short_slack),
                (
                    false,
                    Some(Diag {
                        arch: expected_arch,
                        slack_len: 0x20,
                        proxy_new: PartStatus::Failed("no_slack"),
                        safe_dial: PartStatus::Failed("no_slack"),
                    })
                ),
                "short slack {expected_arch}"
            );
            assert_eq!(short_slack, snapshot);
        }
    }

    #[test]
    fn safe_dial_stub_ports_match_proxy_port_slots() {
        assert_eq!(crate::proxy::DEFAULT_PORT, 53129);
        assert_eq!(crate::proxy::DEFAULT_PAID_PORT, 53130);
        for k in 0..6u16 {
            let free = 43129 + k * 1000;
            let paid = 43130 + k * 1000;
            assert!(crate::proxy::is_paid_port(paid));
            assert!(!crate::proxy::is_paid_port(free));
        }
    }

    #[test]
    fn detects_transport_proxy_field_offset_for_amd64_and_arm64() {
        // Real Go 1.24+ AMD64 sequence: mov rdx, [rcx + 0x80]; nop; test rdx, rdx
        let amd64_80 = [0x48, 0x8b, 0x91, 0x80, 0x00, 0x00, 0x00, 0x90, 0x48, 0x85, 0xd2];
        assert_eq!(
            plugin_proxy_patch::detect_transport_proxy_offset_amd64(&amd64_80),
            Some(0x80)
        );
        // Older Go AMD64 sequence with 4-byte NOP: mov rdx, [rcx + 0x48]; nop dword ptr [rax]; test rdx, rdx
        let amd64_48 = [0x48, 0x8b, 0x51, 0x48, 0x0f, 0x1f, 0x40, 0x00, 0x48, 0x85, 0xd2];
        assert_eq!(
            plugin_proxy_patch::detect_transport_proxy_offset_amd64(&amd64_48),
            Some(0x48)
        );
        // Real Go ARM64 sequence: ldr x26, [x1, #0x80]; cbnz x26, #0x10
        let mut arm64_80 = Vec::new();
        arm64_80.extend_from_slice(&0xf940_403au32.to_le_bytes());
        arm64_80.extend_from_slice(&0xb500_009au32.to_le_bytes());
        assert_eq!(
            plugin_proxy_patch::detect_transport_proxy_offset_arm64(&arm64_80),
            Some(0x80)
        );
    }

    #[test]
    fn locked_write_error_matches_windows_sharing_and_access_denied() {
        #[cfg(windows)]
        {
            assert!(is_locked_write_error(&std::io::Error::from_raw_os_error(5)));
            assert!(is_locked_write_error(&std::io::Error::from_raw_os_error(32)));
            assert!(is_locked_write_error(&std::io::Error::from_raw_os_error(33)));
            assert!(!is_locked_write_error(&std::io::Error::from_raw_os_error(2)));
        }
        #[cfg(not(windows))]
        {
            assert!(!is_locked_write_error(&std::io::Error::from_raw_os_error(5)));
        }
    }

    #[test]
    #[ignore = "reads installed 200 MB Antigravity binaries"]
    fn live_scratch_roundtrip() {
        let local = std::env::var("LOCALAPPDATA").expect("LOCALAPPDATA");
        let ls = Path::new(&local)
            .join("Programs")
            .join("Antigravity")
            .join("resources")
            .join("bin")
            .join("language_server.exe");
        let mut targets = Vec::new();
        if ls.is_file() {
            targets.push(ls);
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let agy = Path::new(&profile).join(r".gemini\bin\agy.exe");
            if agy.is_file() {
                targets.push(agy);
            }
        }
        if let Some(extra) = std::env::var_os("AIU_PLUGIN_PATCH_EXTRA") {
            let extra = PathBuf::from(extra);
            assert!(extra.is_file(), "AIU_PLUGIN_PATCH_EXTRA missing: {}", extra.display());
            targets.push(extra);
        }
        assert!(!targets.is_empty(), "no binaries found for live_scratch_roundtrip");
        for src in targets {
            let mut baseline = fs::read(&src).expect("read installed binary");
            // Normalize already-patched local installs to an unpatched baseline first.
            let _ = unpatch_plugin_proxy_bytes(&mut baseline);
            let mut data = baseline.clone();
            assert_eq!(
                plugin_proxy_patch::patch_bytes_parts(&mut data),
                (true, true),
                "expected both proxy.New and safeDialControl to patch {}",
                src.display()
            );
            assert_eq!(
                plugin_proxy_patch::patch_bytes_parts(&mut data),
                (false, false),
                "expected second patch to be idempotent for {}",
                src.display()
            );
            // Optional: keep a patched copy of the language server for a manual
            // `plugin-cli` run against the live PAID proxy.
            if let Some(out) = std::env::var_os("AIU_PLUGIN_PATCH_OUT") {
                if src.file_name().is_some_and(|n| n == "language_server.exe") {
                    fs::write(&out, &data).expect("write patched copy");
                }
            }
            assert!(
                unpatch_plugin_proxy_bytes(&mut data),
                "expected unpatch_plugin_proxy_bytes to revert {}",
                src.display()
            );
            assert_eq!(data, baseline, "unpatch must be byte-exact for {}", src.display());
        }
    }

    #[test]
    fn inspect_file_cache_hits_settled_file_and_invalidates_on_change() {
        let path = std::env::temp_dir().join(format!("ag_inspect_cache_{}.bin", std::process::id()));
        fs::write(&path, b"..ineligible..https_proxy..").unwrap();
        let mut cache = InspectCacheData::default();
        let future_now = std::time::SystemTime::now() + std::time::Duration::from_secs(30);

        // Freshly written relative to real now -> unsettled, not cached.
        assert_eq!(
            inspect_file_cached_in(&path, &mut cache, std::time::SystemTime::now(), false),
            FileState::Unpatched
        );
        assert!(cache.entries.is_empty());

        // Settled relative to future_now -> populates cache.
        assert_eq!(
            inspect_file_cached_in(&path, &mut cache, future_now, false),
            FileState::Unpatched
        );
        assert_eq!(cache.entries.len(), 1);

        // Overwrite with different length containing patched marker -> cache misses and updates.
        fs::write(&path, b"extra..inexigible..https_proxy..").unwrap();
        assert_eq!(
            inspect_file_cached_in(&path, &mut cache, future_now, false),
            FileState::Patched
        );

        let _ = fs::remove_file(&path);
    }
}
