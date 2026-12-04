// Keeping the DNS relay alive across reboots.
//
// The Windows implementation is a logon-triggered scheduled task; the Linux
// implementation is, for now, a set of honest stubs - the DNS/relay layer is the
// last part of the port (kb/patch.md), and until it lands the binary/JS patch is
// what lifts the gate on a permitted exit (kb/rivals.md Fact 2). The stubs report
// "not running / nothing to do" so menu 1's DNS branch is simply skipped rather
// than half-run.

/// Hidden flag that turns the unlocker into the relay. Handled before any UI.
pub const FORWARDER_FLAG: &str = "--dns-forwarder";
/// Hidden flag that runs ONLY the update watchdog - no relay, no DNS, no network.
/// Handled before any UI, same as the relay flag.
pub const WATCHDOG_FLAG: &str = "--watchdog";
/// Hidden flag that runs ONLY the local CONNECT proxy (`proxy::run`) - the Linux
/// phase-2 region route. No DNS listener, so no systemd-resolved conflict.
pub const PROXY_FLAG: &str = "--proxy";

#[cfg(target_os = "windows")]
pub use windows_impl::*;

#[cfg(not(target_os = "windows"))]
pub use unix_impl::*;

#[cfg(target_os = "windows")]
mod windows_impl {
    use std::env;
    use std::ffi::{c_void, OsString};
    use std::fs;
    use std::io;
    use std::ops::ControlFlow;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    use super::{FORWARDER_FLAG, WATCHDOG_FLAG};
    use crate::dns_forwarder;
    use crate::utils::{bounded_output, no_window, powershell};

    // A scheduled task rather than a real service: a Windows service has to
    // implement StartServiceCtrlDispatcher and a control handler or the SCM kills
    // the process after ~30 seconds, which is a protocol to maintain for exactly
    // the same result. A logon-triggered task is a plain background process, and
    // enable/disable is one cmdlet each.
    //
    // Registered through the ScheduledTasks cmdlets, not schtasks.exe: the
    // defaults of the latter are wrong here in two ways that only surface on a
    // laptop weeks later - a task is stopped when the machine goes on battery, and
    // it is killed after a 72-hour execution limit. Both are switched off below.
    //
    // It also restarts on failure. The relay is compiled with `panic = "abort"`,
    // so any thread that goes down takes the whole process with it - and with it
    // the DNS the routed names depend on, until the next logon. A restart policy
    // is the only backstop available for that, since the panic cannot be caught.

    const TASK_NAME: &str = "AG Unlocker DNS";
    /// The watchdog's own logon task, separate from the relay's. Decoupling the
    /// re-patch survival from the relay is what lets it keep working when the relay
    /// is stopped (menu 4), has died, or was never installed (a future patch-only
    /// machine) - the case G9 describes today, where no relay means no watchdog.
    const WATCHDOG_TASK_NAME: &str = "AG Unlocker Watchdog";
    const EXE_NAME: &str = "ag_dns.exe";

    /// ProgramData, **not** LOCALAPPDATA. Measured on a real machine: a scheduled
    /// task launching anything out of `%LOCALAPPDATA%` fails with 0x80070002, and a
    /// stock `ping.exe` copied there fails identically - it is an anti-persistence
    /// heuristic (a task autostarting an exe from AppData is the classic malware
    /// shape), not something about our binary. The same probe from ProgramData and
    /// Program Files starts cleanly.
    pub fn install_dir() -> PathBuf {
        PathBuf::from(env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string()))
            .join("AGUnlocker")
    }

    pub fn installed_exe() -> PathBuf {
        install_dir().join(EXE_NAME)
    }

    /// Limit for the small helpers here (`tasklist`, `taskkill`). Short, because
    /// they answer in milliseconds when they answer at all - and this runs on the
    /// path a user is watching.
    const HELPER_LIMIT: Duration = Duration::from_secs(15);

    /// Whether the scheduled task exists, asked of `schtasks.exe` rather than of
    /// PowerShell.
    ///
    /// Same question, same answer, roughly a tenth of the wall clock: starting
    /// PowerShell costs several hundred milliseconds before it reads the first
    /// character of the script, and this is asked twice on every status refresh —
    /// which is a large part of why flipping a switch took seconds. `schtasks` is
    /// a plain Win32 binary shipped with every Windows since XP; it exits 0 when
    /// the task is there and non-zero when it is not, and the task is registered
    /// in the root folder, so the bare name is the whole query.
    fn task_exists(task_name: &str) -> bool {
        // The task's own file first: no process to spawn, so no timeout to
        // misread. A `schtasks` that did not answer in time once read as "no
        // task", and `ensure_installed` then killed a working relay to copy a
        // file and never started it again (field report, 2.19.1).
        let tasks = PathBuf::from(env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
            .join("System32")
            .join("Tasks");
        if tasks.join(task_name).exists() {
            return true;
        }
        let mut cmd = Command::new("schtasks");
        cmd.args(["/Query", "/TN", task_name]);
        bounded_output(no_window(&mut cmd), HELPER_LIMIT).is_some_and(|o| o.status.success())
    }

    /// True when the logon task or HKCU Run fallback exists. Says nothing about
    /// whether the relay is running right now - `is_running` answers that.
    pub fn is_enabled() -> bool {
        task_exists(TASK_NAME) || run_key_exists(TASK_NAME)
    }

    /// True when the watchdog's own logon task or HKCU Run fallback exists.
    #[allow(dead_code)]
    pub fn is_watchdog_enabled() -> bool {
        task_exists(WATCHDOG_TASK_NAME)
            || run_key_exists(WATCHDOG_TASK_NAME)
            || (crate::settings::auto_patch_wanted() && is_enabled())
    }

    struct SnapshotHandle(HANDLE);

    impl Drop for SnapshotHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    pub(crate) struct ProcessImageEntry {
        pub(crate) pid: u32,
        pub(crate) leaf: OsString,
        pub(crate) terminated: bool,
    }

    fn visit_snapshot_entries<B>(
        entries: impl Iterator<Item = io::Result<ProcessImageEntry>>,
        mut visit: impl FnMut(ProcessImageEntry) -> io::Result<ControlFlow<B>>,
    ) -> io::Result<ControlFlow<B>> {
        for entry in entries {
            if let ControlFlow::Break(value) = visit(entry?)? {
                return Ok(ControlFlow::Break(value));
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    pub(crate) fn visit_process_image_entries<B>(
        visit: impl FnMut(ProcessImageEntry) -> io::Result<ControlFlow<B>>,
    ) -> io::Result<ControlFlow<B>> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let snapshot = SnapshotHandle(snapshot);
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of_val(&entry) as u32;
        if unsafe { Process32FirstW(snapshot.0, &mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut first = true;
        let entries = std::iter::from_fn(|| {
            if !first && unsafe { Process32NextW(snapshot.0, &mut entry) } == 0 {
                let error = io::Error::last_os_error();
                return (error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32))
                    .then_some(Err(error));
            }
            first = false;
            let end = entry.szExeFile.iter().position(|&unit| unit == 0);
            Some(Ok(ProcessImageEntry {
                pid: entry.th32ProcessID,
                leaf: OsString::from_wide(&entry.szExeFile[..end.unwrap_or(entry.szExeFile.len())]),
                terminated: end.is_some(),
            }))
        });
        visit_snapshot_entries(entries, visit)
    }

    fn process_running_win32(exe_name: &str) -> Option<bool> {
        let found = visit_process_image_entries(|entry| {
            if entry.leaf.to_string_lossy().eq_ignore_ascii_case(exe_name) {
                return Ok(ControlFlow::Break(()));
            }
            Ok(ControlFlow::Continue(()))
        })
        .ok()?;
        Some(matches!(found, ControlFlow::Break(())))
    }

    fn is_running_via_tasklist() -> bool {
        let mut cmd = Command::new("tasklist");
        cmd.args(["/FI", &format!("IMAGENAME eq {}", EXE_NAME), "/NH"]);
        bounded_output(no_window(&mut cmd), HELPER_LIMIT).map_or(false, |o| {
            String::from_utf8_lossy(&o.stdout).contains(EXE_NAME)
        })
    }

    pub fn is_running() -> bool {
        process_running_win32(EXE_NAME).unwrap_or_else(is_running_via_tasklist)
    }

    /// Kills the running relay and waits for it to actually let go.
    ///
    /// `taskkill /F` returns once the kill is *requested*, not once the process
    /// has exited and released its image file. Copying over it immediately then
    /// fails with os error 32 - "the file is in use by another process" - which is
    /// what a user upgrading from an older relay saw instead of an install.
    /// Reported from a real machine, never reproduced here, because it only
    /// happens when a relay is already running.
    fn stop_process() {
        let mut cmd = Command::new("taskkill");
        cmd.args(["/F", "/IM", EXE_NAME]);
        bounded_output(no_window(&mut cmd), HELPER_LIMIT);

        for _ in 0..STOP_WAIT_TRIES {
            if !is_running() {
                // Even gone from the task list, the image handle can outlive the
                // process by a moment. Cheaper to pause once than to explain a
                // failed upgrade.
                thread::sleep(STOP_SETTLE);
                return;
            }
            thread::sleep(STOP_SETTLE);
        }
    }

    const STOP_SETTLE: Duration = Duration::from_millis(300);
    const STOP_WAIT_TRIES: usize = 10;

    fn decode_console_output(bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        if let Ok(s) = std::str::from_utf8(bytes) {
            return s.to_string();
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn MultiByteToWideChar(
                code_page: u32,
                dw_flags: u32,
                lp_multi_byte_str: *const u8,
                cb_multi_byte: i32,
                lp_wide_char_str: *mut u16,
                cch_wide_char: i32,
            ) -> i32;
        }
        const CP_OEMCP: u32 = 1;
        let Ok(cb) = i32::try_from(bytes.len()) else {
            return String::from_utf8_lossy(bytes).into_owned();
        };
        let needed = unsafe {
            MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), cb, std::ptr::null_mut(), 0)
        };
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = unsafe {
            MultiByteToWideChar(
                CP_OEMCP,
                0,
                bytes.as_ptr(),
                cb,
                wide.as_mut_ptr(),
                needed,
            )
        };
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        String::from_utf16_lossy(&wide[..written as usize])
    }

    fn output_error_text(out: &std::process::Output, fallback: &str) -> String {
        let stderr = decode_console_output(&out.stderr).trim().to_string();
        if !stderr.is_empty() {
            return stderr;
        }
        let stdout = decode_console_output(&out.stdout).trim().to_string();
        if !stdout.is_empty() {
            return stdout;
        }
        fallback.to_string()
    }

    fn current_user_id() -> Option<String> {
        use windows_sys::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenUser, PSID, TOKEN_QUERY, TOKEN_USER,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        #[link(name = "advapi32")]
        extern "system" {
            fn ConvertSidToStringSidW(sid: PSID, string_sid: *mut *mut u16) -> i32;
        }

        struct TokenHandle(HANDLE);
        impl Drop for TokenHandle {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        CloseHandle(self.0);
                    }
                }
            }
        }

        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } != 0
            && !token.is_null()
        {
            let _guard = TokenHandle(token);
            let mut needed = 0u32;
            unsafe {
                GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            }
            if needed >= std::mem::size_of::<TOKEN_USER>() as u32 {
                let mut buf = vec![0u8; needed as usize];
                if unsafe {
                    GetTokenInformation(
                        token,
                        TokenUser,
                        buf.as_mut_ptr().cast(),
                        needed,
                        &mut needed,
                    )
                } != 0
                {
                    let tu = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
                    let mut sid_ptr: *mut u16 = std::ptr::null_mut();
                    if unsafe { ConvertSidToStringSidW(tu.User.Sid, &mut sid_ptr) } != 0
                        && !sid_ptr.is_null()
                    {
                        let mut len = 0usize;
                        while unsafe { *sid_ptr.add(len) } != 0 {
                            len += 1;
                        }
                        let sid =
                            String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_ptr, len) });
                        unsafe {
                            LocalFree(sid_ptr as HLOCAL);
                        }
                        if !sid.trim().is_empty() {
                            return Some(sid);
                        }
                    }
                }
            }
        }

        let user = env::var("USERNAME").ok().filter(|s| !s.trim().is_empty())?;
        let domain = env::var("USERDOMAIN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        Some(match domain {
            Some(dom) => format!("{dom}\\{user}"),
            None => user,
        })
    }

    fn ps_quote(value: &str) -> String {
        value.replace('\'', "''")
    }

    fn xml_escape(value: &str) -> String {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    fn encode_utf16_le_bom(text: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + text.len() * 2);
        out.extend_from_slice(&[0xFF, 0xFE]);
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    fn render_schtasks_xml(
        exe: &Path,
        flag: &str,
        description: &str,
        user_id: Option<&str>,
    ) -> String {
        let exe_escaped = xml_escape(&exe.display().to_string());
        let flag_escaped = xml_escape(flag);
        let desc_escaped = xml_escape(description);
        let principal_inner = match user_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(uid) => format!(
                "      <UserId>{}</UserId>\r\n\
                 \x20     <LogonType>InteractiveToken</LogonType>\r\n\
                 \x20     <RunLevel>LeastPrivilege</RunLevel>",
                xml_escape(uid)
            ),
            None => "      <RunLevel>LeastPrivilege</RunLevel>".to_string(),
        };
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
             <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
             \x20 <RegistrationInfo>\r\n\
             \x20   <Description>{desc_escaped}</Description>\r\n\
             \x20 </RegistrationInfo>\r\n\
             \x20 <Triggers>\r\n\
             \x20   <LogonTrigger>\r\n\
             \x20     <Enabled>true</Enabled>\r\n\
             \x20   </LogonTrigger>\r\n\
             \x20 </Triggers>\r\n\
             \x20 <Principals>\r\n\
             \x20   <Principal id=\"Author\">\r\n\
             {principal_inner}\r\n\
             \x20   </Principal>\r\n\
             \x20 </Principals>\r\n\
             \x20 <Settings>\r\n\
             \x20   <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
             \x20   <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
             \x20   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
             \x20   <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
             \x20   <RestartOnFailure>\r\n\
             \x20     <Interval>PT1M</Interval>\r\n\
             \x20     <Count>3</Count>\r\n\
             \x20   </RestartOnFailure>\r\n\
             \x20 </Settings>\r\n\
             \x20 <Actions Context=\"Author\">\r\n\
             \x20   <Exec>\r\n\
             \x20     <Command>{exe_escaped}</Command>\r\n\
             \x20     <Arguments>{flag_escaped}</Arguments>\r\n\
             \x20   </Exec>\r\n\
             \x20 </Actions>\r\n\
             </Task>\r\n"
        )
    }

    fn is_domain_user_env(user_dns_domain: Option<&str>, user_domain: Option<&str>) -> bool {
        user_dns_domain.is_some_and(|s| !s.trim().is_empty())
            || user_domain.is_some_and(|s| s.trim().eq_ignore_ascii_case("AzureAD"))
    }

    fn is_domain_user() -> bool {
        let dns = env::var("USERDNSDOMAIN").ok();
        let dom = env::var("USERDOMAIN").ok();
        is_domain_user_env(dns.as_deref(), dom.as_deref())
    }

    fn register_task_ps(dst: &Path, interactive: bool) -> Result<(), String> {
        let principal = if interactive {
            "$p=New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) \
             -LogonType Interactive -RunLevel Limited;"
        } else {
            "$p=New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) \
             -LogonType S4U -RunLevel Limited;"
        };
        let cmd = format!(
            "Stop-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue; \
             Unregister-ScheduledTask -TaskName '{task}' -Confirm:$false -ErrorAction SilentlyContinue; \
             $a=New-ScheduledTaskAction -Execute '{exe}' -Argument '{flag}'; \
             $t=New-ScheduledTaskTrigger -AtLogOn; \
             $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries \
                  -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew \
                  -ExecutionTimeLimit ([TimeSpan]::Zero) \
                  -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1); \
             $d='AI Unlocker: локальный DNS-релей'; \
             {principal} \
             Register-ScheduledTask -TaskName '{task}' -Action $a -Trigger $t -Settings $s \
                  -Principal $p -Description $d -Force -ErrorAction Stop | Out-Null; \
             Start-ScheduledTask -TaskName '{task}'",
            exe = ps_quote(&dst.display().to_string()),
            flag = FORWARDER_FLAG,
            task = TASK_NAME
        );
        let out = powershell(&cmd).ok_or_else(|| "не удалось запустить PowerShell".to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(output_error_text(&out, "не удалось зарегистрировать задачу"))
        }
    }

    fn schtasks_run(task_name: &str) -> Result<(), String> {
        let mut run = Command::new("schtasks");
        run.args(["/Run", "/TN", task_name]);
        let ran = bounded_output(no_window(&mut run), HELPER_LIMIT)
            .ok_or_else(|| "schtasks /Run не ответил".to_string())?;
        if ran.status.success() {
            Ok(())
        } else {
            Err(output_error_text(&ran, "schtasks /Run завершился с ошибкой"))
        }
    }

    fn schtasks_delete(task_name: &str) -> Result<(), String> {
        let mut end = Command::new("schtasks");
        end.args(["/End", "/TN", task_name]);
        bounded_output(no_window(&mut end), HELPER_LIMIT);

        let mut del = Command::new("schtasks");
        del.args(["/Delete", "/TN", task_name, "/F"]);
        let out = bounded_output(no_window(&mut del), HELPER_LIMIT)
            .ok_or_else(|| "schtasks /Delete не ответил".to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(output_error_text(&out, "schtasks /Delete завершился с ошибкой"))
        }
    }

    fn register_via_schtasks_xml(
        task_name: &str,
        dst: &Path,
        flag: &str,
        description: &str,
    ) -> Result<(), String> {
        let xml_path = env::temp_dir().join(format!("ag_task_{}.xml", std::process::id()));
        let xml = render_schtasks_xml(dst, flag, description, current_user_id().as_deref());
        fs::write(&xml_path, encode_utf16_le_bom(&xml))
            .map_err(|e| format!("не записать XML задачи: {e}"))?;
        let mut create = Command::new("schtasks");
        create.args(["/Create", "/TN", task_name, "/XML"]);
        create.arg(&xml_path);
        create.arg("/F");
        let created = bounded_output(no_window(&mut create), HELPER_LIMIT);
        fs::remove_file(&xml_path).ok();
        let Some(out) = created else {
            return Err("schtasks /Create не ответил".to_string());
        };
        if !out.status.success() {
            return Err(output_error_text(&out, "schtasks /Create завершился с ошибкой"));
        }
        schtasks_run(task_name)
    }

    fn register_via_schtasks_cli(task_name: &str, dst: &Path, flag: &str) -> Result<(), String> {
        let tr = format!("\"{}\" {}", dst.display(), flag);
        let mut create = Command::new("schtasks");
        create.args([
            "/Create",
            "/TN",
            task_name,
            "/SC",
            "ONLOGON",
            "/TR",
            &tr,
            "/RL",
            "LIMITED",
            "/F",
        ]);
        let out = bounded_output(no_window(&mut create), HELPER_LIMIT)
            .ok_or_else(|| "schtasks /Create не ответил".to_string())?;
        if !out.status.success() {
            return Err(output_error_text(&out, "schtasks /Create завершился с ошибкой"));
        }
        schtasks_run(task_name)
    }

    const RUN_KEY_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const HKEY_CURRENT_USER: *mut c_void = (-2147483647i32 as isize) as *mut c_void;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const ERROR_FILE_NOT_FOUND: i32 = 2;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: *mut c_void,
            subkey: *const u16,
            options: u32,
            sam_desired: u32,
            result: *mut *mut c_void,
        ) -> i32;
        fn RegCreateKeyExW(
            hkey: *mut c_void,
            subkey: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            sam_desired: u32,
            security_attributes: *const c_void,
            result: *mut *mut c_void,
            disposition: *mut u32,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: *mut c_void,
            value_name: *const u16,
            reserved: *const u32,
            value_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            hkey: *mut c_void,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            data_len: u32,
        ) -> i32;
        fn RegDeleteValueW(hkey: *mut c_void, value_name: *const u16) -> i32;
        #[cfg(test)]
        fn RegDeleteKeyW(hkey: *mut c_void, subkey: *const u16) -> i32;
        fn RegCloseKey(hkey: *mut c_void) -> i32;
    }

    struct RegKeyHandle(*mut c_void);

    impl Drop for RegKeyHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    fn wide_nul(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn run_key_exists_in(subkey: &str, value_name: &str) -> bool {
        let subkey_w = wide_nul(subkey);
        let name_w = wide_nul(value_name);
        let mut hkey: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut hkey,
            )
        };
        if rc != 0 || hkey.is_null() {
            return false;
        }
        let _guard = RegKeyHandle(hkey);
        let mut reg_type = 0u32;
        let mut byte_len = 0u32;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        rc == 0 && reg_type == REG_SZ && byte_len > 2
    }

    fn set_run_key_in(subkey: &str, value_name: &str, command: &str) -> Result<(), String> {
        let subkey_w = wide_nul(subkey);
        let name_w = wide_nul(value_name);
        let data_w = wide_nul(command);
        let byte_len = u32::try_from(data_w.len() * std::mem::size_of::<u16>())
            .map_err(|_| "команда автозагрузки слишком длинная".to_string())?;
        let mut hkey: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 || hkey.is_null() {
            return Err(format!("не открыть HKCU\\{subkey} (код {rc})"));
        }
        let _guard = RegKeyHandle(hkey);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                REG_SZ,
                data_w.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if rc != 0 {
            return Err(format!("не записать параметр '{value_name}' в HKCU\\{subkey} (код {rc})"));
        }
        Ok(())
    }

    fn remove_run_key_in(subkey: &str, value_name: &str) -> Result<(), String> {
        let subkey_w = wide_nul(subkey);
        let name_w = wide_nul(value_name);
        let mut hkey: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if rc != 0 || hkey.is_null() {
            return Err(format!("не открыть HKCU\\{subkey} для удаления (код {rc})"));
        }
        let _guard = RegKeyHandle(hkey);
        let rc = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
        if rc != 0 && rc != ERROR_FILE_NOT_FOUND {
            return Err(format!("не удалить параметр '{value_name}' из HKCU\\{subkey} (код {rc})"));
        }
        Ok(())
    }

    fn run_key_exists(value_name: &str) -> bool {
        run_key_exists_in(RUN_KEY_SUBKEY, value_name)
    }

    fn set_run_key(value_name: &str, dst: &Path, flag: &str) -> Result<(), String> {
        let cmd = format!("\"{}\" {}", dst.display(), flag);
        set_run_key_in(RUN_KEY_SUBKEY, value_name, &cmd)
    }

    fn remove_run_key(value_name: &str) -> Result<(), String> {
        remove_run_key_in(RUN_KEY_SUBKEY, value_name)
    }

    pub(crate) fn clear_run_keys() {
        let _ = remove_run_key(TASK_NAME);
        let _ = remove_run_key(WATCHDOG_TASK_NAME);
    }

    fn spawn_detached(dst: &Path, flag: &str) -> Result<(), String> {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        let mut cmd = Command::new(dst);
        cmd.arg(flag)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("не запустить процесс напрямую: {e}"))
    }

    fn register_via_run_key(value_name: &str, dst: &Path, flag: &str) -> Result<(), String> {
        set_run_key(value_name, dst, flag)?;
        if let Err(err) = spawn_detached(dst, flag) {
            let _ = remove_run_key(value_name);
            return Err(err);
        }
        Ok(())
    }

    fn task_result_hint(code: &str) -> &'static str {
        match code.trim().trim_start_matches("0x").trim_start_matches("0X").to_ascii_uppercase().as_str() {
            "80070002" | "800700E1" => "; файл службы заблокирован или удалён антивирусом",
            "80070422" => "; отключена служба Планировщика заданий Windows",
            "80070569" | "80070520" | "8007052E" | "8004130F" | "41303" => {
                "; система запретила запуск задачи для текущей учётной записи"
            }
            _ => "",
        }
    }

    fn on_relay_started() {
        if crate::settings::auto_patch_wanted() {
            arm_desktop_shortcut();
        }
    }

    /// Copies this exe next to its log and registers the logon task. The copy is
    /// what makes autostart survive the user moving or deleting the download; it is
    /// removed again by `disable`.
    pub fn enable() -> Result<(), String> {
        let src = env::current_exe().map_err(|e| format!("не найден путь к exe: {}", e))?;
        let dir = install_dir();
        let dst = installed_exe();

        fs::create_dir_all(&dir).map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
        // Remove the standalone watchdog task first so it cannot respawn
        // `ag_dns.exe --watchdog` while we stop and verify the relay.
        let _ = remove_watchdog_task();
        // The file cannot be replaced while the previous relay holds it open.
        stop_process();
        crate::gate::clear();
        if src != dst {
            copy_over(&src, &dst)?;
        }

        // S4U keeps logon silent, but some Windows editions/accounts reject S4U
        // with codes other than 0x41303 or retain stale LastTaskResult unless
        // unregistered first; fall back to explicit Interactive via PS, then
        // `schtasks /Create /XML`, `schtasks /Create /SC ONLOGON`, and finally
        // `HKCU\...\Run` + direct detached launch when Task Scheduler itself rejects
        // task registration (e.g. 0x80070057).
        let s4u_reg = if is_domain_user() {
            Err("пропущено для доменной учётной записи (S4U не работает офлайн)".to_string())
        } else {
            register_task_ps(&dst, false)
        };
        if s4u_reg.is_ok() {
            dns_forwarder::record_version();
            if wait_for_relay(6, true) {
                let _ = remove_run_key(TASK_NAME);
                on_relay_started();
                return Ok(());
            }
        }

        if !dst.exists() {
            return Err(format!(
                "антивирус удалил файл службы ({}) — добавьте его в исключения",
                dst.display()
            ));
        }

        let interactive_reg = register_task_ps(&dst, true);
        if interactive_reg.is_ok() {
            dns_forwarder::record_version();
            if wait_for_relay(8, true) {
                let _ = remove_run_key(TASK_NAME);
                on_relay_started();
                return Ok(());
            }
        }

        if !dst.exists() {
            return Err(format!(
                "антивирус удалил файл службы ({}) — добавьте его в исключения",
                dst.display()
            ));
        }

        if task_exists(TASK_NAME) {
            let _ = schtasks_delete(TASK_NAME);
        }

        let xml_res = register_via_schtasks_xml(
            TASK_NAME,
            &dst,
            FORWARDER_FLAG,
            "AI Unlocker: локальный DNS-релей",
        );
        if xml_res.is_ok() {
            dns_forwarder::record_version();
            if wait_for_relay(6, true) {
                let _ = remove_run_key(TASK_NAME);
                on_relay_started();
                return Ok(());
            }
        }

        if !dst.exists() {
            return Err(format!(
                "антивирус удалил файл службы ({}) — добавьте его в исключения",
                dst.display()
            ));
        }

        let cli_res = register_via_schtasks_cli(TASK_NAME, &dst, FORWARDER_FLAG);
        if cli_res.is_ok() {
            dns_forwarder::record_version();
            if wait_for_relay(6, true) {
                let _ = remove_run_key(TASK_NAME);
                on_relay_started();
                return Ok(());
            }
        }

        if !dst.exists() {
            return Err(format!(
                "антивирус удалил файл службы ({}) — добавьте его в исключения",
                dst.display()
            ));
        }

        let run_key_res = register_via_run_key(TASK_NAME, &dst, FORWARDER_FLAG);
        if run_key_res.is_ok() {
            dns_forwarder::record_version();
            if wait_for_relay(6, false) {
                on_relay_started();
                return Ok(());
            }
            let _ = remove_run_key(TASK_NAME);
        }

        if !dst.exists() {
            return Err(format!(
                "антивирус удалил файл службы ({}) — добавьте его в исключения",
                dst.display()
            ));
        }

        let mut error = "ни один способ запуска релея не сработал".to_string();
        for (method, result) in [
            ("S4U (PowerShell)", s4u_reg),
            ("Interactive (PowerShell)", interactive_reg),
            ("schtasks /XML", xml_res),
            ("schtasks /Create", cli_res),
            ("Автозагрузка (HKCU\\Run)", run_key_res),
        ] {
            let reason = match &result {
                Ok(()) => "релей не подтвердил запуск, подробности в forwarder.log",
                Err(reason) => reason,
            };
            error.push_str(&format!("\n{method} — {reason}"));
        }
        if let Some(code) = last_task_result() {
            error.push_str(&format!("\nКод задачи 0x{code}{}", task_result_hint(&code)));
        }
        Err(error)
    }

    /// Waits for the relay process to appear AND publish a fresh `gate.json`.
    /// Checking the process name alone can mistake `--watchdog` for the relay
    /// or return before a stalled/early-exiting relay has started.
    fn wait_for_relay(tries: usize, retry_task: bool) -> bool {
        for attempt in 0..tries {
            thread::sleep(RELAY_START_SETTLE);
            if is_running() && crate::gate::read().is_some_and(|r| !r.is_stale()) {
                return true;
            }
            if retry_task && attempt + 1 < tries && attempt % 4 == 3 {
                let _ = schtasks_run(TASK_NAME);
            }
        }
        false
    }

    /// The task's last result as hex digits, or `None` when it cannot be read.
    fn last_task_result() -> Option<String> {
        powershell(&format!(
            "'{{0:X}}' -f (Get-ScheduledTaskInfo -TaskName '{}' -ErrorAction Stop).LastTaskResult",
            TASK_NAME
        ))
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
    }

    const RELAY_START_SETTLE: Duration = Duration::from_millis(1500);

    /// Replaces `dst` with `src`, retrying while the old file is still held.
    ///
    /// Belt and braces on top of `stop_process`: whatever it is that holds the
    /// image open - antivirus reading it, the loader unmapping it - is transient,
    /// and a second of patience beats an upgrade that silently does not happen.
    fn copy_over(src: &Path, dst: &Path) -> Result<(), String> {
        let mut last = String::new();
        for attempt in 0..COPY_TRIES {
            match fs::copy(src, dst) {
                Ok(_) => return Ok(()),
                Err(e) => {
                    last = e.to_string();
                    if attempt + 1 < COPY_TRIES {
                        thread::sleep(STOP_SETTLE);
                    }
                }
            }
        }
        Err(format!("не скопировать exe: {}", last))
    }

    const COPY_TRIES: usize = 6;

    fn same_file_bytes(a: &Path, b: &Path) -> bool {
        match (fs::read(a), fs::read(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        }
    }

    /// True when the installed relay is byte for byte this build.
    ///
    /// Without this check an upgrade is a no-op: a task exists and a process is
    /// alive, so `ensure_running` would leave the *previous* exe installed. That
    /// is how a build that fixes a background bug would keep reproducing it - the
    /// running relay is still the old one.
    fn installed_copy_is_current() -> bool {
        match env::current_exe() {
            Ok(src) => same_file_bytes(&src, &installed_exe()),
            Err(_) => false,
        }
    }

    /// True when a relay is installed and it is an older generation than this build
    /// ships - the case the user has to be told about, because the relay keeps
    /// running from `%ProgramData%` across reboots and a newer unlocker on its own
    /// changes nothing about it.
    ///
    /// Deliberately two cheap filesystem calls and no PowerShell: the menu redraws
    /// around this, and `is_enabled()` costs a few hundred milliseconds. The exe
    /// being there is what makes "no version file" mean "a relay from before
    /// versioning" rather than "no relay at all".
    pub fn relay_is_outdated() -> bool {
        installed_exe().exists()
            && dns_forwarder::installed_version() < dns_forwarder::RELAY_VERSION
    }

    /// Brings the relay up, reinstalling it whenever the installed copy is not this
    /// build. Cheap when everything is already current, so the patch flow can call
    /// it every time.
    pub fn ensure_running() -> Result<(), String> {
        if is_enabled() && is_running() && installed_copy_is_current() {
            on_relay_started();
            return remove_watchdog_task();
        }
        enable()?;
        crate::launch_guard::uninstall()?;
        remove_watchdog_task()
    }

    /// Puts this build in `%ProgramData%` for the watchdog task **without**
    /// starting the relay.
    ///
    /// Auto-patch is not the 400 bypass. It used to reach for `ensure_running`,
    /// which registered and started the relay, and a running relay is the bypass
    /// (it answers the gate hosts and writes the proxy variable) - so a user who
    /// switched on only «Автопатч» found «Снять ошибку 400» on as well. With the
    /// relay already wanted it is kept current the usual way; otherwise only the
    /// file is copied, and stamped so the copy does not read as an outdated relay.
    pub fn ensure_installed() -> Result<(), String> {
        // A running relay is the bypass, whatever the task query said: it is
        // replaced and restarted by `ensure_running`, never killed for a copy.
        // "Running" by its fresh record, not the image name: the watchdog runs
        // the same exe, and auto-patch alone must not switch the bypass on.
        let relay_alive = is_running() && crate::gate::read().is_some_and(|r| !r.is_stale());
        if is_enabled() || relay_alive {
            return ensure_running();
        }
        if installed_copy_is_current() {
            return Ok(());
        }
        let src = env::current_exe().map_err(|e| format!("не найден путь к exe: {}", e))?;
        let dir = install_dir();
        fs::create_dir_all(&dir).map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
        // An older watchdog may be running the copy about to be replaced.
        disable_watchdog();
        stop_process();
        copy_over(&src, &installed_exe())?;
        dns_forwarder::record_version();
        Ok(())
    }

    /// Registers a standalone watchdog only without a running relay. The relay
    /// already runs the same loop in-process; keeping both tasks duplicated work
    /// and could close/reopen the client twice for one update.
    ///
    /// Assumes the exe is already in `%ProgramData%` - the relay's `enable()` put
    /// it there, and menu 1 always runs the relay first. Best-effort by design: a
    /// failure here must not fail the patch (the relay's watchdog still covers the
    /// common case), so the caller treats an error as non-fatal.
    pub fn enable_watchdog() -> Result<(), String> {
        // The relay already owns a watchdog thread. A separate task is needed
        // only on a patch-only installation.
        if is_enabled() && is_running() && crate::gate::read().is_some_and(|r| !r.is_stale()) {
            arm_desktop_shortcut();
            return remove_watchdog_task();
        }
        let exe = installed_exe();
        if !exe.exists() {
            return Err("exe не установлен в %ProgramData%".to_string());
        }
        let _ = crate::launch_guard::uninstall();
        let watchdog_logon = if is_domain_user() {
            "Interactive"
        } else {
            "S4U"
        };
        let cmd = format!(
            "Stop-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue; \
             $a=New-ScheduledTaskAction -Execute '{exe}' -Argument '{flag}'; \
             $t=New-ScheduledTaskTrigger -AtLogOn; \
             $s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries \
                  -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew \
                  -ExecutionTimeLimit ([TimeSpan]::Zero) \
                  -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1); \
             $d='AI Unlocker: сторож патча'; \
             try {{ \
               $p=New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) \
                    -LogonType {logon} -RunLevel Limited; \
               Register-ScheduledTask -TaskName '{task}' -Action $a -Trigger $t -Settings $s \
                    -Principal $p -Description $d -Force -ErrorAction Stop | Out-Null }} \
             catch {{ \
               Register-ScheduledTask -TaskName '{task}' -Action $a -Trigger $t -Settings $s \
                    -Description $d -Force -ErrorAction Stop | Out-Null }}; \
             Start-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue",
            exe = ps_quote(&exe.display().to_string()),
            flag = WATCHDOG_FLAG,
            task = WATCHDOG_TASK_NAME,
            logon = watchdog_logon
        );
        let out = powershell(&cmd);
        if out.as_ref().is_some_and(|o| o.status.success()) {
            let _ = remove_run_key(WATCHDOG_TASK_NAME);
            arm_desktop_shortcut();
            return Ok(());
        }
        let xml_res = register_via_schtasks_xml(
            WATCHDOG_TASK_NAME,
            &exe,
            WATCHDOG_FLAG,
            "AI Unlocker: сторож патча",
        );
        if xml_res.is_ok() {
            let _ = remove_run_key(WATCHDOG_TASK_NAME);
            arm_desktop_shortcut();
            return Ok(());
        }
        let cli_res = register_via_schtasks_cli(WATCHDOG_TASK_NAME, &exe, WATCHDOG_FLAG);
        if cli_res.is_ok() {
            let _ = remove_run_key(WATCHDOG_TASK_NAME);
            arm_desktop_shortcut();
            return Ok(());
        }
        let run_key_res = register_via_run_key(WATCHDOG_TASK_NAME, &exe, WATCHDOG_FLAG);
        if run_key_res.is_ok() {
            arm_desktop_shortcut();
            return Ok(());
        }
        let ps_err = out.as_ref().map_or_else(
            || "не удалось запустить PowerShell".to_string(),
            |o| output_error_text(o, "не удалось зарегистрировать задачу сторожа"),
        );
        Err(format!(
            "{ps_err}; schtasks /XML — {}; schtasks /Create — {}; HKCU\\Run — {}",
            xml_res.err().unwrap_or_default(),
            cli_res.err().unwrap_or_default(),
            run_key_res.err().unwrap_or_default(),
        ))
    }

    fn arm_desktop_shortcut() {
        if let Err(e) = crate::launch_guard::arm_shortcut() {
            crate::watchdog::log(&format!("Could not configure Desktop launch shortcut: {e}"));
        }
    }

    /// Removes the standalone watchdog task. `Stop-ScheduledTask` ends only this
    /// task's own process instance, so it does not disturb the relay (which shares
    /// the exe image name). Called by both undo paths alongside the relay teardown.
    fn remove_watchdog_task() -> Result<(), String> {
        let _ = remove_run_key(WATCHDOG_TASK_NAME);
        if !task_exists(WATCHDOG_TASK_NAME) {
            return Ok(());
        }
        let del = schtasks_delete(WATCHDOG_TASK_NAME);
        if !task_exists(WATCHDOG_TASK_NAME) {
            return Ok(());
        }
        let script = format!(
            "Stop-ScheduledTask -TaskName '{WATCHDOG_TASK_NAME}' -ErrorAction SilentlyContinue; \
             Unregister-ScheduledTask -TaskName '{WATCHDOG_TASK_NAME}' -Confirm:$false -ErrorAction Stop"
        );
        let out = powershell(&script);
        if out.as_ref().is_some_and(|o| o.status.success()) || !task_exists(WATCHDOG_TASK_NAME) {
            return Ok(());
        }
        let ps_err = out.as_ref().map_or_else(
            || "watchdog removal timed out".to_string(),
            |o| output_error_text(o, "не удалось удалить задачу сторожа"),
        );
        match del {
            Err(schtasks_err) => Err(format!("{schtasks_err}; {ps_err}")),
            Ok(()) => Err(ps_err),
        }
    }

    pub fn disable_watchdog() {
        let had_run_key = run_key_exists(WATCHDOG_TASK_NAME);
        let _ = remove_run_key(WATCHDOG_TASK_NAME);
        if let Err(e) = crate::launch_guard::restore_shortcut() {
            crate::watchdog::log(&format!("Could not restore Desktop launch shortcut: {e}"));
        }
        if let Err(e) = crate::launch_guard::uninstall() {
            crate::watchdog::log(&format!("Could not remove Desktop launch guard: {e}"));
        }
        let cmd = format!(
            "Stop-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue; \
             Unregister-ScheduledTask -TaskName '{task}' -Confirm:$false -ErrorAction SilentlyContinue",
            task = WATCHDOG_TASK_NAME
        );
        powershell(&cmd);
        if task_exists(WATCHDOG_TASK_NAME) {
            let _ = schtasks_delete(WATCHDOG_TASK_NAME);
        }
        if had_run_key && !is_enabled() {
            stop_process();
        }
    }

    pub fn disable() -> Result<(), String> {
        // Never remove the executable while Windows still redirects launches
        // to it. A failed registry operation must leave the helper available.
        crate::launch_guard::restore_shortcut()?;
        crate::launch_guard::uninstall()?;
        clear_run_keys();
        let cmd = format!(
            "Stop-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue; \
             Unregister-ScheduledTask -TaskName '{task}' -Confirm:$false -ErrorAction SilentlyContinue",
            task = TASK_NAME
        );
        powershell(&cmd);
        if task_exists(TASK_NAME) {
            let _ = schtasks_delete(TASK_NAME);
        }
        stop_process();
        fs::remove_file(installed_exe()).ok();
        match fs::remove_file(crate::launch_guard::shortcut_helper()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Не удалось удалить помощник запуска Desktop: {e}")),
        }
        fs::remove_file(dns_forwarder::log_path()).ok();
        fs::remove_file(dns_forwarder::version_path()).ok();
        // Both only succeed while the directory is empty, which is what we want.
        fs::remove_dir(install_dir()).ok();
        fs::remove_dir(dns_forwarder::log_dir()).ok();
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A name nothing could have registered must read as absent — i.e. a
        /// non-zero exit from `schtasks` is "no such task", not "the query
        /// failed". Deterministic on any machine.
        #[test]
        fn a_task_that_cannot_exist_reads_as_absent() {
            assert!(!task_exists("AG Unlocker no-such-task 4f2b9c"));
        }

        /// Live: `schtasks` and PowerShell must give the same answer for the two
        /// real task names.
        ///
        /// The point of the swap is speed (35 ms against 830 ms, and it is asked
        /// twice per status refresh) and speed is only worth having if the answer
        /// is the same one — a reader that silently says "no task" would draw both
        /// switches off on a machine where they are on. Ignored because it can
        /// only assert anything on a machine that has actually installed the
        /// relay:
        ///
        ///     cargo test schtasks_and_powershell_agree -- --ignored --nocapture
        #[test]
        #[ignore = "needs the relay/watchdog tasks registered on this machine"]
        fn schtasks_and_powershell_agree_about_the_tasks() {
            for name in [TASK_NAME, WATCHDOG_TASK_NAME] {
                let via_ps = powershell(&format!(
                    "if (Get-ScheduledTask -TaskName '{}' -ErrorAction SilentlyContinue) \
                     {{ 'yes' }} else {{ 'no' }}",
                    name
                ))
                .map_or(false, |o| {
                    String::from_utf8_lossy(&o.stdout).trim() == "yes"
                });
                let via_schtasks = task_exists(name);
                println!("{name}: schtasks={via_schtasks} powershell={via_ps}");
                assert_eq!(via_schtasks, via_ps, "readers disagree about {name}");
            }
        }

        /// The exe must not sit under the user profile: a scheduled task cannot
        /// launch anything from there on a machine with anti-persistence
        /// heuristics.
        #[test]
        fn the_relay_is_installed_outside_the_user_profile() {
            let exe = installed_exe();
            assert_eq!(exe.parent(), Some(install_dir().as_path()));

            let program_data = env::var("ProgramData").unwrap_or_default();
            assert!(!program_data.is_empty());
            assert!(exe.starts_with(&program_data), "got {}", exe.display());

            if let Ok(local) = env::var("LOCALAPPDATA") {
                assert!(
                    !exe.starts_with(&local),
                    "the task would refuse to start it"
                );
            }
        }

        /// The upgrade path depends on spotting a stale installed copy.
        #[test]
        fn a_differing_installed_copy_is_detected() {
            let dir = env::temp_dir().join("ag_relay_copy_test");
            fs::create_dir_all(&dir).expect("temp dir");
            let (a, b) = (dir.join("a.bin"), dir.join("b.bin"));

            fs::write(&a, b"build-one").unwrap();
            fs::write(&b, b"build-one").unwrap();
            assert!(
                same_file_bytes(&a, &b),
                "identical files must compare equal"
            );

            fs::write(&b, b"build-two").unwrap();
            assert!(!same_file_bytes(&a, &b), "a new build must be spotted");

            // A missing installation counts as "not current", so it gets installed.
            assert!(!same_file_bytes(&a, &dir.join("nothing-here.bin")));

            fs::remove_dir_all(&dir).ok();
        }

        /// The log goes the other way round - the relay runs unelevated and cannot
        /// write next to an exe an administrator installed.
        #[test]
        fn the_log_stays_in_the_user_profile() {
            let log = dns_forwarder::log_path();
            let local = env::var("LOCALAPPDATA").unwrap_or_default();
            assert!(!local.is_empty());
            assert!(log.starts_with(&local), "got {}", log.display());
            assert_eq!(log.parent(), Some(dns_forwarder::log_dir().as_path()));
            assert_ne!(log.parent(), Some(install_dir().as_path()));
        }

        #[test]
        fn win32_process_check_finds_current_exe_and_rejects_missing() {
            let current = env::current_exe().unwrap();
            let name = current.file_name().unwrap().to_str().unwrap();
            assert_eq!(process_running_win32(name), Some(true));
            assert_eq!(
                process_running_win32("no_such_ag_unlocker_proc_9f3c.exe"),
                Some(false)
            );
        }

        #[test]
        fn process_walk_breaks_before_requesting_the_next_entry_and_surfaces_errors() {
            fn entry() -> io::Result<ProcessImageEntry> {
                Ok(ProcessImageEntry { pid: 42, leaf: "fixture.exe".into(), terminated: true })
            }
            let entries = std::iter::once_with(entry).chain(std::iter::once_with(|| {
                panic!("an accepted updater match must not advance the snapshot")
            }));
            assert_eq!(
                visit_snapshot_entries(entries, |entry| Ok(ControlFlow::Break(entry.pid))).unwrap(),
                ControlFlow::Break(42),
            );
            let entries = [entry(), Err(io::Error::from_raw_os_error(5))].into_iter();
            let walk = visit_snapshot_entries(entries, |_| Ok(ControlFlow::<()>::Continue(())));
            assert_eq!(walk.unwrap_err().raw_os_error(), Some(5));

            let walk = visit_snapshot_entries(std::iter::once_with(entry), |_| {
                Err::<ControlFlow<()>, _>(io::Error::from_raw_os_error(87))
            });
            assert_eq!(walk.unwrap_err().raw_os_error(), Some(87));
        }

        #[test]
        fn schtasks_xml_escapes_paths_and_sets_interactive_settings() {
            let xml = render_schtasks_xml(
                Path::new(r"C:\ProgramData\A&B\ag_dns.exe"),
                "--dns-forwarder",
                "AI Unlocker: R&D",
                Some("S-1-5-21-123"),
            );
            assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"));
            assert!(xml.contains("<Description>AI Unlocker: R&amp;D</Description>"));
            assert!(xml.contains("<UserId>S-1-5-21-123</UserId>"));
            assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
            assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
            assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
            assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
            assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
            assert!(xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
            assert!(xml.contains("<Command>C:\\ProgramData\\A&amp;B\\ag_dns.exe</Command>"));
            assert!(xml.contains("<Arguments>--dns-forwarder</Arguments>"));

            let encoded = encode_utf16_le_bom(&xml);
            assert!(encoded.starts_with(&[0xFF, 0xFE]));
            let units: Vec<u16> = encoded[2..]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            assert_eq!(String::from_utf16(&units).unwrap(), xml);

            let without_user = render_schtasks_xml(
                Path::new(r"C:\ProgramData\AGUnlocker\ag_dns.exe"),
                "--dns-forwarder",
                "Desc",
                None,
            );
            assert!(!without_user.contains("<UserId>"));
            assert!(!without_user.contains("<LogonType>"));
            assert!(without_user.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        }

        #[test]
        fn current_user_id_returns_windows_sid() {
            let uid = current_user_id().expect("expected current user id");
            assert!(uid.starts_with("S-1-"), "unexpected user id: {uid}");
        }

        #[test]
        fn is_domain_user_env_detects_ad_and_azure_ad() {
            assert!(!is_domain_user_env(None, None));
            assert!(!is_domain_user_env(Some(""), Some("MYPC")));
            assert!(!is_domain_user_env(Some("  "), Some("WORKGROUP")));
            assert!(is_domain_user_env(Some("corp.example.com"), Some("CORP")));
            assert!(is_domain_user_env(None, Some("AzureAD")));
            assert!(is_domain_user_env(Some(""), Some("azuread")));
        }

        #[test]
        fn decode_console_output_handles_utf8_and_oem_bytes() {
            assert_eq!(decode_console_output("Ошибка 1".as_bytes()), "Ошибка 1");
            // "Ошибка" in CP866; even on a non-866 OEM codepage this must decode without panicking.
            let oem = [0x8E, 0xE8, 0xA8, 0xA1, 0xAA, 0xA0];
            let decoded = decode_console_output(&oem);
            assert!(!decoded.is_empty());
        }

        #[test]
        fn task_result_hints_classify_common_windows_failures() {
            assert!(task_result_hint("80070002").contains("антивирус"));
            assert!(task_result_hint("0x800700e1").contains("антивирус"));
            assert!(task_result_hint("80070422").contains("Планировщика"));
            assert!(task_result_hint("80070569").contains("запретила"));
            assert!(task_result_hint("41303").contains("запретила"));
            assert_eq!(task_result_hint("1"), "");
        }

        #[test]
        fn run_key_round_trip_and_cleanup_in_isolated_subkey() {
            let subkey = format!(r"Software\AI Unlocker TestRunKey_{}", std::process::id());
            let name = "AG Unlocker Test";
            assert!(!run_key_exists_in(&subkey, name));

            set_run_key_in(&subkey, name, r#""C:\ProgramData\AGUnlocker\ag_dns.exe" --dns-forwarder"#)
                .unwrap();
            assert!(run_key_exists_in(&subkey, name));

            remove_run_key_in(&subkey, name).unwrap();
            assert!(!run_key_exists_in(&subkey, name));

            // Removing an already absent value or missing subkey must succeed cleanly.
            remove_run_key_in(&subkey, name).unwrap();
            let subkey_w = wide_nul(&subkey);
            unsafe {
                RegDeleteKeyW(HKEY_CURRENT_USER, subkey_w.as_ptr());
            }
            remove_run_key_in(&subkey, name).unwrap();
        }
    }
}

// Linux: phase 2 is the **proxy route**, not the DNS relay. This runs the local
// CONNECT proxy (`proxy::run`, via `--proxy`) as a systemd **user** unit - no
// root, no `:53` listener, so systemd-resolved is never touched. The DNS relay
// (phase 5) would be a separate, privileged story; this is deliberately the
// unprivileged half that already lifts the region gate through a permitted exit.
#[cfg(not(target_os = "windows"))]
mod unix_impl {
    use std::fs;
    use std::path::PathBuf;
    #[cfg(not(target_os = "macos"))]
    use std::process::Command;

    use super::{PROXY_FLAG, WATCHDOG_FLAG};

    #[cfg(not(target_os = "macos"))]
    const UNIT_NAME: &str = "ag-unlocker-proxy.service";
    #[cfg(not(target_os = "macos"))]
    const WATCHDOG_UNIT_NAME: &str = "ag-unlocker-watchdog.service";

    fn home() -> String {
        std::env::var("HOME").unwrap_or_default()
    }

    fn xdg(var: &str, default_suffix: &str) -> PathBuf {
        let base = std::env::var(var)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{}/{}", home(), default_suffix));
        PathBuf::from(base)
    }

    /// The proxy's own copy of the exe, under the XDG data dir - a user unit needs
    /// no root, so unlike Windows there is no `%ProgramData%` anti-persistence
    /// dance.
    pub fn install_dir() -> PathBuf {
        xdg("XDG_DATA_HOME", ".local/share").join("agunlocker")
    }

    pub fn installed_exe() -> PathBuf {
        install_dir().join("ag_proxy")
    }

    #[cfg(not(target_os = "macos"))]
    fn unit_path() -> PathBuf {
        xdg("XDG_CONFIG_HOME", ".config")
            .join("systemd/user")
            .join(UNIT_NAME)
    }

    #[cfg(not(target_os = "macos"))]
    fn watchdog_unit_path() -> PathBuf {
        xdg("XDG_CONFIG_HOME", ".config")
            .join("systemd/user")
            .join(WATCHDOG_UNIT_NAME)
    }

    /// Runs `systemctl --user ...`; true on success. Best-effort: a machine
    /// without a user systemd manager (rare on a desktop) just fails the enable.
    #[cfg(not(target_os = "macos"))]
    fn systemctl(args: &[&str]) -> bool {
        Command::new("systemctl")
            .arg("--user")
            .args(args)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// The unit file existing is what "enabled" means here.
    #[cfg(not(target_os = "macos"))]
    pub fn is_enabled() -> bool {
        unit_path().exists()
    }

    /// The auto-patch watcher is a user unit of its own, beside the proxy's: the
    /// switch must be able to stand without the 400 bypass (it is the whole
    /// reason `ensure_installed` exists), and an update that replaces
    /// `language_server` under a running Antigravity is as real here as on
    /// Windows. The unit file existing is what "enabled" means, as for the proxy.
    #[cfg(not(target_os = "macos"))]
    pub fn is_watchdog_enabled() -> bool {
        watchdog_unit_path().exists()
    }

    #[cfg(not(target_os = "macos"))]
    pub fn is_running() -> bool {
        Command::new("systemctl")
            .args(["--user", "is-active", "--quiet", UNIT_NAME])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// No versioned relay on Linux, so nothing to call outdated.
    pub fn relay_is_outdated() -> bool {
        false
    }

    /// Installs the exe under the XDG data dir, writes a systemd **user** unit that
    /// runs it with `--proxy`, and starts it. No root: `systemctl --user` targets
    /// the caller's own session manager, which is why the whole Linux flow runs
    /// unprivileged (and "Run as a Program" works without a password prompt).
    #[cfg(not(target_os = "macos"))]
    pub fn ensure_running() -> Result<(), String> {
        let replaced = install_copy()?;

        let up = unit_path();
        if let Some(p) = up.parent() {
            fs::create_dir_all(p).map_err(|e| format!("не создать {}: {}", p.display(), e))?;
        }
        // The window finds the service's `gate.json` through `log_dir()`, which
        // follows `XDG_DATA_HOME`. The systemd user manager does not always carry
        // the desktop session's value, and a service writing into a different
        // directory than the window reads leaves the card on «Служба запускается»
        // for good - so the unit is given the directory the window uses.
        let unit = unit_text("AI Unlocker local proxy", PROXY_FLAG);
        // A unit from an older build lacks the data-dir line; running on under
        // it keeps the service writing where the window does not look.
        let unit_changed = fs::read_to_string(&up).map_or(true, |old| old != unit);
        fs::write(&up, unit).map_err(|e| format!("не записать юнит: {}", e))?;

        systemctl(&["daemon-reload"]);
        if !systemctl(&["enable", "--now", UNIT_NAME]) {
            return Err("не удалось запустить systemd-юнит (systemctl --user)".to_string());
        }
        // `enable --now` leaves a unit that is already running alone, so a copy
        // just replaced would sit unused until the next login.
        if (replaced || unit_changed) && !systemctl(&["restart", UNIT_NAME]) {
            return Err(
                "новая версия прокси записана, но служба не перезапустилась (systemctl --user)"
                    .to_string(),
            );
        }
        // The watcher runs the same copy: left on the old inode it would keep
        // the previous version's patch routines until the next login.
        if replaced && is_watchdog_enabled() {
            systemctl(&["restart", WATCHDOG_UNIT_NAME]);
        }
        Ok(())
    }

    /// A user unit running the installed copy with `flag`.
    #[cfg(not(target_os = "macos"))]
    fn unit_text(description: &str, flag: &str) -> String {
        let data_home = crate::dns_forwarder::log_dir()
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%");
        format!(
            "[Unit]\n\
             Description={description}\n\
             After=default.target\n\n\
             [Service]\n\
             Environment=\"XDG_DATA_HOME={data_home}\"\n\
             ExecStart={exe} {flag}\n\
             Restart=on-failure\n\
             RestartSec=5\n\n\
             [Install]\n\
             WantedBy=default.target\n",
            exe = installed_exe().display(),
        )
    }

    /// Puts this exe where the units run it from. True when the copy on disk
    /// changed (a unit already running it then has to be restarted).
    fn install_copy() -> Result<bool, String> {
        let src = std::env::current_exe().map_err(|e| format!("нет пути к exe: {}", e))?;
        let dir = install_dir();
        let exe = installed_exe();
        fs::create_dir_all(&dir).map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
        // Copy self so the unit survives the download folder being moved/removed.
        //
        // Never *over* the installed copy: Linux will not open a file a process
        // is executing for writing - ETXTBSY, «Text file busy (os error 26)» -
        // and that is exactly the state every upgrade finds, the previous
        // version's unit being up. A new file beside it renamed over the name is
        // allowed: the running process keeps the old inode, the name now points at
        // the new one, and the restart below starts it. Skipped when the bytes are
        // already the same, so switching the bypass on again does not cut the
        // tunnels a running proxy is carrying.
        let replaced = src != exe && !same_contents(&src, &exe);
        if replaced {
            use std::os::unix::fs::PermissionsExt;
            let fresh = dir.join(".ag_proxy.new");
            fs::copy(&src, &fresh).map_err(|e| format!("копия exe: {}", e))?;
            let _ = fs::set_permissions(&fresh, fs::Permissions::from_mode(0o755));
            // A copy of a browser download keeps its quarantine flag, and
            // launchd would then be refused the binary by Gatekeeper.
            #[cfg(target_os = "macos")]
            crate::macos::strip_quarantine(&fresh);
            fs::rename(&fresh, &exe).map_err(|e| {
                let _ = fs::remove_file(&fresh);
                format!("замена exe: {}", e)
            })?;
        }
        Ok(replaced)
    }

    /// Whether two files hold the same bytes. Unreadable counts as different, so
    /// the copy is attempted and says what went wrong.
    fn same_contents(a: &std::path::Path, b: &std::path::Path) -> bool {
        match (fs::metadata(a), fs::metadata(b)) {
            (Ok(ma), Ok(mb)) if ma.len() == mb.len() => {}
            _ => return false,
        }
        match (fs::read(a), fs::read(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn enable() -> Result<(), String> {
        ensure_running()?;
        let _ = systemctl(&["restart", UNIT_NAME]);
        Ok(())
    }

    /// Writes the watcher's user unit and starts it. Only the file and the unit:
    /// the proxy unit is not touched, so auto-patch on its own never switches the
    /// 400 bypass on.
    #[cfg(not(target_os = "macos"))]
    pub fn enable_watchdog() -> Result<(), String> {
        let replaced = install_copy()?;
        let up = watchdog_unit_path();
        if let Some(p) = up.parent() {
            fs::create_dir_all(p).map_err(|e| format!("не создать {}: {}", p.display(), e))?;
        }
        let unit = unit_text("AI Unlocker auto-patch", WATCHDOG_FLAG);
        let unit_changed = fs::read_to_string(&up).map_or(true, |old| old != unit);
        fs::write(&up, unit).map_err(|e| format!("не записать юнит: {}", e))?;
        systemctl(&["daemon-reload"]);
        if !systemctl(&["enable", "--now", WATCHDOG_UNIT_NAME]) {
            return Err("не удалось запустить systemd-юнит (systemctl --user)".to_string());
        }
        if (replaced || unit_changed) && !systemctl(&["restart", WATCHDOG_UNIT_NAME]) {
            return Err(
                "автопатч записан, но служба не перезапустилась (systemctl --user)".to_string(),
            );
        }
        Ok(())
    }

    /// The copy the units run from has to be there before either of them starts.
    /// Starting the proxy here would switch the 400 bypass on behind the user's
    /// back, so this is only the file.
    pub fn ensure_installed() -> Result<(), String> {
        install_copy().map(|_| ())
    }

    #[cfg(not(target_os = "macos"))]
    pub fn disable_watchdog() {
        systemctl(&["disable", "--now", WATCHDOG_UNIT_NAME]);
        let _ = fs::remove_file(watchdog_unit_path());
        systemctl(&["daemon-reload"]);
    }

    /// Stops and removes the user unit and the installed copy. Quiet success even
    /// when nothing was installed, so the undo menus never error.
    #[cfg(not(target_os = "macos"))]
    pub fn disable() -> Result<(), String> {
        systemctl(&["disable", "--now", UNIT_NAME]);
        let _ = fs::remove_file(unit_path());
        systemctl(&["daemon-reload"]);
        // The watcher runs the same copy: while its unit is there the file stays.
        if !is_watchdog_enabled() {
            let _ = fs::remove_file(installed_exe());
            let _ = fs::remove_dir(install_dir());
        }
        Ok(())
    }

    // ---- macOS: launchd user agents in place of the systemd user units (S80).
    // Same copy (`install_copy`), same flags, same data dir handed to the job;
    // `~/Library/LaunchAgents/<label>.plist` existing is what "enabled" means.

    #[cfg(target_os = "macos")]
    const PROXY_LABEL: &str = "com.agunlocker.proxy";
    #[cfg(target_os = "macos")]
    const WATCHDOG_LABEL: &str = "com.agunlocker.watchdog";

    /// The agent's plist: the installed copy with `flag`, kept alive, with the
    /// data dir the window reads (`log_dir()` follows `XDG_DATA_HOME`, which
    /// launchd does not carry).
    #[cfg(target_os = "macos")]
    fn agent_text(label: &str, flag: &str) -> String {
        let data_home = crate::dns_forwarder::log_dir()
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        crate::macos::agent_plist(
            label,
            &[installed_exe().display().to_string(), flag.to_string()],
            &[("XDG_DATA_HOME", data_home)],
            true,
        )
    }

    #[cfg(target_os = "macos")]
    pub fn is_enabled() -> bool {
        crate::macos::agent_exists(PROXY_LABEL)
    }

    #[cfg(target_os = "macos")]
    pub fn is_watchdog_enabled() -> bool {
        crate::macos::agent_exists(WATCHDOG_LABEL)
    }

    #[cfg(target_os = "macos")]
    pub fn is_running() -> bool {
        crate::macos::agent_is_running(PROXY_LABEL)
    }

    /// Installs the copy, writes the agent and loads it. A changed plist is
    /// reloaded by `agent_install`; a replaced copy under an unchanged plist
    /// needs a kickstart to leave the old binary.
    #[cfg(target_os = "macos")]
    pub fn ensure_running() -> Result<(), String> {
        let replaced = install_copy()?;
        let changed =
            crate::macos::agent_install(PROXY_LABEL, &agent_text(PROXY_LABEL, PROXY_FLAG))?;
        if replaced && !changed && !crate::macos::agent_restart(PROXY_LABEL) {
            return Err(
                "новая версия прокси записана, но служба не перезапустилась (launchctl)"
                    .to_string(),
            );
        }
        if replaced && is_watchdog_enabled() {
            crate::macos::agent_restart(WATCHDOG_LABEL);
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn enable() -> Result<(), String> {
        ensure_running()?;
        let _ = crate::macos::agent_restart(PROXY_LABEL);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn enable_watchdog() -> Result<(), String> {
        let replaced = install_copy()?;
        let changed = crate::macos::agent_install(
            WATCHDOG_LABEL,
            &agent_text(WATCHDOG_LABEL, WATCHDOG_FLAG),
        )?;
        if replaced && !changed && !crate::macos::agent_restart(WATCHDOG_LABEL) {
            return Err("автопатч записан, но служба не перезапустилась (launchctl)".to_string());
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn disable_watchdog() {
        crate::macos::agent_remove(WATCHDOG_LABEL);
    }

    #[cfg(target_os = "macos")]
    pub fn disable() -> Result<(), String> {
        crate::macos::agent_remove(PROXY_LABEL);
        if !is_watchdog_enabled() {
            let _ = fs::remove_file(installed_exe());
            let _ = fs::remove_dir(install_dir());
        }
        Ok(())
    }
}
