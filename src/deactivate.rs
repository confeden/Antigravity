//! Full rollback: stop writers, undo independent components concurrently, then
//! remove owned data. Keep the disabled settings on any failure so a retry is
//! possible and a restart cannot silently enable auto-patching again.

use std::path::{Path, PathBuf};
#[cfg(windows)]
use crate::settings::OrdinaryDeactivationSettings;
#[cfg(windows)]
use crate::windows_coordinator::windows_installation::{CheckedPath, PathKind, PathPurpose, with_ordinary_deactivation_state};

#[cfg(windows)]
enum WindowsRollback<'a> {
    Ordinary(&'a [PathBuf], &'a OrdinaryDeactivationSettings),
    Strict([u8; 32]),
}

#[cfg(windows)]
pub fn run(settings: &mut crate::settings::Settings) -> (Vec<String>, bool) {
    let expected = settings.clone();
    let admission = crate::windows_coordinator::windows_installation::with_windows_deactivation_admission(
        &crate::dns_forwarder::log_dir(),
        || crate::settings::verified_deactivation_settings(&expected),
        || canonical_rollback_targets(rollback_targets(&expected.manual_paths)),
        |targets| save_and_run_windows(settings, Some(&targets)),
    );
    let result = match admission {
        Ok(Some(result)) => Ok(result),
        // Strict WSL rollback continues using its existing namespace and slot
        // owners. Do not retain the ordinary admission lease across it.
        Ok(None) => save_and_run_windows(settings, None),
        Err(error) => Err(error),
    };
    result.unwrap_or_else(|error| (vec![format!("Деактивация не начата: {}", crate::utils::mask_path(&error))], true))
}

#[cfg(windows)]
fn save_and_run_windows(settings: &mut crate::settings::Settings, native_targets: Option<&[PathBuf]>)
    -> Result<(Vec<String>, bool), String> {
    let publish_error = |error| format!("Сохранение отключения автопатча не подтверждено: {error}");
    let local_root = crate::dns_forwarder::log_dir();
    if let Some(targets) = native_targets {
        let saved = settings.save_ordinary_deactivation().map_err(publish_error)?;
        with_ordinary_deactivation_state(&local_root, &saved, |_| Ok(())).map_err(|error|
            format!("Настройки отключения сохранены, но проверка перед откатом не пройдена: {error}"))?;
        return Ok(run_windows_and_clear_startup(settings, WindowsRollback::Ordinary(targets, &saved)));
    }
    let saved = crate::windows_coordinator::windows_installation::with_strict_deactivation_settings_commit(
        &local_root, || settings.save_deactivation().map_err(publish_error),
    )?;
    Ok(run_windows_and_clear_startup(settings, WindowsRollback::Strict(saved)))
}

#[cfg(not(windows))]
pub fn run(manual: &[PathBuf]) -> (Vec<String>, bool) {
    run_rollback(manual)
}

#[cfg(windows)]
fn run_windows_and_clear_startup(settings: &crate::settings::Settings, rollback: WindowsRollback<'_>) -> (Vec<String>, bool) {
    let (mut errors, retained) = run_rollback(&settings.manual_paths, settings, rollback);
    if let Err(error) = crate::windows_shell::startup(Some(false)) {
        errors.push(format!("Автозапуск AI Unlocker: {error}"));
    }
    (errors, retained)
}

fn rollback_targets(manual: &[PathBuf]) -> Vec<PathBuf> {
    let mut targets = crate::find_all_installs();
    targets.extend_from_slice(manual);
    targets
}

fn run_rollback(manual: &[PathBuf],
    #[cfg(windows)] settings: &crate::settings::Settings,
    #[cfg(windows)] rollback: WindowsRollback<'_>,
) -> (Vec<String>, bool) {
    if let Err(e) = stop_services() {
        return (vec![e], false);
    }
    #[cfg(windows)]
    let strict = match rollback {
        WindowsRollback::Strict(saved) => Some((snapshot_windows_rollback_targets(rollback_targets(manual), manual), saved)),
        WindowsRollback::Ordinary(..) => None,
    };
    #[cfg(not(windows))]
    let targets = canonical_rollback_targets(rollback_targets(manual));
    let mut errors = stop_clients();
    if !errors.is_empty() {
        return (errors, false);
    }
    #[cfg(windows)]
    if crate::paid::enabled() {
        if let Err(error) = crate::paid_windows::clean() {
            return (vec![error], false);
        }
    }
    #[cfg(windows)]
    let wsl = strict.as_ref().and_then(|(_, saved)| {
        let cancel = std::sync::atomic::AtomicBool::new(false);
        match crate::wsl_runtime::deactivate_installed_wsl(settings, saved, &cancel) {
            Ok(rollback) => {
                errors.extend(wsl_rollback_errors(&rollback));
                Some(rollback)
            }
            Err(error) => {
                errors.push(format!("Откат WSL не подтверждён: {}", crate::utils::mask_path(&error)));
                None
            }
        }
    });
    std::thread::scope(|scope| {
        let mut jobs = vec![scope.spawn(remove_network), scope.spawn(remove_environment)];
        #[cfg(windows)]
        if let WindowsRollback::Ordinary(targets, _) = rollback {
            schedule_native_reverts(scope, targets, &mut jobs, revert_install);
        } else if let (Some((targets, saved)), Some(received)) = (strict, wsl.as_ref().filter(|result| !result.incomplete_legacy_scope)) {
            match receive_windows_rollback_targets(targets, &received.absent_manual_paths, &saved) {
                Ok((targets, observations)) => {
                    errors.extend(observations);
                    // Keep the existing owner admission through each complete write.
                    for target in targets {
                        let task = scope.spawn(move || revert_windows_target(target, &received.blocked_desktops,
                            received.mixed_legacy_custody));
                        match task.join() {
                            Ok(found) => errors.extend(found),
                            Err(_) => errors.push("Поток деактивации завершился аварийно".into()),
                        }
                    }
                }
                Err(error) => errors.push(install_rollback_error(&error)),
            }
        }
        #[cfg(not(windows))]
        for target in &targets {
            jobs.push(scope.spawn(move || revert_install(target)));
        }
        for job in jobs {
            match job.join() {
                Ok(found) => errors.extend(found),
                Err(_) => errors.push("Поток деактивации завершился аварийно".into()),
            }
        }
    });
    let installed = crate::background::install_dir();
    let user_state = crate::dns_forwarder::log_dir();
    #[cfg(windows)]
    let retained = match rollback {
        WindowsRollback::Strict(_) => true,
        WindowsRollback::Ordinary(_, saved) => {
            if errors.is_empty() {
                errors = cleanup_ordinary_windows_state(&installed, &user_state, saved, remove_owned_dir);
            }
            false
        }
    };
    #[cfg(not(windows))]
    let retained = {
        cleanup_after_rollback(&mut errors, false, [installed, user_state], remove_owned_dir);
        false
    };
    (errors, retained)
}

#[cfg(windows)]
pub(crate) fn cleanup_ordinary_windows_state(
    installed: &Path, user_state: &Path, saved: &OrdinaryDeactivationSettings,
    mut remove: impl FnMut(&Path) -> Result<(), String>,
) -> Vec<String> {
    let checked = (|| -> Result<_, String> {
        let user = CheckedPath::open(user_state, PathKind::Directory, PathPurpose::Review)?;
        saved.verify_product(&user)?;
        let installation = CheckedPath::observe_rollback_directory(installed)?;
        let installation = if let Some(directory) = installation {
            if directory.native_id() == user.native_id() {
                None
            } else {
                if directory.contains(&user)? || user.contains(&directory)? {
                    return Err("каталоги установки и настроек пересекаются".into());
                }
                directory.recheck()?;
                Some(directory)
            }
        } else { None };
        user.recheck()?;
        Ok((user, installation))
    })();
    let (user, installation) = match checked {
        Ok(checked) => checked,
        Err(error) => return vec![format!("Очистка каталогов не начата: {error}")],
    };

    let mut errors = Vec::new();
    if let Some(installation) = installation {
        if let Err(error) = installation.with_removable_leaf(&mut remove) {
            errors.push(error);
        }
    }
    // The user directory was pinned throughout any distinct installation
    // removal. Its guarded removal independently checks the same identity.
    drop(user);
    match with_ordinary_deactivation_state(user_state, saved, |path| Ok(remove(path))) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => errors.push(format!("Очистка каталога настроек не завершена: {error}")),
        Err(error) => errors.push(format!("Очистка каталога настроек не начата: {error}")),
    }
    errors
}

#[cfg(any(not(windows), test))]
fn cleanup_after_rollback(
    errors: &mut Vec<String>, retained: bool, directories: [PathBuf; 2],
    mut remove: impl FnMut(&Path) -> Result<(), String>,
) {
    if errors.is_empty() && !retained {
        for directory in directories {
            if let Err(error) = remove(&directory) { errors.push(error); }
        }
    }
}

#[cfg(any(windows, test))]
fn schedule_native_reverts<'scope, 'env: 'scope>(scope: &'scope std::thread::Scope<'scope, 'env>,
    targets: &'scope [PathBuf], jobs: &mut Vec<std::thread::ScopedJoinHandle<'scope, Vec<String>>>,
    revert: impl Fn(&Path) -> Vec<String> + Copy + Send + 'scope) {
    for target in targets {
        jobs.push(scope.spawn(move || revert(target)));
    }
}

fn canonical_rollback_targets(mut targets: Vec<PathBuf>) -> Vec<PathBuf> {
    for path in &mut targets {
        if let Ok(canonical) = std::fs::canonicalize(&path) { *path = canonical; }
    }
    targets.sort_by_key(|p| p.to_string_lossy().to_lowercase());
    targets.dedup_by(|a, b| a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()));
    targets
}

#[cfg(windows)]
struct WindowsRollbackSnapshot {
    path: PathBuf,
    manual_locator: Option<PathBuf>,
}

#[cfg(windows)]
fn snapshot_windows_rollback_targets(targets: Vec<PathBuf>, manual: &[PathBuf]) -> Vec<WindowsRollbackSnapshot> {
    targets.into_iter().map(|path| {
        let manual_locator = manual.iter().find(|entry| entry.as_os_str() == path.as_os_str()).cloned();
        let path = std::fs::canonicalize(&path).unwrap_or(path);
        WindowsRollbackSnapshot { path, manual_locator }
    }).collect()
}

#[cfg(windows)]
enum WindowsRollbackTarget {
    Discovered(PathBuf),
    Reopened(CheckedPath),
}

#[cfg(windows)]
impl WindowsRollbackTarget {
    fn path_key(&self) -> String {
        match self {
            Self::Discovered(path) => path.to_string_lossy().into_owned(),
            // Match std::fs::canonicalize's DOS spelling for deduplication.
            Self::Reopened(root) => format!(r"\\?\{}", root.as_path().display()),
        }
    }
}

#[cfg(windows)]
fn receive_windows_rollback_targets(targets: Vec<WindowsRollbackSnapshot>, absent_manual: &[PathBuf], saved: &[u8; 32])
    -> Result<(Vec<WindowsRollbackTarget>, Vec<String>), String> {
    use crate::windows_coordinator::windows_installation::wsl_rollback_inventory;

    if !absent_manual.is_empty() {
        crate::settings::receive_saved_intent(saved)?;
        if !wsl_rollback_inventory(&crate::dns_forwarder::log_dir())?.is_empty() {
            return Err("CurrentChanged: WSL ownership changed before native rollback".into());
        }
    }
    Ok(recheck_windows_rollback_targets(targets, absent_manual))
}

#[cfg(windows)]
fn recheck_windows_rollback_targets(targets: Vec<WindowsRollbackSnapshot>, absent_manual: &[PathBuf])
    -> (Vec<WindowsRollbackTarget>, Vec<String>) {
    let mut errors = Vec::new();
    let mut rechecked = std::collections::BTreeSet::new();
    let mut targets: Vec<_> = targets.into_iter().filter_map(|target| {
        let prior = target.manual_locator.as_ref().and_then(|locator| {
            absent_manual.iter().find(|absent| absent.as_os_str() == locator.as_os_str())
        });
        let Some(prior) = prior else {
            // Resolve ordinary paths only at the pre-stop snapshot.
            return Some(WindowsRollbackTarget::Discovered(target.path));
        };
        if !rechecked.insert(prior.as_os_str()) { return None; }
        match CheckedPath::observe_rollback_directory(prior) {
            Ok(None) => None,
            Ok(Some(root)) => Some(WindowsRollbackTarget::Reopened(root)),
            Err(error) => {
                errors.push(install_rollback_error(&error));
                None
            }
        }
    }).collect();
    // Prefer the guarded identity if fresh and ordinary discovery converge.
    targets.sort_by_key(|target| (target.path_key().to_lowercase(), matches!(target, WindowsRollbackTarget::Discovered(_))));
    targets.dedup_by(|right, left| right.path_key().eq_ignore_ascii_case(&left.path_key()));
    (targets, errors)
}

#[cfg(windows)]
fn install_rollback_error(error: &str) -> String {
    format!("Откат установки не подтверждён: {}", crate::utils::mask_path(error))
}

#[cfg(windows)]
fn wsl_rollback_errors(rollback: &crate::wsl_runtime::SelectionPreparation) -> Vec<String> {
    use crate::wsl_api::WslTargetState;

    rollback.results.iter()
        .filter(|result| result.state != WslTargetState::NotApplied)
        .map(|result| result.diagnostic.as_ref().or(result.detail.as_ref()).cloned()
            .unwrap_or_else(|| format!("Откат WSL для {} не подтверждён", result.name)))
        .collect()
}

#[cfg(windows)]
fn ps(script: &str) -> Result<(), String> {
    let out = crate::utils::powershell(&format!("$ErrorActionPreference='Stop'; {script}"))
        .ok_or("PowerShell: время ожидания истекло")?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(windows)]
fn stop_services() -> Result<(), String> {
    // Restore the shortcut and clear legacy IFEO filters before removing helpers.
    crate::launch_guard::restore_shortcut()?;
    crate::launch_guard::uninstall()?;
    crate::background::clear_run_keys();
    ps(r#"
foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\Antigravity.exe',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\Antigravity.exe')) {
  if (Test-Path -LiteralPath $root) {
    foreach ($key in @(Get-ChildItem -LiteralPath $root)) {
      $p=Get-ItemProperty -LiteralPath $key.PSPath
      if ($p.AGUnlockerOwner -eq 'AGUnlocker' -or $key.PSChildName -like 'AGUnlocker_*') {
        throw 'Фильтр запуска анлокера не удалён'
      }
    }
    if ((Get-ItemProperty -LiteralPath $root).Debugger -like '*ag_dns*') { throw 'Перенаправление запуска анлокера не удалено' }
  }
}
"#)?;
    let exe = crate::background::installed_exe()
        .to_string_lossy()
        .replace('\'', "''");
    ps(&format!(
        r#"
$tasks=@(Get-ScheduledTask | Where-Object {{
  $_.TaskPath -eq '\' -and $_.TaskName -in @('AG Unlocker DNS','AG Unlocker Watchdog','AG Unlocker Reopen')
}})
foreach ($t in $tasks) {{ $t | Stop-ScheduledTask; $t | Unregister-ScheduledTask -Confirm:$false }}
$workers=@(Get-CimInstance Win32_Process -Filter "Name='ag_dns.exe'" | Where-Object {{ $_.ExecutablePath -eq '{exe}' }})
foreach ($w in $workers) {{
  try {{ Stop-Process -Id $w.ProcessId -Force }} catch {{
    if (Get-Process -Id $w.ProcessId -ErrorAction SilentlyContinue) {{ throw }}
  }}
}}
$deadline=(Get-Date).AddSeconds(5)
do {{
  $alive=@(Get-CimInstance Win32_Process -Filter "Name='ag_dns.exe'" | Where-Object {{ $_.ExecutablePath -eq '{exe}' }})
  if (!$alive.Count) {{ break }}
  Start-Sleep -Milliseconds 100
}} while ((Get-Date) -lt $deadline)
if ($alive.Count) {{ throw 'Фоновый анлокер не остановлен' }}
"#
    ))
}

#[cfg(not(windows))]
fn stop_services() -> Result<(), String> {
    crate::background::disable_watchdog();
    crate::background::disable()
}

#[cfg(windows)]
fn stop_clients() -> Vec<String> {
    ps(r#"
$names=@('Antigravity','Antigravity IDE','Antigravity CLI','agy','language_server','language_server_windows_x64')
foreach ($p in @(Get-Process -Name $names -ErrorAction SilentlyContinue)) {
  try { Stop-Process -InputObject $p -Force; $p.WaitForExit(5000) | Out-Null }
  catch { if (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) { throw } }
}
if (Get-Process -Name $names -ErrorAction SilentlyContinue) { throw 'Antigravity не закрыт' }
"#).err().into_iter().collect()
}

#[cfg(not(windows))]
fn stop_clients() -> Vec<String> {
    crate::patch_binary::kill_affected_processes();
    Vec::new()
}

fn remove_network() -> Vec<String> {
    crate::dns::remove_dns_nrpt_checked()
        .err()
        .into_iter()
        .collect()
}

fn remove_environment() -> Vec<String> {
    let mut errors = Vec::new();
    for result in [
        crate::endpoint::remove_proxy(&crate::proxy::proxy_url(), ""),
        crate::endpoint::remove_cli(),
        crate::endpoint::clear_node_ca(&crate::proxy::ca_cert_path().to_string_lossy()),
    ] {
        if let Err(e) = result {
            errors.push(e);
        }
    }
    #[cfg(windows)]
    if let Err(e) = ps(r#"
Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -eq 'CN=AG Unlocker local CA' } | Remove-Item -Force
"#)
    {
        errors.push(e);
    }
    errors
}

#[cfg(windows)]
fn revert_windows_target(target: WindowsRollbackTarget, blocked: &[CheckedPath], mixed: bool) -> Vec<String> {
    use crate::windows_coordinator::{receive_saved_context, windows_installation as owner};

    let operation = (|| -> Result<Vec<String>, String> {
        let root = match target {
            WindowsRollbackTarget::Discovered(inst) => owner::receive_disjoint_legacy_root(&inst, blocked),
            WindowsRollbackTarget::Reopened(root) => owner::receive_disjoint_checked_legacy_root(root, blocked),
        }?.ok_or("Установка ожидает восстановления WSL.")?;
        let inst = root.as_path();
        let canonical = owner::canonical_installed(inst)?;
        if !canonical {
            let legacy = owner::admit_legacy_write(inst)?;
            let mut archive = owner::LegacyArchiveRestore::receive(&root)?;
            legacy.recheck()?;
            let binaries = crate::patch_binary::binary_targets(inst);
            let (binaries, selected, _protected, binary_hold) = match owner::pin_disjoint_legacy_binaries(&root, &binaries, blocked, mixed) {
                Ok((selected, protected)) => (binaries, selected, protected, None),
                Err(error) => (Vec::new(), Vec::new(), Vec::new(), Some(error)),
            };
            let js_scope = if mixed { owner::pin_legacy_js_scope(&root) } else { Ok(Vec::new()) };
            let mut reverted = crate::elevate::revert_selected_files(binaries.clone(),
                || match js_scope {
                    Ok(_held) => crate::patch_ide::unpatch_ide_js(inst),
                    Err(error) => vec![("JavaScript".into(), Err(error))],
                },
                || { drop(selected); archive.restore(mixed) });

            reverted.errors.extend(binary_hold);
            return Ok(finish_install_revert(inst, reverted, binaries,
                || owner::remove_disjoint_legacy_ide_override(&root, blocked, mixed), || archive.dispose_backup()));
        }

        owner::require_legacy_native_only(&root)?;
        let current = {
            let layout = crate::receive_installation_layout(inst)?;
            if layout.kind != crate::InstallationKind::Desktop {
                return Err("MaintenanceRequired: canonical root is no longer a Desktop".into());
            }
            let mut bound = owner::BoundInstallation::open(&layout.anchor)?;
            if let Some(context) = receive_saved_context(&bound)? { bound.attach_ancestor_context(context)?; }
            let current = owner::observe_apply_current(&bound)?;
            owner::require_reverted_desktop_for_native_rollback(&bound, &current)?;
            current
        };

        let binaries = crate::patch_binary::binary_targets(inst);
        let mut reverted = crate::elevate::Reverted::default();
        for (label, result) in crate::patch_binary::unpatch_binaries_with_admission(binaries.clone(), |binary| {
            let admitted = owner::admit_native_binary_for_rollback(
                binary, crate::patch_binary::binary_targets, receive_saved_context, &current)?;
            admitted.require_target_within(&root)?;
            Ok(admitted)
        }) {
            if let Err(error) = result { reverted.errors.push(format!("{label}: {error}")); }
        }
        Ok(finish_install_revert(inst, reverted, binaries, || Ok(()), || Ok(())))
    })();
    operation.unwrap_or_else(|error| vec![install_rollback_error(&error)])
}

fn revert_install(inst: &Path) -> Vec<String> {
    let reverted = if crate::elevate::needs_root(inst) {
        match crate::elevate::unpatch_as_root(inst) {
            Ok(out) => out,
            Err(e) => return vec![e],
        }
    } else {
        crate::elevate::revert_files(inst)
    };
    finish_install_revert(inst, reverted, crate::patch_binary::binary_targets(inst),
        || crate::endpoint::remove_ide(inst), || dispose_legacy_backup_by_path(inst))
}

fn finish_install_revert(inst: &Path, reverted: crate::elevate::Reverted, targets: Vec<PathBuf>,
    remove_endpoint: impl FnOnce() -> Result<(), String>,
    dispose_backup: impl FnOnce() -> Result<(), String>) -> Vec<String> {
    let mut errors = reverted.errors;
    for target in targets {
        match std::fs::read(&target) {
            Ok(bytes)
                if bytes
                    .windows(crate::endpoint::PROXY_ENV_VAR.len())
                    .any(|w| w == crate::endpoint::PROXY_ENV_VAR.as_bytes()) =>
            {
                errors.push(format!(
                    "{}: переименование прокси осталось в бинарном файле",
                    target.display()
                ));
            }
            Ok(_) => {}
            Err(e) => errors.push(format!("{}: {e}", target.display())),
        }
    }
    errors.extend(reverted.warnings);
    if let Err(error) = remove_endpoint() {
        errors.push(error);
    }
    if errors.is_empty() {
        if let Err(error) = dispose_backup() { errors.push(error); }
    }
    errors
        .into_iter()
        .map(|e| {
            format!(
                "{}: {e}",
                crate::utils::mask_path(&inst.display().to_string())
            )
        })
        .collect()
}

fn dispose_legacy_backup_by_path(inst: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let resources = crate::macos::resources_dir(inst);
    #[cfg(not(target_os = "macos"))]
    let resources = inst.join("resources");
    let backup = resources.join("app.asar.bak");
    if backup.exists() {
        std::fs::remove_file(&backup).map_err(|error| format!("{}: {error}", backup.display()))?;
    }
    Ok(())
}

fn remove_owned_dir(path: &Path) -> Result<(), String> {
    let owned = path.is_absolute()
        && path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("AGUnlocker"));
    if !owned {
        return Err(format!(
            "Отказ от удаления неожиданного пути: {}",
            path.display()
        ));
    }
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
        Ok(meta) if is_deactivation_reparse(&meta) => {
            Err(format!("Отказ от удаления ссылки: {}", path.display()))
        }
        Ok(_) => std::fs::remove_dir_all(path).map_err(|e| format!("{}: {e}", path.display())),
    }
}

#[cfg(windows)]
fn is_deactivation_reparse(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_deactivation_reparse(metadata: &std::fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_runs_only_after_success_without_retained_state() {
        let directories = [PathBuf::from("installation-fixture"), PathBuf::from("settings-fixture")];
        for (retained, failed, expected_calls) in [(false, false, 2), (true, false, 0), (false, true, 0)] {
            let mut errors = if failed { vec!["rollback failed".to_string()] } else { Vec::new() };
            let mut seen = Vec::new();
            cleanup_after_rollback(&mut errors, retained, directories.clone(), |path| {
                seen.push(path.to_owned());
                Ok(())
            });
            assert_eq!(seen.len(), expected_calls);
            if expected_calls == 2 { assert_eq!(seen, directories); }
            assert_eq!(errors.len(), usize::from(failed));
        }
        let mut errors = Vec::new();
        let mut seen = Vec::new();
        cleanup_after_rollback(&mut errors, false, directories.clone(), |path| {
            seen.push(path.to_owned());
            if path == directories[0] { Err("cleanup failed".into()) } else { Ok(()) }
        });
        assert_eq!(seen, directories);
        assert_eq!(errors, ["cleanup failed"]);
    }

    #[test]
    fn native_deactivation_keeps_each_target_outcome_after_a_failure() {
        let candidates = [PathBuf::from("first-fixture"), PathBuf::from("healthy-fixture"), PathBuf::from("last-fixture")];
        let healthy = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let mut jobs = Vec::new();
            schedule_native_reverts(scope, &candidates, &mut jobs, |path| match path.to_str().unwrap() {
                "first-fixture" => vec!["first failure".into()],
                "healthy-fixture" => {
                    healthy.store(true, std::sync::atomic::Ordering::SeqCst);
                    Vec::new()
                }
                _ => vec!["last failure".into()],
            });
            let errors: Vec<_> = jobs.into_iter().flat_map(|job| job.join().unwrap()).collect();
            assert_eq!(errors, ["first failure", "last failure"]);
        });
        assert!(healthy.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires a confined Windows fixture parent and directory symlink capability"]
    fn native_rollback_rechecks_exact_absence_and_keeps_other_targets() -> Result<(), String> {
        use crate::windows_coordinator::windows_installation::{receive_disjoint_checked_legacy_root,
            rollback_fixture_directory};

        let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT")
            .ok_or("explicit fixture parent required")?);
        let fixture = rollback_fixture_directory(&parent)?;
        let missing = fixture.join("still-absent");
        let regular = fixture.join("regular-file");
        let link = fixture.join("dangling-link");
        let appeared = fixture.join("appeared-install");
        let healthy = fixture.join("healthy-install");
        let absent = [missing.clone(), regular.clone(), link.clone(), appeared.clone()];
        std::fs::create_dir(&healthy).map_err(|error| error.to_string())?;
        let snapshots = snapshot_windows_rollback_targets(
            vec![missing.clone(), regular.clone(), link.clone(), appeared.clone(), link.clone(), healthy.clone()],
            &absent,
        );
        for path in &absent {
            assert!(CheckedPath::observe_rollback_directory(path)?.is_none());
        }
        std::fs::create_dir(&appeared).map_err(|error| error.to_string())?;
        std::fs::write(&regular, b"fixture").map_err(|error| error.to_string())?;
        std::os::windows::fs::symlink_dir(&missing, &link).map_err(|error| error.to_string())?;

        let (targets, errors) = recheck_windows_rollback_targets(snapshots, &absent);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert_eq!(targets.len(), 2);
        let (mut saw_healthy, mut saw_appeared) = (false, false);
        for target in targets {
            match target {
                WindowsRollbackTarget::Discovered(path) => {
                    assert_eq!(path, std::fs::canonicalize(&healthy).map_err(|error| error.to_string())?);
                    saw_healthy = true;
                }
                WindowsRollbackTarget::Reopened(root) => {
                    let held = receive_disjoint_checked_legacy_root(root, &[])?.ok_or("fixture was held")?;
                    assert_eq!(held.native_id(), CheckedPath::observe_rollback_directory(&appeared)?
                        .ok_or("fixture disappeared")?.native_id());
                    saw_appeared = true;
                }
            }
        }
        assert!(saw_healthy && saw_appeared);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires a confined Windows fixture parent and directory symlink capability"]
    fn native_rollback_does_not_recanonicalize_a_substituted_present_target() -> Result<(), String> {
        use crate::windows_coordinator::windows_installation::{receive_disjoint_legacy_root, rollback_fixture_directory};

        let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT")
            .ok_or("explicit fixture parent required")?);
        let fixture = rollback_fixture_directory(&parent)?;
        let original = fixture.join("original-install");
        let replacement = fixture.join("unrelated-install");
        for path in [&original, &replacement] {
            std::fs::create_dir(path).map_err(|error| error.to_string())?;
        }
        let expected = std::fs::canonicalize(&original).map_err(|error| error.to_string())?;
        let snapshots = snapshot_windows_rollback_targets(vec![original.clone()], std::slice::from_ref(&original));
        assert!(CheckedPath::observe_rollback_directory(&original)?.is_some());
        std::fs::rename(&original, fixture.join("displaced-original")).map_err(|error| error.to_string())?;
        std::os::windows::fs::symlink_dir(&replacement, &original).map_err(|error| error.to_string())?;
        assert_ne!(std::fs::canonicalize(&original).map_err(|error| error.to_string())?, expected);

        let (targets, errors) = recheck_windows_rollback_targets(snapshots, &[]);
        assert!(errors.is_empty(), "{errors:?}");
        let [WindowsRollbackTarget::Discovered(path)] = targets.as_slice() else {
            panic!("expected one original snapshot");
        };
        assert_eq!(path, &expected);
        assert!(receive_disjoint_legacy_root(path, &[]).is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "explicit confined fixture parent; no production processes or settings"]
    fn guarded_legacy_ide_restores_js_beside_a_held_orphan() {
        use crate::windows_coordinator::windows_installation::{CheckedPath, PathKind, PathPurpose};

        let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT").unwrap());
        let legacy = parent.join("legacy-ide");
        let legacy_js = legacy.join("resources/app/out/main.js");
        std::fs::create_dir_all(legacy_js.parent().unwrap()).unwrap();
        std::fs::write(&legacy_js, b"patched fixture\n// UNLOCKED").unwrap();
        let backup = crate::patch_ide::backup_path(&legacy_js);
        std::fs::write(&backup, b"original fixture").unwrap();

        let orphan = parent.join("held-wsl");
        let hook = orphan.join("resources/app/dist/languageServer.js");
        std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
        let original_hook = b"const agWslSource = 'held fixture';";
        std::fs::write(&hook, original_hook).unwrap();
        let held = CheckedPath::open(&orphan, PathKind::Directory, PathPurpose::Review).unwrap();

        let blocked = [held];
        let errors = revert_windows_target(WindowsRollbackTarget::Discovered(legacy.clone()), &blocked, true);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(std::fs::read(&legacy_js).unwrap(), b"original fixture");
        assert!(!backup.exists());
        assert_eq!(std::fs::read(&hook).unwrap(), original_hook);

        let archive = legacy.join("resources/app.asar");
        let original = std::fs::read(std::env::var_os("AG_ARCHIVE_INSTALL_FIXTURE").unwrap()).unwrap();
        std::fs::write(&archive, &original).unwrap();
        let errors = revert_windows_target(WindowsRollbackTarget::Discovered(legacy.clone()), &blocked, true);
        assert!(errors.iter().any(|error| error.contains("cannot remove the extracted app")), "{errors:?}");
        assert_eq!(std::fs::read(&archive).unwrap(), original);
        assert_eq!(std::fs::read(&legacy_js).unwrap(), b"original fixture");
        assert_eq!(std::fs::read(&hook).unwrap(), original_hook);
    }

    #[test]
    fn cleanup_refuses_unowned_paths() {
        assert!(remove_owned_dir(Path::new(".")).is_err());
        assert!(remove_owned_dir(&std::env::temp_dir()).is_err());
    }

    #[test]
    fn rollback_restores_both_binary_edits_and_js_and_removes_backups() {
        let root = std::env::temp_dir().join(format!("ag_full_rollback_{}", std::process::id()));
        let bin_dir = root.join("resources/bin");
        let js_dir = root.join("resources/app/out");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&js_dir).unwrap();
        #[cfg(windows)]
        let binary = bin_dir.join("language_server.exe");
        #[cfg(not(windows))]
        let binary = bin_dir.join("language_server");
        let (original, patched) = crate::patch_binary::field_signatures();
        let mut bytes = patched.to_vec();
        bytes.extend_from_slice(crate::endpoint::PROXY_ENV_VAR.as_bytes());
        std::fs::write(&binary, bytes).unwrap();
        let js = js_dir.join("main.js");
        std::fs::write(&js, "rewritten body\n// UNLOCKED").unwrap();
        std::fs::write(js_dir.join("main.js.ag_backup"), "original body").unwrap();
        assert!(revert_install(&root).is_empty());
        let mut expected = original.to_vec();
        expected.extend_from_slice(&crate::patch_binary::proxy_var_original());
        assert_eq!(std::fs::read(&binary).unwrap(), expected);
        assert_eq!(std::fs::read_to_string(&js).unwrap(), "original body");
        assert!(!js_dir.join("main.js.ag_backup").exists());
        assert!(
            revert_install(&root).is_empty(),
            "an already clean installation is a successful no-op"
        );
        std::fs::write(&js, "rewritten body\n// UNLOCKED").unwrap();
        assert!(
            !revert_install(&root).is_empty(),
            "a lost backup must prevent a clean success"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cleanup_removes_only_the_dedicated_state_directory_and_is_idempotent() {
        let root = std::env::temp_dir().join(format!("ag_cleanup_{}", std::process::id()));
        let owned = root.join("AGUnlocker");
        std::fs::create_dir_all(owned.join("nested")).unwrap();
        std::fs::write(owned.join("nested/settings.json"), b"test").unwrap();
        std::fs::write(root.join("unrelated.txt"), b"keep").unwrap();
        remove_owned_dir(&owned).unwrap();
        remove_owned_dir(&owned).unwrap();
        assert_eq!(std::fs::read(root.join("unrelated.txt")).unwrap(), b"keep");
        std::fs::remove_dir_all(root).unwrap();
    }
}
