//! Main-host composition for GUI preparation and selected vendor admission.
use crate::binary_profile::{WslLaunchProfile, WslTransport};
use crate::settings::Settings;
use crate::windows_coordinator::windows_installation::{
    ApplyCurrentObservation, BoundInstallation, CheckedPath, NativeObjectId, PackageAssets, PathKind, PathPurpose,
};
use crate::wsl_api::{TargetApplyResult, WslRecoveryAction, WslRecoveryOutcome, WslTargetState};
use std::path::{Path, PathBuf};
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
#[cfg(windows)]
pub(crate) use crate::windows_coordinator::OWNER_OBSERVATION_CADENCE;

#[cfg(windows)]
#[path = "runtime_types.rs"]
mod runtime_types;
#[cfg(windows)]
pub(crate) use runtime_types::{VendorAdmission, RuntimePreparationInput, RuntimeRecipe, passthrough_command};
use runtime_types::{DesktopRelayAdmission, RuntimeTransport};

#[cfg(windows)]
pub(crate) fn receive_vendor(launch: crate::windows_coordinator::vendor_launch::VendorWslLaunch,
    wanted: Settings, cancelled: &AtomicBool) -> Result<VendorAdmission, String> {
    use crate::windows_coordinator::{self, windows_installation as owner};
    if cancelled.load(Ordering::SeqCst) { return Err("vendor launch cancelled before admission".into()); }
    let preferences = wanted.wsl.as_ref().ok_or("WSL selection is unconfirmed; use the ordinary GUI Apply action")?;
    let transport = wants_transport(&wanted);
    let vendor = windows_coordinator::process_identity::ProcessIdentity::open(launch.vendor_pid)?;
    let lane = owner::admit_vendor_lane(vendor, &launch.desktop)?;
    if cancelled.load(Ordering::SeqCst) { return Err("vendor launch cancelled during lane receiving".into()); }
    if !preferences.enabled || !preferences.distros.contains(&launch.distro) || (!wanted.client_patch && !transport) {
        let program = windows_coordinator::system_wsl_program()?;
        if cancelled.load(Ordering::SeqCst) { return Err("vendor launch cancelled before passthrough".into()); }
        return Ok(VendorAdmission::PassThrough { program, launch, lane });
    }
    let mut bound = owner::BoundInstallation::open(&launch.desktop)?;
    if cancelled.load(Ordering::SeqCst) { return Err("vendor launch cancelled during installation receiving".into()); }
    if let Some(context) = windows_coordinator::receive_saved_context(&bound)? { bound.attach_ancestor_context(context)?; }
    if cancelled.load(Ordering::SeqCst) { return Err("vendor launch cancelled before runtime read".into()); }
    let read = owner::admit_runtime_read(bound, "wsl-gui-v2")?;
    if read.server_version()? != launch.server_version { return Err("vendor server version differs from the bound producer".into()); }
    let actual = owner::CheckedPath::open(&std::env::current_exe().map_err(|e| format!("runtime image: {e}"))?,
        owner::PathKind::File, owner::PathPurpose::Executable)?;
    if actual.native_id() != read.host().native_id() { return Err("actual runtime host native identity differs".into()); }
    if cancelled.load(Ordering::SeqCst) { return Err("vendor launch cancelled before lane admission".into()); }
    let preparation = RuntimePreparationInput { launch, settings: wanted,
        host_path: read.host().as_path().to_owned(), host_native_id: read.host().native_id(),
        host_sha256: read.host_sha256().to_owned(), revision: read.revision() };
    Ok(VendorAdmission::Selected { read, lane, preparation })
}

#[derive(Default)]
pub(crate) struct SelectionPreparation {
    pub(crate) results: Vec<TargetApplyResult>,
    pub(crate) needs_elevation: bool,
    pub(crate) diagnostics: Vec<String>,
    pub(crate) blocked_desktops: Vec<CheckedPath>,
    pub(crate) incomplete_legacy_scope: bool,
    pub(crate) mixed_legacy_custody: bool,
    pub(crate) absent_manual_paths: Vec<PathBuf>,
}

impl SelectionPreparation {
    fn hold_desktop(&mut self, root: CheckedPath, failure: TargetApplyResult) {
        self.mixed_legacy_custody = true;
        self.blocked_desktops.push(root);
        self.results.push(failure);
    }
}

pub(crate) fn prepare_selected(saved: [u8; 32], cancellation: Arc<AtomicBool>)
    -> Result<SelectionPreparation, String> {
    let mut diagnostics = Vec::new();
    match prepare_selected_inner(saved, cancellation, &mut diagnostics) {
        Ok(mut preparation) => {
            diagnostics.append(&mut preparation.diagnostics);
            preparation.diagnostics = diagnostics;
            Ok(preparation)
        }
        Err(error) if diagnostics.is_empty() => Err(error),
        Err(error) => Err(format!("{error}; received prior recovery outcomes: {}", diagnostics.join("\n"))),
    }
}

fn prepare_selected_inner(saved: [u8; 32], cancellation: Arc<AtomicBool>, diagnostics: &mut Vec<String>)
    -> Result<SelectionPreparation, String> {
    let settings = receive_apply_intent(&saved, &cancellation)?;
    if selection_without_effects(&settings)? {
        return revert_installed_wsl(&settings, &saved, &cancellation);
    }
    let mut desktops = discover_apply_desktops(&settings.manual_paths, &cancellation, true)?;
    let wanted = settings.wsl.as_ref().ok_or("WSL selection missing")?;
    confirm_apply_registrations(&wanted.distros, &cancellation)?;
    if recover_pending_desktops(&mut desktops, &settings, &saved, &cancellation, diagnostics)? {
        check_apply_intent(&saved, &cancellation)?;
        let observed = discover_apply_desktops(&settings.manual_paths, &cancellation, true)?;
        verify_replanned_desktops(&desktops, &observed)?;
        desktops = observed;
    }
    let package = inspect_selection(&settings, &saved, &desktops, &cancellation)?;
    if package.needs_elevation { return Ok(block_for_elevation(Vec::new(), &wanted.distros)); }
    let mut plan = WslApplyPlan { settings, saved, desktops, package };
    plan.recheck(&cancellation)?;
    if plan.desktops.iter().any(|target| matches!(target.current, ApplyCurrentObservation::VendorReplacement(_))) {
        plan.package.verify_desktop_relays(&cancellation)?;
    }
    apply_vendor_prerequisites(&mut plan, &cancellation)?;
    plan.recheck(&cancellation)?;
    prepare_windows_selection(plan, cancellation)
}

fn selection_without_effects(settings: &Settings) -> Result<bool, String> {
    let preferences = settings.wsl.as_ref().ok_or("Выбор WSL ещё не подтверждён.")?;
    Ok(!preferences.enabled || preferences.distros.is_empty()
        || (!settings.client_patch && !wants_transport(settings)))
}

pub(crate) fn preparation_can_start_guest(settings: &Settings) -> bool {
    matches!(selection_without_effects(settings), Ok(false))
}

fn rollback_slot(current: &ApplyCurrentObservation) -> Option<&str> {
    match current {
        ApplyCurrentObservation::Settled { slot_id, .. } => Some(slot_id),
        ApplyCurrentObservation::GatewayPending(pending) if pending.retiring => Some(&pending.slot_id),
        ApplyCurrentObservation::ArchiveRevertPending(pending) => Some(&pending.slot_id),
        _ => None,
    }
}

enum RollbackTargetCurrent {
    Existing(ApplyCurrentObservation),
    VendorReplacement(crate::windows_coordinator::windows_installation::VendorDeactivationObservation),
}

enum DesktopRollbackTarget {
    Existing(DesktopApplyTarget),
    VendorReplacement {
        root: CheckedPath,
        anchor: CheckedPath,
        observation: crate::windows_coordinator::windows_installation::VendorDeactivationObservation,
    },
}

pub(crate) fn deactivate_installed_wsl(settings: &Settings, saved: &[u8; 32], cancellation: &AtomicBool)
    -> Result<SelectionPreparation, String> {
    revert_installed_wsl_inner(settings, saved, cancellation, true)
}

fn revert_installed_wsl(settings: &Settings, saved: &[u8; 32], cancellation: &AtomicBool)
    -> Result<SelectionPreparation, String> {
    revert_installed_wsl_inner(settings, saved, cancellation, false)
}

fn revert_installed_wsl_inner(settings: &Settings, saved: &[u8; 32], cancellation: &AtomicBool, full_deactivation: bool)
    -> Result<SelectionPreparation, String> {
    use crate::windows_coordinator::{self as coordinator, windows_installation as owner};

    let inventory = || owner::wsl_rollback_inventory(&crate::dns_forwarder::log_dir());
    let saved_settings = receive_apply_intent(saved, cancellation)?;
    let received = inventory()?;
    let mut preparation = SelectionPreparation {
        mixed_legacy_custody: !received.is_empty(),
        ..SelectionPreparation::default()
    };
    let absent = received.is_empty().then_some(&mut preparation.absent_manual_paths);
    let candidates = discover_desktop_candidates(&saved_settings.manual_paths, cancellation, absent)?;
    let active = received.active_slots;
    let mut targets = Vec::new();
    let mut observed_slots = std::collections::BTreeSet::new();
    for (index, (root, anchor)) in candidates.into_iter().enumerate() {
        check_apply_intent(saved, cancellation)?;
        let mut expected = Vec::new();
        for slot in &active {
            if slot.concerns(&root)? {
                observed_slots.insert(slot.slot_id.as_str());
                expected.push(slot.slot_id.as_str());
            }
        }
        let anchor = match anchor {
            Ok(Some(anchor)) => anchor,
            Ok(None) if expected.is_empty() => {
                if let Err(error) = owner::require_unowned_desktop_hook_absence(&root) {
                    let failure = rollback_failure(index, root.as_path(), error, cancellation);
                    preparation.hold_desktop(root, failure);
                }
                continue;
            },
            other => {
                let error = other.err().unwrap_or_else(|| "RecoveryRequired: canonical WSL root no longer identifies a Desktop".into());
                let failure = rollback_failure(index, root.as_path(), error, cancellation);
                preparation.hold_desktop(root, failure);
                continue;
            }
        };
        let result = if expected.is_empty() {
            owner::require_unowned_desktop_hook_absence(&root).map(|()| None)
        } else {
            (|| -> Result<Option<RollbackTargetCurrent>, String> {
                let [slot] = expected.as_slice() else {
                    return Err("RecoveryRequired: WSL rollback requires one exact active slot".into());
                };
                let bound = bind_checked_desktop(&root, &anchor)?;
                if full_deactivation {
                    if let Some(replacement) = owner::observe_vendor_deactivation(&bound, slot)? {
                        return Ok(Some(RollbackTargetCurrent::VendorReplacement(replacement)));
                    }
                }
                let current = owner::observe_apply_current(&bound)?;
                if rollback_slot(&current) != Some(*slot) {
                    return Err("RecoveryRequired: WSL rollback requires the exact settled or recoverable Current".into());
                }
                Ok(Some(RollbackTargetCurrent::Existing(current)))
            })()
        };
        match result {
            Ok(Some(current)) => {
                let target = match current {
                    RollbackTargetCurrent::Existing(current) =>
                        DesktopRollbackTarget::Existing(DesktopApplyTarget { root, anchor, current }),
                    RollbackTargetCurrent::VendorReplacement(observation) =>
                        DesktopRollbackTarget::VendorReplacement { root, anchor, observation },
                };
                targets.push((index, target));
            }
            Ok(None) => {}
            Err(error) => {
                let failure = rollback_failure(index, anchor.as_path(), error, cancellation);
                preparation.hold_desktop(root, failure);
            }
        }
    }
    if observed_slots.len() != active.len() {
        preparation.incomplete_legacy_scope = true;
        preparation.results.push(TargetApplyResult { name: "WSL".into(), state: WslTargetState::Pending,
            detail: Some("Некоторые сохранённые установки Desktop не удалось подтвердить.".into()),
            diagnostic: Some("RecoveryRequired: exact owner evidence for some Desktop installations is unavailable".into()) });
    }
    let omitted_manual = !preparation.absent_manual_paths.is_empty();
    if active.is_empty() && (preparation.results.is_empty() || omitted_manual) {
        check_apply_intent(saved, cancellation)?;
        let current = inventory()?;
        if !current.active_slots.is_empty() || (omitted_manual && !current.is_empty()) {
            return Err("CurrentChanged: WSL ownership changed during no-op rollback observation".into());
        }
        if preparation.results.is_empty() {
            preparation.results.push(TargetApplyResult { name: "WSL".into(), state: WslTargetState::NotApplied,
                detail: Some("Не найдено активных изменений WSL для отката.".into()), diagnostic: None });
        }
        return Ok(preparation);
    }

    let mut completed_roots = Vec::new();
    for (index, mut target) in targets {
        let name = format!("Desktop ({})", index + 1);
        let desktop = match &target {
            DesktopRollbackTarget::Existing(target) => target.anchor.as_path(),
            DesktopRollbackTarget::VendorReplacement { anchor, .. } => anchor.as_path(),
        }.to_owned();
        let operation = (|| -> Result<&'static str, String> {
            check_apply_intent(saved, cancellation)?;
            let mut window = SavedIntentMaintenance {
                inner: GuiMaintenance { desktop: &desktop, powershell: coordinator::system_powershell_program()?, cancellation },
                settings, saved: *saved,
            };
            let target = match &mut target {
                DesktopRollbackTarget::VendorReplacement { root, anchor, observation } => {
                    let _settings_pin = crate::settings::pin_saved_intent(saved)?;
                    let bound = bind_checked_desktop(root, anchor)?;
                    let mut runner = coordinator::gateway_native::WindowsGatewayRuleRunner::new(owner::new_request_id)?;
                    let settled = owner::settle_vendor_deactivation(bound, observation, saved, Some(&mut runner), cancellation, &mut window)
                        .map_err(|error| {
                            if matches!(error, owner::gateway_rules::GatewayRuleError::NeedsElevation) {
                                preparation.needs_elevation = true;
                            }
                            if matches!(error, owner::gateway_rules::GatewayRuleError::CancelledBeforeMutation) {
                                error.to_string()
                            } else {
                                format!("RecoveryRequired: {error}")
                            }
                        })?;
                    let bound = bind_checked_desktop(root, anchor)?;
                    owner::require_reverted_desktop_for_native_rollback(&bound, &settled)?;
                    return Ok("Старое развёртывание WSL отключено. Новый архив Desktop сохранён.");
                }
                DesktopRollbackTarget::Existing(target) => target,
            };
            let bound = target.receive_current()?;
            match &target.current {
                ApplyCurrentObservation::GatewayPending(expected) => {
                    let receipt = recover_apply_gateway(bound, &target.recovery_target(), expected, settings, *saved, cancellation)?;
                    target.current = receipt.current;
                    preparation.diagnostics.push(receipt.detail);
                }
                ApplyCurrentObservation::ArchiveRevertPending(expected) => {
                    let result = owner::recover(bound, &expected.operation_id, &hex::encode(expected.current_sha256), None, &mut window);
                    let receipt = receive_apply_recovery_outcome(&target.recovery_target(), &expected.slot_id,
                        &expected.operation_id, &expected.current_sha256, result, target.desktop_binding(), None, false)?;
                    target.current = receipt.current;
                    preparation.diagnostics.push(receipt.detail);
                }
                _ => {}
            }
            check_apply_intent(saved, cancellation)?;
            let bound = target.receive_current()?;
            if !owner::checked_archive_is_applied(&bound, &target.current)? {
                return Ok("Исходный архив Desktop восстановлен.");
            }
            if runtime_installed_for_apply(&target.current, &bound)? {
                let read = owner::admit_runtime_read_checked(bound, "wsl-gui-v2", &target.current)?;
                let old_host = checked_runtime_host(&read)?;
                drop(read);
                retire_desktop_gateway_rules(target, &old_host, &[], &mut window, cancellation)
                    .map_err(|error| {
                        if matches!(error, owner::gateway_rules::GatewayRuleError::NeedsElevation) {
                            preparation.needs_elevation = true;
                        }
                        error.to_string()
                    })?;
            }
            check_apply_intent(saved, cancellation)?;
            let bound = target.receive_current()?;
            target.current = owner::prepare_revert_checked(bound, None, &mut window, &target.current)?
                .execute_with_current()?;
            target.receive_current()?;
            Ok("Исходный архив Desktop восстановлен.")
        })();
        let root = match target {
            DesktopRollbackTarget::Existing(target) => target.root,
            DesktopRollbackTarget::VendorReplacement { root, .. } => root,
        };
        let result = match operation {
            Ok(message) => {
                completed_roots.push(root);
                TargetApplyResult { name, state: WslTargetState::NotApplied,
                    detail: Some(message.into()), diagnostic: None }
            }
            Err(error) => {
                preparation.blocked_desktops.push(root);
                rollback_failure(index, &desktop, error, cancellation)
            }
        };
        preparation.results.push(result);
    }
    if preparation.results.iter().all(|result| result.state == WslTargetState::NotApplied) {
        let result = check_apply_intent(saved, cancellation).and_then(|()| {
            if inventory()?.active_slots.is_empty() { Ok(()) }
            else { Err("RecoveryRequired: WSL rollback did not leave an empty active installation set".into()) }
        });
        if let Err(error) = result {
            preparation.blocked_desktops.extend(completed_roots);
            for target in &mut preparation.results {
                target.state = WslTargetState::Unconfirmed;
                target.detail = Some("Окончательное состояние WSL не подтверждено.".into());
                target.diagnostic = Some(crate::utils::mask_path(&error).replace(char::is_control, " "));
            }
        }
    }
    Ok(preparation)
}

fn rollback_failure(index: usize, desktop: &Path, error: String, cancellation: &AtomicBool) -> TargetApplyResult {
    let state = if error.contains("RecoveryRequired:") || error.contains("PreparationIncomplete:") {
        WslTargetState::Pending
    } else if cancellation.load(Ordering::SeqCst) {
        WslTargetState::Cancelled
    } else {
        WslTargetState::Blocked
    };
    let name = format!("Desktop ({})", index + 1);
    let safe = crate::windows_coordinator::MetadataContext {
        purpose: crate::windows_coordinator::MetadataPurpose::DesktopProcessCheck, distro: None,
        private_values: &[desktop.to_str().unwrap_or("")],
    }.safe_text(&error);
    TargetApplyResult { name: name.clone(), state, detail: Some("Откат Desktop не подтверждён. Подробности — в журнале.".into()),
        diagnostic: Some(format!("{name}: {safe}")) }
}

fn retire_desktop_gateway_rules(
    target: &mut DesktopApplyTarget, host: &CheckedPath,
    still_wanted: &[crate::windows_coordinator::windows_installation::gateway_rules::GatewayNamespace],
    window: &mut impl crate::windows_coordinator::windows_installation::MaintenanceWindow, cancellation: &AtomicBool,
) -> Result<(), crate::windows_coordinator::windows_installation::gateway_rules::GatewayRuleError> {
    use crate::windows_coordinator::{gateway_native::WindowsGatewayRuleRunner, windows_installation as owner};

    let bound = target.receive_current()?;
    let mut runner = WindowsGatewayRuleRunner::new(owner::new_request_id)?;
    let prepared = owner::gateway_rules::prepare_gateway_rule_retirement_checked(
        &bound, host, still_wanted, &mut runner, cancellation, &target.current,
    )?;
    target.current = owner::gateway_rules::retire_gateway_rules_with_current(prepared, &mut runner, window, cancellation)?;
    Ok(())
}

fn wants_transport(settings: &Settings) -> bool {
    settings.dns || crate::ops::routes_want_relay(settings)
}

#[cfg(windows)]
fn vendor_background_lease(wait: Option<&dyn Fn() -> Result<(), String>>)
    -> Result<crate::windows_coordinator::windows_installation::BackgroundLease, String> {
    use crate::windows_coordinator::windows_installation as owner;
    let locations = owner::background_locations()?;
    let inputs = owner::background_inputs(locations.managed_root(), locations.managed_directory(), None,
        &crate::dns_forwarder::log_dir())?;
    match wait {
        Some(check) => owner::wait_for_background_lease(inputs, check),
        None => owner::background_lease(inputs, None),
    }
}

/// One owner route for both a GUI-qualified package and automatic reuse.
#[cfg(windows)]
pub(crate) fn apply_vendor_update(
    bound: crate::windows_coordinator::windows_installation::BoundInstallation,
    expected: &crate::windows_coordinator::windows_installation::VendorUpdateObservation,
    input: crate::windows_coordinator::windows_installation::VendorRuntimeInput<'_>,
    settings: &Settings,
    saved: &[u8; 32],
    automatic: bool,
    cancellation: &AtomicBool,
) -> std::result::Result<crate::windows_coordinator::windows_installation::VendorUpdateCompletion,
    crate::windows_coordinator::windows_installation::gateway_rules::GatewayRuleError> {
    use crate::windows_coordinator::{self as coordinator, windows_installation as owner};
    use owner::gateway_rules::{GatewayRuleError, GatewayRuleRunner};
    if automatic && !automatic_vendor_update_wanted(settings) {
        return Err(GatewayRuleError::Invalid("automatic WSL update is not positively requested".into()));
    }
    if selection_without_effects(settings).map_err(GatewayRuleError::from)? {
        return Err(GatewayRuleError::Invalid("WSL update has no selected effect".into()));
    }
    check_apply_intent(saved, cancellation).map_err(GatewayRuleError::from)?;
    let preferences = settings.wsl.as_ref().ok_or_else(|| GatewayRuleError::Invalid("WSL selection missing".into()))?;
    let registered = coordinator::registered_distributions_with_cancel(cancellation).map_err(GatewayRuleError::from)?;
    if !preferences.distros.iter().all(|name| registered.iter().any(|row| row.name == *name)) {
        return Err(GatewayRuleError::Invalid("selected WSL distribution is no longer registered".into()));
    }
    let _background = vendor_background_lease(None).map_err(GatewayRuleError::from)?;
    if owner::observe_vendor_update(&bound)? != *expected {
        return Err(GatewayRuleError::RecoveryRequired("vendor prerequisite changed before maintenance".into()));
    }
    let desktop = bound.executable().as_path().to_owned();
    let powershell = coordinator::system_powershell_program().map_err(GatewayRuleError::from)?;
    let mut window = VendorMaintenance { inner: GuiMaintenance { desktop: &desktop, powershell, cancellation },
        settings, saved: *saved };
    let qualified = matches!(&input, owner::VendorRuntimeInput::QualifiedPackage { .. });
    let mut runner = if qualified { Some(coordinator::gateway_native::WindowsGatewayRuleRunner::new(owner::new_request_id)?) } else { None };
    let prepared = owner::prepare_vendor_update(&hex::encode(expected.prior_current_sha256), bound, None, input,
        runner.as_mut().map(|value| value as &mut dyn GatewayRuleRunner), cancellation, &mut window)?;
    prepared.execute(runner.as_mut().map(|value| value as &mut dyn GatewayRuleRunner), cancellation).map_err(GatewayRuleError::from)
}

#[cfg(windows)]
fn ensure_saved_apply_intent(settings: &Settings, saved: &[u8; 32],
    receive: impl FnOnce(&Settings) -> Result<[u8; 32], String>) -> Result<(), String> {
    if receive(settings)? != *saved {
        return Err("Cancelled: saved WSL intent changed".into());
    }
    Ok(())
}

/// Finishing a recorded file operation depends on this acknowledged Apply and
/// its Desktop window, independently of current guest preparation demands.
#[cfg(windows)]
struct SavedIntentMaintenance<'a, W: crate::windows_coordinator::windows_installation::MaintenanceWindow> {
    inner: W,
    settings: &'a Settings,
    saved: [u8; 32],
}
#[cfg(windows)]
impl<W: crate::windows_coordinator::windows_installation::MaintenanceWindow> SavedIntentMaintenance<'_, W> {
    fn ensure_held_with(&mut self, receive: impl FnOnce(&Settings) -> Result<[u8; 32], String>) -> Result<(), String> {
        ensure_saved_apply_intent(self.settings, &self.saved, receive)?;
        self.inner.ensure_held()
    }
}
#[cfg(windows)]
impl<W: crate::windows_coordinator::windows_installation::MaintenanceWindow>
    crate::windows_coordinator::windows_installation::MaintenanceWindow for SavedIntentMaintenance<'_, W> {
    fn ensure_held(&mut self) -> Result<(), String> {
        self.ensure_held_with(crate::settings::saved_local_wsl_intent_sha256)
    }
}

#[cfg(windows)]
struct VendorMaintenance<'a> {
    inner: GuiMaintenance<'a>,
    settings: &'a Settings,
    saved: [u8; 32],
}
#[cfg(windows)]
impl crate::windows_coordinator::windows_installation::MaintenanceWindow for VendorMaintenance<'_> {
    fn ensure_held(&mut self) -> Result<(), String> {
        check_apply_intent(&self.saved, self.inner.cancellation)?;
        let selected = self.settings.wsl.as_ref().ok_or("WSL selection missing")?;
        let registered = crate::windows_coordinator::registered_distributions_with_cancel(self.inner.cancellation)?;
        if !selected.enabled || selected.distros.is_empty()
            || !selected.distros.iter().all(|name| registered.iter().any(|row| row.name == *name)) {
            return Err("Cancelled: selected WSL registration changed".into());
        }
        crate::windows_coordinator::windows_installation::MaintenanceWindow::ensure_held(&mut self.inner)
    }
}

/// Automatic callers never invent a package; only a previously received host
/// can be reused, and every real mutation still goes through the same owner.
#[cfg(windows)]
pub(crate) fn automatic_vendor_update(root: &std::path::Path, settings: &Settings,
    cancellation: &AtomicBool) -> Result<bool, String> {
    use crate::windows_coordinator::{self as coordinator, windows_installation as owner};
    if !automatic_vendor_update_wanted(settings) { return Ok(false); }
    let layout = crate::receive_installation_layout(root)?;
    if layout.kind != crate::InstallationKind::Desktop { return Ok(false); }
    let mut bound = owner::BoundInstallation::open(&layout.anchor)?;
    if let Some(context) = coordinator::receive_saved_context(&bound)? { bound.attach_ancestor_context(context)?; }
    match owner::observe_apply_current(&bound)? {
        owner::ApplyCurrentObservation::VendorReplacement(expected) => {
            use sha2::{Digest, Sha256};
            let source = owner::CheckedPath::open(&std::env::current_exe().map_err(|e| format!("runtime image: {e}"))?,
                owner::PathKind::File, owner::PathPurpose::Executable)?;
            let source_sha256 = hex::encode(Sha256::digest(source.read_snapshot()?));
            let saved = crate::settings::saved_intent_sha256(settings)?;
            apply_vendor_update(bound, &expected, owner::VendorRuntimeInput::ReuseReceivedRuntime { source: &source, source_sha256: &source_sha256 },
                settings, &saved, true, cancellation).map_err(|error| error.to_string())?;
            Ok(true)
        }
        owner::ApplyCurrentObservation::Absent | owner::ApplyCurrentObservation::Settled { .. }
            | owner::ApplyCurrentObservation::CleanInstallation(_) => Ok(false),
        owner::ApplyCurrentObservation::GatewayPending(_) => Err("RecoveryRequired: gateway operation is Pending".into()),
        owner::ApplyCurrentObservation::ArchiveRevertPending(_) => Err("RecoveryRequired: archive revert is Pending; finish the explicit rollback".into()),
        owner::ApplyCurrentObservation::VendorPending(_) => Err("RecoveryRequired: vendor operation is Pending; ordinary Apply must receive recovery".into()),
        owner::ApplyCurrentObservation::CleanInstallationPending(_) => Err("RecoveryRequired: clean installation is Pending; use explicit WSL Apply".into()),
    }
}

/// Intent only: actual registration, target identity and the maintenance gate
/// are received independently before the automatic writer may run.
pub(crate) fn automatic_vendor_update_wanted(settings: &Settings) -> bool {
    settings.auto_patch_wanted()
        && settings.wsl.as_ref().is_some_and(|wsl| wsl.enabled && !wsl.distros.is_empty())
        && (settings.client_patch || wants_transport(settings))
}

struct WslSelectedPreparation {
    source: CheckedPath,
    source_sha256: String,
    assets: PackageAssets,
    needs_elevation: bool,
    transports: Vec<(String, SelectedTransport)>,
}

enum SelectedTransport {
    Gateway(crate::windows_coordinator::windows_installation::gateway_rules::GatewayNamespace),
    DesktopRelay(DesktopRelayAdmission),
}

impl WslSelectedPreparation {
    fn verify_desktop_relays(&self, cancel: &AtomicBool) -> Result<(), String> {
        for (_, transport) in &self.transports {
            if let SelectedTransport::DesktopRelay(relay) = transport {
                let wsl = crate::windows_coordinator::system_wsl_program()?;
                relay.verify(&wsl, &self.assets, cancel)?;
            }
        }
        Ok(())
    }
}

struct WslApplyPlan {
    settings: Settings,
    saved: [u8; 32],
    desktops: Vec<DesktopApplyTarget>,
    package: WslSelectedPreparation,
}

impl WslApplyPlan {
    fn recheck(&self, cancellation: &AtomicBool) -> Result<(), String> {
        check_apply_intent(&self.saved, cancellation)?;
        self.package.source.recheck()?;
        self.package.assets.recheck()?;
        for desktop in &self.desktops { desktop.receive_current()?; }
        check_apply_intent(&self.saved, cancellation)
    }
}

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct GuiReplacementTarget {
    pub(crate) kind: GuiTargetKind,
    pub(crate) root_path: PathBuf,
    pub(crate) native_root_id: NativeObjectId,
    pub(crate) anchor_path: PathBuf,
    pub(crate) anchor_native_id: NativeObjectId,
}

/// Classification is supplied by Core's checked all-target Apply plan. This
/// closed transport tag must never classify a path or infer a kind itself.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum GuiTargetKind {
    Desktop,
    Ide,
    Cli,
}

struct DesktopApplyTarget {
    root: CheckedPath,
    anchor: CheckedPath,
    current: ApplyCurrentObservation,
}

impl DesktopApplyTarget {
    fn recovery_target(&self) -> GuiReplacementTarget {
        GuiReplacementTarget {
            kind: GuiTargetKind::Desktop,
            root_path: self.root.as_path().to_owned(),
            native_root_id: self.root.native_id(),
            anchor_path: self.anchor.as_path().to_owned(),
            anchor_native_id: self.anchor.native_id(),
        }
    }

    fn desktop_binding(&self) -> Result<BoundInstallation, String> {
        self.root.recheck()?;
        self.anchor.recheck()?;
        let layout = crate::receive_installation_layout(self.root.as_path())?;
        let anchor = CheckedPath::open(&layout.anchor, PathKind::File, PathPurpose::ReplaceSource)?;
        if layout.kind != crate::InstallationKind::Desktop || anchor.native_id() != self.anchor.native_id() {
            return Err("Desktop layout or anchor changed after WSL Apply receiving".into());
        }
        bind_checked_desktop(&self.root, &self.anchor)
    }

    fn receive_current(&self) -> Result<BoundInstallation, String> {
        let bound = self.desktop_binding()?;
        if crate::windows_coordinator::windows_installation::observe_apply_current(&bound)? != self.current {
            return Err("Desktop Current changed after WSL Apply receiving".into());
        }
        Ok(bound)
    }
}

fn bind_checked_desktop(root: &CheckedPath, anchor: &CheckedPath) -> Result<BoundInstallation, String> {
    let mut bound = BoundInstallation::open(anchor.as_path())?;
    if bound.native_root_id() != root.native_id() || bound.native_executable_id() != anchor.native_id() {
        return Err("Desktop target native identity changed".into());
    }
    if let Some(context) = crate::windows_coordinator::receive_saved_context(&bound)? {
        bound.attach_ancestor_context(context)?;
    }
    Ok(bound)
}

fn check_apply_intent(saved: &[u8; 32], cancellation: &AtomicBool) -> Result<(), String> {
    receive_apply_intent(saved, cancellation).map(|_| ())
}

fn receive_apply_intent(saved: &[u8; 32], cancellation: &AtomicBool) -> Result<Settings, String> {
    if cancellation.load(Ordering::SeqCst) {
        return Err("Cancelled: WSL Apply".into());
    }
    crate::settings::receive_saved_intent(saved)
}

pub(crate) struct ExplicitRecoveryDraft {
    pub(crate) candidates: Vec<crate::windows_coordinator::ExplicitRecoveryCandidate>,
    pub(crate) saved: Option<[u8; 32]>,
    pub(crate) action: WslRecoveryAction,
}

pub(crate) fn receive_recovery_draft(cancel: &AtomicBool) -> Result<ExplicitRecoveryDraft, String> {
    use crate::windows_coordinator::{self as coordinator, windows_installation as owner};
    if cancel.load(Ordering::SeqCst) {
        return Err("explicit WSL recovery cancelled".into());
    }
    let settings = Settings::load_confirmed();
    let inventory = owner::wsl_rollback_inventory(&crate::dns_forwarder::log_dir())?;
    let [slot] = inventory.active_slots.as_slice() else {
        return Err("explicit recovery requires one identifiable active Desktop slot".into());
    };
    let mut desktop = None;
    // Checked registry candidates remain available independently of Settings.
    // Manual paths only supply extra checked candidates when Settings confirms
    // them. An unreadable profile can never authorize a new native effect.
    let manual = settings.as_ref().map(|settings| settings.manual_paths.as_slice()).unwrap_or_default();
    for (root, anchor) in discover_desktop_candidates(manual, cancel, None)? {
        if !slot.concerns(&root)? {
            continue;
        }
        let anchor = anchor?.ok_or("explicit recovery Desktop anchor unavailable")?;
        let bound = BoundInstallation::open(anchor.as_path())?;
        if desktop.is_some() || bound.native_root_id() != root.native_id()
            || bound.native_executable_id() != anchor.native_id() {
            return Err("explicit recovery Desktop target is ambiguous or changed".into());
        }
        desktop = Some(bound);
    }
    let desktop = desktop.ok_or("explicit recovery Desktop target unavailable")?;
    let candidates = coordinator::receive_explicit_recovery_candidates(&desktop, &slot.slot_id, cancel)?;
    let mut descriptions = std::collections::BTreeSet::new();
    if candidates.iter().any(|candidate| !descriptions.insert(candidate.saved_directory())) {
        return Err("explicit rollback providers cannot be safely distinguished".into());
    }
    let action = candidates.first().ok_or("explicit recovery provider unavailable")?.action();
    if candidates.iter().any(|candidate| candidate.action() != action) {
        return Err("explicit recovery Current changed while checking candidates".into());
    }
    let saved = match action {
        WslRecoveryAction::Restore => Some(crate::settings::saved_local_wsl_intent_sha256(&settings?)?),
        WslRecoveryAction::SettlePending => None,
    };
    Ok(ExplicitRecoveryDraft { candidates, saved, action })
}

pub(crate) fn run_explicit_recovery(
    candidate: crate::windows_coordinator::ExplicitRecoveryCandidate,
    saved: Option<[u8; 32]>,
    cancel: &AtomicBool,
) -> crate::windows_coordinator::ExplicitRecoveryResult {
    use crate::windows_coordinator::{self as coordinator, windows_installation as owner};
    use coordinator::ExplicitRecoveryResult;
    if cancel.load(Ordering::SeqCst) {
        return ExplicitRecoveryResult::plain(WslRecoveryOutcome::CancelledBeforeStart);
    }
    let Ok(powershell) = coordinator::system_powershell_program() else {
        return ExplicitRecoveryResult::plain(WslRecoveryOutcome::Unavailable);
    };
    let Ok(mut runner) = coordinator::gateway_native::WindowsGatewayRuleRunner::new(owner::new_request_id) else {
        return ExplicitRecoveryResult::plain(WslRecoveryOutcome::Unavailable);
    };
    let desktop = candidate.desktop().to_owned();
    let mut window = ExplicitRecoveryMaintenance {
        desktop: &desktop, powershell, cancel, receive_effect: AtomicBool::new(false),
    };
    candidate.execute(saved, &mut runner, &mut window, cancel)
}

struct ExplicitRecoveryMaintenance<'a> {
    desktop: &'a Path,
    powershell: CheckedPath,
    cancel: &'a AtomicBool,
    receive_effect: AtomicBool,
}

impl crate::windows_coordinator::windows_installation::MaintenanceWindow for ExplicitRecoveryMaintenance<'_> {
    fn ensure_held(&mut self) -> Result<(), String> {
        crate::windows_coordinator::desktop_absent_runtime(&self.powershell, self.desktop, self.cancel)
    }

    fn ensure_held_after_native(&mut self) -> Result<(), String> {
        crate::windows_coordinator::desktop_absent_runtime(&self.powershell, self.desktop, &self.receive_effect)
    }
}

fn discover_apply_desktops(manual: &[PathBuf], cancellation: &AtomicBool, required: bool) -> Result<Vec<DesktopApplyTarget>, String> {
    use crate::windows_coordinator::windows_installation::observe_apply_current;

    let mut desktops = Vec::new();
    for (root, anchor) in discover_desktop_candidates(manual, cancellation, None)? {
        let Some(anchor) = anchor? else { continue; };
        let bound = bind_checked_desktop(&root, &anchor)?;
        let current = observe_apply_current(&bound)?;
        desktops.push(DesktopApplyTarget { root, anchor, current });
    }
    if required && desktops.is_empty() { return Err("Для выбранного WSL не найдена доступная установка Desktop.".into()); }
    Ok(desktops)
}

type DesktopCandidate = (CheckedPath, Result<Option<CheckedPath>, String>);

fn discover_desktop_candidates(manual: &[PathBuf], cancellation: &AtomicBool,
    absent: Option<&mut Vec<PathBuf>>) -> Result<Vec<DesktopCandidate>, String> {
    receive_desktop_candidates(crate::find_all_installs_checked(cancellation)?, manual, cancellation, absent)
}

fn receive_desktop_candidates(mut paths: Vec<PathBuf>, manual: &[PathBuf], cancellation: &AtomicBool,
    mut absent: Option<&mut Vec<PathBuf>>) -> Result<Vec<DesktopCandidate>, String> {
    for path in manual {
        let duplicate = if absent.is_some() {
            paths.iter().any(|seen| seen.as_os_str() == path.as_os_str())
        } else {
            paths.contains(path)
        };
        if !duplicate { paths.push(path.clone()); }
    }
    let mut desktops: Vec<DesktopCandidate> = Vec::new();
    for path in paths {
        if cancellation.load(Ordering::SeqCst) { return Err("Cancelled: Desktop discovery".into()); }
        let root = if let Some(absent) = absent.as_deref_mut().filter(|_| {
            manual.iter().any(|manual| manual.as_os_str() == path.as_os_str())
        }) {
            match CheckedPath::observe_rollback_directory(&path)? {
                Some(root) => root,
                None => { absent.push(path); continue; }
            }
        } else {
            CheckedPath::open(&path, PathKind::Directory, PathPurpose::Source)?
        };
        let anchor = crate::windows_coordinator::windows_installation::receive_desktop_anchor(&root);
        if let Some((_, prior)) = desktops.iter_mut().find(|(other, _)| other.native_id() == root.native_id()) {
            let same = match (&*prior, &anchor) {
                (Ok(Some(left)), Ok(Some(right))) => left.native_id() == right.native_id(),
                (Ok(None), Ok(None)) => true,
                _ => false,
            };
            if !same { *prior = Err("Найдены несовместимые идентификаторы одной установки Desktop.".into()); }
            continue;
        }
        desktops.push((root, anchor));
    }
    Ok(desktops)
}

fn recover_pending_desktops(desktops: &mut [DesktopApplyTarget], settings: &Settings, saved: &[u8; 32],
    cancellation: &AtomicBool, diagnostics: &mut Vec<String>) -> Result<bool, String> {
    let mut recovered = false;
    for desktop in desktops {
        check_apply_intent(saved, cancellation)?;
        let receipt = match &desktop.current {
            ApplyCurrentObservation::GatewayPending(expected) => recover_apply_gateway(
                desktop.receive_current()?, &desktop.recovery_target(), expected, settings, *saved, cancellation)?,
            ApplyCurrentObservation::VendorPending(expected) => recover_apply_vendor_metadata(
                desktop.receive_current()?, &desktop.recovery_target(), expected, settings, *saved, cancellation)?,
            ApplyCurrentObservation::CleanInstallationPending(expected) =>
                recover_apply_clean_installation(desktop, expected, settings, *saved, cancellation)?,
            _ => continue,
        };
        desktop.current = receipt.current;
        diagnostics.push(receipt.detail);
        recovered = true;
    }
    Ok(recovered)
}

#[cfg(windows)]
pub(crate) fn runtime_installed_for_apply(current: &ApplyCurrentObservation, bound: &BoundInstallation)
    -> Result<bool, String> {
    if matches!(current, ApplyCurrentObservation::CleanInstallation(_)) { return Ok(false); }
    crate::windows_coordinator::windows_installation::runtime_installed(bound)
}

fn verify_replanned_desktops(expected: &[DesktopApplyTarget], observed: &[DesktopApplyTarget]) -> Result<(), String> {
    if expected.len() != observed.len() || !expected.iter().all(|original| observed.iter().any(|target|
        target.root.native_id() == original.root.native_id()
            && target.anchor.native_id() == original.anchor.native_id() && target.current == original.current)) {
        return Err("RecoveryRequired: Desktop target or Current changed while replanning WSL Apply".into());
    }
    Ok(())
}

/// Settle vendor prerequisites through the exact receipt path, then receive
/// their actual published Current before allowing guest preparation.
fn apply_vendor_prerequisites(plan: &mut WslApplyPlan, cancellation: &AtomicBool) -> Result<(), String> {
    use crate::windows_coordinator::windows_installation as owner;
    let selected = &plan.package;
    let mut completed = Vec::new();
    for target in &mut plan.desktops {
        let ApplyCurrentObservation::VendorReplacement(expected) = &target.current else { continue };
        let operation = (|| -> Result<(String, [u8; 32]), String> {
            check_apply_intent(&plan.saved, cancellation)?;
            let bound = target.receive_current()?;
            let received = apply_vendor_update(bound, expected, owner::VendorRuntimeInput::QualifiedPackage {
                source: &selected.source, expected_host_sha256: &selected.source_sha256, assets: &selected.assets,
                selection: None,
            }, &plan.settings, &plan.saved, false, cancellation).map_err(|error| error.to_string())?;
            if received.slot_id != expected.slot_id { return Err("vendor result slot differs".into()); }
            Ok((received.slot_id, received.current_sha256))
        })();
        let (slot_id, current_sha256) = match operation {
            Ok(slot) => slot,
            Err(error) => return Err(format!("{error}; completed vendor slots: {completed:?}")),
        };
        let current = ApplyCurrentObservation::Settled { slot_id: slot_id.clone(), current_sha256 };
        completed.push((slot_id, current_sha256));
        let observed = target.desktop_binding().and_then(|bound| owner::observe_apply_current(&bound));
        match observed {
            Ok(observed) if observed == current => target.current = current,
            Ok(_) => return Err(format!("Apply Current differs from the vendor owner result; completed vendor slots: {completed:?}")),
            Err(error) => return Err(format!("{error}; completed vendor slots: {completed:?}")),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn confirm_apply_registrations(names: &[String], cancellation: &AtomicBool) -> Result<(), String> {
    let registered = crate::windows_coordinator::registered_distributions_with_cancel(cancellation)?;
    if names.iter().any(|name| !registered.iter().any(|row| row.name == *name)) {
        return Err("selected WSL distribution is no longer registered".into());
    }
    Ok(())
}

#[cfg(windows)]
fn inspect_selection(settings: &Settings, saved: &[u8; 32], desktops: &[DesktopApplyTarget], cancellation: &AtomicBool)
    -> Result<WslSelectedPreparation, String> {
    use crate::windows_coordinator::{self as coordinator, windows_installation as owner};
    use owner::gateway_rules::{self, GatewayHostInput, GatewayRequirementNamespaces, GatewayRuleEffect};
    use sha2::{Digest, Sha256};
    let preferences = settings.wsl.as_ref().ok_or("WSL selection missing")?;
    let source = owner::CheckedPath::open(&std::env::current_exe().map_err(|error| format!("host package: {error}"))?,
        owner::PathKind::File, owner::PathPurpose::Executable)?;
    let source_sha256 = hex::encode(Sha256::digest(source.read_snapshot()?));
    let assets = owner::PackageAssets::receive(&source, option_env!("AG_WSL_EXPECTED_HELPER_SHA256"))?;
    let mut transports = Vec::new();
    let mut namespaces = Vec::new();
    let mut active_profiles = None;
    if wants_transport(settings) {
        let wsl = coordinator::system_wsl_program()?;
        for name in &preferences.distros {
            let choice = if use_mirrored_relay(&wsl, name, cancellation)? {
                SelectedTransport::DesktopRelay(DesktopRelayAdmission::receive(&wsl, name, *saved, &assets, cancellation)?)
            } else {
                let ps = coordinator::system_powershell_program()?;
                let context = coordinator::discover_runtime_context(&wsl, &ps, name, cancellation)?;
                let namespace = gateway_namespace(&context);
                if !namespaces.contains(&namespace) { namespaces.push(namespace.clone()); }
                SelectedTransport::Gateway(namespace)
            };
            transports.push((name.clone(), choice));
        }
        if !namespaces.is_empty() {
            active_profiles = Some(coordinator::active_firewall_profiles(&coordinator::system_powershell_program()?, cancellation)?);
        }
    }
    let mut needs_elevation = false;
    for target in desktops {
        check_apply_intent(saved, cancellation)?;
        let bound = target.receive_current()?;
        let prior_vendor = match &target.current {
            ApplyCurrentObservation::VendorReplacement(expected) => Some(expected),
            _ => None,
        };
        let host = match &target.current {
            ApplyCurrentObservation::VendorReplacement(expected) =>
                GatewayHostInput::vendor_prerequisite(&bound, &source, &source_sha256, expected, None, saved),
            _ => GatewayHostInput::receive(&bound, &source, &source_sha256),
        }.map_err(|error| error.to_string())?;
        let wanted = match active_profiles {
            Some(active_profiles) => GatewayRequirementNamespaces::TransportWanted { namespaces: &namespaces,
                active_profiles, administrator: crate::utils::is_admin() },
            None => GatewayRequirementNamespaces::TransportNotWanted,
        };
        let mut runner = coordinator::gateway_native::WindowsGatewayRuleRunner::new(owner::new_request_id)?;
        let requirements = gateway_rules::inspect_requirements(&bound, host, wanted, &mut runner, cancellation)
            .map_err(|error| error.to_string())?;
        needs_elevation |= matches!(requirements.rules, GatewayRuleEffect::NativeWriteRequired { administrator: false });
        if prior_vendor.is_none() && runtime_installed_for_apply(&target.current, &bound)? {
            let read = owner::admit_runtime_read_checked(target.desktop_binding()?, "wsl-gui-v2", &target.current)?;
            let still_wanted = if read.host_sha256() == source_sha256 { namespaces.as_slice() } else { &[] };
            let old_host = checked_runtime_host(&read)?;
            drop(read);
            match gateway_rules::prepare_gateway_rule_retirement_checked(
                &bound, &old_host, still_wanted, &mut runner, cancellation, &target.current,
            ) {
                Ok(prepared) => drop(prepared),
                Err(gateway_rules::GatewayRuleError::NeedsElevation) => needs_elevation = true,
                Err(error) => return Err(error.to_string()),
            }
        }
    }
    Ok(WslSelectedPreparation { source, source_sha256, assets, needs_elevation, transports })
}

fn use_mirrored_relay(wsl: &CheckedPath, distro: &str, cancellation: &AtomicBool) -> Result<bool, String> {
    let actual = crate::windows_coordinator::mirrored_network_mode(wsl, distro, cancellation);
    if cancellation.load(Ordering::SeqCst) { return Err("Cancelled: WSL requirement collection".into()); }
    // Older installations without wslinfo retain their independently qualified
    // existing gateway path. An affirmatively mirrored guest never falls back.
    Ok(matches!(actual, Ok(true)))
}

#[cfg(windows)]
pub(crate) fn prepare_runtime(input: RuntimePreparationInput, cancellation: Arc<AtomicBool>) -> Result<RuntimeRecipe, String> {
    use crate::windows_coordinator::{self as coordinator, windows_installation as owner, session};
    use sha2::{Digest, Sha256};
    if cancellation.load(Ordering::SeqCst) { return Err("runtime preparation cancelled".into()); }
    let host = owner::CheckedPath::open(&input.host_path, owner::PathKind::File, owner::PathPurpose::Executable)?;
    if host.native_id() != input.host_native_id || hex::encode(Sha256::digest(host.read_snapshot()?)) != input.host_sha256 {
        return Err("runtime preparation host incarnation differs".into());
    }
    let assets = owner::PackageAssets::receive(&host, option_env!("AG_WSL_EXPECTED_HELPER_SHA256"))?;
    let program = coordinator::system_wsl_program()?;
    let transport = wants_transport(&input.settings);
    if transport && use_mirrored_relay(&program, &input.launch.distro, &cancellation)? {
        let distro = &input.launch.distro;
        let saved = crate::settings::saved_local_wsl_intent_sha256(&input.settings)?;
        let identity = coordinator::discover_runtime_identity(&program, distro, &cancellation)?;
        let reused_helper = coordinator::receive_existing_runtime_helper(&program, distro, &assets, &identity, &cancellation)?;
        let (admission, launcher) = match &reused_helper {
            Some(helper) => {
                let admission = DesktopRelayAdmission::receive_observer(distro, saved, &cancellation)?;
                admission.recheck_intent(&cancellation)?;
                (admission, helper.launcher().to_owned())
            }
            None => {
                let admission = DesktopRelayAdmission::receive(&program, distro, saved, &assets, &cancellation)?;
                let current = coordinator::discover_runtime_identity(&program, distro, &cancellation)?;
                if current.uid != identity.uid || current.home != identity.home || current.architecture != identity.architecture {
                    return Err("Mirrored WSL default guest changed before helper provisioning".into());
                }
                let launcher = coordinator::provision_runtime_helper_for_guest(&program, distro, &assets, &current, &cancellation)?;
                (admission, launcher)
            }
        };
        if cancellation.load(Ordering::SeqCst) { return Err("runtime preparation cancelled after helper retirement".into()); }
        host.recheck()?;
        return Ok(RuntimeRecipe { program, launch: input.launch, launcher,
            eligibility: input.settings.client_patch, automatic: input.settings.auto_patch,
            transport: RuntimeTransport::DesktopRelay { admission, assets, reused_helper },
        });
    }
    let architecture;
    let guest_home;
    let transport = if transport {
        let ps = coordinator::system_powershell_program()?;
        let context = coordinator::discover_runtime_context(&program, &ps, &input.launch.distro, &cancellation)?;
        // The retained owner already holds its admitted reader. This receiving
        // thread independently requalifies the same canonical revision before
        // consulting its immutable rule receipts; it cannot create rules.
        let mut bound = owner::BoundInstallation::open(&input.launch.desktop)?;
        if let Some(saved) = coordinator::receive_saved_context(&bound)? { bound.attach_ancestor_context(saved)?; }
        let read = owner::admit_runtime_read(bound, "wsl-gui-v2")?;
        if read.revision() != input.revision || read.host().native_id() != input.host_native_id
            || read.host_sha256() != input.host_sha256 {
            return Err("runtime rule receiving canonical incarnation differs".into());
        }
        receive_gateway_rule(&read, &context, &cancellation)?;
        architecture = context.architecture.clone();
        guest_home = context.home.clone();
        RuntimeTransport::Gateway(Some(session::SessionSpec {
            program: session::GatewayProgramRef::receive(host.as_path(), &host.native_id(), &input.host_sha256)?,
            selected_distro: input.launch.distro.clone(), selected_user: context.user,
            // Existing package operational budgets; no established stream duration limit.
            gateway: session::GatewayConfig { bind: context.bind, source: context.source, opening_ms: 15_000,
                header_bytes: 16_384, max_active: 16, poll_ms: OWNER_OBSERVATION_CADENCE.as_millis() as u64 },
            expected_policy: session::PolicyStatus::Received,
            startup_budget: std::time::Duration::from_secs(15), stop_observation_budget: std::time::Duration::from_secs(15),
            status_line_bytes: 16_384,
        }))
    } else {
        let identity = coordinator::discover_runtime_identity(&program, &input.launch.distro, &cancellation)?;
        architecture = identity.architecture;
        guest_home = identity.home;
        RuntimeTransport::Disabled
    };
    let launcher = coordinator::provision_runtime_helper(&program, &input.launch.distro, &assets, &architecture, &guest_home, &cancellation)?;
    if cancellation.load(Ordering::SeqCst) { return Err("runtime preparation cancelled after helper retirement".into()); }
    host.recheck()?;
    Ok(RuntimeRecipe { program, launch: input.launch, launcher,
        eligibility: input.settings.client_patch, transport, automatic: input.settings.auto_patch })
}

#[cfg(windows)]
fn prepare_windows_selection(mut plan: WslApplyPlan, cancellation: Arc<AtomicBool>) -> Result<SelectionPreparation, String> {
    use crate::windows_coordinator::{self as coordinator, windows_installation as owner};
    let settings = &plan.settings;
    let selected = &plan.package;
    let source = &selected.source;
    let source_sha256 = &selected.source_sha256;
    let assets = &selected.assets;
    source.recheck()?;
    assets.recheck()?;
    let wanted = settings.wsl.as_ref().ok_or("WSL selection missing")?;
    let registered = coordinator::registered_distributions(cancellation.clone())?;
    let mut results = Vec::new();
    for name in &wanted.distros {
        if cancellation.load(Ordering::SeqCst) {
            results.push(TargetApplyResult { name: name.clone(), state: WslTargetState::Cancelled, detail: None, diagnostic: None });
            continue;
        }
        if !registered.iter().any(|row| row.name == *name) {
            results.push(TargetApplyResult { name: name.clone(), state: WslTargetState::Blocked,
                detail: Some("Дистрибутив больше не зарегистрирован.".into()), diagnostic: None });
            continue;
        }
        let transport = selected.transports.iter().find(|(distro, _)| distro == name).map(|(_, transport)| transport);
        let profile = WslLaunchProfile { eligibility: settings.client_patch, transport: match transport {
            Some(SelectedTransport::Gateway(_)) => WslTransport::Gateway,
            Some(SelectedTransport::DesktopRelay(_)) => WslTransport::DesktopRelay,
            None if !wants_transport(settings) => WslTransport::Disabled,
            None => return Err("selected WSL transport is unavailable".into()),
        } };
        for target in &mut plan.desktops {
            let desktop_path = target.anchor.as_path().to_owned();
            let desktop = desktop_path.as_path();
            let mut needs_elevation = false;
            let operation = (|| -> Result<(), String> {
                check_apply_intent(&plan.saved, &cancellation)?;
                match transport {
                    Some(SelectedTransport::DesktopRelay(relay)) => {
                        relay.verify(&coordinator::system_wsl_program()?, assets, &cancellation)?;
                    }
                    Some(SelectedTransport::Gateway(_)) => {
                        if use_mirrored_relay(&coordinator::system_wsl_program()?, name, &cancellation)? {
                            return Err("WSL topology changed before gateway preparation; refresh and apply again".into());
                        }
                    }
                    None => {}
                }
                let mut bound = target.receive_current()?;
                if !runtime_installed_for_apply(&target.current, &bound)? {
                    let ps = coordinator::system_powershell_program()?;
                    let mut window = SavedIntentMaintenance {
                        inner: GuiMaintenance { desktop, powershell: ps, cancellation: &cancellation },
                        settings, saved: plan.saved,
                    };
                    let mut history_runner = coordinator::gateway_native::WindowsGatewayRuleRunner::new(owner::new_request_id)?;
                    target.current = owner::install_runtime_for_apply(
                        bound, source, source_sha256, assets, &mut window, &target.current,
                        owner::GatewayRecoveryContext { runner: &mut history_runner, cancel: &cancellation },
                    )?;
                    bound = target.desktop_binding()?;
                }
                let mut read = owner::admit_runtime_read_checked(bound, "wsl-gui-v2", &target.current)?;
                if read.host_sha256() != source_sha256.as_str() {
                    let old_host = checked_runtime_host(&read)?;
                    drop(read); // Never request the runtime writer while owning its reader.
                    let ps = coordinator::system_powershell_program()?;
                    let mut window = SavedIntentMaintenance {
                        inner: GuiMaintenance { desktop, powershell: ps, cancellation: &cancellation },
                        settings, saved: plan.saved,
                    };
                    run_runtime_host_refresh(&cancellation, |stage| {
                        match stage {
                            RuntimeHostRefreshStage::RetireOldRules => {
                                owner::MaintenanceWindow::ensure_held(&mut window)?;
                                retire_desktop_gateway_rules(target, &old_host, &[], &mut window, &cancellation)
                                    .map_err(|error| {
                                        if matches!(error, owner::gateway_rules::GatewayRuleError::NeedsElevation) {
                                            needs_elevation = true;
                                        }
                                        error.to_string()
                                    })
                            },
                            RuntimeHostRefreshStage::RevertArchive => {
                                let bound = target.desktop_binding()?;
                                target.current = owner::prepare_revert_checked(
                                    bound, None, &mut window, &target.current,
                                )?.execute_with_current()?;
                                Ok(())
                            },
                            RuntimeHostRefreshStage::InstallNewHost => {
                                let bound = target.desktop_binding()?;
                                target.current = owner::upgrade_runtime_checked(
                                    bound, source, source_sha256, assets, None, &mut window, &target.current,
                                )?;
                                Ok(())
                            },
                        }
                    })?;
                    read = owner::admit_runtime_read_checked(target.desktop_binding()?, "wsl-gui-v2", &target.current)?;
                    if read.host_sha256() != source_sha256.as_str() {
                        return Err("UpdatePending: refreshed runtime host did not receive the selected package".into());
                    }
                }
                let program = coordinator::system_wsl_program()?;
                let identity = coordinator::discover_runtime_identity(&program, name, &cancellation)?;
                check_apply_intent(&plan.saved, &cancellation)?;
                let launcher = coordinator::provision_runtime_helper(&program, name, assets, &identity.architecture, &identity.home, &cancellation)?;
                check_apply_intent(&plan.saved, &cancellation)?;
                if let Some(SelectedTransport::DesktopRelay(relay)) = transport {
                    relay.recheck(&program, &cancellation)?;
                }
                prepare_private_copy(&program, name, &launcher, &read.server_version()?, profile,
                    assets.helper_digest(), &identity.home, &cancellation)?;
                if let Some(SelectedTransport::Gateway(expected_namespace)) = transport {
                    if use_mirrored_relay(&program, name, &cancellation)? {
                        return Err("WSL topology changed before gateway preparation; refresh and apply again".into());
                    }
                    let ps = coordinator::system_powershell_program()?;
                    let context = coordinator::discover_runtime_context(&program, &ps, name, &cancellation)?;
                    if &gateway_namespace(&context) != expected_namespace {
                        return Err("WSL gateway namespace changed during Apply; refresh and apply again".into());
                    }
                    let host = owner::CheckedPath::open(read.host().as_path(), owner::PathKind::File, owner::PathPurpose::Executable)?;
                    let bound = target.desktop_binding()?;
                    drop(read);
                    let mut runner = coordinator::gateway_native::WindowsGatewayRuleRunner::new(owner::new_request_id)?;
                    let prepared = match owner::gateway_rules::prepare_gateway_rules_checked(
                        &bound, &host, &[gateway_namespace(&context)], &mut runner, &cancellation, &target.current,
                    ) {
                        Ok(prepared) => prepared,
                        Err(owner::gateway_rules::GatewayRuleError::NeedsElevation) => {
                            needs_elevation = true;
                            return Err("Для настройки сети WSL требуется подтверждение администратора.".into());
                        },
                        Err(error) => return Err(error.to_string()),
                    };
                    let mut window = SavedIntentMaintenance {
                        inner: GuiMaintenance { desktop, powershell: ps, cancellation: &cancellation },
                        settings, saved: plan.saved,
                    };
                    match owner::gateway_rules::ensure_gateway_rules_with_current(prepared, &mut runner, &mut window, &cancellation) {
                        Ok(current) => target.current = current,
                        Err(owner::gateway_rules::GatewayRuleError::NeedsElevation) => {
                            needs_elevation = true;
                            return Err("Для настройки сети WSL требуется подтверждение администратора.".into());
                        },
                        Err(error) => return Err(error.to_string()),
                    }
                    let read = owner::admit_runtime_read_checked(bound, "wsl-gui-v2", &target.current)?;
                    receive_gateway_rule(&read, &context, &cancellation)?;
                }
                if cancellation.load(Ordering::SeqCst) { return Err("Cancelled: preparation settled after cancellation".into()); }
                check_apply_intent(&plan.saved, &cancellation)
            })();
            merge_target_result(&mut results, match operation {
                Ok(()) => TargetApplyResult { name: name.clone(), state: WslTargetState::ReadyToOpen,
                    detail: Some("Откройте WSL в Antigravity.".into()), diagnostic: None },
                Err(error) => TargetApplyResult { name: name.clone(), state: if error.starts_with("Cancelled:") { WslTargetState::Cancelled }
                    else if error.contains("RecoveryRequired:") || error.contains("PreparationIncomplete:") { WslTargetState::Pending }
                    else { WslTargetState::Blocked },
                    detail: Some(if needs_elevation {
                        "Не удалось завершить подготовку. Запустите приложение от имени администратора.".into()
                    } else {
                        "Не удалось завершить подготовку. Подробности — в журнале.".into()
                    }),
                    diagnostic: Some(format!("WSL {}: {}", name, crate::windows_coordinator::MetadataContext {
                        purpose: crate::windows_coordinator::MetadataPurpose::PrivateServerPreparation,
                        distro: Some(name), private_values: &[desktop.to_str().unwrap_or("")],
                    }.safe_text(&error))) },
            });
            if needs_elevation { return Ok(block_for_elevation(results, &wanted.distros)); }
        }
    }
    if !results.is_empty() && results.iter().all(|result| result.state == WslTargetState::ReadyToOpen) {
        let mut needs_elevation = false;
        let retirement = (|| -> Result<(), String> {
            let wanted = confirm_surviving_gateway_namespaces(selected, &cancellation)?;
            let active = owner::wsl_rollback_inventory(&crate::dns_forwarder::log_dir())?.active_slots;
            if active.iter().any(|slot| !plan.desktops.iter().any(|target| matches!(&target.current,
                ApplyCurrentObservation::Settled { slot_id, .. } if slot_id == &slot.slot_id))) {
                return Err("RecoveryRequired: WSL Apply could not bind every active Desktop before gateway retirement".into());
            }
            for target in &mut plan.desktops {
                check_apply_intent(&plan.saved, &cancellation)?;
                let desktop = target.anchor.as_path().to_owned();
                let bound = target.receive_current()?;
                let read = owner::admit_runtime_read_checked(bound, "wsl-gui-v2", &target.current)?;
                let host = checked_runtime_host(&read)?;
                drop(read);
                let mut window = SavedIntentMaintenance {
                    inner: GuiMaintenance { desktop: &desktop, powershell: coordinator::system_powershell_program()?, cancellation: &cancellation },
                    settings, saved: plan.saved,
                };
                retire_desktop_gateway_rules(target, &host, &wanted, &mut window, &cancellation)
                    .map_err(|error| {
                        if matches!(error, owner::gateway_rules::GatewayRuleError::NeedsElevation) {
                            needs_elevation = true;
                        }
                        error.to_string()
                    })?;
            }
            Ok(())
        })();
        if let Err(error) = retirement {
            if needs_elevation { return Ok(block_for_elevation(results, &wanted.distros)); }
            invalidate_prepared_results(&mut results, &error);
        }
    }
    if results.iter().any(|result| result.state == WslTargetState::ReadyToOpen) {
        // Each ready distro was prepared against every Desktop. Keep all
        // checked readers until the combined final readback settles.
        let readback = plan.desktops.iter().map(|target| {
            owner::admit_runtime_read_checked(target.receive_current()?, "wsl-gui-v2", &target.current)
        }).collect::<Result<Vec<_>, String>>();
        match readback {
            Ok(_readers) => recheck_ready_transports(&mut results, |name| {
                if let Some((_, SelectedTransport::DesktopRelay(relay))) = selected.transports.iter().find(|(distro, _)| distro == name) {
                    let program = coordinator::system_wsl_program()?;
                    relay.verify(&program, assets, &cancellation)?;
                }
                Ok(())
            }),
            Err(error) => invalidate_prepared_results(&mut results, &error),
        }
    }
    Ok(SelectionPreparation { results, ..SelectionPreparation::default() })
}

fn confirm_surviving_gateway_namespaces(selected: &WslSelectedPreparation, cancellation: &AtomicBool)
    -> Result<Vec<crate::windows_coordinator::windows_installation::gateway_rules::GatewayNamespace>, String> {
    use crate::windows_coordinator as coordinator;

    let mut namespaces = Vec::new();
    for (name, transport) in &selected.transports {
        let program = coordinator::system_wsl_program()?;
        match transport {
            SelectedTransport::Gateway(expected) => {
                if use_mirrored_relay(&program, name, cancellation)? {
                    return Err("WSL topology changed before gateway retirement; refresh and apply again".into());
                }
                let powershell = coordinator::system_powershell_program()?;
                let actual = coordinator::discover_runtime_context(&program, &powershell, name, cancellation)?;
                if &gateway_namespace(&actual) != expected {
                    return Err("WSL gateway namespace changed before retirement; refresh and apply again".into());
                }
                if !namespaces.contains(expected) { namespaces.push(expected.clone()); }
            }
            SelectedTransport::DesktopRelay(relay) => relay.verify(&program, &selected.assets, cancellation)?,
        }
    }
    Ok(namespaces)
}

fn recheck_ready_transports(results: &mut [TargetApplyResult], mut verify: impl FnMut(&str) -> Result<(), String>) {
    for result in results.iter_mut().filter(|value| value.state == WslTargetState::ReadyToOpen) {
        if let Err(error) = verify(&result.name) {
            let diagnostic = crate::utils::mask_path(&error).replace(char::is_control, " ");
            if error.starts_with("Cancelled:") {
                result.state = WslTargetState::Cancelled;
                result.detail = None;
            } else {
                result.state = WslTargetState::Unconfirmed;
                result.detail = Some("Подготовка завершилась, но маршрут к relay Desktop не подтверждён.".into());
            }
            result.diagnostic = Some(diagnostic);
        }
    }
}

fn invalidate_prepared_results(results: &mut [TargetApplyResult], error: &str) {
    let diagnostic = crate::utils::mask_path(error).replace(char::is_control, " ");
    for result in results.iter_mut().filter(|result| result.state == WslTargetState::ReadyToOpen) {
        result.state = if error.contains("RecoveryRequired:") || error.contains("PreparationIncomplete:") {
            WslTargetState::Pending
        } else if error.starts_with("Cancelled:") {
            WslTargetState::Cancelled
        } else {
            WslTargetState::Unconfirmed
        };
        result.detail = Some("Подготовка завершилась, но итоговое состояние Desktop не подтверждено.".into());
        result.diagnostic = Some(diagnostic.clone());
    }
}

#[cfg(test)]
#[test]
fn changed_shared_desktop_invalidates_an_earlier_ready_distro() {
    let mut results = [
        TargetApplyResult { name: "first".into(), state: WslTargetState::ReadyToOpen,
            detail: Some("ready".into()), diagnostic: None },
        TargetApplyResult { name: "second".into(), state: WslTargetState::Pending,
            detail: Some("recorded operation pending".into()), diagnostic: Some("original owner error".into()) },
    ];
    invalidate_prepared_results(&mut results, "Desktop Current changed");
    assert_eq!(results[0].state, WslTargetState::Unconfirmed);
    assert_eq!(results[0].diagnostic.as_deref(), Some("Desktop Current changed"));
    assert_eq!(results[1].state, WslTargetState::Pending);
    assert_eq!(results[1].diagnostic.as_deref(), Some("original owner error"));
}

#[cfg(test)]
#[test]
fn final_relay_readback_only_changes_the_affected_ready_distribution() {
    let ready = |name: &str| TargetApplyResult { name: name.into(), state: WslTargetState::ReadyToOpen, detail: None, diagnostic: None };
    let mut results = [ready("drift"), ready("keep"), ready("cancel"), ready("pending")];
    results[3].state = WslTargetState::Pending;
    recheck_ready_transports(&mut results, |name| match name {
        "drift" => Err("relay changed".into()),
        "keep" => Ok(()),
        "cancel" => Err("Cancelled: Desktop relay verification".into()),
        _ => panic!("pending observation was rechecked"),
    });
    assert_eq!(results[0].state, WslTargetState::Unconfirmed);
    assert_eq!(results[0].diagnostic.as_deref(), Some("relay changed"));
    assert_eq!(results[1].state, WslTargetState::ReadyToOpen);
    assert_eq!(results[2].state, WslTargetState::Cancelled);
    assert_eq!(results[2].diagnostic.as_deref(), Some("Cancelled: Desktop relay verification"));
    assert_eq!(results[3].state, WslTargetState::Pending);
}

fn block_for_elevation(mut results: Vec<TargetApplyResult>, selected: &[String]) -> SelectionPreparation {
    for result in &mut results {
        if result.state == WslTargetState::ReadyToOpen {
            result.state = WslTargetState::Blocked;
            result.detail = Some("Подготовка дистрибутива завершена. Для завершения общего применения нужны права администратора.".into());
        }
    }
    for name in selected {
        if !results.iter().any(|result| result.name == *name) {
            results.push(TargetApplyResult { name: name.clone(), state: WslTargetState::Blocked,
                detail: Some("Подготовка не началась. Запустите приложение от имени администратора.".into()), diagnostic: None });
        }
    }
    SelectionPreparation { results, needs_elevation: true, ..SelectionPreparation::default() }
}

#[cfg(test)]
#[test]
fn elevation_marks_the_aggregate_and_retains_every_distro() {
    let completed = TargetApplyResult { name: "first".into(), state: WslTargetState::ReadyToOpen,
        detail: Some("ready".into()), diagnostic: None };
    let blocked = TargetApplyResult { name: "second".into(), state: WslTargetState::Blocked,
        detail: Some("requires elevation".into()), diagnostic: Some("owner receipt".into()) };
    let mut results = vec![completed, blocked];
    merge_target_result(&mut results, TargetApplyResult {
        name: "second".into(), state: WslTargetState::ReadyToOpen,
        detail: Some("ready".into()), diagnostic: None,
    });
    let outcome = block_for_elevation(results, &["first".into(), "second".into(), "unattempted".into()]);
    assert!(outcome.needs_elevation);
    assert_eq!(outcome.results.iter().map(|result| result.name.as_str()).collect::<Vec<_>>(),
        ["first", "second", "unattempted"]);
    assert!(outcome.results.iter().all(|result| result.state == WslTargetState::Blocked));
    assert_eq!(outcome.results[1].detail.as_deref(), Some("requires elevation"));
    assert_eq!(outcome.results[1].diagnostic.as_deref(), Some("owner receipt"));
}

#[cfg(windows)]
fn checked_runtime_host(read: &crate::windows_coordinator::windows_installation::RuntimeRead)
    -> Result<crate::windows_coordinator::windows_installation::CheckedPath, String> {
    use crate::windows_coordinator::windows_installation as owner;
    use sha2::{Digest, Sha256};
    let host = owner::CheckedPath::open(read.host().as_path(), owner::PathKind::File, owner::PathPurpose::Executable)?;
    if host.native_id() != read.host().native_id()
        || hex::encode(Sha256::digest(host.read_snapshot()?)) != read.host_sha256() {
        return Err("UpdatePending: received old runtime host incarnation changed".into());
    }
    Ok(host)
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuntimeHostRefreshStage { RetireOldRules, RevertArchive, InstallNewHost }

#[cfg(windows)]
fn run_runtime_host_refresh(cancel: &AtomicBool,
    mut run: impl FnMut(RuntimeHostRefreshStage) -> Result<(), String>) -> Result<(), String> {
    let mut completed = Vec::new();
    for stage in [RuntimeHostRefreshStage::RetireOldRules, RuntimeHostRefreshStage::RevertArchive,
        RuntimeHostRefreshStage::InstallNewHost] {
        if cancel.load(Ordering::SeqCst) {
            return Err(format!("Cancelled: runtime package refresh; completed owner stages: {completed:?}"));
        }
        run(stage).map_err(|error| format!("{error}; runtime package refresh stage {stage:?}; completed owner stages: {completed:?}"))?;
        completed.push(stage);
    }
    Ok(())
}

#[cfg(windows)]
fn merge_target_result(results: &mut Vec<TargetApplyResult>, next: TargetApplyResult) {
    let Some(current) = results.iter_mut().find(|current| current.name == next.name) else { results.push(next); return; };
    let priority = |state| match state {
        WslTargetState::Pending => 7, WslTargetState::Failed => 6, WslTargetState::Blocked => 5,
        WslTargetState::Cancelled => 4, WslTargetState::ReadyToOpen => 3, WslTargetState::NotApplied => 2,
        WslTargetState::Preparing => 1, WslTargetState::Unconfirmed => 0,
    };
    match priority(next.state).cmp(&priority(current.state)) {
        std::cmp::Ordering::Greater => {
            current.state = next.state;
            current.detail = next.detail;
        }
        std::cmp::Ordering::Equal => {
            if let Some(detail) = next.detail.filter(|detail| current.detail.as_ref() != Some(detail)) {
                current.detail = Some(match current.detail.take() { Some(prior) => format!("{prior}; {detail}"), None => detail });
            }
        }
        std::cmp::Ordering::Less => {}
    }
    if let Some(diagnostic) = next.diagnostic {
        current.diagnostic = Some(match current.diagnostic.take() {
            Some(prior) if prior != diagnostic => format!("{prior}; {diagnostic}"),
            Some(prior) => prior,
            None => diagnostic,
        });
    }
}

#[cfg(windows)]
struct GuiMaintenance<'a> {
    desktop: &'a std::path::Path,
    powershell: crate::windows_coordinator::windows_installation::CheckedPath,
    cancellation: &'a AtomicBool,
}

#[derive(Debug)]
pub(crate) struct ApplyRecoveryReceipt {
    current: ApplyCurrentObservation,
    detail: String,
}

/// Positive Apply composition only. The observation is data; the generic owner
/// revalidates the exact operation after its first writer/slot owner is dropped.
#[cfg(windows)]
fn recover_apply_gateway(bound: crate::windows_coordinator::windows_installation::BoundInstallation,
    target: &GuiReplacementTarget,
    expected: &crate::windows_coordinator::windows_installation::GatewayPendingObservation,
    settings: &Settings, saved: [u8; 32], cancel: &AtomicBool) -> Result<ApplyRecoveryReceipt, String> {
    use crate::windows_coordinator::{self as coordinator, windows_installation as owner};
    check_apply_intent(&saved, cancel)?;
    if target.kind != GuiTargetKind::Desktop || bound.native_root_id() != target.native_root_id
        || bound.native_executable_id() != target.anchor_native_id {
        return Err("RecoveryRequired: selected gateway target anchor changed".into());
    }
    if owner::observe_apply_current(&bound)? != owner::ApplyCurrentObservation::GatewayPending(expected.clone()) {
        return Err("RecoveryRequired: Apply gateway prerequisite snapshot changed".into());
    }
    let powershell = coordinator::system_powershell_program()?;
    let mut window = SavedIntentMaintenance {
        inner: GuiMaintenance { desktop: &target.anchor_path, powershell, cancellation: cancel },
        settings, saved,
    };
    let mut runner = coordinator::gateway_native::WindowsGatewayRuleRunner::new(owner::new_request_id)?;
    let result = owner::recover(bound, &expected.operation_id, &hex::encode(expected.current_sha256),
        Some(owner::GatewayRecoveryContext { runner: &mut runner, cancel }), &mut window);
    let current = (|| -> Result<owner::BoundInstallation, String> {
        let mut current = owner::BoundInstallation::open(&target.anchor_path)?;
        if let Some(context) = coordinator::receive_saved_context(&current)? { current.attach_ancestor_context(context)?; }
        Ok(current)
    })();
    receive_apply_gateway_outcome(target, expected, result, current)
}
/// Read-only outcome receiving is unconditional, including error/cancellation
/// after a persisted custody outcome. It supplies no mutation capability.
#[cfg(windows)]
pub(crate) fn receive_apply_gateway_outcome(target: &GuiReplacementTarget,
    expected: &crate::windows_coordinator::windows_installation::GatewayPendingObservation,
    result: Result<crate::windows_coordinator::windows_installation::RecoveryCompletion, String>,
    current: Result<crate::windows_coordinator::windows_installation::BoundInstallation, String>) -> Result<ApplyRecoveryReceipt, String> {
    receive_apply_recovery_outcome(target, &expected.slot_id, &expected.operation_id, &expected.current_sha256, result, current, None, false)
}

#[cfg(windows)]
fn recover_apply_clean_installation(desktop: &DesktopApplyTarget,
    expected: &crate::windows_coordinator::windows_installation::CleanRecoveryObservation,
    settings: &Settings, saved: [u8; 32], cancel: &AtomicBool) -> Result<ApplyRecoveryReceipt, String> {
    use crate::windows_coordinator::{self as coordinator, windows_installation as owner};
    check_apply_intent(&saved, cancel)?;
    let bound = desktop.receive_current()?;
    let mut window = SavedIntentMaintenance {
        inner: GuiMaintenance { desktop: desktop.anchor.as_path(), powershell: coordinator::system_powershell_program()?, cancellation: cancel },
        settings, saved,
    };
    let mut runner = coordinator::gateway_native::WindowsGatewayRuleRunner::new(owner::new_request_id)?;
    let result = owner::recover_clean_installation(bound, expected,
        owner::GatewayRecoveryContext { runner: &mut runner, cancel }, &mut window);
    receive_apply_recovery_outcome(&desktop.recovery_target(), &expected.slot_id, &expected.operation_id,
        &expected.current_sha256, result, desktop.desktop_binding(), None, true)
}

/// Source-free prerequisite of the existing acknowledged Apply. Normal file
/// rights are attempted first; ordinary RequestElevation/ShowMain remains a
/// fresh restart, never a fabricated full-plan continuation or a parity waiver.
#[cfg(windows)]
fn recover_apply_vendor_metadata(bound: crate::windows_coordinator::windows_installation::BoundInstallation,
    target: &GuiReplacementTarget,
    expected: &crate::windows_coordinator::windows_installation::VendorPendingObservation,
    settings: &Settings, saved: [u8; 32], cancel: &AtomicBool) -> Result<ApplyRecoveryReceipt, String> {
    use crate::windows_coordinator::{self as coordinator, windows_installation as owner};
    if cancel.load(Ordering::SeqCst) { return Err("Cancelled: Apply vendor metadata recovery not started".into()); }
    let check = || {
        if cancel.load(Ordering::SeqCst) { return Err("Cancelled: Apply vendor metadata recovery interrupted".into()); }
        ensure_saved_apply_intent(settings, &saved, crate::settings::saved_local_wsl_intent_sha256)?;
        if cancel.load(Ordering::SeqCst) { return Err("Cancelled: Apply vendor metadata recovery interrupted".into()); }
        Ok(())
    };
    check()?;
    if target.kind != GuiTargetKind::Desktop
        || bound.native_root_id() != target.native_root_id || bound.native_executable_id() != target.anchor_native_id
        || !owner::same_windows_path(bound.executable().as_path(), &target.anchor_path)? {
        return Err("RecoveryRequired: selected vendor recovery intent/target changed".into());
    }
    bound.revalidate_context()?;
    if owner::wait_for_apply_current(&bound, "initial Current observation", &check)?
        != owner::ApplyCurrentObservation::VendorPending(expected.clone()) {
        return Err("RecoveryRequired: Apply vendor prerequisite snapshot changed".into());
    }
    let _background = vendor_background_lease(Some(&check))?;
    let powershell = coordinator::system_powershell_program()?;
    let mut window = SavedIntentMaintenance { inner: GuiMaintenance { desktop: &target.anchor_path, powershell, cancellation: cancel }, settings, saved };
    let mut runner = coordinator::gateway_native::WindowsGatewayRuleRunner::new(owner::new_request_id)?;
    let result = owner::recover_waiting_vendor_metadata(bound, &expected.operation_id, &hex::encode(expected.current_sha256),
        owner::GatewayRecoveryContext { runner: &mut runner, cancel }, &mut window, &check);
    // Cancellation and Err do not skip receiving a possibly published Current.
    let current = (|| -> Result<owner::BoundInstallation, String> {
        let mut current = owner::BoundInstallation::open(&target.anchor_path)?;
        if let Some(context) = coordinator::receive_saved_context(&current)? { current.attach_ancestor_context(context)?; }
        Ok(current)
    })();
    receive_apply_recovery_outcome(target, &expected.slot_id, &expected.operation_id, &expected.current_sha256, result, current, Some(&check), false)
}
#[cfg(windows)]
fn receive_apply_recovery_outcome(target: &GuiReplacementTarget, slot_id: &str, operation_id: &str,
    pending_sha256: &[u8; 32], result: Result<crate::windows_coordinator::windows_installation::RecoveryCompletion, String>,
    current: Result<crate::windows_coordinator::windows_installation::BoundInstallation, String>,
    wait_for_success: Option<&dyn Fn() -> Result<(), String>>,
    allow_clean_retry: bool) -> Result<ApplyRecoveryReceipt, String> {
    use crate::windows_coordinator::windows_installation as owner;
    // Err is not proof of zero changes: finish can publish custody and only
    // then deny fresh readiness. Receive actual Current on both return paths.
    let observed = current.and_then(|current| {
        if target.kind != GuiTargetKind::Desktop || current.native_root_id() != target.native_root_id || current.native_executable_id() != target.anchor_native_id {
            return Err("recovery outcome target anchor changed".into());
        }
        if let (Ok(_), Some(check)) = (&result, wait_for_success) {
            let stage = "independent success Current observation";
            // Receive a published Current even if the wait check would now stop.
            return match owner::observe_apply_current_attempt(&current) {
                Ok(observed) => Ok(observed),
                Err(owner::ApplyCurrentReadError::Busy(_)) => {
                    owner::wait_for_apply_current(&current, stage, check)
                }
                Err(owner::ApplyCurrentReadError::Failed(error)) => {
                    Err(format!("{error}; vendor recovery stage={stage}"))
                }
            };
        }
        owner::observe_apply_current(&current)
    });
    project_apply_recovery_outcome(slot_id, operation_id, pending_sha256, result, observed, allow_clean_retry)
}

#[cfg(windows)]
fn project_apply_recovery_outcome(slot_id: &str, operation_id: &str, pending_sha256: &[u8; 32],
    result: Result<crate::windows_coordinator::windows_installation::RecoveryCompletion, String>,
    observed: Result<crate::windows_coordinator::windows_installation::ApplyCurrentObservation, String>,
    allow_clean_retry: bool,
) -> Result<ApplyRecoveryReceipt, String> {
    use crate::windows_coordinator::windows_installation::ApplyCurrentObservation::{CleanInstallation, Settled};
    let evidence = format!("recovery scope slot={} operation={} priorCurrent={}; actualCurrent={observed:?}",
        slot_id, operation_id, hex::encode(pending_sha256));
    let completion = result.map_err(|error| format!("{error}; {evidence}"))?;
    let reason = match &observed {
        Ok(Settled { slot_id: actual_slot, current_sha256 })
            if completion.slot_id == slot_id && actual_slot == slot_id && *current_sha256 == completion.current_sha256 =>
        {
            return Ok(ApplyRecoveryReceipt {
                current: Settled { slot_id: completion.slot_id, current_sha256: completion.current_sha256 },
                detail: format!("{}; {evidence}", completion.message),
            });
        }
        Ok(Settled { .. }) => "fresh selected Current conflicts with the published recovery result",
        Ok(CleanInstallation(clean)) if allow_clean_retry => {
            if completion.slot_id == slot_id
                && clean.enrolled.as_ref().is_some_and(|(id, digest)| id == slot_id && *digest == completion.current_sha256)
            {
                return Ok(ApplyRecoveryReceipt {
                    current: CleanInstallation(clean.clone()),
                    detail: format!("{}; {evidence}", completion.message),
                });
            }
            "fresh selected Current conflicts with the published recovery result"
        }
        _ if completion.slot_id != slot_id => "published recovery slot conflicts with the selected slot",
        _ => "fresh selected Current remains held",
    };
    Err(format!("recovery owner completed but {reason}; ownerOutcome={}; publishedSlot={} publishedCurrent={}; {evidence}",
        completion.message, completion.slot_id, hex::encode(completion.current_sha256)))
}
#[cfg(windows)]
impl crate::windows_coordinator::windows_installation::MaintenanceWindow for GuiMaintenance<'_> {
    fn ensure_held(&mut self) -> Result<(), String> {
        crate::windows_coordinator::desktop_absent_runtime(&self.powershell, self.desktop, self.cancellation)
    }
}

#[cfg(windows)]
fn prepare_private_copy(program: &crate::windows_coordinator::windows_installation::CheckedPath, distro: &str,
    launcher: &str, version: &str, profile: WslLaunchProfile, expected_helper: &str, guest_home: &str, cancel: &AtomicBool) -> Result<(), String> {
    let mut command = std::process::Command::new(program.as_path());
    command.args(["-d", distro, "--exec", "sh", "-c",
        r#"agLauncher=$1; agEligibility=$2; agTransport=$3; agVersion=$4; exec "$agLauncher" --prepare-only --profile "$agEligibility" "$agTransport" "$HOME/.antigravity-server/bin/$agVersion/language_server""#,
        "sh", launcher, profile.eligibility_argument(), profile.transport.argument(), version]);
    let output = crate::windows_coordinator::runtime_metadata(program, command, cancel, true,
        crate::windows_coordinator::MetadataContext { purpose: crate::windows_coordinator::MetadataPurpose::PrivateServerPreparation,
            distro: Some(distro), private_values: &[launcher, guest_home] })?;
    receive_private_copy_manifest(&output, profile, expected_helper)
}

#[cfg(windows)]
fn receive_private_copy_manifest(output: &str, profile: WslLaunchProfile, expected_helper: &str) -> Result<(), String> {
    let manifest: serde_json::Value = serde_json::from_str(output.trim()).map_err(|_| "private-copy preparation receipt invalid")?;
    let expected_profile = profile.cache_profile();
    if manifest.as_object().map(|value| value.len()) != Some(8)
        || manifest.get("schema").and_then(|value| value.as_u64()) != Some(1)
        || manifest.get("profile").and_then(|value| value.as_str()) != Some(expected_profile.as_str())
        || manifest.get("helper_sha256").and_then(|value| value.as_str()) != Some(expected_helper)
        || manifest.get("cache_hit").and_then(|value| value.as_bool()).is_none() {
        return Err("private-copy preparation receipt profile/helper identity differs".into());
    }
    for field in ["source_sha256", "output_sha256", "helper_sha256", "association_sha256", "cache_identity"] {
        let digest = manifest.get(field).and_then(|value| value.as_str()).ok_or("private-copy preparation receipt missing identity")?;
        if digest.len() != 64 || !digest.bytes().all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value)) {
            return Err("private-copy preparation receipt digest encoding".into());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn gateway_namespace(context: &crate::windows_coordinator::Context)
    -> crate::windows_coordinator::windows_installation::gateway_rules::GatewayNamespace {
    crate::windows_coordinator::windows_installation::gateway_rules::GatewayNamespace {
        interface_index: context.interface, interface_alias: context.interface_alias.clone(),
        local_address: context.bind, source_address: context.source,
    }
}

#[cfg(windows)]
fn receive_gateway_rule(read: &crate::windows_coordinator::windows_installation::RuntimeRead,
    context: &crate::windows_coordinator::Context, cancel: &AtomicBool) -> Result<String, String> {
    use crate::windows_coordinator::{gateway_native::WindowsGatewayRuleRunner, windows_installation as owner};
    let mut runner = WindowsGatewayRuleRunner::new(owner::new_request_id)?;
    owner::gateway_rules::receive_gateway_rule(read, &gateway_namespace(context), &mut runner, cancel)
        .map_err(|error| error.to_string())
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn runtime_host_refresh_orders_owners_and_stops_on_failure_or_cancel() {
        use RuntimeHostRefreshStage::*;
        let cancel = AtomicBool::new(false);
        let mut stages = Vec::new();
        let error = run_runtime_host_refresh(&cancel, |stage| {
            stages.push(stage);
            if stage == RevertArchive { Err("RecoveryRequired: actual revert pending".into()) } else { Ok(()) }
        }).unwrap_err();
        assert_eq!(stages, [RetireOldRules, RevertArchive]);
        assert!(error.starts_with("RecoveryRequired:") && error.contains("completed owner stages: [RetireOldRules]"));
        stages.clear();
        let error = run_runtime_host_refresh(&cancel, |stage| {
            stages.push(stage); cancel.store(true, Ordering::SeqCst); Ok(())
        }).unwrap_err();
        assert_eq!(stages, [RetireOldRules]);
        assert!(error.starts_with("Cancelled:") && error.contains("RetireOldRules"));
        cancel.store(false, Ordering::SeqCst);
        stages.clear();
        run_runtime_host_refresh(&cancel, |stage| { stages.push(stage); Ok(()) }).unwrap();
        assert_eq!(stages, [RetireOldRules, RevertArchive, InstallNewHost]);
    }

    use super::*;

    #[test]
    fn recovery_projection_requires_the_exact_published_current() {
        use crate::windows_coordinator::windows_installation::{
            ApplyCurrentObservation::{Settled, VendorPending}, RecoveryCompletion, VendorPendingObservation,
        };
        let published = [7; 32];
        let pending = [3; 32];
        let completed = |slot: &str| Ok(RecoveryCompletion {
            message: "RecoverySettled: fixture",
            slot_id: slot.into(),
            current_sha256: published,
            explicit_archive: None,
            explicit_gateway: None,
        });
        let exact = Settled { slot_id: "selected".into(), current_sha256: published };
        let received = project_apply_recovery_outcome("selected", "operation", &pending,
            completed("selected"), Ok(exact.clone()), false).unwrap();
        assert_eq!(received.current, exact);
        assert_eq!(received.detail, format!("RecoverySettled: fixture; recovery scope slot=selected operation=operation priorCurrent={}; actualCurrent=Ok({exact:?})", hex::encode(pending)));

        for (producer_slot, observed_slot, observed_sha256) in [
            ("selected", "selected", [8; 32]),
            ("selected", "foreign", published),
            ("foreign", "selected", published),
            ("foreign", "foreign", published),
        ] {
            let observed = Settled { slot_id: observed_slot.into(), current_sha256: observed_sha256 };
            let error = project_apply_recovery_outcome("selected", "operation", &pending,
                completed(producer_slot), Ok(observed.clone()), false).unwrap_err();
            assert!(error.contains("conflicts with the published recovery result"), "{error}");
            assert!(error.contains(&format!("publishedSlot={producer_slot} publishedCurrent={}", hex::encode(published))), "{error}");
            assert!(error.contains(&format!("actualCurrent=Ok({observed:?})")), "{error}");
        }

        for observed in [
            Err("native observation unavailable".into()),
            Ok(VendorPending(VendorPendingObservation {
                slot_id: "selected".into(), operation_id: "operation".into(), current_sha256: pending,
            })),
        ] {
            let actual = format!("actualCurrent={observed:?}");
            let error = project_apply_recovery_outcome("selected", "operation", &pending,
                completed("selected"), observed, false).unwrap_err();
            assert!(error.contains("fresh selected Current remains held") && error.contains(&actual), "{error}");
        }
    }

    #[test]
    fn recovery_projection_preserves_owner_error_and_settled_current() {
        use crate::windows_coordinator::windows_installation::ApplyCurrentObservation::Settled;
        let pending = [3; 32];
        let observed = Settled { slot_id: "selected".into(), current_sha256: [7; 32] };
        let error = project_apply_recovery_outcome("selected", "operation", &pending,
            Err("original owner error after publication".into()), Ok(observed.clone()), false).unwrap_err();
        assert_eq!(error, format!("original owner error after publication; recovery scope slot=selected operation=operation priorCurrent={}; actualCurrent=Ok({observed:?})", hex::encode(pending)));
    }

    struct InertMetadataWindow<'a> {
        trace: std::rc::Rc<std::cell::RefCell<Vec<&'static str>>>,
        cancellation: &'a AtomicBool,
        desktop_running: &'a std::cell::Cell<bool>,
    }
    impl crate::windows_coordinator::windows_installation::MaintenanceWindow for InertMetadataWindow<'_> {
        fn ensure_held(&mut self) -> Result<(), String> {
            self.trace.borrow_mut().push("gui");
            if self.cancellation.load(Ordering::SeqCst) { return Err("Cancelled: fixture Desktop window".into()); }
            if self.desktop_running.get() { return Err("fixture Desktop is live".into()); }
            Ok(())
        }
    }

    #[test]
    fn recorded_metadata_window_receives_saved_intent_and_gui_without_guest_demand() {
        use sha2::{Digest, Sha256};
        for preference in [None,
            Some(crate::wsl_api::WslPreferences { enabled: false, distros: vec!["removed fixture guest".into()] }),
            Some(crate::wsl_api::WslPreferences { enabled: true, distros: Vec::new() }),
            Some(crate::wsl_api::WslPreferences { enabled: true, distros: vec!["unavailable fixture guest".into()] })] {
            let mut settings = Settings::default(); settings.wsl = preference;
            // In-memory bytes stand in only for the saved-reader dependency.
            // No global settings, guest registration or native window is read.
            let bytes = serde_json::to_vec_pretty(&settings).unwrap();
            let saved: [u8; 32] = Sha256::digest(&bytes).into();
            let trace = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let cancellation = AtomicBool::new(false);
            let desktop_running = std::cell::Cell::new(false);
            let mut window = SavedIntentMaintenance { settings: &settings, saved,
                inner: InertMetadataWindow { trace: trace.clone(), cancellation: &cancellation, desktop_running: &desktop_running } };
            let mut receive = |expected: &Settings| {
                trace.borrow_mut().push("saved");
                assert_eq!(serde_json::to_vec_pretty(expected).unwrap(), bytes);
                Ok(saved)
            };
            window.ensure_held_with(&mut receive).unwrap();
            window.ensure_held_with(&mut receive).unwrap();
            assert_eq!(*trace.borrow(), ["saved", "gui", "saved", "gui"]);
        }
    }

    #[test]
    fn recorded_metadata_window_preserves_continuous_intent_and_gui_failure_order() {
        use sha2::{Digest, Sha256};
        let settings = Settings::default();
        let bytes = serde_json::to_vec_pretty(&settings).unwrap();
        let saved: [u8; 32] = Sha256::digest(&bytes).into();
        let observed = std::cell::Cell::new(saved);
        let read_failure = std::cell::RefCell::new(None::<String>);
        let trace = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let cancellation = AtomicBool::new(false);
        let desktop_running = std::cell::Cell::new(false);
        let mut window = SavedIntentMaintenance { settings: &settings, saved,
            inner: InertMetadataWindow { trace: trace.clone(), cancellation: &cancellation, desktop_running: &desktop_running } };
        let mut receive = |expected: &Settings| {
            trace.borrow_mut().push("saved");
            assert_eq!(serde_json::to_vec_pretty(expected).unwrap(), bytes);
            match read_failure.borrow().as_ref() { Some(error) => Err(error.clone()), None => Ok(observed.get()) }
        };
        window.ensure_held_with(&mut receive).unwrap();
        // A retained marker models an acquired outcome; there is no native call.
        trace.borrow_mut().push("acquired-result");
        let mut changed = saved; changed[0] ^= 1; observed.set(changed);
        assert_eq!(window.ensure_held_with(&mut receive).unwrap_err(), "Cancelled: saved WSL intent changed");
        assert_eq!(*trace.borrow(), ["saved", "gui", "acquired-result", "saved"]);
        observed.set(saved);
        *read_failure.borrow_mut() = Some("settings read failed: synthetic unavailable".into());
        assert_eq!(window.ensure_held_with(&mut receive).unwrap_err(), "settings read failed: synthetic unavailable");
        assert_eq!(trace.borrow().last(), Some(&"saved"));
        *read_failure.borrow_mut() = None;
        cancellation.store(true, Ordering::SeqCst);
        assert_eq!(window.ensure_held_with(&mut receive).unwrap_err(), "Cancelled: fixture Desktop window");
        assert_eq!(&trace.borrow()[trace.borrow().len() - 2..], ["saved", "gui"]);
        cancellation.store(false, Ordering::SeqCst);
        desktop_running.set(true);
        assert_eq!(window.ensure_held_with(&mut receive).unwrap_err(), "fixture Desktop is live");
        assert_eq!(&trace.borrow()[trace.borrow().len() - 2..], ["saved", "gui"]);
    }

    #[test]
    fn automatic_vendor_update_requires_positive_wsl_and_effect_intent() {
        let mut settings = Settings::default();
        settings.auto_patch = true;
        settings.patch_declined = false;
        settings.client_patch = false;
        settings.dns = false;
        settings.local_proxy = false;
        settings.own_proxy_enabled = false;
        settings.group_proxy = false;
        settings.wsl = None;
        assert!(!automatic_vendor_update_wanted(&settings));
        settings.wsl = Some(crate::wsl_api::WslPreferences { enabled: true, distros: vec!["fixture".into()] });
        assert!(!automatic_vendor_update_wanted(&settings));
        assert!(!preparation_can_start_guest(&settings));
        settings.client_patch = true;
        assert!(automatic_vendor_update_wanted(&settings));
        assert!(preparation_can_start_guest(&settings));
        settings.patch_declined = true;
        assert!(!automatic_vendor_update_wanted(&settings));
        settings.patch_declined = false;
        settings.wsl.as_mut().unwrap().distros.clear();
        assert!(!automatic_vendor_update_wanted(&settings));
        assert!(!preparation_can_start_guest(&settings));
        settings.wsl.as_mut().unwrap().distros.push("fixture".into());
        settings.wsl.as_mut().unwrap().enabled = false;
        assert!(!automatic_vendor_update_wanted(&settings));
    }

    #[test]
    fn automatic_vendor_update_does_not_receive_a_target_when_disabled_or_declined() {
        let mut settings = Settings::default();
        settings.client_patch = true;
        settings.auto_patch = true;
        settings.patch_declined = false;
        settings.wsl = Some(crate::wsl_api::WslPreferences { enabled: true, distros: vec!["fixture".into()] });
        let invalid_root = Path::new("fixture\0no-native-target");
        let cancellation = AtomicBool::new(false);
        assert!(automatic_vendor_update(invalid_root, &settings, &cancellation).is_err(),
            "the invalid locator must distinguish a target check from an early skip");

        for (auto_patch, declined, wsl_enabled) in [(false, false, true), (true, true, true), (true, false, false)] {
            settings.auto_patch = auto_patch;
            settings.patch_declined = declined;
            settings.wsl.as_mut().unwrap().enabled = wsl_enabled;
            assert_eq!(automatic_vendor_update(invalid_root, &settings, &cancellation), Ok(false));
        }
    }

    #[test]
    fn private_copy_receiving_rejects_missing_or_changed_profile_identity() {
        let profile = WslLaunchProfile { eligibility: true, transport: WslTransport::Disabled };
        let digest = "a".repeat(64);
        let receipt = serde_json::json!({ "schema": 1, "profile": "wsl-profile-v2-e1-t0",
            "source_sha256": digest, "output_sha256": digest, "helper_sha256": digest,
            "association_sha256": digest, "cache_identity": digest, "cache_hit": false });
        assert!(receive_private_copy_manifest(&receipt.to_string(), profile, &digest).is_ok());
        for field in ["source_sha256", "output_sha256", "helper_sha256", "association_sha256", "cache_identity", "profile", "cache_hit"] {
            let mut missing = receipt.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(receive_private_copy_manifest(&missing.to_string(), profile, &digest).is_err());
        }
        let mut malformed = receipt.clone();
        malformed["source_sha256"] = "".into();
        assert!(receive_private_copy_manifest(&malformed.to_string(), profile, &digest).is_err());
        assert!(receive_private_copy_manifest(&receipt.to_string(), profile, &"b".repeat(64)).is_err());
        let nat = WslLaunchProfile { eligibility: true, transport: WslTransport::Gateway };
        let mirrored = WslLaunchProfile { eligibility: true, transport: WslTransport::DesktopRelay };
        assert!(receive_private_copy_manifest(&receipt.to_string(), nat, &digest).is_err());
        let mut mirrored_receipt = receipt;
        mirrored_receipt["profile"] = mirrored.cache_profile().into();
        assert!(receive_private_copy_manifest(&mirrored_receipt.to_string(), mirrored, &digest).is_ok());
        assert!(receive_private_copy_manifest(&mirrored_receipt.to_string(), nat, &digest).is_err());
    }

    #[test]
    fn saved_preferences_without_active_wsl_leave_legacy_writers_available() {
        let mut settings = Settings::default();
        settings.wsl = Some(crate::wsl_api::WslPreferences {
            enabled: true, distros: vec!["fixture".into()],
        });
        assert!(preparation_can_start_guest(&settings));
        let preparation = SelectionPreparation::default();
        assert!(!preparation.incomplete_legacy_scope);
        assert!(!preparation.mixed_legacy_custody);
        assert!(preparation.blocked_desktops.is_empty());
    }

    #[test]
    #[ignore = "requires a confined Windows fixture parent, no live settings or discovery"]
    fn empty_inventory_allows_missing_manual_roots_before_a_healthy_candidate() -> Result<(), String> {
        use crate::windows_coordinator::windows_installation::{rollback_fixture_directory, WslRollbackInventory};

        let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT")
            .ok_or("explicit fixture parent required")?);
        let fixture = rollback_fixture_directory(&parent)?;
        let missing_leaf = fixture.join("missing-leaf");
        let missing_ancestor = fixture.join("missing-ancestor/install");
        let healthy = fixture.join("healthy");
        std::fs::create_dir(&healthy).map_err(|error| error.to_string())?;
        std::fs::write(healthy.join("agy.exe"), b"fixture").map_err(|error| error.to_string())?;
        let manual = [missing_leaf.clone(), missing_ancestor.clone(), healthy.clone()];
        let cancellation = AtomicBool::new(false);
        let mut absent = Vec::new();
        let mut inventory = WslRollbackInventory { has_state: false, active_slots: Vec::new() };
        let desktops = receive_desktop_candidates(Vec::new(), &manual, &cancellation,
            inventory.is_empty().then_some(&mut absent))?;
        assert_eq!(desktops.len(), 1);
        let healthy = CheckedPath::open(&healthy, PathKind::Directory, PathPurpose::Source)?;
        assert_eq!(desktops[0].0.native_id(), healthy.native_id());
        assert!(matches!(desktops[0].1.as_ref(), Ok(None)));
        assert_eq!(absent, [missing_leaf.clone(), missing_ancestor]);

        inventory.has_state = true;
        absent.clear();
        assert!(receive_desktop_candidates(Vec::new(), &manual, &cancellation,
            inventory.is_empty().then_some(&mut absent)).is_err());
        assert!(absent.is_empty());
        assert!(receive_desktop_candidates(vec![missing_leaf], &manual[2..], &cancellation,
            Some(&mut absent)).is_err());
        assert!(absent.is_empty());
        Ok(())
    }

    #[test]
    #[ignore = "requires a confined Windows fixture parent, no live settings or discovery"]
    fn strict_discovery_deduplicates_manual_component_aliases() -> Result<(), String> {
        use crate::windows_coordinator::windows_installation::rollback_fixture_directory;

        let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT")
            .ok_or("explicit fixture parent required")?);
        let fixture = rollback_fixture_directory(&parent)?;
        let healthy = fixture.join(r"container\healthy");
        std::fs::create_dir_all(&healthy).map_err(|error| error.to_string())?;
        std::fs::write(healthy.join("agy.exe"), b"fixture").map_err(|error| error.to_string())?;
        let aliases = [fixture.join(r"container\.\healthy"), fixture.join(r"container\\healthy")];
        for alias in &aliases {
            assert_eq!(alias, &healthy);
            assert_ne!(alias.as_os_str(), healthy.as_os_str());
        }
        let desktops = receive_desktop_candidates(vec![healthy], &aliases, &AtomicBool::new(false), None)?;
        assert_eq!(desktops.len(), 1);
        assert!(matches!(desktops[0].1.as_ref(), Ok(None)));
        Ok(())
    }

    #[test]
    #[ignore = "requires a confined Windows fixture parent, no live settings or discovery"]
    fn absent_manual_receipt_preserves_exact_locator_spelling() -> Result<(), String> {
        use crate::windows_coordinator::windows_installation::rollback_fixture_directory;

        let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT")
            .ok_or("explicit fixture parent required")?);
        let fixture = rollback_fixture_directory(&parent)?;
        let manual = [fixture.join("missing"), fixture.join(r"missing\")];
        assert_eq!(manual[0], manual[1]);
        assert_ne!(manual[0].as_os_str(), manual[1].as_os_str());
        let mut absent = Vec::new();
        let desktops = receive_desktop_candidates(Vec::new(), &manual, &AtomicBool::new(false), Some(&mut absent))?;
        assert!(desktops.is_empty());
        assert_eq!(absent.len(), manual.len());
        for (received, expected) in absent.iter().zip(&manual) {
            assert_eq!(received.as_os_str(), expected.as_os_str());
        }
        Ok(())
    }

    #[test]
    fn disabled_or_empty_effect_selection_never_requires_a_host_package() {
        let mut settings = Settings::default();
        assert!(selection_without_effects(&settings).is_err());
        settings.wsl = Some(crate::wsl_api::WslPreferences { enabled: false, distros: vec!["unregistered fixture".into()] });
        assert!(selection_without_effects(&settings).unwrap());
        assert!(!preparation_can_start_guest(&settings));
        settings.wsl.as_mut().unwrap().enabled = true;
        settings.client_patch = false;
        settings.dns = false;
        settings.local_proxy = false;
        settings.own_proxy_enabled = false;
        settings.group_proxy = false;
        assert!(selection_without_effects(&settings).unwrap());
        settings.client_patch = true;
        assert!(!selection_without_effects(&settings).unwrap());
        settings.wsl.as_mut().unwrap().distros.clear();
        assert!(selection_without_effects(&settings).unwrap());
    }
}
