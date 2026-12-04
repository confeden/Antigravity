//! Single Windows installation authority. Unchecked choices become held
//! maintenance/run capabilities here; review placement never chooses authority.
#![cfg(windows)]
#[path = "windows_installation/ancestor_context.rs"]
mod ancestor_context;
#[path = "archive_install.rs"]
mod archive_install;
#[path = "windows_installation/context_native.rs"]
mod context_native;
#[path = "windows_installation/signature.rs"]
mod signature;
pub(crate) use ancestor_context::{
    owner_machine_wire, qualify_group, receive_ancestor_context, AncestorAccessContext,
    AncestorContextIdentity, AncestorInputs, DeploymentVerifier, OwnerScope, QualifiedGroup,
};
pub(crate) use native::{ObjectId as NativeObjectId, SourceSnapshot};
pub(crate) use signature::verify_signature;
#[path = "windows_installation/native.rs"]
mod native;
#[path = "windows_installation/background_program.rs"]
mod background_program;
#[cfg(test)]
pub(crate) use background_program::tests::fixture_writable_mapping;
pub(crate) use background_program::{BackgroundLocations, background_locations,
    LegacyBackgroundInput, legacy_background_input, BackgroundInputs, background_inputs, background_inputs_selected,
    BackgroundLease, BackgroundReplacementReceiving,
    BackgroundReplacementFailure, background_lease, wait_for_background_lease, checked_background_path,
    observe_wsl_local_listener, observe_wsl_desktop_relay, observe_wsl_desktop_relay_until, LocalRelayObservation,
    DESKTOP_RELAY_OBSERVATION_BUDGET,
    create_background_directory, create_background_executable, background_replace_program, background_replace_program_guarded};
#[cfg(test)]
pub(crate) use background_program::fail_next_source_capture_revalidation;
pub(crate) use native::{DiagnosticInputs, diagnostic_inputs,
    MetadataFailure, AcquiredCreation, OwnedUnwind,
    UserMetadataField, UserMetadataPublication, PendingUserMetadataPublication, PendingMetadataReceiving, PendingMetadataActual,
    receive_pending_user_metadata, preflight_user_metadata, publish_user_metadata, read_protected_user_metadata,
    receive_user_metadata_preflight, publish_user_metadata_checked, UserMetadataPreflight,
    PrivateCapturedFile as BackgroundDiagnosticFile,
    create_private_captured_file as create_background_diagnostic_file,
    read_private_captured_file as read_background_diagnostic_file};
#[cfg(test)]
pub(crate) use native::{fail_next_acquired_receiving_with_retained_witness, panic_next_acquired_receiving_with_retained_witness,
    fail_next_metadata_post_publish, test_reset_metadata_rename_trace, test_metadata_rename_count,
    fail_next_authored_capture_after_write, occupy_next_metadata_vacancy, fail_next_closed_stream_first_read,
    fail_next_metadata_partial_write, fail_metadata_rename_readback_after,
    change_creation_before_failed_metadata_rename_receiving, test_change_creation_during_metadata_settlement,
    test_displace_during_metadata_settlement, test_change_old_during_metadata_settlement};
#[path = "windows_installation/runtime_gate.rs"]
mod runtime_gate;
#[path = "windows_installation/runtime_deployment.rs"]
mod runtime_deployment;
use runtime_deployment::{DeploymentField, RuntimeDeployment};
use super::windows_deployment::ExplicitRollbackProviderSelection;
#[path = "windows_installation/gateway_rules.rs"]
pub(crate) mod gateway_rules;
#[path = "windows_installation/runtime_upgrade.rs"]
mod runtime_upgrade;
pub(crate) use runtime_upgrade::{prepare_vendor_update, install_runtime_for_apply, upgrade_runtime, upgrade_runtime_checked, rollback_runtime, VendorRuntimeInput, VendorUpdateCompletion};
#[path = "windows_installation/runtime_assets.rs"]
mod runtime_assets;
pub(crate) use runtime_assets::PackageAssets;
#[path = "windows_installation/legacy_guard.rs"]
mod legacy_guard;
pub(crate) use legacy_guard::{
    admit_legacy_write, admit_native_binary, admit_native_binary_for_rollback, canonical_installed, LegacyNativeWrite,
};
#[path = "../user_state_location.rs"]
mod user_state_location;
use super::desktop_hook;
pub(crate) use archive_install::MaintenanceWindow;
use native::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::atomic::{AtomicBool, Ordering};
type Result<T, E = String> = std::result::Result<T, E>;
const INSTALLATIONS_NAMESPACE: &str = "wsl-installations";
pub(crate) struct WslRollbackSlot {
    pub(crate) slot_id: String,
    root: ObjectId,
    locator: Vec<u16>,
}
impl WslRollbackSlot {
    pub(crate) fn concerns(&self, root: &CheckedPath) -> Result<bool> {
        Ok(self.root == root.object || ordinal(&self.locator, &root.locator)?)
    }
}

pub(crate) struct WslRollbackInventory {
    pub(crate) has_state: bool,
    pub(crate) active_slots: Vec<WslRollbackSlot>,
}

impl WslRollbackInventory {
    pub(crate) fn is_empty(&self) -> bool { !self.has_state && self.active_slots.is_empty() }
}

#[cfg(test)]
#[test]
fn rollback_inventory_requires_both_no_state_and_no_active_slot() {
    let mut inventory = WslRollbackInventory { has_state: false, active_slots: Vec::new() };
    assert!(inventory.is_empty());
    inventory.has_state = true;
    assert!(!inventory.is_empty());
    inventory.has_state = false;
    inventory.active_slots.push(WslRollbackSlot { slot_id: "fixture".into(),
        root: ObjectId { volume: 1, file: [1; 16] }, locator: Vec::new() });
    assert!(!inventory.is_empty());
}

#[cfg(test)]
#[test]
#[ignore = "requires a confined Windows fixture parent, no production WSL state"]
fn rollback_inventory_does_not_treat_unknown_namespace_as_empty() -> Result<()> {
    let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT")
        .ok_or("explicit fixture parent required")?);
    let product = rollback_fixture_directory(&parent)?;
    assert!(read_wsl_rollback_inventory(&product)?.is_empty());
    let namespace = product.join(INSTALLATIONS_NAMESPACE);
    create_private_dir(&namespace)?;
    assert!(!read_wsl_rollback_inventory(&product)?.is_empty());
    create_private_dir(&namespace.join("unrecognized-slot"))?;
    let error = read_wsl_rollback_inventory(&product).err().ok_or("unknown namespace was accepted")?;
    assert!(error.contains("unknown WSL installation namespace entry"));
    Ok(())
}

/// Read all canonical slots, including installations no longer discoverable.
/// Native target selection remains with the checked installation receiver.
pub(crate) fn wsl_rollback_inventory(local_root: &Path) -> Result<WslRollbackInventory> {
    with_wsl_rollback_inventory(local_root, Ok)
}

pub(crate) fn with_wsl_rollback_inventory<T>(local_root: &Path,
    receive: impl FnOnce(WslRollbackInventory) -> Result<T>) -> Result<T> {
    with_wsl_rollback_inventory_scope(local_root, |product| receive(read_wsl_rollback_inventory(product)?))
}

fn with_wsl_rollback_inventory_scope<T>(local_root: &Path,
    receive: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    let known = CheckedPath::open(&state_base()?, PathKind::Directory, PathPurpose::Review)?;
    let _lease = Lease::try_acquire(&known, "wsl_namespace_v2")?
        .ok_or("RecoveryRequired: WSL installation namespace is busy")?;
    let product = known.as_path().join(user_state_location::WINDOWS_STATE_LEAF);
    let local_parent = CheckedPath::open(local_root.parent().ok_or("WSL settings parent absent")?,
        PathKind::Directory, PathPurpose::Review)?;
    let local_leaf = local_root.file_name().ok_or("WSL settings directory absent")?;
    if local_parent.native_id() != known.native_id()
        || !ordinal(&local_leaf.encode_wide().collect::<Vec<_>>(),
            &OsStr::new(user_state_location::WINDOWS_STATE_LEAF).encode_wide().collect::<Vec<_>>())? {
        return Err("RecoveryRequired: settings and WSL state have different local roots".into());
    }
    receive(&product)
}

pub(crate) fn with_verified_wsl_free_scope<T>(local_root: &Path,
    verify_settings: impl Fn() -> Result<bool>, select: impl FnOnce() -> Vec<PathBuf>,
    effect: impl FnOnce(Vec<PathBuf>) -> T) -> Result<Option<T>> {
    with_wsl_rollback_inventory_scope(local_root, |product| {
        if !verify_settings()? { return Ok(None); }
        if !read_wsl_rollback_inventory(product)?.is_empty() { return Ok(None); }
        require_no_deployment_staging(product)?;
        let targets = select();
        let roots = receive_wsl_free_roots(&targets)?;
        for root in &roots { root.recheck()?; }
        if !verify_settings()? { return Err("RecoveryRequired: WSL settings changed before ordinary rollback".into()); }
        Ok(Some(effect(targets)))
    })
}

pub(crate) fn with_windows_deactivation_admission<T>(local_root: &Path, verify_settings: impl Fn() -> Result<bool>,
    select: impl FnOnce() -> Vec<PathBuf>, admitted: impl FnOnce(Vec<PathBuf>) -> Result<T>) -> Result<Option<T>> {
    with_wsl_rollback_inventory_scope(local_root, |product| {
        let no_wsl = verify_settings()?;
        let inventory = read_wsl_rollback_inventory(product)?;
        require_no_deployment_staging(product)?;
        if !no_wsl || !inventory.is_empty() {
            return Ok(None);
        }
        let targets = select();
        let roots = receive_wsl_free_roots(&targets)?;
        for root in &roots { root.recheck()?; }
        if !verify_settings()? { return Err("RecoveryRequired: deactivation settings changed before admission".into()); }
        admitted(targets).map(Some)
    })
}

/// Serialize only the strict Settings commit with saved deployment DATA staging.
/// Rollback acquires its own leases after this scope returns.
pub(crate) fn with_strict_deactivation_settings_commit<T>(local_root: &Path,
    commit: impl FnOnce() -> Result<T>) -> Result<T> {
    with_wsl_rollback_inventory_scope(local_root, |product| {
        require_no_deployment_staging(product)?;
        commit()
    })
}

/// Hold the settings writer across the last proof and any user-state removal.
/// The outer ordinary rollback already owns the namespace on this thread.
pub(crate) fn with_ordinary_deactivation_state<T>(local_root: &Path,
    saved: &crate::settings::OrdinaryDeactivationSettings,
    effect: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    with_wsl_rollback_inventory_scope(local_root, |product| {
        let _writer = admit_settings_writer()?;
        let checked = CheckedPath::open(product, PathKind::Directory, PathPurpose::Review)?;
        if !read_wsl_rollback_inventory(checked.as_path())?.is_empty() {
            return Err("RecoveryRequired: WSL state appeared after ordinary deactivation".into());
        }
        require_no_deployment_staging(checked.as_path())?;
        saved.verify(&checked)?;
        checked.with_removable_leaf(effect)
    })
}

fn receive_wsl_free_roots(targets: &[PathBuf]) -> Result<Vec<CheckedPath>> {
    let mut roots = Vec::new();
    for path in targets {
        let locator = ordinary_legacy_directory_locator(path)?;
        if let Some(root) = CheckedPath::observe_rollback_directory(&locator)? {
            require_legacy_unpatch_hook_absence(&root)?;
            roots.push(root);
        }
    }
    Ok(roots)
}

#[derive(Clone, Copy)]
pub(crate) enum RollbackSettingsScope {
    Ordinary,
    Strict,
}

pub(crate) fn with_legacy_unpatch_profile<T>(local_root: &Path, selected: Option<&Path>,
    verify_settings: impl Fn(RollbackSettingsScope) -> Result<bool>,
    select_strict: impl FnOnce() -> Result<(Vec<PathBuf>, Vec<PathBuf>)>,
    mut effect: impl FnMut(RollbackSettingsScope, &[PathBuf]) -> Result<T>) -> Result<T> {
    use RollbackSettingsScope::{Ordinary, Strict};

    if let Some(path) = selected {
        if let Some(result) = with_verified_wsl_free_scope(local_root, || verify_settings(Ordinary),
            || vec![path.to_owned()], |targets| effect(Ordinary, &targets))? {
            return result;
        }
    }
    with_legacy_unpatch_admission_scoped(local_root, |inventory_empty| {
        let scope = if inventory_empty && verify_settings(Ordinary)? {
            Ordinary
        } else {
            verify_settings(Strict)?;
            Strict
        };
        Ok((scope, select_strict()?))
    }, |scope, targets| {
        if !verify_settings(scope)? {
            return Err("RecoveryRequired: WSL settings changed before unpatch admission".into());
        }
        effect(scope, targets)
    })
}

fn require_no_deployment_staging(product: &Path) -> Result<()> {
    let Some(product) = CheckedPath::observe_rollback_directory(product)? else { return Ok(()); };
    absent(&product.as_path().join(saved_deployment_pending_leaf()))
        .map_err(|_| "RecoveryRequired: saved deployment DATA staging is unconfirmed")?;
    let prefix: Vec<_> = OsStr::new(SAVED_DEPLOYMENT_STAGE_PREFIX).encode_wide().collect();
    for entry in fs::read_dir(NativeFsPath::from_path(product.as_path())?.as_path())
        .map_err(|error| io("saved deployment stage observation", error))? {
        let name = entry.map_err(|error| io("saved deployment stage entry", error))?.file_name();
        let units: Vec<_> = name.encode_wide().collect();
        if units.len() >= prefix.len() && ordinal(&units[..prefix.len()], &prefix)? {
            return Err("RecoveryRequired: saved deployment DATA stage is present".into());
        }
    }
    product.recheck()
}

fn require_legacy_unpatch_hook_absence(root: &CheckedPath) -> Result<()> {
    // Validate optional ancestors before a missing descendant can hide a
    // reparse point from the existing native hook receiver.
    for relative in ["resources", "resources/app", "resources/app/dist"] {
        CheckedPath::observe_rollback_directory(&root.as_path().join(relative))?;
    }
    require_unowned_desktop_hook_absence(root)
}

#[cfg(test)]
pub(crate) fn with_legacy_unpatch_admission<T>(local_root: &Path,
    select: impl FnOnce() -> Result<(Vec<PathBuf>, Vec<PathBuf>)>,
    effect: impl FnOnce(&[PathBuf]) -> Result<T>) -> Result<T> {
    with_legacy_unpatch_admission_scoped(local_root,
        |_| Ok((RollbackSettingsScope::Strict, select()?)), |_, targets| effect(targets))
}

fn with_legacy_unpatch_admission_scoped<T>(local_root: &Path,
    select: impl FnOnce(bool) -> Result<(RollbackSettingsScope, (Vec<PathBuf>, Vec<PathBuf>))>,
    effect: impl FnOnce(RollbackSettingsScope, &[PathBuf]) -> Result<T>) -> Result<T> {
    with_wsl_rollback_inventory_scope(local_root, |product| {
        let mut currents = Vec::new();
        let inventory = read_wsl_rollback_inventory_with_currents(product, |current| currents.push(current))?;
        if !inventory.active_slots.is_empty() {
            return Err("MaintenanceRequired: активные или незавершённые установки WSL препятствуют обычному снятию патча.".into());
        }
        require_no_deployment_staging(product)?;

        let (scope, (targets, observations)) = select(inventory.is_empty())?;
        let mut roots = Vec::new();
        let mut admitted_targets = Vec::new();
        for (write, path) in targets.into_iter().map(|path| (true, path))
            .chain(observations.into_iter().map(|path| (false, path))) {
            let locator = ordinary_legacy_directory_locator(&path)?;
            let Some(root) = CheckedPath::observe_rollback_directory(&locator)? else {
                if write {
                    if !inventory.is_empty() {
                        return Err("RecoveryRequired: принадлежность отсутствующей установки нельзя подтвердить при наличии состояния WSL.".into());
                    }
                    admitted_targets.push(path);
                }
                continue;
            };
            if write {
                for current in &currents {
                    let (same_locator, same_native) = legacy_guard::match_slot_directory(current, &root)?;
                    if same_locator || same_native {
                        return Err("MaintenanceRequired: выбранная установка принадлежит каноническому владельцу WSL.".into());
                    }
                }
                admitted_targets.push(root.as_path().to_owned());
            }
            if !roots.iter().any(|held: &CheckedPath| held.native_id() == root.native_id()) {
                require_legacy_unpatch_hook_absence(&root)?;
                roots.push(root);
            }
        }

        let saved = product.join(user_state_location::WINDOWS_WSL_DEPLOYMENT_DATA_LEAF);
        if !vacancy(&saved)? {
            // DATA is registration context, not evidence of an applied slot.
            // Require ordinary receiver qualification before crediting it.
            let mut desktop = None;
            for root in &roots {
                if let Some(anchor) = receive_desktop_anchor(root)? {
                    let bound = BoundInstallation::open(anchor.as_path())?;
                    if bound.native_root_id() != root.native_id() || bound.native_executable_id() != anchor.native_id() {
                        return Err("saved WSL DATA Desktop identity changed".into());
                    }
                    desktop = Some(bound);
                    break;
                }
            }
            let received = match desktop.as_ref() {
                Some(bound) => super::receive_saved_context(bound),
                None => super::receive_for_diagnostic(&diagnostic_inputs(product)?),
            }?;
            received.ok_or("saved WSL DATA changed during unpatch admission")?.revalidate()?;
        }
        for root in &roots { root.recheck()?; }
        effect(scope, &admitted_targets)
    })
}

fn read_wsl_rollback_inventory(product: &Path) -> Result<WslRollbackInventory> {
    read_wsl_rollback_inventory_with_currents(product, |_| {})
}

fn read_wsl_rollback_inventory_with_currents(product: &Path, mut retain: impl FnMut(ReceivedSlotCurrent))
    -> Result<WslRollbackInventory> {
    let mut inventory = WslRollbackInventory { has_state: false, active_slots: Vec::new() };
    let present = |path: &Path| -> Result<bool> {
        match fs::symlink_metadata(NativeFsPath::from_path(path)?.as_path()) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(io("WSL rollback state observation", error)),
        }
    };
    if !present(product)? { return Ok(inventory); }
    let product = CheckedPath::open(product, PathKind::Directory, PathPurpose::Review)?;
    inventory.has_state = present(&product.path.join(user_state_location::WINDOWS_WSL_DEPLOYMENT_DATA_LEAF))?;
    let namespace = product.path.join(INSTALLATIONS_NAMESPACE);
    if !present(&namespace)? { return Ok(inventory); }
    inventory.has_state = true;
    let namespace = CheckedPath::open(&namespace, PathKind::Directory, PathPurpose::Review)?;
    private(&namespace.file)?;
    for entry in fs::read_dir(NativeFsPath::from_path(&namespace.path)?.as_path()).map_err(|error| io("WSL rollback namespace", error))? {
        let entry = entry.map_err(|error| io("WSL rollback namespace entry", error))?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(id_valid) {
            return Err("RecoveryRequired: unknown WSL installation namespace entry".into());
        }
        let slot = CheckedPath::open(&namespace.path.join(name), PathKind::Directory, PathPurpose::Review)?;
        private(&slot.file)?;
        let _slot = Lease::try_acquire(&slot, "wsl_slot_v2")?
            .ok_or("RecoveryRequired: WSL rollback slot is busy")?;
        let received = receive_current_with_supersession(&slot)?;
        received.check_companion()?;
        let current = &received.current;
        if matches!(current.mode, Mode::Bootstrap | Mode::Pending | Mode::SettledApplied) {
            inventory.active_slots.push(WslRollbackSlot { slot_id: current.slot_id.clone(), root: current.binding.root.clone(), locator: current.locator.clone() });
        }
        retain(received);
    }
    inventory.active_slots.sort_unstable_by(|left, right| left.slot_id.cmp(&right.slot_id));
    Ok(inventory)
}
pub(crate) fn new_request_id() -> Result<String> { unique_id() }
pub(crate) fn validate_request_id(value: &str) -> Result<()> {
    if id_valid(value) { Ok(()) } else { Err("request ID must use the existing-owner 32-hex UUID encoding".into()) }
}
/// The legacy deactivation enumerator returns verbatim DOS paths. Convert
/// just the native-produced disk prefix before checking directory identities.
fn ordinary_legacy_directory_locator(path: &Path) -> Result<PathBuf> {
    let mut parts = path.components();
    if let Some(Component::Prefix(prefix)) = parts.next() {
        if let Prefix::VerbatimDisk(drive) = prefix.kind() {
            let mut ordinary = PathBuf::from(format!("{}:\\", char::from(drive)));
            if parts.next() != Some(Component::RootDir) { return Err("legacy directory has no root".into()); }
            for part in parts {
                let Component::Normal(part) = part else { return Err("legacy directory component is not ordinary".into()); };
                ordinary.push(part);
            }
            return Ok(ordinary);
        }
    }
    Ok(path.to_owned())
}

fn legacy_directory(path: &Path) -> Result<Option<CheckedPath>> {
    CheckedPath::directory_locator_if_present(ordinary_legacy_directory_locator(path)?.as_os_str())
}

pub(crate) fn receive_disjoint_legacy_root(path: &Path, blocked: &[CheckedPath])
    -> Result<Option<CheckedPath>> {
    let root = legacy_directory(path)?.ok_or("Legacy installation is unavailable before rollback")?;
    receive_disjoint_checked_legacy_root(root, blocked)
}

pub(crate) fn receive_disjoint_checked_legacy_root(root: CheckedPath, blocked: &[CheckedPath])
    -> Result<Option<CheckedPath>> {
    root.recheck()?;
    for hold in blocked {
        hold.recheck()?;
        if hold.contains(&root)? || root.contains(hold)? { return Ok(None); }
    }
    Ok(Some(root))
}

#[cfg(test)]
#[test]
#[ignore = "uses an explicit owned Windows fixture parent, no production installation"]
fn legacy_unpacked_desktop_scope_receives_orphan_marker_per_root() {
    let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT")
        .expect("explicit test fixture parent"));
    let fixture = parent.join(format!("legacy-desktop-probe-{}", unique_id().unwrap()));
    create_private_dir(&fixture).unwrap();
    let roots = ["legacy", "orphan"].map(|name| fixture.join(name));
    for (root, script) in [
        (&roots[0], b"const preExistingLegacyPatch = true;".as_slice()),
        (&roots[1], b"const agWslSource = \"foreign\";".as_slice()),
    ] {
        create_private_dir(root).unwrap();
        for leaf in ["resources", "resources/app", "resources/app/dist"] {
            create_private_dir(&root.join(leaf)).unwrap();
        }
        write_private(&root.join("resources/app/dist/languageServer.js"), script).unwrap();
    }
    let legacy = CheckedPath::open(&roots[0], PathKind::Directory, PathPurpose::Review).unwrap();
    let orphan = CheckedPath::open(&roots[1], PathKind::Directory, PathPurpose::Review).unwrap();
    require_unowned_desktop_hook_absence(&legacy).unwrap();
    assert!(require_unowned_desktop_hook_absence(&orphan).unwrap_err().contains("without matching canonical ownership"));
    let blocked = vec![orphan];
    assert!(receive_disjoint_legacy_root(&roots[0], &blocked).unwrap().is_some());
    assert!(receive_disjoint_legacy_root(&roots[1], &blocked).unwrap().is_none());
    assert!(receive_disjoint_legacy_root(&fixture, &blocked).unwrap().is_none());

    let archived = fixture.join("backup-only");
    create_private_dir(&archived).unwrap();
    create_private_dir(&archived.join("resources")).unwrap();
    let archive = fs::read(std::env::var_os("AG_ARCHIVE_INSTALL_FIXTURE")
        .expect("explicit read-only synthetic pristine archive")).unwrap();
    let orphan_backup = desktop_hook::prepare_archive(&archive).unwrap();
    write_private(&archived.join("resources/app.asar.bak"), &orphan_backup.bytes).unwrap();
    let archived = CheckedPath::open(&archived, PathKind::Directory, PathPurpose::Review).unwrap();
    assert!(require_unowned_desktop_hook_absence(&archived).unwrap_err().contains("without matching canonical ownership"));
}

/// Check the supported WSL hook member without applying a WSL maintenance
/// admission to a legacy Desktop, including an ordinary unpacked shadow.
pub(crate) fn require_unowned_desktop_hook_absence(root: &CheckedPath) -> Result<()> {
    receive_legacy_archive_sources(root).map(drop)
}

fn receive_legacy_archive_sources(root: &CheckedPath) -> Result<Vec<CheckedPath>> {
    root.recheck()?;
    let mut sources = Vec::new();
    for (relative, packed) in [("resources/app.asar", true), ("resources/app.asar.bak", true),
        ("resources/app/dist/languageServer.js", false)] {
        let path = root.path.join(relative);
        let Some(input) = legacy_file(&path, PathPurpose::ReplaceSource)? else { continue; };
        let bytes = input.read_snapshot()?;
        input.recheck()?;
        let observed = if packed { desktop_hook::require_no_unowned_wsl_hook(&bytes) }
            else { desktop_hook::require_no_unowned_wsl_script(&bytes) };
        observed.map_err(|error| format!("RecoveryRequired: {error}"))?;
        if packed { sources.push(input); }
    }
    root.recheck()?;
    Ok(sources)
}

fn legacy_file(path: &Path, purpose: PathPurpose) -> Result<Option<CheckedPath>> {
    match fs::symlink_metadata(NativeFsPath::from_path(path)?.as_path()) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io("Legacy deactivation file observation", error)),
        Ok(_) => CheckedPath::open(path, PathKind::File, purpose).map(Some),
    }
}

struct HeldLegacyBackup {
    file: File,
    source: SourceSnapshot,
    _ancestors: Vec<File>,
}
impl HeldLegacyBackup {
    fn receive(container: &CheckedPath, path: &Path) -> Result<Option<Self>> {
        let Some(pinned) = legacy_file(path, PathPurpose::ReplaceSource)? else { return Ok(None); };
        if !container.contains(&pinned)? {
            return Err("MaintenanceRequired: the legacy backup is outside its admitted root".into());
        }
        let mut file = OpenOptions::new().access_mode(0x8001_0000).share_mode(READ)
            .custom_flags(OPEN_REPARSE)
            .open(NativeFsPath::from_path(path)?.as_path())
            .map_err(|error| io("Legacy backup custody", error))?;
        if object_id(&file)? != pinned.native_id() {
            return Err("RecoveryRequired: legacy backup identity changed before custody".into());
        }
        let source = read_checked(&mut file, path)?;
        Ok(Some(Self { file, source, _ancestors: pinned._ancestors }))
    }

    fn dispose(self) -> Result<()> {
        use windows_sys::Win32::Storage::FileSystem::{FileDispositionInfo, FILE_DISPOSITION_INFO};
        let path = self.source.target.clone();
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        if unsafe { SetFileInformationByHandle(self.file.as_raw_handle(), FileDispositionInfo as u32,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(), std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32) } == 0 {
            return Err(io("Legacy backup disposition", std::io::Error::last_os_error()));
        }
        let Self { file, _ancestors, .. } = self;
        drop(file);
        let received = absent(&path).map_err(|error| format!("Legacy backup disposition unconfirmed: {error}"));
        drop(_ancestors);
        received
    }
}

/// Exact archive source for the unassociated legacy maintenance window.
/// The caller retains the existing namespace/root guard until disposition.
pub(crate) struct LegacyArchiveRestore {
    resources: Option<CheckedPath>,
    archive: Option<CheckedPath>,
    backup: Option<HeldLegacyBackup>,
    outcome: LegacyArchiveOutcome,
}

#[derive(PartialEq, Eq)]
enum LegacyArchiveOutcome { Prepared, NoEffect, CurrentHeld, Promoted }
impl LegacyArchiveRestore {
    pub(crate) fn receive(root: &CheckedPath) -> Result<Self> {
        root.recheck()?;
        let Some(resources) = legacy_directory(&root.path.join("resources"))? else {
            return Ok(Self { resources: None, archive: None, backup: None, outcome: LegacyArchiveOutcome::Prepared });
        };
        let archive = legacy_file(&resources.path.join("app.asar"), PathPurpose::Review)?;
        if let Some(archive) = &archive {
            desktop_hook::require_no_unowned_wsl_hook(&archive.read_snapshot()?)
                .map_err(|error| format!("RecoveryRequired: {error}"))?;
        }
        let backup_path = resources.path.join("app.asar.bak");
        let backup = HeldLegacyBackup::receive(&resources, &backup_path)?;
        if let Some(backup) = &backup {
            desktop_hook::require_no_unowned_wsl_hook(&backup.source.bytes)
                .map_err(|error| format!("RecoveryRequired: archive backup: {error}"))?;
        }
        if let Some(script) = legacy_file(&root.path.join("resources/app/dist/languageServer.js"), PathPurpose::Review)? {
            desktop_hook::require_no_unowned_wsl_script(&script.read_snapshot()?)
                .map_err(|error| format!("RecoveryRequired: unpacked app: {error}"))?;
        }
        Ok(Self { resources: Some(resources), archive, backup, outcome: LegacyArchiveOutcome::Prepared })
    }

    pub(crate) fn restore(&mut self, mixed: bool) -> Result<()> {
        if self.outcome != LegacyArchiveOutcome::Prepared {
            return Err("Legacy archive stage was already received".into());
        }
        let Some(resources) = &self.resources else {
            self.outcome = LegacyArchiveOutcome::NoEffect;
            return Ok(());
        };
        resources.recheck()?;
        let clear_shadow = || {
            if mixed {
                absent(&resources.path.join("app"))
                    .map_err(|_| "MaintenanceRequired: mixed WSL rollback cannot remove the extracted app tree".into())
            } else {
                crate::remove_legacy_archive_shadow(resources.as_path())
            }
        };
        if let Some(archive) = &self.archive {
            archive.recheck()?;
            clear_shadow()?;
            self.outcome = LegacyArchiveOutcome::CurrentHeld;
        } else if let Some(backup) = &self.backup {
            // Absence was part of the selected promotion. Check before
            // removing a shadow; the native no-replace rename checks again.
            absent(&resources.path.join("app.asar"))
                .map_err(|error| format!("RecoveryRequired: legacy archive destination changed: {error}"))?;
            clear_shadow()?;
            promote_held_legacy_archive_backup(&backup.file, &backup.source, resources)?;
            self.outcome = LegacyArchiveOutcome::Promoted;
        } else {
            self.outcome = LegacyArchiveOutcome::NoEffect;
        }
        Ok(())
    }

    pub(crate) fn dispose_backup(self) -> Result<()> {
        if self.outcome != LegacyArchiveOutcome::CurrentHeld { return Ok(()); }
        let archive = self.archive.as_ref().ok_or("Legacy backup disposition lacks its retained current archive")?;
        archive.recheck()?;
        match self.backup { Some(backup) => backup.dispose(), None => Ok(()) }
    }
}

#[cfg(test)]
#[test]
#[ignore = "explicit synthetic profile and product; no user settings access"]
fn confined_ide_settings_honours_custom_appdata_and_rejects_profile_escape() {
    let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT").expect("fixture parent"));
    let scope = parent.join(format!("ide-path-{}", unique_id().unwrap()));
    create_private_dir(&scope).unwrap();
    let install = scope.join("install");
    for relative in ["install", "install/resources", "install/resources/app", "custom-profile",
        "custom-profile/Renamed IDE", "custom-profile/Renamed IDE/User"] {
        create_private_dir(&scope.join(relative)).unwrap();
    }
    let product = install.join("resources/app/product.json");
    write_private(&product, br#"{"nameShort":"Renamed IDE"}"#).unwrap();
    let appdata = scope.join("custom-profile");
    let settings = appdata.join("Renamed IDE/User/settings.json");
    write_private(&settings, b"{}").unwrap();
    let root = CheckedPath::open(&install, PathKind::Directory, PathPurpose::Review).unwrap();
    assert!(receive_confined_legacy_ide_settings(&root, None).unwrap().is_none());
    let selected = receive_confined_legacy_ide_settings(&root, Some(appdata.as_os_str())).unwrap().unwrap();
    assert_eq!(selected.native_id(), CheckedPath::open(&settings, PathKind::File, PathPurpose::Review).unwrap().native_id());
    drop(selected);
    fs::write(&product, br#"{"nameShort":"../outside"}"#).unwrap();
    assert!(receive_confined_legacy_ide_settings(&root, Some(appdata.as_os_str()))
        .err().unwrap().contains("ordinary leaf"));
}

#[cfg(test)]
#[test]
#[ignore = "explicit owned archive fixture only; no production target"]
fn legacy_held_archive_backup_promotes_once_and_preserves_late_destination() {
    let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT").expect("fixture parent"));
    let scope = parent.join(format!("legacy-backup-{}", unique_id().unwrap()));
    create_private_dir(&scope).unwrap();
    let resources = scope.join("resources");
    create_private_dir(&resources).unwrap();
    let source_path = resources.join("app.asar.bak");
    let destination = resources.join("app.asar");
    let seed = fs::read(std::env::var_os("AG_ARCHIVE_INSTALL_FIXTURE").expect("synthetic archive")).unwrap();
    write_private(&source_path, &seed).unwrap();
    let expected = read_path(&source_path, READ | DELETE).unwrap();
    let expected_id = CheckedPath::open(&source_path, PathKind::File, PathPurpose::Review).unwrap().native_id();

    let root = CheckedPath::open(&scope, PathKind::Directory, PathPurpose::Review).unwrap();
    let legacy = admit_legacy_write(root.as_path()).unwrap();
    legacy.recheck().unwrap();
    let mut blocked = LegacyArchiveRestore::receive(&root).unwrap();
    write_private(&destination, b"foreign late destination").unwrap();
    assert!(blocked.restore(false).unwrap_err().contains("destination changed"));
    assert_eq!(fs::read(&source_path).unwrap(), seed);
    assert_eq!(fs::read(&destination).unwrap(), b"foreign late destination");
    drop(blocked);
    fs::remove_file(&destination).unwrap();

    let mut first = LegacyArchiveRestore::receive(&root).unwrap();
    fail_metadata_rename_readback_after(1);
    let error = first.restore(false).unwrap_err();
    assert!(error.contains("native result Some(true)"), "{error}");
    drop(first);
    assert!(!source_path.exists());
    let actual = read_path(&destination, READ | DELETE).unwrap();
    assert_eq!(actual.bytes, expected.bytes);
    assert_eq!(actual.identity, expected.identity);
    let mut retry = LegacyArchiveRestore::receive(&root).unwrap();
    retry.restore(false).unwrap();
    retry.dispose_backup().unwrap();
    assert!(destination.exists());
    assert!(!source_path.exists());
    assert_eq!(CheckedPath::open(&destination, PathKind::File, PathPurpose::Review).unwrap().native_id(), expected_id);

    write_private(&source_path, &seed).unwrap();
    LegacyArchiveRestore::receive(&root).unwrap().dispose_backup().unwrap();
    assert_eq!(fs::read(&source_path).unwrap(), seed);
    let mut both = LegacyArchiveRestore::receive(&root).unwrap();
    both.restore(false).unwrap();
    both.dispose_backup().unwrap();
    assert!(!source_path.exists());
    assert_eq!(CheckedPath::open(&destination, PathKind::File, PathPurpose::Review).unwrap().native_id(), expected_id);

    let empty = parent.join(format!("legacy-absent-{}", unique_id().unwrap()));
    create_private_dir(&empty).unwrap();
    let empty = CheckedPath::open(&empty, PathKind::Directory, PathPurpose::Review).unwrap();
    let mut absent = LegacyArchiveRestore::receive(&empty).unwrap();
    create_private_dir(&empty.path.join("resources")).unwrap();
    let late_backup = empty.path.join("resources/app.asar.bak");
    write_private(&late_backup, &seed).unwrap();
    absent.restore(false).unwrap();
    absent.dispose_backup().unwrap();
    assert_eq!(fs::read(&late_backup).unwrap(), seed);
    assert!(!empty.path.join("resources/app.asar").exists());
}

/// Keep the stock JS writer within its actual rooted legacy footprint.
pub(crate) fn pin_legacy_js_scope(root: &CheckedPath) -> Result<Vec<CheckedPath>> {
    let targets = crate::patch_ide::js_targets(root.as_path());
    let mut pins = Vec::new();
    for target in [&targets.ide_main, &targets.extension] {
        let Some(script) = legacy_file(target, PathPurpose::ReplaceSource)? else { continue; };
        if !root.contains(&script)? {
            return Err("MaintenanceRequired: legacy JavaScript lies outside its admitted root".into());
        }
        pins.push(script);
        if let Some(backup) = legacy_file(&crate::patch_ide::backup_path(target), PathPurpose::ReplaceSource)? {
            if !root.contains(&backup)? {
                return Err("MaintenanceRequired: legacy JavaScript backup lies outside its admitted root".into());
            }
            pins.push(backup);
        }
    }
    Ok(pins)
}

/// Hold the actual selected binaries and the blocked siblings' executable
/// operands during an unassociated legacy write. An external CLI can be a
/// legitimate legacy operand, so compare native identity before excluding it.
pub(crate) fn pin_disjoint_legacy_binaries(root: &CheckedPath, binaries: &[PathBuf], blocked: &[CheckedPath], mixed: bool)
    -> Result<(Vec<CheckedPath>, Vec<CheckedPath>)> {
    if (!mixed && blocked.is_empty()) || binaries.is_empty() { return Ok((Vec::new(), Vec::new())); }
    let mut protected = Vec::new();
    for root in blocked {
        root.recheck()?;
        for path in crate::patch_binary::binary_targets(root.as_path()) {
            protected.push(CheckedPath::open(&path, PathKind::File, PathPurpose::Review)?);
        }
    }
    let mut selected = Vec::new();
    for path in binaries {
        let candidate = CheckedPath::open(path, PathKind::File, PathPurpose::ReplaceSource)?;
        if mixed && !root.contains(&candidate)? {
            return Err("MaintenanceRequired: legacy executable outside a mixed-custody root needs separate admission".into());
        }
        if blocked.iter().map(|root| root.contains(&candidate)).collect::<Result<Vec<_>>>()?.contains(&true)
            || protected.iter().any(|file| file.native_id() == candidate.native_id()) {
            return Err("MaintenanceRequired: a legacy executable is shared with a Desktop awaiting WSL recovery".into());
        }
        selected.push(candidate);
    }
    Ok((selected, protected))
}

/// The old IDE can select shared AppData settings via product.json. When a
/// sibling is held, edit only the actual disjoint file through its own handle.
fn receive_confined_legacy_ide_settings(root: &CheckedPath, configured: Option<&OsStr>)
    -> Result<Option<CheckedPath>> {
    let Some(configured) = configured else { return Ok(None); };
    let Some(product) = legacy_file(&root.path.join("resources/app/product.json"), PathPurpose::Review)? else {
        return Ok(None);
    };
    if !root.contains(&product)? { return Err("MaintenanceRequired: IDE product metadata left its installation".into()); }
    let bytes = product.read_snapshot()?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "MaintenanceRequired: IDE product metadata encoding is unknown")?;
    let Some(name) = crate::endpoint::ide_profile_name(text) else { return Ok(None); };
    let name = OsStr::new(name);
    let mut components = Path::new(name).components();
    if !matches!(components.next(), Some(Component::Normal(leaf)) if leaf == name)
        || components.next().is_some() {
        return Err("MaintenanceRequired: IDE profile name is not an ordinary leaf".into());
    }
    let Some(appdata) = CheckedPath::directory_locator_if_present(configured)? else { return Ok(None); };
    let Some(profile) = legacy_directory(&appdata.path.join(name))? else { return Ok(None); };
    let Some(user) = legacy_directory(&profile.path.join("User"))? else { return Ok(None); };
    let Some(file) = legacy_file(&user.path.join("settings.json"), PathPurpose::Review)? else { return Ok(None); };
    if !appdata.contains(&profile)? || !profile.contains(&user)? || !user.contains(&file)? {
        return Err("MaintenanceRequired: IDE settings lie outside their admitted AppData profile".into());
    }
    Ok(Some(file))
}

pub(crate) fn remove_disjoint_legacy_ide_override(root: &CheckedPath, blocked: &[CheckedPath], mixed: bool) -> Result<()> {
    if !mixed && blocked.is_empty() { return crate::endpoint::remove_ide(root.as_path()); }
    root.recheck()?;
    let appdata = std::env::var_os("APPDATA");
    let Some(candidate) = receive_confined_legacy_ide_settings(root, appdata.as_deref())? else {
        return Ok(());
    };
    let bytes = candidate.read_snapshot()?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "MaintenanceRequired: IDE settings encoding is unknown")?;
    if !crate::endpoint::owned_ide_override_in(text)? { return Ok(()); }
    let mut protected = Vec::new();
    for held in blocked {
        held.recheck()?;
        if held.contains(&candidate)? {
            return Err("MaintenanceRequired: IDE endpoint lies in a Desktop awaiting WSL recovery".into());
        }
        if let Some(pin) = receive_confined_legacy_ide_settings(held, appdata.as_deref())? {
            if pin.native_id() == candidate.native_id() {
                return Err("MaintenanceRequired: IDE endpoint is shared with a Desktop awaiting WSL recovery".into());
            }
            protected.push(pin);
        }
    }
    let CheckedPath { file, _ancestors, path, object, .. } = candidate;
    drop(file);
    let mut writer = OpenOptions::new().read(true).write(true).share_mode(READ)
        .custom_flags(OPEN_REPARSE).open(NativeFsPath::from_path(&path)?.as_path())
        .map_err(|error| io("Scoped IDE settings admission", error))?;
    identity(&writer)?;
    if object_id(&writer)? != object {
        return Err("MaintenanceRequired: IDE endpoint identity changed before its writer".into());
    }
    let result = crate::endpoint::remove_ide_override_in(&mut writer);
    drop(protected);
    drop(_ancestors);
    result
}

pub(crate) fn require_legacy_archive_backup_absence(root: &CheckedPath) -> Result<()> {
    root.recheck()?;
    absent(&root.path.join("resources/app.asar.bak"))
        .map_err(|_| "MaintenanceRequired: legacy app.asar backup cannot be replayed under WSL custody".into())
}

pub(crate) fn require_reverted_desktop_for_native_rollback(bound: &BoundInstallation,
    expected: &ApplyCurrentObservation) -> Result<()> {
    let authority = Authority::open_for_apply(bound, false, Some(expected))?;
    require_reverted_desktop_held(bound, &authority.slot, &authority.current)
}

fn require_reverted_desktop_held(bound: &BoundInstallation, slot: &CheckedPath, current: &Current) -> Result<()> {
    if !matches!(current.mode, Mode::SettledUnchanged | Mode::SettledReverted) {
        return Err("MaintenanceRequired: canonical WSL archive rollback must settle first".into());
    }
    shadow_clear(bound.archive.as_path())?;
    require_legacy_archive_backup_absence(&bound.root)?;
    if vendor_deactivation_settled(slot, current)? {
        checked_vendor_deactivation_binding(bound)?;
        return Ok(());
    }
    if desktop_hook::inspect_archive(bound.bytes()).map_err(|error| error.to_string())?.hook_status
        != desktop_hook::HookStatus::Prepared {
        return Err("MaintenanceRequired: restored Desktop archive is not the recognized original".into());
    }
    Ok(())
}

pub(crate) fn require_legacy_native_only(root: &CheckedPath) -> Result<()> {
    absent(&root.path.join("resources/app"))
        .map_err(|_| "MaintenanceRequired: the canonical Desktop no longer has its checked archive-only layout")?;
    require_legacy_archive_backup_absence(root)
}

pub(crate) fn same_windows_path(a: &Path, b: &Path) -> Result<bool> {
    ordinal(&a.as_os_str().encode_wide().collect::<Vec<_>>(),
        &b.as_os_str().encode_wide().collect::<Vec<_>>())
}

/// Current-user product Settings writer, separate from installation/run roles.
/// The native lease is owned and released by this same GUI main thread.
pub(crate) struct SettingsWriterLease {
    _lease: Lease,
    _known: CheckedPath,
}
pub(crate) fn admit_settings_writer() -> Result<SettingsWriterLease> {
    #[cfg(test)]
    let base = state_base()?;
    #[cfg(not(test))]
    let base = known_folder()?;
    let known = CheckedPath::open(&base, PathKind::Directory, PathPurpose::Review)?;
    let lease = Lease::acquire(&known, "product_settings_v1")?;
    Ok(SettingsWriterLease { _lease: lease, _known: known })
}

#[cfg(test)]
fn with_settings_writer_test_base<T>(base: &CheckedPath, run: impl FnOnce() -> T) -> Result<T> {
    struct RestoreTestBase(Option<PathBuf>);
    impl Drop for RestoreTestBase {
        fn drop(&mut self) {
            TEST_BASE.with(|slot| {
                slot.replace(self.0.take());
            });
        }
    }

    base.recheck()?;
    let _restore = RestoreTestBase(TEST_BASE.with(|slot| {
        slot.replace(Some(base.as_path().to_owned()))
    }));
    Ok(run())
}

/// Pure external namespace policy, shared by every Windows consumer.
#[derive(Clone, Debug)]
pub(crate) struct WindowsLocalPath(PathBuf);
impl WindowsLocalPath {
    /// A directory locator may carry a terminal directory separator. Decode
    /// that notation losslessly before applying the unchanged local-path
    /// grammar; interior components and file locators are never normalized.
    pub(crate) fn parse_directory_locator(value: &OsStr) -> Result<Self> {
        let mut units: Vec<_> = value.encode_wide().collect();
        while units.len() > 3 && units.last().is_some_and(|unit| *unit == 92 || *unit == 47) {
            units.pop();
        }
        Self::parse(OsString::from_wide(&units).as_os_str())
    }
    pub(crate) fn parse(value: &OsStr) -> Result<Self> {
        let p = Path::new(value);
        let units: Vec<_> = value.encode_wide().collect();
        if !p.is_absolute()
            || !matches!(p.components().next(), Some(Component::Prefix(x)) if matches!(x.kind(), Prefix::Disk(_)))
            || units
                .iter()
                .any(|c| *c < 32 || [34, 60, 62, 124, 63, 42].contains(c))
        {
            return Err("absolute ordinary local disk path required".into());
        }
        // Path::components normalizes interior '.'; inspect the original spelling too.
        for part in units
            .get(3..)
            .ok_or("missing disk root")?
            .split(|c| *c == 92 || *c == 47)
            .filter(|_| units.len() > 3)
        {
            if part.is_empty()
                || part == [46]
                || part == [46, 46]
                || part.contains(&58)
                || part.last().is_some_and(|c| *c == 32 || *c == 46)
            {
                return Err("empty/dot/stream/trailing alias component rejected".into());
            }
            let stem = part.split(|c| *c == 46).next().unwrap();
            let text = String::from_utf16_lossy(stem).to_ascii_uppercase();
            if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&text.as_str())
                || (["COM", "LPT"].iter().any(|p| {
                    text.strip_prefix(p).is_some_and(|n| {
                        ["1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³"].contains(&n)
                    })
                }))
            {
                return Err("reserved device component rejected".into());
            }
        }
        Ok(Self(p.into()))
    }
    pub(crate) fn as_path(&self) -> &Path {
        &self.0
    }
}
#[derive(Clone, Debug)]
pub(crate) struct WindowsExecutablePath(WindowsLocalPath);
impl WindowsExecutablePath {
    pub(crate) fn parse(value: &OsStr) -> Result<Self> {
        let p = WindowsLocalPath::parse(value)?;
        if !p
            .0
            .extension()
            .is_some_and(|v| v.eq_ignore_ascii_case("exe"))
        {
            return Err("Windows .exe required".into());
        }
        Ok(Self(p))
    }
    pub(crate) fn as_path(&self) -> &Path {
        self.0.as_path()
    }
}
#[derive(Clone, Copy)]
pub(crate) enum PathKind {
    File,
    Directory,
}
#[derive(Clone, Copy)]
pub(crate) enum PathPurpose {
    Source,
    Executable,
    Review,
    ReplaceSource,
    ExternalLegacyInput,
}
pub(crate) struct CheckedPath {
    pub(super) file: File,
    _ancestors: Vec<File>,
    path: PathBuf,
    object: ObjectId,
    locator: Vec<u16>,
    purpose: PathPurpose,
}
impl CheckedPath {
    pub(crate) fn directory_locator_if_present(value: &OsStr) -> Result<Option<Self>> {
        let path = WindowsLocalPath::parse_directory_locator(value)?;
        match fs::symlink_metadata(NativeFsPath::from_path(path.as_path())?.as_path()) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(io("directory locator observation", error)),
            Ok(_) => Self::open(path.as_path(), PathKind::Directory, PathPurpose::Source).map(Some),
        }
    }
    pub(crate) fn open(path: &Path, kind: PathKind, purpose: PathPurpose) -> Result<Self> {
        Self::open_guarded(path, kind, purpose).map_err(CheckedPathOpenError::into_message)
    }

    pub(crate) fn observe_rollback_directory(path: &Path) -> Result<Option<Self>> {
        match Self::open_guarded(path, PathKind::Directory, PathPurpose::Source) {
            Ok(directory) => Ok(Some(directory)),
            Err(error) => error.into_directory_observation(),
        }
    }

    fn open_guarded(path: &Path, kind: PathKind, purpose: PathPurpose) -> Result<Self, CheckedPathOpenError> {
        let directory_path;
        let path = if matches!(kind, PathKind::Directory) {
            directory_path = WindowsLocalPath::parse_directory_locator(path.as_os_str())?;
            directory_path.as_path()
        } else { path };
        validate_path(path)?;
        let ancestors = checked_parents(path)?;
        let directory = matches!(kind, PathKind::Directory);
        let share = if directory {
            READ | WRITE
        } else if matches!(purpose, PathPurpose::ReplaceSource) {
            READ | DELETE
        } else {
            READ
        };
        let opened = OpenOptions::new()
            .read(true)
            .share_mode(share)
            .custom_flags(OPEN_REPARSE | if directory { BACKUP_SEMANTICS } else { 0 })
            .open(NativeFsPath::from_path(path)?.as_path());
        let file = match opened {
            Ok(file) => file,
            Err(error) => return Err(CheckedPathOpenError::lookup(path, ancestors, "open checked path", error)),
        };
        let info = information(&file)?;
        if info.attributes & REPARSE != 0 || (info.attributes & DIRECTORY != 0) != directory {
            return Err(String::from("reparse/type conflict").into());
        }
        if directory {
            case_insensitive(&file)?;
        } else if matches!(purpose, PathPurpose::Executable) {
            executable_identity(&file)?;
        } else {
            identity(&file)?;
        }
        let object = object_id(&file)?;
        let long = long_path(path)?;
        let reopened = OpenOptions::new()
            .read(true)
            .share_mode(share)
            .custom_flags(OPEN_REPARSE | if directory { BACKUP_SEMANTICS } else { 0 })
            .open(NativeFsPath::from_path(&long)?.as_path())
            .map_err(|e| io("open expanded path", e))?;
        if object_id(&reopened)? != object {
            return Err(String::from("expanded path identity conflict").into());
        }
        let locator = final_path(&file)?;
        Ok(Self {
            file,
            _ancestors: ancestors,
            path: long,
            object,
            locator,
            purpose,
        })
    }
    pub(crate) fn as_path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn native_id(&self) -> ObjectId {
        self.object.clone()
    }
    pub(super) fn native_locator(&self) -> &[u16] {
        &self.locator
    }
    pub(crate) fn security_digest(&self) -> Result<String> {
        Ok(hash(&security(self.file.as_raw_handle(), 1 | 4)?))
    }
    pub(crate) fn read_checked_snapshot(&self) -> Result<SourceSnapshot> {
        let mut file = self
            .file
            .try_clone()
            .map_err(|e| io("clone readonly input", e))?;
        read_checked_purpose(&mut file, &self.path, self.purpose)
    }
    pub(crate) fn read_snapshot(&self) -> Result<Vec<u8>> {
        Ok(self.read_checked_snapshot()?.bytes)
    }
    pub(crate) fn read(&mut self) -> Result<Vec<u8>> {
        Ok(read_checked_purpose(&mut self.file, &self.path, self.purpose)?.bytes)
    }
    pub(crate) fn recheck(&self) -> Result<()> {
        let kind = if information(&self.file)?.attributes & DIRECTORY != 0 {
            PathKind::Directory
        } else {
            PathKind::File
        };
        let fresh = Self::open(&self.path, kind, self.purpose)?;
        if fresh.object != self.object || !ordinal(&fresh.locator, &self.locator)? {
            return Err("checked path binding changed".into());
        }
        Ok(())
    }
    pub(crate) fn contains(&self, other: &CheckedPath) -> Result<bool> {
        if self.object == other.object {
            return Ok(true);
        }
        for handle in &other._ancestors {
            if object_id(handle)? == self.object {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Release the leaf handle's deletion deny while keeping the checked
    /// ancestors pinned through the caller's synchronous effect.
    pub(crate) fn with_removable_leaf<T>(self, effect: impl FnOnce(&Path) -> T) -> T {
        drop(self.file);
        effect(&self.path)
    }
}
/// A not-yet-existing leaf is bound to its held real parent, never a guessed
/// file ID. Naming comparison is used only after native containment is proved.
#[derive(PartialEq, Eq)]
enum ProspectiveRelation {
    Outside,
    SameEntry,
    Descendant,
}
struct ProspectiveEntry {
    parent: CheckedPath,
    leaf: OsString,
}
impl ProspectiveEntry {
    fn open(path: &Path) -> Result<Self> {
        validate_path(path)?;
        absent(path)?;
        Self::bind(path)
    }

    fn bind(path: &Path) -> Result<Self> {
        validate_path(path)?;
        Ok(Self {
            parent: CheckedPath::open(
                path.parent().ok_or("prospective parent missing")?,
                PathKind::Directory,
                PathPurpose::Review,
            )?,
            leaf: path.file_name().ok_or("prospective leaf missing")?.into(),
        })
    }
    fn relation_to_reserved_directory(&self, reserved: &Path) -> Result<ProspectiveRelation> {
        let mut cursor = reserved.to_path_buf();
        let mut missing = Vec::<Vec<u16>>::new();
        let anchor = loop {
            match fs::symlink_metadata(NativeFsPath::from_path(&cursor)?.as_path()) {
                Ok(_) => {
                    break CheckedPath::open(&cursor, PathKind::Directory, PathPurpose::Review)?
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(
                        cursor
                            .file_name()
                            .ok_or("reserved location has no existing parent")?
                            .encode_wide()
                            .collect(),
                    );
                    cursor = cursor.parent().ok_or("reserved parent absent")?.into();
                }
                Err(e) => return Err(io("reserved directory observation", e)),
            }
        };
        if !anchor.contains(&self.parent)? {
            return Ok(ProspectiveRelation::Outside);
        }
        if missing.is_empty() {
            return Ok(ProspectiveRelation::Descendant);
        }
        fn parts(value: &[u16]) -> Vec<&[u16]> {
            value
                .split(|c| *c == 92)
                .filter(|p| !p.is_empty())
                .collect()
        }
        let base = parts(&anchor.locator);
        let parent = parts(&self.parent.locator);
        if parent.len() < base.len() {
            return Err("native prospective ancestry conflict".into());
        }
        for (a, b) in base.iter().zip(&parent) {
            if !ordinal(a, b)? {
                return Err("native prospective locator conflict".into());
            }
        }
        let mut relative = parent[base.len()..]
            .iter()
            .map(|p| p.to_vec())
            .collect::<Vec<_>>();
        relative.push(self.leaf.encode_wide().collect());
        missing.reverse();
        if relative.len() < missing.len() {
            return Ok(ProspectiveRelation::Outside);
        }
        for (a, b) in missing.iter().zip(&relative) {
            if !ordinal(a, b)? {
                return Ok(ProspectiveRelation::Outside);
            }
        }
        Ok(if relative.len() == missing.len() {
            ProspectiveRelation::SameEntry
        } else {
            ProspectiveRelation::Descendant
        })
    }
}
pub(crate) struct PreparedDeploymentOutput {
    entry: ProspectiveEntry,
}
pub(crate) struct BoundInstallation {
    executable: WindowsExecutablePath,
    exe: CheckedPath,
    parent: CheckedPath,
    root: CheckedPath,
    resources: CheckedPath,
    archive: CheckedPath,
    bytes: Vec<u8>,
    executable_digest: String,
    ancestor_context: Option<AncestorAccessContext>,
}

/// Checked input for Windows layout receiving. A missing member is the only
/// successful absence result. The held review handle denies writing or deleting
/// the archive, and its identity is received again before returning a result.
#[cfg(windows)]
pub(crate) fn read_asar_entry_checked(
    app_asar: &Path,
    rel_path: &str,
) -> Result<Option<Vec<u8>>, String> {
    use crate::windows_coordinator::windows_installation::{CheckedPath, PathKind, PathPurpose};

    let held = CheckedPath::open(app_asar, PathKind::File, PathPurpose::Review)
        .map_err(|e| format!("ASAR open checked input: {e}"))?;
    let mut file = File::open(held.as_path()).map_err(|e| format!("ASAR open: {e}"))?;
    let result = read_checked_member(&mut file, rel_path);
    let received = held.recheck().map_err(|e| format!("ASAR input changed: {e}"));
    match (result, received) {
        (Ok(member), Ok(())) => Ok(member),
        (Err(error), Err(readback)) => Err(format!("{error}; {readback}")),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
    }
}

#[cfg(windows)]
fn read_header_sizes(file: &mut File) -> std::io::Result<(u32, u32)> {
    let mut header_size_bytes = [0u8; 16];
    file.read_exact(&mut header_size_bytes)?;
    let header_size = u32::from_le_bytes([
        header_size_bytes[4],
        header_size_bytes[5],
        header_size_bytes[6],
        header_size_bytes[7],
    ]);
    let header_string_size = u32::from_le_bytes([
        header_size_bytes[12],
        header_size_bytes[13],
        header_size_bytes[14],
        header_size_bytes[15],
    ]);
    Ok((header_size, header_string_size))
}

#[cfg(windows)]
fn read_checked_member(file: &mut File, rel_path: &str) -> Result<Option<Vec<u8>>, String> {
    let (header_size, json_size) = read_header_sizes(file).map_err(|e| format!("ASAR header read: {e}"))?;
    let file_size = file.metadata().map_err(|e| format!("ASAR metadata: {e}"))?.len();
    let data_start = u64::from(header_size) + 8;
    if 16 + u64::from(json_size) > data_start || data_start > file_size {
        return Err("ASAR header extent is outside the file".into());
    }
    let read = |file: &mut File, size: u64, part: &str| -> Result<Vec<u8>, String> {
        let size = usize::try_from(size).map_err(|_| format!("ASAR {part} size overflow"))?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(|e| format!("ASAR {part} allocation: {e}"))?;
        bytes.resize(size, 0);
        file.read_exact(&mut bytes).map_err(|e| format!("ASAR {part} read: {e}"))?;
        Ok(bytes)
    };
    let bytes = read(file, u64::from(json_size), "JSON")?;
    let json = std::str::from_utf8(&bytes).map_err(|_| "ASAR header is not UTF-8")?;
    let tree: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("ASAR header JSON: {e}"))?;
    let mut node = &tree;
    for part in rel_path.split('/') {
        let files = node.get("files").and_then(serde_json::Value::as_object)
            .ok_or("ASAR member parent is malformed")?;
        let Some(found) = files.get(part) else { return Ok(None) };
        node = found;
    }
    if node.get("files").is_some() || node.get("unpacked").and_then(serde_json::Value::as_bool) == Some(true) {
        return Err("ASAR member payload is a directory or unpacked".into());
    }
    let size = node.get("size").and_then(serde_json::Value::as_u64).ok_or("ASAR member size is malformed")?;
    let offset = node.get("offset").and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse::<u64>().ok()).ok_or("ASAR member offset is malformed")?;
    let start = data_start.checked_add(offset).ok_or("ASAR member offset overflow")?;
    let end = start.checked_add(size).ok_or("ASAR member extent overflow")?;
    if end > file_size {
        return Err("ASAR member extent is outside the file".into());
    }
    file.seek(SeekFrom::Start(start)).map_err(|e| format!("ASAR member seek: {e}"))?;
    read(file, size, "member").map(Some)
}


#[cfg(test)]
#[test]
fn checked_asar_distinguishes_missing_from_invalid() {
    let root = std::env::temp_dir().join(format!("ag_checked_asar_{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let archive = root.join("fixture.asar");
    let make_archive = |header: &[u8]| {
        let mut bytes = vec![0; 16];
        let length = u32::try_from(header.len()).unwrap();
        bytes[4..8].copy_from_slice(&(length + 8).to_le_bytes());
        bytes[12..16].copy_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(header);
        bytes.extend_from_slice(b"old");
        fs::write(&archive, bytes).unwrap();
    };
    make_archive(br#"{"files":{"old.js":{"size":3,"offset":"0"}}}"#);
    assert_eq!(read_asar_entry_checked(&archive, "old.js").unwrap().as_deref(), Some(&b"old"[..]));
    assert_eq!(read_asar_entry_checked(&archive, "absent.js").unwrap(), None);
    assert!(read_asar_entry_checked(&archive, "old.js/child").is_err());
    assert!(read_asar_entry_checked(&root.join("absent.asar"), "old.js").is_err());
    make_archive(br#"{"files":{"old.js":{"size":4,"offset":"0"}}}"#);
    assert!(read_asar_entry_checked(&archive, "old.js").unwrap_err().contains("extent"));
    fs::write(&archive, b"short").unwrap();
    assert!(read_asar_entry_checked(&archive, "old.js").unwrap_err().contains("header read"));
    fs::remove_file(&archive).unwrap();
    fs::remove_dir(&root).unwrap();
}


pub(crate) fn receive_desktop_anchor(root: &CheckedPath) -> Result<Option<CheckedPath>> {
    let layout = crate::receive_installation_layout(root.as_path())?;
    if layout.kind != crate::InstallationKind::Desktop { return Ok(None); }
    let anchor = CheckedPath::open(&layout.anchor, PathKind::File, PathPurpose::ReplaceSource)?;
    root.recheck()?;
    anchor.recheck()?;
    Ok(Some(anchor))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Binding {
    parent: ObjectId,
    root: ObjectId,
    resources: ObjectId,
    executable: ObjectId,
    archive: ObjectId,
    executable_digest: String,
    archive_digest: String,
    archive_metadata: FileIdentity,
}
impl Binding {
    fn contains_member(&self, id: &ObjectId) -> bool {
        &self.executable == id || &self.archive == id
    }
}
impl BoundInstallation {
    fn pin_vendor_login_archive(&self, host: &CheckedPath) -> Result<(bool, CheckedPath)> {
        let archive = CheckedPath::open(self.archive.as_path(), PathKind::File, PathPurpose::Review)?;
        if archive.native_id() != self.archive.native_id() || archive.read_snapshot()? != self.bytes {
            return Err("CurrentChanged: WSL vendor login archive differs from the observed producer".into());
        }
        host.recheck()?;
        let host_path = host.as_path().to_str().ok_or("runtime host encoding")?;
        let inspection = desktop_hook::inspect_gui_archive(self.bytes(), host_path)
            .map_err(|error| error.to_string())?;
        Ok((inspection.vendor_login_environment, archive))
    }

    pub(crate) fn open(executable: &Path) -> Result<Self> {
        let parsed = WindowsExecutablePath::parse(executable.as_os_str())?;
        let mut exe = CheckedPath::open(parsed.as_path(), PathKind::File, PathPurpose::Executable)?;
        let executable = WindowsExecutablePath::parse(exe.as_path().as_os_str())?;
        let root = CheckedPath::open(
            exe.as_path().parent().ok_or("installation root")?,
            PathKind::Directory,
            PathPurpose::Source,
        )?;
        let parent = CheckedPath::open(
            root.as_path().parent().ok_or("installation parent")?,
            PathKind::Directory,
            PathPurpose::Source,
        )?;
        let resources = CheckedPath::open(
            &root.path.join("resources"),
            PathKind::Directory,
            PathPurpose::Source,
        )?;
        shadow_clear(&resources.path.join("app.asar"))?;
        let mut archive = CheckedPath::open(
            &resources.path.join("app.asar"),
            PathKind::File,
            PathPurpose::ReplaceSource,
        )?;
        let bytes = archive.read()?;
        let executable_digest = hash(&exe.read()?);
        Ok(Self {
            executable,
            exe,
            parent,
            root,
            resources,
            archive,
            bytes,
            executable_digest,
            ancestor_context: None,
        })
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(crate) fn executable_digest(&self) -> &str {
        &self.executable_digest
    }
    pub(crate) fn executable(&self) -> &WindowsExecutablePath {
        &self.executable
    }
    pub(crate) fn native_root_id(&self) -> ObjectId { self.root.native_id() }
    pub(crate) fn native_executable_id(&self) -> ObjectId { self.exe.native_id() }
    pub(crate) fn require_desktop_anchor(&self) -> Result<()> {
        let anchor = receive_desktop_anchor(&self.root)?.ok_or("selected installation is not Desktop")?;
        self.exe.recheck()?;
        if anchor.native_id() != self.exe.native_id() {
            return Err("selected executable differs from Desktop anchor".into());
        }
        Ok(())
    }
    pub(crate) fn resources(&self) -> &Path {
        &self.resources.path
    }
    pub(crate) fn recheck_archive(&mut self) -> Result<()> {
        if self.archive.read()? != self.bytes {
            return Err("MaintenanceRequired: selected archive changed".into());
        }
        shadow_clear(&self.archive.path)
    }
    fn binding(&self) -> Result<Binding> {
        Ok(Binding {
            parent: self.parent.object.clone(),
            root: self.root.object.clone(),
            resources: self.resources.object.clone(),
            executable: self.exe.object.clone(),
            archive: self.archive.object.clone(),
            executable_digest: self.executable_digest.clone(),
            archive_digest: hash(&self.bytes),
            archive_metadata: identity(&self.archive.file)?,
        })
    }
    fn outside(&self, path: &CheckedPath) -> Result<()> {
        if self.root.contains(path)? {
            Err("state/review/workspace is inside installation/updater tree".into())
        } else {
            Ok(())
        }
    }
    pub(crate) fn attach_ancestor_context(&mut self, context: AncestorAccessContext) -> Result<()> {
        context.revalidate()?;
        self.ancestor_context = Some(context);
        Ok(())
    }
    pub(crate) fn revalidate_context(&self) -> Result<()> {
        if let Some(c) = &self.ancestor_context {
            c.revalidate()?;
        }
        Ok(())
    }
    fn check_state_parent(&self, file: &File) -> Result<()> {
        if let Some(c) = &self.ancestor_context {
            if c.applies(file)? {
                return state_parent_context(file, c);
            }
        }
        state_parent(file)
    }
    fn check_ancestor(&self, file: &File) -> Result<()> {
        if let Some(c) = &self.ancestor_context {
            if c.applies(file)? {
                return c.check(file, true);
            }
        }
        ancestor_integrity(file)
    }
    pub(crate) fn ancestor_inputs(&self) -> Result<AncestorInputs> {
        let known = CheckedPath::open(&state_base()?, PathKind::Directory, PathPurpose::Review)?;
        self.outside(&known)?;
        let mut files = Vec::new();
        for p in [&known, &self.parent, &self.root, &self.resources] {
            for f in p._ancestors.iter().chain(std::iter::once(&p.file)) {
                files.push(
                    f.try_clone()
                        .map_err(|e| io("retain context ancestor", e))?,
                );
            }
        }
        let product = known.path.join(user_state_location::WINDOWS_STATE_LEAF);
        let namespace = product.join(INSTALLATIONS_NAMESPACE);
        for path in [&product, &namespace] {
            match fs::symlink_metadata(NativeFsPath::from_path(path)?.as_path()) {
                Ok(_) => {
                    let p = CheckedPath::open(path, PathKind::Directory, PathPurpose::Review)?;
                    self.outside(&p)?;
                    for f in p._ancestors.iter().chain(std::iter::once(&p.file)) {
                        files.push(
                            f.try_clone()
                                .map_err(|e| io("retain context state parent", e))?,
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io("context parent observation", e)),
            }
        }
        Ok(AncestorInputs::new(files))
    }
    #[cfg(test)]
    pub(crate) fn receive_state_parents_readonly(&self) -> Result<()> {
        namespace_paths(self).map(|_| ())
    }
    pub(crate) fn validate_deployment_output(
        &self,
        output: &Path,
    ) -> Result<PreparedDeploymentOutput> {
        let entry = ProspectiveEntry::open(output)?;
        self.outside(&entry.parent)?;
        let product = state_base()?.join(user_state_location::WINDOWS_STATE_LEAF);
        let namespace = product.join(INSTALLATIONS_NAMESPACE);
        if entry.relation_to_reserved_directory(&product)? == ProspectiveRelation::SameEntry {
            return Err("deployment DATA collides with reserved product root".into());
        }
        if entry.relation_to_reserved_directory(&namespace)? != ProspectiveRelation::Outside {
            return Err("deployment DATA collides with reserved installation namespace".into());
        }
        Ok(PreparedDeploymentOutput { entry })
    }

    fn require_saved_deployment_parent(&self, entry: &ProspectiveEntry) -> Result<()> {
        let context = self.ancestor_context.as_ref().ok_or("qualified DATA parent context missing")?;
        context.revalidate()?;
        entry.parent.recheck()?;
        if !same_windows_path(&saved_deployment_data_path()?, &entry.parent.path.join(&entry.leaf))? {
            return Err("saved DATA destination changed".into());
        }
        if !context.applies(&entry.parent.file)? {
            return Err("saved DATA parent is outside the held deployment context".into());
        }
        self.check_state_parent(&entry.parent.file)
    }

    #[cfg(test)]
    fn publish_saved_deployment_output(&self, plan: PreparedDeploymentOutput, bytes: &[u8],
        cancelled: &AtomicBool, qualify_snapshot: impl Fn(&[u8]) -> Result<()>) -> Result<ObjectId, MetadataFailure> {
        let stage = unique_id().and_then(|id| saved_deployment_stage_leaf(&id))
            .map_err(|error| MetadataFailure::unacquired("deployment-output-stage-name", error))?;
        self.publish_saved_deployment_stage(&plan.entry, &stage, bytes, cancelled, qualify_snapshot, |_| Ok(()))
    }

    fn publish_saved_deployment_stage(&self, entry: &ProspectiveEntry, stage: &OsStr, bytes: &[u8],
        cancelled: &AtomicBool, qualify_snapshot: impl Fn(&[u8]) -> Result<()>,
        observe: impl Fn(SavedDeploymentEvent<'_>) -> Result<()>) -> Result<ObjectId, MetadataFailure> {
        let destination = entry.parent.path.join(&entry.leaf);
        let check_cancelled = || if cancelled.load(Ordering::SeqCst) {
            Err("Cancelled: saved deployment DATA collection".into())
        } else { Ok(()) };
        let result = publish_immutable_receipt(&entry.parent, stage, &entry.leaf, bytes, ImmutableReceiptChecks {
            kind: "deployment-data",
            preflight: || {
                self.require_saved_deployment_parent(entry)?;
                self.require_desktop_anchor()?;
                check_cancelled()?;
                absent(&destination)
            },
            after_create: |id: &ObjectId| observe(SavedDeploymentEvent::StageCreated(id)),
            before_rename: |snapshot: &SourceSnapshot| {
                qualify_snapshot(snapshot.bytes())?;
                self.require_saved_deployment_parent(entry)?;
                self.require_desktop_anchor()?;
                observe(SavedDeploymentEvent::StageQualified(snapshot.bytes()))?;
                self.require_saved_deployment_parent(entry)?;
                self.require_desktop_anchor()?;
                check_cancelled()
            },
            after_rename: |snapshot: &SourceSnapshot| {
                self.require_saved_deployment_parent(entry)?;
                qualify_snapshot(snapshot.bytes())?;
                self.require_saved_deployment_parent(entry)?;
                check_cancelled()
            },
        });
        result.map_err(|mut failure| {
            let published = failure.evidence["stageRenameResult"].as_bool() == Some(true);
            let settlement = if published {
                let received = receive_published_receipt(&mut failure, &entry.parent, &entry.leaf, bytes,
                    || self.require_saved_deployment_parent(entry), |snapshot| {
                        self.require_desktop_anchor()?;
                        qualify_snapshot(snapshot.bytes())?;
                        self.require_saved_deployment_parent(entry)
                    });
                match received {
                    Ok(receipt) => serde_json::json!({"result":"canonical-received","receipt":receipt}),
                    Err(error) => serde_json::json!({"result":"held","duty":"canonical-receiving","cause":error}),
                }
            } else if failure.live.is_empty() {
                serde_json::json!({"result":"no-live-stage"})
            } else {
                match settle_unpublished_receipt_stage(&mut failure, &entry.parent, stage) {
                    Ok(receipt) => serde_json::json!({"result":"stage-disposition-received","receipt":receipt}),
                    Err(error) => serde_json::json!({"result":"held","duty":"stage-disposition","cause":error}),
                }
            };
            failure.evidence["sameProcessSettlement"] = settlement;
            failure
        })
    }

    pub(crate) fn admit_saved_deployment_operation(&self) -> Result<SavedDeploymentOperation<'_>> {
        let entry = ProspectiveEntry::bind(&saved_deployment_data_path()?)?;
        self.require_saved_deployment_parent(&entry)?;
        self.outside(&entry.parent)?;
        let known = CheckedPath::open(&state_base()?, PathKind::Directory, PathPurpose::Review)?;
        if !known.contains(&entry.parent)? {
            return Err("saved DATA parent is outside the held state namespace".into());
        }
        let lease = Lease::acquire(&known, "wsl_namespace_v2")?;
        known.recheck()?;
        self.require_saved_deployment_parent(&entry)?;
        Ok(SavedDeploymentOperation { bound: self, entry, known, _lease: lease })
    }
}

pub(crate) enum SavedDeploymentEvent<'a> {
    StageCreated(&'a ObjectId),
    StageQualified(&'a [u8]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SavedDeploymentName {
    Vacant,
    Unbound,
    MatchesRecorded,
}

pub(crate) struct SavedDeploymentOperation<'a> {
    bound: &'a BoundInstallation,
    entry: ProspectiveEntry,
    known: CheckedPath,
    _lease: Lease,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RegistrationRenewalError {
    Cancelled,
    CancelledWithCleanupPending { stage_error: Option<String>, backup_error: Option<String> },
    Failed(String),
    PreparationFailedWithCleanupPending { prepare_error: String, stage_error: Option<String>, backup_error: Option<String> },
    NewDataStillPresent { receive_error: String, restore_error: String, backup: RetainedRegistrationBackup },
    Unconfirmed(String),
}

impl From<String> for RegistrationRenewalError {
    fn from(error: String) -> Self { Self::Failed(error) }
}

impl RegistrationRenewalError {
    fn preparation_failed(prepare_error: String, stage_error: Option<String>, backup_error: Option<String>) -> Self {
        if stage_error.is_none() && backup_error.is_none() {
            Self::Failed(prepare_error)
        } else {
            Self::PreparationFailedWithCleanupPending { prepare_error, stage_error, backup_error }
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RetainedRegistrationBackup(ObjectId);

impl std::fmt::Debug for RetainedRegistrationBackup {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RetainedRegistrationBackup")
    }
}

#[cfg(test)]
impl RetainedRegistrationBackup {
    pub(crate) fn synthetic() -> Self { Self(ObjectId { volume: 0, file: [0; 16] }) }
}

pub(crate) struct SavedPendingRetirement {
    pub(crate) pending_name_vacant: Option<bool>,
    pub(crate) no_effect_names_vacant: Option<bool>,
}

const SAVED_DEPLOYMENT_STAGE_PREFIX: &str = ".deployment-data-stage-";

fn saved_deployment_stage_leaf(id: &str) -> Result<OsString> {
    if !id_valid(id) { return Err("invalid saved DATA operation ID".into()); }
    Ok(OsString::from(format!("{SAVED_DEPLOYMENT_STAGE_PREFIX}{id}")))
}

fn saved_deployment_pending_leaf() -> OsString {
    let mut leaf = OsString::from(user_state_location::WINDOWS_WSL_DEPLOYMENT_DATA_LEAF);
    leaf.push(".pending");
    leaf
}

impl SavedDeploymentOperation<'_> {
    pub(crate) fn parent_id(&self) -> ObjectId { self.entry.parent.native_id() }

    pub(crate) fn revalidate(&self) -> Result<()> {
        self.known.recheck()?;
        self.bound.require_saved_deployment_parent(&self.entry)?;
        self.bound.require_desktop_anchor()
    }

    fn pending_path(&self) -> PathBuf {
        self.entry.parent.path.join(saved_deployment_pending_leaf())
    }

    pub(crate) fn read_pending(&self) -> Result<Option<Vec<u8>>> {
        self.revalidate()?;
        let path = self.pending_path();
        if vacancy(&path)? { return Ok(None); }
        let bytes = read_private(&path)?;
        self.revalidate()?;
        Ok(Some(bytes))
    }

    pub(crate) fn create_pending(&self) -> Result<SavedDeploymentPending, MetadataFailure> {
        self.revalidate().map_err(|error| MetadataFailure::unacquired("saved DATA pending admission", error))?;
        let path = self.pending_path();
        create_private_captured_file(&path, None).map(SavedDeploymentPending).map_err(|mut failure| {
            if !failure.live.is_empty() {
                let settled = settle_unpublished_pending_capture(&mut failure, &self.entry.parent, &path);
                failure.evidence["sameProcessSettlement"] = match settled {
                    Ok(receipt) => serde_json::json!({"result":"pending-disposition-received","receipt":receipt}),
                    Err(error) => serde_json::json!({"result":"held","duty":"pending-disposition","cause":error}),
                };
            }
            failure
        })
    }

    pub(crate) fn retire_pending(&self, pending: SavedDeploymentPending, published: &ObjectId, digest: &str) -> Result<SavedPendingRetirement> {
        self.revalidate()?;
        if pending.0.path != self.pending_path() {
            return Err("saved DATA pending creator binding differs".into());
        }
        let path = self.entry.parent.path.join(&self.entry.leaf);
        let data = CheckedPath::open(&path, PathKind::File, PathPurpose::Review)?;
        private(&data.file)?;
        if data.native_id() != *published || data.read_checked_snapshot()?.digest() != digest {
            return Err("published DATA identity or bytes changed before pending retirement".into());
        }
        pending.0.retire_verified_authored(|| {
            self.revalidate()?;
            data.recheck()?;
            private(&data.file)
        })?;
        Ok(SavedPendingRetirement { pending_name_vacant: vacancy(&self.pending_path()).ok(), no_effect_names_vacant: None })
    }

    pub(crate) fn retire_unpublished_pending(&self, pending: SavedDeploymentPending, operation: &str,
        failure: &MetadataFailure) -> Result<Option<SavedPendingRetirement>> {
        let evidence = &failure.evidence;
        let stage_settled = evidence["created"].as_bool() == Some(false)
            || evidence["emptyObjectDispositionReceived"].as_bool() == Some(true)
            || evidence["disposition"]["settled"]["result"].as_str() == Some("delete-pending received; owner handle closes on removal")
            || evidence["sameProcessSettlement"]["result"].as_str() == Some("stage-disposition-received");
        if evidence["stageRenameResult"].as_bool() == Some(true) || !failure.live.is_empty() || !stage_settled {
            return Ok(None);
        }
        let stage = self.entry.parent.path.join(saved_deployment_stage_leaf(operation)?);
        let data = self.entry.parent.path.join(&self.entry.leaf);
        if pending.0.path != self.pending_path() {
            return Err("saved DATA pending creator binding differs".into());
        }
        pending.0.retire_verified_authored(|| {
            self.revalidate()?;
            absent(&stage)?;
            absent(&data)
        })?;
        Ok(Some(SavedPendingRetirement {
            pending_name_vacant: vacancy(&self.pending_path()).ok(),
            no_effect_names_vacant: vacancy(&stage).and_then(|stage_vacant| vacancy(&data).map(|data_vacant| stage_vacant && data_vacant)).ok(),
        }))
    }

    fn observe_name(&self, path: &Path, recorded: Option<&ObjectId>, digest: Option<&str>) -> Result<SavedDeploymentName> {
        self.revalidate()?;
        if vacancy(path)? { return Ok(SavedDeploymentName::Vacant); }
        let Some(recorded) = recorded else { return Ok(SavedDeploymentName::Unbound); };
        let actual = CheckedPath::open(path, PathKind::File, PathPurpose::Review)?;
        if actual.native_id() != *recorded { return Ok(SavedDeploymentName::Unbound); }
        private(&actual.file)?;
        if let Some(digest) = digest {
            if actual.read_checked_snapshot()?.digest() != digest { return Ok(SavedDeploymentName::Unbound); }
        }
        actual.recheck()?;
        self.revalidate()?;
        Ok(SavedDeploymentName::MatchesRecorded)
    }

    pub(crate) fn observe_stage(&self, operation: &str, recorded: Option<&ObjectId>, digest: Option<&str>) -> Result<SavedDeploymentName> {
        let name = self.entry.parent.path.join(saved_deployment_stage_leaf(operation)?);
        self.observe_name(&name, recorded, digest)
    }

    pub(crate) fn observe_data(&self, recorded: Option<&ObjectId>, digest: Option<&str>) -> Result<SavedDeploymentName> {
        self.observe_name(&self.entry.parent.path.join(&self.entry.leaf), recorded, digest)
    }

    pub(super) fn renew_registration(&self, data: CheckedPath, expected: &ApplyCurrentObservation,
        bytes: &[u8], cancel: &AtomicBool, receive: impl FnOnce() -> Result<()>)
        -> std::result::Result<(), RegistrationRenewalError> {
        if !matches!(expected, ApplyCurrentObservation::Settled { .. }) {
            return Err(RegistrationRenewalError::Failed("saved DATA renewal requires an exact applied Current".into()));
        }
        // The operation holds the namespace. The same-thread namespace check
        // in Authority is zero-wait and returns the held exact slot lease.
        let mut authority = Authority::open_for_apply(self.bound, false, Some(expected))?;
        if authority.current.mode != Mode::SettledApplied {
            return Err(RegistrationRenewalError::Failed("saved DATA renewal requires an exact applied Current".into()));
        }
        authority.current.runtime_deployment.received()?;
        authority.admit_maintenance_gate()?;
        self.replace_registration_data(data, bytes, cancel, receive)
    }

    fn replace_registration_data(&self, data: CheckedPath, bytes: &[u8], cancel: &AtomicBool,
        receive: impl FnOnce() -> Result<()>) -> std::result::Result<(), RegistrationRenewalError> {
        use RegistrationRenewalError::{Cancelled, CancelledWithCleanupPending, Failed, NewDataStillPresent, Unconfirmed};

        if cancel.load(Ordering::SeqCst) { return Err(Cancelled); }
        self.revalidate()?;
        require_no_deployment_staging(self.entry.parent.as_path())?;
        let target = self.entry.parent.path.join(&self.entry.leaf);
        require_explicit_rollback_data_pin(&data)?;
        private(&data.file)?;
        let old = data.read_checked_snapshot()?;
        let current = CheckedPath::open(&target, PathKind::File, PathPurpose::ReplaceSource)?;
        if current.native_id() != data.native_id() || !same_snapshot(&current.read_checked_snapshot()?, &old) {
            return Err(Failed("CurrentChanged: saved DATA differs before registration renewal".into()));
        }
        drop(data); // The original Review handle denies the native replacement's delete access.

        let work = self.registration_replacement_paths()?;
        let parent = &self.entry.parent;
        let (backup_id, backup_snapshot) = prepare_saved_registration_file(parent, &work.original_backup, old.bytes(), None)
            .map_err(|error| RegistrationRenewalError::preparation_failed(error.cause, None, error.cleanup_error))?;
        let retire_backup = || retire_prepared_registration_file(parent, &backup_id, &backup_snapshot).err();
        let (staged_id, staged) = prepare_saved_registration_file(parent, &work.staged, bytes, Some(&old.identity))
            .map_err(|error| RegistrationRenewalError::preparation_failed(error.cause, error.cleanup_error, retire_backup()))?;
        let retire_prepared = || (retire_prepared_registration_file(parent, &staged_id, &staged).err(), retire_backup());
        let preflight = (|| -> Result<CheckedPath> {
            let backup = CheckedPath::open(&work.original_backup, PathKind::File, PathPurpose::Review)?;
            private(&backup.file)?;
            if backup.native_id() != backup_id || !same_snapshot(&backup.read_checked_snapshot()?, &backup_snapshot) {
                return Err("saved DATA backup differs before native replacement".into());
            }
            self.revalidate()?;
            self.bound.archive.recheck()?;
            current.recheck()?;
            if !same_snapshot(&current.read_checked_snapshot()?, &old) {
                return Err("CurrentChanged: saved DATA differs before native replacement".into());
            }
            absent(&work.displaced_backup)?;
            Ok(backup)
        })();
        let backup = match preflight {
            Ok(backup) => backup,
            Err(cause) => {
                let (stage_error, backup_error) = retire_prepared();
                return Err(RegistrationRenewalError::preparation_failed(cause, stage_error, backup_error));
            }
        };
        #[cfg(test)]
        if let Some(action) = TEST_REGISTRATION_BEFORE_REPLACE.with(|value| value.borrow_mut().take()) {
            action(&work, cancel);
        }
        if cancel.load(Ordering::SeqCst) {
            drop(backup);
            let (stage_error, backup_error) = retire_prepared();
            return if stage_error.is_none() && backup_error.is_none() { Err(Cancelled) }
                else { Err(CancelledWithCleanupPending { stage_error, backup_error }) };
        }

        let mut called = None;
        let result = replace_native_file(&target, &work.staged, &work.displaced_backup, &mut called)
            .and_then(|()| restore_replacement_security(&target, &staged, &staged_id,
                &current.native_id(), &old, &work.displaced_backup, &old.identity.security_descriptor,
                &mut || self.entry.parent.recheck()))
            .and_then(|()| {
                let published = CheckedPath::open(&target, PathKind::File, PathPurpose::Review)?;
                if published.native_id() != staged_id || published.read_snapshot()? != bytes {
                    return Err("renewed saved DATA readback differs".into());
                }
                receive()
            });
        if let Err(receive_error) = result {
            let original_id = current.native_id();
            drop(current);
            return match self.restore_registration_data(&target, &backup, &old, &original_id, &staged_id, bytes) {
                Ok(()) => Err(Failed(format!("{receive_error}; previous saved DATA received and private backup retained"))),
                Err(restore_error) => match self.receive_remaining_registration(&target, &staged_id, bytes,
                    &backup, &backup_snapshot) {
                    Ok(backup) => Err(NewDataStillPresent { receive_error, restore_error, backup }),
                    Err(readback_error) => Err(Unconfirmed(format!("RecoveryRequired: {receive_error}; previous saved DATA restoration unconfirmed: {restore_error}; final readback: {readback_error}"))),
                },
            };
        }
        Ok(())
    }

    fn receive_remaining_registration(&self, target: &Path, staged_id: &ObjectId, proposed: &[u8],
        backup: &CheckedPath, backup_snapshot: &SourceSnapshot) -> Result<RetainedRegistrationBackup> {
        self.entry.parent.recheck()?;
        let current = CheckedPath::open(target, PathKind::File, PathPurpose::Review)?;
        private(&current.file)?;
        if &current.native_id() != staged_id || current.read_snapshot()? != proposed {
            return Err("saved DATA readback does not match the prepared registration".into());
        }
        backup.recheck()?;
        private(&backup.file)?;
        if !same_snapshot(&backup.read_checked_snapshot()?, backup_snapshot) {
            return Err("retained registration backup differs from its received snapshot".into());
        }
        current.recheck()?;
        self.entry.parent.recheck()?;
        Ok(RetainedRegistrationBackup(backup.native_id()))
    }

    fn registration_replacement_paths(&self) -> Result<InstallPaths> {
        let prefix = format!(".deployment-registration-{}", new_request_id()?);
        let parent = &self.entry.parent.path;
        Ok(InstallPaths {
            staged: parent.join(format!("{prefix}.staged")),
            original_backup: parent.join(format!("{prefix}.backup")),
            displaced_backup: parent.join(format!("{prefix}.displaced")),
        })
    }

    fn restore_registration_data(&self, target: &Path, backup: &CheckedPath, old: &SourceSnapshot,
        original_id: &ObjectId, staged_id: &ObjectId, proposed: &[u8]) -> Result<()> {
        // Receiving and restoring the original bytes do not depend on the new provider.
        self.entry.parent.recheck()?;
        let read_backup = || -> Result<Vec<u8>> {
            backup.recheck()?;
            let retained = backup.read_snapshot()?;
            if retained != old.bytes() { return Err("saved DATA backup bytes differ".into()); }
            Ok(retained)
        };
        let confirm = |attempt: Result<()>, retained: &[u8]| match read_deployment_data(target) {
            Ok(actual) if actual == retained => Ok(()),
            Ok(_) => attempt.and(Err("restored saved DATA readback differs".into())),
            Err(error) => Err(match attempt {
                Ok(()) => format!("restored saved DATA readback failed: {error}"),
                Err(cause) => format!("{cause}; restored saved DATA readback failed: {error}"),
            }),
        };
        let mut occupied_restore = None;
        if !vacancy(target)? {
            let current = CheckedPath::open(target, PathKind::File, PathPurpose::ReplaceSource)?;
            let actual = current.read_snapshot()?;
            if &current.native_id() == original_id && actual == old.bytes() {
                return private(&current.file);
            }
            if &current.native_id() != staged_id || actual != proposed {
                return Err("actual saved DATA differs from the prior and prepared registrations".into());
            }
            let retained = read_backup()?;
            let work = self.registration_replacement_paths()?;
            create_replacement_file(&work.staged, &retained, &old.identity)?;
            absent(&work.displaced_backup)?;
            let result = replace_native_file(target, &work.staged, &work.displaced_backup, &mut None);
            if !vacancy(target)? {
                return confirm(result, &retained);
            }
            occupied_restore = result.err();
        }

        let retained = read_backup()?;
        let stage = saved_deployment_stage_leaf(&new_request_id()?)?;
        let result = publish_immutable_receipt(&self.entry.parent, &stage, &self.entry.leaf, &retained,
            ImmutableReceiptChecks {
                kind: "saved-data-registration-restore",
                preflight: || absent(target),
                after_create: |_: &ObjectId| Ok(()),
                before_rename: |_: &SourceSnapshot| Ok(()),
                after_rename: |_: &SourceSnapshot| Ok(()),
            });
        confirm(result.map(drop).map_err(|error| error.cause), &retained).map_err(|error| match occupied_restore {
            Some(cause) => format!("{cause}; vacant saved DATA restoration: {error}"),
            None => error,
        })
    }

    pub(crate) fn publish(&self, operation: &str, bytes: &[u8], cancelled: &AtomicBool,
        qualify: impl Fn(&[u8]) -> Result<()>, observe: impl Fn(SavedDeploymentEvent<'_>) -> Result<()>)
        -> Result<ObjectId, MetadataFailure> {
        self.revalidate().map_err(|error| MetadataFailure::unacquired("saved DATA publication admission", error))?;
        let stage = saved_deployment_stage_leaf(operation)
            .map_err(|error| MetadataFailure::unacquired("saved DATA stage name", error))?;
        self.bound.publish_saved_deployment_stage(&self.entry, &stage, bytes, cancelled, qualify, observe)
    }
}

pub(crate) struct SavedDeploymentPending(PrivateCapturedFile);

impl SavedDeploymentPending {
    pub(crate) fn append(&mut self, frame: &[u8]) -> Result<()> {
        self.0.write_authored(frame)?;
        self.0.receive_authored().map(drop)
    }
}

pub(crate) fn write_deployment_output(plan: PreparedDeploymentOutput, bytes: &[u8]) -> Result<()> {
    plan.entry.parent.recheck()?;
    write_private(&plan.entry.parent.path.join(&plan.entry.leaf), bytes)
}
pub(crate) fn write_deployment_data(path: &Path, bytes: &[u8]) -> Result<()> {
    write_private(path, bytes)
}
pub(crate) fn read_deployment_data(path: &Path) -> Result<Vec<u8>> {
    read_private(path)
}

pub(super) fn require_missing_rollback_provider(path: &WindowsExecutablePath) -> Result<()> {
    match CheckedPath::observe_review_file(path.as_path()) {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err("UnsupportedActorContext: saved provider is still present".into()),
        Err(_) => Err("UnsupportedActorContext: saved provider absence could not be confirmed".into()),
    }
}

pub(crate) fn deployment_output_vacant(path: &Path) -> Result<bool> {
    vacancy(path)
}
/// One saved DATA location for all compositions. This performs no enrollment,
/// directory creation or actor qualification; the DATA receiver owns the latter.
pub(crate) fn saved_deployment_data_path() -> Result<PathBuf> {
    let known = CheckedPath::open(&state_base()?, PathKind::Directory, PathPurpose::Review)?;
    let product = known.path.join(user_state_location::WINDOWS_STATE_LEAF);
    match fs::symlink_metadata(NativeFsPath::from_path(&product)?.as_path()) {
        Ok(_) => {
            let parent = CheckedPath::open(&product, PathKind::Directory, PathPurpose::Review)?;
            Ok(parent
                .path
                .join(user_state_location::WINDOWS_WSL_DEPLOYMENT_DATA_LEAF))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(product.join(user_state_location::WINDOWS_WSL_DEPLOYMENT_DATA_LEAF))
        }
        Err(e) => Err(io("saved deployment DATA parent observation", e)),
    }
}
#[cfg(test)]
pub(crate) fn rollback_fixture_directory(parent: &Path) -> Result<PathBuf> {
    let parent = CheckedPath::open(parent, PathKind::Directory, PathPurpose::Review)?;
    let child = parent.as_path().join(format!("rollback-check-{}", unique_id()?));
    absent(&child)?;
    create_private_dir(&child)?;
    let child = CheckedPath::open(&child, PathKind::Directory, PathPurpose::Review)?;
    if !parent.contains(&child)? {
        return Err("rollback fixture directory is outside its checked parent".into());
    }
    Ok(child.path)
}

#[cfg(test)]
pub(crate) fn context_fixture_directory(parent: &Path) -> Result<PathBuf> {
    let p = CheckedPath::open(parent, PathKind::Directory, PathPurpose::Review)?;
    ancestor_integrity(&p.file)?;
    for f in &p._ancestors {
        ancestor_integrity(f)?;
    }
    let path = p.path.join(format!("context-check-{}", unique_id()?));
    create_private_dir(&path)?;
    Ok(path)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReviewManifest {
    schema: u32,
    operation: String,
    distro: String,
    version: String,
    desktop_sha256: String,
    preimage_sha256: String,
    candidate_sha256: String,
    preimage: String,
    candidate: String,
    input_hook_status: String,
    installed_mutation: bool,
}
pub(crate) struct ReviewedArchive {
    path: CheckedPath,
    _pins: Vec<CheckedPath>,
    preimage: Vec<u8>,
    candidate: desktop_hook::PreparedArchive,
    manifest_digest: String,
}
const LEGACY_FILES: [&str; 5] = [
    "manifest.json",
    "app.asar.preimage",
    "app.asar.candidate",
    "apply-intent.json",
    "apply-failure.json",
];
#[derive(Clone)]
pub(crate) struct ExpectedLegacyAttempt {
    digests: [String; 5],
}
impl ExpectedLegacyAttempt {
    pub(crate) fn from_hex(values: [&str; 5]) -> Result<Self> {
        let mut digests = Vec::new();
        for value in values {
            let bytes = hex::decode(value).map_err(|_| "malformed expected legacy SHA-256")?;
            if bytes.len() != 32 {
                return Err("expected legacy SHA-256 must contain exactly 32 bytes".into());
            }
            digests.push(hex::encode(bytes));
        }
        Ok(Self {
            digests: digests
                .try_into()
                .map_err(|_| "expected five legacy pins")?,
        })
    }
}
/// External evidence only. It cannot be passed to prepare_apply.
pub(crate) struct LegacyInput {
    directory: CheckedPath,
    directory_security: String,
    pins: Vec<CheckedPath>,
    identities: Vec<FileIdentity>,
    files: Vec<(String, Vec<u8>)>,
    expected: ExpectedLegacyAttempt,
}
impl LegacyInput {
    fn recheck(&self) -> Result<()> {
        self.directory.recheck()?;
        if self.directory.security_digest()? != self.directory_security {
            return Err("legacy input directory protection changed during receiving".into());
        }
        for (i, pin) in self.pins.iter().enumerate() {
            let fresh = CheckedPath::open(
                pin.as_path(),
                PathKind::File,
                PathPurpose::ExternalLegacyInput,
            )?;
            if fresh.object != pin.object || identity(&fresh.file)? != self.identities[i] {
                return Err("legacy original native identity/metadata changed".into());
            }
            let bytes = fresh.read_snapshot()?;
            if bytes != self.files[i].1 || hash(&bytes) != self.expected.digests[i] {
                return Err("legacy original bytes differ from caller-selected attempt".into());
            }
        }
        Ok(())
    }
}
pub(crate) fn receive_legacy_input(
    bound: &BoundInstallation,
    review: &Path,
    distro: &str,
    expected: &ExpectedLegacyAttempt,
) -> Result<LegacyInput> {
    let directory = CheckedPath::open(
        review,
        PathKind::Directory,
        PathPurpose::ExternalLegacyInput,
    )?;
    bound.outside(&directory)?;
    let directory_security = directory.security_digest()?;
    let mut pins = Vec::new();
    let mut identities = Vec::new();
    let mut files = Vec::new();
    for (i, name) in LEGACY_FILES.iter().enumerate() {
        let pin = CheckedPath::open(
            &directory.path.join(name),
            PathKind::File,
            PathPurpose::ExternalLegacyInput,
        )
        .map_err(|e| format!("legacy original {name}: {e}"))?;
        let before = identity(&pin.file)?;
        let bytes = pin.read_snapshot()?;
        if hash(&bytes) != expected.digests[i] || identity(&pin.file)? != before {
            return Err(format!(
                "legacy selected-attempt digest/native snapshot mismatch: {name}"
            ));
        }
        identities.push(before);
        files.push((name.to_string(), bytes));
        pins.push(pin);
    }
    validate_review_bytes(
        &bound.executable_digest,
        distro,
        &files[0].1,
        &files[1].1,
        &files[2].1,
    )?;
    let input = LegacyInput {
        directory,
        directory_security,
        pins,
        identities,
        files,
        expected: expected.clone(),
    };
    input.recheck()?;
    Ok(input)
}
fn validate_review_bytes(
    executable_digest: &str,
    distro: &str,
    manifest: &[u8],
    preimage: &[u8],
    candidate: &[u8],
) -> Result<desktop_hook::PreparedArchive> {
    let m: ReviewManifest =
        serde_json::from_slice(manifest).map_err(|e| format!("invalid review manifest: {e}"))?;
    let prepared = desktop_hook::prepare_archive(preimage).map_err(|e| e.to_string())?;
    if m.schema != 1
        || m.operation != "review-only"
        || m.installed_mutation
        || m.distro != distro
        || m.desktop_sha256 != executable_digest
        || m.preimage != "app.asar.preimage"
        || m.candidate != "app.asar.candidate"
        || m.preimage_sha256 != hash(preimage)
        || m.candidate_sha256 != hash(candidate)
        || m.input_hook_status != "Prepared"
        || prepared.version != m.version
        || prepared.bytes != candidate
        || prepared.hook_status != desktop_hook::HookStatus::Prepared
    {
        return Err("review binding/transform conflict".into());
    }
    Ok(prepared)
}
pub(crate) fn receive_review(
    bound: &BoundInstallation,
    review: &Path,
    distro: &str,
) -> Result<ReviewedArchive> {
    let path = CheckedPath::open(review, PathKind::Directory, PathPurpose::Review)?;
    bound.outside(&path)?;
    existing_private(&path.file)?;
    let mut pins = Vec::new();
    let mut bytes = Vec::new();
    for name in ["manifest.json", "app.asar.preimage", "app.asar.candidate"] {
        let mut p = CheckedPath::open(&path.path.join(name), PathKind::File, PathPurpose::Review)?;
        existing_private(&p.file)?;
        bytes.push(p.read()?);
        pins.push(p);
    }
    let prepared = validate_review_bytes(
        &bound.executable_digest,
        distro,
        &bytes[0],
        &bytes[1],
        &bytes[2],
    )?;
    Ok(ReviewedArchive {
        path,
        _pins: pins,
        preimage: bytes[1].clone(),
        candidate: prepared,
        manifest_digest: hash(&bytes[0]),
    })
}
pub(crate) fn stage_review(bound: &BoundInstallation, review: &Path, distro: &str) -> Result<()> {
    validate_path(review)?;
    absent(review)?;
    let parent = CheckedPath::open(
        review.parent().ok_or("review parent")?,
        PathKind::Directory,
        PathPurpose::Review,
    )?;
    bound.outside(&parent)?;
    let prepared = desktop_hook::prepare_archive(&bound.bytes).map_err(|e| e.to_string())?;
    create_private_dir(review)?;
    let result = (|| {
        let output = CheckedPath::open(review, PathKind::Directory, PathPurpose::Review)?;
        private(&output.file)?;
        bound.outside(&output)?;
        write_private(&output.path.join("app.asar.preimage"), &bound.bytes)?;
        write_private(&output.path.join("app.asar.candidate"), &prepared.bytes)?;
        let manifest = serde_json::json!({"schema":1,"operation":"review-only","distro":distro,"version":prepared.version,"desktopSha256":bound.executable_digest,"preimageSha256":prepared.pre_digest,"candidateSha256":prepared.post_digest,"preimage":"app.asar.preimage","candidate":"app.asar.candidate","inputHookStatus":format!("{:?}",prepared.hook_status),"installedMutation":false});
        write_private(&output.path.join("manifest.json"), &json(&manifest)?)?;
        receive_review(bound, review, distro)?;
        Ok(())
    })();
    result.map_err(|e: String| format!("{e}; retained partial/full review {}", review.display()))
}

struct NativeLayout {
    paths: InstallPaths,
    workspace: CheckedPath,
    resources: ObjectId,
    archive: ObjectId,
}
impl NativeLayout {
    fn verify(&self, target: &Path) -> Result<()> {
        self.workspace.recheck()?;
        for path in [
            &self.paths.staged,
            &self.paths.original_backup,
            &self.paths.displaced_backup,
        ] {
            absent(path)?;
        }
        let parent = CheckedPath::open(
            target.parent().ok_or("target parent")?,
            PathKind::Directory,
            PathPurpose::Source,
        )?;
        if CheckedPath::open(target, PathKind::File, PathPurpose::ReplaceSource)?.object
            != self.archive
        {
            return Err("prepared target native object changed".into());
        }
        if parent.object != self.resources || parent.object.volume != self.workspace.object.volume {
            return Err("native prepared layout binding/volume conflict".into());
        }
        Ok(())
    }
    #[cfg(test)]
    fn for_test(target: &Path, paths: InstallPaths) -> Result<Self> {
        let workspace = CheckedPath::open(
            paths.staged.parent().ok_or("test workspace")?,
            PathKind::Directory,
            PathPurpose::Review,
        )?;
        let resources = CheckedPath::open(
            target.parent().ok_or("target parent")?,
            PathKind::Directory,
            PathPurpose::Source,
        )?
        .object;
        let archive = CheckedPath::open(target, PathKind::File, PathPurpose::ReplaceSource)?.object;
        Ok(Self {
            paths,
            workspace,
            resources,
            archive,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EvidenceRef {
    path: String,
    digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DurableTaggedCurrent {
    reference: EvidenceRef,
    native_id: ObjectId,
}
struct HeldTaggedCurrent {
    evidence: DurableTaggedCurrent,
    pin: TaggedCurrentPin,
    slot_id: ObjectId,
    slot_locator: Vec<u16>,
    published_successor: Option<(String, [u8; 32])>,
}
impl std::fmt::Debug for HeldTaggedCurrent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("HeldTaggedCurrent").finish_non_exhaustive()
    }
}
enum TaggedCurrentPin {
    Review(CheckedPath),
    Resynced(ResyncedCurrentHistory),
}
#[derive(Debug, Default)]
pub(super) struct TaggedPublicationCustody {
    receipt: Option<MetadataFailure>,
    history: Option<HeldTaggedCurrent>,
    history_received: bool,
    prepared_completion: Option<RecoveryCompletion>,
}
impl TaggedPublicationCustody {
    pub(super) fn is_held(&self) -> bool {
        self.receipt.is_some() || self.history.is_some() || self.prepared_completion.is_some()
    }

    fn receive_history(&mut self, current: &ExplicitRollbackReadback) {
        self.history_received = release_confirmed_history(&mut self.history, current);
    }

    fn prepare_completion(
        &mut self,
        next: &Current,
        message: &'static str,
        archive: Option<crate::wsl_api::WslRecoveryArchive>,
        gateway: Option<crate::wsl_api::WslRecoveryGateway>,
    ) -> Result<()> {
        if !matches!(next.mode, Mode::SettledApplied | Mode::SettledReverted) {
            return Err("scoped rollback completion requires its settled successor".into());
        }
        self.prepared_completion = Some(RecoveryCompletion {
            message, slot_id: next.slot_id.clone(), current_sha256: Sha256::digest(json(next)?).into(),
            explicit_archive: archive, explicit_gateway: gateway,
        });
        Ok(())
    }

    fn receive_completion(&mut self, current: &ExplicitRollbackReadback) -> Option<RecoveryCompletion> {
        if self.prepared_completion.as_ref().is_some_and(|completion| completion.is_confirmed_by(current)) {
            self.receive_history(current);
            if self.history_received {
                return self.prepared_completion.take();
            }
        }
        None
    }
}
impl HeldTaggedCurrent {
    fn bind(slot: &CheckedPath, evidence: DurableTaggedCurrent, pin: TaggedCurrentPin) -> Self {
        Self { evidence, pin, slot_id: slot.native_id(), slot_locator: slot.locator.clone(), published_successor: None }
    }

    fn belongs_to_slot(&self, slot: &CheckedPath) -> bool {
        self.slot_id == slot.object && self.slot_locator == slot.locator
    }

    fn read(&self, slot: &CheckedPath, proof: &DurableTaggedCurrent) -> Result<Vec<u8>> {
        if !self.belongs_to_slot(slot) || proof.reference != self.evidence.reference
            || proof.native_id != self.evidence.native_id {
            return Err("held tagged Current history does not match the requested proof".into());
        }
        let path = slot.path.join(&proof.reference.path);
        match &self.pin {
            TaggedCurrentPin::Review(pin) => {
                if pin.path != path || pin.native_id() != proof.native_id || !slot.contains(pin)? {
                    return Err("held tagged prior Current binding differs".into());
                }
                pin.recheck()?;
                let bytes = pin.read_snapshot()?;
                if hash(&bytes) != proof.reference.digest {
                    return Err("held tagged prior Current digest differs".into());
                }
                Ok(bytes)
            }
            TaggedCurrentPin::Resynced(held) => held.read(
                slot, OsStr::new(&proof.reference.path), &proof.native_id, &proof.reference.digest,
            ),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Mode {
    Bootstrap,
    SettledUnchanged,
    SettledApplied,
    SettledReverted,
    Pending,
    Superseded,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum OperationKind {
    Apply,
    Revert,
    LegacyApply,
    UpgradeRuntime,
    RollbackRuntime,
    ConfigureGatewayRules,
    RetireGatewayRules,
    VendorUpdate,
    VendorDeactivation,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Operation {
    id: String,
    kind: OperationKind,
    intent: EvidenceRef,
    prior_current_digest: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TargetState {
    digest: String,
    metadata: FileIdentity,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settled {
    target: TargetState,
    #[serde(deserialize_with = "required_option")]
    applied: Option<archive_install::AppliedArchive>,
    evidence: EvidenceRef,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Current {
    schema: u32,
    slot_id: String,
    revision: u64,
    locator: Vec<u16>,
    binding: Binding,
    mode: Mode,
    #[serde(deserialize_with = "required_option")]
    active_operation: Option<Operation>,
    #[serde(deserialize_with = "required_option")]
    settled: Option<Settled>,
    #[serde(default, skip_serializing_if = "DeploymentField::is_absent")]
    runtime_deployment: DeploymentField,
    /// A same-locator fresh enrollment cannot lose its terminal obligations
    /// when a namespace entry disappears. Pending retains this Current in its intent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clean_predecessors_sha256: Option<[u8; 32]>,
}
impl Current {
    fn require_operation_authority(&self) -> Result<()> {
        if self.mode == Mode::Superseded {
            return Err("MaintenanceRequired: canonical slot was superseded".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LayoutBinding {
    workspace: PathBuf,
    workspace_id: ObjectId,
    staged: PathBuf,
    original_backup: PathBuf,
    displaced_backup: PathBuf,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExplicitRollbackIntent {
    version: u32,
    original_settings_sha256: [u8; 32],
    commitment_sha256: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_open_spelling: Option<Vec<u16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prior_current_native_id: Option<ObjectId>,
}
impl ExplicitRollbackIntent {
    fn require_known_generation(&self) -> Result<()> {
        match self.version {
            1 | 2 => Ok(()),
            _ => Err("RecoveryRequired: explicit rollback intent generation is unsupported".into()),
        }
    }

    fn issue(
        selected: &ExplicitRollbackProviderSelection,
        original_settings_sha256: [u8; 32],
        kind: &OperationKind,
        slot_id: &str,
        operation_id: &str,
        prior_current_sha256: &str,
    ) -> Result<Self> {
        Ok(Self {
            version: 2,
            original_settings_sha256,
            commitment_sha256: selected.intent_commitment(
                kind, slot_id, operation_id, prior_current_sha256, &original_settings_sha256,
            )?,
            provider_open_spelling: Some(selected.provider_open_spelling()),
            prior_current_native_id: None,
        })
    }

    fn require(
        &self,
        selected: &ExplicitRollbackProviderSelection,
        current: &Current,
        operation: &Operation,
    ) -> Result<()> {
        if !self.matches(selected, current, operation)? {
            return Err("RecoveryRequired: explicit rollback Pending commitment differs".into());
        }
        Ok(())
    }

    fn matches(
        &self,
        selected: &ExplicitRollbackProviderSelection,
        current: &Current,
        operation: &Operation,
    ) -> Result<bool> {
        self.require_known_generation()?;
        let mut expected = Self::issue(
            selected, self.original_settings_sha256, &operation.kind,
            &current.slot_id, &operation.id, &operation.prior_current_digest,
        )?;
        if self.provider_open_spelling.is_none() {
            expected.provider_open_spelling = None;
        }
        expected.prior_current_native_id = self.prior_current_native_id.clone();
        Ok(self == &expected)
    }

    fn receive_prior_current(&self, slot: &CheckedPath, reference_value: &EvidenceRef) -> Result<Vec<u8>> {
        self.receive_prior_current_with_hold(slot, reference_value, None)
    }

    fn receive_prior_current_with_hold(
        &self, slot: &CheckedPath, reference_value: &EvidenceRef, hold: Option<&HeldTaggedCurrent>,
    ) -> Result<Vec<u8>> {
        self.require_known_generation()?;
        if self.version == 1 {
            return reference(slot, reference_value);
        }
        let native_id = self.prior_current_native_id.clone()
            .ok_or("tagged prior Current durable native ID absent")?;
        let proof = DurableTaggedCurrent { reference: reference_value.clone(), native_id };
        let bytes = read_durable_tagged_current(slot, &proof, hold)?;
        let retained: Current = decode(&bytes)?;
        if proof.reference.path != format!("current.previous.{}.json", retained.revision) {
            return Err("tagged prior Current canonical name differs".into());
        }
        Ok(bytes)
    }
}

fn release_confirmed_history(history: &mut Option<HeldTaggedCurrent>, readback: &ExplicitRollbackReadback) -> bool {
    let ExplicitRollbackReadback::Confirmed(actual) = readback else { return false; };
    let (slot_id, digest) = match actual {
        ApplyCurrentObservation::Settled { slot_id, current_sha256 } => (slot_id, current_sha256),
        ApplyCurrentObservation::GatewayPending(pending) => (&pending.slot_id, &pending.current_sha256),
        ApplyCurrentObservation::ArchiveRevertPending(pending) => (&pending.slot_id, &pending.current_sha256),
        _ => return false,
    };
    if history.as_ref().and_then(|held| held.published_successor.as_ref())
        .is_some_and(|(expected_slot, expected_digest)| expected_slot == slot_id && expected_digest == digest) {
        drop(history.take());
        return true;
    }
    false
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Intent {
    schema: u32,
    slot_id: String,
    operation_id: String,
    kind: OperationKind,
    expected_current_digest: String,
    prior_current: EvidenceRef,
    binding: Binding,
    layout: LayoutBinding,
    preimage: EvidenceRef,
    #[serde(deserialize_with = "required_option")]
    candidate: Option<EvidenceRef>,
    #[serde(deserialize_with = "required_option")]
    review_manifest: Option<EvidenceRef>,
    #[serde(deserialize_with = "required_option")]
    review_manifest_digest: Option<String>,
    #[serde(deserialize_with = "required_option")]
    prior_applied: Option<archive_install::AppliedArchive>,
    #[serde(deserialize_with = "required_option")]
    legacy: Option<LegacyImport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    explicit_rollback: Option<ExplicitRollbackIntent>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum NativeCall {
    NotCalled,
    ReturnedFailure,
    ReturnedSuccess,
    Unknown,
}
impl From<NativeCall> for crate::wsl_api::WslRecoveryNativeCall {
    fn from(value: NativeCall) -> Self {
        match value {
            NativeCall::NotCalled => Self::NotCalled,
            NativeCall::ReturnedFailure => Self::ReturnedFailure,
            NativeCall::ReturnedSuccess => Self::ReturnedSuccess,
            NativeCall::Unknown => Self::Unknown,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum ResolutionDecision {
    NoNativeCallConfirmed,
    AppliedConfirmed,
    RevertedConfirmed,
    RestoredConfirmed,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Outcome {
    schema: u32,
    slot_id: String,
    operation_id: String,
    intent: EvidenceRef,
    native_call: NativeCall,
    target: TargetState,
    #[serde(deserialize_with = "required_option")]
    applied: Option<archive_install::AppliedArchive>,
    layout: LayoutBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    explicit_revert: Option<ExplicitRevertIdentities>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExplicitRevertIdentities {
    postimage: ObjectId,
    displaced: ObjectId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_retention: Option<DurableTaggedCurrent>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Resolution {
    schema: u32,
    slot_id: String,
    resolves_operation_id: String,
    intent_digest: String,
    expected_current_digest: String,
    pending_current: EvidenceRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_native_id: Option<ObjectId>,
    #[serde(deserialize_with = "required_option")]
    failure: Option<EvidenceRef>,
    decision: ResolutionDecision,
    observations: Vec<(PathBuf, archive_install::FileObservation)>,
    outcome: Outcome,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Supersession {
    schema: u32,
    slot_id: String,
    pending_current: EvidenceRef,
    operation_id: String,
    intent: EvidenceRef,
    historical_success: EvidenceRef,
    observed_binding: Binding,
}

const SUPERSESSION_COMPANION: &str = "supersession.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SupersessionCompanion {
    pending_revision: u64,
    locator: Vec<u16>,
    evidence: Supersession,
}

struct SupersededHistory {
    pending: Binding,
    applied: Binding,
    deployments: [RuntimeDeployment; 2],
}

struct ReceivedSlotCurrent {
    current: Current,
    digest: String,
    aliases: Vec<Binding>,
    runtime_objects: Vec<ObjectId>,
    historical_deployments: Vec<RuntimeDeployment>,
    companion_issue: Option<String>,
}
impl ReceivedSlotCurrent {
    fn keep_history(&mut self, history: SupersededHistory) {
        self.aliases.extend([history.pending, history.applied]);
        for deployment in history.deployments {
            self.runtime_objects.extend([deployment.host.native_id.clone(), deployment.gate.native_id.clone()]);
            self.historical_deployments.push(deployment);
        }
    }

    fn keep_vendor_deactivation_history(&mut self, prior: Current) -> Result<()> {
        self.aliases.push(prior.binding);
        let deployment = prior.runtime_deployment.received()?.clone();
        self.runtime_objects.extend([deployment.host.native_id.clone(), deployment.gate.native_id.clone()]);
        self.historical_deployments.push(deployment);
        Ok(())
    }

    fn check_companion(&self) -> Result<()> {
        match &self.companion_issue {
            Some(cause) => Err(format!("RecoveryRequired: supersession companion is unconfirmed: {cause}")),
            None => Ok(()),
        }
    }

    fn protects_historical_id(&self, identity: &ObjectId) -> bool {
        self.runtime_objects.contains(identity)
            || std::iter::once(&self.current.binding).chain(&self.aliases).any(|record|
                record.root == *identity || record.resources == *identity || record.contains_member(identity))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", deny_unknown_fields)]
enum Settlement {
    Enrollment(TargetState),
    CleanEnrollment {
        target: TargetState,
        predecessors_sha256: [u8; 32],
    },
    Outcome(Outcome),
    Resolution(Resolution),
    RuntimeUpgrade(runtime_upgrade::UpgradeOutcome),
    GatewayRules(gateway_rules::GatewayOutcome),
    VendorUpdate(runtime_upgrade::VendorUpdateOutcome),
    VendorDeactivation(VendorDeactivationSettlement),
    Supersession(Supersession),
}

fn json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec_pretty(value).map_err(|e| e.to_string())
}
fn required_option<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|e| format!("canonical state/evidence invalid: {e}"))
}
fn object_state(snapshot: &SourceSnapshot) -> TargetState {
    TargetState {
        digest: snapshot.digest.clone(),
        metadata: snapshot.identity.clone(),
    }
}
fn id_valid(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
fn read_private(path: &Path) -> Result<Vec<u8>> {
    let mut p = CheckedPath::open(path, PathKind::File, PathPurpose::Review)?;
    private(&p.file)?;
    p.read()
}
fn absent(path: &Path) -> Result<()> {
    if vacancy(path)? { Ok(()) }
    else { Err(format!("owned name occupied: {}", path.display())) }
}
fn vacancy(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(NativeFsPath::from_path(path)?.as_path()) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(io("vacancy observation", e)),
        Ok(_) => Ok(false),
    }
}
fn shadow_clear(target: &Path) -> Result<()> {
    absent(&target.parent().ok_or("archive parent")?.join("app"))
        .map_err(|_| "MaintenanceRequired: resources/app shadow conflict".into())
}

/// No environment override exists in production; fixtures inject only here.
fn state_base() -> Result<PathBuf> {
    #[cfg(test)]
    if let Some(path) = TEST_BASE.with(|v| v.borrow().clone()) {
        return Ok(path);
    }
    known_folder()
}
struct Authority {
    known: CheckedPath,
    _product: CheckedPath,
    namespace: CheckedPath,
    slot: CheckedPath,
    lease: Lease,
    current: Current,
    digest: String,
    runtime_write: Option<runtime_gate::WriteGate>,
    _clean_history: Option<HistoricalAdmission>,
}
fn namespace_paths(bound: &BoundInstallation) -> Result<(CheckedPath, PathBuf, PathBuf)> {
    bound.revalidate_context()?;
    let known = CheckedPath::open(&state_base()?, PathKind::Directory, PathPurpose::Review)?;
    bound.outside(&known)?;
    // Owner ancestry cannot be redirectable by a different ordinary account.
    bound.check_state_parent(&known.file)?;
    for ancestor in &known._ancestors {
        bound.check_ancestor(ancestor)?;
    }
    let product = known.path.join(user_state_location::WINDOWS_STATE_LEAF);
    let namespace = product.join(INSTALLATIONS_NAMESPACE);
    for path in [&product, &namespace] {
        match fs::symlink_metadata(NativeFsPath::from_path(path)?.as_path()) {
            Ok(_) => {
                let p = CheckedPath::open(path, PathKind::Directory, PathPurpose::Review)?;
                bound.outside(&p)?;
                if path == &product {
                    bound.check_state_parent(&p.file)?;
                } else {
                    private(&p.file)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io("namespace observation", e)),
        }
    }
    Ok((known, product, namespace))
}
fn current_shape(c: &Current, id: &str) -> Result<()> {
    if !matches!(c.schema, 2 | 3) || c.slot_id != id || !id_valid(id) || c.revision == 0 || c.locator.is_empty()
    {
        return Err("canonical current binding/schema invalid".into());
    }
    c.runtime_deployment.validate_schema(c.schema)?;
    let empty_predecessors: [u8; 32] = Sha256::digest(b"[]").into();
    if c.clean_predecessors_sha256 == Some(empty_predecessors) {
        return Err("canonical clean predecessor set cannot be empty".into());
    }
    if matches!(c.runtime_deployment, DeploymentField::Present(Some(_)))
        && !matches!(c.mode, Mode::Pending | Mode::SettledApplied) {
        return Err("canonical runtime deployment/mode conflict".into());
    }
    match c.mode {
        Mode::Pending if c.active_operation.is_some() && c.settled.is_none() => {}
        Mode::Bootstrap if c.active_operation.is_none() && c.settled.is_none() => {}
        Mode::SettledApplied
            if c.active_operation.is_none()
                && c.settled.as_ref().is_some_and(|s| s.applied.is_some()) => {}
        Mode::SettledUnchanged | Mode::SettledReverted
            if c.active_operation.is_none()
                && c.settled.as_ref().is_some_and(|s| s.applied.is_none()) => {}
        Mode::Superseded
            if c.schema == 3
                && matches!(c.runtime_deployment, DeploymentField::Present(None))
                && c.active_operation.is_none()
                && c.settled.as_ref().is_some_and(|s| s.applied.is_none()) => {}
        _ => return Err("canonical current mode/evidence contradiction".into()),
    }
    Ok(())
}
fn reference(slot: &CheckedPath, r: &EvidenceRef) -> Result<Vec<u8>> {
    let relative = Path::new(&r.path);
    if relative.is_absolute()
        || relative
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err("evidence reference escape".into());
    }
    let path = slot.path.join(relative);
    let p = CheckedPath::open(&path, PathKind::File, PathPurpose::Review)?;
    if !slot.contains(&p)? {
        return Err("evidence outside slot".into());
    }
    private(&p.file)?;
    drop(p);
    let bytes = read_private(&path)?;
    if hash(&bytes) != r.digest {
        return Err("immutable evidence digest mismatch".into());
    }
    Ok(bytes)
}
fn validate_legacy_evidence(slot: &CheckedPath, intent: &Intent) -> Result<()> {
    if intent.kind != OperationKind::LegacyApply {
        return Ok(());
    }
    let legacy = intent
        .legacy
        .as_ref()
        .ok_or("legacy pending provenance absent")?;
    if legacy.files.len() != 5 || legacy.source_native_ids.len() != 5 || !legacy.missing.is_empty()
    {
        return Err("legacy selected-attempt evidence incomplete".into());
    }
    for (i, reference_value) in legacy.files.iter().enumerate() {
        if Path::new(&reference_value.path).file_name() != Some(OsStr::new(LEGACY_FILES[i]))
            || reference_value.digest != legacy.expected_files[i]
        {
            return Err("legacy canonical copy differs from caller expected five".into());
        }
        reference(slot, reference_value)?;
    }
    Ok(())
}
fn receive_current(slot: &CheckedPath) -> Result<(Current, String)> {
    receive_current_with_hold(slot, None)
}
fn receive_current_with_hold(slot: &CheckedPath, hold: Option<&HeldTaggedCurrent>) -> Result<(Current, String)> {
    let received = receive_current_with_supersession_and_hold(slot, hold)?;
    received.check_companion()?;
    Ok((received.current, received.digest))
}
fn receive_raw_current(slot: &CheckedPath) -> Result<ReceivedSlotCurrent> {
    receive_raw_current_with_hold(slot, None)
}
fn receive_raw_current_with_hold(slot: &CheckedPath, hold: Option<&HeldTaggedCurrent>) -> Result<ReceivedSlotCurrent> {
    let bytes = read_private(&slot.path.join("current.json"))?;
    let c: Current = decode(&bytes)?;
    current_shape(
        &c,
        slot.path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("slot identity encoding")?,
    )?;
    for entry in fs::read_dir(NativeFsPath::from_path(&slot.path)?.as_path()).map_err(|e| io("slot current residue", e))? {
        let entry = entry.map_err(|e| io("slot entry", e))?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("current.next.")
        {
            return Err(format!(
                "RecoveryRequired: unresolved metadata publication at {}",
                slot.path.display()
            ));
        }
    }
    if let Some(op) = &c.active_operation {
        if matches!(op.kind, OperationKind::VendorUpdate) {
            runtime_upgrade::receive_vendor_pending(slot, &c, op)?;
        } else if op.kind == OperationKind::VendorDeactivation {
            receive_vendor_deactivation_pending(slot, &c, op)?;
        } else if matches!(op.kind, OperationKind::UpgradeRuntime | OperationKind::RollbackRuntime) {
            runtime_upgrade::receive_pending(slot, &c, op)?;
        } else if matches!(op.kind, OperationKind::ConfigureGatewayRules | OperationKind::RetireGatewayRules) {
            gateway_rules::receive_pending_with_hold(slot, &c, op, hold)?;
        } else {
        let i: Intent = decode(&reference(slot, &op.intent)?)?;
        if i.schema != 2
            || i.slot_id != c.slot_id
            || i.operation_id != op.id
            || i.kind != op.kind
            || i.expected_current_digest != op.prior_current_digest
            || hash(&match i.explicit_rollback.as_ref() {
                Some(tag) => tag.receive_prior_current_with_hold(slot, &i.prior_current, hold)?,
                None => reference(slot, &i.prior_current)?,
            }) != i.expected_current_digest
        {
            return Err("pending operation/intent binding mismatch".into());
        }
        validate_legacy_evidence(slot, &i)?;
        reference(slot, &i.preimage)?;
        if let Some(r) = &i.candidate {
            reference(slot, r)?;
        }
        if let Some(r) = &i.review_manifest {
            reference(slot, r)?;
        }
        }
    }
    let mut vendor_deactivation = None;
    let history = if c.mode == Mode::Superseded {
        Some(receive_supersession(slot, &c)?)
    } else {
        if c.settled.is_some() {
            let (_, _, prior) = receive_settlement_and_history(slot, &c, hold)?;
            vendor_deactivation = prior;
        }
        None
    };
    if c.mode == Mode::SettledApplied {
        if let DeploymentField::Present(Some(deployment)) = &c.runtime_deployment {
            deployment.receive_receipt(slot)?;
        }
    }
    let mut received = ReceivedSlotCurrent { current: c, digest: hash(&bytes), aliases: Vec::new(),
        runtime_objects: Vec::new(), historical_deployments: Vec::new(), companion_issue: None };
    if let Some(history) = history { received.keep_history(history); }
    if let Some(prior) = vendor_deactivation { received.keep_vendor_deactivation_history(prior)?; }
    Ok(received)
}
fn receive_supersession(slot: &CheckedPath, current: &Current) -> Result<SupersededHistory> {
    let settled = current.settled.as_ref().ok_or("supersession evidence absent")?;
    let Settlement::Supersession(evidence) = decode(&reference(slot, &settled.evidence)?)? else {
        return Err("supersession evidence kind conflict".into());
    };
    let pending: Current = decode(&reference(slot, &evidence.pending_current)?)?;
    if evidence.pending_current.path != format!("current.previous.{}.json", pending.revision) {
        return Err("supersession retained Pending path conflict".into());
    }
    validate_supersession(slot, current, &pending, &evidence)
}
fn validate_supersession(slot: &CheckedPath, current: &Current, pending: &Current, evidence: &Supersession)
    -> Result<SupersededHistory> {
    let settled = current.settled.as_ref().ok_or("supersession evidence absent")?;
    let observed = &evidence.observed_binding;
    let digest_valid = |value: &str| value.len() == 64
        && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if evidence.schema != 1 || evidence.slot_id != current.slot_id
        || observed != &current.binding || settled.target.digest != observed.archive_digest
        || settled.target.metadata != observed.archive_metadata
        || !digest_valid(&observed.executable_digest) || !digest_valid(&observed.archive_digest) {
        return Err("supersession observed binding conflict".into());
    }
    current_shape(pending, &current.slot_id)?;
    let operation = pending.active_operation.as_ref().ok_or("supersession retained Pending operation absent")?;
    if pending.mode != Mode::Pending || operation.kind != OperationKind::VendorUpdate
        || !id_valid(&operation.id) || operation.id != evidence.operation_id || operation.intent != evidence.intent
        || pending.locator != current.locator || pending.revision.checked_add(1) != Some(current.revision) {
        return Err("supersession retained Pending binding conflict".into());
    }
    let history = runtime_upgrade::receive_superseded_vendor_history(slot, pending, operation, &evidence.historical_success)?;
    if observed.executable_digest == history.applied.executable_digest
        && observed.archive_digest == history.applied.archive_digest {
        return Err("supersession observed bytes still match historical success".into());
    }
    Ok(history)
}

fn receive_companion_file(slot: &CheckedPath) -> Result<Option<(SupersessionCompanion, EvidenceRef)>> {
    let path = slot.path.join(SUPERSESSION_COMPANION);
    match fs::symlink_metadata(NativeFsPath::from_path(&path)?.as_path()) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io("supersession companion observation", error)),
        Ok(_) => {}
    }
    let bytes = read_private(&path)?;
    let evidence = EvidenceRef { path: SUPERSESSION_COMPANION.into(), digest: hash(&bytes) };
    Ok(Some((decode(&bytes)?, evidence)))
}

fn companion_operation<'a>(pending: &'a Current, digest: &str, companion: &SupersessionCompanion) -> Result<&'a Operation> {
    let operation = pending.active_operation.as_ref().ok_or("supersession Pending operation absent")?;
    let evidence = &companion.evidence;
    if pending.mode != Mode::Pending || operation.kind != OperationKind::VendorUpdate
        || companion.pending_revision != pending.revision || companion.locator != pending.locator
        || evidence.slot_id != pending.slot_id || evidence.pending_current.path != "current.json"
        || evidence.pending_current.digest != digest || evidence.operation_id != operation.id || evidence.intent != operation.intent {
        return Err("supersession companion Pending binding conflict".into());
    }
    Ok(operation)
}

fn project_companion(slot: &CheckedPath, pending: &Current, digest: &str, companion: &SupersessionCompanion, evidence: EvidenceRef)
    -> Result<(Current, SupersededHistory)> {
    companion_operation(pending, digest, companion)?;
    let binding = companion.evidence.observed_binding.clone();
    let current = Current { schema: 3, slot_id: pending.slot_id.clone(),
        revision: pending.revision.checked_add(1).ok_or("supersession revision overflow")?,
        locator: pending.locator.clone(), mode: Mode::Superseded, active_operation: None,
        settled: Some(Settled { target: TargetState { digest: binding.archive_digest.clone(),
            metadata: binding.archive_metadata.clone() }, applied: None, evidence }),
        binding, runtime_deployment: DeploymentField::Present(None),
        clean_predecessors_sha256: pending.clean_predecessors_sha256 };
    let history = validate_supersession(slot, &current, pending, &companion.evidence)?;
    Ok((current, history))
}

fn receive_current_with_supersession(slot: &CheckedPath) -> Result<ReceivedSlotCurrent> {
    receive_current_with_supersession_and_hold(slot, None)
}
fn receive_current_with_supersession_and_hold(
    slot: &CheckedPath, hold: Option<&HeldTaggedCurrent>,
) -> Result<ReceivedSlotCurrent> {
    let mut received = receive_raw_current_with_hold(slot, hold)?;
    let cause = match receive_companion_file(slot) {
        Ok(None) => return Ok(received),
        Ok(Some((companion, evidence))) => match project_companion(slot, &received.current, &received.digest, &companion, evidence) {
            Ok((current, history)) => {
                received.current = current;
                received.keep_history(history);
                return Ok(received);
            }
            Err(cause) => cause,
        },
        Err(cause) => cause,
    };
    if let Some(operation) = received.current.active_operation.as_ref().filter(|op| op.kind == OperationKind::VendorUpdate) {
        if let Ok(binding) = runtime_upgrade::receive_vendor_intended_binding(slot, &received.current, operation) {
            received.aliases.push(binding);
        }
        if let Ok(Some(evidence)) = runtime_upgrade::vendor_success_reference(slot, operation) {
            if let Ok(history) = runtime_upgrade::receive_superseded_vendor_history(slot, &received.current, operation, &evidence) {
                received.keep_history(history);
            }
        }
    }
    received.companion_issue = Some(cause);
    Ok(received)
}
fn receive_settlement(slot: &CheckedPath, c: &Current) -> Result<(TargetState, Option<archive_install::AppliedArchive>)> {
    receive_settlement_with_hold(slot, c, None)
}
fn receive_settlement_with_hold(
    slot: &CheckedPath, c: &Current, hold: Option<&HeldTaggedCurrent>,
) -> Result<(TargetState, Option<archive_install::AppliedArchive>)> {
    let (target, applied, _) = receive_settlement_and_history(slot, c, hold)?;
    Ok((target, applied))
}

fn receive_settlement_and_history(
    slot: &CheckedPath, c: &Current, hold: Option<&HeldTaggedCurrent>,
) -> Result<(TargetState, Option<archive_install::AppliedArchive>, Option<Current>)> {
    c.require_operation_authority()?;
    let settled = c.settled.as_ref().ok_or("canonical settlement absent")?;
    let evidence: Settlement = decode(&reference(slot, &settled.evidence)?)?;
    let mut vendor_deactivation = None;
    let (target, applied) = match evidence {
        Settlement::Enrollment(target) if c.mode == Mode::SettledUnchanged => {
            if c.clean_predecessors_sha256.is_some() {
                return Err("ordinary enrollment cannot carry a clean predecessor obligation".into());
            }
            (target, None)
        }
        Settlement::CleanEnrollment { target, predecessors_sha256 } if c.mode == Mode::SettledUnchanged => {
            if c.clean_predecessors_sha256 != Some(predecessors_sha256) {
                return Err("RecoveryRequired: clean enrollment obligation differs from its receipt".into());
            }
            (target, None)
        }
        Settlement::Outcome(outcome) => {
            validate_outcome_with_resolution(slot, c, &outcome, None, hold)?;
            if outcome.native_call != NativeCall::ReturnedSuccess { return Err("settlement outcome native status invalid".into()); }
            (outcome.target, outcome.applied)
        }
        Settlement::Resolution(resolution) => {
            if resolution.schema != 2 || resolution.slot_id != c.slot_id
                || resolution.resolves_operation_id != resolution.outcome.operation_id
                || resolution.intent_digest != resolution.outcome.intent.digest {
                return Err("settlement resolution binding invalid".into());
            }
            let pending_bytes = match resolution.pending_native_id.as_ref() {
                Some(id) => read_durable_tagged_current(slot, &DurableTaggedCurrent {
                    reference: resolution.pending_current.clone(), native_id: id.clone(),
                }, hold)?,
                None => reference(slot, &resolution.pending_current)?,
            };
            if hash(&pending_bytes) != resolution.expected_current_digest {
                return Err("settlement resolution binding invalid".into());
            }
            validate_outcome_with_resolution(slot, c, &resolution.outcome, Some(&resolution), hold)?;
            let old: Current = decode(&pending_bytes)?;
            if resolution.pending_native_id.is_some()
                && resolution.pending_current.path != format!("current.previous.{}.json", old.revision) {
                return Err("tagged archive resolution Pending locator differs".into());
            }
            let operation = old.active_operation.ok_or("resolution prior Pending operation absent")?;
            if old.mode != Mode::Pending || operation.id != resolution.resolves_operation_id
                || operation.intent != resolution.outcome.intent {
                return Err("resolution does not discharge exact prior operation".into());
            }
            (resolution.outcome.target, resolution.outcome.applied)
        }
        Settlement::RuntimeUpgrade(outcome) => {
            let (target, applied, history) = runtime_upgrade::receive_settled(slot, c, &outcome)?;
            vendor_deactivation = history;
            (target, applied)
        }
        Settlement::GatewayRules(outcome) => gateway_rules::receive_settled(slot, c, &outcome, hold)?,
        Settlement::VendorUpdate(outcome) => runtime_upgrade::receive_vendor_settled(slot, c, &outcome)?,
        Settlement::VendorDeactivation(outcome) => {
            let (target, prior) = receive_vendor_deactivation_settlement(slot, c, &outcome)?;
            vendor_deactivation = Some(prior);
            (target, None)
        }
        _ => return Err("settlement evidence kind conflict".into()),
    };
    if target != settled.target || json(&applied)? != json(&settled.applied)? {
        return Err("settlement payload differs from current state".into());
    }
    Ok((target, applied, vendor_deactivation))
}

fn enrollment_evidence(current: &Current, target: TargetState) -> Settlement {
    match current.clean_predecessors_sha256 {
        Some(predecessors_sha256) => Settlement::CleanEnrollment { target, predecessors_sha256 },
        None => Settlement::Enrollment(target),
    }
}
fn validate_outcome(slot: &CheckedPath, current: &Current, outcome: &Outcome) -> Result<()> {
    validate_outcome_with_resolution(slot, current, outcome, None, None)
}

fn validate_outcome_with_resolution(
    slot: &CheckedPath,
    current: &Current,
    outcome: &Outcome,
    resolution: Option<&Resolution>,
    hold: Option<&HeldTaggedCurrent>,
) -> Result<()> {
    let intent: Intent = decode(&reference(slot, &outcome.intent)?)?;
    if let Some(tag) = intent.explicit_rollback.as_ref() {
        tag.require_known_generation()?;
        if tag.version == 2 {
            match (&current.mode, &outcome.native_call, resolution) {
                (Mode::SettledReverted, NativeCall::ReturnedSuccess, None)
                    if intent.kind == OperationKind::Revert && outcome.explicit_revert.is_some() => {}
                (Mode::SettledApplied, NativeCall::NotCalled, Some(resolution))
                    if intent.kind == OperationKind::Revert && outcome.explicit_revert.is_none()
                        && resolution.decision == ResolutionDecision::NoNativeCallConfirmed
                        && resolution.pending_native_id.is_some() => {}
                _ => return Err("tagged archive settlement lacks its required exact outcome proof".into()),
            }
        }
    }
    validate_legacy_evidence(slot, &intent)?;
    let expected_schema = if outcome.explicit_revert.is_some() { 3 } else { 2 };
    if outcome.schema != expected_schema
        || outcome.slot_id != current.slot_id
        || intent.slot_id != current.slot_id
        || intent.operation_id != outcome.operation_id
        || outcome.target.digest != current.binding.archive_digest
        || outcome.target.metadata != current.binding.archive_metadata
    {
        return Err("outcome/current/intent binding mismatch".into());
    }
    if let Some(identities) = &outcome.explicit_revert {
        if intent.explicit_rollback.is_none() || intent.kind != OperationKind::Revert
            || current.mode != Mode::SettledReverted || outcome.native_call != NativeCall::ReturnedSuccess
            || outcome.applied.is_some() || outcome.layout != intent.layout
            || identities.postimage != current.binding.archive || identities.displaced != intent.binding.archive
        {
            return Err("explicit archive native outcome identities do not bind Current".into());
        }
        if intent.explicit_rollback.as_ref().is_some_and(|tag| tag.version == 2) {
            let proof = identities.pending_retention.as_ref()
                .ok_or("explicit archive outcome durable Pending retention absent")?;
            let bytes = read_durable_tagged_current(slot, proof, hold)?;
            let pending: Current = decode(&bytes)?;
            let operation = pending.active_operation.as_ref().ok_or("retained archive Pending operation absent")?;
            if pending.mode != Mode::Pending || pending.slot_id != current.slot_id
                || pending.revision.checked_add(1) != Some(current.revision)
                || proof.reference.path != format!("current.previous.{}.json", pending.revision)
                || operation.kind != OperationKind::Revert || operation.id != outcome.operation_id
                || operation.intent != outcome.intent || pending.binding != intent.binding {
                return Err("explicit archive outcome durable Pending binding differs".into());
            }
        }
    }
    if hash(&reference(slot, &intent.preimage)?) != intent.binding.archive_digest {
        return Err("outcome retained full preimage mismatch".into());
    }
    if intent.kind == OperationKind::Revert && current.mode == Mode::SettledReverted {
        let prior_bytes = match intent.explicit_rollback.as_ref() {
            Some(tag) => tag.receive_prior_current_with_hold(slot, &intent.prior_current, hold)?,
            None => reference(slot, &intent.prior_current)?,
        };
        if hash(&prior_bytes) != intent.expected_current_digest {
            return Err("RecoveryRequired: reverted archive prior Current differs".into());
        }
        let prior: Current = decode(&prior_bytes)?;
        current_shape(&prior, &current.slot_id)?;
        if let DeploymentField::Present(Some(deployment)) = &prior.runtime_deployment {
            gateway_rules::require_no_owned_gateway_rules(slot, deployment)
                .map_err(|error| format!("RecoveryRequired: reverted archive gateway custody is unresolved: {error}"))?;
        }
    }
    if let Some(applied) = &outcome.applied {
        if applied.pre_digest != intent.binding.archive_digest
            && intent.kind != OperationKind::Revert
            || applied.post_digest != outcome.target.digest
            || applied.post != outcome.target.metadata
        {
            return Err("outcome applied source/result contradiction".into());
        }
    }
    Ok(())
}
fn lookup(
    namespace: &CheckedPath,
    bound: &BoundInstallation,
) -> Result<Option<(CheckedPath, Current, String)>> {
    Ok(lookup_slots(namespace, bound, false)?.selected)
}

struct HistoricalPredecessor {
    slot: CheckedPath,
    slot_id: String,
    current_digest: String,
    settlement: EvidenceRef,
    deployments: Vec<RuntimeDeployment>,
}
impl HistoricalPredecessor {
    fn fingerprint(&self) -> (&ObjectId, &str, &str, &EvidenceRef) {
        (&self.slot.object, &self.slot_id, &self.current_digest, &self.settlement)
    }
}

#[derive(Default)]
struct SlotLookup {
    selected: Option<(CheckedPath, Current, String)>,
    predecessors: Vec<HistoricalPredecessor>,
    selected_vendor_deactivation: bool,
}
impl SlotLookup {
    fn is_clean_replacement(&self) -> bool {
        match &self.selected {
            None => !self.predecessors.is_empty(),
            Some((_, current, _)) => current.mode == Mode::SettledUnchanged
                && !self.selected_vendor_deactivation
                && (current.clean_predecessors_sha256.is_some() || !self.predecessors.is_empty()),
        }
    }
}

fn clean_installation_observation(bound: &BoundInstallation, found: &SlotLookup) -> Result<CleanInstallationObservation> {
    if !found.is_clean_replacement() {
        return Err("CurrentChanged: clean replacement is no longer available".into());
    }
    if desktop_hook::inspect_archive(bound.bytes()).map_err(|error| error.to_string())?.hook_status
        != desktop_hook::HookStatus::Prepared {
        return Err("RecoveryRequired: clean replacement requires a recognized pristine archive".into());
    }
    let predecessors_sha256 = clean_predecessor_digest(found)?;
    let enrolled = found.selected.as_ref().map(|(_, current, digest)| -> Result<_> {
        if current.clean_predecessors_sha256 != Some(predecessors_sha256) {
            return Err("RecoveryRequired: retained clean enrollment predecessors differ".into());
        }
        Ok((current.slot_id.clone(), clean_current_digest(digest)?))
    }).transpose()?;
    Ok(CleanInstallationObservation {
        target_sha256: Sha256::digest(json(&bound.binding()?)?).into(),
        predecessors_sha256,
        enrolled,
    })
}

fn clean_current_digest(value: &str) -> Result<[u8; 32]> {
    let mut sha256 = [0; 32];
    hex::decode_to_slice(value, &mut sha256).map_err(|_| "clean Current digest encoding")?;
    Ok(sha256)
}

fn clean_predecessor_digest(found: &SlotLookup) -> Result<[u8; 32]> {
    let predecessors: Vec<_> = found.predecessors.iter().map(HistoricalPredecessor::fingerprint).collect();
    Ok(Sha256::digest(json(&predecessors)?).into())
}

fn clean_recovery_observation(bound: &BoundInstallation, found: &SlotLookup) -> Result<Option<CleanRecoveryObservation>> {
    let Some((slot, current, digest)) = &found.selected else { return Ok(None); };
    let Some(operation) = current.active_operation.as_ref().filter(|_| current.mode == Mode::Pending) else {
        return Ok(None);
    };
    if operation.kind != OperationKind::UpgradeRuntime { return Ok(None); }
    let Some(prior) = runtime_upgrade::pending_enrollment_current(slot, operation, bound)? else { return Ok(None); };
    let obligation = prior.clean_predecessors_sha256;
    if obligation.is_none() && found.predecessors.is_empty() { return Ok(None); }
    let predecessors_sha256 = clean_predecessor_digest(found)?;
    if obligation != Some(predecessors_sha256) || current.clean_predecessors_sha256 != obligation {
        return Err("RecoveryRequired: retained pending clean installation predecessors differ".into());
    }
    Ok(Some(CleanRecoveryObservation {
        slot_id: current.slot_id.clone(),
        operation_id: operation.id.clone(),
        current_sha256: clean_current_digest(digest)?,
        target_sha256: Sha256::digest(json(&bound.binding()?)?).into(),
        predecessors_sha256,
    }))
}

fn checked_clean_observation(bound: &BoundInstallation, found: &SlotLookup,
    expected: &ApplyCurrentObservation) -> Result<()> {
    let actual = match expected {
        ApplyCurrentObservation::CleanInstallation(_) =>
            ApplyCurrentObservation::CleanInstallation(clean_installation_observation(bound, found)?),
        ApplyCurrentObservation::CleanInstallationPending(_) =>
            ApplyCurrentObservation::CleanInstallationPending(clean_recovery_observation(bound, found)?
                .ok_or("CurrentChanged: pending clean installation no longer available")?),
        _ => return Err("RecoveryRequired: exact clean observation required".into()),
    };
    if &actual != expected {
        return Err("CurrentChanged: expected clean target or predecessor differs".into());
    }
    Ok(())
}

fn lookup_live(namespace: &CheckedPath, bound: &BoundInstallation) -> Result<SlotLookup> {
    lookup_slots(namespace, bound, true)
}

fn lookup_slots(namespace: &CheckedPath, bound: &BoundInstallation,
    separate_disjoint_history: bool) -> Result<SlotLookup> {
    lookup_slots_with_hold(namespace, bound, separate_disjoint_history, None)
}

fn lookup_slots_with_hold(namespace: &CheckedPath, bound: &BoundInstallation,
    separate_disjoint_history: bool, hold: Option<&HeldTaggedCurrent>) -> Result<SlotLookup> {
    let binding = bound.binding()?;
    let mut result = SlotLookup::default();
    for entry in fs::read_dir(NativeFsPath::from_path(&namespace.path)?.as_path()).map_err(|e| io("authority lookup", e))? {
        let entry = entry.map_err(|e| io("authority entry", e))?;
        let id = entry.file_name();
        if !id.to_str().is_some_and(id_valid) {
            return Err("AuthorityAmbiguous: unknown namespace entry".into());
        }
        let ordinary_path = namespace.path.join(&id);
        let slot = CheckedPath::open(&ordinary_path, PathKind::Directory, PathPurpose::Review)?;
        private(&slot.file)?;
        let local_hold = hold.filter(|retained| retained.belongs_to_slot(&slot));
        let received = receive_current_with_supersession_and_hold(&slot, local_hold)
            .map_err(|e| format!("BindingUnavailable: {}: {e}", ordinary_path.display()))?;
        let current = &received.current;
        let same_location = ordinal(&current.locator, &bound.root.locator)?;
        let same_leaf = ordinal(
            current
                .locator
                .rsplit(|c| *c == 92)
                .next()
                .ok_or("saved locator leaf")?,
            bound
                .root
                .locator
                .rsplit(|c| *c == 92)
                .next()
                .ok_or("selected locator leaf")?,
        )?;
        let same_object = current.binding.root == binding.root
            || current.binding.resources == binding.resources
            || (current.binding.parent == binding.parent && same_leaf);
        let superseded_alias = (!received.aliases.is_empty() || received.companion_issue.is_some()) &&
            std::iter::once(&current.binding).chain(&received.aliases).any(|protected| {
                protected.root == binding.root || protected.resources == binding.resources
                    || (same_leaf && protected.parent == binding.parent)
                    || protected.contains_member(&binding.executable) || protected.contains_member(&binding.archive)
            });
        let historical_overlap = (current.mode == Mode::Superseded || received.companion_issue.is_some())
            && [&binding.root, &binding.resources, &binding.executable, &binding.archive]
                .into_iter().any(|identity| received.protects_historical_id(identity));
        if same_location || same_object || superseded_alias || historical_overlap {
            received.check_companion()?;
            if separate_disjoint_history && same_location && current.mode == Mode::Superseded {
                // A pathname can be reused by a clean install. Each native
                // predecessor identity still protects the actual old objects.
                if !historical_overlap {
                    let settled = current.settled.as_ref().ok_or("superseded settlement absent")?;
                    result.predecessors.push(HistoricalPredecessor { slot,
                        slot_id: current.slot_id.clone(), current_digest: received.digest,
                        settlement: settled.evidence.clone(), deployments: received.historical_deployments });
                    continue;
                }
            }
            if result.selected.is_some() {
                return Err("AuthorityAmbiguous: multiple matching slots".into());
            }
            if !same_location {
                return Err("LocatorConflict: moved installation requires explicit rebind".into());
            }
            result.selected_vendor_deactivation = vendor_deactivation_settled(&slot, current)?;
            result.selected = Some((slot, received.current, received.digest));
        }
    }
    result.predecessors.sort_unstable_by(|left, right| left.slot_id.cmp(&right.slot_id));
    Ok(result)
}

struct HistoricalAdmission {
    _gates: Vec<runtime_gate::WriteGate>,
    _slots: Vec<Lease>,
}

fn admit_clean_predecessors(namespace: &CheckedPath, bound: &BoundInstallation,
    predecessors: &[HistoricalPredecessor], expected: &ApplyCurrentObservation,
    gateway: GatewayRecoveryContext<'_>) -> Result<(HistoricalAdmission, Option<Lease>), ApplyCurrentReadError> {
    if gateway.cancel.load(Ordering::SeqCst) {
        return Err("Cancelled: clean replacement admission".into());
    }
    let mut admission = HistoricalAdmission { _gates: Vec::new(), _slots: Vec::new() };
    // Use the historical slot itself as the common admission lock. Two
    // same-locator callers must serialize even if their KnownFolder views differ.
    for prior in predecessors {
        admission._slots.push(Lease::try_acquire(&prior.slot, "wsl_slot_v2")?
            .ok_or(ApplyCurrentReadError::Busy(ApplyCurrentLease::Slot))?);
    }
    let recheck = || -> Result<SlotLookup> {
        namespace.recheck()?;
        let fresh = lookup_live(namespace, bound)?;
        checked_clean_observation(bound, &fresh, expected)?;
        Ok(fresh)
    };
    let fresh = recheck()?;
    let enrolled_lease = fresh.selected.as_ref().map(|(slot, _, _)| {
        Lease::try_acquire(slot, "wsl_slot_v2")?.ok_or(ApplyCurrentReadError::Busy(ApplyCurrentLease::Slot))
    }).transpose()?;
    // In particular, re-read the exact already-enrolled revision under the
    // fresh slot lease before retrying a deployment which never became applied.
    let fresh = recheck()?;
    let target = bound.binding()?;
    for prior in &fresh.predecessors {
        let first = prior.deployments.first().ok_or("RecoveryRequired: historical deployment custody absent")?;
        if prior.deployments.iter().any(|deployment| deployment.gate != first.gate) {
            return Err("RecoveryRequired: historical runtime gate custody differs".into());
        }
        admission._gates.push(runtime_gate::write(&prior.slot, &first.gate.native_id)?);
        gateway_rules::require_historical_rule_absence(&prior.slot, &prior.deployments,
            gateway.runner, gateway.cancel).map_err(|error| error.to_string())?;
    }
    recheck()?;
    bound.revalidate_context()?;
    bound.exe.recheck()?;
    bound.archive.recheck()?;
    if hash(&bound.exe.read_snapshot()?) != target.executable_digest
        || bound.archive.read_snapshot()? != bound.bytes || bound.binding()? != target {
        return Err("CurrentChanged: clean Desktop changed while receiving historical custody".into());
    }
    if gateway.cancel.load(Ordering::SeqCst) {
        return Err("Cancelled: clean replacement admission".into());
    }
    Ok((admission, enrolled_lease))
}

impl Authority {
    fn open(bound: &BoundInstallation, enroll: bool, recover: bool) -> Result<Self> {
        Self::open_inner(bound, enroll, recover, None, None, None).map_err(ApplyCurrentReadError::into_owner_error)
    }
    fn open_vendor_update(bound: &BoundInstallation, expected: &str) -> Result<Self> {
        Self::open_inner(bound, false, false, Some(expected), None, None).map_err(ApplyCurrentReadError::into_owner_error)
    }
    fn open_for_apply(bound: &BoundInstallation, enroll: bool, expected: Option<&ApplyCurrentObservation>) -> Result<Self> {
        Self::open_for_apply_with_history(bound, enroll, expected, None)
    }
    fn open_for_apply_with_history(bound: &BoundInstallation, enroll: bool, expected: Option<&ApplyCurrentObservation>,
        history: Option<GatewayRecoveryContext<'_>>) -> Result<Self> {
        let enroll = match expected {
            None => return Self::open(bound, enroll, false),
            Some(ApplyCurrentObservation::Absent) if enroll => true,
            Some(ApplyCurrentObservation::CleanInstallation(clean)) if enroll => clean.enrolled.is_none(),
            Some(ApplyCurrentObservation::Settled { .. }) => false,
            Some(_) => return Err("CurrentChanged: operation requires an exact settled Current".into()),
        };
        Self::open_inner(bound, enroll, false, None, expected, history).map_err(ApplyCurrentReadError::into_owner_error)
    }
    fn open_inner(bound: &BoundInstallation, enroll: bool, recover: bool, vendor_expected: Option<&str>,
        apply_expected: Option<&ApplyCurrentObservation>, history: Option<GatewayRecoveryContext<'_>>)
        -> Result<Self, ApplyCurrentReadError> {
        let (known, product_path, namespace_path) = namespace_paths(bound)?;
        let namespace_lock = Lease::try_acquire(&known, "wsl_namespace_v2")?
            .ok_or(ApplyCurrentReadError::Busy(ApplyCurrentLease::Namespace))?;
        if !enroll && !namespace_path.exists() {
            return Err(if apply_expected.is_some() {
                "CurrentChanged: expected installation namespace is absent"
            } else { "UnreceivedInstallation: canonical authority absent" }.into());
        }
        let mut footprint = Vec::new();
        // Retain predecessor ownership through Bootstrap readback and enrollment
        // publication, including calls in the other KnownFolder view.
        let mut historical_admission = None;
        let result = (|| -> Result<_, ApplyCurrentReadError> {
            for path in [&product_path, &namespace_path] {
                if !path.exists() {
                    if !enroll {
                        return Err("UnreceivedInstallation: canonical authority absent".into());
                    }
                    create_private_dir(path)?;
                    footprint.push(path.clone());
                }
            }
            #[cfg(test)]
            if TEST_BOOTSTRAP_FAILURE.with(|v| v.replace(false)) {
                return Err("injected B1 post-directory receiving failure".into());
            }
            let product =
                CheckedPath::open(&product_path, PathKind::Directory, PathPurpose::Review)?;
            bound.check_state_parent(&product.file)?;
            let namespace =
                CheckedPath::open(&namespace_path, PathKind::Directory, PathPurpose::Review)?;
            private(&namespace.file)?;
            let found = lookup_live(&namespace, bound)?;
            if let Some((_, current, _)) = &found.selected {
                if current.mode == Mode::Bootstrap {
                    if let Some(expected) = current.clean_predecessors_sha256 {
                        if clean_predecessor_digest(&found)? != expected {
                            return Err("RecoveryRequired: retained clean bootstrap predecessors differ".into());
                        }
                    }
                }
            }
            let mut enrolled_lease = None;
            if let Some(expected @ (ApplyCurrentObservation::CleanInstallation(_) |
                ApplyCurrentObservation::CleanInstallationPending(_))) = apply_expected {
                if recover != matches!(expected, ApplyCurrentObservation::CleanInstallationPending(_)) {
                    return Err("RecoveryRequired: clean admission does not match the selected operation".into());
                }
                checked_clean_observation(bound, &found, expected)?;
                let gateway = history.ok_or("RecoveryRequired: clean replacement requires historical gateway receiving")?;
                let (admitted, lease) = admit_clean_predecessors(&namespace, bound, &found.predecessors, expected, gateway)?;
                historical_admission = Some(admitted);
                enrolled_lease = lease;
            } else if found.is_clean_replacement() {
                return Err("MaintenanceRequired: clean Apply requires exact historical receiving".into());
            } else if recover && clean_recovery_observation(bound, &found)?.is_some() {
                return Err("RecoveryRequired: pending clean installation requires exact historical admission".into());
            }
            let (slot, current, digest) = match found.selected {
                Some((slot, current, digest)) => {
                    if matches!(apply_expected, Some(ApplyCurrentObservation::Absent)) {
                        return Err("CurrentChanged: installation was enrolled before Apply admission".into());
                    }
                    current.require_operation_authority()?;
                    (slot, current, digest)
                }
                None => {
                    if !enroll {
                        return Err(if apply_expected.is_some() {
                            "CurrentChanged: expected installation slot is absent"
                        } else { "UnreceivedInstallation: no canonical slot" }.into());
                    }
                    if desktop_hook::inspect_archive(&bound.bytes)
                        .map_err(|e| e.to_string())?
                        .hook_status
                        != desktop_hook::HookStatus::Prepared
                    {
                        return Err(
                            "UnreceivedInstallation: hooked/unknown target cannot enroll pristine"
                                .into(),
                        );
                    }
                    let id = unique_id()?;
                    let slot_path = namespace.path.join(&id);
                    create_private_dir(&slot_path)?;
                    footprint.push(slot_path.clone());
                    let slot =
                        CheckedPath::open(&slot_path, PathKind::Directory, PathPurpose::Review)?;
                    private(&slot.file)?;
                    let current = Current {
                        schema: 2,
                        slot_id: id,
                        revision: 1,
                        locator: bound.root.locator.clone(),
                        binding: bound.binding()?,
                        mode: Mode::Bootstrap,
                        active_operation: None,
                        settled: None,
                        runtime_deployment: DeploymentField::Absent,
                        clean_predecessors_sha256: match apply_expected {
                            Some(ApplyCurrentObservation::CleanInstallation(expected)) => Some(expected.predecessors_sha256),
                            _ => None,
                        },
                    };
                    let bytes = json(&current)?;
                    write_private(&slot.path.join("current.json"), &bytes)?;
                    (slot, current, hash(&bytes))
                }
            };
            #[cfg(test)]
            if TEST_BOOTSTRAP_SLOT_FAILURE.with(|v| v.replace(false)) {
                return Err("injected B1 post-current initialization receiving failure".into());
            }
            let lease = match enrolled_lease {
                Some(lease) => lease,
                None => Lease::try_acquire(&slot, "wsl_slot_v2")?
                    .ok_or(ApplyCurrentReadError::Busy(ApplyCurrentLease::Slot))?,
            };
            if let Some(expected @ ApplyCurrentObservation::Settled { .. }) = apply_expected {
                let (current, digest) = receive_current(&slot)?;
                if &settled_apply_current(&current, &digest)? != expected {
                    return Err("CurrentChanged: installation slot or Current digest differs before Apply admission".into());
                }
                return Ok((product, namespace, slot, current, digest, lease));
            }
            Ok((product, namespace, slot, current, digest, lease))
        })();
        let (product, namespace, slot, current, digest, lease) = result.map_err(|e| {
            if footprint.is_empty() {
                e
            } else {
                format!("PreparationIncomplete: {}; preserved bootstrap footprint={footprint:?}", e.into_owner_error()).into()
            }
        })?;
        drop(namespace_lock);
        let mut a = Self {
            known,
            _product: product,
            namespace,
            slot,
            lease,
            current,
            digest,
            runtime_write: None,
            _clean_history: historical_admission,
        };
        if a.current.mode == Mode::Pending && !recover {
            return Err(format!(
                "RecoveryRequired: slot {} operation {} is Pending",
                a.current.slot_id,
                a.current.active_operation.as_ref().unwrap().id
            ).into());
        }
        if a.current.mode == Mode::Bootstrap && recover {
            return Ok(a);
        }
        if a.current.mode == Mode::Bootstrap {
            // Fresh initialization only; interrupted Bootstrap is never resumed implicitly.
            if !footprint.contains(&a.slot.path) {
                return Err("PreparationIncomplete: existing Bootstrap requires explicit initialization recovery".into());
            }
            let target = TargetState {
                digest: hash(&bound.bytes),
                metadata: identity(&bound.archive.file)?,
            };
            let evidence = a.evidence_dir("enrollment")?;
            let r = a.save(
                &evidence,
                "enrollment.json",
                &json(&enrollment_evidence(&a.current, target.clone()))?,
            )?;
            let mut c = a.current.clone();
            c.revision = c
                .revision
                .checked_add(1)
                .ok_or("canonical revision overflow")?;
            c.mode = Mode::SettledUnchanged;
            c.settled = Some(Settled {
                target,
                applied: None,
                evidence: r,
            });
            a.publish(c)?;
        }
        if !recover {
            if let Some(expected) = vendor_expected {
                if a.digest != expected || a.current.mode != Mode::SettledApplied
                    || !ordinal(&a.current.locator, &bound.root.locator)?
                    || a.current.binding == bound.binding()? {
                    return Err("UpdatePending: selected vendor update does not bind the expected settled prior incarnation".into());
                }
                a.current.runtime_deployment.received()?.receive_receipt(&a.slot)?;
            } else {
                a.check_bound(bound)?;
            }
        }
        Ok(a)
    }
    fn check_bound(&self, bound: &BoundInstallation) -> Result<()> {
        if self.current.binding != bound.binding()? {
            return Err("UpdatePending: native installation incarnation changed".into());
        }
        if self.current.mode == Mode::Pending || self.current.mode == Mode::Bootstrap {
            return Err("RecoveryRequired: installation not settled".into());
        }
        Ok(())
    }
    fn admit_maintenance_gate(&mut self) -> Result<()> {
        if let DeploymentField::Present(Some(deployment)) = &self.current.runtime_deployment {
            if self.runtime_write.is_none() {
                self.runtime_write = Some(runtime_gate::write(&self.slot, &deployment.gate.native_id)?);
                let (_, digest) = receive_current(&self.slot)?;
                if digest != self.digest { return Err("RecoveryRequired: current changed during writer admission".into()); }
            }
        }
        Ok(())
    }
    fn evidence_dir(&self, prefix: &str) -> Result<PathBuf> {
        let path = self.slot.path.join(format!("{prefix}-{}", unique_id()?));
        create_private_dir(&path)?;
        Ok(path)
    }
    fn save(&self, dir: &Path, name: &str, bytes: &[u8]) -> Result<EvidenceRef> {
        let p = dir.join(name);
        write_private(&p, bytes)?;
        let relative = p
            .strip_prefix(&self.slot.path)
            .map_err(|_| "owned evidence location")?;
        Ok(EvidenceRef {
            path: relative
                .to_str()
                .ok_or("evidence path encoding")?
                .replace('\\', "/"),
            digest: hash(bytes),
        })
    }

    /// Evidence whose canonical name is a positive producer witness on restart.
    fn save_tagged_evidence(&self, dir: &Path, name: &str, bytes: &[u8])
        -> std::result::Result<(EvidenceRef, ObjectId), MetadataFailure> {
        let checked = (|| -> Result<_> {
            let parent = CheckedPath::open(dir, PathKind::Directory, PathPurpose::Review)?;
            if !self.slot.contains(&parent)? {
                return Err("tagged receipt parent lies outside its slot".into());
            }
            let destination = parent.path.join(name);
            if CheckedPath::observe_review_file(&destination)?.is_some() {
                return Err("tagged receipt canonical name is occupied; preserve it".into());
            }
            let relative = destination.strip_prefix(&self.slot.path)
                .map_err(|_| "tagged receipt location")?.to_str()
                .ok_or("tagged receipt locator encoding")?.replace('\\', "/");
            let stage = OsString::from(format!(".{name}.{}.authored-stage", unique_id()?));
            Ok((parent, EvidenceRef { path: relative, digest: hash(bytes) }, stage))
        })().map_err(|cause| MetadataFailure::unacquired("tagged receipt admission", cause))?;
        let (parent, reference, stage) = checked;
        let id = publish_authored_slot_receipt(&parent, &stage, OsStr::new(name), bytes, || {
            self.slot.recheck()?;
            let (current, digest) = receive_current(&self.slot)?;
            if digest != self.digest || current.slot_id != self.current.slot_id {
                return Err("tagged receipt Current changed before publication".into());
            }
            Ok(())
        })?;
        Ok((reference, id))
    }

    fn retain_tagged_current(&self) -> std::result::Result<HeldTaggedCurrent, MetadataFailure> {
        let bytes = read_private(&self.slot.path.join("current.json"))
            .map_err(|cause| MetadataFailure::unacquired("tagged Current source", cause))?;
        if hash(&bytes) != self.digest {
            return Err(MetadataFailure::unacquired(
                "tagged Current source", "Current changed before tagged retention".into(),
            ));
        }
        let name = format!("current.previous.{}.json", self.current.revision);
        let currentness = || -> Result<()> {
            self.slot.recheck()?;
            let (current, digest) = receive_current(&self.slot)?;
            if digest != self.digest || current.slot_id != self.current.slot_id
                || current.revision != self.current.revision {
                return Err("Current changed during unlinked history durability receiving".into());
            }
            Ok(())
        };
        let existing = CheckedPath::observe_review_file(&self.slot.path.join(&name))
            .map_err(|cause| MetadataFailure::unacquired("tagged Current retention observation", cause))?;
        if let Some(observed) = existing {
            let native_id = observed.native_id();
            let reference = EvidenceRef { path: name.clone(), digest: self.digest.clone() };
            let evidence = DurableTaggedCurrent { reference, native_id };
            let held = currentness().and_then(|()|
                ResyncedCurrentHistory::receive(&self.slot, OsStr::new(&name), observed, &bytes, currentness)
            ).map_err(|cause| {
                let mut failure = MetadataFailure::unacquired("unlinked Current history durability", cause);
                failure.evidence = serde_json::json!({"observedHistory":evidence,"durable":false});
                failure
            })?;
            return Ok(HeldTaggedCurrent::bind(&self.slot, evidence, TaggedCurrentPin::Resynced(held)));
        }
        let (reference, native_id) = self.save_tagged_evidence(&self.slot.path, &name, &bytes)?;
        let evidence = DurableTaggedCurrent { reference, native_id };
        let (pin, _) = pin_durable_tagged_current(&self.slot, &evidence).map_err(|cause| {
            let mut failure = MetadataFailure::unacquired("tagged Current held readback", cause);
            failure.evidence = serde_json::json!({"observedHistory":evidence,"durable":true,"heldReadback":false});
            failure
        })?;
        Ok(HeldTaggedCurrent::bind(&self.slot, evidence, TaggedCurrentPin::Review(pin)))
    }
    fn retain_current(&self) -> Result<EvidenceRef> {
        let path = self
            .slot
            .path
            .join(format!("current.previous.{}.json", self.current.revision));
        let bytes = read_private(&self.slot.path.join("current.json"))?;
        if hash(&bytes) != self.digest {
            return Err("current changed before prior-state retention".into());
        }
        match fs::symlink_metadata(NativeFsPath::from_path(&path)?.as_path()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => write_private(&path, &bytes)?,
            Ok(_) => {
                if read_private(&path)? != bytes {
                    return Err("prior-current immutable evidence conflict".into());
                }
            }
            Err(e) => return Err(io("prior-current observation", e)),
        }
        Ok(EvidenceRef {
            path: path.file_name().unwrap().to_str().unwrap().into(),
            digest: hash(&bytes),
        })
    }
    fn publish(&mut self, next: Current) -> Result<()> {
        self.publish_with_namespace(next, None, || Ok(()))
    }
    fn publish_with_namespace(&mut self, next: Current, wait: Option<&dyn Fn() -> Result<()>>,
        before_write: impl FnOnce() -> Result<()>) -> Result<()> {
        self.publish_with_retention(next, wait, before_write, None)
    }

    fn publish_with_retention(&mut self, next: Current, wait: Option<&dyn Fn() -> Result<()>>,
        before_write: impl FnOnce() -> Result<()>, mut retention: Option<&mut HeldTaggedCurrent>) -> Result<()> {
        self.current.require_operation_authority()?;
        next.require_operation_authority()?;
        if (matches!(self.current.runtime_deployment, DeploymentField::Present(Some(_)))
            || matches!(next.runtime_deployment, DeploymentField::Present(Some(_))))
            && self.runtime_write.is_none() {
            return Err("MaintenanceRequired: exclusive runtime gate is not retained".into());
        }
        let _namespace = match wait {
            Some(check) => wait_for_native_lease("publication namespace", check,
                || Lease::try_acquire(&self.known, "wsl_namespace_v2"))?,
            None => Lease::acquire(&self.known, "wsl_namespace_v2")?,
        };
        self.slot.recheck()?;
        self.namespace.recheck()?;
        let (actual, digest) = receive_current_with_hold(&self.slot, retention.as_deref())?;
        if digest != self.digest || actual.revision != self.current.revision {
            return Err("RecoveryRequired: current changed before publication".into());
        }
        if next.revision
            != self
                .current
                .revision
                .checked_add(1)
                .ok_or("revision overflow")?
            || next.slot_id != self.current.slot_id
        {
            return Err("current publication binding conflict".into());
        }
        current_shape(&next, &next.slot_id)?;
        if let Some(check) = wait { check()?; }
        before_write()?;
        if let Some(check) = wait { check()?; }
        if let Some(retention) = retention.as_deref() {
            if retention.evidence.reference.path != format!("current.previous.{}.json", self.current.revision)
                || retention.evidence.reference.digest != self.digest {
                return Err("tagged publication prior Current binding differs".into());
            }
            retention.read(&self.slot, &retention.evidence)?;
        } else {
            self.retain_current()?;
        }
        let path = self
            .slot
            .path
            .join(format!("current.next.{}", next.revision));
        let bytes = json(&next)?;
        let successor = retention.as_ref().map(|_| (next.slot_id.clone(), Sha256::digest(&bytes).into()));
        write_private(&path, &bytes)?;
        let checked: Current = decode(&read_private(&path)?)?;
        if json(&checked)? != bytes {
            return Err("current next receiving mismatch".into());
        }
        // No conflicting leaf handles remain; ancestors and slot lease are retained.
        let from = NativeFsPath::from_path(&path)?;
        let to = NativeFsPath::from_path(&self.slot.path.join("current.json"))?;
        #[cfg(test)]
        if retention.is_some() {
            TEST_TAGGED_CURRENT_RENAME_CALLS.with(|value| value.set(value.get() + 1));
        }
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 1) } == 0 {
            return Err(io(
                "RecoveryRequired: current replacement",
                std::io::Error::last_os_error(),
            ));
        }
        if let Some(retention) = retention.as_deref_mut() {
            retention.published_successor = successor;
        }
        #[cfg(test)]
        if retention.is_some() && TEST_TAGGED_CURRENT_POST_RENAME_FAILURE.with(|value| value.replace(false)) {
            return Err("synthetic first tagged Current readback failure after rename".into());
        }
        let (actual, digest) = receive_current_with_hold(&self.slot, retention.as_deref())?;
        if digest != hash(&bytes) {
            return Err("RecoveryRequired: current publication readback mismatch".into());
        }
        self.current = actual;
        self.digest = digest;
        Ok(())
    }

    fn apply_current(&self) -> Result<ApplyCurrentObservation> {
        settled_apply_current(&self.current, &self.digest)
    }

    fn recovery_completion(&self, message: &'static str) -> Result<RecoveryCompletion> {
        let current_sha256 = hex::decode(&self.digest).map_err(|_| "current digest encoding")?
            .try_into().map_err(|_| "current digest length")?;
        Ok(RecoveryCompletion {
            message, slot_id: self.current.slot_id.clone(), current_sha256,
            explicit_archive: None, explicit_gateway: None,
        })
    }
}

fn pin_durable_tagged_current(slot: &CheckedPath, proof: &DurableTaggedCurrent) -> Result<(CheckedPath, Vec<u8>)> {
    let relative = Path::new(&proof.reference.path);
    if relative.file_name() != Some(relative.as_os_str()) {
        return Err("tagged prior Current is not a slot leaf".into());
    }
    let pin = CheckedPath::open(&slot.path.join(relative), PathKind::File, PathPurpose::Review)?;
    private(&pin.file)?;
    if !slot.contains(&pin)? || pin.native_id() != proof.native_id {
        return Err("tagged prior Current native identity differs".into());
    }
    let bytes = pin.read_snapshot()?;
    if hash(&bytes) != proof.reference.digest {
        return Err("tagged prior Current digest differs".into());
    }
    Ok((pin, bytes))
}

fn read_durable_tagged_current(
    slot: &CheckedPath, proof: &DurableTaggedCurrent, hold: Option<&HeldTaggedCurrent>,
) -> Result<Vec<u8>> {
    if let Some(hold) = hold.filter(|hold| hold.evidence.reference.path == proof.reference.path) {
        return hold.read(slot, proof);
    }
    Ok(pin_durable_tagged_current(slot, proof)?.1)
}

#[cfg(test)]
#[test]
#[ignore = "requires an explicitly owned Windows fixture root, synthetic Pending metadata only"]
fn tagged_sync_failure_preserves_pending_and_only_qualified_orphan_history_is_received() -> Result<()> {
    let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT")
        .ok_or("explicit fixture parent required")?);
    let directory = rollback_fixture_directory(&parent)?;
    let slot_id = unique_id()?;
    let slot_path = directory.join(&slot_id);
    create_private_dir(&slot_path)?;
    let open = |path| CheckedPath::open(path, PathKind::Directory, PathPurpose::Review);
    let slot = open(&slot_path)?;
    let object = slot.native_id();
    let mut current = Current {
        schema: 2, slot_id, revision: 1, locator: slot.locator.clone(), mode: Mode::Bootstrap,
        binding: Binding {
            parent: object.clone(), root: object.clone(), resources: object.clone(), executable: object.clone(), archive: object,
            executable_digest: hash(b"fixture executable"), archive_digest: hash(b"fixture prior"),
            archive_metadata: FileIdentity { volume: 1, index: 2, size: 13, attributes: 0,
                creation: 11, write: 12, security_descriptor: vec![] },
        },
        active_operation: None, settled: None, runtime_deployment: DeploymentField::Absent,
        clean_predecessors_sha256: None,
    };
    let initial = json(&current)?;
    write_private(&slot_path.join("current.json"), &initial)?;
    let lease = Lease::acquire(&slot, "wsl_slot_v2")?;
    let mut authority = Authority {
        known: open(&directory)?, _product: open(&directory)?, namespace: open(&directory)?,
        slot, lease, current: current.clone(), digest: hash(&initial), runtime_write: None, _clean_history: None,
    };
    let mut retained = authority.retain_tagged_current().map_err(|error| error.to_string())?;
    let operation_id = unique_id()?;
    let evidence_dir = authority.evidence_dir("fixture")?;
    let intent = Intent {
        schema: 2, slot_id: current.slot_id.clone(), operation_id: operation_id.clone(),
        kind: OperationKind::Revert, expected_current_digest: authority.digest.clone(),
        prior_current: retained.evidence.reference.clone(), binding: current.binding.clone(),
        layout: LayoutBinding { workspace: slot_path.clone(), workspace_id: authority.slot.native_id(),
            staged: slot_path.join("fixture.stage"), original_backup: slot_path.join("fixture.original"),
            displaced_backup: slot_path.join("fixture.displaced") },
        preimage: authority.save(&evidence_dir, "preimage", b"fixture prior")?,
        candidate: None, review_manifest: None, review_manifest_digest: None, prior_applied: None, legacy: None,
        explicit_rollback: Some(ExplicitRollbackIntent {
            version: 2, original_settings_sha256: [1; 32], commitment_sha256: [2; 32],
            provider_open_spelling: None, prior_current_native_id: Some(retained.evidence.native_id.clone()),
        }),
    };
    current.revision += 1;
    current.mode = Mode::Pending;
    current.active_operation = Some(Operation {
        id: operation_id, kind: OperationKind::Revert, intent: authority.save(&evidence_dir, "intent.json", &json(&intent)?)?,
        prior_current_digest: authority.digest.clone(),
    });
    authority.publish_with_retention(current, None, || Ok(()), Some(&mut retained))?;
    let active = authority.current.active_operation.as_ref().unwrap();
    let mut unknown_tag = intent.explicit_rollback.clone().unwrap();
    unknown_tag.version = 3;
    assert!(unknown_tag.receive_prior_current(&authority.slot, &intent.prior_current)
        .unwrap_err().contains("generation is unsupported"));
    let mut settled = authority.current.clone();
    settled.revision += 1;
    settled.mode = Mode::SettledReverted;
    let target = TargetState {
        digest: settled.binding.archive_digest.clone(), metadata: settled.binding.archive_metadata.clone(),
    };
    let forged = Outcome {
        schema: 2, slot_id: settled.slot_id.clone(), operation_id: active.id.clone(),
        intent: active.intent.clone(), native_call: NativeCall::ReturnedSuccess, target: target.clone(),
        applied: None, layout: intent.layout.clone(), explicit_revert: None,
    };
    assert!(validate_outcome(&authority.slot, &settled, &forged)
        .unwrap_err().contains("required exact outcome proof"));
    for leaf in ["failure.json", "outcome.json", "retirement-cutoff.json", "completed-1.json"] {
        let bytes = b"fixture complete receipt bytes";
        fail_next_authored_capture_after_write();
        fail_next_authored_receiving_sync();
        let failure = authority.save_tagged_evidence(&evidence_dir, leaf, bytes)
            .expect_err("sync failure must preserve its stage");
        assert_eq!(failure.live.len(), 1);
        assert!(failure.cause.contains("synthetic authored receiving sync failure"));
        assert!(CheckedPath::observe_review_file(&evidence_dir.join(leaf))?.is_none());
        let (current, digest) = receive_current(&authority.slot)?;
        assert_eq!(current.mode, Mode::Pending);
        assert_eq!(digest, authority.digest);
        if leaf == "failure.json" {
            let orphan = failure.live[0].fixture_role_and_path().1.ok_or("fixture stage locator absent")?.to_owned();
            drop(failure);
            let orphan_id = CheckedPath::open(&orphan, PathKind::File, PathPurpose::Review)?.native_id();
            let native_calls = TEST_NATIVE_CALLS.with(|value| value.get());
            let (_, winner) = authority.save_tagged_evidence(&evidence_dir, leaf, bytes)
                .map_err(|error| error.to_string())?;
            let collision = authority.save_tagged_evidence(&evidence_dir, leaf, b"different fixture receipt")
                .expect_err("canonical receipt already exists");
            assert!(collision.live.is_empty());
            let published = CheckedPath::open(&evidence_dir.join(leaf), PathKind::File, PathPurpose::Review)?;
            assert_eq!(published.native_id(), winner);
            assert_eq!(published.read_snapshot()?, bytes);
            let old = CheckedPath::open(&orphan, PathKind::File, PathPurpose::Review)?;
            assert_eq!(old.native_id(), orphan_id);
            assert_eq!(old.read_snapshot()?, bytes);
            assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), native_calls);
        }
    }
    fail_next_authored_capture_after_write();
    fail_next_authored_receiving_sync();
    let failure = authority.retain_tagged_current().err().ok_or("tagged history sync failure was accepted")?;
    assert_eq!(failure.live.len(), 1);
    let untrusted = slot_path.join("current.previous.2.json");
    assert!(CheckedPath::observe_review_file(&untrusted)?.is_none());
    let same_bytes = read_private(&slot_path.join("current.json"))?;
    write_private(&untrusted, &same_bytes)?;
    let orphan_id = CheckedPath::open(&untrusted, PathKind::File, PathPurpose::Review)?.native_id();
    fail_next_authored_receiving_sync();
    let refused = authority.retain_tagged_current().unwrap_err();
    assert!(refused.cause.contains("synthetic unlinked Current history sync failure"));
    assert_eq!(read_private(&untrusted)?, same_bytes);
    let replaced = slot_path.join("fixture-raced-previous");
    let foreign = slot_path.join("fixture-foreign-previous");
    absent(&replaced)?;
    absent(&foreign)?;
    let (path_for_swap, held_original, bytes_for_swap) = (untrusted.clone(), replaced.clone(), same_bytes.clone());
    before_test_resync_writer_open(move || {
        fs::rename(&path_for_swap, held_original).unwrap();
        write_private(&path_for_swap, &bytes_for_swap).unwrap();
    });
    let refused = authority.retain_tagged_current().unwrap_err();
    assert!(refused.cause.contains("held Current history locator or identity changed"));
    fs::rename(&untrusted, &foreign).map_err(|error| error.to_string())?;
    fs::rename(&replaced, &untrusted).map_err(|error| error.to_string())?;
    let observed = CheckedPath::open(&untrusted, PathKind::File, PathPurpose::Review)?;
    let drift = ResyncedCurrentHistory::receive(
        &authority.slot, OsStr::new("current.previous.2.json"), observed, &same_bytes,
        || Err("synthetic Current drift".into()),
    );
    assert!(matches!(drift, Err(cause) if cause == "synthetic Current drift"));
    assert_eq!(CheckedPath::open(&untrusted, PathKind::File, PathPurpose::Review)?.native_id(), orphan_id);
    let mut held = authority.retain_tagged_current().map_err(|error| error.to_string())?;
    assert!(matches!(held.pin, TaggedCurrentPin::Resynced(_)));
    assert_eq!(held.evidence.native_id, orphan_id);
    assert!(pin_durable_tagged_current(&authority.slot, &held.evidence).is_err());
    assert_eq!(read_durable_tagged_current(&authority.slot, &held.evidence, Some(&held))?, same_bytes);
    assert!(OpenOptions::new().write(true).share_mode(READ | WRITE | DELETE).open(&untrusted).is_err());
    let preserved = slot_path.join("fixture-preserved-previous");
    absent(&preserved)?;
    assert!(fs::rename(&untrusted, &preserved).is_err());
    let mut foreign_proof = held.evidence.clone();
    foreign_proof.native_id.file[15] ^= 1;
    assert!(read_durable_tagged_current(&authority.slot, &foreign_proof, Some(&held)).is_err());
    let operation = authority.current.active_operation.as_ref().unwrap();
    let mut next = authority.current.clone();
    next.revision += 1;
    next.mode = Mode::SettledApplied;
    next.active_operation = None;
    let applied = archive_install::AppliedArchive {
        record_version: 1, target: slot_path.join("fixture.asar"),
        original: target.metadata.clone(), pre_digest: target.digest.clone(),
        post: target.metadata.clone(), post_digest: target.digest.clone(),
        original_backup: slot_path.join("fixture-original"),
        original_backup_identity: target.metadata.clone(),
        displaced_backup: slot_path.join("fixture-displaced"), displaced_identity: target.metadata.clone(),
    };
    let resolution = Settlement::Resolution(Resolution {
        schema: 2, slot_id: next.slot_id.clone(), resolves_operation_id: operation.id.clone(),
        intent_digest: operation.intent.digest.clone(), expected_current_digest: authority.digest.clone(),
        pending_current: held.evidence.reference.clone(), pending_native_id: Some(orphan_id),
        failure: None, decision: ResolutionDecision::NoNativeCallConfirmed, observations: Vec::new(),
        outcome: Outcome { native_call: NativeCall::NotCalled, applied: Some(applied.clone()), ..forged },
    });
    next.settled = Some(Settled {
        target, applied: Some(applied),
        evidence: authority.save(&evidence_dir, "fixture-resolution.json", &json(&resolution)?)?,
    });
    let expected_current = hash(&json(&next)?);
    let rename_calls = TEST_TAGGED_CURRENT_RENAME_CALLS.with(|value| value.get());
    let native_calls = TEST_NATIVE_CALLS.with(|value| value.get());
    TEST_TAGGED_CURRENT_POST_RENAME_FAILURE.with(|value| value.set(true));
    let first = authority.publish_with_retention(next, None, || Ok(()), Some(&mut held));
    assert!(matches!(first, Err(cause) if cause == "synthetic first tagged Current readback failure after rename"));
    assert_eq!(authority.current.mode, Mode::Pending);
    assert!(receive_current(&authority.slot).is_err());
    let (observed, digest) = receive_current_with_hold(&authority.slot, Some(&held))?;
    assert_eq!(observed.mode, Mode::SettledApplied);
    assert_eq!(digest, expected_current);
    let exact = held.evidence.clone();
    held.evidence.native_id.file[15] ^= 1;
    assert!(receive_current_with_hold(&authority.slot, Some(&held)).is_err());
    held.evidence = exact;
    assert_eq!(TEST_TAGGED_CURRENT_RENAME_CALLS.with(|value| value.get()), rename_calls + 1);
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), native_calls);
    let linked = held.evidence.clone();
    drop(held);
    receive_current(&authority.slot)?;
    fs::rename(&untrusted, &preserved).map_err(|error| error.to_string())?;
    write_private(&untrusted, &same_bytes)?;
    assert!(pin_durable_tagged_current(&authority.slot, &linked).is_err());
    assert!(receive_current(&authority.slot).is_err());
    assert_eq!(read_private(&untrusted)?, same_bytes);
    Ok(())
}

pub(crate) struct PreparedMaintenance<'a, W: MaintenanceWindow> {
    bound: BoundInstallation,
    authority: Authority,
    layout: NativeLayout,
    review: Option<ReviewedArchive>,
    window: &'a mut W,
    kind: OperationKind,
    id: String,
    explicit_revert: Option<ExplicitRevertGuard>,
    explicit_actual: Option<ExplicitArchiveEvidence>,
}

#[derive(Debug)]
pub(super) struct ExplicitArchiveEvidence {
    pub(super) operation_id: String,
    pub(super) native_call: NativeCall,
    failure: Option<archive_install::InstallFailure>,
    verified_outcome: Option<Outcome>,
    receipt_publication: Option<MetadataFailure>,
    publication_history: Option<HeldTaggedCurrent>,
    publication_received: bool,
    pub(super) persistence_failed: bool,
}
impl ExplicitArchiveEvidence {
    pub(super) fn needs_custody_hold(&self) -> bool {
        self.persistence_failed || self.publication_history.is_some()
    }

    pub(super) fn publication_received(&self) -> bool {
        self.publication_received
    }

    pub(super) fn archive_restored_by_received_publication(&self) -> bool {
        self.publication_received && self.verified_outcome.is_some()
    }
}

fn hold_explicit_archive_publication(
    actual: Option<&mut ExplicitArchiveEvidence>,
    error: MetadataFailure,
) -> String {
    let cause = error.to_string();
    if let Some(actual) = actual {
        actual.persistence_failed = true;
        actual.receipt_publication = Some(error);
    }
    cause
}

fn hold_tagged_publication(
    custody: Option<&mut TaggedPublicationCustody>,
    error: MetadataFailure,
) -> String {
    let cause = error.to_string();
    if let Some(custody) = custody { custody.receipt = Some(error); }
    cause
}

fn persist_archive_outcome(
    actual: Option<&mut ExplicitArchiveEvidence>,
    outcome: Outcome,
    save: impl FnOnce(Outcome) -> Result<EvidenceRef>,
) -> Result<EvidenceRef> {
    let mut actual = actual;
    if let Some(actual) = actual.as_deref_mut() {
        if outcome.explicit_revert.is_some() {
            actual.verified_outcome = Some(outcome.clone());
        }
    }
    let evidence = save(outcome)?;
    if let Some(actual) = actual {
        actual.persistence_failed = false;
    }
    Ok(evidence)
}

#[cfg(test)]
#[test]
fn failed_explicit_outcome_persistence_retains_exact_typed_native_ids() {
    let postimage = ObjectId { volume: 8, file: [10; 16] };
    let displaced = ObjectId { volume: 8, file: [20; 16] };
    let mut actual = ExplicitArchiveEvidence {
        operation_id: "fixture-revert".into(), native_call: NativeCall::ReturnedSuccess,
        failure: None, verified_outcome: None, receipt_publication: None, publication_history: None,
        publication_received: false, persistence_failed: true,
    };
    let outcome = Outcome {
        schema: 3, slot_id: "fixture-slot".into(), operation_id: actual.operation_id.clone(),
        intent: EvidenceRef { path: "fixture-intent".into(), digest: "a".repeat(64) },
        native_call: NativeCall::ReturnedSuccess,
        target: TargetState {
            digest: "b".repeat(64),
            metadata: FileIdentity { volume: 8, index: 19, size: 31, attributes: 0,
                creation: 11, write: 12, security_descriptor: vec![] },
        },
        applied: None,
        layout: LayoutBinding {
            workspace: "fixture-work".into(), workspace_id: ObjectId { volume: 8, file: [30; 16] },
            staged: "fixture-stage".into(), original_backup: "fixture-backup".into(), displaced_backup: "fixture-displaced".into(),
        },
        explicit_revert: Some(ExplicitRevertIdentities {
            postimage: postimage.clone(), displaced: displaced.clone(), pending_retention: None,
        }),
    };
    let mut ordinary = outcome.clone();
    ordinary.schema = 2;
    ordinary.explicit_revert = None;
    assert!(serde_json::to_value(ordinary).unwrap().get("explicitRevert").is_none());
    assert!(persist_archive_outcome(Some(&mut actual), outcome, |_| Err("synthetic write failure".into())).is_err());
    let ids = actual.verified_outcome.as_ref().unwrap().explicit_revert.as_ref().unwrap();
    assert_eq!(ids.postimage, postimage);
    assert_eq!(ids.displaced, displaced);
    assert!(actual.needs_custody_hold());
}

#[cfg(test)]
#[test]
fn not_called_archive_still_holds_unpersisted_native_evidence() {
    let evidence = ExplicitArchiveEvidence {
        operation_id: "fixture-revert".into(), native_call: NativeCall::NotCalled,
        failure: None, persistence_failed: true,
        verified_outcome: None,
        receipt_publication: None,
        publication_history: None,
        publication_received: false,
    };
    assert!(evidence.needs_custody_hold());
}

#[cfg(test)]
#[test]
#[ignore = "requires an explicit owned Windows fixture root, synthetic files only"]
fn missing_provider_checked_ancestor_distinguishes_two_native_branches() -> Result<()> {
    let parent = PathBuf::from(std::env::var_os("AG_RUNTIME_GATE_FIXTURE_PARENT")
        .ok_or("explicit fixture parent required")?);
    let fixture = rollback_fixture_directory(&parent)?;
    let prior = fixture.join("prior");
    let other = fixture.join("other");
    create_private_dir(&prior)?;
    create_private_dir(&other)?;
    let missing = prior.join("old-version").join("provider.exe");
    let witness = CheckedPath::receive_missing_review_ancestor(&missing)?;
    let same = prior.join("provider.exe");
    let different = other.join("provider.exe");
    write_private(&same, b"synthetic candidate A")?;
    write_private(&different, b"synthetic candidate B")?;
    let same = CheckedPath::open(&same, PathKind::File, PathPurpose::Review)?;
    let different = CheckedPath::open(&different, PathKind::File, PathPurpose::Review)?;
    assert!(witness.contains(&same)?);
    assert!(!witness.contains(&different)?);
    let refreshed = CheckedPath::receive_missing_review_ancestor(&missing)?;
    assert_eq!(witness.native_id(), refreshed.native_id());
    Ok(())
}
struct ExplicitRevertGuard {
    expected: ApplyCurrentObservation,
    saved_settings: [u8; 32],
    recovery: Option<ExplicitRollbackIntent>,
}
struct ContextWindow<'a, W: MaintenanceWindow> {
    context: Option<&'a AncestorAccessContext>,
    window: &'a mut W,
}
impl<W: MaintenanceWindow> MaintenanceWindow for ContextWindow<'_, W> {
    fn ensure_held(&mut self) -> Result<()> {
        if let Some(c) = self.context {
            c.revalidate()?;
        }
        self.window.ensure_held()
    }

    fn ensure_held_after_native(&mut self) -> Result<()> {
        if let Some(context) = self.context {
            context.revalidate()?;
        }
        self.window.ensure_held_after_native()
    }
}
fn workspace_r0(bound: &BoundInstallation, parent: Option<&Path>) -> Result<Option<CheckedPath>> {
    let (known, _, _) = namespace_paths(bound)?;
    if let Some(parent) = parent {
        let p = CheckedPath::open(parent, PathKind::Directory, PathPurpose::Review)?;
        private(&p.file)?;
        bound.outside(&p)?;
        if p.object.volume != bound.resources.object.volume {
            return Err(
                "RejectedBeforeBootstrap: workspace must share actual target volume".into(),
            );
        }
        return Ok(Some(p));
    }
    if known.object.volume != bound.resources.object.volume {
        return Err("RejectedBeforeBootstrap: explicit existing private --workspace-parent on target volume required".into());
    }
    Ok(None)
}
fn prepare<'a, W: MaintenanceWindow>(
    bound: BoundInstallation,
    review: Option<ReviewedArchive>,
    parent: Option<&Path>,
    window: &'a mut W,
    kind: OperationKind,
    expected: Option<&ApplyCurrentObservation>,
) -> Result<PreparedMaintenance<'a, W>> {
    let workspace =
        workspace_r0(&bound, parent).map_err(|e| format!("RejectedBeforeBootstrap: {e}"))?;
    if let Some(review) = &review {
        review.path.recheck()?;
    }
    let mut authority = Authority::open_for_apply(&bound, kind == OperationKind::Apply, expected)?;
    authority.admit_maintenance_gate()?;
    if let Some(review) = &review {
        if review.preimage != bound.bytes {
            return Err("review preimage differs from actual target".into());
        }
    }
    if kind == OperationKind::Apply && authority.current.mode == Mode::SettledApplied {
        return Err("AlreadyApplied: no new native operation".into());
    }
    if kind == OperationKind::Revert && authority.current.mode != Mode::SettledApplied {
        return Err("RevertConflict: canonical state is not applied".into());
    }
    if kind == OperationKind::Revert {
        if let DeploymentField::Present(Some(deployment)) = &authority.current.runtime_deployment {
            gateway_rules::require_no_owned_gateway_rules(&authority.slot, deployment)?;
        }
    }
    let workspace = match workspace {
        Some(p) => p,
        None => CheckedPath::open(
            &authority.slot.path,
            PathKind::Directory,
            PathPurpose::Review,
        )?,
    };
    private(&workspace.file)?;
    bound.outside(&workspace)?;
    if workspace.object.volume != bound.resources.object.volume {
        return Err(
            "PreparationIncomplete: actual slot/workspace volume differs from target".into(),
        );
    }
    let id = unique_id()?;
    let paths = InstallPaths {
        staged: workspace.path.join(format!("{id}.staged")),
        original_backup: workspace.path.join(format!("{id}.original")),
        displaced_backup: workspace.path.join(format!("{id}.displaced")),
    };
    for p in [
        &paths.staged,
        &paths.original_backup,
        &paths.displaced_backup,
    ] {
        absent(p)?;
    }
    window.ensure_held()?;
    bound.exe.recheck()?;
    bound.archive.recheck()?;
    let layout = NativeLayout {
        paths,
        workspace,
        resources: bound.resources.object.clone(),
        archive: bound.archive.object.clone(),
    };
    layout.verify(&bound.archive.path)?;
    Ok(PreparedMaintenance {
        bound,
        authority,
        layout,
        review,
        window,
        kind,
        id,
        explicit_revert: None,
        explicit_actual: None,
    })
}
pub(crate) fn prepare_apply<'a, W: MaintenanceWindow>(
    bound: BoundInstallation,
    review: ReviewedArchive,
    parent: Option<&Path>,
    window: &'a mut W,
) -> Result<PreparedMaintenance<'a, W>> {
    prepare(bound, Some(review), parent, window, OperationKind::Apply, None)
}
pub(crate) fn prepare_revert<'a, W: MaintenanceWindow>(
    bound: BoundInstallation,
    parent: Option<&Path>,
    window: &'a mut W,
) -> Result<PreparedMaintenance<'a, W>> {
    prepare_revert_inner(bound, parent, window, None)
}
pub(crate) fn prepare_revert_checked<'a, W: MaintenanceWindow>(
    bound: BoundInstallation,
    parent: Option<&Path>,
    window: &'a mut W,
    expected: &ApplyCurrentObservation,
) -> Result<PreparedMaintenance<'a, W>> {
    prepare_revert_inner(bound, parent, window, Some(expected))
}

/// Receives an explicitly qualified context for one exact existing archive
/// rollback. The context only leaves this entry inside the prepared Revert.
/// The maintenance window checks the Desktop; Settings are held by this owner.
pub(super) fn prepare_explicit_revert_checked<'a, W: MaintenanceWindow>(
    bound: BoundInstallation,
    context: AncestorAccessContext,
    parent: Option<&Path>,
    window: &'a mut W,
    expected: &ApplyCurrentObservation,
    saved_settings: [u8; 32],
) -> Result<PreparedMaintenance<'a, W>> {
    if !matches!(expected, ApplyCurrentObservation::Settled { .. }) {
        return Err("RecoveryRequired: explicit rollback requires exact settled Current".into());
    }
    let bound = attach_explicit_revert_context(bound, context)?;
    prepare_explicit_revert_bound(bound, parent, window, expected, saved_settings, None)
}

fn attach_explicit_revert_context(
    mut bound: BoundInstallation,
    context: AncestorAccessContext,
) -> Result<BoundInstallation> {
    bound.require_desktop_anchor()?;
    if bound.ancestor_context.is_some()
        || !context.applies(&bound.root.file)?
        || !context.applies(&bound.resources.file)?
    {
        return Err("UnsupportedActorContext: explicit rollback context does not bind this Desktop".into());
    }
    bound.attach_ancestor_context(context)?;
    Ok(bound)
}

/// Read-only eligibility for the selected provider. Release every slot/gate
/// before presenting a choice, and receive it independently again on dispatch.
pub(super) fn observe_explicit_recovery_target(
    bound: BoundInstallation,
    context: AncestorAccessContext,
    selected: &ExplicitRollbackProviderSelection,
) -> Result<Option<ApplyCurrentObservation>> {
    let bound = attach_explicit_revert_context(bound, context)?;
    let observed = observe_apply_current(&bound)?;
    let (slot_id, operation_id, digest, kind) = match &observed {
        ApplyCurrentObservation::Settled { .. } => {
            if !checked_archive_is_applied(&bound, &observed)? {
                return Ok(None);
            }
            admit_runtime_read_inner(bound, "wsl-gui-v2", Some(&observed), true)?;
            return Ok(Some(observed));
        }
        ApplyCurrentObservation::GatewayPending(pending) if pending.retiring => (
            &pending.slot_id, &pending.operation_id, pending.current_sha256, OperationKind::RetireGatewayRules,
        ),
        ApplyCurrentObservation::ArchiveRevertPending(pending) => (
            &pending.slot_id, &pending.operation_id, pending.current_sha256, OperationKind::Revert,
        ),
        _ => return Ok(None),
    };
    let authority = Authority::open(&bound, false, true)?;
    let (current, actual_digest) = receive_current(&authority.slot)?;
    let operation = current.active_operation.as_ref().filter(|operation|
        operation.id == *operation_id && operation.kind == kind)
        .ok_or("CurrentChanged: explicit rollback Pending operation differs")?;
    if current.mode != Mode::Pending || current.slot_id != *slot_id
        || clean_current_digest(&actual_digest)? != digest {
        return Err("CurrentChanged: explicit rollback Pending changed".into());
    }
    let tag = match kind {
        OperationKind::RetireGatewayRules =>
            gateway_rules::explicit_retirement_intent(&authority.slot, &current, operation)?,
        OperationKind::Revert => {
            let intent: Intent = decode(&reference(&authority.slot, &operation.intent)?)?;
            intent.explicit_rollback
        }
        _ => unreachable!("only explicit recovery kinds are admitted"),
    };
    let Some(tag) = tag else { return Ok(None); };
    if !tag.matches(selected, &current, operation)? {
        return Ok(None);
    }
    Ok(Some(observed))
}

/// Locates the previously selected provider from an exact, protected Pending
/// intent. The spelling is only an open input for full independent requalification.
pub(super) fn receive_pending_explicit_provider(
    bound: &BoundInstallation,
    expected_slot: &str,
) -> Result<Option<(WindowsExecutablePath, ApplyCurrentObservation)>> {
    with_wsl_rollback_inventory_scope(&crate::dns_forwarder::log_dir(), |product| {
        let namespace = CheckedPath::open(
            &product.join(INSTALLATIONS_NAMESPACE), PathKind::Directory, PathPurpose::Review,
        )?;
        private(&namespace.file)?;
        let (slot, _, _) = lookup_live(&namespace, bound)?.selected
            .ok_or("RecoveryRequired: selected rollback slot is no longer available")?;
        let _slot = Lease::try_acquire(&slot, "wsl_slot_v2")?
            .ok_or("RecoveryRequired: selected rollback slot is busy")?;
        let (current, digest) = receive_current(&slot)?;
        if current.slot_id != expected_slot || current.binding.root != bound.root.object
            || current.binding.resources != bound.resources.object
            || current.binding.executable != bound.exe.object
            || current.binding.executable_digest != bound.executable_digest
            || !ordinal(&current.locator, &bound.root.locator)? {
            return Err("CurrentChanged: selected rollback slot or Desktop differs".into());
        }
        if current.mode == Mode::SettledApplied {
            return Ok(None);
        }
        let operation = current.active_operation.as_ref().filter(|_| current.mode == Mode::Pending)
            .ok_or("RecoveryRequired: selected rollback has no exact Pending")?;
        let tag = match operation.kind {
            OperationKind::RetireGatewayRules =>
                gateway_rules::explicit_retirement_intent(&slot, &current, operation)?,
            OperationKind::Revert => {
                let intent: Intent = decode(&reference(&slot, &operation.intent)?)?;
                intent.explicit_rollback
            }
            _ => None,
        }.ok_or("RecoveryRequired: selected rollback Pending has no explicit provider commitment")?;
        let spelling = tag.provider_open_spelling.filter(|_| tag.version == 2)
            .ok_or("RecoveryRequired: selected rollback Pending needs its original provider receipt")?;
        let path = WindowsExecutablePath::parse(&OsString::from_wide(&spelling))?;
        let current_sha256 = clean_current_digest(&digest)?;
        let current = if operation.kind == OperationKind::RetireGatewayRules {
            ApplyCurrentObservation::GatewayPending(GatewayPendingObservation {
                slot_id: current.slot_id.clone(), operation_id: operation.id.clone(), current_sha256, retiring: true,
            })
        } else {
            ApplyCurrentObservation::ArchiveRevertPending(ArchiveRevertPendingObservation {
                slot_id: current.slot_id.clone(), operation_id: operation.id.clone(), current_sha256,
            })
        };
        Ok(Some((path, current)))
    })
}

fn prepare_explicit_revert_bound<'a, W: MaintenanceWindow>(
    bound: BoundInstallation,
    parent: Option<&Path>,
    window: &'a mut W,
    expected: &ApplyCurrentObservation,
    saved_settings: [u8; 32],
    selected: Option<&ExplicitRollbackProviderSelection>,
) -> Result<PreparedMaintenance<'a, W>> {
    if bound.ancestor_context.is_none() || !matches!(expected, ApplyCurrentObservation::Settled { .. }) {
        return Err("RecoveryRequired: explicit rollback context or settled Current absent".into());
    }
    let mut prepared = prepare_revert_inner(bound, parent, window, Some(expected))?;
    let recovery = selected.map(|selected| ExplicitRollbackIntent::issue(
        selected, saved_settings, &OperationKind::Revert, &prepared.authority.current.slot_id,
        &prepared.id, &prepared.authority.digest,
    )).transpose()?;
    prepared.explicit_revert = Some(ExplicitRevertGuard {
        expected: expected.clone(),
        saved_settings,
        recovery,
    });
    let _ = prepared.recheck_explicit_revert()?;
    crate::settings::receive_saved_intent(&saved_settings)?;
    Ok(prepared)
}

#[derive(Debug)]
pub(super) enum ExplicitRollbackReadback {
    Confirmed(ApplyCurrentObservation),
    Unconfirmed(String),
}

#[derive(Debug)]
pub(super) enum ExplicitRollbackFailure {
    Admission(String),
    Gateway { cause: gateway_rules::GatewayRuleError, current: ExplicitRollbackReadback,
        progress: gateway_rules::ExplicitGatewayProgress },
    Archive {
        gateway_current: ApplyCurrentObservation,
        cause: String,
        current: ExplicitRollbackReadback,
        actual: Option<ExplicitArchiveEvidence>,
    },
    Readback {
        gateway_current: ApplyCurrentObservation,
        archive_current: Option<ApplyCurrentObservation>,
        cause: String,
        current: ExplicitRollbackReadback,
        actual: Option<ExplicitArchiveEvidence>,
    },
}

#[derive(Debug)]
pub(super) struct ExplicitRollbackOutcome {
    pub(super) gateway_current: ApplyCurrentObservation,
    pub(super) archive_current: ApplyCurrentObservation,
}

pub(super) fn retire_gateway_and_revert_explicitly<R: gateway_rules::GatewayRuleRunner, W: MaintenanceWindow>(
    bound: BoundInstallation,
    context: AncestorAccessContext,
    data_pin: CheckedPath,
    selected: &ExplicitRollbackProviderSelection,
    expected: &ApplyCurrentObservation,
    saved_settings: [u8; 32],
    parent: Option<&Path>,
    runner: &mut R,
    window: &mut W,
    cancel: &AtomicBool,
) -> std::result::Result<ExplicitRollbackOutcome, ExplicitRollbackFailure> {
    use ExplicitRollbackFailure::*;

    let ApplyCurrentObservation::Settled { slot_id, .. } = expected else {
        return Err(Admission("explicit rollback requires exact settled Current".into()));
    };
    if cancel.load(Ordering::SeqCst) {
        return Err(Admission("explicit rollback cancelled before admission".into()));
    }
    require_explicit_rollback_data_pin(&data_pin).map_err(Admission)?;
    let bound = attach_explicit_revert_context(bound, context).map_err(Admission)?;
    crate::settings::receive_saved_intent(&saved_settings).map_err(Admission)?;
    let read = admit_runtime_read_inner(bound, "wsl-gui-v2", Some(expected), true)
        .map_err(Admission)?;
    let RuntimeRead { bound, host, _gate, revert_backups, .. } = read;
    let _backup_pins = revert_backups.ok_or_else(|| Admission("explicit rollback backups are not held".into()))?;
    drop(_gate);
    let _workspace = workspace_r0(&bound, parent).map_err(Admission)?;
    let mut progress = gateway_rules::ExplicitGatewayProgress::default();
    let gateway_result = {
        let _settings = crate::settings::pin_saved_intent(&saved_settings).map_err(Admission)?;
        gateway_rules::prepare_gateway_rule_retirement_checked(
            &bound, &host, &[], runner, cancel, expected,
        ).and_then(|retirement| {
            gateway_rules::retire_explicit_gateway_rules(
                retirement, selected, saved_settings, runner, window, cancel, &mut progress,
            )
        })
    };
    let gateway_current = match gateway_result {
        Ok(current) => current,
        Err(cause) => {
            let current = explicit_rollback_readback(bound, slot_id, false, progress.publication_history());
            progress.receive_publication_history(&current);
            return Err(Gateway { cause, current, progress });
        }
    };
    let archive_admission = (|| -> Result<()> {
        if !matches!(&gateway_current, ApplyCurrentObservation::Settled { slot_id: actual, .. } if actual == slot_id) {
            return Err("CurrentChanged: gateway result does not name the selected settled slot".into());
        }
        if cancel.load(Ordering::SeqCst) {
            return Err("explicit archive rollback cancelled after gateway receiving".into());
        }
        data_pin.recheck()?;
        Ok(())
    })();
    if let Err(cause) = archive_admission {
        return Err(Archive {
            gateway_current, cause,
            current: explicit_rollback_readback(bound, slot_id, false, None),
            actual: None,
        });
    }
    let prepared = prepare_explicit_revert_bound(
        bound, parent, window, &gateway_current, saved_settings, Some(selected),
    )
        .map_err(|cause| Archive {
            gateway_current: gateway_current.clone(),
            cause,
            current: ExplicitRollbackReadback::Unconfirmed(
                "archive preparation did not retain the selected context for readback".into(),
            ),
            actual: None,
        })?;
    let (prior_bound, completion, mut actual) = prepared.run_retaining_bound();
    let archive_result = match completion {
        Ok(authority) => authority.apply_current(),
        Err(cause) => {
            let current = explicit_rollback_readback(
                prior_bound, slot_id, true, actual.as_ref().and_then(|value| value.publication_history.as_ref()),
            );
            if let Some(actual) = actual.as_mut() {
                actual.publication_received = release_confirmed_history(&mut actual.publication_history, &current);
            }
            return Err(Archive { gateway_current, cause, current, actual });
        }
    };
    let current = explicit_rollback_readback(
        prior_bound, slot_id, true, actual.as_ref().and_then(|value| value.publication_history.as_ref()),
    );
    let archive_current = match archive_result {
        Ok(archive_current) => archive_current,
        Err(cause) => return Err(Readback {
            gateway_current,
            archive_current: None,
            cause,
            current,
            actual,
        }),
    };
    if matches!(&current, ExplicitRollbackReadback::Confirmed(actual) if actual == &archive_current) {
        return Ok(ExplicitRollbackOutcome { gateway_current, archive_current });
    }
    Err(Readback {
        gateway_current: gateway_current.clone(),
        archive_current: Some(archive_current),
        cause: "CurrentChanged: rollback Current differs or cannot be confirmed after archive settlement".into(),
        current,
        actual,
    })
}

fn require_explicit_rollback_data_pin(data_pin: &CheckedPath) -> Result<()> {
    if !matches!(data_pin.purpose, PathPurpose::Review) {
        return Err("explicit rollback requires a read-only saved DATA pin".into());
    }
    data_pin.recheck()?;
    if !same_windows_path(data_pin.as_path(), &saved_deployment_data_path()?)? {
        return Err("explicit rollback saved DATA locator differs".into());
    }
    Ok(())
}

/// Observe only the selected slot. This does not retry gateway or archive work.
fn explicit_rollback_readback(
    mut bound: BoundInstallation,
    slot_id: &str,
    archive_may_have_changed: bool,
    hold: Option<&HeldTaggedCurrent>,
) -> ExplicitRollbackReadback {
    let received = (|| -> Result<ApplyCurrentObservation> {
        bound.root.recheck()?;
        bound.require_desktop_anchor()?;
        if archive_may_have_changed {
            let root_id = bound.native_root_id();
            let anchor_id = bound.native_executable_id();
            let locator = bound.root.locator.clone();
            let executable = bound.executable().as_path().to_owned();
            let context = bound.ancestor_context.take().ok_or("explicit rollback context absent at readback")?;
            drop(bound);
            let fresh = BoundInstallation::open(&executable)?;
            if fresh.native_root_id() != root_id || fresh.native_executable_id() != anchor_id
                || !ordinal(&fresh.root.locator, &locator)? {
                return Err("CurrentChanged: rollback Desktop differs during readback".into());
            }
            bound = attach_explicit_revert_context(fresh, context)?;
        }
        bound.archive.recheck()?;
        bound.recheck_archive()?;
        let actual = observe_apply_current_attempt_with_hold(&bound, hold)
            .map_err(ApplyCurrentReadError::into_owner_error)?;
        bound.archive.recheck()?;
        bound.recheck_archive()?;
        bound.require_desktop_anchor()?;
        let actual_slot = match &actual {
            ApplyCurrentObservation::Settled { slot_id, .. } => slot_id,
            ApplyCurrentObservation::GatewayPending(pending) if pending.retiring => &pending.slot_id,
            ApplyCurrentObservation::ArchiveRevertPending(pending) => &pending.slot_id,
            _ => return Err("selected rollback Current is not settled or a known rollback Pending".into()),
        };
        if actual_slot != slot_id {
            return Err("CurrentChanged: readback does not name the selected rollback slot".into());
        }
        Ok(actual)
    })();
    match received {
        Ok(actual) => ExplicitRollbackReadback::Confirmed(actual),
        Err(cause) => ExplicitRollbackReadback::Unconfirmed(cause),
    }
}

fn prepare_revert_inner<'a, W: MaintenanceWindow>(
    bound: BoundInstallation,
    parent: Option<&Path>,
    window: &'a mut W,
    expected: Option<&ApplyCurrentObservation>,
) -> Result<PreparedMaintenance<'a, W>> {
    prepare(bound, None, parent, window, OperationKind::Revert, expected).map_err(|e| {
        if e.starts_with("UpdatePending:") {
            format!("RevertConflict: {e}")
        } else {
            e
        }
    })
}
impl<W: MaintenanceWindow> PreparedMaintenance<'_, W> {
    pub(crate) fn execute(self) -> Result<()> {
        self.run().map(|_| ())
    }

    pub(crate) fn execute_with_current(self) -> Result<ApplyCurrentObservation> {
        self.run()?.apply_current()
    }

    fn recheck_explicit_revert(&mut self) -> Result<Option<[CheckedPath; 2]>> {
        let Some(guard) = &self.explicit_revert else { return Ok(None); };
        if self.kind != OperationKind::Revert || self.review.is_some() {
            return Err("RecoveryRequired: explicit rollback context requires a prepared Revert".into());
        }
        self.authority.slot.recheck()?;
        self.authority.namespace.recheck()?;
        let (current, digest) = receive_current(&self.authority.slot)?;
        if current.mode != Mode::SettledApplied
            || settled_apply_current(&current, &digest)? != guard.expected
            || !ordinal(&current.locator, &self.bound.root.locator)?
            || current.binding != self.bound.binding()?
        {
            return Err("CurrentChanged: explicit rollback target or settled Current differs".into());
        }
        let applied = current.settled.as_ref().and_then(|settled| settled.applied.as_ref())
            .ok_or("RecoveryRequired: explicit rollback applied receipt is absent")?;
        let profile = match &current.runtime_deployment {
            DeploymentField::Present(Some(deployment)) => {
                self.authority.runtime_write.as_ref()
                    .ok_or("MaintenanceRequired: explicit rollback runtime gate is not held")?
                    .recheck(&deployment.gate.native_id)?;
                gateway_rules::require_no_owned_gateway_rules(&self.authority.slot, deployment)?;
                desktop_hook::HookProfile::GuiHost(
                    deployment.host.path.to_str().ok_or("runtime host encoding")?,
                )
            }
            _ => desktop_hook::HookProfile::Legacy,
        };
        let backups = pin_explicit_revert_backups(&self.bound, applied, profile)?;
        self.bound.revalidate_context()?;
        self.window.ensure_held()?;
        Ok(Some(backups))
    }

    fn run(self) -> Result<Authority> {
        self.run_retaining_bound().1
    }

    fn run_retaining_bound(mut self) -> (BoundInstallation, Result<Authority>, Option<ExplicitArchiveEvidence>) {
        if self.explicit_revert.is_some() {
            self.explicit_actual = Some(ExplicitArchiveEvidence {
                operation_id: self.id.clone(), native_call: NativeCall::NotCalled,
                failure: None, verified_outcome: None, receipt_publication: None, publication_history: None,
                publication_received: false, persistence_failed: false,
            });
        }
        let result = self.run_inner().map(|()| self.authority);
        (self.bound, result, self.explicit_actual)
    }

    fn run_inner(&mut self) -> Result<()> {
        self.bound.revalidate_context()?;
        self.authority.check_bound(&self.bound)?;
        self.layout.verify(&self.bound.archive.path)?;
        let settings_pin = self.explicit_revert.as_ref()
            .map(|guard| crate::settings::pin_saved_intent(&guard.saved_settings))
            .transpose()?;
        self.window.ensure_held()?;
        let _backup_pins = self.recheck_explicit_revert()?;
        let source = if settings_pin.is_some() {
            let source = self.bound.archive.read_checked_snapshot()?;
            self.bound.archive.recheck()?;
            let expected = &self.authority.current.binding;
            if source.identity != expected.archive_metadata || source.digest != expected.archive_digest {
                return Err("CurrentChanged: explicit rollback preimage differs from the bound archive".into());
            }
            source
        } else {
            read_path(&self.bound.archive.path, READ | DELETE)?
        };
        let dir = self.authority.evidence_dir("operation")?;
        let mut explicit_rollback = self.explicit_revert.as_ref().and_then(|guard| guard.recovery.clone());
        let mut retained = match explicit_rollback.as_mut() {
            Some(tag) => {
                let receipt = self.authority.retain_tagged_current()
                    .map_err(|error| hold_explicit_archive_publication(self.explicit_actual.as_mut(), error))?;
                tag.prior_current_native_id = Some(receipt.evidence.native_id.clone());
                Some(receipt)
            }
            None => None,
        };
        let prior = match retained.as_ref() {
            Some(receipt) => receipt.evidence.reference.clone(),
            None => self.authority.retain_current()?,
        };
        let preimage = self.authority.save(&dir, "preimage", &source.bytes)?;
        let (candidate, manifest, manifest_digest) = if let Some(r) = &self.review {
            (
                Some(self.authority.save(&dir, "candidate", &r.candidate.bytes)?),
                Some(
                    self.authority.save(
                        &dir,
                        "review-manifest.json",
                        &r._pins[0]
                            .file
                            .try_clone()
                            .map_err(|e| io("review clone", e))
                            .and_then(|mut f| {
                                read_checked(&mut f, &r._pins[0].path).map(|s| s.bytes)
                            })?,
                    )?,
                ),
                Some(r.manifest_digest.clone()),
            )
        } else {
            (None, None, None)
        };
        let layout = LayoutBinding {
            workspace: self.layout.workspace.path.clone(),
            workspace_id: self.layout.workspace.object.clone(),
            staged: self.layout.paths.staged.clone(),
            original_backup: self.layout.paths.original_backup.clone(),
            displaced_backup: self.layout.paths.displaced_backup.clone(),
        };
        let previous = self
            .authority
            .current
            .settled
            .as_ref()
            .and_then(|s| s.applied.clone());
        let intent = Intent {
            schema: 2,
            slot_id: self.authority.current.slot_id.clone(),
            operation_id: self.id.clone(),
            kind: self.kind.clone(),
            expected_current_digest: self.authority.digest.clone(),
            prior_current: prior,
            binding: self.bound.binding()?,
            layout: layout.clone(),
            preimage,
            candidate,
            review_manifest: manifest,
            review_manifest_digest: manifest_digest,
            prior_applied: previous.clone(),
            legacy: None,
            explicit_rollback,
        };
        let intent_ref = self.authority.save(&dir, "intent.json", &json(&intent)?)?;
        let mut pending = self.authority.current.clone();
        pending.revision = pending
            .revision
            .checked_add(1)
            .ok_or("canonical revision overflow")?;
        pending.mode = Mode::Pending;
        pending.settled = None;
        pending.active_operation = Some(Operation {
            id: self.id.clone(),
            kind: self.kind.clone(),
            intent: intent_ref.clone(),
            prior_current_digest: self.authority.digest.clone(),
        });
        if let Err(cause) = self.authority.publish_with_retention(pending, None, || Ok(()), retained.as_mut()) {
            if let Some(actual) = self.explicit_actual.as_mut() {
                actual.publication_history = retained;
            }
            return Err(cause);
        }
        drop(retained);
        // All target leaf handles use replacement-compatible sharing. No raw caller
        // can reach the adapter or construct this held layout.
        let mut qualified_window = ContextWindow {
            context: self.bound.ancestor_context.as_ref(),
            window: &mut *self.window,
        };
        let runtime_host = match &self.authority.current.runtime_deployment {
            DeploymentField::Present(Some(value)) => Some(value.host.path.clone()),
            _ => None,
        };
        let profile = match &runtime_host {
            Some(path) => desktop_hook::HookProfile::GuiHost(path.to_str().ok_or("runtime host encoding")?),
            None => desktop_hook::HookProfile::Legacy,
        };
        let native = match self.kind {
            OperationKind::Apply => archive_install::apply(
                &source,
                &self.review.as_ref().ok_or("apply review absent")?.candidate,
                &self.layout,
                &mut qualified_window,
            )
            .map(|a| (Mode::SettledApplied, Some(a), None)),
            OperationKind::Revert => archive_install::revert_profile_with_replacement_pin(
                &previous.ok_or("canonical applied record absent")?,
                &self.layout,
                &mut qualified_window,
                profile,
                settings_pin,
                self.explicit_revert.is_some(),
            )
            .map(|(receipt, held)| (Mode::SettledReverted, None, held.map(|pins| (receipt.target, pins)))),
            _ => unreachable!(),
        };
        let (mode, applied, held_revert) = match native {
            Ok(x) => {
                if let Some(actual) = self.explicit_actual.as_mut() {
                    actual.native_call = NativeCall::ReturnedSuccess;
                    actual.persistence_failed = true;
                }
                x
            }
            Err(f) => {
                let bytes = json(&f);
                let saved = if intent.explicit_rollback.is_some() {
                    bytes.and_then(|bytes| match publish_explicit_archive_failure(
                        &self.authority, &self.id, &dir, &bytes,
                    ) {
                        Ok(saved) => Ok(saved),
                        Err(error) => {
                            let cause = error.to_string();
                            if let Some(actual) = self.explicit_actual.as_mut() {
                                actual.receipt_publication = Some(error);
                            }
                            Err(cause)
                        }
                    })
                } else {
                    self.authority.save(&dir, "failure.json", &bytes?)
                };
                let cause = format!("RecoveryRequired: {f}; immutable failure persistence={saved:?}; current remains Pending");
                if let Some(actual) = self.explicit_actual.as_mut() {
                    actual.native_call = match f.replace_result {
                        None => NativeCall::NotCalled,
                        Some(false) => NativeCall::ReturnedFailure,
                        Some(true) => NativeCall::ReturnedSuccess,
                    };
                    actual.persistence_failed = saved.is_err();
                    actual.failure = Some(f);
                }
                return Err(cause);
            }
        };
        let (target, held_postimage) = match held_revert {
            Some((target, held)) => (target, Some(held)),
            None => (
                archive_install::snapshot(&source.target).map_err(|e| format!("RecoveryRequired: {e}"))?,
                None,
            ),
        };
        let explicit_revert = intent.explicit_rollback.as_ref().map(|_| {
            let held = held_postimage.as_ref().ok_or("explicit archive outcome witness absent")?;
            Ok::<_, String>(ExplicitRevertIdentities {
                postimage: held.target.native_id(), displaced: held.displaced.native_id(), pending_retention: None,
            })
        }).transpose()?;
        let mut outcome = Outcome {
            schema: if explicit_revert.is_some() { 3 } else { 2 },
            slot_id: self.authority.current.slot_id.clone(),
            operation_id: self.id.clone(),
            intent: intent_ref.clone(),
            native_call: NativeCall::ReturnedSuccess,
            target: object_state(&target),
            applied: applied.clone(),
            layout,
            explicit_revert,
        };
        let mut retained = if outcome.explicit_revert.is_some() {
            if let Some(actual) = self.explicit_actual.as_mut() {
                actual.verified_outcome = Some(outcome.clone());
            }
            let retained = self.authority.retain_tagged_current()
                .map_err(|error| hold_explicit_archive_publication(self.explicit_actual.as_mut(), error))?;
            outcome.explicit_revert.as_mut().unwrap().pending_retention = Some(retained.evidence.clone());
            Some(retained)
        } else {
            None
        };
        let mut outcome_publication = None;
        let evidence = persist_archive_outcome(self.explicit_actual.as_mut(), outcome, |outcome| {
            #[cfg(test)]
            if TEST_OUTCOME_FAILURE.with(|value| value.replace(false)) {
                return Err("RecoveryRequired: injected actual-result persistence failure; current remains Pending".into());
            }
            let bytes = json(&Settlement::Outcome(outcome))?;
            if intent.explicit_rollback.is_some() {
                self.authority.save_tagged_evidence(&dir, "outcome.json", &bytes).map(|(value, _)| value)
                    .map_err(|error| {
                        let cause = error.to_string();
                        outcome_publication = Some(error);
                        cause
                    })
            } else {
                self.authority.save(&dir, "outcome.json", &bytes)
                    .map_err(|error| format!("RecoveryRequired: native result received, outcome persistence failed: {error}; current remains Pending"))
            }
        });
        if let Some(error) = outcome_publication {
            hold_explicit_archive_publication(self.explicit_actual.as_mut(), error);
        }
        let evidence = evidence?;
        #[cfg(test)]
        if self.explicit_actual.as_ref().is_some_and(|actual| actual.verified_outcome.is_some())
            && TEST_STOP_AFTER_EXPLICIT_ARCHIVE_OUTCOME.with(|value| value.replace(false)) {
            return Err("RecoveryRequired: injected interruption after durable explicit archive outcome".into());
        }
        let mut c = self.authority.current.clone();
        c.revision = c
            .revision
            .checked_add(1)
            .ok_or("canonical revision overflow")?;
        c.mode = mode;
        if c.schema == 3 && c.mode == Mode::SettledReverted {
            c.runtime_deployment = DeploymentField::Present(None);
        }
        c.active_operation = None;
        c.binding.archive = match &held_postimage {
            Some(held) => held.target.native_id(),
            None => object_id(&open_regular(&source.target, READ | DELETE)?)?,
        };
        c.binding.archive_digest = target.digest.clone();
        c.binding.archive_metadata = target.identity.clone();
        c.settled = Some(Settled {
            target: object_state(&target),
            applied,
            evidence,
        });
        if let Some(held) = held_postimage.as_ref() {
            let window = &mut *self.window;
            let bound = &self.bound;
            let publication = self.authority.publish_with_retention(c, None, || {
                window.ensure_held_after_native()?;
                bound.require_desktop_anchor()?;
                bound.revalidate_context()?;
                held.target.recheck()?;
                held.displaced.recheck()
            }, retained.as_mut());
            if let Err(cause) = publication {
                if let Some(actual) = self.explicit_actual.as_mut() {
                    actual.publication_history = retained;
                }
                return Err(cause);
            }
        } else {
            self.authority.publish(c)?;
        }
        Ok(())
    }
}
fn require_archive_failure_pending(
    authority: &Authority,
    operation_id: &str,
    dir: &Path,
) -> Result<()> {
    let (pending, digest) = receive_current(&authority.slot)?;
    let operation = pending.active_operation.as_ref().filter(|operation|
        operation.id == operation_id && operation.kind == OperationKind::Revert)
        .ok_or("failure receipt retry has no matching archive Pending")?;
    let intent: Intent = decode(&reference(&authority.slot, &operation.intent)?)?;
    let intent_path = authority.slot.path.join(&operation.intent.path);
    if digest != authority.digest || pending.mode != Mode::Pending || intent.explicit_rollback.is_none()
        || !same_windows_path(intent_path.parent().ok_or("archive intent parent absent")?, dir)?
    {
        return Err("failure receipt retry has a different Pending binding".into());
    }
    Ok(())
}

fn publish_explicit_archive_failure(
    authority: &Authority,
    operation_id: &str,
    dir: &Path,
    bytes: &[u8],
) -> std::result::Result<EvidenceRef, MetadataFailure> {
    require_archive_failure_pending(authority, operation_id, dir)
        .map_err(|cause| MetadataFailure::unacquired("archive failure receipt admission", cause))?;
    authority.save_tagged_evidence(dir, "failure.json", bytes).map(|(value, _)| value)
}

pub(crate) struct RunnableInstallation {
    bound: BoundInstallation,
    _authority: Authority,
}
impl RunnableInstallation {
    pub(crate) fn installation(&mut self) -> &mut BoundInstallation {
        &mut self.bound
    }
}
pub(crate) fn admit_run(bound: BoundInstallation) -> Result<RunnableInstallation> {
    let authority = Authority::open(&bound, false, false)?;
    if authority.current.mode != Mode::SettledApplied {
        return Err("MaintenanceRequired: canonical installation is not settled applied".into());
    }
    let applied = authority
        .current
        .settled
        .as_ref()
        .and_then(|s| s.applied.as_ref())
        .ok_or("applied binding absent")?;
    verify_applied(&bound, applied)?;
    Ok(RunnableInstallation {
        bound,
        _authority: authority,
    })
}
pub(crate) fn checked_archive_is_applied(bound: &BoundInstallation, expected: &ApplyCurrentObservation) -> Result<bool> {
    Ok(Authority::open_for_apply(bound, false, Some(expected))?.current.mode == Mode::SettledApplied)
}

pub(crate) fn runtime_installed(bound: &BoundInstallation) -> Result<bool> {
    runtime_upgrade::runtime_installed(bound)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GatewayPendingObservation {
    pub(crate) slot_id: String,
    pub(crate) operation_id: String,
    pub(crate) current_sha256: [u8; 32],
    pub(crate) retiring: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ArchiveRevertPendingObservation {
    pub(crate) slot_id: String,
    pub(crate) operation_id: String,
    pub(crate) current_sha256: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VendorPendingObservation {
    pub(crate) slot_id: String,
    pub(crate) operation_id: String,
    pub(crate) current_sha256: [u8; 32],
}

/// Confirmation for the canonical metadata keeper. This is not a recovery,
/// runtime or package-approval capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VendorSupersessionConfirmation {
    pub(crate) pending: VendorPendingObservation,
    pub(crate) historical_success_sha256: [u8; 32],
    pub(crate) observed_binding_sha256: [u8; 32],
}

#[derive(Debug)]
pub(crate) enum VendorSupersessionFailure {
    Admission(String),
    Publication(MetadataFailure),
}
impl From<String> for VendorSupersessionFailure {
    fn from(cause: String) -> Self { Self::Admission(cause) }
}
impl From<&str> for VendorSupersessionFailure {
    fn from(cause: &str) -> Self { Self::Admission(cause.into()) }
}
impl From<MetadataFailure> for VendorSupersessionFailure {
    fn from(failure: MetadataFailure) -> Self { Self::Publication(failure) }
}
impl std::fmt::Display for VendorSupersessionFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Admission(cause) => formatter.write_str(cause),
            Self::Publication(failure) => std::fmt::Display::fmt(failure, formatter),
        }
    }
}

fn recheck_supersession_target(bound: &BoundInstallation) -> Result<Binding> {
    bound.revalidate_context()?;
    for member in [&bound.parent, &bound.root, &bound.resources, &bound.exe, &bound.archive] {
        member.recheck()?;
    }
    shadow_clear(&bound.archive.path)?;
    if hash(&bound.exe.read_snapshot()?) != bound.executable_digest
        || bound.archive.read_snapshot()? != bound.bytes {
        return Err("RecoveryRequired: supersession observed member bytes changed".into());
    }
    bound.binding()
}

struct VerifiedVendorSupersession {
    _slot_lease: Lease,
    _namespace_lease: Lease,
    known: CheckedPath,
    namespace: CheckedPath,
    slot: CheckedPath,
    companion: SupersessionCompanion,
    confirmation: VendorSupersessionConfirmation,
    evidence: EvidenceRef,
    bytes: Vec<u8>,
    fingerprint: [u8; 32],
    already_published: bool,
}

fn check_supersession_cancelled(cancelled: &AtomicBool) -> Result<()> {
    if cancelled.load(Ordering::SeqCst) { return Err("supersession cancelled".into()); }
    Ok(())
}

fn receive_vendor_supersession_candidate(bound: &BoundInstallation, cancelled: &AtomicBool)
    -> Result<VerifiedVendorSupersession> {
    check_supersession_cancelled(cancelled)?;
    let (known, _, namespace_path) = namespace_paths(bound)?;
    let namespace_lease = Lease::acquire(&known, "wsl_namespace_v2")?;
    let namespace = CheckedPath::open(&namespace_path, PathKind::Directory, PathPurpose::Review)?;
    private(&namespace.file)?;
    let (slot, _, _) = lookup(&namespace, bound)?.ok_or("UnreceivedInstallation: no canonical slot")?;
    let slot_lease = Lease::acquire(&slot, "wsl_slot_v2")?;
    let raw = receive_raw_current(&slot)?;
    let pending = &raw.current;
    if pending.mode != Mode::Pending || !ordinal(&pending.locator, &bound.root.locator)? {
        return Err("RecoveryRequired: supersession requires the selected raw Pending slot".into());
    }
    let operation = pending.active_operation.as_ref().filter(|op| op.kind == OperationKind::VendorUpdate)
        .ok_or("RecoveryRequired: supersession requires a VendorPending operation")?;
    let historical_success = runtime_upgrade::vendor_success_reference(&slot, operation)?
        .ok_or("RecoveryRequired: supersession historical success absent")?;
    let observed = recheck_supersession_target(bound)?;
    let decode_sha256 = |digest: &str| -> Result<[u8; 32]> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(digest, &mut bytes).map_err(|_| "supersession evidence SHA-256 encoding differs")?;
        Ok(bytes)
    };
    let confirmation = VendorSupersessionConfirmation {
        pending: VendorPendingObservation { slot_id: pending.slot_id.clone(), operation_id: operation.id.clone(),
            current_sha256: decode_sha256(&raw.digest)? },
        historical_success_sha256: decode_sha256(&historical_success.digest)?,
        observed_binding_sha256: Sha256::digest(&json(&observed)?).into(),
    };
    let companion = SupersessionCompanion { pending_revision: pending.revision, locator: pending.locator.clone(),
        evidence: Supersession { schema: 1, slot_id: pending.slot_id.clone(),
            pending_current: EvidenceRef { path: "current.json".into(), digest: raw.digest.clone() },
            operation_id: operation.id.clone(), intent: operation.intent.clone(), historical_success,
            observed_binding: observed } };
    let bytes = json(&companion)?;
    let fingerprint: [u8; 32] = Sha256::digest(&bytes).into();
    let evidence = EvidenceRef { path: SUPERSESSION_COMPANION.into(), digest: hex::encode(fingerprint) };
    project_companion(&slot, pending, &raw.digest, &companion, evidence.clone())?;
    let already_published = match receive_companion_file(&slot)? {
        Some((_, existing)) if existing == evidence => true,
        Some(_) => return Err("RecoveryRequired: supersession companion already exists with different bytes".into()),
        None => false,
    };
    check_supersession_cancelled(cancelled)?;
    Ok(VerifiedVendorSupersession { _slot_lease: slot_lease, _namespace_lease: namespace_lease,
        known, namespace, slot, companion, confirmation, evidence, bytes, fingerprint, already_published })
}

/// Metadata keeper only. The supplied confirmation must cover the exact
/// Pending, completed history, and selected replacement. Pending is retained.
pub(crate) fn record_vendor_supersession(bound: &BoundInstallation, confirmation: &VendorSupersessionConfirmation,
    cancelled: &AtomicBool, revalidate_authority: impl FnOnce() -> Result<()>)
    -> std::result::Result<[u8; 32], VendorSupersessionFailure> {
    let candidate = receive_vendor_supersession_candidate(bound, cancelled)?;
    let expected = &confirmation.pending;
    let actual = &candidate.confirmation;
    if actual.pending.slot_id != expected.slot_id || actual.pending.current_sha256 != expected.current_sha256 {
        return Err("RecoveryRequired: supersession Pending confirmation changed".into());
    }
    if actual.pending.operation_id != expected.operation_id {
        return Err("RecoveryRequired: supersession VendorPending operation confirmation differs".into());
    }
    if actual.historical_success_sha256 != confirmation.historical_success_sha256 {
        return Err("RecoveryRequired: supersession historical success confirmation differs".into());
    }
    if actual.observed_binding_sha256 != confirmation.observed_binding_sha256 {
        return Err("RecoveryRequired: supersession observed binding confirmation differs".into());
    }
    check_supersession_cancelled(cancelled)?;
    if candidate.already_published { return Ok(candidate.fingerprint); }
    let slot = &candidate.slot;
    let companion = &candidate.companion;
    let evidence = &candidate.evidence;
    let raw_digest = &companion.evidence.pending_current.digest;
    let observed = &companion.evidence.observed_binding;
    let stage = format!("supersession.stage.{}", unique_id()?);
    let leaf = OsStr::new(SUPERSESSION_COMPANION);
    let verify_currentness = || -> Result<()> {
        candidate.known.recheck()?;
        candidate.namespace.recheck()?;
        slot.recheck()?;
        let fresh = receive_raw_current(slot)?;
        if &fresh.digest != raw_digest || &recheck_supersession_target(bound)? != observed {
            return Err("RecoveryRequired: supersession Pending or observation changed".into());
        }
        project_companion(slot, &fresh.current, &fresh.digest, companion, evidence.clone())?;
        Ok(())
    };
    let id = match publish_immutable_slot_receipt(slot, OsStr::new(&stage), leaf, &candidate.bytes, || {
        verify_currentness()?;
        check_supersession_cancelled(cancelled)?;
        revalidate_authority()
    }) {
        Ok(id) => id,
        Err(mut failure) => {
            if failure.evidence["stageRenameResult"].as_bool() == Some(true) {
                let received = receive_published_slot_receipt(&mut failure, slot, leaf, &candidate.bytes, verify_currentness);
                failure.evidence["postEffectReceiving"] = match received {
                    Ok(release) => serde_json::json!({"result":"received","receiptSha256":evidence.digest,
                        "rawPendingSha256":raw_digest,"disposition":release}),
                    Err(cause) => serde_json::json!({"result":"held","cause":cause}),
                };
            }
            return Err(failure.into());
        }
    };
    let readback = (|| {
        let destination = CheckedPath::open(&slot.path.join(SUPERSESSION_COMPANION), PathKind::File, PathPurpose::Review)?;
        if destination.native_id() != id || destination.read_snapshot()? != candidate.bytes {
            return Err("supersession receipt identity or bytes differ".into());
        }
        let received = receive_current_with_supersession(slot)?;
        received.check_companion()?;
        if received.current.mode != Mode::Superseded || &received.digest != raw_digest
            || &received.current.binding != observed || &recheck_supersession_target(bound)? != observed {
            return Err("supersession companion readback does not bind the exact Pending and observation".into());
        }
        Ok(candidate.fingerprint)
    })();
    readback.map_err(|cause: String| MetadataFailure { phase: "supersession independent receiving", cause,
        replace_result: None, evidence: serde_json::json!({"stageRenameResult":true,"receiptNativeId":id,
            "receiptName":SUPERSESSION_COMPANION,"requestedSha256":evidence.digest,"rawPendingSha256":raw_digest}),
        live: Vec::new(), pending: None, unwind: None, secondary_unwinds: Vec::new() }.into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ApplyCurrentObservation {
    Absent,
    Settled { slot_id: String, current_sha256: [u8; 32] },
    CleanInstallation(CleanInstallationObservation),
    CleanInstallationPending(CleanRecoveryObservation),
    GatewayPending(GatewayPendingObservation),
    ArchiveRevertPending(ArchiveRevertPendingObservation),
    VendorPending(VendorPendingObservation),
    VendorReplacement(VendorUpdateObservation),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CleanInstallationObservation {
    target_sha256: [u8; 32],
    predecessors_sha256: [u8; 32],
    pub(crate) enrolled: Option<(String, [u8; 32])>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CleanRecoveryObservation {
    pub(crate) slot_id: String,
    pub(crate) operation_id: String,
    pub(crate) current_sha256: [u8; 32],
    target_sha256: [u8; 32],
    predecessors_sha256: [u8; 32],
}

fn settled_apply_current(current: &Current, digest: &str) -> Result<ApplyCurrentObservation> {
    if !matches!(current.mode, Mode::SettledApplied | Mode::SettledUnchanged | Mode::SettledReverted) {
        return Err("RecoveryRequired: Apply requires settled Current".into());
    }
    let current_sha256 = hex::decode(digest).map_err(|_| "current digest encoding")?
        .try_into().map_err(|_| "current digest length")?;
    Ok(ApplyCurrentObservation::Settled { slot_id: current.slot_id.clone(), current_sha256 })
}

/// A changed, positively selected incarnation still tied to one settled slot.
/// This is a prerequisite observation, never permission to execute maintenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VendorUpdateObservation {
    pub(crate) slot_id: String,
    pub(crate) prior_current_sha256: [u8; 32],
    pub(crate) new_parent_id: ObjectId,
    pub(crate) new_resources_id: ObjectId,
    pub(crate) new_archive_id: ObjectId,
    pub(crate) new_executable_sha256: [u8; 32],
    pub(crate) new_archive_sha256: [u8; 32],
    pub(crate) new_binding_sha256: [u8; 32],
}

fn vendor_update_observation(bound: &BoundInstallation, slot: &CheckedPath, current: &Current,
    digest: &str) -> Result<VendorUpdateObservation> {
    let binding = bound.binding()?;
    if current.mode != Mode::SettledApplied || !ordinal(&current.locator, &bound.root.locator)?
        || current.binding == binding {
        return Err("UpdatePending: no distinct settled vendor incarnation".into());
    }
    let deployment = current.runtime_deployment.received()?;
    deployment.receive_receipt(slot)?;
    let _host = deployment.receive_host(slot)?;
    bound.exe.recheck()?;
    if hash(&bound.exe.read_snapshot()?) != bound.executable_digest || bound.archive.read_snapshot()? != bound.bytes {
        return Err("UpdatePending: selected vendor bytes changed".into());
    }
    let host = deployment.host.path.to_str().ok_or("runtime host encoding")?;
    if desktop_hook::prepare_gui_archive(&bound.bytes, host).map_err(|e| e.to_string())?.hook_status
        != desktop_hook::HookStatus::Prepared {
        return Err("UpdatePending: vendor update requires a supported pristine archive".into());
    }
    let decode_hash = |value: &str| -> Result<[u8; 32]> {
        hex::decode(value).map_err(|_| "digest encoding")?.try_into().map_err(|_| "digest length".into())
    };
    Ok(VendorUpdateObservation { slot_id: current.slot_id.clone(), prior_current_sha256: decode_hash(digest)?,
        new_parent_id: binding.parent.clone(), new_resources_id: binding.resources.clone(), new_archive_id: binding.archive.clone(),
        new_executable_sha256: decode_hash(&binding.executable_digest)?, new_archive_sha256: decode_hash(&binding.archive_digest)?,
        new_binding_sha256: decode_hash(&hash(&json(&binding)?))? })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VendorDeactivationObservation {
    slot_id: String,
    current_sha256: [u8; 32],
    replacement: Binding,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VendorDeactivationIntent {
    schema: u32,
    slot_id: String,
    operation_id: String,
    prior_current: EvidenceRef,
    replacement: Binding,
    saved_settings_sha256: [u8; 32],
    rules: gateway_rules::VendorRetirementPlan,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VendorDeactivationSettlement {
    schema: u32,
    pending: EvidenceRef,
    rule_steps: Vec<EvidenceRef>,
    rule_final_checks: Vec<EvidenceRef>,
}

fn vendor_deactivation_settled(slot: &CheckedPath, current: &Current) -> Result<bool> {
    if current.mode != Mode::SettledUnchanged { return Ok(false); }
    let evidence = &current.settled.as_ref().ok_or("canonical settlement absent")?.evidence;
    Ok(matches!(decode::<Settlement>(&reference(slot, evidence)?)?, Settlement::VendorDeactivation(_)))
}

fn pin_desktop_archive_for_readback(bound: &BoundInstallation) -> Result<CheckedPath> {
    // ReplaceSource permits delete sharing. This read-only operation can hold
    // the archive against replacement and writes from admission through readback.
    let archive = CheckedPath::open(bound.archive.as_path(), PathKind::File, PathPurpose::Source)?;
    if archive.native_id() != bound.archive.native_id() {
        return Err("CurrentChanged: replacement archive identity differs".into());
    }
    Ok(archive)
}

fn recheck_vendor_deactivation_paths(bound: &BoundInstallation, archive: &CheckedPath) -> Result<()> {
    bound.revalidate_context()?;
    require_legacy_native_only(&bound.root)?;
    bound.parent.recheck()?;
    bound.root.recheck()?;
    bound.resources.recheck()?;
    bound.exe.recheck()?;
    archive.recheck()
}

fn checked_vendor_deactivation_binding(bound: &BoundInstallation) -> Result<Binding> {
    let archive = pin_desktop_archive_for_readback(bound)?;
    bound.require_desktop_anchor()?;
    recheck_vendor_deactivation_paths(bound, &archive)?;
    if hash(&bound.exe.read_snapshot()?) != bound.executable_digest || archive.read_snapshot()? != bound.bytes {
        return Err("CurrentChanged: replacement Desktop bytes changed".into());
    }
    desktop_hook::require_vendor_archive_without_wsl_hook(bound.bytes())
        .map_err(|error| format!("RecoveryRequired: {error}"))?;
    bound.binding()
}

fn require_vendor_deactivation_replacement(prior: &Current, replacement: &Binding) -> Result<()> {
    if prior.schema != 3 || prior.mode != Mode::SettledApplied
        || replacement == &prior.binding || replacement.archive_digest == prior.binding.archive_digest {
        return Err("RecoveryRequired: vendor deactivation requires a distinct archive and prior applied runtime".into());
    }
    Ok(())
}

fn observe_vendor_deactivation_held(bound: &BoundInstallation, slot_id: &str, authority: &Authority)
    -> Result<Option<VendorDeactivationObservation>> {
    let (fresh, digest) = receive_current(&authority.slot)?;
    if fresh.slot_id != slot_id || digest != authority.digest || !ordinal(&fresh.locator, &bound.root.locator)? {
        return Err("CurrentChanged: vendor deactivation slot, revision or locator differs".into());
    }
    let replacement = match &fresh.active_operation {
        Some(op) if fresh.mode == Mode::Pending && op.kind == OperationKind::VendorDeactivation => {
            let (intent, _) = receive_vendor_deactivation_pending(&authority.slot, &fresh, op)?;
            let replacement = checked_vendor_deactivation_binding(bound)?;
            if replacement != intent.replacement {
                return Err("RecoveryRequired: pending vendor deactivation replacement differs".into());
            }
            replacement
        }
        None if fresh.mode == Mode::SettledApplied && fresh.binding != bound.binding()? => {
            let replacement = checked_vendor_deactivation_binding(bound)?;
            require_vendor_deactivation_replacement(&fresh, &replacement)?;
            let deployment = fresh.runtime_deployment.received()?;
            deployment.receive_receipt(&authority.slot)?;
            let _host = deployment.receive_host(&authority.slot)?;
            replacement
        }
        _ => return Ok(None),
    };
    Ok(Some(VendorDeactivationObservation { slot_id: fresh.slot_id,
        current_sha256: clean_current_digest(&digest)?, replacement }))
}

/// Deactivation-only observation. Apply's patchability requirement does not
/// grant or restrict a different operation on this replacement archive.
pub(crate) fn observe_vendor_deactivation(bound: &BoundInstallation, slot_id: &str)
    -> Result<Option<VendorDeactivationObservation>> {
    let authority = Authority::open(bound, false, true)?;
    observe_vendor_deactivation_held(bound, slot_id, &authority)
}

fn receive_vendor_deactivation_pending(slot: &CheckedPath, pending: &Current, op: &Operation)
    -> Result<(VendorDeactivationIntent, Current)> {
    let intent: VendorDeactivationIntent = decode(&reference(slot, &op.intent)?)?;
    let prior: Current = decode(&reference(slot, &intent.prior_current)?)?;
    current_shape(&prior, &pending.slot_id)?;
    require_vendor_deactivation_replacement(&prior, &intent.replacement)?;
    if pending.mode != Mode::Pending || pending.active_operation.as_ref() != Some(op)
        || op.kind != OperationKind::VendorDeactivation || !id_valid(&op.id)
        || intent.schema != 1 || intent.slot_id != pending.slot_id || intent.operation_id != op.id
        || intent.prior_current.digest != op.prior_current_digest
        || intent.prior_current.path != format!("current.previous.{}.json", prior.revision)
        || prior.revision.checked_add(1) != Some(pending.revision) || prior.locator != pending.locator
        || prior.binding != pending.binding || prior.schema != pending.schema
        || prior.clean_predecessors_sha256 != pending.clean_predecessors_sha256
        || json(&prior.runtime_deployment)? != json(&pending.runtime_deployment)?
    {
        return Err("RecoveryRequired: vendor deactivation Pending provenance differs".into());
    }
    receive_settlement(slot, &prior)?;
    let deployment = prior.runtime_deployment.received()?;
    deployment.receive_receipt(slot)?;
    gateway_rules::validate_vendor_deactivation_retirement(slot, deployment, &intent.rules)?;
    Ok((intent, prior))
}

fn receive_vendor_deactivation_settlement(slot: &CheckedPath, current: &Current, outcome: &VendorDeactivationSettlement)
    -> Result<(TargetState, Current)> {
    let pending: Current = decode(&reference(slot, &outcome.pending)?)?;
    current_shape(&pending, &current.slot_id)?;
    let op = pending.active_operation.as_ref().ok_or("vendor deactivation Pending operation absent")?;
    let (intent, prior) = receive_vendor_deactivation_pending(slot, &pending, op)?;
    if outcome.schema != 1 || current.schema != 3 || current.mode != Mode::SettledUnchanged
        || !matches!(current.runtime_deployment, DeploymentField::Present(None))
        || current.locator != pending.locator || current.binding != intent.replacement
        || current.clean_predecessors_sha256 != pending.clean_predecessors_sha256
        || outcome.pending.path != format!("current.previous.{}.json", pending.revision)
        || pending.revision.checked_add(1) != Some(current.revision)
    {
        return Err("RecoveryRequired: vendor deactivation settlement provenance differs".into());
    }
    let intent_path = slot.path.join(&op.intent.path);
    let directory = intent_path.parent().ok_or("vendor deactivation evidence directory absent")?;
    gateway_rules::receive_vendor_deactivation_rule_steps(slot, directory, &intent.rules, &outcome.rule_steps)?;
    gateway_rules::receive_vendor_final_checks(slot, directory, &intent.rules, &outcome.rule_final_checks)?;
    Ok((TargetState { digest: intent.replacement.archive_digest, metadata: intent.replacement.archive_metadata }, prior))
}

struct VendorDeactivationWindow<'a, W> {
    bound: &'a BoundInstallation,
    archive: &'a CheckedPath,
    replacement: &'a Binding,
    cancel: &'a AtomicBool,
    inner: &'a mut W,
}
impl<W: MaintenanceWindow> MaintenanceWindow for VendorDeactivationWindow<'_, W> {
    fn ensure_held(&mut self) -> Result<()> {
        self.inner.ensure_held()?;
        if self.cancel.load(Ordering::SeqCst) {
            return Err("Cancelled: vendor deactivation".into());
        }
        recheck_vendor_deactivation_paths(self.bound, self.archive)?;
        if identity(&self.archive.file)? != self.replacement.archive_metadata {
            return Err("CurrentChanged: vendor deactivation replacement metadata differs".into());
        }
        Ok(())
    }
}

pub(crate) fn settle_vendor_deactivation<W: MaintenanceWindow>(
    bound: BoundInstallation,
    expected: &VendorDeactivationObservation,
    saved: &[u8; 32],
    mut runner: Option<&mut dyn gateway_rules::GatewayRuleRunner>,
    cancel: &AtomicBool,
    window: &mut W,
) -> Result<ApplyCurrentObservation, gateway_rules::GatewayRuleError> {
    use gateway_rules::GatewayRuleError;
    let mut authority = Authority::open(&bound, false, true)?;
    let archive = pin_desktop_archive_for_readback(&bound)?;
    if observe_vendor_deactivation_held(&bound, &expected.slot_id, &authority)?.as_ref() != Some(expected) {
        return Err("CurrentChanged: vendor deactivation observation differs".into());
    }
    let mut window = VendorDeactivationWindow {
        bound: &bound, archive: &archive, replacement: &expected.replacement, cancel, inner: window,
    };
    window.ensure_held()?;
    authority.admit_maintenance_gate()?;
    let resumed = authority.current.mode == Mode::Pending;
    let (intent, directory) = if resumed {
        let op = authority.current.active_operation.as_ref().ok_or("vendor deactivation operation absent")?;
        let (intent, _) = receive_vendor_deactivation_pending(&authority.slot, &authority.current, op)?;
        if intent.saved_settings_sha256 != *saved {
            return Err("RecoveryRequired: saved vendor deactivation intent changed".into());
        }
        let path = authority.slot.path.join(&op.intent.path);
        (intent, path.parent().ok_or("vendor deactivation evidence directory absent")?.to_owned())
    } else {
        let rules = gateway_rules::plan_vendor_deactivation_retirement(
            &authority, runner.as_mut().map(|runner| &mut **runner as &mut dyn gateway_rules::GatewayRuleRunner), cancel,
        )?;
        let intent = VendorDeactivationIntent { schema: 1, slot_id: expected.slot_id.clone(),
            operation_id: unique_id()?, prior_current: authority.retain_current()?,
            replacement: expected.replacement.clone(), saved_settings_sha256: *saved, rules };
        let directory = authority.evidence_dir("vendor-deactivation")?;
        let intent_ref = authority.save(&directory, "intent.json", &json(&intent)?)?;
        let mut pending = authority.current.clone();
        pending.revision = pending.revision.checked_add(1).ok_or("canonical revision overflow")?;
        pending.mode = Mode::Pending;
        pending.settled = None;
        pending.active_operation = Some(Operation {
            id: intent.operation_id.clone(), kind: OperationKind::VendorDeactivation,
            intent: intent_ref, prior_current_digest: intent.prior_current.digest.clone(),
        });
        authority.publish_with_namespace(pending, None, || window.ensure_held())?;
        (intent, directory)
    };
    let rule_steps = gateway_rules::execute_vendor_retirement(
        &bound, &authority, &directory, &intent.rules, &mut runner, &mut window, cancel,
    )?;
    window.ensure_held().map_err(GatewayRuleError::from)?;
    let rule_final_checks = gateway_rules::recheck_vendor_retirement(&authority, &directory, &intent.rules, &mut runner, cancel)?;
    let outcome = VendorDeactivationSettlement { schema: 1, pending: authority.retain_current()?,
        rule_steps, rule_final_checks };
    let evidence_directory = authority.evidence_dir("vendor-deactivation-settlement")?;
    let evidence = authority.save(&evidence_directory, "outcome.json", &json(&Settlement::VendorDeactivation(outcome.clone()))?)?;
    let mut settled = authority.current.clone();
    settled.revision = settled.revision.checked_add(1).ok_or("canonical revision overflow")?;
    settled.binding = intent.replacement;
    settled.mode = Mode::SettledUnchanged;
    settled.active_operation = None;
    settled.runtime_deployment = DeploymentField::Present(None);
    let (target, _) = receive_vendor_deactivation_settlement(&authority.slot, &settled, &outcome)?;
    settled.settled = Some(Settled { evidence, target, applied: None });
    authority.publish_with_namespace(settled, None, || window.ensure_held())?;
    authority.apply_current().map_err(GatewayRuleError::from)
}

pub(crate) fn observe_vendor_update(bound: &BoundInstallation) -> Result<VendorUpdateObservation> {
    match observe_apply_current(bound)? {
        ApplyCurrentObservation::VendorReplacement(value) => Ok(value),
        _ => Err("UpdatePending: no distinct settled vendor incarnation".into()),
    }
}
/// Read-only observation for positive Apply. This data grants no mutation;
/// recovery re-receives the same exact operation/digest/native binding.
pub(crate) fn observe_apply_current(bound: &BoundInstallation) -> Result<ApplyCurrentObservation> {
    observe_apply_current_attempt(bound).map_err(ApplyCurrentReadError::into_owner_error)
}

pub(crate) fn wait_for_apply_current(bound: &BoundInstallation, stage: &str, check: &dyn Fn() -> Result<()>)
    -> Result<ApplyCurrentObservation> {
    wait_for_current_admission(stage, check, || observe_apply_current_attempt(bound))
}

#[derive(Debug)]
pub(crate) enum ApplyCurrentLease { Namespace, Slot }

#[derive(Debug)]
pub(crate) enum ApplyCurrentReadError {
    Busy(ApplyCurrentLease),
    Failed(String),
}

impl ApplyCurrentReadError {
    fn into_owner_error(self) -> String {
        match self {
            Self::Busy(_) => Lease::BUSY.into(),
            Self::Failed(cause) => cause,
        }
    }
}

impl From<String> for ApplyCurrentReadError {
    fn from(value: String) -> Self { Self::Failed(value) }
}

impl From<&str> for ApplyCurrentReadError {
    fn from(value: &str) -> Self { Self::Failed(value.into()) }
}

fn wait_for_current_admission<T>(stage: &str, check: &dyn Fn() -> Result<()>,
    mut attempt: impl FnMut() -> Result<T, ApplyCurrentReadError>) -> Result<T> {
    wait_for_native_lease(stage, check, || match attempt() {
        Ok(value) => Ok(Some(value)),
        Err(ApplyCurrentReadError::Busy(_)) => Ok(None),
        Err(ApplyCurrentReadError::Failed(error)) => Err(error),
    })
}

/// One zero-wait read attempt. Busy carries no lease or partial observation.
pub(crate) fn observe_apply_current_attempt(bound: &BoundInstallation) -> std::result::Result<ApplyCurrentObservation, ApplyCurrentReadError> {
    observe_apply_current_attempt_with_hold(bound, None)
}

fn observe_apply_current_attempt_with_hold(
    bound: &BoundInstallation, hold: Option<&HeldTaggedCurrent>,
) -> std::result::Result<ApplyCurrentObservation, ApplyCurrentReadError> {
    let (known, _, namespace_path) = namespace_paths(bound)?;
    let _namespace = Lease::try_acquire(&known, "wsl_namespace_v2")?
        .ok_or(ApplyCurrentReadError::Busy(ApplyCurrentLease::Namespace))?;
    match fs::symlink_metadata(NativeFsPath::from_path(&namespace_path)?.as_path()) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(ApplyCurrentObservation::Absent),
        Err(error) => return Err(io("continuation namespace observation", error).into()),
        Ok(_) => {},
    }
    let namespace = CheckedPath::open(&namespace_path, PathKind::Directory, PathPurpose::Review)?;
    private(&namespace.file)?;
    let found = lookup_slots_with_hold(&namespace, bound, true, hold)?;
    if let Some(hold) = hold {
        if !found.selected.as_ref().is_some_and(|(slot, _, _)| hold.belongs_to_slot(slot)) {
            return Err("CurrentChanged: rollback readback no longer names the retained slot".into());
        }
    }
    if found.is_clean_replacement() {
        let _enrolled = found.selected.as_ref().map(|(slot, _, _)| {
            Lease::try_acquire(slot, "wsl_slot_v2")?.ok_or(ApplyCurrentReadError::Busy(ApplyCurrentLease::Slot))
        }).transpose()?;
        let fresh = lookup_slots_with_hold(&namespace, bound, true, hold)?;
        let clean = clean_installation_observation(bound, &found)?;
        if clean_installation_observation(bound, &fresh)? != clean {
            return Err("CurrentChanged: clean replacement changed during observation".into());
        }
        return Ok(ApplyCurrentObservation::CleanInstallation(clean));
    }
    if let Some(clean) = clean_recovery_observation(bound, &found)? {
        let (slot, _, _) = found.selected.as_ref().ok_or("pending clean slot absent")?;
        let _slot = Lease::try_acquire(slot, "wsl_slot_v2")?
            .ok_or(ApplyCurrentReadError::Busy(ApplyCurrentLease::Slot))?;
        let expected = ApplyCurrentObservation::CleanInstallationPending(clean);
        checked_clean_observation(bound, &lookup_slots_with_hold(&namespace, bound, true, hold)?, &expected)?;
        return Ok(expected);
    }
    let Some((slot, _, _)) = found.selected else {
        return Ok(ApplyCurrentObservation::Absent);
    };
    let _slot = Lease::try_acquire(&slot, "wsl_slot_v2")?
        .ok_or(ApplyCurrentReadError::Busy(ApplyCurrentLease::Slot))?;
    let (current, digest) = receive_current_with_hold(&slot, hold)?;
    current.require_operation_authority()?;
    let gateway_pending = current.mode == Mode::Pending && current.active_operation.as_ref().is_some_and(|operation|
        matches!(operation.kind, OperationKind::ConfigureGatewayRules | OperationKind::RetireGatewayRules));
    let vendor_pending = current.mode == Mode::Pending && current.active_operation.as_ref().is_some_and(|operation|
        operation.kind == OperationKind::VendorUpdate);
    if vendor_pending {
        let operation = current.active_operation.as_ref().unwrap();
        runtime_upgrade::receive_vendor_pending_target(&slot, &current, operation, bound)?;
        let current_sha256 = hex::decode(digest).map_err(|_| "current digest encoding".to_owned())?
            .try_into().map_err(|_| "current digest length".to_owned())?;
        return Ok(ApplyCurrentObservation::VendorPending(VendorPendingObservation {
            slot_id: current.slot_id, operation_id: operation.id.clone(), current_sha256,
        }));
    }
    if let Some(operation) = current.active_operation.as_ref().filter(|op|
        current.mode == Mode::Pending && op.kind == OperationKind::Revert) {
        let intent: Intent = decode(&reference(&slot, &operation.intent)?)?;
        if intent.binding.root != bound.root.object
            || intent.binding.resources != bound.resources.object
            || intent.binding.executable != bound.exe.object
            || intent.binding.executable_digest != bound.executable_digest {
            return Err("RecoveryRequired: Pending WSL archive revert incarnation differs".into());
        }
        let current_sha256 = clean_current_digest(&digest)?;
        return Ok(ApplyCurrentObservation::ArchiveRevertPending(ArchiveRevertPendingObservation {
            slot_id: current.slot_id, operation_id: operation.id.clone(), current_sha256,
        }));
    }
    if matches!(current.mode, Mode::Bootstrap | Mode::Pending) && !gateway_pending {
        return Err(ApplyCurrentReadError::Failed("RecoveryRequired: continuation target has unresolved Current".into()));
    }
    if current.binding != bound.binding()? {
        return Ok(ApplyCurrentObservation::VendorReplacement(vendor_update_observation(bound, &slot, &current, &digest)?));
    }
    let digest: [u8; 32] = hex::decode(digest).map_err(|_| "current digest encoding".to_owned())?
        .try_into().map_err(|_| "current digest length".to_owned())?;
    if gateway_pending {
        let operation = current.active_operation.as_ref().unwrap();
        gateway_rules::receive_pending_with_hold(&slot, &current, operation, hold)?;
        Ok(ApplyCurrentObservation::GatewayPending(GatewayPendingObservation {
            slot_id: current.slot_id, operation_id: operation.id.clone(), current_sha256: digest,
            retiring: operation.kind == OperationKind::RetireGatewayRules,
        }))
    } else { Ok(ApplyCurrentObservation::Settled { slot_id: current.slot_id, current_sha256: digest }) }
}
fn strict_current_expectation(observation: ApplyCurrentObservation) -> Result<Option<(String, [u8; 32])>> {
    match observation {
        ApplyCurrentObservation::Absent => Ok(None),
        ApplyCurrentObservation::Settled { slot_id, current_sha256 } => Ok(Some((slot_id, current_sha256))),
        ApplyCurrentObservation::CleanInstallation(_) => Err("MaintenanceRequired: clean installation must pass explicit WSL Apply".into()),
        ApplyCurrentObservation::CleanInstallationPending(_) => Err("RecoveryRequired: pending clean installation must pass explicit WSL Apply".into()),
        ApplyCurrentObservation::GatewayPending(_) | ApplyCurrentObservation::ArchiveRevertPending(_) | ApplyCurrentObservation::VendorPending(_) => Err("RecoveryRequired: continuation target has unresolved Current".into()),
        ApplyCurrentObservation::VendorReplacement(_) => Err("UpdatePending: continuation target incarnation differs".into()),
    }
}

#[cfg(test)]
#[test]
#[ignore = "read-only receipt against an explicitly owned, stable Desktop Current fixture"]
fn selected_current_attempt_distinguishes_busy_leases_and_releases_namespace() {
    let executable = PathBuf::from(std::env::var_os("AG_SELECTED_RECOVERY_MUTEX_FIXTURE_EXE")
        .expect("explicit owned Desktop fixture executable"));
    let base = PathBuf::from(std::env::var_os("AG_SELECTED_RECOVERY_MUTEX_FIXTURE_BASE")
        .expect("explicit private fixture state base"));
    let context = PathBuf::from(std::env::var_os("AG_RUNTIME_UPGRADE_DEPLOYMENT_CONTEXT")
        .expect("explicit genuine registration path required"));

    let base = CheckedPath::open(&base, PathKind::Directory, PathPurpose::Review).unwrap();
    private(&base.file).unwrap();
    let fixture = CheckedPath::open(base.as_path().parent().expect("fixture state parent"), PathKind::Directory, PathPurpose::Review).unwrap();
    private(&fixture.file).unwrap();
    let executable = CheckedPath::open(&executable, PathKind::File, PathPurpose::Executable).unwrap();
    assert!(fixture.contains(&executable).unwrap(), "state and executable must belong to the same private fixture");
    assert!(!base.contains(&executable).unwrap(), "fixture executable must be outside its state base");
    let known = CheckedPath::open(&known_folder().unwrap(), PathKind::Directory, PathPurpose::Review).unwrap();
    let product = known.as_path().join(user_state_location::WINDOWS_STATE_LEAF);
    assert_ne!(base.native_id(), known.native_id(), "fixture cannot select the ordinary state base");
    assert!(!base.as_path().ancestors().any(|path| same_windows_path(path, &product).unwrap()),
        "fixture cannot select the installed product state");

    struct FixtureStateBase(Option<PathBuf>);
    impl FixtureStateBase {
        fn receive(path: &Path) -> Self { Self(TEST_BASE.with(|slot| slot.replace(Some(path.to_path_buf())))) }
    }
    impl Drop for FixtureStateBase {
        fn drop(&mut self) { TEST_BASE.with(|slot| { slot.replace(self.0.take()); }); }
    }
    fn receive_bound(path: &Path, context_path: &Path) -> BoundInstallation {
        let mut bound = BoundInstallation::open(path).unwrap();
        let context = super::windows_deployment::receive_for_installation(&bound, Some(context_path)).unwrap()
            .expect("explicit genuine fixture context was not received");
        bound.attach_ancestor_context(context).unwrap();
        bound
    }
    let _state = FixtureStateBase::receive(base.as_path());
    let bound = receive_bound(executable.as_path(), &context);
    let expected = observe_apply_current(&bound).unwrap();
    assert!(!matches!(&expected, ApplyCurrentObservation::Absent));
    let (known, _, namespace_path) = namespace_paths(&bound).unwrap();
    let namespace = CheckedPath::open(&namespace_path, PathKind::Directory, PathPurpose::Review).unwrap();
    let (slot, _, _) = lookup(&namespace, &bound).unwrap().expect("fixture has an enrolled slot");
    let observe = || {
        let executable = executable.as_path().to_path_buf();
        let base = base.as_path().to_path_buf();
        let context = context.clone();
        std::thread::spawn(move || {
            let _state = FixtureStateBase::receive(&base);
            observe_apply_current_attempt(&receive_bound(&executable, &context))
        }).join().unwrap()
    };
    let held_namespace = Lease::acquire(&known, "wsl_namespace_v2").unwrap();
    assert!(matches!(observe(), Err(ApplyCurrentReadError::Busy(ApplyCurrentLease::Namespace))));
    drop(held_namespace);

    let held_slot = Lease::acquire(&slot, "wsl_slot_v2").unwrap();
    assert!(matches!(observe(), Err(ApplyCurrentReadError::Busy(ApplyCurrentLease::Slot))));
    let namespace = Lease::try_acquire(&known, "wsl_namespace_v2").unwrap()
        .expect("slot contention released the already received namespace");
    drop(namespace);
    drop(held_slot);
    assert_eq!(observe().unwrap(), expected);
}
/// Continuation/startup readers remain strictly settled and never recover.
pub(crate) fn capture_current_expectation(bound: &BoundInstallation) -> Result<Option<(String, [u8; 32])>> {
    strict_current_expectation(observe_apply_current(bound)?)
}
#[cfg(test)]
mod apply_current_projection_tests {
    use super::*;
    #[test]
    fn strict_continuation_never_encodes_gateway_pending_as_present_or_absent() {
        assert_eq!(strict_current_expectation(ApplyCurrentObservation::Absent).unwrap(), None);
        assert_eq!(strict_current_expectation(ApplyCurrentObservation::Settled { slot_id: "a".repeat(32), current_sha256: [7;32] }).unwrap(), Some(("a".repeat(32), [7;32])));
        let pending = GatewayPendingObservation { slot_id: "a".repeat(32), operation_id: "b".repeat(32), current_sha256: [8;32], retiring: false };
        assert!(strict_current_expectation(ApplyCurrentObservation::GatewayPending(pending)).unwrap_err().contains("unresolved Current"));
        let pending = VendorPendingObservation { slot_id: "a".repeat(32), operation_id: "c".repeat(32), current_sha256: [9;32] };
        assert!(strict_current_expectation(ApplyCurrentObservation::VendorPending(pending)).unwrap_err().contains("unresolved Current"));
        let id = ObjectId { volume: 1, file: [2; 16] };
        let vendor = VendorUpdateObservation { slot_id: "a".repeat(32), prior_current_sha256: [3; 32],
            new_parent_id: id.clone(), new_resources_id: id.clone(), new_archive_id: id,
            new_executable_sha256: [4; 32], new_archive_sha256: [5; 32], new_binding_sha256: [6; 32] };
        assert!(strict_current_expectation(ApplyCurrentObservation::VendorReplacement(vendor)).unwrap_err().contains("incarnation differs"));
    }
}

/// Retains independent native read exclusion and every received path pin while
/// releasing only the short canonical admission mutex.
pub(crate) struct RuntimeRead {
    bound: BoundInstallation,
    host: CheckedPath,
    _gate: runtime_gate::ReadGate,
    _state_pins: Vec<CheckedPath>,
    slot: CheckedPath,
    revision: u64,
    host_sha256: String,
    revert_backups: Option<[CheckedPath; 2]>,
}
impl RuntimeRead {
    pub(crate) fn installation(&self) -> &BoundInstallation { &self.bound }
    pub(crate) fn host(&self) -> &CheckedPath { &self.host }
    pub(crate) fn revision(&self) -> u64 { self.revision }
    pub(crate) fn host_sha256(&self) -> &str { &self.host_sha256 }
    pub(crate) fn server_version(&self) -> Result<String> {
        desktop_hook::inspect_gui_archive(&self.bound.bytes,
            self.host.path.to_str().ok_or("runtime host encoding")?).map(|inspection| inspection.version).map_err(|e| e.to_string())
    }
}
pub(crate) struct VendorLane {
    _lease: Lease,
    _vendor: super::process_identity::ProcessIdentity,
    _image: CheckedPath,
}
/// Non-replaceable pins for the carrier's checked producer through child spawn.
pub(crate) struct VendorLoginProducer {
    _archive: CheckedPath,
    _passthrough_host: Option<CheckedPath>,
}

#[cfg(test)]
impl VendorLoginProducer {
    /// An inert synthetic 2.38 producer for the command-building fixture.
    /// Readback uses the same native archive pin and hook verifier as the lane.
    pub(crate) fn fixture(parent: &Path, host: CheckedPath) -> Result<(PathBuf, Self)> {
        let root = rollback_fixture_directory(parent)?;
        let host_path = host.as_path().to_str().ok_or("runtime fixture host encoding")?;
        let candidate = desktop_hook::prepare_gui_archive(&desktop_hook::pristine_desktop_238_fixture(), host_path)
            .map_err(|error| error.to_string())?;
        let desktop = context_tests::create_synthetic_desktop_with_archive(&root.join("desktop"), &candidate.bytes)?;
        let bound = BoundInstallation::open(&desktop)?;
        let (imports, archive) = bound.pin_vendor_login_archive(&host)?;
        if !imports { return Err("runtime fixture did not receive the 2.38 login hook".into()); }
        Ok((desktop, Self { _archive: archive, _passthrough_host: Some(host) }))
    }
}

impl VendorLane {
    /// Both recognized shapes hold their pins. Only the newer hook imports
    /// the carrier. Foreign or ambiguous code fails the checked reader.
    pub(crate) fn pin_login_producer(&self, runtime: Option<&RuntimeRead>) -> Result<(bool, VendorLoginProducer)> {
        self._vendor.recheck()?;
        if !self._vendor.alive()? { return Err("vendor instance already retired".into()); }
        self._image.recheck()?;
        if let Some(runtime) = runtime {
            if runtime.bound.exe.native_id() != self._image.native_id() {
                return Err("vendor login producer differs from the held runtime Desktop".into());
            }
            let (imports, archive) = runtime.bound.pin_vendor_login_archive(&runtime.host)?;
            return Ok((imports, VendorLoginProducer { _archive: archive, _passthrough_host: None }));
        }
        // The lane's pinned image selects this installation, without using a
        // second caller locator or requiring a selected runtime for passthrough.
        let bound = BoundInstallation::open(self._image.as_path())?;
        if bound.exe.native_id() != self._image.native_id() {
            return Err("vendor login producer differs from the held vendor image".into());
        }
        let current = std::env::current_exe().map_err(|error| error.to_string())?;
        let host = CheckedPath::open(&current, PathKind::File, PathPurpose::Executable)?;
        let (imports, archive) = bound.pin_vendor_login_archive(&host)?;
        Ok((imports, VendorLoginProducer { _archive: archive, _passthrough_host: Some(host) }))
    }
}
/// One observed-vendor lane for selected and passthrough consumers alike.
/// This coordination grants no installation, network or termination authority.
pub(crate) fn admit_vendor_lane(vendor: super::process_identity::ProcessIdentity, desktop: &Path) -> Result<VendorLane> {
    vendor.recheck()?;
    if !vendor.alive()? { return Err("vendor instance already retired".into()); }
    let current = super::process_identity::ProcessIdentity::current()?;
    let image = CheckedPath::open(vendor.image(), PathKind::File, PathPurpose::Executable)?;
    let requested = CheckedPath::open(desktop, PathKind::File, PathPurpose::Executable)?;
    if vendor.sid() != current.sid() || image.native_id() != requested.native_id() {
        return Err("vendor process user/image binding differs".into());
    }
    let scope = json(&(current.sid(), vendor.pid(), vendor.creation(), image.native_id()))?;
    let name = format!("Global\\AGUnlocker_vendor_start_v2_{}", hash(&scope));
    let lease = Lease::acquire_name(&name)?;
    Ok(VendorLane { _lease: lease, _vendor: vendor, _image: image })
}
pub(crate) fn admit_runtime_read(bound: BoundInstallation, runtime_revision: &str) -> Result<RuntimeRead> {
    admit_runtime_read_inner(bound, runtime_revision, None, false)
}
pub(crate) fn admit_runtime_read_checked(bound: BoundInstallation, runtime_revision: &str,
    expected: &ApplyCurrentObservation) -> Result<RuntimeRead> {
    admit_runtime_read_inner(bound, runtime_revision, Some(expected), false)
}
fn admit_runtime_read_inner(bound: BoundInstallation, runtime_revision: &str,
    expected: Option<&ApplyCurrentObservation>, pin_revert_backups: bool) -> Result<RuntimeRead> {
    let authority = Authority::open_for_apply(&bound, false, expected)?;
    if authority.current.schema != 3 || authority.current.mode != Mode::SettledApplied {
        return Err("MaintenanceRequired: settled V2 runtime deployment required".into());
    }
    let deployment = authority.current.runtime_deployment.received()?;
    if deployment.hook.revision != runtime_revision {
        return Err("MaintenanceRequired: unknown runtime revision".into());
    }
    let gate = runtime_gate::read(&authority.slot, &deployment.gate.native_id)?;
    let (_, digest) = receive_current(&authority.slot)?;
    if digest != authority.digest { return Err("RecoveryRequired: current changed during reader admission".into()); }
    let host = deployment.receive_host(&authority.slot)?;
    deployment.receive_receipt(&authority.slot)?;
    deployment.receive_hook(&bound.bytes)?;
    let applied = authority.current.settled.as_ref().and_then(|s| s.applied.as_ref())
        .ok_or("RecoveryRequired: V2 applied binding absent")?;
    let profile = desktop_hook::HookProfile::GuiHost(
        deployment.host.path.to_str().ok_or("runtime host encoding")?,
    );
    let revert_backups = if pin_revert_backups {
        Some(pin_explicit_revert_backups(&bound, applied, profile)?)
    } else {
        verify_applied_profile(&bound, applied, profile)?;
        None
    };
    let revision = authority.current.revision;
    let host_sha256 = deployment.host.sha256.clone();
    let Authority { known, _product, namespace, slot, lease, .. } = authority;
    drop(lease);
    Ok(RuntimeRead { bound, host, _gate: gate, _state_pins: vec![known, _product, namespace], slot, revision, host_sha256, revert_backups })
}

fn pin_explicit_revert_backups(
    bound: &BoundInstallation,
    applied: &archive_install::AppliedArchive,
    profile: desktop_hook::HookProfile<'_>,
) -> Result<[CheckedPath; 2]> {
    if !same_windows_path(&applied.target, &bound.archive.path)? {
        return Err("CurrentChanged: explicit rollback archive locator differs".into());
    }
    bound.root.recheck()?;
    bound.require_desktop_anchor()?;
    bound.archive.recheck()?;
    let backups = [
        CheckedPath::open(&applied.original_backup, PathKind::File, PathPurpose::Source)?,
        CheckedPath::open(&applied.displaced_backup, PathKind::File, PathPurpose::Source)?,
    ];
    verify_applied_profile(bound, applied, profile)?;
    bound.archive.recheck()?;
    bound.root.recheck()?;
    bound.require_desktop_anchor()?;
    Ok(backups)
}

fn verify_applied(bound: &BoundInstallation, a: &archive_install::AppliedArchive) -> Result<()> {
    verify_applied_profile(bound, a, desktop_hook::HookProfile::Legacy)
}
fn verify_applied_profile(bound: &BoundInstallation, a: &archive_install::AppliedArchive,
    profile: desktop_hook::HookProfile<'_>) -> Result<()> {
    if a.record_version != 1
        || a.post_digest != hash(&bound.bytes)
        || a.post != identity(&bound.archive.file)?
    {
        return Err("RevertConflict: target not exact owned postimage".into());
    }
    let original = receive_applied_backups(a)?;
    let prepared = desktop_hook::prepare_profile(&original.bytes, profile).map_err(|e| e.to_string())?;
    if prepared.bytes != bound.bytes {
        return Err("owned postimage transform mismatch".into());
    }
    Ok(())
}

fn receive_applied_backups(a: &archive_install::AppliedArchive) -> Result<SourceSnapshot> {
    let original = read_path(&a.original_backup, READ)?;
    let displaced = read_path(&a.displaced_backup, READ)?;
    if original.identity != a.original_backup_identity
        || original.digest != a.pre_digest
        || displaced.identity != a.displaced_identity
        || displaced.identity != a.original
        || displaced.bytes != original.bytes
        || displaced.digest != a.pre_digest
    {
        return Err("RecoveryRequired: retained original/displaced binding conflict".into());
    }
    Ok(original)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LegacyImport {
    files: Vec<EvidenceRef>,
    missing: Vec<String>,
    producer_digest: String,
    expected_files: [String; 5],
    source_native_ids: Vec<ObjectId>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LegacyIntent {
    schema: u32,
    operation: String,
    state: String,
    target: PathBuf,
    source_digest: String,
    source_identity: FileIdentity,
    desktop_sha256: String,
    staged: PathBuf,
    original_backup: PathBuf,
    displaced_backup: PathBuf,
    review_manifest: String,
    review_preimage: String,
    review_candidate: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActualFailure {
    phase: String,
    cause: String,
    #[serde(deserialize_with = "required_option")]
    replace_result: Option<bool>,
    recovery: archive_install::RecoveryState,
}
const LEGACY_PRODUCER: &str = "ed5a6a8b8f1dd3ad2d34bfc54cae83fbbdd3768cf23277fb4d92ccdf0496ce2b";
pub(crate) fn import_legacy<W: MaintenanceWindow>(
    bound: BoundInstallation,
    review: &Path,
    distro: &str,
    producer: &Path,
    expected: &ExpectedLegacyAttempt,
    window: &mut W,
) -> Result<String> {
    let mut producer = CheckedPath::open(producer, PathKind::File, PathPurpose::Executable)?;
    let producer_digest = hash(&producer.read()?);
    if producer_digest != LEGACY_PRODUCER {
        return Err("legacy producer is not the exact received schema1 implementation".into());
    }
    let input = receive_legacy_input(&bound, review, distro, expected)?;
    let files = &input.files;
    let old: LegacyIntent = decode(&files[3].1)?;
    let selected = CheckedPath::open(&old.target, PathKind::File, PathPurpose::ReplaceSource)?;
    if old.schema != 1
        || old.operation != "apply"
        || old.state != "pending-native-operation"
        || selected.object != bound.archive.object
        || old.desktop_sha256 != bound.executable_digest
        || old.source_digest != hash(&input.files[1].1)
        || old.review_manifest != "manifest.json"
        || old.review_preimage != "app.asar.preimage"
        || old.review_candidate != "app.asar.candidate"
    {
        return Err("legacy operation does not bind selected target/review".into());
    }
    // Source paths and failure observations are received now, not trusted as proof.
    let mut old_parents = Vec::new();
    for p in [&old.staged, &old.original_backup, &old.displaced_backup] {
        validate_path(p)?;
        let parent = CheckedPath::open(
            p.parent().ok_or("legacy work parent")?,
            PathKind::Directory,
            PathPurpose::ExternalLegacyInput,
        )?;
        bound.outside(&parent)?;
        old_parents.push(parent);
    }
    let mut authority = Authority::open(&bound, true, true)?;
    if authority.current.schema != 2 {
        return Err("LegacyImportConflict: only a legacy schema2 slot accepts legacy import".into());
    }
    if authority.current.mode == Mode::Pending {
        return Err("RecoveryRequired: slot already contains a Pending operation".into());
    }
    window.ensure_held()?;
    let dir = authority.evidence_dir("legacy-import")?;
    let mut retained = Vec::new();
    for (name, bytes) in files {
        retained.push(authority.save(&dir, name, bytes)?);
    }
    let prior = authority.retain_current()?;
    let id = unique_id()?;
    let workspace = CheckedPath::open(
        old.staged.parent().ok_or("legacy parent")?,
        PathKind::Directory,
        PathPurpose::ExternalLegacyInput,
    )?;
    let intent = Intent {
        schema: 2,
        slot_id: authority.current.slot_id.clone(),
        operation_id: id.clone(),
        kind: OperationKind::LegacyApply,
        expected_current_digest: authority.digest.clone(),
        prior_current: prior,
        binding: Binding {
            archive_metadata: old.source_identity,
            archive_digest: old.source_digest,
            ..bound.binding()?
        },
        layout: LayoutBinding {
            workspace: workspace.path.clone(),
            workspace_id: workspace.object.clone(),
            staged: old.staged,
            original_backup: old.original_backup,
            displaced_backup: old.displaced_backup,
        },
        preimage: retained[1].clone(),
        candidate: Some(retained[2].clone()),
        review_manifest: Some(retained[0].clone()),
        review_manifest_digest: Some(retained[0].digest.clone()),
        prior_applied: None,
        legacy: Some(LegacyImport {
            files: retained,
            missing: Vec::new(),
            producer_digest,
            expected_files: expected.digests.clone(),
            source_native_ids: input.pins.iter().map(|p| p.object.clone()).collect(),
        }),
        explicit_rollback: None,
    };
    let intent_ref = authority.save(&dir, "intent.json", &json(&intent)?)?;
    // Preserve the exact original failure. Its null result alone settles nothing.
    let mut current = authority.current.clone();
    current.revision = current
        .revision
        .checked_add(1)
        .ok_or("canonical revision overflow")?;
    current.mode = Mode::Pending;
    current.settled = None;
    current.active_operation = Some(Operation {
        id: id.clone(),
        kind: OperationKind::LegacyApply,
        intent: intent_ref,
        prior_current_digest: authority.digest.clone(),
    });
    authority.publish(current)?;
    // These remain external originals, not managed review/evidence. Any final
    // failure after publication retains the actual canonical Pending and copies.
    input.recheck().map_err(|e| {
        format!("RecoveryRequired: original legacy readback failed after Pending: {e}")
    })?;
    for parent in &old_parents {
        parent
            .recheck()
            .map_err(|e| format!("RecoveryRequired: old work parent changed after Pending: {e}"))?;
    }
    Ok(format!(
        "LegacyImported: operation={id} expected-current-sha256={}; canonical Pending retained",
        authority.digest
    ))
}
fn observe_all(
    target: &Path,
    layout: &LayoutBinding,
) -> Vec<(PathBuf, archive_install::FileObservation)> {
    [
        target,
        &layout.staged,
        &layout.original_backup,
        &layout.displaced_backup,
    ]
    .into_iter()
    .map(|p| (p.into(), archive_install::observe(p)))
    .collect()
}
fn work_absent(observations: &[(PathBuf, archive_install::FileObservation)]) -> bool {
    observations
        .iter()
        .skip(1)
        .all(|(_, o)| matches!(o, archive_install::FileObservation::Missing))
}
pub(crate) struct GatewayRecoveryContext<'a> {
    pub(crate) runner: &'a mut dyn gateway_rules::GatewayRuleRunner,
    pub(crate) cancel: &'a AtomicBool,
}

/// Current received by the publishing authority before releasing its slot.
#[derive(Debug)]
pub(crate) struct RecoveryCompletion {
    pub(crate) message: &'static str,
    pub(crate) slot_id: String,
    pub(crate) current_sha256: [u8; 32],
    pub(crate) explicit_archive: Option<crate::wsl_api::WslRecoveryArchive>,
    pub(crate) explicit_gateway: Option<crate::wsl_api::WslRecoveryGateway>,
}
impl RecoveryCompletion {
    fn is_confirmed_by(&self, current: &ExplicitRollbackReadback) -> bool {
        matches!(current, ExplicitRollbackReadback::Confirmed(ApplyCurrentObservation::Settled { slot_id, current_sha256 })
            if slot_id == &self.slot_id && current_sha256 == &self.current_sha256)
    }
}

#[derive(Debug)]
pub(super) enum ExplicitPendingFailure {
    Admission(String),
    Settlement {
        cause: String,
        current: ExplicitRollbackReadback,
        completion: Option<RecoveryCompletion>,
        gateway_failure: Option<gateway_rules::GatewayRuleError>,
        custody: Box<TaggedPublicationCustody>,
    },
}

struct ExplicitPendingWindow<'a, W> {
    bound: &'a BoundInstallation,
    data: &'a CheckedPath,
    archive: &'a CheckedPath,
    window: &'a mut W,
}
impl<W: MaintenanceWindow> MaintenanceWindow for ExplicitPendingWindow<'_, W> {
    fn ensure_held(&mut self) -> Result<()> {
        self.window.ensure_held()?;
        self.bound.root.recheck()?;
        self.bound.require_desktop_anchor()?;
        self.bound.revalidate_context()?;
        self.bound.archive.recheck()?;
        self.archive.recheck()?;
        require_explicit_rollback_data_pin(self.data)
    }
}

/// Settle precisely one existing rollback intent. This entry supplies no new
/// native effect capability and does not consult the current Settings intent.
pub(super) fn settle_explicit_rollback_pending<R: gateway_rules::GatewayRuleRunner, W: MaintenanceWindow>(
    bound: BoundInstallation,
    context: AncestorAccessContext,
    data_pin: CheckedPath,
    selected: &ExplicitRollbackProviderSelection,
    expected: &ApplyCurrentObservation,
    runner: &mut R,
    window: &mut W,
    cancel: &AtomicBool,
) -> std::result::Result<RecoveryCompletion, ExplicitPendingFailure> {
    use ExplicitPendingFailure::*;
    let (slot_id, operation_id, digest, kind) = match expected {
        ApplyCurrentObservation::GatewayPending(pending) if pending.retiring => (
            &pending.slot_id, &pending.operation_id, pending.current_sha256, OperationKind::RetireGatewayRules,
        ),
        ApplyCurrentObservation::ArchiveRevertPending(pending) => (
            &pending.slot_id, &pending.operation_id, pending.current_sha256, OperationKind::Revert,
        ),
        _ => return Err(Admission("RecoveryRequired: exact explicit rollback Pending required".into())),
    };
    if cancel.load(Ordering::SeqCst) {
        return Err(Admission("Cancelled: explicit rollback settlement not started".into()));
    }
    if !id_valid(slot_id) || !id_valid(operation_id) {
        return Err(Admission("RecoveryRequired: invalid rollback Pending identifiers".into()));
    }
    require_explicit_rollback_data_pin(&data_pin).map_err(Admission)?;
    let bound = attach_explicit_revert_context(bound, context).map_err(Admission)?;
    let mut gateway_failure = None;
    let mut publication_failure = TaggedPublicationCustody::default();
    let result = (|| -> Result<RecoveryCompletion> {
        let archive = CheckedPath::open(&bound.archive.path, PathKind::File, PathPurpose::Review)?;
        if archive.native_id() != bound.archive.native_id() {
            return Err("CurrentChanged: explicit rollback archive locator changed".into());
        }
        let mut authority = Authority::open(&bound, false, true)?;
        let (current, actual_digest) = receive_current(&authority.slot)?;
        let operation = current.active_operation.clone().filter(|operation|
            operation.id == *operation_id && operation.kind == kind)
            .ok_or("RecoveryRequired: exact explicit rollback Pending operation differs")?;
        if current.mode != Mode::Pending || current.slot_id != *slot_id
            || clean_current_digest(&actual_digest)? != digest {
            return Err("RecoveryRequired: exact explicit rollback Pending Current differs".into());
        }
        authority.current = current;
        authority.digest = actual_digest;
        let mut checked_window = ExplicitPendingWindow {
            bound: &bound, data: &data_pin, archive: &archive, window,
        };
        match kind {
            OperationKind::RetireGatewayRules => gateway_rules::recover_gateway_pending(
                &bound, authority, operation, Some(selected), runner, &mut checked_window, cancel,
                Some(&mut publication_failure),
            ).map_err(|error| {
                let cause = error.to_string();
                gateway_failure = Some(error);
                cause
            }),
            OperationKind::Revert => {
                authority.admit_maintenance_gate()?;
                recover_archive_operation(&bound, authority, operation, &mut checked_window,
                    Some(selected), Some(&mut publication_failure))
            }
            _ => unreachable!("only explicit rollback Pending kinds admitted"),
        }
    })();
    let current = explicit_rollback_readback(bound, slot_id, false, publication_failure.history.as_ref());
    match result {
        Ok(completion) => {
            if completion.is_confirmed_by(&current) {
                Ok(completion)
            } else {
                publication_failure.prepared_completion = Some(completion);
                Err(Settlement {
                    cause: "CurrentChanged: independently observed rollback settlement differs".into(),
                    current, completion: None, gateway_failure: None,
                    custody: Box::new(publication_failure),
                })
            }
        }
        Err(cause) => {
            let completion = publication_failure.receive_completion(&current);
            Err(Settlement { cause, current, completion, gateway_failure, custody: Box::new(publication_failure) })
        }
    }
}

pub(crate) fn recover<W: MaintenanceWindow>(
    bound: BoundInstallation,
    id: &str,
    expected: &str,
    gateway: Option<GatewayRecoveryContext<'_>>,
    window: &mut W,
) -> Result<RecoveryCompletion> {
    recover_inner(bound, id, expected, gateway, window, None)
}

pub(crate) fn recover_waiting_vendor_metadata<W: MaintenanceWindow>(
    bound: BoundInstallation,
    id: &str,
    expected: &str,
    gateway: GatewayRecoveryContext<'_>,
    window: &mut W,
    check: &dyn Fn() -> Result<()>,
) -> Result<RecoveryCompletion> {
    recover_inner(bound, id, expected, Some(gateway), window, Some(check))
}

pub(crate) fn recover_clean_installation<W: MaintenanceWindow>(
    bound: BoundInstallation,
    expected: &CleanRecoveryObservation,
    gateway: GatewayRecoveryContext<'_>,
    window: &mut W,
) -> Result<RecoveryCompletion> {
    let observed = ApplyCurrentObservation::CleanInstallationPending(expected.clone());
    let mut authority = Authority::open_inner(&bound, false, true, None, Some(&observed), Some(gateway))
        .map_err(ApplyCurrentReadError::into_owner_error)?;
    let operation = authority.current.active_operation.clone()
        .filter(|operation| operation.kind == OperationKind::UpgradeRuntime
            && operation.id == expected.operation_id && authority.current.slot_id == expected.slot_id)
        .ok_or("RecoveryRequired: exact pending clean upgrade required")?;
    if clean_current_digest(&authority.digest)? != expected.current_sha256 {
        return Err("RecoveryRequired: pending clean upgrade digest differs".into());
    }
    authority.admit_maintenance_gate()?;
    runtime_upgrade::recover(bound, authority, operation, window)
}

fn recover_inner<W: MaintenanceWindow>(
    bound: BoundInstallation,
    id: &str,
    expected: &str,
    gateway: Option<GatewayRecoveryContext<'_>>,
    window: &mut W,
    wait: Option<&dyn Fn() -> Result<()>>,
) -> Result<RecoveryCompletion> {
    let mut authority = match wait {
        Some(check) => wait_for_current_admission("initial canonical admission", check,
            || Authority::open_inner(&bound, false, true, None, None, None))?,
        None => Authority::open(&bound, false, true)?,
    };
    if let Some(check) = wait { check()?; }
    authority.admit_maintenance_gate()?;
    let op = authority
        .current
        .active_operation
        .clone()
        .filter(|op| authority.current.mode == Mode::Pending && op.id == id)
        .ok_or("RecoveryRequired: exact current Pending operation required")?;
    if authority.digest != expected {
        return Err("RecoveryRequired: expectedCurrentDigest differs from held Pending".into());
    }
    if wait.is_some() && op.kind != OperationKind::VendorUpdate {
        return Err("RecoveryRequired: exact Pending VendorUpdate required for selected recovery".into());
    }
    if matches!(op.kind, OperationKind::ConfigureGatewayRules | OperationKind::RetireGatewayRules) {
        bound.revalidate_context()?;
        if authority.current.binding != bound.binding()? { return Err("RecoveryRequired: gateway recovery incarnation differs".into()); }
        gateway_rules::receive_pending(&authority.slot, &authority.current, &op)?;
        let context = gateway.ok_or("RecoveryRequired: gateway recovery capability required")?;
        if context.cancel.load(Ordering::SeqCst) { return Err("Cancelled: gateway recovery not started".into()); }
        // Release slot/G1 ownership before the existing gateway owner reacquires
        // and revalidates this exact Pending snapshot. Never nest writer gates.
        drop(authority);
        return gateway_rules::recover_gateway_rules(&bound, id, expected, context.runner, window, context.cancel)
            .map_err(|error| error.to_string());
    }
    if matches!(op.kind, OperationKind::VendorUpdate) {
        return runtime_upgrade::recover_vendor_update(bound, authority, op, gateway, window, wait);
    }
    if matches!(op.kind, OperationKind::UpgradeRuntime | OperationKind::RollbackRuntime) {
        return runtime_upgrade::recover(bound, authority, op, window);
    }
    if op.kind == OperationKind::VendorDeactivation {
        return Err("RecoveryRequired: repeat full deactivation to receive its Pending operation".into());
    }
    recover_archive_operation(&bound, authority, op, window, None, None)
}

fn recover_archive_operation<W: MaintenanceWindow>(
    bound: &BoundInstallation,
    mut authority: Authority,
    op: Operation,
    window: &mut W,
    explicit: Option<&ExplicitRollbackProviderSelection>,
    mut publication_custody: Option<&mut TaggedPublicationCustody>,
) -> Result<RecoveryCompletion> {
    let intent: Intent = decode(&reference(&authority.slot, &op.intent)?)?;
    match (explicit, &intent.explicit_rollback) {
        (Some(selected), Some(tag)) if op.kind == OperationKind::Revert => {
            tag.require(selected, &authority.current, &op)?;
        }
        (None, None) => {}
        _ => return Err("RecoveryRequired: explicit archive revert commitment required".into()),
    }
    if intent.binding.root != bound.root.object
        || intent.binding.resources != bound.resources.object
        || intent.binding.executable != bound.exe.object
        || intent.binding.executable_digest != bound.executable_digest
    {
        return Err("RecoveryRequired: incarnation rebind needs explicit provenance".into());
    }
    window.ensure_held()?;
    let revert_pins = if explicit.is_some() {
        Some((
            pin_pending_revert_backups(bound, &authority, &intent)?,
            pin_pending_revert_workspace(bound, &op, &intent.layout)?,
        ))
    } else {
        None
    };
    let old_workspace = if intent.kind == OperationKind::LegacyApply {
        let p = CheckedPath::open(
            &intent.layout.workspace,
            PathKind::Directory,
            PathPurpose::ExternalLegacyInput,
        )?;
        if p.object != intent.layout.workspace_id {
            return Err("RecoveryRequired: old workspace locator native identity changed".into());
        }
        Some(p)
    } else {
        None
    };
    let mut observations = observe_all(&bound.archive.path, &intent.layout);
    let preimage = reference(&authority.slot, &intent.preimage)?;
    let source = SourceSnapshot {
        target: bound.archive.path.clone(),
        bytes: preimage,
        digest: intent.binding.archive_digest.clone(),
        identity: intent.binding.archive_metadata.clone(),
    };
    let ordinary_dir = if explicit.is_none() {
        Some(authority.evidence_dir("recovery")?)
    } else {
        None
    };
    let intent_path = authority.slot.path.join(&op.intent.path);
    let operation_dir = intent_path.parent().ok_or("intent directory")?;
    let failure_ref = if let Some(legacy) = &intent.legacy {
        legacy
            .files
            .iter()
            .find(|r| r.path.ends_with("apply-failure.json"))
            .cloned()
    } else {
        let path = operation_dir.join("failure.json");
        match fs::symlink_metadata(NativeFsPath::from_path(&path)?.as_path()) {
            Ok(_) => {
                let bytes = read_private(&path)?;
                Some(EvidenceRef {
                    path: path
                        .strip_prefix(&authority.slot.path)
                        .map_err(|_| "failure reference")?
                        .to_str()
                        .ok_or("failure encoding")?
                        .replace('\\', "/"),
                    digest: hash(&bytes),
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(io("failure observation", e)),
        }
    };
    let failure = match &failure_ref {
        Some(r) => Some(decode::<ActualFailure>(&reference(&authority.slot, r)?)?),
        None => None,
    };
    let actual = archive_install::snapshot(&bound.archive.path).map_err(|e| e.to_string())?;
    let retained_outcome = if explicit.is_some() {
        receive_pending_revert_outcome(&authority, &op, &intent, operation_dir, &actual,
            &bound.archive.native_id(), &source, failure.as_ref())?
    } else {
        None
    };
    let mut revert_footprint = None;
    let unchanged = actual.identity == source.identity
        && actual.digest == source.digest
        && actual.bytes == source.bytes;
    let staged_no_call = if explicit.is_some() && unchanged {
        failure.as_ref().filter(|failure| failure.phase == "revert-publish-precheck"
            && failure.replace_result.is_none()).map(|failure| {
            let record = intent.prior_applied.as_ref().ok_or("revert original ownership record absent")?;
            pin_not_called_revert_footprint(&intent.layout, record, &actual, failure)
        }).transpose()?
    } else {
        None
    };
    let (decision, mode, native_call, applied) = if let Some((_, snapshots)) = &staged_no_call {
        let present = |snapshot: &SourceSnapshot| archive_install::FileObservation::Present {
            identity: snapshot.identity.clone(), digest: snapshot.digest.clone(),
        };
        observations = vec![
            (bound.archive.path.clone(), present(&actual)),
            (intent.layout.staged.clone(), present(&snapshots[0])),
            (intent.layout.original_backup.clone(), present(&snapshots[1])),
            (intent.layout.displaced_backup.clone(), archive_install::FileObservation::Missing),
        ];
        (ResolutionDecision::NoNativeCallConfirmed, Mode::SettledApplied, NativeCall::NotCalled, intent.prior_applied.clone())
    } else if unchanged && work_absent(&observations) {
        let f = failure.as_ref().ok_or(
            "RecoveryRequired: no actual NotCalled evidence; matching target alone proves nothing",
        )?;
        let guard_evidence = if op.kind == OperationKind::LegacyApply {
            intent
                .legacy
                .as_ref()
                .is_some_and(|l| l.producer_digest == LEGACY_PRODUCER)
                && f.phase == "preflight"
                && f.cause == "staging/recovery must share target volume"
                && CheckedPath::open(
                    &intent.layout.workspace,
                    PathKind::Directory,
                    PathPurpose::ExternalLegacyInput,
                )?
                .object
                .volume
                    != bound.resources.object.volume
        } else {
            ["preflight", "revert-preflight"].contains(&f.phase.as_str())
        };
        if f.replace_result.is_some() || !guard_evidence {
            return Err("RecoveryRequired: failure does not prove native call was avoided".into());
        }
        verify_failure_observations(f, &source, &intent.layout)?;
        (
            ResolutionDecision::NoNativeCallConfirmed,
            if intent.kind == OperationKind::Revert {
                Mode::SettledApplied
            } else {
                Mode::SettledUnchanged
            },
            NativeCall::NotCalled,
            intent.prior_applied.clone(),
        )
    } else if intent.kind == OperationKind::Apply {
        let candidate = reference(
            &authority.slot,
            intent
                .candidate
                .as_ref()
                .ok_or("candidate evidence missing")?,
        )?;
        let received = archive_install::receive_applied(
            &source,
            &candidate,
            &InstallPaths {
                staged: intent.layout.staged.clone(),
                original_backup: intent.layout.original_backup.clone(),
                displaced_backup: intent.layout.displaced_backup.clone(),
            },
        )?;
        (
            ResolutionDecision::AppliedConfirmed,
            Mode::SettledApplied,
            match failure.as_ref().and_then(|f| f.replace_result) {
                Some(true) => NativeCall::ReturnedSuccess,
                Some(false) => NativeCall::ReturnedFailure,
                None => NativeCall::Unknown,
            },
            Some(received),
        )
    } else if intent.kind == OperationKind::Revert {
        if explicit.is_some() && retained_outcome.is_none() {
            return Err("RecoveryRequired: explicit archive replacement lacks a durable native identity receipt".into());
        }
        if let DeploymentField::Present(Some(deployment)) = &authority.current.runtime_deployment {
            gateway_rules::require_no_owned_gateway_rules(&authority.slot, deployment)?;
        }
        let record = intent
            .prior_applied
            .as_ref()
            .ok_or("revert original ownership record absent")?;
        let original = read_path(&record.original_backup, READ)?;
        if original.identity != record.original_backup_identity
            || original.digest != record.pre_digest
        {
            return Err("revert retained original binding conflict".into());
        }
        archive_install::receive_reverted(
            record,
            &original,
            &source,
            &InstallPaths {
                staged: intent.layout.staged.clone(),
                original_backup: intent.layout.original_backup.clone(),
                displaced_backup: intent.layout.displaced_backup.clone(),
            },
        )?;
        if explicit.is_some() {
            let pins = [
                CheckedPath::open(&intent.layout.original_backup, PathKind::File, PathPurpose::Source)?,
                CheckedPath::open(&intent.layout.displaced_backup, PathKind::File, PathPurpose::Source)?,
            ];
            if pins.iter().any(|pin| pin.native_id().volume != bound.archive.native_id().volume) {
                return Err("RecoveryRequired: explicit archive rollback footprint volume differs".into());
            }
            let copied_postimage = pins[0].read_checked_snapshot()?;
            if copied_postimage.bytes != source.bytes || copied_postimage.digest != source.digest
                || !same_snapshot(&pins[1].read_checked_snapshot()?, &source) {
                return Err("RecoveryRequired: explicit archive rollback retained postimages differ".into());
            }
            revert_footprint = Some(pins);
        }
        (
            ResolutionDecision::RevertedConfirmed,
            Mode::SettledReverted,
            if retained_outcome.is_some() {
                NativeCall::ReturnedSuccess
            } else {
                match failure.as_ref().and_then(|f| f.replace_result) {
                    Some(true) => NativeCall::ReturnedSuccess,
                    Some(false) => NativeCall::ReturnedFailure,
                    None => NativeCall::Unknown,
                }
            },
            None,
        )
    } else {
        return Err("RecoveryRequired: observations do not prove complete unchanged/applied/reverted postconditions; conditional restoration/rebind needs its qualified operation".into());
    };
    let unobserved_call = native_call == NativeCall::Unknown;
    let explicit_archive = explicit.map(|_| crate::wsl_api::WslRecoveryArchive {
        native_call: native_call.clone().into(), restored: mode == Mode::SettledReverted,
    });
    let outcome = Outcome {
        schema: 2,
        slot_id: authority.current.slot_id.clone(),
        operation_id: op.id.clone(),
        intent: op.intent.clone(),
        native_call,
        target: object_state(&actual),
        applied: applied.clone(),
        layout: intent.layout.clone(),
        explicit_revert: None,
    };
    let (retained_evidence, displaced_pin, linked_retention) = match retained_outcome {
        Some(value) => (Some(value.evidence), Some(value.displaced), Some(value.retention)),
        None => (None, None, None),
    };
    let mut retention = if explicit.is_some() && linked_retention.is_none() {
        Some(authority.retain_tagged_current()
            .map_err(|error| hold_tagged_publication(publication_custody.as_deref_mut(), error))?)
    } else {
        linked_retention
    };
    let evidence = if let Some(value) = retained_evidence {
        if mode != Mode::SettledReverted {
            return Err("RecoveryRequired: archive outcome contradicts the observed result".into());
        }
        value
    } else {
        let resolution = Resolution {
            schema: 2,
            slot_id: authority.current.slot_id.clone(),
            resolves_operation_id: op.id,
            intent_digest: op.intent.digest,
            expected_current_digest: authority.digest.clone(),
            pending_current: match retention.as_ref() {
                Some(retention) => retention.evidence.reference.clone(),
                None => authority.retain_current()?,
            },
            pending_native_id: retention.as_ref().map(|retention| retention.evidence.native_id.clone()),
            failure: failure_ref,
            decision,
            observations,
            outcome,
        };
        let dir = match ordinary_dir {
            Some(dir) => dir,
            None => authority.evidence_dir("recovery")?,
        };
        authority.save(&dir, "resolution.json", &json(&Settlement::Resolution(resolution))?)?
    };
    window.ensure_held()?;
    let fresh = archive_install::snapshot(&bound.archive.path).map_err(|e| e.to_string())?;
    if object_state(&fresh) != object_state(&actual) {
        return Err("RecoveryRequired: recovery observation changed before publication".into());
    }
    if let Some(parent) = &old_workspace {
        parent.recheck()?;
    }
    let mut c = authority.current.clone();
    c.revision = c
        .revision
        .checked_add(1)
        .ok_or("canonical revision overflow")?;
    c.mode = mode;
    c.active_operation = None;
    c.binding = bound.binding()?;
    if c.schema == 3 && c.mode == Mode::SettledReverted {
        c.runtime_deployment = DeploymentField::Present(None);
    }
    c.settled = Some(Settled {
        target: object_state(&actual),
        applied,
        evidence,
    });
    let message = if explicit.is_none() {
        "RecoverySettled: exact Pending operation resolved; original immutable failure retained"
    } else if unobserved_call {
        "RecoverySettled: explicit archive postconditions confirmed; native call outcome unknown"
    } else {
        "RecoverySettled: exact explicit archive Pending resolved; native outcome retained"
    };
    if let Some((backups, workspace)) = revert_pins.as_ref() {
        receive_settlement_with_hold(&authority.slot, &c, retention.as_ref())?;
        if let Some(custody) = publication_custody.as_deref_mut() {
            custody.prepare_completion(&c, message, explicit_archive, None)?;
        }
        let publication = authority.publish_with_retention(c, None, || {
            window.ensure_held()?;
            workspace.recheck()?;
            for backup in backups {
                backup.recheck()?;
            }
            if let Some((footprint, _)) = staged_no_call.as_ref() {
                for pin in footprint { pin.recheck()?; }
                if CheckedPath::observe_review_file(&intent.layout.displaced_backup)?.is_some() {
                    return Err("RecoveryRequired: explicit archive no-call displaced locator occupied".into());
                }
                return Ok(());
            }
            if CheckedPath::observe_review_file(&intent.layout.staged)?.is_some() {
                return Err("RecoveryRequired: explicit archive rollback stage is no longer absent".into());
            }
            if let Some(footprint) = revert_footprint.as_ref() {
                for pin in footprint {
                    pin.recheck()?;
                }
            } else {
                for path in [&intent.layout.original_backup, &intent.layout.displaced_backup] {
                    if CheckedPath::observe_review_file(path)?.is_some() {
                        return Err("RecoveryRequired: explicit archive no-call footprint is no longer absent".into());
                    }
                }
            }
            if let Some(displaced) = displaced_pin.as_ref() {
                displaced.recheck()?;
            }
            Ok(())
        }, retention.as_mut());
        if let Err(cause) = publication {
            if let Some(custody) = publication_custody {
                custody.history = retention;
            }
            return Err(cause);
        }
    } else {
        authority.publish(c)?;
    }
    let mut completion = authority.recovery_completion(message)?;
    completion.explicit_archive = explicit_archive;
    Ok(completion)
}

fn pin_not_called_revert_footprint(
    layout: &LayoutBinding,
    applied: &archive_install::AppliedArchive,
    target: &SourceSnapshot,
    failure: &ActualFailure,
) -> Result<([CheckedPath; 2], [SourceSnapshot; 2])> {
    use archive_install::FileObservation::{Missing, Present};
    let original = receive_applied_backups(applied)?;
    let pins = [
        CheckedPath::open(&layout.staged, PathKind::File, PathPurpose::Source)?,
        CheckedPath::open(&layout.original_backup, PathKind::File, PathPurpose::Source)?,
    ];
    let written = [pins[0].read_checked_snapshot()?, pins[1].read_checked_snapshot()?];
    let matches_observation = |observation: &archive_install::FileObservation, snapshot: &SourceSnapshot|
        matches!(observation, Present { identity, digest }
            if identity == &snapshot.identity && digest == &snapshot.digest);
    if !matches_observation(&failure.recovery.target.1, target)
        || !failure.recovery.staged.as_ref().is_some_and(|(_, observation)| matches_observation(observation, &written[0]))
        || !failure.recovery.original_backup.as_ref().is_some_and(|(_, observation)| matches_observation(observation, &written[1]))
        || !matches!(&failure.recovery.displaced_backup, Some((_, Missing)))
        || CheckedPath::observe_review_file(&layout.displaced_backup)?.is_some()
        || written[0].bytes != original.bytes || written[0].digest != original.digest
        || written[1].bytes != target.bytes || written[1].digest != target.digest
    {
        return Err("RecoveryRequired: explicit archive no-call work observations differ".into());
    }
    Ok((pins, written))
}

fn pin_pending_revert_backups(
    bound: &BoundInstallation,
    authority: &Authority,
    intent: &Intent,
) -> Result<[CheckedPath; 2]> {
    let prior: Current = decode(&reference(&authority.slot, &intent.prior_current)?)?;
    current_shape(&prior, &authority.current.slot_id)?;
    let (_, applied) = receive_settlement(&authority.slot, &prior)?;
    let record = applied.as_ref().ok_or("RecoveryRequired: explicit archive rollback prior applied record absent")?;
    let same_deployment = match (&authority.current.runtime_deployment, &prior.runtime_deployment) {
        (DeploymentField::Absent, DeploymentField::Absent) => true,
        (DeploymentField::Present(current), DeploymentField::Present(prior)) => current == prior,
        _ => false,
    };
    if record.record_version != 1 || prior.mode != Mode::SettledApplied || prior.binding != intent.binding
        || authority.current.binding != prior.binding
        || authority.current.locator != prior.locator
        || !same_deployment
        || json(&intent.prior_applied)? != json(&applied)?
        || !same_windows_path(&record.target, &bound.archive.path)? {
        return Err("RecoveryRequired: explicit archive rollback prior binding differs".into());
    }
    let backups = [
        CheckedPath::open(&record.original_backup, PathKind::File, PathPurpose::Source)?,
        CheckedPath::open(&record.displaced_backup, PathKind::File, PathPurpose::Source)?,
    ];
    receive_applied_backups(record)?;
    Ok(backups)
}

fn pin_pending_revert_workspace(
    bound: &BoundInstallation,
    operation: &Operation,
    layout: &LayoutBinding,
) -> Result<CheckedPath> {
    let workspace = CheckedPath::open(&layout.workspace, PathKind::Directory, PathPurpose::Review)?;
    private(&workspace.file)?;
    bound.outside(&workspace)?;
    if workspace.native_id() != layout.workspace_id || workspace.object.volume != bound.resources.object.volume {
        return Err("RecoveryRequired: explicit archive rollback workspace differs".into());
    }
    for (path, extension) in [
        (&layout.staged, "staged"),
        (&layout.original_backup, "original"),
        (&layout.displaced_backup, "displaced"),
    ] {
        if !same_windows_path(path, &workspace.path.join(format!("{}.{extension}", operation.id)))? {
            return Err("RecoveryRequired: explicit archive rollback work locator differs".into());
        }
    }
    Ok(workspace)
}

struct PendingRevertOutcome {
    evidence: EvidenceRef,
    displaced: CheckedPath,
    retention: HeldTaggedCurrent,
}

fn receive_pending_revert_outcome(
    authority: &Authority,
    operation: &Operation,
    intent: &Intent,
    dir: &Path,
    actual: &SourceSnapshot,
    target_id: &ObjectId,
    source: &SourceSnapshot,
    failure: Option<&ActualFailure>,
) -> Result<Option<PendingRevertOutcome>> {
    if let Some(failure) = failure {
        require_pending_revert_failure(failure, &intent.layout, &actual.target)?;
    }
    let path = dir.join("outcome.json");
    let Some(pin) = CheckedPath::observe_review_file(&path)? else { return Ok(None); };
    if failure.is_some() || !authority.slot.contains(&pin)? {
        return Err("RecoveryRequired: explicit archive rollback native receipts conflict".into());
    }
    private(&pin.file)?;
    let bytes = pin.read_snapshot()?;
    let Settlement::Outcome(outcome) = decode(&bytes)? else {
        return Err("RecoveryRequired: explicit archive rollback outcome has the wrong kind".into());
    };
    let identities = outcome.explicit_revert.as_ref()
        .ok_or("RecoveryRequired: archive outcome has no full native identity receipt")?;
    let proof = identities.pending_retention.as_ref()
        .ok_or("RecoveryRequired: archive outcome has no durable Pending retention")?;
    if proof.reference.digest != authority.digest
        || proof.reference.path != format!("current.previous.{}.json", authority.current.revision) {
        return Err("RecoveryRequired: archive outcome Pending retention differs".into());
    }
    let (retention_pin, _) = pin_durable_tagged_current(&authority.slot, proof)?;
    let retention = HeldTaggedCurrent::bind(&authority.slot, proof.clone(), TaggedCurrentPin::Review(retention_pin));
    let displaced = CheckedPath::open(
        &intent.layout.displaced_backup, PathKind::File, PathPurpose::Review,
    )?;
    if outcome.schema != 3 || outcome.slot_id != authority.current.slot_id
        || outcome.operation_id != operation.id || outcome.intent != operation.intent
        || outcome.layout != intent.layout || outcome.native_call != NativeCall::ReturnedSuccess
        || outcome.applied.is_some() || outcome.target != object_state(actual)
        || identities.postimage != *target_id || identities.displaced != intent.binding.archive
        || displaced.native_id() != identities.displaced
        || !same_snapshot(&displaced.read_checked_snapshot()?, source) {
        return Err("RecoveryRequired: explicit archive rollback outcome binding differs".into());
    }
    let path = pin.as_path().strip_prefix(authority.slot.as_path()).map_err(|_| "archive outcome locator")?
        .to_str().ok_or("archive outcome locator encoding")?.replace('\\', "/");
    Ok(Some(PendingRevertOutcome {
        evidence: EvidenceRef { path, digest: hash(&bytes) }, displaced, retention,
    }))
}

fn require_pending_revert_failure(
    failure: &ActualFailure,
    layout: &LayoutBinding,
    target: &Path,
) -> Result<()> {
    let phase_matches = matches!(
        (failure.replace_result, failure.phase.as_str()),
        (Some(false), "revert-replace")
            | (Some(true), "revert-metadata-preservation" | "revert-readback")
            | (None, "revert-preflight" | "revert-stage" | "revert-publish-precheck" | "revert-replace")
    );
    if !phase_matches || !same_windows_path(&failure.recovery.target.0, target)? {
        return Err("RecoveryRequired: archive native failure does not bind this revert".into());
    }
    // The held workspace check already binds each work locator to this exact
    // Pending operation ID. The archive target can be shared by older reverts;
    // each recorded work locator must name this operation's own evidence.
    for (recorded, expected) in [
        (&failure.recovery.staged, &layout.staged),
        (&failure.recovery.original_backup, &layout.original_backup),
        (&failure.recovery.displaced_backup, &layout.displaced_backup),
    ] {
        let (path, _) = recorded.as_ref()
            .ok_or("RecoveryRequired: archive native failure is missing a revert work locator")?;
        if !same_windows_path(path, expected)? {
            return Err("RecoveryRequired: archive native failure work locator differs from this revert".into());
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn explicit_archive_failure_receipt_requires_its_exact_revert_work_locators_and_phase() {
    let target = Path::new(r"C:\fixture\desktop\resources\app.asar");
    let workspace = PathBuf::from(r"C:\fixture\workspace");
    let layout = |id| LayoutBinding {
        workspace: workspace.clone(),
        workspace_id: ObjectId { volume: 8, file: [3; 16] },
        staged: workspace.join(format!("{id}.staged")),
        original_backup: workspace.join(format!("{id}.original")),
        displaced_backup: workspace.join(format!("{id}.displaced")),
    };
    let expected = layout("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let other_operation = layout("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let observation = |path: &Path| Some((path.to_owned(), archive_install::FileObservation::Missing));
    let receipt = |work: &LayoutBinding| ActualFailure {
        phase: "revert-readback".into(),
        cause: "synthetic readback interruption".into(),
        replace_result: Some(true),
        recovery: archive_install::RecoveryState {
            target: observation(target).unwrap(),
            staged: observation(&work.staged),
            original_backup: observation(&work.original_backup),
            displaced_backup: observation(&work.displaced_backup),
        },
    };
    assert!(require_pending_revert_failure(&receipt(&expected), &expected, target).is_ok());
    assert!(require_pending_revert_failure(&receipt(&other_operation), &expected, target).is_err());
    for substituted in [
        LayoutBinding { staged: other_operation.staged, ..expected.clone() },
        LayoutBinding { original_backup: other_operation.original_backup, ..expected.clone() },
        LayoutBinding { displaced_backup: other_operation.displaced_backup, ..expected.clone() },
    ] {
        assert!(require_pending_revert_failure(&receipt(&substituted), &expected, target).is_err());
    }

    let mut invalid = receipt(&expected);
    invalid.replace_result = Some(false);
    assert!(require_pending_revert_failure(&invalid, &expected, target).is_err());
    invalid.phase = "revert-replace".into();
    assert!(require_pending_revert_failure(&invalid, &expected, target).is_ok());
    invalid.recovery.displaced_backup = None;
    assert!(require_pending_revert_failure(&invalid, &expected, target).is_err());
}

pub(crate) fn recover_initialization<W: MaintenanceWindow>(
    bound: BoundInstallation,
    expected: &str,
    window: &mut W,
) -> Result<String> {
    let mut authority = Authority::open(&bound, false, true)?;
    if authority.current.mode != Mode::Bootstrap
        || authority.digest != expected
        || authority.current.binding != bound.binding()?
    {
        return Err(
            "PreparationIncomplete: exact original Bootstrap binding/digest required".into(),
        );
    }
    for entry in
        fs::read_dir(NativeFsPath::from_path(&authority.slot.path)?.as_path()).map_err(|e| io("initialization footprint", e))?
    {
        let entry = entry.map_err(|e| io("initialization footprint entry", e))?;
        if entry.file_name() != OsStr::new("current.json") {
            return Err("PreparationIncomplete: extra footprint requires specific evidence receiving; no implicit deletion or enrollment".into());
        }
    }
    if desktop_hook::inspect_archive(&bound.bytes)
        .map_err(|e| e.to_string())?
        .hook_status
        != desktop_hook::HookStatus::Prepared
    {
        return Err("Bootstrap target is not supported pristine source".into());
    }
    window.ensure_held()?;
    let dir = authority.evidence_dir("initialization-recovery")?;
    let target = TargetState {
        digest: hash(&bound.bytes),
        metadata: identity(&bound.archive.file)?,
    };
    let evidence = authority.save(
        &dir,
        "enrollment.json",
        &json(&enrollment_evidence(&authority.current, target.clone()))?,
    )?;
    let mut current = authority.current.clone();
    current.revision = current
        .revision
        .checked_add(1)
        .ok_or("canonical revision overflow")?;
    current.mode = Mode::SettledUnchanged;
    current.settled = Some(Settled {
        target,
        applied: None,
        evidence,
    });
    authority.publish(current)?;
    Ok("InitializationRecovered: original Bootstrap independently received; no native operation occurred".into())
}
fn verify_failure_observations(
    f: &ActualFailure,
    source: &SourceSnapshot,
    layout: &LayoutBinding,
) -> Result<()> {
    let target = CheckedPath::open(
        &f.recovery.target.0,
        PathKind::File,
        PathPurpose::ReplaceSource,
    )?;
    if object_id(&open_regular(&source.target, READ | DELETE)?)? != target.object {
        return Err("legacy failure target conflict".into());
    }
    if !matches!(&f.recovery.target.1,archive_install::FileObservation::Present{identity,digest} if *identity==source.identity&&*digest==source.digest)
    {
        return Err("failure source observation differs from retained preimage".into());
    }
    for (entry, path) in [
        (&f.recovery.staged, &layout.staged),
        (&f.recovery.original_backup, &layout.original_backup),
        (&f.recovery.displaced_backup, &layout.displaced_backup),
    ] {
        let (saved, o) = entry
            .as_ref()
            .ok_or("failure missing required work observation")?;
        validate_path(saved)?;
        let parent = CheckedPath::open(
            saved.parent().ok_or("failure parent")?,
            PathKind::Directory,
            PathPurpose::ExternalLegacyInput,
        )?;
        let expected = CheckedPath::open(
            path.parent().ok_or("layout parent")?,
            PathKind::Directory,
            PathPurpose::ExternalLegacyInput,
        )?;
        if parent.object != expected.object
            || !ordinal(
                &saved
                    .file_name()
                    .ok_or("work leaf")?
                    .encode_wide()
                    .collect::<Vec<_>>(),
                &path
                    .file_name()
                    .ok_or("work leaf")?
                    .encode_wide()
                    .collect::<Vec<_>>(),
            )?
            || !matches!(o, archive_install::FileObservation::Missing)
        {
            return Err("failure work observation binding conflict".into());
        }
    }
    Ok(())
}
#[cfg(test)]
thread_local! { static TEST_FIXTURE_PARENT:std::cell::RefCell<Option<PathBuf>>=const{std::cell::RefCell::new(None)};static TEST_BASE:std::cell::RefCell<Option<PathBuf>>=const{std::cell::RefCell::new(None)};static TEST_BOOTSTRAP_SLOT_FAILURE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};static TEST_BOOTSTRAP_FAILURE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};static TEST_DACL_STATUSES:std::cell::RefCell<Vec<u32>>=const{std::cell::RefCell::new(Vec::new())};static TEST_NATIVE_CALLS:std::cell::Cell<usize>=const{std::cell::Cell::new(0)};static TEST_OUTCOME_FAILURE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)}; }
#[cfg(test)]
thread_local! { static TEST_STOP_AFTER_EXPLICIT_ARCHIVE_OUTCOME:std::cell::Cell<bool>=const{std::cell::Cell::new(false)}; }
#[cfg(test)]
thread_local! {
    static TEST_TAGGED_CURRENT_RENAME_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_TAGGED_CURRENT_POST_RENAME_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEST_REGISTRATION_BEFORE_REPLACE: std::cell::RefCell<Option<Box<dyn FnOnce(&InstallPaths, &AtomicBool)>>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
#[path = "windows_installation/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "windows_installation/context_tests.rs"]
mod context_tests;
