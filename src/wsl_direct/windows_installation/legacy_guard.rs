//! Canonical association receiving before any legacy native write/kill path.
//! An unowned writer retains the existing namespace lease until its effect ends,
//! so enrollment cannot race the decision that this target is unowned.
use super::*;

pub(crate) struct LegacyNativeWrite {
    _lease: Lease,
    _pins: Vec<CheckedPath>,
    bound: Option<BoundInstallation>,
    expected: Option<Binding>,
    _target: Option<CheckedPath>,
    canonical: bool,
}
impl LegacyNativeWrite {
    pub(crate) fn require_target_within(&self, root: &CheckedPath) -> Result<()> {
        self.recheck()?;
        root.recheck()?;
        let target = self._target.as_ref().ok_or("Legacy native target was not held")?;
        target.recheck()?;
        if !root.contains(target)? {
            return Err("MaintenanceRequired: legacy executable is outside its admitted Desktop root".into());
        }
        Ok(())
    }

    pub(crate) fn recheck(&self) -> Result<()> {
        if let (Some(bound), Some(expected)) = (&self.bound, &self.expected) {
            bound.revalidate_context()?;
            bound.exe.recheck()?;
            bound.root.recheck()?;
            bound.resources.recheck()?;
            bound.archive.recheck()?;
            if &bound.binding()? != expected || bound.archive.read_snapshot()? != bound.bytes {
                return Err("UpdatePending: canonical inputs changed during native-binary work".into());
            }
        }
        Ok(())
    }
}

pub(crate) fn admit_legacy_write(path: &Path) -> Result<LegacyNativeWrite> {
    admit_write(path, None, false, None)
}
pub(crate) fn canonical_installed(path: &Path) -> Result<bool> { Ok(admit_write(path, None, true, None)?.canonical) }
type NativeSelection = (fn(&Path) -> Vec<PathBuf>, fn(&BoundInstallation) -> Result<Option<AncestorAccessContext>>);
#[cfg(test)]
thread_local! {
    pub(super) static TEST_REVERSE_NEXT_SLOT_SCAN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
pub(crate) fn admit_native_binary(path: &Path, selected: fn(&Path) -> Vec<PathBuf>,
    receive_context: fn(&BoundInstallation) -> Result<Option<AncestorAccessContext>>) -> Result<LegacyNativeWrite> {
    admit_write(path, Some((selected, receive_context)), false, None)
}

pub(crate) fn admit_native_binary_for_rollback(path: &Path, selected: fn(&Path) -> Vec<PathBuf>,
    receive_context: fn(&BoundInstallation) -> Result<Option<AncestorAccessContext>>,
    expected: &ApplyCurrentObservation) -> Result<LegacyNativeWrite> {
    admit_write(path, Some((selected, receive_context)), false, Some(expected))
}

pub(super) fn match_slot_directory(received: &ReceivedSlotCurrent, target: &CheckedPath) -> Result<(bool, bool)> {
    let current = &received.current;
    let prefix = current.locator.len();
    let same_locator = target.locator.len() >= prefix
        && ordinal(&target.locator[..prefix], &current.locator)?
        && (target.locator.len() == prefix || target.locator[prefix] == 92);
    let matches_directory = |id: &ObjectId| {
        *id == current.binding.root || *id == current.binding.resources
            || received.aliases.iter().any(|binding| *id == binding.root || *id == binding.resources)
    };
    let same_native = matches_directory(&target.object)
        || target._ancestors.iter().map(object_id).collect::<Result<Vec<_>>>()?.iter().any(matches_directory);
    Ok((same_locator, same_native))
}

fn admit_write(path: &Path, native: Option<NativeSelection>, inspect: bool,
    rollback: Option<&ApplyCurrentObservation>) -> Result<LegacyNativeWrite> {
    #[cfg(test)]
    let reverse_slots = TEST_REVERSE_NEXT_SLOT_SCAN.with(|value| value.replace(false));
    let parent_path = match fs::symlink_metadata(NativeFsPath::from_path(path)?.as_path()) {
        Ok(metadata) if metadata.is_dir() => path,
        Ok(_) => path.parent().ok_or("legacy target parent absent")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => path.parent().ok_or("legacy target parent absent")?,
        Err(error) => return Err(io("legacy target observation", error)),
    };
    let parent = CheckedPath::open(parent_path, PathKind::Directory, PathPurpose::Source)?;
    let target = if native.is_some() { Some(CheckedPath::open(path, PathKind::File, PathPurpose::ReplaceSource)?) } else { None };
    #[cfg(not(test))]
    let known_path = state_base()?;
    #[cfg(test)]
    let known_path = TEST_BASE.with(|value| value.borrow().clone())
        .or_else(|| std::env::var_os("AG_LEGACY_NATIVE_GUARD_TEST_BASE").map(PathBuf::from))
        .ok_or("explicit synthetic legacy-guard state root required; production state was not read")?;
    let known = CheckedPath::open(&known_path, PathKind::Directory, PathPurpose::Review)?;
    let lease = Lease::acquire(&known, "wsl_namespace_v2")?;
    let mut pins = vec![parent, known];
    let product = known_path.join(user_state_location::WINDOWS_STATE_LEAF);
    let namespace = product.join(INSTALLATIONS_NAMESPACE);
    for directory in [&product, &namespace] {
        match fs::symlink_metadata(NativeFsPath::from_path(directory)?.as_path()) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if rollback.is_some() {
                    return Err("CurrentChanged: expected canonical rollback namespace is absent".into());
                }
                return Ok(LegacyNativeWrite { _lease: lease, _pins: pins, bound: None, expected: None, _target: target, canonical: false });
            }
            Err(error) => return Err(io("canonical namespace observation", error)),
            Ok(_) => {
                let pin = CheckedPath::open(directory, PathKind::Directory, PathPurpose::Review)?;
                if directory == &namespace { private(&pin.file)?; }
                pins.push(pin);
            }
        }
    }
    if pins.last().ok_or("canonical namespace pin missing")?.contains(&pins[0])? {
        return Err("canonical metadata/runtime deployment is not a native-binary target".into());
    }
    let entries = fs::read_dir(NativeFsPath::from_path(&namespace)?.as_path())
        .map_err(|error| io("canonical namespace receiving", error))?;
    #[cfg(test)]
    let entries = {
        let mut entries: Vec<_> = entries.collect();
        if reverse_slots { entries.reverse(); }
        entries
    };
    let mut selected_slot = None;
    let mut selected_native = false;
    let mut terminal_locator = false;
    let mut unresolved_companion = None;
    for entry in entries {
        let entry = entry.map_err(|error| io("canonical namespace entry", error))?;
        if !entry.file_name().to_str().is_some_and(id_valid) { return Err("canonical namespace identity is unconfirmed".into()); }
        let slot = CheckedPath::open(&namespace.join(entry.file_name()), PathKind::Directory, PathPurpose::Review)?;
        private(&slot.file)?;
        let received = receive_current_with_supersession(&slot)?;
        let current = &received.current;
        if let Some(target) = &target {
            let id = target.native_id();
            let deployed = matches!(&current.runtime_deployment, DeploymentField::Present(Some(deployment))
                if deployment.host.native_id == id || deployment.gate.native_id == id);
            let historical = received.aliases.iter().any(|binding| binding.contains_member(&id))
                || received.runtime_objects.contains(&id);
            if current.binding.contains_member(&id) || deployed || historical {
                received.check_companion()?;
                current.require_operation_authority()?;
                return Err("bound Desktop/archive/runtime/gate identity is not a native-binary target".into());
            }
        }
        let (same_locator, same_native) = match_slot_directory(&received, &pins[0])?;
        if same_locator || same_native {
            received.check_companion()?;
            if current.mode == Mode::Superseded && !same_native {
                // A historical pathname alone cannot defeat a selected new
                // native owner. Without that owner, retain the legacy hold.
                terminal_locator = true;
                pins.push(slot);
                continue;
            }
            current.require_operation_authority()?;
            if selected_slot.is_some() {
                return Err("AuthorityAmbiguous: multiple matching legacy slots".into());
            }
            selected_native = same_native;
            selected_slot = Some(slot);
        } else {
            pins.push(slot);
        }
        if !inspect && unresolved_companion.is_none() {
            unresolved_companion = received.companion_issue;
        }
    }
    if let Some(cause) = unresolved_companion {
        return Err(format!("RecoveryRequired: legacy write cannot exclude an unconfirmed supersession alias: {cause}"));
    }
    if terminal_locator && !selected_native {
        return Err("MaintenanceRequired: canonical slot was superseded".into());
    }
    let Some(slot) = selected_slot else {
        if rollback.is_some() {
            return Err("CurrentChanged: expected canonical rollback slot is absent".into());
        }
        return Ok(LegacyNativeWrite { _lease: lease, _pins: pins, bound: None, expected: None, _target: target, canonical: false });
    };
    // Every slot's protected objects have been checked while holding the
    // namespace lease. Receive the selected record again under its slot lease.
    if inspect {
        let slot_lease = Lease::acquire(&slot, "wsl_slot_v2")?;
        let (fresh, _) = receive_current(&slot)?;
        fresh.require_operation_authority()?;
        if matches!(fresh.mode, Mode::Bootstrap | Mode::Pending) { return Err("RecoveryRequired: canonical Current is not settled".into()); }
        pins.push(slot);
        drop(lease);
        return Ok(LegacyNativeWrite { _lease: slot_lease, _pins: pins, bound: None,
            expected: None, _target: None, canonical: true });
    }
    let Some((selected, receive_context)) = native else {
        return Err("MaintenanceRequired: canonical WSL installation must use its common maintenance owner; legacy archive write refused".into());
    };
    let slot_lease = Lease::acquire(&slot, "wsl_slot_v2")?;
    let (fresh, current_digest) = receive_current(&slot)?;
    fresh.require_operation_authority()?;
    if matches!(fresh.mode, Mode::Bootstrap | Mode::Pending) { return Err("RecoveryRequired: canonical native work requires settled Current".into()); }
    if let Some(expected) = rollback {
        if &settled_apply_current(&fresh, &current_digest)? != expected {
            return Err("CurrentChanged: canonical rollback settlement differs before native write".into());
        }
        let current = CheckedPath::open(&slot.path.join("current.json"), PathKind::File, PathPurpose::Review)?;
        private(&current.file)?;
        if hash(&current.read_snapshot()?) != current_digest {
            return Err("CurrentChanged: canonical rollback bytes differ before native write".into());
        }
        pins.push(current);
    }
    let root_path = pins[0].path.ancestors().find_map(|path| {
        CheckedPath::open(path, PathKind::Directory, PathPurpose::Source).ok()
            .filter(|pin| pin.object == fresh.binding.root).map(|pin| pin.path)
    }).ok_or("UpdatePending: canonical native root identity changed")?;
    // This is the existing GUI's supported Desktop producer path.
    let mut bound = BoundInstallation::open(&root_path.join("Antigravity.exe"))?;
    if let Some(context) = receive_context(&bound)? { bound.attach_ancestor_context(context)?; }
    bound.revalidate_context()?;
    let actual_binding = bound.binding()?;
    if actual_binding != fresh.binding { return Err("UpdatePending: canonical native installation incarnation differs".into()); }
    if rollback.is_some() {
        let archive = pin_desktop_archive_for_readback(&bound)?;
        require_reverted_desktop_held(&bound, &slot, &fresh)?;
        pins.push(archive);
    }
    let target = target.ok_or("native target pin absent")?;
    // Basename selection cannot authorize an alias of an existing script
    // owned by the JS patcher. Only NotFound means optional absence.
    for script_path in crate::patch_ide::js_targets(&root_path).into_paths() {
        match fs::symlink_metadata(NativeFsPath::from_path(&script_path)?.as_path()) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(io("JS exclusion observation", error)),
            Ok(_) => {},
        }
        let script = CheckedPath::open(&script_path, PathKind::File, PathPurpose::Source)?;
        if script.native_id() == target.native_id() {
            return Err("JS owner object/alias is not a native-binary target".into());
        }
        pins.push(script);
    }
    let mut positively_selected = false;
    for candidate in selected(&root_path) {
        if let Ok(candidate) = CheckedPath::open(&candidate, PathKind::File, PathPurpose::ReplaceSource) {
            if candidate.native_id() == target.native_id() { positively_selected = true; break; }
        }
    }
    if !positively_selected { return Err("native file was not positively selected by the existing LS/CLI target owner".into()); }
    pins.push(slot);
    drop(lease);
    Ok(LegacyNativeWrite { _lease: slot_lease, _pins: pins, bound: Some(bound),
        expected: Some(actual_binding), _target: Some(target), canonical: true })
}
