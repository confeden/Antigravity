#[path = "context_test_support.rs"]
mod support;
use super::*;
#[test]
fn legacy_expected_five_cli_set_is_mandatory_and_import_only() {
    let base = vec![
        "--import-legacy".into(),
        "--desktop".into(),
        r"C:\Synthetic\Desktop.exe".into(),
        "--distro".into(),
        "Fixture".into(),
    ];
    assert!(super::super::Options::parse(base.clone()).is_err());
    let flags = [
        "--expected-manifest-sha256",
        "--expected-preimage-sha256",
        "--expected-candidate-sha256",
        "--expected-intent-sha256",
        "--expected-failure-sha256",
    ];
    let mut good = base;
    for flag in flags {
        good.push(flag.into());
        good.push("00".repeat(32).into());
    }
    assert!(super::super::Options::parse(good.clone()).is_ok());
    let mut malformed = good.clone();
    malformed[6] = "bad-hex".into();
    assert!(super::super::Options::parse(malformed).is_err());
    good[0] = "--apply".into();
    assert!(super::super::Options::parse(good).is_err());
}
#[test]
#[ignore = "explicit readonly actual desktop plus own fixture parent; no user DATA writes/copies"]
fn saved_data_foundation_selects_once_and_propagates_all_receiving_errors() {
    use crate::windows_coordinator::windows_deployment as deployment;
    let desktop =
        PathBuf::from(std::env::var_os("AG_CONTEXT_DESKTOP").expect("explicit readonly desktop"));
    TEST_BASE.with(|v| *v.borrow_mut() = None);
    let actual_saved = saved_deployment_data_path().unwrap();
    let bound = BoundInstallation::open(&desktop).unwrap();
    assert!(
        deployment::receive_for_installation(&bound, None)
            .unwrap()
            .is_some(),
        "selected host must have its already-qualified saved DATA"
    );
    let root = own_directory();
    TEST_BASE.with(|v| *v.borrow_mut() = Some(root.clone()));
    let product = root.join(user_state_location::WINDOWS_STATE_LEAF);
    assert!(!product.exists());
    assert!(deployment::receive_for_installation(&bound, None)
        .unwrap()
        .is_none());
    assert!(!product.exists());
    create_private_dir(&product).unwrap();
    let saved = saved_deployment_data_path().unwrap();
    assert_eq!(
        saved,
        product.join(user_state_location::WINDOWS_WSL_DEPLOYMENT_DATA_LEAF)
    );
    write_private(&saved, b"{ malformed own input").unwrap();
    assert!(deployment::receive_for_installation(&bound, None).is_err());
    assert!(
        deployment::receive_for_installation(&bound, Some(&actual_saved))
            .unwrap()
            .is_some(),
        "explicit valid DATA must win over malformed default"
    );
    fs::rename(&saved, product.join("retained-malformed-input.json")).unwrap();
    let stale = serde_json::json!({"schema":1,"provider":"codex-windows-sandbox-v1","ownerSid":"S-1-0-0","machineAccountDomainSid":"S-1-5-21-1-2-3","roles":["offline","online"],"marker":{"path":root.join("never-opened-marker.json"),"nativeId":{"volume":0,"file":vec![0u8;16]},"selectedFieldsSha256":"00"},"providerBinary":{"path":root.join("never-opened.exe"),"nativeId":{"volume":0,"file":vec![0u8;16]},"sha256":"00"},"groupSid":"S-1-0-0","roleSids":{"offline":"S-1-0-0","online":"S-1-0-0"}});
    write_private(&saved, &json(&stale).unwrap()).unwrap();
    let error = deployment::receive_for_installation(&bound, None)
        .err()
        .unwrap();
    assert_eq!(
        error,
        "UnsupportedActorContext: deployment user/machine/schema mismatch before locators"
    );
    let file = OpenOptions::new()
        .access_mode(0x0006_0000)
        .share_mode(READ | WRITE | DELETE)
        .custom_flags(OPEN_REPARSE)
        .open(&saved)
        .unwrap();
    // Establish the owned fixture through the same setter before snapshotting:
    // Windows sets DACL_AUTO_INHERITED on setter receiving, unlike file creation.
    replace_owned_dacl(&file, "");
    private(&file).unwrap();
    let before_id = object_id(&file).unwrap();
    let before_security = security(file.as_raw_handle(), 1 | 2 | 4).unwrap();
    let before_bytes = fs::read(&saved).unwrap();
    replace_owned_dacl(&file, "(A;;FA;;;WD)");
    let changed_security = security(file.as_raw_handle(), 1 | 2 | 4).unwrap();
    let direct_acl_error = private(&file).err().unwrap();
    drop(file);
    let received_acl_error = deployment::receive_for_installation(&bound, None)
        .err()
        .unwrap();
    let file = OpenOptions::new()
        .access_mode(0x0006_0000)
        .share_mode(READ | WRITE | DELETE)
        .custom_flags(OPEN_REPARSE)
        .open(&saved)
        .unwrap();
    let after_id = object_id(&file).unwrap();
    restore_received_dacl(&file, &before_security).unwrap();
    let restored_security = security(file.as_raw_handle(), 1 | 2 | 4).unwrap();
    private(&file).unwrap();
    drop(file);
    assert_ne!(before_security, changed_security);
    assert_eq!(before_security, restored_security);
    assert_eq!(before_id, after_id);
    assert_eq!(before_bytes, fs::read(&saved).unwrap());
    assert_eq!(
        direct_acl_error,
        "private/ancestor ACL grants foreign replacement access"
    );
    assert_eq!(received_acl_error, direct_acl_error);
    assert_ne!(received_acl_error, error);
    assert_eq!(
        deployment::receive_for_installation(&bound, None)
            .err()
            .unwrap(),
        error
    );
    TEST_BASE.with(|v| *v.borrow_mut() = None);
    assert!(
        deployment::receive_for_installation(&bound, Some(&root.join("explicit-missing.json")))
            .is_err(),
        "missing explicit input must never use valid saved default"
    );
}
use std::ffi::c_void;
fn own_directory() -> PathBuf {
    let parent = PathBuf::from(
        std::env::var_os("AG_CONTEXT_FIXTURE_PARENT")
            .expect("explicit owned fixture parent required"),
    );
    let checked = CheckedPath::open(&parent, PathKind::Directory, PathPurpose::Review).unwrap();
    ancestor_integrity(&checked.file).unwrap();
    for file in &checked._ancestors {
        ancestor_integrity(file).unwrap();
    }
    let child = parent.join(format!("context-check-{}", unique_id().unwrap()));
    create_private_dir(&child).unwrap();
    support::record_root(&child, &parent);
    child
}

fn synthetic_saved_deployment_desktop() -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let parent = PathBuf::from(std::env::var_os("AG_CONTEXT_FIXTURE_PARENT")
        .expect("explicit owned fixture parent required"));
    let fixture = rollback_fixture_directory(&parent).unwrap();
    support::record_root(&fixture, &parent);
    let state = fixture.join("state");
    let product = state.join(user_state_location::WINDOWS_STATE_LEAF);
    for path in [&state, &product] {
        create_private_dir(path).unwrap();
    }
    let anchor = create_synthetic_desktop(&fixture.join("desktop"));
    (fixture, state, product, anchor)
}

fn create_synthetic_desktop(desktop: &Path) -> PathBuf {
    create_synthetic_desktop_with_archive(desktop, &desktop_hook::desktop_layout_fixture()).unwrap()
}

pub(super) fn create_synthetic_desktop_with_archive(desktop: &Path, bytes: &[u8]) -> Result<PathBuf> {
    let resources = desktop.join("resources");
    create_private_dir(desktop)?;
    create_private_dir(&resources)?;
    let anchor = desktop.join("Antigravity.exe");
    write_private(&anchor, b"MZ synthetic Desktop, never executed")?;
    write_private(&resources.join("app.asar"), bytes)?;
    Ok(anchor)
}

#[test]
#[ignore = "explicit owned fixture parent; synthetic Desktop and saved DATA root"]
fn saved_deployment_collection_refuses_other_executable_before_staging() {
    let (fixture, state, product, anchor) = synthetic_saved_deployment_desktop();
    let other = anchor.with_file_name("other.exe");
    write_private(&other, b"MZ unrelated executable, never executed").unwrap();
    BoundInstallation::open(&anchor).unwrap().require_desktop_anchor().unwrap();
    TEST_BASE.with(|value| *value.borrow_mut() = Some(state));

    let args = [OsString::from("--desktop"), other.into_os_string(),
        OsString::from("--marker"), fixture.join("absent-marker.json").into_os_string(),
        OsString::from("--provider-binary"), fixture.join("absent-provider.exe").into_os_string()];
    let error = crate::windows_coordinator::windows_deployment::collect_saved_from_args(args.into_iter(), &AtomicBool::new(false))
        .unwrap_err();
    assert_eq!(error, "selected executable is not the checked Desktop anchor");
    assert!(deployment_output_vacant(&saved_deployment_data_path().unwrap()).unwrap());
    assert_eq!(fs::read_dir(product).unwrap().count(), 0);
}

#[test]
#[ignore = "explicit owned fixture parent; synthetic saved DATA native publication only"]
fn saved_deployment_publication_preserves_canonical_on_all_native_outcomes() {
    let (fixture, state, product, anchor) = synthetic_saved_deployment_desktop();
    TEST_BASE.with(|value| *value.borrow_mut() = Some(state));
    let saved = saved_deployment_data_path().unwrap();
    let mut bound = BoundInstallation::open(&anchor).unwrap();
    let parent = CheckedPath::open(&product, PathKind::Directory, PathPurpose::Review).unwrap();
    let acl = OpenOptions::new().access_mode(0x0006_0000).share_mode(READ | WRITE)
        .custom_flags(OPEN_REPARSE | BACKUP_SEMANTICS).open(&product).unwrap();
    let assert_vacant = || {
        assert!(deployment_output_vacant(&saved).unwrap());
        assert_eq!(fs::read_dir(&product).unwrap().count(), 0);
    };
    let plan = |bound: &BoundInstallation| bound.validate_deployment_output(&saved).unwrap();
    let cancelled = AtomicBool::new(false);
    let payload = b"synthetic deployment DATA";

    replace_owned_dacl(&acl, "(A;OICI;FA;;;S-1-15-3-123)");
    assert!(state_parent(&parent.file).is_ok());
    assert!(publish_immutable_slot_receipt(&parent, OsStr::new("slot-stage.json"),
        OsStr::new("slot-receipt.json"), payload, || Ok(())).is_err());
    assert_vacant();
    replace_owned_dacl(&acl, "");

    let unrelated = CheckedPath::open(&fixture, PathKind::Directory, PathPurpose::Review).unwrap();
    assert_ne!(unrelated.native_id(), parent.native_id());
    bound.attach_ancestor_context(ancestor_context::fixture_ancestor_observation(&unrelated.file).unwrap()).unwrap();
    let refused = bound.publish_saved_deployment_output(plan(&bound), payload, &cancelled, |_| Ok(())).unwrap_err();
    assert!(refused.cause.contains("outside the held deployment context"));
    assert_vacant();

    let attach_parent = |bound: &mut BoundInstallation| {
        bound.attach_ancestor_context(ancestor_context::fixture_ancestor_observation(&parent.file).unwrap()).unwrap();
    };
    attach_parent(&mut bound);
    let drift = bound.publish_saved_deployment_output(plan(&bound), payload, &cancelled, |_| {
        replace_owned_dacl(&acl, "(A;OICI;FA;;;S-1-15-3-123)");
        Ok(())
    }).unwrap_err();
    assert!(drift.cause.contains("ancestor identity/descriptor changed"));
    assert_vacant();
    replace_owned_dacl(&acl, "");
    attach_parent(&mut bound);

    fail_next_acquired_receiving_with_retained_witness();
    let stage = bound.publish_saved_deployment_output(plan(&bound), payload, &cancelled, |_| Ok(())).unwrap_err();
    assert!(stage.cause.contains("injected receiving failure"));
    assert!(stage.live.is_empty());
    assert_eq!(stage.evidence["sameProcessSettlement"]["result"].as_str(), Some("stage-disposition-received"));
    assert_eq!(stage.evidence["sameProcessSettlement"]["receipt"]["stageAbsent"].as_bool(), Some(true));
    assert_vacant();

    fail_next_authored_capture_after_write();
    let write = bound.publish_saved_deployment_output(plan(&bound), payload, &cancelled, |_| Ok(())).unwrap_err();
    assert_eq!(write.evidence["publicationStage"].as_str(), Some("stage-persistence"));
    assert_vacant();
    let qualification = bound.publish_saved_deployment_output(plan(&bound), payload, &cancelled,
        |_| Err("synthetic carrier qualification failure".into())).unwrap_err();
    assert_eq!(qualification.evidence["publicationStage"].as_str(), Some("pre-publication-qualification"));
    assert_vacant();
    let stop = bound.publish_saved_deployment_output(plan(&bound), payload, &cancelled, |_| {
        cancelled.store(true, Ordering::SeqCst);
        Ok(())
    }).unwrap_err();
    assert!(stop.cause.starts_with("Cancelled:"));
    assert_vacant();
    cancelled.store(false, Ordering::SeqCst);

    let foreign = std::cell::RefCell::new(None);
    let collision = bound.publish_saved_deployment_output(plan(&bound), payload, &cancelled, |_| {
        write_private(&saved, b"foreign synthetic DATA")?;
        let pinned = CheckedPath::open(&saved, PathKind::File, PathPurpose::Review)?;
        foreign.replace(Some(pinned.native_id()));
        Ok(())
    }).unwrap_err();
    assert_eq!(collision.evidence["stageRenameResult"].as_bool(), Some(false));
    let pinned = CheckedPath::open(&saved, PathKind::File, PathPurpose::Review).unwrap();
    assert_eq!(Some(pinned.native_id()), foreign.into_inner());
    assert_eq!(pinned.read_snapshot().unwrap(), b"foreign synthetic DATA");
    drop(pinned);
    fs::rename(&saved, fixture.join("retained-foreign.json")).unwrap();

    let qualifications = std::cell::Cell::new(0);
    let id = bound.publish_saved_deployment_output(plan(&bound), payload, &cancelled, |snapshot| {
        assert_eq!(snapshot, payload);
        qualifications.set(qualifications.get() + 1);
        Ok(())
    }).unwrap();
    assert_eq!(qualifications.get(), 2);
    let pinned = CheckedPath::open(&saved, PathKind::File, PathPurpose::Review).unwrap();
    assert_eq!(pinned.native_id(), id);
    assert_eq!(pinned.read_snapshot().unwrap(), payload);
    drop(pinned);
    fs::rename(&saved, fixture.join("retained-published.json")).unwrap();

    test_reset_metadata_rename_trace();
    fail_metadata_rename_readback_after(1);
    let failed = bound.publish_saved_deployment_output(plan(&bound), payload, &cancelled, |_| Ok(())).unwrap_err();
    assert!(failed.cause.contains("synthetic receiving failure after successful native rename"));
    assert_eq!(failed.evidence["stageRenameResult"].as_bool(), Some(true));
    assert_eq!(failed.evidence["sameProcessSettlement"]["result"].as_str(), Some("canonical-received"));
    assert!(failed.live.is_empty());
    let actual: ObjectId = serde_json::from_value(failed.evidence["stageNativeId"].clone()).unwrap();
    assert_ne!(actual, id);
    assert_eq!(test_metadata_rename_count(&actual), 1);
    let pinned = CheckedPath::open(&saved, PathKind::File, PathPurpose::Review).unwrap();
    assert_eq!(pinned.native_id(), actual);
    assert_eq!(pinned.read_snapshot().unwrap(), payload);
    drop(pinned);
    fs::rename(&saved, fixture.join("retained-after-receiving.json")).unwrap();

    let qualifications = std::cell::Cell::new(0);
    let unresolved = bound.publish_saved_deployment_output(plan(&bound), payload, &cancelled, |_| {
        let attempt = qualifications.get();
        qualifications.set(attempt + 1);
        match attempt {
            0 => Ok(()),
            1 => Err("initial canonical synthetic qualification failure".into()),
            _ => Err("secondary canonical synthetic qualification failure".into()),
        }
    }).unwrap_err();
    assert_eq!(qualifications.get(), 3);
    assert_eq!(unresolved.cause, "initial canonical synthetic qualification failure");
    assert_eq!(unresolved.evidence["stageRenameResult"].as_bool(), Some(true));
    assert_eq!(unresolved.evidence["sameProcessSettlement"]["result"].as_str(), Some("held"));
    assert_eq!(unresolved.evidence["sameProcessSettlement"]["cause"].as_str(), Some("secondary canonical synthetic qualification failure"));
    let actual = unresolved.live[0].fixture_identity().unwrap();
    assert_eq!(test_metadata_rename_count(&actual), 1);
    drop(unresolved);
    let pinned = CheckedPath::open(&saved, PathKind::File, PathPurpose::Review).unwrap();
    assert_eq!(pinned.native_id(), actual);
    assert_eq!(pinned.read_snapshot().unwrap(), payload);
}

#[test]
#[ignore = "explicit owned fixture parent; synthetic pending DATA native custody only"]
fn saved_deployment_pending_serializes_preserves_foreign_and_records_effect_failure() {
    use crate::windows_coordinator::windows_deployment::record_publication_outcome;

    let (fixture, state, product, anchor) = synthetic_saved_deployment_desktop();
    TEST_BASE.with(|value| *value.borrow_mut() = Some(state.clone()));
    let saved = saved_deployment_data_path().unwrap();
    let mut bound = BoundInstallation::open(&anchor).unwrap();
    let parent = CheckedPath::open(&product, PathKind::Directory, PathPurpose::Review).unwrap();
    bound.attach_ancestor_context(ancestor_context::fixture_ancestor_observation(&parent.file).unwrap()).unwrap();
    let owner = bound.admit_saved_deployment_operation().unwrap();
    assert!(std::thread::spawn(move || {
        let parent = CheckedPath::open(&state, PathKind::Directory, PathPurpose::Review).unwrap();
        matches!(Lease::try_acquire(&parent, "wsl_namespace_v2"), Ok(None))
    }).join().unwrap());
    let probe = fixture.join("retirement-recheck-probe");
    let mut captured = create_private_captured_file(&probe, None).unwrap();
    captured.write_authored(b"protected current receipt").unwrap();
    let receipt_id = captured.native_id.clone();
    assert!(captured.retire_verified_authored(|| Err("synthetic final parent recheck failure".into())).is_err());
    let retained = CheckedPath::open(&probe, PathKind::File, PathPurpose::Review).unwrap();
    assert_eq!(retained.native_id(), receipt_id);
    assert_eq!(retained.read_snapshot().unwrap(), b"protected current receipt");

    fail_next_acquired_receiving_with_retained_witness();
    let refused = owner.create_pending().err().unwrap();
    assert!(refused.cause.contains("injected receiving failure"));
    assert_eq!(refused.evidence["created"].as_bool(), Some(true));
    assert_eq!(refused.evidence["sameProcessSettlement"]["result"].as_str(), Some("pending-disposition-received"));
    assert!(refused.live.is_empty() && owner.read_pending().unwrap().is_none());

    let cancel = AtomicBool::new(true);
    let operation = new_request_id().unwrap();
    let mut pending = owner.create_pending().unwrap();
    pending.append(b"synthetic intent\n").unwrap();
    let result = owner.publish(&operation, b"same bytes", &cancel, |_| Ok(()), |_| Ok(()));
    record_publication_outcome(&mut pending, &result).unwrap();
    let cancelled = result.err().unwrap();
    assert!(cancelled.cause.starts_with("Cancelled:"));
    let retirement = owner.retire_unpublished_pending(pending, &operation, &cancelled).unwrap().unwrap();
    assert_eq!(retirement.pending_name_vacant, Some(true));
    assert_eq!(retirement.no_effect_names_vacant, Some(true));
    cancel.store(false, Ordering::SeqCst);

    let operation = new_request_id().unwrap();
    let mut pending = owner.create_pending().unwrap();
    pending.append(b"synthetic intent\n").unwrap();
    fail_next_acquired_receiving_with_retained_witness();
    let result = owner.publish(&operation, b"same bytes", &cancel, |_| Ok(()), |_| Ok(()));
    record_publication_outcome(&mut pending, &result).unwrap();
    let snapshot = pending.0.receive_authored().unwrap();
    let row = snapshot.bytes().split(|byte| *byte == b'\n').nth(1).unwrap();
    let outcome: serde_json::Value = serde_json::from_slice(row).unwrap();
    assert!(outcome["failure"]["cause"].as_str().unwrap().contains("injected receiving failure"));
    assert_eq!(outcome["failure"]["created"].as_bool(), Some(true));
    assert!(outcome["failure"]["created_file_id"].is_null());
    assert_eq!(outcome["failure"]["settlement"]["result"].as_str(), Some("stage-disposition-received"));
    let retirement = owner.retire_unpublished_pending(pending, &operation, &result.err().unwrap()).unwrap().unwrap();
    assert_eq!(retirement.pending_name_vacant, Some(true));
    assert_eq!(retirement.no_effect_names_vacant, Some(true));

    let operation = new_request_id().unwrap();
    let mut pending = owner.create_pending().unwrap();
    pending.append(b"synthetic intent\n").unwrap();
    let stage = product.join(saved_deployment_stage_leaf(&operation).unwrap());
    let payload = b"same bytes";
    let digest = hash(payload);
    assert_eq!(owner.observe_stage(&operation, None, None).unwrap(), SavedDeploymentName::Vacant);
    write_private(&stage, payload).unwrap();
    assert_eq!(owner.observe_stage(&operation, None, None).unwrap(), SavedDeploymentName::Unbound);
    let other = fixture.join("different-file-id");
    write_private(&other, payload).unwrap();
    let other = CheckedPath::open(&other, PathKind::File, PathPurpose::Review).unwrap();
    assert_eq!(owner.observe_stage(&operation, Some(&other.native_id()), Some(&digest)).unwrap(), SavedDeploymentName::Unbound);
    let foreign = CheckedPath::open(&stage, PathKind::File, PathPurpose::Review).unwrap();
    let foreign_id = foreign.native_id();
    drop(foreign);
    assert!(owner.publish(&operation, payload, &cancel, |_| Ok(()), |_| Ok(())).is_err());
    assert_eq!(owner.observe_data(None, None).unwrap(), SavedDeploymentName::Vacant);
    assert_eq!(owner.observe_stage(&operation, Some(&foreign_id), Some(&digest)).unwrap(), SavedDeploymentName::MatchesRecorded);
    fs::rename(&stage, fixture.join("retained-foreign-stage")).unwrap();

    let result = owner.publish(&operation, payload, &cancel, |_| Ok(()), |_| Ok(()));
    let id = result.as_ref().unwrap().clone();
    record_publication_outcome(&mut pending, &result).unwrap();
    let snapshot = pending.0.receive_authored().unwrap();
    let row = snapshot.bytes().split(|byte| *byte == b'\n').nth(1).unwrap();
    let outcome: serde_json::Value = serde_json::from_slice(row).unwrap();
    assert_eq!(outcome["actual"]["rename"].as_str(), Some("renamed"));
    assert_eq!(outcome["actual"]["id"], serde_json::to_value(&id).unwrap());
    let retirement = owner.retire_pending(pending, &id, &digest).unwrap();
    assert_eq!(retirement.pending_name_vacant, Some(true));
    assert!(owner.read_pending().unwrap().is_none());
    fs::rename(&saved, fixture.join("retained-first-DATA")).unwrap();

    let operation = new_request_id().unwrap();
    let mut pending = owner.create_pending().unwrap();
    pending.append(b"synthetic intent and qualification\n").unwrap();
    let result = owner.publish(&operation, payload, &cancel, |_| Ok(()), |_| Ok(()));
    let id = result.as_ref().unwrap().clone();
    fail_next_authored_capture_after_write();
    assert!(record_publication_outcome(&mut pending, &result).is_err());
    drop(pending);
    drop(owner);
    let restarted = bound.admit_saved_deployment_operation().unwrap();
    assert!(restarted.read_pending().unwrap().is_some());
    assert_eq!(restarted.observe_stage(&operation, Some(&id), Some(&digest)).unwrap(), SavedDeploymentName::Vacant);
    assert_eq!(restarted.observe_data(Some(&id), Some(&digest)).unwrap(), SavedDeploymentName::MatchesRecorded);
    assert_eq!(read_deployment_data(&saved).unwrap(), payload);
}

struct DeploymentFixtureState(Option<PathBuf>);

impl DeploymentFixtureState {
    fn select(state: PathBuf) -> Self {
        Self(TEST_BASE.with(|value| value.replace(Some(state))))
    }
}

impl Drop for DeploymentFixtureState {
    fn drop(&mut self) {
        TEST_BASE.with(|value| { value.replace(self.0.take()); });
    }
}

fn rollback_settings_fixture() -> (PathBuf, DeploymentFixtureState) {
    let base = PathBuf::from(std::env::var_os("AG_CONTEXT_FIXTURE_PARENT")
        .expect("explicit checked fixture base required"));
    let state = PathBuf::from(std::env::var_os("AG_EXPLICIT_REVERT_SETTINGS_ROOT")
        .expect("explicit vacant settings fixture root required"));
    assert_eq!(std::env::var_os("LOCALAPPDATA").as_deref(), Some(state.as_os_str()));
    let base = CheckedPath::open(&base, PathKind::Directory, PathPurpose::Review).unwrap();
    let parent = CheckedPath::open(state.parent().unwrap(), PathKind::Directory, PathPurpose::Review).unwrap();
    assert_eq!(parent.native_id(), base.native_id());
    let live = CheckedPath::open(&known_folder().unwrap(), PathKind::Directory, PathPurpose::Review).unwrap();
    assert!(!live.contains(&base).unwrap() && !base.contains(&live).unwrap(),
        "fixture base intersects the working local profile");
    let state = base.as_path().join(state.file_name().unwrap());
    let product = state.join(user_state_location::WINDOWS_STATE_LEAF);
    assert!(same_windows_path(&product, &crate::dns_forwarder::log_dir()).unwrap());
    base.recheck().unwrap();
    absent(&state).unwrap();
    create_private_dir(&state).unwrap();
    support::record_root(&state, base.as_path());
    create_private_dir(&product).unwrap();
    (product, DeploymentFixtureState::select(state))
}

const ROLLBACK_WINDOW_SETTINGS: &str =
    r#"{"theme":"dark","client_patch":true,"auto_patch":true,"patch_declined":false,"dns":true}"#;

fn ordinary_rollback_edits() -> [(&'static str, Option<&'static str>, Option<&'static str>); 4] {
    [
        ("changed", Some(ROLLBACK_WINDOW_SETTINGS),
            Some(r#"{"theme":"light","dns":false,"future":{"keep":"opaque"}}"#)),
        ("appeared", None, Some(r#"{"theme":"light","future":{"keep":"opaque"}}"#)),
        ("reformatted", Some(ROLLBACK_WINDOW_SETTINGS),
            Some(r#"{ "theme": "dark", "client_patch": true, "auto_patch": true, "patch_declined": false, "dns": true }"#)),
        ("missing", Some(ROLLBACK_WINDOW_SETTINGS), None),
    ]
}

fn set_rollback_fixture_settings(path: &Path, content: Option<&str>) {
    if let Some(content) = content {
        if vacancy(path).unwrap() {
            write_private(path, content.as_bytes()).unwrap();
        } else {
            fs::write(path, content).unwrap();
        }
    } else if !vacancy(path).unwrap() {
        fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "explicit checked fixture base and vacant LOCALAPPDATA fixture root"]
fn ordinary_windows_deactivation_saves_open_settings_after_file_edits() {
    use crate::deactivate::cleanup_ordinary_windows_state;
    use crate::settings::{self, Settings};

    let (product, _state) = rollback_settings_fixture();
    let path = product.join("settings.json");
    let absent_installation = product.parent().unwrap().join("absent-installation");
    for (edit, original, current) in ordinary_rollback_edits() {
        if vacancy(&product).unwrap() {
            create_private_dir(&product).unwrap();
        }
        set_rollback_fixture_settings(&path, original);
        let mut window = Settings::load_confirmed().unwrap();
        let expected = window.clone();
        set_rollback_fixture_settings(&path, current);

        let admitted = with_windows_deactivation_admission(&product,
            || settings::verified_deactivation_settings(&expected),
            Vec::new, |_| {
                let receipt = window.save_ordinary_deactivation()?;
                with_ordinary_deactivation_state(&product, &receipt, |_| Ok(()))?;
                let saved = Settings::load_confirmed()?;
                assert_eq!(saved.theme, expected.theme, "{edit}: lost the open window settings");
                assert!(!saved.client_patch && !saved.auto_patch && !saved.dns && saved.patch_declined, "{edit}");
                let persisted: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                if matches!(edit, "changed" | "appeared") {
                    assert_eq!(persisted["future"]["keep"], "opaque", "{edit}: lost an opaque setting");
                }
                let errors = cleanup_ordinary_windows_state(&absent_installation, &product, &receipt, |directory| {
                    assert!(same_windows_path(directory, &product)?);
                    fs::remove_dir_all(directory).map_err(|error| error.to_string())
                });
                assert!(errors.is_empty(), "{edit}: {errors:?}");
                Ok(())
            },
        ).unwrap_or_else(|error| panic!("{edit}: {error}"));
        assert!(admitted.is_some(), "{edit}: ordinary settings took the strict route");
        assert!(vacancy(&product).unwrap(), "{edit}: checked settings directory was not removed");
    }
}

#[test]
#[ignore = "explicit checked fixture base and vacant LOCALAPPDATA fixture root"]
fn selected_and_all_unpatch_admit_open_ordinary_settings_after_file_edits() {
    use crate::ops::test_run_admitted_unpatch;
    use crate::settings::{self, Settings, ThemeMode};
    use std::cell::Cell;

    let (product, _state) = rollback_settings_fixture();
    let path = product.join("settings.json");
    let target = product.parent().unwrap().join("ordinary-install");
    let other = product.parent().unwrap().join("second-ordinary-install");
    create_private_dir(&target).unwrap();
    create_private_dir(&other).unwrap();
    for (edit, original, current) in ordinary_rollback_edits() {
        for selected in [Some(target.as_path()), None] {
            set_rollback_fixture_settings(&path, original);
            let window = Settings::load_confirmed().unwrap();
            set_rollback_fixture_settings(&path, current);
            let single = selected.is_some();
            let with_patch = single && window.client_patch;
            let open_theme = window.theme;
            let effect_theme = if open_theme == ThemeMode::Light { ThemeMode::Dark } else { ThemeMode::Light };
            let calls = Cell::new(0);
            let refreshed = Cell::new(false);
            let observe_effect = |requested: &mut Settings| {
                assert_eq!(calls.replace(1), 0, "{edit}: duplicate unpatch effect");
                let persisted = Settings::load_confirmed().unwrap();
                for state in [&*requested, &persisted] {
                    assert!(state.patch_declined, "{edit}: effect ran before decline was saved");
                    assert_eq!(state.client_patch, with_patch, "{edit}: wrong patch switch before effects");
                    assert_eq!(state.theme, open_theme, "{edit}: lost the open window settings");
                }
                // A fixture-only change lets the readback distinguish a save
                // after all-target effects from the initial intent save.
                requested.theme = effect_theme;
            };
            let admitted = with_legacy_unpatch_profile(&product, selected,
                |scope| settings::verified_legacy_unpatch_settings(&window, scope),
                || {
                    assert!(!single, "{edit}: selected ordinary unpatch entered all-target discovery");
                    Ok((vec![target.clone(), other.clone()], Vec::new()))
                },
                |scope, targets| {
                    assert!(matches!(scope, RollbackSettingsScope::Ordinary));
                    test_run_admitted_unpatch(window.clone(), scope, single, targets,
                        |requested, received| {
                            assert!(single && same_windows_path(received, &target).unwrap());
                            observe_effect(requested);
                        },
                        |requested, received| {
                            let [first, second] = received else { panic!("expected two owned targets") };
                            assert!(!single && same_windows_path(first, &target).unwrap());
                            assert!(same_windows_path(second, &other).unwrap());
                            observe_effect(requested);
                        },
                        |requested| {
                            assert_eq!(calls.get(), 1, "{edit}: refresh preceded effects");
                            assert!(!refreshed.replace(true), "{edit}: duplicate refresh");
                            assert_eq!(requested.theme, effect_theme);
                            let persisted = Settings::load_confirmed().unwrap();
                            assert!(persisted.patch_declined);
                            assert_eq!(persisted.client_patch, with_patch);
                            assert_eq!(persisted.theme, if single { open_theme } else { effect_theme },
                                "{edit}: wrong post-effect save behavior");
                        },
                    )
                },
            );
            assert!(admitted.is_ok(), "{edit}, selected={single}: {admitted:?}");
            assert!(refreshed.get(), "{edit}: expected status refresh after effects");
        }
    }
}

#[test]
#[ignore = "explicit checked fixture base and vacant LOCALAPPDATA fixture root"]
fn rollback_file_edits_preserve_protected_settings_and_require_strict_namespace_admission() {
    use crate::settings::{self, Settings};

    let (product, _state) = rollback_settings_fixture();
    let path = product.join("settings.json");
    let target = product.parent().unwrap().join("absent-install");
    set_rollback_fixture_settings(&path, Some(ROLLBACK_WINDOW_SETTINGS));
    let mut window = Settings::load_confirmed().unwrap();
    let expected = window.clone();

    for protected in [
        r#"{"wsl":{"enabled":true,"distros":["fixture"]}}"#,
        r#"{"wsl":{"enabled":"malformed","distros":[]}}"#,
        r#"{"future":}"#,
    ] {
        set_rollback_fixture_settings(&path, Some(protected));
        let ordinary = with_windows_deactivation_admission::<()>(&product,
            || settings::verified_deactivation_settings(&expected),
            || panic!("unconfirmed settings admitted ordinary selection"),
            |_| panic!("unconfirmed settings admitted ordinary deactivation"),
        );
        if let Ok(None) = ordinary {
            assert!(with_strict_deactivation_settings_commit(&product, || window.save_deactivation()).is_err());
        } else {
            assert!(ordinary.is_err(), "{ordinary:?}");
        }
        for selected in [Some(target.as_path()), None] {
            let unpatch = with_legacy_unpatch_profile::<()>(&product, selected,
                |scope| settings::verified_legacy_unpatch_settings(&expected, scope),
                || Ok((vec![target.clone()], Vec::new())),
                |_, _| panic!("unconfirmed settings admitted unpatch"),
            );
            assert!(unpatch.is_err());
        }
        assert_eq!(fs::read(&path).unwrap(), protected.as_bytes());
    }

    let edited = r#"{"theme":"light","client_patch":true}"#;
    set_rollback_fixture_settings(&path, Some(edited));
    let namespace = product.join(INSTALLATIONS_NAMESPACE);
    create_private_dir(&namespace).unwrap();
    let strict = with_windows_deactivation_admission::<()>(&product,
        || settings::verified_deactivation_settings(&expected),
        || panic!("existing namespace admitted ordinary selection"),
        |_| panic!("existing namespace admitted ordinary deactivation"),
    ).unwrap();
    assert_eq!(strict, None);
    assert!(with_strict_deactivation_settings_commit(&product, || window.save_deactivation()).is_err());
    for selected in [Some(target.as_path()), None] {
        let unpatch = with_legacy_unpatch_profile::<()>(&product, selected,
            |scope| settings::verified_legacy_unpatch_settings(&expected, scope),
            || Ok((vec![target.clone()], Vec::new())),
            |_, _| panic!("strict unpatch admitted an absent installation"),
        );
        assert!(unpatch.is_err());
    }
    assert_eq!(fs::read(&path).unwrap(), edited.as_bytes());
    assert!(namespace.is_dir());

    let target = product.parent().unwrap().join("existing-install");
    create_private_dir(&target).unwrap();
    for selected in [Some(target.as_path()), None] {
        set_rollback_fixture_settings(&path, Some(ROLLBACK_WINDOW_SETTINGS));
        let expected = Settings::load_confirmed().unwrap();
        with_legacy_unpatch_profile(&product, selected,
            |scope| settings::verified_legacy_unpatch_settings(&expected, scope),
            || Ok((vec![target.clone()], Vec::new())),
            |scope, _| {
                assert!(matches!(scope, RollbackSettingsScope::Strict));
                set_rollback_fixture_settings(&path, Some(edited));
                assert!(matches!(expected.save_legacy_unpatch(scope),
                    settings::SettingsSaveOutcome::GuardRefused(_)));
                Ok(())
            },
        ).unwrap();
        assert_eq!(fs::read(&path).unwrap(), edited.as_bytes());
    }
}

#[test]
#[ignore = "explicit checked fixture base and vacant LOCALAPPDATA fixture root"]
fn ordinary_deactivation_readback_allows_only_json_whitespace_changes() {
    use crate::settings::{self, Settings};

    let (product, _state) = rollback_settings_fixture();
    let path = product.join("settings.json");
    let original = r#"{"duplicate":1e+02,"duplicate":"a b \" \\ \u0061","last":2}"#;
    set_rollback_fixture_settings(&path, Some(&format!(r#"{{"future":{original}}}"#)));
    let mut window = Settings::load_confirmed().unwrap();
    let expected = window.clone();
    with_windows_deactivation_admission(&product,
        || settings::verified_deactivation_settings(&expected),
        Vec::new, |_| {
            let saved = window.save_ordinary_deactivation()?;
            with_ordinary_deactivation_state(&product, &saved, |_| Ok(()))?;
            let committed = fs::read_to_string(&path).unwrap();
            assert_eq!(committed.matches(original).count(), 1);
            let reformatted = "{\r\n\t\"duplicate\" : 1e+02 , \"duplicate\" : \"a b \\\" \\\\ \\u0061\" , \"last\": 2\r\n}";
            for changed in [
                original.replace(r#""duplicate":1e+02,"#, ""),
                original.replace("a b", "ab"),
                original.replace("1e+02", "100"),
                original.replace(r"\u0061", "a"),
                r#"{"last":2,"duplicate":1e+02,"duplicate":"a b \" \\ \u0061"}"#.to_owned(),
                format!("{{\u{000b}{}", &original[1..]),
            ] {
                set_rollback_fixture_settings(&path, Some(&committed.replace(original, &changed)));
                let rejected = with_ordinary_deactivation_state::<()>(&product, &saved,
                    |_| panic!("material settings change admitted cleanup"));
                assert!(rejected.is_err(), "{changed:?}");
            }
            set_rollback_fixture_settings(&path, Some(&committed.replace(original, reformatted)));
            with_ordinary_deactivation_state(&product, &saved, |_| Ok(()))
        },
    ).unwrap().expect("ordinary deactivation fixture was admitted");
}

#[test]
#[ignore = "explicit checked fixture base and vacant LOCALAPPDATA fixture root"]
fn ordinary_deactivation_cleanup_serializes_preference_publication_and_releases_writer() {
    use crate::settings::{self, Settings};
    use crate::wsl_api::WslPreferences;

    let (product, _state) = rollback_settings_fixture();
    let base = product.parent().unwrap();
    let path = product.join("settings.json");
    set_rollback_fixture_settings(&path, Some(ROLLBACK_WINDOW_SETTINGS));
    let mut window = Settings::load_confirmed().unwrap();
    let expected = window.clone();
    let publish_preferences = || std::thread::scope(|scope| {
        // Join inside the removal callback to order this writer strictly
        // between final proof and removal, with no sleeps or timing checks.
        scope.spawn(|| {
            let _state = DeploymentFixtureState::select(base.to_owned());
            let mut window = Settings::load_confirmed()?;
            window.save_wsl_preferences(WslPreferences { enabled: true, distros: vec!["fixture".into()] })
        }).join().unwrap()
    });

    with_windows_deactivation_admission(&product,
        || settings::verified_deactivation_settings(&expected),
        Vec::new, |_| {
            let saved = window.save_ordinary_deactivation()?;
            with_ordinary_deactivation_state(&product, &saved, |_| Ok(()))?;
            assert_eq!(with_ordinary_deactivation_state(&product, &saved, |_| {
                assert_eq!(publish_preferences().unwrap_err(), Lease::BUSY);
                Err::<(), _>("synthetic removal failure".into())
            }).unwrap_err(), "synthetic removal failure");
            let clean = fs::read(&path).unwrap();
            publish_preferences()?;
            let protected = fs::read(&path).unwrap();
            assert_ne!(protected, clean);
            let refused = with_ordinary_deactivation_state::<()>(&product, &saved,
                |_| panic!("published WSL preferences admitted cleanup"));
            assert!(refused.is_err());
            assert_eq!(fs::read(&path).unwrap(), protected);

            // Reset only this test's own fixture to exercise successful removal.
            set_rollback_fixture_settings(&path, Some(std::str::from_utf8(&clean).unwrap()));
            with_ordinary_deactivation_state(&product, &saved, |directory| {
                assert_eq!(publish_preferences().unwrap_err(), Lease::BUSY);
                assert!(same_windows_path(directory, &product)?);
                fs::remove_dir_all(directory).map_err(|error| error.to_string())
            })?;
            assert!(vacancy(&product)?);
            // Re-creation by a participating writer works after cleanup returns.
            publish_preferences()?;
            let restored = Settings::load_confirmed()?.wsl.expect("published fixture preferences");
            assert!(restored.enabled);
            assert_eq!(restored.distros, ["fixture"]);
            Ok(())
        },
    ).unwrap().expect("ordinary deactivation fixture was admitted");
}

#[test]
#[ignore = "explicit checked fixture base and vacant LOCALAPPDATA fixture root"]
fn ordinary_cleanup_processes_identical_and_alternate_directory_names_once() {
    use crate::deactivate::cleanup_ordinary_windows_state;
    use crate::settings::Settings;

    let (product, _state) = rollback_settings_fixture();
    let path = product.join("settings.json");
    let marker = product.join("cleanup-fixture");
    set_rollback_fixture_settings(&path, Some(ROLLBACK_WINDOW_SETTINGS));
    let saved = Settings::load_confirmed().unwrap().save_ordinary_deactivation().unwrap();
    let committed = fs::read_to_string(&path).unwrap();
    let alternate = product.with_file_name("agunlocker");
    assert_ne!(alternate, product);

    for installed in [&product, &alternate] {
        set_rollback_fixture_settings(&path, Some(ROLLBACK_WINDOW_SETTINGS));
        let refused = cleanup_ordinary_windows_state(installed, &product, &saved,
            |_| panic!("changed settings admitted removal through {installed:?}"));
        assert_eq!(refused.len(), 1);
        assert!(refused[0].starts_with("Очистка каталога настроек не начата:"));
        assert_eq!(fs::read_to_string(&path).unwrap(), ROLLBACK_WINDOW_SETTINGS);

        set_rollback_fixture_settings(&path, Some(&committed));
        write_private(&marker, b"owned cleanup fixture").unwrap();
        let mut calls = 0;
        let errors = cleanup_ordinary_windows_state(installed, &product, &saved, |directory| {
            calls += 1;
            assert!(same_windows_path(directory, &product)?);
            let writer_busy = std::thread::scope(|scope| scope.spawn(|| {
                let _state = DeploymentFixtureState::select(product.parent().unwrap().to_owned());
                matches!(admit_settings_writer(), Err(error) if error == Lease::BUSY)
            }).join().unwrap());
            assert!(writer_busy, "{installed:?} removal lacked the settings lease");
            fs::remove_file(directory.join("cleanup-fixture")).map_err(|error| error.to_string())
        });
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(calls, 1, "{installed:?}");
        assert!(vacancy(&marker).unwrap());
    }
}

#[test]
#[ignore = "explicit checked fixture base and vacant LOCALAPPDATA fixture root"]
fn ordinary_cleanup_preserves_distinct_order_and_refuses_unconfirmed_directories() {
    use crate::deactivate::cleanup_ordinary_windows_state;
    use crate::settings::Settings;

    let (product, _state) = rollback_settings_fixture();
    let path = product.join("settings.json");
    let base = product.parent().unwrap();
    let installation_base = base.join("installation-fixture");
    let installation = installation_base.join(user_state_location::WINDOWS_STATE_LEAF);
    create_private_dir(&installation_base).unwrap();
    create_private_dir(&installation).unwrap();
    let invalid = base.join("not-a-directory");
    write_private(&invalid, b"owned non-directory input").unwrap();
    set_rollback_fixture_settings(&path, Some(ROLLBACK_WINDOW_SETTINGS));
    let saved = Settings::load_confirmed().unwrap().save_ordinary_deactivation().unwrap();
    let committed = fs::read(&path).unwrap();

    for unconfirmed in [invalid.as_path(), base] {
        let errors = cleanup_ordinary_windows_state(unconfirmed, &product, &saved,
            |_| panic!("unconfirmed directory relation admitted removal"));
        assert_eq!(errors.len(), 1);
        assert!(errors[0].starts_with("Очистка каталогов не начата:"));
        assert_eq!(fs::read(&path).unwrap(), committed);
    }
    assert_eq!(fs::read(&invalid).unwrap(), b"owned non-directory input");

    let mut seen = Vec::new();
    let errors = cleanup_ordinary_windows_state(&installation, &product, &saved, |directory| {
        seen.push(directory.to_owned());
        fs::remove_dir_all(directory).map_err(|error| error.to_string())
    });
    assert!(errors.is_empty(), "{errors:?}");
    let [first, second] = seen.as_slice() else { panic!("expected both distinct directory removals") };
    assert!(same_windows_path(first, &installation).unwrap());
    assert!(same_windows_path(second, &product).unwrap());
    assert!(vacancy(&installation).unwrap() && vacancy(&product).unwrap());
}

#[test]
#[ignore = "explicit checked fixture base and vacant LOCALAPPDATA fixture root"]
fn ordinary_cleanup_reports_partial_removal_without_claiming_preservation() {
    use crate::deactivate::cleanup_ordinary_windows_state;
    use crate::settings::Settings;

    let (product, _state) = rollback_settings_fixture();
    let path = product.join("settings.json");
    let remaining = product.join("remaining-fixture");
    write_private(&remaining, b"remaining entry").unwrap();
    set_rollback_fixture_settings(&path, Some(ROLLBACK_WINDOW_SETTINGS));
    let saved = Settings::load_confirmed().unwrap().save_ordinary_deactivation().unwrap();
    let errors = cleanup_ordinary_windows_state(&product, &product, &saved, |directory| {
        fs::remove_file(directory.join("settings.json")).unwrap();
        Err("synthetic failure after removing settings".into())
    });
    assert_eq!(errors, ["Очистка каталога настроек не завершена: synthetic failure after removing settings"]);
    assert!(vacancy(&path).unwrap());
    assert_eq!(fs::read(&remaining).unwrap(), b"remaining entry");
}

fn missing_ordinary_settings_fixture() -> (PathBuf, PathBuf, DeploymentFixtureState, crate::settings::Settings) {
    use crate::settings::Settings;
    let parent = PathBuf::from(std::env::var_os("AG_CONTEXT_FIXTURE_PARENT").expect("fixture parent"));
    let local = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("isolated local app data"));
    assert!(same_windows_path(&parent, &local).unwrap());
    let checked = CheckedPath::open(&parent, PathKind::Directory, PathPurpose::Review).unwrap();
    assert!(fs::read_dir(checked.as_path()).unwrap().next().is_none());
    let product = parent.join(user_state_location::WINDOWS_STATE_LEAF);
    create_private_dir(&product).unwrap();
    let path = product.join("settings.json");
    write_private(&path, br#"{"dns":false,"theme":"system"}"#).unwrap();
    let state = DeploymentFixtureState::select(parent.clone());
    let settings = Settings::load_confirmed().unwrap();
    fs::remove_file(&path).unwrap();
    (parent, path, state, settings)
}

#[test]
#[ignore = "explicit empty owned fixture parent matching LOCALAPPDATA"]
fn ordinary_settings_save_after_an_ordinary_file_appears() {
    use crate::settings::{Settings, SettingsSaveOutcome, ThemeMode};

    let parent = PathBuf::from(std::env::var_os("AG_CONTEXT_FIXTURE_PARENT").expect("fixture parent"));
    let local = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("isolated local app data"));
    assert!(same_windows_path(&parent, &local).unwrap());
    let checked = CheckedPath::open(&parent, PathKind::Directory, PathPurpose::Review).unwrap();
    assert!(fs::read_dir(checked.as_path()).unwrap().next().is_none());
    let _state = DeploymentFixtureState::select(parent.clone());
    let mut settings = Settings::load_confirmed().unwrap();
    settings.theme = ThemeMode::Dark;
    let product = parent.join(user_state_location::WINDOWS_STATE_LEAF);
    create_private_dir(&product).unwrap();
    let path = product.join("settings.json");
    let wsl = br#"{"wsl":{"enabled":true,"distros":["fixture"]},"theme":"light"}"#;
    write_private(&path, wsl).unwrap();
    assert!(matches!(settings.save_classified(), SettingsSaveOutcome::GuardRefused(_)));
    assert_eq!(fs::read(&path).unwrap(), wsl);
    fs::write(&path, br#"{"dns":true,"theme":"light"}"#).unwrap();
    let outcome = settings.save_classified();
    let classification = match &outcome {
        SettingsSaveOutcome::Saved => "saved",
        SettingsSaveOutcome::GuardRefused(_) => "guard refused",
        SettingsSaveOutcome::OrdinaryNotPublished(_) => "not published",
        SettingsSaveOutcome::PublishedUnconfirmed(_) => "unconfirmed",
        SettingsSaveOutcome::Unknown(_) => "unknown",
    };
    assert!(matches!(outcome, SettingsSaveOutcome::Saved), "save outcome: {classification}");
    assert_eq!(Settings::load_confirmed().unwrap().theme, ThemeMode::Dark);
}

#[test]
#[ignore = "explicit empty owned fixture parent matching LOCALAPPDATA"]
fn ordinary_settings_recreate_a_missing_file_without_wsl_state() {
    use crate::settings::{Settings, SettingsSaveOutcome, ThemeMode};

    let (_, _, _state, mut settings) = missing_ordinary_settings_fixture();
    settings.theme = ThemeMode::Dark;
    let outcome = settings.save_classified();
    let classification = match &outcome {
        SettingsSaveOutcome::Saved => "saved",
        SettingsSaveOutcome::GuardRefused(_) => "guard refused",
        SettingsSaveOutcome::OrdinaryNotPublished(_) => "not published",
        SettingsSaveOutcome::PublishedUnconfirmed(_) => "unconfirmed",
        SettingsSaveOutcome::Unknown(_) => "unknown",
    };
    assert!(matches!(outcome, SettingsSaveOutcome::Saved), "save outcome: {classification}");
    assert_eq!(Settings::load_confirmed().unwrap().theme, ThemeMode::Dark);
}

#[test]
#[ignore = "explicit empty owned fixture parent matching LOCALAPPDATA"]
fn ordinary_settings_recreate_a_missing_parent_without_wsl_state() {
    use crate::settings::{Settings, SettingsSaveOutcome, ThemeMode};

    let (_, path, _state, mut settings) = missing_ordinary_settings_fixture();
    fs::remove_dir(path.parent().unwrap()).unwrap();
    settings.theme = ThemeMode::Dark;
    assert!(matches!(settings.save_classified(), SettingsSaveOutcome::Saved));
    assert_eq!(Settings::load_confirmed().unwrap().theme, ThemeMode::Dark);
}

#[test]
#[ignore = "explicit empty owned fixture parent matching LOCALAPPDATA"]
fn ordinary_settings_recreation_preserves_wsl_recovery_and_staging() {
    use crate::settings::{SettingsSaveOutcome, ThemeMode};

    let (_, path, _state, mut settings) = missing_ordinary_settings_fixture();
    settings.theme = ThemeMode::Dark;
    let product = path.parent().unwrap();
    let data = product.join(user_state_location::WINDOWS_WSL_DEPLOYMENT_DATA_LEAF);
    write_private(&data, b"synthetic recovery data").unwrap();
    assert!(matches!(settings.save_classified(), SettingsSaveOutcome::GuardRefused(_)));
    assert!(!path.exists());
    assert_eq!(fs::read(&data).unwrap(), b"synthetic recovery data");
    fs::remove_file(data).unwrap();
    let stage = product.join(saved_deployment_stage_leaf(&new_request_id().unwrap()).unwrap());
    write_private(&stage, b"synthetic pending stage").unwrap();
    assert!(matches!(settings.save_classified(), SettingsSaveOutcome::GuardRefused(_)));
    assert!(!path.exists());
    assert_eq!(fs::read(stage).unwrap(), b"synthetic pending stage");
}

#[test]
#[ignore = "explicit empty owned fixture parent matching LOCALAPPDATA"]
fn ordinary_settings_recreation_waits_for_the_existing_wsl_namespace_owner() {
    use crate::settings::{Settings, SettingsSaveOutcome, ThemeMode};
    use std::sync::mpsc;

    let (parent, path, _state, mut settings) = missing_ordinary_settings_fixture();
    settings.theme = ThemeMode::Dark;
    std::thread::scope(|scope| {
        let (ready_tx, ready_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::channel();
        scope.spawn(move || {
            let directory = CheckedPath::open(&parent, PathKind::Directory, PathPurpose::Review).unwrap();
            let _lease = Lease::acquire(&directory, "wsl_namespace_v2").unwrap();
            ready_tx.send(()).unwrap();
            let _ = release_rx.recv();
        });
        ready_rx.recv().unwrap();
        assert!(matches!(settings.save_classified(), SettingsSaveOutcome::GuardRefused(_)));
        assert!(!path.exists());
        release_tx.send(()).unwrap();
    });
    assert!(matches!(settings.save_classified(), SettingsSaveOutcome::Saved));
    assert_eq!(Settings::load_confirmed().unwrap().theme, ThemeMode::Dark);
}

#[test]
#[ignore = "explicit owned fixture parent; verifies admission without invoking native effects"]
fn verified_legacy_scope_skips_unrelated_discovery_and_rejects_unconfirmed_state() {
    let (fixture, state, product, _) = synthetic_saved_deployment_desktop();
    let _state = DeploymentFixtureState::select(state);
    let selected = fixture.join("selected-legacy");
    create_private_dir(&selected).unwrap();
    let strict_discovery = || Err("unrelated strict discovery failed".into());
    with_legacy_unpatch_profile(&product, Some(&selected), |_| Ok(true), strict_discovery, |scope, targets| {
        assert!(matches!(scope, RollbackSettingsScope::Ordinary));
        assert_eq!(targets, std::slice::from_ref(&selected));
        Ok(())
    }).unwrap();
    let strict = with_legacy_unpatch_profile::<()>(&product, Some(&selected),
        |scope| Ok(matches!(scope, RollbackSettingsScope::Strict)), strict_discovery,
        |_, _| panic!("unconfirmed profile admitted ordinary effects"));
    assert_eq!(strict.unwrap_err(), "unrelated strict discovery failed");

    let payload = b"synthetic pending DATA";
    let pending = product.join(saved_deployment_pending_leaf());
    write_private(&pending, payload).unwrap();
    let result = with_verified_wsl_free_scope::<()>(&product, || Ok(true),
        || panic!("pending DATA admitted selection"), |_| panic!("pending DATA admitted effects"));
    assert!(result.unwrap_err().contains("staging is unconfirmed"));
    assert_eq!(read_private(&pending).unwrap(), payload);
    fs::rename(&pending, fixture.join("retained-pending")).unwrap();

    let stage = product.join(saved_deployment_stage_leaf(&new_request_id().unwrap()).unwrap());
    write_private(&stage, payload).unwrap();
    let result = with_verified_wsl_free_scope::<()>(&product, || Ok(true),
        || panic!("orphan staging admitted selection"), |_| panic!("orphan staging admitted effects"));
    assert!(result.unwrap_err().contains("stage is present"));
    let strict = with_legacy_unpatch_profile::<()>(&product, Some(&selected),
        |scope| Ok(matches!(scope, RollbackSettingsScope::Strict)),
        || panic!("orphan staging admitted strict discovery"), |_, _| panic!("orphan staging admitted strict effects"));
    assert!(strict.unwrap_err().contains("stage is present"));
    fs::rename(&stage, fixture.join("retained-stage")).unwrap();

    let namespace = product.join(INSTALLATIONS_NAMESPACE);
    create_private_dir(&namespace).unwrap();
    let denied = with_verified_wsl_free_scope::<()>(&product, || Ok(true),
        || panic!("nonempty profile admitted ordinary selection"), |_| panic!("nonempty profile admitted ordinary effects"));
    assert!(denied.unwrap().is_none());
    create_private_dir(&namespace.join("unknown-slot")).unwrap();
    let denied = with_verified_wsl_free_scope::<()>(&product, || Ok(true),
        || panic!("unknown namespace admitted ordinary selection"), |_| panic!("unknown namespace admitted ordinary effects"));
    assert!(denied.unwrap_err().contains("unknown WSL installation namespace entry"));
}

#[test]
#[ignore = "explicit owned fixture parent; exercises the admission boundary without settings or service effects"]
fn windows_deactivation_admission_precedes_commit_and_preserves_strict_handoff() {
    let (fixture, state, product, _) = synthetic_saved_deployment_desktop();
    let _state = DeploymentFixtureState::select(state);
    let target = fixture.join("ordinary-deactivation-target");
    create_private_dir(&target).unwrap();
    let trace = std::cell::RefCell::new(Vec::new());
    let result = with_windows_deactivation_admission(&product, || {
        trace.borrow_mut().push("settings proof");
        Ok(true)
    }, || {
        trace.borrow_mut().push("selection");
        vec![target.clone()]
    }, |targets| {
        assert_eq!(targets.as_slice(), std::slice::from_ref(&target));
        trace.borrow_mut().push("commit and effects");
        Ok(())
    }).unwrap();
    assert_eq!(result, Some(()));
    assert_eq!(*trace.borrow(), ["settings proof", "selection", "settings proof", "commit and effects"]);

    let invalid = with_windows_deactivation_admission::<()>(&product, || Err("invalid saved fixture settings".into()),
        || panic!("invalid settings admitted deactivation selection"), |_| panic!("invalid settings admitted commit"));
    assert_eq!(invalid.unwrap_err(), "invalid saved fixture settings");
    let strict = with_windows_deactivation_admission::<()>(&product, || Ok(false),
        || panic!("configured WSL took ordinary deactivation selection"), |_| panic!("configured WSL took ordinary commit"));
    assert!(strict.unwrap().is_none());
    let stage = product.join(saved_deployment_stage_leaf(&new_request_id().unwrap()).unwrap());
    write_private(&stage, b"synthetic unresolved deployment stage").unwrap();
    let strict = with_windows_deactivation_admission::<()>(&product, || Ok(false),
        || panic!("orphan stage admitted deactivation selection"), |_| panic!("orphan stage admitted commit"));
    assert!(strict.unwrap_err().contains("stage is present"));
}

fn assert_strict_windows_deactivation_settings_commit() {
    use crate::settings::{self, Settings};
    use std::sync::mpsc;
    use windows_sys::Win32::Foundation::GENERIC_READ;
    use windows_sys::Win32::Storage::FileSystem::DELETE as FILE_DELETE_ACCESS;

    const SAVED_SETTINGS: &[u8] = br#"{"client_patch":true,"auto_patch":true,"patch_declined":false,"wsl":{"enabled":true,"distros":["fixture"]}}"#;
    const PENDING_BYTES: &[u8] = b"synthetic strict deactivation DATA Pending\n";
    const BUSY: &str = "RecoveryRequired: WSL installation namespace is busy";

    let fixture_parent = PathBuf::from(std::env::var_os("AG_CONTEXT_FIXTURE_PARENT")
        .expect("explicit owned fixture parent required"));
    let parent = CheckedPath::open(&fixture_parent, PathKind::Directory, PathPurpose::Review).unwrap();
    private(&parent.file).unwrap();
    let settings_root = PathBuf::from(std::env::var_os("AG_EXPLICIT_REVERT_SETTINGS_ROOT")
        .expect("explicit isolated fixture Settings root required"));
    assert_eq!(std::env::var_os("LOCALAPPDATA").as_deref(), Some(settings_root.as_os_str()));
    let leaf = settings_root.file_name().expect("fixture Settings root leaf required");
    assert!(leaf.to_str().is_some_and(|name| name.starts_with("explicit-revert-settings-")));
    let selected_parent = CheckedPath::open(settings_root.parent().unwrap(),
        PathKind::Directory, PathPurpose::Review).unwrap();
    assert_eq!(selected_parent.native_id(), parent.native_id());
    let state = parent.as_path().join(leaf);
    let product = state.join(user_state_location::WINDOWS_STATE_LEAF);
    assert!(same_windows_path(&product, &crate::dns_forwarder::log_dir()).unwrap());
    parent.recheck().unwrap();
    absent(&state).unwrap();
    create_private_dir(&state).unwrap();
    support::record_root(&state, parent.as_path());
    create_private_dir(&product).unwrap();
    let anchor = create_synthetic_desktop(&state.join("desktop"));
    let _state = DeploymentFixtureState::select(state.clone());

    let settings_path = product.join("settings.json");
    write_private(&settings_path, SAVED_SETTINGS).unwrap();
    let observe_private = |path: &Path| {
        let pin = CheckedPath::open(path, PathKind::File, PathPurpose::Review).unwrap();
        private(&pin.file).unwrap();
        (pin.native_id(), pin.read_snapshot().unwrap())
    };
    let before_settings = observe_private(&settings_path);
    assert_eq!(before_settings.1, SAVED_SETTINGS);
    let mut settings = Settings::load_confirmed().unwrap();
    let expected_wsl = settings.wsl.clone();
    assert!(settings.client_patch && settings.auto_patch && !settings.patch_declined);
    let admission = with_windows_deactivation_admission::<()>(&product,
        || settings::verified_deactivation_settings(&settings),
        || panic!("strict admission performed ordinary discovery"),
        |_| panic!("strict admission entered ordinary effects"),
    ).unwrap();
    assert_eq!(admission, None, "strict handoff must release the namespace lease");

    let (busy, pending_before, pending_after) = std::thread::scope(|scope| {
        let (ready, pending_ready) = mpsc::sync_channel(0);
        let (release, attempted_commit) = mpsc::channel();
        let writer_state = state.clone();
        let product = &product;
        let writer = scope.spawn(move || {
            let _state = DeploymentFixtureState::select(writer_state);
            let mut bound = BoundInstallation::open(&anchor).unwrap();
            let parent = CheckedPath::open(product, PathKind::Directory, PathPurpose::Review).unwrap();
            bound.attach_ancestor_context(
                ancestor_context::fixture_ancestor_observation(&parent.file).unwrap(),
            ).unwrap();
            let operation = bound.admit_saved_deployment_operation().unwrap();
            let mut pending = operation.create_pending().unwrap();
            pending.append(PENDING_BYTES).unwrap();
            drop(pending);
            let receive_pending = || {
                assert_eq!(operation.observe_data(None, None).unwrap(), SavedDeploymentName::Vacant);
                let pin = CheckedPath::open(&operation.pending_path(), PathKind::File, PathPurpose::Review)
                    .unwrap();
                (pin.native_id(), operation.read_pending().unwrap().unwrap())
            };
            ready.send(receive_pending()).expect("report fixture Pending readiness");
            attempted_commit.recv().expect("receive Settings commit attempt signal");
            receive_pending()
        });
        let pending_before = pending_ready.recv().expect("receive the owned Pending before SettingsWriter");
        let busy = with_strict_deactivation_settings_commit::<()>(product,
            || panic!("busy namespace admitted Settings commit"));
        release.send(()).expect("release fixture DATA writer after Settings commit attempt");
        (busy, pending_before, writer.join().expect("join the fixture DATA writer"))
    });
    assert_eq!(busy.unwrap_err(), BUSY);
    assert_eq!(observe_private(&settings_path), before_settings);
    assert_eq!(pending_before.1, PENDING_BYTES);
    assert_eq!(pending_after, pending_before);

    let pending_path = product.join(saved_deployment_pending_leaf());
    let pending = with_strict_deactivation_settings_commit::<()>(&product,
        || panic!("persisted Pending admitted Settings commit"));
    assert_eq!(pending.unwrap_err(), "RecoveryRequired: saved deployment DATA staging is unconfirmed");
    assert_eq!(observe_private(&settings_path), before_settings);
    assert_eq!(observe_private(&pending_path), pending_before);

    // Keep the synthetic Pending object for fixture custody while exercising the vacant case.
    with_wsl_rollback_inventory_scope(&product, |root| {
        let parent = CheckedPath::open(root, PathKind::Directory, PathPurpose::Review)?;
        let source = OpenOptions::new().access_mode(GENERIC_READ | FILE_DELETE_ACCESS)
            .share_mode(READ).custom_flags(OPEN_REPARSE)
            .open(NativeFsPath::from_path(&pending_path)?.as_path())
            .map_err(|error| io("open fixture Pending for preserving rename", error))?;
        private(&source)?;
        assert_eq!(object_id(&source)?, pending_before.0);
        let retained = OsStr::new("retained-test-pending.json");
        rename_user_metadata_object(&source, &parent, retained, &mut None)?;
        drop(source);
        absent(&pending_path)?;
        assert_eq!(observe_private(&parent.as_path().join(retained)), pending_before);
        Ok(())
    }).unwrap();

    // A Windows mutex is reentrant on its owning thread. Probe it from another thread.
    let receive_namespace = || std::thread::scope(|scope| {
        scope.spawn(|| {
            let _state = DeploymentFixtureState::select(state.clone());
            with_wsl_rollback_inventory_scope(&product, |_| Ok(()))
        }).join().unwrap()
    });
    let saved = with_strict_deactivation_settings_commit(&product, || {
        assert_eq!(receive_namespace().unwrap_err(), BUSY);
        settings.save_deactivation()
    }).unwrap();
    receive_namespace().unwrap();

    let after = settings::pin_saved_intent(&saved).unwrap();
    let readback = after.read_snapshot().unwrap();
    let readback_sha: [u8; 32] = Sha256::digest(&readback).into();
    assert_ne!(after.native_id(), before_settings.0, "Settings publication did not replace the old object");
    assert_ne!(readback, SAVED_SETTINGS);
    assert_eq!(readback_sha, saved);
    after.recheck().unwrap();
    let settings = settings::receive_saved_intent(&saved).unwrap();
    assert!(!settings.client_patch && !settings.auto_patch && settings.patch_declined);
    let expected_wsl = expected_wsl.as_ref().expect("FIXTURE_WSL_PREFERENCES_MISSING");
    let actual_wsl = settings.wsl.as_ref().expect("WSL_PREFERENCES_MISSING");
    assert!(!actual_wsl.enabled, "WSL_STILL_ENABLED");
    assert!(actual_wsl.distros == expected_wsl.distros, "WSL_SELECTION_CHANGED");
    eprintln!("STRICT_DEACTIVATION_SETTINGS_COMMIT_GUARDED");
}

#[test]
#[ignore = "dedicated exact invocation; explicit checked fixture base and vacant private fixture parent"]
fn strict_windows_deactivation_with_owned_fixture_parent() {
    const TEST: &str = "windows_coordinator::windows_installation::context_tests::strict_windows_deactivation_with_owned_fixture_parent";
    assert!(std::env::args_os().skip(1).eq([
        TEST, "--exact", "--ignored", "--nocapture", "--test-threads=1", "--color", "never",
    ].map(OsString::from)), "dedicated exact single-test invocation required");

    let base_path = PathBuf::from(std::env::var_os("AG_CONTEXT_FIXTURE_PARENT")
        .expect("explicit checked fixture base required"));
    let base = CheckedPath::open(&base_path, PathKind::Directory, PathPurpose::Review)
        .expect("fixture base could not be checked");
    state_parent(&base.file).expect("fixture base owner or namespace integrity unconfirmed");
    let requested = std::env::var_os("AG_STRICT_DEACTIVATION_FIXTURE_PARENT")
        .expect("explicit vacant fixture parent path required");
    let requested = WindowsLocalPath::parse(&requested).expect("fixture parent must be an ordinary local path");
    let requested_base = CheckedPath::open(
        requested.as_path().parent().expect("fixture parent must have a base"),
        PathKind::Directory,
        PathPurpose::Review,
    ).expect("fixture parent ancestor could not be checked");
    assert_eq!(requested_base.native_id(), base.native_id(), "fixture parent must be a direct child of the checked base");
    let parent_path = base.as_path().join(requested.as_path().file_name().expect("fixture parent leaf required"));
    assert!(same_windows_path(&parent_path, requested.as_path()).unwrap());

    // Only the directory identities are observed. No product state is opened.
    let live_roots = [
        known_folder().expect("native local profile location unavailable"),
        PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("inherited local profile location unavailable")),
    ].map(|path| CheckedPath::open(&path, PathKind::Directory, PathPurpose::Review)
        .expect("local profile directory could not be excluded"));
    for root in &live_roots {
        assert!(!root.contains(&base).unwrap() && !base.contains(root).unwrap(),
            "fixture base intersects a working local profile");
    }

    base.recheck().unwrap();
    absent(&parent_path).expect("fixture parent name must be vacant");
    create_private_dir(&parent_path).expect("exclusive private fixture parent creation failed");
    let parent = CheckedPath::open(&parent_path, PathKind::Directory, PathPurpose::Review).unwrap();
    assert!(base.contains(&parent).unwrap() && base.native_id() != parent.native_id());
    private(&parent.file).expect("new fixture parent privacy was not received");
    support::record_root(parent.as_path(), base.as_path());

    struct RestoreFixtureEnvironment([(&'static str, Option<OsString>); 3]);
    impl Drop for RestoreFixtureEnvironment {
        fn drop(&mut self) {
            for (name, previous) in &self.0 {
                // Windows environment APIs are thread-safe. This process runs only this test.
                unsafe {
                    if let Some(value) = previous {
                        std::env::set_var(name, value);
                    } else {
                        std::env::remove_var(name);
                    }
                }
            }
        }
    }

    let settings = parent.as_path().join("explicit-revert-settings-child");
    let fixture_environment = [
        ("AG_CONTEXT_FIXTURE_PARENT", parent.as_path()),
        ("AG_EXPLICIT_REVERT_SETTINGS_ROOT", settings.as_path()),
        ("LOCALAPPDATA", settings.as_path()),
    ];
    let _restore = RestoreFixtureEnvironment(fixture_environment.map(|(name, _)| (name, std::env::var_os(name))));
    for (name, path) in fixture_environment {
        // The Windows API is thread-safe, and the fixture writer starts only after setup.
        unsafe { std::env::set_var(name, path) };
    }
    assert_strict_windows_deactivation_settings_commit();
    parent.recheck().unwrap();
    private(&parent.file).unwrap();
}

fn assert_missing_legacy_unpatch_refused_with_state(populate: impl FnOnce(&Path)) {
    let (fixture, state, product, _) = synthetic_saved_deployment_desktop();
    let _state = DeploymentFixtureState::select(state);
    populate(&product);
    let missing = fixture.join("absent-target");
    let refused = with_legacy_unpatch_admission::<()>(&product,
        || Ok((vec![missing], Vec::new())), |_| panic!("missing target with WSL state admitted effects"));
    assert!(refused.unwrap_err().contains("принадлежность отсутствующей установки"));
}

#[test]
#[ignore = "explicit owned fixture parent; saved DATA presence before qualification"]
fn legacy_unpatch_refuses_missing_target_with_data_only() {
    assert_missing_legacy_unpatch_refused_with_state(|product| {
        write_private(&product.join(user_state_location::WINDOWS_WSL_DEPLOYMENT_DATA_LEAF), b"synthetic DATA presence").unwrap();
    });
}

#[test]
#[ignore = "explicit owned fixture parent; empty WSL namespace"]
fn legacy_unpatch_refuses_missing_target_with_empty_existing_namespace() {
    assert_missing_legacy_unpatch_refused_with_state(|product| {
        create_private_dir(&product.join(INSTALLATIONS_NAMESPACE)).unwrap();
    });
}

#[test]
#[ignore = "explicit owned fixture parent; legacy unpatch admission only"]
fn legacy_unpatch_holds_namespace_through_tail_and_refuses_pending_unknown_orphan() {
    let parent = PathBuf::from(std::env::var_os("AG_CONTEXT_FIXTURE_PARENT").expect("explicit owned fixture parent"));
    let fixture = rollback_fixture_directory(&parent).unwrap();
    support::record_root(&fixture, &parent);
    let state = fixture.join("state");
    let product = state.join(user_state_location::WINDOWS_STATE_LEAF);
    let target = fixture.join("ordinary-install");
    for path in [&state, &product, &target] { create_private_dir(path).unwrap(); }
    let _state = DeploymentFixtureState::select(state.clone());
    let competing_apply = || {
        let state = state.clone();
        std::thread::spawn(move || {
            let known = CheckedPath::open(&state, PathKind::Directory, PathPurpose::Review).unwrap();
            Lease::try_acquire(&known, "wsl_namespace_v2").unwrap().is_some()
        }).join().unwrap()
    };
    let trace = std::cell::RefCell::new(Vec::new());
    let select = || {
        trace.borrow_mut().push("selection");
        Ok((vec![target.clone()], Vec::new()))
    };
    let effect = |targets: &[PathBuf]| -> Result<()> {
        assert_eq!(targets.len(), 1);
        assert!(same_windows_path(&targets[0], &target)?);
        trace.borrow_mut().push("original effects");
        assert!(!competing_apply());
        trace.borrow_mut().push("tail save");
        assert!(!competing_apply());
        Ok(())
    };
    with_legacy_unpatch_admission(&product, select, effect).unwrap();
    assert_eq!(*trace.borrow(), ["selection", "original effects", "tail save"]);
    assert!(competing_apply());

    let missing = fixture.join("absent-ordinary-install");
    with_legacy_unpatch_admission(&product, || Ok((vec![missing.clone()], Vec::new())), |targets| {
        assert_eq!(targets, std::slice::from_ref(&missing));
        assert!(!competing_apply());
        Ok(())
    }).unwrap();

    let pending = product.join(saved_deployment_pending_leaf());
    write_private(&pending, b"protected synthetic pending DATA").unwrap();
    assert!(with_legacy_unpatch_admission::<()>(&product,
        || panic!("pending DATA admitted discovery"), |_| panic!("pending DATA admitted effects")).is_err());
    fs::rename(&pending, fixture.join("retained-pending")).unwrap();

    let orphan = fixture.join("orphan");
    create_private_dir(&orphan).unwrap();
    for relative in ["resources", "resources/app", "resources/app/dist"] {
        create_private_dir(&orphan.join(relative)).unwrap();
    }
    let hook = orphan.join("resources/app/dist/languageServer.js");
    let bytes = b"const agWslSource = 'synthetic unowned hook';";
    write_private(&hook, bytes).unwrap();
    let denied = with_legacy_unpatch_admission::<()>(&product,
        || Ok((vec![target.clone()], vec![orphan])), |_| panic!("unowned hook admitted effects"));
    assert!(denied.unwrap_err().contains("without matching canonical ownership"));
    assert_eq!(fs::read(&hook).unwrap(), bytes);

    let unknown = product.join(INSTALLATIONS_NAMESPACE);
    create_private_dir(&unknown).unwrap();
    create_private_dir(&unknown.join("unknown-slot")).unwrap();
    let denied = with_legacy_unpatch_admission::<()>(&product,
        || panic!("unknown inventory admitted discovery"), |_| panic!("unknown inventory admitted effects"));
    assert!(denied.unwrap_err().contains("unknown WSL installation namespace entry"));
}

#[test]
#[ignore = "explicit read-only qualified DATA and owned isolated fixture parent"]
fn qualified_data_only_allows_independent_legacy_unpatch() {
    use crate::windows_coordinator::windows_deployment::receive_for_installation;

    let source = PathBuf::from(std::env::var_os("AG_CONTEXT_DATA").expect("explicit read-only qualified DATA"));
    let (_, state, product, anchor) = synthetic_saved_deployment_desktop();
    let archive = anchor.parent().unwrap().join("resources/app.asar");
    fs::write(&archive, desktop_hook::pristine_desktop_layout_fixture()).unwrap();
    let _state = DeploymentFixtureState::select(state);
    let desktop = BoundInstallation::open(&anchor).unwrap_or_else(|_| panic!("fixture Desktop could not be bound"));
    desktop.require_desktop_anchor().unwrap();
    assert!(receive_for_installation(&desktop, Some(&source)).is_ok_and(|value| value.is_some()));
    let saved = saved_deployment_data_path().unwrap();
    let bytes = read_deployment_data(&source).unwrap_or_else(|_| panic!("fixture DATA could not be received"));
    write_private(&saved, &bytes).unwrap();
    let independent = anchor.parent().unwrap().with_file_name("independent-cli");
    create_private_dir(&independent).unwrap();
    write_private(&independent.join("agy.exe"), b"synthetic CLI, never executed").unwrap();
    assert!(!product.join(INSTALLATIONS_NAMESPACE).exists());
    with_legacy_unpatch_admission(&product,
        || Ok((vec![independent.clone()], vec![desktop.root.as_path().to_owned()])), |targets| {
            assert_eq!(targets.len(), 1);
            assert!(same_windows_path(&targets[0], &independent)?);
            Ok(())
        }).unwrap();
    assert!(read_deployment_data(&saved).unwrap() == bytes);
}

#[test]
#[ignore = "explicit read-only genuine Desktop/marker/signed provider and a confined owned fixture parent"]
fn saved_deployment_collector_reentry_preserves_a_valid_protected_pending() {
    use crate::windows_coordinator::windows_deployment::collect_saved_from_args;

    let explicit = |variable: &str| std::env::var_os(variable)
        .unwrap_or_else(|| panic!("explicit fixture input {variable} required"));
    let args = [
        OsString::from("--desktop"), explicit("AG_CONTEXT_DESKTOP"),
        OsString::from("--marker"), explicit("AG_CONTEXT_MARKER"),
        OsString::from("--provider-binary"), explicit("AG_CONTEXT_PROVIDER_BINARY"),
    ];
    let parent = PathBuf::from(explicit("AG_CONTEXT_FIXTURE_PARENT"));
    let parent_pin = CheckedPath::open(&parent, PathKind::Directory, PathPurpose::Review)
        .unwrap_or_else(|_| panic!("fixture parent could not be checked"));
    let desktop = BoundInstallation::open(Path::new(&args[1]))
        .unwrap_or_else(|_| panic!("read-only genuine Desktop could not be bound"));
    assert!(desktop.outside(&parent_pin).is_ok(), "fixture parent is inside the Desktop");
    drop(desktop);
    let product_path = known_folder().unwrap().join(user_state_location::WINDOWS_STATE_LEAF);
    if !deployment_output_vacant(&product_path).unwrap() {
        let actual = CheckedPath::open(&product_path, PathKind::Directory, PathPurpose::Review)
            .unwrap_or_else(|_| panic!("ordinary product state could not be excluded"));
        assert!(!actual.contains(&parent_pin).unwrap(), "fixture parent is inside the ordinary product state");
    }
    let fixture = rollback_fixture_directory(&parent).unwrap();
    support::record_root(&fixture, &parent);
    let state = fixture.join("state");
    let product = state.join(user_state_location::WINDOWS_STATE_LEAF);
    create_private_dir(&state).unwrap();
    create_private_dir(&product).unwrap();
    let _state = DeploymentFixtureState::select(state);
    let saved = saved_deployment_data_path().unwrap();
    assert!(same_windows_path(saved.parent().unwrap(), &product).unwrap());
    assert!(fs::read_dir(&product).unwrap().next().is_none());

    let cancellation = AtomicBool::new(false);
    test_reset_metadata_rename_trace();
    fail_metadata_rename_readback_after(1);
    let first = collect_saved_from_args(args.iter().cloned(), &cancellation);
    fail_metadata_rename_readback_after(0);
    let first = first.unwrap_err();
    assert!(first.contains("native saved DATA publication occurred"), "{first}");
    assert!(first.contains("canonical DATA was requalified"), "{first}");
    assert!(first.contains("pending outcome retained"), "{first}");

    let snapshot = || fs::read_dir(&product).unwrap().map(|entry| {
        let entry = entry.unwrap();
        let file = CheckedPath::open(&entry.path(), PathKind::File, PathPurpose::Review).unwrap();
        private(&file.file).unwrap();
        (entry.file_name(), (file.native_id(), file.read_snapshot().unwrap()))
    }).collect::<std::collections::BTreeMap<_, _>>();
    let before = snapshot();
    assert_eq!(before.len(), 2);
    let (published, _) = before.get(saved.file_name().unwrap()).unwrap();
    assert_eq!(test_metadata_rename_count(published), 1);

    let repeated = collect_saved_from_args(args.into_iter(), &cancellation).unwrap_err();
    assert!(repeated.starts_with("RecoveryRequired: existing pending DATA preserved"), "{repeated}");
    for fact in ["record prefix is intact", "record reports native rename and receiving",
        "current DATA was independently qualified by its receiver"] {
        assert!(repeated.contains(fact), "{repeated}");
    }
    assert!(before == snapshot(), "re-entry changed fixture name, native ID or bytes");
    assert_eq!(test_metadata_rename_count(published), 1);
}

#[test]
#[ignore = "explicit owned fixture parent; synthetic saved DATA replacement and recovery"]
fn saved_registration_replacement_receives_preserves_and_restores() {
    let (_, state, product, anchor) = synthetic_saved_deployment_desktop();
    let _state = DeploymentFixtureState::select(state);
    let parent = CheckedPath::open(&product, PathKind::Directory, PathPurpose::Review).unwrap();
    let mut bound = BoundInstallation::open(&anchor).unwrap();
    bound.attach_ancestor_context(ancestor_context::fixture_ancestor_observation(&parent.file).unwrap()).unwrap();
    let saved = saved_deployment_data_path().unwrap();
    let settings = product.join("settings.json");
    let settings_bytes = b"synthetic unchanged Settings";
    let previous = b"synthetic previous Carrier";
    let fresh = b"synthetic renewed Carrier";
    let refused = b"synthetic rejected Carrier";
    write_private(&settings, settings_bytes).unwrap();
    write_private(&saved, previous).unwrap();
    let operation = bound.admit_saved_deployment_operation().unwrap();
    let pin = || CheckedPath::open(&saved, PathKind::File, PathPurpose::Review).unwrap();
    let backups = || fs::read_dir(&product).unwrap().filter_map(|entry| {
        let path = entry.unwrap().path();
        (path.extension() == Some(OsStr::new("backup"))).then(|| read_deployment_data(&path).unwrap())
    }).collect::<Vec<_>>();
    let old_id = pin().native_id();
    let old_archive = bound.archive.read_snapshot().unwrap();
    let cancel = AtomicBool::new(true);
    let before_calls = TEST_NATIVE_CALLS.with(|value| value.get());
    let cancelled = operation.replace_registration_data(pin(), fresh, &cancel,
        || panic!("cancelled replacement called its receiver"));
    assert_eq!(cancelled, Err(RegistrationRenewalError::Cancelled));
    assert_eq!(pin().native_id(), old_id);
    assert_eq!(read_deployment_data(&saved).unwrap(), previous);
    assert!(backups().is_empty());
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), before_calls);

    cancel.store(false, Ordering::SeqCst);
    operation.replace_registration_data(pin(), fresh, &cancel, || {
        assert_eq!(read_deployment_data(&saved)?, fresh);
        cancel.store(true, Ordering::SeqCst);
        Ok(())
    }).unwrap();
    assert!(cancel.load(Ordering::SeqCst));
    assert_ne!(pin().native_id(), old_id);
    assert_eq!(backups(), vec![previous.to_vec()]);

    cancel.store(false, Ordering::SeqCst);
    let failed = operation.replace_registration_data(pin(), refused, &cancel, || {
        assert_eq!(read_deployment_data(&saved)?, refused);
        cancel.store(true, Ordering::SeqCst);
        Err("synthetic DATA receiver I/O error".into())
    }).unwrap_err();
    assert!(matches!(failed, RegistrationRenewalError::Failed(cause)
        if cause.starts_with("synthetic DATA receiver I/O error; previous saved DATA received")));
    assert_eq!(read_deployment_data(&saved).unwrap(), fresh);
    let backups = backups();
    assert_eq!(backups.len(), 2);
    assert!(backups.contains(&previous.to_vec()) && backups.contains(&fresh.to_vec()));
    assert_eq!(read_private(&settings).unwrap(), settings_bytes);
    assert_eq!(bound.archive.read_snapshot().unwrap(), old_archive);
}

#[test]
#[ignore = "explicit owned fixture parent; I/O error after partial saved DATA stage write"]
fn saved_registration_preparation_io_failure_retires_owned_files() {
    let (_, state, product, anchor) = synthetic_saved_deployment_desktop();
    let _state = DeploymentFixtureState::select(state);
    let parent = CheckedPath::open(&product, PathKind::Directory, PathPurpose::Review).unwrap();
    let mut bound = BoundInstallation::open(&anchor).unwrap();
    bound.attach_ancestor_context(ancestor_context::fixture_ancestor_observation(&parent.file).unwrap()).unwrap();
    let saved = saved_deployment_data_path().unwrap();
    let previous = b"synthetic previous Carrier";
    write_private(&saved, previous).unwrap();
    let inventory = || fs::read_dir(&product).unwrap().map(|entry| entry.unwrap().file_name())
        .collect::<std::collections::BTreeSet<_>>();
    let entries_before = inventory();
    let selected = CheckedPath::open(&saved, PathKind::File, PathPurpose::Review).unwrap();
    let original_id = selected.native_id();
    let operation = bound.admit_saved_deployment_operation().unwrap();
    let before_calls = TEST_NATIVE_CALLS.with(|value| value.get());

    fail_next_metadata_partial_write(2);
    let error = operation.replace_registration_data(selected, b"synthetic prepared Carrier", &AtomicBool::new(false),
        || panic!("failed preparation called its receiver")).unwrap_err();
    assert_eq!(error, RegistrationRenewalError::Failed(
        "registration stage write: synthetic I/O failure after partial write".into()));
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), before_calls);
    assert!(inventory() == entries_before, "failed preparation left its stage or backup behind");
    let actual = CheckedPath::open(&saved, PathKind::File, PathPurpose::Review).unwrap();
    assert_eq!(actual.native_id(), original_id);
    assert_eq!(actual.read_snapshot().unwrap(), previous);
}

#[test]
#[ignore = "explicit owned fixture parent; cancellation after saved DATA preparation"]
fn saved_registration_cancellation_after_preparation_retires_temporary_files() {
    assert_saved_registration_cancellation_after_preparation(false);
    assert_saved_registration_cancellation_after_preparation(true);
}

fn assert_saved_registration_cancellation_after_preparation(hold_stage: bool) {
    use std::{cell::RefCell, rc::Rc};

    let (_, state, product, anchor) = synthetic_saved_deployment_desktop();
    let _state = DeploymentFixtureState::select(state);
    let parent = CheckedPath::open(&product, PathKind::Directory, PathPurpose::Review).unwrap();
    let mut bound = BoundInstallation::open(&anchor).unwrap();
    bound.attach_ancestor_context(ancestor_context::fixture_ancestor_observation(&parent.file).unwrap()).unwrap();
    let saved = saved_deployment_data_path().unwrap();
    let settings = product.join("settings.json");
    let previous = b"synthetic previous Carrier";
    let prepared = b"synthetic prepared Carrier";
    let settings_bytes = b"synthetic unchanged Settings";
    write_private(&saved, previous).unwrap();
    write_private(&settings, settings_bytes).unwrap();
    let inventory = || fs::read_dir(&product).unwrap().map(|entry| entry.unwrap().file_name())
        .collect::<std::collections::BTreeSet<_>>();
    let original_entries = inventory();
    let data = CheckedPath::open(&saved, PathKind::File, PathPurpose::Review).unwrap();
    let original_id = data.native_id();
    let cancel = AtomicBool::new(false);
    let before_calls = TEST_NATIVE_CALLS.with(|value| value.get());

    let operation = bound.admit_saved_deployment_operation().unwrap();
    let reader = Rc::new(RefCell::new(None));
    let observed = reader.clone();
    let prior = TEST_REGISTRATION_BEFORE_REPLACE.with(|value| value.replace(Some(Box::new(move |work: &InstallPaths, cancel: &AtomicBool| {
        assert_eq!(read_deployment_data(&work.original_backup).unwrap(), previous);
        if hold_stage {
            let held = CheckedPath::open(&work.staged, PathKind::File, PathPurpose::Review).unwrap();
            assert_eq!(held.read_snapshot().unwrap(), prepared);
            observed.replace(Some(held));
        }
        cancel.store(true, Ordering::SeqCst);
    }))));
    assert!(prior.is_none());
    let error = operation.replace_registration_data(data, prepared, &cancel,
        || panic!("cancelled replacement called its receiver")).unwrap_err();
    assert!(cancel.load(Ordering::SeqCst));
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), before_calls);
    let mut expected_entries = original_entries;
    if let Some(held) = reader.borrow().as_ref() {
        assert!(matches!(error, RegistrationRenewalError::CancelledWithCleanupPending {
            stage_error: Some(_), backup_error: None,
        }));
        held.recheck().unwrap();
        expected_entries.insert(held.as_path().file_name().unwrap().to_os_string());
    } else {
        assert_eq!(error, RegistrationRenewalError::Cancelled);
    }
    assert!(inventory() == expected_entries, "unexpected prepared-file disposition");
    let actual = CheckedPath::open(&saved, PathKind::File, PathPurpose::Review).unwrap();
    assert_eq!(actual.native_id(), original_id);
    assert_eq!(read_deployment_data(&saved).unwrap(), previous);
    assert_eq!(read_private(&settings).unwrap(), settings_bytes);
}

#[test]
#[ignore = "explicit owned fixture parent; read handle prevents saved DATA restoration"]
fn saved_registration_readback_failure_preserves_received_new_data_and_backup() {
    let (_, state, product, anchor) = synthetic_saved_deployment_desktop();
    let _state = DeploymentFixtureState::select(state);
    let parent = CheckedPath::open(&product, PathKind::Directory, PathPurpose::Review).unwrap();
    let mut bound = BoundInstallation::open(&anchor).unwrap();
    bound.attach_ancestor_context(ancestor_context::fixture_ancestor_observation(&parent.file).unwrap()).unwrap();
    let saved = saved_deployment_data_path().unwrap();
    let previous = b"synthetic previous Carrier";
    let fresh = b"synthetic renewed Carrier";
    write_private(&saved, previous).unwrap();
    let selected = CheckedPath::open(&saved, PathKind::File, PathPurpose::Review).unwrap();
    let original_id = selected.native_id();
    let operation = bound.admit_saved_deployment_operation().unwrap();
    let cancel = AtomicBool::new(false);
    let mut reader = None;
    let before_calls = TEST_NATIVE_CALLS.with(|value| value.get());
    let result = operation.replace_registration_data(selected, fresh, &cancel, || {
        let held = CheckedPath::open(&saved, PathKind::File, PathPurpose::Review)?;
        assert_eq!(held.read_snapshot()?, fresh);
        reader = Some(held);
        cancel.store(true, Ordering::SeqCst);
        Err("synthetic DATA receiver I/O error".into())
    });
    let Err(RegistrationRenewalError::NewDataStillPresent { receive_error, restore_error, backup }) = result else {
        panic!("expected a received canonical DATA and prior backup after failed restoration");
    };
    assert_eq!(receive_error, "synthetic DATA receiver I/O error");
    assert!(restore_error.contains("ReplaceFileW"));
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), before_calls + 2);
    let reader = reader.expect("successful publication before synthetic receiving failure");
    reader.recheck().unwrap();
    assert_ne!(reader.native_id(), original_id);
    assert_eq!(read_deployment_data(&saved).unwrap(), fresh);
    let backups = fs::read_dir(&product).unwrap().filter_map(|entry| {
        let path = entry.unwrap().path();
        (path.extension() == Some(OsStr::new("backup"))).then_some(path)
    }).collect::<Vec<_>>();
    let [path] = backups.as_slice() else { panic!("expected one retained backup"); };
    let retained = CheckedPath::open(path, PathKind::File, PathPurpose::Review).unwrap();
    assert_eq!(read_deployment_data(path).unwrap(), previous);
    assert_eq!(backup, RetainedRegistrationBackup(retained.native_id()));
    let backup_snapshot = retained.read_checked_snapshot().unwrap();
    assert!(operation.receive_remaining_registration(&saved, &original_id, fresh, &retained, &backup_snapshot).is_err());
}

#[test]
#[ignore = "explicit owned fixture parent; synthetic foreign stage or DATA occupancy"]
fn saved_deployment_no_effect_retirement_preserves_each_foreign_occupant() {
    use crate::windows_coordinator::windows_deployment::record_publication_outcome;

    for stage_occupied in [true, false] {
        let (_, state, product, anchor) = synthetic_saved_deployment_desktop();
        let _state = DeploymentFixtureState::select(state);
        let mut bound = BoundInstallation::open(&anchor).unwrap();
        let parent = CheckedPath::open(&product, PathKind::Directory, PathPurpose::Review).unwrap();
        bound.attach_ancestor_context(ancestor_context::fixture_ancestor_observation(&parent.file).unwrap()).unwrap();
        let owner = bound.admit_saved_deployment_operation().unwrap();
        let operation = new_request_id().unwrap();
        let mut pending = owner.create_pending().unwrap();
        pending.append(b"synthetic held intent\n").unwrap();
        let cancellation = AtomicBool::new(true);
        let result = owner.publish(&operation, b"candidate fixture", &cancellation, |_| Ok(()), |_| Ok(()));
        record_publication_outcome(&mut pending, &result).unwrap();
        let failure = result.unwrap_err();
        assert!(failure.cause.starts_with("Cancelled:"));
        assert_eq!(failure.evidence["created"].as_bool(), Some(false));
        let pending_id = pending.0.native_id.clone();
        let pending_bytes = pending.0.receive_authored().unwrap().bytes().to_vec();

        let stage = product.join(saved_deployment_stage_leaf(&operation).unwrap());
        let saved = saved_deployment_data_path().unwrap();
        let foreign = if stage_occupied { &stage } else { &saved };
        write_private(foreign, b"independent occupied fixture").unwrap();
        let foreign_id = CheckedPath::open(foreign, PathKind::File, PathPurpose::Review).unwrap().native_id();

        assert!(owner.retire_unpublished_pending(pending, &operation, &failure).is_err());
        let retained = CheckedPath::open(foreign, PathKind::File, PathPurpose::Review).unwrap();
        assert_eq!(retained.native_id(), foreign_id);
        assert_eq!(retained.read_snapshot().unwrap(), b"independent occupied fixture");
        let pending = CheckedPath::open(&owner.pending_path(), PathKind::File, PathPurpose::Review).unwrap();
        assert_eq!(pending.native_id(), pending_id);
        assert!(pending.read_snapshot().unwrap() == pending_bytes);
        let vacant = if stage_occupied { &saved } else { &stage };
        assert!(deployment_output_vacant(vacant).unwrap());
        assert_eq!(fs::read_dir(product).unwrap().count(), 2);
    }
}

#[test]
#[ignore = "explicit owned root; readonly hardlink input and strict mutable counterpart"]
fn readonly_executable_hardlink_is_held_but_same_mutable_object_refuses() {
    let root = own_directory();
    let path = root.join("readonly.exe");
    let alias = root.join("alias.exe");
    write_private(&path, b"MZ synthetic readonly file, never executed").unwrap();
    fs::hard_link(&path, &alias).unwrap();
    let mut checked = CheckedPath::open(&path, PathKind::File, PathPurpose::Executable).unwrap();
    let mut second = CheckedPath::open(&alias, PathKind::File, PathPurpose::Executable).unwrap();
    assert_eq!(checked.native_id(), second.native_id());
    assert_eq!(checked.read().unwrap(), second.read().unwrap());
    checked.recheck().unwrap();
    second.recheck().unwrap();
    assert!(OpenOptions::new().write(true).open(&alias).is_err());
    assert!(fs::remove_file(&alias).is_err());
    assert!(CheckedPath::open(&path, PathKind::File, PathPurpose::Source).is_err());
    assert!(CheckedPath::open(&alias, PathKind::File, PathPurpose::ReplaceSource).is_err());
    assert!(identity(&checked.file).is_err());
    assert!(private(&checked.file).is_err() || identity(&checked.file).is_err());
}
pub(super) fn replace_owned_dacl(file: &File, extra: &str) {
    let owner = context_native::current_user().unwrap().text().unwrap();
    let text = format!("O:{owner}D:P(A;OICI;FA;;;{owner})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){extra}")
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut descriptor = std::ptr::null_mut();
    assert_ne!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        },
        0
    );
    let mut present = 0;
    let mut defaulted = 0;
    let mut acl = std::ptr::null_mut();
    assert_ne!(
        unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted) },
        0
    );
    assert_ne!(present, 0);
    assert!(!acl.is_null());
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            1,
            4 | 0x8000_0000,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl,
            std::ptr::null_mut(),
        )
    };
    unsafe {
        LocalFree(descriptor);
    }
    assert_eq!(status, 0);
}
#[test]
#[ignore = "explicit owned root; only new own-directory ACL is changed"]
fn capability_normal_side_and_strict_managed_policy_are_separate() {
    let root = own_directory();
    let file = OpenOptions::new()
        .access_mode(0x0006_0000)
        .share_mode(READ | WRITE)
        .custom_flags(OPEN_REPARSE | BACKUP_SEMANTICS)
        .open(&root)
        .unwrap();
    replace_owned_dacl(&file, "(A;OICI;FA;;;S-1-15-3-123)");
    state_parent(&file).unwrap();
    assert!(private(&file).is_err());
    replace_owned_dacl(&file, "(A;OICI;FA;;;WD)");
    assert!(state_parent(&file).is_err());
    assert!(private(&file).is_err());
}
#[test]
#[ignore = "explicit owned root/archive; absent product/store reservations only"]
fn prospective_reserved_product_and_namespace_aliases_have_zero_effect() {
    let archive = PathBuf::from(
        std::env::var_os("AG_ARCHIVE_INSTALL_FIXTURE").expect("explicit readonly archive fixture"),
    );
    let bytes = fs::read(archive).unwrap();
    let root = own_directory();
    let state = root.join("state");
    create_private_dir(&state).unwrap();
    let install = root.join("application");
    create_private_dir(&install).unwrap();
    create_private_dir(&install.join("resources")).unwrap();
    write_private(
        &install.join("Desktop.exe"),
        b"MZ synthetic, never executed",
    )
    .unwrap();
    write_private(&install.join("resources/app.asar"), &bytes).unwrap();
    TEST_BASE.with(|v| *v.borrow_mut() = Some(state.clone()));
    let bound = BoundInstallation::open(&install.join("Desktop.exe")).unwrap();
    assert_eq!(bound.executable_digest(), hash(b"MZ synthetic, never executed"));
    let before = fs::read_dir(&state).unwrap().count();
    for leaf in [
        user_state_location::WINDOWS_STATE_LEAF.to_string(),
        user_state_location::WINDOWS_STATE_LEAF.to_uppercase(),
    ] {
        assert!(bound.validate_deployment_output(&state.join(leaf)).is_err());
    }
    assert_eq!(fs::read_dir(&state).unwrap().count(), before);
    assert!(!state.join(user_state_location::WINDOWS_STATE_LEAF).exists());
    let product = state.join(user_state_location::WINDOWS_STATE_LEAF);
    create_private_dir(&product).unwrap();
    let before = fs::read_dir(&product).unwrap().count();
    for leaf in [
        INSTALLATIONS_NAMESPACE.to_string(),
        INSTALLATIONS_NAMESPACE.to_uppercase(),
    ] {
        assert!(bound
            .validate_deployment_output(&product.join(leaf))
            .is_err());
    }
    assert_eq!(fs::read_dir(&product).unwrap().count(), before);
    assert!(!product.join(INSTALLATIONS_NAMESPACE).exists());
    let sibling = saved_deployment_data_path().unwrap();
    let plan = bound.validate_deployment_output(&sibling).unwrap();
    let competing = bound.validate_deployment_output(&sibling).unwrap();
    write_deployment_output(plan, b"{}").unwrap();
    assert!(!deployment_output_vacant(&sibling).unwrap());
    assert!(bound.validate_deployment_output(&sibling).is_err());
    assert!(write_deployment_output(competing, b"different").is_err());
    assert_eq!(read_deployment_data(&sibling).unwrap(), b"{}");

    assert!(!product.join(INSTALLATIONS_NAMESPACE).exists());
    let namespace = product.join(INSTALLATIONS_NAMESPACE);
    create_private_dir(&namespace).unwrap();
    assert!(bound
        .validate_deployment_output(&namespace.join("data.json"))
        .is_err());
    assert_eq!(fs::read_dir(namespace).unwrap().count(), 0);
}
