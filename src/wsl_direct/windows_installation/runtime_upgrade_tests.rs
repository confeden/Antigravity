//! Synthetic installation files only; the production native owner makes every receipt.
use super::*;

#[test]
#[ignore = "caller-selected vacant owned root; no production state"]
fn runtime_fixture_allocate() {
    let root = PathBuf::from(
        std::env::var_os("AG_RUNTIME_UPGRADE_FIXTURE_PARENT")
            .expect("explicit owned fixture parent"),
    );
    let parent = CheckedPath::open(
        root.parent().unwrap(),
        PathKind::Directory,
        PathPurpose::Review,
    )
    .unwrap();
    absent(&root).unwrap();
    create_private_dir(&root).unwrap();
    let received = CheckedPath::open(&root, PathKind::Directory, PathPurpose::Review).unwrap();
    private(&received.file).unwrap();
    write_private(
        &root.join("fixture-root-facts.json"),
        &json(&serde_json::json!({
            "schema":1, "kind":"owned-runtime-upgrade-fixture-parent", "nativeId":received.object,
            "callerParentNativeId":parent.object
        }))
        .unwrap(),
    )
    .unwrap();
}

struct Window;
impl MaintenanceWindow for Window {
    fn ensure_held(&mut self) -> Result<()> {
        Ok(())
    }
}

// Pure wire/field guards use invented in-memory identities, never native call
// evidence or a production Current. Actual failure fixtures below use the owner.
fn synthetic_group_sd(group: u32) -> Vec<u8> {
    let sid = |value: u32| { let mut sid = vec![1, 1, 0, 0, 0, 0, 0, 5]; sid.extend_from_slice(&value.to_le_bytes()); sid };
    let mut sd = vec![1, 0, 4, 128];
    for offset in [20u32, 32, 0, 44] { sd.extend_from_slice(&offset.to_le_bytes()); }
    sd.extend(sid(17)); sd.extend(sid(group));
    sd.extend([2, 0, 8, 0, 0, 0, 0, 0]);
    sd
}
#[test]
fn group_resolution_post_fields_use_failed_index_and_candidate_size_not_source() {
    let source = TargetState { digest: hash(b"old"), metadata: FileIdentity { volume: 1, index: 3, size: 3,
        attributes: 32, creation: 8, write: 9, security_descriptor: synthetic_group_sd(17) } };
    let candidate = b"patched-longer";
    let mut failed = source.clone();
    failed.digest = hash(candidate); failed.metadata.index = 7; failed.metadata.size = candidate.len() as u64;
    failed.metadata.security_descriptor = synthetic_group_sd(18);
    assert!(post_fields(&failed, &failed, &source, candidate));
    for field in ["index", "size", "digest", "volume", "attributes", "creation", "write"] {
        let mut altered = failed.clone();
        match field {
            "index" => altered.metadata.index = source.metadata.index,
            "size" => altered.metadata.size = source.metadata.size,
            "digest" => altered.digest = source.digest.clone(),
            "volume" => altered.metadata.volume += 1,
            "attributes" => altered.metadata.attributes ^= 1,
            "creation" => altered.metadata.creation += 1,
            "write" => altered.metadata.write += 1,
            _ => unreachable!(),
        }
        assert!(!post_fields(&altered, &failed, &source, candidate), "{field}");
    }
    let mut desired = failed.clone(); desired.metadata.security_descriptor = source.metadata.security_descriptor.clone();
    assert!(post_fields(&desired, &failed, &source, candidate));
    let actor = &source.metadata.security_descriptor[20..32];
    assert!(!native::receive_group_metadata(&failed.metadata.security_descriptor, &failed.metadata.security_descriptor, &source.metadata.security_descriptor, actor).unwrap());
    assert!(native::receive_group_metadata(&desired.metadata.security_descriptor, &failed.metadata.security_descriptor, &source.metadata.security_descriptor, actor).unwrap());
    let third_group = synthetic_group_sd(19);
    let mut control = synthetic_group_sd(18); control[2] ^= 0x10;
    let mut owner = synthetic_group_sd(18); owner[28] ^= 1;
    let mut dacl = synthetic_group_sd(18); dacl[45] ^= 1;
    for sd in [third_group, control, owner, dacl] {
        assert!(native::receive_group_metadata(&sd, &failed.metadata.security_descriptor, &source.metadata.security_descriptor, actor).is_err());
    }
    for size in [0, 19, 27, 43, 51] {
        assert!(native::receive_group_metadata(&synthetic_group_sd(18)[..size], &failed.metadata.security_descriptor,
            &source.metadata.security_descriptor, actor).is_err());
    }
    let mut invalid = synthetic_group_sd(18); invalid[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(native::receive_group_metadata(&invalid, &failed.metadata.security_descriptor, &source.metadata.security_descriptor, actor).is_err());
    assert!(native::receive_group_metadata(&failed.metadata.security_descriptor, &failed.metadata.security_descriptor,
        &synthetic_group_sd(18), actor).is_err());
}
#[test]
fn group_unknown_and_returned_codes_never_admit_another_call() {
    assert!(group_call_can_follow(None).unwrap_err().contains("Unknown"));
    for win_error in [0, 5] { assert!(group_call_can_follow(Some(&GroupCallStatus::Returned { win_error })).unwrap_err().contains("no repeat")); }
    assert!(group_call_can_follow(Some(&GroupCallStatus::NotCalled { cause: String::new() })).is_err());
    group_call_can_follow(Some(&GroupCallStatus::NotCalled { cause: "actual access denied before native call".into() })).unwrap();
}

#[test]
fn group_private_wire_is_closed_required_nullable_and_does_not_decode_as_native_success() {
    let reference = EvidenceRef { path: "operation/input.json".into(), digest: "a".repeat(64) };
    let target = TargetState { digest: "b".repeat(64), metadata: FileIdentity { volume: 1, index: 4, size: 3,
        attributes: 32, creation: 8, write: 9, security_descriptor: synthetic_group_sd(18) } };
    let call = GroupCallIntentV1 { schema: 1, kind: GroupFrameKind::GroupCallIntent, resolution_intent: reference.clone(),
        ordinal: 1, previous_not_called: None, pre_call: GroupObject { target, native_id: ObjectId { volume: 1, file: [2; 16] } } };
    let value = serde_json::to_value(&call).unwrap();
    assert!(value.get("previousNotCalled").unwrap().is_null());
    for field in ["kind", "resolutionIntent", "ordinal", "previousNotCalled", "preCall"] {
        let mut missing = value.clone(); missing.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<GroupCallIntentV1>(missing).is_err(), "{field}");
    }
    let mut unknown = value.clone(); unknown["consent"] = true.into();
    assert!(serde_json::from_value::<GroupCallIntentV1>(unknown).is_err());
    let mut unknown_kind = value; unknown_kind["kind"] = "unrecognized".into();
    assert!(serde_json::from_value::<GroupCallIntentV1>(unknown_kind).is_err());
    assert!(decode::<StepOutcome>(&json(&call).unwrap()).is_err());
    for status in [GroupCallStatus::NotCalled { cause: "actual pre-call denial".into() }, GroupCallStatus::Returned { win_error: 5 }] {
        let result = GroupCallResultV1 { schema: 1, kind: GroupFrameKind::GroupCallResult, call_intent: reference.clone(), outcome: status };
        let mut value = serde_json::to_value(&result).unwrap(); value["outcome"]["unknown"] = true.into();
        assert!(serde_json::from_value::<GroupCallResultV1>(value).is_err());
    }
    let real_failure_shape = serde_json::json!({"phase":"metadata-preservation", "cause":"retained cause", "replace_result":true,
        "recovery":{"target":["synthetic", "Missing"], "staged":null, "original_backup":null, "displaced_backup":null}});
    let actual: ActualFailure = serde_json::from_value(real_failure_shape.clone()).unwrap();
    assert_eq!(actual.replace_result, Some(true));
    assert!(known_vendor_group_failure(&actual));
    for result in [serde_json::Value::Null, false.into()] {
        let mut wrong = real_failure_shape.clone(); wrong["replace_result"] = result;
        assert!(!known_vendor_group_failure(&serde_json::from_value::<ActualFailure>(wrong).unwrap()));
    }
    let mut wrong = real_failure_shape.clone(); wrong["phase"] = "readback".into();
    assert!(!known_vendor_group_failure(&serde_json::from_value::<ActualFailure>(wrong).unwrap()));
    let mut missing = real_failure_shape; missing.as_object_mut().unwrap().remove("replace_result");
    assert!(serde_json::from_value::<ActualFailure>(missing).is_err());
}

fn vendor_group_failure(name: &str) -> Fixture {
    let f = fixture(name);
    native::initialize_token_group_fixture(&f.desktop.parent().unwrap().join("resources/app.asar")).unwrap();
    f.upgrade().unwrap();
    let (_, prior_digest) = f.current();
    replace_with_vendor_update(&f);
    native::TEST_GROUP_CALLS.with(|v| v.set(0));
    TEST_GROUP_STOP.with(|v| v.set(None));
    archive_install::TEST_WRONG_GROUP_STAGE.with(|v| v.set(true));
    let digest = hash(&f.host.read_snapshot().unwrap());
    let mut window = Window;
    let error = prepare_vendor_update(&prior_digest, f.bound(), None,
        VendorRuntimeInput::ReuseReceivedRuntime { source: &f.host, source_sha256: &digest }, None,
        &AtomicBool::new(false), &mut window).unwrap().execute(None, &AtomicBool::new(false)).err()
        .expect("wrong-group fixture must return its actual strict metadata failure");
    assert!(error.contains("metadata-preservation"), "actual OS fixture did not produce the admitted failure: {error}");
    let authority = Authority::open(&f.bound(), false, true).unwrap();
    let op = authority.current.active_operation.as_ref().unwrap();
    let vendor = receive_vendor_intent(&authority.slot, &op.intent).unwrap();
    let input = receive_group_failure(&authority.slot, &op.intent, &vendor).unwrap();
    assert_ne!(input.step.source.metadata.index, input.postimage.metadata.index);
    assert_ne!(input.step.source.metadata.size, input.postimage.metadata.size);
    assert_eq!(object_state(&f.archive()), input.postimage);
    drop(authority);
    assert!(matches!(observe_apply_current(&f.bound()).unwrap(), ApplyCurrentObservation::VendorPending(_)));
    f
}

#[test]
#[ignore = "explicit owned canonical fixture, genuine context and new pristine archive; real ReplaceFileW and group-only API"]
fn vendor_group_recovery_settles_real_failed_postimage_and_preserves_old_failure() {
    let f = vendor_group_failure("vendor-group-settle");
    let archive_calls = TEST_NATIVE_CALLS.with(|v| v.get());
    let before = f.archive();
    let authority = Authority::open(&f.bound(), false, true).unwrap();
    let op = authority.current.active_operation.as_ref().unwrap().clone();
    let dir = operation_dir(&authority.slot, &op.intent).unwrap();
    let failure = read_private(&dir.join("apply-v2-failure.json")).unwrap();
    drop(authority);
    assert!(f.recover().unwrap().message.contains("RecoverySettled"));
    assert_eq!(native::TEST_GROUP_CALLS.with(|v| v.get()), 1);
    assert_eq!(TEST_NATIVE_CALLS.with(|v| v.get()), archive_calls);
    let after = f.archive();
    assert_eq!(before.bytes, after.bytes); assert_eq!(before.identity.index, after.identity.index); assert_eq!(before.identity.size, after.identity.size);
    let authority = Authority::open(&f.bound(), false, false).unwrap();
    assert_eq!(authority.current.mode, Mode::SettledApplied);
    assert_eq!(authority.current.binding.archive_metadata, after.identity);
    assert_eq!(authority.current.binding.archive_digest, after.digest);
    assert_eq!(read_private(&dir.join("apply-v2-failure.json")).unwrap(), failure);
    assert!(optional_reference(&authority.slot, &dir.join("apply-v2-outcome.json")).unwrap().is_none());
    let proof = optional_reference(&authority.slot, &dir.join("group-metadata-resolution.json")).unwrap().unwrap();
    assert!(receive_step(&authority.slot, &proof, &op.id, "apply-v2").is_err(), "old success-only receiver must fail closed");
    let result: VendorGroupMetadataResolutionV1 = decode(&reference(&authority.slot, &proof).unwrap()).unwrap();
    assert!(matches!(result.proof, GroupResolutionProof::ReturnedAndVerified { .. }));
    assert_eq!(result.applied.post, after.identity);
    assert_eq!(result.applied.original_backup_identity, read_path(&result.applied.original_backup, READ).unwrap().identity);
    assert_eq!(result.applied.displaced_identity, read_path(&result.applied.displaced_backup, READ).unwrap().identity);
    assert!(receive_vendor_apply(&authority.slot, &result.failure, &op.intent, &receive_vendor_intent(&authority.slot, &op.intent).unwrap()).is_err());
}

#[test]
#[ignore = "explicit owned canonical fixture and genuine context; actual failed replacement, no group replay"]
fn vendor_group_unknown_intent_holds_without_native_or_archive_replay() {
    let f = vendor_group_failure("vendor-group-unknown");
    TEST_GROUP_STOP.with(|v| v.set(Some("after-intent")));
    assert!(f.recover().unwrap_err().contains("after-intent"));
    let calls = TEST_NATIVE_CALLS.with(|v| v.get());
    assert!(f.recover().unwrap_err().contains("Unknown"));
    assert_eq!(native::TEST_GROUP_CALLS.with(|v| v.get()), 0);
    assert_eq!(TEST_NATIVE_CALLS.with(|v| v.get()), calls);
    assert_eq!(f.current().0.mode, Mode::Pending);
}

#[test]
#[ignore = "explicit owned canonical fixture and genuine context; actual group call, result/capture/publication interruption"]
fn vendor_group_acquired_result_and_observed_convergence_never_repeat_call() {
    for stage in ["after-native-before-result", "after-result", "after-resolution", "before-publish", "after-publish"] {
        let f = vendor_group_failure(&format!("vendor-group-{stage}"));
        let calls = TEST_NATIVE_CALLS.with(|v| v.get());
        TEST_GROUP_STOP.with(|v| v.set(Some(stage)));
        let error = f.recover().unwrap_err();
        assert!(error.contains(stage));
        assert_eq!(native::TEST_GROUP_CALLS.with(|v| v.get()), 1);
        if stage != "after-publish" { f.recover().unwrap(); }
        assert_eq!(native::TEST_GROUP_CALLS.with(|v| v.get()), 1);
        assert_eq!(TEST_NATIVE_CALLS.with(|v| v.get()), calls);
        assert_eq!(f.current().0.mode, Mode::SettledApplied);
        if matches!(stage, "after-native-before-result" | "after-result") {
            let authority = Authority::open(&f.bound(), false, false).unwrap();
            let settlement: Settlement = decode(&reference(&authority.slot, &authority.current.settled.as_ref().unwrap().evidence).unwrap()).unwrap();
            let Settlement::VendorUpdate(outcome) = settlement else { panic!("vendor settlement required") };
            let resolved: VendorGroupMetadataResolutionV1 = decode(&reference(&authority.slot, &outcome.step).unwrap()).unwrap();
            assert!(matches!(resolved.proof, GroupResolutionProof::ObservedDesired { .. }));
            assert_eq!(resolved.attempts.len(), 1);
            if stage == "after-native-before-result" { assert!(resolved.attempts[0].result.is_none()); }
        }
    }
}

#[test]
#[ignore = "explicit owned canonical fixture and genuine context; positive NotCalled then distinct later Recover"]
fn vendor_group_not_called_admits_only_a_later_distinct_attempt() {
    let f = vendor_group_failure("vendor-group-not-called");
    let calls = TEST_NATIVE_CALLS.with(|v| v.get());
    TEST_GROUP_STOP.with(|v| v.set(Some("before-call")));
    assert!(f.recover().unwrap_err().contains("NotCalled"));
    assert_eq!(native::TEST_GROUP_CALLS.with(|v| v.get()), 0);
    f.recover().unwrap();
    assert_eq!(native::TEST_GROUP_CALLS.with(|v| v.get()), 1);
    assert_eq!(TEST_NATIVE_CALLS.with(|v| v.get()), calls);
    let authority = Authority::open(&f.bound(), false, false).unwrap();
    let settlement: Settlement = decode(&reference(&authority.slot, &authority.current.settled.as_ref().unwrap().evidence).unwrap()).unwrap();
    let Settlement::VendorUpdate(outcome) = settlement else { panic!("vendor settlement required") };
    let resolved: VendorGroupMetadataResolutionV1 = decode(&reference(&authority.slot, &outcome.step).unwrap()).unwrap();
    assert_eq!(resolved.attempts.len(), 2);
    let second: GroupCallIntentV1 = decode(&reference(&authority.slot, &resolved.attempts[1].intent).unwrap()).unwrap();
    assert_eq!(second.previous_not_called, resolved.attempts[0].result);
}

#[test]
#[ignore = "explicit owned canonical fixture and genuine context; inject persistence failure after real native success"]
fn vendor_group_persistence_failure_retains_acquired_return_and_can_only_observe() {
    for stage in ["save:group-call-1-result.json", "save:group-call-1-readback.json", "save:group-metadata-resolution.json"] {
        let f = vendor_group_failure(&format!("vendor-group-persistence-{}", stage.replace(':', "-")));
        let calls = TEST_NATIVE_CALLS.with(|v| v.get());
        TEST_GROUP_STOP.with(|v| v.set(Some(stage)));
        let error = f.recover().unwrap_err();
        assert!(error.contains(stage));
        if stage.ends_with("-result.json") || stage.ends_with("-readback.json") { assert!(error.contains("win_error: 0"), "acquired native status must survive: {error}"); }
        assert_eq!(f.current().0.mode, Mode::Pending);
        assert_eq!(native::TEST_GROUP_CALLS.with(|v| v.get()), 1);
        f.recover().unwrap();
        assert_eq!(native::TEST_GROUP_CALLS.with(|v| v.get()), 1);
        assert_eq!(TEST_NATIVE_CALLS.with(|v| v.get()), calls);
    }
}

#[test]
#[ignore = "explicit owned canonical fixture and genuine context; malformed private fixture evidence never native authority"]
fn vendor_group_corrupt_terminal_and_lineage_holes_hold_without_replay() {
    for name in ["group-call-1-result.json", "group-call-3-intent.json", "group-call-01-result.json"] {
        let f = vendor_group_failure("vendor-group-corrupt");
        TEST_GROUP_STOP.with(|v| v.set(Some("after-intent")));
        f.recover().unwrap_err();
        let authority = Authority::open(&f.bound(), false, true).unwrap();
        let op = authority.current.active_operation.as_ref().unwrap();
        let dir = operation_dir(&authority.slot, &op.intent).unwrap();
        // Deliberately malformed data only, never a forged native terminal.
        write_private(&dir.join(name), b"{").unwrap();
        drop(authority);
        let calls = TEST_NATIVE_CALLS.with(|v| v.get());
        assert!(f.recover().is_err());
        assert_eq!(f.current().0.mode, Mode::Pending);
        assert_eq!(native::TEST_GROUP_CALLS.with(|v| v.get()), 0);
        assert_eq!(TEST_NATIVE_CALLS.with(|v| v.get()), calls);
    }
}

#[test]
#[ignore = "explicit owned canonical fixture and genuine context; production Apply prerequisite receiver only, no package/source or effects"]
fn vendor_pending_current_is_typed_and_rejects_replaced_apply_anchor() {
    let f = vendor_group_failure("vendor-apply-prerequisite");
    let anchor = f.bound().native_executable_id();
    let calls = TEST_NATIVE_CALLS.with(|v| v.get());
    // WSL Apply observes Current during Desktop discovery before inspecting
    // package assets or receiving vendor recovery authority.
    let observed = observe_apply_current(&f.bound()).unwrap();
    let ApplyCurrentObservation::VendorPending(prerequisite) = &observed else {
        panic!("typed vendor prerequisite required");
    };
    let (pending, digest) = f.current();
    assert_eq!(prerequisite.slot_id, pending.slot_id);
    assert_eq!(prerequisite.operation_id, pending.active_operation.unwrap().id);
    assert_eq!(hex::encode(prerequisite.current_sha256), digest);
    assert!(super::super::strict_current_expectation(observed).is_err());

    // Preserve the actual old object so the replacement cannot reuse its ID.
    let executable = NativeFsPath::from_path(&f.desktop).unwrap();
    let bytes = fs::read(executable.as_path()).unwrap();
    let retained = f.root.join("previous-executable");
    absent(&retained).unwrap();
    fs::rename(executable.as_path(), NativeFsPath::from_path(&retained).unwrap().as_path()).unwrap();
    write_private(&f.desktop, &bytes).unwrap();
    let changed = f.bound();
    assert_ne!(changed.native_executable_id(), anchor);
    let error = observe_apply_current(&changed).unwrap_err();
    assert!(error.contains("selected VendorPending target changed"), "{error}");
    assert_eq!(f.current().1, digest);
    assert_eq!(native::TEST_GROUP_CALLS.with(|v| v.get()), 0);
    assert_eq!(TEST_NATIVE_CALLS.with(|v| v.get()), calls);
}

#[test]
#[ignore = "explicit owned canonical fixture and genuine context; actual staged/backup/content drift, zero recovery calls"]
fn vendor_group_actual_drift_holds_before_group_call() {
    for which in ["target", "stage", "backup"] {
        let f = vendor_group_failure(&format!("vendor-group-drift-{which}"));
        let authority = Authority::open(&f.bound(), false, true).unwrap();
        let op = authority.current.active_operation.as_ref().unwrap();
        let vendor = receive_vendor_intent(&authority.slot, &op.intent).unwrap();
        let path = match which {
            "target" => f.desktop.parent().unwrap().join("resources/app.asar"),
            "stage" => vendor.apply_layout.staged,
            "backup" => vendor.apply_layout.original_backup,
            _ => unreachable!(),
        };
        drop(authority);
        if which == "stage" { write_private(&path, b"occupied synthetic stage").unwrap(); }
        else { fs::write(NativeFsPath::from_path(&path).unwrap().as_path(), b"changed synthetic bytes").unwrap(); }
        let calls = TEST_NATIVE_CALLS.with(|v| v.get());
        assert!(f.recover().is_err());
        assert_eq!(native::TEST_GROUP_CALLS.with(|v| v.get()), 0);
        assert_eq!(TEST_NATIVE_CALLS.with(|v| v.get()), calls);
    }
}

#[test]
fn vendor_runtime_choice_never_defaults_to_a_new_package() {
    #[derive(Deserialize)]
    struct LegacyChoice {
        #[serde(default)]
        runtime_input: VendorRuntimeRecord,
    }
    let legacy: LegacyChoice = serde_json::from_str("{}").unwrap();
    assert!(legacy.runtime_input.is_reuse());
    assert!(serde_json::from_str::<VendorRuntimeRecord>(r#"{"kind":"qualifiedPackage"}"#).is_err());
}

struct Fixture {
    root: PathBuf,
    desktop: PathBuf,
    original: Vec<u8>,
    host: CheckedPath,
    assets: PackageAssets,
}
impl Fixture {
    fn bound(&self) -> BoundInstallation {
        received_fixture_bound(&self.desktop).unwrap()
    }
    fn current(&self) -> (Current, String) {
        let authority = Authority::open(&self.bound(), false, true).unwrap();
        (authority.current.clone(), authority.digest.clone())
    }
    fn upgrade(&self) -> Result<()> {
        upgrade_runtime(
            self.bound(),
            &self.host,
            &hash(&self.host.read_snapshot().unwrap()),
            &self.assets,
            None,
            &mut Window,
        )
    }
    fn legacy_apply(&self) {
        let review = self.root.join("review");
        stage_review(&self.bound(), &review, "Fixture").unwrap();
        let bound = self.bound();
        let received = receive_review(&bound, &review, "Fixture").unwrap();
        prepare_apply(bound, received, None, &mut Window)
            .unwrap()
            .execute()
            .unwrap();
    }
    fn archive(&self) -> SourceSnapshot {
        read_path(&self.bound().archive.path, READ | DELETE).unwrap()
    }
    fn recover(&self) -> Result<RecoveryCompletion> {
        let (current, expected) = self.current();
        let id = &current.active_operation.as_ref().unwrap().id;
        super::super::recover(self.bound(), id, &expected, None, &mut Window)
    }
    fn rollback(&self) -> Result<()> {
        rollback_runtime(self.bound(), &self.current().1, None, &mut Window)
    }
}

fn replace_with_vendor_update(f: &Fixture) -> Vec<u8> {
    let input = PathBuf::from(std::env::var_os("AG_VENDOR_UPDATE_ARCHIVE_FIXTURE")
        .expect("explicit received new pristine archive fixture"));
    let bytes = CheckedPath::open(&input, PathKind::File, PathPurpose::Source).unwrap().read_snapshot().unwrap();
    assert_eq!(desktop_hook::inspect_archive(&bytes).unwrap().hook_status, desktop_hook::HookStatus::Prepared);
    fs::write(NativeFsPath::from_path(&f.desktop).unwrap().as_path(), b"MZ synthetic updated producer; never executed").unwrap();
    let archive = f.desktop.parent().unwrap().join("resources/app.asar");
    fs::write(NativeFsPath::from_path(&archive).unwrap().as_path(), &bytes).unwrap();
    bytes
}

#[test]
fn superseded_current_requires_strict_schema_three_and_explicit_nulls() {
    let id = "a".repeat(32);
    let bytes = [1u8; 16];
    let object = serde_json::json!({"volume":1,"file":bytes});
    let target = TargetState { digest: hash(b"observed archive"), metadata: FileIdentity {
        volume: 1, index: 1, size: 16, attributes: 32, creation: 3, write: 4,
        security_descriptor: synthetic_group_sd(17),
    }};
    let mut wire = serde_json::json!({
        "schema":3, "slotId":id, "revision":4, "locator":[1], "mode":"Superseded",
        "binding":{"parent":object, "root":object, "resources":object, "executable":object,
            "archive":object, "executableDigest":hash(b"observed exe"),
            "archiveDigest":target.digest, "archiveMetadata":target.metadata},
        "activeOperation":null, "runtimeDeployment":null,
        "settled":{"target":target, "applied":null, "evidence":{"path":"supersession.json","digest":hash(b"receipt")}},
    });
    let receive_shape = |wire: &serde_json::Value| -> Result<Current> {
        let current = decode(&json(wire)?)?;
        current_shape(&current, &id)?;
        Ok(current)
    };
    assert!(receive_shape(&wire).unwrap().require_operation_authority().is_err());
    for field in ["activeOperation", "runtimeDeployment", "settled"] {
        let mut missing = wire.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(receive_shape(&missing).is_err(), "{field}");
    }
    let mut missing = wire.clone();
    missing["settled"].as_object_mut().unwrap().remove("applied");
    assert!(receive_shape(&missing).is_err());
    let mut pending = wire.clone();
    pending["activeOperation"] = serde_json::json!({"id":id,"kind":"VendorUpdate",
        "intent":{"path":"intent.json","digest":hash(b"intent")},"priorCurrentDigest":hash(b"prior")});
    assert!(receive_shape(&pending).is_err());
    wire["runtimeDeployment"] = serde_json::json!({});
    assert!(receive_shape(&wire).is_err());
    wire.as_object_mut().unwrap().remove("runtimeDeployment");
    wire["schema"] = 2.into();
    assert!(receive_shape(&wire).is_err());

    let evidence = |path: &str| serde_json::json!({"path":path,"digest":hash(path.as_bytes())});
    let mut receipt = serde_json::json!({"kind":"Supersession","value":{
        "schema":1,"slotId":id,"pendingCurrent":evidence("current.previous.3.json"),
        "operationId":"b".repeat(32),"intent":evidence("intent.json"),
        "historicalSuccess":evidence("outcome.json"),"observedBinding":wire["binding"],
    }});
    assert!(matches!(decode::<Settlement>(&json(&receipt).unwrap()).unwrap(), Settlement::Supersession(_)));
    for field in ["pendingCurrent", "operationId", "intent", "historicalSuccess", "observedBinding"] {
        let mut missing = receipt.clone();
        missing["value"].as_object_mut().unwrap().remove(field);
        assert!(decode::<Settlement>(&json(&missing).unwrap()).is_err(), "{field}");
    }
    receipt["value"]["packageVerified"] = true.into();
    assert!(decode::<Settlement>(&json(&receipt).unwrap()).is_err());
}

fn inert_desktop(root: &Path, archive: &[u8]) -> BoundInstallation {
    create_private_dir(root).unwrap();
    create_private_dir(&root.join("resources")).unwrap();
    let exe = root.join("Antigravity.exe");
    write_private(&exe, b"inert fixture, no executable image").unwrap();
    write_private(&root.join("resources/app.asar"), archive).unwrap();
    BoundInstallation::open(&exe).unwrap()
}

fn fixture_target(binding: &Binding) -> TargetState {
    TargetState { digest: binding.archive_digest.clone(), metadata: binding.archive_metadata.clone() }
}

fn supersession_fixture_file(slot: &Path, relative: &str, bytes: &[u8]) -> EvidenceRef {
    write_private(&slot.join(relative), bytes).unwrap();
    EvidenceRef { path: relative.into(), digest: hash(bytes) }
}

fn inert_vendor_archive(version: &str) -> Vec<u8> {
    // The validator requires this member syntax and package identity string.
    // The member is an inert string fixture in a package with no entry script.
    let script = br#"function neverCalled() {
            spawnArgs = (0, wsl_1.wslShellArgs)(wsl.distro, `ANTIGRAVITY_VSCODE_HOST=1 exec "${wsl.binaryPath}" "$@"`, args);
}"#;
    let package = format!(r#"{{"name":"antigravity","version":{},"main":"dist/main.js"}}"#,
        serde_json::to_string(version).unwrap());
    let member = |bytes: &[u8], offset: usize| serde_json::json!({
        "size": bytes.len(), "offset": offset.to_string(), "integrity": {
            "algorithm":"SHA256","hash":hash(bytes),"blockSize":bytes.len(),"blocks":[hash(bytes)],
        },
    });
    let header = serde_json::to_vec(&serde_json::json!({"files":{
        "package.json": member(package.as_bytes(), 0),
        "dist":{"files":{"languageServer.js":member(script, package.len())}},
    }})).unwrap();
    let length = u32::try_from(header.len()).unwrap();
    let aligned = length.next_multiple_of(4);
    let mut archive = Vec::new();
    for length in [4, aligned + 8, aligned + 4, length] {
        archive.extend_from_slice(&length.to_le_bytes());
    }
    archive.extend_from_slice(&header);
    archive.resize(16 + aligned as usize, 0);
    archive.extend_from_slice(package.as_bytes());
    archive.extend_from_slice(script);
    archive
}

fn supersession_fixture_history(root: &Path, slot: &Path, slot_id: String, selected: &BoundInstallation,
    observed: Binding) -> (Supersession, Binding, CheckedPath) {
    create_private_dir(&slot.join("operation")).unwrap();
    let put = |path: &str, bytes: &[u8]| supersession_fixture_file(slot, path, bytes);
    let host_path = slot.join("fixture-host.exe");
    put("fixture-host.exe", b"inert fixture host, no executable image");
    put("runtime-gate", b"inert fixture gate");
    let host = CheckedPath::open(&host_path, PathKind::File, PathPurpose::Executable).unwrap();
    let gate = CheckedPath::open(&slot.join("runtime-gate"), PathKind::File, PathPurpose::Review).unwrap();
    let pristine_bytes = inert_vendor_archive("synthetic");
    // Use the same in-memory validator as the history receiver, only on the
    // miniature archive above. Its output lives solely in the evidence store.
    let host_name = host_path.to_str().unwrap();
    let prepared = desktop_hook::prepare_gui_archive(&pristine_bytes, host_name).unwrap();
    let member_sha256 = desktop_hook::gui_member_digest(&prepared.bytes, host_name).unwrap();
    let pristine = put("operation/pristine.bin", &pristine_bytes);
    let candidate = put("operation/candidate.bin", &prepared.bytes);
    let pristine_file = CheckedPath::open(&slot.join(&pristine.path), PathKind::File, PathPurpose::Review).unwrap();
    let candidate_file = CheckedPath::open(&slot.join(&candidate.path), PathKind::File, PathPurpose::Review).unwrap();
    let mut deployment = RuntimeDeployment { version: 1,
        gate: GateBinding { name: "runtime-gate".into(), native_id: gate.native_id() },
        host: HostBinding { path: host_path, native_id: host.native_id(), sha256: hash(&host.read_snapshot().unwrap()) },
        hook: HookBinding { revision: "wsl-gui-v2".into(), member_sha256 },
        receipt: EvidenceRef { path: String::new(), digest: String::new() }, gateway_rules: None };
    let deployment_bytes = json(&deployment.receipt()).unwrap();
    deployment.receipt = put("prior-deployment.json", &deployment_bytes);

    let prior = inert_desktop(&root.join("PriorBinding"), b"inert predecessor state").binding().unwrap();
    let vendor = inert_desktop(&root.join("VendorBinding"), b"inert historical vendor state").binding().unwrap();
    let source = TargetState { digest: pristine.digest.clone(), metadata: identity(&pristine_file.file).unwrap() };
    let target = TargetState { digest: candidate.digest.clone(), metadata: identity(&candidate_file.file).unwrap() };
    let new_binding = Binding { archive: pristine_file.native_id(), archive_digest: source.digest.clone(),
        archive_metadata: source.metadata.clone(), ..vendor };
    let historical = Binding { archive: candidate_file.native_id(), archive_digest: target.digest.clone(),
        archive_metadata: target.metadata.clone(), ..new_binding.clone() };
    let workspace = CheckedPath::open(root, PathKind::Directory, PathPurpose::Review).unwrap();
    let layout = LayoutBinding { workspace: workspace.path.clone(), workspace_id: workspace.native_id(),
        staged: root.join("inert-stage"), original_backup: root.join("inert-original"),
        displaced_backup: root.join("inert-displaced") };
    let prior_preimage = put("prior-preimage.bin", b"inert predecessor state");
    let applied = |source: &TargetState, target: &TargetState| archive_install::AppliedArchive {
        record_version: 1, target: selected.archive.path.clone(), original: source.metadata.clone(),
        pre_digest: source.digest.clone(), post: target.metadata.clone(), post_digest: target.digest.clone(),
        original_backup: layout.original_backup.clone(), original_backup_identity: source.metadata.clone(),
        displaced_backup: layout.displaced_backup.clone(), displaced_identity: source.metadata.clone(),
    };
    let prior_target = fixture_target(&prior);
    let prior_applied = applied(&prior_target, &prior_target);
    let prior_operation = unique_id().unwrap();
    let prior_intent = Intent { schema: 2, slot_id: slot_id.clone(), operation_id: prior_operation.clone(),
        kind: OperationKind::Apply, expected_current_digest: prior_preimage.digest.clone(),
        prior_current: prior_preimage.clone(), binding: prior.clone(), layout: layout.clone(),
        preimage: prior_preimage, candidate: None, review_manifest: None, review_manifest_digest: None,
        prior_applied: None, legacy: None, explicit_rollback: None };
    let prior_intent = put("prior-intent.json", &json(&prior_intent).unwrap());
    // These are synthetic test input frames, not evidence of a native call.
    let prior_outcome = Settlement::Outcome(Outcome { schema: 2, slot_id: slot_id.clone(),
        operation_id: prior_operation, intent: prior_intent, native_call: NativeCall::ReturnedSuccess,
        target: prior_target.clone(), applied: Some(prior_applied.clone()), layout: layout.clone(),
        explicit_revert: None });
    let prior_outcome = put("prior-outcome.json", &json(&prior_outcome).unwrap());
    let mut pending = Current { schema: 3, slot_id: slot_id.clone(), revision: 1,
        locator: selected.root.locator.clone(), binding: prior, mode: Mode::SettledApplied,
        active_operation: None, settled: Some(Settled { target: prior_target, applied: Some(prior_applied), evidence: prior_outcome }),
        runtime_deployment: DeploymentField::Present(Some(deployment.clone())), clean_predecessors_sha256: None };
    let prior_current = put("current.previous.1.json", &json(&pending).unwrap());
    deployment.receipt = put("operation/vendor-runtime-deployment.json", &deployment_bytes);
    let operation_id = unique_id().unwrap();
    let vendor_intent = VendorUpdateIntent { schema: 3, slot_id: slot_id.clone(), operation_id: operation_id.clone(),
        expected_current_digest: prior_current.digest.clone(), prior_current: prior_current.clone(),
        new_binding: new_binding.clone(), pristine: pristine.clone(), candidate, apply_layout: layout.clone(),
        deployment, runtime_input: VendorRuntimeRecord::ReuseReceivedRuntime };
    let intent = put("operation/vendor-intent.json", &json(&vendor_intent).unwrap());
    let apply = applied(&source, &target);
    let step_intent = StepIntent { schema: 3, operation_id: operation_id.clone(), step: "apply-v2".into(),
        source: source.clone(), source_native_id: new_binding.archive, preimage: pristine, layout, reverted: None };
    let step_intent = put("operation/apply-v2-intent.json", &json(&step_intent).unwrap());
    let step = StepOutcome { schema: 3, step: "apply-v2".into(), intent: step_intent,
        native_call: NativeCall::ReturnedSuccess, target, native_id: historical.archive.clone(), applied: Some(apply) };
    let step = put("operation/apply-v2-outcome.json", &json(&step).unwrap());
    let outcome = Settlement::VendorUpdate(VendorUpdateOutcome { slot_id: slot_id.clone(),
        operation_id: operation_id.clone(), intent: intent.clone(), step,
        retirement_steps: Vec::new(), retirement_final_checks: Vec::new() });
    let historical_success = put("operation/outcome.json", &json(&outcome).unwrap());
    pending.mode = Mode::Pending;
    pending.revision = 2;
    pending.active_operation = Some(Operation { id: operation_id.clone(), kind: OperationKind::VendorUpdate,
        intent: intent.clone(), prior_current_digest: prior_current.digest });
    pending.settled = None;
    let pending_current = put("current.json", &json(&pending).unwrap());
    (Supersession { schema: 1, slot_id, pending_current, operation_id, intent, historical_success,
        observed_binding: observed }, historical, host)
}

#[test]
#[ignore = "requires an explicitly selected private fixture parent with qualified native ancestry"]
fn superseded_vendor_history_denies_selected_effects_and_preserves_neighbor() {
    struct RestoreTestBase(Option<PathBuf>);
    impl Drop for RestoreTestBase {
        fn drop(&mut self) { TEST_BASE.with(|value| value.replace(self.0.take())); }
    }
    let parent = PathBuf::from(std::env::var_os("AG_SUPERSESSION_FIXTURE_PARENT")
        .expect("explicit private supersession fixture parent"));
    let parent = CheckedPath::open(&parent, PathKind::Directory, PathPurpose::Review).unwrap();
    private(&parent.file).unwrap();
    for path in &parent._ancestors { ancestor_integrity(path).unwrap(); }
    let root = parent.path.join(format!("supersession-reader-{}", unique_id().unwrap()));
    let state = root.join("state");
    let product = state.join(user_state_location::WINDOWS_STATE_LEAF);
    let namespace = product.join(INSTALLATIONS_NAMESPACE);
    let slot_id = unique_id().unwrap();
    let slot_path = namespace.join(&slot_id);
    let neighbor_id = unique_id().unwrap();
    let neighbor_slot = namespace.join(&neighbor_id);
    for path in [&root, &state, &product, &namespace, &slot_path, &neighbor_slot] { create_private_dir(path).unwrap(); }
    let _base = RestoreTestBase(TEST_BASE.with(|value| value.replace(Some(state))));

    let observed_bytes = b"inert observed archive stand-in";
    let neighbor_root = root.join("Neighbor");
    let selected = inert_desktop(&root.join("Selected"), observed_bytes);
    let neighbor = inert_desktop(&neighbor_root, b"inert independent archive stand-in");
    let observed = selected.binding().unwrap();
    let neighbor_binding = neighbor.binding().unwrap();
    let neighbor_target = fixture_target(&neighbor_binding);
    let enroll = Settlement::Enrollment(neighbor_target.clone());
    let neighbor_current = Current { schema: 2, slot_id: neighbor_id, revision: 1,
        locator: neighbor.root.locator.clone(), binding: neighbor_binding, mode: Mode::SettledUnchanged,
        active_operation: None, settled: Some(Settled { target: neighbor_target, applied: None,
            evidence: supersession_fixture_file(&neighbor_slot, "enrollment.json", &json(&enroll).unwrap()) }),
        runtime_deployment: DeploymentField::Absent, clean_predecessors_sha256: None };
    let neighbor_before = supersession_fixture_file(&neighbor_slot, "current.json", &json(&neighbor_current).unwrap()).digest;

    let (receipt, historical, host) = supersession_fixture_history(&root, &slot_path, slot_id, &selected, observed.clone());
    let source_sha256 = hash(&host.read_snapshot().unwrap());
    let current_path = NativeFsPath::from_path(&slot_path.join("current.json")).unwrap();
    let historical_path = slot_path.join(&receipt.historical_success.path);
    let before = fs::read(current_path.as_path()).unwrap();
    let historical_before = read_private(&historical_path).unwrap();
    let slot = CheckedPath::open(&slot_path, PathKind::Directory, PathPurpose::Review).unwrap();
    let native_calls = TEST_NATIVE_CALLS.with(|calls| calls.get());
    let companion_path = slot.path.join(SUPERSESSION_COMPANION);
    let decode_sha = |sha: &str| -> [u8; 32] { hex::decode(sha).unwrap().try_into().unwrap() };
    let confirmed = VendorSupersessionConfirmation { pending: VendorPendingObservation {
        slot_id: receipt.slot_id.clone(), operation_id: receipt.operation_id.clone(),
        current_sha256: decode_sha(&receipt.pending_current.digest) },
        historical_success_sha256: decode_sha(&receipt.historical_success.digest),
        observed_binding_sha256: decode_sha(&hash(&json(&observed).unwrap())) };
    assert_eq!(receive_current(&slot).unwrap().0.mode, Mode::Pending);
    let mut wrong = confirmed.clone();
    wrong.pending.current_sha256 = [0; 32];
    let ready = AtomicBool::new(false);
    assert!(record_vendor_supersession(&selected, &wrong, &ready, || Ok(())).unwrap_err().to_string().contains("Pending confirmation changed"));
    let mut wrong = confirmed.clone();
    wrong.observed_binding_sha256 = [0; 32];
    assert!(record_vendor_supersession(&selected, &wrong, &ready, || Ok(())).unwrap_err().to_string().contains("observed binding confirmation differs"));
    assert!(record_vendor_supersession(&selected, &confirmed, &AtomicBool::new(true), || Ok(())).unwrap_err().to_string().contains("cancelled"));
    assert!(receive_companion_file(&slot).unwrap().is_none());

    let raw = receive_raw_current(&slot).unwrap();
    let mut unchanged = SupersessionCompanion { pending_revision: raw.current.revision,
        locator: raw.current.locator.clone(), evidence: receipt.clone() };
    unchanged.evidence.observed_binding = historical;
    let unchanged_ref = EvidenceRef { path: SUPERSESSION_COMPANION.into(), digest: hash(&json(&unchanged).unwrap()) };
    assert!(project_companion(&slot, &raw.current, &raw.digest, &unchanged, unchanged_ref)
        .err().unwrap().contains("still match historical success"));
    let mut forged = unchanged;
    // The wrong raw digest is stale. Its member hint must not poison another slot.
    forged.evidence.pending_current.digest = "0".repeat(64);
    forged.evidence.observed_binding = neighbor.binding().unwrap();
    write_private(&companion_path, &json(&forged).unwrap()).unwrap();
    assert!(observe_apply_current(&selected).unwrap_err().contains("companion is unconfirmed"));
    assert!(canonical_installed(selected.root.as_path()).unwrap_err().contains("companion is unconfirmed"));
    assert!(matches!(observe_apply_current(&neighbor).unwrap(), ApplyCurrentObservation::Settled { .. }));
    forged.evidence.pending_current = receipt.pending_current.clone();
    forged.evidence.historical_success.digest = "0".repeat(64);
    let forged_bytes = json(&forged).unwrap();
    fs::write(&companion_path, &forged_bytes).unwrap();
    assert!(observe_apply_current(&selected).unwrap_err().contains("historical outcome reference"));
    assert!(matches!(observe_apply_current(&neighbor).unwrap(), ApplyCurrentObservation::Settled { .. }));
    assert!(canonical_installed(neighbor.root.as_path()).unwrap());
    let disjoint = neighbor_root.join("resources/disjoint.exe");
    write_private(&disjoint, b"MZ disjoint fixture; never executed").unwrap();
    assert!(admit_native_binary(&disjoint, select_inert_binaries, |_| Ok(None)).err().unwrap()
        .contains("cannot exclude an unconfirmed supersession alias"));
    assert!(record_vendor_supersession(&selected, &confirmed, &ready, || Ok(())).unwrap_err().to_string().contains("companion is unconfirmed"));
    assert_eq!(read_private(&companion_path).unwrap(), forged_bytes);

    let known = CheckedPath::open(&state_base().unwrap(), PathKind::Directory, PathPurpose::Review).unwrap();
    let namespace_lease = Lease::acquire(&known, "wsl_namespace_v2").unwrap();
    let slot_lease = Lease::acquire(&slot, "wsl_slot_v2").unwrap();
    let cancelled_stage = OsStr::new("supersession.stage.fixture-cancelled");
    let cancelled = publish_immutable_slot_receipt(&slot, cancelled_stage, OsStr::new(SUPERSESSION_COMPANION),
        b"inert precommit cancellation probe", || Err("precommit cancelled".into())).unwrap_err();
    assert!(cancelled.cause.contains("precommit cancelled"));
    assert!(cancelled.evidence["stageRenameResult"].is_null());
    assert_eq!(cancelled.evidence["disposition"]["stageAbsent"].as_bool(), Some(true));
    assert!(cancelled.live.is_empty());
    absent(&slot.path.join(cancelled_stage)).unwrap();
    let collision_stage = OsStr::new("supersession.stage.fixture-collision");
    let collision = publish_immutable_slot_receipt(&slot, collision_stage, OsStr::new(SUPERSESSION_COMPANION),
        b"inert no-overwrite probe", || Ok(())).unwrap_err();
    assert_eq!(collision.evidence["stageRenameResult"].as_bool(), Some(false), "{collision}");
    assert_eq!(collision.evidence["disposition"]["stageAbsent"].as_bool(), Some(true));
    assert!(collision.live.is_empty());
    absent(&slot.path.join(collision_stage)).unwrap();
    assert_eq!(read_private(&companion_path).unwrap(), forged_bytes);
    drop(slot_lease);
    drop(namespace_lease);
    fs::rename(&companion_path, slot.path.join("stale-companion-fixture.json")).unwrap();

    let renames_before = test_metadata_rename_total();
    let native_slot = NativeFsPath::from_path(&slot.path).unwrap();
    let count_stages = || fs::read_dir(native_slot.as_path()).unwrap().filter(|entry| {
        entry.as_ref().unwrap().file_name().to_string_lossy().starts_with("supersession.stage.")
    }).count();
    let stale_authority = record_vendor_supersession(&selected, &confirmed, &ready, || {
        assert_eq!(count_stages(), 1);
        absent(&companion_path).unwrap();
        Err("synthetic confirmation authority went stale before rename".into())
    }).unwrap_err();
    let VendorSupersessionFailure::Publication(stale_authority) = stale_authority else {
        panic!("expected final confirmation refusal during staging");
    };
    assert_eq!(stale_authority.cause, "synthetic confirmation authority went stale before rename");
    assert!(stale_authority.evidence["stageRenameResult"].is_null());
    assert_eq!(stale_authority.evidence["disposition"]["stageAbsent"].as_bool(), Some(true));
    assert!(stale_authority.live.is_empty());
    absent(&companion_path).unwrap();
    assert_eq!(count_stages(), 0);
    assert_eq!(test_metadata_rename_total(), renames_before);

    fail_metadata_rename_readback_after(1);
    let VendorSupersessionFailure::Publication(failure) = record_vendor_supersession(&selected, &confirmed, &ready, || Ok(())).unwrap_err() else {
        panic!("expected typed receipt publication failure");
    };
    assert_eq!(failure.cause, "synthetic receiving failure after successful native rename");
    assert_eq!(failure.evidence["stageRenameResult"].as_bool(), Some(true));
    let receiving = &failure.evidence["postEffectReceiving"];
    assert_eq!(receiving["result"].as_str(), Some("received"), "{failure:?}");
    assert!(failure.live.is_empty());
    let completed = decode_sha(receiving["receiptSha256"].as_str().unwrap());
    let companion_pin = CheckedPath::open(&companion_path, PathKind::File, PathPurpose::Review).unwrap();
    let received = companion_pin.read_snapshot().unwrap();
    assert_eq!(completed, decode_sha(&hash(&received)));
    assert_eq!(test_metadata_rename_count(&companion_pin.native_id()), 1);
    let renames_after_receiving = test_metadata_rename_total();
    assert_eq!(renames_after_receiving, renames_before + 1);
    assert_eq!(record_vendor_supersession(&selected, &confirmed, &ready, || Ok(())).unwrap(), completed);
    let repeated = CheckedPath::open(&companion_path, PathKind::File, PathPurpose::Review).unwrap();
    assert_eq!(repeated.native_id(), companion_pin.native_id());
    assert_eq!(repeated.read_snapshot().unwrap(), received);
    assert_eq!(test_metadata_rename_count(&companion_pin.native_id()), 1);
    assert_eq!(test_metadata_rename_total(), renames_after_receiving);
    assert_eq!(receive_raw_current(&slot).unwrap().current.mode, Mode::Pending);
    assert_eq!(receive_current(&slot).unwrap().0.mode, Mode::Superseded);
    let denied = |cause: String| cause.contains("canonical slot was superseded");
    assert!(Authority::open(&selected, true, false).err().is_some_and(denied));
    assert!(Authority::open(&selected, false, true).err().is_some_and(denied));
    assert!(observe_apply_current(&selected).err().is_some_and(denied));
    assert!(canonical_installed(selected.root.as_path()).err().is_some_and(denied));
    assert!(admit_legacy_write(selected.resources()).err().is_some_and(denied));
    assert!(match gateway_rules::GatewayHostInput::receive(&selected, &host, &source_sha256) {
        Err(gateway_rules::GatewayRuleError::RecoveryRequired(cause)) => denied(cause),
        _ => false,
    });
    let mut neighbor_authority = Authority::open(&neighbor, false, false).unwrap();
    let mut forbidden_next = neighbor_authority.current.clone();
    forbidden_next.mode = Mode::Superseded;
    assert!(neighbor_authority.publish(forbidden_next).err().is_some_and(denied));
    assert_eq!(receive_current(&neighbor_authority.slot).unwrap().1, neighbor_before);
    drop(neighbor_authority);
    assert!(matches!(observe_apply_current(&neighbor).unwrap(), ApplyCurrentObservation::Settled { .. }));
    assert!(canonical_installed(neighbor.root.as_path()).unwrap());
    assert_eq!(fs::read(current_path.as_path()).unwrap(), before);
    assert_eq!(read_private(&historical_path).unwrap(), historical_before);
    assert_eq!(selected.archive.read_snapshot().unwrap(), observed_bytes);
    assert_eq!(TEST_NATIVE_CALLS.with(|calls| calls.get()), native_calls);

    fn select_inert_binaries(root: &Path) -> Vec<PathBuf> {
        ["disjoint.exe", "protected-alias.exe"].into_iter()
            .map(|name| root.join("resources").join(name)).collect()
    }
    let alias = neighbor_root.join("resources/protected-alias.exe");
    let archive = selected.archive.path.clone();
    drop(selected);
    fs::rename(&archive, &alias).unwrap();
    let received_alias = CheckedPath::open(&alias, PathKind::File, PathPurpose::ReplaceSource).unwrap();
    assert_eq!(received_alias.native_id(), observed.archive);
    drop(received_alias);

    for reverse in [false, true] {
        legacy_guard::TEST_REVERSE_NEXT_SLOT_SCAN.with(|value| value.set(reverse));
        assert!(admit_native_binary(&alias, select_inert_binaries, |_| Ok(None)).err().is_some_and(denied));
        legacy_guard::TEST_REVERSE_NEXT_SLOT_SCAN.with(|value| value.set(reverse));
        let admitted = admit_native_binary(&disjoint, select_inert_binaries, |_| Ok(None)).unwrap();
        admitted.recheck().unwrap();
    }

    // The same captured ASAR identity can be opened under the executable role
    // after a move. Canonical lookup must still find the conflicting slot.
    let moved_root = root.join("MovedMember");
    create_private_dir(&moved_root).unwrap();
    create_private_dir(&moved_root.join("resources")).unwrap();
    let moved_exe = moved_root.join("Antigravity.exe");
    fs::rename(&alias, &moved_exe).unwrap();
    write_private(&moved_root.join("resources/app.asar"), b"inert moved-member archive stand-in").unwrap();
    let moved = BoundInstallation::open(&moved_exe).unwrap();
    assert_eq!(moved.exe.native_id(), observed.archive);
    assert!(observe_apply_current(&moved).unwrap_err().contains("LocatorConflict"));
    assert_eq!(fs::read(current_path.as_path()).unwrap(), before);
    assert_eq!(read_private(&historical_path).unwrap(), historical_before);
    assert_eq!(TEST_NATIVE_CALLS.with(|calls| calls.get()), native_calls);

    // A new pristine tree at the same locator is eligible only for checked
    // enrollment. Keep the old slot and the already-moved protected member.
    let selected_root = root.join("Selected");
    fs::rename(&selected_root, root.join("DisplacedSelected")).unwrap();
    let pristine = inert_vendor_archive("synthetic");
    let clean = inert_desktop(&selected_root, &pristine);
    let clean_binding = clean.binding().unwrap();
    assert_ne!(clean_binding.root, observed.root);
    assert_ne!(clean_binding.archive, observed.archive);
    assert!(Authority::open(&clean, true, false).err().unwrap().contains("exact historical receiving"));
    assert!(canonical_installed(&selected_root).err().is_some_and(denied));
    let expected = observe_apply_current(&clean).unwrap();
    assert!(matches!(&expected, ApplyCurrentObservation::CleanInstallation(clean) if clean.enrolled.is_none()));
    assert!(strict_current_expectation(expected.clone()).is_err());

    struct NoRuleQueries;
    impl gateway_rules::GatewayRuleRunner for NoRuleQueries {
        fn run(&mut self, _: &gateway_rules::GatewayRuleRequest, _: &AtomicBool,
            _: &mut dyn FnMut(&gateway_rules::GatewayNativeOutcome) -> Result<()>)
            -> gateway_rules::GatewayNativeOutcome {
            panic!("the terminal fixture has no gateway rule receipts")
        }
    }
    let clean_exe = clean.executable().as_path().to_owned();
    let clean_archive = clean.archive.path.clone();
    drop(clean);
    fs::write(&clean_archive, inert_vendor_archive("synthetic-changed")).unwrap();
    let edited = BoundInstallation::open(&clean_exe).unwrap();
    assert_eq!(edited.archive.native_id(), clean_binding.archive);
    assert_ne!(observe_apply_current(&edited).unwrap(), expected);
    let entry_count = fs::read_dir(&namespace).unwrap().count();
    assert!(Authority::open_for_apply_with_history(&edited, true, Some(&expected),
        Some(GatewayRecoveryContext { runner: &mut NoRuleQueries, cancel: &ready }))
        .err().unwrap().contains("expected clean target or predecessor differs"));
    assert_eq!(fs::read_dir(&namespace).unwrap().count(), entry_count);
    drop(edited);
    fs::write(&clean_archive, pristine).unwrap();
    let clean = BoundInstallation::open(&clean_exe).unwrap();
    let expected = observe_apply_current(&clean).unwrap();

    let historical = receive_current_with_supersession(&slot).unwrap();
    let reader = runtime_gate::read(&slot, &historical.historical_deployments[0].gate.native_id).unwrap();
    let entry_count = fs::read_dir(&namespace).unwrap().count();
    assert!(Authority::open_for_apply_with_history(&clean, true, Some(&expected),
        Some(GatewayRecoveryContext { runner: &mut NoRuleQueries, cancel: &ready }))
        .err().unwrap().contains("runtime gate has an incompatible live handle"));
    assert_eq!(fs::read_dir(&namespace).unwrap().count(), entry_count);
    assert_eq!(observe_apply_current(&clean).unwrap(), expected);
    drop(reader);

    let enrolled = Authority::open_for_apply_with_history(&clean, true, Some(&expected),
        Some(GatewayRecoveryContext { runner: &mut NoRuleQueries, cancel: &ready })).unwrap();
    assert_eq!(enrolled.current.mode, Mode::SettledUnchanged);
    assert_ne!(enrolled.current.slot_id, receipt.slot_id);
    let new_id = enrolled.current.slot_id.clone();
    assert!(runtime_gate::read(&slot, &historical.historical_deployments[0].gate.native_id).is_err());
    drop(enrolled);
    let clean_current_path = namespace.join(&new_id).join("current.json");
    let enrolled_bytes = read_private(&clean_current_path).unwrap();
    let mut damaged: Current = decode(&enrolled_bytes).unwrap();
    assert!(damaged.clean_predecessors_sha256.is_some());
    damaged.clean_predecessors_sha256 = Some([0x55; 32]);
    fs::write(&clean_current_path, json(&damaged).unwrap()).unwrap();
    let rejected = observe_apply_current(&clean).unwrap_err();
    fs::write(&clean_current_path, &enrolled_bytes).unwrap();
    assert!(rejected.contains("clean enrollment obligation differs from its receipt"));

    drop(repeated);
    drop(companion_pin);
    drop(host);
    drop(slot);
    let hidden_history = root.join("HiddenPredecessor");
    fs::rename(&slot_path, &hidden_history).unwrap();
    let missing_enrolled = observe_apply_current(&clean).unwrap_err();
    let empty_predecessors: [u8; 32] = Sha256::digest(b"[]").into();
    let mut marker_rejections = Vec::new();
    for marker in [None, Some(empty_predecessors)] {
        let mut tampered: Current = decode(&enrolled_bytes).unwrap();
        tampered.clean_predecessors_sha256 = marker;
        fs::write(&clean_current_path, json(&tampered).unwrap()).unwrap();
        marker_rejections.push(observe_apply_current(&clean).unwrap_err());
    }
    let mut bootstrap: Current = decode(&enrolled_bytes).unwrap();
    bootstrap.mode = Mode::Bootstrap;
    bootstrap.revision = 1;
    bootstrap.settled = None;
    fs::write(&clean_current_path, json(&bootstrap).unwrap()).unwrap();
    let missing_bootstrap = Authority::open(&clean, false, true).err().unwrap();
    fs::write(&clean_current_path, &enrolled_bytes).unwrap();
    fs::rename(&hidden_history, &slot_path).unwrap();
    assert!(missing_enrolled.contains("retained clean enrollment predecessors differ"));
    assert!(marker_rejections[0].contains("clean enrollment obligation differs from its receipt"));
    assert!(marker_rejections[1].contains("canonical clean predecessor set cannot be empty"));
    assert!(missing_bootstrap.contains("retained clean bootstrap predecessors differ"));
    let slot = CheckedPath::open(&slot_path, PathKind::Directory, PathPurpose::Review).unwrap();
    let retry = observe_apply_current(&clean).unwrap();
    assert!(matches!(&retry, ApplyCurrentObservation::CleanInstallation(clean)
        if clean.enrolled.as_ref().is_some_and(|(slot, _)| slot == &new_id)));
    assert!(canonical_installed(&selected_root).unwrap());
    assert!(admit_legacy_write(clean.resources()).err().unwrap().contains("legacy archive write refused"));
    let reader = runtime_gate::read(&slot, &historical.historical_deployments[0].gate.native_id).unwrap();
    assert!(Authority::open_for_apply_with_history(&clean, true, Some(&retry),
        Some(GatewayRecoveryContext { runner: &mut NoRuleQueries, cancel: &ready }))
        .err().unwrap().contains("runtime gate has an incompatible live handle"));
    assert_eq!(fs::read_dir(&namespace).unwrap().count(), entry_count + 1);
    assert_eq!(observe_apply_current(&clean).unwrap(), retry);
    drop(reader);
    let resumed = Authority::open_for_apply_with_history(&clean, true, Some(&retry),
        Some(GatewayRecoveryContext { runner: &mut NoRuleQueries, cancel: &ready })).unwrap();
    assert_eq!(resumed.current.slot_id, new_id);
    drop(resumed);

    // A retained resources directory moved into the root role at a different
    // path still belongs to the historical generation.
    let cross_role = root.join("CrossRoleRoot");
    fs::rename(root.join("DisplacedSelected/resources"), &cross_role).unwrap();
    create_private_dir(&cross_role.join("resources")).unwrap();
    let cross_role_exe = cross_role.join("Antigravity.exe");
    write_private(&cross_role_exe, b"cross-role fixture; never executed").unwrap();
    write_private(&cross_role.join("resources/app.asar"), &inert_vendor_archive("synthetic")).unwrap();
    let cross_role = BoundInstallation::open(&cross_role_exe).unwrap();
    assert_eq!(cross_role.root.native_id(), observed.resources);
    assert!(observe_apply_current(&cross_role).unwrap_err().contains("LocatorConflict"));
    assert!(observe_apply_current(&moved).unwrap_err().contains("LocatorConflict"));
    assert_eq!(TEST_NATIVE_CALLS.with(|calls| calls.get()), native_calls);

    // Receive the same new-deployment planning inputs as inspect_selection.
    let package = root.join("CleanPackage");
    create_private_dir(&package).unwrap();
    let helper = b"inert helper fixture";
    let helper_hash = hash(helper);
    write_private(&package.join("ag_unlocker.exe"), b"inert clean host; never executed").unwrap();
    write_private(&package.join("ag_wsl_launch"), helper).unwrap();
    write_private(&package.join("helper.sha256"), helper_hash.as_bytes()).unwrap();
    write_private(&package.join("install-helper.sh"), include_bytes!("../../../wsl/install-helper.sh")).unwrap();
    let source = CheckedPath::open(&package.join("ag_unlocker.exe"), PathKind::File, PathPurpose::Executable).unwrap();
    let assets = PackageAssets::receive(&source, Some(&helper_hash)).unwrap();
    let sha = hash(&source.read_snapshot().unwrap());
    let host = gateway_rules::GatewayHostInput::receive(&clean, &source, &sha).unwrap();
    let requirements = gateway_rules::inspect_requirements(&clean, host,
        gateway_rules::GatewayRequirementNamespaces::TransportNotWanted, &mut NoRuleQueries, &ready).unwrap();
    assert!(requirements.canonical_install_needed);
    assert_eq!(requirements.rules, gateway_rules::GatewayRuleEffect::VerifiedNoop);
    assert!(runtime_installed(&clean).is_err(), "the general runtime reader remains strict");
    assert!(!crate::wsl_runtime::runtime_installed_for_apply(&retry, &clean).unwrap());

    // Stop after the actual native receipt and before Current publication.
    TEST_STOP_AFTER_RECEIPT.with(|value| value.set(Some("apply-v2")));
    let error = install_runtime_for_apply(clean, &source, &sha, &assets, &mut Window,
        &retry, GatewayRecoveryContext { runner: &mut NoRuleQueries, cancel: &ready }).unwrap_err();
    assert!(error.contains("interruption after durable actual native receipt"), "{error}");
    let current_target = || BoundInstallation::open(&clean_exe).unwrap();
    let ApplyCurrentObservation::CleanInstallationPending(pending) = observe_apply_current(&current_target()).unwrap()
        else { panic!("the exact pending clean operation must be visible to Apply") };
    assert_eq!(pending.slot_id, new_id);
    let calls_after_interruption = TEST_NATIVE_CALLS.with(|calls| calls.get());
    assert_eq!(calls_after_interruption, native_calls + 1);
    let reader = runtime_gate::read(&slot, &historical.historical_deployments[0].gate.native_id).unwrap();
    assert!(recover_clean_installation(current_target(), &pending,
        GatewayRecoveryContext { runner: &mut NoRuleQueries, cancel: &ready }, &mut Window)
        .unwrap_err().contains("runtime gate has an incompatible live handle"));
    assert_eq!(observe_apply_current(&current_target()).unwrap(), ApplyCurrentObservation::CleanInstallationPending(pending.clone()));
    drop(reader);

    let pending_bytes = read_private(&clean_current_path).unwrap();
    let mut damaged: Current = decode(&pending_bytes).unwrap();
    damaged.clean_predecessors_sha256 = None;
    fs::write(&clean_current_path, json(&damaged).unwrap()).unwrap();
    let mismatched_marker = observe_apply_current(&current_target()).unwrap_err();
    fs::write(&clean_current_path, &pending_bytes).unwrap();
    assert!(mismatched_marker.contains("obligation differs from retained prior Current"));

    drop(slot);
    fs::rename(&slot_path, &hidden_history).unwrap();
    let missing_pending = observe_apply_current(&current_target()).unwrap_err();
    let rejected = recover_clean_installation(current_target(), &pending,
        GatewayRecoveryContext { runner: &mut NoRuleQueries, cancel: &ready }, &mut Window).unwrap_err();
    let ordinary_rejected = super::super::recover(current_target(), &pending.operation_id, &hex::encode(pending.current_sha256),
        None, &mut Window).unwrap_err();
    fs::rename(&hidden_history, &slot_path).unwrap();
    for error in [missing_pending, rejected, ordinary_rejected] {
        assert!(error.contains("retained pending clean installation predecessors differ"), "{error}");
    }
    assert_eq!(TEST_NATIVE_CALLS.with(|calls| calls.get()), calls_after_interruption);

    let settled = recover_clean_installation(current_target(), &pending,
        GatewayRecoveryContext { runner: &mut NoRuleQueries, cancel: &ready }, &mut Window).unwrap();
    assert_eq!(settled.slot_id, pending.slot_id);
    let applied_current = observe_apply_current(&current_target()).unwrap();
    assert_eq!(applied_current, ApplyCurrentObservation::Settled {
        slot_id: settled.slot_id, current_sha256: settled.current_sha256,
    });
    assert_eq!(TEST_NATIVE_CALLS.with(|calls| calls.get()), calls_after_interruption);
    let reverted = prepare_revert_checked(current_target(), None, &mut Window, &applied_current)
        .unwrap().execute_with_current().unwrap();
    assert_eq!(observe_apply_current(&current_target()).unwrap(), reverted);
    assert_eq!(current_target().bytes(), inert_vendor_archive("synthetic"));
    assert_eq!(fs::read(current_path.as_path()).unwrap(), before);
    assert_eq!(read_private(&companion_path).unwrap(), received);
    assert_eq!(read_private(&historical_path).unwrap(), historical_before);
}

#[test]
#[ignore = "owned qualified fixture, genuine context and explicit new pristine archive; real file replacements"]
fn vendor_reuse_rejects_different_or_missing_engine_before_window() {
    struct CountingWindow(usize);
    impl MaintenanceWindow for CountingWindow {
        fn ensure_held(&mut self) -> Result<()> { self.0 += 1; Ok(()) }
    }
    let f = fixture("vendor-update-engine-mismatch");
    f.upgrade().unwrap();
    let (_, prior_digest) = f.current();
    let original = replace_with_vendor_update(&f);
    let different = CheckedPath::open(&f.desktop, PathKind::File, PathPurpose::Executable).unwrap();
    let different_hash = hash(&different.read_snapshot().unwrap());
    let source_hash = hash(&f.host.read_snapshot().unwrap());
    assert_ne!(different_hash, source_hash);
    let calls = TEST_NATIVE_CALLS.with(|value| value.get());
    for (source, digest) in [(&different, different_hash.as_str()), (&f.host, "")] {
        let mut window = CountingWindow(0);
        let error = match prepare_vendor_update(&prior_digest, f.bound(), None,
            VendorRuntimeInput::ReuseReceivedRuntime { source, source_sha256: digest },
            None, &AtomicBool::new(false), &mut window) {
            Ok(_) => panic!("mismatched engine was admitted"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("UpdatePending"));
        assert_eq!(window.0, 0);
        assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), calls);
        assert_eq!(f.archive().bytes, original);
        assert_eq!(hex::encode(observe_vendor_update(&f.bound()).unwrap().prior_current_sha256), prior_digest);
    }
}

#[test]
#[ignore = "owned qualified fixture, genuine context and explicit new pristine archive; real file replacements"]
fn vendor_reuse_rechecks_engine_before_execute_effects() {
    struct CountingWindow(usize);
    impl MaintenanceWindow for CountingWindow {
        fn ensure_held(&mut self) -> Result<()> { self.0 += 1; Ok(()) }
    }
    let f = fixture("vendor-update-engine-changed");
    f.upgrade().unwrap();
    let (_, prior_digest) = f.current();
    let original = replace_with_vendor_update(&f);
    let digest = hash(&f.host.read_snapshot().unwrap());
    let calls = TEST_NATIVE_CALLS.with(|value| value.get());
    let mut window = CountingWindow(0);
    let mut prepared = prepare_vendor_update(&prior_digest, f.bound(), None,
        VendorRuntimeInput::ReuseReceivedRuntime { source: &f.host, source_sha256: &digest },
        None, &AtomicBool::new(false), &mut window).unwrap();
    // Synthetic degraded operation input; the retained Windows source handle
    // intentionally prevents this test from replacing its bytes in place.
    prepared.runtime_input = VendorRuntimeInput::ReuseReceivedRuntime { source: &f.host, source_sha256: "" };
    assert!(prepared.execute(None, &AtomicBool::new(false)).is_err());
    assert_eq!(window.0, 1);
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), calls);
    assert_eq!(f.archive().bytes, original);
    assert_eq!(hex::encode(observe_vendor_update(&f.bound()).unwrap().prior_current_sha256), prior_digest);
}

#[test]
#[ignore = "owned qualified fixture, genuine context and explicit new pristine archive; real file replacements"]
fn vendor_update_receives_new_original_and_retains_runtime_custody() {
    let f = fixture("vendor-update");
    f.upgrade().unwrap();
    let (prior, prior_digest) = f.current();
    let prior_runtime = prior.runtime_deployment.received().unwrap().clone();
    let new_original = replace_with_vendor_update(&f);
    let observed = observe_vendor_update(&f.bound()).unwrap();
    assert_eq!(observed.slot_id, prior.slot_id);
    assert_eq!(hex::encode(observed.prior_current_sha256), prior_digest);
    let before = TEST_NATIVE_CALLS.with(|value| value.get());
    let source_sha256 = hash(&f.host.read_snapshot().unwrap());
    assert!(prepare_vendor_update(&"0".repeat(64), f.bound(), None, VendorRuntimeInput::ReuseReceivedRuntime { source: &f.host, source_sha256: &source_sha256 },
        None, &AtomicBool::new(false), &mut Window).is_err());
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), before);
    let mut window = Window;
    let cancellation = AtomicBool::new(false);
    let update = prepare_vendor_update(&prior_digest, f.bound(), None,
        VendorRuntimeInput::ReuseReceivedRuntime { source: &f.host, source_sha256: &source_sha256 },
        None, &cancellation, &mut window).unwrap();
    let apply_desktop = f.desktop.clone();
    let fixture_state = f.root.join("state");
    // The test thread owns the vendor update's native slot lease throughout
    // this observation. Windows mutex acquisition on that thread is reentrant.
    let competing_apply = std::thread::scope(|scope| scope.spawn(move || {
        TEST_BASE.with(|value| *value.borrow_mut() = Some(fixture_state));
        let apply = received_fixture_bound(&apply_desktop).unwrap();
        observe_apply_current_attempt(&apply)
    }).join().unwrap());
    assert!(matches!(competing_apply, Err(ApplyCurrentReadError::Busy(ApplyCurrentLease::Slot))),
        "competing Apply observation must report a held slot: {competing_apply:?}");
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), before);

    let completion = update.execute(None, &cancellation).unwrap();
    assert_eq!(observe_apply_current(&f.bound()).unwrap(), ApplyCurrentObservation::Settled {
        slot_id: completion.slot_id, current_sha256: completion.current_sha256,
    });
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), before + 1);
    let (current, _) = f.current();
    let actual = current.runtime_deployment.received().unwrap();
    assert_eq!(actual.host, prior_runtime.host);
    assert_eq!(actual.gate, prior_runtime.gate);
    assert_eq!(actual.gateway_rules, prior_runtime.gateway_rules);
    assert_ne!(actual.receipt, prior_runtime.receipt);
    assert_eq!(current.settled.as_ref().unwrap().applied.as_ref().unwrap().pre_digest, hash(&new_original));
    prepare_revert(f.bound(), None, &mut Window).unwrap().execute().unwrap();
    assert_eq!(f.archive().bytes, new_original);
}

#[test]
#[ignore = "owned qualified fixture, genuine context and explicit new pristine archive; real file replacements"]
fn vendor_update_qualified_package_stages_new_host_without_rules() {
    let f = fixture("vendor-update-package");
    f.upgrade().unwrap();
    let (prior, prior_digest) = f.current();
    let old = prior.runtime_deployment.received().unwrap().clone();
    let new_original = replace_with_vendor_update(&f);
    let source_hash = hash(&f.host.read_snapshot().unwrap());
    let mut window = Window;
    prepare_vendor_update(&prior_digest, f.bound(), None,
        VendorRuntimeInput::QualifiedPackage { source: &f.host, expected_host_sha256: &source_hash, assets: &f.assets, selection: None },
        None, &AtomicBool::new(false), &mut window).unwrap().execute(None, &AtomicBool::new(false)).unwrap();
    let (current, _) = f.current();
    let received = current.runtime_deployment.received().unwrap();
    assert_ne!(received.host.native_id, old.host.native_id);
    assert_eq!(received.host.sha256, source_hash);
    assert_eq!(received.gate, old.gate);
    assert_eq!(received.version, 1);
    assert!(received.gateway_rules.is_none());
    assert_eq!(current.settled.as_ref().unwrap().applied.as_ref().unwrap().pre_digest, hash(&new_original));
    prepare_revert(f.bound(), None, &mut Window).unwrap().execute().unwrap();
    assert_eq!(f.archive().bytes, new_original);
}

#[test]
#[ignore = "owned qualified fixture, genuine context and explicit new pristine archive; real file replacements"]
fn vendor_update_received_success_recovers_without_native_replay() {
    let f = fixture("vendor-update-recovery");
    f.upgrade().unwrap();
    let (_, prior_digest) = f.current();
    replace_with_vendor_update(&f);
    let source_sha256 = hash(&f.host.read_snapshot().unwrap());
    TEST_STOP_AFTER_RECEIPT.with(|value| value.set(Some("apply-v2")));
    let mut window = Window;
    assert!(prepare_vendor_update(&prior_digest, f.bound(), None, VendorRuntimeInput::ReuseReceivedRuntime { source: &f.host, source_sha256: &source_sha256 },
        None, &AtomicBool::new(false), &mut window).unwrap().execute(None, &AtomicBool::new(false)).is_err());
    let calls = TEST_NATIVE_CALLS.with(|value| value.get());
    let recovered = f.recover().unwrap();
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), calls);
    let (settled, digest) = f.current();
    assert_eq!(settled.mode, Mode::SettledApplied);
    assert_eq!(recovered.slot_id, settled.slot_id);
    assert_eq!(hex::encode(recovered.current_sha256), digest);
}

#[test]
#[ignore = "owned qualified fixture, genuine context and explicit new pristine archive; real file replacements"]
fn vendor_update_lost_receipt_stays_pending_without_replay() {
    let f = fixture("vendor-update-lost-receipt");
    f.upgrade().unwrap();
    let (_, prior_digest) = f.current();
    replace_with_vendor_update(&f);
    let source_sha256 = hash(&f.host.read_snapshot().unwrap());
    TEST_LOSE_RECEIPT.with(|value| value.set(Some("apply-v2")));
    let mut window = Window;
    assert!(prepare_vendor_update(&prior_digest, f.bound(), None, VendorRuntimeInput::ReuseReceivedRuntime { source: &f.host, source_sha256: &source_sha256 },
        None, &AtomicBool::new(false), &mut window).unwrap().execute(None, &AtomicBool::new(false)).is_err());
    let calls = TEST_NATIVE_CALLS.with(|value| value.get());
    assert!(f.recover().is_err());
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), calls);
    assert_eq!(f.current().0.mode, Mode::Pending);
}

/// Test composition only. The fixture state root is intentionally injected, so
/// the real registration carrier is explicitly selected by the caller instead
/// of copying it into fixture storage or changing the production owner.
fn received_fixture_bound(desktop: &Path) -> Result<BoundInstallation> {
    let mut bound =
        BoundInstallation::open(desktop).map_err(|error| format!("fixture-open: {error}"))?;
    let context_path = PathBuf::from(
        std::env::var_os("AG_RUNTIME_UPGRADE_DEPLOYMENT_CONTEXT")
            .ok_or("fixture-context-input: explicit genuine registration path required")?,
    );
    let context = crate::windows_coordinator::windows_deployment::receive_for_installation(
        &bound,
        Some(&context_path),
    )
    .map_err(|error| format!("fixture-context-receive: {error}"))?
    .ok_or("fixture-context-receive: explicit registration was not received")?;
    bound
        .attach_ancestor_context(context)
        .map_err(|error| format!("fixture-context-attach: {error}"))?;
    Ok(bound)
}

#[test]
#[ignore = "owned qualified canonical fixture and genuine context input; synthetic files only"]
fn canonical_native_scope_writes_selected_ls_and_rejects_protected_aliases() {
    fn context(bound: &BoundInstallation) -> Result<Option<AncestorAccessContext>> {
        Ok(received_fixture_bound(bound.executable().as_path())?.ancestor_context)
    }
    let f = fixture("native-binary-scope");
    let install = f.desktop.parent().unwrap();
    let bin = install.join("resources/bin");
    create_private_dir(&bin).unwrap();
    let native = bin.join("language_server.exe");
    write_private(&native, b"synthetic native ineligible").unwrap();
    f.upgrade().unwrap();
    let before = f.archive();
    let before_current = f.current().1;
    let slot = Authority::open(&f.bound(), false, false).unwrap().slot.path;
    let current_path = slot.join("current.json");
    let current_before = read_path(&current_path, READ).unwrap();
    assert_eq!(before_current, current_before.digest);
    let reader = super::super::admit_runtime_read(f.bound(), "wsl-gui-v2").unwrap();
    let original_id = CheckedPath::open(&native, PathKind::File, PathPurpose::ReplaceSource).unwrap().object;
    let guard = super::super::admit_native_binary(&native, crate::patch_binary::binary_targets, context).unwrap();
    let staged = bin.join("selected-stage");
    write_private(&staged, b"synthetic native inexigible").unwrap();
    fs::rename(NativeFsPath::from_path(&staged).unwrap().as_path(), NativeFsPath::from_path(&native).unwrap().as_path()).unwrap();
    guard.recheck().unwrap();
    drop(guard);
    assert_eq!(fs::read(NativeFsPath::from_path(&native).unwrap().as_path()).unwrap(), b"synthetic native inexigible");
    let actual_id = CheckedPath::open(&native, PathKind::File, PathPurpose::ReplaceSource).unwrap().object;
    assert_ne!(actual_id, original_id);
    let js = crate::patch_ide::js_targets(install).ide_main;
    create_private_dir(js.parent().unwrap().parent().unwrap()).unwrap();
    create_private_dir(js.parent().unwrap()).unwrap();
    write_private(&js, b"synthetic JS").unwrap();
    let js_before = read_path(&js, READ | DELETE).unwrap();
    assert!(super::super::admit_native_binary(&js, crate::patch_binary::binary_targets, context).is_err());
    let shadow_error = received_fixture_bound(&f.desktop).err().expect("JS fixture must retain the Desktop shadow hold");
    assert!(shadow_error.contains("shadow conflict"));
    let runtime = reader.host().as_path().to_owned();
    drop(reader);
    let protected = [("desktop", f.desktop.clone()), ("archive", install.join("resources/app.asar")),
        ("runtime", runtime), ("gate", slot.join("runtime-gate")), ("js", js.clone())];
    let mut rejected = Vec::new();
    for (name, source) in protected {
        let alias = bin.join(format!("language_server_{name}.exe"));
        fs::hard_link(NativeFsPath::from_path(&source).unwrap().as_path(), NativeFsPath::from_path(&alias).unwrap().as_path()).unwrap();
        let denied = super::super::admit_native_binary(&alias, crate::patch_binary::binary_targets, context).is_err();
        fs::remove_file(NativeFsPath::from_path(&alias).unwrap().as_path()).unwrap();
        assert!(denied, "protected native alias must be rejected: {name}");
        rejected.push(name);
    }
    // The intentionally introduced JS shadow prevents fresh Desktop run/
    // maintenance admission. Observe the already bound persisted objects;
    // do not weaken that production hold just to read the test oracle.
    let after = read_path(&install.join("resources/app.asar"), READ | DELETE).unwrap();
    assert_eq!(before.bytes, after.bytes);
    assert_eq!(before.identity, after.identity);
    let current_after = read_path(&current_path, READ).unwrap();
    assert_eq!(current_before.bytes, current_after.bytes);
    assert_eq!(current_before.identity, current_after.identity);
    let js_after = read_path(&js, READ | DELETE).unwrap();
    assert_eq!(js_before.identity, js_after.identity);
    assert_eq!(js_before.bytes, js_after.bytes);
    write_private(&f.root.join("native-scope-result.json"), &json(&serde_json::json!({
        "schema":1, "kind":"non-authorizing-owned-native-scope-proof", "selectedNativeWriteReceived":true,
        "runtimeReaderHeld":true, "originalNativeId":original_id, "actualNativeId":actual_id,
        "rejectedAliases":rejected, "archiveBytesAndMetadataUnchanged":true, "jsBytesAndMetadataUnchanged":true,
        "currentUnchanged":true, "jsShadowMaintenanceHoldReceived":true
    })).unwrap()).unwrap();
}

#[test]
#[ignore = "one admitted genuine-context receiving probe; no maintenance or native replacement"]
fn runtime_saved_context_pre_admission_probe() {
    let fixture = fixture("saved-context-admission");
    let archive_path = fixture.desktop.parent().unwrap().join("resources/app.asar");
    let before = read_path(&archive_path, READ | DELETE).unwrap();
    let state = fixture.root.join("state");
    assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
    let (stage, received) = match received_fixture_bound(&fixture.desktop) {
        Ok(bound) => (
            "runtime-installed-admission",
            runtime_installed(&bound).and_then(|installed| {
                if installed {
                    Err("fixture unexpectedly reports an installed runtime".into())
                } else {
                    Ok(())
                }
            }),
        ),
        Err(error) => ("fixture-bound-context-composition", Err(error)),
    };
    let after = read_path(&archive_path, READ | DELETE).unwrap();
    let no_native_calls = TEST_NATIVE_CALLS.with(|value| value.get()) == 0;
    let archive_unchanged = before.identity == after.identity
        && before.digest == after.digest
        && before.bytes == after.bytes;
    let state_empty = fs::read_dir(&state).unwrap().next().is_none();
    let facts = serde_json::json!({
        "schema":1, "kind":"non-authorizing-genuine-context-fixture-admission",
        "stage":stage, "publicReceiverSucceeded":received.is_ok(), "publicReceiverError":received.as_ref().err(),
        "zeroNativeArchiveCalls":no_native_calls, "archiveUnchanged":archive_unchanged, "fixtureStateEmpty":state_empty
    });
    write_private(
        &fixture.root.join("admission-probe-result.json"),
        &json(&facts).unwrap(),
    )
    .unwrap();
    eprintln!("genuine-context fixture admission stage={stage}; success={}; zeroNativeArchiveCalls={no_native_calls}; archiveUnchanged={archive_unchanged}; fixtureStateEmpty={state_empty}", received.is_ok());
    assert!(no_native_calls && archive_unchanged && state_empty);
    received.unwrap();
}

fn fixture(name: &str) -> Fixture {
    let input = PathBuf::from(
        std::env::var_os("AG_ARCHIVE_INSTALL_FIXTURE").expect("received pristine archive fixture"),
    );
    let original = CheckedPath::open(&input, PathKind::File, PathPurpose::Source)
        .unwrap()
        .read_snapshot()
        .unwrap();
    fixture_with_archive(name, original)
}

fn fixture_with_archive(name: &str, original: Vec<u8>) -> Fixture {
    let parent = PathBuf::from(
        std::env::var_os("AG_RUNTIME_UPGRADE_FIXTURE_PARENT")
            .expect("explicit owned fixture parent"),
    );
    let parent = CheckedPath::open(&parent, PathKind::Directory, PathPurpose::Review).unwrap();
    private(&parent.file).unwrap();
    desktop_hook::prepare_archive(&original).unwrap();
    let root = parent.path.join(format!("{name}-{}", unique_id().unwrap()));
    absent(&root).unwrap();
    create_private_dir(&root).unwrap();
    let pin = CheckedPath::open(&root, PathKind::Directory, PathPurpose::Review).unwrap();
    write_private(&root.join("fixture-root-facts.json"), &json(&serde_json::json!({
        "schema":1, "kind":"owned-runtime-upgrade-fixture", "nativeId":pin.object, "callerParentNativeId":parent.object
    })).unwrap()).unwrap();
    let state = root.join("state");
    create_private_dir(&state).unwrap();
    TEST_BASE.with(|value| *value.borrow_mut() = Some(state));
    TEST_NATIVE_CALLS.with(|value| value.set(0));
    TEST_STOP_AFTER_RECEIPT.with(|value| value.set(None));
    TEST_LOSE_RECEIPT.with(|value| value.set(None));
    let install = root.join("Desktop");
    create_private_dir(&install).unwrap();
    create_private_dir(&install.join("resources")).unwrap();
    let desktop = install.join("Antigravity.exe");
    write_private(&desktop, b"MZ synthetic producer; never executed").unwrap();
    let target = install.join("resources/app.asar");
    write_private(&target, &original).unwrap();
    initialize_inherited_fixture(&target).unwrap();
    let package = root.join("package");
    create_private_dir(&package).unwrap();
    write_private(
        &package.join("ag_unlocker.exe"),
        b"MZ synthetic host; never executed",
    )
    .unwrap();
    let helper = b"synthetic Linux helper; never executed";
    write_private(&package.join("ag_wsl_launch"), helper).unwrap();
    write_private(&package.join("helper.sha256"), hash(helper).as_bytes()).unwrap();
    write_private(
        &package.join("install-helper.sh"),
        include_bytes!("../../../wsl/install-helper.sh"),
    )
    .unwrap();
    let host = CheckedPath::open(
        &package.join("ag_unlocker.exe"),
        PathKind::File,
        PathPurpose::Executable,
    )
    .unwrap();
    let assets = PackageAssets::receive(&host, Some(&hash(helper))).unwrap();
    Fixture {
        root,
        desktop,
        original,
        host,
        assets,
    }
}

#[test]
#[ignore = "explicit confined fixture parent and received pristine input; real file replacements"]
fn runtime_fresh_apply_user_revert_and_reapply_use_ultimate_original() {
    let f = fixture("fresh");
    assert!(!runtime_installed(&f.bound()).unwrap());
    f.upgrade().unwrap();
    assert!(runtime_installed(&f.bound()).unwrap());
    let first = f.current().0;
    assert_eq!(first.schema, 3);
    let record = first.settled.as_ref().unwrap().applied.as_ref().unwrap();
    assert_eq!(record.pre_digest, hash(&f.original));
    let bound = f.bound();
    let current = observe_apply_current(&bound).unwrap();
    let reader = admit_runtime_read_checked(bound, "wsl-gui-v2", &current).unwrap();
    assert!(prepare_revert_checked(f.bound(), None, &mut Window, &current).is_err());
    assert_eq!(observe_apply_current(&f.bound()).unwrap(), current);
    drop(reader);
    let reverted = prepare_revert_checked(f.bound(), None, &mut Window, &current)
        .unwrap().execute_with_current().unwrap();
    assert_eq!(observe_apply_current(&f.bound()).unwrap(), reverted);
    assert_ne!(current, reverted);
    assert_eq!(f.current().0.mode, Mode::SettledReverted);
    assert_eq!(f.archive().bytes, f.original);
    assert!(!runtime_installed(&f.bound()).unwrap());
    f.upgrade().unwrap();
    assert!(runtime_installed(&f.bound()).unwrap());
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), 3);
}

#[test]
#[ignore = "explicit private native fixture; inert synthetic archive and LS, no registered delegate context"]
fn synthetic_full_wsl_deactivation_restores_archive_and_scoped_desktop_binary() {
    let f = fixture("full-wsl-deactivation");
    let bound = || BoundInstallation::open(&f.desktop).unwrap();
    let initial = observe_apply_current(&bound()).unwrap();
    let applied = upgrade_runtime_checked(bound(), &f.host, &hash(&f.host.read_snapshot().unwrap()),
        &f.assets, None, &mut Window, &initial).unwrap();
    let reverted = prepare_revert_checked(bound(), None, &mut Window, &applied)
        .unwrap().execute_with_current().unwrap();
    require_reverted_desktop_for_native_rollback(&bound(), &reverted).unwrap();
    assert_eq!(bound().bytes(), f.original.as_slice());

    let root = f.desktop.parent().unwrap();
    create_private_dir(&root.join("resources/bin")).unwrap();
    let server = root.join("resources/bin/language_server.exe");
    let (original, patched) = crate::patch_binary::field_signatures();
    let mut before = patched.to_vec();
    before.extend_from_slice(crate::endpoint::PROXY_ENV_VAR.as_bytes());
    write_private(&server, &before).unwrap();
    let root_pin = CheckedPath::open(root, PathKind::Directory, PathPurpose::Review).unwrap();
    require_legacy_native_only(&root_pin).unwrap();
    let results = crate::patch_binary::unpatch_binaries_with_admission(crate::patch_binary::binary_targets(root), |target| {
        let guard = admit_native_binary(target, crate::patch_binary::binary_targets, |_| Ok(None))?;
        guard.require_target_within(&root_pin)?;
        Ok(guard)
    });
    assert_eq!(results.len(), 1);
    assert!(results[0].1.is_ok());
    let mut after = original.to_vec();
    after.extend_from_slice(&crate::patch_binary::proxy_var_original());
    assert_eq!(fs::read(&server).unwrap(), after);
    assert_eq!(bound().bytes(), f.original.as_slice());
    let inventory = wsl_rollback_inventory(&f.root.join("state").join(user_state_location::WINDOWS_STATE_LEAF)).unwrap();
    assert!(inventory.has_state);
    assert!(inventory.active_slots.is_empty());
    assert_eq!(observe_apply_current(&bound()).unwrap(), reverted);
}

impl Fixture {
    fn vendor_deactivation_bound(&self) -> BoundInstallation {
        BoundInstallation::open(&self.desktop).unwrap()
    }

    fn vendor_deactivation_current(&self) -> (Current, String) {
        let authority = Authority::open(&self.vendor_deactivation_bound(), false, true).unwrap();
        (authority.current.clone(), authority.digest.clone())
    }
}

fn applied_vendor_deactivation_fixture(name: &str) -> Fixture {
    let f = fixture_with_archive(name, desktop_hook::pristine_desktop_layout_fixture());
    upgrade_runtime(f.vendor_deactivation_bound(), &f.host, &hash(&f.host.read_snapshot().unwrap()),
        &f.assets, None, &mut Window).unwrap();
    write_private(&f.root.join("state").join(user_state_location::WINDOWS_STATE_LEAF).join("user-data-fixture"),
        b"preserve user bytes").unwrap();
    f
}

pub(in super::super) fn setup_vendor_deactivation_gateway_fixture() -> (PathBuf, PathBuf) {
    let f = applied_vendor_deactivation_fixture("vendor-deactivation-gateway");
    (f.root, f.desktop)
}

fn vendor_deactivation_fixture(name: &str, replacement: &[u8]) -> (Fixture, Current, String) {
    let f = applied_vendor_deactivation_fixture(name);
    let (prior, digest) = f.vendor_deactivation_current();
    let archive = f.desktop.parent().unwrap().join("resources/app.asar");
    fs::rename(&f.desktop, f.root.join("retained-old-desktop")).unwrap();
    fs::rename(&archive, f.root.join("retained-old-archive")).unwrap();
    write_private(&f.desktop, b"MZ new synthetic vendor executable").unwrap();
    write_private(&archive, replacement).unwrap();
    initialize_inherited_fixture(&archive).unwrap();
    (f, prior, digest)
}

fn vendor_deactivation_snapshot(f: &Fixture) -> SourceSnapshot {
    read_path(&f.desktop.parent().unwrap().join("resources/app.asar"), READ | DELETE).unwrap()
}

#[test]
#[ignore = "explicit private native fixture; no production installation or firewall"]
fn vendor_deactivation_keeps_the_replacement_archive_and_unpatches_selected_binary() {
    let replacement = desktop_hook::vendor_deactivation_archive_fixture(b"const newVendorLaunch = true;");
    assert!(desktop_hook::inspect_archive(&replacement).is_err());
    let (f, prior, digest) = vendor_deactivation_fixture("vendor-deactivation", &replacement);
    assert!(observe_apply_current(&f.vendor_deactivation_bound()).is_err());
    let before = vendor_deactivation_snapshot(&f);
    let calls = TEST_NATIVE_CALLS.with(|value| value.get());
    let cancel = AtomicBool::new(false);
    let intent = [2; 32];
    let expected = observe_vendor_deactivation(&f.vendor_deactivation_bound(), &prior.slot_id).unwrap().unwrap();
    let settled = settle_vendor_deactivation(f.vendor_deactivation_bound(), &expected, &intent, None, &cancel, &mut Window).unwrap();

    let user_data = f.root.join("state").join(user_state_location::WINDOWS_STATE_LEAF).join("user-data-fixture");
    let authority = Authority::open(&f.vendor_deactivation_bound(), false, false).unwrap();
    assert_eq!(authority.current.mode, Mode::SettledUnchanged);
    assert_eq!(authority.current.binding.archive_digest, before.digest);
    assert_eq!(authority.current.revision, prior.revision + 2);
    let history = read_private(&authority.slot.path.join(format!("current.previous.{}.json", prior.revision))).unwrap();
    assert_eq!(hash(&history), digest);
    assert!(authority.current.runtime_deployment.received().is_err());
    let received = receive_current_with_supersession(&authority.slot).unwrap();
    let old_deployment = prior.runtime_deployment.received().unwrap();
    assert!(received.aliases.contains(&prior.binding));
    assert!(received.runtime_objects.contains(&old_deployment.host.native_id));
    assert!(received.runtime_objects.contains(&old_deployment.gate.native_id));
    drop(authority);

    let bound = f.vendor_deactivation_bound();
    require_reverted_desktop_for_native_rollback(&bound, &settled).unwrap();
    let root = bound.root.path.clone();
    drop(bound);
    let binaries = root.join("resources/bin");
    create_private_dir(&binaries).unwrap();
    let server = binaries.join("language_server.exe");
    let (original, patched) = crate::patch_binary::field_signatures();
    let mut patched_server = patched.to_vec();
    patched_server.extend_from_slice(crate::endpoint::PROXY_ENV_VAR.as_bytes());
    write_private(&server, &patched_server).unwrap();
    let root_pin = CheckedPath::open(&root, PathKind::Directory, PathPurpose::Review).unwrap();
    let archive_path = root.join("resources/app.asar");
    let held = admit_native_binary_for_rollback(&server, crate::patch_binary::binary_targets, |_| Ok(None), &settled).unwrap();
    assert!(std::fs::OpenOptions::new().write(true).open(&archive_path).is_err());
    assert!(fs::rename(&archive_path, f.root.join("would-be-displaced-archive")).is_err());
    drop(held);
    let results = crate::patch_binary::unpatch_binaries_with_admission(crate::patch_binary::binary_targets(&root), |target| {
        let guard = admit_native_binary_for_rollback(target, crate::patch_binary::binary_targets, |_| Ok(None), &settled)?;
        guard.require_target_within(&root_pin)?;
        Ok(guard)
    });
    assert_eq!(results.len(), 1);
    assert!(results[0].1.is_ok());
    let mut expected_server = original.to_vec();
    expected_server.extend_from_slice(&crate::patch_binary::proxy_var_original());
    assert_eq!(fs::read(&server).unwrap(), expected_server);
    assert_eq!(vendor_deactivation_snapshot(&f).bytes, replacement);
    assert_eq!(vendor_deactivation_snapshot(&f).identity, before.identity);
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), calls);
    assert_eq!(fs::read(user_data).unwrap(), b"preserve user bytes");
    let inventory = wsl_rollback_inventory(&f.root.join("state").join(user_state_location::WINDOWS_STATE_LEAF)).unwrap();
    assert!(inventory.has_state);
    assert!(inventory.active_slots.is_empty());
    assert!(observe_vendor_deactivation(&f.vendor_deactivation_bound(), &prior.slot_id).unwrap().is_none());
    assert_eq!(observe_apply_current(&f.vendor_deactivation_bound()).unwrap(), settled);
}

#[test]
#[ignore = "explicit private native fixture; synthetic Desktop only"]
fn vendor_deactivation_reactivation_uses_the_new_original() {
    let replacement = desktop_hook::pristine_desktop_layout_fixture();
    let (f, prior, _) = vendor_deactivation_fixture("vendor-deactivation-reapply", &replacement);
    let expected = observe_vendor_deactivation(&f.vendor_deactivation_bound(), &prior.slot_id).unwrap().unwrap();
    let settled = settle_vendor_deactivation(f.vendor_deactivation_bound(), &expected, &[2; 32], None, &AtomicBool::new(false), &mut Window).unwrap();
    let binaries = f.desktop.parent().unwrap().join("resources/bin");
    create_private_dir(&binaries).unwrap();
    let server = binaries.join("language_server.exe");
    let (_, patched) = crate::patch_binary::field_signatures();
    write_private(&server, &patched).unwrap();
    let reactivated = upgrade_runtime_checked(f.vendor_deactivation_bound(), &f.host, &hash(&f.host.read_snapshot().unwrap()),
        &f.assets, None, &mut Window, &settled).unwrap();
    assert!(runtime_installed(&f.vendor_deactivation_bound()).unwrap());
    let reopened = Authority::open(&f.vendor_deactivation_bound(), false, false).unwrap();
    let received = receive_current_with_supersession(&reopened.slot).unwrap();
    let old_deployment = prior.runtime_deployment.received().unwrap();
    assert_eq!(received.current.slot_id, prior.slot_id);
    assert_eq!(received.current.runtime_deployment.received().unwrap().gate.native_id, old_deployment.gate.native_id);
    assert!(received.aliases.contains(&prior.binding));
    assert!(received.runtime_objects.contains(&old_deployment.host.native_id));
    assert!(received.runtime_objects.contains(&old_deployment.gate.native_id));
    drop(reopened);
    let rejected = crate::patch_binary::unpatch_binaries_with_admission(vec![server.clone()], |target| {
        admit_native_binary_for_rollback(target, crate::patch_binary::binary_targets, |_| Ok(None), &settled)
    });
    assert!(rejected[0].1.is_err());
    assert_eq!(fs::read(&server).unwrap(), patched);
    prepare_revert_checked(f.vendor_deactivation_bound(), None, &mut Window, &reactivated).unwrap().execute().unwrap();
    assert_eq!(vendor_deactivation_snapshot(&f).bytes, replacement);
}

#[test]
#[ignore = "explicit private native fixture; synthetic Desktop only"]
fn vendor_deactivation_reactivation_preserves_history_through_no_native_call() {
    struct StopBeforeNativeApply { slot: PathBuf }
    impl MaintenanceWindow for StopBeforeNativeApply {
        fn ensure_held(&mut self) -> Result<()> {
            let current: Current = decode(&read_private(&self.slot.join("current.json"))?)?;
            if let Some(operation) = current.active_operation.as_ref().filter(|op| op.kind == OperationKind::UpgradeRuntime) {
                let intent = self.slot.join(&operation.intent.path);
                let directory = intent.parent().ok_or("runtime fixture operation directory absent")?;
                if CheckedPath::observe_review_file(&directory.join("apply-v2-intent.json"))?.is_some() {
                    return Err("fixture stops archive preflight before native replacement".into());
                }
            }
            Ok(())
        }
    }

    let replacement = desktop_hook::pristine_desktop_layout_fixture();
    let (f, prior, _) = vendor_deactivation_fixture("vendor-deactivation-no-native-call", &replacement);
    let bind = || f.vendor_deactivation_bound();
    let expected = observe_vendor_deactivation(&bind(), &prior.slot_id).unwrap().unwrap();
    let deactivated = settle_vendor_deactivation(bind(), &expected, &[2; 32], None, &AtomicBool::new(false), &mut Window).unwrap();
    let slot = Authority::open(&bind(), false, false).unwrap().slot.path.clone();
    let source_sha256 = hash(&f.host.read_snapshot().unwrap());
    let calls = TEST_NATIVE_CALLS.with(|value| value.get());
    let failure = upgrade_runtime_checked(bind(), &f.host, &source_sha256, &f.assets, None,
        &mut StopBeforeNativeApply { slot }, &deactivated).unwrap_err();
    assert!(failure.contains("fixture stops archive preflight before native replacement"));
    let (pending, pending_digest) = f.vendor_deactivation_current();
    assert_eq!(pending.mode, Mode::Pending);
    let operation = pending.active_operation.as_ref().unwrap();
    assert_eq!(operation.kind, OperationKind::UpgradeRuntime);
    super::super::recover(bind(), &operation.id, &pending_digest, None, &mut Window).unwrap();
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), calls);
    assert_eq!(vendor_deactivation_snapshot(&f).bytes, replacement);

    let authority = Authority::open(&bind(), false, false).unwrap();
    assert_eq!(authority.current.mode, Mode::SettledUnchanged);
    let receipt = &authority.current.settled.as_ref().unwrap().evidence;
    assert!(matches!(decode::<Settlement>(&reference(&authority.slot, receipt).unwrap()).unwrap(),
        Settlement::RuntimeUpgrade(UpgradeOutcome::NoNativeCall { .. })));
    let unchanged = authority.apply_current().unwrap();
    assert_ne!(unchanged, deactivated);
    drop(authority);

    upgrade_runtime_checked(bind(), &f.host, &source_sha256, &f.assets, None, &mut Window, &unchanged).unwrap();
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), calls + 1);
    let reopened = Authority::open(&bind(), false, false).unwrap();
    let received = receive_current_with_supersession(&reopened.slot).unwrap();
    let old_deployment = prior.runtime_deployment.received().unwrap();
    assert_eq!(received.current.mode, Mode::SettledApplied);
    assert_eq!(received.current.slot_id, prior.slot_id);
    assert_eq!(received.current.runtime_deployment.received().unwrap().gate.native_id, old_deployment.gate.native_id);
    assert!(received.aliases.contains(&prior.binding));
    assert!(received.runtime_objects.contains(&old_deployment.host.native_id));
    assert!(received.runtime_objects.contains(&old_deployment.gate.native_id));
}

#[test]
#[ignore = "explicit private native fixture; synthetic Desktop only"]
fn vendor_deactivation_refuses_stale_replacement_and_live_runtime() {
    let replacement = desktop_hook::pristine_desktop_layout_fixture();
    let (f, prior, digest) = vendor_deactivation_fixture("vendor-deactivation-stale", &replacement);
    let expected = observe_vendor_deactivation(&f.vendor_deactivation_bound(), &prior.slot_id).unwrap().unwrap();
    let authority = Authority::open(&f.vendor_deactivation_bound(), false, true).unwrap();
    let gate = runtime_gate::read(&authority.slot, &prior.runtime_deployment.received().unwrap().gate.native_id).unwrap();
    drop(authority);
    assert!(settle_vendor_deactivation(f.vendor_deactivation_bound(), &expected, &[2; 32], None, &AtomicBool::new(false), &mut Window).is_err());
    assert_eq!(f.vendor_deactivation_current().1, digest);
    drop(gate);

    fs::write(&f.desktop, b"MZ later vendor executable").unwrap();
    assert!(settle_vendor_deactivation(f.vendor_deactivation_bound(), &expected, &[2; 32], None, &AtomicBool::new(false), &mut Window).is_err());
    assert_eq!(f.vendor_deactivation_current().1, digest);
    assert_eq!(vendor_deactivation_snapshot(&f).bytes, replacement);
}

#[test]
#[ignore = "explicit private fixture parent and old synthetic Desktop ASAR; no Desktop or WSL process"]
fn synthetic_desktop_238_replacement_reverts_and_reactivates_through_its_owner() {
    let f = fixture("desktop-238-replacement");
    assert_eq!(f.original, desktop_hook::pristine_desktop_layout_fixture());
    let bound = || BoundInstallation::open(&f.desktop).unwrap();
    let host_digest = hash(&f.host.read_snapshot().unwrap());
    let initial = observe_apply_current(&bound()).unwrap();
    let old = upgrade_runtime_checked(bound(), &f.host, &host_digest,
        &f.assets, None, &mut Window, &initial).unwrap();
    let ApplyCurrentObservation::Settled { slot_id, current_sha256 } = old else {
        panic!("old runtime did not settle");
    };

    let new_original = desktop_hook::pristine_desktop_238_fixture();
    let archive_path = f.desktop.parent().unwrap().join("resources/app.asar");
    fs::write(NativeFsPath::from_path(&f.desktop).unwrap().as_path(),
        b"MZ synthetic Desktop 2.38; never executed").unwrap();
    fs::write(NativeFsPath::from_path(&archive_path).unwrap().as_path(), &new_original).unwrap();

    let replacement = observe_apply_current(&bound()).unwrap();
    let ApplyCurrentObservation::VendorReplacement(ref expected) = replacement else {
        panic!("new archive was not qualified as the replacement: {replacement:?}");
    };
    assert_eq!(expected.slot_id, slot_id);
    assert_eq!(expected.prior_current_sha256, current_sha256);
    assert!(prepare_revert_checked(bound(), None, &mut Window, &replacement).is_err());
    assert_eq!(bound().bytes(), new_original.as_slice());

    // The existing vendor writer receives the new original before the strict
    // rollback owner can act. An old preimage must never overwrite it.
    let mut window = Window;
    let cancellation = AtomicBool::new(false);
    let update = prepare_vendor_update(&hex::encode(current_sha256), bound(), None,
        VendorRuntimeInput::ReuseReceivedRuntime { source: &f.host, source_sha256: &host_digest },
        None, &cancellation, &mut window).unwrap().execute(None, &cancellation).unwrap();
    let applied = ApplyCurrentObservation::Settled { slot_id: update.slot_id, current_sha256: update.current_sha256 };
    let reverted = prepare_revert_checked(bound(), None, &mut window, &applied)
        .unwrap().execute_with_current().unwrap();
    require_reverted_desktop_for_native_rollback(&bound(), &reverted).unwrap();
    assert_eq!(bound().bytes(), new_original.as_slice());
    assert!(wsl_rollback_inventory(&f.root.join("state").join(user_state_location::WINDOWS_STATE_LEAF))
        .unwrap().active_slots.is_empty());

    let reapplied = upgrade_runtime_checked(bound(), &f.host, &host_digest,
        &f.assets, None, &mut window, &reverted).unwrap();
    assert_eq!(observe_apply_current(&bound()).unwrap(), reapplied);
    let readback_bound = bound();
    let authority = Authority::open(&readback_bound, false, false).unwrap();
    let current = &authority.current;
    assert_eq!(current.mode, Mode::SettledApplied);
    let applied = current.settled.as_ref().unwrap().applied.as_ref().unwrap();
    assert_eq!(applied.pre_digest, hash(&new_original));
}

#[test]
#[ignore = "explicit private fixture with an inert synthetic producer; no process launch"]
fn vendor_login_archive_pin_denies_replacement_until_released() {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::DELETE as FILE_DELETE_ACCESS;

    let f = fixture("vendor-login-archive-pin");
    let archive_path = f.desktop.parent().unwrap().join("resources/app.asar");
    let source_path = NativeFsPath::from_path(&archive_path).unwrap();
    assert!(BoundInstallation::open(&f.desktop).unwrap().pin_vendor_login_archive(&f.host).is_err());
    let open_for_rename = || OpenOptions::new().access_mode(FILE_DELETE_ACCESS)
        .share_mode(READ | WRITE | DELETE).open(source_path.as_path());
    for (imports, pristine) in [
        (false, desktop_hook::pristine_desktop_layout_fixture()),
        (true, desktop_hook::pristine_desktop_238_fixture()),
    ] {
        let candidate = desktop_hook::prepare_gui_archive(&pristine, f.host.as_path().to_str().unwrap()).unwrap();
        fs::write(source_path.as_path(), &candidate.bytes).unwrap();
        let bound = BoundInstallation::open(&f.desktop).unwrap();
        let (actual, held) = bound.pin_vendor_login_archive(&f.host).unwrap();
        drop(bound);
        assert_eq!(actual, imports);
        assert_eq!(open_for_rename().unwrap_err().raw_os_error(),
            Some(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32));
        assert_eq!(held.read_snapshot().unwrap(), candidate.bytes);
        drop(held);
        drop(open_for_rename().unwrap());
    }
    let renamed = archive_path.with_file_name("retained-synthetic-producer.asar");
    absent(&renamed).unwrap();
    let destination_path = NativeFsPath::from_path(&renamed).unwrap();
    let last = fs::read(source_path.as_path()).unwrap();
    fs::rename(source_path.as_path(), destination_path.as_path()).unwrap();
    assert_eq!(fs::read(destination_path.as_path()).unwrap(), last);
}

#[test]
#[ignore = "explicit confined fixture parent and received pristine input; real file replacements"]
fn runtime_legacy_upgrade_keeps_prior_bytes_and_user_revert_is_ultimate() {
    let f = fixture("legacy-upgrade");
    f.legacy_apply();
    let authority = Authority::open(&f.bound(), false, false).unwrap();
    let prior = json(&authority.current).unwrap();
    let old_record = authority
        .current
        .settled
        .as_ref()
        .unwrap()
        .applied
        .as_ref()
        .unwrap()
        .clone();
    let old_evidence = reference(
        &authority.slot,
        &authority.current.settled.as_ref().unwrap().evidence,
    )
    .unwrap();
    let old_original = read_path(&old_record.original_backup, READ).unwrap();
    drop(authority);
    f.upgrade().unwrap();
    let authority = Authority::open(&f.bound(), false, false).unwrap();
    let current = &authority.current;
    let settlement: Settlement =
        decode(&reference(&authority.slot, &current.settled.as_ref().unwrap().evidence).unwrap())
            .unwrap();
    let intent_ref = match settlement {
        Settlement::RuntimeUpgrade(UpgradeOutcome::Applied { intent, .. }) => intent,
        _ => panic!("actual upgrade receipt absent"),
    };
    let intent = receive_intent(&authority.slot, &intent_ref).unwrap();
    assert_eq!(
        reference(&authority.slot, &intent.prior_current).unwrap(),
        prior
    );
    let old_current: Current = decode(&prior).unwrap();
    assert_eq!(
        reference(&authority.slot, &old_current.settled.unwrap().evidence).unwrap(),
        old_evidence
    );
    assert_eq!(
        read_path(&old_record.original_backup, READ)
            .unwrap()
            .identity,
        old_original.identity
    );
    assert_eq!(
        read_path(&old_record.original_backup, READ).unwrap().bytes,
        old_original.bytes
    );
    let new = current.settled.as_ref().unwrap().applied.as_ref().unwrap();
    assert_eq!(new.pre_digest, hash(&f.original));
    assert_ne!(new.post_digest, old_record.post_digest);
    drop(authority);
    prepare_revert(f.bound(), None, &mut Window)
        .unwrap()
        .execute()
        .unwrap();
    assert_eq!(f.archive().bytes, f.original);
}

#[test]
#[ignore = "explicit confined fixture parent and received pristine input; real file replacements"]
fn runtime_rollback_v2_receives_a_new_v1_record_and_native_identity() {
    let f = fixture("rollback-v2");
    f.legacy_apply();
    let old = f.current().0;
    let old_bytes = f.archive().bytes;
    f.upgrade().unwrap();
    f.rollback().unwrap();
    let restored = f.current().0;
    assert_eq!(restored.schema, 3);
    assert_eq!(restored.mode, Mode::SettledApplied);
    assert!(matches!(
        restored.runtime_deployment,
        DeploymentField::Present(None)
    ));
    assert_ne!(restored.binding.archive, old.binding.archive);
    let new_record = restored.settled.as_ref().unwrap().applied.as_ref().unwrap();
    let old_record = old.settled.as_ref().unwrap().applied.as_ref().unwrap();
    assert_ne!(new_record.post, old_record.post);
    assert_ne!(new_record.original_backup, old_record.original_backup);
    assert_eq!(f.archive().bytes, old_bytes);
    assert!(!runtime_installed(&f.bound()).unwrap());
    prepare_revert(f.bound(), None, &mut Window)
        .unwrap()
        .execute()
        .unwrap();
    assert_eq!(f.archive().bytes, f.original);
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), 6);
}

#[test]
#[ignore = "explicit confined fixture parent and received pristine input; real file replacements"]
fn runtime_restart_after_pristine_receipt_continues_without_replaying_v1_revert() {
    let f = fixture("restart-pristine");
    f.legacy_apply();
    TEST_STOP_AFTER_RECEIPT.with(|value| value.set(Some("revert-v1")));
    assert!(f
        .upgrade()
        .unwrap_err()
        .contains("durable actual native receipt"));
    assert_eq!(f.current().0.mode, Mode::Pending);
    assert_eq!(f.archive().bytes, f.original);
    assert!(admit_runtime_read(f.bound(), "wsl-gui-v2").is_err());
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), 2);
    f.recover().unwrap();
    assert!(runtime_installed(&f.bound()).unwrap());
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), 3);
}

#[test]
#[ignore = "explicit confined fixture parent and received pristine input; real file replacements"]
fn runtime_rollback_from_received_pristine_creates_real_v1_apply() {
    let f = fixture("rollback-pristine");
    f.legacy_apply();
    let old = f.current().0;
    let old_bytes = f.archive().bytes;
    TEST_STOP_AFTER_RECEIPT.with(|value| value.set(Some("revert-v1")));
    assert!(f.upgrade().is_err());
    f.rollback().unwrap();
    assert_eq!(f.archive().bytes, old_bytes);
    assert_ne!(f.current().0.binding.archive, old.binding.archive);
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), 3);
    assert!(!runtime_installed(&f.bound()).unwrap());
}

#[test]
#[ignore = "explicit confined fixture parent and received pristine input; real file replacements"]
fn runtime_restart_after_v2_receipt_publishes_without_any_new_native_call() {
    let f = fixture("restart-v2");
    f.legacy_apply();
    TEST_STOP_AFTER_RECEIPT.with(|value| value.set(Some("apply-v2")));
    assert!(f.upgrade().is_err());
    assert_eq!(f.current().0.mode, Mode::Pending);
    let before = TEST_NATIVE_CALLS.with(|value| value.get());
    f.recover().unwrap();
    assert!(runtime_installed(&f.bound()).unwrap());
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), before);
}

#[test]
#[ignore = "explicit confined fixture parent and received pristine input; real file replacements"]
fn runtime_lost_native_receipt_stays_exact_pending_without_replay_or_rollback() {
    let f = fixture("lost-v2-result");
    f.legacy_apply();
    TEST_LOSE_RECEIPT.with(|value| value.set(Some("apply-v2")));
    assert!(f.upgrade().unwrap_err().contains("capture loss"));
    let before = f.current();
    let calls = TEST_NATIVE_CALLS.with(|value| value.get());
    assert!(f.recover().is_err());
    assert!(f.rollback().is_err());
    assert_eq!(f.current().1, before.1);
    assert_eq!(f.current().0.mode, Mode::Pending);
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), calls);
    assert!(runtime_installed(&f.bound()).is_err());
}

#[test]
#[ignore = "explicit confined fixture parent and received pristine input; real file replacements"]
fn runtime_rollback_restart_uses_its_kind_specific_receipts() {
    let f = fixture("restart-rollback");
    f.legacy_apply();
    f.upgrade().unwrap();
    TEST_STOP_AFTER_RECEIPT.with(|value| value.set(Some("revert-v2")));
    assert!(f.rollback().is_err());
    assert_eq!(
        f.current().0.active_operation.as_ref().unwrap().kind,
        OperationKind::RollbackRuntime
    );
    let before = TEST_NATIVE_CALLS.with(|value| value.get());
    f.recover().unwrap();
    assert_eq!(TEST_NATIVE_CALLS.with(|value| value.get()), before + 1);
    assert!(!runtime_installed(&f.bound()).unwrap());
}
