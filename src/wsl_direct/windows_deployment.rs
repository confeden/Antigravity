//! Explicit nonsecret deployment-data acquisition. This module knows the one
//! admitted registration interface; generic path/native code does not parse it.
use super::windows_installation as owner;
pub(crate) use super::windows_installation::RegistrationRenewalError;
#[cfg(test)]
pub(crate) use super::windows_installation::RetainedRegistrationBackup;
use owner::{
    AncestorAccessContext, AncestorInputs, BoundInstallation, CheckedPath, DeploymentVerifier,
    NativeObjectId, PathKind, PathPurpose, SavedDeploymentEvent, SavedDeploymentName,
    SavedDeploymentOperation, SavedDeploymentPending, WindowsExecutablePath, WindowsLocalPath,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::ffi::OsString;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use crate::wsl_api::{
    WslRecoveryAction, WslRecoveryArchive, WslRecoveryFacts, WslRecoveryGateway,
    WslRecoveryNativeCall, WslRecoveryOutcome, WslRecoveryReadback,
};
type Result<T> = std::result::Result<T, String>;
const PROVIDER: &str = "codex-windows-sandbox-v1";
const PUBLISHER: &str = "OpenAI OpCo, LLC";

pub(crate) const SAVED_DEPLOYMENT_COLLECTION_FLAG: &str = "--wsl-collect-deployment-context";

struct SavedCollectionInputs {
    desktop: WindowsExecutablePath,
    marker: WindowsLocalPath,
    provider_binary: WindowsExecutablePath,
}

impl SavedCollectionInputs {
    fn parse(mut args: impl Iterator<Item = OsString>) -> std::result::Result<Self, &'static str> {
        let (mut desktop, mut marker, mut provider_binary) = (None, None, None);
        while let Some(flag) = args.next() {
            let slot = match flag.to_str() {
                Some("--desktop") => &mut desktop,
                Some("--marker") => &mut marker,
                Some("--provider-binary") => &mut provider_binary,
                _ => return Err("unknown deployment collection argument"),
            };
            if slot.is_some() {
                return Err("duplicate deployment collection argument");
            }
            *slot = Some(args.next().ok_or("missing deployment collection argument value")?);
        }
        let desktop = desktop.ok_or("missing --desktop")?;
        let marker = marker.ok_or("missing --marker")?;
        let provider_binary = provider_binary.ok_or("missing --provider-binary")?;
        Ok(Self {
            desktop: WindowsExecutablePath::parse(&desktop).map_err(|_| "invalid --desktop path")?,
            marker: WindowsLocalPath::parse(&marker).map_err(|_| "invalid --marker path")?,
            provider_binary: WindowsExecutablePath::parse(&provider_binary).map_err(|_| "invalid --provider-binary path")?,
        })
    }
}

pub(crate) fn run_saved_deployment_collection(args: impl Iterator<Item = OsString>) -> i32 {
    let result = super::ConsoleGuard::install()
        .map_err(|_| "deployment collection cancellation owner unavailable".to_owned())
        .and_then(|_console| collect_saved_from_args(args, &super::CANCEL));
    match result {
        Ok(()) => {
            println!("WSL_DEPLOYMENT_CONTEXT_V1 COLLECTED");
            0
        }
        Err(error) => {
            eprintln!("WSL deployment context: {error}");
            1
        }
    }
}

pub(super) fn collect_saved_from_args(args: impl Iterator<Item = OsString>, cancelled: &AtomicBool) -> Result<()> {
    let inputs = SavedCollectionInputs::parse(args).map_err(str::to_owned)?;
    collect_saved(inputs, cancelled)
}

fn collect_saved(inputs: SavedCollectionInputs, cancelled: &AtomicBool) -> Result<()> {
    if cancelled.load(Ordering::SeqCst) { return Err("deployment collection cancelled before admission".into()); }
    let mut bound = BoundInstallation::open(inputs.desktop.as_path())
        .map_err(|_| "selected Desktop installation could not be bound")?;
    bound.require_desktop_anchor()
        .map_err(|_| "selected executable is not the checked Desktop anchor")?;
    let output = owner::saved_deployment_data_path()
        .map_err(|_| "saved DATA location could not be received")?;
    let (context, bytes) = prepare_collection(&bound, inputs.marker.as_path(), inputs.provider_binary.as_path())
        .map_err(|failure| failure.public_stage())?;
    bound.attach_ancestor_context(context)
        .map_err(|_| "qualified deployment context changed before staging")?;
    let owner = bound.admit_saved_deployment_operation()
        .map_err(|_| "RecoveryRequired: saved DATA owner or serialization lease unavailable")?;
    let (user_sid, machine_sid) = owner::owner_machine_wire()
        .map_err(|_| "RecoveryRequired: current saved DATA user/machine binding unavailable")?;
    let binding = PendingBinding {
        parent: owner.parent_id(), desktop_root: bound.native_root_id(), desktop_executable: bound.native_executable_id(),
        user_sid, machine_sid, bytes_sha256: hash(&bytes), bytes_len: bytes.len(),
    };
    if let Some(pending) = owner.read_pending()
        .map_err(|_| "RecoveryRequired: protected pending DATA is unconfirmed and was preserved")? {
        return Err(report_pending(&owner, &bound, &binding, &pending));
    }
    if owner.observe_data(None, None).map_err(|_| "saved DATA vacancy could not be established")?
        != SavedDeploymentName::Vacant {
        return Err("saved DATA destination is occupied and was preserved".into());
    }
    if cancelled.load(Ordering::SeqCst) { return Err("deployment collection cancelled before pending creation".into()); }
    let operation = owner::new_request_id().map_err(|_| "saved DATA operation ID unavailable")?;
    let mut pending = owner.create_pending()
        .map_err(|failure| {
            let settlement = &failure.evidence["sameProcessSettlement"];
            if settlement["result"].as_str() == Some("pending-disposition-received") {
                "pending creation failed; native disposition of the owned pending file was received"
            } else if failure.evidence["emptyObjectDispositionReceived"].as_bool() == Some(true) {
                "pending creation failed; the native owner disposed of its empty creation"
            } else {
                "RecoveryRequired: pending creation failed; no DATA stage started and any pending entry was preserved"
            }
        })?;
    append_pending(&mut pending, &PendingFrame::Intent { schema: 1, operation: operation.clone(), binding })
        .map_err(|_| "RecoveryRequired: pending intent was not independently received; no stage started")?;

    let pending = RefCell::new(pending);
    let result = owner.publish(&operation, &bytes, cancelled, |snapshot| {
        receive_carrier(|| bound.ancestor_inputs(), snapshot)?.revalidate()
    }, |event| {
        let frame = match event {
            SavedDeploymentEvent::StageCreated(id) => PendingFrame::StageCreated { id: id.clone() },
            SavedDeploymentEvent::StageQualified(snapshot) => {
                if snapshot != bytes.as_slice() { return Err("qualified DATA stage bytes changed before recording".into()); }
                PendingFrame::StageQualified
            }
        };
        append_pending(&mut pending.borrow_mut(), &frame)
    });
    let mut pending = pending.into_inner();
    let recorded = record_publication_outcome(&mut pending, &result);
    match result {
        Ok(id) => {
            if recorded.is_err() {
                return Err("RecoveryRequired: native DATA publication was received; pending outcome persistence failed".into());
            }
            let retirement = owner.retire_pending(pending, &id, &hash(&bytes))
                .map_err(|_| "RecoveryRequired: native DATA publication was received; pending retirement unconfirmed")?;
            if retirement.pending_name_vacant != Some(true) {
                return Err("RecoveryRequired: native DATA publication and pending disposition were received; pending name vacancy is unconfirmed".into());
            }
            Ok(())
        }
        Err(failure) => {
            let reason = saved_publication_failure(&failure, &output);
            if recorded.is_err() {
                return Err(format!("RecoveryRequired: {reason} (pending outcome persistence failed)"));
            }
            match owner.retire_unpublished_pending(pending, &operation, &failure) {
                Ok(Some(retirement)) if retirement.pending_name_vacant == Some(true)
                    && retirement.no_effect_names_vacant == Some(true) =>
                    Err(format!("{reason} (owned pending disposition received; names observed vacant)")),
                Ok(Some(_)) => Err(format!("RecoveryRequired: {reason} (owned pending disposition received; post-disposition name vacancy unconfirmed)")),
                Ok(None) => Err(format!("RecoveryRequired: {reason} (pending outcome retained)")),
                Err(_) => Err(format!("RecoveryRequired: {reason} (pending outcome retained; pre-disposition checks or native disposition failed)")),
            }
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PendingBinding {
    parent: NativeObjectId,
    desktop_root: NativeObjectId,
    desktop_executable: NativeObjectId,
    user_sid: String,
    machine_sid: String,
    bytes_sha256: String,
    bytes_len: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "kebab-case", deny_unknown_fields)]
enum PendingFrame {
    Intent { schema: u32, operation: String, binding: PendingBinding },
    StageCreated { id: NativeObjectId },
    StageQualified,
    Outcome { actual: RecordedOutcome, failure: Option<RecordedFailure> },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "rename", rename_all = "kebab-case", deny_unknown_fields)]
enum RecordedOutcome {
    RenameNotObserved,
    RenameRejected,
    Renamed { id: Option<NativeObjectId>, received: bool },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedFailure {
    phase: String,
    cause: String,
    created: Option<bool>,
    created_file_id: Option<NativeObjectId>,
    stage_file_id: Option<NativeObjectId>,
    empty_object_disposition_received: Option<bool>,
    disposition: serde_json::Value,
    settlement: serde_json::Value,
}

struct ReceivedPending {
    operation: String,
    stage: Option<NativeObjectId>,
    qualified: bool,
    outcome: Option<RecordedOutcome>,
    failure: Option<RecordedFailure>,
    intact_tail: bool,
}

fn append_pending(pending: &mut SavedDeploymentPending, event: &PendingFrame) -> Result<()> {
    let mut encoded = json(event)?;
    encoded.push(b'\n');
    pending.append(&encoded)
}

pub(super) fn record_publication_outcome(pending: &mut SavedDeploymentPending,
    result: &std::result::Result<NativeObjectId, owner::MetadataFailure>) -> Result<()> {
    let (actual, failure) = match result {
        Ok(id) => (RecordedOutcome::Renamed { id: Some(id.clone()), received: true }, None),
        Err(failure) => {
            let evidence = &failure.evidence;
            let stage_file_id = serde_json::from_value(evidence["stageNativeId"].clone()).ok();
            let actual = match evidence["stageRenameResult"].as_bool() {
                Some(true) => RecordedOutcome::Renamed {
                    id: stage_file_id.clone(),
                    received: evidence["sameProcessSettlement"]["result"].as_str() == Some("canonical-received"),
                },
                Some(false) => RecordedOutcome::RenameRejected,
                None => RecordedOutcome::RenameNotObserved,
            };
            let facts = RecordedFailure {
                phase: failure.phase.into(), cause: failure.cause.clone(), created: evidence["created"].as_bool(),
                created_file_id: serde_json::from_value(evidence["nativeId"].clone()).ok(), stage_file_id,
                empty_object_disposition_received: evidence["emptyObjectDispositionReceived"].as_bool(),
                disposition: evidence["disposition"].clone(), settlement: evidence["sameProcessSettlement"].clone(),
            };
            (actual, Some(facts))
        }
    };
    append_pending(pending, &PendingFrame::Outcome { actual, failure })
}

fn receive_pending(bytes: &[u8], expected: &PendingBinding) -> Result<ReceivedPending> {
    let mut rows = bytes.split_inclusive(|byte| *byte == b'\n');
    let initial = rows.next().and_then(|row| row.strip_suffix(b"\n")).ok_or("pending intent absent or partial")?;
    let PendingFrame::Intent { schema: 1, operation, binding } = decode(initial)? else {
        return Err("unsupported pending DATA intent".into());
    };
    owner::validate_request_id(&operation)?;
    if binding != *expected { return Err("pending DATA binding changed".into()); }
    let mut pending = ReceivedPending { operation, stage: None, qualified: false, outcome: None,
        failure: None, intact_tail: true };
    for row in rows {
        let frame = row.strip_suffix(b"\n").and_then(|row| decode(row).ok());
        if pending.outcome.is_some() || !frame.is_some_and(|frame| pending.accept(frame)) {
            pending.intact_tail = false;
            break;
        }
    }
    Ok(pending)
}

impl ReceivedPending {
    fn accept(&mut self, frame: PendingFrame) -> bool {
        match frame {
            PendingFrame::StageCreated { id } if self.stage.is_none() => self.stage = Some(id),
            PendingFrame::StageQualified if self.stage.is_some() && !self.qualified => self.qualified = true,
            PendingFrame::Outcome { actual, failure } => {
                match &actual {
                    RecordedOutcome::RenameNotObserved if failure.is_some() => {},
                    RecordedOutcome::RenameRejected if self.qualified && failure.is_some() => {},
                    RecordedOutcome::Renamed { id: Some(id), received } if self.qualified
                        && self.stage.as_ref() == Some(id) && (*received || failure.is_some()) => {},
                    RecordedOutcome::Renamed { id: None, .. } if self.qualified && failure.is_some() => {},
                    _ => return false,
                }
                if self.stage.is_none() {
                    self.stage = failure.as_ref().filter(|facts| facts.created == Some(true))
                        .and_then(|facts| facts.created_file_id.clone());
                }
                self.outcome = Some(actual);
                self.failure = failure;
            }
            _ => return false,
        }
        true
    }

    fn recorded_rename(&self) -> &'static str {
        match &self.outcome {
            None => "bound record contains no received rename outcome",
            Some(RecordedOutcome::RenameNotObserved) => "record reports no observed native rename",
            Some(RecordedOutcome::RenameRejected) => "record reports a rejected native rename",
            Some(RecordedOutcome::Renamed { received: true, .. }) => "record reports native rename and receiving",
            Some(RecordedOutcome::Renamed { received: false, .. }) => "record reports native rename with receiving unconfirmed",
        }
    }
}

fn report_pending(owner: &SavedDeploymentOperation<'_>, bound: &BoundInstallation, binding: &PendingBinding,
    bytes: &[u8]) -> String {
    let Ok(pending) = receive_pending(bytes, binding) else {
        return "RecoveryRequired: pending DATA is corrupt, partial or has a different binding; all entries preserved".into();
    };
    let digest = pending.qualified.then_some(binding.bytes_sha256.as_str());
    let stage = owner.observe_stage(&pending.operation, pending.stage.as_ref(), digest);
    let current = owner.observe_data(pending.stage.as_ref(), digest);
    let location = match (&stage, &current) {
        (Ok(SavedDeploymentName::Vacant), Ok(SavedDeploymentName::Vacant)) => "stage and DATA names are currently vacant",
        (Ok(SavedDeploymentName::MatchesRecorded), Ok(SavedDeploymentName::Vacant)) => "a recorded stage identity is visible; ownership is unconfirmed",
        (Ok(SavedDeploymentName::Vacant), Ok(SavedDeploymentName::MatchesRecorded)) => "a recorded identity is visible at DATA; the historical outcome is unconfirmed",
        _ => "stage or DATA names are occupied by unbound entries or could not be confirmed",
    };
    let independently_received = !matches!(current, Ok(SavedDeploymentName::Vacant))
        && owner.revalidate().and_then(|()| receive_for_installation(bound, None))
            .and_then(|received| { owner.revalidate()?; Ok(received.is_some()) }).unwrap_or(false);
    let qualification = if independently_received { "current DATA was independently qualified by its receiver" }
        else { "current DATA qualification was not established" };
    let tail = if pending.intact_tail { "record prefix is intact" } else { "record tail is corrupt or partial; valid bound prefix retained" };
    let creation = match pending.failure.as_ref() {
        Some(facts) if facts.created == Some(true) && (facts.empty_object_disposition_received == Some(true)
            || facts.settlement["result"].as_str() == Some("stage-disposition-received")) =>
            "record reports stage creation and a received disposition",
        _ if pending.stage.is_some() => "record reports a stage identity",
        _ => "record has no received stage identity",
    };
    format!("RecoveryRequired: existing pending DATA preserved ({tail}; {}; {creation}; {location}; {qualification})", pending.recorded_rename())
}

fn saved_publication_failure(failure: &owner::MetadataFailure, output: &Path) -> String {
    let evidence = &failure.evidence;
    let settlement = &evidence["sameProcessSettlement"];
    let stage = if evidence["stageRenameResult"].as_bool() == Some(true) {
        "native saved DATA publication occurred and was retained, but receiving failed"
    } else {
        match evidence["publicationStage"].as_str() {
            Some("stage-persistence") => "private DATA staging or durability verification failed",
            Some("pre-publication-qualification") => "DATA publication stopped before rename during qualification or cancellation",
            Some("native-publication") => "atomic saved DATA publication failed without replacing the destination",
            _ => "saved DATA staging admission failed",
        }
    };
    let mut message = saved_publication_message(stage, output);
    match settlement["result"].as_str() {
        Some("canonical-received") => message.push_str(" (canonical DATA was requalified in this process)"),
        Some("stage-disposition-received") => message.push_str(" (native disposition of the owned stage was received)"),
        Some("held") => message.push_str(" (same-process custody settlement remains incomplete)"),
        _ => {},
    }
    if settlement["receipt"]["stageAbsent"].as_bool() == Some(false)
        || evidence["disposition"]["stageAbsent"].as_bool() == Some(false) {
        message.push_str(" (stage name vacancy could not be confirmed)");
    }
    message
}

fn saved_publication_message(stage: &str, output: &Path) -> String {
    let effect = match owner::deployment_output_vacant(output) {
        Ok(true) => "saved DATA is absent",
        Ok(false) => "saved DATA is present and preserved",
        Err(_) => "saved DATA presence is unconfirmed",
    };
    format!("{stage} ({effect})")
}

fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| e.to_string())
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err("deployment UTF-8 BOM is unsupported".into());
    }
    std::str::from_utf8(bytes).map_err(|_| "deployment UTF-8 invalid")?;
    serde_json::from_slice(bytes).map_err(|e| {
        format!(
            "deployment schema invalid at line {} column {} ({:?})",
            e.line(),
            e.column(),
            e.classify()
        )
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u32,
    offline_username: String,
    online_username: String,
    created_at: String,
    read_roots: Vec<serde_json::Value>,
    write_roots: Vec<serde_json::Value>,
}
#[derive(Serialize)]
struct Selected<'a> {
    version: u32,
    offline_username: &'a str,
    online_username: &'a str,
}
fn marker(bytes: &[u8]) -> Result<([String; 2], String)> {
    let marker: Marker = decode(bytes)?;
    if marker.version != 5
        || marker.offline_username.is_empty()
        || marker.online_username.is_empty()
        || marker.offline_username == marker.online_username
        || marker
            .offline_username
            .chars()
            .chain(marker.online_username.chars())
            .any(char::is_control)
    {
        return Err(
            "UnsupportedActorContext: registration role/version interface unsupported".into(),
        );
    }
    // Date/root elements are required schema data, never decoded into authority.
    let _non_authorizing = (&marker.created_at, &marker.read_roots, &marker.write_roots);
    let selected = hash(&json(&Selected {
        version: marker.version,
        offline_username: &marker.offline_username,
        online_username: &marker.online_username,
    })?);
    Ok(([marker.offline_username, marker.online_username], selected))
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MarkerData {
    path: std::path::PathBuf,
    native_id: NativeObjectId,
    selected_fields_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BinaryData {
    path: std::path::PathBuf,
    native_id: NativeObjectId,
    sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleSids {
    offline: String,
    online: String,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Carrier {
    schema: u32,
    provider: String,
    owner_sid: String,
    machine_account_domain_sid: String,
    roles: Vec<String>,
    marker: MarkerData,
    provider_binary: BinaryData,
    group_sid: String,
    role_sids: RoleSids,
}
fn roles(provider: &str, roles: &[String]) -> Result<()> {
    let mut roles = roles.to_vec();
    roles.sort();
    if provider != PROVIDER || roles != ["offline", "online"] {
        return Err(
            "UnsupportedActorContext: deployment provider/selected role scope unsupported".into(),
        );
    }
    Ok(())
}
fn read(path: &CheckedPath) -> Result<Vec<u8>> {
    path.read_snapshot()
}
struct Registration {
    marker: CheckedPath,
    binary: CheckedPath,
    names: [String; 2],
    selected: String,
    binary_digest: String,
    marker_sd: String,
    binary_sd: String,
    signer: String,
}
impl DeploymentVerifier for Registration {
    fn registration_file(&self) -> &File {
        &self.marker.file
    }
    fn revalidate(&self) -> Result<()> {
        self.marker.recheck()?;
        self.binary.recheck()?;
        let (names, selected) = marker(&read(&self.marker)?)?;
        if names != self.names
            || selected != self.selected
            || self.marker.security_digest()? != self.marker_sd
            || self.binary.security_digest()? != self.binary_sd
            || self.binary.read_checked_snapshot()?.digest() != self.binary_digest
        {
            return Err(
                "UnsupportedActorContext: registration/binary/native security binding changed"
                    .into(),
            );
        }
        let signer = owner::verify_signature(&self.binary)?;
        if signer.organization != PUBLISHER
            || signer.simple_name != PUBLISHER
            || signer.certificate_sha256 != self.signer
        {
            return Err("UnsupportedActorContext: expected signed provider changed".into());
        }
        Ok(())
    }
}
fn registration_interface(bytes: &[u8]) -> bool {
    [
        b"setup_marker.json".as_slice(),
        b"offline_username".as_slice(),
        b"online_username".as_slice(),
        b"created_at".as_slice(),
        b"read_roots".as_slice(),
        b"write_roots".as_slice(),
    ]
    .iter()
    .all(|needle| memchr::memmem::find(bytes, needle).is_some())
}
fn registration(marker_path: &Path, binary_path: &Path) -> Result<Registration> {
    let marker_pin = CheckedPath::open(marker_path, PathKind::File, PathPurpose::Source)?;
    owner::WindowsExecutablePath::parse(binary_path.as_os_str())?;
    let binary = CheckedPath::open(binary_path, PathKind::File, PathPurpose::Executable)?;
    let (names, selected) = marker(&read(&marker_pin)?)?;
    let binary_snapshot = binary.read_checked_snapshot()?;
    if !registration_interface(binary_snapshot.bytes()) {
        return Err(
            "UnsupportedActorContext: signed provider registration interface association absent"
                .into(),
        );
    }
    let signer = owner::verify_signature(&binary)?;
    if signer.organization != PUBLISHER || signer.simple_name != PUBLISHER {
        return Err("UnsupportedActorContext: unexpected signed provider identity".into());
    }
    let binary_digest = binary_snapshot.digest().to_owned();
    let marker_sd = marker_pin.security_digest()?;
    let binary_sd = binary.security_digest()?;
    Ok(Registration {
        marker: marker_pin,
        binary,
        names,
        selected,
        binary_digest,
        marker_sd,
        binary_sd,
        signer: signer.certificate_sha256,
    })
}
fn qualify(
    inputs: AncestorInputs,
    proof: Registration,
    expected: Option<&Carrier>,
    prequalified: Option<owner::QualifiedGroup>,
) -> Result<(AncestorAccessContext, Carrier)> {
    let (owner_sid, machine_account_domain_sid) = owner::owner_machine_wire()?;
    let group = match prequalified {
        Some(group) => group,
        None => owner::qualify_group(&inputs, proof.names.clone())?,
    };
    let (group_sid, role_sids) = group.wire()?;
    let data = Carrier {
        schema: 1,
        provider: PROVIDER.into(),
        owner_sid,
        machine_account_domain_sid,
        roles: vec!["offline".into(), "online".into()],
        marker: MarkerData {
            path: proof.marker.as_path().into(),
            native_id: proof.marker.native_id(),
            selected_fields_sha256: proof.selected.clone(),
        },
        provider_binary: BinaryData {
            path: proof.binary.as_path().into(),
            native_id: proof.binary.native_id(),
            sha256: proof.binary_digest.clone(),
        },
        group_sid,
        role_sids: RoleSids {
            offline: role_sids[0].clone(),
            online: role_sids[1].clone(),
        },
    };
    if let Some(e) = expected {
        if e.marker.native_id != data.marker.native_id
            || e.marker.selected_fields_sha256 != data.marker.selected_fields_sha256
            || e.provider_binary.native_id != data.provider_binary.native_id
            || e.provider_binary.sha256 != data.provider_binary.sha256
            || e.group_sid != data.group_sid
            || e.role_sids.offline != data.role_sids.offline
            || e.role_sids.online != data.role_sids.online
        {
            return Err(
                "UnsupportedActorContext: deployment carrier/native registration binding drift"
                    .into(),
            );
        }
    }
    let context = owner::receive_ancestor_context(
        owner::OwnerScope::SelectedDeploymentDelegates,
        inputs,
        group,
        Box::new(proof),
    )?;
    Ok((context, data))
}
pub(crate) fn collect(
    bound: &BoundInstallation,
    provider: &str,
    selected: &str,
    marker: &Path,
    binary: &Path,
    output: &Path,
) -> Result<()> {
    roles(
        provider,
        &selected.split(',').map(str::to_string).collect::<Vec<_>>(),
    )?;
    let plan = bound.validate_deployment_output(output)?;
    let (_context, bytes) = prepare_collection(bound, marker, binary).map_err(CollectFailure::private_detail)?;
    owner::write_deployment_output(plan, &bytes)?;
    let readback: Carrier = decode(&owner::read_deployment_data(output)?)?;
    if json(&readback)? != bytes {
        return Err("deployment data independent readback mismatch".into());
    }
    Ok(())
}

enum CollectFailure {
    Qualification(String),
    Encode(String),
}

impl CollectFailure {
    fn private_detail(self) -> String {
        match self {
            Self::Qualification(error) | Self::Encode(error) => error,
        }
    }

    fn public_stage(&self) -> &'static str {
        match self {
            Self::Qualification(_) => "marker, signed provider or deployment role context was not qualified",
            Self::Encode(_) => "qualified deployment DATA could not be encoded",
        }
    }
}

fn prepare_collection(bound: &BoundInstallation, marker: &Path, binary: &Path)
    -> std::result::Result<(AncestorAccessContext, Vec<u8>), CollectFailure> {
    let inputs = bound.ancestor_inputs().map_err(CollectFailure::Qualification)?;
    let registration = registration(marker, binary).map_err(CollectFailure::Qualification)?;
    let (context, data) = qualify(
        inputs,
        registration,
        None,
        None,
    ).map_err(CollectFailure::Qualification)?;
    context.revalidate().map_err(CollectFailure::Qualification)?;
    let bytes = json(&data).map_err(CollectFailure::Encode)?;
    Ok((context, bytes))
}

#[derive(PartialEq, Eq)]
pub(super) struct ExplicitRollbackProviderSelection {
    provider_path: std::path::PathBuf,
    provider_locator: Vec<u16>,
    provider_id: NativeObjectId,
    provider_digest: String,
    data_id: NativeObjectId,
    data_digest: String,
    desktop_root: NativeObjectId,
    desktop_anchor: NativeObjectId,
}

impl ExplicitRollbackProviderSelection {
    pub(super) fn provider_open_spelling(&self) -> Vec<u16> {
        self.provider_path.as_os_str().encode_wide().collect()
    }

    pub(super) fn intent_commitment(
        &self,
        operation: &impl Serialize,
        slot_id: &str,
        operation_id: &str,
        prior_current_sha256: &str,
        original_settings_sha256: &[u8; 32],
    ) -> Result<[u8; 32]> {
        let binding = (
            "ag-wsl-explicit-rollback-intent-v1",
            operation, slot_id, operation_id, prior_current_sha256, original_settings_sha256,
            &self.provider_locator, &self.provider_id, &self.provider_digest,
            &self.data_id, &self.data_digest, &self.desktop_root, &self.desktop_anchor,
        );
        Ok(Sha256::digest(json(&binding)?).into())
    }
}

/// Observe the exact signed candidate for explicit selection and confirmation.
pub(super) fn observe_explicit_rollback_provider(
    bound: &BoundInstallation,
    provider_binary: &WindowsExecutablePath,
) -> Result<ExplicitRollbackProviderSelection> {
    let (_, _, selection, _) = qualify_stale_rollback_registration(bound, provider_binary)?;
    Ok(selection)
}

fn require_provider_candidate_identity(pinned: &NativeObjectId, qualified: &NativeObjectId) -> Result<()> {
    if pinned != qualified {
        return Err("CurrentChanged: running rollback provider file differs from the qualified candidate".into());
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn qualify_explicit_rollback_fixture_context(
    bound: &BoundInstallation,
    provider_binary: &WindowsExecutablePath,
) -> Result<AncestorAccessContext> {
    let (_, context, _, _) = qualify_stale_rollback_registration(bound, provider_binary)?;
    Ok(context)
}

#[cfg(test)]
pub(super) fn explicit_rollback_fixture_role_binding(
    data: &Path,
) -> Result<(String, [String; 2], [String; 2])> {
    let saved: Carrier = decode(&owner::read_deployment_data(data)?)?;
    require_current_carrier_actor(&saved)?;
    let marker_pin = CheckedPath::open(&saved.marker.path, PathKind::File, PathPurpose::Source)?;
    let (names, digest) = marker(&read(&marker_pin)?)?;
    if marker_pin.native_id() != saved.marker.native_id || digest != saved.marker.selected_fields_sha256 {
        return Err("fixture marker binding differs".into());
    }
    Ok((saved.group_sid, names, [saved.role_sids.offline, saved.role_sids.online]))
}

struct StaleRollbackCarrier {
    data: CheckedPath,
    bytes: Vec<u8>,
    saved: Carrier,
    provider: WindowsExecutablePath,
}

fn receive_stale_rollback_carrier() -> Result<StaleRollbackCarrier> {
    let data = CheckedPath::open(&owner::saved_deployment_data_path()?, PathKind::File, PathPurpose::Review)?;
    let bytes = owner::read_deployment_data(data.as_path())?;
    let saved: Carrier = decode(&bytes)?;
    require_current_carrier_actor(&saved)?;
    let provider = WindowsExecutablePath::parse(saved.provider_binary.path.as_os_str())?;
    owner::require_missing_rollback_provider(&provider)?;
    Ok(StaleRollbackCarrier { data, bytes, saved, provider })
}

pub(crate) fn read_confirmed_stale_rollback() -> bool {
    receive_stale_rollback_carrier().is_ok()
        && owner::wsl_rollback_inventory(&crate::dns_forwarder::log_dir())
            .is_ok_and(|inventory| inventory.active_slots.len() == 1)
}

/// Private checked selection. Only its harmless description and an unrelated
/// one-shot choice ID may leave the Controller for the presentation layer.
pub(crate) struct ExplicitRecoveryCandidate {
    desktop: std::path::PathBuf,
    provider: ExplicitRollbackProviderSelection,
    current: owner::ApplyCurrentObservation,
    saved_directory: bool,
}

pub(crate) struct ExplicitRecoveryResult {
    pub(crate) outcome: WslRecoveryOutcome,
    pub(crate) facts: WslRecoveryFacts,
    // Keep unreconciled native observations in the private owning worker.
    // The UI can receive only the fixed categories in `facts`.
    retained: Option<ExplicitOwnerFailure>,
}

enum ExplicitOwnerFailure {
    Restore(owner::ExplicitRollbackFailure),
    Settle(owner::ExplicitPendingFailure),
}

impl ExplicitRecoveryResult {
    pub(crate) fn plain(outcome: WslRecoveryOutcome) -> Self {
        Self { outcome, facts: WslRecoveryFacts::default(), retained: None }
    }

    pub(crate) fn needs_custody_hold(&self) -> bool {
        use owner::gateway_rules::GatewayRuleError::NativeUnsettled;
        match self.retained.as_ref() {
            Some(ExplicitOwnerFailure::Settle(owner::ExplicitPendingFailure::Settlement {
                gateway_failure, custody, ..
            })) => custody.is_held()
                || matches!(gateway_failure.as_ref(), Some(NativeUnsettled { persistence_failed: true, .. })),
            Some(ExplicitOwnerFailure::Restore(owner::ExplicitRollbackFailure::Gateway {
                cause, progress, ..
            })) => progress.cutoff_pending_persistence()
                || matches!(cause, NativeUnsettled { persistence_failed: true, .. }),
            Some(ExplicitOwnerFailure::Restore(
                owner::ExplicitRollbackFailure::Archive { actual, .. }
                | owner::ExplicitRollbackFailure::Readback { actual, .. },
            )) => actual.as_ref().is_some_and(owner::ExplicitArchiveEvidence::needs_custody_hold),
            _ => false,
        }
    }

    pub(crate) fn invalidates_readiness(&self) -> bool {
        use owner::gateway_rules::{GatewayActionReport, GatewayRuleError};
        self.facts.archive.is_some_and(|archive| archive.restored
            || matches!(archive.native_call, WslRecoveryNativeCall::ReturnedSuccess | WslRecoveryNativeCall::ReturnedFailure))
            || matches!(self.facts.gateway, Some(WslRecoveryGateway::Retired | WslRecoveryGateway::CompletedCalls(_)))
            || matches!(self.retained.as_ref(), Some(ExplicitOwnerFailure::Restore(
                owner::ExplicitRollbackFailure::Gateway {
                    cause: GatewayRuleError::NativeUnsettled { outcome, .. }, ..
                }
            )) if outcome.action != GatewayActionReport::NotInvoked)
    }

    #[cfg(test)]
    pub(crate) fn retains_settlement_diagnostic(&self, expected: &str) -> bool {
        matches!(&self.retained, Some(ExplicitOwnerFailure::Settle(
            owner::ExplicitPendingFailure::Settlement { cause, .. }
        )) if cause.contains(expected))
    }
}

impl ExplicitRecoveryCandidate {
    pub(crate) fn saved_directory(&self) -> bool {
        self.saved_directory
    }

    pub(crate) fn action(&self) -> WslRecoveryAction {
        if matches!(self.current, owner::ApplyCurrentObservation::Settled { .. }) {
            WslRecoveryAction::Restore
        } else {
            WslRecoveryAction::SettlePending
        }
    }

    pub(crate) fn execute<R: owner::gateway_rules::GatewayRuleRunner, W: owner::MaintenanceWindow>(
        self,
        saved: Option<[u8; 32]>,
        runner: &mut R,
        window: &mut W,
        cancel: &AtomicBool,
    ) -> ExplicitRecoveryResult {
        use WslRecoveryOutcome::*;
        if cancel.load(Ordering::SeqCst) {
            return ExplicitRecoveryResult::plain(CancelledBeforeStart);
        }
        let Ok(bound) = BoundInstallation::open(&self.desktop) else { return ExplicitRecoveryResult::plain(Unavailable); };
        match self.action() {
            WslRecoveryAction::Restore => {
                let Some(saved) = saved else { return ExplicitRecoveryResult::plain(StaleSelection); };
                match rollback_with_selected_provider(
                    bound, &self.provider, &self.current, saved, None, runner, window, cancel,
                ) {
                    Ok(result) => ExplicitRecoveryResult {
                        outcome: Restored,
                        facts: WslRecoveryFacts {
                            gateway: Some(retired_gateway_evidence(&self.current, &result.gateway_current)),
                            archive: Some(WslRecoveryArchive {
                                native_call: WslRecoveryNativeCall::ReturnedSuccess, restored: true,
                            }),
                            readback: Some(WslRecoveryReadback::Settled),
                        },
                        retained: None,
                    },
                    Err(cause) => receive_restore_failure(&self.current, cause),
                }
            }
            WslRecoveryAction::SettlePending => receive_pending_recovery_result(
                &self.current,
                settle_rollback_with_selected_provider(bound, &self.provider, &self.current, runner, window, cancel),
            ),
        }
    }

    pub(crate) fn desktop(&self) -> &Path {
        &self.desktop
    }

    /// Renew only the saved provider registration of the selected applied Desktop.
    pub(crate) fn renew_saved_registration(&self, cancel: &AtomicBool)
        -> std::result::Result<(), RegistrationRenewalError> {
        if cancel.load(Ordering::SeqCst) {
            return Err(RegistrationRenewalError::Cancelled);
        }
        let mut bound = BoundInstallation::open(&self.desktop)?;
        let provider = WindowsExecutablePath::parse(self.provider.provider_path.as_os_str())?;
        let (data, context, selected, carrier) = qualify_stale_rollback_registration(&bound, &provider)?;
        if selected != self.provider {
            return Err(RegistrationRenewalError::Failed(
                "CurrentChanged: selected provider, saved DATA or Desktop binding differs".into(),
            ));
        }
        let bytes = json(&carrier)?;
        bound.attach_ancestor_context(context)?;
        let operation = bound.admit_saved_deployment_operation()?;
        operation.renew_registration(data, &self.current, &bytes, cancel, || {
            receive_for_installation(&bound, None)?
                .ok_or("renewed saved DATA was not received")?.revalidate()
        })
    }
}

pub(super) fn receive_pending_recovery_result(
    initial: &owner::ApplyCurrentObservation,
    result: std::result::Result<owner::RecoveryCompletion, owner::ExplicitPendingFailure>,
) -> ExplicitRecoveryResult {
    use owner::ExplicitPendingFailure as Failure;
    use WslRecoveryOutcome::*;
    match result {
        Ok(completion) => ExplicitRecoveryResult {
            outcome: Settled,
            facts: WslRecoveryFacts {
                gateway: completion.explicit_gateway,
                archive: completion.explicit_archive,
                readback: Some(WslRecoveryReadback::Settled),
            },
            retained: None,
        },
        Err(cause) => {
            let mut facts = WslRecoveryFacts::default();
            let outcome = match &cause {
                Failure::Admission(_) => StaleSelection,
                Failure::Settlement { completion: Some(completion), .. } => {
                    facts.archive = completion.explicit_archive;
                    facts.gateway = completion.explicit_gateway;
                    facts.readback = Some(WslRecoveryReadback::Settled);
                    Settled
                }
                Failure::Settlement { current, .. } => {
                    let readback = recovery_readback(current, initial, None, false);
                    facts.readback = Some(readback);
                    if readback == WslRecoveryReadback::Pending { Pending }
                    else { Unconfirmed }
                }
            };
            ExplicitRecoveryResult { outcome, facts, retained: Some(ExplicitOwnerFailure::Settle(cause)) }
        }
    }
}

fn retired_gateway_evidence(
    initial: &owner::ApplyCurrentObservation,
    retired: &owner::ApplyCurrentObservation,
) -> WslRecoveryGateway {
    if initial == retired { WslRecoveryGateway::NotCalled } else { WslRecoveryGateway::Retired }
}

fn receive_restore_failure(
    initial: &owner::ApplyCurrentObservation,
    cause: owner::ExplicitRollbackFailure,
) -> ExplicitRecoveryResult {
    use owner::ExplicitRollbackFailure as Failure;
    use WslRecoveryOutcome::*;
    let mut facts = WslRecoveryFacts::default();
    let outcome = match &cause {
        Failure::Admission(_) => StaleSelection,
        Failure::Gateway { cause, current, progress } => {
            if progress.completed_calls != 0 {
                facts.gateway = Some(WslRecoveryGateway::CompletedCalls(progress.completed_calls));
            } else if progress.next_call_withheld {
                facts.gateway = Some(WslRecoveryGateway::NotCalled);
            }
            let readback = recovery_readback(current, initial, progress.operation_id.as_deref(), progress.publication_received());
            facts.readback = Some(readback);
            if readback == WslRecoveryReadback::Pending { Pending }
            else if readback == WslRecoveryReadback::Settled && progress.publication_received() { Partial }
            else if matches!(cause, owner::gateway_rules::GatewayRuleError::CancelledBeforeMutation) {
                CancelledBeforeStart
            } else {
                Unconfirmed
            }
        }
        Failure::Archive { gateway_current, current, actual, .. } => {
            facts.gateway = Some(retired_gateway_evidence(initial, gateway_current));
            let restored = actual.as_ref().is_some_and(owner::ExplicitArchiveEvidence::archive_restored_by_received_publication);
            facts.archive = Some(WslRecoveryArchive {
                native_call: actual.as_ref().map_or(WslRecoveryNativeCall::NotCalled, |value| value.native_call.clone().into()),
                restored,
            });
            let readback = recovery_readback(current, gateway_current,
                actual.as_ref().map(|value| value.operation_id.as_str()),
                actual.as_ref().is_some_and(owner::ExplicitArchiveEvidence::publication_received));
            facts.readback = Some(readback);
            if readback == WslRecoveryReadback::Pending { Pending }
            else if restored { Settled }
            else if facts.gateway == Some(WslRecoveryGateway::Retired) { Partial }
            else { Unconfirmed }
        }
        Failure::Readback { gateway_current, archive_current, actual, .. } => {
            facts.gateway = Some(retired_gateway_evidence(initial, gateway_current));
            facts.archive = actual.as_ref().map(|value| WslRecoveryArchive {
                native_call: value.native_call.clone().into(),
                restored: archive_current.is_some(),
            });
            facts.readback = Some(WslRecoveryReadback::Unconfirmed);
            Unconfirmed
        }
    };
    ExplicitRecoveryResult { outcome, facts, retained: Some(ExplicitOwnerFailure::Restore(cause)) }
}

fn recovery_readback(
    current: &owner::ExplicitRollbackReadback,
    initial: &owner::ApplyCurrentObservation,
    issued_operation: Option<&str>,
    publication_received: bool,
) -> WslRecoveryReadback {
    use owner::{ApplyCurrentObservation as Current, ExplicitRollbackReadback as Readback};
    let initial_slot = match initial {
        Current::Settled { slot_id, .. } => Some(slot_id),
        Current::GatewayPending(pending) => Some(&pending.slot_id),
        Current::ArchiveRevertPending(pending) => Some(&pending.slot_id),
        _ => None,
    };
    match current {
        Readback::Confirmed(actual @ Current::GatewayPending(pending))
            if actual == initial || initial_slot == Some(&pending.slot_id)
                && issued_operation == Some(pending.operation_id.as_str()) =>
            WslRecoveryReadback::Pending,
        Readback::Confirmed(actual @ Current::ArchiveRevertPending(pending))
            if actual == initial || initial_slot == Some(&pending.slot_id)
                && issued_operation == Some(pending.operation_id.as_str()) =>
            WslRecoveryReadback::Pending,
        Readback::Confirmed(actual @ Current::Settled { .. }) if actual == initial || publication_received =>
            WslRecoveryReadback::Settled,
        _ => WslRecoveryReadback::Unconfirmed,
    }
}

#[cfg(test)]
#[test]
fn gateway_persistence_failure_preserves_actual_receipt_without_claiming_foreign_current() {
    use owner::gateway_rules::{GatewayActionReport, GatewayCapture, GatewayCaptureState,
        GatewayDispatch, GatewayExecution, GatewayNativeOutcome, GatewayRuleError};
    use owner::{ApplyCurrentObservation, ExplicitRollbackFailure, ExplicitRollbackReadback};
    let initial = ApplyCurrentObservation::Settled { slot_id: "fixture-slot".into(), current_sha256: [1; 32] };
    let foreign = ApplyCurrentObservation::Settled { slot_id: "fixture-slot".into(), current_sha256: [2; 32] };
    let capture = GatewayCapture {
        bytes: vec![7], reader: GatewayCaptureState::Complete,
        truncated: false, finalization: GatewayCaptureState::Complete,
    };
    let held = GatewayNativeOutcome {
        dispatch: GatewayDispatch::Started {
            attempt_id: "fixture-attempt".into(), process_id: 17, creation_time: Some(19), image: None,
        },
        execution: GatewayExecution::Exited { code: Some(0) },
        stdout: capture.clone(),
        stderr: capture,
        action: GatewayActionReport::ReturnedSuccess,
        inspection: None,
    };
    let mut progress = owner::gateway_rules::ExplicitGatewayProgress::default();
    progress.operation_id = Some("fixture-operation".into());
    progress.completed_calls = 1;
    let result = receive_restore_failure(&initial, ExplicitRollbackFailure::Gateway {
        cause: GatewayRuleError::NativeUnsettled {
            outcome: Box::new(held.clone()), reason: "synthetic persistence failure".into(), persistence_failed: true,
            terminal_receipt: None,
        },
        current: ExplicitRollbackReadback::Confirmed(foreign),
        progress,
    });
    assert!(result.needs_custody_hold());
    assert_eq!(result.facts.gateway, Some(WslRecoveryGateway::CompletedCalls(1)));
    assert_eq!(result.facts.readback, Some(WslRecoveryReadback::Unconfirmed));
    assert!(matches!(result.retained,
        Some(ExplicitOwnerFailure::Restore(ExplicitRollbackFailure::Gateway {
            cause: GatewayRuleError::NativeUnsettled { outcome, .. }, ..
        })) if *outcome == held));
}

pub(crate) fn receive_explicit_recovery_candidates(
    desktop: &BoundInstallation,
    expected_slot: &str,
    cancel: &AtomicBool,
) -> Result<Vec<ExplicitRecoveryCandidate>> {
    desktop.require_desktop_anchor()?;
    let StaleRollbackCarrier { data, bytes, provider, .. } = receive_stale_rollback_carrier()?;
    let leaf = provider.as_path().file_name().ok_or("saved provider image leaf unavailable")?;
    let data_digest = hash(&bytes);
    let mut candidates = Vec::new();
    let mut observed = None;
    let pending_provider = owner::receive_pending_explicit_provider(desktop, expected_slot)?;
    let files = match pending_provider.as_ref() {
        Some((path, _)) => vec![CheckedPath::open(path.as_path(), PathKind::File, PathPurpose::Executable)?],
        None => super::process_identity::receive_process_executables(leaf)?,
    };
    let branch = if files.len() > 1 {
        let ancestor = CheckedPath::receive_missing_review_ancestor(provider.as_path())?;
        if ancestor.as_path().parent().is_none() {
            return Err("saved provider ancestry does not distinguish the checked candidates".into());
        }
        Some(ancestor)
    } else {
        None
    };
    for candidate in files {
        if cancel.load(Ordering::SeqCst) {
            return Err("explicit rollback choice cancelled".into());
        }
        let bound = BoundInstallation::open(desktop.executable().as_path())?;
        if bound.native_root_id() != desktop.native_root_id()
            || bound.native_executable_id() != desktop.native_executable_id()
        {
            return Err("CurrentChanged: selected rollback Desktop changed".into());
        }
        let executable = WindowsExecutablePath::parse(candidate.as_path().as_os_str())?;
        let (_, context, selection, _) = qualify_stale_rollback_registration(&bound, &executable)?;
        require_provider_candidate_identity(&candidate.native_id(), &selection.provider_id)?;
        if selection.data_id != data.native_id() || selection.data_digest != data_digest {
            return Err("CurrentChanged: saved DATA changed while receiving rollback candidates".into());
        }
        let current = owner::observe_explicit_recovery_target(bound, context, &selection)?;
        candidate.recheck()?;
        if let Some(current) = current {
            if pending_provider.as_ref().is_some_and(|(_, pending)| pending != &current) {
                return Err("CurrentChanged: selected rollback Pending changed".into());
            }
            if observed.as_ref().is_some_and(|prior| prior != &current) {
                return Err("CurrentChanged: explicit rollback candidates received different Current".into());
            }
            observed = Some(current.clone());
            let slot_id = match &current {
                owner::ApplyCurrentObservation::Settled { slot_id, .. } => slot_id,
                owner::ApplyCurrentObservation::GatewayPending(pending) => &pending.slot_id,
                owner::ApplyCurrentObservation::ArchiveRevertPending(pending) => &pending.slot_id,
                _ => return Err("unavailable explicit rollback Current".into()),
            };
            if slot_id != expected_slot {
                return Err("CurrentChanged: explicit rollback slot differs from inventory".into());
            }
            candidates.push(ExplicitRecoveryCandidate {
                desktop: desktop.executable().as_path().to_owned(),
                saved_directory: branch.as_ref().map(|branch| branch.contains(&candidate)).transpose()?.unwrap_or(false),
                provider: selection,
                current,
            });
        }
    }
    data.recheck()?;
    if let Some(branch) = branch {
        let current = CheckedPath::receive_missing_review_ancestor(provider.as_path())?;
        branch.recheck()?;
        if branch.native_id() != current.native_id() {
            return Err("CurrentChanged: saved provider branch differs during recovery observation".into());
        }
    } else {
        owner::require_missing_rollback_provider(&provider)?;
    }
    Ok(candidates)
}

fn qualify_stale_rollback_registration(
    bound: &BoundInstallation,
    provider_binary: &WindowsExecutablePath,
) -> Result<(CheckedPath, AncestorAccessContext, ExplicitRollbackProviderSelection, Carrier)> {
    bound.require_desktop_anchor()?;
    let StaleRollbackCarrier { data, bytes, saved, provider: old_provider } = receive_stale_rollback_carrier()?;
    let mut old_digest = [0u8; 32];
    hex::decode_to_slice(&saved.provider_binary.sha256, &mut old_digest)
        .map_err(|_| "saved provider digest encoding invalid")?;

    let marker_pin = CheckedPath::open(&saved.marker.path, PathKind::File, PathPurpose::Source)?;
    let (names, digest) = marker(&read(&marker_pin)?)?;
    if marker_pin.native_id() != saved.marker.native_id || digest != saved.marker.selected_fields_sha256 {
        return Err("UnsupportedActorContext: explicit rollback marker binding differs".into());
    }
    let inputs = bound.ancestor_inputs()?;
    let group = owner::qualify_group(&inputs, names)?;
    let (group_sid, role_sids) = group.wire()?;
    if group_sid != saved.group_sid || role_sids[0] != saved.role_sids.offline
        || role_sids[1] != saved.role_sids.online {
        return Err("UnsupportedActorContext: explicit rollback role/group binding differs".into());
    }
    let proof = registration(marker_pin.as_path(), provider_binary.as_path())?;
    let provider_locator = proof.binary.native_locator().to_vec();
    if proof.binary.native_id() == saved.provider_binary.native_id
        || proof.binary_digest == hex::encode(old_digest) {
        return Err("UnsupportedActorContext: selected rollback provider is not a distinct signed incarnation".into());
    }
    let (context, candidate) = qualify(inputs, proof, None, Some(group))?;
    if candidate.owner_sid != saved.owner_sid
        || candidate.machine_account_domain_sid != saved.machine_account_domain_sid
        || candidate.marker.native_id != saved.marker.native_id
        || candidate.marker.selected_fields_sha256 != saved.marker.selected_fields_sha256
        || candidate.group_sid != saved.group_sid
        || candidate.role_sids.offline != saved.role_sids.offline
        || candidate.role_sids.online != saved.role_sids.online {
        return Err("UnsupportedActorContext: explicit rollback registration continuity is unconfirmed".into());
    }
    owner::require_missing_rollback_provider(&old_provider)?;
    data.recheck()?;
    let selection = ExplicitRollbackProviderSelection {
        provider_path: candidate.provider_binary.path.clone(),
        provider_locator,
        provider_id: candidate.provider_binary.native_id.clone(),
        provider_digest: candidate.provider_binary.sha256.clone(),
        data_id: data.native_id(),
        data_digest: hash(&bytes),
        desktop_root: bound.native_root_id(),
        desktop_anchor: bound.native_executable_id(),
    };
    Ok((data, context, selection, candidate))
}

/// Requalify the previously selected signed provider for one explicit rollback.
pub(super) fn rollback_with_selected_provider<R: owner::gateway_rules::GatewayRuleRunner, W: owner::MaintenanceWindow>(
    bound: BoundInstallation,
    selected: &ExplicitRollbackProviderSelection,
    expected: &owner::ApplyCurrentObservation,
    saved_settings: [u8; 32],
    parent: Option<&Path>,
    runner: &mut R,
    window: &mut W,
    cancelled: &AtomicBool,
) -> std::result::Result<owner::ExplicitRollbackOutcome, owner::ExplicitRollbackFailure> {
    let (data_pin, context) = receive_selected_rollback_provider(&bound, selected, cancelled)
        .map_err(owner::ExplicitRollbackFailure::Admission)?;
    owner::retire_gateway_and_revert_explicitly(
        bound, context, data_pin, selected, expected, saved_settings, parent, runner, window, cancelled,
    )
}

pub(super) fn settle_rollback_with_selected_provider<
    R: owner::gateway_rules::GatewayRuleRunner,
    W: owner::MaintenanceWindow,
>(
    bound: BoundInstallation,
    selected: &ExplicitRollbackProviderSelection,
    expected: &owner::ApplyCurrentObservation,
    runner: &mut R,
    window: &mut W,
    cancelled: &AtomicBool,
) -> std::result::Result<owner::RecoveryCompletion, owner::ExplicitPendingFailure> {
    let (data_pin, context) = receive_selected_rollback_provider(&bound, selected, cancelled)
        .map_err(owner::ExplicitPendingFailure::Admission)?;
    owner::settle_explicit_rollback_pending(
        bound, context, data_pin, selected, expected, runner, window, cancelled,
    )
}

fn receive_selected_rollback_provider(
    bound: &BoundInstallation,
    selected: &ExplicitRollbackProviderSelection,
    cancelled: &AtomicBool,
) -> Result<(CheckedPath, AncestorAccessContext)> {
    if cancelled.load(Ordering::SeqCst) {
        return Err("explicit rollback cancelled before provider receiving".into());
    }
    let provider = WindowsExecutablePath::parse(selected.provider_path.as_os_str())?;
    let (data, context, current, _) = qualify_stale_rollback_registration(bound, &provider)?;
    if &current != selected {
        return Err("CurrentChanged: selected rollback provider, DATA or Desktop binding differs".into());
    }
    Ok((data, context))
}

pub(crate) fn receive(bound: &BoundInstallation, path: &Path) -> Result<AncestorAccessContext> {
    receive_from_ancestors(|| bound.ancestor_inputs(), path)
}
fn receive_from_ancestors(inputs: impl FnOnce() -> Result<AncestorInputs>, path: &Path) -> Result<AncestorAccessContext> {
    receive_carrier(inputs, &owner::read_deployment_data(path)?)
}
fn require_current_carrier_actor(data: &Carrier) -> Result<()> {
    let (user, machine) = owner::owner_machine_wire()?;
    // No provider locator is dereferenced until this native user/machine check.
    if data.schema != 1 || data.owner_sid != user || data.machine_account_domain_sid != machine {
        return Err(
            "UnsupportedActorContext: deployment user/machine/schema mismatch before locators"
                .into(),
        );
    }
    roles(&data.provider, &data.roles)
}

fn receive_carrier(inputs: impl FnOnce() -> Result<AncestorInputs>, bytes: &[u8]) -> Result<AncestorAccessContext> {
    let data: Carrier = decode(bytes)?;
    require_current_carrier_actor(&data)?;
    let marker_pin = CheckedPath::open(&data.marker.path, PathKind::File, PathPurpose::Source)?;
    let binary_pin = CheckedPath::open(
        &data.provider_binary.path,
        PathKind::File,
        PathPurpose::Executable,
    )?;
    if marker_pin.native_id() != data.marker.native_id
        || binary_pin.native_id() != data.provider_binary.native_id
    {
        return Err("UnsupportedActorContext: deployment native identity drift".into());
    }
    let (names, selected) = marker(&read(&marker_pin)?)?;
    if selected != data.marker.selected_fields_sha256 {
        return Err("UnsupportedActorContext: marker selected-field drift".into());
    }
    let inputs = inputs()?;
    let group = owner::qualify_group(&inputs, names)?;
    let (sid, roles) = group.wire()?;
    if sid != data.group_sid
        || roles[0] != data.role_sids.offline
        || roles[1] != data.role_sids.online
    {
        return Err("UnsupportedActorContext: deployment role/group binding drift".into());
    }
    let proof = registration(&data.marker.path, &data.provider_binary.path)?;
    qualify(inputs, proof, Some(&data), Some(group)).map(|pair| pair.0)
}
/// Explicit selection wins. Only an omitted, actually missing saved file means
/// empty delegate context; every receiving/requalification error stays visible.
pub(crate) fn receive_for_installation(
    bound: &BoundInstallation,
    explicit: Option<&Path>,
) -> Result<Option<AncestorAccessContext>> {
    receive_for_ancestors(|| bound.ancestor_inputs(), explicit)
}
pub(crate) fn receive_for_background(
    inputs: &owner::BackgroundInputs,
    explicit: Option<&Path>,
) -> Result<Option<AncestorAccessContext>> {
    receive_for_ancestors(|| inputs.ancestor_inputs(), explicit)
}
pub(crate) fn receive_for_diagnostic(
    inputs: &owner::DiagnosticInputs,
    explicit: Option<&Path>,
) -> Result<Option<AncestorAccessContext>> {
    receive_for_ancestors(|| inputs.ancestor_inputs(), explicit)
}
// Delaying projection preserves omitted+NotFound and carrier-error priority;
// the native owner still supplies the sole sealed ancestor input value.
fn receive_for_ancestors(inputs: impl FnOnce() -> Result<AncestorInputs>, explicit: Option<&Path>) -> Result<Option<AncestorAccessContext>> {
    if let Some(path) = explicit {
        return receive_from_ancestors(inputs, path).map(Some);
    }
    let path = owner::saved_deployment_data_path()?;
    match std::fs::symlink_metadata(&path) {
        Ok(_) => receive_from_ancestors(inputs, &path).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("saved deployment DATA observation: {e}")),
    }
}

#[cfg(test)]
#[test]
fn running_provider_receipt_requires_the_pinned_file_id_even_at_the_same_locator() {
    let pinned = NativeObjectId { volume: 7, file: [10; 16] };
    let mut same_name_replacement = pinned.clone();
    same_name_replacement.file[15] ^= 1;
    assert!(require_provider_candidate_identity(&pinned, &pinned).is_ok());
    assert_eq!(
        require_provider_candidate_identity(&pinned, &same_name_replacement).unwrap_err(),
        "CurrentChanged: running rollback provider file differs from the qualified candidate",
    );
}

#[cfg(test)]
#[path = "windows_deployment/tests.rs"]
mod tests;
