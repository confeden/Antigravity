//! Read-only witness for the existing Desktop relay task when OpenProcess denies access.

use super::{LegacyBackgroundInput, Result};
use super::super::{CheckedPath, PathKind, PathPurpose, verify_signature};
use super::super::native::{self, NativeFsPath, ObjectId};
use crate::windows_coordinator::{runtime_metadata, system_powershell_program, MetadataContext, MetadataPurpose};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

#[cfg(test)]
#[allow(dead_code)]
#[path = "desktop_relay_build_trust.rs"]
mod build_tool_trust_tests;

const MANIFEST: &[u8] = br#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity name="Antigravity.TaskWitness.SystemCopy" type="win32" version="1.0.0.0" processorArchitecture="amd64"/><file name="taskschd.dll"><comClass clsid="{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}" threadingModel="Both"/></file></assembly>"#;
#[cfg(wsl_activation_bridge)]
const ACTIVATOR: Option<(&[u8], &str)> = Some((
    include_bytes!(concat!(env!("OUT_DIR"), "/", env!("AG_WSL_ACTIVATION_BRIDGE_LEAF"))),
    env!("AG_WSL_ACTIVATION_BRIDGE_SHA256"),
));
#[cfg(not(wsl_activation_bridge))]
const ACTIVATOR: Option<(&[u8], &str)> = None;

// Task Scheduler's root can grant ordinary actors creation of vacant entries.
// Reject rights to replace an existing child, or rewrite the folder's ACL.
// The task itself must exclude untrusted writes to the registered action.
const RECEIVE_TASK: &str = r#"& {
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
function BytesHash([byte[]]$bytes) {
    $hash=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() }
    finally { $hash.Dispose() }
}
function QualifiedAcl($object,[bool]$folder) {
    $sd=[Security.AccessControl.RawSecurityDescriptor]::new($object.GetSecurityDescriptor(5))
    $trusted=@('S-1-5-18','S-1-5-32-544')
    if (!$sd.Owner -or $sd.Owner.Value -notin $trusted -or $null -eq $sd.DiscretionaryAcl) { throw 'untrusted task owner or absent ACL' }
    $forbidden=if($folder){0x100d0040}else{0x500d0156}
    foreach ($ace in $sd.DiscretionaryAcl) {
        if (([int]$ace.AceFlags -band 8) -ne 0) { continue }
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or [int]$ace.AceType -notin @(0,1)) { throw 'unsupported scheduler ACE' }
        if ([int]$ace.AceType -eq 0 -and $ace.SecurityIdentifier.Value -notin $trusted -and ([long]$ace.AccessMask -band $forbidden) -ne 0) { throw 'untrusted task mutation right' }
    }
    $bytes=[byte[]]::new($sd.BinaryLength)
    $sd.GetBinaryForm($bytes,0)
    return BytesHash $bytes
}
$stage='load pinned system modules and activate scheduler'
$activation=$null
$folder=$null; $task=$null; $definition=$null; $principal=$null; $actions=$null; $action=$null
$instances=$null; $running=$null; $again=$null; $runningAgain=$null
try {
    $wanted=[uint32]$env:AG_DESKTOP_RELAY_PID
    $image=$env:AG_DESKTOP_RELAY_IMAGE
    if(!$wanted -or !$image) { throw 'missing witness input' }
    $moduleRoot=$env:AG_DESKTOP_RELAY_MODULES
    $env:PSModulePath=$moduleRoot
    $PSModuleAutoLoadingPreference='None'
    Microsoft.PowerShell.Core\Import-Module -Name ([IO.Path]::Combine($moduleRoot,'Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1'))
    Microsoft.PowerShell.Core\Import-Module -Name ([IO.Path]::Combine($moduleRoot,'CimCmdlets\CimCmdlets.psd1'))
    $encoded=$env:AG_DESKTOP_RELAY_ACTIVATOR
    if (!$encoded -or ($encoded.Length % 2)) { throw 'missing embedded activation bridge' }
    $payload=[byte[]]::new([int]($encoded.Length / 2))
    for ($i=0; $i -lt $payload.Length; $i++) { $payload[$i]=[Convert]::ToByte($encoded.Substring($i*2,2),16) }
    if ((BytesHash $payload) -cne $env:AG_DESKTOP_RELAY_ACTIVATOR_SHA256) { throw 'embedded activation bridge identity differs' }
    $assembly=[Reflection.Assembly]::Load($payload)
    $activationType=$assembly.GetType('DesktopRelayActivation',$true,$false)
    if ($activationType.Assembly -ne $assembly) { throw 'activation bridge type origin differs' }
    $activation=[Activator]::CreateInstance($activationType,[object[]]@($env:AG_DESKTOP_RELAY_MANIFEST,$env:AG_DESKTOP_RELAY_DLL,$env:AG_DESKTOP_RELAY_DLL_ID))
    $scheduler=$activation.Service
    $scheduler.Connect()
    $folder=$scheduler.GetFolder('\')
    $task=$folder.GetTask('AG Unlocker DNS')
    if ($folder.Path -cne '\' -or $task.Path -cne '\AG Unlocker DNS') { throw 'unexpected scheduler locator' }
    $stage='qualify task and folder ACLs'
    $folderAcl=QualifiedAcl $folder $true
    $taskAcl=QualifiedAcl $task $false
    $stage='qualify registered task definition'
    $xml=[string]$task.Xml
    if (!$xml) { throw 'missing task definition' }
    $definition=$task.Definition
    $principal=$definition.Principal
    $userId=[string]$principal.UserId
    if ($userId -match '^S-[0-9]+-') { $sid=[Security.Principal.SecurityIdentifier]::new($userId) }
    else { $sid=([Security.Principal.NTAccount]::new($userId)).Translate([Security.Principal.SecurityIdentifier]) }
    $current=[Security.Principal.WindowsIdentity]::GetCurrent()
    try { $same=$sid.Equals($current.User) } finally { $current.Dispose() }
    if (!$same -or [int]$principal.LogonType -ne 2 -or [int]$principal.RunLevel -ne 0) { throw 'task principal/logon/elevation differs' }
    $actions=$definition.Actions
    if ($actions.Count -ne 1) { throw 'task action is ambiguous' }
    $action=$actions.Item(1)
    if ([int]$action.Type -ne 0 -or ![string]::IsNullOrEmpty([string]$action.Id) -or ![string]::Equals([string]$action.Path,$image,[StringComparison]::OrdinalIgnoreCase) -or $action.Arguments -cne '--dns-forwarder') { throw 'registered forwarder action differs' }
    $stage='receive running task instance'
    $instances=$task.GetInstances(0)
    if($instances.Count -ne 1) { throw 'task instance is ambiguous' }
    $running=$instances.Item(1)
    $instance=[Guid]::Empty
    if ([int]$running.State -ne 4 -or [uint32]$running.EnginePID -ne $wanted -or ![string]::Equals([string]$running.CurrentAction,$image,[StringComparison]::OrdinalIgnoreCase) -or ![Guid]::TryParse($running.InstanceGuid,[ref]$instance) -or $instance -eq [Guid]::Empty) { throw 'running forwarder instance differs' }
    $stage='receive process creation witness'
    $process=@(CimCmdlets\Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId='+$wanted) -Property ProcessId,CreationDate)
    if($process.Count -ne 1 -or $process[0].ProcessId -ne $wanted -or !$process[0].CreationDate) { throw 'process creation witness absent' }
    $creation=([DateTime]$process[0].CreationDate).ToUniversalTime().ToFileTimeUtc()
    $stage='recheck scheduler witness'
    if ([string]$task.Xml -cne $xml -or (QualifiedAcl $task $false) -cne $taskAcl -or (QualifiedAcl $folder $true) -cne $folderAcl) { throw 'scheduler definition or ACL changed' }
    $again=$task.GetInstances(0)
    if($again.Count -ne 1) { throw 'scheduler instance changed' }
    $runningAgain=$again.Item(1)
    if([Guid]$runningAgain.InstanceGuid -ne $instance -or [uint32]$runningAgain.EnginePID -ne $wanted -or [int]$runningAgain.State -ne 4 -or ![string]::Equals([string]$runningAgain.CurrentAction,$image,[StringComparison]::OrdinalIgnoreCase)) { throw 'scheduler instance changed' }
    $received=[ordered]@{pid=$wanted;creation=$creation;instance=$instance.ToString('N');task_acl=$taskAcl;folder_acl=$folderAcl;definition=(BytesHash ([Text.Encoding]::UTF8.GetBytes($xml)))}
} catch { throw "Desktop relay scheduler witness failed at $stage" }
finally {
    try {
        foreach ($item in @($runningAgain,$again,$running,$instances,$action,$actions,$principal,$definition,$task,$folder)) {
            if ($null -ne $item) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($item) }
        }
    } finally { if ($null -ne $activation) { $activation.Dispose() } }
}
$received | Microsoft.PowerShell.Utility\ConvertTo-Json -Compress
}"#;

#[derive(serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct TaskWitness {
    pid: u32,
    creation: u64,
    instance: String,
    task_acl: String,
    folder_acl: String,
    definition: String,
}

pub(super) fn receive(program: &LegacyBackgroundInput, pid: u32, cancel: &AtomicBool, deadline: Instant,
    recheck_socket: impl FnOnce() -> Result<()>) -> Result<TaskWitness> {
    if cancel.load(Ordering::SeqCst) { return Err("Cancelled: Desktop relay task observation".into()); }
    if Instant::now() >= deadline { return Err("Desktop relay task observation deadline reached before staging".into()); }
    let (activator, activator_digest) = ACTIVATOR.ok_or("installed Windows WSL package lacks the Task Scheduler activation bridge")?;
    if native::hash(activator) != activator_digest { return Err("embedded activation bridge digest differs".into()); }
    let encoded_activator = hex::encode(activator);
    let ps = system_powershell_program()?;
    let ps_home = ps.as_path().parent().ok_or("system PowerShell root absent")?;
    let system = ps_home.parent().and_then(Path::parent).ok_or("Windows system directory absent")?;
    let source = CheckedPath::open(&system.join("taskschd.dll"), PathKind::File, PathPurpose::Executable)?;
    for ancestor in &source._ancestors { native::ancestor_integrity(ancestor)?; }
    if verify_signature(&source)?.organization != "Microsoft Corporation" {
        return Err("System32 Task Scheduler DLL lacks the Microsoft signature".into());
    }
    let bytes = source.read_snapshot()?;
    let modules = ps_home.join("Modules");
    let utility = pin_system_module(&modules.join(r"Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1"))?;
    let cim = pin_system_module(&modules.join(r"CimCmdlets\CimCmdlets.psd1"))?;
    let utility_before = utility.read_checked_snapshot()?;
    let cim_before = cim.read_checked_snapshot()?;
    let mut stage = TaskStage::create()?;
    let observation = (|| {
        let dll = stage.file("taskschd.dll", &bytes)?;
        let manifest = stage.file("AntigravityTaskWitness.manifest", MANIFEST)?;
        let witness = TaskChild { ps: &ps, modules: &modules, workspace: &stage.directory, dll: &dll, manifest: &manifest,
            bridge: &encoded_activator, bridge_sha256: activator_digest };
        let first = witness.receive(program, pid, cancel, deadline)?;
        recheck_socket()?;
        let after = witness.receive(program, pid, cancel, deadline)?;
        if first != after { return Err("Desktop relay task or process creation changed across socket observation".into()); }
        dll.recheck()?;
        manifest.recheck()?;
        utility.recheck()?;
        cim.recheck()?;
        if dll.read_snapshot()? != bytes || manifest.read_snapshot()? != MANIFEST || source.read_snapshot()? != bytes
            || !utility_before.matches(&utility.read_checked_snapshot()?) || !cim_before.matches(&cim.read_checked_snapshot()?) {
            return Err("Task Scheduler activation files changed".into());
        }
        Ok(first)
    })();
    match (observation, stage.settle()) {
        (Ok(value), Ok(())) => {
            check_current_completion(deadline, cancel)?;
            Ok(value)
        }
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup)) => Err(format!("Desktop relay task witness cleanup failed: {cleanup}")),
        (Err(error), Err(cleanup)) => Err(format!("{error}; task witness cleanup failed: {cleanup}")),
    }
}

fn check_current_completion(deadline: Instant, cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::SeqCst) { return Err("Cancelled: Desktop relay task observation after settlement".into()); }
    if Instant::now() >= deadline { return Err("Desktop relay task observation deadline reached after settlement".into()); }
    Ok(())
}

fn pin_system_module(path: &Path) -> Result<CheckedPath> {
    // Windows services these System32 modules through hard links to WinSxS.
    let module = CheckedPath::open(path, PathKind::File, PathPurpose::Executable)?;
    for parent in &module._ancestors { native::ancestor_integrity(parent)?; }
    super::system_module_acl(&module.file)?;
    Ok(module)
}

struct TaskChild<'a> {
    ps: &'a CheckedPath,
    modules: &'a Path,
    workspace: &'a CheckedPath,
    dll: &'a CheckedPath,
    manifest: &'a CheckedPath,
    bridge: &'a str,
    bridge_sha256: &'a str,
}

impl TaskChild<'_> {
fn receive(&self, program: &LegacyBackgroundInput, pid: u32, cancel: &AtomicBool, deadline: Instant) -> Result<TaskWitness> {
    program.revalidate()?;
    let identity = self.dll.native_id();
    let native_id = format!("{}{}", hex::encode(identity.volume.to_le_bytes()), hex::encode(identity.file));
    let path = program.path().to_str().ok_or("Desktop relay task executable path encoding")?;
    let pid_text = pid.to_string();
    let system = self.ps.as_path().ancestors().nth(3).ok_or("Windows system directory absent")?;
    let windows = system.parent().ok_or("Windows directory absent")?;
    let mut command = Command::new(self.ps.as_path());
    command.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", RECEIVE_TASK])
        .env_clear().current_dir(system)
        .env("SystemRoot", windows).env("WINDIR", windows).env("PATH", system)
        .env("PSModulePath", self.modules).env("AG_DESKTOP_RELAY_MODULES", self.modules)
        .env("TEMP", self.workspace.as_path()).env("TMP", self.workspace.as_path())
        .env("AG_DESKTOP_RELAY_ACTIVATOR", self.bridge).env("AG_DESKTOP_RELAY_ACTIVATOR_SHA256", self.bridge_sha256)
        .env("AG_DESKTOP_RELAY_MANIFEST", self.manifest.as_path())
        .env("AG_DESKTOP_RELAY_DLL", self.dll.as_path()).env("AG_DESKTOP_RELAY_DLL_ID", native_id)
        .env("AG_DESKTOP_RELAY_PID", &pid_text).env("AG_DESKTOP_RELAY_IMAGE", path);
    // This actor loads an embedded assembly and creates no compiler child.
    // The bounded native receiver settles its process and both streams first.
    let output = runtime_metadata(self.ps, command, cancel, false, MetadataContext {
        purpose: MetadataPurpose::DesktopRelayTaskQuery { deadline }, distro: None, private_values: &[path],
    })?;
    let witness = decode_witness(&output, pid)?;
    program.revalidate()?;
    Ok(witness)
}
}

struct TaskStage {
    _parent: CheckedPath,
    directory: CheckedPath,
    children: Vec<StageObject>,
    journal: StageJournal,
    root_recorded: bool,
    unrecorded_input: Option<ObjectId>,
}

struct StageObject {
    path: PathBuf,
    identity: ObjectId,
    directory: bool,
}

struct StageJournal {
    object: StageObject,
    file: File,
    #[cfg(test)]
    fail_append: bool,
}

impl StageJournal {
    fn create(path: PathBuf) -> Result<Self> {
        let file = native::create_owned_file(&path)?;
        let identity = native::object_id(&file)?;
        Ok(Self { object: StageObject { path, identity, directory: false }, file,
            #[cfg(test)] fail_append: false })
    }

    fn append(&mut self, evidence: serde_json::Value) -> Result<()> {
        #[cfg(test)]
        if self.fail_append { return Err("synthetic diagnostic media failure".into()); }
        let mut bytes = serde_json::to_vec(&evidence).map_err(|_| "private stage diagnostic encoding failed")?;
        bytes.push(b'\n');
        self.file.write_all(&bytes).and_then(|_| self.file.sync_all())
            .map_err(|error| native::io("private Task Scheduler stage diagnostic", error))
    }

    fn locator(&self) -> &str {
        self.object.path.file_name().and_then(|name| name.to_str()).unwrap_or("private activation diagnostic")
    }

    fn settle(self) -> Result<()> {
        let Self { object, file, .. } = self;
        drop(file);
        object.dispose()
    }
}

impl TaskStage {
    fn create() -> Result<Self> {
        Self::create_at(&native::known_folder()?)
    }

    fn create_at(base: &Path) -> Result<Self> {
        Self::acquire_at(base)?.record_creation()
    }

    fn acquire_at(base: &Path) -> Result<Self> {
        let parent = CheckedPath::open(base, PathKind::Directory, PathPurpose::Review)?;
        let path = parent.as_path().join(format!("ag-wsl-task-{}", native::unique_id()?));
        native::create_private_dir(&path)?;
        let directory = CheckedPath::open(&path, PathKind::Directory, PathPurpose::Review)?;
        native::private(&directory.file)?;
        let root = StageObject { path, identity: directory.native_id(), directory: true };
        let leaf = root.path.file_name().and_then(|name| name.to_str()).ok_or("private stage name encoding")?;
        let journal = match StageJournal::create(parent.as_path().join(format!("{leaf}-cleanup.json"))) {
            Ok(journal) => journal,
            Err(_) => {
                drop(directory);
                root.dispose().map_err(|_| format!("private activation staging retained {}", root.recovery_label()))?;
                return Err(format!("could not create private cleanup diagnostic {leaf}-cleanup.json"));
            }
        };
        Ok(Self { _parent: parent, directory, children: Vec::new(), journal, root_recorded:false, unrecorded_input:None })
    }

    fn record_creation(mut self) -> Result<Self> {
        let root = StageObject { path:self.directory.as_path().to_owned(), identity:self.directory.native_id(), directory:true };
        if self.journal.append(serde_json::json!({"phase":"created", "root":root.evidence()})).is_err() {
            self.settle()?;
            return Err("could not durably record private activation stage ownership".into());
        }
        self.root_recorded = true;
        Ok(self)
    }

    fn file(&mut self, name: &str, bytes: &[u8]) -> Result<CheckedPath> {
        if self.unrecorded_input.is_some() { return Err("previous staging input could not be recorded".into()); }
        let path = self.directory.as_path().join(name);
        let mut created = native::create_owned_file(&path)?;
        let identity = native::object_id(&created)?;
        self.children.push(StageObject { path: path.clone(), identity: identity.clone(), directory: false });
        if let Err(error) = self.journal.append(serde_json::json!({"phase":"created input", "object":self.children.last().unwrap().evidence()})) {
            self.unrecorded_input = Some(identity.clone());
            return Err(error);
        }
        created.write_all(bytes).and_then(|_| created.sync_all()).map_err(|error| native::io("Task Scheduler private file staging", error))?;
        drop(created);
        let pin = CheckedPath::open(&path, PathKind::File, PathPurpose::Review)?;
        native::private(&pin.file)?;
        if pin.native_id() != identity || pin.read_snapshot()? != bytes {
            return Err("Task Scheduler private file readback differs".into());
        }
        Ok(pin)
    }

    fn settle(mut self) -> Result<()> {
        // Keep the parent held and attempt every known child even if a sibling
        // is retained. Never descend into an unrecognized object.
        let mut failures = Vec::new();
        let mut unrecorded = None;
        for child in self.children.iter().rev() {
            if let Err(error) = child.dispose() {
                if self.unrecorded_input.as_ref() == Some(&child.identity) {
                    unrecorded = Some(child.recovery_label());
                }
                failures.push(child.failure(error));
            }
        }
        let directory = StageObject { path: self.directory.as_path().to_owned(), identity: self.directory.native_id(), directory: true };
        drop(self.directory);
        if failures.is_empty() {
            if let Err(error) = directory.dispose() {
                if !self.root_recorded { unrecorded = Some(directory.recovery_label()); }
                failures.push(directory.failure(error));
            }
        } else {
            failures.push(directory.failure("private activation directory retained with unsettled children".into()));
        }
        let diagnostic = self.journal.locator().to_owned();
        if failures.is_empty() {
            return self.journal.settle().map_err(|_| format!("private verification cleanup diagnostic {diagnostic} could not be retired"));
        }
        // The synced creation records already contain the actual Native IDs
        // and locators. An append needs no second pathname/parent admission.
        if self.journal.append(serde_json::json!({"phase":"cleanup incomplete", "actualRetained":failures})).is_err() {
            let fallback = unrecorded.map(|value| format!("; unjournaled retained object {value}")).unwrap_or_default();
            return Err(format!("verification staging retained; see private diagnostic {diagnostic}; final observations could not be persisted{fallback}"));
        }
        Err(format!("verification staging retained; see private diagnostic {diagnostic}"))
    }
}

impl StageObject {
    // The stage and input leaves are authored here. The private parent path
    // stays in the synced journal; only the recovery coordinates escape.
    fn recovery_label(&self) -> String {
        let parent = self.path.parent().and_then(Path::file_name).map(|name| name.to_string_lossy()).unwrap_or_default();
        let file = self.path.file_name().map(|name| name.to_string_lossy()).unwrap_or_default();
        let leaf = if self.directory { file.into_owned() } else { format!("{parent}/{file}") };
        format!("{leaf} native ID {:016x}_{}", self.identity.volume, hex::encode(self.identity.file))
    }
    fn evidence(&self) -> serde_json::Value {
        serde_json::json!({"path":native::path_evidence(&self.path), "expectedNativeId":self.identity})
    }

    fn failure(&self, reason: String) -> serde_json::Value {
        let current = CheckedPath::open(&self.path,
            if self.directory { PathKind::Directory } else { PathKind::File }, PathPurpose::Review);
        let observed = match current {
            Ok(pin) => serde_json::json!({"nativeId":pin.native_id()}),
            Err(error) => serde_json::json!({"unavailable":error}),
        };
        serde_json::json!({"path":native::path_evidence(&self.path), "expectedNativeId":self.identity,
            "observed":observed, "reason":reason})
    }

    fn dispose(&self) -> Result<()> {
        use windows_sys::Win32::Storage::FileSystem::{SetFileInformationByHandle, FileDispositionInfo, FILE_DISPOSITION_INFO};
        const DELETE_READ_CONTROL: u32 = 0x0003_0080;
        const OPEN_REPARSE: u32 = 0x0020_0000;
        const BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let file = OpenOptions::new().access_mode(DELETE_READ_CONTROL).share_mode(1)
            .custom_flags(OPEN_REPARSE | if self.directory { BACKUP_SEMANTICS } else { 0 })
            .open(NativeFsPath::from_path(&self.path)?.as_path())
            .map_err(|error| native::io("owned Task Scheduler stage disposal open", error))?;
        let attributes = native::information(&file)?.attributes;
        if attributes & 0x400 != 0 || (attributes & 0x10 != 0) != self.directory || native::object_id(&file)? != self.identity {
            return Err("Task Scheduler stage identity changed before disposal".into());
        }
        native::private(&file)?;
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        if unsafe { SetFileInformationByHandle(file.as_raw_handle(), FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(), std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32) } == 0 {
            return Err(native::io("owned Task Scheduler stage disposition", std::io::Error::last_os_error()));
        }
        drop(file);
        super::super::absent(&self.path)
    }
}

fn decode_witness(output: &str, expected_pid: u32) -> Result<TaskWitness> {
    let witness: TaskWitness = serde_json::from_str(output.trim()).map_err(|_| "Desktop relay task witness schema differs")?;
    if expected_pid == 0 || witness.pid != expected_pid || witness.creation == 0
        || !super::super::id_valid(&witness.instance) || witness.instance.bytes().all(|b| b == b'0')
        || [&witness.task_acl, &witness.folder_acl, &witness.definition].into_iter().any(|sha| {
            sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) {
        return Err("Desktop relay task witness identities differ".into());
    }
    Ok(witness)
}

#[cfg(test)]
#[test]
fn task_witness_requires_exact_pid_and_complete_running_attestation() {
    let sha = "a".repeat(64);
    let base = serde_json::json!({"pid":42,"creation":50,"instance":"9db06cdeb3c2441d9fd593e0aae5524c",
        "folder_acl":sha,"task_acl":sha,"definition":sha});
    assert!(decode_witness(&base.to_string(), 42).is_ok());
    assert!(decode_witness(&base.to_string(), 43).is_err());
    for (field, bad) in [("creation", 0.into()), ("instance", "invalid".into()), ("folder_acl", "".into())] {
        let mut changed = base.clone();
        changed[field] = bad;
        assert!(decode_witness(&changed.to_string(), 42).is_err());
    }
}

#[cfg(test)]
#[test]
fn settled_task_witness_cannot_publish_after_deadline_or_cancellation() {
    let live = Instant::now() + std::time::Duration::from_secs(4);
    assert!(check_current_completion(live, &AtomicBool::new(false)).is_ok());
    assert!(check_current_completion(live, &AtomicBool::new(true)).unwrap_err().starts_with("Cancelled:"));
    assert!(check_current_completion(Instant::now(), &AtomicBool::new(false)).unwrap_err().contains("deadline"));
}

#[cfg(test)]
#[test]
#[ignore = "explicit caller-owned synthetic Windows fixture parent required"]
fn scheduler_activation_stage_retires_only_created_inputs_after_receiving() -> Result<()> {
    let parent = PathBuf::from(std::env::var_os("AG_BACKGROUND_NATIVE_FIXTURE_PARENT")
        .ok_or("private synthetic stage test parent required")?);
    let mut stage = TaskStage::create_at(&parent)?;
    let root = stage.directory.as_path().to_owned();
    let fixture = (|| -> Result<()> {
        let inactive = stage.file("taskschd.dll", b"inert test blob; never loaded")?;
        let manifest = stage.file("AntigravityTaskWitness.manifest", MANIFEST)?;
        assert!(std::fs::OpenOptions::new().write(true).open(inactive.as_path()).is_err());
        assert_eq!(manifest.read_snapshot()?, MANIFEST);
        Ok(())
    })();
    let cleanup = stage.settle();
    fixture?;
    cleanup?;
    super::super::absent(&root)
}

#[cfg(test)]
#[test]
#[ignore = "explicit caller-owned synthetic Windows fixture parent required"]
fn scheduler_stage_blocked_disposal_keeps_private_native_recovery_coordinates() -> Result<()> {
    let parent = PathBuf::from(std::env::var_os("AG_BACKGROUND_NATIVE_FIXTURE_PARENT")
        .ok_or("private synthetic stage test parent required")?);
    let mut stage = TaskStage::create_at(&parent)?;
    let pin = stage.file("held.dll", b"inert test fixture")?;
    let child = StageObject { path: pin.as_path().to_owned(), identity: pin.native_id(), directory: false };
    let root = StageObject { path: stage.directory.as_path().to_owned(), identity: stage.directory.native_id(), directory: true };
    let journal = StageObject { path: stage.journal.object.path.clone(), identity: stage.journal.object.identity.clone(), directory: false };
    let refused = stage.settle().expect_err("held read pin must block displacement");
    let evidence = super::super::read_private(&journal.path)?;
    let facts = std::str::from_utf8(&evidence).map_err(|_| "private stage diagnostic encoding")?.lines()
        .map(serde_json::from_str::<serde_json::Value>).collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| "private stage diagnostic structure")?;
    let child_id = serde_json::to_value(&child.identity).map_err(|_| "child fixture identity encoding")?;
    let observed = facts[2]["actualRetained"][0]["observed"]["nativeId"].clone();
    let private_detail = refused.contains(journal.path.file_name().unwrap().to_str().unwrap())
        && !refused.contains(&*journal.path.to_string_lossy());
    drop(pin);
    child.dispose()?;
    root.dispose()?;
    journal.dispose()?;
    assert_eq!(observed, child_id);
    assert!(private_detail);
    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "explicit caller-owned synthetic Windows fixture parent required"]
fn scheduler_stage_all_journal_failures_preserve_exact_unrecorded_native_input() -> Result<()> {
    let parent = PathBuf::from(std::env::var_os("AG_BACKGROUND_NATIVE_FIXTURE_PARENT")
        .ok_or("private synthetic stage test parent required")?);
    let mut stage = TaskStage::create_at(&parent)?;
    stage.journal.fail_append = true;
    assert!(stage.file("held.dll", b"inert test fixture").is_err());
    let actual = &stage.children[0];
    let child = StageObject { path:actual.path.clone(), identity:actual.identity.clone(), directory:false };
    let root = StageObject { path:stage.directory.as_path().to_owned(), identity:stage.directory.native_id(), directory:true };
    let journal = StageObject { path:stage.journal.object.path.clone(), identity:stage.journal.object.identity.clone(), directory:false };
    let pin = CheckedPath::open(&child.path, PathKind::File, PathPurpose::Review)?;
    let refused = stage.settle().expect_err("held read pin must block disposition");
    let exact = refused.contains(&child.recovery_label());
    let redacted = !refused.contains(&*parent.to_string_lossy());
    drop(pin);
    child.dispose()?;
    root.dispose()?;
    journal.dispose()?;
    assert!(exact && redacted);
    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "explicit caller-owned synthetic Windows fixture parent required"]
fn scheduler_stage_initial_journal_and_disposal_failure_preserve_root_identity() -> Result<()> {
    let parent = PathBuf::from(std::env::var_os("AG_BACKGROUND_NATIVE_FIXTURE_PARENT")
        .ok_or("private synthetic stage test parent required")?);
    let mut stage = TaskStage::acquire_at(&parent)?;
    stage.journal.fail_append = true;
    let root = StageObject { path:stage.directory.as_path().to_owned(), identity:stage.directory.native_id(), directory:true };
    let journal = StageObject { path:stage.journal.object.path.clone(), identity:stage.journal.object.identity.clone(), directory:false };
    let pin = CheckedPath::open(&root.path, PathKind::Directory, PathPurpose::Review)?;
    let refused = stage.record_creation().err().ok_or("forced first write unexpectedly succeeded")?;
    let exact = refused.contains(&root.recovery_label());
    let redacted = !refused.contains(&*parent.to_string_lossy());
    drop(pin);
    root.dispose()?;
    journal.dispose()?;
    assert!(exact && redacted);
    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "explicit read-only qualification of a caller-pinned ordinary-token Desktop task"]
fn scheduled_desktop_relay_witness_qualifies_exact_live_listener_without_elevation() -> Result<()> {
    use super::{observe_wsl_desktop_relay, LocalRelayInstance};
    let pid: u32 = std::env::var("AG_WSL_TASK_WITNESS_TEST_PID").map_err(|_| "exact relay witness test PID required")?
        .parse().map_err(|_| "invalid relay witness test PID")?;
    if crate::utils::is_admin() { return Err("read-only scheduler witness requires the standard test token".into()); }
    let relay = observe_wsl_desktop_relay(&AtomicBool::new(false))?.ok_or("Desktop relay is absent")?;
    if !matches!(relay.instance, LocalRelayInstance::Scheduled(_)) || relay.desktop_endpoint().map(|(_, value)| value) != Some(pid) {
        return Err("exact declared listener did not qualify through the scheduler witness".into());
    }
    Ok(())
}
