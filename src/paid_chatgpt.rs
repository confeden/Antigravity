//! Discover the signed Windows packages and launch the Electron client with a
//! process-local proxy. The kernel policy is installed separately, including
//! for launches that did not originate from this helper.
use super::{clean_ps_error, ps, quote};
use std::collections::HashSet;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

pub(super) const LAUNCH_FLAG: &str = "--launch-chatgpt-paid";
pub(super) const COCKPIT_RELAUNCH_FLAG: &str = "--launch-chatgpt-paid-cockpit";
const COCKPIT_TOOLS_CDP_PORT: u16 = 5106;
const GUARD_RELAUNCH_COOLDOWN: Duration = Duration::from_secs(10);
const GUARD_PROMPT_COOLDOWN: Duration = Duration::from_secs(15);
const COCKPIT_SETTLE_AGE: Duration = Duration::from_millis(900);
const CHILD_WAIT_TIMEOUT_MS: u32 = 1500;

// The packaged sandbox broker (LocalSystem service) and Chrome's native-messaging
// extension host can stay running while the desktop client is closed. Their
// presence alone does not block switching unless they hold active sockets.
pub(super) const CHECK_RUNNING: &str = r#"
$brokers = @(Get-CimInstance Win32_Service -Filter "Name LIKE 'CodexSandboxService.OpenAI.%'" |
    Where-Object { $_.State -eq 'Running' -and $_.ProcessId -and $_.StartName -eq 'LocalSystem' })
$brokerIds = @($brokers | ForEach-Object { $_.ProcessId })
$extHostIds = @($procs | Where-Object {
    $_.Name -eq 'extension-host.exe' -and
    $_.ExecutablePath -like '*\WindowsApps\OpenAI.*\plugins\chrome\extension-host\*'
} | ForEach-Object { $_.ProcessId })
$idleHelperIds = @($brokerIds + $extHostIds)
$busyIds = @()
if ($idleHelperIds.Count) {
    $busyIds += @(Get-NetTCPConnection -ErrorAction Stop | Where-Object {
        $_.OwningProcess -in $idleHelperIds -and $_.State -notin @('Bound','Listen','Closed','TimeWait')
    } | ForEach-Object { $_.OwningProcess })
    $busyIds += @(Get-NetUDPEndpoint -ErrorAction Stop | Where-Object { $_.OwningProcess -in $idleHelperIds } |
        ForEach-Object { $_.OwningProcess })
}
foreach ($p in $procs) {
    if ($p.Name -eq 'codex-windows-sandbox-service.exe' -and $p.ProcessId -in $brokerIds) {
        if ($p.ProcessId -in $busyIds) { Write-Output 'chatgpt-desktop' }
        continue
    }
    if ($p.ProcessId -in $extHostIds) {
        if ($p.ProcessId -in $busyIds) { Write-Output ('chatgpt-image=' + $p.ExecutablePath) }
        continue
    }
    if ($p.ExecutablePath -like '*\WindowsApps\OpenAI.*\*' -or
        $p.ExecutablePath -like '*\packages\app-server-daemon\*') {
        Write-Output ('chatgpt-image=' + $p.ExecutablePath)
    } elseif (!$p.ExecutablePath -and $p.Name -in @('ChatGPT.exe', 'ChatGPT Classic.exe', 'Codex.exe')) {
        Write-Output 'chatgpt-desktop'
    }
}
"#;

const PUBLISHER: &str = "2p2nqsd0c76g0";
const RUNTIME_PUBLISHER: &str = "3k8sg7r9htsxt";
const DESKTOP_NAMES: &[&str] = &["OpenAI.Codex", "OpenAI.ChatGPT-Desktop", "OpenAI.ChatGPT"];
const RUNTIME_PREFIX: &str = "OpenAI.CodexPrimaryRuntime.v";
const GUI_EXE_NAMES: &[&str] = &["ChatGPT.exe", "ChatGPT Classic.exe", "Codex.exe"];

fn is_gui_exe_name(name: &str) -> bool {
    GUI_EXE_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
}

fn is_desktop(name: &str, publisher: &str) -> bool {
    publisher.eq_ignore_ascii_case(PUBLISHER)
        && DESKTOP_NAMES
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known))
}

fn is_runtime(name: &str, publisher: &str) -> bool {
    publisher.eq_ignore_ascii_case(RUNTIME_PUBLISHER)
        && name
            .get(..RUNTIME_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(RUNTIME_PREFIX))
}

pub(super) fn desktop_full_name(full: &str) -> bool {
    full.split_once('_')
        .zip(full.rsplit_once("__"))
        .is_some_and(|((name, _), (_, publisher))| is_desktop(name, publisher))
}

pub(super) fn desktop_families() -> impl Iterator<Item = String> {
    DESKTOP_NAMES
        .iter()
        .map(|name| format!("{name}_{PUBLISHER}"))
}

pub(super) fn is_image(image: &Path) -> bool {
    let mut parts = image.components();
    while let Some(part) = parts.next() {
        if part.as_os_str().eq_ignore_ascii_case("WindowsApps") {
            let Some(full) = parts.next().and_then(|p| p.as_os_str().to_str()) else {
                return false;
            };
            let Some((name, _)) = full.split_once('_') else {
                return false;
            };
            let Some((_, publisher)) = full.rsplit_once("__") else {
                return false;
            };
            return is_desktop(name, publisher) || is_runtime(name, publisher);
        }
    }
    false
}

pub(super) fn daemon_root() -> Option<PathBuf> {
    let home = std::env::var_os("CODEX_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join(".codex")))?;
    home.is_absolute()
        .then(|| home.join("packages").join("app-server-daemon"))
}

pub(super) fn daemon_programs() -> Result<Vec<PathBuf>, String> {
    daemon_programs_at(daemon_root().as_deref())
}

fn daemon_programs_at(root: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    let Some(root) = root else {
        return Ok(Vec::new());
    };
    match fs::metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", root.display())),
        Ok(_) => {}
    }
    let mut files = Vec::new();
    collect_exes(root, &mut files)?;
    Ok(super::dedup_paths_canonical(files))
}

pub(super) fn daemon_deployment(path: &Path) -> String {
    format!("daemon={}", super::canonical_dedup_key(path))
}

pub(super) fn is_shared_daemon_image(image: &Path) -> bool {
    let Some(root) = daemon_root() else {
        return false;
    };
    let image = super::strip_extended_prefix(image);
    std::iter::once(root.clone())
        .chain(fs::canonicalize(root).ok())
        .any(|p| image.starts_with(&format!("{}\\", super::strip_extended_prefix(&p))))
}

fn resolve_reparse_target(path: &Path) -> std::io::Result<PathBuf> {
    resolve_reparse_target_with(path, |p| fs::canonicalize(p))
}

fn resolve_reparse_target_with<F>(path: &Path, canonicalize: F) -> std::io::Result<PathBuf>
where
    F: Fn(&Path) -> std::io::Result<PathBuf>,
{
    const ERROR_UNTRUSTED_MOUNT_POINT: i32 = 448;
    const MAX_REPARSE_HOPS: usize = 8;

    let err = match canonicalize(path) {
        Ok(resolved) => return Ok(resolved),
        Err(err) => err,
    };
    if err.raw_os_error() != Some(ERROR_UNTRUSTED_MOUNT_POINT) {
        return Err(err);
    }

    let mut current = path.to_path_buf();
    for _ in 0..MAX_REPARSE_HOPS {
        // Windows Redirection Guard / Administrator Protection rejects traversing a
        // user-owned junction with ERROR_UNTRUSTED_MOUNT_POINT (448), while
        // fs::read_link opens the reparse point without traversing it.
        let target = fs::read_link(&current)?;
        current = if target.is_relative() {
            current
                .parent()
                .map(|parent| parent.join(&target))
                .unwrap_or(target)
        } else {
            target
        };
        match canonicalize(&current) {
            Ok(resolved) => return Ok(resolved),
            Err(next_err) if next_err.raw_os_error() == Some(ERROR_UNTRUSTED_MOUNT_POINT) => {
                continue;
            }
            Err(next_err) => return Err(next_err),
        }
    }
    Err(err)
}

pub(super) fn collect_exes(root: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    // Enumerate the complete package, including helper programs that do not
    // share the GUI process name. Deployment roots are immutable. Never
    // traverse a directory junction into a different package or a parent.
    fn walk(dir: &Path, boundary: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            let path = entry.path();
            if metadata.file_attributes() & 0x400 != 0 {
                let resolved = resolve_reparse_target(&path)?;
                if !resolved.starts_with(boundary) {
                    return Err(std::io::Error::other(format!(
                        "Ссылка за пределы пакета: {}",
                        path.display()
                    )));
                }
                // Internal junctions (e.g. current -> releases/<version>)
                // already have their physical directory enumerated below.
                if resolved.is_dir() {
                    continue;
                }
            }
            if metadata.is_dir() {
                walk(&path, boundary, out)?;
            } else if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
            {
                out.push(path);
            }
        }
        Ok(())
    }
    fs::canonicalize(root)
        .and_then(|boundary| walk(root, &boundary, out))
        .map_err(|e| format!("{}: {e}", root.display()))
}

#[derive(serde::Deserialize)]
pub(super) struct Package {
    name: String,
    publisher: String,
    pub(super) family: String,
    pub(super) full: String,
    pub(super) root: PathBuf,
    #[serde(default)]
    entry: Option<PathBuf>,
    #[serde(default)]
    app_id: Option<String>,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    applications_xml: Option<String>,
}

impl Package {
    pub(super) fn deployment(&self) -> String {
        // A relocation to a different WindowsApps volume changes every ALE
        // application path even when PackageFullName stays the same.
        super::strip_extended_prefix(&self.root)
    }
    fn validate(&self) -> Result<(), String> {
        if !self
            .family
            .eq_ignore_ascii_case(&format!("{}_{}", self.name, self.publisher))
            || !self.root.is_absolute()
            || !self
                .root
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|p| p.eq_ignore_ascii_case("WindowsApps"))
            || !self
                .root
                .file_name()
                .is_some_and(|p| p.eq_ignore_ascii_case(self.full.as_str()))
            || !self.root.is_dir()
        {
            return Err(format!(
                "Не удалось подтвердить каталог пакета {}.",
                self.family
            ));
        }
        if is_desktop(&self.name, &self.publisher) {
            self.executable()?;
        } else if !is_runtime(&self.name, &self.publisher) {
            return Err(format!("Неизвестная подпись пакета {}.", self.family));
        }
        Ok(())
    }

    fn executable(&self) -> Result<PathBuf, String> {
        let error = || {
            format!(
                "Неподдерживаемая точка запуска ChatGPT в пакете {}.",
                self.family
            )
        };
        let entry = self.entry.as_deref().ok_or_else(error)?;
        if !entry
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        {
            return Err(error());
        }
        let exe = self.root.join(entry);
        if !exe
            .file_name()
            .and_then(|p| p.to_str())
            .is_some_and(is_gui_exe_name) || !exe.is_file()
            || !exe
                .parent()
                .is_some_and(|p| p.join("resources/app.asar").is_file())
            || !fs::canonicalize(&exe)
                .map_err(|e| e.to_string())?
                .starts_with(fs::canonicalize(&self.root).map_err(|e| e.to_string())?)
        {
            return Err(error());
        }
        Ok(exe)
    }

    fn launch_alias(&self) -> Option<PathBuf> {
        app_execution_alias(&self.family, self.alias.as_deref())
    }
}

fn valid_alias_name(alias: &str) -> bool {
    if alias.is_empty() || alias.contains(['/', '\\', ':', '\0']) {
        return false;
    }
    let mut components = Path::new(alias).components();
    matches!(components.next(), Some(Component::Normal(_)))
        && components.next().is_none()
        && Path::new(alias)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
}

fn app_execution_alias(family: &str, alias: Option<&str>) -> Option<PathBuf> {
    let alias = alias.filter(|name| valid_alias_name(name))?;
    let local = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty())?;
    let path = PathBuf::from(local)
        .join("Microsoft")
        .join("WindowsApps")
        .join(family)
        .join(alias);
    // AppExecLink is a 0-byte reparse point; symlink_metadata detects it without following.
    fs::symlink_metadata(&path).is_ok().then_some(path)
}

fn xml_attr_matching<'a>(tag: &'a str, name: &str, allow_namespace_prefix: bool) -> Option<&'a str> {
    let bytes = tag.as_bytes();
    for quote_char in ['"', '\''] {
        let needle = format!("{name}={quote_char}");
        let mut from = 0;
        while let Some(rel) = tag[from..].find(&needle) {
            let idx = from + rel;
            let boundary_ok = idx > 0
                && (bytes[idx - 1].is_ascii_whitespace()
                    || (allow_namespace_prefix && bytes[idx - 1] == b':'));
            if boundary_ok {
                let rest = &tag[idx + needle.len()..];
                if let Some(end) = rest.find(quote_char) {
                    return Some(&rest[..end]);
                }
            }
            from = idx + 1;
        }
    }
    None
}

fn xml_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    xml_attr_matching(tag, name, false)
}

fn xml_attr_local<'a>(tag: &'a str, local_name: &str) -> Option<&'a str> {
    xml_attr_matching(tag, local_name, true)
}

fn normalize_manifest_path(path: &str) -> String {
    let normalized = path.trim().replace('/', "\\");
    let stripped = normalized.strip_prefix(".\\").unwrap_or(&normalized);
    stripped.to_ascii_lowercase()
}

fn find_xml_open_tag(xml: &str, local_name: &str, allow_prefix: bool) -> Option<(usize, usize)> {
    let bytes = xml.as_bytes();
    let mut from = 0;
    while let Some(rel) = xml[from..].find('<') {
        let lt = from + rel;
        let name_start = lt + 1;
        if name_start >= bytes.len() || bytes[name_start] == b'/' || bytes[name_start] == b'!' {
            from = name_start;
            continue;
        }
        let mut name_end = name_start;
        while name_end < bytes.len()
            && !matches!(bytes[name_end], b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>')
        {
            name_end += 1;
        }
        let raw_name = &xml[name_start..name_end];
        let matched = raw_name.eq_ignore_ascii_case(local_name)
            || (allow_prefix
                && raw_name
                    .rsplit_once(':')
                    .is_some_and(|(_, local)| local.eq_ignore_ascii_case(local_name)));
        if matched && name_end < bytes.len() && bytes[name_end].is_ascii_whitespace() {
            let gt_rel = xml[name_end..].find('>')?;
            return Some((lt, name_end + gt_rel));
        }
        from = name_end.max(lt + 1);
    }
    None
}

fn find_matching_close_tag(xml: &str, local_name: &str, allow_prefix: bool) -> Option<usize> {
    let bytes = xml.as_bytes();
    let mut from = 0;
    while let Some(rel) = xml[from..].find("</") {
        let start = from + rel;
        let name_start = start + 2;
        let mut name_end = name_start;
        while name_end < bytes.len()
            && !matches!(bytes[name_end], b' ' | b'\t' | b'\r' | b'\n' | b'>')
        {
            name_end += 1;
        }
        let raw_name = &xml[name_start..name_end];
        let matched = raw_name.eq_ignore_ascii_case(local_name)
            || (allow_prefix
                && raw_name
                    .rsplit_once(':')
                    .is_some_and(|(_, local)| local.eq_ignore_ascii_case(local_name)));
        if matched {
            return Some(start);
        }
        from = name_end.max(start + 2);
    }
    None
}

fn extract_execution_alias(block: &str, app_exe_norm: &str) -> Option<String> {
    let mut rest = block;
    while let Some((lt, gt)) = find_xml_open_tag(rest, "Extension", true) {
        let tag = &rest[lt..gt];
        let is_empty = tag.trim_end().ends_with('/');
        let after_tag = &rest[gt + 1..];
        let (ext_body, next_rest) = if is_empty {
            ("", after_tag)
        } else {
            let end = find_matching_close_tag(after_tag, "Extension", true)
                .unwrap_or(after_tag.len());
            (&after_tag[..end], &after_tag[end..])
        };
        let is_alias_ext = xml_attr(tag, "Category")
            .is_some_and(|cat| cat.eq_ignore_ascii_case("windows.appExecutionAlias"));
        let exe_matches = xml_attr(tag, "Executable")
            .is_none_or(|ext_exe| normalize_manifest_path(ext_exe) == app_exe_norm);
        if is_alias_ext && exe_matches {
            let mut search = ext_body;
            while let Some((a_lt, a_gt)) = find_xml_open_tag(search, "ExecutionAlias", true) {
                let alias_tag = &search[a_lt..a_gt];
                if let Some(found) = xml_attr(alias_tag, "Alias").filter(|a| !a.trim().is_empty()) {
                    return Some(found.trim().to_owned());
                }
                search = &search[a_gt + 1..];
            }
        }
        rest = next_rest;
    }
    None
}

fn is_visual_elements_hidden(block: &str) -> bool {
    let mut rest = block;
    while let Some((lt, gt)) = find_xml_open_tag(rest, "VisualElements", true) {
        let tag = &rest[lt..gt];
        if xml_attr(tag, "AppListEntry").is_some_and(|v| v.eq_ignore_ascii_case("none")) {
            return true;
        }
        rest = &rest[gt + 1..];
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManifestApp {
    id: String,
    executable: PathBuf,
    alias: Option<String>,
}

fn select_manifest_application(xml: &str, filter_exe_name: Option<&str>) -> Option<ManifestApp> {
    let mut rest = xml;
    let mut candidates: Vec<(ManifestApp, bool, String)> = Vec::new();
    while let Some((lt, gt)) = find_xml_open_tag(rest, "Application", false) {
        let tag = &rest[lt..gt];
        let is_empty = tag.trim_end().ends_with('/');
        let after_tag = &rest[gt + 1..];
        let (block, next_rest) = if is_empty {
            ("", after_tag)
        } else {
            let block_end = find_matching_close_tag(after_tag, "Application", false)
                .unwrap_or(after_tag.len());
            (&after_tag[..block_end], &after_tag[block_end..])
        };
        rest = next_rest;

        let entry_point = xml_attr(tag, "EntryPoint");
        let entry_ok = match filter_exe_name {
            None => entry_point.is_some_and(|ep| ep.eq_ignore_ascii_case("Windows.FullTrustApplication")),
            Some(_) => entry_point.is_none_or(|ep| ep.eq_ignore_ascii_case("Windows.FullTrustApplication")),
        };
        if !entry_ok {
            continue;
        }
        if xml_attr_local(tag, "Parameters").is_some_and(|p| !p.trim().is_empty()) {
            continue;
        }
        let Some(id) = xml_attr(tag, "Id").map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(exe_str) = xml_attr(tag, "Executable").map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let exe_path = Path::new(exe_str);
        let Some(base_name) = exe_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let exe_ok = match filter_exe_name {
            Some(want) => base_name.eq_ignore_ascii_case(want),
            None => {
                is_gui_exe_name(base_name)
                    && !exe_path
                        .components()
                        .any(|c| matches!(c, Component::Normal(s) if s.eq_ignore_ascii_case("resources")))
            }
        };
        if !exe_ok {
            continue;
        }
        let norm_exe = normalize_manifest_path(exe_str);
        let alias = extract_execution_alias(block, &norm_exe);
        let hidden = is_visual_elements_hidden(block);
        candidates.push((
            ManifestApp {
                id: id.to_owned(),
                executable: exe_path.to_path_buf(),
                alias,
            },
            hidden,
            norm_exe,
        ));
    }

    if candidates.is_empty() {
        return None;
    }
    if candidates.iter().any(|(_, hidden, _)| !*hidden) {
        candidates.retain(|(_, hidden, _)| !*hidden);
    }
    if candidates.len() > 1 && candidates.iter().any(|(app, _, _)| app.id.eq_ignore_ascii_case("App")) {
        candidates.retain(|(app, _, _)| app.id.eq_ignore_ascii_case("App"));
    }
    if candidates.len() > 1 && candidates.iter().any(|(app, _, _)| app.alias.is_some()) {
        candidates.retain(|(app, _, _)| app.alias.is_some());
    }
    let first_exe = &candidates[0].2;
    if candidates.iter().all(|(_, _, norm)| norm == first_exe) {
        return Some(candidates.into_iter().next()?.0);
    }
    None
}

fn manifest_app_info_from_xml(xml: &str, exe_name: &str) -> Option<(String, Option<String>)> {
    let app = select_manifest_application(xml, Some(exe_name))?;
    Some((app.id, app.alias))
}

fn manifest_launch_target(image: &Path) -> (Option<PathBuf>, Option<(String, String)>) {
    let Some(exe_name) = image.file_name().and_then(|n| n.to_str()) else {
        return (None, None);
    };
    let mut parts = image.components();
    let mut pkg_root = PathBuf::new();
    let mut full_name = None;
    while let Some(part) = parts.next() {
        pkg_root.push(part);
        if part.as_os_str().eq_ignore_ascii_case("WindowsApps") {
            if let Some(full) = parts.next() {
                pkg_root.push(full);
                full_name = full.as_os_str().to_str().map(str::to_owned);
            }
            break;
        }
    }
    let Some(full) = full_name else {
        return (None, None);
    };
    let Some((name, _)) = full.split_once('_') else {
        return (None, None);
    };
    let Some((_, publisher)) = full.rsplit_once("__") else {
        return (None, None);
    };
    let family = format!("{name}_{publisher}");
    let Ok(xml) = fs::read_to_string(pkg_root.join("AppxManifest.xml")) else {
        return (None, None);
    };
    let Some((app_id, alias)) = manifest_app_info_from_xml(&xml, exe_name) else {
        return (None, None);
    };
    let alias_path = app_execution_alias(&family, alias.as_deref());
    (alias_path, Some((family, app_id)))
}

// Get-AppxPackage supplies the registered deployment identity and its installation
// volume. Resource packages and unrelated packages with similar names are excluded.
const PACKAGES: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$packages = @(Get-AppxPackage -Name 'OpenAI.*' | Where-Object {
    ($_.Name -in @('OpenAI.Codex','OpenAI.ChatGPT-Desktop','OpenAI.ChatGPT') -and $_.PublisherId -eq '2p2nqsd0c76g0') -or
    ($_.Name -like 'OpenAI.CodexPrimaryRuntime.v*' -and $_.PublisherId -eq '3k8sg7r9htsxt')
})
$records = @(foreach ($pkg in $packages) {
    $applicationsXml = $null
    if ($pkg.PublisherId -eq '2p2nqsd0c76g0') {
        $manifest = Get-AppxPackageManifest -Package $pkg.PackageFullName
        if ($manifest.Package.Applications) {
            $applicationsXml = [string]$manifest.Package.Applications.OuterXml
        }
    }
    [pscustomobject]@{
        name=$pkg.Name; publisher=$pkg.PublisherId; family=$pkg.PackageFamilyName
        full=$pkg.PackageFullName; root=$pkg.InstallLocation; entry=$null
        app_id=$null; alias=$null; applications_xml=$applicationsXml
    }
})
ConvertTo-Json -InputObject $records -Compress
"#;

pub(super) fn packages() -> Result<Vec<Package>, String> {
    let output = crate::utils::powershell_within(PACKAGES, Duration::from_secs(15))
        .ok_or("Windows не ответила при поиске пакетов ChatGPT.")?;
    if !output.status.success() {
        return Err(clean_ps_error(
            &String::from_utf8_lossy(&output.stderr),
            output.status,
        ));
    }
    let mut packages: Vec<Package> = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("Список пакетов ChatGPT: {e}"))?;
    for package in &mut packages {
        if is_desktop(&package.name, &package.publisher) && package.entry.is_none() {
            let xml = package
                .applications_xml
                .as_deref()
                .ok_or_else(|| format!("Unsupported ChatGPT MSIX manifest: {}", package.full))?;
            let app = select_manifest_application(xml, None)
                .ok_or_else(|| format!("Unsupported ChatGPT MSIX manifest: {}", package.full))?;
            package.entry = Some(app.executable);
            package.app_id = Some(app.id);
            package.alias = app.alias;
        }
        package.validate()?;
    }
    if !packages.iter().any(|p| is_desktop(&p.name, &p.publisher)) {
        return Err("Не найден установленный MSIX-пакет ChatGPT Desktop.".into());
    }
    packages.sort_by(|a, b| a.full.cmp(&b.full));
    Ok(packages)
}

const SHORTCUT: &str = r#"
if (!$dir) { throw 'Windows Start menu folder is unavailable.' }
$path = Join-Path $dir $file
$owner = 'AI Unlocker: ChatGPT PAID'
$shell = New-Object -ComObject WScript.Shell
if ([IO.File]::Exists($path)) {
    $link = $shell.CreateShortcut($path)
    $ours = $link.Description -ceq $owner -and $link.Arguments -ceq $flag -and $link.TargetPath -eq $helper
    if (!$ours -and $enable) { throw ($file + ' already belongs to another application.') }
    if ($ours -and !$enable -and !$checkOnly) { [IO.File]::Delete($path) }
    if ($ours -and $enable -and !$checkOnly -and $icon -and [IO.File]::Exists($icon)) {
        $wantIcon = $icon + ',0'
        if ($link.IconLocation -cne $wantIcon) {
            $link.IconLocation = $wantIcon
            $link.Save()
        }
    }
    return
}
if (!$enable) { return }
if (![IO.File]::Exists($helper)) { throw 'AI Unlocker is missing from its installed location.' }
if ($checkOnly) { return }
[void][IO.Directory]::CreateDirectory($dir)
$tmp = Join-Path $dir ([guid]::NewGuid().ToString() + '.lnk')
try {
    $link = $shell.CreateShortcut($tmp)
    $link.TargetPath = $helper
    $link.Arguments = $flag
    $link.Description = $owner
    if ($icon -and [IO.File]::Exists($icon)) { $link.IconLocation = $icon + ',0' }
    $link.Save()
    [IO.File]::Move($tmp,$path)
} finally {
    if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
}
"#;

pub(super) fn configure_shortcut(enable: bool) -> Result<(), String> {
    let installed = if enable { packages()? } else { Vec::new() };
    let default = select_package(&installed, None);
    let primary_icon = default
        .and_then(|p| p.executable().ok())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut links = vec![(
        "ChatGPT (PAID).lnk".to_owned(),
        LAUNCH_FLAG.to_owned(),
        enable,
        primary_icon,
    )];
    for &name in &DESKTOP_NAMES[1..] {
        let family = format!("{name}_{PUBLISHER}");
        let matched = installed.iter().find(|p| p.family == family);
        let secondary = matched.is_some() && default.is_some_and(|p| p.family != family);
        let icon = matched
            .and_then(|p| p.executable().ok())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        links.push((
            format!("ChatGPT (PAID, {name}).lnk"),
            format!("{LAUNCH_FLAG} {family}"),
            secondary,
            icon,
        ));
    }
    let mut script = format!(
        "$dir=[Environment]::GetFolderPath('Programs'); $helper={};\nfunction Apply([string]$file,[string]$flag,[bool]$enable,[bool]$checkOnly,[string]$icon) {{\n{SHORTCUT}\n}}\n",
        quote(&crate::background::installed_exe().to_string_lossy())
    );
    // Detect name conflicts for every variant before touching any shortcut.
    for check_only in ["$true", "$false"] {
        for (file, args, wanted, icon) in &links {
            script.push_str(&format!(
                "Apply {} {} {} {check_only} {}\n",
                quote(file),
                quote(args),
                if *wanted { "$true" } else { "$false" },
                quote(icon),
            ));
        }
    }
    ps(&script)
}

fn select_package<'a>(packages: &'a [Package], family: Option<&str>) -> Option<&'a Package> {
    DESKTOP_NAMES.iter().find_map(|known| {
        packages.iter().find(|p| {
            p.name.eq_ignore_ascii_case(known)
                && family.is_none_or(|f| f.eq_ignore_ascii_case(&p.family))
        })
    })
}

fn cockpit_tools_cdp_port_at(
    local_app_data: Option<&Path>,
    user_profile: Option<&Path>,
) -> Option<u16> {
    let exe_present = local_app_data
        .is_some_and(|base| base.join("Cockpit Tools").join("cockpit-tools.exe").is_file());
    let data_dir = user_profile.map(|base| base.join(".cockpit_tools"));
    let data_present = data_dir.as_deref().is_some_and(Path::is_dir);
    if !exe_present && !data_present {
        return None;
    }
    if let Some(cfg_path) = data_dir.map(|d| d.join("config.json")) {
        if let Ok(raw) = fs::read_to_string(cfg_path) {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) {
                if json
                    .get("codex_app_ui_injection_enabled")
                    .and_then(|v| v.as_bool())
                    == Some(false)
                {
                    return None;
                }
            }
        }
    }
    Some(COCKPIT_TOOLS_CDP_PORT)
}

fn cockpit_tools_cdp_port() -> Option<u16> {
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let profile = std::env::var_os("USERPROFILE").map(PathBuf::from);
    cockpit_tools_cdp_port_at(local.as_deref(), profile.as_deref())
}

fn cockpit_tools_api_port_at(user_profile: Option<&Path>) -> Option<u16> {
    let data_dir = user_profile?.join(".cockpit_tools");
    let raw = fs::read_to_string(data_dir.join("codex_local_access.json")).ok()?;
    let json: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let port = json.get("port").and_then(|v| v.as_u64())?;
    u16::try_from(port).ok().filter(|&p| p > 0)
}

pub(super) fn cockpit_tools_api_port() -> Option<u16> {
    let profile = std::env::var_os("USERPROFILE").map(PathBuf::from);
    cockpit_tools_api_port_at(profile.as_deref())
}

fn command_args(
    port: u16,
    extra_args: &[String],
    default_cdp_port: Option<u16>,
) -> Vec<String> {
    let url = crate::proxy::url_at(port);
    let mut out = vec![
        format!("--proxy-server={url}"),
        // HTTPS targets are resolved by the CONNECT proxy. Chromium can also
        // speculate DNS outside URL loads, so allow only the local proxy to resolve.
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost".into(),
    ];
    let has_debug_flag = extra_args.iter().any(|arg| {
        let lower = arg.to_ascii_lowercase();
        lower.starts_with("--remote-debugging-port=") || lower == "--remote-debugging-pipe"
    });
    if !has_debug_flag {
        if let Some(cdp_port) = default_cdp_port {
            out.push("--remote-debugging-address=127.0.0.1".into());
            out.push(format!("--remote-debugging-port={cdp_port}"));
        }
    }
    out.extend(extra_args.iter().cloned());
    out
}

fn command_with_options(
    exe: &Path,
    port: u16,
    extra_args: &[String],
    extra_envs: &[(String, String)],
    default_cdp_port: Option<u16>,
) -> Command {
    let url = crate::proxy::url_at(port);
    let mut cmd = Command::new(exe);
    cmd.args(command_args(port, extra_args, default_cdp_port));
    // Both Chromium and the separately spawned Rust/Node clients make requests.
    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "WS_PROXY",
        "WSS_PROXY",
    ] {
        cmd.env(name, &url);
    }
    cmd.env("NO_PROXY", "localhost,127.0.0.1,::1");
    cmd.env("NODE_USE_ENV_PROXY", "1");
    // Keep local model transport in the bundled backend on Desktop versions
    // that can also attach to an independently started shared CLI daemon.
    cmd.env("CODEX_APP_SERVER_FORCE_CLI", "1");
    cmd.env_remove("CODEX_CLI_PATH");
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    cmd
}

fn quote_activation_args(args: &[String]) -> String {
    let mut out = String::new();
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            out.push_str(arg);
            continue;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
    }
    out
}

fn activate_msix_package(family: &str, app_id: &str, args: &[String]) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::core::GUID;

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const CLSCTX_INPROC_AND_LOCAL_SERVER: u32 = 0x5;
    const RPC_E_CHANGED_MODE: i32 = 0x8001_0106_u32 as i32;
    const CLSID_APPLICATION_ACTIVATION_MANAGER: GUID =
        GUID::from_u128(0x45ba127d_10a8_46ea_8ab7_56ea9078943c);
    const IID_IAPPLICATION_ACTIVATION_MANAGER: GUID =
        GUID::from_u128(0x2e941141_7f97_4756_ba1d_9decde894a3d);

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *const c_void, dw_co_init: u32) -> i32;
        fn CoCreateInstance(
            rclsid: *const GUID,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const GUID,
            ppv: *mut *mut c_void,
        ) -> i32;
        fn CoUninitialize();
    }

    struct ComInit(bool);
    impl Drop for ComInit {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    struct ComPtr(*mut c_void);
    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let vtbl = *(self.0 as *const *const usize);
                    let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(*vtbl.add(2));
                    release(self.0);
                }
            }
        }
    }

    let hr = unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED) };
    let _com = if hr >= 0 {
        ComInit(true)
    } else if hr == RPC_E_CHANGED_MODE {
        ComInit(false)
    } else {
        return Err(format!("CoInitializeEx: 0x{:08X}", hr as u32));
    };

    let mut raw: *mut c_void = std::ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_APPLICATION_ACTIVATION_MANAGER,
            std::ptr::null_mut(),
            CLSCTX_INPROC_AND_LOCAL_SERVER,
            &IID_IAPPLICATION_ACTIVATION_MANAGER,
            &mut raw,
        )
    };
    if hr < 0 || raw.is_null() {
        return Err(format!("CoCreateInstance: 0x{:08X}", hr as u32));
    }
    let mgr = ComPtr(raw);

    let aumid: Vec<u16> = std::ffi::OsStr::new(&format!("{family}!{app_id}"))
        .encode_wide()
        .chain([0])
        .collect();
    let joined = quote_activation_args(args);
    let args_w: Vec<u16> = std::ffi::OsStr::new(&joined)
        .encode_wide()
        .chain([0])
        .collect();
    let mut pid: u32 = 0;
    let hr = unsafe {
        let vtbl = *(mgr.0 as *const *const usize);
        let activate: unsafe extern "system" fn(
            *mut c_void,
            *const u16,
            *const u16,
            u32,
            *mut u32,
        ) -> i32 = std::mem::transmute(*vtbl.add(3));
        activate(mgr.0, aumid.as_ptr(), args_w.as_ptr(), 0, &mut pid)
    };
    if hr < 0 {
        return Err(format!("ActivateApplication: 0x{:08X}", hr as u32));
    }
    Ok(())
}

fn spawn_packaged(
    exe: &Path,
    alias: Option<&Path>,
    aumid: Option<(&str, &str)>,
    port: u16,
    extra_args: &[String],
    extra_envs: &[(String, String)],
    default_cdp_port: Option<u16>,
) -> Result<(), String> {
    if let Some(alias_path) = alias {
        if command_with_options(alias_path, port, extra_args, extra_envs, default_cdp_port)
            .spawn()
            .is_ok()
        {
            return Ok(());
        }
    }
    match command_with_options(exe, port, extra_args, extra_envs, default_cdp_port).spawn() {
        Ok(_) => Ok(()),
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                && aumid.is_some() =>
        {
            let (family, app_id) = aumid.unwrap();
            let args = command_args(port, extra_args, default_cdp_port);
            activate_msix_package(family, app_id, &args)
                .map_err(|act_err| format!("{}: {e} ({act_err})", exe.display()))
        }
        Err(e) => Err(format!("{}: {e}", exe.display())),
    }
}

fn read_uac_enable_lua() -> Option<u32> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            hkey: usize,
            lp_sub_key: *const u16,
            lp_value: *const u16,
            dw_flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut u8,
            pcb_data: *mut u32,
        ) -> i32;
    }

    const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
    const RRF_SUBKEY_WOW6464KEY: u32 = 0x0001_0000;

    let subkey: Vec<u16> = std::ffi::OsStr::new(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
    )
    .encode_wide()
    .chain([0])
    .collect();
    let value: Vec<u16> = std::ffi::OsStr::new("EnableLUA")
        .encode_wide()
        .chain([0])
        .collect();
    let mut buf = [0u8; 4];
    let mut size = buf.len() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            &mut size,
        )
    };
    (rc == 0 && size == 4).then(|| u32::from_le_bytes(buf))
}

fn admin_launch_error(enable_lua: Option<u32>) -> String {
    match enable_lua {
        Some(0) => "В Windows полностью отключён UAC (EnableLUA = 0 в реестре), поэтому все программы и ярлыки запускаются с правами администратора.\n\nВключите EnableLUA = 1 (всплывающие окна UAC не появятся, если ползунок UAC внизу):\nreg add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\" /v EnableLUA /t REG_DWORD /d 1 /f\n\nПосле этого перезагрузите ПК и откройте «ChatGPT (PAID)» из меню «Пуск».".into(),
        _ => "Откройте «ChatGPT (PAID)» из меню «Пуск» без прав администратора.".into(),
    }
}

pub(super) fn launch(family: Option<&str>) -> Result<(), String> {
    if crate::utils::is_admin() {
        return Err(admin_launch_error(read_uac_enable_lua()));
    }
    let _transition = super::lock_transition()?;
    let apps = crate::paid::active_apps();
    let state = super::PolicyState::current()
        .filter(|s| {
            apps.contains(&crate::paid::PaidApp::ChatGptDesktop)
                && s.covers(&apps)
                && s.port == crate::proxy::paid_port()
        })
        .ok_or("Сначала включите защиту PAID для ChatGPT Desktop.")?;
    super::verify_chatgpt_paid_listener(state.port)?;
    let packages = state.verified_chatgpt_packages()?;
    let package =
        select_package(&packages, family).ok_or("Не найден выбранный пакет ChatGPT Desktop.")?;
    let exe = package.executable()?;
    // Chromium forwards the second launch to its existing process, silently
    // dropping the new proxy flags. Other registered editions can run alongside.
    let filename = exe.file_name().unwrap().to_string_lossy();
    ps(&format!("$exe={}; if (Get-CimInstance Win32_Process -Filter {} | Where-Object {{ !$_.ExecutablePath -or $_.ExecutablePath -eq $exe }}) {{ throw 'Полностью выйдите из выбранного ChatGPT, затем откройте его ярлык PAID.' }}",
        quote(&exe.to_string_lossy()), quote(&format!("Name='{filename}'"))))?;
    let alias = package.launch_alias();
    let aumid = package
        .app_id
        .as_deref()
        .map(|id| (package.family.as_str(), id));
    spawn_packaged(
        &exe,
        alias.as_deref(),
        aumid,
        state.port,
        &[],
        &[],
        cockpit_tools_cdp_port(),
    )?;
    refresh_shortcut_icon_if_stale(&exe);
    Ok(())
}

fn contains_bytes_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

fn contains_utf16le_ignore_ascii_case(haystack: &[u8], needle_lower: &[u16]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() * 2 {
        return false;
    }
    let matches_at = |start: usize| -> bool {
        needle_lower.iter().enumerate().all(|(i, &want)| {
            let offset = start + i * 2;
            let raw = u16::from_le_bytes([haystack[offset], haystack[offset + 1]]);
            let lower = if (b'A' as u16..=b'Z' as u16).contains(&raw) {
                raw + 32
            } else {
                raw
            };
            lower == want
        })
    };
    let last_start = haystack.len() - needle_lower.len() * 2;
    (0..=last_start).any(matches_at)
}

fn lnk_references_folder(bytes: &[u8], folder: &str) -> bool {
    if folder.is_empty() {
        return false;
    }
    let lower = folder.to_ascii_lowercase();
    let utf16_lower: Vec<u16> = lower.encode_utf16().collect();
    contains_utf16le_ignore_ascii_case(bytes, &utf16_lower)
        || contains_bytes_ignore_ascii_case(bytes, lower.as_bytes())
}

fn refresh_shortcut_icon_if_stale(exe: &Path) {
    let Some(pkg_folder) = exe
        .components()
        .skip_while(|c| !c.as_os_str().eq_ignore_ascii_case("WindowsApps"))
        .nth(1)
        .and_then(|c| c.as_os_str().to_str())
    else {
        return;
    };
    let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) else {
        return;
    };
    let lnk = PathBuf::from(appdata)
        .join(r"Microsoft\Windows\Start Menu\Programs\ChatGPT (PAID).lnk");
    let Ok(bytes) = fs::read(&lnk) else {
        return;
    };
    if lnk_references_folder(&bytes, pkg_folder) {
        return;
    }
    let _ = configure_shortcut(true);
}

fn image_in_verified_package(image: &Path, packages: &[Package]) -> bool {
    let image_key = super::strip_extended_prefix(image);
    packages.iter().any(|pkg| {
        is_desktop(&pkg.name, &pkg.publisher)
            && image_key.starts_with(&format!("{}\\", pkg.deployment()))
    })
}

#[derive(Default)]
pub struct LaunchGuard {
    last_prompt: Option<Instant>,
    prompt_open: Arc<AtomicBool>,
    last_relaunch: Option<Instant>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CockpitRelaunchSpec {
    exe: PathBuf,
    port: u16,
    extra_args: Vec<String>,
    extra_envs: Vec<(String, String)>,
}

fn cockpit_relaunch_spec_path() -> PathBuf {
    crate::dns_forwarder::log_dir().join("chatgpt-cockpit-relaunch.json")
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn in_service_session() -> bool {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    let mut sid: u32 = u32::MAX;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
    ok != 0 && sid == 0
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn show_user_notice(title: &str, text: &str) -> Result<(), String> {
    if !in_service_session() {
        crate::utils::message_box(title, text);
        return Ok(());
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn WTSGetActiveConsoleSessionId() -> u32;
        fn GetLastError() -> u32;
    }
    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSSendMessageW(
            h_server: *mut std::ffi::c_void,
            session_id: u32,
            p_title: *const u16,
            title_length: u32,
            p_message: *const u16,
            message_length: u32,
            style: u32,
            timeout: u32,
            p_response: *mut u32,
            b_wait: i32,
        ) -> i32;
    }
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == 0 || session_id == u32::MAX {
        return Err(format!("no active interactive console session ({session_id})"));
    }
    let mut wide_title: Vec<u16> = title.encode_utf16().collect();
    let title_bytes = (wide_title.len() * 2) as u32;
    wide_title.push(0);
    let mut wide_text: Vec<u16> = text.encode_utf16().collect();
    let text_bytes = (wide_text.len() * 2) as u32;
    wide_text.push(0);
    let mut response = 0u32;
    let ok = unsafe {
        WTSSendMessageW(
            std::ptr::null_mut(),
            session_id,
            wide_title.as_ptr(),
            title_bytes,
            wide_text.as_ptr(),
            text_bytes,
            0x0004_0030, // MB_ICONWARNING | MB_TOPMOST
            30,
            &mut response,
            1,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!("WTSSendMessageW failed (session={session_id}, err={err})"));
    }
    Ok(())
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn spawn_cockpit_relaunch_in_user_session(spec: &CockpitRelaunchSpec) -> Result<(), String> {
    let spec_path = cockpit_relaunch_spec_path();
    if let Some(parent) = spec_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let payload = serde_json::to_string(spec).map_err(|e| format!("serialize spec: {e}"))?;
    let tmp = spec_path.with_extension("json.tmp");
    fs::write(&tmp, payload).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, &spec_path).map_err(|e| format!("{}: {e}", spec_path.display()))?;

    let mut cmd = Command::new("schtasks");
    cmd.args(["/Run", "/TN", "AG Unlocker ChatGPT Relaunch"]);
    if let Some(out) = crate::utils::bounded_output(
        crate::utils::no_window(&mut cmd),
        Duration::from_secs(5),
    ) {
        if out.status.success() {
            return Ok(());
        }
    }

    let helper = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let dir = helper.parent().unwrap_or_else(|| Path::new("."));
    let script = format!(
        "$task = 'AG Unlocker ChatGPT Relaunch'; \
         $a = New-ScheduledTaskAction -Execute {exe} -Argument {arg} -WorkingDirectory {dir}; \
         $p = New-ScheduledTaskPrincipal -UserId \"$env:USERDOMAIN\\$env:USERNAME\" -LogonType Interactive -RunLevel Limited; \
         $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 2); \
         Register-ScheduledTask -TaskName $task -Action $a -Principal $p -Settings $s -Description 'AI Unlocker: relaunch ChatGPT PAID in user session' -Force -ErrorAction Stop | Out-Null; \
         Start-ScheduledTask -TaskName $task -ErrorAction Stop",
        exe = quote(&helper.to_string_lossy()),
        arg = quote(COCKPIT_RELAUNCH_FLAG),
        dir = quote(&dir.to_string_lossy()),
    );
    ps(&script)
}

pub(super) fn launch_cockpit_relaunch() -> Result<(), String> {
    let spec_path = cockpit_relaunch_spec_path();
    let raw = fs::read_to_string(&spec_path)
        .map_err(|e| format!("{}: {e}", spec_path.display()))?;
    let _ = fs::remove_file(&spec_path);
    let spec: CockpitRelaunchSpec =
        serde_json::from_str(&raw).map_err(|e| format!("invalid relaunch spec: {e}"))?;
    if !is_desktop_gui_image(&spec.exe) {
        return Err(format!("Отклонён недопустимый путь ChatGPT: {}", spec.exe.display()));
    }
    let apps = crate::paid::active_apps();
    let state = super::PolicyState::current()
        .filter(|s| {
            apps.contains(&crate::paid::PaidApp::ChatGptDesktop)
                && s.covers(&apps)
                && s.port == crate::proxy::paid_port()
                && s.port == spec.port
        })
        .ok_or("Сначала включите защиту PAID для ChatGPT Desktop.")?;
    super::verify_chatgpt_paid_listener(state.port)?;
    let verified = state.verified_chatgpt_packages()?;
    if !image_in_verified_package(&spec.exe, &verified) {
        return Err(format!(
            "Отклонён неподтверждённый пакет ChatGPT: {}",
            spec.exe.display()
        ));
    }
    let mut synthetic_args = vec![String::new()];
    synthetic_args.extend(spec.extra_args);
    let safe_args = safe_relaunch_args(&synthetic_args);
    let safe_envs: Vec<(String, String)> = spec
        .extra_envs
        .into_iter()
        .filter(|(k, v)| {
            !v.is_empty()
                && (k.eq_ignore_ascii_case("CODEX_HOME") || k.eq_ignore_ascii_case("NODE_OPTIONS"))
        })
        .collect();
    let (alias, aumid) = manifest_launch_target(&spec.exe);
    let aumid_ref = aumid
        .as_ref()
        .map(|(family, id)| (family.as_str(), id.as_str()));
    spawn_packaged(
        &spec.exe,
        alias.as_deref(),
        aumid_ref,
        state.port,
        &safe_args,
        &safe_envs,
        cockpit_tools_cdp_port(),
    )?;
    refresh_shortcut_icon_if_stale(&spec.exe);
    Ok(())
}

fn is_desktop_gui_image(image: &Path) -> bool {
    let gui_name = image
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_gui_exe_name);
    let under_resources = image
        .components()
        .any(|c| matches!(c, Component::Normal(s) if s.eq_ignore_ascii_case("resources")));
    gui_name && !under_resources && is_image(image)
}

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
                for _ in 0..(slashes / 2) {
                    current.push('\\');
                }
                if slashes % 2 == 1 {
                    chars.next();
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

fn is_chromium_child(args: &[String]) -> bool {
    args.iter()
        .skip(1)
        .any(|a| a.to_ascii_lowercase().starts_with("--type="))
}

fn has_paid_proxy_arg(args: &[String], port: u16) -> bool {
    let expected = crate::proxy::url_at(port);
    let matches_url = |val: &str| val.trim_end_matches('/').eq_ignore_ascii_case(&expected);
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        let lower = arg.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("--proxy-server=") {
            if matches_url(rest) {
                return true;
            }
        } else if lower == "--proxy-server" {
            if let Some(next) = iter.next() {
                if matches_url(next) {
                    return true;
                }
            }
        }
    }
    false
}

fn cockpit_forwarded_args(args: &[String]) -> (bool, Vec<String>) {
    const FORWARD_FLAGS: [&str; 4] = [
        "--remote-debugging-port",
        "--remote-debugging-address",
        "--user-data-dir",
        "--profile-directory",
    ];
    let mut is_cockpit_debug = false;
    let mut forwarded = Vec::new();
    let mut iter = args.iter().skip(1).peekable();
    while let Some(arg) = iter.next() {
        let lower = arg.to_ascii_lowercase();
        if lower == "--remote-debugging-pipe" {
            is_cockpit_debug = true;
            forwarded.push(arg.clone());
            continue;
        }
        if let Some((flag, val)) = lower.split_once('=') {
            if FORWARD_FLAGS.contains(&flag) && !val.is_empty() {
                if flag == "--remote-debugging-port" {
                    is_cockpit_debug = true;
                }
                forwarded.push(arg.clone());
            }
            continue;
        }
        if FORWARD_FLAGS.contains(&lower.as_str()) {
            if let Some(next) = iter.peek() {
                if !next.starts_with("--") && !next.is_empty() {
                    let val = iter.next().unwrap();
                    if lower == "--remote-debugging-port" {
                        is_cockpit_debug = true;
                    }
                    forwarded.push(format!("{arg}={val}"));
                }
            }
        }
    }
    (is_cockpit_debug, forwarded)
}

fn safe_relaunch_args(args: &[String]) -> Vec<String> {
    let mut out = cockpit_forwarded_args(args).1;
    if args
        .iter()
        .skip(1)
        .any(|arg| arg.eq_ignore_ascii_case("--open-skydive"))
    {
        out.push("--open-skydive".to_owned());
    }
    out
}

fn parse_env_vars_block(wide_env: &[u16], keys: &[&str]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in wide_env.split(|&c| c == 0) {
        if entry.is_empty() {
            break;
        }
        let s = String::from_utf16_lossy(entry);
        // Skip Windows drive working directory pseudo-entries (`=C:=C:\...`).
        if s.starts_with('=') {
            continue;
        }
        if let Some((k, v)) = s.split_once('=') {
            if !v.is_empty() && keys.iter().any(|want| k.eq_ignore_ascii_case(want)) {
                out.push((k.to_ascii_uppercase(), v.to_owned()));
            }
        }
    }
    out
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn snapshot_processes() -> Option<Vec<(u32, u32, String)>> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut out = Vec::new();
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                out.push((entry.th32ProcessID, entry.th32ParentProcessID, name));
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        Some(out)
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn query_process_image(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Threading::QueryFullProcessImageNameW;
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) } != 0;
    ok.then(|| std::ffi::OsString::from_wide(&buf[..len as usize]).into())
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn process_age(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<Duration> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemTimeAsFileTime(lp_system_time_as_file_time: *mut FILETIME);
    }
    unsafe {
        let mut created = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut dummy = created;
        if GetProcessTimes(handle, &mut created, &mut dummy, &mut dummy, &mut dummy) == 0 {
            return None;
        }
        let mut now = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        GetSystemTimeAsFileTime(&mut now);
        let to_u64 = |ft: FILETIME| ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
        let ticks_100ns = to_u64(now).saturating_sub(to_u64(created));
        Some(Duration::from_millis(ticks_100ns / 10_000))
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn read_remote_bytes(
    handle: windows_sys::Win32::Foundation::HANDLE,
    addr: usize,
    buf: &mut [u8],
) -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    if addr == 0 || buf.is_empty() {
        return false;
    }
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            addr as *const std::ffi::c_void,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            buf.len(),
            &mut read,
        )
    } != 0;
    ok && read == buf.len()
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn read_remote_usize(handle: windows_sys::Win32::Foundation::HANDLE, addr: usize) -> Option<usize> {
    let mut buf = [0u8; std::mem::size_of::<usize>()];
    read_remote_bytes(handle, addr, &mut buf).then(|| usize::from_ne_bytes(buf))
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn process_cmdline_query(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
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
    if status != 0 || buf.len() < 16 {
        return None;
    }
    let byte_len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
    let ptr = usize::from_ne_bytes(buf[8..16].try_into().ok()?);
    let base = buf.as_ptr() as usize;
    let offset = ptr.checked_sub(base)?;
    let slice = buf.get(offset..offset.checked_add(byte_len)?)?;
    let wide: Vec<u16> = slice
        .chunks_exact(2)
        .map(|c| u16::from_ne_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&wide))
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn process_peb_envs(pid: u32) -> Vec<(String, String)> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    };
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
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return Vec::new();
    }
    let envs = (|| -> Option<Vec<(String, String)>> {
        let mut pbi = [0usize; 6];
        let mut ret_len = 0u32;
        let status = unsafe {
            NtQueryInformationProcess(
                handle,
                0, // ProcessBasicInformation
                pbi.as_mut_ptr() as *mut std::ffi::c_void,
                std::mem::size_of_val(&pbi) as u32,
                &mut ret_len,
            )
        };
        if status != 0 || pbi[1] == 0 {
            return None;
        }
        // 64-bit Windows PEB.ProcessParameters is at 0x20; Environment ptr is at 0x80.
        let proc_params = read_remote_usize(handle, pbi[1] + 0x20)?;
        let env_ptr = read_remote_usize(handle, proc_params + 0x80)?;
        let mut env_wide = Vec::new();
        let mut offset = 0usize;
        const CHUNK_BYTES: usize = 4096;
        const MAX_ENV_BYTES: usize = 64 * 1024;
        while offset < MAX_ENV_BYTES {
            let mut chunk = [0u8; CHUNK_BYTES];
            let mut read = 0usize;
            let ok = unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                    handle,
                    (env_ptr + offset) as *const std::ffi::c_void,
                    chunk.as_mut_ptr() as *mut std::ffi::c_void,
                    CHUNK_BYTES,
                    &mut read,
                )
            } != 0;
            if !ok && read < 2 {
                break;
            }
            let prev_zero = env_wide.last().copied() == Some(0);
            let mut prev_was_zero = prev_zero;
            let mut ended = false;
            for pair in chunk[..read].chunks_exact(2) {
                let code = u16::from_ne_bytes([pair[0], pair[1]]);
                env_wide.push(code);
                if code == 0 && prev_was_zero {
                    ended = true;
                    break;
                }
                prev_was_zero = code == 0;
            }
            if ended || read < CHUNK_BYTES {
                break;
            }
            offset += CHUNK_BYTES;
        }
        Some(parse_env_vars_block(&env_wide, &["CODEX_HOME", "NODE_OPTIONS"]))
    })()
    .unwrap_or_default();
    unsafe { CloseHandle(handle) };
    envs
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn collect_descendant_pids(root_pid: u32, snapshot: &[(u32, u32, String)]) -> Vec<u32> {
    let mut tree = vec![root_pid];
    let mut seen: HashSet<u32> = [root_pid].into_iter().collect();
    let mut idx = 0usize;
    while idx < tree.len() {
        let parent = tree[idx];
        idx += 1;
        for &(pid, ppid, _) in snapshot {
            if ppid == parent && seen.insert(pid) {
                tree.push(pid);
            }
        }
    }
    tree
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn terminate_process_tree(root_pid: u32, snapshot: &[(u32, u32, String)], wait: bool) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    let pids = collect_descendant_pids(root_pid, snapshot);
    let mut handles = Vec::new();
    for pid in pids {
        let h = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid) };
        if !h.is_null() {
            unsafe { TerminateProcess(h, 1) };
            if wait {
                handles.push(h);
            } else {
                unsafe { CloseHandle(h) };
            }
        }
    }
    for h in handles {
        unsafe {
            WaitForSingleObject(h, CHILD_WAIT_TIMEOUT_MS);
            CloseHandle(h);
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn has_authorized_ancestor(
    pid: u32,
    snapshot: &[(u32, u32, String)],
    authorized: &HashSet<u32>,
) -> bool {
    let mut cur = pid;
    for _ in 0..16 {
        let Some(&(_, ppid, _)) = snapshot.iter().find(|&&(id, _, _)| id == cur) else {
            return false;
        };
        if ppid == 0 || ppid == cur {
            return false;
        }
        if authorized.contains(&ppid) {
            return true;
        }
        cur = ppid;
    }
    false
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) fn enforce_launch_guard(guard: &mut LaunchGuard, log: &dyn Fn(&str)) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    if !crate::paid::is_app_active(crate::paid::PaidApp::ChatGptDesktop) {
        return;
    }
    let Some(snapshot) = snapshot_processes() else {
        return;
    };
    let has_candidates = snapshot.iter().any(|(_, _, n)| is_gui_exe_name(n));
    if !has_candidates {
        return;
    }
    let paid_port = crate::proxy::paid_port();
    let cockpit_running = snapshot.iter().any(|(_, _, n)| n == "cockpit-tools.exe");
    let mut authorized_pids = HashSet::new();
    let mut authorized_images = HashSet::new();
    let mut unauthorized = Vec::new();

    for &(pid, _, ref name) in &snapshot {
        if !is_gui_exe_name(name) {
            continue;
        }
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            continue;
        }
        let image = query_process_image(h);
        let age = process_age(h);
        let cmdline = image
            .as_deref()
            .filter(|p| is_desktop_gui_image(p))
            .and_then(|_| process_cmdline_query(h));
        unsafe { CloseHandle(h) };
        let (Some(image), Some(cmdline)) = (image, cmdline) else {
            continue;
        };
        let args = split_windows_args(&cmdline);
        if is_chromium_child(&args) {
            continue;
        }
        if has_paid_proxy_arg(&args, paid_port) {
            authorized_pids.insert(pid);
            authorized_images.insert(super::strip_extended_prefix(&image));
            continue;
        }
        unauthorized.push((pid, image, age, args));
    }

    if unauthorized.is_empty() {
        return;
    }
    let active = crate::paid::active_apps();
    if !active.contains(&crate::paid::PaidApp::ChatGptDesktop)
        || !super::kill_switch_configured(&active)
    {
        return;
    }

    let mut verified_state: Option<Result<Vec<Package>, String>> = None;
    let mut prompt_needed = false;
    let mut prompt_text: Option<String> = None;
    for (pid, image, age, args) in unauthorized {
        if has_authorized_ancestor(pid, &snapshot, &authorized_pids) {
            continue;
        }
        let (cockpit_debug, forwarded_args) = cockpit_forwarded_args(&args);
        let is_cockpit = cockpit_running && cockpit_debug;
        if is_cockpit && age.is_some_and(|d| d < COCKPIT_SETTLE_AGE) {
            continue;
        }
        if !cockpit_debug
            && authorized_images.contains(&super::strip_extended_prefix(&image))
            && age.is_some_and(|d| d < Duration::from_secs(2))
        {
            continue;
        }
        let can_relaunch = crate::proxy::listener_answers()
            && guard
                .last_relaunch
                .is_none_or(|t| t.elapsed() >= GUARD_RELAUNCH_COOLDOWN);
        let mut terminated = false;
        if can_relaunch {
            let check = verified_state.get_or_insert_with(|| {
                let state = super::PolicyState::current()
                    .filter(|s| s.matches_route(&active) && s.port == paid_port)
                    .ok_or_else(|| "Состояние защиты PAID не совпадает с выбранными приложениями и портом.".to_owned())?;
                state.verified_chatgpt_packages()
            });
            match check {
                Ok(packages) if image_in_verified_package(&image, packages) => {
                    let (relaunch_args, envs) = if is_cockpit {
                        (forwarded_args, process_peb_envs(pid))
                    } else {
                        (safe_relaunch_args(&args), Vec::new())
                    };
                    terminate_process_tree(pid, &snapshot, true);
                    terminated = true;
                    let launch_res = if in_service_session() {
                        spawn_cockpit_relaunch_in_user_session(&CockpitRelaunchSpec {
                            exe: image.clone(),
                            port: paid_port,
                            extra_args: relaunch_args,
                            extra_envs: envs,
                        })
                    } else {
                        let (alias, aumid) = manifest_launch_target(&image);
                        let aumid_ref = aumid
                            .as_ref()
                            .map(|(family, id)| (family.as_str(), id.as_str()));
                        spawn_packaged(
                            &image,
                            alias.as_deref(),
                            aumid_ref,
                            paid_port,
                            &relaunch_args,
                            &envs,
                            cockpit_tools_cdp_port(),
                        )
                    };
                    match launch_res {
                        Ok(()) => {
                            guard.last_relaunch = Some(Instant::now());
                            if is_cockpit {
                                log(&format!(
                                    "Relaunched Cockpit Tools ChatGPT Desktop (old pid={pid}) in PAID mode"
                                ));
                            } else {
                                log(&format!(
                                    "Relaunched ChatGPT Desktop (old pid={pid}, exe={}) in PAID mode",
                                    image.display()
                                ));
                            }
                            continue;
                        }
                        Err(e) => {
                            log(&format!(
                                "Failed to relaunch ChatGPT Desktop (pid={pid}, cockpit={is_cockpit}): {e}"
                            ));
                        }
                    }
                }
                Ok(_) => {
                    log(&format!(
                        "Skipping auto-relaunch for unverified ChatGPT image (pid={pid}, exe={})",
                        image.display()
                    ));
                }
                Err(err) => {
                    log(&format!(
                        "Cannot auto-relaunch ChatGPT Desktop after update (pid={pid}): {err}"
                    ));
                    prompt_text = Some(format!(
                        "ChatGPT Desktop обновился, требуется обновить защиту PAID в AI Unlocker.\n\n{err}"
                    ));
                }
            }
        }
        if !terminated {
            terminate_process_tree(pid, &snapshot, false);
        }
        log(&format!(
            "Blocked non-PAID ChatGPT Desktop launch (pid={pid}, exe={})",
            image.display()
        ));
        prompt_needed = true;
    }

    if prompt_needed
        && !guard.prompt_open.load(Ordering::Relaxed)
        && guard
            .last_prompt
            .is_none_or(|t| t.elapsed() >= GUARD_PROMPT_COOLDOWN)
    {
        guard.last_prompt = Some(Instant::now());
        guard.prompt_open.store(true, Ordering::Relaxed);
        let open_flag = Arc::clone(&guard.prompt_open);
        let notice = prompt_text.unwrap_or_else(|| {
            "Обычный запуск ChatGPT Desktop заблокирован, пока включён режим PAID.\n\nЗапускайте приложение через ярлык «ChatGPT (PAID)» в меню «Пуск».".to_owned()
        });
        std::thread::spawn(move || {
            if let Err(e) = show_user_notice(crate::APP_NAME, &notice) {
                crate::dns_forwarder::log_proxy(&format!("ChatGPT PAID notice failed: {e}"));
            }
            open_flag.store(false, Ordering::Relaxed);
        });
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub(super) fn enforce_launch_guard(_guard: &mut LaunchGuard, _log: &dyn Fn(&str)) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_path_inventory_changes_when_a_release_moves() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("aiu-chatgpt-daemon-{}-{stamp}", std::process::id()));
        assert!(daemon_programs_at(Some(&root)).unwrap().is_empty());
        fs::create_dir(&root).unwrap();
        let old = root.join("v1");
        let new = root.join("v2");
        fs::create_dir(&old).unwrap();
        fs::write(old.join("codex.exe"), b"fixture").unwrap();
        let snapshot = |p: &Path| {
            daemon_programs_at(Some(p))
                .unwrap()
                .iter()
                .map(|exe| daemon_deployment(exe))
                .collect::<Vec<_>>()
        };
        let first = snapshot(&root);
        assert_eq!(first.len(), 1);
        fs::rename(old, &new).unwrap();
        assert_ne!(first, snapshot(&root));
        fs::remove_file(new.join("codex.exe")).unwrap();
        fs::remove_dir(new).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn shortcuts_can_select_each_installed_desktop_edition() {
        let packages: Vec<_> = DESKTOP_NAMES
            .iter()
            .rev()
            .map(|name| Package {
                name: (*name).into(),
                publisher: PUBLISHER.into(),
                family: format!("{name}_{PUBLISHER}"),
                full: String::new(),
                root: PathBuf::new(),
                entry: None,
                app_id: None,
                alias: None,
                applications_xml: None,
            })
            .collect();
        assert_eq!(
            select_package(&packages, None).unwrap().name,
            "OpenAI.Codex"
        );
        for package in &packages {
            assert_eq!(
                select_package(&packages, Some(&package.family))
                    .unwrap()
                    .name,
                package.name
            );
        }
        assert!(select_package(&packages, Some("OpenAI.Codex_other")).is_none());
    }

    #[test]
    fn cold_scan_tolerates_idle_sandbox_service_and_extension_host_but_detects_existing_sockets() {
        let ext_path = r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1201.5006.0_x64__2p2nqsd0c76g0\app\resources\plugins\openai-bundled\plugins\chrome\extension-host\windows\x64\extension-host.exe";
        let fixture = format!(
            r#"
function Get-CimInstance($ClassName, $Filter) {{
    [pscustomobject]@{{ State='Running'; ProcessId=123; StartName='LocalSystem' }}
}}
function Get-NetTCPConnection {{ $connections }}
function Get-NetUDPEndpoint {{ $endpoints }}
$procs = @(
    [pscustomobject]@{{ Name='codex-windows-sandbox-service.exe'; ProcessId=123; ExecutablePath=$null }},
    [pscustomobject]@{{ Name='extension-host.exe'; ProcessId=456; ExecutablePath='{ext_path}' }}
)
$connections = @([pscustomobject]@{{ OwningProcess=123; State='Listen' }})
$endpoints = @()
if (@(Inspect).Count) {{ throw 'Idle helper prevented activation.' }}
$connections = @([pscustomobject]@{{ OwningProcess=123; State='Established' }})
if (@(Inspect) -notcontains 'chatgpt-desktop') {{ throw 'Existing broker TCP flow was omitted.' }}
$connections = @([pscustomobject]@{{ OwningProcess=456; State='Established' }})
if (@(Inspect) -notcontains 'chatgpt-image={ext_path}') {{ throw 'Existing extension-host TCP flow was omitted.' }}
$connections = @()
$endpoints = @([pscustomobject]@{{ OwningProcess=123 }})
if (@(Inspect) -notcontains 'chatgpt-desktop') {{ throw 'Existing broker UDP endpoint was omitted.' }}
$endpoints = @([pscustomobject]@{{ OwningProcess=456 }})
if (@(Inspect) -notcontains 'chatgpt-image={ext_path}') {{ throw 'Existing extension-host UDP endpoint was omitted.' }}
"#
        );
        ps(&format!(
            "function Inspect {{\n{CHECK_RUNNING}\n}}\n{fixture}"
        ))
        .expect("mocked broker and extension-host endpoint tables");
    }

    #[test]
    #[ignore = "read-only inventory requires installed ChatGPT Desktop MSIX"]
    fn installed_chatgpt_executables_have_wfp_application_ids() {
        let packages = packages().expect("registered ChatGPT Desktop");
        let mut programs = Vec::new();
        for package in &packages {
            collect_exes(&package.root, &mut programs).expect("package executable inventory");
            if is_desktop(&package.name, &package.publisher) {
                assert!(programs.contains(&package.executable().unwrap()));
            }
        }
        assert!(programs.iter().all(|exe| is_image(exe)));
        crate::paid_firewall::verify_app_ids(&programs).expect("read-only WFP identity lookup");
    }

    #[test]
    fn packaged_apps_and_runtimes_require_their_own_publisher() {
        for folder in [
            "OpenAI.Codex_26.1.2.0_x64__2p2nqsd0c76g0",
            "OpenAI.ChatGPT-Desktop_1.2.3.4_x64__2p2nqsd0c76g0",
            "OpenAI.CodexPrimaryRuntime.v26-1_26.1.2.0_x64__3k8sg7r9htsxt",
        ] {
            assert!(is_image(
                &Path::new(r"D:\WindowsApps")
                    .join(folder)
                    .join("nested/tool.exe")
            ));
            assert!(!is_image(
                &Path::new(r"D:\Other").join(folder).join("tool.exe")
            ));
        }
        assert!(!is_image(Path::new(
            r"D:\WindowsApps\OpenAI.Codex_1.2.3.4_x64__other\app\ChatGPT.exe"
        )));
        assert!(!desktop_full_name(
            "OpenAI.ChatGPTImpostor_1.0.0.0_x64__2p2nqsd0c76g0"
        ));
    }

    #[test]
    fn signed_gui_and_native_children_get_the_same_proxy() {
        let cmd = command_with_options(Path::new(r"C:\Apps\ChatGPT.exe"), 53132, &[], &[], None);
        assert_eq!(
            cmd.get_args().next().unwrap(),
            "--proxy-server=http://127.0.0.1:53132"
        );
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "WSS_PROXY",
            "WS_PROXY",
        ] {
            assert!(cmd
                .get_envs()
                .any(|(k, v)| k == key && v == Some("http://127.0.0.1:53132".as_ref())));
        }
        assert!(cmd
            .get_args()
            .any(|a| a
                == "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost"));
        assert!(cmd
            .get_envs()
            .any(|(k, v)| k == "CODEX_CLI_PATH" && v.is_none()));
    }

    #[test]
    fn command_options_forward_cockpit_cdp_and_env() {
        let cmd = command_with_options(
            Path::new(r"C:\Apps\ChatGPT.exe"),
            53130,
            &[],
            &[],
            Some(5106),
        );
        let args: Vec<_> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.contains(&"--remote-debugging-address=127.0.0.1".to_owned()));
        assert!(args.contains(&"--remote-debugging-port=5106".to_owned()));

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("aiu-cockpit-{}-{stamp}", std::process::id()));
        let profile = tmp.join("profile");
        let dot = profile.join(".cockpit_tools");
        fs::create_dir_all(&dot).unwrap();
        assert_eq!(
            cockpit_tools_cdp_port_at(None, Some(&profile)),
            Some(COCKPIT_TOOLS_CDP_PORT)
        );
        fs::write(
            dot.join("config.json"),
            r#"{"codex_app_ui_injection_enabled": false}"#,
        )
        .unwrap();
        assert_eq!(cockpit_tools_cdp_port_at(None, Some(&profile)), None);
        fs::write(
            dot.join("config.json"),
            r#"{"codex_app_ui_injection_enabled": true}"#,
        )
        .unwrap();
        assert_eq!(
            cockpit_tools_cdp_port_at(None, Some(&profile)),
            Some(COCKPIT_TOOLS_CDP_PORT)
        );
        assert_eq!(cockpit_tools_api_port_at(Some(&profile)), None);
        fs::write(
            dot.join("codex_local_access.json"),
            r#"{"enabled": true, "port": 6165}"#,
        )
        .unwrap();
        assert_eq!(cockpit_tools_api_port_at(Some(&profile)), Some(6165));
        fs::write(
            dot.join("codex_local_access.json"),
            r#"{"enabled": false, "port": 0}"#,
        )
        .unwrap();
        assert_eq!(cockpit_tools_api_port_at(Some(&profile)), None);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn launch_guard_classifies_args_and_desktop_gui_images() {
        assert!(is_desktop_gui_image(Path::new(
            r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1201.5006.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe"
        )));
        assert!(is_desktop_gui_image(Path::new(
            r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1201.5006.0_x64__2p2nqsd0c76g0\app\Codex.exe"
        )));
        assert!(is_desktop_gui_image(Path::new(
            r"C:\Program Files\WindowsApps\OpenAI.ChatGPT-Desktop_1.2026.190.0_x64__2p2nqsd0c76g0\app\ChatGPT Classic.exe"
        )));
        assert!(!is_desktop_gui_image(Path::new(
            r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1201.5006.0_x64__2p2nqsd0c76g0\app\resources\codex.exe"
        )));
        assert!(!is_desktop_gui_image(Path::new(
            r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1201.5006.0_x64__2p2nqsd0c76g0\app\resources\plugins\chrome\extension-host.exe"
        )));

        let paid = split_windows_args(
            r#""C:\Apps\ChatGPT.exe" --proxy-server=http://127.0.0.1:53130 "--host-resolver-rules=MAP * ~NOTFOUND""#,
        );
        assert!(has_paid_proxy_arg(&paid, 53130));
        assert!(!has_paid_proxy_arg(&paid, 53131));
        assert!(!is_chromium_child(&paid));

        let child = split_windows_args(r#""C:\Apps\ChatGPT.exe" --type=renderer --lang=en-US"#);
        assert!(is_chromium_child(&child));

        let cockpit = split_windows_args(
            r#""C:\Apps\ChatGPT.exe" --remote-debugging-address=127.0.0.1 --remote-debugging-port 5106 --user-data-dir="C:\Users\u\data" --some-other-flag"#,
        );
        let (is_cockpit, forwarded) = cockpit_forwarded_args(&cockpit);
        assert!(is_cockpit);
        assert_eq!(
            forwarded,
            vec![
                "--remote-debugging-address=127.0.0.1",
                "--remote-debugging-port=5106",
                "--user-data-dir=C:\\Users\\u\\data",
            ]
        );
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn peb_reader_extracts_command_line_and_environment() {
        use std::os::windows::io::AsRawHandle;
        use std::process::Stdio;

        struct KillOnDrop(std::process::Child);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let marker = "aiu-peb-check-42";
        let custom_home = r"C:\Temp\aiu-codex-home";
        let child = Command::new("cmd.exe")
            .args(["/d", "/c", "set /p line="])
            .arg(marker)
            .env("CODEX_HOME", custom_home)
            .env("NODE_OPTIONS", "--max-old-space-size=256")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cmd child");
        let guard = KillOnDrop(child);
        let handle = guard.0.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        let cmdline = process_cmdline_query(handle).expect("query command line");
        let envs = process_peb_envs(guard.0.id());
        let args = split_windows_args(&cmdline);
        assert!(args.iter().any(|a| a == marker), "cmdline={cmdline}");
        assert!(envs
            .iter()
            .any(|(k, v)| k == "CODEX_HOME" && v == custom_home));
        assert!(envs
            .iter()
            .any(|(k, v)| k == "NODE_OPTIONS" && v == "--max-old-space-size=256"));
    }

    #[test]
    fn shortcut_is_idempotent_and_preserves_a_replaced_link() {
        let checks = r#"
$dir = Join-Path ([IO.Path]::GetTempPath()) ('aiu-chatgpt-shortcut-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($dir)
$helper = Join-Path $dir 'unlocker.exe'
$iconExe = Join-Path $dir 'ChatGPT.exe'
$file = 'ChatGPT (PAID).lnk'
$path = Join-Path $dir 'ChatGPT (PAID).lnk'
[IO.File]::WriteAllText($helper, 'fixture')
[IO.File]::WriteAllText($iconExe, 'fixture')
try {
    Apply $true ''
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
    if ($link.TargetPath -ne $helper -or $link.Arguments -cne $flag) { throw 'Wrong shortcut target.' }
    Apply $true $iconExe
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
    if ($link.IconLocation -cne ($iconExe + ',0')) { throw ('Icon was not updated: ' + $link.IconLocation) }
    Apply $false $iconExe
    if ([IO.File]::Exists($path)) { throw 'Owned shortcut survived cleanup.' }
    Apply $true $iconExe
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
    if ($link.IconLocation -cne ($iconExe + ',0')) { throw ('Icon was not set on create: ' + $link.IconLocation) }
    $link.Arguments = '--custom'
    $link.Save()
    Apply $false $iconExe
    if (![IO.File]::Exists($path)) { throw 'Foreign shortcut was removed.' }
    $preserved = $false
    try { Apply $true $iconExe } catch { $preserved = $_.Exception.Message -like '*belongs to another*' }
    if (!$preserved) { throw 'Foreign shortcut was overwritten.' }
} finally {
    if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }
    [IO.File]::Delete($iconExe)
    [IO.File]::Delete($helper)
    [IO.Directory]::Delete($dir)
}
"#;
        ps(&format!(
            "$flag={}; function Apply([bool]$enable, [string]$icon) {{\n{SHORTCUT}\n}}\n{checks}",
            quote(LAUNCH_FLAG)
        ))
        .expect("isolated Start shortcut fixture");
    }

    #[test]
    fn manifest_app_info_extracts_id_and_optional_execution_alias() {
        let xml = r#"
<Package>
  <Applications>
    <Application Id="Helper" Executable="app/resources/helper.exe" EntryPoint="Windows.FullTrustApplication">
      <Extensions>
        <uap5:Extension Category="windows.appExecutionAlias"><uap5:AppExecutionAlias><uap5:ExecutionAlias Alias="helper.exe" /></uap5:AppExecutionAlias></uap5:Extension>
      </Extensions>
    </Application>
    <Application Id="App" Executable="app/ChatGPT.exe" EntryPoint="Windows.FullTrustApplication">
      <Extensions>
        <uap5:Extension Category="windows.appExecutionAlias"><uap5:AppExecutionAlias><uap5:ExecutionAlias Alias="chatgpt-desktop.exe" /></uap5:AppExecutionAlias></uap5:Extension>
      </Extensions>
    </Application>
    <Application Id="ClassicApp" Executable="app/ChatGPT Classic.exe" EntryPoint="Windows.FullTrustApplication" />
  </Applications>
</Package>
"#;
        assert_eq!(
            manifest_app_info_from_xml(xml, "ChatGPT.exe"),
            Some(("App".into(), Some("chatgpt-desktop.exe".into())))
        );
        assert_eq!(
            manifest_app_info_from_xml(xml, "ChatGPT Classic.exe"),
            Some(("ClassicApp".into(), None))
        );
    }

    #[test]
    fn quote_activation_args_preserves_spaces_and_rules() {
        let args = vec![
            "--proxy-server=http://127.0.0.1:53130".into(),
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost".into(),
        ];
        assert_eq!(
            quote_activation_args(&args),
            "--proxy-server=http://127.0.0.1:53130 \"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost\""
        );
    }

    #[test]
    fn valid_alias_name_rejects_traversal_and_non_exe() {
        assert!(valid_alias_name("chatgpt-desktop.exe"));
        assert!(!valid_alias_name("..\\evil.exe"));
        assert!(!valid_alias_name("sub/a.exe"));
        assert!(!valid_alias_name("not_exe.bat"));
    }

    #[test]
    fn admin_launch_error_explains_disabled_uac_when_enable_lua_is_zero() {
        let disabled = admin_launch_error(Some(0));
        assert!(disabled.contains("EnableLUA = 0"), "{disabled}");
        assert!(disabled.contains("reg add"), "{disabled}");
        assert!(disabled.contains("перезагрузите"), "{disabled}");

        assert_eq!(
            admin_launch_error(Some(1)),
            "Откройте «ChatGPT (PAID)» из меню «Пуск» без прав администратора."
        );
        assert_eq!(
            admin_launch_error(None),
            "Откройте «ChatGPT (PAID)» из меню «Пуск» без прав администратора."
        );
        assert!(read_uac_enable_lua().is_some());
    }

    fn make_test_dir(tag: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{tag}-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn create_junction(link: &Path, target: &Path) {
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()
            .expect("spawn cmd mklink /J");
        assert!(status.success(), "mklink /J failed: {status}");
    }

    #[test]
    fn collect_exes_handles_internal_junction_and_rejects_external_junction() {
        let root = make_test_dir("aiu-chatgpt-junction");
        let outside = make_test_dir("aiu-chatgpt-outside");
        let rel_dir = root.join("releases").join("v1");
        fs::create_dir_all(&rel_dir).unwrap();
        let exe = rel_dir.join("codex.exe");
        fs::write(&exe, b"fixture").unwrap();

        let internal_link = root.join("current");
        create_junction(&internal_link, &rel_dir);

        let mut out = Vec::new();
        collect_exes(&root, &mut out).expect("internal junction should succeed");
        assert_eq!(out, vec![exe.clone()]);

        let escape_link = root.join("escape");
        create_junction(&escape_link, &outside);

        let mut rejected = Vec::new();
        let err = collect_exes(&root, &mut rejected)
            .expect_err("external junction should be rejected");
        assert!(err.contains("Ссылка за пределы пакета"), "{err}");

        fs::remove_dir(&escape_link).unwrap();
        fs::remove_dir(&internal_link).unwrap();
        fs::remove_file(&exe).unwrap();
        fs::remove_dir(&rel_dir).unwrap();
        fs::remove_dir(root.join("releases")).unwrap();
        fs::remove_dir(&root).unwrap();
        fs::remove_dir(&outside).unwrap();
    }

    #[test]
    fn resolve_reparse_target_falls_back_to_read_link_on_error_448() {
        let root = make_test_dir("aiu-chatgpt-448");
        let target = root.join("releases").join("v1");
        fs::create_dir_all(&target).unwrap();
        let link = root.join("current");
        create_junction(&link, &target);

        let resolved = resolve_reparse_target_with(&link, |p| {
            if p == link {
                Err(std::io::Error::from_raw_os_error(448))
            } else {
                fs::canonicalize(p)
            }
        })
        .expect("should resolve via read_link after error 448");
        assert_eq!(resolved, fs::canonicalize(&target).unwrap());

        fs::remove_dir(&link).unwrap();
        fs::remove_dir(&target).unwrap();
        fs::remove_dir(root.join("releases")).unwrap();
        fs::remove_dir(&root).unwrap();
    }

    #[test]
    fn select_manifest_application_handles_real_multi_app_openai_codex_manifest() {
        let xml = r##"
<Applications xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Application Id="App" Executable="app/ChatGPT.exe" EntryPoint="Windows.FullTrustApplication">
    <uap:VisualElements DisplayName="ChatGPT" Description="ChatGPT" BackgroundColor="#3143FF" />
    <Extensions>
      <uap3:Extension Category="windows.appExecutionAlias"><uap3:AppExecutionAlias><desktop:ExecutionAlias Alias="chatgpt-desktop.exe" /></uap3:AppExecutionAlias></uap3:Extension>
      <desktop6:Extension Category="windows.service" Executable="app/resources/codex-windows-sandbox-service.exe" EntryPoint="Windows.FullTrustApplication"><desktop6:Service Name="CodexSandboxService.OpenAI.Codex" StartupType="auto" StartAccount="localSystem" /></desktop6:Extension>
      <uap5:Extension Category="windows.startupTask" Executable="app/ChatGPT.exe" EntryPoint="Windows.FullTrustApplication"><uap5:StartupTask TaskId="App" Enabled="false" DisplayName="ChatGPT" /></uap5:Extension>
    </Extensions>
  </Application>
  <Application Id="Skydive" Executable="app/ChatGPT.exe" EntryPoint="Windows.FullTrustApplication" uap10:Parameters="--open-skydive">
    <uap:VisualElements DisplayName="Skydive" />
    <Extensions>
      <uap5:Extension Category="windows.appExecutionAlias" Executable="app/resources/skydive/Skydive.exe" EntryPoint="Windows.FullTrustApplication"><uap5:AppExecutionAlias><uap5:ExecutionAlias Alias="openai-skydive-taskbar.exe" /></uap5:AppExecutionAlias></uap5:Extension>
    </Extensions>
  </Application>
  <Application Id="CodexChromeNativeHost" Executable="app\resources\plugins\openai-bundled\plugins\chrome\extension-host\windows\x64\extension-host.exe" EntryPoint="Windows.FullTrustApplication">
    <uap:VisualElements DisplayName="ChatGPT Chrome native host" AppListEntry="none" />
    <Extensions>
      <uap3:Extension Category="windows.appExecutionAlias" Executable="app\resources\plugins\openai-bundled\plugins\chrome\extension-host\windows\x64\extension-host.exe" EntryPoint="Windows.FullTrustApplication"><uap3:AppExecutionAlias><desktop:ExecutionAlias Alias="codex-chrome-native-host.exe" /></uap3:AppExecutionAlias></uap3:Extension>
    </Extensions>
  </Application>
  <Application Id="CodexCoreCommandRunner" Executable="app/resources/codex-command-runner.exe" EntryPoint="Windows.FullTrustApplication">
    <uap:VisualElements DisplayName="ChatGPT Core command runner" AppListEntry="none" />
    <Extensions>
      <uap3:Extension Category="windows.appExecutionAlias" Executable="app/resources/codex-command-runner.exe" EntryPoint="Windows.FullTrustApplication"><uap3:AppExecutionAlias><desktop:ExecutionAlias Alias="codex-core-command-runner.exe" /></uap3:AppExecutionAlias></uap3:Extension>
    </Extensions>
  </Application>
</Applications>"##;

        let primary = select_manifest_application(xml, None).expect("primary desktop app");
        assert_eq!(primary.id, "App");
        assert_eq!(primary.executable, PathBuf::from("app/ChatGPT.exe"));
        assert_eq!(primary.alias.as_deref(), Some("chatgpt-desktop.exe"));

        assert_eq!(
            manifest_app_info_from_xml(xml, "ChatGPT.exe"),
            Some(("App".into(), Some("chatgpt-desktop.exe".into())))
        );
        assert_eq!(
            manifest_app_info_from_xml(xml, "extension-host.exe"),
            Some((
                "CodexChromeNativeHost".into(),
                Some("codex-chrome-native-host.exe".into())
            ))
        );
    }

    #[test]
    fn select_manifest_application_edge_cases() {
        // TaskId attribute before Id must not confuse xml_attr.
        let task_id_xml = r#"<Applications><Application TaskId="wrong" Id="Real" Executable="app/ChatGPT.exe" EntryPoint="Windows.FullTrustApplication" /></Applications>"#;
        assert_eq!(
            select_manifest_application(task_id_xml, None)
                .expect("should pick Real")
                .id,
            "Real"
        );

        // Hidden entry excluded when a visible one exists.
        let hidden_xml = r#"
<Applications>
  <Application Id="Hidden" Executable="app/ChatGPT.exe" EntryPoint="Windows.FullTrustApplication">
    <uap:VisualElements AppListEntry="none" />
  </Application>
  <Application Id="Visible" Executable="app/ChatGPT.exe" EntryPoint="Windows.FullTrustApplication">
    <uap:VisualElements DisplayName="ChatGPT" />
  </Application>
</Applications>"#;
        assert_eq!(
            select_manifest_application(hidden_xml, None)
                .expect("should prefer visible")
                .id,
            "Visible"
        );

        // Extension with mismatched Executable must not donate its alias.
        let helper_alias_xml = r#"
<Applications>
  <Application Id="App" Executable="app/ChatGPT.exe" EntryPoint="Windows.FullTrustApplication">
    <Extensions>
      <uap5:Extension Category="windows.appExecutionAlias" Executable="app/resources/other.exe"><uap5:AppExecutionAlias><uap5:ExecutionAlias Alias="wrong.exe" /></uap5:AppExecutionAlias></uap5:Extension>
    </Extensions>
  </Application>
</Applications>"#;
        assert_eq!(
            select_manifest_application(helper_alias_xml, None)
                .expect("should match App")
                .alias,
            None
        );

        // Two distinct GUI executables without App/alias tie-break are ambiguous.
        let ambiguous_xml = r#"
<Applications>
  <Application Id="One" Executable="app/ChatGPT.exe" EntryPoint="Windows.FullTrustApplication" />
  <Application Id="Two" Executable="app/Codex.exe" EntryPoint="Windows.FullTrustApplication" />
</Applications>"#;
        assert!(select_manifest_application(ambiguous_xml, None).is_none());
    }

    #[test]
    fn safe_relaunch_args_and_lnk_folder_check() {
        let args = split_windows_args(
            r#""C:\Apps\ChatGPT.exe" --open-skydive --proxy-server=http://evil:1234 --remote-debugging-port=5106 --host-resolver-rules=bad"#,
        );
        assert_eq!(
            safe_relaunch_args(&args),
            vec!["--remote-debugging-port=5106", "--open-skydive"]
        );
        assert!(is_gui_exe_name("ChatGPT.exe"));
        assert!(is_gui_exe_name("chatgpt classic.exe"));
        assert!(is_gui_exe_name("CODEX.EXE"));
        assert!(!is_gui_exe_name("helper.exe"));

        let mut utf16_bytes = vec![0x01u8]; // intentionally odd offset
        utf16_bytes.extend(
            r"C:\Program Files\WindowsApps\OpenAI.Codex_26.1215.5372.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        assert!(lnk_references_folder(
            &utf16_bytes,
            "openai.codex_26.1215.5372.0_x64__2p2nqsd0c76g0"
        ));
        assert!(!lnk_references_folder(
            &utf16_bytes,
            "OpenAI.Codex_26.1215.9999.0_x64__2p2nqsd0c76g0"
        ));
    }
}
