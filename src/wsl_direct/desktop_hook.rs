//! Pure preparation only: no installed files, processes or environment are read.
#[path = "archive.rs"]
mod archive;

#[cfg(test)]
pub(super) fn desktop_layout_fixture() -> Vec<u8> {
    let body = b"// synthetic Desktop entry";
    let tree = serde_json::json!({"files": {"dist": {"files": {
        "main.js": {"size": body.len(), "offset": "0"}
    }}}});
    archive::encode(&tree, body).unwrap()
}

#[cfg(test)]
pub(super) fn pristine_hook_fixture() -> Vec<u8> {
    tests::hook_fixture("2.28.2", ORIGINAL)
}

#[cfg(test)]
pub(super) fn pristine_desktop_layout_fixture() -> Vec<u8> {
    with_fixture_desktop_entries(&pristine_hook_fixture(), &[("main.js", b"// synthetic Desktop entry")])
}

#[cfg(test)]
pub(super) fn pristine_desktop_238_fixture() -> Vec<u8> {
    with_fixture_desktop_entries(&tests::hook_fixture("2.38.0", &tests::wsl_env_producer()), &[
        ("main.js", b"// synthetic Desktop entry"),
        ("wsl.js", ENV_CARRIER.as_bytes()),
    ])
}

#[cfg(test)]
fn with_fixture_desktop_entries(pristine: &[u8], entries: &[(&str, &[u8])]) -> Vec<u8> {
    let archive::Archive { mut tree, data, .. } = archive::Archive::parse(pristine).unwrap();
    let mut payload = data.to_vec();
    for (name, bytes) in entries {
        tree["files"]["dist"]["files"][*name] = tests::file(bytes, payload.len(), 32);
        payload.extend_from_slice(bytes);
    }
    archive::encode(&tree, &payload).unwrap()
}

#[cfg(test)]
pub(super) fn vendor_deactivation_archive_fixture(source: &[u8]) -> Vec<u8> {
    let pristine = pristine_desktop_layout_fixture();
    archive::Archive::parse(&pristine).unwrap().replace(MEMBER, source).unwrap()
}

const MEMBER: &str = "dist/languageServer.js";
const ORIGINAL: &str = r#"            spawnArgs = (0, wsl_1.wslShellArgs)(wsl.distro, `ANTIGRAVITY_VSCODE_HOST=1 exec "${wsl.binaryPath}" "$@"`, args);"#;
const ENV_BOOTSTRAP: &str = r#"            const wslBootstrap = wslEnvExports
                ? `eval "$${wsl_1.WSL_ENV_EXPORTS_VAR}"; unset ${wsl_1.WSL_ENV_EXPORTS_VAR}; ANTIGRAVITY_VSCODE_HOST=1 exec "${wsl.binaryPath}" "$@"`
                : `ANTIGRAVITY_VSCODE_HOST=1 exec "${wsl.binaryPath}" "$@"`;"#;
const ENV_TERMINAL: &str = "            spawnArgs = (0, wsl_1.wslShellArgs)(wsl.distro, wslBootstrap, args);";
const WSL_IMPORT: &str = "const wsl_1 = require(\"./wsl\");";
const ENV_CARRIER: &str = "exports.WSL_ENV_EXPORTS_VAR = 'AGY_WSL_ENV_EXPORTS';";
const ENV_CARRIER_DECLARATION: &str = "exports.WSL_ENV_EXPORTS_VAR = exports.WSL_LS_VERSION_ENV";
const HOOK: &str = r#"            const agWslLauncher = process.env.AG_WSL_LAUNCHER;
            if (agWslLauncher === undefined) {
                spawnArgs = (0, wsl_1.wslShellArgs)(wsl.distro, `ANTIGRAVITY_VSCODE_HOST=1 exec "${wsl.binaryPath}" "$@"`, args);
            } else {
                if (!agWslLauncher.startsWith('/') || /[\x00\r\n]/.test(agWslLauncher)) {
                    throw new Error('AG_WSL_LAUNCHER must be a nonempty absolute Linux path');
                }
                spawnArgs = (0, wsl_1.wslShellArgs)(wsl.distro, `agWslLauncher="$1"; shift; ANTIGRAVITY_VSCODE_HOST=1 exec "$agWslLauncher" "${wsl.binaryPath}" "$@"`, [agWslLauncher, ...args]);
            }"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookStatus {
    Prepared,
    AlreadyApplied,
}

#[derive(Debug)]
pub struct PreparedArchive {
    pub bytes: Vec<u8>,
    pub version: String,
    pub pre_digest: String,
    pub post_digest: String,
    pub hook_status: HookStatus,
}

#[derive(Debug)]
pub struct ArchiveInspection {
    pub version: String,
    pub digest: String,
    /// Prepared means the recognized pristine producer is ready to prepare.
    pub hook_status: HookStatus,
    pub(crate) vendor_login_environment: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum HookProfile<'a> {
    Legacy,
    GuiHost(&'a str),
}

pub(crate) fn prepare_profile(input: &[u8], profile: HookProfile<'_>) -> Result<PreparedArchive, HookError> {
    match profile {
        HookProfile::Legacy => prepare_archive(input),
        HookProfile::GuiHost(host) => prepare_gui_archive(input, host),
    }
}

pub(crate) fn inspect_profile(input: &[u8], profile: HookProfile<'_>) -> Result<ArchiveInspection, HookError> {
    match profile {
        HookProfile::Legacy => inspect_archive(input),
        HookProfile::GuiHost(host) => inspect_gui_archive(input, host),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookError(pub String);
impl std::fmt::Display for HookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for HookError {}
impl From<String> for HookError {
    fn from(value: String) -> Self {
        Self(value)
    }
}

struct LexicalAnchors {
    code: std::collections::HashSet<usize>,
    reserved: bool,
    vendor_bootstraps: usize,
}

fn lexical_anchors(text: &str) -> Result<LexicalAnchors, HookError> {
    use ress::tokens::{Keyword, Token};
    let mut code = std::collections::HashSet::new();
    let mut reserved = false;
    let mut vendor_bootstraps = 0;
    for item in ress::Scanner::new(text) {
        let item = item.map_err(|error| HookError(format!("producer-unsupported: JavaScript lexing: {error}")))?;
        match item.token {
            Token::Ident(ident) => {
                let value: &str = ident.as_ref();
                if matches!(value, "spawnArgs" | "exports") { code.insert(item.span.start); }
                if ["agWslLauncher", "agWslTerminal", "AG_WSL_LAUNCHER", "agWslSource"].contains(&value) { reserved = true; }
                if value == "wslBootstrap" { vendor_bootstraps += 1; }
            }
            Token::Keyword(Keyword::Const(_)) => { code.insert(item.span.start); }
            Token::String(value) => {
                let value: &str = value.as_ref();
                if ["AG_WSL_LAUNCHER", "--serve-wsl"].contains(&value) { reserved = true; }
            }
            _ => {}
        }
    }
    Ok(LexicalAnchors { code, reserved, vendor_bootstraps })
}

fn code_occurrences(text: &str, needle: &str, anchors: &LexicalAnchors) -> Vec<usize> {
    let leading = needle.len() - needle.trim_start().len();
    text.match_indices(needle).filter_map(|(index, _)|
        anchors.code.contains(&(index + leading)).then_some(index)).collect()
}

fn transform(source: &[u8], profile: HookProfile<'_>) -> Result<(HookStatus, Vec<u8>, bool), HookError> {
    let text = std::str::from_utf8(source)
        .map_err(|_| HookError("producer-unsupported: non-UTF8 member".into()))?;
    let plain_hook = match profile {
        HookProfile::Legacy => HOOK.to_owned(),
        HookProfile::GuiHost(host) => gui_hook(host)?,
    };
    let env_original = format!("{ENV_BOOTSTRAP}\n{ENV_TERMINAL}");
    let env_hook = match profile {
        HookProfile::Legacy => format!(r#"{ENV_BOOTSTRAP}
            const agWslLauncher = process.env.AG_WSL_LAUNCHER;
            if (agWslLauncher === undefined) {{
    {ENV_TERMINAL}
            }} else {{
                if (!agWslLauncher.startsWith('/') || /[\x00\r\n]/.test(agWslLauncher)) {{
                    throw new Error('AG_WSL_LAUNCHER must be a nonempty absolute Linux path');
                }}
                const agWslTerminal = `ANTIGRAVITY_VSCODE_HOST=1 exec "${{wsl.binaryPath}}" "$@"`;
                spawnArgs = (0, wsl_1.wslShellArgs)(wsl.distro, wslBootstrap.slice(0, -agWslTerminal.length) + `agWslLauncher="$1"; shift; ANTIGRAVITY_VSCODE_HOST=1 exec "$agWslLauncher" "${{wsl.binaryPath}}" "$@"`, [agWslLauncher, ...args]);
            }}"#),
        HookProfile::GuiHost(_) => format!("{ENV_BOOTSTRAP}\n{plain_hook}"),
    };
    let anchors = lexical_anchors(text)?;
    let legacy = code_occurrences(text, HOOK, &anchors);
    if legacy.len() > 1 || (!legacy.is_empty() && !matches!(profile, HookProfile::Legacy)) {
        return Err(HookError("producer-conflict: mixed or duplicate hooks".into()));
    }
    // The full environment form contains the plain GUI hook. Recognize it
    // first and check the restored producer for any other hook markers.
    let forms = [(env_original.as_str(), env_hook.as_str(), true), (ORIGINAL, plain_hook.as_str(), false)];
    let mut applied = false;
    let mut pristine = text.to_owned();
    for (original, hook, _) in forms {
        let hits = code_occurrences(text, hook, &anchors);
        if hits.len() > 1 { return Err(HookError("producer-conflict: mixed or duplicate hooks".into())); }
        if let Some(&offset) = hits.first() {
            pristine.replace_range(offset..offset + hook.len(), original);
            applied = true;
            break;
        }
    }
    let pristine_anchors = lexical_anchors(&pristine)?;
    let mut selected = None;
    for (original, hook, uses_env) in forms {
        for offset in code_occurrences(&pristine, original, &pristine_anchors) {
            if selected.replace((offset, original, hook, uses_env)).is_some() {
                return Err(HookError("producer-conflict: unrecognized, partial, or ambiguous hook".into()));
            }
        }
    }
    let Some((offset, original, hook, uses_env)) = selected else {
        return Err(HookError("producer-conflict: unrecognized, partial, or ambiguous hook".into()));
    };
    if pristine_anchors.reserved
        || pristine_anchors.vendor_bootstraps != (if uses_env { 2 } else { 0 })
        || (uses_env && code_occurrences(&pristine, WSL_IMPORT, &pristine_anchors).len() != 1) {
        return Err(HookError("producer-conflict: unrecognized, partial, or ambiguous hook".into()));
    }
    if applied { Ok((HookStatus::AlreadyApplied, source.to_vec(), uses_env)) }
    else {
        pristine.replace_range(offset..offset + original.len(), hook);
        Ok((HookStatus::Prepared, pristine.into_bytes(), uses_env))
    }
}

fn check_vendor_login_carrier(archive: &archive::Archive<'_>, uses_env: bool) -> Result<(), HookError> {
    if !uses_env { return Ok(()); }
    let script = std::str::from_utf8(archive.member("dist/wsl.js")?)
        .map_err(|_| HookError("producer-unsupported: non-UTF8 WSL carrier owner".into()))?;
    let anchors = lexical_anchors(script)?;
    let declarations = code_occurrences(script, ENV_CARRIER_DECLARATION, &anchors).len();
    if code_occurrences(script, ENV_CARRIER, &anchors).len() != 1
        || declarations > 1
        || code_occurrences(script, "exports.WSL_ENV_EXPORTS_VAR =", &anchors).len() != declarations + 1 {
        return Err(HookError("producer-conflict: unrecognized WSL login environment carrier".into()));
    }
    Ok(())
}

fn version(archive: &archive::Archive<'_>) -> Result<String, HookError> {
    let package = archive::json_unique(archive.member("package.json")?)?;
    if package.get("name").and_then(serde_json::Value::as_str) != Some("antigravity")
        || package.get("main").and_then(serde_json::Value::as_str) != Some("dist/main.js") {
        return Err(HookError(
            "producer-unsupported: unrecognized package identity".into(),
        ));
    }
    package.get("version").and_then(serde_json::Value::as_str).filter(|v| !v.is_empty())
        .map(str::to_owned).ok_or_else(|| HookError("producer-unsupported: missing package version".into()))
}

/// A legacy Desktop may be outside the WSL preparation contract. Positive
/// absence is still receivable when its archive has no scoped WSL hook.
pub(crate) fn require_no_unowned_wsl_hook(input: &[u8]) -> Result<(), HookError> {
    let archive = archive::Archive::parse(input)?;
    if let Ok(member) = archive.member(MEMBER) {
        require_no_unowned_wsl_script(member)?;
    } else if archive.tree.pointer("/files/dist/files/languageServer.js").is_some() {
        return Err(HookError("WSL hook ownership is unknown for a non-packed producer".into()));
    }
    Ok(())
}

/// Deactivation requires the recognized packaged producer and its actual
/// packed launch member. Unknown or unpacked producers provide no evidence.
pub(super) fn require_vendor_archive_without_wsl_hook(input: &[u8]) -> Result<(), HookError> {
    let archive = archive::Archive::parse(input)?;
    version(&archive)?;
    let member = archive.member(MEMBER)
        .map_err(|error| HookError(format!("WSL hook absence cannot be confirmed: {error}")))?;
    require_no_unowned_wsl_script(member)
}

pub(crate) fn require_no_unowned_wsl_script(member: &[u8]) -> Result<(), HookError> {
    let script = std::str::from_utf8(member)
        .map_err(|_| HookError("WSL hook ownership is unknown for a non-UTF8 producer".into()))?;
    if lexical_anchors(script)?.reserved {
        return Err(HookError("a WSL hook is present without matching canonical ownership".into()));
    }
    Ok(())
}

pub fn inspect_archive(input: &[u8]) -> Result<ArchiveInspection, HookError> {
    let archive = archive::Archive::parse(input)?;
    let version = version(&archive)?;
    let (hook_status, _, vendor_login_environment) = transform(archive.member(MEMBER)?, HookProfile::Legacy)?;
    check_vendor_login_carrier(&archive, vendor_login_environment)?;
    Ok(ArchiveInspection {
        version,
        digest: archive::digest(input),
        hook_status,
        vendor_login_environment,
    })
}

pub fn prepare_archive(input: &[u8]) -> Result<PreparedArchive, HookError> {
    let source = archive::Archive::parse(input)?;
    let version = version(&source)?;
    let (hook_status, replacement, _) = transform(source.member(MEMBER)?, HookProfile::Legacy)?;
    let bytes = if hook_status == HookStatus::AlreadyApplied {
        input.to_vec()
    } else {
        source.replace(MEMBER, &replacement)?
    };
    // Receive the full candidate, including every packed integrity record,
    // before returning any bytes to the installing owner.
    let inspection = inspect_archive(&bytes)?;
    if inspection.hook_status != HookStatus::AlreadyApplied {
        return Err(HookError(
            "archive-conflict: candidate hook readback".into(),
        ));
    }
    Ok(PreparedArchive {
        pre_digest: archive::digest(input),
        post_digest: inspection.digest,
        bytes,
        version,
        hook_status,
    })
}

fn gui_hook(host: &str) -> Result<String, HookError> {
    if host.is_empty() || host.chars().any(char::is_control) {
        return Err(HookError("runtime host path is missing or invalid".into()));
    }
    let literal = serde_json::to_string(host).map_err(|e| HookError(e.to_string()))?;
    Ok(format!(r#"            const agWslSource = /^\$HOME\/\.antigravity-server\/bin\/([^/]+)\/language_server$/.exec(wsl.binaryPath);
            if (!agWslSource || agWslSource[1] === '.' || agWslSource[1] === '..' || /[\x00-\x1f\x7f]/.test(wsl.binaryPath)) {{
                throw new Error('Unsupported WSL language server source contract');
            }}
            spawnCmd = {literal};
            spawnArgs = ['--serve-wsl', '--desktop', process.execPath, '--vendor-instance', String(process.pid), '--distro', wsl.distro, '--server-version', agWslSource[1], '--source-contract', wsl.binaryPath, '--', ...args];"#))
}

/// Pure V2 preparation from the received pristine producer. The installation
/// owner alone receives and pins the immutable host before calling this.
pub(crate) fn prepare_gui_archive(input: &[u8], host: &str) -> Result<PreparedArchive, HookError> {
    let source = archive::Archive::parse(input)?;
    let version = version(&source)?;
    let (hook_status, replacement, _) = transform(source.member(MEMBER)?, HookProfile::GuiHost(host))?;
    let bytes = if hook_status == HookStatus::AlreadyApplied { input.to_vec() }
        else { source.replace(MEMBER, &replacement)? };
    if inspect_gui_archive(&bytes, host)?.hook_status != HookStatus::AlreadyApplied {
        return Err(HookError("archive-conflict: candidate hook readback".into()));
    }
    Ok(PreparedArchive { pre_digest: archive::digest(input), post_digest: archive::digest(&bytes),
        bytes, version, hook_status })
}

pub(crate) fn inspect_gui_archive(input: &[u8], host: &str) -> Result<ArchiveInspection, HookError> {
    let source = archive::Archive::parse(input)?;
    let version = version(&source)?;
    let (hook_status, _, vendor_login_environment) = transform(source.member(MEMBER)?, HookProfile::GuiHost(host))?;
    check_vendor_login_carrier(&source, vendor_login_environment)?;
    if hook_status != HookStatus::AlreadyApplied {
        return Err(HookError("producer-unsupported: runtime hook not applied".into()));
    }
    Ok(ArchiveInspection { version, digest: archive::digest(input), hook_status, vendor_login_environment })
}

pub(crate) fn gui_member_digest(input: &[u8], host: &str) -> Result<String, HookError> {
    inspect_gui_archive(input, host)?;
    let source = archive::Archive::parse(input)?;
    Ok(archive::digest(source.member(MEMBER)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn vendor_deactivation_requires_the_recognized_packed_launch_member() {
        let fixture = pristine_desktop_layout_fixture();
        require_vendor_archive_without_wsl_hook(&fixture).unwrap();
        let fixture = vendor_deactivation_archive_fixture(b"const relocatedVendorLaunch = true;");
        require_vendor_archive_without_wsl_hook(&fixture).unwrap();
        assert!(inspect_archive(&fixture).is_err());
        let archive::Archive { mut tree, data, .. } = archive::Archive::parse(&fixture).unwrap();
        let dist = tree["files"]["dist"]["files"].as_object_mut().unwrap();
        let producer = dist.remove("languageServer.js").unwrap();
        dist.insert("unknownProducer.js".into(), producer);
        let missing = archive::encode(&tree, data).unwrap();
        assert!(require_vendor_archive_without_wsl_hook(&missing).unwrap_err().to_string()
            .contains("WSL hook absence cannot be confirmed"));
    }

    #[test]
    fn gui_host_path_is_one_json_literal_and_server_argv_stays_opaque() {
        let path = r#"C:\owned path\quote"host.exe"#;
        let hook = gui_hook(path).unwrap();
        assert!(hook.contains(&format!("spawnCmd = {};", serde_json::to_string(path).unwrap())));
        assert!(hook.ends_with("'--', ...args];"));
        assert!(gui_hook("invalid\npath").is_err());
    }

    #[test]
    #[ignore = "exact caller-owned pristine ASAR fixture required"]
    fn gui_hook_receives_actual_producer_and_exact_host_binding() {
        let path = std::env::var_os("AG_GUI_HOOK_PRISTINE").expect("explicit pristine fixture");
        let original = std::fs::read(path).unwrap();
        let host = r"C:\synthetic owned runtime\ag_unlocker.exe";
        let prepared = prepare_gui_archive(&original, host).unwrap();
        assert_ne!(prepared.bytes, original);
        assert_eq!(prepared.pre_digest, archive::digest(&original));
        assert!(inspect_gui_archive(&prepared.bytes, host).is_ok());
        assert!(inspect_gui_archive(&prepared.bytes, r"C:\other\ag_unlocker.exe").is_err());
        let repeated = prepare_gui_archive(&prepared.bytes, host).unwrap();
        assert_eq!(repeated.hook_status, HookStatus::AlreadyApplied);
        assert_eq!(repeated.bytes, prepared.bytes);
        assert!(gui_member_digest(&prepared.bytes, host).is_ok());
    }

    pub(super) fn file(bytes: &[u8], offset: usize, block_size: usize) -> Value {
        json!({"size": bytes.len(), "offset": offset.to_string(), "integrity": {
            "algorithm": "SHA256", "hash": archive::digest(bytes), "blockSize": block_size,
            "blocks": bytes.chunks(block_size).map(archive::digest).collect::<Vec<_>>()
        }})
    }

    fn fixture() -> (Value, Vec<u8>) {
        let mut unpacked = file(b"external", 0, 3);
        unpacked.as_object_mut().unwrap().remove("offset");
        unpacked["unpacked"] = json!(true);
        (
            json!({"files": {
                "first": file(b"abcde", 0, 3), "second": file(b"xyz", 5, 3),
                "empty": file(b"", 8, 3), "external": unpacked, "alias": {"link": "first"}
            }}),
            b"abcdexyzTAIL".to_vec(),
        )
    }

    pub(super) fn hook_fixture(version: &str, script: &str) -> Vec<u8> {
        let package = serde_json::to_vec(&json!({"name":"antigravity", "version":version,
            "main":"dist/main.js"})).unwrap();
        let source = script.as_bytes();
        let tree = json!({"files": {
            "package.json": file(&package, 0, 32),
            "dist": {"files": {"languageServer.js": file(source, package.len(), 32)}}
        }});
        let mut data = package;
        data.extend_from_slice(source);
        archive::encode(&tree, &data).unwrap()
    }

    pub(super) fn wsl_env_producer() -> String {
        let exec = r#"ANTIGRAVITY_VSCODE_HOST=1 exec "${wsl.binaryPath}" "$@""#;
        format!(r#"// Synthetic launcher: exercise only the two bootstrap shapes.
const wsl_1 = require("./wsl");
        if (wsl) {{
            const wslBootstrap = wslEnvExports
                ? `eval "$${{wsl_1.WSL_ENV_EXPORTS_VAR}}"; unset ${{wsl_1.WSL_ENV_EXPORTS_VAR}}; {exec}`
                : `{exec}`;
            spawnArgs = (0, wsl_1.wslShellArgs)(wsl.distro, wslBootstrap, args);
        }}"#)
    }

    #[test]
    fn desktop_238_hook_preserves_exact_preimage_and_rejects_mixed_producers() {
        let input = pristine_desktop_238_fixture();
        let host = r"C:\fixture\runtime.exe";
        assert_eq!(inspect_archive(&input).unwrap().hook_status, HookStatus::Prepared);
        assert!(inspect_archive(&input).unwrap().vendor_login_environment);
        for profile in [HookProfile::GuiHost(host), HookProfile::Legacy] {
            let prepared = prepare_profile(&input, profile).unwrap();
            assert_eq!(prepared.hook_status, HookStatus::Prepared);
            let current = prepare_profile(&prepared.bytes, profile).unwrap();
            assert_eq!(current.hook_status, HookStatus::AlreadyApplied);
            assert_eq!(current.bytes, prepared.bytes);
            assert!(inspect_profile(&current.bytes, profile).unwrap().vendor_login_environment);
            assert!(require_no_unowned_wsl_hook(&current.bytes).is_err());
            let candidate = archive::Archive::parse(&current.bytes).unwrap();
            let source = std::str::from_utf8(candidate.member(MEMBER).unwrap()).unwrap();
            assert_eq!(source.matches(ENV_BOOTSTRAP).count(), 1);
            if matches!(profile, HookProfile::Legacy) {
                assert!(source.contains(ENV_TERMINAL));
                assert!(source.contains("wslBootstrap.slice(0, -agWslTerminal.length)"));
            }
            let partial = source.replacen("const wslBootstrap = wslEnvExports", "const wslBootstrap = fixtureOther", 1);
            let partial = archive::Archive::parse(&current.bytes).unwrap()
                .replace(MEMBER, partial.as_bytes()).unwrap();
            assert!(prepare_profile(&partial, profile).is_err());
            let pristine = archive::Archive::parse(&input).unwrap();
            let restored = candidate.replace(MEMBER, pristine.member(MEMBER).unwrap()).unwrap();
            assert_eq!(restored, input);
        }

        let script = wsl_env_producer();
        for mixed in [format!("{script}\n{ORIGINAL}"), format!("{script}\n{script}"),
            format!("{script}\nconst agWslSource = null;")] {
            assert!(prepare_gui_archive(&hook_fixture("2.38.0", &mixed), host).is_err());
        }
        let archive = archive::Archive::parse(&input).unwrap();
        let wrong_carrier = archive.replace("dist/wsl.js", b"exports.WSL_ENV_EXPORTS_VAR = 'fixture-other';")
            .unwrap();
        assert!(prepare_gui_archive(&wrong_carrier, host).is_err());
    }

    #[test]
    fn lost_canonical_state_is_only_clean_when_the_wsl_hook_is_absent() {
        let host = r"C:\fixture\runtime.exe";
        let original = hook_fixture("2.28.2", ORIGINAL);
        assert!(require_no_unowned_wsl_hook(&original).is_ok());
        let active = prepare_gui_archive(&original, host).unwrap();
        assert!(require_no_unowned_wsl_hook(&active.bytes).is_err());
        let foreign = hook_fixture("2.28.2", "const agWslSource = 5;");
        assert!(require_no_unowned_wsl_hook(&foreign).is_err());
        assert!(require_no_unowned_wsl_hook(b"unknown archive bytes").is_err());
    }

    #[test]
    fn structural_hook_is_version_independent_and_idempotent() {
        let host = r"C:\synthetic\runtime.exe";
        for version in ["2.28.2", "2.29.0", "2035.4"] {
            let script = format!("// unrelated changed content\n{ORIGINAL}\n// tail");
            let input = hook_fixture(version, &script);
            assert!(inspect_gui_archive(&input, host).is_err());
            let first = prepare_gui_archive(&input, host).unwrap();
            assert_eq!(first.version, version);
            assert_eq!(first.hook_status, HookStatus::Prepared);
            assert_eq!(first.pre_digest, archive::digest(&input));
            assert_eq!(first.post_digest, archive::digest(&first.bytes));
            assert_eq!(inspect_gui_archive(&first.bytes, host).unwrap().hook_status, HookStatus::AlreadyApplied);
            let second = prepare_gui_archive(&first.bytes, host).unwrap();
            assert_eq!(second.hook_status, HookStatus::AlreadyApplied);
            assert_eq!(second.bytes, first.bytes);
            assert!(inspect_gui_archive(&first.bytes, r"C:\other.exe").is_err());
            assert!(prepare_archive(&first.bytes).is_err());
            let legacy = prepare_archive(&input).unwrap();
            assert_eq!(legacy.hook_status, HookStatus::Prepared);
            let repeated = prepare_archive(&legacy.bytes).unwrap();
            assert_eq!(repeated.hook_status, HookStatus::AlreadyApplied);
            assert_eq!(repeated.bytes, legacy.bytes);
            assert!(prepare_gui_archive(&legacy.bytes, host).is_err());
        }
    }

    #[test]
    fn mixed_duplicate_partial_and_foreign_hooks_fail_closed() {
        let host = r"C:\synthetic\runtime.exe";
        let gui = gui_hook(host).unwrap();
        let foreign = gui_hook(r"C:\foreign.exe").unwrap();
        for script in [format!("{ORIGINAL}\n{ORIGINAL}"), format!("{HOOK}\n{ORIGINAL}"),
            format!("{gui}\n{ORIGINAL}"), format!("{gui}\n{gui}"),
            format!("{foreign}\n{ORIGINAL}"), format!("{ORIGINAL}\nconst agWslSource = null;"),
            format!("{ORIGINAL}\nconst agWslLauncher = null;")] {
            let input = hook_fixture("2.29.0", &script);
            assert!(prepare_gui_archive(&input, host).is_err());
            assert!(prepare_archive(&input).is_err());
        }
    }

    #[test]
    fn lexical_non_code_targets_and_hooks_do_not_become_anchors() {
        let host = r"C:\synthetic\runtime.exe";
        let gui = gui_hook(host).unwrap();
        let decoys = [
            format!("/*\n{ORIGINAL}\n*/\n"),
            format!("const decoy = '{ORIGINAL}';\n"),
            format!("const decoy = /{ORIGINAL}/;\n"),
            format!("const decoy = `{gui}`;\n"),
        ];
        for decoy in decoys {
            assert!(prepare_gui_archive(&hook_fixture("2.29.0", &decoy), host).is_err());
            let input = hook_fixture("2.29.0", &format!("{decoy}{ORIGINAL}"));
            let prepared = prepare_gui_archive(&input, host).unwrap();
            let archive = archive::Archive::parse(&prepared.bytes).unwrap();
            let member = std::str::from_utf8(archive.member(MEMBER).unwrap()).unwrap();
            assert!(member.starts_with(&decoy));
            assert_eq!(prepared.hook_status, HookStatus::Prepared);
            assert_eq!(prepare_gui_archive(&prepared.bytes, host).unwrap().hook_status, HookStatus::AlreadyApplied);
        }
    }

    #[test]
    fn lexical_error_does_not_fall_back_to_text_matching() {
        let input = hook_fixture("2.29.0", &format!("{ORIGINAL}\n'unterminated"));
        assert!(prepare_gui_archive(&input, r"C:\runtime.exe").is_err());
    }

    #[test]
    fn replacement_preserves_payloads_links_unpacked_and_updates_all_blocks() {
        let (tree, data) = fixture();
        let input = archive::encode(&tree, &data).unwrap();
        let source = archive::Archive::parse(&input).unwrap();
        let output = source.replace("first", b"replacement").unwrap();
        let result = archive::Archive::parse(&output).unwrap();
        assert_eq!(result.member("first").unwrap(), b"replacement");
        assert_eq!(result.member("second").unwrap(), b"xyz");
        assert_eq!(result.tree["files"]["second"]["offset"], "11");
        assert_eq!(result.tree["files"]["empty"]["offset"], "14");
        assert_eq!(result.tree["files"]["external"], tree["files"]["external"]);
        assert_eq!(result.tree["files"]["alias"], tree["files"]["alias"]);
        assert_eq!(&result.data[14..], b"TAIL");
        assert_eq!(
            result.tree["files"]["first"]["integrity"]["blocks"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        let restored = result.replace("first", b"abcde").unwrap();
        assert_eq!(archive::Archive::parse(&restored).unwrap().tree, tree);
        assert_eq!(archive::Archive::parse(&restored).unwrap().data, data);
    }

    #[test]
    fn malformed_metadata_bounds_integrity_and_unknown_producers_fail() {
        let (tree, data) = fixture();
        for mutation in [
            "overlap",
            "bounds",
            "integer",
            "hash",
            "block",
            "path",
            "link",
            "ambiguity",
            "algorithm",
            "unknown",
        ] {
            let mut bad = tree.clone();
            match mutation {
                "overlap" => bad["files"]["second"]["offset"] = json!("1"),
                "bounds" => bad["files"]["second"]["offset"] = json!("999"),
                "integer" => bad["files"]["second"]["offset"] = json!("18446744073709551616"),
                "hash" => bad["files"]["first"]["integrity"]["hash"] = json!("0".repeat(64)),
                "block" => bad["files"]["first"]["integrity"]["blocks"] = json!([]),
                "path" => {
                    let f = bad["files"].as_object_mut().unwrap();
                    let n = f.remove("first").unwrap();
                    f.insert("../first".into(), n);
                }
                "link" => bad["files"]["alias"]["link"] = json!("missing"),
                "ambiguity" => bad["files"]["external"]["offset"] = json!("0"),
                "algorithm" => bad["files"]["first"]["integrity"]["algorithm"] = json!("SHA1"),
                "unknown" => bad["files"]["first"]["otherPayload"] = json!("x"),
                _ => unreachable!(),
            }
            assert!(
                archive::Archive::parse(&archive::encode(&bad, &data).unwrap()).is_err(),
                "{mutation}"
            );
        }
        let encoded = archive::encode(&tree, &data).unwrap();
        for n in [0, 4, 15, encoded.len() - data.len() - 1] {
            assert!(archive::Archive::parse(&encoded[..n]).is_err());
        }
        assert!(archive::json_unique(br#"{"files":{},"files":{}}"#).is_err());
        assert!(archive::json_unique(br#"{"version":"2.28.2","version":"other"}"#).is_err());
        assert!(prepare_archive(&encoded).is_err());
        assert_eq!(transform(ORIGINAL.as_bytes(), HookProfile::Legacy).unwrap().0, HookStatus::Prepared);
        assert_eq!(transform(HOOK.as_bytes(), HookProfile::Legacy).unwrap().0, HookStatus::AlreadyApplied);
        assert!(transform(&[0xff], HookProfile::Legacy).is_err());
    }
}
