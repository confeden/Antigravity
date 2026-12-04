//! Existing package siblings received against immutable build/source inputs.
use super::*;
const INSTALLER: &[u8] = include_bytes!("../../../wsl/install-helper.sh");

pub(crate) struct PackageAssets {
    helper: CheckedPath,
    manifest: CheckedPath,
    installer: CheckedPath,
    expected_helper: String,
}
impl PackageAssets {
    pub(crate) fn receive(host: &CheckedPath, expected_helper: Option<&str>) -> Result<Self> {
        let expected = expected_helper.filter(|value| value.len() == 64
            && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            .ok_or("PackageIncomplete: this host has no received Linux helper build input")?;
        host.recheck()?;
        let parent = host.path.parent().ok_or("PackageIncomplete: host package parent absent")?;
        let helper = CheckedPath::open(&parent.join("ag_wsl_launch"), PathKind::File, PathPurpose::Source)
            .map_err(|e| format!("PackageIncomplete: Linux helper absent/unreceived: {e}"))?;
        let manifest = CheckedPath::open(&parent.join("helper.sha256"), PathKind::File, PathPurpose::Source)
            .map_err(|e| format!("PackageIncomplete: Linux helper manifest absent/unreceived: {e}"))?;
        let installer = CheckedPath::open(&parent.join("install-helper.sh"), PathKind::File, PathPurpose::Source)
            .map_err(|e| format!("PackageIncomplete: Linux helper installer absent/unreceived: {e}"))?;
        let result = Self { helper, manifest, installer, expected_helper: expected.to_owned() };
        result.recheck()?;
        Ok(result)
    }
    pub(crate) fn recheck(&self) -> Result<()> {
        for value in [&self.helper, &self.manifest, &self.installer] { value.recheck()?; }
        let manifest = self.manifest.read_snapshot()?;
        let manifest = std::str::from_utf8(&manifest).map_err(|_| "PackageIncomplete: helper manifest encoding")?;
        if manifest.trim() != self.expected_helper || hash(&self.helper.read_snapshot()?) != self.expected_helper
            || self.installer.read_snapshot()? != INSTALLER {
            return Err("PackageIncomplete: helper or source-owned installer binding differs".into());
        }
        Ok(())
    }
    pub(crate) fn helper_path(&self) -> &Path { &self.helper.path }
    pub(crate) fn installer_path(&self) -> &Path { &self.installer.path }
    pub(crate) fn helper_digest(&self) -> &str { &self.expected_helper }
    pub(super) fn deploy(&self, directory: &Path) -> Result<()> {
        self.recheck()?;
        let destination = CheckedPath::open(directory, PathKind::Directory, PathPurpose::Review)?;
        private(&destination.file)?;
        let mut written = Vec::new();
        for (name, source) in [("ag_wsl_launch", &self.helper), ("helper.sha256", &self.manifest),
            ("install-helper.sh", &self.installer)] {
            let bytes = source.read_snapshot()?;
            write_private(&destination.as_path().join(name), &bytes)?;
            written.push((name, bytes));
        }
        // The writer verifies each file as it is created. Receive the complete
        // published set together, with every member protected by a read handle.
        let mut received = written.iter().map(|(name, _)| {
            let path = destination.as_path().join(*name);
            CheckedPath::open(&path, PathKind::File, PathPurpose::Review)
                .map_err(|error| format!("PackageIncomplete: deployed {name}: {error}"))
        }).collect::<Result<Vec<_>>>()?;
        for ((name, bytes), file) in written.iter().zip(&mut received) {
            let verify = (|| -> Result<()> {
                private(&file.file)?;
                if file.read()?.as_slice() != bytes.as_slice() {
                    return Err("destination does not match the written snapshot".into());
                }
                file.recheck()
            })();
            verify.map_err(|error| format!("PackageIncomplete: deployed {name}: {error}"))?;
        }
        self.recheck()?;
        private(&destination.file)?;
        destination.recheck()
    }
}
