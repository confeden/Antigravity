//! User-scoped registration for an unpacked Chrome extension. Chrome itself
//! is the only program that enables the extension in a browser profile.
use super::{HOST_NAME, ORIGIN};
use crate::paid_linux_entries::{atomic_entry, read_user_entry};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

const FILES: &[(&str, &str)] = &[
    (
        "manifest.json",
        include_str!("../linux/gemini-tab/manifest.json"),
    ),
    ("worker.js", include_str!("../linux/gemini-tab/worker.js")),
    ("open.html", include_str!("../linux/gemini-tab/open.html")),
    ("open.js", include_str!("../linux/gemini-tab/open.js")),
];
const RECEIPT: &str = ".ai-unlocker-files-v1";
const FOREIGN: &str = "Файлы расширения изменены или принадлежат другой программе. Проверьте каталог Gemini для Chrome.";

pub(super) struct Files {
    pub dir: PathBuf,
    pub manifest: PathBuf,
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn owned_directory(path: &Path) -> io::Result<bool> {
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o022 == 0 {
        Ok(true)
    } else {
        Err(io::Error::other(FOREIGN))
    }
}

fn read(path: &Path) -> io::Result<Option<String>> {
    match read_user_entry(path)? {
        Some((text, mode)) if mode & 0o022 == 0 => Ok(Some(text)),
        Some(_) => Err(io::Error::other(FOREIGN)),
        None => Ok(None),
    }
}

fn host_manifest(exe: &Path) -> io::Result<Value> {
    let path = exe
        .to_str()
        .filter(|_| exe.is_absolute())
        .ok_or_else(|| io::Error::other("Нужен полный путь к AI Unlocker в UTF-8."))?;
    Ok(json!({
        "name": HOST_NAME,
        "type": "stdio",
        "description": "Gemini tab for AI Unlocker on Linux",
        "path": path,
        "allowed_origins": [ORIGIN]
    }))
}

fn digest(contents: &str) -> String {
    hex::encode(Sha256::digest(contents.as_bytes()))
}

impl Files {
    pub fn locate() -> io::Result<Self> {
        let home = env_path("HOME")
            .filter(|h| h.is_absolute())
            .ok_or_else(|| io::Error::other("HOME не задан."))?;
        let data = env_path("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share"));
        let chrome = env_path("CHROME_USER_DATA_DIR").unwrap_or_else(|| {
            env_path("CHROME_CONFIG_HOME")
                .or_else(|| env_path("XDG_CONFIG_HOME"))
                .unwrap_or_else(|| home.join(".config"))
                .join("google-chrome")
        });
        if !chrome.is_absolute() || !data.is_absolute() {
            return Err(io::Error::other(
                "Нужен полный путь к профилю Chrome и данным пользователя.",
            ));
        }
        Ok(Self {
            dir: data.join("ai-unlocker-gemini-tab"),
            manifest: chrome
                .join("NativeMessagingHosts")
                .join(format!("{HOST_NAME}.json")),
        })
    }

    // Validate all objects before the first write or removal. Keep a receipt
    // of installed hashes so a later build can update its own older assets.
    fn validate(&self) -> io::Result<()> {
        let hosts = self.manifest.parent().unwrap();
        owned_directory(hosts.parent().unwrap())?;
        if owned_directory(hosts)? {
            if let Some(text) = read(&self.manifest)? {
                let v: Value =
                    serde_json::from_str(&text).map_err(|_| io::Error::other(FOREIGN))?;
                let path = v["path"]
                    .as_str()
                    .ok_or_else(|| io::Error::other(FOREIGN))?;
                if v != host_manifest(Path::new(path))? {
                    return Err(io::Error::other(FOREIGN));
                }
            }
        }
        if !owned_directory(&self.dir)? {
            return Ok(());
        }
        let receipt = read(&self.dir.join(RECEIPT))?;
        let hashes: BTreeMap<String, String> = match receipt {
            Some(data) => serde_json::from_str(&data).map_err(|_| io::Error::other(FOREIGN))?,
            None if fs::read_dir(&self.dir)?.next().is_none() => return Ok(()),
            None => return Err(io::Error::other(FOREIGN)),
        };
        if !hashes.contains_key("manifest.json")
            || hashes
                .values()
                .any(|h| h.len() != 64 || !h.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(io::Error::other(FOREIGN));
        }
        for &(name, new) in FILES {
            if let Some(text) = read(&self.dir.join(name))? {
                if text != new && hashes.get(name) != Some(&digest(&text)) {
                    return Err(io::Error::other(FOREIGN));
                }
            }
        }
        Ok(())
    }

    pub fn install(&self, exe: &Path) -> io::Result<()> {
        let manifest = host_manifest(exe)?.to_string();
        self.validate()?;
        for dir in [self.dir.as_path(), self.manifest.parent().unwrap()] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            owned_directory(dir)?;
        }
        let hashes: BTreeMap<_, _> = FILES
            .iter()
            .map(|(name, data)| (*name, digest(data)))
            .collect();
        let receipt = self.dir.join(RECEIPT);
        // Keep an incomplete first install repairable. Publish the Chrome
        // registration only once every worker and UI file is in place.
        if !receipt.try_exists()? {
            atomic_entry(&receipt, &serde_json::to_string(&hashes)?, 0o600)?;
        }
        for &(name, data) in FILES {
            atomic_entry(&self.dir.join(name), data, 0o600)?;
        }
        atomic_entry(&receipt, &serde_json::to_string(&hashes)?, 0o600)?;
        atomic_entry(&self.manifest, &manifest, 0o600)
    }

    pub fn remove(&self) -> io::Result<()> {
        // A previous removal can leave a user-owned directory behind.
        if !self.manifest.try_exists()? && !self.dir.join(RECEIPT).try_exists()? {
            return Ok(());
        }
        self.validate()?;
        if self.manifest.try_exists()? {
            fs::remove_file(&self.manifest)?;
        }
        if self.dir.try_exists()? {
            for name in FILES.iter().map(|(name, _)| *name).chain([RECEIPT]) {
                let file = self.dir.join(name);
                if file.try_exists()? {
                    fs::remove_file(file)?;
                }
            }
            // Never recurse into an extension directory or delete user files.
            if fs::read_dir(&self.dir)?.next().is_none() {
                fs::remove_dir(&self.dir)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gemini_linux::tests::Scratch;
    use std::os::unix::fs::symlink;

    fn fixture(root: &Scratch) -> Files {
        Files {
            dir: root.0.join("extension"),
            manifest: root
                .0
                .join("chrome/NativeMessagingHosts")
                .join(format!("{HOST_NAME}.json")),
        }
    }

    #[test]
    fn registration_is_user_owned_repeatable_and_reversible() {
        let root = Scratch::new();
        let files = fixture(&root);
        let exe = root.0.join("version with spaces/ag_unlocker");
        files.install(&exe).unwrap();
        files.install(&exe).unwrap();
        let v: Value = serde_json::from_slice(&fs::read(&files.manifest).unwrap()).unwrap();
        assert_eq!(v["allowed_origins"], json!([ORIGIN]));
        assert_eq!(v["type"], "stdio");
        assert_eq!(v["path"], json!(exe));
        assert_eq!(fs::metadata(&files.dir).unwrap().mode() & 0o777, 0o700);
        for &(name, content) in FILES {
            let path = files.dir.join(name);
            assert_eq!(fs::read_to_string(&path).unwrap(), content);
            assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
        }
        let extra = files.dir.join("unrelated");
        fs::write(&extra, "keep").unwrap();
        files.remove().unwrap();
        files.remove().unwrap();
        assert_eq!(fs::read_to_string(extra).unwrap(), "keep");
        assert!(!files.manifest.exists());
        assert!(!files.dir.join("worker.js").exists());
    }

    #[test]
    fn neither_install_nor_removal_overwrites_foreign_files_or_links() {
        let root = Scratch::new();
        let files = fixture(&root);
        let exe = root.0.join("ag_unlocker");
        files.install(&exe).unwrap();
        let manifest = fs::read(&files.manifest).unwrap();
        let worker = files.dir.join("worker.js");
        fs::write(&worker, "foreign").unwrap();
        assert!(files.install(&exe).is_err());
        assert!(files.remove().is_err());
        assert_eq!(fs::read(&files.manifest).unwrap(), manifest);
        assert_eq!(fs::read_to_string(&worker).unwrap(), "foreign");
        fs::remove_file(&worker).unwrap();
        symlink(&files.manifest, &worker).unwrap();
        assert!(files.install(&exe).is_err());
        assert!(files.remove().is_err());
        assert_eq!(fs::read(&files.manifest).unwrap(), manifest);
        fs::remove_file(&worker).unwrap();
        fs::write(&files.manifest, r#"{"name":"another.app"}"#).unwrap();
        assert!(files.install(&exe).is_err());
        assert!(files.remove().is_err());
        assert!(!worker.exists());
        assert_eq!(
            fs::read_to_string(&files.manifest).unwrap(),
            r#"{"name":"another.app"}"#
        );
    }
}
