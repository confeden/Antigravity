//! Self-clearing debug log for portable builds.
//!
//! When running from a portable executable (`*portable*.exe`), writes a fresh
//! `temp/portable_debug.log` next to the `.exe` on each startup so diagnostics
//! are in one predictable place without growing across restarts.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();

pub fn is_portable_exe_path(exe: &Path) -> bool {
    exe.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().contains("portable"))
}

pub fn init() {
    if cfg!(test) {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    if !is_portable_exe_path(&exe) {
        return;
    }
    let Some(dir) = exe.parent() else {
        return;
    };
    let temp_dir = dir.join("temp");
    if fs::create_dir_all(&temp_dir).is_err() {
        return;
    }
    let path = temp_dir.join("portable_debug.log");
    let header = format!(
        "=== AI Unlocker portable debug log v{} pid={} exe={} ===\n",
        crate::update::current_version(),
        std::process::id(),
        exe.display()
    );
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
    {
        let _ = file.write_all(header.as_bytes());
        let _ = LOG_PATH.set(path);
    }
}

pub fn write(tag: &str, msg: &str) {
    if cfg!(test) {
        return;
    }
    let Some(path) = LOG_PATH.get() else {
        return;
    };
    let at = crate::utils::local_clock().map_or_else(String::new, |c| c.hms());
    let line = format!("[{at}] [{tag}] {msg}\n");
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = file.write_all(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::is_portable_exe_path;
    use std::path::Path;

    #[test]
    fn portable_exe_detection_matches_only_portable_names() {
        assert!(is_portable_exe_path(Path::new(
            r"D:\Documents\Coding\Unlocker\release\AG_2.37.0.4_portable.exe"
        )));
        assert!(is_portable_exe_path(Path::new(
            r"C:\Temp\AI_Unlocker_PORTABLE.exe"
        )));
        assert!(!is_portable_exe_path(Path::new(
            r"C:\Program Files\AI Unlocker\ag_unlocker.exe"
        )));
    }
}
