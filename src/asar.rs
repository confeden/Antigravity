use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Parsed asar header: the file tree plus the offset where the data section starts.
struct AsarHeader {
    tree: serde_json::Value,
    base_offset: u64,
}

fn read_header(file: &mut File) -> Option<AsarHeader> {
    let mut header_size_bytes = [0u8; 16];
    file.read_exact(&mut header_size_bytes).ok()?;

    let header_size = u32::from_le_bytes([
        header_size_bytes[4],
        header_size_bytes[5],
        header_size_bytes[6],
        header_size_bytes[7],
    ]);
    let header_string_size = u32::from_le_bytes([
        header_size_bytes[12],
        header_size_bytes[13],
        header_size_bytes[14],
        header_size_bytes[15],
    ]);

    let mut header_bytes = vec![0u8; header_string_size as usize];
    file.read_exact(&mut header_bytes).ok()?;

    let header_json = String::from_utf8(header_bytes).ok()?;
    let tree: serde_json::Value = serde_json::from_str(&header_json).ok()?;

    Some(AsarHeader {
        tree,
        base_offset: (header_size + 8) as u64,
    })
}

/// Reads a single file out of an asar archive without unpacking it.
/// `rel_path` uses forward slashes, e.g. "dist/main.js".
pub fn read_asar_entry(app_asar: &Path, rel_path: &str) -> Option<Vec<u8>> {
    let mut file = File::open(app_asar).ok()?;
    let header = read_header(&mut file)?;

    let mut node = &header.tree;
    for part in rel_path.split('/') {
        node = node.get("files")?.get(part)?;
    }

    // Directories have no payload, and unpacked entries live on disk instead.
    if node.get("files").is_some() || node.get("unpacked").and_then(|u| u.as_bool()) == Some(true) {
        return None;
    }

    let size = node.get("size").and_then(|s| s.as_u64())?;
    let offset = node
        .get("offset")
        .and_then(|o| o.as_str())
        .and_then(|o| o.parse::<u64>().ok())?;

    file.seek(SeekFrom::Start(header.base_offset + offset))
        .ok()?;
    let mut buf = vec![0u8; size as usize];
    file.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn extract_entry(
    file: &mut File,
    base_offset: u64,
    entry: &serde_json::Value,
    current_path: &Path,
) -> Result<(), std::io::Error> {
    if let Some(files) = entry.get("files") {
        if let Some(obj) = files.as_object() {
            for (name, child) in obj {
                let next_path = current_path.join(name);
                extract_entry(file, base_offset, child, &next_path)?;
            }
        }
        return Ok(());
    }

    let size = entry.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
    let offset_str = entry.get("offset").and_then(|o| o.as_str()).unwrap_or("0");
    let offset = offset_str.parse::<u64>().unwrap_or(0);
    let unpacked = entry
        .get("unpacked")
        .and_then(|u| u.as_bool())
        .unwrap_or(false);

    if let Some(parent) = current_path.parent() {
        fs::create_dir_all(parent)?;
    }

    if !unpacked {
        file.seek(SeekFrom::Start(base_offset + offset))?;
        let mut out_file = File::create(current_path)?;
        let mut remaining = size;
        let mut buffer = [0u8; 65536];
        while remaining > 0 {
            let to_read = std::cmp::min(remaining, buffer.len() as u64) as usize;
            file.read_exact(&mut buffer[..to_read])?;
            out_file.write_all(&buffer[..to_read])?;
            remaining -= to_read as u64;
        }
    }
    Ok(())
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let dest_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_all(&entry.path(), &dest_path)?;
        } else {
            fs::copy(&entry.path(), &dest_path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    /// Locates a real Antigravity Desktop install, if one is present. These
    /// tests assert against the shipping archive rather than a fixture, so they
    /// skip cleanly on machines without the app.
    fn installed_asar() -> Option<std::path::PathBuf> {
        let local = env::var("LOCALAPPDATA").ok()?;
        let p = Path::new(&local)
            .join("Programs")
            .join("Antigravity")
            .join("resources")
            .join("app.asar");
        p.exists().then_some(p)
    }

    #[test]
    fn reads_a_file_out_of_the_archive_without_unpacking() {
        let Some(asar) = installed_asar() else { return };
        let pkg = read_asar_entry(&asar, "package.json").expect("package.json in app.asar");
        let text = String::from_utf8(pkg).expect("utf-8");
        assert!(text.contains("\"name\": \"antigravity\""), "got: {}", text);

        let main = read_asar_entry(&asar, "dist/main.js").expect("dist/main.js in app.asar");
        assert!(!main.is_empty());
    }

    #[test]
    fn missing_entries_return_none() {
        let Some(asar) = installed_asar() else { return };
        assert!(read_asar_entry(&asar, "dist/does-not-exist.js").is_none());
        // A directory node carries no payload.
        assert!(read_asar_entry(&asar, "dist").is_none());
    }

    #[test]
    fn rewrite_asar_entry_updates_target_and_preserves_siblings() {
        let dir = std::env::temp_dir().join(format!("ag_asar_rw_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let asar_path = dir.join("app.asar");

        let pkg = br#"{"name":"demo"}"#;
        let main_js = b"console.log('orig');";
        let meta = serde_json::json!({
            "files": {
                "package.json": { "size": pkg.len(), "offset": "0" },
                "src": {
                    "files": {
                        "main.js": {
                            "size": main_js.len(),
                            "offset": pkg.len().to_string(),
                            "integrity": { "algorithm": "SHA256", "hash": "deadbeef", "blockSize": 4194304, "blocks": ["deadbeef"] }
                        }
                    }
                }
            }
        });
        let json_bytes = serde_json::to_vec(&meta).unwrap();
        let pad = (4 - (json_bytes.len() % 4)) % 4;
        let padded_len = json_bytes.len() + pad;
        let mut raw = Vec::new();
        raw.extend_from_slice(&4u32.to_le_bytes());
        raw.extend_from_slice(&((8 + padded_len) as u32).to_le_bytes());
        raw.extend_from_slice(&((padded_len + 4) as u32).to_le_bytes());
        raw.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
        raw.extend_from_slice(&json_bytes);
        raw.resize(raw.len() + pad, 0);
        raw.extend_from_slice(pkg);
        raw.extend_from_slice(main_js);
        fs::write(&asar_path, raw).unwrap();

        let changed = rewrite_asar_entry(&asar_path, "src/main.js", |orig| {
            let mut out = b"/* hdr */\n".to_vec();
            out.extend_from_slice(orig);
            Ok(out)
        })
        .unwrap();
        assert!(changed);
        assert_eq!(read_asar_entry(&asar_path, "package.json").unwrap(), pkg);
        assert_eq!(
            read_asar_entry(&asar_path, "src/main.js").unwrap(),
            b"/* hdr */\nconsole.log('orig');"
        );

        let unchanged = rewrite_asar_entry(&asar_path, "src/main.js", |orig| Ok(orig.to_vec())).unwrap();
        assert!(!unchanged);

        let _ = fs::remove_dir_all(&dir);
    }
}

/// Unpacks app.asar into app_dir and renames the archive to app.asar.bak.
/// Electron prefers resources/app over resources/app.asar, so a half-finished
/// extraction would leave a broken install - on any error the partial output is
/// removed and the archive is left untouched.
pub fn extract_asar(app_asar: &Path, app_dir: &Path) -> bool {
    if !app_asar.exists() || app_dir.exists() {
        return true;
    }

    let mut file = match File::open(app_asar) {
        Ok(f) => f,
        Err(_) => return false,
    };

    let header = match read_header(&mut file) {
        Some(h) => h,
        None => return false,
    };

    if extract_entry(&mut file, header.base_offset, &header.tree, app_dir).is_err() {
        let _ = fs::remove_dir_all(app_dir);
        return false;
    }

    let asar_unpacked_path = app_asar.with_extension("asar.unpacked");
    if asar_unpacked_path.exists() && asar_unpacked_path.is_dir() {
        if copy_dir_all(&asar_unpacked_path, app_dir).is_err() {
            let _ = fs::remove_dir_all(app_dir);
            return false;
        }
    }

    // Drop the file handle before renaming the archive it points at.
    drop(file);

    let bak = app_asar.with_extension("asar.bak");
    if fs::rename(app_asar, bak).is_err() {
        let _ = fs::remove_dir_all(app_dir);
        return false;
    }

    true
}

fn rebuild_asar_node(
    node: &mut serde_json::Value,
    rel_prefix: &str,
    target_rel: &str,
    payload: &[u8],
    blobs: &mut Vec<Vec<u8>>,
    cur_offset: &mut u64,
    transformed: Option<&[u8]>,
) -> Result<(), String> {
    if let Some(files) = node.get_mut("files").and_then(|v| v.as_object_mut()) {
        for (name, child) in files.iter_mut() {
            let next_rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            rebuild_asar_node(child, &next_rel, target_rel, payload, blobs, cur_offset, transformed)?;
        }
        return Ok(());
    }
    if node.get("unpacked").and_then(|u| u.as_bool()) == Some(true) {
        return Ok(());
    }
    let old_size = node
        .get("size")
        .and_then(|s| s.as_u64())
        .ok_or_else(|| format!("ASAR: missing size for {rel_prefix}"))? as usize;
    let old_offset = node
        .get("offset")
        .and_then(|o| o.as_str())
        .and_then(|o| o.parse::<usize>().ok())
        .ok_or_else(|| format!("ASAR: missing offset for {rel_prefix}"))?;
    let end = old_offset
        .checked_add(old_size)
        .filter(|&e| e <= payload.len())
        .ok_or_else(|| format!("ASAR: out-of-bounds entry {rel_prefix}"))?;

    let chunk = if rel_prefix == target_rel {
        if let Some(new_bytes) = transformed {
            if let Some(obj) = node.as_object_mut() {
                obj.remove("integrity");
            }
            new_bytes.to_vec()
        } else {
            payload[old_offset..end].to_vec()
        }
    } else {
        payload[old_offset..end].to_vec()
    };

    let obj = node
        .as_object_mut()
        .ok_or_else(|| format!("ASAR: invalid node for {rel_prefix}"))?;
    obj.insert("offset".into(), serde_json::Value::String(cur_offset.to_string()));
    obj.insert("size".into(), serde_json::Value::Number((chunk.len() as u64).into()));
    *cur_offset += chunk.len() as u64;
    blobs.push(chunk);
    Ok(())
}

/// Rewrites a single packed file inside `app_asar` atomically.
/// Returns `Ok(true)` if the file changed, `Ok(false)` if `transform` returned identical bytes.
pub fn rewrite_asar_entry(
    app_asar: &Path,
    rel_path: &str,
    transform: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<bool, String> {
    let original = read_asar_entry(app_asar, rel_path)
        .ok_or_else(|| format!("ASAR: entry not found: {rel_path}"))?;
    let updated = transform(&original)?;
    if updated == original {
        return Ok(false);
    }

    let mut file = File::open(app_asar).map_err(|e| format!("{}: {e}", app_asar.display()))?;
    let mut header = read_header(&mut file)
        .ok_or_else(|| format!("ASAR: invalid header in {}", app_asar.display()))?;
    file.seek(SeekFrom::Start(header.base_offset))
        .map_err(|e| e.to_string())?;
    let mut payload = Vec::new();
    file.read_to_end(&mut payload).map_err(|e| e.to_string())?;
    drop(file);

    let mut blobs = Vec::new();
    let mut cur_offset = 0u64;
    rebuild_asar_node(
        &mut header.tree,
        "",
        rel_path,
        &payload,
        &mut blobs,
        &mut cur_offset,
        Some(&updated),
    )?;

    let json_bytes = serde_json::to_vec(&header.tree).map_err(|e| e.to_string())?;
    let pad = (4 - (json_bytes.len() % 4)) % 4;
    let padded_len = json_bytes.len() + pad;
    let new_hdr_size = (8 + padded_len) as u32;
    let str_field_size = (padded_len + 4) as u32;
    let new_str_size = json_bytes.len() as u32;

    let mut out = Vec::with_capacity(16 + padded_len + cur_offset as usize);
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&new_hdr_size.to_le_bytes());
    out.extend_from_slice(&str_field_size.to_le_bytes());
    out.extend_from_slice(&new_str_size.to_le_bytes());
    out.extend_from_slice(&json_bytes);
    out.resize(out.len() + pad, 0);
    for blob in blobs {
        out.extend_from_slice(&blob);
    }

    let tmp = app_asar.with_extension("asar.tmp");
    fs::write(&tmp, &out).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, app_asar).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{}: {e}", app_asar.display())
    })?;
    Ok(true)
}
