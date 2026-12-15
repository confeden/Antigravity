use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

// Pinning the proxy addresses into the hosts file.
//
// This is the fallback for the case NRPT cannot serve: with a VPN up, Windows
// sends the NRPT query through the tunnel no matter what the routing table says
// (see `split_route`), so the resolver answers with genuine Google addresses and
// the region gate fires again. `dns_client` gets the substituted address over
// the ISP link instead, and writing it here takes the DNS layer out of the loop
// entirely - both the Go language server and the Electron shell read this file.
//
// Only written while a tunnel is up. Without one the NRPT rules do the same job
// and stay correct as the proxy rotates addresses, which a static file does not.

const BEGIN: &str = "# AG_UNLOCKER_HOSTS_BEGIN";
const END: &str = "# AG_UNLOCKER_HOSTS_END";

pub fn hosts_path() -> PathBuf {
    let root = env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    PathBuf::from(root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

fn render_block(entries: &[(String, Ipv4Addr)]) -> String {
    // The markers carry the canaries: unlike the binary, this file is readable
    // on a victim machine without access to the tool that wrote it.
    let mut out = format!(
        "{} {} {}\r\n",
        BEGIN,
        crate::canary::STATIC_CANARY,
        crate::canary::RELEASE_TOKEN
    );
    for (host, ip) in entries {
        out.push_str(&format!("{} {}\r\n", ip, host));
    }
    out.push_str(END);
    out.push_str("\r\n");
    out
}

/// Swaps our block for `block`, or drops it when `block` is `None`. Everything
/// outside the markers is preserved byte for byte - this file belongs to the
/// system and other tools write to it too, including non-UTF-8 encodings.
fn replace_block_bytes(existing: &[u8], block: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(existing.len() + block.map_or(0, |b| b.len() + 2));
    let mut inside = false;
    for line in existing.split_inclusive(|&b| b == b'\n') {
        let start = line
            .iter()
            .position(|b| !matches!(b, b' ' | b'\t'))
            .unwrap_or(line.len());
        let trimmed = &line[start..];
        if trimmed.starts_with(BEGIN.as_bytes()) {
            inside = true;
            continue;
        }
        if inside {
            if trimmed.starts_with(END.as_bytes()) {
                inside = false;
            }
            continue;
        }
        out.extend_from_slice(line);
    }

    if let Some(block) = block {
        if !out.is_empty() && !out.ends_with(b"\n") {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(block);
    }
    out
}

#[cfg(test)]
fn replace_block(existing: &str, block: Option<&str>) -> String {
    let bytes = replace_block_bytes(existing.as_bytes(), block.map(str::as_bytes));
    String::from_utf8(bytes).expect("replace_block preserves UTF-8 when given UTF-8 inputs")
}

fn update_utf16_with_bom(
    raw: &[u8],
    bom: [u8; 2],
    from_bytes: fn([u8; 2]) -> u16,
    to_bytes: fn(u16) -> [u8; 2],
    block: Option<&str>,
) -> Result<Vec<u8>, String> {
    let payload = &raw[2..];
    if payload.len() % 2 != 0 {
        return Err("hosts: неподдерживаемая кодировка файла (UTF-16)".to_string());
    }
    let units: Vec<u16> = payload
        .chunks_exact(2)
        .map(|c| from_bytes([c[0], c[1]]))
        .collect();
    let text = String::from_utf16(&units)
        .map_err(|_| "hosts: неподдерживаемая кодировка файла (UTF-16)".to_string())?;
    let updated_bytes = replace_block_bytes(text.as_bytes(), block.map(str::as_bytes));
    let updated = String::from_utf8(updated_bytes)
        .map_err(|_| "hosts: внутренняя ошибка кодировки UTF-8".to_string())?;
    if updated == text {
        return Ok(raw.to_vec());
    }
    let mut out = Vec::with_capacity(2 + updated.len() * 2);
    out.extend_from_slice(&bom);
    for unit in updated.encode_utf16() {
        out.extend_from_slice(&to_bytes(unit));
    }
    Ok(out)
}

fn update_hosts_bytes(raw: &[u8], block: Option<&str>) -> Result<Vec<u8>, String> {
    if raw.starts_with(&[0xFF, 0xFE]) {
        return update_utf16_with_bom(
            raw,
            [0xFF, 0xFE],
            u16::from_le_bytes,
            u16::to_le_bytes,
            block,
        );
    }
    if raw.starts_with(&[0xFE, 0xFF]) {
        return update_utf16_with_bom(
            raw,
            [0xFE, 0xFF],
            u16::from_be_bytes,
            u16::to_be_bytes,
            block,
        );
    }
    if raw.contains(&0) {
        return Err("hosts: файл содержит нулевые байты, изменение отменено".to_string());
    }
    Ok(replace_block_bytes(raw, block.map(str::as_bytes)))
}

fn rewrite_at(path: &Path, block: Option<&str>) -> Result<(), String> {
    let existing = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err("hosts: требуются права администратора".to_string());
        }
        Err(e) => return Err(format!("hosts: не удалось прочитать файл ({})", e)),
    };
    let updated = update_hosts_bytes(&existing, block)?;
    if updated == existing {
        return Ok(());
    }
    fs::write(path, updated).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            "hosts: требуются права администратора".to_string()
        } else {
            format!("hosts: {}", e)
        }
    })
}

fn rewrite(block: Option<&str>) -> Result<(), String> {
    rewrite_at(&hosts_path(), block)
}

pub fn write_entries(entries: &[(String, Ipv4Addr)]) -> Result<(), String> {
    if entries.is_empty() {
        return remove_entries();
    }
    rewrite(Some(&render_block(entries)))
}

pub fn remove_entries() -> Result<(), String> {
    rewrite(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries() -> Vec<(String, Ipv4Addr)> {
        vec![(
            "cloudcode-pa.googleapis.com".to_string(),
            Ipv4Addr::new(198, 51, 100, 204),
        )]
    }

    #[test]
    fn foreign_lines_survive_untouched() {
        let original = "127.0.0.1 localhost\r\n# a comment\r\n10.0.0.1 intranet\r\n";
        let written = replace_block(original, Some(&render_block(&entries())));
        assert!(written.starts_with(original));
        assert!(written.contains("198.51.100.204 cloudcode-pa.googleapis.com"));
        assert_eq!(replace_block(&written, None), original);
    }

    #[test]
    fn rewriting_replaces_instead_of_appending() {
        let base = "127.0.0.1 localhost\r\n";
        let once = replace_block(base, Some(&render_block(&entries())));
        let twice = replace_block(&once, Some(&render_block(&entries())));
        assert_eq!(once, twice);
        assert_eq!(twice.matches(BEGIN).count(), 1);
    }

    #[test]
    fn a_file_without_a_trailing_newline_still_gets_a_clean_block() {
        let written = replace_block("127.0.0.1 localhost", Some(&render_block(&entries())));
        assert!(written.contains("localhost\r\n# AG_UNLOCKER_HOSTS_BEGIN"));
    }

    #[test]
    fn an_empty_file_gains_only_the_block() {
        let written = replace_block("", Some(&render_block(&entries())));
        assert!(written.starts_with(BEGIN));
        assert_eq!(replace_block(&written, None), "");
    }

    #[test]
    fn an_unterminated_block_does_not_eat_the_rest_of_the_file() {
        // Truncated write or hand edit: everything after the opening marker is
        // ours to drop, but the file must stay valid.
        let broken = format!("127.0.0.1 localhost\r\n{} x\r\n1.2.3.4 stray\r\n", BEGIN);
        assert_eq!(replace_block(&broken, None), "127.0.0.1 localhost\r\n");
    }

    #[test]
    fn the_block_carries_the_release_canary() {
        let block = render_block(&entries());
        assert!(block.contains(crate::canary::RELEASE_TOKEN));
        assert!(block.trim_end().ends_with(END));
    }

    fn temp_hosts_path(name: &str) -> PathBuf {
        env::temp_dir().join(format!(
            "ag_unlocker_hosts_test_{}_{}.txt",
            std::process::id(),
            name
        ))
    }

    #[test]
    fn cp1251_comments_survive_write_and_remove() {
        let path = temp_hosts_path("cp1251");
        let _ = fs::remove_file(&path);
        // "# комментарий\r\n127.0.0.1 localhost\r\n" in Windows-1251 (invalid UTF-8).
        let original: Vec<u8> = [
            b"# ".as_slice(),
            &[0xEA, 0xEE, 0xEC, 0xEC, 0xE5, 0xED, 0xF2, 0xE0, 0xF0, 0xE8, 0xE9],
            b"\r\n127.0.0.1 localhost\r\n".as_slice(),
        ]
        .concat();
        fs::write(&path, &original).unwrap();

        let block = render_block(&entries());
        rewrite_at(&path, Some(&block)).unwrap();
        let after_write = fs::read(&path).unwrap();
        assert!(after_write.starts_with(&original));
        assert!(after_write
            .windows(b"198.51.100.204 cloudcode-pa.googleapis.com".len())
            .any(|w| w == b"198.51.100.204 cloudcode-pa.googleapis.com"));

        rewrite_at(&path, None).unwrap();
        let after_remove = fs::read(&path).unwrap();
        assert_eq!(after_remove, original);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn utf16_le_with_bom_survives_write_and_remove() {
        let path = temp_hosts_path("utf16le");
        let _ = fs::remove_file(&path);
        let original_text = "# комментарий\r\n127.0.0.1 localhost\r\n";
        let mut original = vec![0xFF, 0xFE];
        for unit in original_text.encode_utf16() {
            original.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(&path, &original).unwrap();

        let block = render_block(&entries());
        rewrite_at(&path, Some(&block)).unwrap();
        let after_write = fs::read(&path).unwrap();
        assert!(after_write.starts_with(&original));

        rewrite_at(&path, None).unwrap();
        let after_remove = fs::read(&path).unwrap();
        assert_eq!(after_remove, original);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn nul_bytes_without_bom_refused_without_modifying_file() {
        let path = temp_hosts_path("nul");
        let _ = fs::remove_file(&path);
        let original = b"1\x002\x007\x00.\x000\x00.\x000\x00.\x001\x00";
        fs::write(&path, original).unwrap();

        let block = render_block(&entries());
        let err = rewrite_at(&path, Some(&block)).unwrap_err();
        assert!(err.contains("нулевые байты"));
        assert_eq!(fs::read(&path).unwrap(), original);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn remove_on_missing_file_does_not_create_it() {
        let path = temp_hosts_path("missing");
        let _ = fs::remove_file(&path);
        rewrite_at(&path, None).unwrap();
        assert!(!path.exists());
    }
}
