use super::child_environment::valid_launcher;

pub(super) const OPTION: &str = "--receipt-v1";
pub(super) const VERSION: &[u8] = b"ag-wsl-install-v1";

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy)]
enum Origin {
    Published,
    Reused,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct NativeIdentity {
    device: u64,
    inode: u64,
}

/// A successful observation from the installer. The origin conveys no authority.
pub(super) struct InstallerReceipt<'a> {
    launcher: &'a str,
    origin: Origin,
    directory: NativeIdentity,
    file: NativeIdentity,
}

impl<'a> InstallerReceipt<'a> {
    pub(super) fn decode(raw: &'a [u8], expected_launcher: &str) -> Result<Self> {
        let record = raw
            .strip_suffix(b"\0")
            .ok_or("helper installation receipt is incomplete")?;
        let mut fields = record.split(|byte| *byte == 0);
        let [Some(version), Some(origin), Some(launcher), Some(dir_dev), Some(dir_ino), Some(file_dev), Some(file_ino)] =
            std::array::from_fn(|_| fields.next())
        else {
            return Err("helper installation receipt has missing fields");
        };
        if fields.next().is_some() || version != VERSION {
            return Err("helper installation receipt schema is invalid");
        }

        let origin = match origin {
            b"published" => Origin::Published,
            b"reused" => Origin::Reused,
            _ => return Err("helper installation receipt origin is invalid"),
        };
        let launcher = std::str::from_utf8(launcher)
            .map_err(|_| "helper installation receipt path encoding is invalid")?;
        if !valid_launcher(launcher) || launcher != expected_launcher {
            return Err("helper installation receipt path differs from the expected helper");
        }

        Ok(Self {
            launcher,
            origin,
            directory: NativeIdentity::from_fields(dir_dev, dir_ino)?,
            file: NativeIdentity::from_fields(file_dev, file_ino)?,
        })
    }

    pub(super) fn launcher(&self) -> &'a str {
        self.launcher
    }

    pub(super) fn confirm_identities(&self, directory: &str, file: &str) -> Result<()> {
        let directory = NativeIdentity::from_stat(directory)?;
        let file = NativeIdentity::from_stat(file)?;
        if directory != self.directory || file != self.file {
            return Err(match self.origin {
                Origin::Published => "published helper identity differs from installer receipt",
                Origin::Reused => "reused helper identity differs from installer receipt",
            });
        }
        Ok(())
    }
}

impl NativeIdentity {
    fn from_fields(device: &[u8], inode: &[u8]) -> Result<Self> {
        Ok(Self {
            device: parse_decimal(device)?,
            inode: parse_decimal(inode)?,
        })
    }

    pub(super) fn from_stat(value: &str) -> Result<Self> {
        let (device, inode) = value
            .split_once(':')
            .ok_or("helper native identity field is invalid")?;
        Self::from_fields(device.as_bytes(), inode.as_bytes())
    }
}

fn parse_decimal(value: &[u8]) -> Result<u64> {
    const INVALID: &str = "helper native identity integer is invalid";
    if value.is_empty()
        || (value.len() > 1 && value[0] == b'0')
        || !value.iter().all(u8::is_ascii_digit)
    {
        return Err(INVALID);
    }
    std::str::from_utf8(value)
        .map_err(|_| INVALID)?
        .parse()
        .map_err(|_| INVALID)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_PATH: &str = "/home/example/.local/share/ag-unlocker/wsl/digest/ag_wsl_launch";

    fn record(origin: &[u8], path: &[u8], dev: &[u8], inode: &[u8]) -> Vec<u8> {
        [VERSION, origin, path, dev, inode, b"7", b"8", b""].join(&0)
    }

    #[test]
    fn installer_receipt_binds_path_and_both_native_identities() {
        for origin in [&b"published"[..], &b"reused"[..]] {
            let raw = record(origin, EXPECTED_PATH.as_bytes(), b"0", b"18446744073709551615");
            let receipt = InstallerReceipt::decode(&raw, EXPECTED_PATH).unwrap();
            assert_eq!(receipt.launcher(), EXPECTED_PATH);
            receipt.confirm_identities("0:18446744073709551615", "7:8").unwrap();
            assert!(receipt.confirm_identities("0:8", "7:8").is_err());
            assert!(receipt.confirm_identities("0:18446744073709551615", "7:9").is_err());
            assert!(receipt.confirm_identities("0:18446744073709551615", "7:8:9").is_err());
            assert!(InstallerReceipt::decode(&raw, "/other/absolute").is_err());
        }
    }

    #[test]
    fn malformed_installer_receipts_are_rejected_in_full() {
        let raw = record(b"published", EXPECTED_PATH.as_bytes(), b"1", b"2");
        for cut in 0..raw.len() {
            assert!(InstallerReceipt::decode(&raw[..cut], EXPECTED_PATH).is_err());
        }
        let mut invalid_version = raw.clone();
        invalid_version[VERSION.len() - 1] = b'2';
        assert!(InstallerReceipt::decode(&invalid_version, EXPECTED_PATH).is_err());
        let mut extra_field = raw.clone();
        extra_field.extend(b"ignored\0");
        assert!(InstallerReceipt::decode(&extra_field, EXPECTED_PATH).is_err());
        let unknown = record(b"created", EXPECTED_PATH.as_bytes(), b"1", b"2");
        assert!(InstallerReceipt::decode(&unknown, EXPECTED_PATH).is_err());
        for path in ["relative", "/fixture/../helper", "/fixture//helper", "/fixture/line\nbreak"] {
            let raw = record(b"published", path.as_bytes(), b"1", b"2");
            assert!(InstallerReceipt::decode(&raw, path).is_err());
        }
        let invalid_utf8 = record(b"published", b"/fixture/\xff", b"1", b"2");
        assert!(InstallerReceipt::decode(&invalid_utf8, EXPECTED_PATH).is_err());
        for value in ["", "01", "+1", "-1", " 1", "18446744073709551616"] {
            let raw = record(b"published", EXPECTED_PATH.as_bytes(), value.as_bytes(), b"2");
            assert!(InstallerReceipt::decode(&raw, EXPECTED_PATH).is_err());
        }
    }
}
