//! Core cache-only Authenticode receiving for pinned installed files.
use super::*;

#[path = "signature_core.rs"]
mod signature_core;
pub(crate) use signature_core::SignatureIdentity;

pub(crate) fn verify_signature(executable: &CheckedPath) -> Result<SignatureIdentity> {
    let path = NativeFsPath::from_path(executable.as_path())?;
    signature_core::verify_file(path.as_ptr(), &executable.file)
}
