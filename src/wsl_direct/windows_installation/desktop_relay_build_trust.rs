//! Protected, held build-tool inputs. The Windows build may trust installed
//! machine tooling, never an ambient DLL or mutable developer override.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::os::windows::{ffi::OsStrExt, fs::{MetadataExt, OpenOptionsExt}, io::AsRawHandle};
use std::path::{Path, PathBuf};

#[path = "signature_core.rs"]
mod signature;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn GetSecurityInfo(handle: *mut c_void, kind: i32, info: u32, owner: *mut *mut c_void,
        group: *mut *mut c_void, dacl: *mut *mut c_void, sacl: *mut *mut c_void, sd: *mut *mut c_void) -> u32;
    fn GetAce(acl: *mut c_void, index: u32, ace: *mut *mut c_void) -> i32;
    fn IsWellKnownSid(sid: *const c_void, kind: i32) -> i32;
    fn EqualSid(a: *const c_void, b: *const c_void) -> i32;
    fn GetSecurityDescriptorLength(sd: *mut c_void) -> u32;
    fn LookupAccountNameW(system: *const u16, name: *const u16, sid: *mut c_void,
        sid_size: *mut u32, domain: *mut u16, domain_size: *mut u32, use_kind: *mut i32) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(pointer: *mut c_void) -> *mut c_void;
    fn GetFileInformationByHandleEx(file: *mut c_void, kind: i32, value: *mut c_void, len: u32) -> i32;
}

struct Descriptor(*mut c_void);
impl Drop for Descriptor {
    fn drop(&mut self) { if !self.0.is_null() { unsafe { LocalFree(self.0); } } }
}

fn unavailable(message: &str) -> String { format!("{message}: {}", std::io::Error::last_os_error()) }

pub(super) fn trusted_installer() -> Result<Vec<u8>, String> {
    let name: Vec<u16> = "NT SERVICE\\TrustedInstaller".encode_utf16().chain(Some(0)).collect();
    let (mut sid_size, mut domain_size, mut use_kind) = (0, 0, 0);
    unsafe { LookupAccountNameW(std::ptr::null(), name.as_ptr(), std::ptr::null_mut(), &mut sid_size,
        std::ptr::null_mut(), &mut domain_size, &mut use_kind); }
    if sid_size == 0 { return Err(unavailable("Windows servicing principal unavailable")); }
    let mut sid = vec![0u8; sid_size as usize];
    let mut domain = vec![0u16; domain_size as usize];
    if unsafe { LookupAccountNameW(std::ptr::null(), name.as_ptr(), sid.as_mut_ptr().cast(), &mut sid_size,
        domain.as_mut_ptr(), &mut domain_size, &mut use_kind) } == 0 {
        return Err(unavailable("Windows servicing principal receiving failed"));
    }
    Ok(sid)
}

fn trusted(principal: *const c_void, installer: &[u8]) -> bool {
    !principal.is_null() && unsafe {
        IsWellKnownSid(principal, 22) != 0 || IsWellKnownSid(principal, 26) != 0
            || EqualSid(principal, installer.as_ptr().cast()) != 0
    }
}

fn acl(file: &File, installer: &[u8], allow_vacant_siblings: bool) -> Result<Vec<u8>, String> {
    let (mut owner, mut dacl, mut descriptor) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
    let status = unsafe { GetSecurityInfo(file.as_raw_handle(), 1, 1 | 4, &mut owner,
        std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut descriptor) };
    let access = Descriptor(descriptor);
    if status != 0 || descriptor.is_null() { return Err(format!("build input security receiving failed: {status}")); }
    if !trusted(owner, installer) || dacl.is_null() { return Err("build input has an untrusted owner or missing DACL".into()); }
    // For an ancestor, siblings may be created; replacing the selected child or
    // rewriting the ancestor's identity/security may not. The load directory
    // has the stronger rule that ordinary actors cannot add a dependency there.
    let writes = if allow_vacant_siblings { 0x000d0150 } else { 0x000d0156 };
    let count = unsafe { std::ptr::read_unaligned((dacl as *const u8).add(4).cast::<u16>()) };
    for n in 0..u32::from(count) {
        let mut ace = std::ptr::null_mut();
        if unsafe { GetAce(dacl, n, &mut ace) } == 0 || ace.is_null() { return Err("build input ACE unavailable".into()); }
        let p = ace as *const u8;
        let (kind, flags, size) = unsafe { (*p, *p.add(1), std::ptr::read_unaligned(p.add(2).cast::<u16>())) };
        if flags & 8 != 0 { continue; }
        if kind > 1 || size < 12 { return Err("build input has unsupported ACL entries".into()); }
        if kind == 1 || trusted(unsafe { p.add(8).cast() }, installer) { continue; }
        let mut rights = unsafe { std::ptr::read_unaligned(p.add(4).cast::<u32>()) };
        if rights & 0x1000_0000 != 0 { rights |= 0x001f01ff; }
        if rights & 0x4000_0000 != 0 { rights |= 0x00120116; }
        if rights & writes != 0 { return Err("build input ACL grants foreign mutation".into()); }
    }
    let size = unsafe { GetSecurityDescriptorLength(access.0) };
    if size == 0 { return Err("build input security bytes unavailable".into()); }
    Ok(unsafe { std::slice::from_raw_parts(access.0.cast::<u8>(), size as usize) }.to_vec())
}

fn id(file: &File) -> Result<[u8; 24], String> {
    let mut bytes = [0; 24];
    if unsafe { GetFileInformationByHandleEx(file.as_raw_handle(), 18, bytes.as_mut_ptr().cast(), bytes.len() as u32) } == 0 {
        return Err(unavailable("build input native identity unavailable"));
    }
    Ok(bytes)
}

fn digest(file: &mut File) -> Result<[u8; 32], String> {
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut input = BufReader::new(file);
    let mut hash = Sha256::new();
    let mut block = [0; 65536];
    loop {
        let count = input.read(&mut block).map_err(|e| e.to_string())?;
        if count == 0 { break; }
        hash.update(&block[..count]);
    }
    Ok(hash.finalize().into())
}

pub(super) struct Input {
    path: PathBuf,
    file: File,
    directory: bool,
    sibling_creation: bool,
    native: [u8; 24],
    acl: Vec<u8>,
    digest: Option<[u8; 32]>,
}

pub(super) fn is_roslyn_compiler_path(path: &Path) -> bool {
    const SUFFIX: [&str; 5] = ["csc.exe", "Roslyn", "Bin", "Current", "MSBuild"];
    let mut parts = path.components().rev();
    path.is_absolute() && SUFFIX.iter().all(|expected| parts.next().and_then(|part| part.as_os_str().to_str())
        .is_some_and(|actual| actual.eq_ignore_ascii_case(expected)))
}

pub(super) type Membership = BTreeMap<PathBuf, (bool, [u8; 24])>;

pub(super) fn membership(inputs: &[Input]) -> Membership {
    inputs.iter().map(|item| (item.path.clone(), (item.directory, item.native))).collect()
}

impl Input {
    pub(super) fn receive(path: &Path, directory: bool, sibling_creation: bool, installer: &[u8]) -> Result<Self, String> {
        let mut file = OpenOptions::new().read(true).share_mode(if directory { 3 } else { 1 })
            .custom_flags(0x0020_0000 | if directory { 0x0200_0000 } else { 0 }).open(path).map_err(|e| e.to_string())?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if (directory && !meta.is_dir()) || (!directory && !meta.is_file()) || meta.file_attributes() & 0x400 != 0 {
            return Err("build input is a reparse point or a different type".into());
        }
        let native = id(&file)?;
        let acl = acl(&file, installer, sibling_creation)?;
        let digest = if directory { None } else { Some(digest(&mut file)?) };
        Ok(Self { path:path.to_owned(), file, directory, sibling_creation, native, acl, digest })
    }

    pub(super) fn require_microsoft(&self) -> Result<(), String> {
        let path: Vec<u16> = self.path.as_os_str().encode_wide().chain(Some(0)).collect();
        let signed = signature::verify_file(path.as_ptr(), &self.file)?;
        if signed.organization != "Microsoft Corporation" { return Err("build executable is not Microsoft-signed".into()); }
        Ok(())
    }

    pub(super) fn recheck(&mut self, installer: &[u8]) -> Result<(), String> {
        let observed = Self::receive(&self.path, self.directory, self.sibling_creation, installer)?;
        if self.native != observed.native || self.acl != observed.acl || self.digest != observed.digest {
            return Err("build-tool input changed during execution".into());
        }
        if id(&self.file)? != self.native { return Err("held build-tool object changed".into()); }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn roslyn_locator_cannot_substitute_an_unsigned_sibling_for_the_signed_program() {
    assert!(is_roslyn_compiler_path(Path::new(r"C:\VS\MSBuild\Current\Bin\Roslyn\CSC.exe")));
    assert!(!is_roslyn_compiler_path(Path::new(r"C:\VS\MSBuild\Current\Bin\Roslyn\alternate.exe")));
    assert!(!is_roslyn_compiler_path(Path::new(r"C:\VS\MSBuild\Current\Bin\Other\csc.exe")));
    assert!(!is_roslyn_compiler_path(Path::new(r"MSBuild\Current\Bin\Roslyn\csc.exe")));
}

pub(super) fn ancestors(path: &Path, installer: &[u8]) -> Result<Vec<Input>, String> {
    path.ancestors().skip(1).map(|parent| Input::receive(parent, true, true, installer)).collect()
}

pub(super) fn closure(directory: &Path, installer: &[u8]) -> Result<Vec<Input>, String> {
    let mut objects = vec![Input::receive(directory, true, false, installer)?];
    let mut queue = vec![directory.to_owned()];
    while let Some(parent) = queue.pop() {
        for entry in fs::read_dir(parent).map_err(|e| e.to_string())? {
            let item = entry.map_err(|e| e.to_string())?;
            let path = item.path();
            let child = item.file_type().map_err(|e| e.to_string())?.is_dir();
            objects.push(Input::receive(&path, child, false, installer)?);
            if child { queue.push(path); }
        }
    }
    Ok(objects)
}
