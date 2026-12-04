//! The executable receiving branch of the donor's Windows checked-path owner.

use crate::Result;
use std::ffi::{c_void, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};

/// Pure external namespace policy, shared by every Windows consumer.
#[derive(Clone, Debug)]
pub(crate) struct WindowsLocalPath(PathBuf);
impl WindowsLocalPath {
    /// A directory locator may carry a terminal directory separator. Decode
    /// that notation losslessly before applying the unchanged local-path
    /// grammar; interior components and file locators are never normalized.
    pub(crate) fn parse_directory_locator(value: &OsStr) -> Result<Self> {
        let mut units: Vec<_> = value.encode_wide().collect();
        while units.len() > 3 && units.last().is_some_and(|unit| *unit == 92 || *unit == 47) {
            units.pop();
        }
        Self::parse(OsString::from_wide(&units).as_os_str())
    }
    pub(crate) fn parse(value: &OsStr) -> Result<Self> {
        let p = Path::new(value);
        let units: Vec<_> = value.encode_wide().collect();
        if !p.is_absolute()
            || !matches!(p.components().next(), Some(Component::Prefix(x)) if matches!(x.kind(), Prefix::Disk(_)))
            || units
                .iter()
                .any(|c| *c < 32 || [34, 60, 62, 124, 63, 42].contains(c))
        {
            return Err("absolute ordinary local disk path required".into());
        }
        // Path::components normalizes interior '.'; inspect the original spelling too.
        for part in units
            .get(3..)
            .ok_or("missing disk root")?
            .split(|c| *c == 92 || *c == 47)
            .filter(|_| units.len() > 3)
        {
            if part.is_empty()
                || part == [46]
                || part == [46, 46]
                || part.contains(&58)
                || part.last().is_some_and(|c| *c == 32 || *c == 46)
            {
                return Err("empty/dot/stream/trailing alias component rejected".into());
            }
            let stem = part.split(|c| *c == 46).next().unwrap();
            let text = String::from_utf16_lossy(stem).to_ascii_uppercase();
            if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&text.as_str())
                || (["COM", "LPT"].iter().any(|p| {
                    text.strip_prefix(p).is_some_and(|n| {
                        ["1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³"].contains(&n)
                    })
                }))
            {
                return Err("reserved device component rejected".into());
            }
        }
        Ok(Self(p.into()))
    }
    pub(crate) fn as_path(&self) -> &Path {
        &self.0
    }
}
#[derive(Clone, Debug)]
pub(crate) struct WindowsExecutablePath(WindowsLocalPath);
impl WindowsExecutablePath {
    pub(crate) fn parse(value: &OsStr) -> Result<Self> {
        let p = WindowsLocalPath::parse(value)?;
        if !p
            .0
            .extension()
            .is_some_and(|v| v.eq_ignore_ascii_case("exe"))
        {
            return Err("Windows .exe required".into());
        }
        Ok(Self(p))
    }

    fn as_path(&self) -> &Path {
        self.0.as_path()
    }
}

#[derive(Clone, Copy)]
pub(crate) enum PathKind {
    File,
    Directory,
}

pub(crate) struct CheckedPath {
    file: File,
    _ancestors: Vec<File>,
    path: PathBuf,
    object: ObjectId,
    locator: Vec<u16>,
}
impl CheckedPath {
    fn open(path: &Path, kind: PathKind) -> Result<Self> {
        let directory_path;
        let path = if matches!(kind, PathKind::Directory) {
            directory_path = WindowsLocalPath::parse_directory_locator(path.as_os_str())?;
            directory_path.as_path()
        } else { path };
        validate_path(path)?;
        let ancestors = parents(path)?;
        let directory = matches!(kind, PathKind::Directory);
        let share = if directory { READ | WRITE } else { READ };
        let file = OpenOptions::new()
            .read(true)
            .share_mode(share)
            .custom_flags(OPEN_REPARSE | if directory { BACKUP_SEMANTICS } else { 0 })
            .open(NativeFsPath::from_path(path)?.as_path())
            .map_err(|e| io("open checked path", e))?;
        let info = information(&file)?;
        if info.attributes & REPARSE != 0 || (info.attributes & DIRECTORY != 0) != directory {
            return Err("reparse/type conflict".into());
        }
        if directory {
            case_insensitive(&file)?;
        } else {
            executable_identity(&file)?;
        }
        let object = object_id(&file)?;
        let long = long_path(path)?;
        let reopened = OpenOptions::new()
            .read(true)
            .share_mode(share)
            .custom_flags(OPEN_REPARSE | if directory { BACKUP_SEMANTICS } else { 0 })
            .open(NativeFsPath::from_path(&long)?.as_path())
            .map_err(|e| io("open expanded path", e))?;
        if object_id(&reopened)? != object {
            return Err("expanded path identity conflict".into());
        }
        let locator = final_path(&file)?;
        Ok(Self {
            file,
            _ancestors: ancestors,
            path: long,
            object,
            locator,
        })
    }
    pub(crate) fn as_path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn recheck(&self) -> Result<()> {
        let kind = if information(&self.file)?.attributes & DIRECTORY != 0 {
            PathKind::Directory
        } else {
            PathKind::File
        };
        let fresh = Self::open(&self.path, kind)?;
        if fresh.object != self.object || !ordinal(&fresh.locator, &self.locator)? {
            return Err("checked path binding changed".into());
        }
        Ok(())
    }
}

pub(super) fn pin_executable(path: &Path) -> Result<CheckedPath> {
    let path = WindowsExecutablePath::parse(path.as_os_str())?;
    CheckedPath::open(path.as_path(), PathKind::File)
}

/// Internal filesystem spelling of an already admitted ordinary disk path.
/// Persisted paths and native GUID locators keep their existing representations.
pub(super) struct NativeFsPath {
    path: PathBuf,
    units: Vec<u16>,
}
impl NativeFsPath {
    const DOS_PREFIX: [u16; 4] = [92, 92, 63, 92];

    pub(super) fn encode(path: &WindowsLocalPath) -> Result<Self> {
        let mut units = Self::DOS_PREFIX.to_vec();
        units.extend(path.as_path().as_os_str().encode_wide().map(|unit| {
            if unit == 47 { 92 } else { unit }
        }));
        let path = OsString::from_wide(&units).into();
        units.push(0);
        Ok(Self { path, units })
    }

    pub(super) fn from_path(path: &Path) -> Result<Self> {
        Self::encode(&WindowsLocalPath::parse(path.as_os_str())?)
    }

    pub(super) fn as_ptr(&self) -> *const u16 {
        self.units.as_ptr()
    }

    pub(super) fn as_path(&self) -> &Path {
        &self.path
    }

    fn receive_name(&self, units: &[u16]) -> Result<PathBuf> {
        // Only the DOS-disk prefix introduced by this owner may be removed.
        // Other namespaces still go through the unchanged external parser.
        let ordinary = if units.starts_with(&Self::DOS_PREFIX)
            && units.get(4).is_some_and(|c| (65..=90).contains(c) || (97..=122).contains(c))
            && units.get(5) == Some(&58)
            && units.get(6) == Some(&92)
        {
            &units[4..]
        } else {
            units
        };
        WindowsLocalPath::parse(&OsString::from_wide(ordinary)).map(|path| path.0)
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct ObjectId {
    pub(crate) volume: u64,
    pub(crate) file: [u8; 16],
}
#[repr(C)]
struct FileIdInformation {
    volume: u64,
    file: [u8; 16],
}

pub(super) const READ: u32 = 1;
pub(super) const WRITE: u32 = 2;
pub(super) const REPARSE: u32 = 0x400;
pub(super) const DIRECTORY: u32 = 0x10;
pub(super) const OPEN_REPARSE: u32 = 0x0020_0000;
pub(super) const BACKUP_SEMANTICS: u32 = 0x0200_0000;

#[repr(C)]
#[derive(Default)]
pub(super) struct FileTime {
    pub(super) low: u32,
    pub(super) high: u32,
}
#[repr(C)]
#[derive(Default)]
pub(super) struct FileInformation {
    pub(super) attributes: u32,
    pub(super) creation: FileTime,
    pub(super) access: FileTime,
    pub(super) write: FileTime,
    pub(super) volume: u32,
    pub(super) size_high: u32,
    pub(super) size_low: u32,
    pub(super) links: u32,
    pub(super) index_high: u32,
    pub(super) index_low: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandle(file: *mut c_void, info: *mut FileInformation) -> i32;
    fn GetFileInformationByHandleEx(file: *mut c_void, class: u32, data: *mut c_void, size: u32) -> i32;
    fn GetFinalPathNameByHandleW(file: *mut c_void, out: *mut u16, size: u32, flags: u32) -> u32;
    fn GetLongPathNameW(path: *const u16, out: *mut u16, size: u32) -> u32;
    fn CompareStringOrdinal(first: *const u16, n: i32, second: *const u16, m: i32, ignore_case: i32) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn GetKernelObjectSecurity(handle: *mut c_void, flags: u32, descriptor: *mut c_void, length: u32, needed: *mut u32) -> i32;
}

pub(super) fn io(context: &str, e: std::io::Error) -> String {
    format!("{context}: {e}")
}

pub(super) fn information(file: &File) -> Result<FileInformation> {
    let mut info = FileInformation::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io("file identity", std::io::Error::last_os_error()));
    }
    Ok(info)
}

fn executable_identity(file: &File) -> Result<()> {
    let info = information(file)?;
    if info.attributes & (REPARSE | DIRECTORY) != 0 || info.links == 0 {
        return Err("nonregular/reparse/hardlink conflict".into());
    }
    // The caller consumes only validation, not the donor's rollback snapshot.
    security(file.as_raw_handle(), 1 | 2 | 4)?;
    Ok(())
}

pub(super) fn security(handle: *mut c_void, flags: u32) -> Result<Vec<u8>> {
    let mut needed = 0;
    let first =
        unsafe { GetKernelObjectSecurity(handle, flags, std::ptr::null_mut(), 0, &mut needed) };
    if first != 0 || std::io::Error::last_os_error().raw_os_error() != Some(122) || needed == 0 {
        return Err(io(
            "security descriptor length",
            std::io::Error::last_os_error(),
        ));
    }
    let mut security = vec![0u8; needed as usize];
    if unsafe {
        GetKernelObjectSecurity(
            handle,
            flags,
            security.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(io("security descriptor", std::io::Error::last_os_error()));
    }
    security.truncate(needed as usize);
    Ok(security)
}
pub(super) fn validate_path(path: &Path) -> Result<()> {
    WindowsLocalPath::parse(path.as_os_str()).map(|_| ())
}
pub(super) fn parents(path: &Path) -> Result<Vec<File>> {
    validate_path(path)?;
    let mut handles = Vec::new();
    let mut current = PathBuf::new();
    let parts: Vec<_> = path.components().collect();
    for part in &parts[..parts.len() - 1] {
        current.push(part.as_os_str());
        if matches!(part, Component::Prefix(_)) {
            continue;
        }
        // Deny ancestor deletion, retaining its identity. Native ReplaceFileW
        // needs directory write sharing; this does not permit source writes.
        let handle = OpenOptions::new()
            .read(true)
            .share_mode(READ | WRITE)
            .custom_flags(OPEN_REPARSE | BACKUP_SEMANTICS)
            .open(NativeFsPath::from_path(&current)?.as_path())
            .map_err(|e| io("open ancestor", e))?;
        let info = information(&handle)?;
        if info.attributes & REPARSE != 0 || info.attributes & DIRECTORY == 0 {
            return Err("ancestor reparse/type conflict".into());
        }
        case_insensitive(&handle)?;
        handles.push(handle);
    }
    Ok(handles)
}

pub(super) fn object_id(file: &File) -> Result<ObjectId> {
    let mut data = FileIdInformation {
        volume: 0,
        file: [0; 16],
    };
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            18,
            (&mut data as *mut FileIdInformation).cast(),
            std::mem::size_of::<FileIdInformation>() as u32,
        )
    } == 0
    {
        return Err(io("full native identity", std::io::Error::last_os_error()));
    }
    Ok(ObjectId {
        volume: data.volume,
        file: data.file,
    })
}
pub(super) fn case_insensitive(file: &File) -> Result<()> {
    let mut flags = 0u32;
    if unsafe {
        GetFileInformationByHandleEx(file.as_raw_handle(), 23, (&mut flags as *mut u32).cast(), 4)
    } == 0
    {
        return Err(io("directory case mode", std::io::Error::last_os_error()));
    }
    if flags & 1 != 0 {
        return Err("case-sensitive directory unsupported".into());
    }
    Ok(())
}
pub(super) fn ordinal(a: &[u16], b: &[u16]) -> Result<bool> {
    let n = i32::try_from(a.len()).map_err(|_| "native locator length")?;
    let m = i32::try_from(b.len()).map_err(|_| "native locator length")?;
    match unsafe { CompareStringOrdinal(a.as_ptr(), n, b.as_ptr(), m, 1) } {
        0 => Err(io(
            "native ordinal comparison",
            std::io::Error::last_os_error(),
        )),
        2 => Ok(true),
        _ => Ok(false),
    }
}
pub(super) fn final_path(file: &File) -> Result<Vec<u16>> {
    let count =
        unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), std::ptr::null_mut(), 0, 1) };
    if count == 0 {
        return Err(io("native locator length", std::io::Error::last_os_error()));
    }
    let mut out = vec![0u16; count as usize];
    let n = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), out.as_mut_ptr(), count, 1) };
    if n == 0 || n >= count {
        return Err("native locator receiving failed".into());
    }
    out.truncate(n as usize);
    Ok(out)
}
pub(super) fn long_path(path: &Path) -> Result<PathBuf> {
    let path = NativeFsPath::from_path(path)?;
    let count = unsafe { GetLongPathNameW(path.as_ptr(), std::ptr::null_mut(), 0) };
    if count == 0 {
        return Err(io("long path length", std::io::Error::last_os_error()));
    }
    let mut out = vec![0u16; count as usize];
    let n = unsafe { GetLongPathNameW(path.as_ptr(), out.as_mut_ptr(), count) };
    if n == 0 || n >= count {
        return Err("long path receiving failed".into());
    }
    out.truncate(n as usize);
    path.receive_name(&out)
}
