//! Read/synchronize-only native process identity. A PID alone is never custody.
use super::windows_installation::{
    same_windows_path, CheckedPath, NativeObjectId, PathKind, PathPurpose,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::ops::ControlFlow;
use std::os::windows::{ffi::OsStringExt, io::{AsRawHandle, FromRawHandle, OwnedHandle}};
use std::path::{Path, PathBuf};
use windows_sys::Win32::{Foundation::{FILETIME, HANDLE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER},
    Security::Authorization::ConvertSidToStringSidW,
    System::Threading::{GetProcessId, GetProcessTimes, OpenProcess, OpenProcessToken,
        QueryFullProcessImageNameW, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE}};

type Result<T> = std::result::Result<T, String>;
fn error(stage: &str) -> String { format!("{stage}: {}", std::io::Error::last_os_error()) }

/// A retained actual current-process image, selected only at application entry.
/// It is an in-memory capability, never a path/serialized approval.
pub(crate) struct CurrentImage {
    process: ProcessIdentity,
    file: super::windows_installation::CheckedPath,
}
impl CurrentImage {
    pub(crate) fn capture() -> Result<Self> {
        use super::windows_installation::{CheckedPath, PathKind, PathPurpose};
        let process = ProcessIdentity::current()?;
        process.recheck()?;
        let file = CheckedPath::open(process.image(), PathKind::File, PathPurpose::Source)?;
        process.recheck()?;
        file.recheck()?;
        Ok(Self { process, file })
    }
    pub(crate) fn recheck(&self) -> Result<()> { self.process.recheck()?; self.file.recheck() }
    pub(crate) fn process(&self) -> &ProcessIdentity { &self.process }
    pub(in crate::windows_coordinator) fn file(&self) -> &super::windows_installation::CheckedPath { &self.file }
    pub(crate) fn path(&self) -> &std::path::Path { self.file.as_path() }
    pub(crate) fn native_id(&self) -> super::windows_installation::NativeObjectId { self.file.native_id() }
    #[cfg(test)]
    pub(crate) fn synthetic(path: &std::path::Path) -> Result<Self> {
        use super::windows_installation::{CheckedPath, PathKind, PathPurpose};
        Ok(Self { process: ProcessIdentity::current()?, file: CheckedPath::open(path, PathKind::File, PathPurpose::Source)? })
    }
}

pub(crate) struct ProcessIdentity {
    handle: OwnedHandle,
    pid: u32,
    creation: u64,
    sid: String,
    image: PathBuf,
}
impl ProcessIdentity {
    pub(crate) fn open(pid: u32) -> Result<Self> {
        Self::receive(Self::open_handle(pid).map_err(|error| format!("open process identity: {error}"))?)
    }
    /// Only a native OpenProcess access refusal admits the separate scheduler
    /// witness. Failure to receive an acquired token/image is still an error.
    pub(super) fn open_for_desktop_relay(pid: u32) -> Result<Option<Self>> {
        match Self::open_handle(pid) {
            Ok(handle) => Self::receive(handle).map(Some),
            Err(error) if error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED as i32) => Ok(None),
            Err(error) => Err(format!("open process identity: {error}")),
        }
    }
    fn open_handle(pid: u32) -> std::io::Result<OwnedHandle> {
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid) };
        if raw.is_null() { return Err(std::io::Error::last_os_error()); }
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }
    pub(crate) fn receive(handle: OwnedHandle) -> Result<Self> {
        let raw = handle.as_raw_handle();
        let pid = unsafe { GetProcessId(raw) };
        if pid == 0 { return Err(error("receive process ID")); }
        let creation = creation_time(raw)?;
        let sid = process_sid(raw)?;
        let image = image_path(raw)?;
        Ok(Self { handle, pid, creation, sid, image })
    }
    pub(crate) fn current() -> Result<Self> { Self::open(std::process::id()) }
    pub(crate) fn pid(&self) -> u32 { self.pid }
    pub(crate) fn creation(&self) -> u64 { self.creation }
    pub(crate) fn sid(&self) -> &str { &self.sid }
    pub(crate) fn image(&self) -> &std::path::Path { &self.image }
    pub(crate) fn handle(&self) -> HANDLE { self.handle.as_raw_handle() }
    pub(crate) fn alive(&self) -> Result<bool> {
        match unsafe { WaitForSingleObject(self.handle(), 0) } {
            WAIT_OBJECT_0 => Ok(false), WAIT_TIMEOUT => Ok(true), _ => Err(error("observe process lifetime")),
        }
    }
    pub(crate) fn recheck(&self) -> Result<()> {
        if unsafe { GetProcessId(self.handle()) } != self.pid || creation_time(self.handle())? != self.creation {
            return Err("native process creation identity changed".into());
        }
        Ok(())
    }
}

pub(super) fn receive_process_executables(leaf: &OsStr) -> Result<Vec<CheckedPath>> {
    let actor = ProcessIdentity::current()?;
    receive_process_images(
        || matching_processes(leaf),
        |pid, observed_leaf| {
            let process = ProcessIdentity::open(pid)?;
            if process.pid() != pid || !process.alive()? {
                return Err("rollback provider process disappeared or changed identity".into());
            }
            let image_leaf = process
                .image()
                .file_name()
                .ok_or("rollback provider image leaf unavailable")?;
            if !same_windows_path(Path::new(image_leaf), Path::new(observed_leaf))? {
                return Err("rollback provider process image leaf differs from snapshot".into());
            }
            let file = if process.sid() == actor.sid() {
                Some(
                    CheckedPath::open(process.image(), PathKind::File, PathPurpose::Executable)
                        .map_err(|_| "rollback provider candidate file could not be pinned")?,
                )
            } else {
                None
            };
            Ok((process, file))
        },
        |process, file| {
            process.recheck()?;
            if !process.alive()? {
                return Err("rollback provider process disappeared during observation".into());
            }
            if process_sid(process.handle())? != process.sid()
                || image_path(process.handle())?.as_os_str() != process.image().as_os_str()
            {
                return Err("rollback provider process owner or image changed".into());
            }
            if let Some(file) = file {
                file.recheck()
                    .map_err(|_| "rollback provider candidate file binding changed")?;
            }
            if !process.alive()? {
                return Err("rollback provider process disappeared during recheck".into());
            }
            Ok(())
        },
        CheckedPath::native_id,
    )
}

fn matching_processes(leaf: &OsStr) -> Result<BTreeMap<u32, OsString>> {
    let mut matching = BTreeMap::new();
    let _: ControlFlow<()> = crate::background::visit_process_image_entries(|entry| {
        let reported = Path::new(&entry.leaf);
        if !entry.terminated || reported.file_name() != Some(entry.leaf.as_os_str()) {
            return Err(std::io::Error::other("process snapshot contains an unknown image leaf"));
        }
        let matches = same_windows_path(reported, Path::new(leaf)).map_err(std::io::Error::other)?;
        if matches && matching.insert(entry.pid, entry.leaf).is_some() {
            return Err(std::io::Error::other("process snapshot repeats a matching PID"));
        }
        Ok(ControlFlow::Continue(()))
    })
    .map_err(|error| format!("rollback provider process snapshot incomplete: {error}"))?;
    Ok(matching)
}

fn receive_process_images<P, F>(
    mut observe: impl FnMut() -> Result<BTreeMap<u32, OsString>>,
    mut receive: impl FnMut(u32, &OsStr) -> Result<(P, Option<F>)>,
    mut recheck: impl FnMut(&P, Option<&F>) -> Result<()>,
    native_id: impl Fn(&F) -> NativeObjectId,
) -> Result<Vec<F>> {
    let initial = observe()?;
    let witnesses = initial
        .iter()
        .map(|(&pid, leaf)| receive(pid, leaf))
        .collect::<Result<Vec<_>>>()?;
    // Toolhelp has no creation identity. Take the second snapshot with every
    // relevant process handle already held, including confirmed foreign owners.
    if observe()? != initial {
        return Err("rollback provider process snapshot changed during observation".into());
    }
    for (process, file) in &witnesses {
        recheck(process, file.as_ref())?;
    }
    let mut received = Vec::new();
    let mut ids = BTreeSet::new();
    for (_, file) in witnesses {
        if let Some(file) = file {
            let id = native_id(&file);
            if ids.insert((id.volume, id.file)) {
                received.push(file);
            }
        }
    }
    Ok(received)
}

fn require_unique_image<F>(mut received: Vec<F>) -> Result<F> {
    if received.len() > 1 {
        return Err("multiple distinct running rollback provider candidates".into());
    }
    received.pop().ok_or_else(|| "no running rollback provider candidate for the current user".into())
}

fn creation_time(process: HANDLE) -> Result<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    if unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(error("receive process creation time"));
    }
    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}
fn process_sid(process: HANDLE) -> Result<String> {
    let mut raw = std::ptr::null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 { return Err(error("open process token")); }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 { return Err(error("receive token user length")); }
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut data = vec![0usize; words];
    if unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, data.as_mut_ptr().cast(), needed, &mut needed) } == 0 {
        return Err(error("receive token user"));
    }
    let user = unsafe { &*data.as_ptr().cast::<TOKEN_USER>() };
    let mut text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 { return Err(error("receive process SID")); }
    let mut length = 0;
    unsafe { while *text.add(length) != 0 { length += 1; } }
    let result = String::from_utf16(unsafe { std::slice::from_raw_parts(text, length) });
    unsafe { LocalFree(text.cast()) };
    result.map_err(|_| "process SID encoding".into())
}
fn image_path(process: HANDLE) -> Result<PathBuf> {
    let mut capacity = 256u32;
    loop {
        let mut buffer = vec![0u16; capacity as usize];
        let mut written = capacity;
        if unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut written) } != 0 {
            return Ok(PathBuf::from(OsString::from_wide(&buffer[..written as usize])));
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(122) { return Err(error("receive process image")); }
        capacity = capacity.checked_mul(2).ok_or("native process path length overflow")?;
    }
}

#[cfg(test)]
mod current_image_tests {
    use super::*;
    #[test]
    fn current_image_is_received_from_the_current_process() {
        let image = CurrentImage::capture().unwrap();
        assert_eq!(image.process().pid(), std::process::id());
        image.recheck().unwrap();
        image.file().recheck().unwrap();
    }
}

#[cfg(test)]
mod rollback_provider_tests {
    use super::*;
    use std::cell::RefCell;

    fn select_process_image<P, F>(
        observe: impl FnMut() -> Result<BTreeMap<u32, OsString>>,
        receive: impl FnMut(u32, &OsStr) -> Result<(P, Option<F>)>,
        recheck: impl FnMut(&P, Option<&F>) -> Result<()>,
        native_id: impl Fn(&F) -> NativeObjectId,
    ) -> Result<F> {
        require_unique_image(receive_process_images(observe, receive, recheck, native_id)?)
    }

    fn snapshot(pids: &[u32]) -> BTreeMap<u32, OsString> {
        pids.iter().map(|&pid| (pid, "provider.exe".into())).collect()
    }

    fn file_id(volume: u64, high_byte: u8) -> NativeObjectId {
        let mut file = [1; 16];
        file[15] = high_byte;
        NativeObjectId { volume, file }
    }

    #[test]
    fn rollback_process_picker_deduplicates_full_file_id_and_rechecks_foreign_processes() {
        struct HeldProcess<'a> {
            pid: u32,
            held: &'a RefCell<BTreeSet<u32>>,
        }
        impl Drop for HeldProcess<'_> {
            fn drop(&mut self) {
                self.held.borrow_mut().remove(&self.pid);
            }
        }
        let entries = snapshot(&[1, 2, 3]);
        let held = RefCell::new(BTreeSet::new());
        let rechecked = RefCell::new(BTreeSet::new());
        let mut passes = 0;
        let file = file_id(7, 9);
        let selected = select_process_image(
            || {
                passes += 1;
                if passes == 2 {
                    assert_eq!(*held.borrow(), BTreeSet::from([1, 2, 3]));
                }
                Ok(entries.clone())
            },
            |pid, _| {
                held.borrow_mut().insert(pid);
                Ok((HeldProcess { pid, held: &held }, (pid != 2).then(|| file.clone())))
            },
            |process, candidate| {
                assert_eq!(candidate.is_none(), process.pid == 2);
                assert_eq!(*held.borrow(), BTreeSet::from([1, 2, 3]));
                rechecked.borrow_mut().insert(process.pid);
                Ok(())
            },
            NativeObjectId::clone,
        ).unwrap();
        assert_eq!(passes, 2);
        assert_eq!(selected, file);
        assert_eq!(*rechecked.borrow(), BTreeSet::from([1, 2, 3]));
        assert!(held.borrow().is_empty());
    }

    #[test]
    fn rollback_process_picker_refuses_zero_current_user_or_distinct_full_file_ids() {
        let select = |entries: &[u32], files: &[Option<NativeObjectId>]| {
            select_process_image(
                || Ok(snapshot(entries)),
                |pid, _| Ok((pid, files[pid as usize - 1].clone())),
                |_, _| Ok(()),
                NativeObjectId::clone,
            ).unwrap_err()
        };
        let no_candidate = "no running rollback provider candidate for the current user";
        assert_eq!(select(&[], &[]), no_candidate);
        assert_eq!(select(&[1], &[None]), no_candidate);
        for different in [file_id(8, 9), file_id(7, 10)] {
            assert_eq!(
                select(&[1, 2], &[Some(file_id(7, 9)), Some(different)]),
                "multiple distinct running rollback provider candidates",
            );
        }
    }

    #[test]
    fn rollback_process_picker_refuses_incomplete_changed_and_unconfirmed_processes() {
        let complete = snapshot(&[1]);
        let mut different_leaf = complete.clone();
        different_leaf.insert(1, "PROVIDER.exe".into());
        let changed = "rollback provider process snapshot changed during observation";
        let cases = [
            (Err("first enumeration incomplete"), Ok(complete.clone()), Ok(()), Ok(()), "first enumeration incomplete"),
            (Ok(complete.clone()), Err("second enumeration incomplete"), Ok(()), Ok(()), "second enumeration incomplete"),
            (Ok(complete.clone()), Ok(snapshot(&[1, 2])), Ok(()), Ok(()), changed),
            (Ok(complete.clone()), Ok(snapshot(&[])), Ok(()), Ok(()), changed),
            (Ok(complete.clone()), Ok(different_leaf), Ok(()), Ok(()), changed),
            (Ok(complete.clone()), Ok(complete.clone()), Err("access denied"), Ok(()), "access denied"),
            (Ok(complete.clone()), Ok(complete.clone()), Ok(()), Err("process vanished"), "process vanished"),
            (Ok(complete.clone()), Ok(complete.clone()), Ok(()), Err("creation identity changed"), "creation identity changed"),
            (Ok(complete.clone()), Ok(complete.clone()), Ok(()), Err("foreign SID or image changed"), "foreign SID or image changed"),
        ];
        for (first, second, receive, recheck, error) in cases {
            let mut snapshots = [first, second].into_iter();
            let selected = select_process_image(
                || snapshots.next().expect("at most two snapshots").map_err(str::to_owned),
                |pid, _| receive.map(|()| (pid, None)).map_err(str::to_owned),
                |_, _| recheck.map_err(str::to_owned),
                NativeObjectId::clone,
            );
            assert_eq!(selected.unwrap_err(), error);
        }
    }
}
