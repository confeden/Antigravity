//! Build the in-memory activation bridge only for a Windows WSL package.
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::{ffi::OsStringExt, fs::{MetadataExt, OpenOptionsExt}};
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "desktop_relay_build_trust.rs"]
mod trust;

#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);
const PROGRAM_FILES_X86: Guid = Guid(0x7c5a40ef, 0xa0fb, 0x4bfc, [0x87, 0x4a, 0xc0, 0xf2, 0xe0, 0xb9, 0xfa, 0x8e]);
const PROGRAM_FILES: Guid = Guid(0x905e63b6, 0xc1bf, 0x494e, [0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a]);
const PROGRAM_DATA: Guid = Guid(0x62ab5d82, 0xfdc1, 0x4dc3, [0xa9, 0xdd, 0x07, 0x0d, 0x1d, 0x49, 0x5d, 0x97]);

fn windows_directory() -> PathBuf {
    #[link(name = "kernel32")]
    unsafe extern "system" { fn GetWindowsDirectoryW(buffer: *mut u16, size: u32) -> u32; }
    let mut buf = [0u16; 32768];
    let count = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    assert!(count > 0 && count < buf.len(), "Windows directory for WSL activation build unavailable");
    PathBuf::from(std::ffi::OsString::from_wide(&buf[..count]))
}

fn known_folder(id: &Guid) -> PathBuf {
    use std::ffi::c_void;
    #[link(name = "shell32")]
    unsafe extern "system" { fn SHGetKnownFolderPath(id: *const Guid, flags: u32, token: *mut c_void, path: *mut *mut u16) -> i32; }
    #[link(name = "ole32")]
    unsafe extern "system" { fn CoTaskMemFree(pointer: *mut c_void); }
    let mut path = std::ptr::null_mut();
    let status = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut path) };
    assert!(status == 0 && !path.is_null(), "Program Files input for WSL activation build unavailable");
    let mut length = 0;
    unsafe { while *path.add(length) != 0 { length += 1; } }
    let result = PathBuf::from(std::ffi::OsString::from_wide(unsafe { std::slice::from_raw_parts(path, length) }));
    unsafe { CoTaskMemFree(path.cast()); }
    result
}

fn hold(path: &Path) -> File {
    for ancestor in path.ancestors().skip(1) {
        let info = fs::symlink_metadata(ancestor).expect("WSL bridge input ancestry unavailable");
        assert!(info.is_dir() && info.file_attributes() & 0x400 == 0, "WSL bridge input has a nonordinary ancestor");
    }
    let file = OpenOptions::new().read(true).share_mode(1).custom_flags(0x0020_0000)
        .open(path).expect("WSL bridge build input cannot be held");
    let metadata = file.metadata().expect("WSL bridge input metadata unavailable");
    assert!(metadata.is_file() && metadata.file_attributes() & 0x400 == 0, "WSL bridge input is not ordinary");
    file
}

fn digest(file: &mut File) -> String {
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(0)).and_then(|_| file.read_to_end(&mut bytes)).expect("WSL bridge input read failed");
    format!("{:x}", Sha256::digest(bytes))
}

fn command(program: &Path, cwd: &Path, windows: &Path) -> Command {
    let mut command = Command::new(program);
    command.env_clear().current_dir(cwd).env("SystemRoot", windows).env("WINDIR", windows)
        .env("PATH", windows.join("System32"));
    command
}

fn receive_roslyn(path: &Path, roots: &[PathBuf], installer: &[u8]) -> Result<(PathBuf, Vec<trust::Input>, trust::Membership), String> {
    if !trust::is_roslyn_compiler_path(path) { return Err("Roslyn locator does not name the selected csc.exe".into()); }
    let mut inputs = trust::ancestors(path, installer)?;
    let canonical = fs::canonicalize(path).map_err(|e| e.to_string())?;
    if !roots.iter().any(|root| canonical.starts_with(root)) {
        return Err("Roslyn candidate is outside canonical trusted Program Files".into());
    }
    let directory = path.parent().ok_or("Roslyn compiler directory absent")?;
    let dependencies = trust::closure(directory, installer)?;
    let membership = trust::membership(&dependencies);
    inputs.extend(dependencies);
    // Sign and hold the exact path handed to Command, never a sibling path.
    let executable = trust::Input::receive(path, false, false, installer)?;
    executable.require_microsoft()?;
    inputs.push(executable);
    for executable in ["Microsoft.CodeAnalysis.dll", "Microsoft.CodeAnalysis.CSharp.dll"] {
        let signed = trust::Input::receive(&directory.join(executable), false, false, installer)?;
        signed.require_microsoft()?;
        inputs.push(signed);
    }
    Ok((path.to_owned(), inputs, membership))
}

pub(super) fn compile() {
    let windows = windows_directory();
    let x86 = known_folder(&PROGRAM_FILES_X86);
    let x64 = known_folder(&PROGRAM_FILES);
    let roots = [&x86, &x64].into_iter().map(|path| fs::canonicalize(path).expect("trusted VS root unavailable")).collect::<Vec<_>>();
    let installer = trust::trusted_installer().expect("Windows build servicing identity unavailable");
    let locator = x86.join("Microsoft Visual Studio/Installer/vswhere.exe");
    let mut locator_ancestors = trust::ancestors(&locator, &installer).expect("Visual Studio locator ancestry is not trusted");
    let locator_cwd = locator.parent().unwrap();
    let mut locator_directory = trust::Input::receive(locator_cwd, true, false, &installer).expect("Visual Studio locator directory is not protected");
    let mut locator_pin = trust::Input::receive(&locator, false, false, &installer).expect("Visual Studio locator is not protected");
    locator_pin.require_microsoft().expect("Visual Studio locator signature unavailable");
    let selection = command(&locator, locator.parent().unwrap(), &windows)
        .env("ProgramData", known_folder(&PROGRAM_DATA))
        .args(["-products", "*", "-requires", "Microsoft.Component.MSBuild", "-sort", "-utf8", "-find", r"MSBuild\Current\Bin\Roslyn\csc.exe"])
        .output().expect("installed Visual Studio build tools locator could not start");
    assert!(selection.status.success(), "installed VS MSBuild locator failed");
    locator_pin.recheck(&installer).expect("held VS locator changed");
    locator_directory.recheck(&installer).expect("VS locator directory changed");
    for ancestor in &mut locator_ancestors { ancestor.recheck(&installer).expect("VS locator ancestor changed"); }
    let text = String::from_utf8(selection.stdout).expect("VS installation locator encoding");
    let mut rejected = Vec::new();
    let (compiler, mut closure, members) = text.lines().map(str::trim).filter(|line| !line.is_empty()).find_map(|line| {
        match receive_roslyn(Path::new(line), &roots, &installer) {
            Ok(value) => Some(value),
            Err(reason) => { rejected.push(reason); None }
        }
    }).unwrap_or_else(|| panic!("no qualified installed VS Roslyn for Windows WSL package: {}", rejected.join("; ")));
    let framework = windows.join("Microsoft.NET/Framework64/v4.0.30319");
    let core = framework.join("mscorlib.dll");
    let system = framework.join("System.dll");
    let project = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory absent"));
    let source = project.join("src/wsl_direct/windows_installation/desktop_relay_activation.cs");
    for reference in [&core, &system] {
        closure.extend(trust::ancestors(reference, &installer).expect("Windows framework reference ancestry is not protected"));
        let input = trust::Input::receive(reference, false, false, &installer).expect("Windows framework reference is not protected");
        input.require_microsoft().expect("Windows framework reference signature unavailable");
        closure.push(input);
    }
    let mut authored_source = hold(&source);
    let source_digest = digest(&mut authored_source);
    for input in [&locator, &compiler, &core, &system, &source] { println!("cargo:rerun-if-changed={}", input.display()); }

    let mut nonce = [0; 16];
    getrandom::getrandom(&mut nonce).expect("WSL bridge build artifact identity unavailable");
    let relative = format!("wsl-task-bridge-{}/DesktopRelayActivation.dll", hex::encode(nonce));
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR absent")).join(&relative);
    let stage = output.parent().expect("WSL bridge output parent absent");
    fs::create_dir(stage).expect("WSL activation build directory must be new");
    let arg = |prefix: &str, path: &Path| {
        let mut value = std::ffi::OsString::from(prefix);
        value.push(path);
        value
    };
    let mut pathmap = arg("/pathmap:", &project);
    pathmap.push("=/ag_unlocker");
    let result = command(&compiler, compiler.parent().unwrap(), &windows).env("TEMP", stage).env("TMP", stage)
        .args(["/nologo", "/noconfig", "/nostdlib+", "/deterministic+", "/target:library", "/optimize+", "/debug-", "/platform:anycpu"])
        .arg(pathmap).arg(arg("/reference:", &core)).arg(arg("/reference:", &system))
        .arg(arg("/out:", &output)).arg(&source).output().expect("could not start pinned VS Roslyn compiler");
    assert!(result.status.success(), "Windows WSL bridge compiler failed: {} {}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
    for input in &mut closure { input.recheck(&installer).expect("held Roslyn or framework input changed"); }
    let received = trust::closure(compiler.parent().unwrap(), &installer).expect("Roslyn dependency closure readback failed");
    assert_eq!(trust::membership(&received), members, "Roslyn dependency directory membership changed during compilation");
    assert_eq!(digest(&mut authored_source), source_digest, "WSL bridge source changed during compilation");
    let bridge_sha = digest(&mut hold(&output));
    println!("cargo:rustc-cfg=wsl_activation_bridge");
    println!("cargo:rustc-env=AG_WSL_ACTIVATION_BRIDGE_LEAF={relative}");
    println!("cargo:rustc-env=AG_WSL_ACTIVATION_BRIDGE_SHA256={bridge_sha}");
}
