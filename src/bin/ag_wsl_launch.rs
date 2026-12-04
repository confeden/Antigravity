//! Linux-only private server preparation and exec; stdout belongs to the server.

#[path = "../binary_profile.rs"]
mod binary_profile;
#[cfg(target_os = "linux")]
#[path = "../gate_hosts.rs"]
mod gate_hosts;
#[cfg(target_os = "linux")]
#[path = "../wsl_direct/desktop_relay_environment.rs"]
mod desktop_relay_environment;
#[cfg(target_os = "linux")]
#[path = "../wsl_direct/local_proof.rs"]
mod local_proof;
#[cfg(target_os = "linux")]
#[path = "../wsl_direct/private_server.rs"]
mod private_server;

#[cfg(target_os = "linux")]
fn main() {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    if first.as_deref() == Some(std::ffi::OsStr::new("--wsl-local-proof")) {
        if let Err(error) = local_proof::run(args) {
            eprintln!("ag-wsl-launch: {error}");
            std::process::exit(1);
        }
        return;
    }
    if first.as_deref() == Some(std::ffi::OsStr::new("--wsl-desktop-relay-proof")) {
        if local_proof::run_desktop_relay(args).is_err() { std::process::exit(1); }
        return;
    }
    if first.as_deref() == Some(std::ffi::OsStr::new("--vendor-serve")) {
        // Internal adapter only: both inherited output streams belong to the
        // final server. These fixed nonzero codes identify the failing stage
        // without sending a diagnostic into the vendor's port parser.
        const INPUT_FAILED: i32 = 71;
        const PREPARATION_FAILED: i32 = 72;
        const EXEC_FAILED: i32 = 73;
        const UPDATE_PENDING: i32 = 74;
        const RELAY_ROUTE_UNCONFIRMED: i32 = 76;
        let parsed = (|| -> Result<_, String> {
            if args.next().as_deref() != Some(std::ffi::OsStr::new("--profile")) { return Err("profile missing".into()); }
            let profile = launch_profile(&mut args)?;
            let automatic = bit(args.next())?;
            let relay_port = if profile.transport == binary_profile::WslTransport::DesktopRelay {
                Some(args.next().as_deref().and_then(local_proof::port_argument).ok_or("Desktop relay port missing or invalid")?)
            } else { None };
            let source = args.next().ok_or("source missing")?;
            if args.next().as_deref() != Some(std::ffi::OsStr::new("--")) { return Err("server argument boundary missing".into()); }
            Ok((source, profile, automatic, relay_port, args.collect::<Vec<_>>()))
        })();
        let (source, profile, automatic, relay_port, server_args) = match parsed {
            Ok(values) => values,
            Err(_) => std::process::exit(INPUT_FAILED),
        };
        if relay_port.is_some_and(|port| desktop_relay_environment::receive(port).is_err()) {
            std::process::exit(RELAY_ROUTE_UNCONFIRMED);
        }
        let prepared = match private_server::prepare_vendor_profile(std::path::Path::new(&source), profile, automatic) {
            Ok(prepared) => prepared,
            Err(error) if error.starts_with("update-pending:") => std::process::exit(UPDATE_PENDING),
            Err(_) => std::process::exit(PREPARATION_FAILED),
        };
        if prepared.exec(&source, &server_args).is_err() {
            std::process::exit(EXEC_FAILED);
        }
        return;
    }
    let prepare_only = first.as_deref() == Some(std::ffi::OsStr::new("--prepare-only"));
    let mut source = if prepare_only { args.next() } else { first };
    let profile = if prepare_only && source.as_deref() == Some(std::ffi::OsStr::new("--profile")) {
        let profile = launch_profile(&mut args);
        source = args.next();
        Some(profile)
    } else { None };
    let result = source
        .ok_or_else(|| "source-invalid: missing source argument".to_owned())
        .and_then(|source| {
            let server_args: Vec<_> = args.collect();
            if prepare_only && !server_args.is_empty() {
                return Err("source-invalid: prepare-only accepts exactly one source".into());
            }
            let prepared = match profile {
                Some(profile) => private_server::prepare_selected_profile(std::path::Path::new(&source), profile?)?,
                None => private_server::prepare(std::path::Path::new(&source))?,
            };
            if prepare_only {
                println!("{}", prepared.manifest());
                Ok(())
            } else {
                prepared.exec(&source, &server_args)
            }
        });
    if let Err(error) = result {
        eprintln!("ag-wsl-launch: {error}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
fn launch_profile(args: &mut impl Iterator<Item = std::ffi::OsString>) -> Result<binary_profile::WslLaunchProfile, String> {
    let eligibility = bit(args.next())?;
    let transport = args.next().as_deref().and_then(binary_profile::WslTransport::receive)
        .ok_or("source-invalid: explicit transport profile required")?;
    Ok(binary_profile::WslLaunchProfile { eligibility, transport })
}

#[cfg(target_os = "linux")]
fn bit(value: Option<std::ffi::OsString>) -> Result<bool, String> {
    match value.as_deref() {
        Some(value) if value == std::ffi::OsStr::new("1") => Ok(true),
        Some(value) if value == std::ffi::OsStr::new("0") => Ok(false),
        _ => Err("source-invalid: explicit profile bit required".into()),
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("ag-wsl-launch: source-invalid: Linux is required");
    std::process::exit(1);
}
