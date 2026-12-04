//! Concrete handoff between admission/preparation and the retained owner.
use crate::binary_profile::{WslLaunchProfile, WslTransport};
use crate::elevate::shell_quote;
use crate::settings::Settings;
use crate::windows_coordinator::{vendor_launch::VendorWslLaunch, session,
    child_environment::{receive_vendor_login_environment, VendorLoginEnvironment},
    windows_installation::{self, CheckedPath, LocalRelayObservation, NativeObjectId,
        PackageAssets, RuntimeRead, VendorLane, VendorLoginProducer}};
use std::borrow::Cow;
use std::ffi::OsString;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use crate::windows_coordinator::child_environment::VENDOR_LOGIN_ENVIRONMENT;

pub(crate) enum VendorAdmission {
    PassThrough { program: CheckedPath, launch: VendorWslLaunch, lane: VendorLane },
    Selected { read: RuntimeRead, lane: VendorLane, preparation: RuntimePreparationInput },
}

pub(crate) struct RuntimePreparationInput {
    pub(super) launch: VendorWslLaunch,
    pub(super) settings: Settings,
    pub(super) host_path: std::path::PathBuf,
    pub(super) host_native_id: NativeObjectId,
    pub(super) host_sha256: String,
    pub(super) revision: u64,
}

pub(crate) struct RuntimeRecipe {
    pub(super) program: CheckedPath,
    pub(super) launch: VendorWslLaunch,
    pub(super) launcher: String,
    pub(super) eligibility: bool,
    pub(super) transport: RuntimeTransport,
    pub(super) automatic: bool,
}

pub(super) enum RuntimeTransport {
    Disabled,
    Gateway(Option<session::SessionSpec>),
    DesktopRelay {
        admission: DesktopRelayAdmission,
        assets: PackageAssets,
        reused_helper: Option<crate::windows_coordinator::ExistingRuntimeHelper>,
    },
}

pub(super) struct DesktopRelayAdmission {
    distro: String,
    saved: [u8; 32],
    observer: LocalRelayObservation,
}

impl DesktopRelayAdmission {
    pub(super) fn receive(program: &CheckedPath, distro: &str, saved: [u8; 32],
        assets: &PackageAssets, cancel: &AtomicBool) -> Result<Self, String> {
        let admission = Self::receive_observer(distro, saved, cancel)?;
        admission.verify(program, assets, cancel)?;
        Ok(admission)
    }

    pub(super) fn receive_observer(distro: &str, saved: [u8; 32], cancel: &AtomicBool) -> Result<Self, String> {
        let observer = cancelled_or(windows_installation::observe_wsl_desktop_relay(cancel)
            .map_err(|error| format!("Mirrored WSL could not verify the Desktop relay owner: {error}")), cancel)?
            .filter(|value| value.desktop_endpoint().is_some())
            .ok_or("Mirrored WSL requires a qualified running Desktop loopback relay")?;
        Ok(Self { distro: distro.to_owned(), saved, observer })
    }

    pub(super) fn verify(&self, program: &CheckedPath, assets: &PackageAssets, cancel: &AtomicBool)
        -> Result<(), String> {
        self.recheck_intent(cancel)?;
        cancelled_or(crate::windows_coordinator::verify_desktop_relay(program, &self.distro, assets, &self.observer, cancel), cancel)?;
        self.recheck_intent(cancel)
    }

    pub(super) fn recheck(&self, program: &CheckedPath, cancel: &AtomicBool) -> Result<(), String> {
        if !cancelled_or(crate::windows_coordinator::mirrored_network_mode(program, &self.distro, cancel), cancel)? {
            return Err("WSL topology changed after Desktop relay qualification".into());
        }
        cancelled_or(crate::windows_coordinator::recheck_desktop_relay(&self.observer, cancel), cancel)?;
        self.recheck_intent(cancel)
    }

    pub(super) fn recheck_intent(&self, cancel: &AtomicBool) -> Result<(), String> {
        cancelled_or(Ok(()), cancel)?;
        let settings = crate::settings::receive_saved_intent(&self.saved)?;
        let selected = settings.wsl.as_ref().filter(|selection| selection.enabled)
            .ok_or("Mirrored WSL selection is no longer enabled")?;
        if selected.distros.iter().filter(|name| *name == &self.distro).count() != 1
            || !super::wants_transport(&settings) {
            return Err("Mirrored WSL relay intent differs".into());
        }
        Ok(())
    }
}

fn cancelled_or<T>(result: Result<T, String>, cancel: &AtomicBool) -> Result<T, String> {
    if cancel.load(Ordering::SeqCst) {
        return Err(match result {
            Err(reason) if reason.starts_with("Cancelled:") => reason,
            Err(reason) => format!("Cancelled: {reason}"),
            Ok(_) => "Cancelled: Desktop relay qualification interrupted".into(),
        });
    }
    result
}

fn vendor_guest_script(script: &str, login_environment: bool) -> Cow<'_, str> {
    if login_environment {
        // The native receiver has admitted the exact export-only serialization.
        // Keep the producer's semicolon ordering and the terminal exec status.
        format!(r#"eval "$AGY_WSL_ENV_EXPORTS"; unset AGY_WSL_ENV_EXPORTS; {script}"#).into()
    } else {
        script.into()
    }
}

fn guest_server_path(version: &str) -> String {
    format!(r#""$HOME/.antigravity-server/bin/"{}"/language_server""#, shell_quote(version))
}

fn passthrough_terminal(version: &str) -> String {
    format!(r#"ANTIGRAVITY_VSCODE_HOST=1 exec {} "$@""#, guest_server_path(version))
}

fn selected_terminal(launcher: &str, profile: WslLaunchProfile, automatic: bool,
    port: Option<u16>, version: &str) -> String {
    let port = port.map(|port| format!(" {port}")).unwrap_or_default();
    format!(r#"ANTIGRAVITY_VSCODE_HOST=1 exec {} --vendor-serve --profile {} {} {}{port} {} -- "$@""#,
        shell_quote(launcher), profile.eligibility_argument(), profile.transport.argument(),
        if automatic { "1" } else { "0" }, guest_server_path(version))
}

fn guest_shell_command(program: &Path, distro: &str, script: &str) -> Command {
    let mut command = Command::new(program);
    command.args(["-d", distro, "--exec", "sh", "-c", script, "sh"]);
    command
}

#[cfg(test)]
#[test]
fn vendor_guest_bootstrap_is_conditional_and_retains_the_terminal_command() {
    let terminal = r#"exec "$1" -- "$@""#;
    assert_eq!(vendor_guest_script(terminal, false), terminal);
    let prepared = vendor_guest_script(terminal, true);
    assert_eq!(prepared.strip_prefix(r#"eval "$AGY_WSL_ENV_EXPORTS"; unset AGY_WSL_ENV_EXPORTS; "#), Some(terminal));
}

#[cfg(test)]
#[test]
#[ignore = "explicit Git for Windows sh.exe and owned fixture parent; no WSL or Desktop process"]
fn vendor_login_terminal_preserves_exported_names_argv_and_exit_status() {
    use std::{fs, path::PathBuf};
    use windows_installation::{PathKind, PathPurpose};

    let shell = PathBuf::from(std::env::var_os("AG_VENDOR_LOGIN_FIXTURE_SH")
        .expect("explicit Git for Windows sh.exe required"));
    let shell = CheckedPath::open(&shell, PathKind::File, PathPurpose::Executable).unwrap();
    assert!(shell.as_path().file_name().is_some_and(|name| name.eq_ignore_ascii_case("sh.exe")));
    let parent = PathBuf::from(std::env::var_os("AG_VENDOR_LOGIN_FIXTURE_PARENT")
        .expect("explicit owned fixture parent required"));
    let root = windows_installation::rollback_fixture_directory(&parent).unwrap();
    let msys_path = |path: &Path| {
        let windows = path.to_str().unwrap().replace('\\', "/");
        let (drive, suffix) = windows.split_once(":/").expect("ordinary Windows drive path");
        assert!(drive.len() == 1 && drive.as_bytes()[0].is_ascii_alphabetic());
        format!("/{}/{suffix}", drive.to_ascii_lowercase())
    };
    let home = msys_path(&root);
    let version = "fixture's-version";
    let guest_binary = root.join(".antigravity-server/bin").join(version).join("language_server");
    let launcher = root.join("fixture's-launcher");
    fs::create_dir_all(guest_binary.parent().unwrap()).unwrap();
    let probe = br#"#!/bin/sh
printf '%s\n' "$agLauncher" "$agEligibility" "$agTransport" "$agAutomatic" "$agVersion" "$agPort"
printf 'carrier:%s\n' "${AGY_WSL_ENV_EXPORTS+present}"
printf 'routing:%s\n' "$AG_WSLPROXY"
printf 'arg:%s\n' "$@"
printf '%s\n' 'fixture-stderr' >&2
exit 23
"#;
    windows_installation::write_deployment_data(&guest_binary, probe).unwrap();
    windows_installation::write_deployment_data(&launcher, probe).unwrap();
    let launcher = msys_path(&launcher);
    let source = msys_path(&guest_binary);
    let payload = "export agLauncher='user-launcher'\nexport agEligibility='user-eligibility'\n\
        export agTransport='user-transport'\nexport agAutomatic='user-automatic'\n\
        export agVersion='user-version'\nexport agPort='first line\nquote'\\''d line'\n\
        export AG_WSLPROXY='user-routing'";
    let inherited = [(VENDOR_LOGIN_ENVIRONMENT.into(), payload.into()),
        ("WSLENV".into(), "AGY_WSL_ENV_EXPORTS/u".into())];
    let server = ["two words", "", "--opaque"];
    let mut selected_args = vec!["--vendor-serve", "--profile", "1",
        WslTransport::DesktopRelay.argument(), "1", "53129", source.as_str(), "--"];
    selected_args.extend(server);
    let ordinary_names = [
        ("agLauncher", "user-launcher"), ("agEligibility", "user-eligibility"),
        ("agTransport", "user-transport"), ("agAutomatic", "user-automatic"),
        ("agVersion", "user-version"), ("agPort", "first line\nquote'd line"),
    ];
    for (selected, terminal, argv) in [
        (false, passthrough_terminal(version), server.to_vec()),
        (true, selected_terminal(&launcher,
            WslLaunchProfile { eligibility: true, transport: WslTransport::DesktopRelay }, true,
            Some(53129), version), selected_args),
    ] {
        for (imports, carrier) in [(false, false), (true, false), (true, true)] {
            let environment = if carrier { inherited.as_slice() } else { &[][..] };
            let login_environment = receive_vendor_login_environment(environment, (imports, ())).unwrap();
            let script = vendor_guest_script(&terminal, login_environment.prepares_guest());
            let mut command = Command::new(shell.as_path());
            command.env_clear().env("HOME", &home).env("AG_WSLPROXY", "checked-routing")
                .args(["-c", script.as_ref(), "sh"]).args(&server);
            if !carrier {
                // These arrive already exported through another WSLENV
                // channel. Only the terminal script runs in the guest.
                command.envs(ordinary_names);
            }
            login_environment.bind_child(&mut command,
                if selected { WslTransport::DesktopRelay } else { WslTransport::Disabled });
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(23));
            assert_eq!(String::from_utf8_lossy(&output.stderr).trim_end(), "fixture-stderr");
            let mut expected = "user-launcher\nuser-eligibility\nuser-transport\nuser-automatic\nuser-version\nfirst line\nquote'd line\ncarrier:\n".to_owned();
            expected.push_str(if carrier && !selected { "routing:user-routing\n" } else { "routing:checked-routing\n" });
            for arg in &argv { expected.push_str(&format!("arg:{arg}\n")); }
            assert_eq!(String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n"), expected,
                "selected={selected}, imports={imports}, carrier={carrier}");
        }
    }
}

#[cfg(test)]
#[test]
#[ignore = "explicit owned fixture parent; builds commands without spawning"]
fn runtime_recipe_uses_final_transport_for_terminal_and_carrier() {
    use crate::wsl_direct_gateway_auth::GatewayCredential;
    use sha2::{Digest, Sha256};
    use std::{net::{Ipv4Addr, SocketAddrV4}, path::PathBuf};
    use windows_installation::{PathKind, PathPurpose};

    let parent = PathBuf::from(std::env::var_os("AG_VENDOR_LOGIN_FIXTURE_PARENT")
        .expect("explicit owned fixture parent required"));
    let root = windows_installation::rollback_fixture_directory(&parent).unwrap();
    let program = root.join("fixture.exe");
    let helper = b"synthetic WSL helper, never executed";
    let helper_hash = format!("{:x}", Sha256::digest(helper));
    for (leaf, bytes) in [
        ("fixture.exe", b"MZ synthetic host, never executed".as_slice()),
        ("ag_wsl_launch", helper.as_slice()),
        ("helper.sha256", helper_hash.as_bytes()),
        ("install-helper.sh", include_bytes!("../../wsl/install-helper.sh").as_slice()),
    ] {
        windows_installation::write_deployment_data(&root.join(leaf), bytes).unwrap();
    }
    let owned = CheckedPath::open(&program, PathKind::File, PathPurpose::Executable).unwrap();
    let relay = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53129);
    let gateway = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 8), 53129);
    let credential = GatewayCredential::fixture(8);
    let make_transport = |kind| match kind {
        WslTransport::Disabled => RuntimeTransport::Disabled,
        WslTransport::Gateway => RuntimeTransport::Gateway(None),
        WslTransport::DesktopRelay => RuntimeTransport::DesktopRelay {
            admission: DesktopRelayAdmission {
                distro: "fixture".into(), saved: [0; 32],
                observer: LocalRelayObservation::desktop_fixture(relay, owned.native_id()),
            },
            assets: PackageAssets::receive(&owned, Some(&helper_hash)).unwrap(),
            reused_helper: None,
        },
    };
    let payload = "export AG_WSLPROXY='user gateway'\nexport NOTE='first\nsecond'\nexport AG_LS_PROXY='user relay'";
    let inherited = [(VENDOR_LOGIN_ENVIRONMENT.into(), payload.into()),
        ("WSLENV".into(), "AGY_WSL_ENV_EXPORTS/u".into())];
    for (initial, actual) in [
        (WslTransport::Disabled, WslTransport::Gateway),
        (WslTransport::Gateway, WslTransport::Disabled),
        (WslTransport::Disabled, WslTransport::DesktopRelay),
        (WslTransport::DesktopRelay, WslTransport::Disabled),
    ] {
        let (desktop, producer) = VendorLoginProducer::fixture(&root,
            CheckedPath::open(&program, PathKind::File, PathPurpose::Executable).unwrap()).unwrap();
        let mut recipe = RuntimeRecipe {
            program: CheckedPath::open(&program, PathKind::File, PathPurpose::Executable).unwrap(),
            launch: VendorWslLaunch { desktop, vendor_pid: 1, distro: "fixture".into(),
                server_version: "2.38.0".into(),
                source_contract: "$HOME/.antigravity-server/bin/2.38.0/language_server".into(),
                server_args: vec!["plain argument".into(), "".into()] },
            launcher: "/fixture/helper".into(), eligibility: true, transport: make_transport(initial),
            automatic: false,
        };
        let login = receive_vendor_login_environment(&inherited, (true, producer)).unwrap();
        recipe.transport = make_transport(actual);
        let endpoint = (actual == WslTransport::Gateway)
            .then_some(session::AuthenticatedEndpoint { endpoint: gateway, credential: &credential });
        let (command, _producer) = recipe.command(endpoint, &inherited, login).unwrap();
        let argv = command.get_args().map(|arg| arg.to_str().unwrap()).collect::<Vec<_>>();
        let expected_profile = match actual {
            WslTransport::Disabled => "--vendor-serve --profile 1 0 0 ",
            WslTransport::Gateway => "--vendor-serve --profile 1 1 0 ",
            WslTransport::DesktopRelay => "--vendor-serve --profile 1 desktop-relay 0 53129 ",
        };
        assert!(argv[5].contains(expected_profile));
        assert_eq!(&argv[7..], ["plain argument", ""].as_slice());
        let value = |key| command.get_envs().find_map(|(name, value)| {
            (name == key).then(|| value.unwrap().to_str().unwrap())
        });
        let filtered = if actual == WslTransport::Disabled { payload } else { "export NOTE='first\nsecond'" };
        assert_eq!(value(VENDOR_LOGIN_ENVIRONMENT), Some(filtered));
        let checked_gateway = credential.proxy_url(gateway);
        assert!(value("AG_WSLPROXY") == (actual == WslTransport::Gateway).then_some(checked_gateway.as_str()));
        assert_eq!(value("AG_LS_PROXY"), (actual == WslTransport::DesktopRelay).then_some("http://127.0.0.1:53129"));
    }
}

#[cfg(test)]
#[test]
fn cancelled_relay_qualification_retains_the_underlying_diagnostic() {
    let cancel = AtomicBool::new(true);
    assert_eq!(cancelled_or(Err::<(), _>("private metadata stopped".into()), &cancel).unwrap_err(),
        "Cancelled: private metadata stopped");
    assert!(cancelled_or(Ok(()), &cancel).unwrap_err().starts_with("Cancelled:"));
}

impl RuntimeRecipe {
    pub(crate) fn take_gateway(&mut self) -> Option<session::SessionSpec> {
        match &mut self.transport {
            RuntimeTransport::Gateway(spec) => spec.take(),
            _ => None,
        }
    }

    pub(crate) fn recheck_before_spawn(&self, cancel: &AtomicBool) -> Result<(), String> {
        if let RuntimeTransport::DesktopRelay { admission, assets, reused_helper } = &self.transport {
            admission.verify(&self.program, assets, cancel)?;
            if let Some(helper) = reused_helper {
                helper.recheck(&self.program, &self.launch.distro, assets, cancel)?;
                admission.recheck_intent(cancel)?;
            }
        }
        Ok(())
    }

    /// Only the final actual WSL consumer receives the original streams. All
    /// preparation is already received through private metadata channels.
    pub(crate) fn command(&self, endpoint: Option<session::AuthenticatedEndpoint<'_>>, inherited: &[(OsString, OsString)],
        login_environment: VendorLoginEnvironment<VendorLoginProducer>) -> Result<(Command, VendorLoginProducer), String> {
        self.program.recheck()?;
        let profile = WslLaunchProfile { eligibility: self.eligibility, transport: match &self.transport {
            RuntimeTransport::Disabled => WslTransport::Disabled,
            RuntimeTransport::Gateway(_) => WslTransport::Gateway,
            RuntimeTransport::DesktopRelay { .. } => WslTransport::DesktopRelay,
        } };
        let desktop_endpoint = match &self.transport {
            RuntimeTransport::DesktopRelay { admission, .. } => Some(admission.observer.desktop_endpoint()
                .ok_or("qualified Desktop relay endpoint required")?.0),
            _ => None,
        };
        // Only fixed launch metadata is shell-quoted. The terminal does not
        // overwrite inherited or imported names with scratch assignments.
        let terminal = selected_terminal(&self.launcher, profile, self.automatic,
            desktop_endpoint.map(|addr| addr.port()), &self.launch.server_version);
        let script = vendor_guest_script(&terminal, login_environment.prepares_guest());
        let mut command = guest_shell_command(self.program.as_path(), &self.launch.distro, &script);
        command.args(&self.launch.server_args);
        use crate::windows_coordinator::child_environment::{plan_authenticated_child_environment, plan_desktop_relay_environment};
        let plan = match &self.transport {
            RuntimeTransport::Gateway(_) => {
                let received = endpoint.ok_or("authenticated gateway endpoint required")?;
                Some(plan_authenticated_child_environment(inherited, received.endpoint, received.credential))
            }
            RuntimeTransport::DesktopRelay { .. } if endpoint.is_none() => {
                Some(plan_desktop_relay_environment(inherited, desktop_endpoint.ok_or("qualified Desktop relay endpoint required")?))
            }
            RuntimeTransport::Disabled if endpoint.is_none() => None,
            _ => return Err("unselected transport endpoint".into()),
        }.transpose().map_err(|_| "private WSL environment binding conflict")?;
        let environment = plan.as_ref().map_or(inherited, |plan| plan.environment());
        command.env_clear().envs(environment.iter().cloned());
        let producer = login_environment.bind_child(&mut command, profile.transport);
        if profile.transport == WslTransport::DesktopRelay && command.get_envs().count() != environment.len() {
            return Err("private WSL environment binding conflict".into());
        }
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
        Ok((command, producer))
    }
}

pub(crate) fn passthrough_command(program: &CheckedPath, launch: &VendorWslLaunch, lane: &VendorLane)
    -> Result<(Command, VendorLoginProducer), String> {
    program.recheck()?;
    let inherited: Vec<_> = std::env::vars_os().collect();
    let login_environment = receive_vendor_login_environment(&inherited, lane.pin_login_producer(None)?)?;
    let terminal = passthrough_terminal(&launch.server_version);
    let script = vendor_guest_script(&terminal, login_environment.prepares_guest());
    let mut command = guest_shell_command(program.as_path(), &launch.distro, &script);
    command.args(&launch.server_args);
    let producer = login_environment.bind_child(&mut command, WslTransport::Disabled);
    use std::os::windows::process::CommandExt;
    command.creation_flags(0x0800_0000);
    Ok((command, producer))
}
