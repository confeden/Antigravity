extern crate winres;

use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::Path;

#[cfg(windows)]
#[path = "src/wsl_direct/windows_installation/desktop_relay_build.rs"]
mod desktop_relay_build;

/// Reads a `const NAME: &str = "..."` literal straight out of src/canary.rs, so
/// the source stays the single source of truth for the build script, the binary
/// and tools/canary_check.py alike (same pattern as LICENSE_BASE_SECRET).
fn const_from_canary_rs(src: &str, name: &str) -> String {
    let needle = format!("pub const {}: &str = \"", name);
    let start = src
        .find(&needle)
        .unwrap_or_else(|| panic!("{} not found in src/canary.rs", name))
        + needle.len();
    let rest = &src[start..];
    let end = rest
        .find('"')
        .unwrap_or_else(|| panic!("unterminated {} literal in src/canary.rs", name));
    rest[..end].to_string()
}

/// Bakes `plain` into `OUT_DIR/<out_name>` as an AES-256-GCM blob under the
/// given const prefix, with a key and nonce drawn fresh for this build.
///
/// Two private things need exactly this treatment - the relay credential and the
/// built-in exit list - and a second copy of the cipher setup is a second place
/// to get it wrong. Neither the key nor the plaintext is in any committed source;
/// the honest ceiling is unchanged (D8), this keeps them off a `strings` dump.
fn bake_secret(out_name: &str, prefix: &str, plain: &str) {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut key).expect("random key");
    getrandom::getrandom(&mut nonce).expect("random nonce");
    let ct = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key))
        .encrypt(Nonce::from_slice(&nonce), plain.as_bytes())
        .expect("encrypt build secret");
    let bytes = |b: &[u8]| {
        b.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let out = Path::new(&env::var("OUT_DIR").expect("OUT_DIR unset")).join(out_name);
    fs::write(
        &out,
        format!(
            "pub const {p}_KEY: [u8; 32] = [{}];\n\
             pub const {p}_NONCE: [u8; 12] = [{}];\n\
             pub const {p}_CT: &[u8] = &[{}];\n",
            bytes(&key),
            bytes(&nonce),
            bytes(&ct),
            p = prefix
        ),
    )
    .unwrap_or_else(|e| panic!("failed to write {}: {}", out_name, e));
}

/// Must stay identical to canary::token_for() and to tools/canary_check.py.
fn token_for(seed: &str, sep: &str, version: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    hasher.update(sep.as_bytes());
    hasher.update(version.as_bytes());
    let hex = hex::encode(hasher.finalize()).to_uppercase();
    format!("AGU-{}-{}-{}", &hex[0..5], &hex[5..10], &hex[10..15])
}

fn main() {
    println!("cargo:rerun-if-changed=src/canary.rs");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=AG_FULL_VERSION");
    println!("cargo:rerun-if-env-changed=AG_WSL_HELPER_SHA256");
    println!("cargo:rustc-check-cfg=cfg(wsl_activation_bridge)");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // The Windows package binds the selected sibling Linux helper by its digest.
        if let Some(value) = env::var_os("AG_WSL_HELPER_SHA256") {
            let value = value.into_string().expect("AG_WSL_HELPER_SHA256 must be text");
            let value = value.trim().to_ascii_lowercase();
            assert!(
                value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "AG_WSL_HELPER_SHA256 must be one SHA-256 digest"
            );
            println!("cargo:rustc-env=AG_WSL_EXPECTED_HELPER_SHA256={value}");
            #[cfg(windows)]
            desktop_relay_build::compile();
        }
    }

    if let Ok(full_ver) = env::var("AG_FULL_VERSION") {
        let trimmed = full_ver.trim();
        if !trimmed.is_empty() {
            println!("cargo:rustc-env=AG_FULL_VERSION={}", trimmed);
        }
    }

    let version = env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let canary_src = fs::read_to_string("src/canary.rs").expect("src/canary.rs is missing");
    let seed = const_from_canary_rs(&canary_src, "CANARY_SEED");
    let sep = const_from_canary_rs(&canary_src, "CANARY_SEP");
    let static_canary = const_from_canary_rs(&canary_src, "STATIC_CANARY");
    let release_token = token_for(&seed, &sep, &version);

    // Emitted for canary.rs to include!(), so the token itself is a literal in
    // .rdata rather than something computed at runtime - a plain `strings` dump
    // of an unpacked binary shows it.
    let out = Path::new(&env::var("OUT_DIR").expect("OUT_DIR unset")).join("canary_gen.rs");
    fs::write(
        &out,
        format!(
            "/// Canary for this exact release, derived from CANARY_SEED + version.\n\
             pub const RELEASE_TOKEN: &str = \"{}\";\n",
            release_token
        ),
    )
    .expect("failed to write canary_gen.rs");

    // Visible to anyone running the build, and to build_rust.py's release log.
    println!(
        "cargo:warning=release canary {} (v{})",
        release_token, version
    );

    // The fast relay route's whole method lives in the gitignored `src/relay.rs`
    // and is compiled in only when it AND the credential file are present (owner
    // build) - the `relay` cfg. A public clone lacks both, builds under
    // `cfg(not(relay))`, and runs the DNS route. The credential is AES-256-GCM
    // encrypted here with a random per-build key; neither the key nor the method
    // is in any committed source. This is not un-reversible (agy's AES-GCM vault
    // was reversed, and so can an official binary): it keeps the method off the
    // public repo and off a `strings` dump of the packed binary.
    println!("cargo::rustc-check-cfg=cfg(relay)");
    println!("cargo:rerun-if-changed=.relay_key");
    println!("cargo:rerun-if-changed=src/relay.rs");
    // Off by default since 2.22.0: xbox took the relay down (2026-10-09 - its
    // address now serves an unrelated nginx and answers CONNECT with 400), so the
    // route only cost a failed handshake before benching itself. The files stay
    // local; `AG_WITH_RELAY=1` compiles the route back in if it returns.
    println!("cargo:rerun-if-env-changed=AG_WITH_RELAY");
    let relay = std::env::var("AG_WITH_RELAY").is_ok_and(|v| v == "1")
        && Path::new("src/relay.rs").exists()
        && Path::new(".relay_key").exists();
    if relay {
        println!("cargo:rustc-cfg=relay");
        let cred = fs::read_to_string(".relay_key")
            .expect("read .relay_key")
            .trim()
            .to_string();
        bake_secret("relay_gen.rs", "RELAY", &cred);
    }

    // The built-in exits - third-party CONNECT proxies that already come out in a
    // permitted region, so they lift the gate with no DNS trickery at all. Same
    // arrangement as the relay for the same reason: the *method* is unremarkable
    // (a plain CONNECT, which upstream.rs already speaks in public source), so
    // what is private is the address list. `.exits` holds it, `src/exits.rs` uses
    // it, both are gitignored, and a public clone compiles `cfg(not(exits))` and
    // takes the routes below.
    println!("cargo::rustc-check-cfg=cfg(exits)");
    println!("cargo:rerun-if-changed=.exits");
    println!("cargo:rerun-if-changed=src/exits.rs");
    // Comments and blank lines are stripped here rather than at runtime, so
    // nothing but addresses is ever inside the binary. A list with no address
    // left (every exit measured dead and struck off) is the same as no file: the
    // route compiles out like it does in a public clone, instead of failing the
    // build.
    let exit_list = if Path::new("src/exits.rs").exists() && Path::new(".exits").exists() {
        fs::read_to_string(".exits")
            .expect("read .exits")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        String::new()
    };
    let exits = !exit_list.is_empty();
    if exits {
        println!("cargo:rustc-cfg=exits");
        bake_secret("exits_gen.rs", "EXITS", &exit_list);
    }

    println!("cargo:rerun-if-changed=.group");
    let group = if Path::new(".group").exists() {
        let list = fs::read_to_string(".group").expect("read .group");
        let cleaned = list
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        bake_secret("group_gen.rs", "GROUP", &cleaned);
        !cleaned.is_empty()
    } else {
        bake_secret("group_gen.rs", "GROUP", "");
        false
    };

    // Which private routes this build actually got. Printed because the failure
    // mode is silent: a release built with one of the files missing works fine
    // and is simply slower, which is exactly the kind of thing that ships.
    println!(
        "cargo:warning=private routes: relay={} exits={} group={}",
        relay, exits, group
    );

    if env::var("CARGO_CFG_TARGET_OS").unwrap() == "windows" {
        let mut res = winres::WindowsResource::new();
        res.set_icon("icon.ico");
        res.set("FileDescription", "AI Unlocker");
        res.set("ProductName", "AI Unlocker");
        res.set("LegalCopyright", "Brent t.me/nova_txt");
        // Copyright management information in the version resource: survives
        // UPX (the resource directory stays readable on the packed file) and is
        // visible in the file's Properties dialog without any tooling.
        res.set(
            "LegalTrademarks",
            "AI Unlocker (c) 2026 Brent - github.com/confeden/Antigravity",
        );
        res.set(
            "Comments",
            &format!(
                "AI Unlocker (c) 2026 Brent, t.me/nova_txt. \
                 Origin: github.com/confeden/Antigravity. \
                 Source-Available Restricted Use License - derivative works not permitted. \
                 mark {} build {}",
                static_canary, release_token
            ),
        );
        let full_version = env::var("AG_FULL_VERSION").unwrap_or_else(|_| version.clone());
        res.set("FileVersion", &full_version);
        res.set("ProductVersion", &full_version);
        res.compile().unwrap();
    }
}
