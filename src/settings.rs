//! What the user switched on, remembered between runs.
//!
//! The old build had no such file: state lived only in the system (an NRPT rule
//! either exists or does not) and the menu asked again every time. A switch UI
//! needs both — the *system* answers "is it on right now", this answers "is it
//! on because the user asked for it", which is what lets the app put a switch
//! back where the user left it and re-apply after a reboot wiped something.
//!
//! Deliberately best-effort: a missing or corrupt file is a fresh `Settings`,
//! never an error the user has to deal with.
//!
//! Lives in `dns_forwarder::log_dir()`, next to `upstream.txt`, and for the same
//! reason: the relay task runs **as this user** under an S4U principal, not as
//! SYSTEM, so per-user state is exactly what both processes can reach. It is
//! also why the provider deny-list needs no second copy anywhere — one file,
//! re-read rather than cached, is the pattern `upstream::configured` already
//! set (src/upstream.rs:286).

use serde::{Deserialize, Serialize};
#[cfg(windows)]
use serde_json::value::RawValue;
#[cfg(windows)]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
#[cfg(windows)]
use std::sync::Arc;
#[cfg(not(test))]
use std::time::Duration;
use std::time::Instant;

const FILE_NAME: &str = "settings.json";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

#[cfg(windows)]
#[derive(Clone, Serialize)]
#[serde(transparent)]
struct LegacyWslJson(serde_json::Value);

#[cfg(windows)]
impl std::fmt::Debug for LegacyWslJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<legacy WSL JSON>")
    }
}

#[cfg(windows)]
#[derive(Clone, Copy)]
struct StartupDeclineProof {
    saved_sha256: [u8; 32],
    before: bool,
    after: bool,
}

#[cfg(windows)]
#[derive(Clone, Default)]
struct StartupDeclineMigration(Arc<Mutex<Option<StartupDeclineProof>>>);

#[cfg(windows)]
impl std::fmt::Debug for StartupDeclineMigration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<startup decline migration>")
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum StoredWsl {
    #[default]
    Missing,
    Null,
    Valid,
    Invalid,
}

#[cfg(windows)]
#[derive(Clone, Default)]
enum SettingsVersion {
    #[default]
    Unobserved,
    Missing,
    File(Arc<[u8]>),
}

#[cfg(windows)]
pub(crate) enum SettingsSaveOutcome {
    Saved,
    OrdinaryNotPublished(String),
    GuardRefused(String),
    PublishedUnconfirmed(String),
    Unknown(String),
}

#[cfg(windows)]
#[derive(Clone, Copy)]
enum SettingsWriteScope {
    Ordinary,
    WslProtected,
}

#[cfg(windows)]
use crate::windows_coordinator::windows_installation::RollbackSettingsScope;

#[cfg(windows)]
enum SettingsSaveAdmission {
    Unscoped,
    RecreateMissing,
    Rollback(RollbackSettingsScope),
}

#[cfg(windows)]
enum SettingsRefusal {
    OrdinaryIo,
    Guard,
}

#[cfg(windows)]
enum SettingsSaveFailure {
    NotPublished(SettingsRefusal, String),
    PublishedUnconfirmed(String),
    Unknown(String),
}

#[cfg(windows)]
impl SettingsSaveFailure {
    fn guard(message: String) -> Self {
        Self::NotPublished(SettingsRefusal::Guard, message)
    }

    fn write_io(scope: SettingsWriteScope, message: String) -> Self {
        match scope {
            SettingsWriteScope::Ordinary => Self::NotPublished(SettingsRefusal::OrdinaryIo, message),
            SettingsWriteScope::WslProtected => Self::guard(message),
        }
    }

    fn from_publication_error(scope: SettingsWriteScope, published: Option<bool>, write_io: bool, message: String) -> Self {
        match published {
            Some(true) => Self::PublishedUnconfirmed(message),
            None => Self::Unknown(message),
            Some(false) if write_io => Self::write_io(scope, message),
            Some(false) => Self::guard(message),
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::NotPublished(_, message) | Self::PublishedUnconfirmed(message) | Self::Unknown(message) => message,
        }
    }

    fn into_outcome(self) -> SettingsSaveOutcome {
        match self {
            Self::NotPublished(SettingsRefusal::OrdinaryIo, message) => SettingsSaveOutcome::OrdinaryNotPublished(message),
            Self::NotPublished(SettingsRefusal::Guard, message) => SettingsSaveOutcome::GuardRefused(message),
            Self::PublishedUnconfirmed(message) => SettingsSaveOutcome::PublishedUnconfirmed(message),
            Self::Unknown(message) => SettingsSaveOutcome::Unknown(message),
        }
    }
}

#[cfg(windows)]
#[derive(Default)]
struct SettingsObservation(Mutex<SettingsVersion>);

#[cfg(windows)]
impl Clone for SettingsObservation {
    fn clone(&self) -> Self {
        // A clone carries its own base version. Saving one clone cannot rebase another.
        Self(Mutex::new(self.0.lock().map(|version| version.clone()).unwrap_or_default()))
    }
}

#[cfg(windows)]
impl std::fmt::Debug for SettingsObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<settings observation>")
    }
}

#[cfg(windows)]
impl SettingsObservation {
    fn check(&self, saved: Option<&SavedWslIntent>) -> Result<(), String> {
        let version = self.0.lock().map_err(|_| "Settings observation unavailable")?;
        match (&*version, saved) {
            (SettingsVersion::Missing, None) => Ok(()),
            (SettingsVersion::File(bytes), Some(saved)) if bytes.as_ref() == saved.raw.as_slice() => Ok(()),
            _ => Err("Settings changed since they were read".into()),
        }
    }

    fn check_ordinary_slot(&self, saved: Option<&SavedWslIntent>) -> Result<(), String> {
        let version = self.0.lock().map_err(|_| "Settings observation unavailable")?;
        match (&*version, saved) {
            (SettingsVersion::Missing, _) | (SettingsVersion::File(_), Some(_)) => Ok(()),
            _ => Err("Settings file availability changed since it was read".into()),
        }
    }

    fn observed_wsl_free(&self, allow_missing: bool) -> Result<bool, String> {
        let version = self.0.lock().map_err(|_| "Settings observation unavailable")?;
        match &*version {
            SettingsVersion::File(bytes) => {
                let saved = SavedWslIntent { raw: bytes.to_vec() };
                Ok(definitely_no_wsl(&saved.decode_ordinary()?))
            }
            SettingsVersion::Missing => Ok(allow_missing),
            SettingsVersion::Unobserved => Ok(false),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// A missing field preserves the intent of settings written before WSL support.
    #[cfg(windows)]
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub wsl: Option<crate::wsl_api::WslPreferences>,

    #[cfg(windows)]
    #[serde(skip)]
    stored_wsl: StoredWsl,
    #[cfg(windows)]
    #[serde(skip)]
    observation: SettingsObservation,

    // Legacy WSL metadata retained during saves. A present JSON null stays present.
    #[cfg(windows)]
    #[serde(
        rename = "transport_profile",
        skip_deserializing,
        skip_serializing_if = "Option::is_none"
    )]
    legacy_transport_profile: Option<LegacyWslJson>,
    #[cfg(windows)]
    #[serde(
        rename = "builtin_exits",
        skip_deserializing,
        skip_serializing_if = "Option::is_none"
    )]
    legacy_builtin_exits: Option<LegacyWslJson>,

    /// Switch 1: the client patch that lifts the account-region block.
    pub client_patch: bool,

    /// Patch Antigravity by itself: a fresh install as much as one an update
    /// wiped (D27).
    ///
    /// Read by the *watchdog process*, not just the window, which is why it goes
    /// through `auto_patch_wanted()` and its cache rather than being consulted
    /// from an in-memory `Settings` the watchdog never sees.
    pub auto_patch: bool,

    #[serde(default)]
    pub group_key: String,

    // Preserve saved keys in existing settings for users who run an older build.
    #[serde(
        default,
        rename = "license_key",
        skip_serializing_if = "String::is_empty"
    )]
    legacy_license_key: String,

    /// When the group code and the user's own proxy were last set (unix
    /// seconds, 0 = never). The one added later goes first in the route table
    /// (owner, 2026-10-05).
    #[serde(default)]
    pub group_key_at: u64,
    #[serde(default)]
    pub own_proxy_at: u64,

    /// The user switched the client patch **off** on purpose.
    ///
    /// The one thing auto-patch must never do is put back a patch the user took
    /// off (G38), so that wish is kept here and not read off `client_patch`:
    /// `client_patch` false is also every machine that simply has not patched
    /// yet - which is exactly who auto-patch is for. Gating on it left a fresh
    /// Desktop 2.15.0 unpatched with auto-patch on, and its window came up black
    /// (owner, 2026-09-19).
    pub patch_declined: bool,

    /// Read from a file written before `patch_declined` existed, so the field
    /// above is `parse`'s conservative guess rather than something the user
    /// said. The window settles it once at start (`ops::settle_decline`) and
    /// saves it. Never written to the file.
    #[serde(skip)]
    pub decline_unrecorded: bool,

    #[cfg(windows)]
    #[serde(skip)]
    startup_decline_migration: StartupDeclineMigration,

    /// Switch 2 and its parts. The master switch is not stored separately: it is
    /// on when any of its parts is, which keeps one truth instead of two.
    pub dns: bool,
    pub local_proxy: bool,
    pub group_proxy: bool,

    /// Diagnostics only, set by hand in `settings.json`, never by the window:
    /// the one route the gate hosts may take (`own`, `group`, `exits`, `relay`,
    /// `direct`, `vpn`), so a measurement can say which path it timed. Empty =
    /// the normal route table. A named route that is not usable yields no route
    /// at all rather than quietly measuring another one.
    #[serde(default)]
    pub debug_route: String,

    /// Providers the user turned off by name. A deny-list rather than an
    /// allow-list on purpose: a provider added in a later release is then on by
    /// default instead of silently missing from everyone's saved settings.
    pub disabled_providers: Vec<String>,

    /// The user's own DNS server(s) for the bypass: IPv4 addresses separated by
    /// spaces, commas or semicolons. They join the pool as one more provider
    /// («свой DNS»): raced with the others, every answer judged against the
    /// reference resolver, so a server that does not substitute the gate hosts
    /// costs nothing. Empty means the slot is unused.
    #[serde(default)]
    pub custom_dns: String,

    /// Whether every enabled provider may answer, or only the first one.
    ///
    /// On (the default) is what the pool was built for: each query is raced and
    /// the answer verified against a reference resolver, so a provider that
    /// silently drops a name costs nothing. Off pins the layer to the first
    /// enabled provider in pool order - for a user who wants exactly one service
    /// seeing their lookups, at the price of having no fallback when it stops
    /// substituting.
    pub rotate_providers: bool,

    /// The user's own order for the DNS pool, by name.
    ///
    /// Empty means the compiled order, which is ordered by measured substitution.
    /// It matters most with rotation off, where the *first* enabled provider is
    /// the only one asked - so being able to say which one that is is the point.
    /// Names not listed here keep their compiled position after the listed ones,
    /// so a provider added in a later release is never silently dropped.
    pub provider_order: Vec<String>,

    /// Unused since D25 (`2.14.0_1`): the rules are installed whatever the
    /// tunnel does, and the relay decides at runtime what they answer. Kept so
    /// a file written by an older build still loads, and an older build reading
    /// a newer file still finds its field.
    pub vpn_detect: bool,

    /// No longer a switch: the certificate of a substituted address is always
    /// verified, and an address that passed is trusted for a day (`resolvers.rs`,
    /// `TLS_VERIFIED_FOR`). Stays in the file so an older build still finds it.
    #[allow(dead_code)]
    pub verify_tls: bool,

    /// The user's own HTTP proxy ("bring your own exit"). Kept even while off so
    /// flipping the switch back does not mean typing it again.
    pub own_proxy: String,
    pub own_proxy_enabled: bool,

    /// Installs the user pointed at by hand, on top of the ones found by the
    /// scan (the pencil next to each path).
    pub manual_paths: Vec<PathBuf>,

    /// UI color theme preference (`system`, `light`, or `dark`).
    #[serde(default)]
    pub theme: ThemeMode,
}

impl Default for Settings {
    fn default() -> Self {
        // The built-in bypass ships on. Optional proxies need user configuration.
        Self {
            #[cfg(windows)]
            wsl: None,
            #[cfg(windows)]
            stored_wsl: StoredWsl::Missing,
            #[cfg(windows)]
            observation: SettingsObservation::default(),
            #[cfg(windows)]
            legacy_transport_profile: None,
            #[cfg(windows)]
            legacy_builtin_exits: None,
            client_patch: false,
            auto_patch: true,
            group_key: String::new(),
            legacy_license_key: String::new(),
            group_key_at: 0,
            own_proxy_at: 0,
            patch_declined: false,
            decline_unrecorded: false,
            #[cfg(windows)]
            startup_decline_migration: StartupDeclineMigration::default(),
            dns: true,
            local_proxy: true,
            group_proxy: false,
            debug_route: String::new(),
            disabled_providers: Vec::new(),
            custom_dns: String::new(),
            rotate_providers: true,
            provider_order: Vec::new(),
            vpn_detect: true,
            verify_tls: true,
            own_proxy: String::new(),
            own_proxy_enabled: false,
            manual_paths: Vec::new(),
            theme: ThemeMode::System,
        }
    }
}

impl Settings {
    pub fn load() -> Self {
        match read() {
            Read::Parsed(s) => s,
            Read::Missing => Self::missing(),
            #[cfg(windows)]
            Read::Unlocated => Self::default(),
            Read::Broken => Self::unreadable(),
        }
    }

    /// Fresh settings for a caller reconciling an uncertain save outcome.
    #[cfg(windows)]
    pub(crate) fn load_confirmed() -> Result<Self, String> {
        let path = path().ok_or("Settings path unavailable")?;
        Self::load_confirmed_with(|| SavedWslIntent::read_confirmed_if_exists(&path))
    }

    #[cfg(windows)]
    fn load_confirmed_with(read: impl FnOnce() -> Result<Option<SavedWslIntent>, String>) -> Result<Self, String> {
        match read()? {
            Some(saved) => saved.decode_ordinary(),
            None => Ok(Self::missing()),
        }
    }

    fn missing() -> Self {
        Self {
            #[cfg(windows)]
            observation: SettingsObservation(Mutex::new(SettingsVersion::Missing)),
            ..Self::default()
        }
    }

    /// What a file that exists but cannot be read stands for: the defaults,
    /// minus the one that acts on the user's files by itself. With saves atomic
    /// a broken file is real damage, and it may have been a user's "patch off".
    fn unreadable() -> Self {
        Self {
            patch_declined: true,
            ..Self::default()
        }
    }

    /// Best-effort write. A failure here must never block an action the user
    /// asked for, so it is reported as a bool and normally ignored.
    #[cfg(windows)]
    pub fn save(&self) -> bool {
        matches!(self.save_classified(), SettingsSaveOutcome::Saved)
    }

    #[cfg(windows)]
    pub(crate) fn save_classified(&self) -> SettingsSaveOutcome {
        match self.save_windows_with_diagnostics() {
            Ok(()) => SettingsSaveOutcome::Saved,
            Err(error) => error.into_outcome(),
        }
    }

    #[cfg(not(windows))]
    pub fn save(&self) -> bool {
        let Some(path) = path() else { return false };
        if let Some(dir) = path.parent() {
            if std::fs::create_dir_all(dir).is_err() {
                return false;
            }
        }
        let written = match serde_json::to_string_pretty(self) {
            Ok(json) => write_replacing(&path, &json).is_ok(),
            Err(_) => false,
        };
        if written {
            // The writer must see its own write immediately. Without this the
            // window saves a new provider order and then reads the list back
            // through a cache that is up to a TTL old, so the change appears not
            // to have happened at all - for twenty seconds. Other processes
            // still pick it up on their own TTL, which is the point of the
            // cache; this only shortcuts the process that made the change.
            if let Ok(mut guard) = CACHE.lock() {
                *guard = Some((self.clone(), Instant::now()));
            }
        }
        written
    }

    #[cfg(windows)]
    fn save_windows_with_diagnostics(&self) -> Result<(), SettingsSaveFailure> {
        self.save_windows_admitted(SettingsSaveAdmission::Unscoped)
    }

    #[cfg(windows)]
    pub(crate) fn save_legacy_unpatch(&self, scope: RollbackSettingsScope) -> SettingsSaveOutcome {
        match self.save_windows_admitted(SettingsSaveAdmission::Rollback(scope)) {
            Ok(()) => SettingsSaveOutcome::Saved,
            Err(error) => error.into_outcome(),
        }
    }

    #[cfg(windows)]
    fn save_windows_admitted(&self, admission: SettingsSaveAdmission) -> Result<(), SettingsSaveFailure> {
        let result = self.save_observed_windows(admission);
        if let Err(error) = &result {
            crate::portable_log::write("settings", &crate::utils::mask_path(error.message()));
        }
        result
    }

    #[cfg(windows)]
    fn save_observed_windows(&self, admission: SettingsSaveAdmission) -> Result<(), SettingsSaveFailure> {
        use crate::windows_coordinator::windows_installation::admit_settings_writer;
        use SettingsSaveFailure::PublishedUnconfirmed;

        let guard = SettingsSaveFailure::guard;
        let path = path().ok_or_else(|| guard("Settings path unavailable".into()))?;
        let writer = admit_settings_writer().map_err(guard)?;
        let observation = SavedWslIntent::read_confirmed_identity(&path).map_err(guard)?;
        let before = observation.as_ref().map(|(saved, _)| saved);
        let expected_id = observation.as_ref().map(|(_, id)| id);
        let missing_ordinary = || -> Result<bool, SettingsSaveFailure> {
            Ok(before.is_none() && definitely_no_wsl(self)
                && self.observation.observed_wsl_free(false).map_err(guard)?)
        };
        let (text, scope) = match admission {
            SettingsSaveAdmission::Rollback(RollbackSettingsScope::Ordinary) => {
                if !self.ordinary_rollback_settings(before).map_err(guard)? {
                    return Err(guard("WSL-free unpatch settings are no longer confirmed".into()));
                }
                self.ordinary_settings_plan()?
            }
            SettingsSaveAdmission::Rollback(RollbackSettingsScope::Strict) => {
                self.observation.check(before).map_err(guard)?;
                self.prepare_save_plan(before)?
            }
            SettingsSaveAdmission::RecreateMissing => {
                if !missing_ordinary()? {
                    return Err(guard("Settings changed before WSL-free recreation".into()));
                }
                self.ordinary_settings_plan()?
            }
            SettingsSaveAdmission::Unscoped if missing_ordinary()? => {
                drop(writer);
                return self.recreate_missing_ordinary_settings(&path);
            }
            SettingsSaveAdmission::Unscoped => self.prepare_save_plan(before)?,
        };
        let Some(text) = text else {
            self.observe_settings_save(true);
            return Ok(());
        };
        if before.is_none() {
            writer.create_missing_settings_parent(&path).map_err(|error| {
                SettingsSaveFailure::from_publication_error(scope, Some(false), error.is_write_io(), error.into_message())
            })?;
        }
        let received = self.replace_saved_settings(&writer, &path, before, &text, scope, expected_id)?;
        let actual = received.decode_ordinary().map_err(|error| PublishedUnconfirmed(format!("Settings published; decoding readback failed: {error}")))?;
        let mut version = self.observation.0.lock().map_err(|_| PublishedUnconfirmed("Settings published; observation unavailable".into()))?;
        *version = SettingsVersion::File(Arc::from(received.raw));
        drop(version);
        if let Ok(mut guard) = CACHE.lock() {
            *guard = Some((actual, Instant::now()));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn recreate_missing_ordinary_settings(&self, path: &Path) -> Result<(), SettingsSaveFailure> {
        use crate::windows_coordinator::windows_installation::{admit_settings_writer, with_verified_wsl_free_scope};

        let result = with_verified_wsl_free_scope(&crate::dns_forwarder::log_dir(), || {
            let _writer = admit_settings_writer()?;
            let current = SavedWslIntent::read_confirmed_if_exists(path)?;
            Ok(current.is_none() && definitely_no_wsl(self) && self.observation.observed_wsl_free(false)?)
        }, Vec::new, |_| self.save_observed_windows(SettingsSaveAdmission::RecreateMissing))
            .map_err(SettingsSaveFailure::guard)?;
        result.unwrap_or_else(|| Err(SettingsSaveFailure::guard("WSL-free settings recreation was not confirmed".into())))
    }

    #[cfg(all(windows, test))]
    fn prepare_ordinary_save(&self, before: Option<&SavedWslIntent>) -> Result<Option<String>, String> {
        self.prepare_save_plan(before).map(|(text, _)| text).map_err(|error| error.message().to_owned())
    }

    #[cfg(windows)]
    fn ordinary_settings_plan(&self) -> Result<(Option<String>, SettingsWriteScope), SettingsSaveFailure> {
        let scope = SettingsWriteScope::Ordinary;
        let text = serde_json::to_string_pretty(self)
            .map_err(|error| SettingsSaveFailure::write_io(scope, error.to_string()))?;
        Ok((Some(text), scope))
    }

    #[cfg(windows)]
    fn prepare_save_plan(&self, before: Option<&SavedWslIntent>) -> Result<(Option<String>, SettingsWriteScope), SettingsSaveFailure> {
        let guard = SettingsSaveFailure::guard;
        let actual = before.map(SavedWslIntent::decode_ordinary).transpose().map_err(guard)?;
        if definitely_no_wsl(self) && actual.as_ref().is_none_or(definitely_no_wsl) {
            // Both the desired and current settings have been classified WSL-free.
            // Preserve upstream's last-writer behavior for an ordinary file that appeared.
            self.observation.check_ordinary_slot(before).map_err(guard)?;
            return self.ordinary_settings_plan();
        }
        self.observation.check(before).map_err(guard)?;
        let before = before.ok_or_else(|| guard("Saved settings snapshot unavailable".into()))?;
        let text = before.with_ordinary_changes(self).map_err(guard)?;
        Ok((text, SettingsWriteScope::WslProtected))
    }

    #[cfg(windows)]
    fn ordinary_rollback_settings(&self, before: Option<&SavedWslIntent>) -> Result<bool, String> {
        self.require_valid_wsl()?;
        let current = before.map(SavedWslIntent::decode).transpose()?;
        Ok(definitely_no_wsl(self) && self.observation.observed_wsl_free(true)?
            && current.as_ref().is_none_or(definitely_no_wsl))
    }

    #[cfg(windows)]
    pub(crate) fn require_valid_wsl(&self) -> Result<(), String> {
        if self.stored_wsl == StoredWsl::Invalid {
            return Err("Saved WSL preferences are invalid".into());
        }
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn settle_startup_decline(&mut self, patch_declined: bool) {
        self.settle_startup_decline_with(patch_declined, || SavedWslIntent::read().ok(), Self::save_windows_with_diagnostics);
    }

    #[cfg(windows)]
    fn settle_startup_decline_with(
        &mut self,
        patch_declined: bool,
        mut read: impl FnMut() -> Option<SavedWslIntent>,
        save: impl FnOnce(&Self) -> Result<(), SettingsSaveFailure>,
    ) {
        if !self.decline_unrecorded {
            return;
        }
        let original = read().filter(|saved| {
            saved.check_known(self).is_ok_and(|actual| actual.decline_unrecorded)
        });
        let before = self.patch_declined;
        self.patch_declined = patch_declined;
        self.decline_unrecorded = false;

        let failed_without_publication = matches!(save(self), Err(SettingsSaveFailure::NotPublished(_, _)));
        let proof = if failed_without_publication && before != patch_declined {
            original.and_then(|original| {
                let readback = read()?;
                (readback.raw == original.raw).then(|| StartupDeclineProof {
                    saved_sha256: original.sha256(),
                    before,
                    after: patch_declined,
                })
            })
        } else {
            None
        };
        // The worker settles startup before publishing or cloning these settings.
        if let Ok(mut slot) = self.startup_decline_migration.0.lock() {
            *slot = proof;
        }
    }

    #[cfg(windows)]
    fn observe_settings_save(&self, saved: bool) {
        if saved {
            if let Ok(mut proof) = self.startup_decline_migration.0.lock() {
                *proof = None;
            }
        }
    }

    #[cfg(windows)]
    pub(crate) fn save_wsl_preferences(
        &mut self,
        preferences: crate::wsl_api::WslPreferences,
    ) -> Result<(), String> {
        use crate::windows_coordinator::windows_installation::admit_settings_writer;

        self.require_valid_wsl()?;
        let path = path().ok_or("Путь настроек WSL недоступен.")?;
        let writer = admit_settings_writer()?;
        let before = SavedWslIntent::read_if_exists(&path)?;
        self.observation.check(before.as_ref())?;
        let text = match &before {
            Some(saved) => match saved.with_preferences(self, &preferences)? {
                Some(text) => text,
                None => {
                    self.observe_settings_save(true);
                    return Ok(());
                }
            },
            None if definitely_no_wsl(self) => {
                let mut initial = self.clone();
                initial.wsl = Some(preferences);
                if let Some(directory) = path.parent() {
                    std::fs::create_dir_all(directory)
                        .map_err(|_| "Не удалось подготовить каталог настроек WSL.")?;
                }
                serde_json::to_string_pretty(&initial).map_err(|_| "Не удалось записать настройки WSL.")?
            }
            None => return Err("Файл настроек исчез. Выбор WSL не сохранён.".into()),
        };
        self.write_scoped_settings(&writer, &path, before.as_ref(), &text)
            .map_err(|error| format!("Выбор WSL не сохранён: {error}"))?;
        Ok(())
    }

    pub(crate) fn disable_for_deactivation(&mut self) {
        self.client_patch = false;
        self.auto_patch = false;
        self.patch_declined = true;
        self.dns = false;
        self.local_proxy = false;
        self.group_proxy = false;
        self.own_proxy_enabled = false;
    }

    #[cfg(windows)]
    pub(crate) fn save_deactivation(&mut self) -> Result<[u8; 32], String> {
        use crate::windows_coordinator::windows_installation::admit_settings_writer;

        let path = path().ok_or("Deactivation settings path is unavailable")?;
        let writer = admit_settings_writer()?;
        let before = SavedWslIntent::read_if_exists(&path)?;
        let (text, _) = self.prepare_deactivation(before.as_ref())?;
        if before.is_none() {
            let directory = path.parent().ok_or("Deactivation settings parent is unavailable")?;
            std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
        }
        let received = self.write_scoped_settings(&writer, &path, before.as_ref(), &text)?;
        Ok(received.sha256())
    }

    #[cfg(windows)]
    pub(crate) fn save_ordinary_deactivation(&mut self) -> Result<OrdinaryDeactivationSettings, String> {
        use crate::windows_coordinator::windows_installation::{admit_settings_writer, CheckedPath, PathKind, PathPurpose};

        let path = path().ok_or("Deactivation settings path is unavailable")?;
        let writer = admit_settings_writer()?;
        let observation = SavedWslIntent::read_confirmed_identity(&path)?;
        let before = observation.as_ref().map(|(saved, _)| saved);
        let expected_id = observation.as_ref().map(|(_, id)| id);
        if !self.ordinary_rollback_settings(before)? {
            return Err("WSL-free deactivation settings are no longer confirmed".into());
        }
        let text = if let Some(before) = before {
            // Overlay the open window's settings on the checked current
            // document to retain opaque fields before rendering switches.
            let overlay = before.with_ordinary_changes(self)?.map(|text| SavedWslIntent { raw: text.into_bytes() });
            overlay.as_ref().unwrap_or(before).render_deactivation(self.clone())?.0
        } else {
            let mut disabled = self.clone();
            disabled.disable_for_deactivation();
            serde_json::to_string_pretty(&disabled).map_err(|error| error.to_string())?
        };
        if before.is_none() {
            writer.create_missing_settings_parent(&path).map_err(|error| error.into_message())?;
        }
        let product = CheckedPath::open(path.parent().ok_or("Settings parent unavailable")?,
            PathKind::Directory, PathPurpose::Review)?;
        let received = self.replace_saved_settings(&writer, &path, before, &text, SettingsWriteScope::Ordinary, expected_id)
            .map_err(|error| error.message().to_owned())?;
        self.receive_scoped_settings(&received)?;
        product.recheck()?;
        Ok(OrdinaryDeactivationSettings { settings: received, product_id: product.native_id() })
    }

    #[cfg(windows)]
    fn prepare_deactivation(&self, before: Option<&SavedWslIntent>) -> Result<(String, bool), String> {
        self.require_valid_wsl()?;
        self.observation.check(before)?;
        if let Some(saved) = before {
            return saved.deactivation_plan(self);
        }
        if !definitely_no_wsl(self) {
            return Err("Deactivation settings disappeared before saving".into());
        }
        let mut initial = self.clone();
        initial.disable_for_deactivation();
        let text = serde_json::to_string_pretty(&initial).map_err(|error| error.to_string())?;
        Ok((text, true))
    }

    #[cfg(windows)]
    fn write_scoped_settings(&mut self, writer: &crate::windows_coordinator::windows_installation::SettingsWriterLease,
        path: &Path, before: Option<&SavedWslIntent>, text: &str)
        -> Result<SavedWslIntent, String> {
        let received = self.replace_saved_settings(writer, path, before, text, SettingsWriteScope::WslProtected, None)
            .map_err(|error| error.message().to_owned())?;
        self.receive_scoped_settings(&received)?;
        Ok(received)
    }

    #[cfg(windows)]
    fn receive_scoped_settings(&mut self, received: &SavedWslIntent) -> Result<(), String> {
        *self = received.decode().map_err(|error| format!("Settings published; decoding readback failed: {error}"))?;
        if let Ok(mut guard) = CACHE.lock() {
            *guard = Some((self.clone(), Instant::now()));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn replace_saved_settings(&self, writer: &crate::windows_coordinator::windows_installation::SettingsWriterLease,
        path: &Path, before: Option<&SavedWslIntent>, text: &str, scope: SettingsWriteScope,
        expected_id: Option<&crate::windows_coordinator::windows_installation::NativeObjectId>) -> Result<SavedWslIntent, SettingsSaveFailure> {
        let mut published = None;
        let result = writer.publish_settings_file(path, text.as_bytes(), || {
            let actual = if matches!(scope, SettingsWriteScope::Ordinary) {
                let actual = SavedWslIntent::read_confirmed_identity(path)?;
                if actual.as_ref().map(|(_, id)| id) != expected_id {
                    return Err("Settings native identity changed before the scoped write".into());
                }
                actual.map(|(saved, _)| saved)
            } else {
                SavedWslIntent::read_if_exists(path)?
            };
            if actual.as_ref().map(|saved| &saved.raw) != before.map(|saved| &saved.raw) {
                return Err("Settings changed before the scoped write".into());
            }
            Ok(actual.is_some())
        }, &mut published);
        if published != Some(false) {
            self.observe_settings_save(true);
        }
        match (result, published) {
            (Ok(raw), Some(true)) => Ok(SavedWslIntent { raw }),
            (Err(error), published) => Err(SettingsSaveFailure::from_publication_error(scope, published, error.is_write_io(), error.into_message())),
            (Ok(_), _) => Err(SettingsSaveFailure::Unknown("Settings publication is unconfirmed".into())),
        }
    }

    /// Whether Antigravity is to be patched without a click: auto-patch on, and
    /// the patch never switched off by hand since.
    pub fn auto_patch_wanted(&self) -> bool {
        self.auto_patch && !self.patch_declined
    }

    pub fn group_proxy_configured(&self) -> bool {
        !self.group_key.trim().is_empty()
    }

    pub fn group_proxy_wanted(&self) -> bool {
        self.group_proxy && self.group_proxy_configured()
    }

    pub fn provider_enabled(&self, name: &str) -> bool {
        !self
            .disabled_providers
            .iter()
            .any(|d| d.eq_ignore_ascii_case(name))
    }

    pub fn set_provider_enabled(&mut self, name: &str, on: bool) {
        self.disabled_providers
            .retain(|d| !d.eq_ignore_ascii_case(name));
        if !on {
            self.disabled_providers.push(name.to_string());
        }
    }
}

/// What reading the file found. Missing and broken are told apart because they
/// mean opposite things to the watchdog: no file is a machine nobody configured,
/// and the defaults are right for it; a file that does not parse is usually one
/// caught mid-write by another process, and the defaults say "patch" (D27).
enum Read {
    Parsed(Settings),
    Missing,
    #[cfg(windows)]
    Unlocated,
    Broken,
}

fn read() -> Read {
    let Some(path) = path() else {
        #[cfg(windows)]
        return Read::Unlocated;
        #[cfg(not(windows))]
        return Read::Missing;
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => parse(&text).map_or(Read::Broken, Read::Parsed),
        #[cfg(windows)]
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match SavedWslIntent::read_confirmed_if_exists(&path) {
                Ok(Some(saved)) => saved.decode_ordinary().map_or(Read::Broken, Read::Parsed),
                Ok(None) => Read::Missing,
                Err(_) => Read::Unlocated,
            }
        }
        #[cfg(not(windows))]
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Read::Missing,
        Err(_) => Read::Broken,
    }
}

/// The file's text as settings, a leading byte-order mark allowed.
///
/// Windows PowerShell 5.1's `Set-Content -Encoding utf8` and older Notepad write
/// one, and serde_json rejects it - which `load` turned into "no file": every
/// switch back at its default, the user's own proxy and paths gone, silently.
///
/// A file without `patch_declined` comes from a build before D27, where "the
/// user switched the patch off" was written as `client_patch` false and nothing
/// else. It reads as declined whenever `client_patch` is false - the side that
/// never puts back a patch the user took off (G38) - and the window refines it
/// once with what only it can check (`ops::settle_decline`).
fn parse(text: &str) -> Option<Settings> {
    #[cfg(windows)]
    use serde_json::Value;

    #[cfg(windows)]
    let original = text;
    let text = text.trim_start_matches('\u{feff}');
    #[cfg(windows)]
    let mut value = crate::json_value::from_str_last_wins(text).ok()?;
    #[cfg(not(windows))]
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let unrecorded = value.get("patch_declined").is_none();
    let group_unrecorded = value.get("group_proxy").is_none();
    #[cfg(windows)]
    let wsl_fields = match &mut value {
        Value::Object(fields) => Some((
            fields.remove("wsl"),
            fields.remove("transport_profile"),
            fields.remove("builtin_exits"),
        )),
        // The older Windows sequence starts with WSL preferences and the two
        // metadata fields. The upstream sequence starts with a boolean client_patch.
        Value::Array(fields) if has_legacy_wsl_prefix(fields.first()) => {
            let mut prefix = fields.drain(..fields.len().min(WSL_SETTINGS_FIELDS.len()));
            Some((prefix.next(), prefix.next(), prefix.next()))
        }
        _ => None,
    };
    let mut s: Settings = serde_json::from_value(value).ok()?;
    #[cfg(windows)]
    if let Some((wsl, transport_profile, builtin_exits)) = wsl_fields {
        s.stored_wsl = match wsl {
            None => StoredWsl::Missing,
            Some(Value::Null) => StoredWsl::Null,
            Some(value) => match serde_json::from_value(value) {
                Ok(preferences) => {
                    s.wsl = Some(preferences);
                    StoredWsl::Valid
                }
                Err(_) => StoredWsl::Invalid,
            },
        };
        s.legacy_transport_profile = transport_profile.map(LegacyWslJson);
        s.legacy_builtin_exits = builtin_exits.map(LegacyWslJson);
    }
    #[cfg(windows)]
    {
        s.observation = SettingsObservation(Mutex::new(SettingsVersion::File(Arc::from(original.as_bytes()))));
    }
    if unrecorded {
        s.patch_declined = !s.client_patch;
        s.decline_unrecorded = true;
    }
    if group_unrecorded || !s.group_proxy_configured() {
        s.group_proxy = s.group_proxy_configured();
    }
    Some(s)
}

#[cfg(windows)]
fn has_legacy_wsl_prefix(first: Option<&serde_json::Value>) -> bool {
    use serde_json::Value;

    matches!(first, Some(Value::Null | Value::Object(_) | Value::Array(_)))
}

/// Publish a complete sibling file so readers always see a whole settings document.
#[cfg(not(windows))]
fn write_replacing(path: &Path, text: &str) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let mut result = std::fs::write(&tmp, text);
    if result.is_ok() {
        for attempt in 0..3 {
            result = std::fs::rename(&tmp, path);
            if result.is_ok() {
                break;
            }
            if attempt < 2 {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn path() -> Option<PathBuf> {
    let dir = crate::dns_forwarder::log_dir();
    if dir.as_os_str().is_empty() {
        return None;
    }
    Some(dir.join(FILE_NAME))
}

/// One checked disk observation for WSL handoff. Its digest covers the bytes
/// on disk rather than a re-encoding of the decoded settings.
#[cfg(windows)]
struct SavedWslIntent {
    raw: Vec<u8>,
}

#[cfg(windows)]
const WSL_SETTINGS_FIELDS: [&str; 3] = ["wsl", "transport_profile", "builtin_exits"];

// Serialized names in the shared positional layout of both settings versions.
#[cfg(windows)]
const POSITIONAL_SETTINGS_FIELDS: [&str; 21] = [
    "client_patch", "auto_patch", "group_key", "license_key", "group_key_at", "own_proxy_at",
    "patch_declined", "dns", "local_proxy", "group_proxy", "debug_route", "disabled_providers",
    "custom_dns", "rotate_providers", "provider_order", "vpn_detect", "verify_tls", "own_proxy",
    "own_proxy_enabled", "manual_paths", "theme",
];

#[cfg(windows)]
impl SavedWslIntent {
    fn read() -> Result<Self, String> {
        let path = path().ok_or("WSL settings path is unavailable")?;
        Self::read_at(&path)
    }

    fn read_at(path: &Path) -> Result<Self, String> {
        let file = Self::open_checked_file(path)?;
        Self::receive_checked_file(&file)
    }

    fn open_checked_file(path: &Path) -> Result<crate::windows_coordinator::windows_installation::CheckedPath, String> {
        use crate::windows_coordinator::windows_installation::{CheckedPath, PathKind, PathPurpose};

        CheckedPath::open(path, PathKind::File, PathPurpose::Review)
            .map_err(|error| format!("WSL settings open: {error}"))
    }

    fn read_confirmed_if_exists(path: &Path) -> Result<Option<Self>, String> {
        Self::read_confirmed_identity(path).map(|snapshot| snapshot.map(|(saved, _)| saved))
    }

    fn read_confirmed_identity(path: &Path)
        -> Result<Option<(Self, crate::windows_coordinator::windows_installation::NativeObjectId)>, String> {
        use crate::windows_coordinator::windows_installation::CheckedPath;

        CheckedPath::observe_settings_file(path)?.map(|file| {
            let id = file.native_id();
            Self::receive_checked_file(&file).map(|saved| (saved, id))
        }).transpose()
    }

    fn receive_checked_file(file: &crate::windows_coordinator::windows_installation::CheckedPath) -> Result<Self, String> {
        let raw = file.read_snapshot().map_err(|error| format!("WSL settings read: {error}"))?;
        file.recheck().map_err(|error| format!("WSL settings identity: {error}"))?;
        Ok(Self { raw })
    }

    fn read_if_exists(path: &Path) -> Result<Option<Self>, String> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => Self::read_at(path).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err("Сохранённые настройки WSL недоступны.".into()),
        }
    }

    fn decode(&self) -> Result<Settings, String> {
        let settings = self.decode_ordinary()?;
        settings.require_valid_wsl()?;
        Ok(settings)
    }

    fn decode_ordinary(&self) -> Result<Settings, String> {
        let text = std::str::from_utf8(&self.raw).map_err(|_| "Saved WSL settings are not UTF-8")?;
        parse(text).ok_or_else(|| "Saved WSL settings are invalid".into())
    }

    fn sha256(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};

        Sha256::digest(&self.raw).into()
    }

    fn check_known(&self, expected: &Settings) -> Result<Settings, String> {
        expected.require_valid_wsl()?;
        let actual = self.decode()?;
        Self::check_settings_match(&actual, expected)?;
        Ok(actual)
    }

    fn check_settings_match(actual: &Settings, expected: &Settings) -> Result<(), String> {
        let snapshot = |settings: &Settings| {
            serde_json::to_value(settings).map_err(|_| "Не удалось проверить настройки WSL.")
        };
        if snapshot(actual)? != snapshot(expected)? {
            return Err("Настройки изменились после чтения. Выбор WSL не подтверждён.".into());
        }
        Ok(())
    }

    fn with_ordinary_changes(&self, expected: &Settings) -> Result<Option<String>, String> {
        let baseline = self.decode_ordinary()?;
        let before = serde_json::to_value(&baseline).map_err(|error| error.to_string())?;
        let mut after = serde_json::to_value(expected).map_err(|error| error.to_string())?;
        if baseline.stored_wsl != expected.stored_wsl
            || WSL_SETTINGS_FIELDS.iter().any(|name| before.get(*name) != after.get(*name))
        {
            return Err("Ordinary save cannot change preserved WSL settings".into());
        }
        *after.get_mut("group_proxy").ok_or("Expected ordinary group proxy switch")? =
            expected.group_proxy_wanted().into();
        let fields_after = after.as_object().ok_or("Expected ordinary settings object")?;
        let mut changes = BTreeMap::new();
        for (name, value) in fields_after.iter() {
            if WSL_SETTINGS_FIELDS.contains(&name.as_str()) {
                continue;
            }
            let record_decline = name == "patch_declined"
                && baseline.decline_unrecorded && !expected.decline_unrecorded;
            if before.get(name.as_str()) != Some(value) || record_decline {
                let value = serde_json::value::to_raw_value(value).map_err(|error| error.to_string())?;
                changes.insert(name.as_str(), value);
            }
        }
        // The serializer omits an empty legacy license key; the reader accepts it explicitly.
        if before.get("license_key").is_some() && after.get("license_key").is_none() {
            changes.insert("license_key", serde_json::value::to_raw_value(&"").map_err(|error| error.to_string())?);
        }
        if changes.is_empty() {
            return Ok(None);
        }
        let original = std::str::from_utf8(&self.raw).map_err(|_| "Saved settings are not UTF-8")?;
        let text = original.trim_start_matches('\u{feff}');
        let positional = text.trim_start().starts_with('[');
        let derived_flags = [
            ("patch_declined", expected.patch_declined, !expected.client_patch),
            ("group_proxy", expected.group_proxy_wanted(), expected.group_proxy_configured()),
        ];
        let mut fields = if positional {
            // The array reader derives these flags regardless of the physical slot values.
            for (name, effective, _) in derived_flags {
                changes.insert(name, serde_json::value::to_raw_value(&effective).map_err(|error| error.to_string())?);
            }
            Self::positional_fields(text)?.into_iter().map(|(name, value)| {
                let key = serde_json::value::to_raw_value(&name).map_err(|error| error.to_string())?;
                Ok((key, value))
            }).collect::<Result<Vec<_>, String>>()?
        } else {
            Self::ordered_raw_fields(text)?
        };
        let mut missing_derived_flags = [true; 2];
        // Only the last occurrence supplies the typed value. Earlier duplicates keep their tokens.
        for (key, value) in fields.iter_mut().rev() {
            let name: String = serde_json::from_str(key.get()).map_err(|error| error.to_string())?;
            for ((field, _, _), missing) in derived_flags.iter().zip(&mut missing_derived_flags) {
                if *field == name.as_str() {
                    *missing = false;
                }
            }
            if let Some(replacement) = changes.remove(name.as_str()) {
                *value = replacement;
            }
        }
        if !positional {
            for ((name, effective, inferred), missing) in derived_flags.into_iter().zip(missing_derived_flags) {
                if missing && effective != inferred {
                    changes.insert(name, serde_json::value::to_raw_value(&effective).map_err(|error| error.to_string())?);
                }
            }
        }
        for (name, value) in changes {
            let key = serde_json::value::to_raw_value(&name).map_err(|error| error.to_string())?;
            fields.push((key, value));
        }
        let mut output = original[..original.len() - text.len()].to_owned();
        Self::append_raw_fields(&mut output, fields);
        let received = parse(&output).ok_or("Ordinary settings write would produce an invalid snapshot")?;
        if received.stored_wsl != expected.stored_wsl
            || serde_json::to_value(received).map_err(|error| error.to_string())? != after
        {
            return Err("Ordinary settings write would change the effective settings".into());
        }
        Ok(Some(output))
    }

    fn with_preferences(
        &self,
        expected: &Settings,
        preferences: &crate::wsl_api::WslPreferences,
    ) -> Result<Option<String>, String> {
        let actual = self.check_known(expected)?;
        let mut fields = self.raw_fields()?;
        if actual.wsl.as_ref() == Some(preferences) {
            return Ok(None);
        }
        fields.insert("wsl".into(), serde_json::value::to_raw_value(preferences)
            .map_err(|_| "Не удалось записать выбор WSL.")?);
        serde_json::to_string_pretty(&fields).map(Some)
            .map_err(|_| "Не удалось записать настройки WSL.".into())
    }

    #[cfg(test)]
    fn with_deactivation(&self, expected: &Settings) -> Result<String, String> {
        self.deactivation_plan(expected).map(|(text, _)| text)
    }

    fn deactivation_plan(&self, expected: &Settings) -> Result<(String, bool), String> {
        expected.require_valid_wsl()?;
        let settings = self.decode()?;
        if let Err(error) = Self::check_settings_match(&settings, expected) {
            let proof = expected.startup_decline_migration.0.lock().ok().and_then(|proof| *proof);
            let Some(proof) = proof else {
                return Err(error);
            };
            if settings.patch_declined != proof.before
                || expected.patch_declined != proof.after
                || self.sha256() != proof.saved_sha256
            {
                return Err(error);
            }
            let mut original = expected.clone();
            original.patch_declined = proof.before;
            Self::check_settings_match(&settings, &original)?;
        }
        self.render_deactivation(settings)
    }

    fn render_deactivation(&self, mut settings: Settings) -> Result<(String, bool), String> {
        let no_wsl = definitely_no_wsl(&settings);
        settings.disable_for_deactivation();
        let disabled_settings = serde_json::to_value(&settings).map_err(|error| error.to_string())?;
        let mut disabled = BTreeMap::new();
        for name in ["client_patch", "auto_patch", "patch_declined", "dns", "local_proxy", "group_proxy", "own_proxy_enabled"] {
            let value = disabled_settings.get(name).ok_or("Deactivation settings field unavailable")?;
            disabled.insert(name.into(), serde_json::value::to_raw_value(value).map_err(|error| error.to_string())?);
        }
        let text = std::str::from_utf8(&self.raw).map_err(|_| "Saved WSL settings are not UTF-8")?
            .trim_start_matches('\u{feff}');
        if text.trim_start().starts_with('[') {
            let fields = Self::positional_fields(text)?.into_iter()
                .map(|(name, value)| (name.into(), value)).collect();
            return Self::deactivate_unique_fields(fields, disabled, settings.wsl.is_some(), true)
                .map(|text| (text, no_wsl));
        }

        let fields = Self::ordered_raw_fields(text)?;
        let mut retained = Vec::new();
        for (key, value) in fields {
            let name: String = serde_json::from_str(key.get()).map_err(|error| error.to_string())?;
            if WSL_SETTINGS_FIELDS.contains(&name.as_str()) {
                return Self::deactivate_unique_fields(self.raw_fields()?, disabled, settings.wsl.is_some(), false)
                    .map(|text| (text, no_wsl));
            }
            if !disabled.contains_key(&name) {
                retained.push((key, value));
            }
        }
        for (name, value) in disabled {
            let key = serde_json::value::to_raw_value(&name).map_err(|error| error.to_string())?;
            retained.push((key, value));
        }
        let mut output = String::new();
        Self::append_raw_fields(&mut output, retained);
        Ok((output, no_wsl))
    }

    fn ordered_raw_fields(text: &str) -> Result<Vec<(Box<RawValue>, Box<RawValue>)>, String> {
        Self::read_raw_object(text, Vec::new(), |fields, key, value| {
            fields.push((key, value));
            true
        })
    }

    fn append_raw_fields(output: &mut String, fields: Vec<(Box<RawValue>, Box<RawValue>)>) {
        output.push('{');
        let mut separator = "\n";
        for (key, value) in fields {
            output.push_str(separator);
            output.push_str("  ");
            output.push_str(key.get());
            output.push_str(": ");
            output.push_str(value.get());
            separator = ",\n";
        }
        output.push_str("\n}");
    }

    fn positional_fields(text: &str) -> Result<Vec<(&'static str, Box<RawValue>)>, String> {
        let slots: Vec<Box<RawValue>> = serde_json::from_str(text).map_err(|error| error.to_string())?;
        let first = slots.first()
            .map(|slot| crate::json_value::from_str_last_wins(slot.get()))
            .transpose().map_err(|error| error.to_string())?;
        let mut slots = slots.into_iter();
        let mut fields = Vec::new();
        if has_legacy_wsl_prefix(first.as_ref()) {
            // Only present slots are named here. In particular, a present null is retained.
            for name in WSL_SETTINGS_FIELDS {
                if let Some(value) = slots.next() {
                    fields.push((name, value));
                }
            }
        }
        let mut names = POSITIONAL_SETTINGS_FIELDS.into_iter();
        for value in slots {
            let name = names.next().ok_or("Deactivation settings position unavailable")?;
            fields.push((name, value));
        }
        Ok(fields)
    }

    fn deactivate_unique_fields(
        mut fields: BTreeMap<String, Box<RawValue>>,
        disabled: BTreeMap<String, Box<RawValue>>,
        disable_wsl: bool,
        positional_settings: bool,
    ) -> Result<String, String> {
        fields.extend(disabled);
        if disable_wsl {
            let raw = fields.get("wsl").ok_or("Deactivation WSL preferences unavailable")?;
            let mut preferences = if positional_settings && raw.get().starts_with('[') {
                let [_, distros]: [Box<RawValue>; 2] =
                    serde_json::from_str(raw.get()).map_err(|error| error.to_string())?;
                BTreeMap::from([("distros".into(), distros)])
            } else {
                Self { raw: raw.get().as_bytes().to_vec() }.raw_fields()?
            };
            preferences.insert("enabled".into(), serde_json::value::to_raw_value(&false).map_err(|error| error.to_string())?);
            fields.insert("wsl".into(), serde_json::value::to_raw_value(&preferences).map_err(|error| error.to_string())?);
        }
        serde_json::to_string_pretty(&fields).map_err(|error| error.to_string())
    }

    fn raw_fields(&self) -> Result<BTreeMap<String, Box<RawValue>>, String> {
        let text = std::str::from_utf8(&self.raw).map_err(|_| "Saved WSL settings are not UTF-8")?;
        Self::read_raw_object(text.trim_start_matches('\u{feff}'), BTreeMap::new(), |fields, key, value| {
            fields.insert(key, value).is_none()
        })
    }

    fn read_raw_object<'de, K, T, F>(text: &'de str, fields: T, insert: F) -> Result<T, String>
    where
        K: Deserialize<'de>,
        F: FnMut(&mut T, K, Box<RawValue>) -> bool,
    {
        use serde::de::{Error, MapAccess, Visitor};
        use std::fmt;
        use std::marker::PhantomData;

        struct Fields<K, T, F> {
            fields: T,
            insert: F,
            key: PhantomData<K>,
        }
        impl<'de, K, T, F> Visitor<'de> for Fields<K, T, F>
        where
            K: Deserialize<'de>,
            F: FnMut(&mut T, K, Box<RawValue>) -> bool,
        {
            type Value = T;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a settings object with unique keys")
            }

            fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<T, A::Error> {
                while let Some((key, value)) = map.next_entry()? {
                    if !(self.insert)(&mut self.fields, key, value) {
                        return Err(A::Error::custom("duplicate settings key"));
                    }
                }
                Ok(self.fields)
            }
        }
        let mut reader = serde_json::Deserializer::from_str(text);
        let fields = serde::Deserializer::deserialize_map(&mut reader, Fields {
            fields, insert, key: PhantomData,
        })
            .map_err(|_| "Сохранённый JSON настроек повреждён или содержит повторяющиеся ключи.")?;
        reader.end().map_err(|_| "Сохранённый JSON настроек повреждён.")?;
        Ok(fields)
    }

    fn bind(&self, expected: &Settings) -> Result<[u8; 32], String> {
        expected.require_valid_wsl()?;
        let serialized = serde_json::to_string_pretty(expected)
            .map_err(|_| "Could not encode the expected WSL settings")?;
        let canonical = self.raw.as_slice() == serialized.as_bytes();
        if definitely_no_wsl(expected) {
            return if canonical {
                Ok(self.sha256())
            } else {
                self.decode()?;
                Err("Saved settings do not match the current WSL intent".into())
            };
        }
        expected.observation.check(Some(self))?;
        self.check_known(expected)?;
        if !canonical {
            self.require_explicit_automatic_intent()?;
        }
        Ok(self.sha256())
    }

    fn unique_wsl_document(&self) -> Result<serde_json::Value, String> {
        let text = std::str::from_utf8(&self.raw).map_err(|_| "Saved WSL settings are not UTF-8")?;
        crate::json_value::from_slice_unique(text.trim_start_matches('\u{feff}').as_bytes())
            .map_err(|error| format!("Saved WSL intent requires unique JSON keys: {error}"))
    }

    fn bind_local(&self, expected: &Settings) -> Result<[u8; 32], String> {
        let actual = self.check_known(expected)?;
        self.raw_fields()?;
        if actual.wsl.is_some() {
            self.unique_wsl_document()?;
        }
        Ok(self.sha256())
    }

    fn require_explicit_automatic_intent(&self) -> Result<(), String> {
        use serde_json::Value;

        let value = self.unique_wsl_document()?;
        let fields = value.as_object().ok_or("Automatic WSL intent requires named settings")?;
        // These are the choices used by automatic_vendor_update_wanted and wants_transport.
        for name in ["auto_patch", "patch_declined", "client_patch", "dns", "local_proxy", "own_proxy_enabled", "group_proxy"] {
            if !fields.get(name).is_some_and(Value::is_boolean) {
                return Err(format!("Automatic WSL intent is missing an explicit boolean: {name}"));
            }
        }
        if !fields.get("group_key").is_some_and(Value::is_string) {
            return Err("Automatic WSL intent is missing an explicit group key".into());
        }
        let wsl = fields.get("wsl").and_then(Value::as_object)
            .ok_or("Automatic WSL intent requires named WSL preferences")?;
        if !wsl.get("enabled").is_some_and(Value::is_boolean)
            || !wsl.get("distros").and_then(Value::as_array).is_some_and(|distros| distros.iter().all(Value::is_string))
        {
            return Err("Automatic WSL intent is missing explicit WSL preferences".into());
        }
        Ok(())
    }

    fn receive(self, sha256: &[u8; 32]) -> Result<Settings, String> {
        if self.sha256() != *sha256 {
            return Err("Saved settings changed during WSL handoff".into());
        }
        self.decode()
    }
}

#[cfg(windows)]
fn definitely_no_wsl(settings: &Settings) -> bool {
    settings.stored_wsl == StoredWsl::Missing
        && settings.wsl.is_none()
        && settings.legacy_transport_profile.is_none()
        && settings.legacy_builtin_exits.is_none()
}

#[cfg(windows)]
pub(crate) fn verified_legacy_unpatch_settings(expected: &Settings, scope: RollbackSettingsScope) -> Result<bool, String> {
    use crate::windows_coordinator::windows_installation::admit_settings_writer;

    expected.require_valid_wsl()?;
    let path = path().ok_or("Settings path unavailable")?;
    let _writer = admit_settings_writer()?;
    let actual = SavedWslIntent::read_confirmed_if_exists(&path)?;
    match scope {
        RollbackSettingsScope::Ordinary => expected.ordinary_rollback_settings(actual.as_ref()),
        RollbackSettingsScope::Strict => {
            expected.observation.check(actual.as_ref())?;
            if let Some(saved) = actual { saved.decode()?; }
            Ok(true)
        }
    }
}

#[cfg(windows)]
pub(crate) fn verified_deactivation_settings(expected: &Settings) -> Result<bool, String> {
    use crate::windows_coordinator::windows_installation::admit_settings_writer;

    let path = path().ok_or("Settings path unavailable")?;
    let _writer = admit_settings_writer()?;
    let saved = SavedWslIntent::read_confirmed_if_exists(&path)?;
    if expected.ordinary_rollback_settings(saved.as_ref())? {
        return Ok(true);
    }
    expected.prepare_deactivation(saved.as_ref()).map(|(_, no_wsl)| no_wsl)
}

#[cfg(windows)]
pub(crate) struct OrdinaryDeactivationSettings {
    settings: SavedWslIntent,
    product_id: crate::windows_coordinator::windows_installation::NativeObjectId,
}

#[cfg(windows)]
impl OrdinaryDeactivationSettings {
    pub(crate) fn verify_product(&self, product: &crate::windows_coordinator::windows_installation::CheckedPath) -> Result<(), String> {
        if self.product_id != product.native_id() {
            return Err("Deactivation settings directory changed after publication".into());
        }
        Ok(())
    }

    pub(crate) fn verify(&self, product: &crate::windows_coordinator::windows_installation::CheckedPath) -> Result<(), String> {
        self.verify_product(product)?;
        let observed = SavedWslIntent::read_at(&product.as_path().join(FILE_NAME))?;
        if !definitely_no_wsl(&observed.decode()?) {
            return Err("WSL settings appeared after ordinary deactivation".into());
        }
        if observed.raw != self.settings.raw && !json_nonformatting_bytes(&observed.raw)
            .eq(json_nonformatting_bytes(&self.settings.raw))
        {
            return Err("Deactivation settings changed after publication".into());
        }
        product.recheck()
    }
}

#[cfg(windows)]
fn json_nonformatting_bytes(raw: &[u8]) -> impl Iterator<Item = u8> + '_ {
    // Both documents have been validated. Preserve every byte in strings,
    // including escapes, and every non-whitespace token in source order.
    let mut quoted = false;
    let mut escaped = false;
    raw.iter().copied().filter(move |&byte| {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
            true
        } else {
            quoted = byte == b'"';
            !matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
        }
    })
}

#[cfg(windows)]
pub(crate) fn saved_intent_sha256(expected: &Settings) -> Result<[u8; 32], String> {
    SavedWslIntent::read()?.bind(expected)
}

/// Bind a read-only local check to current known settings and the actual bytes
/// on disk. Unlike Apply's binder, this permits preserved unknown settings and
/// alternate JSON presentation.
#[cfg(windows)]
pub(crate) fn saved_local_wsl_intent_sha256(expected: &Settings) -> Result<[u8; 32], String> {
    SavedWslIntent::read()?.bind_local(expected)
}

#[cfg(windows)]
pub(crate) fn receive_saved_intent(sha256: &[u8; 32]) -> Result<Settings, String> {
    SavedWslIntent::read()?.receive(sha256)
}

/// Hold the checked settings file against writes and replacement until the
/// caller has received the explicit rollback's native replacement result.
#[cfg(windows)]
pub(crate) fn pin_saved_intent(
    sha256: &[u8; 32],
) -> Result<crate::windows_coordinator::windows_installation::CheckedPath, String> {
    let path = path().ok_or("WSL settings path is unavailable")?;
    let file = SavedWslIntent::open_checked_file(&path)?;
    SavedWslIntent::receive_checked_file(&file)?.receive(sha256)?;
    Ok(file)
}

#[cfg(windows)]
pub(crate) enum WslGateTransport {
    SystemTcp,
    Configured(Settings),
}

#[cfg(windows)]
pub(crate) fn checked_wsl_gate_transport() -> Result<WslGateTransport, String> {
    SavedWslIntent::read()?.gate_transport()
}

#[cfg(windows)]
impl SavedWslIntent {
    fn gate_transport(&self) -> Result<WslGateTransport, String> {
        let settings = self.decode()?;
        let fields = self.raw_fields()?;
        let Some(profile) = fields.get("transport_profile") else {
            return Ok(WslGateTransport::Configured(settings));
        };
        let profile: String = serde_json::from_str(profile.get())
            .map_err(|_| "Saved WSL transport profile is invalid")?;
        let flag = |field: &str| {
            fields.get(field)
                .and_then(|raw| serde_json::from_str::<bool>(raw.get()).ok())
                .ok_or_else(|| format!("Saved WSL transport field is missing or invalid: {field}"))
        };
        let selected = match profile.as_str() {
            "system_tcp" if !flag("dns")? && flag("local_proxy")? => {
                return Ok(WslGateTransport::SystemTcp);
            }
            "system_tcp" => false,
            "existing_configured" => {
                let _dns = flag("dns")?;
                let local_proxy = flag("local_proxy")?;
                let builtin_exits = flag("builtin_exits")?;
                let group_proxy = flag("group_proxy")?;
                let own_proxy = flag("own_proxy_enabled")?;
                local_proxy || builtin_exits || group_proxy || own_proxy
            }
            _ => return Err("Saved WSL transport profile is invalid".into()),
        };
        if selected {
            Ok(WslGateTransport::Configured(settings))
        } else {
            Err("Saved WSL TCP transport is disabled or contradictory".into())
        }
    }
}

/// The settings as a *serving* process must read them.
///
/// The relay resolves on a hot path — one call per DNS query, one per CONNECT —
/// so this is cached behind a short TTL rather than read from disk each time.
/// The TTL is the whole bargain: it lets the window write the file and an
/// already-running relay pick the change up without a restart, which is exactly
/// what `upstream.txt` does and why that file is re-read rather than cached
/// forever (src/upstream.rs:302-308).
///
/// Holds only its own lock and calls into nothing else, so it cannot take part
/// in the cross-module reentrancy I50 forbids.
static CACHE: Mutex<Option<(Settings, Instant)>> = Mutex::new(None);

fn cached() -> Settings {
    // Tests get the defaults, never the machine's file.
    //
    // `resolvers` and `proxy` ask this question deep inside the pool, so without
    // this the pool's own unit tests would depend on whatever the person running
    // them last switched in the window — and the failure looks like a bug in the
    // pool rather than in the harness. Behaviour with real settings is covered
    // where it belongs, by tests that build a `Settings` and pass it in.
    #[cfg(test)]
    return Settings::default();

    #[cfg(not(test))]
    {
        cached_from_disk()
    }
}

/// Read once by the separate WSL vendor owner before route admission.
#[cfg(windows)]
pub(crate) fn routing_snapshot() -> Settings {
    #[cfg(test)]
    {
        cached()
    }
    #[cfg(not(test))]
    {
        Settings::load()
    }
}

#[cfg(not(test))]
fn cached_from_disk() -> Settings {
    // Short on purpose: a switch flipped in the window has to reach the running
    // relay within a couple of seconds, not half a minute. One small file read
    // per TTL is nothing next to the DNS queries it sits behind.
    const TTL: Duration = Duration::from_secs(2);

    if let Ok(guard) = CACHE.lock() {
        if let Some((s, at)) = guard.as_ref() {
            if at.elapsed() < TTL {
                return s.clone();
            }
        }
    }
    let fresh = match read() {
        Read::Parsed(s) => s,
        Read::Missing => Settings::missing(),
        #[cfg(windows)]
        Read::Unlocated => Settings::default(),
        // Damaged, or held by something mid-write. Keep serving what was last
        // read - or, with nothing read yet, the defaults minus the one that
        // acts on the user's files - for another TTL. Caching this too matters:
        // the relay asks on every query, and a file that stays broken would
        // otherwise be re-read and re-parsed on each one.
        Read::Broken => CACHE
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|(s, _)| s.clone()))
            .unwrap_or_else(Settings::unreadable),
    };
    if let Ok(mut guard) = CACHE.lock() {
        let changed = guard.as_ref().is_some_and(|(old, _)| {
            old.disabled_providers != fresh.disabled_providers
                || old.provider_order != fresh.provider_order
                || old.custom_dns != fresh.custom_dns
                || old.rotate_providers != fresh.rotate_providers
        });
        if changed {
            EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        *guard = Some((fresh.clone(), Instant::now()));
    }
    fresh
}

/// Bumped whenever a re-read finds the DNS pool's settings changed (a provider
/// switched, reordered, the user's server edited, rotation flipped). The pool
/// keeps a decision for minutes and a vetted answer for seconds; both were made
/// under the old settings, so they compare this and start over when it moved.
static EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn pool_epoch() -> u64 {
    EPOCH.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn custom_dns_cached() -> String {
    cached().custom_dns
}

pub fn disabled_providers_cached() -> Vec<String> {
    cached().disabled_providers
}

/// The user's provider order, for the resolver pool to lay itself out by.
pub fn provider_order_cached() -> Vec<String> {
    cached().provider_order
}

/// Whether the pool may rotate, or only its first enabled member answers.
pub fn rotation_enabled() -> bool {
    cached().rotate_providers
}

/// Whether a VPN carrying Antigravity makes the DNS layer stand down.
///
/// Read from `dns.rs`, which runs in the window *and* in the relay, so it goes
/// through the cache like every other cross-process setting.

/// Whether the watchdog may patch what it finds: auto-patch on, and the patch
/// not switched off by hand (D27).
///
/// The watchdog is a separate process that survives reboots, so this is the only
/// way it can hear about either switch. Without the second half it puts back what
/// the window just removed, seconds later, and the switch flips itself back on
/// (G38). Defaults to on when there is no settings file yet, which is the shipped
/// behaviour.
pub fn auto_patch_wanted() -> bool {
    cached().auto_patch_wanted()
}

/// The installs the user pointed at by hand, so the watchdog keeps them patched
/// too and not only the ones in the standard locations.
pub fn manual_paths() -> Vec<PathBuf> {
    cached().manual_paths
}

/// Whether the user wants the local proxy route at all.
///
/// Read by the relay, which restores the proxy variable at every start: without
/// this it put back a route the window had just switched off.
pub fn local_proxy_wanted() -> bool {
    !crate::paid::antigravity_enabled() && cached().local_proxy
}

/// Whether the configured group proxy may be used as a route.
pub fn group_proxy_enabled() -> bool {
    !crate::paid::antigravity_enabled() && cached().group_proxy_wanted()
}

pub(crate) fn free_bypass_wanted() -> bool {
    let c = cached();
    c.dns || c.local_proxy || c.group_proxy_wanted()
}

/// The user's own proxy was set after the group code, so it goes first.
pub fn own_proxy_first() -> bool {
    let c = cached();
    c.own_proxy_at > c.group_key_at
}

pub fn group_key() -> String {
    cached().group_key.clone()
}

pub fn debug_route() -> String {
    cached().debug_route.clone()
}


#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn wsl_routing_snapshot_uses_isolated_test_defaults() {
        let snapshot = routing_snapshot();
        assert!(snapshot.wsl.is_none());
        assert_eq!(
            serde_json::to_value(snapshot).unwrap(),
            serde_json::to_value(Settings::default()).unwrap(),
        );
    }

    #[test]
    fn a_missing_file_reads_as_the_defaults_not_an_error() {
        // Nothing has been written in a test process, so this exercises the
        // "first run" path that every new user takes.
        let s = Settings::default();
        assert!(s.dns && s.local_proxy && s.auto_patch);
        assert!(!s.group_proxy_wanted());
        assert!(s.rotate_providers, "the pool races by default");
        assert!(
            !s.client_patch,
            "nothing is patched until something patches it"
        );
        assert!(
            s.auto_patch_wanted(),
            "a fresh install is patched unasked (D27): that is what auto-patch is for"
        );
    }

    #[test]
    fn legacy_group_switch_requires_a_code_and_keeps_explicit_opt_out() {
        let empty = parse(r#"{"group_proxy":true,"group_key":" "}"#).unwrap();
        assert!(!empty.group_proxy);
        assert!(!empty.group_proxy_wanted());
        let enabled = parse(r#"{"group_proxy":true,"group_key":"saved"}"#).unwrap();
        assert!(enabled.group_proxy_wanted());
        let disabled = parse(r#"{"group_proxy":false,"group_key":"saved"}"#).unwrap();
        assert!(disabled.group_proxy_configured());
        assert!(!disabled.group_proxy_wanted());
    }

    /// G38 under D27: switching the patch off keeps it off, whatever auto-patch
    /// says, until the user asks for the patch again.
    #[test]
    fn a_patch_switched_off_by_hand_is_not_put_back() {
        let mut s = Settings::default();
        s.patch_declined = true;
        assert!(s.auto_patch, "the auto-patch wish itself is kept");
        assert!(!s.auto_patch_wanted());
        s.patch_declined = false;
        assert!(s.auto_patch_wanted());
        s.auto_patch = false;
        assert!(!s.auto_patch_wanted(), "and auto-patch off is off");
    }

    /// A hand-edited file with a byte-order mark keeps its contents.
    #[test]
    fn a_byte_order_mark_does_not_reset_the_file() {
        let s = parse("\u{feff}{\"dns\": false, \"patch_declined\": true}").expect("parses");
        assert!(!s.dns);
        assert!(s.patch_declined);
    }

    /// A file from a build before D27 has no `patch_declined`. With the patch
    /// off it reads as declined - an older build wrote "switched off by hand"
    /// exactly that way, and that patch must not come back unasked (G38) - and
    /// it is marked, so the window can settle it once.
    #[test]
    fn a_file_from_before_the_decline_flag_reads_conservatively() {
        let off = parse(r#"{"client_patch": false, "auto_patch": true}"#).expect("loads");
        assert!(off.patch_declined && off.decline_unrecorded);
        assert!(!off.auto_patch_wanted());

        let on = parse(r#"{"client_patch": true, "auto_patch": true}"#).expect("loads");
        assert!(!on.patch_declined && on.decline_unrecorded);
        assert!(on.auto_patch_wanted());

        let recorded = parse(r#"{"client_patch": false, "patch_declined": false}"#).expect("loads");
        assert!(!recorded.patch_declined && !recorded.decline_unrecorded);
        assert!(
            recorded.auto_patch_wanted(),
            "a recorded answer is taken as is"
        );
    }

    /// The marker never reaches the file, so a file this build wrote is never
    /// mistaken for an older one.
    #[test]
    fn the_unrecorded_marker_is_not_saved() {
        let s = Settings {
            decline_unrecorded: true,
            ..Settings::default()
        };
        let json = serde_json::to_string(&s).expect("serializes");
        assert!(!json.contains("decline_unrecorded"));
        assert!(json.contains("patch_declined"));
    }

    /// A save is a whole file or nothing, and leaves no temp behind.
    #[cfg(not(windows))]
    #[test]
    fn a_save_replaces_the_file_whole() {
        let dir = std::env::temp_dir().join("ag_settings_replace");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.json");
        std::fs::write(&file, "old").unwrap();
        write_replacing(&file, "{\"dns\": false}").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "{\"dns\": false}");
        let leftovers = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(leftovers, 1, "only the file itself");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_provider_is_on_until_it_is_explicitly_turned_off() {
        let mut s = Settings::default();
        assert!(s.provider_enabled("dns-ai"));
        s.set_provider_enabled("dns-ai", false);
        assert!(
            !s.provider_enabled("DNS-AI"),
            "the name match is case-blind"
        );
        assert_eq!(s.disabled_providers.len(), 1);
        // Turning it off twice must not leave two entries behind.
        s.set_provider_enabled("dns-ai", false);
        assert_eq!(s.disabled_providers.len(), 1);
        s.set_provider_enabled("dns-ai", true);
        assert!(s.disabled_providers.is_empty());
    }

    #[test]
    fn an_unknown_field_in_the_file_does_not_throw_the_whole_thing_away() {
        // A settings file written by a newer build must still load in an older
        // one - otherwise a downgrade silently resets every switch.
        let json = r#"{"dns": false, "something_from_the_future": 7}"#;
        let s: Settings = serde_json::from_str(json).expect("unknown fields are ignored");
        assert!(!s.dns);
        assert!(s.local_proxy, "fields left out keep their default");
        assert_eq!(s.theme, ThemeMode::System);
    }

    #[cfg(windows)]
    #[test]
    fn wsl_fields_preserve_the_upstream_positional_settings_format() {
        let settings = parse("[true,false]").expect("existing positional settings remain readable");
        assert!(settings.client_patch);
        assert!(!settings.auto_patch);
        assert!(!settings.patch_declined);
        assert!(settings.decline_unrecorded);
        assert!(settings.wsl.is_none());
        assert!(settings.legacy_transport_profile.is_none());
        assert!(settings.legacy_builtin_exits.is_none());
        let settings = parse(r#"[false,true,"fixture","",17,19]"#).unwrap();
        assert_eq!(settings.group_key, "fixture");
        assert_eq!(settings.group_key_at, 17);
        assert_eq!(settings.own_proxy_at, 19);
        assert!(parse("[true,null,null,true]").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn legacy_positional_settings_preserve_missing_and_null_metadata() {
        use serde_json::Value;

        for (text, client_patch, transport_profile, builtin_exits) in [
            ("[]", false, None, None),
            ("[null]", false, None, None),
            ("[null,null]", false, Some(&Value::Null), None),
            (
                "[null,null,null,true]",
                true,
                Some(&Value::Null),
                Some(&Value::Null),
            ),
        ] {
            let settings = parse(text).expect("valid legacy positional settings");
            assert_eq!(settings.client_patch, client_patch);
            assert!(settings.wsl.is_none());
            let saved = serde_json::to_value(settings).unwrap();
            assert_eq!(saved.get("transport_profile"), transport_profile);
            assert_eq!(saved.get("builtin_exits"), builtin_exits);
        }
    }

    #[cfg(windows)]
    #[test]
    fn legacy_positional_settings_validate_preferences_and_the_shared_tail() {
        use serde_json::json;

        let full = concat!(
            r#"[[false,["fixture"]],{"route":"fixture"},false,"#,
            r#"true,false,"fixture","legacy",17,19,false,false,true,false,"",[],"",true,[],true,true,"",false,[],"dark"]"#,
        );
        let settings = parse(full).unwrap();
        let preferences = settings.wsl.as_ref().unwrap();
        assert_eq!(preferences.distros, vec!["fixture"]);
        assert!(!preferences.enabled);
        assert!(settings.client_patch);
        assert!(!settings.auto_patch);
        assert_eq!(settings.group_key_at, 17);
        assert_eq!(settings.own_proxy_at, 19);
        assert_eq!(settings.theme, ThemeMode::Dark);
        let saved = serde_json::to_value(settings).unwrap();
        assert_eq!(saved["transport_profile"], json!({ "route": "fixture" }));
        assert_eq!(saved["builtin_exits"], json!(false));

        let object = parse(r#"[{"enabled":true,"distros":[]}]"#).unwrap();
        assert!(object.wsl.unwrap().enabled);
        for malformed in [
            r#"[{"enabled":"false","distros":[]}]"#,
            r#"[{"$serde_json::private::RawValue":"null"}]"#,
            "[[false]]",
        ] {
            let settings = parse(malformed).unwrap();
            assert_eq!(settings.stored_wsl, StoredWsl::Invalid, "{malformed}");
            assert!(settings.require_valid_wsl().is_err(), "{malformed}");
        }
        assert!(parse("[null,null,null,0]").is_none());
        let excess = format!("{},0]", full.strip_suffix(']').unwrap());
        assert!(parse(&excess).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn wsl_preferences_preserve_absence_and_explicit_off() {
        let mut settings = parse(r#"{"dns":false,"custom_dns":"192.0.2.53"}"#).unwrap();
        assert_eq!(settings.wsl, None);
        assert_eq!(settings.stored_wsl, StoredWsl::Missing);
        assert!(serde_json::to_value(&settings).unwrap().get("wsl").is_none());
        let null = parse(r#"{"wsl":null}"#).unwrap();
        assert!(null.wsl.is_none());
        assert_eq!(null.stored_wsl, StoredWsl::Null);
        assert!(serde_json::to_value(null).unwrap().get("wsl").is_none());
        settings.wsl = Some(crate::wsl_api::WslPreferences {
            enabled: false,
            distros: vec!["Дистрибутив с пробелом".into()],
        });
        let received = parse(&serde_json::to_string(&settings).unwrap()).unwrap();
        assert_eq!(received.wsl, settings.wsl);
        assert_eq!(received.stored_wsl, StoredWsl::Valid);
        assert!(!received.dns);
        assert_eq!(received.custom_dns, "192.0.2.53");
    }

    #[cfg(windows)]
    #[test]
    fn malformed_wsl_preserves_ordinary_reads_and_refuses_wsl_intent() {
        let saved = startup_snapshot(r#"{"dns":false,"custom_dns":"192.0.2.53","wsl":{"enabled":"false","distros":[]}}"#);
        let ordinary = saved.decode_ordinary().unwrap();
        assert_eq!(ordinary.stored_wsl, StoredWsl::Invalid);
        assert!(!ordinary.dns);
        assert_eq!(ordinary.custom_dns, "192.0.2.53");
        assert!(!definitely_no_wsl(&ordinary));
        assert!(saved.bind(&ordinary).is_err());
        let preferences = crate::wsl_api::WslPreferences { enabled: false, distros: Vec::new() };
        assert!(saved.with_preferences(&ordinary, &preferences).is_err());
        assert!(saved.with_deactivation(&ordinary).is_err());
        let digest = saved.sha256();
        assert!(saved.receive(&digest).is_err());
        assert!(parse(r#"{"dns":null,"wsl":false}"#).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn ordinary_save_of_malformed_wsl_updates_only_the_effective_ordinary_entry() {
        let input = concat!("\u{feff}", r#"{"dns":false,"future":{"opaque":[ 1e+02 ]},
            "wsl":{"enabled":"false","distros":[]},"d\u006es":true,
            "future":"\u0061","wsl":[ false ],"transport_profile":null}"#);
        let saved = startup_snapshot(input);
        let mut settings = saved.decode_ordinary().unwrap();
        assert!(settings.dns);
        assert!(settings.prepare_ordinary_save(Some(&saved)).unwrap().is_none());
        settings.dns = false;
        settings.theme = ThemeMode::Dark;
        let output = settings.prepare_ordinary_save(Some(&saved)).unwrap().unwrap();
        assert!(output.starts_with('\u{feff}'));
        let before = SavedWslIntent::ordered_raw_fields(input.trim_start_matches('\u{feff}')).unwrap();
        let after = SavedWslIntent::ordered_raw_fields(output.trim_start_matches('\u{feff}')).unwrap();
        assert_eq!(after.len(), before.len() + 1);
        for (i, ((before_key, before_value), (after_key, after_value))) in before.iter().zip(&after).enumerate() {
            assert_eq!(before_key.get(), after_key.get());
            let expected_value = if i == 3 { "false" } else { before_value.get() };
            assert_eq!(after_value.get(), expected_value);
        }
        let (new_key, new_value) = after.last().unwrap();
        assert_eq!((new_key.get(), new_value.get()), (r#""theme""#, r#""dark""#));
        let received = parse(&output).unwrap();
        assert_eq!(received.stored_wsl, StoredWsl::Invalid);
        assert!(!received.dns);
        assert_eq!(received.theme, ThemeMode::Dark);
    }

    #[cfg(windows)]
    #[test]
    fn ordinary_save_preserves_null_and_malformed_positional_wsl_tokens() {
        for (input, token, state) in [
            (r#"{"wsl":null,"dns":true}"#, "null", StoredWsl::Null),
            (r#"[[ false ],null,{"keep":[ 1e+02 ]},true,false]"#, "[ false ]", StoredWsl::Invalid),
        ] {
            let saved = startup_snapshot(input);
            let mut settings = saved.decode_ordinary().unwrap();
            settings.dns = false;
            let output = startup_snapshot(&settings.prepare_ordinary_save(Some(&saved)).unwrap().unwrap());
            assert_eq!(output.raw_fields().unwrap()["wsl"].get(), token);
            let received = output.decode_ordinary().unwrap();
            assert_eq!(received.stored_wsl, state);
            assert!(!received.dns);
        }
    }

    #[cfg(windows)]
    #[test]
    fn ordinary_save_preserves_effective_flags_when_normalizing_wsl_positions() {
        for wsl in ["null", "[ false ]"] {
            let text = format!(r#"[{wsl},null,null,false,true,"fixture","",0,0,false,true,true,false]"#);
            let saved = startup_snapshot(&text);
            let mut settings = saved.decode_ordinary().unwrap();
            assert!(settings.patch_declined && settings.group_proxy_wanted());
            assert!(settings.prepare_ordinary_save(Some(&saved)).unwrap().is_none());
            settings.theme = ThemeMode::Dark;
            let output = startup_snapshot(&settings.prepare_ordinary_save(Some(&saved)).unwrap().unwrap());
            let fields = output.raw_fields().unwrap();
            assert_eq!(fields["wsl"].get(), wsl);
            assert_eq!(fields["patch_declined"].get(), "true");
            assert_eq!(fields["group_proxy"].get(), "true");
            let received = output.decode_ordinary().unwrap();
            assert_eq!(serde_json::to_value(received).unwrap(), serde_json::to_value(settings).unwrap());
        }
    }

    #[cfg(windows)]
    #[test]
    fn ordinary_save_only_records_omitted_flags_if_inference_would_change() {
        let saved = startup_snapshot(r#"{"wsl":false,"client_patch":false}"#);
        let mut settings = saved.decode_ordinary().unwrap();
        settings.theme = ThemeMode::Dark;
        let output = startup_snapshot(&settings.prepare_ordinary_save(Some(&saved)).unwrap().unwrap());
        let fields = output.raw_fields().unwrap();
        assert!(!fields.contains_key("patch_declined"));
        assert!(!fields.contains_key("group_proxy"));

        settings.client_patch = true;
        settings.group_key = "fixture".into();
        let output = startup_snapshot(&settings.prepare_ordinary_save(Some(&saved)).unwrap().unwrap());
        let fields = output.raw_fields().unwrap();
        assert_eq!(fields["patch_declined"].get(), "true");
        assert_eq!(fields["group_proxy"].get(), "false");
        let received = output.decode_ordinary().unwrap();
        assert_eq!(serde_json::to_value(received).unwrap(), serde_json::to_value(settings).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn ordinary_save_rejects_stale_clone_and_only_observed_absence_can_initialize() {
        let original = startup_snapshot(r#"{"wsl":false,"dns":false}"#);
        let mut first = original.decode_ordinary().unwrap();
        let mut sibling = first.clone();
        first.dns = true;
        let next = first.prepare_ordinary_save(Some(&original)).unwrap().unwrap();
        let next = startup_snapshot(&next);
        sibling.theme = ThemeMode::Dark;
        assert!(sibling.prepare_ordinary_save(Some(&next)).is_err());
        assert!(sibling.prepare_ordinary_save(None).is_err());
        assert!(Settings::default().prepare_ordinary_save(None).is_err());
        assert!(Settings::missing().prepare_ordinary_save(Some(&next)).is_err());
        assert!(Settings::missing().prepare_ordinary_save(None).unwrap().is_some());
    }

    #[cfg(windows)]
    #[test]
    fn save_outcomes_keep_prepublication_causes_separate_from_native_effect() {
        use SettingsSaveOutcome::{GuardRefused, OrdinaryNotPublished, PublishedUnconfirmed, Unknown};
        use SettingsWriteScope::{Ordinary, WslProtected};

        let classify = |scope, effect, write_io| {
            SettingsSaveFailure::from_publication_error(scope, effect, write_io, "synthetic failure".into()).into_outcome()
        };
        assert!(matches!(classify(Ordinary, Some(false), true), OrdinaryNotPublished(_)));
        assert!(matches!(classify(WslProtected, Some(false), true), GuardRefused(_)));
        assert!(matches!(classify(Ordinary, Some(false), false), GuardRefused(_)));
        assert!(matches!(classify(Ordinary, Some(true), true), PublishedUnconfirmed(_)));
        assert!(matches!(classify(Ordinary, None, true), Unknown(_)));
        assert!(matches!(SettingsSaveFailure::guard("fixture writer busy".into()).into_outcome(), GuardRefused(_)));
    }

    #[cfg(windows)]
    #[test]
    fn ordinary_save_accepts_a_new_ordinary_file_but_not_wsl_settings() {
        let missing = Settings::missing();
        let ordinary = startup_snapshot(r#"{"dns":true,"theme":"light"}"#);
        let (text, scope) = missing.prepare_save_plan(Some(&ordinary))
            .map_err(|error| error.message().to_owned()).unwrap();
        assert!(matches!(scope, SettingsWriteScope::Ordinary));
        assert_eq!(text.unwrap(), serde_json::to_string_pretty(&missing).unwrap());

        let wsl = startup_snapshot(r#"{"wsl":{"enabled":true,"distros":["fixture"]}}"#);
        let error = missing.prepare_save_plan(Some(&wsl)).err().expect("WSL settings must be preserved");
        assert!(matches!(error.into_outcome(), SettingsSaveOutcome::GuardRefused(_)));
    }

    #[cfg(windows)]
    #[test]
    fn wsl_free_last_writer_wins_only_against_a_current_wsl_free_file() {
        let loaded_bytes = startup_snapshot(r#"{"dns":false,"auto_patch":true,"theme":"system"}"#);
        let mut loaded = loaded_bytes.decode_ordinary().unwrap();
        loaded.theme = ThemeMode::Dark;

        // A second writer changes settings between this load and receiving the file under the lease.
        let after_lease = startup_snapshot(r#"{"dns":true,"auto_patch":false,"theme":"light"}"#);
        let (text, scope) = loaded.prepare_save_plan(Some(&after_lease))
            .map_err(|error| error.message().to_owned()).unwrap();
        assert!(matches!(scope, SettingsWriteScope::Ordinary));
        assert_eq!(text.unwrap(), serde_json::to_string_pretty(&loaded).unwrap());

        for appeared in [
            r#"{"dns":true,"wsl":{"enabled":true,"distros":["fixture"]}}"#,
            r#"{"dns":true,"wsl":null}"#,
            r#"{"dns":true,"wsl":false}"#,
            r#"{"dns":true,"transport_profile":null}"#,
            r#"{"dns":null}"#,
        ] {
            let after_lease = startup_snapshot(appeared);
            let rejected = loaded.prepare_save_plan(Some(&after_lease)).err().unwrap();
            assert!(matches!(rejected.into_outcome(), SettingsSaveOutcome::GuardRefused(_)), "{appeared}");
        }
        assert!(loaded.prepare_save_plan(None).is_err());
        assert!(Settings::missing().prepare_save_plan(Some(&after_lease)).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn exact_saved_intent_only_proves_no_wsl_for_absent_fields() {
        for (input, no_wsl) in [
            (r#"{"dns":false}"#, true),
            ("[true,false]", true),
            (r#"{"wsl":null}"#, false),
            (r#"{"transport_profile":null}"#, false),
            ("[null]", false),
            (r#"{"wsl":{"enabled":false,"distros":[]}}"#, false),
        ] {
            let saved = startup_snapshot(input);
            let digest = saved.sha256();
            let settings = saved.receive(&digest).unwrap();
            assert_eq!(definitely_no_wsl(&settings), no_wsl, "{input}");
            assert!(startup_snapshot(&format!("{input} ")).receive(&digest).is_err());
        }
    }

    #[cfg(windows)]
    const EXPLICIT_WSL_INTENT: &str = r#"{"auto_patch":true,"patch_declined":false,"client_patch":false,"dns":false,
        "local_proxy":true,"own_proxy_enabled":false,"group_proxy":false,"group_key":"",
        "wsl":{"enabled":true,"distros":["fixture"],"future":{"n":1e+02}},
        "builtin_exits":null,"future":[ "\u0061" ]}"#;

    #[cfg(windows)]
    #[test]
    fn ordinary_save_preserves_wsl_metadata_and_nested_tokens_with_valid_preferences() {
        for input in [EXPLICIT_WSL_INTENT, r#"{"transport_profile":null,"future":[ "\u0061" ],"dns":false}"#] {
            let original = startup_snapshot(input);
            let mut settings = original.decode().unwrap();
            settings.dns = true;
            let output = startup_snapshot(&settings.prepare_ordinary_save(Some(&original)).unwrap().unwrap());
            let original_fields = original.raw_fields().unwrap();
            let changed_fields = output.raw_fields().unwrap();
            assert_eq!(changed_fields.len(), original_fields.len());
            for (name, value) in original_fields {
                assert_eq!(changed_fields[&name].get(), if name == "dns" { "true" } else { value.get() });
            }
            let received = output.decode().unwrap();
            assert!(received.dns);
            assert_eq!(received.wsl, settings.wsl);
        }
        let ordinary = startup_snapshot(r#"{"dns":false,"future":[1e+02]}"#);
        let mut settings = ordinary.decode().unwrap();
        settings.dns = true;
        assert_eq!(settings.prepare_ordinary_save(Some(&ordinary)).unwrap().unwrap(),
            serde_json::to_string_pretty(&settings).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn noncanonical_automatic_wsl_binds_exact_observed_bytes_and_explicit_choices() {
        let original = startup_snapshot(EXPLICIT_WSL_INTENT);
        let mut edited = original.decode().unwrap();
        edited.dns = true;
        let written = edited.prepare_ordinary_save(Some(&original)).unwrap().unwrap();
        let saved = startup_snapshot(&written);
        assert!(original.bind(&edited).is_err());
        assert!(saved.bind(&edited).is_err());
        let observed = saved.decode().unwrap();
        let digest = saved.bind(&observed).unwrap();
        assert_eq!(digest, saved.sha256());
        let changed = startup_snapshot(&format!("{written} "));
        assert!(changed.bind(&observed).is_err());
        assert!(changed.receive(&digest).is_err());
        assert!(saved.receive(&digest).unwrap().dns);

        for input in [
            EXPLICIT_WSL_INTENT.replace(r#""auto_patch":true,"#, ""),
            EXPLICIT_WSL_INTENT.replace(r#""enabled":true,"#, r#""enabled":false,"enabled":true,"#),
            r#"[[true,["fixture"]],null,null,false,true,"","",0,0,false,true,true,false]"#.into(),
        ] {
            let saved = startup_snapshot(&input);
            let observed = saved.decode().unwrap();
            assert!(saved.bind(&observed).is_err(), "{input}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn manual_wsl_intent_rejects_nested_duplicate_preferences() {
        let duplicated = startup_snapshot(r#"{"wsl":{"enabled":false,"enabled":true,"distros":["fixture"]}}"#);
        let settings = duplicated.decode().unwrap();
        assert!(duplicated.check_known(&settings).is_ok());
        assert!(duplicated.raw_fields().is_ok());
        assert!(duplicated.bind_local(&settings).is_err());

        for input in [
            r#"{"wsl":{"enabled":true,"distros":["fixture"]}}"#,
            r#"{"wsl":[true,["fixture"]]}"#,
            r#"{"unrelated":{"repeat":1,"repeat":2}}"#,
        ] {
            let saved = startup_snapshot(input);
            let settings = saved.decode().unwrap();
            assert_eq!(saved.bind_local(&settings).unwrap(), saved.sha256());
        }
    }

    #[cfg(windows)]
    #[test]
    fn deactivation_preflight_and_write_share_the_exact_typed_preimage() {
        let original = startup_snapshot(r#"{"dns":false,"future":1,"future":2}"#);
        let settings = original.decode().unwrap();
        let (output, no_wsl) = settings.prepare_deactivation(Some(&original)).unwrap();
        assert!(no_wsl);
        assert_eq!(output.matches(r#""future""#).count(), 2);
        assert!(settings.prepare_deactivation(None).is_err());
        assert!(settings.prepare_deactivation(Some(&startup_snapshot("{}"))).is_err());
        assert!(Settings::missing().prepare_deactivation(Some(&original)).is_err());
        assert!(Settings::missing().prepare_deactivation(None).unwrap().1);
        assert!(Settings::default().prepare_deactivation(None).is_err());

        let selected = startup_snapshot(EXPLICIT_WSL_INTENT);
        let settings = selected.decode().unwrap();
        assert!(!settings.prepare_deactivation(Some(&selected)).unwrap().1);
        assert!(settings.prepare_deactivation(None).is_err());
        let malformed = startup_snapshot(r#"{"wsl":false}"#);
        let settings = malformed.decode_ordinary().unwrap();
        assert!(settings.prepare_deactivation(Some(&malformed)).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn scoped_wsl_write_preserves_omitted_and_opaque_fields() {
        use crate::wsl_api::WslPreferences;

        let saved = SavedWslIntent { raw: br#"{
            "dns": false,
            "group_key": "fixture",
            "builtin_exits": null,
            "future": {"items": [null, 1.234567890123456789012345, {"x": true}]},
            "wsl": {"enabled": false, "distros": ["fixture"]}
        }"#.to_vec() };
        let known = saved.decode().unwrap();
        assert!(known.group_proxy && known.decline_unrecorded);
        assert_eq!(saved.with_preferences(&known, known.wsl.as_ref().unwrap()).unwrap(), None);

        let selection = WslPreferences { enabled: true, distros: vec!["fixture".into()] };
        let text = saved.with_preferences(&known, &selection).unwrap().unwrap();
        let changed = SavedWslIntent { raw: text.into_bytes() };
        let mut before_fields = saved.raw_fields().unwrap();
        let mut after_fields = changed.raw_fields().unwrap();
        before_fields.remove("wsl");
        after_fields.remove("wsl");
        let tokens = |fields: &std::collections::BTreeMap<String, Box<serde_json::value::RawValue>>| {
            fields.iter().map(|(key, value)| (key.clone(), value.get().to_owned()))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        assert_eq!(tokens(&after_fields), tokens(&before_fields));
        assert!(!after_fields.contains_key("group_proxy"));
        assert!(!after_fields.contains_key("patch_declined"));
        assert_eq!(after_fields["builtin_exits"].get(), "null");
        assert!(after_fields["future"].get().contains("1.234567890123456789012345"));

        let mut expected = known;
        expected.wsl = Some(selection.clone());
        assert!(changed.check_known(&expected).is_ok());
        assert!(changed.bind(&expected).is_err());
        let digest = changed.sha256();
        expected.dns = true;
        assert!(changed.with_preferences(&expected, &selection).is_err());
        assert_eq!(changed.receive(&digest).unwrap().wsl, Some(selection.clone()));

        let ambiguous = SavedWslIntent { raw: br#"{"wsl":null,"wsl":null}"#.to_vec() };
        assert!(ambiguous.with_preferences(&ambiguous.decode().unwrap(), &selection).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn deactivation_preserves_opaque_settings_and_disables_only_owned_switches() {
        let saved = SavedWslIntent { raw: br#"{
            "auto_patch": true, "client_patch": true, "dns": true,
            "group_key": "fixture", "group_proxy": true,
            "own_proxy_enabled": true, "own_proxy": "fixture-proxy",
            "wsl": {"enabled": true, "distros": ["fixture"], "future_wsl": [3, 7]},
            "future": {"keep": "verbatim"}, "transport_profile": null
        }"#.to_vec() };
        let changed = saved.with_deactivation(&saved.decode().unwrap()).unwrap();
        let after: serde_json::Value = serde_json::from_str(&changed).unwrap();
        for flag in ["auto_patch", "client_patch", "dns", "local_proxy", "group_proxy", "own_proxy_enabled"] {
            assert_eq!(after[flag], false);
        }
        assert_eq!(after["patch_declined"], true);
        assert_eq!(after["wsl"], serde_json::json!({"enabled": false, "distros": ["fixture"], "future_wsl": [3, 7]}));
        assert_eq!(after["future"], serde_json::json!({"keep": "verbatim"}));
        assert_eq!(after["own_proxy"], "fixture-proxy");
        assert!(after.get("transport_profile").is_some_and(serde_json::Value::is_null));

        let legacy = SavedWslIntent { raw: br#"{"client_patch":true,"auto_patch":true}"#.to_vec() };
        let changed = legacy.with_deactivation(&legacy.decode().unwrap()).unwrap();
        let after: serde_json::Value = serde_json::from_str(&changed).unwrap();
        assert!(after.get("wsl").is_none());
        assert_eq!(after["client_patch"], false);

        let configured = SavedWslIntent { raw: br#"{"own_proxy":"fixture","provider_order":["fixture"]}"#.to_vec() };
        let changed = configured.with_deactivation(&configured.decode().unwrap()).unwrap();
        let changed = serde_json::from_str::<serde_json::Value>(&changed).unwrap();
        assert_eq!(changed["own_proxy"], "fixture");
        assert_eq!(changed["provider_order"], serde_json::json!(["fixture"]));
    }

    #[cfg(windows)]
    #[test]
    fn deactivation_materializes_switches_for_short_settings() {
        use serde_json::Value;

        for (text, wsl, transport, exits) in [
            ("{}", None, None, None),
            (r#"{"client_patch":true}"#, None, None, None),
            ("[true]", None, None, None),
            ("[null]", Some(&Value::Null), None, None),
            ("[null,null]", Some(&Value::Null), Some(&Value::Null), None),
            ("[null,null,null,true]", Some(&Value::Null), Some(&Value::Null), Some(&Value::Null)),
        ] {
            let saved = SavedWslIntent { raw: text.as_bytes().to_vec() };
            let output = saved.with_deactivation(&saved.decode().unwrap()).unwrap();
            let output = SavedWslIntent { raw: output.into_bytes() };
            let fields = output.raw_fields().unwrap();
            for flag in ["client_patch", "auto_patch", "dns", "local_proxy", "group_proxy", "own_proxy_enabled"] {
                assert_eq!(fields[flag].get(), "false", "{text}: {flag}");
            }
            assert_eq!(fields["patch_declined"].get(), "true");
            for (name, expected) in [("wsl", wsl), ("transport_profile", transport), ("builtin_exits", exits)] {
                assert_eq!(fields.get(name).map(|raw| raw.get()), expected.map(|_| "null"), "{text}: {name}");
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn deactivation_keeps_ordered_duplicate_data_without_wsl_fields() {
        let saved = SavedWslIntent {
            raw: br#"{"d\u006es":false,"f\u0075ture":[ 1e+02, "\u0061" ],"dns":true,"future":{ "keep" : 1.234567890123456789 },"last":null}"#.to_vec(),
        };
        let changed = saved.with_deactivation(&saved.decode().unwrap()).unwrap();
        assert_eq!(changed, concat!(
            "{\n",
            "  \"f\\u0075ture\": [ 1e+02, \"\\u0061\" ],\n",
            "  \"future\": { \"keep\" : 1.234567890123456789 },\n",
            "  \"last\": null,\n",
            "  \"auto_patch\": false,\n",
            "  \"client_patch\": false,\n",
            "  \"dns\": false,\n",
            "  \"group_proxy\": false,\n",
            "  \"local_proxy\": false,\n",
            "  \"own_proxy_enabled\": false,\n",
            "  \"patch_declined\": true\n",
            "}",
        ));
        let saved = SavedWslIntent { raw: changed.into_bytes() };
        let digest = saved.sha256();
        let mut edited = saved.raw.clone();
        edited.push(b'\n');
        assert!(!saved.receive(&digest).unwrap().dns);
        assert!(SavedWslIntent { raw: edited }.receive(&digest).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn deactivation_rejects_invalid_values_and_protected_duplicates() {
        let invalid = SavedWslIntent {
            raw: br#"{"future":"\uD800","future":true}"#.to_vec(),
        };
        assert!(invalid.with_deactivation(&Settings::default()).is_err());

        for protected in [r"\u0077sl", "transport_profile", "builtin_exits"] {
            let text = format!(r#"{{"future":1,"{protected}":null,"future":2}}"#);
            let saved = SavedWslIntent { raw: text.into_bytes() };
            assert!(saved.with_deactivation(&saved.decode().unwrap()).is_err());
        }
        let nested = SavedWslIntent {
            raw: br#"{"wsl":{"enabled":true,"enabled":false,"distros":[]}}"#.to_vec(),
        };
        assert!(nested.with_deactivation(&nested.decode().unwrap()).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn deactivation_normalizes_full_legacy_positions_with_raw_values() {
        let tail = r#"true,false,"fi\u0078ture","",17,19,false,false,true,false,"",[],"",true,[],true,true,"",false,["keep"],"dark""#;
        for preferences in [r#"[true,[ "\u0061" ]]"#, r#"{"enabled":true,"distros":[ "\u0061" ],"future":1e+02}"#] {
            let text = format!(r#"[{preferences},{{ "legacy" : [1e+02] }},null,{tail}]"#);
            let saved = SavedWslIntent { raw: text.as_bytes().to_vec() };
            let output = saved.with_deactivation(&saved.decode().unwrap()).unwrap();
            let output = SavedWslIntent { raw: output.into_bytes() };
            let decoded = output.decode().unwrap();
            assert_eq!(decoded.theme, ThemeMode::Dark);
            assert!(!decoded.wsl.unwrap().enabled);
            let fields = output.raw_fields().unwrap();
            assert_eq!(fields["group_key"].get(), r#""fi\u0078ture""#);
            assert_eq!(fields["license_key"].get(), r#""""#);
            assert_eq!(fields["manual_paths"].get(), r#"["keep"]"#);
            assert_eq!(fields["transport_profile"].get(), r#"{ "legacy" : [1e+02] }"#);
            assert_eq!(fields["builtin_exits"].get(), "null");
            let wsl = SavedWslIntent { raw: fields["wsl"].get().as_bytes().to_vec() };
            let preferences_fields = wsl.raw_fields().unwrap();
            assert_eq!(preferences_fields["distros"].get(), r#"[ "\u0061" ]"#);
            assert_eq!(preferences_fields.get("future").map(|value| value.get()),
                preferences.starts_with('{').then_some("1e+02"));

            let excessive = format!("{},0]", text.strip_suffix(']').unwrap());
            let excessive = SavedWslIntent { raw: excessive.into_bytes() };
            assert!(excessive.with_deactivation(&Settings::default()).is_err());
        }
        for invalid in ["[true,0]", "[[true,[0]]]", "[null,null,null,0]"] {
            let saved = SavedWslIntent { raw: invalid.as_bytes().to_vec() };
            assert!(saved.with_deactivation(&Settings::default()).is_err(), "{invalid}");
        }
    }

    #[cfg(windows)]
    fn startup_snapshot(text: &str) -> SavedWslIntent {
        SavedWslIntent { raw: text.as_bytes().to_vec() }
    }

    #[cfg(windows)]
    fn simulate_startup_decline(
        loaded: &str,
        before: Option<&str>,
        readback: Option<&str>,
        saved: bool,
    ) -> Settings {
        let mut settings = parse(loaded).unwrap();
        let mut reads = [before, readback].into_iter();
        settings.settle_startup_decline_with(
            false,
            || reads.next().flatten().map(startup_snapshot),
            |settings| {
                assert!(!settings.patch_declined && !settings.decline_unrecorded);
                settings.observe_settings_save(saved);
                if saved { Ok(()) } else { Err(SettingsSaveFailure::guard("synthetic save failed before publication".into())) }
            },
        );
        settings
    }

    #[cfg(windows)]
    #[test]
    fn startup_decline_does_not_use_restored_bytes_after_unconfirmed_publication() {
        for failure in [
            SettingsSaveFailure::PublishedUnconfirmed("synthetic post-rename readback failure".into()),
            SettingsSaveFailure::Unknown("synthetic unknown publication effect".into()),
        ] {
            let mut settings = parse("{}").unwrap();
            let mut reads = 0;
            settings.settle_startup_decline_with(false, || {
                reads += 1;
                // The preimage is also what an external writer could restore after the failure.
                Some(startup_snapshot("{}"))
            }, |settings| {
                settings.observe_settings_save(true);
                Err(failure)
            });
            assert_eq!(reads, 1, "an unconfirmed save cannot use the old bytes as proof");
            assert!(startup_snapshot("{}").with_deactivation(&settings).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn confirmed_read_receives_current_opaque_values_and_distinguishes_absence_from_failure() {
        let original = startup_snapshot(r#"{"dns":true,"wsl":false}"#);
        let stale = original.decode_ordinary().unwrap();
        let current = r#"{"dns":false,"wsl":false,"unknown":[ 1e+02 ]}"#;
        let fresh = Settings::load_confirmed_with(|| Ok(Some(startup_snapshot(current)))).unwrap();
        assert!(!fresh.dns);
        assert_eq!(fresh.stored_wsl, StoredWsl::Invalid);
        let checked = startup_snapshot(current);
        assert!(fresh.prepare_ordinary_save(Some(&checked)).unwrap().is_none());
        assert!(stale.prepare_ordinary_save(Some(&checked)).is_err());

        let missing = Settings::load_confirmed_with(|| Ok(None)).unwrap();
        assert!(missing.prepare_ordinary_save(None).unwrap().is_some());
        assert!(missing.prepare_ordinary_save(Some(&checked)).is_err());
        assert!(Settings::load_confirmed_with(|| Ok(Some(startup_snapshot("{")))).is_err());
        assert!(Settings::load_confirmed_with(|| Err("identity unavailable".into())).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn failed_startup_decline_save_allows_deactivation_of_the_same_bytes() {
        for text in [
            "{}",
            "[false]",
            r#"[false,true,"","",0,0,false]"#,
            r#"[[true,["fixture"]],null,false,false,true,"","",0,0,false]"#,
        ] {
            let persisted = startup_snapshot(text);
            let old = persisted.decode().unwrap();
            assert!(old.decline_unrecorded && old.patch_declined, "{text}");
            let settled = simulate_startup_decline(text, Some(text), Some(text), false);
            assert!(persisted.check_known(&settled).is_err(), "{text}");
            let output = persisted.with_deactivation(&settled).unwrap();
            assert!(parse(&output).unwrap().patch_declined);

            let mut mismatched = settled.clone();
            mismatched.dns = false;
            assert!(persisted.with_deactivation(&mismatched).is_err());
            if let Some(preferences) = &mut mismatched.wsl {
                mismatched.dns = settled.dns;
                preferences.distros.push("different".into());
                assert!(persisted.with_deactivation(&mismatched).is_err());
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn startup_decline_proof_requires_a_checked_snapshot_and_unchanged_failed_save_readback() {
        let input = "{}";
        let persisted = startup_snapshot(input);
        for (before, readback, saved) in [
            (None, Some(input), false),
            (Some(r#"{"dns":false}"#), Some(input), false),
            (Some(r#"{"patch_declined":true}"#), Some(input), false),
            (Some(input), None, false),
            (Some(input), Some("{ }"), false),
            (Some(input), Some(input), true),
        ] {
            let settled = simulate_startup_decline(input, before, readback, saved);
            assert!(persisted.with_deactivation(&settled).is_err());
        }
        let settled = simulate_startup_decline(input, Some(input), Some(input), false);
        assert!(startup_snapshot("{ }").with_deactivation(&settled).is_err());
        let recorded = startup_snapshot(r#"{"patch_declined":false}"#);
        assert!(recorded.with_deactivation(&settled).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn decline_proof_follows_clones_and_clone_saves_revoke_the_shared_slot() {
        let input = "{}";
        let mut settings = simulate_startup_decline(input, Some(input), Some(input), false);
        settings = settings.clone();
        settings.observe_settings_save(false);
        let persisted = startup_snapshot(input);
        assert!(persisted.with_deactivation(&settings).is_ok());

        let saved_clone = settings.clone();
        saved_clone.observe_settings_save(true);
        assert!(persisted.with_deactivation(&settings).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn recorded_decline_or_successful_owner_save_cannot_authorize_external_key_removal() {
        let input = "{}";
        let persisted = startup_snapshot(input);
        let settled = simulate_startup_decline(input, Some(input), Some(input), false);
        assert!(persisted.with_deactivation(&settled).is_ok());

        let written = serde_json::to_string(&settled).unwrap();
        let reloaded = parse(&written).unwrap();
        assert!(!reloaded.decline_unrecorded);
        assert!(persisted.with_deactivation(&reloaded).is_err());
        assert!(persisted.with_deactivation(&settled).is_ok());

        settled.observe_settings_save(true);
        let restored = startup_snapshot(input);
        assert_eq!(restored.sha256(), persisted.sha256());
        assert!(restored.with_deactivation(&settled).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn wsl_intent_compares_the_exact_persisted_bytes() {
        let settings = Settings::default();
        let bytes = serde_json::to_vec_pretty(&settings).unwrap();
        let checked = SavedWslIntent { raw: bytes.clone() };
        let sha = checked.bind(&settings).unwrap();
        assert_eq!(checked.receive(&sha).unwrap().wsl, None);

        let mut changed = bytes;
        changed.push(b'\n');
        let other = SavedWslIntent { raw: changed };
        assert_ne!(other.sha256(), sha);
        assert!(other.bind(&settings).is_err());
        assert!(other.receive(&sha).is_err());
        for raw in [vec![0xff], b"{".to_vec()] {
            let invalid = SavedWslIntent { raw };
            let digest = invalid.sha256();
            assert!(invalid.bind(&settings).is_err());
            assert!(invalid.receive(&digest).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn legacy_wsl_metadata_survives_normal_settings_serialization() {
        for text in [
            r#"{"dns":false}"#,
            r#"{"dns":false,"transport_profile":null,"builtin_exits":false}"#,
            r#"{"dns":false,"transport_profile":"existing_configured","builtin_exits":null}"#,
            r#"{"dns":false,"transport_profile":{"opaque_example":[null,7]},"builtin_exits":[true]}"#,
        ] {
            let input: serde_json::Value = serde_json::from_str(text).unwrap();
            let mut settings = parse(text).unwrap();
            assert!(!settings.dns);
            assert!(!format!("{settings:?}").contains("opaque_example"));
            settings.theme = ThemeMode::Dark;
            let raw = serde_json::to_vec_pretty(&settings).unwrap();
            let saved: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            for field in ["transport_profile", "builtin_exits"] {
                assert_eq!(saved.get(field), input.get(field));
            }
            assert_eq!(saved["theme"], "dark");
            let checked = SavedWslIntent { raw };
            let sha = checked.bind(&checked.decode().unwrap()).unwrap();
            let received = checked.receive(&sha).unwrap();
            assert_eq!(serde_json::to_value(received).unwrap(), saved);
        }

        let absent = parse("{}").unwrap();
        let explicit_null = parse(r#"{"transport_profile":null}"#).unwrap();
        assert_ne!(
            serde_json::to_value(&absent).unwrap(),
            serde_json::to_value(&explicit_null).unwrap()
        );
        let checked = SavedWslIntent {
            raw: serde_json::to_vec_pretty(&explicit_null).unwrap(),
        };
        assert!(checked.bind(&absent).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn legacy_wsl_metadata_with_literal_keys_survives_read_write_read() {
        use serde_json::json;

        let text = concat!(
            "\u{feff}",
            r#"{"$serde_json::private::RawValue":"null","dns":false,
                "transport_profile":{"ordinary":true,"$serde_json::private::RawValue":"null"},
                "builtin_exits":[{"$serde_json::private::RawValue":{"$serde_json::private::RawValue":null}}]}"#,
        );
        let settings = parse(text).unwrap();
        let saved = SavedWslIntent {
            raw: serde_json::to_vec_pretty(&settings).unwrap(),
        };
        let digest = saved.bind(&saved.decode().unwrap()).unwrap();
        let received = saved.receive(&digest).unwrap();

        for settings in [&settings, &received] {
            assert!(!settings.dns);
            let value = serde_json::to_value(settings).unwrap();
            assert_eq!(
                value["transport_profile"],
                json!({ "ordinary": true, "$serde_json::private::RawValue": "null" })
            );
            assert_eq!(
                value["builtin_exits"],
                json!([{ "$serde_json::private::RawValue": { "$serde_json::private::RawValue": null } }])
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn saved_wsl_gate_profiles_require_exact_explicit_transport_fields() {
        let receive = |raw: &str| SavedWslIntent {
            raw: raw.as_bytes().to_vec(),
        }.gate_transport();
        assert!(matches!(receive("{}"), Ok(WslGateTransport::Configured(_))));
        assert!(matches!(
            receive(r#"{"transport_profile":"system_tcp","dns":false,"local_proxy":true}"#),
            Ok(WslGateTransport::SystemTcp)
        ));
        assert!(matches!(
            receive(r#"{"transport_profile":"existing_configured","dns":false,"local_proxy":false,
                "builtin_exits":false,"group_proxy":false,"own_proxy_enabled":true}"#),
            Ok(WslGateTransport::Configured(settings)) if settings.own_proxy_enabled
        ));
        for invalid in [
            r#"{"transport_profile":null}"#,
            r#"{"transport_profile":"unknown"}"#,
            r#"{"transport_profile":"system_tcp","dns":false}"#,
            r#"{"transport_profile":"system_tcp","dns":true,"local_proxy":true}"#,
            r#"{"transport_profile":"system_tcp","dns":false,"local_proxy":false}"#,
            r#"{"transport_profile":"existing_configured","dns":false,"local_proxy":true}"#,
            r#"{"transport_profile":"existing_configured","dns":false,"local_proxy":false,
                "builtin_exits":false,"group_proxy":false,"own_proxy_enabled":false}"#,
            r#"{"transport_profile":"system_tcp","dns":false,"local_proxy":true,"transport_profile":"system_tcp"}"#,
        ] {
            assert!(receive(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn theme_mode_defaults_to_system_and_round_trips() {
        assert_eq!(Settings::default().theme, ThemeMode::System);
        for mode in [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark] {
            let s = Settings {
                theme: mode,
                ..Settings::default()
            };
            let json = serde_json::to_string(&s).unwrap();
            let parsed = parse(&json).unwrap();
            assert_eq!(parsed.theme, mode);
        }
    }
}
