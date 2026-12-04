//! Shared GUI/controller values. These carry observations, never installation
//! authority or a second persisted settings store.

use serde::{Deserialize, Serialize};

/// Wanted configuration. An absent enclosing Settings field means migration
/// is unresolved; it must not be replaced with an implicit disabled choice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslPreferences {
    pub enabled: bool,
    pub distros: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationState { Unknown, Present, Absent }

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RegistrationFreshness { #[default] Unobserved, Current, Stale }

/// Exact registration name plus separately observed availability and intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredDistro {
    pub name: String,
    pub registration: RegistrationState,
    pub selected: bool,
    /// None when registration exists but running state was not established.
    pub running: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslTargetState {
    Unconfirmed,
    NotApplied,
    Preparing,
    /// Preparation only; this does not claim a running server or model reply.
    ReadyToOpen,
    Blocked,
    /// Actual owned work or resource retirement has not completed.
    Pending,
    Failed,
    /// Cancellation was received and the owned operation actually settled.
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetApplyResult {
    pub name: String,
    pub state: WslTargetState,
    /// Redacted user-facing reason, never command arguments or credentials.
    pub detail: Option<String>,
    /// Privacy-qualified technical failure, forwarded once at completion.
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslLocalCheckState {
    Pending,
    /// Mutual proof against a temporary Windows-local listener only.
    Verified,
    Failed,
    Cancelled,
    Unconfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslLocalCheckResult {
    pub name: String,
    pub state: WslLocalCheckState,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopDiscovery {
    Absent,
    Present,
    Incomplete { desktop_found: bool, error: String },
}

impl Default for DesktopDiscovery {
    fn default() -> Self {
        Self::Incomplete { desktop_found: false, error: "Установка Desktop ещё не проверена.".into() }
    }
}

impl DesktopDiscovery {
    #[cfg(windows)]
    pub(crate) fn error(&self) -> Option<&str> {
        match self { Self::Incomplete { error, .. } => Some(error), _ => None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslRefreshOutcome {
    Completed,
    Cancelled,
    Failed,
    Unconfirmed,
}

#[derive(Debug)]
pub(crate) enum WslStartError {
    Cancelled(&'static str),
    Failed(String),
}

impl std::fmt::Display for WslStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled(detail) => f.write_str(detail),
            Self::Failed(detail) => f.write_str(detail),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WslRefreshResult {
    pub attempt: u64,
    pub outcome: WslRefreshOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslRecoveryAction {
    Restore,
    SettlePending,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslRecoveryOption {
    pub id: String,
    pub saved_directory: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslRecoveryOutcome {
    CancelledBeforeStart,
    Unavailable,
    StaleSelection,
    Restored,
    Settled,
    Partial,
    Pending,
    Unconfirmed,
    CustodyLost,
}

impl WslRecoveryOutcome {
    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::CancelledBeforeStart => "Восстановление WSL не началось.",
            Self::Unavailable => "Условия для восстановления WSL не подтверждены.",
            Self::StaleSelection => "Выбор устарел. Проверьте варианты снова.",
            Self::Restored => "Исходный архив Desktop восстановлен. Сохранённые данные WSL сохранены.",
            Self::Settled => "Подтверждённое состояние начатого отката зафиксировано.",
            Self::Partial => "Часть отката подтверждена. Архив ещё требует проверки.",
            Self::Pending => "Откат требует восстановления. Проверьте его состояние перед повторной попыткой.",
            Self::Unconfirmed => "Итог восстановления WSL не подтверждён.",
            Self::CustodyLost => "Не удалось подтвердить сохранение результата восстановления WSL.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslRecoveryGateway {
    NotCalled,
    CompletedCalls(usize),
    Retired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslRecoveryNativeCall {
    NotCalled,
    ReturnedFailure,
    ReturnedSuccess,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WslRecoveryArchive {
    pub native_call: WslRecoveryNativeCall,
    pub restored: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslRecoveryReadback {
    Pending,
    Settled,
    Unconfirmed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WslRecoveryFacts {
    pub gateway: Option<WslRecoveryGateway>,
    pub archive: Option<WslRecoveryArchive>,
    pub readback: Option<WslRecoveryReadback>,
}

impl WslRecoveryFacts {
    pub(crate) fn descriptions(self, outcome: WslRecoveryOutcome) -> Vec<String> {
        let mut lines = Vec::new();
        match self.gateway {
            Some(WslRecoveryGateway::NotCalled) => lines.push("Удаление правил не вызывалось.".into()),
            Some(WslRecoveryGateway::CompletedCalls(count)) => {
                lines.push(format!("Получены квитанции вызовов удаления правил: {count}."));
            }
            Some(WslRecoveryGateway::Retired) => lines.push("Удаление принадлежащих WSL правил подтверждено.".into()),
            None => {}
        }
        if let Some(archive) = self.archive {
            lines.push(match archive.native_call {
                WslRecoveryNativeCall::NotCalled => "Замена архива не вызывалась.",
                WslRecoveryNativeCall::ReturnedFailure => "Вызов замены архива вернул ошибку.",
                WslRecoveryNativeCall::ReturnedSuccess => "Вызов замены архива вернул успех.",
                WslRecoveryNativeCall::Unknown => "Результат вызова замены архива неизвестен.",
            }.into());
            if archive.restored && outcome != WslRecoveryOutcome::Restored {
                lines.push("Состояние восстановленного архива подтверждено.".into());
            }
        }
        if self.readback == Some(WslRecoveryReadback::Unconfirmed) {
            lines.push("Повторная проверка состояния не подтверждена.".into());
        }
        lines
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslRegistrationRenewalOutcome {
    Renewed,
    Cancelled,
    CancelledWithCleanupPending,
    Failed,
    Unconfirmed,
    NewDataStillPresent,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum WslRecoveryStatus {
    #[default]
    Idle,
    Working,
    Offer { id: String, action: WslRecoveryAction, options: Vec<WslRecoveryOption> },
    RegistrationOffer { id: String, options: Vec<WslRecoveryOption> },
    Finished(WslRecoveryOutcome),
    RegistrationFinished(WslRegistrationRenewalOutcome),
}

/// Ordinary snapshot carried by ops::Status and its existing event channel.
/// The controller owns work; the Settings owner supplies acknowledged intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslStatus {
    pub preferences: Option<WslPreferences>,
    pub registration_freshness: RegistrationFreshness,
    pub loading: bool,
    /// Latest terminal result of a consumed manual list refresh in this process.
    pub refresh_result: Option<WslRefreshResult>,
    pub error: Option<String>,
    pub distributions: Vec<RegisteredDistro>,
    pub results: Vec<TargetApplyResult>,
    /// Outcomes of the local peer check, independent of Apply results.
    pub local_check_results: Vec<WslLocalCheckResult>,
    pub pending: bool,
    pub desktop_target: DesktopDiscovery,
    pub apply_eligibility: Result<(), String>,
    pub local_check_eligibility: Result<(), String>,
    pub recovery: WslRecoveryStatus,
    pub recovery_available: bool,
    pub recovery_facts: Option<WslRecoveryFacts>,
}

impl Default for WslStatus {
    fn default() -> Self {
        Self { preferences: None, registration_freshness: RegistrationFreshness::Unobserved,
            loading: false, refresh_result: None, error: None, distributions: Vec::new(), results: Vec::new(),
            local_check_results: Vec::new(), pending: false,
            desktop_target: DesktopDiscovery::default(),
            local_check_eligibility: Err("Обновите список WSL перед локальной проверкой.".into()),
            apply_eligibility: Err("Возможность применения WSL ещё не проверена.".into()),
            recovery: WslRecoveryStatus::Idle, recovery_available: false, recovery_facts: None }
    }
}

impl WslStatus {
    pub(crate) fn has_detected_distro(&self) -> bool {
        self.registration_freshness == RegistrationFreshness::Current
            && self.distributions.iter().any(|distro| distro.registration == RegistrationState::Present)
    }

    pub(crate) fn can_change_enabled(&self) -> bool {
        self.preferences.is_some() || self.has_detected_distro()
    }

    pub fn show_configuration(&self) -> bool {
        self.preferences.is_some()
            || (self.has_detected_distro()
                && matches!(&self.desktop_target, DesktopDiscovery::Present | DesktopDiscovery::Incomplete { desktop_found: true, .. }))
    }
    pub fn can_apply(&self) -> bool { self.apply_eligibility.is_ok() }
    pub fn can_check_local(&self) -> bool { self.local_check_eligibility.is_ok() }
    pub(crate) fn apply_result_detail<'a>(&self, result: &'a TargetApplyResult) -> Option<&'a str> {
        if result.state != WslTargetState::ReadyToOpen {
            return result.detail.as_deref();
        }
        let registration = self
            .distributions
            .iter()
            .find(|distro| distro.name == result.name)
            .map(|distro| distro.registration);
        match registration {
            Some(RegistrationState::Present) => result.detail.as_deref(),
            Some(RegistrationState::Absent) => Some("Дистрибутив больше не найден."),
            Some(RegistrationState::Unknown) | None => Some("Текущая регистрация не подтверждена."),
        }
    }
    pub fn can_set_distro(&self, name: &str, selected: bool) -> bool {
        if self.pending || self.loading { return false; }
        let Some(row) = self.distributions.iter().find(|row| row.name == name) else { return false; };
        if !selected { return row.selected; }
        !row.selected && self.preferences.as_ref().is_some_and(|p| p.enabled)
            && self.registration_freshness == RegistrationFreshness::Current
            && row.registration == RegistrationState::Present
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configuration_requires_a_detected_distro_or_saved_preferences() {
        let mut status = WslStatus { desktop_target: DesktopDiscovery::Present, ..WslStatus::default() };
        assert!(!status.show_configuration());
        assert!(!status.can_change_enabled());

        status.registration_freshness = RegistrationFreshness::Current;
        status.distributions.push(RegisteredDistro {
            name: "fixture".into(), registration: RegistrationState::Present,
            selected: false, running: Some(false),
        });
        assert!(status.show_configuration());
        assert!(status.can_change_enabled());
        status.desktop_target = DesktopDiscovery::Absent;
        assert!(!status.show_configuration());
        status.preferences = Some(WslPreferences { enabled: false, distros: vec![] });
        assert!(status.show_configuration());
        assert!(status.can_change_enabled());
    }

    #[test]
    fn configuration_visibility_requires_received_desktop() {
        let mut status = WslStatus::default();
        assert!(!status.show_configuration());
        status.desktop_target = DesktopDiscovery::Absent;
        assert!(!status.show_configuration());
        status.desktop_target = DesktopDiscovery::Present;
        assert!(!status.show_configuration());
        status.desktop_target = DesktopDiscovery::Incomplete { desktop_found: true, error: "unavailable".into() };
        assert!(!status.show_configuration());
        status.registration_freshness = RegistrationFreshness::Current;
        status.distributions.push(RegisteredDistro {
            name: "fixture".into(), registration: RegistrationState::Present,
            selected: false, running: Some(false),
        });
        assert!(status.show_configuration());
        assert!(!status.can_apply());
        status.desktop_target = DesktopDiscovery::Incomplete { desktop_found: false, error: "unavailable".into() };
        status.pending = true;
        assert!(!status.show_configuration());
    }

    #[test]
    fn open_instruction_requires_exact_present_registration() {
        let result = TargetApplyResult {
            name: "Ubuntu".into(),
            state: WslTargetState::ReadyToOpen,
            detail: Some("Откройте WSL в Antigravity.".into()),
            diagnostic: None,
        };
        let mut wsl = WslStatus {
            registration_freshness: RegistrationFreshness::Current,
            distributions: vec![RegisteredDistro {
                name: "ubuntu".into(),
                registration: RegistrationState::Present,
                selected: false,
                running: Some(true),
            }],
            ..WslStatus::default()
        };
        assert_eq!(
            wsl.apply_result_detail(&result),
            Some("Текущая регистрация не подтверждена.")
        );
        wsl.distributions.push(RegisteredDistro {
            name: result.name.clone(),
            registration: RegistrationState::Present,
            selected: true,
            running: Some(false),
        });
        assert_eq!(wsl.apply_result_detail(&result), result.detail.as_deref());
        wsl.distributions[1].registration = RegistrationState::Absent;
        wsl.distributions[1].running = None;
        assert_eq!(
            wsl.apply_result_detail(&result),
            Some("Дистрибутив больше не найден.")
        );
        wsl.distributions[1].registration = RegistrationState::Unknown;
        assert_eq!(
            wsl.apply_result_detail(&result),
            Some("Текущая регистрация не подтверждена.")
        );
        assert_eq!(result.detail.as_deref(), Some("Откройте WSL в Antigravity."));

        let failed = TargetApplyResult {
            state: WslTargetState::Failed,
            detail: Some("Причина ошибки применения".into()),
            ..result
        };
        assert_eq!(wsl.apply_result_detail(&failed), failed.detail.as_deref());
    }
}
