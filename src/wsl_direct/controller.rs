//! One concrete GUI WSL operation at a time. The existing ops worker owns this
//! controller and keeps polling/handling cancellation while its job owns work.
use crate::settings::Settings;
use crate::wsl_api::{RegisteredDistro, TargetApplyResult, WslPreferences, WslStatus, WslTargetState, RegistrationState, RegistrationFreshness, WslRefreshOutcome, WslRefreshResult, WslStartError};
use crate::wsl_api::{WslLocalCheckResult, WslLocalCheckState};
#[cfg(windows)]
use crate::wsl_api::{WslRecoveryAction, WslRecoveryFacts, WslRecoveryOption, WslRecoveryOutcome, WslRecoveryStatus, WslRegistrationRenewalOutcome};
#[cfg(windows)]
use crate::windows_coordinator::windows_installation::RegistrationRenewalError;
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::thread::{self, JoinHandle};

enum Completed {
    Discovery { values: Vec<RegisteredDistro>, error: Option<String> },
    #[cfg(windows)]
    ManualDiscovery { observation: Result<Box<Completed>, String>, stale_recovery: bool },
    Apply(crate::wsl_runtime::SelectionPreparation),
    #[cfg(windows)]
    LocalProof(Vec<WslLocalCheckResult>),
    #[cfg(windows)]
    RecoveryOffer {
        id: String,
        renew_registration: bool,
        result: Result<crate::wsl_runtime::ExplicitRecoveryDraft, WslRecoveryOutcome>,
    },
    #[cfg(windows)]
    RecoveryResult(crate::windows_coordinator::ExplicitRecoveryResult),
    #[cfg(windows)]
    RegistrationRenewal(Result<(), RegistrationRenewalError>),
}
#[cfg(windows)]
fn discovery_completion(observation: ag_wsl_windows::DiscoveryObservation) -> Completed {
    Completed::Discovery {
        values: observation.registrations.into_iter().map(|value| RegisteredDistro {
            name: value.name, registration: RegistrationState::Present, selected: false, running: value.running,
        }).collect(),
        error: observation.error.map(|error| format!("Не удалось определить состояние запущенных дистрибутивов WSL: {error}")),
    }
}

fn query_discovery(cancel: Arc<AtomicBool>) -> Result<Completed, String> {
    #[cfg(windows)]
    return ag_wsl_windows::observe_registered_distributions(cancel).map(discovery_completion);
    #[cfg(not(windows))]
    { let _ = cancel; Err("WSL доступен только в Windows.".into()) }
}

const DISCOVERY_CANCELLED: &str = "WSL discovery cancelled";

fn is_cancelled_discovery(cause: &str) -> bool {
    // The native owner emits these causes. Process output can contain similar text.
    matches!(
        cause,
        DISCOVERY_CANCELLED
            | "RegisteredNames: WSL discovery cancelled"
            | "RegisteredNames: metadata query cancelled"
    ) || cause.starts_with("RegisteredNames (metadata operation cancelled): ")
}

fn observe_discovery(
    origin: DiscoveryOrigin,
    cancellation: Arc<AtomicBool>,
    observe: impl FnOnce(Arc<AtomicBool>) -> Result<Completed, String>,
) -> Result<Completed, String> {
    if origin == DiscoveryOrigin::Manual && cancellation.load(Ordering::SeqCst) {
        return Err(DISCOVERY_CANCELLED.into());
    }
    observe(cancellation)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscoveryOrigin { Startup, Manual, AfterApply }

struct OwnedOperation {
    cancellation: Arc<AtomicBool>,
    discovery: bool,
    local_proof: bool,
    refresh_attempt: Option<u64>,
    task: JoinHandle<Result<Completed, String>>,
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoverySelectionAction {
    Desktop { action: WslRecoveryAction, saved: Option<[u8; 32]> },
    RenewRegistration,
}

#[cfg(windows)]
impl RecoverySelectionAction {
    fn receive(action: WslRecoveryAction, saved: Option<[u8; 32]>, renew_registration: bool)
        -> Result<Self, WslRecoveryOutcome>
    {
        if !renew_registration {
            return Ok(Self::Desktop { action, saved });
        }
        // A pending rollback must be settled by its existing owner.
        if action != WslRecoveryAction::Restore {
            return Err(WslRecoveryOutcome::Unavailable);
        }
        Ok(Self::RenewRegistration)
    }
}

#[cfg(windows)]
struct RecoveryOffer<T> {
    id: String,
    action: RecoverySelectionAction,
    options: Vec<(WslRecoveryOption, T)>,
    cancelled: Arc<AtomicBool>,
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryJob {
    Inspect,
    Execute,
}

#[cfg(windows)]
impl<T> RecoveryOffer<T> {
    fn select(
        offer: &mut Option<Self>,
        id: &str,
        option: &str,
    ) -> Option<(T, RecoverySelectionAction)> {
        let current = offer.as_ref()?;
        if current.id != id || current.cancelled.load(Ordering::SeqCst) {
            return None;
        }
        let index = current.options.iter().position(|(choice, _)| choice.id == option)?;
        let mut current = offer.take()?;
        let (_, candidate) = current.options.swap_remove(index);
        Some((candidate, current.action))
    }

    fn snapshot(&self) -> Option<WslRecoveryStatus> {
        if self.cancelled.load(Ordering::SeqCst) {
            return None;
        }
        let id = self.id.clone();
        let options = self.options.iter().map(|(choice, _)| choice.clone()).collect();
        Some(match self.action {
            RecoverySelectionAction::Desktop { action, .. } => WslRecoveryStatus::Offer { id, action, options },
            RecoverySelectionAction::RenewRegistration => WslRecoveryStatus::RegistrationOffer { id, options },
        })
    }
}

fn safe_completion_error(error: &str) -> String {
    crate::utils::mask_path(error).chars()
        .map(|c| if c.is_control() { c.escape_default().to_string() } else { c.to_string() }).collect()
}

#[cfg(windows)]
const LOCAL_PROOF_NOT_RUNNING: &str = "Дистрибутив не подтверждён запущенным, проверка не начиналась.";

#[derive(Default)]
pub(crate) struct WslController {
    distributions: Vec<RegisteredDistro>,
    registration_freshness: RegistrationFreshness,
    refresh_attempt: u64,
    refresh_result: Option<WslRefreshResult>,
    results: Vec<TargetApplyResult>,
    local_check_results: Vec<WslLocalCheckResult>,
    operation: Option<OwnedOperation>,
    refresh_after_apply: bool,
    error: Option<String>,
    unsettled: Option<String>,
    #[cfg(windows)]
    recovery_offer: Option<RecoveryOffer<crate::windows_coordinator::ExplicitRecoveryCandidate>>,
    #[cfg(windows)]
    recovery_result: Option<WslRecoveryStatus>,
    #[cfg(windows)]
    recovery_work: Option<RecoveryJob>,
    #[cfg(windows)]
    recovery_available: bool,
    #[cfg(windows)]
    recovery_facts: Option<WslRecoveryFacts>,
    #[cfg(windows)]
    recovery_retained: Option<crate::windows_coordinator::ExplicitRecoveryResult>,
    #[cfg(windows)]
    registration_renewal_retained: Option<RegistrationRenewalError>,
}
impl WslController {
    fn begin_discovery(&mut self) {
        if self.registration_freshness == RegistrationFreshness::Current {
            self.registration_freshness = RegistrationFreshness::Stale;
        }
    }
    fn invalidate_running_for(&mut self, selected: &[String]) {
        for row in &mut self.distributions {
            if selected.contains(&row.name) { row.running = None; }
        }
    }
    fn begin_manual_refresh(&mut self) -> Result<u64, String> {
        let attempt = self.refresh_attempt.checked_add(1)
            .ok_or("Не удалось начать новое обновление списка WSL.")?;
        self.refresh_attempt = attempt;
        self.refresh_result = None;
        Ok(attempt)
    }

    fn finish_manual_refresh(&mut self, attempt: Option<u64>, outcome: WslRefreshOutcome) {
        if let Some(attempt) = attempt {
            self.refresh_result = Some(WslRefreshResult { attempt, outcome });
        }
    }

    pub(crate) fn request_discovery(&mut self, origin: DiscoveryOrigin, cancellation: Arc<AtomicBool>) -> Result<(), WslStartError> {
        #[cfg(windows)]
        if origin == DiscoveryOrigin::Manual {
            self.recovery_offer = None;
            self.recovery_available = false;
            return self.request_discovery_with(origin, cancellation, |cancel| {
                Ok(receive_manual_discovery(
                    &cancel,
                    || query_discovery(cancel.clone()),
                    crate::windows_coordinator::read_confirmed_stale_rollback,
                ))
            });
        }
        self.request_discovery_with(origin, cancellation, query_discovery)
    }

    fn request_discovery_with(&mut self, origin: DiscoveryOrigin, cancellation: Arc<AtomicBool>,
        observe: impl FnOnce(Arc<AtomicBool>) -> Result<Completed, String> + Send + 'static,
    ) -> Result<(), WslStartError> {
        if self.is_pending() { return Err(WslStartError::Failed("Предыдущая операция WSL ещё не завершена.".into())); }
        if cancellation.load(Ordering::SeqCst) { return Err(WslStartError::Cancelled("Поиск WSL отменён до запуска.")); }
        let refresh_attempt = match origin {
            DiscoveryOrigin::Startup | DiscoveryOrigin::AfterApply => None,
            DiscoveryOrigin::Manual => Some(self.begin_manual_refresh().map_err(WslStartError::Failed)?),
        };
        let cancel = cancellation.clone();
        let task = thread::Builder::new().name("wsl-discovery".into())
            .spawn(move || observe_discovery(origin, cancel, observe));
        let task = match task {
            Ok(task) => task,
            Err(error) => {
                self.finish_manual_refresh(refresh_attempt, WslRefreshOutcome::Failed);
                return Err(WslStartError::Failed(format!("Не удалось начать поиск WSL: {error}")));
            }
        };
        self.error = None;
        self.begin_discovery();
        self.operation = Some(OwnedOperation { cancellation, discovery: true, local_proof: false, refresh_attempt, task });
        Ok(())
    }

    pub(crate) fn request_apply(&mut self, settings: &Settings, saved: [u8; 32], cancellation: Arc<AtomicBool>) -> Result<(), String> {
        if self.is_pending() { return Err("Предыдущая операция WSL ещё не завершена.".into()); }
        if cancellation.load(Ordering::SeqCst) { return Err("Применение WSL отменено до запуска.".into()); }
        #[cfg(windows)]
        {
            self.recovery_offer = None;
            self.recovery_available = false;
        }
        let selected = settings.wsl.as_ref().filter(|p| p.enabled)
            .map(|p| p.distros.clone()).unwrap_or_default();
        let may_start_guest = crate::wsl_runtime::preparation_can_start_guest(settings);
        let cancel = cancellation.clone();
        let task = thread::Builder::new().name("wsl-apply".into()).spawn(move || {
            crate::wsl_runtime::prepare_selected(saved, cancel).map(Completed::Apply)
        }).map_err(|error| format!("Не удалось начать применение WSL: {error}"))?;
        if may_start_guest { self.invalidate_running_for(&selected); }
        self.results = selected.iter().map(|name| TargetApplyResult { name: name.clone(),
            state: WslTargetState::Preparing, detail: None, diagnostic: None }).collect();
        self.error = None;
        self.refresh_after_apply = may_start_guest;
        self.operation = Some(OwnedOperation { cancellation, discovery: false, local_proof: false, refresh_attempt: None, task });
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn request_recovery_offer(&mut self, id: String, renew_registration: bool,
        cancellation: Arc<AtomicBool>) -> Result<(), String> {
        if !self.recovery_available {
            return Err("Устаревшие данные WSL ещё не подтверждены.".into());
        }
        self.recovery_offer = None;
        let cancel = cancellation.clone();
        self.start_recovery(cancellation, RecoveryJob::Inspect, move || {
            let result = crate::wsl_runtime::receive_recovery_draft(&cancel);
            let result = if cancel.load(Ordering::SeqCst) {
                Err(WslRecoveryOutcome::CancelledBeforeStart)
            } else {
                result.map_err(|_| WslRecoveryOutcome::Unavailable)
            };
            Completed::RecoveryOffer { id, renew_registration, result }
        })
    }

    #[cfg(windows)]
    pub(crate) fn request_recovery_choice(
        &mut self,
        offer: &str,
        option: &str,
        cancellation: Arc<AtomicBool>,
    ) -> Result<(), String> {
        if self.is_pending() || cancellation.load(Ordering::SeqCst) {
            return Err("Восстановление WSL не началось.".into());
        }
        let Some((candidate, action)) = RecoveryOffer::select(&mut self.recovery_offer, offer, option) else {
            return Err("Выбор для восстановления WSL устарел.".into());
        };
        let cancel = cancellation.clone();
        self.start_recovery(cancellation, RecoveryJob::Execute, move || match action {
            RecoverySelectionAction::Desktop { saved, .. } => {
                Completed::RecoveryResult(crate::wsl_runtime::run_explicit_recovery(candidate, saved, &cancel))
            }
            RecoverySelectionAction::RenewRegistration if cancel.load(Ordering::SeqCst) => {
                Completed::RegistrationRenewal(Err(RegistrationRenewalError::Cancelled))
            }
            RecoverySelectionAction::RenewRegistration => {
                Completed::RegistrationRenewal(candidate.renew_saved_registration(&cancel))
            }
        })
    }

    #[cfg(windows)]
    fn start_recovery(
        &mut self,
        cancellation: Arc<AtomicBool>,
        job: RecoveryJob,
        operation: impl FnOnce() -> Completed + Send + 'static,
    ) -> Result<(), String> {
        if self.is_pending() || cancellation.load(Ordering::SeqCst) {
            return Err("Восстановление WSL не началось.".into());
        }
        let task = thread::Builder::new().name("wsl-explicit-recovery".into())
            .spawn(move || Ok(operation()))
            .map_err(|_| "Не удалось начать восстановление WSL.")?;
        self.recovery_work = Some(job);
        self.operation = Some(OwnedOperation {
            cancellation, discovery: false, local_proof: false, refresh_attempt: None, task,
        });
        Ok(())
    }

    #[cfg(windows)]
    fn receive_recovery_offer(
        &mut self,
        id: String,
        renew_registration: bool,
        result: Result<crate::wsl_runtime::ExplicitRecoveryDraft, WslRecoveryOutcome>,
        cancelled: Arc<AtomicBool>,
    ) {
        if cancelled.load(Ordering::SeqCst) {
            self.cancelled_before_recovery(renew_registration);
            return;
        }
        let offer = result.and_then(|draft| {
            let action = RecoverySelectionAction::receive(draft.action, draft.saved, renew_registration)?;
            let next_id = || crate::windows_coordinator::windows_installation::new_request_id()
                .map_err(|_| WslRecoveryOutcome::Unavailable);
            let mut options = Vec::new();
            let mut ids = std::collections::BTreeSet::new();
            for candidate in draft.candidates {
                let choice = WslRecoveryOption { id: next_id()?, saved_directory: candidate.saved_directory() };
                if !ids.insert(choice.id.clone()) {
                    return Err(WslRecoveryOutcome::Unavailable);
                }
                options.push((choice, candidate));
            }
            Ok(RecoveryOffer { id, action, options, cancelled })
        });
        match offer {
            Ok(offer) => self.recovery_offer = Some(offer),
            Err(outcome) => {
                self.recovery_result = Some(if renew_registration {
                    let outcome = if outcome == WslRecoveryOutcome::CancelledBeforeStart {
                        WslRegistrationRenewalOutcome::Cancelled
                    } else {
                        WslRegistrationRenewalOutcome::Failed
                    };
                    WslRecoveryStatus::RegistrationFinished(outcome)
                } else {
                    WslRecoveryStatus::Finished(outcome)
                });
                self.recovery_facts = None;
            }
        }
    }

    #[cfg(windows)]
    fn recovery_snapshot(&self) -> WslRecoveryStatus {
        if self.recovery_work.is_some() {
            return WslRecoveryStatus::Working;
        }
        self.recovery_offer.as_ref().and_then(RecoveryOffer::snapshot)
            .or_else(|| self.recovery_result.clone())
            .unwrap_or_default()
    }

    #[cfg(windows)]
    pub(crate) fn cancelled_before_recovery(&mut self, renew_registration: bool) {
        self.recovery_result = Some(if renew_registration {
            WslRecoveryStatus::RegistrationFinished(WslRegistrationRenewalOutcome::Cancelled)
        } else {
            WslRecoveryStatus::Finished(WslRecoveryOutcome::CancelledBeforeStart)
        });
        self.recovery_facts = None;
    }

    #[cfg(windows)]
    pub(crate) fn request_local_check(&mut self, saved: [u8; 32], selected: Vec<RegisteredDistro>,
        cancellation: Arc<AtomicBool>) -> Result<(), String> {
        use crate::windows_coordinator::{receive_local_proof, LocalProofOutcome};

        if self.is_pending() {
            return Err("Предыдущая операция WSL ещё не завершена.".into());
        }
        if cancellation.load(Ordering::SeqCst) { return Err("Локальная проверка WSL отменена до запуска.".into()); }
        let cancel = cancellation.clone();
        let running_results = selected.iter().map(|row| WslLocalCheckResult {
            name: row.name.clone(),
            state: if row.running == Some(true) { WslLocalCheckState::Pending } else { WslLocalCheckState::Unconfirmed },
            detail: (row.running != Some(true)).then(|| LOCAL_PROOF_NOT_RUNNING.to_owned()),
        }).collect();
        let task = thread::Builder::new().name("wsl-local-proof".into()).spawn(move || {
            let results = selected.into_iter().map(|row| {
                let outcome = if cancel.load(Ordering::SeqCst) {
                    LocalProofOutcome::Cancelled
                } else if row.running != Some(true) {
                    LocalProofOutcome::Unconfirmed(LOCAL_PROOF_NOT_RUNNING.into())
                } else {
                    receive_local_proof(&saved, &row.name, &cancel)
                };
                let (state, detail) = match outcome {
                    LocalProofOutcome::Verified => (WslLocalCheckState::Verified, None),
                    LocalProofOutcome::Cancelled => (WslLocalCheckState::Cancelled, None),
                    LocalProofOutcome::Failed(error) => (WslLocalCheckState::Failed, Some(error)),
                    LocalProofOutcome::Unconfirmed(error) => (WslLocalCheckState::Unconfirmed, Some(error)),
                };
                WslLocalCheckResult { name: row.name, state, detail }
            }).collect();
            Ok(Completed::LocalProof(results))
        }).map_err(|_| "Не удалось начать локальную проверку WSL.")?;
        self.local_check_results = running_results;
        self.operation = Some(OwnedOperation { cancellation, discovery: false, local_proof: true, refresh_attempt: None, task });
        Ok(())
    }

    pub(crate) fn poll(&mut self) -> Option<Vec<String>> {
        self.poll_with_discovery(query_discovery)
    }

    fn poll_with_discovery(&mut self,
        observe: impl FnOnce(Arc<AtomicBool>) -> Result<Completed, String> + Send + 'static,
    ) -> Option<Vec<String>> {
        if !self.operation.as_ref().is_some_and(|operation| operation.task.is_finished()) { return None; }
        let operation = self.operation.take().expect("finished operation is retained");
        #[cfg(windows)]
        let was_recovery = std::mem::take(&mut self.recovery_work);
        let refresh_after_apply = std::mem::take(&mut self.refresh_after_apply);
        let mut diagnostics = Vec::new();
        let received = operation.task.join();
        #[cfg(windows)]
        let received = match received {
            Ok(Ok(Completed::ManualDiscovery { observation, stale_recovery })) => {
                self.recovery_available = stale_recovery && !operation.cancellation.load(Ordering::SeqCst);
                Ok(observation.map(|observation| *observation))
            }
            other => other,
        };
        let outcome = match received {
            #[cfg(windows)]
            Ok(Ok(Completed::ManualDiscovery { .. })) => unreachable!("manual discovery carries a plain observation"),
            Ok(Ok(Completed::Discovery { values, error })) => {
                let complete = error.is_none() && values.iter().all(|row| row.running.is_some());
                if let Some(error) = &error { diagnostics.push(safe_completion_error(error)); }
                self.distributions = values; self.registration_freshness = RegistrationFreshness::Current;
                self.error = (!complete).then(|| "Не удалось проверить состояние запуска. Подробности — в журнале.".into());
                if complete { WslRefreshOutcome::Completed } else { WslRefreshOutcome::Unconfirmed }
            },
            Ok(Ok(Completed::Apply(values))) => {
                diagnostics.extend(values.diagnostics.iter().map(|detail| safe_completion_error(detail)));
                diagnostics.extend(values.results.iter().filter_map(|r| r.diagnostic.clone()));
                self.results = values.results;
                WslRefreshOutcome::Unconfirmed
            },
            #[cfg(windows)]
            Ok(Ok(Completed::LocalProof(results))) => {
                self.local_check_results = results;
                WslRefreshOutcome::Unconfirmed
            },
            #[cfg(windows)]
            Ok(Ok(Completed::RecoveryOffer { id, renew_registration, result })) => {
                self.receive_recovery_offer(id, renew_registration, result, operation.cancellation.clone());
                WslRefreshOutcome::Unconfirmed
            }
            #[cfg(windows)]
            Ok(Ok(Completed::RecoveryResult(result))) => {
                if result.invalidates_readiness() {
                    self.results.retain(|value| value.state != WslTargetState::ReadyToOpen);
                }
                if result.facts.archive.is_some_and(|archive| archive.restored) {
                    self.recovery_available = false;
                }
                self.recovery_facts = Some(result.facts);
                if result.needs_custody_hold() {
                    self.unsettled = Some("Квитанция восстановления WSL ещё не подтверждена на диске.".into());
                    self.recovery_result = Some(WslRecoveryStatus::Finished(WslRecoveryOutcome::CustodyLost));
                } else {
                    self.recovery_result = Some(WslRecoveryStatus::Finished(result.outcome));
                }
                self.recovery_retained = Some(result);
                WslRefreshOutcome::Unconfirmed
            }
            #[cfg(windows)]
            Ok(Ok(Completed::RegistrationRenewal(result))) => {
                let outcome = match result {
                    Ok(()) => {
                        self.recovery_available = false;
                        WslRegistrationRenewalOutcome::Renewed
                    }
                    Err(RegistrationRenewalError::Cancelled) => WslRegistrationRenewalOutcome::Cancelled,
                    Err(error @ RegistrationRenewalError::CancelledWithCleanupPending { .. }) => {
                        self.registration_renewal_retained = Some(error);
                        self.unsettled = Some("Очистка после отмены восстановления регистрации WSL не подтверждена.".into());
                        WslRegistrationRenewalOutcome::CancelledWithCleanupPending
                    }
                    Err(error @ RegistrationRenewalError::Failed(_)) => {
                        self.registration_renewal_retained = Some(error);
                        diagnostics.push("Не удалось восстановить регистрацию WSL.".into());
                        WslRegistrationRenewalOutcome::Failed
                    }
                    Err(error @ RegistrationRenewalError::PreparationFailedWithCleanupPending { .. }) => {
                        self.registration_renewal_retained = Some(error);
                        diagnostics.push("Не удалось восстановить регистрацию WSL.".into());
                        self.unsettled = Some("Очистка после сбоя подготовки регистрации WSL не подтверждена.".into());
                        WslRegistrationRenewalOutcome::Failed
                    }
                    Err(error @ RegistrationRenewalError::Unconfirmed(_)) => {
                        self.registration_renewal_retained = Some(error);
                        diagnostics.push("Восстановление регистрации WSL не подтверждено.".into());
                        self.unsettled = Some("Состояние регистрации WSL после записи не подтверждено.".into());
                        WslRegistrationRenewalOutcome::Unconfirmed
                    }
                    Err(error @ RegistrationRenewalError::NewDataStillPresent { .. }) => {
                        self.registration_renewal_retained = Some(error);
                        self.unsettled = Some("Новый файл регистрации WSL остался. Прежняя копия сохранена.".into());
                        WslRegistrationRenewalOutcome::NewDataStillPresent
                    }
                };
                self.recovery_result = Some(WslRecoveryStatus::RegistrationFinished(outcome));
                self.recovery_facts = None;
                WslRefreshOutcome::Unconfirmed
            }
            #[cfg(windows)]
            Err(_) if was_recovery == Some(RecoveryJob::Inspect) => {
                self.recovery_result = Some(WslRecoveryStatus::Finished(WslRecoveryOutcome::Unavailable));
                self.recovery_facts = None;
                WslRefreshOutcome::Failed
            }
            #[cfg(windows)]
            Err(_) if was_recovery == Some(RecoveryJob::Execute) => {
                let detail = "Результат операции восстановления WSL не получен.".to_owned();
                self.recovery_result = Some(WslRecoveryStatus::Finished(WslRecoveryOutcome::CustodyLost));
                self.recovery_facts = None;
                self.unsettled = Some(detail);
                WslRefreshOutcome::Unconfirmed
            }
            Ok(Err(error)) if operation.refresh_attempt.is_some() && is_cancelled_discovery(&error) => {
                self.error = Some("Поиск WSL отменён.".into());
                WslRefreshOutcome::Cancelled
            }
            Ok(Err(error)) if operation.refresh_attempt.is_some() && error.starts_with("WSL is unavailable: ") => {
                self.error = Some("WSL недоступна.".into());
                WslRefreshOutcome::Failed
            }
            Ok(Err(error)) => {
                diagnostics.push(safe_completion_error(&error));
                self.error = Some("Операция WSL завершилась с ошибкой. Подробности — в журнале.".into());
                if operation.local_proof {
                    for value in &mut self.local_check_results {
                        value.state = WslLocalCheckState::Failed;
                        value.detail = Some("Операция завершилась с ошибкой; результат не подтверждён.".into());
                    }
                } else if !operation.discovery {
                    for value in &mut self.results {
                        value.state = WslTargetState::Failed;
                        value.detail = Some("Операция завершилась с ошибкой; результат не подтверждён.".into());
                    }
                }
                WslRefreshOutcome::Failed
            }
            Err(payload) => {
                let cause = payload.downcast_ref::<String>().map(String::as_str)
                    .or_else(|| payload.downcast_ref::<&str>().copied())
                    .unwrap_or("поток не передал описание ошибки");
                let diagnostic = format!("Наблюдение операции WSL прервано: {}", safe_completion_error(cause));
                self.unsettled = Some(diagnostic.clone());
                self.error = Some("Наблюдение операции прервано; состояние требует восстановления.".into());
                diagnostics.push(diagnostic);
                if operation.local_proof {
                    for value in &mut self.local_check_results { value.state = WslLocalCheckState::Unconfirmed; }
                } else if !operation.discovery {
                    for value in &mut self.results { value.state = WslTargetState::Pending; }
                }
                WslRefreshOutcome::Unconfirmed
            }
        };
        self.finish_manual_refresh(operation.refresh_attempt, outcome);
        if refresh_after_apply && !self.is_pending() {
            if let Err(error) = self.request_discovery_with(DiscoveryOrigin::AfterApply, operation.cancellation, observe) {
                self.begin_discovery();
                diagnostics.push(safe_completion_error(&error.to_string()));
                self.error.get_or_insert_with(|| "Не удалось проверить состояние WSL после применения. Подробности — в журнале.".into());
            }
        }
        Some(diagnostics)
    }

    pub(crate) fn request_cancel(&self) {
        if let Some(operation) = &self.operation { operation.cancellation.store(true, Ordering::SeqCst); }
    }

    /// Latest manual refresh receipt. It can outlive subsequent operations.
    pub(crate) fn manual_refresh_result(&self) -> Option<WslRefreshResult> {
        self.refresh_result
    }

    pub(crate) fn distributions(&self) -> &[RegisteredDistro] { &self.distributions }
    pub(crate) fn results(&self) -> &[TargetApplyResult] { &self.results }
    /// A retained task can still produce a completion, even while the UI is idle.
    pub(crate) fn has_owned_operation(&self) -> bool { self.operation.is_some() }
    pub(crate) fn is_pending(&self) -> bool { self.operation.is_some() || self.unsettled.is_some() }
    pub(crate) fn unconfirmed_settlement(&self) -> Option<&str> { self.unsettled.as_deref() }
    #[cfg(test)]
    pub(crate) fn is_applying(&self) -> bool {
        self.operation.as_ref().is_some_and(|operation| !operation.discovery && !operation.local_proof)
    }
    pub(crate) fn holds_settings_snapshot(&self) -> bool {
        self.operation.as_ref().is_some_and(|operation| !operation.discovery)
    }
    pub(crate) fn snapshot(&self, preferences: Option<WslPreferences>) -> WslStatus {
        let mut distributions = self.distributions.clone();
        if self.registration_freshness != RegistrationFreshness::Current {
            for row in &mut distributions { row.registration = RegistrationState::Unknown; row.running = None; }
        }
        if let Some(wanted) = &preferences {
            for row in &mut distributions { row.selected = wanted.distros.contains(&row.name); }
            for name in &wanted.distros {
                if !distributions.iter().any(|row| row.name == *name) {
                    distributions.push(RegisteredDistro { name: name.clone(), registration: if self.registration_freshness == RegistrationFreshness::Current { RegistrationState::Absent } else { RegistrationState::Unknown },
                        selected: true, running: None });
                }
            }
        }
        WslStatus { preferences, registration_freshness: self.registration_freshness, distributions, results: self.results.clone(),
            local_check_results: self.local_check_results.clone(),
            loading: self.operation.as_ref().is_some_and(|operation| operation.discovery),
            refresh_result: self.refresh_result, error: self.error.clone(),
            pending: self.is_pending(),
            #[cfg(windows)]
            recovery: self.recovery_snapshot(),
            #[cfg(windows)]
            recovery_available: self.recovery_available,
            #[cfg(windows)]
            recovery_facts: self.recovery_facts,
            ..WslStatus::default() }
    }
}

#[cfg(windows)]
fn receive_manual_discovery(
    cancellation: &AtomicBool,
    discover: impl FnOnce() -> Result<Completed, String>,
    stale_probe: impl FnOnce() -> bool,
) -> Completed {
    let observation = discover().map(Box::new);
    let stale_recovery = !cancellation.load(Ordering::SeqCst) && stale_probe();
    Completed::ManualDiscovery { observation, stale_recovery }
}

#[cfg(all(test, windows))]
pub(crate) fn test_receive_observation(controller: &mut WslController, observation: crate::windows_coordinator::DiscoveryObservation) {
    let task = thread::spawn(move || Ok(discovery_completion(observation)));
    controller.operation = Some(OwnedOperation { cancellation: Arc::new(AtomicBool::new(false)), discovery: true, local_proof: false, refresh_attempt: None, task });
    while controller.poll().is_none() { thread::yield_now(); }
}

#[cfg(all(test, windows))]
pub(crate) fn test_receive_recovery_with_diagnostic(
    result: crate::windows_coordinator::ExplicitRecoveryResult,
    expected: &str,
) -> WslStatus {
    let mut controller = WslController::default();
    controller.results.push(TargetApplyResult {
        name: "fixture".into(), state: WslTargetState::ReadyToOpen, detail: None, diagnostic: None,
    });
    controller.start_recovery(Arc::default(), RecoveryJob::Execute, move || Completed::RecoveryResult(result)).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while controller.poll_with_discovery(|_| panic!("recovery must not start discovery")).is_none() {
        assert!(std::time::Instant::now() < deadline);
        thread::yield_now();
    }
    assert!(controller.recovery_retained.as_ref().is_some_and(|result| result.retains_settlement_diagnostic(expected)));
    assert!(controller.unconfirmed_settlement().is_none());
    controller.snapshot(None)
}

#[cfg(test)]
pub(crate) fn test_wsl_operation_until_cancelled(cancellation: Arc<AtomicBool>, discovery: bool) -> WslController {
    test_wsl_operation_until_cancelled_with_kind(cancellation, discovery, false)
}

#[cfg(all(test, windows))]
pub(crate) fn test_wsl_local_proof_until_cancelled(cancellation: Arc<AtomicBool>) -> WslController {
    test_wsl_operation_until_cancelled_with_kind(cancellation, false, true)
}

#[cfg(test)]
fn test_wsl_operation_until_cancelled_with_kind(cancellation: Arc<AtomicBool>, discovery: bool, local_proof: bool) -> WslController {
    let cancel = Arc::clone(&cancellation);
    let task = thread::spawn(move || {
        let started = std::time::Instant::now();
        while !cancel.load(Ordering::SeqCst) {
            if started.elapsed() >= std::time::Duration::from_secs(5) {
                return Err("fixture did not observe cancellation".into());
            }
            thread::park_timeout(std::time::Duration::from_millis(1));
        }
        if discovery {
            Ok(Completed::Discovery { values: Vec::new(), error: None })
        } else if local_proof {
            #[cfg(windows)]
            { Ok(Completed::LocalProof(Vec::new())) }
            #[cfg(not(windows))]
            { unreachable!("local WSL proof is Windows-only") }
        } else {
            Ok(Completed::Apply(crate::wsl_runtime::SelectionPreparation::default()))
        }
    });
    WslController { operation: Some(OwnedOperation {
        cancellation, discovery, local_proof, refresh_attempt: None, task,
    }), ..Default::default() }
}

#[cfg(test)]
pub(crate) fn test_panicked_wsl_operation(cancellation: Arc<AtomicBool>) -> WslController {
    let task = thread::spawn(|| panic!("synthetic WSL settlement failure"));
    WslController { operation: Some(OwnedOperation {
        cancellation, discovery: false, local_proof: false, refresh_attempt: None, task,
    }), ..Default::default() }
}

#[cfg(test)]
mod observation_tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn manual_refresh_keeps_distro_failure_and_independently_receives_stale_data() {
        let mut controller = WslController::default();
        let result = receive_manual_discovery(
            &AtomicBool::new(false),
            || Err("synthetic distro discovery failure".into()),
            || true,
        );
        complete(&mut controller, Ok(result));
        let status = controller.snapshot(None);
        assert!(status.recovery_available);
        assert!(status.distributions.is_empty());
        assert!(status.error.is_some());
        let cancelled = receive_manual_discovery(
            &AtomicBool::new(true),
            || Err("synthetic cancelled discovery".into()),
            || panic!("cancelled refresh must not probe stale data"),
        );
        complete(&mut controller, Ok(cancelled));
        assert!(!controller.snapshot(None).recovery_available);
    }

    #[cfg(windows)]
    #[test]
    fn recovery_offer_rejects_stale_unknown_or_reused_ids_and_consumes_only_one_choice() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let offer = |cancelled| RecoveryOffer {
            id: "current-offer".into(),
            action: RecoverySelectionAction::Desktop { action: WslRecoveryAction::Restore, saved: Some([9; 32]) },
            options: vec![
                (WslRecoveryOption { id: "option-a".into(), saved_directory: true }, 17),
                (WslRecoveryOption { id: "option-b".into(), saved_directory: false }, 22),
            ],
            cancelled,
        };
        let mut received = Some(offer(cancelled.clone()));
        assert!(RecoveryOffer::select(&mut received, "old-offer", "option-b").is_none());
        assert!(RecoveryOffer::select(&mut received, "current-offer", "unknown").is_none());
        assert_eq!(RecoveryOffer::select(&mut received, "current-offer", "option-b"),
            Some((22, RecoverySelectionAction::Desktop { action: WslRecoveryAction::Restore, saved: Some([9; 32]) })));
        assert!(RecoveryOffer::select(&mut received, "current-offer", "option-a").is_none());
        received = Some(offer(cancelled.clone()));
        cancelled.store(true, Ordering::SeqCst);
        assert!(received.as_ref().unwrap().snapshot().is_none());
        assert!(RecoveryOffer::select(&mut received, "current-offer", "option-a").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn renewal_offer_rejects_pending_and_seals_one_provider_for_renewal() {
        assert_eq!(
            RecoverySelectionAction::receive(WslRecoveryAction::SettlePending, None, true),
            Err(WslRecoveryOutcome::Unavailable),
        );
        let action = RecoverySelectionAction::receive(WslRecoveryAction::Restore, Some([9; 32]), true).unwrap();
        let choice = WslRecoveryOption { id: "option".into(), saved_directory: true };
        let mut offer = Some(RecoveryOffer {
            id: "renewal".into(), action, options: vec![(choice.clone(), 17)], cancelled: Arc::default(),
        });
        assert_eq!(offer.as_ref().unwrap().snapshot(), Some(WslRecoveryStatus::RegistrationOffer {
            id: "renewal".into(), options: vec![choice],
        }));
        assert!(RecoveryOffer::select(&mut offer, "rollback", "option").is_none());
        assert_eq!(RecoveryOffer::select(&mut offer, "renewal", "option"),
            Some((17, RecoverySelectionAction::RenewRegistration)));
        assert!(RecoveryOffer::select(&mut offer, "renewal", "option").is_none());
    }

    #[cfg(windows)]
    fn receive_registration_renewal_for_test(result: Result<(), RegistrationRenewalError>)
        -> (WslController, Vec<String>)
    {
        let mut controller = WslController { recovery_available: true, ..WslController::default() };
        controller.start_recovery(Arc::default(), RecoveryJob::Execute, move || {
            Completed::RegistrationRenewal(result)
        }).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Some(diagnostics) = controller.poll_with_discovery(|_| panic!("renewal must not start discovery")) {
                return (controller, diagnostics);
            }
            assert!(std::time::Instant::now() < deadline);
            thread::yield_now();
        }
    }

    #[cfg(windows)]
    #[test]
    fn renewal_completion_reports_each_outcome_and_holds_unsettled_recovery() {
        use crate::windows_coordinator::windows_installation::RetainedRegistrationBackup;
        use WslRegistrationRenewalOutcome::{
            Cancelled, CancelledWithCleanupPending, Failed, NewDataStillPresent, Renewed, Unconfirmed,
        };

        for (result, outcome, expected_diagnostics) in [
            (Ok(()), Renewed, &[][..]),
            (Err(RegistrationRenewalError::Cancelled), Cancelled, &[][..]),
            (Err(RegistrationRenewalError::CancelledWithCleanupPending {
                stage_error: Some("fixture stage cleanup".into()),
                backup_error: Some("fixture backup cleanup".into()),
            }), CancelledWithCleanupPending, &[][..]),
            (Err(RegistrationRenewalError::Failed("fixture failure".into())), Failed,
                &["Не удалось восстановить регистрацию WSL."][..]),
            (Err(RegistrationRenewalError::PreparationFailedWithCleanupPending {
                prepare_error: "fixture preparation detail".into(),
                stage_error: Some("fixture stage cleanup detail".into()),
                backup_error: Some("fixture backup cleanup detail".into()),
            }), Failed, &["Не удалось восстановить регистрацию WSL."][..]),
            (Err(RegistrationRenewalError::Unconfirmed("fixture unconfirmed".into())), Unconfirmed,
                &["Восстановление регистрации WSL не подтверждено."][..]),
            (Err(RegistrationRenewalError::NewDataStillPresent {
                receive_error: "fixture receive".into(),
                restore_error: "fixture restore".into(),
                backup: RetainedRegistrationBackup::synthetic(),
            }), NewDataStillPresent, &[][..]),
        ] {
            let preparation_cleanup_pending = matches!(&result,
                Err(RegistrationRenewalError::PreparationFailedWithCleanupPending { .. }));
            let (controller, diagnostics) = receive_registration_renewal_for_test(result);
            assert!(!controller.has_owned_operation());
            assert!(controller.results().is_empty());
            assert_eq!(controller.recovery_snapshot(), WslRecoveryStatus::RegistrationFinished(outcome));
            assert_eq!(controller.recovery_available, outcome != Renewed);
            assert_eq!(controller.unconfirmed_settlement().is_some(),
                preparation_cleanup_pending || matches!(outcome, Unconfirmed | CancelledWithCleanupPending | NewDataStillPresent));
            if outcome == CancelledWithCleanupPending {
                assert!(matches!(controller.registration_renewal_retained.as_ref(),
                    Some(RegistrationRenewalError::CancelledWithCleanupPending {
                        stage_error: Some(stage_error), backup_error: Some(backup_error),
                    }) if stage_error == "fixture stage cleanup" && backup_error == "fixture backup cleanup"));
            } else if outcome == NewDataStillPresent {
                assert!(matches!(controller.registration_renewal_retained.as_ref(),
                    Some(RegistrationRenewalError::NewDataStillPresent { receive_error, restore_error, .. })
                        if receive_error == "fixture receive" && restore_error == "fixture restore"));
            } else if preparation_cleanup_pending {
                assert!(matches!(controller.registration_renewal_retained.as_ref(),
                    Some(RegistrationRenewalError::PreparationFailedWithCleanupPending {
                        prepare_error, stage_error: Some(stage_error), backup_error: Some(backup_error),
                    }) if prepare_error == "fixture preparation detail"
                        && stage_error == "fixture stage cleanup detail"
                        && backup_error == "fixture backup cleanup detail"));
                assert!(controller.unconfirmed_settlement()
                    == Some("Очистка после сбоя подготовки регистрации WSL не подтверждена."));
            } else if outcome == Failed {
                assert!(matches!(controller.registration_renewal_retained.as_ref(),
                    Some(RegistrationRenewalError::Failed(_))));
            } else if outcome == Unconfirmed {
                assert!(matches!(controller.registration_renewal_retained.as_ref(),
                    Some(RegistrationRenewalError::Unconfirmed(_))));
            } else {
                assert!(controller.registration_renewal_retained.is_none());
            }
            assert!(controller.recovery_facts.is_none());
            assert!(diagnostics.iter().map(String::as_str).eq(expected_diagnostics.iter().copied()));
        }
    }

    #[cfg(windows)]
    #[test]
    fn renewal_private_reason_stays_in_controller_and_out_of_diagnostics_and_status() {
        use WslRegistrationRenewalOutcome::{Failed, Unconfirmed};

        const SENTINEL: &str = "synthetic renewal private detail sentinel";
        for (error, outcome, public_diagnostic) in [
            (RegistrationRenewalError::Failed(SENTINEL.into()), Failed, "Не удалось восстановить регистрацию WSL."),
            (RegistrationRenewalError::Unconfirmed(SENTINEL.into()), Unconfirmed, "Восстановление регистрации WSL не подтверждено."),
        ] {
            let (controller, diagnostics) = receive_registration_renewal_for_test(Err(error));
            assert_eq!(controller.recovery_snapshot(), WslRecoveryStatus::RegistrationFinished(outcome));
            assert!(diagnostics.iter().map(String::as_str).eq([public_diagnostic]));
            assert!(matches!((controller.registration_renewal_retained.as_ref(), outcome),
                (Some(RegistrationRenewalError::Failed(reason)), Failed)
                | (Some(RegistrationRenewalError::Unconfirmed(reason)), Unconfirmed)
                    if reason == SENTINEL));
            assert!(controller.unconfirmed_settlement().is_none_or(|detail| !detail.contains(SENTINEL)));
        }
    }

    #[cfg(windows)]
    #[test]
    fn stale_recovery_reply_preserves_confirmed_result() {
        let mut controller = WslController::default();
        controller.recovery_result = Some(WslRecoveryStatus::Finished(WslRecoveryOutcome::Restored));
        assert!(controller.request_recovery_choice("obsolete", "old-option", Arc::default()).is_err());
        assert_eq!(controller.recovery_snapshot(), WslRecoveryStatus::Finished(WslRecoveryOutcome::Restored));
        assert!(!controller.has_owned_operation());
    }

    #[cfg(windows)]
    #[test]
    fn read_only_recovery_panic_does_not_close_worker_custody() {
        let mut controller = WslController::default();
        controller.start_recovery(Arc::default(), RecoveryJob::Inspect, || panic!("synthetic probe panic")).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while controller.poll_with_discovery(|_| panic!("probe must not start discovery")).is_none() {
            assert!(std::time::Instant::now() < deadline);
            thread::yield_now();
        }
        assert!(controller.unconfirmed_settlement().is_none());
        assert!(!controller.is_pending());
    }

    #[cfg(windows)]
    #[test]
    fn recovery_late_cancel_keeps_actual_result_and_does_not_start_apply_or_discovery() {
        use std::{sync::mpsc, time::{Duration, Instant}};
        let mut controller = WslController::default();
        let cancel = Arc::new(AtomicBool::new(false));
        let (started, wait_for_start) = mpsc::channel();
        let (complete, wait_for_completion) = mpsc::channel();
        controller.start_recovery(cancel.clone(), RecoveryJob::Execute, move || {
            started.send(()).unwrap();
            wait_for_completion.recv_timeout(Duration::from_secs(5)).unwrap();
            Completed::RecoveryResult(crate::windows_coordinator::ExplicitRecoveryResult::plain(WslRecoveryOutcome::Partial))
        }).unwrap();
        wait_for_start.recv_timeout(Duration::from_secs(5)).unwrap();
        controller.request_cancel();
        assert!(cancel.load(Ordering::SeqCst));
        complete.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while controller.poll_with_discovery(|_| panic!("recovery must not start discovery")).is_none() {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        assert!(!controller.is_pending());
        assert!(controller.results().is_empty());
        assert_eq!(controller.recovery_snapshot(), WslRecoveryStatus::Finished(WslRecoveryOutcome::Partial));
    }

    fn complete(controller: &mut WslController, result: Result<Completed, String>) {
        controller.begin_discovery();
        let task = thread::spawn(move || result);
        controller.operation = Some(OwnedOperation { cancellation: Arc::new(AtomicBool::new(false)), discovery: true, local_proof: false, refresh_attempt: None, task });
        while controller.poll().is_none() { thread::yield_now(); }
    }
    fn preferences(enabled: bool) -> Option<WslPreferences> {
        Some(WslPreferences { enabled, distros: vec!["Ubuntu".into()] })
    }
    fn row(name: &str) -> RegisteredDistro {
        RegisteredDistro { name: name.into(), registration: RegistrationState::Present, selected: false, running: Some(false) }
    }

    #[test]
    fn an_already_cancelled_discovery_returns_a_typed_start_error() {
        let mut controller = WslController::default();
        let cancelled = Arc::new(AtomicBool::new(true));
        let result = controller.request_discovery_with(DiscoveryOrigin::Manual, cancelled, |_| {
            panic!("an already cancelled discovery must not invoke the observer")
        });
        assert!(matches!(result, Err(WslStartError::Cancelled(_))));
        assert!(!controller.has_owned_operation());
    }

    #[test]
    fn cancelled_manual_observer_entry_skips_native_discovery() {
        let token = Arc::new(AtomicBool::new(true));
        let result = observe_discovery(DiscoveryOrigin::Manual, token, |_| {
            panic!("cancelled observer must skip native discovery")
        });
        assert!(matches!(result, Err(cause) if is_cancelled_discovery(&cause)));
    }

    #[test]
    fn cancel_after_observation_completes_preserves_the_successful_refresh() {
        let mut controller = WslController::default();
        controller.request_discovery_with(DiscoveryOrigin::Manual, Arc::default(), |_| {
            Ok(Completed::Discovery { values: vec![row("fixture")], error: None })
        }).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !controller.operation.as_ref().unwrap().task.is_finished() {
            assert!(std::time::Instant::now() < deadline);
            thread::yield_now();
        }
        controller.request_cancel();
        assert!(controller.poll().unwrap().is_empty());
        let status = controller.snapshot(None);
        assert_eq!(status.refresh_result.unwrap().outcome, WslRefreshOutcome::Completed);
        assert_eq!(status.distributions, [row("fixture")]);
        assert!(!status.pending);
        assert!(controller.poll().is_none());
    }

    #[cfg(windows)]
    #[test]
    fn stopped_local_check_keeps_the_previous_apply_receipt() {
        let previous = vec![TargetApplyResult {
            name: "prior".into(),
            state: WslTargetState::ReadyToOpen,
            detail: None,
            diagnostic: None,
        }];
        let mut controller = WslController { results: previous.clone(), ..WslController::default() };
        controller.request_local_check([0; 32], vec![row("stopped")], Arc::new(AtomicBool::new(false))).unwrap();
        while controller.poll().is_none() { thread::yield_now(); }
        let status = controller.snapshot(None);
        assert_eq!(status.results, previous);
        assert!(!status.pending);
        assert_eq!(status.local_check_results.len(), 1);
        assert_eq!(status.local_check_results[0].state, WslLocalCheckState::Unconfirmed);
    }

    #[test]
    fn manual_refresh_results_survive_nonmanual_status_and_belong_to_each_attempt() {
        let mut controller = WslController::default();
        complete(&mut controller, Ok(Completed::Discovery { values: vec![], error: None }));
        assert_eq!(controller.snapshot(None).refresh_result, None);

        let mut partial = row("fixture");
        partial.running = None;
        let completions = [
            (Ok(Completed::Discovery { values: vec![], error: None }), WslRefreshOutcome::Completed),
            (Ok(Completed::Discovery { values: vec![], error: None }), WslRefreshOutcome::Completed),
            (Ok(Completed::Discovery { values: vec![partial], error: Some("running query failed".into()) }),
                WslRefreshOutcome::Unconfirmed),
            (Err("registration query failed".into()), WslRefreshOutcome::Failed),
            (Err("WSL discovery cancelled".into()), WslRefreshOutcome::Cancelled),
            (Err("RegisteredNames: WSL discovery cancelled".into()), WslRefreshOutcome::Cancelled),
            (Err("RegisteredNames: metadata query cancelled".into()), WslRefreshOutcome::Cancelled),
            (Err("RegisteredNames (metadata operation cancelled): fixture output".into()),
                WslRefreshOutcome::Cancelled),
            (Err("RegisteredNames (metadata query failed): WSL discovery cancelled".into()),
                WslRefreshOutcome::Failed),
        ];
        for (index, (completion, outcome)) in completions.into_iter().enumerate() {
            let attempt = controller.begin_manual_refresh().unwrap();
            assert_eq!(attempt, index as u64 + 1);
            assert_eq!(controller.snapshot(None).refresh_result, None);
            controller.begin_discovery();
            let task = thread::spawn(move || completion);
            controller.operation = Some(OwnedOperation {
                cancellation: Arc::new(AtomicBool::new(false)), discovery: true, local_proof: false,
                refresh_attempt: Some(attempt), task,
            });
            let pending = controller.snapshot(None);
            assert!(pending.pending && pending.loading);
            assert_eq!(pending.refresh_result, None);
            let before = controller.manual_refresh_result();
            while controller.poll().is_none() { thread::yield_now(); }
            let completed = controller.snapshot(None);
            let expected = Some(WslRefreshResult { attempt, outcome });
            assert!(!completed.pending && !completed.loading);
            assert_eq!(completed.refresh_result, expected);
            assert_ne!(controller.manual_refresh_result(), before);
            assert_eq!(controller.manual_refresh_result(), expected);
            if outcome == WslRefreshOutcome::Cancelled {
                assert_eq!(completed.error.as_deref(), Some("Поиск WSL отменён."));
            }
            if outcome == WslRefreshOutcome::Unconfirmed {
                assert_eq!(completed.registration_freshness, RegistrationFreshness::Current);
                assert_eq!(completed.distributions.len(), 1);
                assert_eq!(completed.distributions[0].running, None);
            }
            let before = controller.manual_refresh_result();
            complete(&mut controller, Ok(Completed::Discovery { values: vec![], error: None }));
            assert_eq!(controller.manual_refresh_result(), before);
            assert_eq!(controller.snapshot(None).refresh_result, expected);
        }
    }

    #[test]
    fn unavailable_manual_discovery_reports_a_distinct_summary() {
        let mut controller = WslController::default();
        controller.request_discovery_with(DiscoveryOrigin::Manual, Arc::default(), |_| {
            Err("WSL is unavailable: fixture lookup diagnostic".into())
        }).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let diagnostics = loop {
            if let Some(diagnostics) = controller.poll() { break diagnostics; }
            assert!(std::time::Instant::now() < deadline);
            thread::yield_now();
        };
        assert!(diagnostics.is_empty());
        let status = controller.snapshot(None);
        assert_eq!(status.error.as_deref(), Some("WSL недоступна."));
        assert_eq!(status.refresh_result.unwrap().outcome, WslRefreshOutcome::Failed);
    }

    #[test]
    fn observation_transitions_distinguish_unknown_stale_absent_and_secondary_error() {
        let mut controller = WslController::default();
        let snapshot = controller.snapshot(preferences(true));
        assert_eq!(snapshot.registration_freshness, RegistrationFreshness::Unobserved);
        assert_eq!(snapshot.distributions[0].registration, RegistrationState::Unknown);
        complete(&mut controller, Ok(Completed::Discovery { values: vec![row("Ubuntu"), row("Debian")], error: None }));
        let snapshot = controller.snapshot(preferences(true));
        assert_eq!(snapshot.registration_freshness, RegistrationFreshness::Current);
        assert_eq!(snapshot.distributions.len(), 2);
        complete(&mut controller, Err("primary query failed".into()));
        let snapshot = controller.snapshot(preferences(true));
        assert_eq!(snapshot.registration_freshness, RegistrationFreshness::Stale);
        assert!(snapshot.distributions.iter().all(|r| r.registration == RegistrationState::Unknown && r.running.is_none()));
        assert!(snapshot.error.as_deref().unwrap().contains("Подробности — в журнале"));
        let mut ubuntu = row("Ubuntu"); ubuntu.running = None;
        complete(&mut controller, Ok(Completed::Discovery { values: vec![ubuntu], error: Some("running query failed".into()) }));
        let snapshot = controller.snapshot(preferences(true));
        assert_eq!(snapshot.registration_freshness, RegistrationFreshness::Current);
        assert_eq!(snapshot.distributions[0].registration, RegistrationState::Present);
        assert_eq!(snapshot.distributions[0].running, None);
        assert!(snapshot.error.as_deref().unwrap().contains("Подробности — в журнале"));
        complete(&mut controller, Ok(Completed::Discovery { values: vec![row("Debian")], error: None }));
        assert_eq!(controller.snapshot(preferences(true)).distributions.iter().find(|r| r.name == "Ubuntu").unwrap().registration, RegistrationState::Absent);
    }
    #[test]
    fn saved_target_can_be_removed_when_unknown_or_absent_but_not_selected_when_unknown_or_busy() {
        let mut controller = WslController::default();
        let snapshot = controller.snapshot(preferences(false));
        assert!(snapshot.can_set_distro("Ubuntu", false));
        assert!(!snapshot.can_set_distro("Ubuntu", true));
        complete(&mut controller, Ok(Completed::Discovery { values: vec![], error: None }));
        let mut snapshot = controller.snapshot(preferences(false));
        assert!(snapshot.can_set_distro("Ubuntu", false));
        snapshot.pending = true;
        assert!(!snapshot.can_set_distro("Ubuntu", false));
        let unknown = controller.snapshot(Some(WslPreferences { enabled: true, distros: vec![] }));
        assert!(!unknown.can_set_distro("unknown", true));
    }
    #[test]
    fn preparation_invalidates_only_selected_running_observations() {
        let mut controller = WslController::default();
        controller.distributions = vec![row("Ubuntu"), row("Debian")];
        controller.distributions[0].running = Some(true);
        controller.invalidate_running_for(&["Ubuntu".into()]);
        assert_eq!(controller.distributions[0].running, None);
        assert_eq!(controller.distributions[1].running, Some(false));
        assert_eq!(controller.distributions[0].registration, RegistrationState::Present);
    }

    fn settled_apply_fixture() -> (WslController, Arc<AtomicBool>, TargetApplyResult, WslRefreshResult) {
        let mut controller = WslController::default();
        complete(&mut controller, Ok(Completed::Discovery { values: vec![row("Ubuntu"), row("stopped")], error: None }));
        let attempt = controller.begin_manual_refresh().unwrap();
        controller.finish_manual_refresh(Some(attempt), WslRefreshOutcome::Completed);
        let receipt = controller.manual_refresh_result().unwrap();
        controller.invalidate_running_for(&["Ubuntu".into()]);
        let invalidated = controller.snapshot(preferences(true));
        assert_eq!(invalidated.refresh_result, Some(receipt));
        assert_eq!(invalidated.distributions[0].running, None);

        let result = TargetApplyResult { name: "Ubuntu".into(), state: WslTargetState::ReadyToOpen,
            detail: Some("settled fixture".into()), diagnostic: None };
        let cancellation = Arc::new(AtomicBool::new(false));
        let result_for_task = result.clone();
        let task = thread::spawn(move || Ok(Completed::Apply(crate::wsl_runtime::SelectionPreparation {
            results: vec![result_for_task], ..Default::default()
        })));
        while !task.is_finished() { thread::yield_now(); }
        controller.refresh_after_apply = true;
        controller.operation = Some(OwnedOperation { cancellation: Arc::clone(&cancellation), discovery: false,
            local_proof: false, refresh_attempt: None, task });
        (controller, cancellation, result, receipt)
    }

    #[test]
    fn settled_apply_observes_again_once_without_replacing_either_receipt() {
        let (mut controller, cancellation, result, receipt) = settled_apply_fixture();
        let (release, held) = std::sync::mpsc::channel();
        assert_eq!(controller.poll_with_discovery(move |token| {
            assert!(Arc::ptr_eq(&token, &cancellation));
            held.recv().map_err(|_| "fixture observer released without authorization")?;
            let mut running = row("Ubuntu");
            running.running = Some(true);
            Ok(Completed::Discovery { values: vec![running, row("stopped")], error: None })
        }), Some(Vec::new()));
        let pending = controller.snapshot(preferences(true));
        assert!(pending.pending && pending.loading && !controller.is_applying());
        assert_eq!(pending.results, vec![result.clone()]);
        assert_eq!(pending.refresh_result, Some(receipt));
        assert!(controller.request_discovery_with(DiscoveryOrigin::Manual, Arc::new(AtomicBool::new(false)),
            |_| panic!("duplicate observation started")).is_err());
        assert!(controller.poll().is_none());
        release.send(()).unwrap();
        while controller.poll().is_none() { thread::yield_now(); }
        let observed = controller.snapshot(preferences(true));
        assert!(!observed.pending && observed.error.is_none());
        assert_eq!(observed.registration_freshness, RegistrationFreshness::Current);
        assert_eq!(observed.distributions[0].running, Some(true));
        assert_eq!(observed.distributions[1].running, Some(false));
        assert_eq!(observed.results, vec![result]);
        assert_eq!(observed.refresh_result, Some(receipt));
        assert!(controller.poll().is_none());
    }

    #[test]
    fn settled_apply_keeps_results_when_observation_fails_or_is_incomplete() {
        let mut missing_running = row("other");
        missing_running.running = None;
        let observations = [
            (Err("fixture registry query failed".into()), RegistrationFreshness::Stale),
            (Ok(Completed::Discovery { values: vec![row("Ubuntu"), missing_running], error: None }),
                RegistrationFreshness::Current),
        ];
        for (observation, expected_freshness) in observations {
            let (mut controller, _, result, receipt) = settled_apply_fixture();
            assert!(controller.poll_with_discovery(|_| observation).is_some());
            assert!(controller.has_owned_operation());
            while controller.poll().is_none() { thread::yield_now(); }
            let observed = controller.snapshot(preferences(true));
            assert!(!observed.pending && observed.error.is_some());
            assert_eq!(observed.registration_freshness, expected_freshness);
            assert_eq!(observed.results, vec![result]);
            assert_eq!(observed.refresh_result, Some(receipt));
        }
    }

    #[test]
    fn cancellation_blocks_post_apply_observation_with_both_receipts_retained() {
        let (mut controller, _, result, receipt) = settled_apply_fixture();
        controller.request_cancel();
        let diagnostics = controller.poll_with_discovery(|_| panic!("cancelled observation started")).unwrap();
        assert_eq!(diagnostics.len(), 1);
        assert!(!controller.has_owned_operation());
        let observed = controller.snapshot(preferences(true));
        assert_eq!(observed.registration_freshness, RegistrationFreshness::Stale);
        assert_eq!(observed.distributions[0].running, None);
        assert!(observed.error.is_some());
        assert_eq!(observed.results, vec![result]);
        assert_eq!(observed.refresh_result, Some(receipt));
    }

    #[test]
    fn cancelled_or_panicked_followup_preserves_the_settled_apply_result() {
        for panic_observer in [false, true] {
            let (mut controller, _, result, receipt) = settled_apply_fixture();
            let (release, held) = std::sync::mpsc::channel();
            assert!(controller.poll_with_discovery(move |token| {
                held.recv().map_err(|_| "fixture observer released without authorization")?;
                assert!(token.load(Ordering::SeqCst));
                assert!(!panic_observer, "fixture observer panic");
                Err("fixture observation cancelled".into())
            }).is_some());
            assert!(controller.has_owned_operation());
            controller.request_cancel();
            release.send(()).unwrap();
            while controller.poll().is_none() { thread::yield_now(); }
            let observed = controller.snapshot(preferences(true));
            assert!(observed.error.is_some());
            assert_eq!(observed.pending, panic_observer);
            assert_eq!(observed.results, vec![result]);
            assert_eq!(observed.refresh_result, Some(receipt));
        }
    }

    #[test]
    fn completed_partial_discovery_reports_once_and_keeps_summary_short() {
        let mut controller = WslController::default();
        let task = thread::spawn(|| Ok(Completed::Discovery { values: vec![row("Ubuntu")], error: Some("RunningNames: synthetic failure".into()) }));
        controller.operation = Some(OwnedOperation { cancellation: Arc::new(AtomicBool::new(false)), discovery: true, local_proof: false, refresh_attempt: None, task });
        let report = loop { if let Some(report) = controller.poll() { break report; } thread::yield_now(); };
        assert_eq!(report, ["RunningNames: synthetic failure"]);
        assert!(controller.poll().is_none());
        let snapshot = controller.snapshot(preferences(true));
        assert_eq!(snapshot.error.as_deref(),
            Some("Не удалось проверить состояние запуска. Подробности — в журнале."));
    }
    #[test]
    fn settled_apply_and_panicked_worker_each_report_once() {
        let mut controller = WslController::default();
        let task = thread::spawn(|| Ok(Completed::Apply(crate::wsl_runtime::SelectionPreparation {
            results: vec![TargetApplyResult { name: "Ubuntu".into(), state: WslTargetState::Cancelled,
                detail: Some("Операция отменена.".into()), diagnostic: Some("settled cancellation".into()) }],
            ..crate::wsl_runtime::SelectionPreparation::default()
        })));
        controller.operation = Some(OwnedOperation { cancellation: Arc::new(AtomicBool::new(false)), discovery: false, local_proof: false, refresh_attempt: None, task });
        let report = loop { if let Some(report) = controller.poll() { break report; } thread::yield_now(); };
        assert_eq!(report, ["settled cancellation"]);
        assert!(controller.poll().is_none());
        let task = thread::spawn(|| -> Result<Completed, String> { panic!("synthetic worker panic") });
        controller.operation = Some(OwnedOperation { cancellation: Arc::new(AtomicBool::new(false)), discovery: false, local_proof: false, refresh_attempt: None, task });
        let report = loop { if let Some(report) = controller.poll() { break report; } thread::yield_now(); };
        assert_eq!(report.len(), 1);
        assert!(report[0].contains("прервано"));
        assert!(controller.is_pending());
        assert!(controller.poll().is_none());
    }
}
