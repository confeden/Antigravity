//! Windows WSL Refresh admission and projection through the common Worker snapshot.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::Receiver,
    Arc,
};

use super::{
    desktop_candidates, publish_status, publish_status_before_wake, wsl_installation, wsl_settlement, Cmd, Ctx,
    InstallRow, Status, Worker, WorkerRequest, WslController, WslCustody,
};
use crate::settings::Settings;
use crate::wsl_api::{
    DesktopDiscovery, RegisteredDistro, RegistrationFreshness, RegistrationState, WslRecoveryStatus,
    WslRefreshOutcome, WslRefreshResult, WslStartError, WslStatus,
};

const WAIT_FOR_WSL: &str = "Дождитесь завершения операции WSL.";

impl Worker {
    pub(super) fn send_with_wsl_custody(&self, command: Cmd) {
        let queued = {
            let mut lifecycle = self.wsl_state.lifecycle.lock().expect("WSL lifecycle lock");
            if lifecycle.closing && !matches!(command, Cmd::Stop) {
                return;
            }
            match &command {
                Cmd::CancelWsl => {
                    lifecycle.cancel();
                    return;
                }
                Cmd::CancelWslRecoveryOffer { offer } => {
                    if lifecycle.has_recovery_offer(offer) {
                        lifecycle.invalidate_recovery_offer();
                    }
                    return;
                }
                Cmd::Stop => lifecycle.begin_close(),
                _ => {}
            }

            let refresh = matches!(command, Cmd::RefreshWsl);
            let recovery = command.is_wsl_recovery_request();
            let custody = WslCustody::admit(&self.wsl_state, &mut lifecycle, &command);
            if (refresh || recovery) && custody.is_none() {
                return;
            }
            if refresh || matches!(command, Cmd::ApplyWsl) {
                lifecycle.invalidate_recovery_offer();
            }
            let queued = self.tx.send(WorkerRequest { command, custody });
            if recovery && queued.is_err() {
                lifecycle.invalidate_recovery_offer();
            }
            if refresh && queued.is_err() {
                // The receiver never accepted the request, so no status will identify it.
                lifecycle.refresh_attempt -= 1;
            }
            queued
        };
        // On a closed channel, dropping returned custody takes the lifecycle lock.
        drop(queued);
    }

    /// Project the latest accepted Refresh before the first event and while
    /// the UI is still holding a snapshot from an earlier attempt.
    pub(crate) fn project_wsl_status(&self, snapshot: &WslStatus) -> WslStatus {
        let lifecycle = self.wsl_state.lifecycle.lock().expect("WSL lifecycle lock");
        let attempt = lifecycle.refresh_attempt;
        let mut status = snapshot.clone();
        if attempt != 0 && status.refresh_result.map(|result| result.attempt) != Some(attempt) {
            project_pending_refresh(&mut status);
        }
        if lifecycle.recovery_pending {
            status.pending = true;
            status.recovery = WslRecoveryStatus::Working;
            status.apply_eligibility = Err(WAIT_FOR_WSL.into());
            status.local_check_eligibility = Err(WAIT_FOR_WSL.into());
        } else if let WslRecoveryStatus::Offer { id, .. } | WslRecoveryStatus::RegistrationOffer { id, .. } = &status.recovery {
            if !lifecycle.has_recovery_offer(id) {
                status.recovery = WslRecoveryStatus::Idle;
            }
        }
        status
    }
}

fn project_pending_refresh(status: &mut WslStatus) {
    status.pending = true;
    status.loading = true;
    status.error = None;
    status.refresh_result = None;
    status.apply_eligibility = Err(WAIT_FOR_WSL.into());
    status.local_check_eligibility = Err(WAIT_FOR_WSL.into());
    status.recovery_available = false;
    invalidate_registrations(status);
}

pub(super) fn wsl_snapshot(ctx: &Ctx) -> WslStatus {
    let mut status = ctx.wsl.snapshot(ctx.settings.wsl.clone());
    status.refresh_result = ctx.wsl_refresh_result;
    if let Some(error) = &ctx.wsl_dispatch_error {
        status.error = Some(error.clone());
        invalidate_registrations(&mut status);
    }
    status
}

fn invalidate_registrations(status: &mut WslStatus) {
    if status.registration_freshness == RegistrationFreshness::Current {
        status.registration_freshness = RegistrationFreshness::Stale;
    }
    for row in &mut status.distributions {
        row.registration = RegistrationState::Unknown;
        row.running = None;
    }
}

#[cfg(windows)]
pub(super) fn read_wsl_status(ctx: &Ctx, installs: &[InstallRow]) -> WslStatus {
    let mut status = wsl_snapshot(ctx);
    status.desktop_target = ctx.wsl_desktop_observation.clone().unwrap_or_else(|| {
        DesktopDiscovery::Incomplete {
            desktop_found: desktop_candidates(installs).next().is_some(),
            error: "Обновите список WSL для проверки установки Desktop.".into(),
        }
    });
    status.local_check_eligibility = local_wsl_selection(&status).map(|_| ());
    status.apply_eligibility = wsl_apply_eligibility(&status, &ctx.settings);
    status
}

#[cfg(windows)]
pub(super) fn selected_wsl_registrations(status: &WslStatus) -> Result<Option<Vec<&RegisteredDistro>>, String> {
    let Some(preferences) = status.preferences.as_ref().filter(|preferences| {
        preferences.enabled && !preferences.distros.is_empty()
    }) else { return Ok(None) };
    if status.registration_freshness != RegistrationFreshness::Current
        || status.loading || status.pending || status.error.is_some()
        || !status.refresh_result.is_some_and(|result| result.outcome == WslRefreshOutcome::Completed)
    {
        return Err("Обновление списка WSL не подтвердило состояние регистрации.".into());
    }
    let mut selected = std::collections::HashSet::new();
    let mut confirmed = Vec::new();
    for name in &preferences.distros {
        if name.is_empty() || name.chars().any(char::is_control) || !selected.insert(name.as_str()) {
            return Err("В сохранённом выборе WSL есть пустое, недопустимое или повторяющееся имя.".into());
        }
        let mut matching = status.distributions.iter().filter(|row| &row.name == name);
        let row = matching.next().filter(|row| {
            row.selected && row.registration == RegistrationState::Present && row.running.is_some()
        });
        let Some(row) = row.filter(|_| matching.next().is_none()) else {
            return Err("Выбранный дистрибутив не подтверждён в свежем списке WSL.".into());
        };
        confirmed.push(row);
    }
    Ok(Some(confirmed))
}

#[cfg(windows)]
pub(super) fn local_wsl_selection(status: &WslStatus) -> Result<Vec<&RegisteredDistro>, String> {
    let selected = selected_wsl_registrations(status)?
        .ok_or("Включите WSL и выберите дистрибутивы перед локальной проверкой.")?;
    if !selected.iter().any(|row| row.running == Some(true)) {
        return Err("Нет подтверждённого запущенного дистрибутива для локальной проверки.".into());
    }
    Ok(selected)
}

#[cfg(windows)]
pub(super) fn wsl_apply_eligibility(status: &WslStatus, settings: &Settings) -> Result<(), String> {
    if status.loading || status.pending {
        return Err("Предыдущая операция WSL ещё не завершена.".into());
    }
    if settings.wsl.is_none() {
        return Err("Подтвердите выбор WSL перед применением.".into());
    }
    if crate::wsl_runtime::preparation_can_start_guest(settings) {
        selected_wsl_registrations(status)?
            .ok_or("Включите WSL и выберите дистрибутивы перед применением.")?;
    }
    Ok(())
}

#[cfg(windows)]
pub(super) struct WslDesktopBinding {
    root: wsl_installation::CheckedPath,
    anchor: wsl_installation::CheckedPath,
    bound: wsl_installation::BoundInstallation,
}

#[cfg(windows)]
impl WslDesktopBinding {
    fn recheck(&mut self) -> Result<(), String> {
        self.bound.recheck_archive()?;
        self.root.recheck()?;
        self.anchor.recheck()
    }
}

#[cfg(windows)]
pub(super) fn qualify_displayed_desktop(installs: &[InstallRow]) -> Result<Vec<WslDesktopBinding>, DesktopDiscovery> {
    use wsl_installation::{BoundInstallation, CheckedPath, PathKind, PathPurpose};

    let mut checked = Vec::new();
    for candidate in desktop_candidates(installs) {
        let receive = || -> Result<WslDesktopBinding, String> {
            let root = CheckedPath::open(candidate, PathKind::Directory, PathPurpose::Source)?;
            let layout = crate::receive_installation_layout(root.as_path())?;
            if layout.kind != crate::InstallationKind::Desktop {
                return Err("Проверенная установка не относится к Antigravity Desktop.".into());
            }
            let anchor = CheckedPath::open(&layout.anchor, PathKind::File, PathPurpose::ReplaceSource)?;
            let bound = BoundInstallation::open(anchor.as_path())?;
            if bound.native_root_id() != root.native_id() || bound.native_executable_id() != anchor.native_id() {
                return Err("Идентификатор установки Desktop изменился во время проверки.".into());
            }
            let mut binding = WslDesktopBinding { root, anchor, bound };
            binding.recheck()?;
            Ok(binding)
        };
        match receive() {
            Ok(binding) => checked.push(binding),
            Err(error) => return Err(DesktopDiscovery::Incomplete {
                desktop_found: true,
                error: crate::utils::mask_path(&error),
            }),
        }
    }
    // The upstream display scan is not a reliable negative inventory. A
    // positive result here identifies the checked candidates only.
    if checked.is_empty() {
        return Err(DesktopDiscovery::Incomplete {
            desktop_found: false,
            error: "Нет проверенной установки Antigravity Desktop.".into(),
        });
    }
    Ok(checked)
}

#[cfg(windows)]
pub(super) fn receive_wsl_preflight(settings: &Settings, desktops: &mut [WslDesktopBinding]) -> Result<(), String> {
    use wsl_installation::{CheckedPath, PackageAssets, PathKind, PathPurpose};

    let saved = crate::settings::saved_local_wsl_intent_sha256(settings)?;
    let source = std::env::current_exe().map_err(|error| format!("Не получен путь пакета WSL: {error}"))?;
    let host = CheckedPath::open(&source, PathKind::File, PathPurpose::Executable)?;
    let assets = PackageAssets::receive(&host, option_env!("AG_WSL_EXPECTED_HELPER_SHA256"))?;
    for desktop in desktops {
        desktop.recheck()?;
    }
    host.recheck()?;
    assets.recheck()?;
    crate::settings::receive_saved_intent(&saved).map(|_| ())
}

pub(super) fn dispatch_refresh(
    ctx: &mut Ctx,
    mut custody: WslCustody,
    start: impl FnOnce(&mut WslController, Arc<AtomicBool>) -> Result<(), WslStartError>,
) {
    ctx.wsl_refresh_result = None;
    ctx.wsl_dispatch_error = None;
    ctx.wsl_desktop_observation = None;
    match custody.begin_operation().and_then(|token| start(&mut ctx.wsl, token)) {
        Ok(()) => {
            ctx.wsl_custody = Some(custody);
            publish_wsl_status(ctx, None);
        }
        Err(error) => {
            let mut pending = snapshot_with_wsl(ctx);
            project_pending_refresh(&mut pending.wsl);
            publish_status(ctx, pending);
            let outcome = match &error {
                WslStartError::Cancelled(_) => WslRefreshOutcome::Cancelled,
                WslStartError::Failed(_) => WslRefreshOutcome::Failed,
            };
            record_refresh_result(ctx, &custody, outcome);
            let error = error.to_string();
            ctx.wsl_dispatch_error = Some(error.clone());
            ctx.log(super::Level::Warn, error);
            publish_wsl_status(ctx, Some(custody));
        }
    }
}

pub(super) fn record_refresh_result(
    ctx: &mut Ctx,
    custody: &WslCustody,
    outcome: WslRefreshOutcome,
) -> Option<WslRefreshResult> {
    let result = WslRefreshResult { attempt: custody.refresh_attempt?, outcome };
    ctx.wsl_refresh_result = Some(result);
    Some(result)
}

pub(super) fn cancel_queued_refreshes(ctx: &mut Ctx, rx: &Receiver<WorkerRequest>) {
    while let Ok(request) = rx.try_recv() {
        match request.command {
            Cmd::RefreshWsl => dispatch_refresh(ctx, request.custody.expect("admitted refresh"), |_, _| {
                unreachable!("closed worker cannot start discovery")
            }),
            command if command.is_wsl_recovery_request() => {
                super::dispatch_wsl_recovery(ctx, request.custody, |_, _| {
                    unreachable!("closed worker cannot start recovery")
                });
            }
            Cmd::QuiesceWsl(settled) => {
                let _ = settled.send(wsl_settlement(&ctx.wsl).result());
            }
            _ => {}
        }
    }
}

fn snapshot_with_wsl(ctx: &Ctx) -> Status {
    let mut status = ctx.last.clone().expect("initial Worker snapshot");
    status.wsl = read_wsl_status(ctx, &status.installs);
    status
}

pub(super) fn publish_wsl_status(ctx: &mut Ctx, custody: Option<WslCustody>) {
    let status = snapshot_with_wsl(ctx);
    let settlement = wsl_settlement(&ctx.wsl);
    publish_status_before_wake(ctx, status, move || {
        if let Some(mut custody) = custody {
            custody.finish_operation(settlement);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::{poll_wsl, receive_worker_command, test_worker, tests::test_worker_context, Event};
    use std::collections::VecDeque;
    use std::sync::mpsc::{self, TryRecvError};
    use std::time::{Duration, Instant};

    const WAIT: Duration = Duration::from_secs(5);

    fn next_status(events: &Receiver<Event>) -> WslStatus {
        let until = Instant::now() + WAIT;
        loop {
            if let Event::Status(status) = events.recv_timeout(until.saturating_duration_since(Instant::now())).unwrap() {
                return status.wsl;
            }
        }
    }

    fn take_refresh(rx: &Receiver<WorkerRequest>) -> WslCustody {
        let request = rx.recv_timeout(WAIT).unwrap();
        assert!(matches!(request.command, Cmd::RefreshWsl));
        request.custody.unwrap()
    }

    #[test]
    fn recovery_reserves_one_token_before_dispatch_and_cancel_releases_it() {
        let (worker, rx) = test_worker();
        let status = WslStatus { apply_eligibility: Ok(()), ..WslStatus::default() };
        worker.send(Cmd::InspectWslRecovery);
        assert_eq!(worker.project_wsl_status(&status).recovery, WslRecoveryStatus::Working);
        assert!(!worker.project_wsl_status(&status).can_apply());
        worker.send(Cmd::InspectWslRecovery);
        let mut request = rx.0.try_recv().unwrap();
        assert!(matches!(request.command, Cmd::InspectWslRecovery));
        assert!(matches!(rx.0.try_recv(), Err(TryRecvError::Empty)));
        worker.send(Cmd::CancelWsl);
        assert!(matches!(request.custody.as_mut().unwrap().begin_operation(), Err(WslStartError::Cancelled(_))));
        drop(request);
        assert_eq!(worker.project_wsl_status(&status), status);
        assert!(worker.quiesce_wsl().is_ok());

        worker.send(Cmd::ApplyWsl);
        assert!(worker.wsl_state.lifecycle.lock().unwrap().cancellation.is_none());
        assert_eq!(worker.project_wsl_status(&status), status);
        let mut apply = rx.0.try_recv().unwrap().custody.unwrap();
        assert!(apply.begin_operation().is_ok());
        apply.finish_operation(super::super::WslSettlement::Confirmed);
    }

    #[test]
    fn renewal_inspection_uses_existing_custody_and_ignores_stale_offers() {
        let (worker, rx) = test_worker();
        worker.send(Cmd::InspectWslRegistrationRenewal);
        let mut request = rx.0.try_recv().unwrap();
        assert!(matches!(request.command, Cmd::InspectWslRegistrationRenewal));
        let id = request.custody.as_ref().unwrap().recovery_offer_id.clone().unwrap();
        let offer = WslStatus {
            recovery: WslRecoveryStatus::RegistrationOffer { id, options: vec![] },
            ..WslStatus::default()
        };
        assert_eq!(worker.project_wsl_status(&offer).recovery, WslRecoveryStatus::Working);
        worker.send(Cmd::InspectWslRecovery);
        assert!(matches!(rx.0.try_recv(), Err(TryRecvError::Empty)));
        worker.send(Cmd::CancelWsl);
        assert!(matches!(request.custody.as_mut().unwrap().begin_operation(), Err(WslStartError::Cancelled(_))));
        drop(request);
        assert_eq!(worker.project_wsl_status(&offer).recovery, WslRecoveryStatus::Idle);
    }

    #[test]
    fn a_closed_channel_releases_recovery_reservation_without_leaving_a_choice() {
        let (worker, rx) = test_worker();
        drop(rx);
        worker.send(Cmd::InspectWslRecovery);
        let lifecycle = worker.wsl_state.lifecycle.lock().unwrap();
        assert!(!lifecycle.recovery_pending && lifecycle.cancellation.is_none());
        assert!(lifecycle.recovery_offer.as_ref().unwrap().cancellation.load(Ordering::SeqCst));
        assert_eq!(worker.wsl_state.outstanding.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn quiescence_stops_a_queued_recovery_confirmation_before_dispatch() {
        let (worker, rx) = test_worker();
        worker.wsl_state.lifecycle.lock().unwrap().recovery_offer =
            Some(super::super::WslRecoveryOfferAuthorization {
                id: "fixture-offer".into(), cancellation: Arc::default(), renew_registration: false,
            });
        worker.send(Cmd::RecoverWsl { offer: "fixture-offer".into(), option: "fixture-option".into() });
        std::thread::scope(|scope| {
            let request = scope.spawn(|| worker.quiesce_wsl());
            let mut queued = rx.0.recv_timeout(WAIT).unwrap();
            assert!(matches!(queued.command, Cmd::RecoverWsl { .. }));
            let barrier = rx.0.recv_timeout(WAIT).unwrap();
            let Cmd::QuiesceWsl(acknowledge) = barrier.command else { panic!("expected quiescence barrier"); };
            assert!(matches!(queued.custody.as_mut().unwrap().begin_operation(), Err(WslStartError::Cancelled(_))));
            drop(queued);
            assert_eq!(worker.wsl_state.outstanding.load(Ordering::SeqCst), 0);
            acknowledge.send(Ok(())).unwrap();
            assert!(request.join().unwrap().is_ok());
        });
    }

    #[test]
    fn offer_projection_is_generation_bound_and_offer_cancel_never_cancels_apply() {
        use crate::wsl_api::WslRecoveryAction;
        let (worker, rx) = test_worker();
        let offer = |id: &str| WslStatus {
            recovery: WslRecoveryStatus::Offer { id: id.into(), action: WslRecoveryAction::Restore, options: vec![] },
            ..WslStatus::default()
        };
        let token = Arc::new(AtomicBool::new(false));
        worker.wsl_state.lifecycle.lock().unwrap().recovery_offer =
            Some(super::super::WslRecoveryOfferAuthorization {
                id: "current".into(), cancellation: token.clone(), renew_registration: false,
            });
        assert_eq!(worker.project_wsl_status(&offer("old")).recovery, WslRecoveryStatus::Idle);
        assert_eq!(worker.project_wsl_status(&offer("current")), offer("current"));
        worker.send(Cmd::CancelWslRecoveryOffer { offer: "old".into() });
        assert!(!token.load(Ordering::SeqCst));
        worker.send(Cmd::ApplyWsl);
        let mut apply = rx.0.try_recv().unwrap().custody.unwrap();
        let cancellation = apply.begin_operation().unwrap();
        assert!(token.load(Ordering::SeqCst));
        worker.send(Cmd::CancelWslRecoveryOffer { offer: "current".into() });
        assert!(!cancellation.load(Ordering::SeqCst));
        apply.finish_operation(super::super::WslSettlement::Confirmed);
    }

    #[test]
    fn cancelled_recovery_dispatch_publishes_zero_effect_result() {
        use crate::wsl_api::{WslRecoveryOutcome, WslRegistrationRenewalOutcome};
        for (command, expected) in [
            (Cmd::InspectWslRecovery, WslRecoveryStatus::Finished(WslRecoveryOutcome::CancelledBeforeStart)),
            (Cmd::InspectWslRegistrationRenewal,
                WslRecoveryStatus::RegistrationFinished(WslRegistrationRenewalOutcome::Cancelled)),
        ] {
            let (worker, rx) = test_worker();
            let (events, snapshots) = mpsc::channel();
            let mut ctx = test_worker_context(events, WslController::default(), None);
            worker.send(command);
            worker.send(Cmd::CancelWsl);
            super::super::dispatch_wsl_recovery(&mut ctx, rx.0.try_recv().unwrap().custody, |_, _| {
                panic!("cancelled before dispatch");
            });
            assert_eq!(next_status(&snapshots).recovery, expected);
            assert!(worker.quiesce_wsl().is_ok());
        }
    }

    #[test]
    fn wsl_refresh_admission_projects_pending_and_deduplicates_before_dispatch() {
        let (worker, rx) = test_worker();
        let (events, snapshots) = mpsc::channel();
        let mut ctx = test_worker_context(events, WslController::default(), None);
        let mut old = WslStatus {
            registration_freshness: RegistrationFreshness::Current,
            apply_eligibility: Ok(()),
            local_check_eligibility: Ok(()),
            ..WslStatus::default()
        };

        worker.send(Cmd::RefreshWsl);
        let projected = worker.project_wsl_status(&old);
        assert!(projected.pending && projected.loading);
        assert!(!projected.can_apply() && !projected.can_check_local());
        assert_eq!(projected.registration_freshness, RegistrationFreshness::Stale);
        assert!(matches!(snapshots.try_recv(), Err(TryRecvError::Empty)));
        worker.send(Cmd::RefreshWsl);
        worker.send(Cmd::CancelWsl);
        let custody = take_refresh(&rx.0);
        assert!(matches!(rx.0.try_recv(), Err(TryRecvError::Empty)));
        dispatch_refresh(&mut ctx, custody, |_, _| panic!("cancelled before dispatch"));
        assert!(next_status(&snapshots).loading);
        let terminal = next_status(&snapshots);
        assert_eq!(terminal.refresh_result.unwrap().outcome, WslRefreshOutcome::Cancelled);
        assert!(terminal.error.as_deref().unwrap().contains("отменён"));
        assert_eq!(worker.project_wsl_status(&terminal), terminal);
        assert!(worker.project_wsl_status(&old).pending);
        assert!(matches!(snapshots.try_recv(), Err(TryRecvError::Empty)));

        old = terminal;
        worker.send(Cmd::RefreshWsl);
        let next = take_refresh(&rx.0);
        assert_ne!(next.refresh_attempt, old.refresh_result.map(|result| result.attempt));
        assert!(worker.project_wsl_status(&old).pending);
    }

    #[test]
    fn wsl_cancel_after_dispatch_reaches_owned_token() {
        let (worker, rx) = test_worker();
        let (events, snapshots) = mpsc::channel();
        let mut ctx = test_worker_context(events, WslController::default(), None);
        let mut received = None;
        worker.send(Cmd::RefreshWsl);
        let custody = take_refresh(&rx.0);
        dispatch_refresh(&mut ctx, custody, |controller, token| {
            received = Some(Arc::clone(&token));
            *controller = crate::wsl_controller::test_wsl_operation_until_cancelled(token, true);
            Ok(())
        });
        assert!(next_status(&snapshots).loading);
        let token = received.unwrap();
        assert!(!token.load(Ordering::SeqCst));
        worker.send(Cmd::CancelWsl);
        assert!(token.load(Ordering::SeqCst));
        assert!(matches!(rx.0.try_recv(), Err(TryRecvError::Empty)));
        let until = Instant::now() + WAIT;
        while ctx.wsl.has_owned_operation() {
            assert!(Instant::now() < until);
            poll_wsl(&mut ctx, false);
            std::thread::yield_now();
        }
        assert!(!next_status(&snapshots).pending);
        assert!(matches!(snapshots.try_recv(), Err(TryRecvError::Empty)));
        assert!(worker.quiesce_wsl().is_ok());
    }

    #[test]
    fn wsl_late_cancel_preserves_received_result_and_terminal_precedes_new_admission() {
        let (worker, rx) = test_worker();
        let (events, snapshots) = mpsc::channel();
        let mut ctx = test_worker_context(events, WslController::default(), None);
        worker.send(Cmd::RefreshWsl);
        let mut custody = take_refresh(&rx.0);
        let token = custody.begin_operation().unwrap();
        let result = record_refresh_result(&mut ctx, &custody, WslRefreshOutcome::Completed).unwrap();

        worker.send(Cmd::CancelWsl);
        assert!(token.load(Ordering::SeqCst));
        worker.send(Cmd::RefreshWsl);
        assert!(matches!(rx.0.try_recv(), Err(TryRecvError::Empty)));
        publish_wsl_status(&mut ctx, Some(custody));
        let terminal = next_status(&snapshots);
        assert_eq!(terminal.refresh_result, Some(result));
        worker.send(Cmd::RefreshWsl);
        assert_ne!(take_refresh(&rx.0).refresh_attempt, Some(result.attempt));
    }

    #[test]
    fn wsl_quiescence_publishes_terminal_result_before_acknowledgement() {
        let (worker, rx) = test_worker();
        let (events, snapshots) = mpsc::channel();
        let mut ctx = test_worker_context(events, WslController::default(), None);
        worker.send(Cmd::RefreshWsl);
        dispatch_refresh(&mut ctx, take_refresh(&rx.0), |controller, token| {
            *controller = crate::wsl_controller::test_wsl_operation_until_cancelled(token, true);
            Ok(())
        });
        assert!(next_status(&snapshots).pending);

        std::thread::scope(|scope| {
            let (settled, completion) = mpsc::channel();
            let worker = &worker;
            scope.spawn(move || settled.send(worker.quiesce_wsl()).unwrap());
            let request = receive_worker_command(&mut ctx, &rx.0, &mut VecDeque::new()).unwrap();
            let Cmd::QuiesceWsl(receipt) = request.command else {
                panic!("expected the WSL quiescence barrier");
            };
            assert!(matches!(completion.try_recv(), Err(TryRecvError::Empty)));
            assert!(!next_status(&snapshots).pending);
            receipt.send(wsl_settlement(&ctx.wsl).result()).unwrap();
            assert!(completion.recv_timeout(WAIT).unwrap().is_ok());
        });
    }

    #[test]
    fn wsl_worker_drop_publishes_queued_refresh_before_returning() {
        let (mut worker, rx) = test_worker();
        let (events, snapshots) = mpsc::channel();
        worker.thread = Some(std::thread::spawn(move || {
            let mut ctx = test_worker_context(events, WslController::default(), None);
            let pending = take_refresh(&rx.0);
            assert!(matches!(rx.0.recv_timeout(WAIT).unwrap().command, Cmd::Stop));
            dispatch_refresh(&mut ctx, pending, |_, _| panic!("closed before dispatch"));
        }));
        worker.send(Cmd::RefreshWsl);
        drop(worker);
        let mut published = snapshots.try_iter().filter_map(|event| match event {
            Event::Status(status) => Some(status.wsl),
            _ => None,
        });
        assert!(published.next().expect("loading snapshot must precede Worker drop").loading);
        let terminal = published.next().expect("terminal snapshot must precede Worker drop");
        assert_eq!(terminal.refresh_result.unwrap().outcome, WslRefreshOutcome::Cancelled);
        assert!(!terminal.pending);
        assert!(published.next().is_none());
    }
}
