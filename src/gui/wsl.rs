//! The Windows WSL section of the Integration page.

use eframe::egui;

use super::section_title;
use crate::ops::Cmd;
use crate::wsl_api::{
    WslLocalCheckResult, WslLocalCheckState, WslRecoveryAction, WslRecoveryOption, WslRecoveryStatus,
    WslRegistrationRenewalOutcome, WslStatus, WslTargetState,
};

pub(super) fn view(wsl: &WslStatus, worker: &crate::ops::Worker, ui: &mut egui::Ui) {
    ui.add_space(12.0);
    section_title(ui, "WSL");
    ui.separator();
    wsl_options(wsl, worker, ui);
    wsl_recovery(wsl, worker, ui);
    wsl_results(wsl, ui);
    if !wsl.local_check_results.is_empty() {
        ui.label("Локальное соединение");
        local_result_rows(&wsl.local_check_results, ui);
    }
}

fn wsl_recovery(wsl: &WslStatus, worker: &crate::ops::Worker, ui: &mut egui::Ui) {
    match &wsl.recovery {
        WslRecoveryStatus::Idle => {}
        WslRecoveryStatus::Working => {
            ui.label("Проверка или восстановление WSL…");
            return;
        }
        WslRecoveryStatus::Offer { id, action, options } => {
            let question = match action {
                WslRecoveryAction::Restore => "Выберите проверенный файл для отката WSL.",
                WslRecoveryAction::SettlePending => "Выберите файл для завершения начатого отката WSL.",
            };
            ui.label(question);
            wsl_recovery_choices(id, options, wsl.pending, worker, ui);
            return;
        }
        WslRecoveryStatus::RegistrationOffer { id, options } => {
            ui.label("Выберите проверенного поставщика для восстановления регистрации WSL.");
            wsl_recovery_choices(id, options, wsl.pending, worker, ui);
            return;
        }
        WslRecoveryStatus::RegistrationFinished(outcome) => {
            ui.label(match outcome {
                WslRegistrationRenewalOutcome::Renewed => "Регистрация WSL восстановлена",
                WslRegistrationRenewalOutcome::Cancelled => "Восстановление регистрации WSL отменено.",
                WslRegistrationRenewalOutcome::CancelledWithCleanupPending => {
                    "Восстановление регистрации WSL отменено. Очистка ещё не подтверждена."
                }
                WslRegistrationRenewalOutcome::Failed => "Не удалось восстановить регистрацию WSL.",
                WslRegistrationRenewalOutcome::Unconfirmed => "Восстановление регистрации WSL не подтверждено.",
                WslRegistrationRenewalOutcome::NewDataStillPresent => {
                    "Новый файл регистрации WSL остался. Прежняя копия сохранена."
                }
            });
        }
        WslRecoveryStatus::Finished(outcome) => {
            ui.label(outcome.description());
            if let Some(facts) = wsl.recovery_facts {
                for description in facts.descriptions(*outcome) {
                    ui.label(description);
                }
            }
        }
    }
    if wsl.recovery_available
        && ui.add_enabled(!wsl.pending && !wsl.loading, egui::Button::new("Проверить восстановление WSL")).clicked()
    {
        worker.send(Cmd::InspectWslRecovery);
        ui.ctx().request_repaint();
    }
    if wsl.recovery_available
        && ui.add_enabled(!wsl.pending && !wsl.loading, egui::Button::new("Восстановить регистрацию WSL")).clicked()
    {
        worker.send(Cmd::InspectWslRegistrationRenewal);
        ui.ctx().request_repaint();
    }
}

fn wsl_recovery_choices(id: &str, options: &[WslRecoveryOption], pending: bool,
    worker: &crate::ops::Worker, ui: &mut egui::Ui)
{
    for (index, option) in options.iter().enumerate() {
        let directory = if option.saved_directory {
            "ветка прежнего каталога"
        } else {
            "другая проверенная ветка"
        };
        let caption = if options.len() == 1 {
            "Подтвердить выбранного поставщика".into()
        } else {
            format!("Вариант {} • {directory}", index + 1)
        };
        if ui.add_enabled(!pending, egui::Button::new(caption)).clicked() {
            worker.send(Cmd::RecoverWsl { offer: id.to_owned(), option: option.id.clone() });
            ui.ctx().request_repaint();
        }
    }
    if ui.button("Отменить выбор").clicked() {
        worker.send(Cmd::CancelWslRecoveryOffer { offer: id.to_owned() });
        ui.ctx().request_repaint();
    }
}

fn wsl_selection(wsl: &WslStatus, worker: &crate::ops::Worker, ui: &mut egui::Ui) {
    let mut enabled = wsl.preferences.as_ref().is_some_and(|p| p.enabled);
    if ui
        .add_enabled(
            !wsl.pending && !wsl.loading,
            egui::Checkbox::new(&mut enabled, "применить и для WSL"),
        )
        .changed()
    {
        worker.send(Cmd::SetWslEnabled(enabled));
    }
    for distro in &wsl.distributions {
        ui.push_id((&distro.name, "wsl-distro"), |ui| {
            let mut selected = distro.selected;
            if ui
                .add_enabled(
                    wsl.can_set_distro(&distro.name, !distro.selected),
                    egui::Checkbox::new(&mut selected, &distro.name),
                )
                .changed()
            {
                worker.send(Cmd::SetWslDistro {
                    name: distro.name.clone(),
                    selected,
                });
            }
        });
    }
}

fn wsl_options(wsl: &WslStatus, worker: &crate::ops::Worker, ui: &mut egui::Ui) {
    use crate::wsl_api::{RegistrationFreshness, RegistrationState, WslRefreshOutcome};

    let show_configuration = wsl.show_configuration();
    if show_configuration {
        wsl_selection(wsl, worker, ui);
    }
    ui.horizontal_wrapped(|ui| {
        if show_configuration || !wsl.pending {
            let refresh = ui.add_enabled(
                !wsl.loading && !wsl.pending,
                egui::Button::new("Обновить список"),
            );
            if refresh.clicked() {
                worker.send(Cmd::RefreshWsl);
                ui.ctx().request_repaint();
            }
        }
        if show_configuration {
            let check = ui.add_enabled(
                wsl.can_check_local(),
                egui::Button::new("Проверить локальное соединение"),
            );
            if check.clicked() {
                worker.send(Cmd::CheckWslLocal);
            }
            let apply = ui.add_enabled(wsl.can_apply(), egui::Button::new("Применить WSL"));
            if apply.clicked() {
                worker.send(Cmd::ApplyWsl);
            }
        }
        if wsl.pending && ui.button("Отменить").clicked() {
            worker.send(Cmd::CancelWsl);
            ui.ctx().request_repaint();
        }
    });
    if show_configuration {
        if let Err(reason) = &wsl.local_check_eligibility {
            ui.label(reason);
        }
        if let Err(reason) = &wsl.apply_eligibility {
            ui.label(format!("Применение WSL: {reason}"));
        }
    }
    if wsl.loading {
        ui.horizontal(|ui| {
            if !show_configuration {
                ui.add(egui::Spinner::new().size(14.0));
            }
            ui.label("Поиск дистрибутивов WSL…");
        });
    }
    if let Some(error) = &wsl.error {
        ui.label(format!("WSL: {error}"));
    } else if !wsl.loading
        && !wsl.pending
        && wsl.refresh_result.is_none()
        && wsl.registration_freshness == RegistrationFreshness::Unobserved
    {
        ui.label("Список дистрибутивов WSL ещё не получен.");
    }
    if wsl.registration_freshness == RegistrationFreshness::Current
        && wsl.error.is_none()
        && wsl
            .distributions
            .iter()
            .all(|distro| distro.registration != RegistrationState::Present)
    {
        ui.label("Дистрибутивы WSL не найдены.");
    }
    if let Some(result) = wsl.refresh_result {
        let outcome = match result.outcome {
            WslRefreshOutcome::Completed => "завершено",
            WslRefreshOutcome::Cancelled => "отменено",
            WslRefreshOutcome::Failed => "не удалось",
            WslRefreshOutcome::Unconfirmed => "не подтверждено",
        };
        ui.label(format!("Обновление списка: {outcome}"));
    } else if show_configuration
        && wsl.registration_freshness != RegistrationFreshness::Unobserved
        && !wsl.distributions.is_empty()
    {
        ui.label("Последняя проверка списка");
    }
    for distro in &wsl.distributions {
        let state = if distro.registration == RegistrationState::Absent {
            Some("Больше не найден")
        } else if distro.registration == RegistrationState::Unknown {
            Some("Список ещё не подтверждён")
        } else if distro.running == Some(false) {
            Some("Остановлен")
        } else if distro.running.is_none() {
            Some("Состояние запуска не подтверждено")
        } else if show_configuration {
            None
        } else {
            Some("Запущен")
        };
        if let Some(state) = state {
            ui.label(format!("{}: {state}", distro.name));
        }
    }
    if wsl.pending {
        ui.label("Операция выполняется или её завершение ещё не подтверждено.");
    }
}

fn wsl_results(wsl: &WslStatus, ui: &mut egui::Ui) {
    if !wsl.results.is_empty() {
        let heading = if wsl
            .results
            .iter()
            .any(|result| result.state == WslTargetState::Preparing)
        {
            "Текущее применение"
        } else {
            "Последнее применение"
        };
        ui.label(heading);
    }
    for result in &wsl.results {
        let state = match result.state {
            WslTargetState::Unconfirmed => "Не подтверждено",
            WslTargetState::NotApplied => "Не применено",
            WslTargetState::Preparing => "Подготовка",
            WslTargetState::ReadyToOpen => "Подготовка завершена",
            WslTargetState::Blocked => "Заблокировано",
            WslTargetState::Pending => "Требуется восстановление",
            WslTargetState::Failed => "Ошибка",
            WslTargetState::Cancelled => "Отменено",
        };
        result_label(ui, &result.name, state, wsl.apply_result_detail(result));
    }
}

fn local_result_rows(results: &[WslLocalCheckResult], ui: &mut egui::Ui) {
    for result in results {
        let state = match result.state {
            WslLocalCheckState::Pending => "Выполняется",
            WslLocalCheckState::Verified => "Подтверждено",
            WslLocalCheckState::Failed => "Ошибка",
            WslLocalCheckState::Cancelled => "Отменено",
            WslLocalCheckState::Unconfirmed => "Не подтверждено",
        };
        result_label(ui, &result.name, state, result.detail.as_deref());
    }
}

fn result_label(ui: &mut egui::Ui, name: &str, state: &str, detail: Option<&str>) {
    let detail = detail.map(|s| format!(": {s}")).unwrap_or_default();
    ui.label(format!("{name}: {state}{detail}"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::Worker;
    use crate::wsl_api::{
        RegisteredDistro, RegistrationFreshness, RegistrationState, WslRefreshOutcome,
        WslRefreshResult,
    };
    use std::sync::mpsc::TryRecvError;

    #[test]
    fn recovery_action_needs_positive_stale_data_even_with_desktop_present() {
        let context = egui::Context::default();
        let (worker, _) = crate::ops::test_worker();
        let mut status = WslStatus { desktop_target: crate::wsl_api::DesktopDiscovery::Present, ..WslStatus::default() };
        let actions = ["Проверить восстановление WSL", "Восстановить регистрацию WSL"];
        let labels = frame_text(&context, &status, &worker, Vec::new());
        assert!(actions.iter().all(|action| !labels.iter().any(|(label, _)| label.as_str() == *action)));
        status.recovery_available = true;
        let labels = frame_text(&context, &status, &worker, Vec::new());
        assert!(actions.iter().all(|action| labels.iter().any(|(label, _)| label.as_str() == *action)));
    }

    #[test]
    fn renewed_registration_reports_result_when_apply_is_unavailable_or_running() {
        let context = egui::Context::default();
        let (worker, rx) = crate::ops::test_worker();
        for (pending, reason) in [
            (false, "Возможность применения WSL ещё не проверена."),
            (true, "Предыдущая операция WSL ещё не завершена."),
        ] {
            let status = WslStatus {
                desktop_target: crate::wsl_api::DesktopDiscovery::Present,
                preferences: Some(crate::wsl_api::WslPreferences { enabled: true, distros: vec!["fixture".into()] }),
                recovery: WslRecoveryStatus::RegistrationFinished(WslRegistrationRenewalOutcome::Renewed),
                pending,
                apply_eligibility: Err(reason.into()),
                ..WslStatus::default()
            };
            let labels = frame_text(&context, &status, &worker, Vec::new());
            let apply_status = format!("Применение WSL: {reason}");
            assert!(labels.iter().any(|(label, _)| label == "Регистрация WSL восстановлена"));
            assert!(!labels.iter().any(|(label, _)| label.contains("Нажмите «Применить WSL»")));
            assert!(labels.iter().any(|(label, _)| label == "Применить WSL"));
            assert!(labels.iter().any(|(label, _)| label == &apply_status));
            assert_eq!(labels.iter().any(|(label, _)| label == "Отменить"), pending);
        }
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    fn frame_text(
        ctx: &egui::Context,
        wsl: &WslStatus,
        worker: &Worker,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Pos2)> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(640.0, 480.0),
            )),
            events,
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| view(wsl, worker, ui));
        let mut texts = Vec::new();
        for shape in &output.shapes {
            collect_text(&shape.shape, &mut texts);
        }
        output.drop_without_applying_deltas();
        texts
    }

    fn collect_text(shape: &egui::epaint::Shape, texts: &mut Vec<(String, egui::Pos2)>) {
        match shape {
            egui::epaint::Shape::Text(text) => texts.push((
                text.galley.text().to_owned(),
                text.pos + text.galley.rect.center().to_vec2(),
            )),
            egui::epaint::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_text(shape, texts);
                }
            }
            _ => {}
        }
    }

    fn assert_labels(wsl: &WslStatus, worker: &Worker, expected: &[&str]) {
        let texts = frame_text(&egui::Context::default(), wsl, worker, Vec::new());
        let labels: Vec<_> = texts.iter().map(|(text, _)| text.as_str()).collect();
        assert_eq!(labels.as_slice(), expected);
    }

    fn registration(name: &str, running: Option<bool>) -> RegisteredDistro {
        RegisteredDistro {
            name: name.into(),
            registration: RegistrationState::Present,
            selected: false,
            running,
        }
    }

    #[test]
    fn discovery_without_configuration_shows_each_state_and_one_action() {
        use WslRefreshOutcome::{Cancelled, Completed, Failed, Unconfirmed};

        let (worker, commands) = crate::ops::test_worker();
        let snapshot = WslStatus::default();
        let initial = worker.project_wsl_status(&snapshot);
        worker.send(Cmd::RefreshWsl);
        let queued = worker.project_wsl_status(&snapshot);
        assert!(matches!(commands.try_recv(), Ok(Cmd::RefreshWsl)));

        let receipt = |outcome| Some(WslRefreshResult { attempt: 1, outcome });
        let problem = |error: &str, outcome| WslStatus {
            error: Some(error.into()),
            refresh_result: receipt(outcome),
            ..WslStatus::default()
        };
        assert_labels(
            &initial,
            &worker,
            &["WSL", "Обновить список", "Список дистрибутивов WSL ещё не получен."],
        );
        assert_labels(
            &queued,
            &worker,
            &[
                "WSL",
                "Отменить",
                "Поиск дистрибутивов WSL…",
                "Операция выполняется или её завершение ещё не подтверждено.",
            ],
        );
        assert_labels(
            &problem("WSL недоступна.", Failed),
            &worker,
            &["WSL", "Обновить список", "WSL: WSL недоступна.", "Обновление списка: не удалось"],
        );
        assert_labels(
            &problem("Операция WSL завершилась с ошибкой. Подробности — в журнале.", Failed),
            &worker,
            &[
                "WSL",
                "Обновить список",
                "WSL: Операция WSL завершилась с ошибкой. Подробности — в журнале.",
                "Обновление списка: не удалось",
            ],
        );
        assert_labels(
            &problem("Поиск WSL отменён.", Cancelled),
            &worker,
            &["WSL", "Обновить список", "WSL: Поиск WSL отменён.", "Обновление списка: отменено"],
        );
        for attempt in [1, 3] {
            assert_labels(
                &WslStatus {
                    registration_freshness: RegistrationFreshness::Current,
                    refresh_result: Some(WslRefreshResult { attempt, outcome: Completed }),
                    ..WslStatus::default()
                },
                &worker,
                &[
                    "WSL",
                    "Обновить список",
                    "Дистрибутивы WSL не найдены.",
                    "Обновление списка: завершено",
                ],
            );
        }
        assert_labels(
            &WslStatus {
                registration_freshness: RegistrationFreshness::Current,
                distributions: vec![registration("Fixture B", None)],
                ..problem("Не удалось проверить состояние запуска. Подробности — в журнале.", Unconfirmed)
            },
            &worker,
            &[
                "WSL",
                "Обновить список",
                "WSL: Не удалось проверить состояние запуска. Подробности — в журнале.",
                "Обновление списка: не подтверждено",
                "Fixture B: Состояние запуска не подтверждено",
            ],
        );
        assert!(matches!(commands.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn discovery_rows_preserve_order_and_running_states() {
        let (worker, _commands) = crate::ops::test_worker();
        let status = WslStatus {
            registration_freshness: RegistrationFreshness::Current,
            distributions: vec![
                registration("Fixture B", Some(true)),
                registration("Fixture A", Some(false)),
            ],
            ..WslStatus::default()
        };
        assert_labels(
            &status,
            &worker,
            &[
                "WSL",
                "Обновить список",
                "Fixture B: Запущен",
                "Fixture A: Остановлен",
            ],
        );
    }

    #[test]
    fn one_pointer_click_queues_one_refresh() {
        let (worker, commands) = crate::ops::test_worker();
        let ctx = egui::Context::default();
        let status = WslStatus::default();
        let texts = frame_text(&ctx, &status, &worker, Vec::new());
        let (_, position) = texts
            .into_iter()
            .find(|(label, _)| label == "Обновить список")
            .expect("Refresh button");
        assert!(matches!(commands.try_recv(), Err(TryRecvError::Empty)));
        for pressed in [true, false] {
            let _ = frame_text(
                &ctx,
                &status,
                &worker,
                vec![
                    egui::Event::PointerMoved(position),
                    egui::Event::PointerButton {
                        pos: position,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        assert!(matches!(commands.try_recv(), Ok(Cmd::RefreshWsl)));
        assert!(matches!(commands.try_recv(), Err(TryRecvError::Empty)));
    }
}
