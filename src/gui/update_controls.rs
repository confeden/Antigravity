use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};

use eframe::egui;

use super::{widgets, App};
use crate::update::DownloadProgress;
#[cfg(not(windows))]
use crate::unix_update as installer;
#[cfg(windows)]
use crate::windows_shell as installer;
use installer::PreparedUpdate;

pub(super) type Task<T> = Receiver<Result<T, String>>;
pub(super) type ProgressSlot = Arc<Mutex<Option<DownloadProgress>>>;

#[derive(Default)]
pub(super) enum Update {
    #[default]
    Idle,
    Manual,
    Preparing(Task<PreparedUpdate>, ProgressSlot),
    Error(String),
    Restarting,
}

impl Update {
    pub(super) fn progress(&self) -> Option<&'static str> {
        match self {
            Self::Preparing(_, _) => Some("Скачиваем и проверяем обновление…"),
            Self::Restarting => Some("Перезапускаем AI Unlocker…"),
            _ => None,
        }
    }
}

pub(super) fn work<T: Send + 'static>(
    ctx: &egui::Context,
    job: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<Task<T>, String> {
    let ctx = ctx.clone();
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("gui-operation".into())
        .spawn(move || {
            let _ = tx.send(job());
            ctx.request_repaint();
        })
        .map_err(|error| error.to_string())?;
    Ok(rx)
}

pub(super) fn ready<T>(rx: &Task<T>) -> Option<Result<T, String>> {
    match rx.try_recv() {
        Ok(result) => Some(result),
        Err(TryRecvError::Empty) => None,
        Err(TryRecvError::Disconnected) => Some(Err("Фоновая операция прервана".into())),
    }
}

pub(super) fn update_button(app: &mut App, ui: &mut egui::Ui) {
    let Some(release) = &app.update else { return };
    let enabled = !app.is_busy() && matches!(app.app_update, Update::Idle);
    let response = widgets::green_compact_accent(ui, "Обновить AI Unlocker", enabled)
        .on_hover_text(format!(
            "Версия {} · скачивание и перезапуск",
            release.display_version()
        ));
    if response.clicked() {
        if installer::can_install(release) {
            let release = release.clone();
            let slot: ProgressSlot = Arc::new(Mutex::new(None));
            let slot_bg = Arc::clone(&slot);
            let ctx = ui.ctx().clone();
            app.app_update = match work(ui.ctx(), move || {
                installer::prepare_with_progress(&release, move |p| {
                    if let Ok(mut guard) = slot_bg.lock() {
                        *guard = Some(p);
                    }
                    ctx.request_repaint();
                })
            }) {
                Ok(task) => Update::Preparing(task, slot),
                Err(error) => Update::Error(error),
            };
        } else {
            app.app_update = Update::Manual;
        }
    }
}

pub(super) fn update_dialog(app: &mut App, ctx: &egui::Context) {
    if let Update::Preparing(rx, _) = &app.app_update {
        if let Some(result) = ready(rx) {
            if app.is_busy() && result.is_ok() {
                app.app_update = Update::Error(
                    "Дождитесь применения текущих настроек и повторите обновление.".into(),
                );
                return;
            }
            app.app_update = match result.and_then(PreparedUpdate::launch) {
                Ok(()) => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    Update::Restarting
                }
                Err(error) => Update::Error(error),
            };
        }
    }
    match &app.app_update {
        Update::Idle => {}
        Update::Manual => {
            enum Choice {
                None,
                Nova,
                GitHub,
                Close,
            }
            let modal = egui::Modal::new(egui::Id::new("manual-update")).show(ctx, |ui| {
                ui.set_max_width(420.0);
                ui.heading("Обновление AI Unlocker");
                ui.label("Автоматическое обновление для этой копии недоступно (например, при запуске вне установленной папки). Скачайте установщик вручную:");
                ui.add_space(6.0);
                let mut choice = Choice::None;
                ui.horizontal(|ui| {
                    if ui.button("Скачать с nova.gratis").clicked() {
                        choice = Choice::Nova;
                    }
                    if ui.button("Открыть GitHub Releases").clicked() {
                        choice = Choice::GitHub;
                    }
                    if ui.button("Закрыть").clicked() {
                        choice = Choice::Close;
                    }
                });
                choice
            });
            match modal.inner {
                Choice::Nova => {
                    crate::utils::open_url_as_user(crate::update::NOVA_DOWNLOAD_URL);
                    app.app_update = Update::Idle;
                }
                Choice::GitHub => {
                    crate::utils::open_url_as_user(crate::update::RELEASES_LATEST_URL);
                    app.app_update = Update::Idle;
                }
                Choice::Close => {
                    app.app_update = Update::Idle;
                }
                Choice::None if modal.should_close() => {
                    app.app_update = Update::Idle;
                }
                Choice::None => {}
            }
        }
        Update::Preparing(_, progress) => {
            let snap = progress.lock().ok().and_then(|g| g.clone());
            egui::Modal::new(egui::Id::new("preparing-update")).show(ctx, |ui| {
                ui.set_min_width(340.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    if let Some(p) = &snap {
                        let dl_mb = p.downloaded as f64 / (1024.0 * 1024.0);
                        let total_mb = p.total.max(1) as f64 / (1024.0 * 1024.0);
                        let pct = ((p.downloaded as f64 / p.total.max(1) as f64) * 100.0).min(100.0);
                        ui.label(format!(
                            "Скачиваем ({})… {dl_mb:.1} / {total_mb:.1} МБ ({pct:.0}%)",
                            p.source
                        ));
                    } else {
                        ui.label("Подготовка обновления AI Unlocker…");
                    }
                });
                if let Some(p) = snap {
                    let frac = (p.downloaded as f32 / p.total.max(1) as f32).clamp(0.0, 1.0);
                    ui.add_space(6.0);
                    ui.add(egui::ProgressBar::new(frac));
                }
            });
        }
        Update::Restarting => {
            egui::Modal::new(egui::Id::new("preparing-update")).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Перезапускаем AI Unlocker…");
                });
            });
        }
        Update::Error(error) => {
            let modal = egui::Modal::new(egui::Id::new("update-error")).show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.heading("Обновление остановлено");
                ui.label(error);
                ui.button("Закрыть").clicked()
            });
            if modal.inner || modal.should_close() {
                app.app_update = Update::Idle;
            }
        }
    }
}
