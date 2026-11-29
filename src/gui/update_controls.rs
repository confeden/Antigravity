use std::sync::mpsc::{self, Receiver, TryRecvError};

use eframe::egui;

use super::{theme, App};
#[cfg(not(windows))]
use crate::unix_update as installer;
#[cfg(windows)]
use crate::windows_shell as installer;
use installer::PreparedUpdate;

pub(super) type Task<T> = Receiver<Result<T, String>>;

#[derive(Default)]
pub(super) enum Update {
    #[default]
    Idle,
    Manual,
    Preparing(Task<PreparedUpdate>),
    Error(String),
    Restarting,
}

impl Update {
    pub(super) fn progress(&self) -> Option<std::borrow::Cow<'static, str>> {
        match self {
            Self::Preparing(_) => Some(tr!(
                "Downloading and verifying update…",
                "Скачиваем и проверяем обновление…",
                "در حال دانلود و بررسی به‌روزرسانی…"
            )),
            Self::Restarting => Some(tr!(
                "Restarting AI Unlocker…",
                "Перезапускаем AI Unlocker…",
                "در حال راه‌اندازی مجدد AI Unlocker…"
            )),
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
        Err(TryRecvError::Disconnected) => Some(Err(tr_raw!(
            "Background operation interrupted",
            "Фоновая операция прервана",
            "عملیات پس‌زمینه متوقف شد"
        )
        .into())),
    }
}

pub(super) fn update_button(app: &mut App, ui: &mut egui::Ui) {
    let Some(release) = &app.update else { return };
    let color = theme::palette(ui).ok;
    let response = egui::Frame::new()
        .corner_radius(egui::CornerRadius::same(theme::RADIUS_SMALL))
        .shadow(egui::epaint::Shadow {
            offset: [0, 0],
            blur: 10,
            spread: 1,
            color: color.gamma_multiply(0.42),
        })
        .show(ui, |ui| {
            ui.add_enabled(
                !app.is_busy() && matches!(app.app_update, Update::Idle),
                egui::Button::new(
                    egui::RichText::new(tr!(
                        "Update AI Unlocker",
                        "Обновить AI Unlocker",
                        "به‌روزرسانی AI Unlocker"
                    ))
                    .color(color)
                    .strong(),
                )
                .fill(color.gamma_multiply(0.10))
                .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.76)))
                .corner_radius(egui::CornerRadius::same(theme::RADIUS_SMALL)),
            )
        })
        .inner
        .on_hover_text(trf!(
            "Version {} · download and restart",
            "Версия {} · скачивание и перезапуск",
            "نسخه {} · دانلود و راه‌اندازی مجدد",
            release.display_version()
        ));
    if response.clicked() {
        if installer::can_install(release) {
            let release = release.clone();
            app.app_update = match work(ui.ctx(), move || installer::prepare(&release)) {
                Ok(task) => Update::Preparing(task),
                Err(error) => Update::Error(error),
            };
        } else {
            app.app_update = Update::Manual;
        }
    }
}

pub(super) fn update_dialog(app: &mut App, ctx: &egui::Context) {
    if let Update::Preparing(rx) = &app.app_update {
        if let Some(result) = ready(rx) {
            if app.is_busy() && result.is_ok() {
                app.app_update = Update::Error(
                    tr_raw!(
                        "Wait for current settings to finish applying and try updating again.",
                        "Дождитесь применения текущих настроек и повторите обновление.",
                        "لطفاً منتظر اعمال تنظیمات فعلی بمانید و دوباره به‌روزرسانی کنید."
                    )
                    .into(),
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
            let modal = egui::Modal::new(egui::Id::new("manual-update")).show(ctx, |ui| {
                ui.heading(
                    tr!(
                        "Update AI Unlocker",
                        "Обновление AI Unlocker",
                        "به‌روزرسانی AI Unlocker"
                    )
                    .as_ref(),
                );
                ui.label(
                    tr!(
                        "Download the installer for your system from the releases page.",
                        "Скачайте установщик для своей системы со страницы релизов.",
                        "نصب‌کننده مناسب سیستم خود را از صفحه انتشارها دانلود کنید."
                    )
                    .as_ref(),
                );
                ui.button(
                    tr!("Open releases", "Открыть релизы", "باز کردن انتشارها").as_ref(),
                )
                .clicked()
            });
            if modal.inner {
                crate::utils::open_url(crate::update::RELEASES_LATEST_URL);
            }
            if modal.inner || modal.should_close() {
                app.app_update = Update::Idle;
            }
        }
        Update::Preparing(_) | Update::Restarting => {
            egui::Modal::new(egui::Id::new("preparing-update")).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        tr!(
                            "Preparing AI Unlocker update…",
                            "Подготовка обновления AI Unlocker…",
                            "در حال آماده‌سازی به‌روزرسانی AI Unlocker…"
                        )
                        .as_ref(),
                    );
                });
            });
        }
        Update::Error(error) => {
            let modal = egui::Modal::new(egui::Id::new("update-error")).show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.heading(
                    tr!(
                        "Update stopped",
                        "Обновление остановлено",
                        "به‌روزرسانی متوقف شد"
                    )
                    .as_ref(),
                );
                ui.label(crate::i18n::display(error).as_ref());
                ui.button(tr!("Close", "Закрыть", "بستن").as_ref())
                    .clicked()
            });
            if modal.inner || modal.should_close() {
                app.app_update = Update::Idle;
            }
        }
    }
}
