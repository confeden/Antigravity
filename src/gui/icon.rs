//! The window icon.
//!
//! `icon.ico` is already compiled into the exe as a Windows resource by
//! `build.rs`/winres — that is what File Explorer and the taskbar shortcut show.
//! The *window's* icon is a separate thing: winit sets it on the window class,
//! and with nothing supplied the title bar and Alt-Tab get a blank.
//!
//! The ICO's six layers are all PNG-compressed, and decoding PNG means an
//! inflate implementation — a dependency, for one 64×64 image. So the 64×64
//! layer is unpacked to raw RGBA once, at development time, and included as
//! bytes. `assets/icon_64.rgba` is 64·64·4 and is regenerated from `icon.ico`
//! whenever the icon changes; nothing decodes anything at runtime.

use eframe::egui;

const ICON_W: u32 = 64;
const ICON_H: u32 = 64;
const ICON_RGBA: &[u8] = include_bytes!("../../assets/icon_64.rgba");
const ICON_DARK_RGBA: &[u8] = include_bytes!("../../assets/icon_64_dark.rgba");

/// macOS Dock icon: eframe replaces `NSApp.applicationIconImage` with whatever
/// runtime icon it is given, so the bundle's `.icns` alone is not enough. This
/// layer comes from `assets/icon_macos.png` (856 pt content on 1024 pt) and is
/// deliberately not the 64 px full-bleed window icon, which the Dock renders
/// oversized next to system icons.
#[cfg(target_os = "macos")]
const MACOS_ICON_SIZE: u32 = 256;
#[cfg(target_os = "macos")]
const MACOS_ICON_RGBA: &[u8] = include_bytes!("../../assets/icon_macos_256.rgba");

const PRODUCT_SIZE: usize = 48;

pub(super) fn product_image(group: crate::paid::PaidGroup) -> egui::ColorImage {
    use crate::paid::PaidGroup;
    let pixels: &[u8; PRODUCT_SIZE * PRODUCT_SIZE * 4] = match group {
        PaidGroup::Antigravity => include_bytes!("../../assets/antigravity_48.rgba"),
        PaidGroup::Claude => include_bytes!("../../assets/claude_48.rgba"),
        PaidGroup::Codex => include_bytes!("../../assets/chatgpt_48.rgba"),
        PaidGroup::Gemini => include_bytes!("../../assets/gemini_48.rgba"),
        PaidGroup::Browsers => return globe(),
    };
    egui::ColorImage::from_rgba_unmultiplied([PRODUCT_SIZE, PRODUCT_SIZE], pixels)
}

// A neutral globe for the whole group, cached just like the product textures.
fn globe() -> egui::ColorImage {
    let mut pixels = Vec::with_capacity(PRODUCT_SIZE * PRODUCT_SIZE * 4);
    let radius = PRODUCT_SIZE as f32 * 0.46;
    for i in 0..PRODUCT_SIZE * PRODUCT_SIZE {
        let x = (i % PRODUCT_SIZE) as f32 + 0.5 - PRODUCT_SIZE as f32 / 2.0;
        let y = (i / PRODUCT_SIZE) as f32 + 0.5 - PRODUCT_SIZE as f32 / 2.0;
        let edge = radius - x.hypot(y);
        let meridian = ((x * 2.1).hypot(y) - radius).abs() * 0.55;
        let parallel = (y.abs() - 7.0).abs();
        let grid = (2.0 - meridian.min(parallel)).clamp(0.0, 1.0);
        pixels.extend([
            (35.0 + 220.0 * grid) as u8,
            (135.0 + 120.0 * grid) as u8,
            (218.0 + 37.0 * grid) as u8,
            (255.0 * (edge + 0.5).clamp(0.0, 1.0)) as u8,
        ]);
    }
    egui::ColorImage::from_rgba_unmultiplied([PRODUCT_SIZE; 2], &pixels)
}

pub fn window_icon_for_theme(dark: bool) -> Option<egui::IconData> {
    let bytes = if dark { ICON_DARK_RGBA } else { ICON_RGBA };
    if bytes.len() != (ICON_W * ICON_H * 4) as usize {
        return None;
    }
    Some(egui::IconData {
        rgba: bytes.to_vec(),
        width: ICON_W,
        height: ICON_H,
    })
}

/// The macOS Dock icon, or `None` if the baked asset is the size it claims not
/// to be.
#[cfg(target_os = "macos")]
pub fn macos_icon() -> Option<egui::IconData> {
    if MACOS_ICON_RGBA.len() != (MACOS_ICON_SIZE * MACOS_ICON_SIZE * 4) as usize {
        return None;
    }
    Some(egui::IconData {
        rgba: MACOS_ICON_RGBA.to_vec(),
        width: MACOS_ICON_SIZE,
        height: MACOS_ICON_SIZE,
    })
}

/// The window icon, or `None` if the baked asset is not the size it claims.
///
/// Checked rather than trusted: a mismatched blob would have egui read past the
/// end of it, and `panic = "abort"` turns that into a window that never opens.
#[cfg(not(target_os = "macos"))]
pub fn window_icon() -> Option<egui::IconData> {
    window_icon_for_theme(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_baked_icon_is_the_size_it_claims() {
        // Guards the regeneration step: an asset re-exported at another size
        // would otherwise fail silently, as a window with no icon.
        for dark in [false, true] {
            let icon = window_icon_for_theme(dark)
                .expect("the icon asset must match ICON_W x ICON_H");
            assert_eq!(icon.width, ICON_W);
            assert_eq!(icon.height, ICON_H);
            assert_eq!(icon.rgba.len(), (ICON_W * ICON_H * 4) as usize);
            // A fully transparent blob would draw as nothing at all.
            assert!(
                icon.rgba.chunks_exact(4).any(|px| px[3] != 0),
                "the icon is entirely transparent (dark={dark})"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_macos_icon_is_the_size_it_claims() {
        let icon = macos_icon().expect("icon_macos_256.rgba must be 256x256 RGBA");
        assert_eq!(icon.width, MACOS_ICON_SIZE);
        assert_eq!(icon.height, MACOS_ICON_SIZE);
        assert_eq!(icon.rgba.len(), (MACOS_ICON_SIZE * MACOS_ICON_SIZE * 4) as usize);
        assert!(icon.rgba.chunks_exact(4).any(|px| px[3] != 0));
    }

    #[test]
    fn the_product_icons_are_visible() {
        use crate::paid::PaidGroup;
        for group in [
            PaidGroup::Antigravity,
            PaidGroup::Claude,
            PaidGroup::Codex,
            PaidGroup::Gemini,
            PaidGroup::Browsers,
        ] {
            let image = product_image(group);
            assert_eq!(image.size, [PRODUCT_SIZE; 2]);
            assert!(image.pixels.iter().any(|pixel| pixel.a() != 0), "{group:?}");
        }
    }
}
