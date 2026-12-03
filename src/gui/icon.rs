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

const PRODUCT_SIZE: usize = 48;

pub(super) fn product_image(group: crate::paid::PaidGroup) -> egui::ColorImage {
    use crate::paid::PaidGroup;
    let pixels: &[u8; PRODUCT_SIZE * PRODUCT_SIZE * 4] = match group {
        PaidGroup::Antigravity => include_bytes!("../../assets/antigravity_48.rgba"),
        PaidGroup::Claude => include_bytes!("../../assets/claude_48.rgba"),
        PaidGroup::Codex => include_bytes!("../../assets/chatgpt_48.rgba"),
        PaidGroup::Gemini => include_bytes!("../../assets/gemini_48.rgba"),
    };
    egui::ColorImage::from_rgba_unmultiplied([PRODUCT_SIZE, PRODUCT_SIZE], pixels)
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

/// The window icon, or `None` if the baked asset is not the size it claims.
///
/// Checked rather than trusted: a mismatched blob would have egui read past the
/// end of it, and `panic = "abort"` turns that into a window that never opens.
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

    #[test]
    fn the_product_icons_are_visible() {
        use crate::paid::PaidGroup;
        for group in [
            PaidGroup::Antigravity,
            PaidGroup::Claude,
            PaidGroup::Codex,
            PaidGroup::Gemini,
        ] {
            let image = product_image(group);
            assert!(image.pixels.iter().any(|pixel| pixel.a() != 0), "{group:?}");
        }
    }
}
