//! Multi-language support (English, Russian, Persian).

pub mod bidi;

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    En,
    Ru,
    Fa,
}

impl Language {
    pub const ALL: [Self; 3] = [Self::En, Self::Ru, Self::Fa];

    #[allow(dead_code)]
    pub fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ru => "ru",
            Self::Fa => "fa",
        }
    }

    pub fn native_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::Ru => "Русский",
            Self::Fa => "فارسی",
        }
    }

    /// Native name for UI display.
    pub fn gui_name(self) -> Cow<'static, str> {
        Cow::Borrowed(self.native_name())
    }

    pub fn from_code(s: &str) -> Option<Self> {
        let lower = s.trim().to_ascii_lowercase();
        if lower == "en" || lower.starts_with("en_") || lower.starts_with("en-") {
            Some(Self::En)
        } else if lower == "ru" || lower.starts_with("ru_") || lower.starts_with("ru-") {
            Some(Self::Ru)
        } else if lower == "fa"
            || lower.starts_with("fa_")
            || lower.starts_with("fa-")
            || lower == "per"
            || lower == "persian"
            || lower == "farsi"
        {
            Some(Self::Fa)
        } else {
            None
        }
    }

    pub fn detect_system() -> Self {
        for var in ["AG_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                if let Some(lang) = Self::from_code(&val) {
                    return lang;
                }
            }
        }
        #[cfg(windows)]
        {
            #[link(name = "kernel32")]
            extern "system" {
                fn GetUserDefaultUILanguage() -> u16;
            }
            let lang_id = unsafe { GetUserDefaultUILanguage() };
            match lang_id & 0x3FF {
                0x19 => return Self::Ru, // LANG_RUSSIAN
                0x29 => return Self::Fa, // LANG_PERSIAN
                _ => return Self::En,
            }
        }
        #[cfg(not(windows))]
        Self::En
    }

    fn as_u8(self) -> u8 {
        match self {
            Self::En => 0,
            Self::Ru => 1,
            Self::Fa => 2,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Ru,
            2 => Self::Fa,
            _ => Self::En,
        }
    }
}

static CURRENT_LANG: AtomicU8 = AtomicU8::new(0);
static GUI_SHAPING: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
thread_local! {
    static TEST_LANG: std::cell::Cell<Option<Language>> = const { std::cell::Cell::new(None) };
}

pub fn current() -> Language {
    #[cfg(test)]
    if let Some(lang) = TEST_LANG.with(|c| c.get()) {
        return lang;
    }
    Language::from_u8(CURRENT_LANG.load(Ordering::Relaxed))
}

pub fn set(lang: Language) {
    #[cfg(test)]
    TEST_LANG.with(|c| c.set(Some(lang)));
    CURRENT_LANG.store(lang.as_u8(), Ordering::Relaxed);
}

pub fn set_gui_shaping(enabled: bool) {
    GUI_SHAPING.store(enabled, Ordering::Relaxed);
}

#[allow(dead_code)]
pub fn gui_shaping() -> bool {
    GUI_SHAPING.load(Ordering::Relaxed)
}

#[allow(dead_code)]
pub fn is_rtl() -> bool {
    current() == Language::Fa
}

/// Returns the display string for `egui` (which handles RTL/shaping natively via harfrust).
pub fn display<'a>(s: &'a str) -> Cow<'a, str> {
    Cow::Borrowed(s)
}

pub fn display_owned(s: String) -> String {
    s
}

pub fn pick_raw(en: &'static str, ru: &'static str, fa: &'static str) -> &'static str {
    match current() {
        Language::En => en,
        Language::Ru => ru,
        Language::Fa => fa,
    }
}

pub fn pick(en: &'static str, ru: &'static str, fa: &'static str) -> Cow<'static, str> {
    Cow::Borrowed(pick_raw(en, ru, fa))
}

#[macro_export]
macro_rules! tr {
    ($en:expr, $ru:expr, $fa:expr $(,)?) => {
        $crate::i18n::pick($en, $ru, $fa)
    };
}

#[macro_export]
macro_rules! tr_raw {
    ($en:expr, $ru:expr, $fa:expr $(,)?) => {
        $crate::i18n::pick_raw($en, $ru, $fa)
    };
}

#[macro_export]
macro_rules! trf {
    ($en:literal, $ru:literal, $fa:literal $(, $arg:expr)* $(,)?) => {{
        let s = match $crate::i18n::current() {
            $crate::i18n::Language::En => format!($en $(, $arg)*),
            $crate::i18n::Language::Ru => format!($ru $(, $arg)*),
            $crate::i18n::Language::Fa => format!($fa $(, $arg)*),
        };
        $crate::i18n::display_owned(s)
    }};
}

#[macro_export]
macro_rules! trf_raw {
    ($en:literal, $ru:literal, $fa:literal $(, $arg:expr)* $(,)?) => {{
        match $crate::i18n::current() {
            $crate::i18n::Language::En => format!($en $(, $arg)*),
            $crate::i18n::Language::Ru => format!($ru $(, $arg)*),
            $crate::i18n::Language::Fa => format!($fa $(, $arg)*),
        }
    }};
}
