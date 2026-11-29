//! Persian/Arabic contextual shaping and visual RTL reordering for `egui`.
//!
//! `egui`'s `epaint` text galley lays out glyphs strictly left-to-right using
//! each codepoint's isolated glyph. Without contextual shaping and RTL run
//! reordering, Persian text renders disconnected and backwards.
//!
//! This module is used ONLY for `egui` display strings when the active language
//! is Persian. Terminal (TUI), logs, and reports keep logical UTF-8.

/// Contextual forms: (isolated, final, initial, medial).
/// `initial` and `medial` are `0` for non-left-joining letters (like `ا`, `د`, `ر`, `و`, `ژ`).
const fn forms(iso: u16, fin: u16, ini: u16, med: u16) -> [u16; 4] {
    [iso, fin, ini, med]
}

fn letter_forms(ch: char) -> Option<[u16; 4]> {
    let f = match ch {
        '\u{0621}' => forms(0xFE80, 0, 0, 0),           // ء HAMZA
        '\u{0622}' => forms(0xFE81, 0xFE82, 0, 0),      // آ ALEF WITH MADDA
        '\u{0623}' => forms(0xFE83, 0xFE84, 0, 0),      // أ ALEF WITH HAMZA ABOVE
        '\u{0624}' => forms(0xFE85, 0xFE86, 0, 0),      // ؤ WAW WITH HAMZA
        '\u{0625}' => forms(0xFE87, 0xFE88, 0, 0),      // إ ALEF WITH HAMZA BELOW
        '\u{0626}' => forms(0xFE89, 0xFE8A, 0xFE8B, 0xFE8C), // ئ YEH WITH HAMZA
        '\u{0627}' => forms(0xFE8D, 0xFE8E, 0, 0),      // ا ALEF
        '\u{0628}' => forms(0xFE8F, 0xFE90, 0xFE91, 0xFE92), // ب BEH
        '\u{0629}' => forms(0xFE93, 0xFE94, 0, 0),      // ة TEH MARBUTA
        '\u{062A}' => forms(0xFE95, 0xFE96, 0xFE97, 0xFE98), // ت TEH
        '\u{062B}' => forms(0xFE99, 0xFE9A, 0xFE9B, 0xFE9C), // ث THEH
        '\u{062C}' => forms(0xFE9D, 0xFE9E, 0xFE9F, 0xFEA0), // ج JEEM
        '\u{062D}' => forms(0xFEA1, 0xFEA2, 0xFEA3, 0xFEA4), // ح HAH
        '\u{062E}' => forms(0xFEA5, 0xFEA6, 0xFEA7, 0xFEA8), // خ KHAH
        '\u{062F}' => forms(0xFEA9, 0xFEAA, 0, 0),      // د DAL
        '\u{0630}' => forms(0xFEAB, 0xFEAC, 0, 0),      // ذ THAL
        '\u{0631}' => forms(0xFEAD, 0xFEAE, 0, 0),      // ر REH
        '\u{0632}' => forms(0xFEAF, 0xFEB0, 0, 0),      // ز ZAIN
        '\u{0633}' => forms(0xFEB1, 0xFEB2, 0xFEB3, 0xFEB4), // س SEEN
        '\u{0634}' => forms(0xFEB5, 0xFEB6, 0xFEB7, 0xFEB8), // ش SHEEN
        '\u{0635}' => forms(0xFEB9, 0xFEBA, 0xFEBB, 0xFEBC), // ص SAD
        '\u{0636}' => forms(0xFEBD, 0xFEBE, 0xFEBF, 0xFEC0), // ض DAD
        '\u{0637}' => forms(0xFEC1, 0xFEC2, 0xFEC3, 0xFEC4), // ط TAH
        '\u{0638}' => forms(0xFEC5, 0xFEC6, 0xFEC7, 0xFEC8), // ظ ZAH
        '\u{0639}' => forms(0xFEC9, 0xFECA, 0xFECB, 0xFECC), // ع AIN
        '\u{063A}' => forms(0xFECD, 0xFECE, 0xFECF, 0xFED0), // غ GHAIN
        '\u{0641}' => forms(0xFED1, 0xFED2, 0xFED3, 0xFED4), // ف FEH
        '\u{0642}' => forms(0xFED5, 0xFED6, 0xFED7, 0xFED8), // ق QAF
        '\u{0643}' => forms(0xFED9, 0xFEDA, 0xFEDB, 0xFEDC), // ك ARABIC KAF
        '\u{0644}' => forms(0xFEDD, 0xFEDE, 0xFEDF, 0xFEE0), // ل LAM
        '\u{0645}' => forms(0xFEE1, 0xFEE2, 0xFEE3, 0xFEE4), // م MEEM
        '\u{0646}' => forms(0xFEE5, 0xFEE6, 0xFEE7, 0xFEE8), // ن NOON
        '\u{0647}' => forms(0xFEE9, 0xFEEA, 0xFEEB, 0xFEEC), // ه HEH
        '\u{0648}' => forms(0xFEED, 0xFEEE, 0, 0),      // و WAW
        '\u{0649}' => forms(0xFEEF, 0xFEF0, 0, 0),      // ى ALEF MAKSURA
        '\u{064A}' => forms(0xFEF1, 0xFEF2, 0xFEF3, 0xFEF4), // ي ARABIC YEH
        // Persian-specific letters
        '\u{067E}' => forms(0xFB56, 0xFB57, 0xFB58, 0xFB59), // پ PEH
        '\u{0686}' => forms(0xFB7A, 0xFB7B, 0xFB7C, 0xFB7D), // چ TCHEH
        '\u{0698}' => forms(0xFB8A, 0xFB8B, 0, 0),      // ژ JEH
        '\u{06A9}' => forms(0xFB8E, 0xFB8F, 0xFB90, 0xFB91), // ک KEHEH
        '\u{06AF}' => forms(0xFB92, 0xFB93, 0xFB94, 0xFB95), // گ GAF
        '\u{06CC}' => forms(0xFBFC, 0xFBFD, 0xFBFE, 0xFBFF), // ی FARSI YEH
        _ => return None,
    };
    Some(f)
}

fn is_transparent(ch: char) -> bool {
    matches!(
        ch,
        '\u{0610}'..='\u{061A}'
            | '\u{064B}'..='\u{065F}'
            | '\u{0670}'
            | '\u{06D6}'..='\u{06DC}'
            | '\u{06DF}'..='\u{06E4}'
            | '\u{06E7}'..='\u{06E8}'
            | '\u{06EA}'..='\u{06ED}'
    )
}

fn connects_left(ch: char) -> bool {
    letter_forms(ch).is_some_and(|f| f[2] != 0)
}

fn connects_right(ch: char) -> bool {
    letter_forms(ch).is_some_and(|f| f[1] != 0)
}

fn lam_alef_ligature(alef: char, prev_connects_left: bool) -> Option<char> {
    let base = match alef {
        '\u{0622}' => 0xFEF5u32, // لآ
        '\u{0623}' => 0xFEF7u32, // لأ
        '\u{0625}' => 0xFEF9u32, // لإ
        '\u{0627}' => 0xFEFBu32, // لا
        _ => return None,
    };
    let code = if prev_connects_left { base + 1 } else { base };
    char::from_u32(code)
}

pub fn contains_rtl(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\u{0600}'..='\u{06FF}' | '\u{FB50}'..='\u{FDFF}' | '\u{FE70}'..='\u{FEFF}'
        )
    })
}

/// Shapes Arabic/Persian characters into their contextual presentation forms.
/// ZWNJ (`\u{200C}`) breaks joining and is omitted from the output.
fn shape_arabic(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];

        // Strip ZWNJ and tatweel? Keep tatweel if used, strip ZWNJ so egui doesn't draw a box.
        if ch == '\u{200C}' || ch == '\u{200D}' {
            i += 1;
            continue;
        }

        if let Some(forms) = letter_forms(ch) {
            // Find previous non-transparent character.
            let mut prev_idx = i;
            let mut prev_char = None;
            while prev_idx > 0 {
                prev_idx -= 1;
                let pc = chars[prev_idx];
                if !is_transparent(pc) {
                    prev_char = Some(pc);
                    break;
                }
            }
            let prev_connects = prev_char.is_some_and(connects_left);

            // Check Lam-Alef ligature.
            if ch == '\u{0644}' {
                let mut next_idx = i + 1;
                while next_idx < chars.len() && is_transparent(chars[next_idx]) {
                    next_idx += 1;
                }
                if next_idx < chars.len() {
                    if let Some(lig) = lam_alef_ligature(chars[next_idx], prev_connects) {
                        out.push(lig);
                        i = next_idx + 1;
                        continue;
                    }
                }
            }

            // Find next non-transparent character.
            let mut next_idx = i + 1;
            let mut next_char = None;
            while next_idx < chars.len() {
                let nc = chars[next_idx];
                if !is_transparent(nc) {
                    next_char = Some(nc);
                    break;
                }
                next_idx += 1;
            }
            let next_connects = next_char.is_some_and(connects_right);

            let form_idx = match (prev_connects && forms[1] != 0, next_connects && forms[2] != 0) {
                (false, false) => 0, // isolated
                (true, false) => 1,  // final
                (false, true) => 2,  // initial
                (true, true) => 3,   // medial
            };
            let code = if forms[form_idx] != 0 {
                forms[form_idx]
            } else {
                forms[0]
            };
            if let Some(shaped) = char::from_u32(code as u32) {
                out.push(shaped);
            } else {
                out.push(ch);
            }
        } else {
            out.push(ch);
        }
        i += 1;
    }

    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Rtl,
    Ltr,
    Neutral,
}

fn char_dir(c: char) -> Dir {
    if matches!(
        c,
        '\u{0600}'..='\u{06FF}'
            | '\u{0750}'..='\u{077F}'
            | '\u{FB50}'..='\u{FDFF}'
            | '\u{FE70}'..='\u{FEFF}'
    ) {
        // Eastern Arabic / Persian digits are weak LTR in practice, but ASCII digits are definitely LTR.
        if matches!(c, '\u{0660}'..='\u{0669}' | '\u{06F0}'..='\u{06F9}') {
            Dir::Ltr
        } else {
            Dir::Rtl
        }
    } else if c.is_ascii_alphanumeric()
        || matches!(c, '\u{0400}'..='\u{04FF}')
        || c.is_alphabetic()
    {
        Dir::Ltr
    } else {
        Dir::Neutral
    }
}

fn mirror_bracket(c: char) -> char {
    match c {
        '(' => ')',
        ')' => '(',
        '[' => ']',
        ']' => '[',
        '{' => '}',
        '}' => '{',
        '«' => '»',
        '»' => '«',
        '<' => '>',
        '>' => '<',
        _ => c,
    }
}

/// Reorders a single shaped line from logical order into visual LTR order
/// assuming an RTL base direction.
fn reorder_rtl_line(shaped: &str) -> String {
    let chars: Vec<char> = shaped.chars().collect();
    if chars.is_empty() {
        return String::new();
    }

    // Resolve neutrals: a neutral between two LTRs becomes LTR; otherwise RTL.
    let mut dirs: Vec<Dir> = chars.iter().map(|&c| char_dir(c)).collect();
    for i in 0..dirs.len() {
        if dirs[i] != Dir::Neutral {
            continue;
        }
        let prev = dirs[..i].iter().rev().copied().find(|&d| d != Dir::Neutral);
        let next = dirs[i + 1..].iter().copied().find(|&d| d != Dir::Neutral);
        dirs[i] = match (prev, next) {
            (Some(Dir::Ltr), Some(Dir::Ltr)) => {
                // Keep spaces/punctuation between LTR tokens as LTR (e.g., "127.0.0.1:53129", "AI Unlocker", "v2.36.0")
                Dir::Ltr
            }
            _ => Dir::Rtl,
        };
    }

    // Group into contiguous runs of the same resolved direction.
    let mut runs: Vec<(Dir, Vec<char>)> = Vec::new();
    for (c, d) in chars.into_iter().zip(dirs.into_iter()) {
        if let Some((last_d, buf)) = runs.last_mut() {
            if *last_d == d {
                buf.push(c);
                continue;
            }
        }
        runs.push((d, vec![c]));
    }

    // Reverse run order (RTL base), and reverse characters inside RTL runs.
    let mut out = String::with_capacity(shaped.len());
    for (d, buf) in runs.into_iter().rev() {
        if d == Dir::Rtl {
            for c in buf.into_iter().rev() {
                out.push(mirror_bracket(c));
            }
        } else {
            for c in buf {
                out.push(c);
            }
        }
    }
    out
}

/// Shapes and visually reorders Persian/Arabic text for `egui`.
/// Non-RTL strings are returned unchanged.
pub fn shape_for_egui(input: &str) -> String {
    if !contains_rtl(input) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    for (idx, line) in input.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if contains_rtl(line) {
            let shaped = shape_arabic(line);
            out.push_str(&reorder_rtl_line(&shaped));
        } else {
            out.push_str(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_and_russian_unchanged() {
        assert_eq!(shape_for_egui("AI Unlocker 2.36"), "AI Unlocker 2.36");
        assert_eq!(shape_for_egui("Настройки"), "Настройки");
    }

    #[test]
    fn persian_shaping_and_zwnj() {
        let shaped = shape_arabic("می‌شود");
        assert!(!shaped.contains('\u{200C}'));
        // م (initial) + ی (final, because ZWNJ breaks joining) + ش (initial) + و (final) + د (isolated)
        assert_eq!(shaped.chars().count(), 5);
    }

    #[test]
    fn mixed_rtl_ltr_keeps_ltr_tokens_readable() {
        let out = shape_for_egui("خطای 400");
        assert!(out.contains("400"));
        assert!(!out.contains("004"));
    }
}
