# AGENTS.md

Guidance for AI coding agents working on **AI Unlocker** (`ag_unlocker`).

## Project Overview

AI Unlocker is a Rust application (Windows, Linux, macOS) that provides local network routing, DNS/proxy configuration, and client patching for Antigravity 2.0, Antigravity IDE, Antigravity CLI, and the VS Code Antigravity extension.

- **Binary crate**: `ag_unlocker` (`Cargo.toml`, `src/main.rs`)
- **GUI**: Immediate-mode Rust GUI using `eframe` / `egui` (`src/gui/`)
- **TUI**: Terminal UI using `ratatui` + `crossterm` (`src/tui/mod.rs`), launched with `--tui`, over SSH/no-display on Unix, or as a fallback if GUI rendering fails
- **Worker & System Ops**: `src/ops.rs` owns `settings.json` persistence and executes system changes asynchronously on a worker thread, sending `ops::Event` snapshots to GUI/TUI
- **Background Services**: `src/dns_forwarder.rs`, `src/proxy.rs`, `src/watchdog.rs`, `src/background.rs`

## Build & Test Commands

```bash
# Type-check / compile
cargo check

# Run unit tests
cargo test

# Release build (Windows / current host)
cargo build --release
```

Note: `build.rs` emits warnings about `private routes: relay=false exits=false group=false` in open-source builds; this is expected because private exit lists are not checked into the public repository.

## Internationalization (i18n) & RTL

The application supports **English (`en`)**, **Russian (`ru`)**, and **Persian (`fa`)**.

- **Core module**: `src/i18n/mod.rs`
  - `Language` enum (`En`, `Ru`, `Fa`) persisted in `settings.json` (`src/settings.rs`), defaulting to `Language::detect_system()`.
  - CLI override: `--lang en|ru|fa` or `AG_LANG` env var.
  - Worker command: `Cmd::SetLanguage(Language)` updates both runtime `i18n::set(lang)` and `settings.json`.
- **Translation macros** (imported crate-wide via `#[macro_use] mod i18n;` at the top of `src/main.rs`):
  - `tr!(en, ru, fa)` -> `Cow<'static, str>` (automatically applies Persian shaping/RTL when `gui_shaping` is enabled).
  - `trf!(en, ru, fa, args...)` -> `String` (formatted + shaped for GUI when needed).
  - `tr_raw!(en, ru, fa)` / `trf_raw!(en, ru, fa, args...)` -> unshaped logical UTF-8 `&'static str` / `String` (use in `ops.rs`, `status.rs`, `report.rs`, `tui/mod.rs`, logs, and non-GUI errors).
- **Persian (RTL) in `egui`** (`src/i18n/bidi.rs`):
  - `egui`'s `epaint` lays out glyphs strictly LTR and does not perform Arabic/Persian contextual shaping.
  - `gui::App::new` enables `i18n::set_gui_shaping(true)`.
  - `i18n::display(&str)` and `tr!`/`trf!` shape Persian letters into Unicode Presentation Forms-A/B, handle `ZWNJ` (`\u{200C}`), and visually reorder mixed RTL/LTR runs for `egui` while keeping TUI, logs, and saved report files in logical UTF-8.
  - When rendering dynamic strings from `ops.rs` or `status.rs` in `src/gui/*.rs`, wrap them with `crate::i18n::display(&s).as_ref()`.
- **Fonts** (`src/gui/theme.rs`):
  - Windows loads `seguisb.ttf` / `segoeui.ttf` (supports Latin, Cyrillic, and Arabic/Persian).
  - macOS/Linux append system Arabic/Persian fallback fonts (`Tahoma.ttf`, `Arial.ttf`, `NotoSansArabic-Regular.ttf`, `DejaVuSans.ttf`).

## Conventions

- **Settings ownership**: Only the `ops` worker thread (`src/ops.rs`) should mutate and save `Settings` (`settings.json`) after startup, to avoid race conditions between UI and worker.
- **No `unwrap()` in runtime paths** where user-facing errors can occur; propagate `Result<_, String>` or log via `ctx.log(Level::*, ...)`.
- **Keep `installer.iss` valid**: Do not reference non-standard Inno Setup `.isl` language files that may not exist in standard Inno Setup installations.
- **Documentation**: Root `README.md` (English), `README.ru.md` (Russian), and `README.fa.md` (Persian) — and similarly in `linux/` — should stay in sync with language switcher links at the top.
