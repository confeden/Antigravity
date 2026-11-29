**[English](README.md)** | [Русский](README.ru.md) | [فارسی](README.fa.md)

# AI Unlocker — Linux (beta port)

Unlocks Antigravity 2.0 / IDE / CLI on Linux. Does two things:

1. **Client binary and JS patch** — removes the eligibility check.
2. **Proxy route (error 400 “User location is not supported” bypass)** — starts a local proxy and routes Google server requests through an exit in an allowed region, lifting the server-side region block. Your own VPN/proxy is **not required** — the built-in exit is used.

Everything runs **as a regular user, without root** (`sudo` is not requested).

## Quick start

1. Extract the archive and run **`bash install.sh`** as your regular user.
2. Open **AI Unlocker** from your applications menu. The installed copy receives updates via the **“Update AI Unlocker”** button.
3. Click **“Enable all”**.
4. **Close Antigravity completely and reopen it** — the language server will pick up the proxy and error 400 will go away.

Without a graphical session (a server over SSH), the unlocker automatically opens in terminal mode (TUI). Or without an archive, in one command:

    curl -fsSL https://raw.githubusercontent.com/confeden/Antigravity/main/tui.sh | sh

## How to disable

Turn off the same switches — “Unlock account sign-in” restores the files as they were, and “Bypass error 400” removes the local proxy and `AG_LS_PROXY`. Manually: delete `~/.config/environment.d/ag-unlocker.conf` and run `systemctl --user disable --now ag-unlocker-proxy`.

## If an installation was not found automatically

Click the pencil icon **✏** on the row of the desired installation to specify the path manually. Typical locations: `/opt/antigravity`, `~/.local/share/antigravity`, `~/.local/bin` (CLI). Snap versions cannot be patched (read-only); use a non-snap installation.

## What is not on Linux yet

The DNS layer (NRPT rules and local relay on `:53`) is Windows-only. On Linux, the client patch and proxy route via the built-in exit work; the DNS-part switches in the window do not install anything.

## Files

| File | Description |
|---|---|
| `ag_unlocker` | patcher + proxy + GUI window and terminal mode (ELF x86-64, glibc 2.17+) |
| `launch.sh` | wrapper: checks execute permissions; without a graphical session, launches terminal mode |
| `install.sh` | installs the program and adds it to the applications menu |
