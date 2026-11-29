**[English](README.md)** | [Русский](README.ru.md) | [فارسی](README.fa.md)

# AI Unlocker

A local network routing, DNS/proxy configuration, and environment compatibility utility for Windows, Linux, and macOS supporting Antigravity 2.0, Antigravity IDE, Antigravity CLI, and the Antigravity extension for VS Code. Configuration is applied locally once per machine, and after client updates the local setup is automatically restored.

Video guide: https://youtu.be/aybWT_7wtqA

## Installation

1. Download the `AI_Unlocker_setup-<version>.exe` installer from [Releases](https://github.com/confeden/Antigravity/releases), run it, and open **AI Unlocker** from the Start menu. Install Antigravity from the [official website](https://antigravity.google/download).
2. Run the program **as administrator** (right-click the file). Administrator privileges are required to install the local network service and DNS rules; without them, only the local client configuration is applied.
3. Click **“Enable all”** (Antigravity will close for a couple of seconds).
4. Launch Antigravity, sign in to your account, and send a message in chat. The card at the top of the window will turn green: **“Working. Model replied …”**.

Any switch can be turned off: turning it off reverts that part.

AI Unlocker checks GitHub Releases every time the window opens and every 8 hours thereafter. The **“Update AI Unlocker”** button downloads the installer for your system, verifies it, and restarts AI Unlocker with the same privileges. Settings are preserved and IDEs can stay open. On Windows, **“Autostart AI Unlocker shell”** launches the window at sign-in.

Custom DNS: in Settings you can enter your own DNS server(s) (IPv4, DoH, or DoT). They join the pool alongside the built-in providers, and every response is verified against a reference resolver.

## Languages

AI Unlocker supports **English**, **Русский** (Russian), and **فارسی** (Persian). It automatically detects your system language on first launch, and you can switch languages anytime from the sidebar (`EN` / `RU` / `FA`), the Settings tab, in the terminal UI (`l`), or via `--lang en|ru|fa`.

## With and without VPN

Nothing extra needs to be configured, whether you use a VPN or custom DNS. Traffic for configured hosts goes through the local service on your PC without being intercepted by a system VPN. The route is chosen automatically based on **which route actually received a server response**, not latency; failing routes are temporarily deferred.

## Terminal version (TUI)

For a server over SSH or when the GUI window does not open. The command automatically fetches the latest release:

```bash
curl -fsSL https://raw.githubusercontent.com/confeden/Antigravity/main/tui.sh | sh
```

In PowerShell as administrator:

```powershell
irm https://raw.githubusercontent.com/confeden/Antigravity/main/tui.ps1 | iex
```

Arrow keys: navigate, Space/Enter: toggle, `l`: switch language, `q`: quit.

## Linux

Extract `AG_<version>_linux.tar.gz` (x86-64) and run `bash install.sh`. Open **AI Unlocker** from your applications menu. If Antigravity is installed in root's directory (`/opt`), a `pkexec` password is only requested when writing the patch. See [linux/README.md](linux/README.md).

## macOS

Requires a Mac with Apple Silicon and macOS 13 or newer. Extract `AG_<version>_macos.tar.gz` and open `Установить.command`. The installer adds **AI Unlocker** to `~/Applications`. If macOS blocks the first launch, allow it in **System Settings → Privacy & Security**.

## Troubleshooting

Check the card at the top of the window: it explains what is blocking it (antivirus, firewall, another program) and what to do. If that didn't help, ask in the Telegram group.

## What changes on the system

Everything is targeted and reversible via the switches in the window.

1. **Local client configuration** (`language_server.exe`, `agy.exe`): targeted reversible changes are applied (including isolating the local proxy via a separate `AG_LS_PROXY` variable without touching the system `HTTPS_PROXY`). File sizes do not change, and turning off the switch fully reverts the changes.
2. **Local proxy and service** (`%ProgramData%\AGUnlocker`, port `127.0.0.1:53129`): only `AG_LS_PROXY` points to it. System `HTTPS_PROXY` is untouched, so `git` and browsers continue working as before. TLS is not decrypted and no certificates are installed.
3. **DNS rules (NRPT)** only for `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, and `aicode.googleapis.com` (voice requests). All other DNS, including account sign-in, takes the normal path.
4. **IPv4 priority** over IPv6, only if you do not have global IPv6; removed on rollback.

Gemini CLI is not supported due to server-side authentication restrictions.

The open-source repository does not include the list of built-in exits or the server side of the “Group proxy” route (to prevent overloading third-party servers); without them, the application still compiles and works on the remaining routes.

## VirusTotal

Antiviruses may flag unsigned binaries with complex networking logic. The source code is open; if you do not trust the binary, run it in a virtual machine or build from source.

## License and disclaimer

AI Unlocker is an independent third-party utility; it is not affiliated with or endorsed by Google LLC or other rights holders, and all trademarks belong to their respective owners. The project does not contain or distribute third-party proprietary code, files, or keys. All changes are performed strictly locally on the user's device, at their own initiative, and are completely reversible. The user is solely responsible for complying with applicable laws and third-party Terms of Service (ToS/EULA). Full terms are in [LICENSE](LICENSE).

---

# Made with ❤️

🙋 **Telegram group:** [@nova_txt](https://t.me/nova_txt) — questions, news, support.

❤ **[Donate](https://nova.gratis/donate/)** — if you found AI Unlocker useful.
An optional way to say “thank you”.
