# Aptrack

**See what your apps are doing on your Mac.**

Your Mac runs more software than ever that acts on its own. AI assistants read
your screen, files and clipboard. AI coding agents run shell commands for you.
"Free" apps fingerprint your hardware so they can follow you across reinstalls.
Anti-cheat and proctoring tools scan your processes and ports. And supply-chain
attacks hide malicious code inside apps and packages you already trust.

Almost none of this shows up anywhere you can see it. macOS asks you before an
app uses the camera, but it doesn't tell you when an app reads your serial
number, checks whether FileVault is on, counts the keyboards you have plugged
in, lists every process you're running, scans ports on your local network, or
quietly adds itself to your startup items.

**Aptrack shows you.** It watches every desktop app on your Mac and lists, per
app and in plain English, what it checked, read, requested and sent:

- **Hardware identity:** serial number, hardware UUID, MAC address, disk IDs
- **Security posture:** FileVault, SIP, Gatekeeper, firewall and MDM checks
- **Permissions:** camera, microphone, screen recording, accessibility, input monitoring, contacts, photos, Full Disk Access
- **Sensors:** camera, mic and location turning on and off
- **Peripherals:** keyboards, mice, USB and Bluetooth devices being opened or counted
- **Snooping:** listing your processes and windows, reading the clipboard, reaching into Keychain, browser cookies, `~/.ssh` and Messages
- **Persistence and injection:** startup items, launch agents, attaching to or injecting into other apps
- **Network:** where each app connects, how much it uploads, contact with devices on your network, and port scans
- **Before encryption** (deep mode): the data an app is about to send, flagged when it contains your hardware identifiers

Aptrack learns what each app normally does. When an app starts doing something
new, it flags it and sends you a notification. It keeps 1, 3, 7 or 14 days of
searchable history per app, which you can export as JSON or CSV.

Everything stays on your Mac. Aptrack has no account, no cloud service and no
telemetry, and it is open source, so you can check exactly what it does.

![Aptrack showing per-app permission checks, network activity and a live feed](docs/screenshot.png)

## Quick start (dev mode, nothing installed)

```zsh
git clone <this repo> Aptrack && cd Aptrack
npm run dev
```

`npm run dev` does everything:

1. On first run, installs dependencies and downloads Electron.
2. Asks for your Mac password once. The monitoring helper needs root.
3. Starts the helper (logs appear in the terminal with a `[helper]` prefix) and opens the Aptrack window.
4. Quitting Aptrack (⌘Q, or **Quit** in the ◉ menu-bar item) or pressing Ctrl+C stops the helper.

### One-time permission

Process and file monitoring need **Full Disk Access**. In dev mode, macOS checks
the app that started the helper, which is **your terminal**:

> System Settings → Privacy & Security → Full Disk Access → **+** → add the
> terminal app you run `npm run dev` in (Terminal, iTerm, Orca…), then run
> `npm run dev` again.

Without it, network, traffic, permission and camera/mic monitoring still work,
but command, file and device monitoring stay empty. In dev mode the in-app
banner names the dev `Electron.app`; that only matters if you start the helper
from the app's **Start for this session** button.

## What it detects

| Category | Examples | Source |
|---|---|---|
| Hardware identity | `ioreg` platform query (serial, UUID), `system_profiler`, `sysctl`, MAC address, disk IDs | Endpoint Security (exec) |
| Security checks | FileVault (`fdesetup`), SIP (`csrutil`), Gatekeeper (`spctl`), firewall, MDM profiles | Endpoint Security (exec) |
| Permissions | Camera, mic, screen recording, accessibility, input monitoring, contacts, photos, Full Disk Access… (checks, requests, changes) | TCC log + ES `tcc_modify` |
| Camera / mic / location | Turned on / off, per app | Control Center sensor indicators |
| Peripherals | Opening keyboards/mice (HID), USB, Bluetooth | ES `iokit_open`, exec (`hidutil`, `ioreg -p IOUSB`) |
| Process snooping | Listing your processes, AppleScript control, clipboard reads | ES exec / `proc_check` |
| Sensitive files | Keychain, browser cookies and passwords, Messages, Mail, `~/.ssh`, `~/.aws`, shell history, TCC.db | ES open/write |
| Persistence | LaunchAgents/Daemons, login items, crontab, shell rc files, kernel extensions | ES create/write, `btm_launch_item_add` |
| Code injection | Taking another app's task port, ptrace, remote threads | ES `get_task`, `trace`, `remote_thread_create` |
| Network | Destinations per app, devices on your LAN, local services | tcpdump on `pktap` (per process) |
| Port scanning | 15+ ports on one host in 15 s, or sweeping 15+ LAN hosts | tcpdump on `pktap` |
| Data volume | Bytes in/out per app, large uploads | `nettop` |
| Data storage | Where an app writes (Application Support, Caches) | ES write |
| **Deep mode** (optional) | Silent hardware reads through the IOKit API, counting keyboards/mice, `sysctl`, Keychain queries, listing other apps' windows, and **outgoing data before TLS encryption**, flagged when it contains your serial, UUID, MAC or computer name (raw or hashed) | Frida, per app, on request |

**Unusual behaviour.** For the first *learning days* (default 3), Aptrack learns
what each app normally does. After that, anything an app has never done before
is tagged **NEW** and triggers a notification.

**Notifications.** High and critical events always notify. New behaviour of
medium severity or above also notifies. Both thresholds are in Settings.

## Using the app

- **Left:** apps with activity in the chosen window (1d / 3d / 7d / 14d). The dot
  shows the most severe event, the icons show which categories the app touched, and
  `learning` means the app is still in its learning period. Use **Show only flagged**
  to hide quiet apps.
- **Right:** the selected app's timeline grouped by day. Filter by category or
  severity, and click an event for details. `×N` means the same behaviour repeated N times.
- **Per-app actions:** retention (or the global default), Export JSON/CSV to
  `~/Downloads`, Ignore app, Clear history, Deep mode.
- **Live feed** (bottom left): every new event as it happens.
- **Settings** (gear icon): global retention, learning days, notification
  thresholds, large-upload threshold, hiding Apple apps, Frida's Python path.

Closing the window keeps Aptrack in the menu bar (◉).

## Deep mode

Select an app, turn on **Deep mode**, and Aptrack injects Frida hooks into the
app's running processes.

```zsh
pip3 install frida      # once
```

- If Python with Frida isn't at `/opt/homebrew/bin/python3`, `/usr/local/bin/python3`
  or `/usr/bin/python3`, set its path in Settings.
- Apps signed with the hardened runtime (most notarized apps) and Apple apps
  refuse injection unless SIP is disabled. Aptrack tells you when attaching fails.
- Injection changes the target process. Use it to investigate an app, not all the time.

## Optional: run as a background service

Dev mode only records while `npm run dev` is running. To record around the clock,
including after a reboot, install the helper as a LaunchDaemon:

```zsh
npm run helper:install                         # or the in-app button
npm run helper:uninstall                       # remove it (history is kept)
sudo bash scripts/uninstall-helper.sh --purge  # also delete history and logs
```

The installer copies the runtime and helper code into the root-owned folder
`/Library/Application Support/Aptrack/`, so nothing in your user-writable project
folder runs as root. Afterwards, add
`/Library/Application Support/Aptrack/runtime/Electron.app` to Full Disk Access
(⌘⇧G in the file picker), then run
`sudo launchctl kickstart -k system/dev.aptrack.helper`.

## Commands

| Command | What it does |
|---|---|
| `npm run dev` | Helper and UI together, in dev mode |
| `npm start` | UI only (connects to a helper that is already running) |
| `npm run helper:session` | Helper only, in the foreground (Ctrl+C to stop) |
| `npm run helper:install` / `helper:uninstall` | Background service |
| `npm run check` | Offline logic self-check (no root, starts nothing) |
| `npm run dist` | Build `Aptrack.app` with electron-builder |

## Where data lives

| Path | Contents |
|---|---|
| `/Library/Application Support/Aptrack/data/events/YYYY-MM-DD.jsonl` | Events (root-only, mode 0600) |
| `/Library/Application Support/Aptrack/data/traffic/` | Bytes per app per minute |
| `/Library/Application Support/Aptrack/data/baseline.json` | What each app normally does |
| `/Library/Application Support/Aptrack/data/settings.json` | Settings |
| `/Library/Logs/Aptrack/helper.log` | Helper log (background service) |

Pruning runs hourly using the global or per-app retention. To wipe everything:
`sudo rm -rf "/Library/Application Support/Aptrack"`.

## Architecture

```
Electron UI (src/renderer) ──IPC──> Electron main (src/main) ──Unix socket (yours, 0600)──┐
                                                                                         ▼
                                                                 Root helper (src/helper)
     eslogger · log stream (TCC, sensors) · tcpdump pktap · nettop · Frida (deep mode)
                          └──> rules.js ──> store.js (JSONL files, retention, baseline)
```

| Path | Role |
|---|---|
| `src/helper/index.js` | Helper entry: starts collectors, storage and the socket server |
| `src/helper/collectors/` | `es.js` (Endpoint Security), `logstream.js` (TCC and sensors), `net.js`, `traffic.js`, `deep.js` |
| `src/helper/apps.js` | Maps every process to its app. A command like `ioreg` that Zoom spawns counts as Zoom |
| `src/helper/rules.js` | All detection rules. Add your own here |
| `src/helper/store.js` | Storage, repeat merging, retention, learning baseline |
| `src/main/` | Electron main: window, menu bar, notifications, export, helper client |
| `src/preload/preload.js` | Exposes `window.tracker` to the UI |
| `src/renderer/` | The UI (plain HTML/CSS/JS). `mock-api.js` lets you open it in a browser with fake data |
| `docs/API.md` | Contract between the UI and main |

## Requirements

- macOS 13 Ventura or later (`eslogger`). macOS 14+ adds XPC events; 15.4+ adds TCC-change events.
- Node.js 20+
- An administrator account
- Optional: Python 3 with `frida`, for deep mode

## Known limits

- Apple's own apps and processes are mostly ignored, because they create a lot of
  noise. That includes commands you type in Terminal, since those belong to
  Terminal. Security-critical events (login items, TCC changes, screen sharing,
  malware detection, profiles, kexts) are still reported for them.
- TCC and sensor-indicator log formats are not a stable Apple API. If a macOS
  update changes them, those collectors go quiet, and the status panel says so.
- Network destinations come from DNS answers. Apps using DNS-over-HTTPS show raw IPs.
- Without deep mode, an app that reads the serial number directly through the
  IOKit API, instead of running `ioreg`, is not visible.
- Deep mode does not work on most notarized or Apple apps while SIP is enabled.

## License

MIT
