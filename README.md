# MacMemGuard

A lightweight, native **SwiftUI menu bar app + LaunchAgent background daemon (`memguardd`)** for macOS memory hygiene, leak detection, orphan process monitoring, and one-click Focus / Dev Mode.

> **Why this exists (and why it is NOT a fake "RAM cleaner"):**
> Traditional Mac "memory cleaner" apps call `purge`, which wipes useful disk caches and actually makes macOS slower. Real macOS slowdowns over multi-week uptimes usually come from **userspace memory leaks** in long-lived apps and background services, **multiple concurrent browser/Electron/WebView engines** pushing the memory compressor and swap, **orphaned background dev/helper processes** reparented to `PID 1` generating constant CPU wakeups, **stuck `pmset` sleep assertions**, and **pending system extension uninstalls waiting for a reboot**.
>
> `MacMemGuard` monitors those real failure modes directly using native Mach, `libproc`, and `DispatchSource` APIs (~5–15 MB RAM overhead) and gives you transparent, configurable, safe-by-default controls.

---

## Features

- **Native macOS Telemetry (Zero Shell Polling for RAM & Processes):**
  - Uses `host_statistics64(HOST_VM_INFO64)`, `sysctl` (`vm.swapusage`, `kern.boottime`, `kern.loadavg`), and kernel `DISPATCH_SOURCE_TYPE_MEMORYPRESSURE` events.
  - Uses `proc_listallpids`, `proc_pidinfo`, and `proc_pid_rusage(RUSAGE_INFO_V4)` to read exact **physical footprint (`ri_phys_footprint`)**, resident size (RSS), CPU%, and **wakeup rates (`ri_interrupt_wkups` / `ri_pkg_idle_wkups`)**.
- **Multi-Hour / Multi-Day Leak Slope Detection:**
  - Keeps a rolling history per app/service group and runs linear regression (`R² ≥ 0.60`) to surface steady memory leaks in `MB/hr` rather than false-alarming on normal workload spikes.
- **App-Group Memory Aggregation:**
  - Automatically rolls up multi-process apps (browsers, Electron/WebView apps, IDEs, etc.) alongside macOS and third-party background services, so you see true per-app memory footprint instead of dozens of anonymous helper processes.
- **One-Click Dev Mode (Quit & Restore):**
  - Cleanly quits your configured list of heavy background apps (chat, mail, note-taking, store apps, etc.) before demanding builds or heavy local workloads, and relaunches the exact apps it closed when you click **Restore**. Fully customizable from the Settings tab or `config.json`.
- **Orphan & Sustained-Wakeup Hunter:**
  - Flags detached user-owned background processes (`PPID = 1` outside registered LaunchAgents, such as leftover dev servers, build helpers, or background scripts) and processes sustaining abnormally high CPU wakeup rates.
- **Reboot Health & Hygiene Advisor:**
  - Periodically inspects `pmset -g assertions` for long-stuck `PreventUserIdleSystemSleep` assertions and `systemextensionsctl list` for terminated system extensions waiting on a restart, and lets you know when a reboot will genuinely reclaim leaked macOS session memory (`loginwindow` / `WindowServer`).
- **Safe-by-Default Guardrails:**
  - Hardcoded blocklist protects critical macOS and endpoint-security processes (`kernel_task`, `launchd`, `WindowServer`, `loginwindow`, endpoint security extensions, etc.).
  - Auto-remediation is **off by default** (notify-only until you explicitly opt in).
  - Any root-owned LaunchDaemon restart requires an explicit user click and standard macOS administrator authorization.

---

## Architecture

```
MacMemGuard/
├── Sources/
│   ├── MemGuardCore/        # Shared Swift library: Mach VM, libproc rusage, leak analyzer, probes, ActionEngine
│   ├── MemGuardDaemon/      # Headless LaunchAgent daemon + CLI (`memguardd`)
│   └── MacMemGuardApp/      # Native SwiftUI MenuBarExtra app (`MacMemGuard.app`, LSUIElement=true)
├── Tests/
│   └── MemGuardCoreTests/   # Unit tests for leak regression, orphan detection, parsers, safety blocklist
└── scripts/
    ├── build-app.sh         # Builds release binaries & ad-hoc signs dist/MacMemGuard.app
    ├── install.sh           # Installs /Applications/MacMemGuard.app, ~/.local/bin/memguardd, LaunchAgent
    └── uninstall.sh         # Cleanly stops & removes app + LaunchAgent
```

Data and logs are stored locally under your user directory:
- Config, history & snapshots: `~/Library/Application Support/MacMemGuard/`
- Daemon logs (auto-capped at 5 MB): `~/Library/Logs/MacMemGuard/memguardd.log`

---

## Requirements

- **macOS 14.0+** (Apple Silicon or Intel)
- **Swift 6.0+ Command Line Tools** (`xcode-select --install`) — full Xcode is **not** required.

---

## Build & Install

```bash
git clone https://github.com/JackSkellet/mac-mem-guard.git
cd mac-mem-guard

# Run unit tests (Xcode)
swift test

# Or if using Command Line Tools without full Xcode:
swift test -Xswiftc -plugin-path -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing

# Build + install /Applications/MacMemGuard.app, ~/.local/bin/memguardd, and the LaunchAgent
./scripts/install.sh
```

To build `dist/MacMemGuard.app` without installing:
```bash
./scripts/build-app.sh
```

To uninstall completely:
```bash
./scripts/uninstall.sh
```

---

## Customization

You can configure thresholds, Dev Mode apps, and optional automation directly in the menu bar app's **Settings** tab, or edit `~/Library/Application Support/MacMemGuard/config.json` (run `memguardd config` to generate/view it):

- `devModeApps`: App names gracefully quit when toggling Dev Mode on (and relaunched when toggling off).
- `ignoredProcesses`: Process, app, or path substrings to completely ignore for alerts and protect from actions (useful for heavy creative/3D/dev workloads you never want MacMemGuard to alert on).
- `suppressPressureAlertsWhenIgnoredAppActive`: When `true` (default), downgrades non-critical memory-pressure warnings to quiet info entries while a heavy ignored app (`≥ 512 MB`) is running; critical pressure and high swap still alert normally.
- `protectedProcessNames`: Additional process names MacMemGuard will never offer to terminate.
- `safeRecycleUserProcesses`: User-owned services that can be safely recycled via `SIGTERM` if bloated.
- `orphanPatternSubstrings`: Path or name substrings used to identify detached background dev/helper processes (`PPID = 1`).
- `knownRootDaemons`: Optional map of daemon display name → `system/<launchd-label>` for 1-click admin-prompted restarts.
- `swapWarningMB`, `daemonBloatThresholdMB`, `leakSlopeThresholdMBPerHour`, `highWakeupThresholdPerSecond`, `rebootUptimeDaysThreshold`: Alert thresholds.

---

## CLI Usage (`memguardd`)

```bash
memguardd status            # Health score, memory pressure, top app groups, active alerts
memguardd orphans           # List suspected orphaned background processes
memguardd alerts            # Show active alerts & reboot advice
memguardd dev-mode on       # Gracefully quit your configured Dev Mode apps
memguardd dev-mode off      # Relaunch apps closed by Dev Mode
memguardd install-agent     # Install & start the background LaunchAgent
memguardd uninstall-agent   # Stop & remove the background LaunchAgent
memguardd config            # Show config path and JSON contents
```

---

## License

MIT — see [LICENSE](LICENSE).
