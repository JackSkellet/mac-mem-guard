# MacMemGuard

A lightweight, native **SwiftUI menu bar app + LaunchAgent background daemon (`memguardd`)** for macOS memory hygiene, leak detection, orphan process hunting, and one-click Dev Mode.

> **Why this exists (and why it is NOT a fake "RAM cleaner"):**
> Traditional Mac "memory cleaner" apps call `purge`, which wipes useful disk buffers and actually makes macOS slower. Meanwhile, real macOS slowdowns over multi-week uptimes come from **userspace leaks** (`CloudflareWARP`, `loginwindow`, `Siri AI`, `WindowServer`), **7+ concurrent Chromium/Electron/WebView engines** thrashing the memory compressor and swap, **orphaned dev/sensor helper processes** reparented to `PID 1` burning millions of idle wakeups, **stuck `pmset` sleep assertions**, and **stale system extensions waiting for reboot**.
>
> `MacMemGuard` monitors those real failure modes directly using Mach / `libproc` / `DispatchSource` APIs (~5–10 MB RAM overhead) and gives you safe, transparent controls.

---

## Features

- **Native macOS Telemetry (Zero Shell Polling for RAM/Processes):**
  - Uses `host_statistics64(HOST_VM_INFO64)`, `sysctl(vm.swapusage / kern.boottime / kern.loadavg)`, and kernel `DISPATCH_SOURCE_TYPE_MEMORYPRESSURE` notifications.
  - Uses `proc_listallpids`, `proc_pidinfo`, and `proc_pid_rusage(RUSAGE_INFO_V4)` to measure exact **physical footprint (`ri_phys_footprint`)**, resident memory, CPU%, and **idle wakeups/sec (`ri_interrupt_wkups` / `ri_pkg_idle_wkups`)**.
- **Multi-Day Leak Slope Detection:**
  - Tracks rolling memory history per app/daemon group and runs linear regression (`R² ≥ 0.60`) to surface steady memory leaks in `MB/hr` instead of false-alarming on brief compile spikes.
- **App-Group Memory Aggregation:**
  - Rolls up multi-process Chromium/Electron apps (Chrome, Teams, Signal, ChatGPT/Codex, Obsidian, etc.) alongside system daemons (`WindowServer`, `loginwindow`, `Siri AI`, `CloudflareWARP`, `Spotlight`).
- **One-Click Dev Mode (Quit & Restore):**
  - Cleanly quits configured heavy chat/mail/background apps (Teams, Outlook, Signal, App Store, Obsidian, etc.) before heavy builds or local AI workloads, and relaunches the exact apps you closed when you click **Restore**.
- **Orphan & High-Wakeup Process Hunter:**
  - Spots detached user dev/helper processes (`PPID=1` outside user `launchd` agents, e.g. stray `vite`, `node`, `python`, `target/debug/*`, sensor bridges) and top CPU wakeup offenders.
- **Reboot Health & Hygiene Advisor:**
  - Periodically checks `pmset -g assertions` for long-stuck `PreventUserIdleSystemSleep` bugs (e.g. multi-day `sharingd` AirDrop locks), checks `systemextensionsctl list` for terminated system extensions waiting for reboot, and tells you when a reboot will actually recover leaked session RAM (`loginwindow` / `WindowServer`).
- **Safe-by-Default Guardrails:**
  - Hardcoded blocklist protects `kernel_task`, `launchd`, `WindowServer`, `loginwindow`, and MDM/Endpoint Security extensions (`wdavdaemon*`, `epsext`, `netext`, `dlpdaemon`).
  - Auto-remediation is **off by default** (notify-only until you opt in).
  - Root daemon restarts (e.g. leaky `CloudflareWARP`) only happen on explicit click via macOS administrator prompt.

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
    ├── build-app.sh         # Builds release binaries & signs dist/MacMemGuard.app
    ├── install.sh           # Installs /Applications/MacMemGuard.app, ~/.local/bin/memguardd, LaunchAgent
    └── uninstall.sh         # Cleanly stops & removes app + LaunchAgent
```

Data & logs are stored cleanly in:
- Config & snapshots: `~/Library/Application Support/MacMemGuard/`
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

# Run unit tests (if using Xcode)
swift test

# Or if using Command Line Tools without Xcode:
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

## CLI Usage (`memguardd`)

```bash
memguardd status            # Health score, memory pressure, top app groups, active alerts
memguardd orphans           # List suspected orphaned dev/helper processes
memguardd alerts            # Show active alerts & reboot advice
memguardd dev-mode on       # Gracefully quit configured heavy apps
memguardd dev-mode off      # Relaunch apps closed by Dev Mode
memguardd install-agent     # Install & start background LaunchAgent
memguardd uninstall-agent   # Stop & remove background LaunchAgent
memguardd config            # Show config path and JSON contents
```

---

## License

MIT — see [LICENSE](LICENSE).
