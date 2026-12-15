import Darwin
import Dispatch
import Foundation
import MemGuardCore

final class MemGuardDaemonRunner {
    private let storage = MemGuardStorage()
    private let memoryMonitor = SystemMemoryMonitor()
    private let processInspector = ProcessInspector()
    private let actionEngine: ActionEngine
    private let analyzer: HygieneAnalyzer

    private var cachedLaunchdPids: Set<Int32> = []
    private var cachedAssertions: [SleepAssertionFinding] = []
    private var cachedExtensions = SystemExtensionSummary()
    private var lastSlowProbe: Date = .distantPast
    private var lastHistorySave: Date = .distantPast
    private var lastNotifiedAt: [String: Date] = [:]

    init() {
        self.actionEngine = ActionEngine(storage: storage)
        self.analyzer = HygieneAnalyzer(initialHistory: storage.loadHistory())
    }

    func runForever() {
        MemGuardPaths.ensureDirectories()
        let pid = getpid()
        storage.appendLog("memguardd starting (PID \(pid))")

        // Handle SIGTERM/SIGINT cleanly
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)

        let queue = DispatchQueue(label: "com.jackskellet.macmemguard.daemon", qos: .utility)

        let termSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: queue)
        termSource.setEventHandler { [weak self] in
            self?.shutdown(reason: "SIGTERM")
        }
        termSource.resume()

        let intSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: queue)
        intSource.setEventHandler { [weak self] in
            self?.shutdown(reason: "SIGINT")
        }
        intSource.resume()

        // React immediately to kernel memory pressure changes
        memoryMonitor.startMonitoringKernelPressure(queue: queue) { [weak self] level in
            guard let self else { return }
            self.storage.appendLog("Kernel memory pressure changed: \(level.rawValue)")
            self.tick(forceSlowProbe: level != .normal)
        }

        // Prime process delta counters with an initial quick pass
        _ = processInspector.sampleAllProcesses()
        Thread.sleep(forTimeInterval: 1.0)

        let cfg = storage.loadConfig()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now(), repeating: .seconds(max(5, cfg.pollIntervalSeconds)), leeway: .seconds(1))
        timer.setEventHandler { [weak self] in
            self?.tick(forceSlowProbe: false)
        }
        timer.resume()

        dispatchMain()
    }

    func collectSingleSnapshot() -> HygieneSnapshot {
        let cfg = storage.loadConfig()
        _ = processInspector.sampleAllProcesses()
        Thread.sleep(forTimeInterval: 1.0)
        let now = Date()
        let memory = memoryMonitor.sample()
        let procs = processInspector.sampleAllProcesses(now: now)
        let launchdPids = SystemProbes.probeUserLaunchdPids()
        let assertions = SystemProbes.probeSleepAssertions(minDurationHours: cfg.stuckAssertionHours)
        let exts = SystemProbes.probeSystemExtensions()
        return analyzer.analyze(
            memory: memory,
            processes: procs,
            userLaunchdPids: launchdPids,
            stuckSleepAssertions: assertions,
            systemExtensions: exts,
            config: cfg,
            daemonPid: nil,
            now: now
        )
    }

    private func tick(forceSlowProbe: Bool) {
        let cfg = storage.loadConfig()
        let now = Date()

        if forceSlowProbe || now.timeIntervalSince(lastSlowProbe) >= TimeInterval(max(60, cfg.slowProbeIntervalSeconds)) {
            cachedLaunchdPids = SystemProbes.probeUserLaunchdPids()
            cachedAssertions = SystemProbes.probeSleepAssertions(minDurationHours: cfg.stuckAssertionHours)
            cachedExtensions = SystemProbes.probeSystemExtensions()
            lastSlowProbe = now
        }

        let memory = memoryMonitor.sample()
        let procs = processInspector.sampleAllProcesses(now: now)

        let snapshot = analyzer.analyze(
            memory: memory,
            processes: procs,
            userLaunchdPids: cachedLaunchdPids,
            stuckSleepAssertions: cachedAssertions,
            systemExtensions: cachedExtensions,
            config: cfg,
            daemonPid: getpid(),
            now: now
        )

        do {
            try storage.saveSnapshot(snapshot)
            DistributedNotificationCenter.default().post(
                name: MemGuardPaths.distributedSnapshotNotification,
                object: nil
            )
        } catch {
            storage.appendLog("Failed to save snapshot: \(error.localizedDescription)")
        }

        if now.timeIntervalSince(lastHistorySave) >= 180 {
            try? storage.saveHistory(analyzer.exportHistory())
            lastHistorySave = now
        }

        handleAlertsAndAutoActions(snapshot: snapshot, config: cfg, now: now)
    }

    private func handleAlertsAndAutoActions(snapshot: HygieneSnapshot, config: MemGuardConfig, now: Date) {
        let cooldown = TimeInterval(max(5, config.notificationCooldownMinutes) * 60)

        for alert in snapshot.alerts where alert.severity >= .warning {
            if config.autoRecycleSafeUserDaemons,
               alert.remediation == .recycleUserProcess,
               let pid = alert.targetPid,
               let name = alert.targetName {
                let res = actionEngine.terminateUserProcess(pid: pid, name: name, config: config)
                storage.appendLog("AUTO-RECYCLE: \(res.message)")
                if config.notifyEnabled {
                    actionEngine.sendNotification(title: "MacMemGuard Recycled \(name)", body: res.message)
                }
                lastNotifiedAt[alert.id] = now
                continue
            }

            if config.autoTerminateOrphans,
               alert.kind == .orphanProcess,
               let pid = alert.targetPid,
               let name = alert.targetName {
                let res = actionEngine.terminateUserProcess(pid: pid, name: name, config: config)
                storage.appendLog("AUTO-ORPHAN: \(res.message)")
                if config.notifyEnabled {
                    actionEngine.sendNotification(title: "MacMemGuard Stopped Orphan \(name)", body: res.message)
                }
                lastNotifiedAt[alert.id] = now
                continue
            }

            if config.notifyEnabled {
                if let last = lastNotifiedAt[alert.id], now.timeIntervalSince(last) < cooldown {
                    continue
                }
                actionEngine.sendNotification(title: "MacMemGuard: \(alert.title)", body: alert.detail)
                storage.appendLog("ALERT [\(alert.severity.rawValue.uppercased())]: \(alert.title) — \(alert.detail)")
                lastNotifiedAt[alert.id] = now
            }
        }
    }

    private func shutdown(reason: String) {
        storage.appendLog("memguardd shutting down (\(reason))")
        try? storage.saveHistory(analyzer.exportHistory())
        memoryMonitor.stopMonitoringKernelPressure()
        exit(0)
    }
}

// MARK: - CLI Entrypoint

func printUsage() {
    let text = """
    memguardd — MacMemGuard background daemon & CLI

    Usage:
      memguardd run                 Run the background monitoring daemon (used by LaunchAgent)
      memguardd status              Print live memory pressure, health score, top groups, and alerts
      memguardd orphans             List suspected orphaned dev/helper processes
      memguardd alerts              List active alerts and reboot recommendations
      memguardd dev-mode on|off     Toggle Dev Mode (quit/relaunch configured heavy apps)
      memguardd install-agent       Install and start the user LaunchAgent
      memguardd uninstall-agent     Stop and remove the user LaunchAgent
      memguardd config              Show config file path and current settings
    """
    print(text)
}

func printStatus(snapshot: HygieneSnapshot) {
    let mem = snapshot.memory
    print("MacMemGuard Health Score: \(snapshot.healthScore)/100  |  Pressure: \(mem.effectivePressure.displayName) (\(mem.freePercent)% free)")
    print("Uptime: \(ByteFormat.formatDuration(mem.uptimeSeconds))  |  Load: \(String(format: "%.2f %.2f %.2f", mem.loadAverage1m, mem.loadAverage5m, mem.loadAverage15m))")
    print("RAM: \(ByteFormat.format(mem.usedBytes)) / \(ByteFormat.format(mem.totalBytes))  (Wired: \(ByteFormat.format(mem.wiredBytes)), Compressor: \(ByteFormat.format(mem.compressedBytes)), Swap: \(ByteFormat.format(mem.swapUsedBytes)))")
    print("")
    print("Top App & Daemon Groups:")
    for g in snapshot.appGroups.prefix(12) {
        let slopeStr = g.growthMBPerHour.map { String(format: " (+%.0f MB/h)", $0) } ?? ""
        let line = String(
            format: "  %-28s %9s  (%2d procs, %5.1f wk/s)%s",
            (g.name as NSString).utf8String!,
            (ByteFormat.format(g.footprintBytes) as NSString).utf8String!,
            g.processCount,
            g.idleWakeupsPerSecond,
            (slopeStr as NSString).utf8String!
        )
        print(line)
    }
    if !snapshot.alerts.isEmpty {
        print("")
        print("Active Alerts (\(snapshot.alerts.count)):")
        for a in snapshot.alerts {
            print("  [\(a.severity.rawValue.uppercased())] \(a.title)")
            print("    \(a.detail)")
        }
    }
}

let args = Array(CommandLine.arguments.dropFirst())
let command = args.first ?? "status"
let storage = MemGuardStorage()
let engine = ActionEngine(storage: storage)

switch command {
case "run":
    let runner = MemGuardDaemonRunner()
    runner.runForever()

case "status":
    let snapshot: HygieneSnapshot
    if let cached = storage.loadSnapshot(), Date().timeIntervalSince(cached.generatedAt) < 30 {
        snapshot = cached
    } else {
        snapshot = MemGuardDaemonRunner().collectSingleSnapshot()
    }
    printStatus(snapshot: snapshot)

case "orphans":
    let snapshot = MemGuardDaemonRunner().collectSingleSnapshot()
    if snapshot.orphans.isEmpty {
        print("No suspected orphaned user processes detected.")
    } else {
        for o in snapshot.orphans {
            print("PID \(o.pid)  \(o.name)  \(ByteFormat.format(o.footprintBytes))  age=\(ByteFormat.formatDuration(o.ageSeconds))  wk/s=\(Int(o.idleWakeupsPerSecond))")
            print("  \(o.reason)")
            print("  \(o.path)")
        }
    }

case "alerts":
    let snapshot = MemGuardDaemonRunner().collectSingleSnapshot()
    if snapshot.alerts.isEmpty {
        print("No active alerts. Health score: \(snapshot.healthScore)/100.")
    } else {
        for a in snapshot.alerts {
            print("[\(a.severity.rawValue.uppercased())] \(a.title) — \(a.detail)")
        }
    }

case "dev-mode":
    let sub = args.dropFirst().first ?? ""
    if sub == "on" {
        let res = engine.enableDevMode(config: storage.loadConfig())
        print(res.message)
        exit(res.success ? 0 : 1)
    } else if sub == "off" {
        let res = engine.disableDevMode()
        print(res.message)
        exit(res.success ? 0 : 1)
    } else {
        let state = storage.loadDevMode()
        print("Dev Mode is \(state.active ? "ON" : "OFF") (tracked apps: \(state.closedAppNames.joined(separator: ", ")))")
    }

case "install-agent":
    let currentExe = CommandLine.arguments.first.map { URL(fileURLWithPath: $0).standardizedFileURL.path }
    let res = engine.installAndStartDaemon(binaryPath: currentExe)
    print(res.message)
    exit(res.success ? 0 : 1)

case "uninstall-agent":
    let res = engine.stopAndUninstallDaemon()
    print(res.message)

case "config":
    print("Config path: \(MemGuardPaths.configURL.path)")
    let cfg = storage.loadConfig()
    if !FileManager.default.fileExists(atPath: MemGuardPaths.configURL.path) {
        try? storage.saveConfig(cfg)
    }
    if let data = try? Data(contentsOf: MemGuardPaths.configURL), let str = String(data: data, encoding: .utf8) {
        print(str)
    }

case "-h", "--help", "help":
    printUsage()

default:
    fputs("Unknown command: \(command)\n\n", stderr)
    printUsage()
    exit(2)
}
