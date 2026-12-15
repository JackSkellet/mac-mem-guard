import AppKit
import Combine
import Foundation
@preconcurrency import MemGuardCore
import SwiftUI

@MainActor
final class MemGuardViewModel: ObservableObject {
    @Published var snapshot: HygieneSnapshot?
    @Published var config: MemGuardConfig
    @Published var devMode: DevModeState
    @Published var daemonStatus: DaemonStatus
    @Published var isRefreshing: Bool = false
    @Published var bannerMessage: String?
    @Published var bannerIsError: Bool = false
    @Published var selectedTab: DashboardTab = .overview
    @Published var appGroupFilter: AppGroupFilter = .all
    @Published var appSearchText: String = ""
    @Published var newDevModeApp: String = ""
    @Published var newIgnoredProcess: String = ""

    enum AppGroupFilter: String, CaseIterable, Identifiable {
        case all = "All"
        case apps = "Apps"
        case daemons = "Daemons"
        var id: String { rawValue }
    }

    enum DashboardTab: String, CaseIterable, Identifiable {
        case overview = "Overview"
        case apps = "Apps & Leaks"
        case orphans = "Orphans"
        case settings = "Settings"

        var id: String { rawValue }
    }

    private let storage = MemGuardStorage()
    private let actionEngine: ActionEngine
    private let fallbackMemoryMonitor = SystemMemoryMonitor()
    private let fallbackProcessInspector = ProcessInspector()
    private let fallbackAnalyzer: HygieneAnalyzer

    private var timer: Timer?
    private var distributedObserver: NSObjectProtocol?
    private var lastSlowProbe: Date = .distantPast
    private var cachedLaunchdPids: Set<Int32> = []
    private var cachedAssertions: [SleepAssertionFinding] = []
    private var cachedExtensions = SystemExtensionSummary()

    init() {
        let storage = MemGuardStorage()
        self.actionEngine = ActionEngine(storage: storage)
        self.config = storage.loadConfig()
        self.devMode = storage.loadDevMode()
        self.daemonStatus = actionEngine.daemonStatus()
        self.fallbackAnalyzer = HygieneAnalyzer(initialHistory: storage.loadHistory())

        if let existing = storage.loadSnapshot() {
            self.snapshot = existing
        }

        fallbackMemoryMonitor.startMonitoringKernelPressure()
        setupObservers()
        refreshNow(forceLiveSample: snapshot == nil)
    }

    deinit {
        timer?.invalidate()
        if let obs = distributedObserver {
            DistributedNotificationCenter.default().removeObserver(obs)
        }
        fallbackMemoryMonitor.stopMonitoringKernelPressure()
    }

    var menuBarLabel: String {
        guard let snap = snapshot else { return "--" }
        return "\(snap.memory.freePercent)%"
    }

    var menuBarIconName: String {
        guard let snap = snapshot else { return "memorychip" }
        switch snap.memory.effectivePressure {
        case .critical: return "exclamationmark.triangle.fill"
        case .warning: return "memorychip.fill"
        case .normal:
            return snap.alerts.contains(where: { $0.severity >= .warning })
                ? "memorychip.fill"
                : "memorychip"
        }
    }

    var hasWarningAlerts: Bool {
        snapshot?.alerts.contains(where: { $0.severity >= .warning }) ?? false
    }

    private func setupObservers() {
        distributedObserver = DistributedNotificationCenter.default().addObserver(
            forName: MemGuardPaths.distributedSnapshotNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.loadFromDaemonSnapshot()
            }
        }

        timer = Timer.scheduledTimer(withTimeInterval: 8.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshNow(forceLiveSample: false)
            }
        }
    }

    func loadFromDaemonSnapshot() {
        if let latest = storage.loadSnapshot() {
            self.snapshot = latest
            self.devMode = storage.loadDevMode()
        }
    }

    func refreshNow(forceLiveSample: Bool = true) {
        guard !isRefreshing else { return }
        isRefreshing = true

        let currentConfig = config
        let engine = actionEngine
        let store = storage
        let memMon = fallbackMemoryMonitor
        let procInsp = fallbackProcessInspector
        let analyzer = fallbackAnalyzer
        let prevSlowProbe = lastSlowProbe
        let prevLaunchd = cachedLaunchdPids
        let prevAssertions = cachedAssertions
        let prevExts = cachedExtensions

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let dStatus = engine.daemonStatus()
            let devState = store.loadDevMode()

            // Prefer fresh daemon snapshot if daemon is active and snapshot is <20s old
            if !forceLiveSample,
               dStatus.running,
               let cached = store.loadSnapshot(),
               Date().timeIntervalSince(cached.generatedAt) < 20 {
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.daemonStatus = dStatus
                    self.devMode = devState
                    self.snapshot = cached
                    self.isRefreshing = false
                }
                return
            }

            let now = Date()
            var launchdPids = prevLaunchd
            var assertions = prevAssertions
            var exts = prevExts
            var updatedSlowProbe = prevSlowProbe

            if forceLiveSample || now.timeIntervalSince(prevSlowProbe) >= 120 {
                launchdPids = SystemProbes.probeUserLaunchdPids()
                assertions = SystemProbes.probeSleepAssertions(minDurationHours: currentConfig.stuckAssertionHours)
                exts = SystemProbes.probeSystemExtensions()
                updatedSlowProbe = now
            }

            let mem = memMon.sample()
            let procs = procInsp.sampleAllProcesses(now: now)
            let snap = analyzer.analyze(
                memory: mem,
                processes: procs,
                userLaunchdPids: launchdPids,
                stuckSleepAssertions: assertions,
                systemExtensions: exts,
                config: currentConfig,
                daemonPid: dStatus.pid,
                now: now
            )

            DispatchQueue.main.async {
                guard let self else { return }
                self.cachedLaunchdPids = launchdPids
                self.cachedAssertions = assertions
                self.cachedExtensions = exts
                self.lastSlowProbe = updatedSlowProbe
                self.daemonStatus = dStatus
                self.devMode = devState
                self.snapshot = snap
                self.isRefreshing = false
            }
        }
    }

    // MARK: - Actions

    func showBanner(_ result: ActionResult) {
        bannerMessage = result.message
        bannerIsError = !result.success
        DispatchQueue.main.asyncAfter(deadline: .now() + 6.0) { [weak self] in
            if self?.bannerMessage == result.message {
                self?.bannerMessage = nil
            }
        }
    }

    func toggleDevMode() {
        let result: ActionResult
        if devMode.active {
            result = actionEngine.disableDevMode()
        } else {
            result = actionEngine.enableDevMode(config: config)
        }
        devMode = storage.loadDevMode()
        showBanner(result)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.refreshNow(forceLiveSample: true)
        }
    }

    func performGroupAction(_ group: AppMemoryGroup) {
        let cfg = config
        let engine = actionEngine
        switch group.remediation {
        case .quitApplication:
            let res = engine.quitApplication(named: group.name, config: cfg)
            showBanner(res)
        case .recycleUserProcess, .terminateProcess:
            let res = engine.terminateUserProcess(pid: group.primaryPid, name: group.name, config: cfg)
            showBanner(res)
        case .restartRootDaemon:
            guard let label = group.rootDaemonLabel else { return }
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                let res = engine.restartRootDaemon(label: label, displayName: group.name)
                DispatchQueue.main.async {
                    self?.showBanner(res)
                    self?.refreshNow(forceLiveSample: true)
                }
            }
            return
        default:
            return
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in
            self?.refreshNow(forceLiveSample: true)
        }
    }

    func performAlertAction(_ alert: HygieneAlert) {
        switch alert.remediation {
        case .enableDevMode:
            if !devMode.active {
                toggleDevMode()
            } else {
                showBanner(ActionResult(success: true, message: "Dev Mode is already active."))
            }
        case .terminateProcess, .recycleUserProcess:
            if let pid = alert.targetPid, let name = alert.targetName {
                let res = actionEngine.terminateUserProcess(pid: pid, name: name, config: config)
                showBanner(res)
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
                    self?.refreshNow(forceLiveSample: true)
                }
            }
        case .quitApplication:
            if let name = alert.targetName {
                let res = actionEngine.quitApplication(named: name, config: config)
                showBanner(res)
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
                    self?.refreshNow(forceLiveSample: true)
                }
            }
        case .restartRootDaemon:
            if let label = alert.rootDaemonLabel, let name = alert.targetName {
                let engine = actionEngine
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    let res = engine.restartRootDaemon(label: label, displayName: name)
                    DispatchQueue.main.async {
                        self?.showBanner(res)
                        self?.refreshNow(forceLiveSample: true)
                    }
                }
            }
        case .rebootAdvice, .none:
            showBanner(ActionResult(success: true, message: "Use Apple Menu -> Restart... to clear session daemon bloat and pending extensions."))
        }
    }

    func terminateOrphan(_ orphan: OrphanFinding) {
        let res = actionEngine.terminateUserProcess(pid: orphan.pid, name: orphan.name, config: config)
        showBanner(res)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            self?.refreshNow(forceLiveSample: true)
        }
    }

    func installDaemon() {
        let engine = actionEngine
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let res = engine.installAndStartDaemon()
            let status = engine.daemonStatus()
            DispatchQueue.main.async {
                self?.daemonStatus = status
                self?.showBanner(res)
            }
        }
    }

    func uninstallDaemon() {
        let engine = actionEngine
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let res = engine.stopAndUninstallDaemon()
            let status = engine.daemonStatus()
            DispatchQueue.main.async {
                self?.daemonStatus = status
                self?.showBanner(res)
            }
        }
    }

    func saveConfig() {
        do {
            try storage.saveConfig(config)
            showBanner(ActionResult(success: true, message: "Saved configuration."))
        } catch {
            showBanner(ActionResult(success: false, message: "Failed to save config: \(error.localizedDescription)"))
        }
    }

    func openConfigFolder() {
        MemGuardPaths.ensureDirectories()
        NSWorkspace.shared.open(MemGuardPaths.appSupportDir)
    }

    func openLogsFolder() {
        MemGuardPaths.ensureDirectories()
        NSWorkspace.shared.open(MemGuardPaths.logsDir)
    }
}
