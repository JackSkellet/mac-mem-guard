import Foundation
import Testing
@testable import MemGuardCore

@Suite("MemGuardCore Tests")
struct MemGuardCoreTests {
    @Test("Leak slope detects steady memory growth")
    func leakSlopeDetectsSteadyGrowth() {
        let base = Date(timeIntervalSince1970: 1_700_000_000)
        let points: [ProcessHistoryPoint] = (0..<9).map { step in
            let hours = Double(step) * 0.5
            let bytes = UInt64((500.0 + 40.0 * hours) * 1_048_576.0)
            return ProcessHistoryPoint(timestamp: base.addingTimeInterval(hours * 3600), footprintBytes: bytes)
        }
        let slope = HygieneAnalyzer.estimateGrowthMBPerHour(points: points)
        #expect(slope != nil)
        #expect(abs((slope ?? 0) - 40.0) < 0.5)
    }

    @Test("Leak slope rejects flat or oscillating memory")
    func leakSlopeRejectsFlatOrSpikyMemory() {
        let base = Date(timeIntervalSince1970: 1_700_000_000)
        let flatPoints: [ProcessHistoryPoint] = (0..<8).map { i in
            ProcessHistoryPoint(
                timestamp: base.addingTimeInterval(Double(i) * 900),
                footprintBytes: UInt64((400 + (i % 2 == 0 ? 5 : -5)) * 1_048_576)
            )
        }
        #expect(HygieneAnalyzer.estimateGrowthMBPerHour(points: flatPoints) == nil)
    }

    @Test("Orphan detection finds detached dev helpers and ignores LaunchAgents/apps")
    func orphanDetectionFindsDetachedDevHelpers() {
        let now = Date()
        let oldStart = now.addingTimeInterval(-3 * 3600)
        let cfg = MemGuardConfig.default
        let analyzer = HygieneAnalyzer()

        let orphanVite = ProcessSample(
            pid: 50061,
            ppid: 1,
            uid: 501,
            name: "node",
            path: "/Users/test/app/node_modules/.bin/vite",
            bundleName: nil,
            groupName: "node",
            footprintBytes: 566 * 1_048_576,
            residentBytes: 30 * 1_048_576,
            cpuSeconds: 40,
            cpuPercent: 0.1,
            idleWakeupsTotal: 10_000,
            idleWakeupsPerSecond: 1.0,
            startTime: oldStart,
            isSystemOwned: false
        )

        let launchAgentProc = ProcessSample(
            pid: 60000,
            ppid: 1,
            uid: 501,
            name: "my-agent",
            path: "/Users/test/bin/vite-managed",
            bundleName: nil,
            groupName: "my-agent",
            footprintBytes: 100 * 1_048_576,
            residentBytes: 20 * 1_048_576,
            cpuSeconds: 5,
            cpuPercent: 0.0,
            idleWakeupsTotal: 100,
            idleWakeupsPerSecond: 0.1,
            startTime: oldStart,
            isSystemOwned: false
        )

        let normalApp = ProcessSample(
            pid: 117,
            ppid: 1,
            uid: 501,
            name: "Google Chrome",
            path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            bundleName: "Google Chrome",
            groupName: "Google Chrome",
            footprintBytes: 400 * 1_048_576,
            residentBytes: 300 * 1_048_576,
            cpuSeconds: 500,
            cpuPercent: 1.0,
            idleWakeupsTotal: 50_000,
            idleWakeupsPerSecond: 5.0,
            startTime: oldStart,
            isSystemOwned: false
        )

        let findings = analyzer.detectOrphans(
            processes: [orphanVite, launchAgentProc, normalApp],
            userLaunchdPids: [60000],
            config: cfg,
            now: now
        )

        #expect(findings.count == 1)
        #expect(findings.first?.pid == 50061)
    }

    @Test("Sleep assertion parser catches stuck AirDrop assertion and ignores powerd")
    func sleepAssertionParserDetectsStuckAirDrop() {
        let sampleOutput = """
        Listed by owning process:
           pid 10224(sharingd): [0x0005968400019b41] 1353:33:12 PreventUserIdleSystemSleep named: "AirDrop"
           pid 419(powerd): [0x001fb95a00019421] 12:48:57 PreventUserIdleSystemSleep named: "Powerd - Prevent sleep while display is on"
           pid 79468(caffeinate): [0x001fc49b00019629] 00:05:56 PreventUserIdleSystemSleep named: "caffeinate command-line tool"
        """
        let findings = SystemProbes.parseSleepAssertions(output: sampleOutput, minDurationHours: 6.0)
        #expect(findings.count == 1)
        #expect(findings.first?.pid == 10224)
        #expect(findings.first?.processName == "sharingd")
        #expect(findings.first?.name == "AirDrop")
        #expect((findings.first?.durationSeconds ?? 0) > 1353 * 3600)
    }

    @Test("System extensions parser counts active vs pending-uninstall extensions")
    func systemExtensionsParserCountsPendingReboots() {
        let output = """
        enabled\tactive\tteamID\tbundleID (version)\tname\t[state]
        *\t*\tUBF8T346G9\tcom.microsoft.wdav.netext (101.26102.0009)\tMicrosoft Defender Network Extension\t[activated enabled]
        \t\tUBF8T346G9\tcom.microsoft.wdav.netext (101.26092.0009)\tMicrosoft Defender Network Extension\t[terminated waiting to uninstall on reboot]
        \t\tUBF8T346G9\tcom.microsoft.wdav.epsext (101.26072.0017)\tMicrosoft Defender Endpoint Security Extension\t[terminated waiting to uninstall on reboot]
        """
        let summary = SystemProbes.parseSystemExtensions(output: output)
        #expect(summary.activeCount == 1)
        #expect(summary.pendingUninstallCount == 2)
    }

    @Test("Protected blocklist refuses system and MDM security daemons")
    func protectedBlocklistRefusesSystemAndSecurityDaemons() {
        let engine = ActionEngine()
        let cfg = MemGuardConfig.default
        #expect(engine.isProtected(processName: "WindowServer", config: cfg))
        #expect(engine.isProtected(processName: "loginwindow", config: cfg))
        #expect(engine.isProtected(processName: "wdavdaemon", config: cfg))
        #expect(engine.isProtected(processName: "epsext", config: cfg))
        #expect(!engine.isProtected(processName: "demo-bridge", config: cfg))
    }

    @Test("Memory pressure heuristic computes warning state and free percent")
    func memoryPressureCalculation() {
        let mem = SystemMemorySnapshot(
            timestamp: Date(),
            totalBytes: 24 * 1_073_741_824,
            pageSize: 16_384,
            freeBytes: 1 * 1_073_741_824,
            activeBytes: 10 * 1_073_741_824,
            inactiveBytes: 3 * 1_073_741_824,
            wiredBytes: 4 * 1_073_741_824,
            compressedBytes: 6 * 1_073_741_824,
            compressedUncompressedBytes: 12 * 1_073_741_824,
            speculativeBytes: 0,
            purgeableBytes: 0,
            swapTotalBytes: 3 * 1_073_741_824,
            swapUsedBytes: 2 * 1_073_741_824,
            compressions: 0,
            decompressions: 0,
            swapins: 0,
            swapouts: 0,
            uptimeSeconds: 20 * 86_400,
            loadAverage1m: 1.2,
            loadAverage5m: 1.5,
            loadAverage15m: 1.8,
            kernelPressure: .normal
        )
        #expect(mem.effectivePressure == .warning)
        #expect(mem.freePercent == 16)
    }

    @Test("WebKit WebContent is classified as an app WebView, not a bloated system daemon")
    func webKitWebContentDoesNotTriggerDaemonBloat() {
        let now = Date()
        let mem = SystemMemorySnapshot(
            timestamp: now,
            totalBytes: 24 * 1_073_741_824,
            pageSize: 16_384,
            freeBytes: 2 * 1_073_741_824,
            activeBytes: 11 * 1_073_741_824,
            inactiveBytes: 7 * 1_073_741_824,
            wiredBytes: 3 * 1_073_741_824,
            compressedBytes: 2 * 1_073_741_824,
            compressedUncompressedBytes: 4 * 1_073_741_824,
            speculativeBytes: 0,
            purgeableBytes: 0,
            swapTotalBytes: 1_073_741_824,
            swapUsedBytes: 3 * 1_048_576,
            compressions: 0,
            decompressions: 0,
            swapins: 0,
            swapouts: 0,
            uptimeSeconds: 3600,
            loadAverage1m: 2.0,
            loadAverage5m: 2.0,
            loadAverage15m: 2.0,
            kernelPressure: .normal
        )
        #expect(mem.effectivePressure == .normal)

        let webContent = ProcessSample(
            pid: 42665,
            ppid: 1,
            uid: 501,
            name: "com.apple.WebKit.WebContent",
            path: "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc/Contents/MacOS/com.apple.WebKit.WebContent",
            bundleName: nil,
            groupName: ProcessInspector.classifyGroupName(
                name: "com.apple.WebKit.WebContent",
                path: "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc/Contents/MacOS/com.apple.WebKit.WebContent",
                bundleName: nil
            ),
            footprintBytes: 2_900 * 1_048_576,
            residentBytes: 2_500 * 1_048_576,
            cpuSeconds: 30,
            cpuPercent: 5.0,
            idleWakeupsTotal: 5_000,
            idleWakeupsPerSecond: 40.0,
            startTime: now.addingTimeInterval(-120),
            isSystemOwned: false
        )

        let analyzer = HygieneAnalyzer()
        let snap = analyzer.analyze(
            memory: mem,
            processes: [webContent],
            userLaunchdPids: [],
            stuckSleepAssertions: [],
            systemExtensions: SystemExtensionSummary(),
            config: .default,
            daemonPid: nil,
            now: now
        )
        #expect(snap.alerts.isEmpty)
        #expect(snap.appGroups.first?.isSystemDaemon == false)
        #expect(snap.appGroups.first?.name == "WebKit WebView")
    }

    @Test("Ignored processes are protected and never trigger leak, orphan, or wakeup alerts")
    func ignoredProcessesSuppressAllAlerts() {
        let now = Date()
        let base = now.addingTimeInterval(-3 * 3600)
        var cfg = MemGuardConfig.default
        cfg.ignoredProcesses = ["MyHeavyApp", "custom-helper"]

        // Seed leak history that would otherwise trigger a leak alert
        let history: [String: [ProcessHistoryPoint]] = [
            "MyHeavyApp": (0..<6).map { i in
                ProcessHistoryPoint(
                    timestamp: base.addingTimeInterval(Double(i) * 1800),
                    footprintBytes: UInt64((500 + i * 100) * 1_048_576)
                )
            }
        ]
        let analyzer = HygieneAnalyzer(initialHistory: history)
        let mem = SystemMemorySnapshot(
            timestamp: now,
            totalBytes: 24 * 1_073_741_824,
            pageSize: 16_384,
            freeBytes: 8 * 1_073_741_824,
            activeBytes: 8 * 1_073_741_824,
            inactiveBytes: 4 * 1_073_741_824,
            wiredBytes: 2 * 1_073_741_824,
            compressedBytes: 1 * 1_073_741_824,
            compressedUncompressedBytes: 2 * 1_073_741_824,
            speculativeBytes: 0,
            purgeableBytes: 0,
            swapTotalBytes: 1_073_741_824,
            swapUsedBytes: 0,
            compressions: 0,
            decompressions: 0,
            swapins: 0,
            swapouts: 0,
            uptimeSeconds: 3600,
            loadAverage1m: 1.0,
            loadAverage5m: 1.0,
            loadAverage15m: 1.0,
            kernelPressure: .normal
        )

        let heavyApp = ProcessSample(
            pid: 9001,
            ppid: 1,
            uid: 501,
            name: "MyHeavyApp",
            path: "/Applications/MyHeavyApp.app/Contents/MacOS/MyHeavyApp",
            bundleName: "MyHeavyApp",
            groupName: "MyHeavyApp",
            footprintBytes: 1_200 * 1_048_576,
            residentBytes: 1_000 * 1_048_576,
            cpuSeconds: 200,
            cpuPercent: 25.0,
            idleWakeupsTotal: 1_000_000,
            idleWakeupsPerSecond: 900.0,
            startTime: base,
            isSystemOwned: false
        )
        let helper = ProcessSample(
            pid: 9002,
            ppid: 1,
            uid: 501,
            name: "custom-helper",
            path: "/Users/test/.local/bin/custom-helper-bridge",
            bundleName: nil,
            groupName: "custom-helper",
            footprintBytes: 300 * 1_048_576,
            residentBytes: 200 * 1_048_576,
            cpuSeconds: 50,
            cpuPercent: 5.0,
            idleWakeupsTotal: 500_000,
            idleWakeupsPerSecond: 600.0,
            startTime: base,
            isSystemOwned: false
        )

        var snap = analyzer.analyze(
            memory: mem,
            processes: [heavyApp, helper],
            userLaunchdPids: [],
            stuckSleepAssertions: [],
            systemExtensions: SystemExtensionSummary(),
            config: cfg,
            daemonPid: nil,
            now: now
        )
        // Run 3 samples to ensure even sustained wakeups remain suppressed
        for step in 1...2 {
            snap = analyzer.analyze(
                memory: mem,
                processes: [heavyApp, helper],
                userLaunchdPids: [],
                stuckSleepAssertions: [],
                systemExtensions: SystemExtensionSummary(),
                config: cfg,
                daemonPid: nil,
                now: now.addingTimeInterval(Double(step) * 10)
            )
        }

        #expect(snap.alerts.isEmpty)
        #expect(snap.orphans.isEmpty)
        #expect(snap.appGroups.allSatisfy { $0.isProtected && $0.remediation == .none })
        #expect(ActionEngine().isProtected(processName: "MyHeavyApp", config: cfg))
    }

    @Test("Non-critical pressure warning downgrades to info while a heavy ignored app runs, but critical still alerts")
    func pressureWarningQuietWhileHeavyIgnoredAppRuns() {
        let now = Date()
        var cfg = MemGuardConfig.default
        cfg.ignoredProcesses = ["Heavy3DApp"]
        cfg.suppressPressureAlertsWhenIgnoredAppActive = true

        let heavyProc = ProcessSample(
            pid: 9100,
            ppid: 1,
            uid: 501,
            name: "Heavy3DApp",
            path: "/Applications/Heavy3DApp.app/Contents/MacOS/Heavy3DApp",
            bundleName: "Heavy3DApp",
            groupName: "Heavy3DApp",
            footprintBytes: 3_000 * 1_048_576,
            residentBytes: 2_800 * 1_048_576,
            cpuSeconds: 50,
            cpuPercent: 10,
            idleWakeupsTotal: 1_000,
            idleWakeupsPerSecond: 10,
            startTime: now.addingTimeInterval(-300),
            isSystemOwned: false
        )

        let warningMem = SystemMemorySnapshot(
            timestamp: now,
            totalBytes: 24 * 1_073_741_824,
            pageSize: 16_384,
            freeBytes: 1 * 1_073_741_824,
            activeBytes: 14 * 1_073_741_824,
            inactiveBytes: 3 * 1_073_741_824,
            wiredBytes: 3 * 1_073_741_824,
            compressedBytes: 3 * 1_073_741_824,
            compressedUncompressedBytes: 6 * 1_073_741_824,
            speculativeBytes: 0,
            purgeableBytes: 0,
            swapTotalBytes: 2 * 1_073_741_824,
            swapUsedBytes: 512 * 1_048_576,
            compressions: 0,
            decompressions: 0,
            swapins: 0,
            swapouts: 0,
            uptimeSeconds: 3600,
            loadAverage1m: 2.0,
            loadAverage5m: 2.0,
            loadAverage15m: 2.0,
            kernelPressure: .normal
        )

        let analyzer = HygieneAnalyzer()
        let warnSnap = analyzer.analyze(
            memory: warningMem,
            processes: [heavyProc],
            userLaunchdPids: [],
            stuckSleepAssertions: [],
            systemExtensions: SystemExtensionSummary(),
            config: cfg,
            daemonPid: nil,
            now: now
        )
        let warnAlert = warnSnap.alerts.first(where: { $0.kind == .memoryPressure })
        #expect(warnAlert?.severity == .info)

        let criticalMem = SystemMemorySnapshot(
            timestamp: now,
            totalBytes: 24 * 1_073_741_824,
            pageSize: 16_384,
            freeBytes: 512 * 1_048_576,
            activeBytes: 16 * 1_073_741_824,
            inactiveBytes: 1 * 1_073_741_824,
            wiredBytes: 3 * 1_073_741_824,
            compressedBytes: 3_500 * 1_048_576,
            compressedUncompressedBytes: 7 * 1_073_741_824,
            speculativeBytes: 0,
            purgeableBytes: 0,
            swapTotalBytes: 6 * 1_073_741_824,
            swapUsedBytes: 4_500 * 1_048_576,
            compressions: 0,
            decompressions: 0,
            swapins: 0,
            swapouts: 0,
            uptimeSeconds: 3600,
            loadAverage1m: 4.0,
            loadAverage5m: 4.0,
            loadAverage15m: 4.0,
            kernelPressure: .critical
        )
        let critSnap = analyzer.analyze(
            memory: criticalMem,
            processes: [heavyProc],
            userLaunchdPids: [],
            stuckSleepAssertions: [],
            systemExtensions: SystemExtensionSummary(),
            config: cfg,
            daemonPid: nil,
            now: now
        )
        let critAlert = critSnap.alerts.first(where: { $0.kind == .memoryPressure })
        #expect(critAlert?.severity == .critical)
    }
}
