import Foundation

public final class HygieneAnalyzer {
    private var history: [String: [ProcessHistoryPoint]]
    private var sustainedHighWakeupCounts: [Int32: Int] = [:]
    private let maxHistoryWindowSeconds: TimeInterval = 48 * 3600
    private let maxPointsPerGroup: Int = 720
    private let minSampleSpacingSeconds: TimeInterval = 60

    public init(initialHistory: [String: [ProcessHistoryPoint]] = [:]) {
        self.history = initialHistory
    }

    public func exportHistory() -> [String: [ProcessHistoryPoint]] {
        history
    }

    public func analyze(
        memory: SystemMemorySnapshot,
        processes: [ProcessSample],
        userLaunchdPids: Set<Int32>,
        stuckSleepAssertions: [SleepAssertionFinding],
        systemExtensions: SystemExtensionSummary,
        config: MemGuardConfig,
        daemonPid: Int32?,
        now: Date = Date()
    ) -> HygieneSnapshot {
        // 1. Aggregate processes into App / Daemon groups
        var grouped: [String: [ProcessSample]] = [:]
        for p in processes {
            grouped[p.groupName, default: []].append(p)
        }

        let protectedSet = Set(config.protectedProcessNames.map { $0.lowercased() })
        let safeRecycleSet = Set(config.safeRecycleUserProcesses.map { $0.lowercased() })
        let ignoredPatterns = config.ignoredProcesses
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }

        func isIgnored(_ text: String) -> Bool {
            let lower = text.lowercased()
            return ignoredPatterns.contains { lower.contains($0) }
        }

        // Update history for significant groups (>= 50 MB)
        for (group, members) in grouped {
            let totalFootprint = members.reduce(UInt64(0)) { $0 &+ $1.footprintBytes }
            if totalFootprint >= 50 * 1_048_576 {
                recordHistory(group: group, footprint: totalFootprint, at: now)
            }
        }
        pruneHistory(now: now)

        var appGroups: [AppMemoryGroup] = []
        for (group, members) in grouped {
            let totalFootprint = members.reduce(UInt64(0)) { $0 &+ $1.footprintBytes }
            let totalResident = members.reduce(UInt64(0)) { $0 &+ $1.residentBytes }
            let totalCPU = members.reduce(0.0) { $0 + $1.cpuPercent }
            let totalWakeups = members.reduce(0.0) { $0 + $1.idleWakeupsPerSecond }
            guard let primary = members.max(by: { $0.footprintBytes < $1.footprintBytes }) else { continue }

            let lowerGroup = group.lowercased()
            let groupIgnored = isIgnored(group) ||
                members.contains(where: { isIgnored($0.name) || isIgnored($0.path) })
            let isProtected = groupIgnored ||
                protectedSet.contains(lowerGroup) ||
                members.contains(where: { protectedSet.contains($0.name.lowercased()) })
            let isAppHostedXPC = lowerGroup == "webkit webview" ||
                primary.path.contains("/WebKit.framework/") ||
                primary.name.hasPrefix("com.apple.WebKit.") ||
                primary.path.contains(".xpc/")
            let isSystemDaemon = !isAppHostedXPC && (
                primary.isSystemOwned ||
                primary.path.hasPrefix("/System/") ||
                primary.path.hasPrefix("/usr/") ||
                config.knownRootDaemons[group] != nil
            )

            let rootLabel = config.knownRootDaemons[group]
            let remediation: RemediationKind
            if isProtected {
                remediation = .none
            } else if rootLabel != nil {
                remediation = .restartRootDaemon
            } else if safeRecycleSet.contains(lowerGroup) || safeRecycleSet.contains(primary.name.lowercased()) {
                remediation = .recycleUserProcess
            } else if !isSystemDaemon && primary.bundleName != nil {
                remediation = .quitApplication
            } else if !isSystemDaemon {
                remediation = .terminateProcess
            } else {
                remediation = .none
            }

            let slope = computeGrowthMBPerHour(for: group)
            appGroups.append(
                AppMemoryGroup(
                    name: group,
                    processCount: members.count,
                    primaryPid: primary.pid,
                    footprintBytes: totalFootprint,
                    residentBytes: totalResident,
                    cpuPercent: totalCPU,
                    idleWakeupsPerSecond: totalWakeups,
                    growthMBPerHour: slope,
                    isSystemDaemon: isSystemDaemon,
                    isProtected: isProtected,
                    remediation: remediation,
                    rootDaemonLabel: rootLabel
                )
            )
        }
        appGroups.sort { $0.footprintBytes > $1.footprintBytes }

        // 2. Detect suspected orphaned user dev/sensor processes
        let orphans = detectOrphans(
            processes: processes,
            userLaunchdPids: userLaunchdPids,
            config: config,
            now: now
        )

        // 3. Top wakeup processes
        let topWakeups = processes
            .filter { $0.idleWakeupsPerSecond >= 1.0 || $0.idleWakeupsTotal >= 100_000 }
            .sorted { lhs, rhs in
                if abs(lhs.idleWakeupsPerSecond - rhs.idleWakeupsPerSecond) > 0.5 {
                    return lhs.idleWakeupsPerSecond > rhs.idleWakeupsPerSecond
                }
                return lhs.idleWakeupsTotal > rhs.idleWakeupsTotal
            }
            .prefix(12)
            .map { $0 }

        // 4. Synthesize alerts & reboot advice
        var alerts: [HygieneAlert] = []
        var rebootReasons: [String] = []
        var healthPenalty = 0

        let heavyIgnoredAppActive = config.suppressPressureAlertsWhenIgnoredAppActive &&
            !ignoredPatterns.isEmpty &&
            appGroups.contains { group in
                guard group.footprintBytes >= 512 * 1_048_576 else { return false }
                return isIgnored(group.name) ||
                    (grouped[group.name]?.contains(where: { isIgnored($0.name) || isIgnored($0.path) }) ?? false)
            }

        let pressure = memory.effectivePressure
        if pressure == .critical {
            healthPenalty += 35
            alerts.append(
                HygieneAlert(
                    id: "memory-pressure-critical",
                    kind: .memoryPressure,
                    severity: .critical,
                    title: "Critical memory pressure (\(memory.freePercent)% free)",
                    detail: "Compressor holds \(ByteFormat.format(memory.compressedBytes)) and swap is \(ByteFormat.format(memory.swapUsedBytes)). Consider enabling Dev Mode or quitting heavy apps.",
                    remediation: .enableDevMode
                )
            )
        } else if pressure == .warning {
            healthPenalty += heavyIgnoredAppActive ? 5 : 15
            alerts.append(
                HygieneAlert(
                    id: "memory-pressure-warning",
                    kind: .memoryPressure,
                    severity: heavyIgnoredAppActive ? .info : .warning,
                    title: "Elevated memory pressure (\(memory.freePercent)% free)",
                    detail: heavyIgnoredAppActive
                        ? "Compressor uses \(ByteFormat.format(memory.compressedBytes)); swap is \(ByteFormat.format(memory.swapUsedBytes)) (quiet while an ignored heavy app is active)."
                        : "Compressor uses \(ByteFormat.format(memory.compressedBytes)); swap is \(ByteFormat.format(memory.swapUsedBytes)).",
                    remediation: .enableDevMode
                )
            )
        }

        let swapMB = Int(memory.swapUsedBytes / 1_048_576)
        if swapMB >= config.swapWarningMB {
            healthPenalty += 10
            alerts.append(
                HygieneAlert(
                    id: "swap-high",
                    kind: .swapHigh,
                    severity: swapMB >= config.swapWarningMB * 2 ? .critical : .warning,
                    title: "High swap usage (\(ByteFormat.format(memory.swapUsedBytes)))",
                    detail: "Active paging slows app switching and wears SSD write endurance.",
                    remediation: .enableDevMode
                )
            )
        }

        // Daemon bloat & leak alerts
        let bloatThresholdBytes = UInt64(config.daemonBloatThresholdMB) * 1_048_576
        for group in appGroups.prefix(25) {
            if isIgnored(group.name) ||
               (grouped[group.name]?.contains(where: { isIgnored($0.name) || isIgnored($0.path) }) ?? false) {
                continue
            }
            if let slope = group.growthMBPerHour,
               slope >= config.leakSlopeThresholdMBPerHour,
               group.footprintBytes >= 250 * 1_048_576 {
                healthPenalty += 12
                alerts.append(
                    HygieneAlert(
                        id: "leak-\(group.name)",
                        kind: .memoryLeak,
                        severity: slope >= config.leakSlopeThresholdMBPerHour * 2 ? .critical : .warning,
                        title: "Possible memory leak in \(group.name)",
                        detail: "Currently \(ByteFormat.format(group.footprintBytes)), growing at ~\(String(format: "%.0f", slope)) MB/hr.",
                        targetPid: group.primaryPid,
                        targetName: group.name,
                        remediation: group.remediation,
                        rootDaemonLabel: group.rootDaemonLabel
                    )
                )
            } else if group.isSystemDaemon && group.footprintBytes >= bloatThresholdBytes {
                let lower = group.name.lowercased()
                if lower == "loginwindow" || lower == "windowserver" {
                    let threshold: UInt64 = lower == "windowserver" ? 1_000 * 1_048_576 : 600 * 1_048_576
                    if group.footprintBytes >= threshold {
                        healthPenalty += 12
                        rebootReasons.append("\(group.name) bloated to \(ByteFormat.format(group.footprintBytes))")
                        alerts.append(
                            HygieneAlert(
                                id: "bloat-\(group.name)",
                                kind: .daemonBloat,
                                severity: .warning,
                                title: "\(group.name) bloated to \(ByteFormat.format(group.footprintBytes))",
                                detail: "Long-lived macOS session process cannot be recycled safely without logging out or rebooting.",
                                targetPid: group.primaryPid,
                                targetName: group.name,
                                remediation: .rebootAdvice
                            )
                        )
                    }
                } else if lower != "microsoft defender / dlp" {
                    healthPenalty += 8
                    alerts.append(
                        HygieneAlert(
                            id: "bloat-\(group.name)",
                            kind: .daemonBloat,
                            severity: .warning,
                            title: "\(group.name) using \(ByteFormat.format(group.footprintBytes))",
                            detail: "Background service exceeds the \(config.daemonBloatThresholdMB) MB threshold.",
                            targetPid: group.primaryPid,
                            targetName: group.name,
                            remediation: group.remediation,
                            rootDaemonLabel: group.rootDaemonLabel
                        )
                    )
                }
            }
        }

        // Orphan alerts
        for orphan in orphans.prefix(5) {
            healthPenalty += 6
            alerts.append(
                HygieneAlert(
                    id: "orphan-\(orphan.pid)",
                    kind: .orphanProcess,
                    severity: orphan.idleWakeupsPerSecond >= config.highWakeupThresholdPerSecond ? .warning : .info,
                    title: "Orphaned process: \(orphan.name) (PID \(orphan.pid))",
                    detail: "\(orphan.reason) — \(ByteFormat.format(orphan.footprintBytes)), age \(ByteFormat.formatDuration(orphan.ageSeconds)).",
                    targetPid: orphan.pid,
                    targetName: orphan.name,
                    remediation: .terminateProcess
                )
            )
        }

        // High wakeup non-system processes (require 3 consecutive elevated samples to avoid transient burst noise)
        let activePids = Set(processes.map(\.pid))
        for pid in Array(sustainedHighWakeupCounts.keys) where !activePids.contains(pid) {
            sustainedHighWakeupCounts.removeValue(forKey: pid)
        }
        for proc in processes {
            if !proc.isSystemOwned && proc.idleWakeupsPerSecond >= config.highWakeupThresholdPerSecond {
                sustainedHighWakeupCounts[proc.pid, default: 0] += 1
            } else {
                sustainedHighWakeupCounts.removeValue(forKey: proc.pid)
            }
        }
        for proc in topWakeups where !proc.isSystemOwned && (sustainedHighWakeupCounts[proc.pid] ?? 0) >= 3 {
            if orphans.contains(where: { $0.pid == proc.pid }) { continue }
            if protectedSet.contains(proc.name.lowercased()) { continue }
            if isIgnored(proc.name) || isIgnored(proc.groupName) || isIgnored(proc.path) { continue }
            healthPenalty += 5
            alerts.append(
                HygieneAlert(
                    id: "wakeups-\(proc.pid)",
                    kind: .highWakeups,
                    severity: .warning,
                    title: "Sustained high wakeups: \(proc.name) (\(Int(proc.idleWakeupsPerSecond))/s)",
                    detail: "Frequent CPU wakeups increase latency and battery drain.",
                    targetPid: proc.pid,
                    targetName: proc.name,
                    remediation: proc.bundleName != nil ? .quitApplication : .terminateProcess
                )
            )
        }

        // Stuck sleep assertions
        for assertion in stuckSleepAssertions where !isIgnored(assertion.processName) && !isIgnored(assertion.name) {
            healthPenalty += 8
            alerts.append(
                HygieneAlert(
                    id: "assertion-\(assertion.id)",
                    kind: .stuckSleepAssertion,
                    severity: assertion.durationSeconds >= 24 * 3600 ? .warning : .info,
                    title: "Stuck sleep assertion: \(assertion.processName) (\(ByteFormat.formatDuration(assertion.durationSeconds)))",
                    detail: "\(assertion.assertionType) \"\(assertion.name)\" is preventing idle sleep.",
                    targetPid: assertion.pid,
                    targetName: assertion.processName,
                    remediation: .rebootAdvice
                )
            )
        }

        // Pending terminated system extensions
        if systemExtensions.pendingUninstallCount > 0 {
            healthPenalty += min(12, systemExtensions.pendingUninstallCount * 2)
            rebootReasons.append("\(systemExtensions.pendingUninstallCount) terminated system extension(s) waiting for reboot")
            alerts.append(
                HygieneAlert(
                    id: "sysext-pending",
                    kind: .pendingSystemExtensions,
                    severity: .info,
                    title: "\(systemExtensions.pendingUninstallCount) stale system extension(s) pending reboot",
                    detail: "Old system extension versions cannot finish uninstalling until macOS restarts.",
                    remediation: .rebootAdvice
                )
            )
        }

        // Long uptime check
        if memory.uptimeDays >= config.rebootUptimeDaysThreshold {
            healthPenalty += 10
            rebootReasons.append("Uptime is \(String(format: "%.1f", memory.uptimeDays)) days")
        }

        let rebootRecommended = !rebootReasons.isEmpty && (
            memory.uptimeDays >= config.rebootUptimeDaysThreshold ||
            rebootReasons.count >= 2 ||
            alerts.contains(where: { $0.kind == .daemonBloat && $0.remediation == .rebootAdvice })
        )

        if rebootRecommended {
            alerts.append(
                HygieneAlert(
                    id: "reboot-recommended",
                    kind: .rebootRecommended,
                    severity: memory.uptimeDays >= config.rebootUptimeDaysThreshold * 2 ? .warning : .info,
                    title: "Reboot recommended",
                    detail: rebootReasons.joined(separator: " • "),
                    remediation: .rebootAdvice
                )
            )
        }

        alerts.sort { lhs, rhs in
            if lhs.severity != rhs.severity {
                return lhs.severity > rhs.severity
            }
            return lhs.title < rhs.title
        }

        let score = max(0, min(100, 100 - healthPenalty))

        return HygieneSnapshot(
            generatedAt: now,
            daemonPid: daemonPid,
            memory: memory,
            appGroups: Array(appGroups.prefix(40)),
            topWakeupProcesses: topWakeups,
            orphans: orphans,
            stuckSleepAssertions: stuckSleepAssertions,
            systemExtensions: systemExtensions,
            alerts: alerts,
            healthScore: score,
            rebootRecommended: rebootRecommended,
            rebootReasons: rebootReasons
        )
    }

    public func detectOrphans(
        processes: [ProcessSample],
        userLaunchdPids: Set<Int32>,
        config: MemGuardConfig,
        now: Date = Date()
    ) -> [OrphanFinding] {
        let protectedSet = Set(config.protectedProcessNames.map { $0.lowercased() })
        let ignoredPatterns = config.ignoredProcesses
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
        let patterns = config.orphanPatternSubstrings.map { $0.lowercased() }
        let minAge = TimeInterval(config.orphanMinAgeMinutes * 60)

        var findings: [OrphanFinding] = []
        for p in processes {
            guard !p.isSystemOwned else { continue }
            guard p.ppid == 1 else { continue }
            guard !userLaunchdPids.contains(p.pid) else { continue }
            guard !protectedSet.contains(p.name.lowercased()) else { continue }
            let lowerPath = p.path.lowercased()
            let lowerName = p.name.lowercased()
            let lowerGroup = p.groupName.lowercased()
            if ignoredPatterns.contains(where: { lowerName.contains($0) || lowerPath.contains($0) || lowerGroup.contains($0) }) {
                continue
            }
            // Skip standard macOS apps & system helpers
            if p.path.hasPrefix("/System/") || p.path.hasPrefix("/usr/") { continue }
            if p.path.hasPrefix("/Applications/") && p.bundleName != nil { continue }

            let age = p.ageSeconds(relativeTo: now)

            let matchesPattern = patterns.contains { pat in
                lowerPath.contains(pat) || lowerName.contains(pat)
            }
            let highWakeups = p.idleWakeupsPerSecond >= config.highWakeupThresholdPerSecond
            let largeOldHelper = age >= minAge && p.footprintBytes >= 150 * 1_048_576 && p.bundleName == nil

            if matchesPattern && (age >= minAge || highWakeups) {
                let reason = highWakeups
                    ? "Reparented to PID 1 with \(Int(p.idleWakeupsPerSecond)) idle wakeups/s"
                    : "Reparented dev/helper process running detached from parent"
                findings.append(
                    OrphanFinding(
                        pid: p.pid,
                        name: p.name,
                        path: p.path,
                        footprintBytes: p.footprintBytes,
                        ageSeconds: age,
                        idleWakeupsPerSecond: p.idleWakeupsPerSecond,
                        cpuPercent: p.cpuPercent,
                        reason: reason
                    )
                )
            } else if largeOldHelper {
                findings.append(
                    OrphanFinding(
                        pid: p.pid,
                        name: p.name,
                        path: p.path,
                        footprintBytes: p.footprintBytes,
                        ageSeconds: age,
                        idleWakeupsPerSecond: p.idleWakeupsPerSecond,
                        cpuPercent: p.cpuPercent,
                        reason: "Detached non-app background process holding \(ByteFormat.format(p.footprintBytes))"
                    )
                )
            }
        }

        return findings.sorted { lhs, rhs in
            if abs(lhs.idleWakeupsPerSecond - rhs.idleWakeupsPerSecond) > 5 {
                return lhs.idleWakeupsPerSecond > rhs.idleWakeupsPerSecond
            }
            return lhs.footprintBytes > rhs.footprintBytes
        }
    }

    private func recordHistory(group: String, footprint: UInt64, at now: Date) {
        var series = history[group] ?? []
        if let last = series.last, now.timeIntervalSince(last.timestamp) < minSampleSpacingSeconds {
            return
        }
        series.append(ProcessHistoryPoint(timestamp: now, footprintBytes: footprint))
        if series.count > maxPointsPerGroup {
            series.removeFirst(series.count - maxPointsPerGroup)
        }
        history[group] = series
    }

    private func pruneHistory(now: Date) {
        let cutoff = now.addingTimeInterval(-maxHistoryWindowSeconds)
        for key in Array(history.keys) {
            let filtered = (history[key] ?? []).filter { $0.timestamp >= cutoff }
            if filtered.isEmpty {
                history.removeValue(forKey: key)
            } else {
                history[key] = filtered
            }
        }
    }

    /// Computes linear regression slope in MB/hour if we have >= 4 samples spanning >= 30 minutes
    /// and a positive monotonic-ish upward trend (R^2 >= 0.60).
    public func computeGrowthMBPerHour(for group: String) -> Double? {
        guard let points = history[group], points.count >= 4 else { return nil }
        return Self.estimateGrowthMBPerHour(points: points)
    }

    public static func estimateGrowthMBPerHour(points: [ProcessHistoryPoint]) -> Double? {
        guard points.count >= 4,
              let first = points.first,
              let last = points.last else { return nil }

        let spanSeconds = last.timestamp.timeIntervalSince(first.timestamp)
        guard spanSeconds >= 1800 else { return nil } // need >= 30 min span

        let xs = points.map { $0.timestamp.timeIntervalSince(first.timestamp) / 3600.0 }
        let ys = points.map { Double($0.footprintBytes) / 1_048_576.0 }

        let n = Double(points.count)
        let meanX = xs.reduce(0, +) / n
        let meanY = ys.reduce(0, +) / n

        var covXY = 0.0
        var varX = 0.0
        var varY = 0.0
        for i in 0..<points.count {
            let dx = xs[i] - meanX
            let dy = ys[i] - meanY
            covXY += dx * dy
            varX += dx * dx
            varY += dy * dy
        }
        guard varX > 1e-6 else { return nil }

        let slope = covXY / varX
        if slope <= 0 { return nil }

        let rSquared = varY > 1e-6 ? (covXY * covXY) / (varX * varY) : 0
        guard rSquared >= 0.60 else { return nil }

        // Require actual net growth of at least 20 MB over the window
        guard (ys.last ?? 0) - (ys.first ?? 0) >= 20.0 else { return nil }
        return slope
    }
}
