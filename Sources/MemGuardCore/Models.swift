import Foundation

public enum MemoryPressureLevel: String, Codable, CaseIterable, Sendable {
    case normal
    case warning
    case critical

    public var displayName: String {
        switch self {
        case .normal: return "Normal"
        case .warning: return "Elevated"
        case .critical: return "Critical"
        }
    }
}

public enum AlertSeverity: String, Codable, Comparable, Sendable {
    case info
    case warning
    case critical

    private var rank: Int {
        switch self {
        case .info: return 0
        case .warning: return 1
        case .critical: return 2
        }
    }

    public static func < (lhs: AlertSeverity, rhs: AlertSeverity) -> Bool {
        lhs.rank < rhs.rank
    }
}

public enum AlertKind: String, Codable, Sendable {
    case memoryPressure
    case swapHigh
    case memoryLeak
    case daemonBloat
    case orphanProcess
    case highWakeups
    case stuckSleepAssertion
    case pendingSystemExtensions
    case rebootRecommended
}

public enum RemediationKind: String, Codable, Sendable {
    case none
    case terminateProcess
    case recycleUserProcess
    case restartRootDaemon
    case quitApplication
    case enableDevMode
    case rebootAdvice
}

public struct SystemMemorySnapshot: Codable, Equatable, Sendable {
    public let timestamp: Date
    public let totalBytes: UInt64
    public let pageSize: UInt64
    public let freeBytes: UInt64
    public let activeBytes: UInt64
    public let inactiveBytes: UInt64
    public let wiredBytes: UInt64
    public let compressedBytes: UInt64
    public let compressedUncompressedBytes: UInt64
    public let speculativeBytes: UInt64
    public let purgeableBytes: UInt64
    public let swapTotalBytes: UInt64
    public let swapUsedBytes: UInt64
    public let compressions: UInt64
    public let decompressions: UInt64
    public let swapins: UInt64
    public let swapouts: UInt64
    public let uptimeSeconds: TimeInterval
    public let loadAverage1m: Double
    public let loadAverage5m: Double
    public let loadAverage15m: Double
    public let kernelPressure: MemoryPressureLevel

    public init(
        timestamp: Date,
        totalBytes: UInt64,
        pageSize: UInt64,
        freeBytes: UInt64,
        activeBytes: UInt64,
        inactiveBytes: UInt64,
        wiredBytes: UInt64,
        compressedBytes: UInt64,
        compressedUncompressedBytes: UInt64,
        speculativeBytes: UInt64,
        purgeableBytes: UInt64,
        swapTotalBytes: UInt64,
        swapUsedBytes: UInt64,
        compressions: UInt64,
        decompressions: UInt64,
        swapins: UInt64,
        swapouts: UInt64,
        uptimeSeconds: TimeInterval,
        loadAverage1m: Double,
        loadAverage5m: Double,
        loadAverage15m: Double,
        kernelPressure: MemoryPressureLevel
    ) {
        self.timestamp = timestamp
        self.totalBytes = totalBytes
        self.pageSize = pageSize
        self.freeBytes = freeBytes
        self.activeBytes = activeBytes
        self.inactiveBytes = inactiveBytes
        self.wiredBytes = wiredBytes
        self.compressedBytes = compressedBytes
        self.compressedUncompressedBytes = compressedUncompressedBytes
        self.speculativeBytes = speculativeBytes
        self.purgeableBytes = purgeableBytes
        self.swapTotalBytes = swapTotalBytes
        self.swapUsedBytes = swapUsedBytes
        self.compressions = compressions
        self.decompressions = decompressions
        self.swapins = swapins
        self.swapouts = swapouts
        self.uptimeSeconds = uptimeSeconds
        self.loadAverage1m = loadAverage1m
        self.loadAverage5m = loadAverage5m
        self.loadAverage15m = loadAverage15m
        self.kernelPressure = kernelPressure
    }

    /// Bytes that are truly occupied (active + wired + compressed).
    public var usedBytes: UInt64 {
        let sum = activeBytes &+ wiredBytes &+ compressedBytes
        return min(sum, totalBytes)
    }

    /// Approximate macOS free/reclaimable percentage (similar to `memory_pressure`).
    public var freePercent: Int {
        guard totalBytes > 0 else { return 0 }
        let available = freeBytes &+ inactiveBytes &+ purgeableBytes &+ speculativeBytes
        let clamped = min(available, totalBytes)
        return Int((Double(clamped) / Double(totalBytes)) * 100.0)
    }

    /// Effective pressure combining kernel notification + realistic macOS thresholds.
    /// macOS intentionally keeps RAM populated; low free % alone without swap or heavy compression is normal.
    public var effectivePressure: MemoryPressureLevel {
        if kernelPressure == .critical { return .critical }
        let swapGiB = Double(swapUsedBytes) / 1_073_741_824.0
        let compressorRatio = totalBytes > 0 ? Double(compressedBytes) / Double(totalBytes) : 0
        if freePercent <= 10 || swapGiB >= 4.0 || compressorRatio >= 0.40 {
            return .critical
        }
        if kernelPressure == .warning || freePercent <= 20 || swapGiB >= 1.5 || (compressorRatio >= 0.30 && freePercent <= 28) {
            return .warning
        }
        return .normal
    }

    public var uptimeDays: Double {
        uptimeSeconds / 86_400.0
    }
}

public struct ProcessSample: Codable, Identifiable, Equatable, Sendable {
    public var id: Int32 { pid }
    public let pid: Int32
    public let ppid: Int32
    public let uid: UInt32
    public let name: String
    public let path: String
    public let bundleName: String?
    public let groupName: String
    public let footprintBytes: UInt64
    public let residentBytes: UInt64
    public let cpuSeconds: Double
    public let cpuPercent: Double
    public let idleWakeupsTotal: UInt64
    public let idleWakeupsPerSecond: Double
    public let startTime: Date
    public let isSystemOwned: Bool

    public init(
        pid: Int32,
        ppid: Int32,
        uid: UInt32,
        name: String,
        path: String,
        bundleName: String?,
        groupName: String,
        footprintBytes: UInt64,
        residentBytes: UInt64,
        cpuSeconds: Double,
        cpuPercent: Double,
        idleWakeupsTotal: UInt64,
        idleWakeupsPerSecond: Double,
        startTime: Date,
        isSystemOwned: Bool
    ) {
        self.pid = pid
        self.ppid = ppid
        self.uid = uid
        self.name = name
        self.path = path
        self.bundleName = bundleName
        self.groupName = groupName
        self.footprintBytes = footprintBytes
        self.residentBytes = residentBytes
        self.cpuSeconds = cpuSeconds
        self.cpuPercent = cpuPercent
        self.idleWakeupsTotal = idleWakeupsTotal
        self.idleWakeupsPerSecond = idleWakeupsPerSecond
        self.startTime = startTime
        self.isSystemOwned = isSystemOwned
    }

    public func ageSeconds(relativeTo now: Date = Date()) -> TimeInterval {
        max(0, now.timeIntervalSince(startTime))
    }
}

public struct AppMemoryGroup: Codable, Identifiable, Equatable, Sendable {
    public var id: String { name }
    public let name: String
    public let processCount: Int
    public let primaryPid: Int32
    public let footprintBytes: UInt64
    public let residentBytes: UInt64
    public let cpuPercent: Double
    public let idleWakeupsPerSecond: Double
    public let growthMBPerHour: Double?
    public let isSystemDaemon: Bool
    public let isProtected: Bool
    public let remediation: RemediationKind
    public let rootDaemonLabel: String?

    public init(
        name: String,
        processCount: Int,
        primaryPid: Int32,
        footprintBytes: UInt64,
        residentBytes: UInt64,
        cpuPercent: Double,
        idleWakeupsPerSecond: Double,
        growthMBPerHour: Double?,
        isSystemDaemon: Bool,
        isProtected: Bool,
        remediation: RemediationKind,
        rootDaemonLabel: String? = nil
    ) {
        self.name = name
        self.processCount = processCount
        self.primaryPid = primaryPid
        self.footprintBytes = footprintBytes
        self.residentBytes = residentBytes
        self.cpuPercent = cpuPercent
        self.idleWakeupsPerSecond = idleWakeupsPerSecond
        self.growthMBPerHour = growthMBPerHour
        self.isSystemDaemon = isSystemDaemon
        self.isProtected = isProtected
        self.remediation = remediation
        self.rootDaemonLabel = rootDaemonLabel
    }
}

public struct OrphanFinding: Codable, Identifiable, Equatable, Sendable {
    public var id: Int32 { pid }
    public let pid: Int32
    public let name: String
    public let path: String
    public let footprintBytes: UInt64
    public let ageSeconds: TimeInterval
    public let idleWakeupsPerSecond: Double
    public let cpuPercent: Double
    public let reason: String

    public init(
        pid: Int32,
        name: String,
        path: String,
        footprintBytes: UInt64,
        ageSeconds: TimeInterval,
        idleWakeupsPerSecond: Double,
        cpuPercent: Double,
        reason: String
    ) {
        self.pid = pid
        self.name = name
        self.path = path
        self.footprintBytes = footprintBytes
        self.ageSeconds = ageSeconds
        self.idleWakeupsPerSecond = idleWakeupsPerSecond
        self.cpuPercent = cpuPercent
        self.reason = reason
    }
}

public struct SleepAssertionFinding: Codable, Identifiable, Equatable, Sendable {
    public var id: String { "\(pid)-\(assertionType)-\(name)" }
    public let pid: Int32
    public let processName: String
    public let assertionType: String
    public let name: String
    public let durationSeconds: TimeInterval

    public init(
        pid: Int32,
        processName: String,
        assertionType: String,
        name: String,
        durationSeconds: TimeInterval
    ) {
        self.pid = pid
        self.processName = processName
        self.assertionType = assertionType
        self.name = name
        self.durationSeconds = durationSeconds
    }
}

public struct SystemExtensionSummary: Codable, Equatable, Sendable {
    public let activeCount: Int
    public let pendingUninstallCount: Int
    public let pendingNames: [String]

    public init(activeCount: Int = 0, pendingUninstallCount: Int = 0, pendingNames: [String] = []) {
        self.activeCount = activeCount
        self.pendingUninstallCount = pendingUninstallCount
        self.pendingNames = pendingNames
    }
}

public struct HygieneAlert: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let kind: AlertKind
    public let severity: AlertSeverity
    public let title: String
    public let detail: String
    public let targetPid: Int32?
    public let targetName: String?
    public let remediation: RemediationKind
    public let rootDaemonLabel: String?

    public init(
        id: String,
        kind: AlertKind,
        severity: AlertSeverity,
        title: String,
        detail: String,
        targetPid: Int32? = nil,
        targetName: String? = nil,
        remediation: RemediationKind = .none,
        rootDaemonLabel: String? = nil
    ) {
        self.id = id
        self.kind = kind
        self.severity = severity
        self.title = title
        self.detail = detail
        self.targetPid = targetPid
        self.targetName = targetName
        self.remediation = remediation
        self.rootDaemonLabel = rootDaemonLabel
    }
}

public struct HygieneSnapshot: Codable, Equatable, Sendable {
    public let generatedAt: Date
    public let daemonPid: Int32?
    public let memory: SystemMemorySnapshot
    public let appGroups: [AppMemoryGroup]
    public let topWakeupProcesses: [ProcessSample]
    public let orphans: [OrphanFinding]
    public let stuckSleepAssertions: [SleepAssertionFinding]
    public let systemExtensions: SystemExtensionSummary
    public let alerts: [HygieneAlert]
    public let healthScore: Int
    public let rebootRecommended: Bool
    public let rebootReasons: [String]

    public init(
        generatedAt: Date,
        daemonPid: Int32?,
        memory: SystemMemorySnapshot,
        appGroups: [AppMemoryGroup],
        topWakeupProcesses: [ProcessSample],
        orphans: [OrphanFinding],
        stuckSleepAssertions: [SleepAssertionFinding],
        systemExtensions: SystemExtensionSummary,
        alerts: [HygieneAlert],
        healthScore: Int,
        rebootRecommended: Bool,
        rebootReasons: [String]
    ) {
        self.generatedAt = generatedAt
        self.daemonPid = daemonPid
        self.memory = memory
        self.appGroups = appGroups
        self.topWakeupProcesses = topWakeupProcesses
        self.orphans = orphans
        self.stuckSleepAssertions = stuckSleepAssertions
        self.systemExtensions = systemExtensions
        self.alerts = alerts
        self.healthScore = healthScore
        self.rebootRecommended = rebootRecommended
        self.rebootReasons = rebootReasons
    }
}

public struct ProcessHistoryPoint: Codable, Equatable, Sendable {
    public let timestamp: Date
    public let footprintBytes: UInt64

    public init(timestamp: Date, footprintBytes: UInt64) {
        self.timestamp = timestamp
        self.footprintBytes = footprintBytes
    }
}

public struct DevModeState: Codable, Equatable, Sendable {
    public var active: Bool
    public var activatedAt: Date?
    public var closedBundleIdentifiers: [String]
    public var closedAppNames: [String]

    public init(
        active: Bool = false,
        activatedAt: Date? = nil,
        closedBundleIdentifiers: [String] = [],
        closedAppNames: [String] = []
    ) {
        self.active = active
        self.activatedAt = activatedAt
        self.closedBundleIdentifiers = closedBundleIdentifiers
        self.closedAppNames = closedAppNames
    }
}

public struct MemGuardConfig: Codable, Equatable, Sendable {
    public var pollIntervalSeconds: Int
    public var slowProbeIntervalSeconds: Int
    public var notifyEnabled: Bool
    public var notificationCooldownMinutes: Int
    public var autoRecycleSafeUserDaemons: Bool
    public var autoTerminateOrphans: Bool
    public var suppressPressureAlertsWhenIgnoredAppActive: Bool
    public var swapWarningMB: Int
    public var daemonBloatThresholdMB: Int
    public var leakSlopeThresholdMBPerHour: Double
    public var orphanMinAgeMinutes: Int
    public var highWakeupThresholdPerSecond: Double
    public var stuckAssertionHours: Double
    public var rebootUptimeDaysThreshold: Double
    public var devModeApps: [String]
    public var ignoredProcesses: [String]
    public var protectedProcessNames: [String]
    public var safeRecycleUserProcesses: [String]
    public var orphanPatternSubstrings: [String]
    public var knownRootDaemons: [String: String]

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = MemGuardConfig.default
        pollIntervalSeconds = try c.decodeIfPresent(Int.self, forKey: .pollIntervalSeconds) ?? d.pollIntervalSeconds
        slowProbeIntervalSeconds = try c.decodeIfPresent(Int.self, forKey: .slowProbeIntervalSeconds) ?? d.slowProbeIntervalSeconds
        notifyEnabled = try c.decodeIfPresent(Bool.self, forKey: .notifyEnabled) ?? d.notifyEnabled
        notificationCooldownMinutes = try c.decodeIfPresent(Int.self, forKey: .notificationCooldownMinutes) ?? d.notificationCooldownMinutes
        autoRecycleSafeUserDaemons = try c.decodeIfPresent(Bool.self, forKey: .autoRecycleSafeUserDaemons) ?? d.autoRecycleSafeUserDaemons
        autoTerminateOrphans = try c.decodeIfPresent(Bool.self, forKey: .autoTerminateOrphans) ?? d.autoTerminateOrphans
        suppressPressureAlertsWhenIgnoredAppActive = try c.decodeIfPresent(Bool.self, forKey: .suppressPressureAlertsWhenIgnoredAppActive) ?? d.suppressPressureAlertsWhenIgnoredAppActive
        swapWarningMB = try c.decodeIfPresent(Int.self, forKey: .swapWarningMB) ?? d.swapWarningMB
        daemonBloatThresholdMB = try c.decodeIfPresent(Int.self, forKey: .daemonBloatThresholdMB) ?? d.daemonBloatThresholdMB
        leakSlopeThresholdMBPerHour = try c.decodeIfPresent(Double.self, forKey: .leakSlopeThresholdMBPerHour) ?? d.leakSlopeThresholdMBPerHour
        orphanMinAgeMinutes = try c.decodeIfPresent(Int.self, forKey: .orphanMinAgeMinutes) ?? d.orphanMinAgeMinutes
        highWakeupThresholdPerSecond = try c.decodeIfPresent(Double.self, forKey: .highWakeupThresholdPerSecond) ?? d.highWakeupThresholdPerSecond
        stuckAssertionHours = try c.decodeIfPresent(Double.self, forKey: .stuckAssertionHours) ?? d.stuckAssertionHours
        rebootUptimeDaysThreshold = try c.decodeIfPresent(Double.self, forKey: .rebootUptimeDaysThreshold) ?? d.rebootUptimeDaysThreshold
        devModeApps = try c.decodeIfPresent([String].self, forKey: .devModeApps) ?? d.devModeApps
        ignoredProcesses = try c.decodeIfPresent([String].self, forKey: .ignoredProcesses) ?? d.ignoredProcesses
        protectedProcessNames = try c.decodeIfPresent([String].self, forKey: .protectedProcessNames) ?? d.protectedProcessNames
        safeRecycleUserProcesses = try c.decodeIfPresent([String].self, forKey: .safeRecycleUserProcesses) ?? d.safeRecycleUserProcesses
        orphanPatternSubstrings = try c.decodeIfPresent([String].self, forKey: .orphanPatternSubstrings) ?? d.orphanPatternSubstrings
        knownRootDaemons = try c.decodeIfPresent([String: String].self, forKey: .knownRootDaemons) ?? d.knownRootDaemons
    }

    public init(
        pollIntervalSeconds: Int,
        slowProbeIntervalSeconds: Int,
        notifyEnabled: Bool,
        notificationCooldownMinutes: Int,
        autoRecycleSafeUserDaemons: Bool,
        autoTerminateOrphans: Bool,
        suppressPressureAlertsWhenIgnoredAppActive: Bool,
        swapWarningMB: Int,
        daemonBloatThresholdMB: Int,
        leakSlopeThresholdMBPerHour: Double,
        orphanMinAgeMinutes: Int,
        highWakeupThresholdPerSecond: Double,
        stuckAssertionHours: Double,
        rebootUptimeDaysThreshold: Double,
        devModeApps: [String],
        ignoredProcesses: [String],
        protectedProcessNames: [String],
        safeRecycleUserProcesses: [String],
        orphanPatternSubstrings: [String],
        knownRootDaemons: [String: String]
    ) {
        self.pollIntervalSeconds = pollIntervalSeconds
        self.slowProbeIntervalSeconds = slowProbeIntervalSeconds
        self.notifyEnabled = notifyEnabled
        self.notificationCooldownMinutes = notificationCooldownMinutes
        self.autoRecycleSafeUserDaemons = autoRecycleSafeUserDaemons
        self.autoTerminateOrphans = autoTerminateOrphans
        self.suppressPressureAlertsWhenIgnoredAppActive = suppressPressureAlertsWhenIgnoredAppActive
        self.swapWarningMB = swapWarningMB
        self.daemonBloatThresholdMB = daemonBloatThresholdMB
        self.leakSlopeThresholdMBPerHour = leakSlopeThresholdMBPerHour
        self.orphanMinAgeMinutes = orphanMinAgeMinutes
        self.highWakeupThresholdPerSecond = highWakeupThresholdPerSecond
        self.stuckAssertionHours = stuckAssertionHours
        self.rebootUptimeDaysThreshold = rebootUptimeDaysThreshold
        self.devModeApps = devModeApps
        self.ignoredProcesses = ignoredProcesses
        self.protectedProcessNames = protectedProcessNames
        self.safeRecycleUserProcesses = safeRecycleUserProcesses
        self.orphanPatternSubstrings = orphanPatternSubstrings
        self.knownRootDaemons = knownRootDaemons
    }

    public static let `default` = MemGuardConfig(
        pollIntervalSeconds: 10,
        slowProbeIntervalSeconds: 300,
        notifyEnabled: true,
        notificationCooldownMinutes: 45,
        autoRecycleSafeUserDaemons: false,
        autoTerminateOrphans: false,
        suppressPressureAlertsWhenIgnoredAppActive: true,
        swapWarningMB: 2048,
        daemonBloatThresholdMB: 900,
        leakSlopeThresholdMBPerHour: 25.0,
        orphanMinAgeMinutes: 60,
        highWakeupThresholdPerSecond: 400.0,
        stuckAssertionHours: 6.0,
        rebootUptimeDaysThreshold: 14.0,
        devModeApps: [
            "Microsoft Teams",
            "Microsoft Outlook",
            "Signal",
            "App Store",
            "Obsidian",
            "Slack",
            "Discord"
        ],
        ignoredProcesses: [],
        protectedProcessNames: [
            "kernel_task",
            "launchd",
            "WindowServer",
            "loginwindow",
            "wdavdaemon",
            "wdavdaemon_unprivileged",
            "wdavdaemon_enterprise",
            "epsext",
            "netext",
            "dlpdaemon",
            "endpointsecurityd",
            "MacMemGuard",
            "memguardd"
        ],
        safeRecycleUserProcesses: [
            "Finder",
            "Siri AI",
            "ControlCenter",
            "NotificationCenter",
            "LogiPluginService",
            "spotlightknowledged"
        ],
        orphanPatternSubstrings: [
            "vite",
            "esbuild",
            "webpack",
            "-bridge",
            "_replay",
            "target/debug/",
            "/tmp/",
            "node_modules/.bin/"
        ],
        knownRootDaemons: [
            "CloudflareWARP": "system/com.cloudflare.1dot1dot1dot1.macos.warp.daemon"
        ]
    )
}

public enum ByteFormat {
    public static func format(_ bytes: UInt64) -> String {
        let gib = Double(bytes) / 1_073_741_824.0
        if gib >= 1.0 {
            return String(format: "%.2f GB", gib)
        }
        let mib = Double(bytes) / 1_048_576.0
        if mib >= 1.0 {
            return String(format: "%.0f MB", mib)
        }
        let kib = Double(bytes) / 1024.0
        return String(format: "%.0f KB", kib)
    }

    public static func formatDuration(_ seconds: TimeInterval) -> String {
        let total = Int(max(0, seconds))
        let days = total / 86_400
        let hours = (total % 86_400) / 3600
        let minutes = (total % 3600) / 60
        if days > 0 {
            return "\(days)d \(hours)h"
        }
        if hours > 0 {
            return "\(hours)h \(minutes)m"
        }
        return "\(minutes)m"
    }
}
