import Foundation

public enum MemGuardPaths {
    public static let launchAgentLabel = "com.jackskellet.macmemguard.daemon"
    public static let distributedSnapshotNotification = Notification.Name("com.jackskellet.macmemguard.snapshotUpdated")

    public static var appSupportDir: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return base.appendingPathComponent("MacMemGuard", isDirectory: true)
    }

    public static var logsDir: URL {
        let base = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask).first!
        return base.appendingPathComponent("Logs/MacMemGuard", isDirectory: true)
    }

    public static var configURL: URL {
        appSupportDir.appendingPathComponent("config.json")
    }

    public static var snapshotURL: URL {
        appSupportDir.appendingPathComponent("snapshot.json")
    }

    public static var historyURL: URL {
        appSupportDir.appendingPathComponent("history.json")
    }

    public static var devModeURL: URL {
        appSupportDir.appendingPathComponent("devmode.json")
    }

    public static var daemonLogURL: URL {
        logsDir.appendingPathComponent("memguardd.log")
    }

    public static var launchAgentPlistURL: URL {
        let base = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask).first!
        return base.appendingPathComponent("LaunchAgents/\(launchAgentLabel).plist")
    }

    public static func ensureDirectories() {
        let fm = FileManager.default
        try? fm.createDirectory(at: appSupportDir, withIntermediateDirectories: true)
        try? fm.createDirectory(at: logsDir, withIntermediateDirectories: true)
    }
}

public final class MemGuardStorage {
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init() {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        self.encoder = enc

        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        self.decoder = dec
    }

    public func loadConfig(from url: URL = MemGuardPaths.configURL) -> MemGuardConfig {
        guard let data = try? Data(contentsOf: url),
              let cfg = try? decoder.decode(MemGuardConfig.self, from: data) else {
            return .default
        }
        return cfg
    }

    public func saveConfig(_ config: MemGuardConfig, to url: URL = MemGuardPaths.configURL) throws {
        MemGuardPaths.ensureDirectories()
        let data = try encoder.encode(config)
        try data.write(to: url, options: .atomic)
    }

    public func saveSnapshot(_ snapshot: HygieneSnapshot, to url: URL = MemGuardPaths.snapshotURL) throws {
        MemGuardPaths.ensureDirectories()
        let data = try encoder.encode(snapshot)
        try data.write(to: url, options: .atomic)
    }

    public func loadSnapshot(from url: URL = MemGuardPaths.snapshotURL) -> HygieneSnapshot? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? decoder.decode(HygieneSnapshot.self, from: data)
    }

    public func loadHistory(from url: URL = MemGuardPaths.historyURL) -> [String: [ProcessHistoryPoint]] {
        guard let data = try? Data(contentsOf: url),
              let history = try? decoder.decode([String: [ProcessHistoryPoint]].self, from: data) else {
            return [:]
        }
        return history
    }

    public func saveHistory(_ history: [String: [ProcessHistoryPoint]], to url: URL = MemGuardPaths.historyURL) throws {
        MemGuardPaths.ensureDirectories()
        let data = try encoder.encode(history)
        try data.write(to: url, options: .atomic)
    }

    public func loadDevMode(from url: URL = MemGuardPaths.devModeURL) -> DevModeState {
        guard let data = try? Data(contentsOf: url),
              let state = try? decoder.decode(DevModeState.self, from: data) else {
            return DevModeState()
        }
        return state
    }

    public func saveDevMode(_ state: DevModeState, to url: URL = MemGuardPaths.devModeURL) throws {
        MemGuardPaths.ensureDirectories()
        let data = try encoder.encode(state)
        try data.write(to: url, options: .atomic)
    }

    public func appendLog(_ message: String, to url: URL = MemGuardPaths.daemonLogURL) {
        MemGuardPaths.ensureDirectories()
        let ts = ISO8601DateFormatter().string(from: Date())
        let line = "[\(ts)] \(message)\n"
        guard let data = line.data(using: .utf8) else { return }

        if FileManager.default.fileExists(atPath: url.path) {
            // Trim log if it exceeds 5 MB to prevent unbounded growth
            if let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
               let size = attrs[.size] as? UInt64, size > 5_242_880 {
                try? data.write(to: url, options: .atomic)
                return
            }
            if let handle = try? FileHandle(forWritingTo: url) {
                defer { try? handle.close() }
                _ = try? handle.seekToEnd()
                try? handle.write(contentsOf: data)
            }
        } else {
            try? data.write(to: url, options: .atomic)
        }
    }
}
