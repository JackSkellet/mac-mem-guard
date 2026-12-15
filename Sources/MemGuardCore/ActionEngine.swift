import AppKit
import Darwin
import Foundation

public struct ActionResult: Equatable, Sendable {
    public let success: Bool
    public let message: String

    public init(success: Bool, message: String) {
        self.success = success
        self.message = message
    }
}

public struct DaemonStatus: Equatable, Sendable {
    public let installed: Bool
    public let running: Bool
    public let pid: Int32?
    public let plistPath: String
    public let binaryPath: String?

    public init(installed: Bool, running: Bool, pid: Int32?, plistPath: String, binaryPath: String?) {
        self.installed = installed
        self.running = running
        self.pid = pid
        self.plistPath = plistPath
        self.binaryPath = binaryPath
    }
}

public final class ActionEngine {
    private let storage: MemGuardStorage

    public init(storage: MemGuardStorage = MemGuardStorage()) {
        self.storage = storage
    }

    public func isProtected(processName: String, config: MemGuardConfig) -> Bool {
        let lower = processName.lowercased()
        let hardcoded: Set<String> = [
            "kernel_task", "launchd", "windowserver", "loginwindow",
            "wdavdaemon", "wdavdaemon_unprivileged", "wdavdaemon_enterprise",
            "epsext", "netext", "dlpdaemon", "endpointsecurityd",
            "macmemguard", "memguardd"
        ]
        if hardcoded.contains(lower) { return true }
        if config.protectedProcessNames.contains(where: { $0.lowercased() == lower }) { return true }
        return config.ignoredProcesses.contains { pattern in
            let p = pattern.lowercased()
            return !p.isEmpty && lower.contains(p)
        }
    }

    /// Gracefully terminates a user-owned process (`SIGTERM`). Never touches protected or root processes.
    public func terminateUserProcess(pid: Int32, name: String, config: MemGuardConfig, force: Bool = false) -> ActionResult {
        if isProtected(processName: name, config: config) {
            return ActionResult(success: false, message: "Refused: \(name) is a protected system or security process.")
        }
        guard pid > 1 else {
            return ActionResult(success: false, message: "Invalid PID \(pid).")
        }

        // Verify ownership matches current UID
        var bsd = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, size) == size else {
            return ActionResult(success: false, message: "Process \(name) (PID \(pid)) is no longer running.")
        }
        guard bsd.pbi_uid == getuid() else {
            return ActionResult(success: false, message: "Refused: \(name) (PID \(pid)) is owned by another user/root.")
        }

        let sig = force ? SIGKILL : SIGTERM
        if kill(pid, sig) == 0 {
            storage.appendLog("ACTION: Sent \(force ? "SIGKILL" : "SIGTERM") to \(name) (PID \(pid))")
            return ActionResult(success: true, message: "Sent \(force ? "SIGKILL" : "SIGTERM") to \(name) (PID \(pid)).")
        } else {
            let err = String(cString: strerror(errno))
            return ActionResult(success: false, message: "Failed to terminate \(name) (PID \(pid)): \(err)")
        }
    }

    /// Gracefully quits a GUI application via NSWorkspace (falls back to AppleScript quit).
    public func quitApplication(named appName: String, config: MemGuardConfig) -> ActionResult {
        if isProtected(processName: appName, config: config) {
            return ActionResult(success: false, message: "Refused: \(appName) is protected.")
        }

        let running = NSWorkspace.shared.runningApplications
        let matches = running.filter {
            ($0.localizedName?.caseInsensitiveCompare(appName) == .orderedSame) ||
            ($0.bundleURL?.deletingPathExtension().lastPathComponent.caseInsensitiveCompare(appName) == .orderedSame)
        }

        guard !matches.isEmpty else {
            return ActionResult(success: false, message: "\(appName) is not currently running.")
        }

        var terminatedCount = 0
        for app in matches {
            if app.terminate() {
                terminatedCount += 1
            }
        }
        storage.appendLog("ACTION: Requested graceful quit for \(appName) (\(terminatedCount) instance(s))")
        return ActionResult(success: terminatedCount > 0, message: "Requested graceful quit for \(appName).")
    }

    /// Restarts a root LaunchDaemon via macOS administrator prompt (`osascript ... with administrator privileges`).
    /// Only ever triggered by an explicit user click — never silently.
    public func restartRootDaemon(label: String, displayName: String) -> ActionResult {
        // Strict allowlist check on characters to avoid any command injection
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-")
        guard label.unicodeScalars.allSatisfy({ allowed.contains($0) }),
              label.hasPrefix("system/") else {
            return ActionResult(success: false, message: "Invalid system LaunchDaemon target: \(label)")
        }

        let script = "do shell script \"/bin/launchctl kickstart -k \(label)\" with administrator privileges"
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", script]

        let errPipe = Pipe()
        process.standardError = errPipe
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            return ActionResult(success: false, message: "Failed to invoke admin prompt: \(error.localizedDescription)")
        }

        if process.terminationStatus == 0 {
            storage.appendLog("ACTION: Restarted root daemon \(label) (\(displayName)) via user authorization")
            return ActionResult(success: true, message: "Restarted \(displayName) (\(label)).")
        } else {
            let errText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? "Cancelled or denied."
            return ActionResult(success: false, message: "Could not restart \(displayName): \(errText)")
        }
    }

    /// Enables Dev Mode: gracefully quits configured heavy apps and records their bundle IDs for 1-click restore.
    public func enableDevMode(config: MemGuardConfig) -> ActionResult {
        var state = storage.loadDevMode()
        let targetsLower = Set(config.devModeApps.map { $0.lowercased() })
        let running = NSWorkspace.shared.runningApplications

        var closedBundles = Set(state.closedBundleIdentifiers)
        var closedNames = Set(state.closedAppNames)
        var newlyClosed: [String] = []

        for app in running {
            guard app.activationPolicy == .regular else { continue }
            let locName = app.localizedName ?? ""
            let bundleName = app.bundleURL?.deletingPathExtension().lastPathComponent ?? ""
            guard targetsLower.contains(locName.lowercased()) || targetsLower.contains(bundleName.lowercased()) else {
                continue
            }
            if isProtected(processName: locName, config: config) { continue }

            if app.terminate() {
                if let bid = app.bundleIdentifier {
                    closedBundles.insert(bid)
                }
                let display = locName.isEmpty ? bundleName : locName
                closedNames.insert(display)
                newlyClosed.append(display)
            }
        }

        state.active = true
        state.activatedAt = Date()
        state.closedBundleIdentifiers = Array(closedBundles).sorted()
        state.closedAppNames = Array(closedNames).sorted()
        try? storage.saveDevMode(state)

        storage.appendLog("ACTION: Enabled Dev Mode; closed: \(newlyClosed.joined(separator: ", "))")
        if newlyClosed.isEmpty {
            return ActionResult(success: true, message: "Dev Mode active (no configured heavy apps were running).")
        }
        return ActionResult(success: true, message: "Dev Mode active — quit \(newlyClosed.joined(separator: ", ")).")
    }

    /// Disables Dev Mode: relaunches apps that were closed when Dev Mode was enabled.
    public func disableDevMode() -> ActionResult {
        var state = storage.loadDevMode()
        let bundles = state.closedBundleIdentifiers
        let names = state.closedAppNames
        var reopened: [String] = []

        let config = NSWorkspace.OpenConfiguration()
        config.activates = false

        for bid in bundles {
            if let appURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bid) {
                NSWorkspace.shared.openApplication(at: appURL, configuration: config, completionHandler: nil)
                reopened.append(appURL.deletingPathExtension().lastPathComponent)
            }
        }

        state.active = false
        state.activatedAt = nil
        state.closedBundleIdentifiers = []
        state.closedAppNames = []
        try? storage.saveDevMode(state)

        storage.appendLog("ACTION: Disabled Dev Mode; reopened: \(reopened.joined(separator: ", "))")
        if reopened.isEmpty && names.isEmpty {
            return ActionResult(success: true, message: "Dev Mode disabled.")
        }
        return ActionResult(success: true, message: "Dev Mode disabled — relaunched \(reopened.isEmpty ? names.joined(separator: ", ") : reopened.joined(separator: ", ")).")
    }

    public func sendNotification(title: String, body: String) {
        let escapedTitle = title.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let escapedBody = body.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let script = "display notification \"\(escapedBody)\" with title \"\(escapedTitle)\""
        _ = SystemProbes.runCommand("/usr/bin/osascript", arguments: ["-e", script], timeout: 3.0)
    }

    // MARK: - LaunchAgent Daemon Lifecycle

    public func daemonStatus() -> DaemonStatus {
        let plistURL = MemGuardPaths.launchAgentPlistURL
        let installed = FileManager.default.fileExists(atPath: plistURL.path)

        var running = false
        var pid: Int32?
        if let output = SystemProbes.runCommand("/bin/launchctl", arguments: ["list"]) {
            for line in output.split(separator: "\n") {
                if line.contains(MemGuardPaths.launchAgentLabel) {
                    let parts = line.split(whereSeparator: { $0 == "\t" || $0 == " " })
                    if let first = parts.first, let parsed = Int32(first), parsed > 0 {
                        running = true
                        pid = parsed
                    }
                    break
                }
            }
        }

        var binaryPath: String?
        if installed,
           let data = try? Data(contentsOf: plistURL),
           let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
           let args = plist["ProgramArguments"] as? [String] {
            binaryPath = args.first
        }

        return DaemonStatus(
            installed: installed,
            running: running,
            pid: pid,
            plistPath: plistURL.path,
            binaryPath: binaryPath
        )
    }

    public func locateDaemonBinary() -> String? {
        let candidates: [String] = [
            // Bundled inside MacMemGuard.app/Contents/Helpers/memguardd
            Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/memguardd").path,
            // Sibling binary in SwiftPM build directory
            Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("memguardd").path ?? "",
            // Installed in /Applications/MacMemGuard.app
            "/Applications/MacMemGuard.app/Contents/Helpers/memguardd",
            // User-local or /usr/local bin
            FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/bin/memguardd").path,
            "/usr/local/bin/memguardd"
        ]
        for path in candidates where !path.isEmpty {
            if FileManager.default.isExecutableFile(atPath: path) {
                return path
            }
        }
        return nil
    }

    public func installAndStartDaemon(binaryPath overridePath: String? = nil) -> ActionResult {
        guard let bin = overridePath ?? locateDaemonBinary() else {
            return ActionResult(success: false, message: "Could not locate memguardd binary. Run scripts/install.sh or swift build first.")
        }

        MemGuardPaths.ensureDirectories()
        let plistURL = MemGuardPaths.launchAgentPlistURL
        let launchAgentsDir = plistURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: launchAgentsDir, withIntermediateDirectories: true)

        let plist: [String: Any] = [
            "Label": MemGuardPaths.launchAgentLabel,
            "ProgramArguments": [bin, "run"],
            "RunAtLoad": true,
            "KeepAlive": true,
            "ProcessType": "Background",
            "LowPriorityIO": true,
            "ThrottleInterval": 15,
            "StandardOutPath": MemGuardPaths.daemonLogURL.path,
            "StandardErrorPath": MemGuardPaths.daemonLogURL.path
        ]

        do {
            let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            try data.write(to: plistURL, options: .atomic)
        } catch {
            return ActionResult(success: false, message: "Failed to write LaunchAgent plist: \(error.localizedDescription)")
        }

        let domain = "gui/\(getuid())"
        _ = SystemProbes.runCommand("/bin/launchctl", arguments: ["bootout", domain, plistURL.path])
        _ = SystemProbes.runCommand("/bin/launchctl", arguments: ["enable", "\(domain)/\(MemGuardPaths.launchAgentLabel)"])
        _ = SystemProbes.runCommand("/bin/launchctl", arguments: ["bootstrap", domain, plistURL.path])

        let status = daemonStatus()
        if status.running {
            return ActionResult(success: true, message: "Daemon installed and running (PID \(status.pid ?? 0)).")
        }
        return ActionResult(success: true, message: "LaunchAgent installed at \(plistURL.path).")
    }

    public func stopAndUninstallDaemon() -> ActionResult {
        let plistURL = MemGuardPaths.launchAgentPlistURL
        let domain = "gui/\(getuid())"
        _ = SystemProbes.runCommand("/bin/launchctl", arguments: ["bootout", domain, plistURL.path])
        _ = SystemProbes.runCommand("/bin/launchctl", arguments: ["disable", "\(domain)/\(MemGuardPaths.launchAgentLabel)"])
        try? FileManager.default.removeItem(at: plistURL)
        return ActionResult(success: true, message: "Stopped and removed memguardd LaunchAgent.")
    }
}
