import Foundation

public enum SystemProbes {
    public static func runCommand(_ executable: String, arguments: [String], timeout: TimeInterval = 5.0) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice

        do {
            try process.run()
        } catch {
            return nil
        }

        let deadline = Date().addingTimeInterval(timeout)
        while process.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if process.isRunning {
            process.terminate()
            return nil
        }

        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        return String(data: data, encoding: .utf8)
    }

    /// Parses `pmset -g assertions` for long-held sleep assertions.
    public static func probeSleepAssertions(minDurationHours: Double) -> [SleepAssertionFinding] {
        guard let output = runCommand("/usr/bin/pmset", arguments: ["-g", "assertions"]) else {
            return []
        }
        return parseSleepAssertions(output: output, minDurationHours: minDurationHours)
    }

    public static func parseSleepAssertions(output: String, minDurationHours: Double) -> [SleepAssertionFinding] {
        // Matches lines like:
        // pid 10224(sharingd): [0x0005968400019b41] 1353:33:12 PreventUserIdleSystemSleep named: "AirDrop"
        let pattern = #"pid\s+(\d+)\(([^)]+)\):\s+\[[^\]]+\]\s+(\d+):(\d{2}):(\d{2})\s+(\S+)\s+named:\s+"([^"]*)""#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }

        let minSeconds = minDurationHours * 3600.0
        var findings: [SleepAssertionFinding] = []

        for line in output.split(separator: "\n") {
            let str = String(line)
            let range = NSRange(str.startIndex..., in: str)
            guard let match = regex.firstMatch(in: str, range: range), match.numberOfRanges >= 8 else {
                continue
            }
            func capture(_ idx: Int) -> String {
                guard let r = Range(match.range(at: idx), in: str) else { return "" }
                return String(str[r])
            }

            let pid = Int32(capture(1)) ?? 0
            let procName = capture(2)
            let hours = Double(capture(3)) ?? 0
            let minutes = Double(capture(4)) ?? 0
            let seconds = Double(capture(5)) ?? 0
            let assertionType = capture(6)
            let assertionName = capture(7)

            // Ignore standard powerd display-on or active user lid assertions
            if procName == "powerd" || procName == "WindowServer" {
                continue
            }
            guard assertionType.contains("Prevent") else { continue }

            let totalSeconds = hours * 3600.0 + minutes * 60.0 + seconds
            if totalSeconds >= minSeconds {
                findings.append(
                    SleepAssertionFinding(
                        pid: pid,
                        processName: procName,
                        assertionType: assertionType,
                        name: assertionName,
                        durationSeconds: totalSeconds
                    )
                )
            }
        }
        return findings.sorted { $0.durationSeconds > $1.durationSeconds }
    }

    /// Parses `systemextensionsctl list` to count active and pending-uninstall extensions.
    public static func probeSystemExtensions() -> SystemExtensionSummary {
        guard let output = runCommand("/usr/bin/systemextensionsctl", arguments: ["list"]) else {
            return SystemExtensionSummary()
        }
        return parseSystemExtensions(output: output)
    }

    public static func parseSystemExtensions(output: String) -> SystemExtensionSummary {
        var active = 0
        var pendingNames: [String] = []

        for rawLine in output.split(separator: "\n") {
            let line = String(rawLine)
            if line.contains("[activated enabled]") {
                active += 1
            } else if line.contains("[terminated waiting to uninstall on reboot]") {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                // Extract human-readable extension name or bundle id
                let parts = trimmed.split(separator: "\t").map { String($0).trimmingCharacters(in: .whitespaces) }
                if parts.count >= 3 {
                    pendingNames.append(parts[parts.count - 2])
                } else {
                    pendingNames.append(trimmed)
                }
            }
        }
        return SystemExtensionSummary(
            activeCount: active,
            pendingUninstallCount: pendingNames.count,
            pendingNames: pendingNames
        )
    }

    /// Reads PIDs managed by the current user's `launchctl list` so we don't flag LaunchAgents as orphans.
    public static func probeUserLaunchdPids() -> Set<Int32> {
        guard let output = runCommand("/bin/launchctl", arguments: ["list"]) else {
            return []
        }
        return parseLaunchctlPids(output: output)
    }

    public static func parseLaunchctlPids(output: String) -> Set<Int32> {
        var pids = Set<Int32>()
        for line in output.split(separator: "\n").dropFirst() {
            let cols = line.split(whereSeparator: { $0 == "\t" || $0 == " " })
            if let first = cols.first, let pid = Int32(first), pid > 0 {
                pids.insert(pid)
            }
        }
        return pids
    }
}
