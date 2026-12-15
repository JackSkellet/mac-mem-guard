import Darwin
import Foundation

public final class ProcessInspector {
    private struct PriorReading {
        let timestamp: Date
        let cpuSeconds: Double
        let idleWakeups: UInt64
    }

    private var priorReadings: [Int32: PriorReading] = [:]
    private let currentUID: UInt32 = getuid()
    private let machTimebaseRatio: Double

    public init() {
        var info = mach_timebase_info_data_t()
        mach_timebase_info(&info)
        if info.denom > 0 {
            machTimebaseRatio = Double(info.numer) / Double(info.denom) / 1_000_000_000.0
        } else {
            machTimebaseRatio = 1.0 / 1_000_000_000.0
        }
    }

    public func sampleAllProcesses(now: Date = Date()) -> [ProcessSample] {
        let bufferSize = proc_listallpids(nil, 0)
        guard bufferSize > 0 else { return [] }

        let capacity = Int(bufferSize) + 128
        var pids = [Int32](repeating: 0, count: capacity)
        let actualCount = proc_listallpids(&pids, Int32(capacity * MemoryLayout<Int32>.stride))
        guard actualCount > 0 else { return [] }

        var samples: [ProcessSample] = []
        samples.reserveCapacity(Int(actualCount))

        var nextReadings: [Int32: PriorReading] = [:]
        nextReadings.reserveCapacity(Int(actualCount))

        for index in 0..<Int(actualCount) {
            let pid = pids[index]
            guard pid > 0 else { continue }

            var bsdInfo = proc_bsdinfo()
            let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.stride)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsdInfo, bsdSize) == bsdSize else {
                continue
            }

            let rawPath = Self.readPidPath(pid)
            let name = Self.extractProcessName(bsdInfo: bsdInfo, path: rawPath)
            let bundleName = Self.extractTopLevelAppBundleName(from: rawPath)

            var rusage = rusage_info_v4()
            let rusageOK: Bool = withUnsafeMutablePointer(to: &rusage) { ptr in
                ptr.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { reboundPtr in
                    proc_pid_rusage(pid, RUSAGE_INFO_V4, reboundPtr) == 0
                }
            }

            var footprintBytes: UInt64 = 0
            var residentBytes: UInt64 = 0
            var cpuSeconds: Double = 0
            var idleWakeups: UInt64 = 0

            if rusageOK {
                footprintBytes = rusage.ri_phys_footprint
                residentBytes = rusage.ri_resident_size
                let totalMachTime = rusage.ri_user_time &+ rusage.ri_system_time
                cpuSeconds = Double(totalMachTime) * machTimebaseRatio
                idleWakeups = max(rusage.ri_interrupt_wkups, rusage.ri_pkg_idle_wkups)
            } else {
                var taskInfo = proc_taskinfo()
                let taskSize = Int32(MemoryLayout<proc_taskinfo>.stride)
                if proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &taskInfo, taskSize) == taskSize {
                    residentBytes = taskInfo.pti_resident_size
                    footprintBytes = taskInfo.pti_resident_size
                    cpuSeconds = Double(taskInfo.pti_total_user &+ taskInfo.pti_total_system) * machTimebaseRatio
                }
            }

            var cpuPercent: Double = 0
            var wakeupsPerSec: Double = 0
            if let prev = priorReadings[pid] {
                let dt = now.timeIntervalSince(prev.timestamp)
                if dt > 0.25 {
                    let dCpu = max(0, cpuSeconds - prev.cpuSeconds)
                    cpuPercent = (dCpu / dt) * 100.0
                    if idleWakeups >= prev.idleWakeups {
                        wakeupsPerSec = Double(idleWakeups - prev.idleWakeups) / dt
                    }
                }
            }

            nextReadings[pid] = PriorReading(
                timestamp: now,
                cpuSeconds: cpuSeconds,
                idleWakeups: idleWakeups
            )

            let startDate = Date(
                timeIntervalSince1970: Double(bsdInfo.pbi_start_tvsec) + Double(bsdInfo.pbi_start_tvusec) / 1_000_000.0
            )
            let groupName = Self.classifyGroupName(name: name, path: rawPath, bundleName: bundleName)
            let isSystemOwned = bsdInfo.pbi_uid != currentUID

            samples.append(
                ProcessSample(
                    pid: pid,
                    ppid: Int32(bsdInfo.pbi_ppid),
                    uid: bsdInfo.pbi_uid,
                    name: name,
                    path: rawPath,
                    bundleName: bundleName,
                    groupName: groupName,
                    footprintBytes: footprintBytes,
                    residentBytes: residentBytes,
                    cpuSeconds: cpuSeconds,
                    cpuPercent: cpuPercent,
                    idleWakeupsTotal: idleWakeups,
                    idleWakeupsPerSecond: wakeupsPerSec,
                    startTime: startDate,
                    isSystemOwned: isSystemOwned
                )
            )
        }

        priorReadings = nextReadings
        return samples
    }

    private static func readPidPath(_ pid: Int32) -> String {
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let len = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard len > 0 else { return "" }
        return String(cString: buffer)
    }

    private static func extractProcessName(bsdInfo: proc_bsdinfo, path: String) -> String {
        if !path.isEmpty {
            let last = (path as NSString).lastPathComponent
            if !last.isEmpty {
                return last
            }
        }
        var comm = bsdInfo.pbi_name
        let commSize = MemoryLayout.size(ofValue: comm)
        return withUnsafePointer(to: &comm) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: commSize) { cstr in
                String(cString: cstr)
            }
        }
    }

    /// Extracts the outermost `.app` bundle name (e.g., `/Applications/Google Chrome.app/...` -> `Google Chrome`).
    public static func extractTopLevelAppBundleName(from path: String) -> String? {
        guard !path.isEmpty else { return nil }
        let components = path.split(separator: "/")
        for comp in components {
            if comp.hasSuffix(".app") {
                let raw = String(comp.dropLast(4))
                if !raw.isEmpty {
                    return raw
                }
            }
        }
        return nil
    }

    public static func classifyGroupName(name: String, path: String, bundleName: String?) -> String {
        let lowerPath = path.lowercased()
        let lowerName = name.lowercased()

        if lowerName.contains("wdav") || lowerName == "epsext" || lowerName == "netext" ||
            lowerName == "dlpdaemon" || lowerName == "telemetryd_v2" ||
            lowerPath.contains("microsoft defender") || lowerPath.contains("/microsoft/dlp/") {
            return "Microsoft Defender / DLP"
        }
        if lowerName.contains("cloudflarewarp") || lowerPath.contains("cloudflare warp.app") {
            return "CloudflareWARP"
        }
        if lowerName.contains("tailscale") || lowerPath.contains("tailscale") {
            return "Tailscale"
        }
        if lowerName.hasPrefix("mds") || lowerName.hasPrefix("mdworker") ||
            lowerName.contains("spotlight") {
            return "Spotlight"
        }
        if lowerName.hasPrefix("logioptionsplus") || lowerName.hasPrefix("logiplugin") ||
            lowerPath.contains("logitech.localized") {
            return "Logi Options+"
        }
        if lowerName == "loginwindow" {
            return "loginwindow"
        }
        if lowerName == "windowserver" {
            return "WindowServer"
        }
        if lowerName == "siri ai" || lowerPath.contains("/siri ai.app") {
            return "Siri AI"
        }
        if lowerName.hasPrefix("com.apple.webkit.") || lowerPath.contains("/webkit.framework/") {
            return "WebKit WebView"
        }
        if lowerName == "finder" || lowerPath.contains("/finder.app") {
            return "Finder"
        }
        if let bundle = bundleName,
           !path.hasPrefix("/System/Library/CoreServices/"),
           !path.hasPrefix("/System/Library/PrivateFrameworks/") {
            return bundle
        }
        return name
    }
}
