import Darwin
import Dispatch
import Foundation

public final class SystemMemoryMonitor {
    private var pressureSource: DispatchSourceMemoryPressure?
    private let lock = NSLock()
    private var currentKernelPressure: MemoryPressureLevel = .normal
    private var pressureHandler: ((MemoryPressureLevel) -> Void)?

    public init() {}

    deinit {
        stopMonitoringKernelPressure()
    }

    public func startMonitoringKernelPressure(
        queue: DispatchQueue = DispatchQueue.global(qos: .utility),
        onChange: ((MemoryPressureLevel) -> Void)? = nil
    ) {
        stopMonitoringKernelPressure()
        pressureHandler = onChange

        let source = DispatchSource.makeMemoryPressureSource(
            eventMask: [.normal, .warning, .critical],
            queue: queue
        )
        source.setEventHandler { [weak self] in
            guard let self else { return }
            let event = source.data
            let level: MemoryPressureLevel
            if event.contains(.critical) {
                level = .critical
            } else if event.contains(.warning) {
                level = .warning
            } else {
                level = .normal
            }
            self.lock.lock()
            self.currentKernelPressure = level
            self.lock.unlock()
            self.pressureHandler?(level)
        }
        source.resume()
        pressureSource = source
    }

    public func stopMonitoringKernelPressure() {
        pressureSource?.cancel()
        pressureSource = nil
    }

    public func sample() -> SystemMemorySnapshot {
        let now = Date()
        let totalBytes = Self.readUInt64Sysctl("hw.memsize")
        var pageSize: vm_size_t = 16_384
        host_page_size(mach_host_self(), &pageSize)
        let ps = UInt64(pageSize)

        var vmStats = vm_statistics64()
        var count = mach_msg_type_number_t(
            MemoryLayout<vm_statistics64_data_t>.stride / MemoryLayout<integer_t>.stride
        )
        let kr = withUnsafeMutablePointer(to: &vmStats) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                host_statistics64(mach_host_self(), HOST_VM_INFO64, intPtr, &count)
            }
        }

        let freeBytes: UInt64
        let activeBytes: UInt64
        let inactiveBytes: UInt64
        let wiredBytes: UInt64
        let compressedBytes: UInt64
        let compressedUncompressedBytes: UInt64
        let speculativeBytes: UInt64
        let purgeableBytes: UInt64
        let compressions: UInt64
        let decompressions: UInt64
        let swapins: UInt64
        let swapouts: UInt64

        if kr == KERN_SUCCESS {
            freeBytes = UInt64(vmStats.free_count) * ps
            activeBytes = UInt64(vmStats.active_count) * ps
            inactiveBytes = UInt64(vmStats.inactive_count) * ps
            wiredBytes = UInt64(vmStats.wire_count) * ps
            compressedBytes = UInt64(vmStats.compressor_page_count) * ps
            compressedUncompressedBytes = UInt64(vmStats.total_uncompressed_pages_in_compressor) * ps
            speculativeBytes = UInt64(vmStats.speculative_count) * ps
            purgeableBytes = UInt64(vmStats.purgeable_count) * ps
            compressions = vmStats.compressions
            decompressions = vmStats.decompressions
            swapins = vmStats.swapins
            swapouts = vmStats.swapouts
        } else {
            freeBytes = 0
            activeBytes = 0
            inactiveBytes = 0
            wiredBytes = 0
            compressedBytes = 0
            compressedUncompressedBytes = 0
            speculativeBytes = 0
            purgeableBytes = 0
            compressions = 0
            decompressions = 0
            swapins = 0
            swapouts = 0
        }

        let swap = Self.readSwapUsage()
        let uptime = Self.readUptimeSeconds(now: now)
        let loads = Self.readLoadAverages()

        lock.lock()
        let kernelLevel = currentKernelPressure
        lock.unlock()

        return SystemMemorySnapshot(
            timestamp: now,
            totalBytes: totalBytes,
            pageSize: ps,
            freeBytes: freeBytes,
            activeBytes: activeBytes,
            inactiveBytes: inactiveBytes,
            wiredBytes: wiredBytes,
            compressedBytes: compressedBytes,
            compressedUncompressedBytes: compressedUncompressedBytes,
            speculativeBytes: speculativeBytes,
            purgeableBytes: purgeableBytes,
            swapTotalBytes: swap.total,
            swapUsedBytes: swap.used,
            compressions: compressions,
            decompressions: decompressions,
            swapins: swapins,
            swapouts: swapouts,
            uptimeSeconds: uptime,
            loadAverage1m: loads.0,
            loadAverage5m: loads.1,
            loadAverage15m: loads.2,
            kernelPressure: kernelLevel
        )
    }

    private static func readUInt64Sysctl(_ name: String) -> UInt64 {
        var value: UInt64 = 0
        var size = MemoryLayout<UInt64>.size
        guard sysctlbyname(name, &value, &size, nil, 0) == 0 else { return 0 }
        return value
    }

    private static func readSwapUsage() -> (total: UInt64, used: UInt64) {
        var usage = xsw_usage()
        var size = MemoryLayout<xsw_usage>.size
        guard sysctlbyname("vm.swapusage", &usage, &size, nil, 0) == 0 else {
            return (0, 0)
        }
        return (usage.xsu_total, usage.xsu_used)
    }

    private static func readUptimeSeconds(now: Date) -> TimeInterval {
        var boottime = timeval()
        var size = MemoryLayout<timeval>.size
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        guard sysctl(&mib, 2, &boottime, &size, nil, 0) == 0 else {
            return ProcessInfo.processInfo.systemUptime
        }
        let bootDate = Date(timeIntervalSince1970: Double(boottime.tv_sec) + Double(boottime.tv_usec) / 1_000_000.0)
        return max(0, now.timeIntervalSince(bootDate))
    }

    private static func readLoadAverages() -> (Double, Double, Double) {
        var load = [Double](repeating: 0, count: 3)
        guard getloadavg(&load, 3) == 3 else {
            return (0, 0, 0)
        }
        return (load[0], load[1], load[2])
    }
}
