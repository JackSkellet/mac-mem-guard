import MemGuardCore
import SwiftUI

struct OrphansTabView: View {
    @ObservedObject var vm: MemGuardViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                orphansSection
                wakeupsSection
            }
            .padding(12)
        }
    }

    private var orphansSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Suspected Orphaned Processes")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text("\(vm.snapshot?.orphans.count ?? 0)")
                    .font(.caption2.monospacedDigit())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(.quaternary, in: Capsule())
            }
            Text("Detached user dev/helper processes reparented to PID 1 (outside LaunchAgents).")
                .font(.caption2)
                .foregroundStyle(.secondary)

            if let orphans = vm.snapshot?.orphans, !orphans.isEmpty {
                ForEach(orphans) { orphan in
                    HStack(alignment: .top, spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(orphan.name)
                                    .font(.caption.weight(.semibold))
                                Text("PID \(orphan.pid)")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                Text("age \(ByteFormat.formatDuration(orphan.ageSeconds))")
                                    .font(.system(size: 10))
                                    .foregroundStyle(.secondary)
                            }
                            Text(orphan.reason)
                                .font(.caption2)
                                .foregroundStyle(.orange)
                            Text("\(ByteFormat.format(orphan.footprintBytes)) • \(String(format: "%.1f", orphan.idleWakeupsPerSecond)) wk/s • \(orphan.path)")
                                .font(.system(size: 9.5, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                        }
                        Spacer()
                        Button("Stop") {
                            vm.terminateOrphan(orphan)
                        }
                        .buttonStyle(.bordered)
                        .tint(.red)
                        .controlSize(.mini)
                    }
                    .padding(8)
                    .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
                }
            } else {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Text("No orphaned dev/helper processes detected.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
            }
        }
    }

    private var wakeupsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Top Idle Wakeups")
                .font(.subheadline.weight(.semibold))
            Text("Processes waking CPU cores most frequently (major driver of background latency & battery drain).")
                .font(.caption2)
                .foregroundStyle(.secondary)

            if let procs = vm.snapshot?.topWakeupProcesses, !procs.isEmpty {
                ForEach(procs.prefix(10)) { proc in
                    HStack {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(proc.name)
                                .font(.caption.weight(.medium))
                                .lineLimit(1)
                            Text("PID \(proc.pid) • \(ByteFormat.format(proc.footprintBytes)) • Total: \(formatCount(proc.idleWakeupsTotal))")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(String(format: "%.1f /s", proc.idleWakeupsPerSecond))
                            .font(.system(.caption, design: .monospaced).weight(.semibold))
                            .foregroundStyle(proc.idleWakeupsPerSecond >= vm.config.highWakeupThresholdPerSecond ? .orange : .primary)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 6)
                    .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 7))
                }
            } else {
                Text("Waiting for second telemetry pass to calculate wakeup rates...")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(8)
            }
        }
    }

    private func formatCount(_ count: UInt64) -> String {
        if count >= 1_000_000 {
            return String(format: "%.1fM", Double(count) / 1_000_000.0)
        }
        if count >= 1_000 {
            return String(format: "%.1fK", Double(count) / 1_000.0)
        }
        return "\(count)"
    }
}
