import MemGuardCore
import SwiftUI

struct OverviewTabView: View {
    @ObservedObject var vm: MemGuardViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                if let snap = vm.snapshot {
                    memoryCard(snap)
                    devModeCard
                    rebootAdvisorCard(snap)
                    alertsSection(snap)
                } else {
                    HStack {
                        Spacer()
                        ProgressView("Sampling macOS telemetry...")
                            .padding(.vertical, 36)
                        Spacer()
                    }
                }
            }
            .padding(12)
        }
    }

    private func memoryCard(_ snap: HygieneSnapshot) -> some View {
        let mem = snap.memory
        let pressure = mem.effectivePressure
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Memory Health")
                        .font(.headline)
                    Text("Uptime \(ByteFormat.formatDuration(mem.uptimeSeconds)) • Load \(String(format: "%.2f", mem.loadAverage1m))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 2) {
                    HStack(spacing: 5) {
                        Circle()
                            .fill(pressureColor(pressure))
                            .frame(width: 8, height: 8)
                        Text("\(snap.healthScore)/100")
                            .font(.system(.title3, design: .rounded).bold())
                    }
                    Text("\(pressure.displayName) • \(mem.freePercent)% free")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            // Segmented Memory Bar
            GeometryReader { geo in
                let total = max(1.0, Double(mem.totalBytes))
                let activeW = geo.size.width * CGFloat(Double(mem.activeBytes) / total)
                let wiredW = geo.size.width * CGFloat(Double(mem.wiredBytes) / total)
                let compW = geo.size.width * CGFloat(Double(mem.compressedBytes) / total)
                HStack(spacing: 1.5) {
                    Rectangle().fill(Color.blue.opacity(0.85)).frame(width: max(2, activeW))
                    Rectangle().fill(Color.orange.opacity(0.85)).frame(width: max(2, wiredW))
                    Rectangle().fill(Color.purple.opacity(0.85)).frame(width: max(2, compW))
                    Rectangle().fill(Color.secondary.opacity(0.18))
                }
                .clipShape(RoundedRectangle(cornerRadius: 4))
            }
            .frame(height: 10)

            HStack(spacing: 12) {
                metricPill(color: .blue, label: "Active", value: ByteFormat.format(mem.activeBytes))
                metricPill(color: .orange, label: "Wired", value: ByteFormat.format(mem.wiredBytes))
                metricPill(color: .purple, label: "Compr.", value: ByteFormat.format(mem.compressedBytes))
                metricPill(
                    color: mem.swapUsedBytes >= UInt64(vm.config.swapWarningMB) * 1_048_576 ? .red : .secondary,
                    label: "Swap",
                    value: ByteFormat.format(mem.swapUsedBytes)
                )
            }
        }
        .padding(11)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
    }

    private func metricPill(color: Color, label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            HStack(spacing: 4) {
                Circle().fill(color).frame(width: 6, height: 6)
                Text(label).font(.caption2).foregroundStyle(.secondary)
            }
            Text(value)
                .font(.system(.caption, design: .monospaced).weight(.semibold))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var devModeCard: some View {
        HStack(spacing: 10) {
            Image(systemName: vm.devMode.active ? "hammer.circle.fill" : "hammer.circle")
                .font(.title2)
                .foregroundStyle(vm.devMode.active ? Color.green : Color.accentColor)
            VStack(alignment: .leading, spacing: 2) {
                Text(vm.devMode.active ? "Dev Mode Active" : "Dev Mode")
                    .font(.subheadline.weight(.semibold))
                if vm.devMode.active {
                    let apps = vm.devMode.closedAppNames.isEmpty ? "No apps queued to restore" : "Will relaunch: \(vm.devMode.closedAppNames.joined(separator: ", "))"
                    Text(apps)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                } else {
                    Text("Gracefully quit heavy chat/mail apps (\(vm.config.devModeApps.count) configured) and restore with 1 click.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
            Spacer()
            Button(vm.devMode.active ? "Restore" : "Activate") {
                vm.toggleDevMode()
            }
            .buttonStyle(.borderedProminent)
            .tint(vm.devMode.active ? .green : .accentColor)
            .controlSize(.small)
        }
        .padding(10)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
    }

    @ViewBuilder
    private func rebootAdvisorCard(_ snap: HygieneSnapshot) -> some View {
        if snap.rebootRecommended || snap.systemExtensions.pendingUninstallCount > 0 || !snap.stuckSleepAssertions.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Image(systemName: snap.rebootRecommended ? "arrow.clockwise.circle.fill" : "info.circle.fill")
                        .foregroundStyle(snap.rebootRecommended ? .orange : .blue)
                    Text(snap.rebootRecommended ? "Reboot Recommended" : "System Hygiene Notes")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                }
                ForEach(snap.rebootReasons, id: \.self) { reason in
                    Text("• \(reason)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                ForEach(snap.stuckSleepAssertions) { assertion in
                    Text("• Stuck sleep assertion: \(assertion.processName) \"\(assertion.name)\" (\(ByteFormat.formatDuration(assertion.durationSeconds)))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(10)
            .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
        }
    }

    private func alertsSection(_ snap: HygieneSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Active Findings")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text("\(snap.alerts.count)")
                    .font(.caption2.monospacedDigit())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(.quaternary, in: Capsule())
            }

            if snap.alerts.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                    Text("System looks clean — no leaks, orphans, or memory pressure alerts.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
            } else {
                ForEach(snap.alerts) { alert in
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: alertIcon(alert.severity))
                            .foregroundStyle(alertColor(alert.severity))
                            .padding(.top, 2)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(alert.title)
                                .font(.caption.weight(.semibold))
                            Text(alert.detail)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 4)
                        if let label = actionLabel(for: alert.remediation) {
                            Button(label) {
                                vm.performAlertAction(alert)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                    .padding(8)
                    .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
                }
            }
        }
    }

    private func pressureColor(_ level: MemoryPressureLevel) -> Color {
        switch level {
        case .normal: return .green
        case .warning: return .orange
        case .critical: return .red
        }
    }

    private func alertIcon(_ severity: AlertSeverity) -> String {
        switch severity {
        case .critical: return "exclamationmark.octagon.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .info: return "info.circle.fill"
        }
    }

    private func alertColor(_ severity: AlertSeverity) -> Color {
        switch severity {
        case .critical: return .red
        case .warning: return .orange
        case .info: return .blue
        }
    }

    private func actionLabel(for remediation: RemediationKind) -> String? {
        switch remediation {
        case .terminateProcess: return "Stop"
        case .recycleUserProcess: return "Recycle"
        case .restartRootDaemon: return "Restart (Admin)"
        case .quitApplication: return "Quit"
        case .enableDevMode: return "Dev Mode"
        case .rebootAdvice, .none: return nil
        }
    }
}
