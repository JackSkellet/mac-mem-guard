import MemGuardCore
import SwiftUI

struct SettingsTabView: View {
    @ObservedObject var vm: MemGuardViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                daemonCard
                automationCard
                thresholdsCard
                ignoredProcessesCard
                devModeAppsCard
                filesCard
            }
            .padding(12)
        }
    }

    private var daemonCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Circle()
                    .fill(vm.daemonStatus.running ? .green : .secondary)
                    .frame(width: 8, height: 8)
                Text("Background Daemon (memguardd)")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text(vm.daemonStatus.running ? "Running (PID \(vm.daemonStatus.pid ?? 0))" : "Stopped")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            Text("Monitors kernel memory pressure, tracks multi-day leak slopes, and runs even when the menu bar popover is closed.")
                .font(.caption2)
                .foregroundStyle(.secondary)
            HStack {
                if vm.daemonStatus.running {
                    Button("Stop & Remove Agent") {
                        vm.uninstallDaemon()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                } else {
                    Button("Install & Start LaunchAgent") {
                        vm.installDaemon()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
                Spacer()
            }
        }
        .padding(10)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 10))
    }

    private var automationCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Notifications & Safe Automation")
                .font(.subheadline.weight(.semibold))
            Toggle("Send macOS notifications for alerts", isOn: $vm.config.notifyEnabled)
                .font(.caption)
            Toggle("Quiet pressure warnings while ignored heavy apps run", isOn: $vm.config.suppressPressureAlertsWhenIgnoredAppActive)
                .font(.caption)
            Toggle("Auto-recycle safe user daemons when bloated", isOn: $vm.config.autoRecycleSafeUserDaemons)
                .font(.caption)
            Toggle("Auto-stop confirmed orphaned dev helpers", isOn: $vm.config.autoTerminateOrphans)
                .font(.caption)
            Text("Protected processes (WindowServer, loginwindow, MDM Defender, etc.) are never auto-terminated.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(10)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 10))
    }

    private var thresholdsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Thresholds")
                .font(.subheadline.weight(.semibold))

            Stepper("Swap alert: \(vm.config.swapWarningMB) MB", value: $vm.config.swapWarningMB, in: 512...8192, step: 256)
                .font(.caption)
            Stepper("Daemon bloat alert: \(vm.config.daemonBloatThresholdMB) MB", value: $vm.config.daemonBloatThresholdMB, in: 250...4096, step: 100)
                .font(.caption)
            Stepper("Reboot nudge after: \(Int(vm.config.rebootUptimeDaysThreshold)) days", value: $vm.config.rebootUptimeDaysThreshold, in: 3...60, step: 1)
                .font(.caption)
            Stepper("Poll interval: \(vm.config.pollIntervalSeconds)s", value: $vm.config.pollIntervalSeconds, in: 5...60, step: 5)
                .font(.caption)

            HStack {
                Spacer()
                Button("Save Settings") {
                    vm.saveConfig()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }
        }
        .padding(10)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 10))
    }

    private var ignoredProcessesCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Ignored Apps & Processes")
                .font(.subheadline.weight(.semibold))
            Text("Matching apps/processes are protected and never trigger leak, orphan, or wakeup alerts.")
                .font(.caption2)
                .foregroundStyle(.secondary)

            ForEach(vm.config.ignoredProcesses, id: \.self) { item in
                HStack {
                    Text(item).font(.caption)
                    Spacer()
                    Button {
                        vm.config.ignoredProcesses.removeAll { $0 == item }
                        vm.saveConfig()
                    } label: {
                        Image(systemName: "minus.circle")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }

            HStack {
                TextField("Add process/app name", text: $vm.newIgnoredProcess)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                Button("Add") {
                    let trimmed = vm.newIgnoredProcess.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty, !vm.config.ignoredProcesses.contains(trimmed) else { return }
                    vm.config.ignoredProcesses.append(trimmed)
                    vm.newIgnoredProcess = ""
                    vm.saveConfig()
                }
                .controlSize(.small)
            }
        }
        .padding(10)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 10))
    }

    private var devModeAppsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Dev Mode Apps")
                .font(.subheadline.weight(.semibold))
            Text("Apps gracefully quit when Dev Mode is enabled (and relaunched on Restore).")
                .font(.caption2)
                .foregroundStyle(.secondary)

            ForEach(vm.config.devModeApps, id: \.self) { app in
                HStack {
                    Text(app).font(.caption)
                    Spacer()
                    Button {
                        vm.config.devModeApps.removeAll { $0 == app }
                        vm.saveConfig()
                    } label: {
                        Image(systemName: "minus.circle")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }

            HStack {
                TextField("Add app name (e.g. Slack)", text: $vm.newDevModeApp)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                Button("Add") {
                    let trimmed = vm.newDevModeApp.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty, !vm.config.devModeApps.contains(trimmed) else { return }
                    vm.config.devModeApps.append(trimmed)
                    vm.newDevModeApp = ""
                    vm.saveConfig()
                }
                .controlSize(.small)
            }
        }
        .padding(10)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 10))
    }

    private var filesCard: some View {
        HStack {
            Button("Open Config Folder") {
                vm.openConfigFolder()
            }
            .controlSize(.small)
            Button("Open Logs") {
                vm.openLogsFolder()
            }
            .controlSize(.small)
            Spacer()
        }
    }
}
