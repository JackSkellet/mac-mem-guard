import MemGuardCore
import SwiftUI

struct AppsTabView: View {
    @ObservedObject var vm: MemGuardViewModel

    private var filteredGroups: [AppMemoryGroup] {
        guard let groups = vm.snapshot?.appGroups else { return [] }
        return groups.filter { g in
            let matchesFilter: Bool
            switch vm.appGroupFilter {
            case .all: matchesFilter = true
            case .apps: matchesFilter = !g.isSystemDaemon
            case .daemons: matchesFilter = g.isSystemDaemon
            }
            guard matchesFilter else { return false }
            if vm.appSearchText.isEmpty { return true }
            return g.name.localizedCaseInsensitiveContains(vm.appSearchText)
        }
    }

    var body: some View {
        VStack(spacing: 8) {
            HStack(spacing: 8) {
                Picker("", selection: $vm.appGroupFilter) {
                    ForEach(MemGuardViewModel.AppGroupFilter.allCases) { f in
                        Text(f.rawValue).tag(f)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 190)

                TextField("Filter...", text: $vm.appSearchText)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
            }
            .padding(.horizontal, 12)
            .padding(.top, 10)

            ScrollView {
                LazyVStack(spacing: 6) {
                    let maxFootprint = Double(filteredGroups.first?.footprintBytes ?? 1)
                    ForEach(filteredGroups) { group in
                        appRow(group, maxFootprint: max(1.0, maxFootprint))
                    }
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 12)
            }
        }
    }

    private func appRow(_ group: AppMemoryGroup, maxFootprint: Double) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 6) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(group.name)
                            .font(.caption.weight(.semibold))
                            .lineLimit(1)
                        if group.processCount > 1 {
                            Text("\(group.processCount) procs")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                        if group.isProtected {
                            Image(systemName: "lock.shield.fill")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                                .help("Protected system or MDM security process")
                        }
                        if let slope = group.growthMBPerHour, slope >= 15 {
                            Text(String(format: "+%.0f MB/h", slope))
                                .font(.system(size: 9, weight: .semibold, design: .monospaced))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.red.opacity(0.85), in: Capsule())
                        }
                    }

                    HStack(spacing: 10) {
                        Text("Footprint: \(ByteFormat.format(group.footprintBytes))")
                            .font(.system(size: 10, design: .monospaced))
                        Text("RSS: \(ByteFormat.format(group.residentBytes))")
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.secondary)
                        if group.idleWakeupsPerSecond >= 1.0 {
                            Text(String(format: "%.0f wk/s", group.idleWakeupsPerSecond))
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(group.idleWakeupsPerSecond >= 50 ? .orange : .secondary)
                        }
                    }
                }

                Spacer()

                if let label = buttonLabel(for: group) {
                    Button(label) {
                        vm.performGroupAction(group)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
            }

            GeometryReader { geo in
                let ratio = min(1.0, Double(group.footprintBytes) / maxFootprint)
                ZStack(alignment: .leading) {
                    Capsule().fill(.quaternary.opacity(0.6))
                    Capsule()
                        .fill(barColor(for: group))
                        .frame(width: max(4, geo.size.width * CGFloat(ratio)))
                }
            }
            .frame(height: 4)
        }
        .padding(8)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
    }

    private func barColor(for group: AppMemoryGroup) -> Color {
        if let slope = group.growthMBPerHour, slope >= vm.config.leakSlopeThresholdMBPerHour {
            return .red
        }
        if group.isSystemDaemon && group.footprintBytes >= UInt64(vm.config.daemonBloatThresholdMB) * 1_048_576 {
            return .orange
        }
        return group.isSystemDaemon ? .purple.opacity(0.8) : .blue.opacity(0.8)
    }

    private func buttonLabel(for group: AppMemoryGroup) -> String? {
        guard !group.isProtected else { return nil }
        switch group.remediation {
        case .quitApplication: return "Quit"
        case .recycleUserProcess: return "Recycle"
        case .terminateProcess: return "Stop"
        case .restartRootDaemon: return "Restart"
        default: return nil
        }
    }
}
