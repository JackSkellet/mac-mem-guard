import AppKit
import MemGuardCore
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
    }
}

@main
struct MacMemGuardApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var vm = MemGuardViewModel()

    var body: some Scene {
        MenuBarExtra {
            PopoverRootView(vm: vm)
                .frame(width: 440, height: 560)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: vm.menuBarIconName)
                Text(vm.menuBarLabel)
                    .font(.system(.caption, design: .monospaced))
            }
        }
        .menuBarExtraStyle(.window)
    }
}

struct PopoverRootView: View {
    @ObservedObject var vm: MemGuardViewModel

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()
            tabBar
            Divider()

            if let msg = vm.bannerMessage {
                HStack(spacing: 6) {
                    Image(systemName: vm.bannerIsError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(vm.bannerIsError ? .red : .green)
                    Text(msg)
                        .font(.caption)
                        .lineLimit(2)
                    Spacer()
                    Button {
                        vm.bannerMessage = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption2)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background((vm.bannerIsError ? Color.red : Color.green).opacity(0.14))
                Divider()
            }

            Group {
                switch vm.selectedTab {
                case .overview:
                    OverviewTabView(vm: vm)
                case .apps:
                    AppsTabView(vm: vm)
                case .orphans:
                    OrphansTabView(vm: vm)
                case .settings:
                    SettingsTabView(vm: vm)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()
            footerBar
        }
    }

    private var headerBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "memorychip.fill")
                .font(.title3)
                .foregroundStyle(Color.accentColor)
            VStack(alignment: .leading, spacing: 1) {
                Text("MacMemGuard")
                    .font(.headline)
                if let snap = vm.snapshot {
                    Text(snap.daemonPid != nil ? "Daemon live • Updated \(relativeTime(snap.generatedAt))" : "Standalone • Updated \(relativeTime(snap.generatedAt))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
            Button {
                vm.refreshNow(forceLiveSample: true)
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.borderless)
            .disabled(vm.isRefreshing)
            .help("Refresh snapshot now")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
    }

    private var tabBar: some View {
        HStack(spacing: 4) {
            ForEach(MemGuardViewModel.DashboardTab.allCases) { tab in
                Button {
                    vm.selectedTab = tab
                } label: {
                    HStack(spacing: 4) {
                        Text(tab.rawValue)
                            .font(.caption.weight(vm.selectedTab == tab ? .semibold : .regular))
                        if tab == .orphans, let count = vm.snapshot?.orphans.count, count > 0 {
                            Text("\(count)")
                                .font(.system(size: 9, weight: .bold))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 4)
                                .padding(.vertical, 1)
                                .background(Color.orange, in: Capsule())
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                    .background(
                        vm.selectedTab == tab ? Color.accentColor.opacity(0.16) : Color.clear,
                        in: RoundedRectangle(cornerRadius: 6)
                    )
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
    }

    private var footerBar: some View {
        HStack {
            Text("No fake `purge` • Real userspace hygiene")
                .font(.caption2)
                .foregroundStyle(.secondary)
            Spacer()
            Button("Quit") {
                NSApplication.shared.terminate(nil)
            }
            .buttonStyle(.borderless)
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
    }

    private func relativeTime(_ date: Date) -> String {
        let sec = Int(max(0, Date().timeIntervalSince(date)))
        if sec < 5 { return "just now" }
        if sec < 60 { return "\(sec)s ago" }
        return "\(sec / 60)m ago"
    }
}
