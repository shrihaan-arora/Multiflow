import SwiftUI
import AppKit
import MultiflowCore

@main
struct MultiflowApp: App {
    @State private var appState = MultiflowAppState()

    var body: some Scene {
        WindowGroup("Multiflow") {
            DashboardView(appState: appState)
                .frame(minWidth: 960, minHeight: 640)
                .preferredColorScheme(appState.appearanceMode.colorScheme)
                .onChange(of: appState.appearanceMode, initial: true) { _, mode in
                    applyNSAppAppearance(mode)
                }
                .task {
                    applyNSAppAppearance(appState.appearanceMode)
                    await appState.start()
                    #if DEBUG
                    await handleDebugSnapshotIfRequested()
                    #endif
                }
        }
        .defaultSize(width: 1180, height: 780)
    }

    @MainActor
    private func applyNSAppAppearance(_ mode: AppearanceMode) {
        switch mode {
        case .darkGraphite:
            NSApp.appearance = NSAppearance(named: .darkAqua)
        case .light:
            NSApp.appearance = NSAppearance(named: .aqua)
        case .system:
            NSApp.appearance = nil
        }
    }

    #if DEBUG
    @MainActor
    private func handleDebugSnapshotIfRequested() async {
        let args = CommandLine.arguments
        guard let flagIdx = args.firstIndex(of: "--snapshot"), flagIdx + 1 < args.count else {
            return
        }
        let outputPath = args[flagIdx + 1]
        if args.contains("--ballistic") {
            appState.selectedSection = .ballistic
        } else {
            await appState.probeAllEligible(includeMeteredOptIn: false)
        }
        try? await Task.sleep(for: .seconds(args.contains("--history") ? 34 : 4))

        if let window = NSApp.windows.first, let view = window.contentView {
            view.layoutSubtreeIfNeeded()
            if let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) {
                view.cacheDisplay(in: view.bounds, to: rep)
                if let png = rep.representation(using: .png, properties: [:]) {
                    try? png.write(to: URL(fileURLWithPath: outputPath))
                }
            }
        }
        NSApp.terminate(nil)
    }
    #endif
}
