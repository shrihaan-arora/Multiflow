import SwiftUI
import MultiflowCore

@main
struct MultiflowApp: App {
    var body: some Scene {
        WindowGroup("Multiflow") {
            ContentView()
                .frame(minWidth: 760, minHeight: 520)
        }
    }
}

private struct ContentView: View {
    @State private var interfaces: [NetworkInterfaceInfo] = []
    @State private var primaryRouteName: String = "Inspecting..."
    @State private var errorMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Multiflow")
                        .font(.largeTitle.bold())
                    Text("Milestone 1 Foundation — Native Interface & Route Discovery")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Refresh") {
                    Task { await reload() }
                }
                .buttonStyle(.borderedProminent)
            }

            Text("Primary IPv4 Default Route Interface: \(primaryRouteName)")
                .font(.headline)

            if let errorMessage {
                Text(errorMessage)
                    .foregroundStyle(.red)
                    .font(.caption)
            }

            List(interfaces) { iface in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(iface.displayName)
                                .font(.headline)
                            Text("(\(iface.bsdName))")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            if iface.isDefaultRoute {
                                Text("DEFAULT")
                                    .font(.caption2.bold())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.accentColor.opacity(0.18), in: Capsule())
                            }
                        }
                        Text("\(iface.kind.displayLabel) • \(iface.primaryIPv4Address ?? "No IPv4")")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(iface.status.rawValue.uppercased())
                        .font(.caption2.bold())
                        .foregroundStyle(iface.status == .up ? .green : .secondary)
                }
            }
        }
        .padding(24)
        .task {
            await reload()
        }
    }

    private func reload() async {
        let discovery = InterfaceDiscoveryService()
        do {
            let snapshot = try await discovery.discoverSnapshot()
            self.interfaces = snapshot.interfaces
            self.primaryRouteName = snapshot.routing.primaryIPv4DefaultRoute?.interfaceName ?? "None"
            self.errorMessage = nil
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }
}
