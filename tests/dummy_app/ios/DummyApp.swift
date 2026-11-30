import SwiftUI

@main
struct MemForgeDummyApp: App {
    var body: some Scene {
        WindowGroup {
            DummyGameView()
                .onAppear {
                    _ = MemForgeDummyState.shared.runStartupTamperChecks()
                    MemForgeDummyState.shared.installFakeTamperDetector()
                }
        }
    }
}

struct DummyGameView: View {
    @State private var gold: Int32 = 500
    @State private var hp: Float = 100
    @State private var ammo: Int32 = 30
    @State private var timer: Double = 0
    @State private var vmProtectCalls: UInt64 = 0
    @State private var regionViolations: UInt64 = 0
    @State private var startupStatus: String = "Pending"

    let ticker = Timer.publish(every: 0.1, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationView {
            VStack(spacing: 16) {
                GroupBox("Live Game State") {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack { Text("Gold:"); Spacer(); Text("\(gold)").bold().monospacedDigit() }
                        HStack { Text("HP:"); Spacer(); Text(String(format: "%.1f / 100.0", hp)).bold().monospacedDigit() }
                        HStack { Text("Ammo:"); Spacer(); Text("\(ammo)").bold().monospacedDigit() }
                        HStack { Text("Timer:"); Spacer(); Text(String(format: "%.2f s", timer)).bold().monospacedDigit() }
                    }
                    .padding(.vertical, 4)
                }

                HStack(spacing: 12) {
                    Button("+50 Gold") { MemForgeDummyState.shared.earnGold(50); sync() }
                        .buttonStyle(.borderedProminent)
                    Button("-15 HP") { MemForgeDummyState.shared.takeDamage(15); sync() }
                        .buttonStyle(.bordered)
                    Button("Reset") {
                        MemForgeDummyState.shared.gold = 500
                        MemForgeDummyState.shared.hp = 100
                        MemForgeDummyState.shared.ammo = 30
                        sync()
                    }
                    .buttonStyle(.bordered)
                }

                GroupBox("Fake Tamper Detector (Sections 3e & 3h)") {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Startup Check (dyld + Hash):")
                            Spacer()
                            Text(startupStatus)
                                .foregroundColor(startupStatus == "OK" ? .green : .red)
                                .bold()
                        }
                        HStack {
                            Text("vm_protect Counter:")
                            Spacer()
                            Text("\(vmProtectCalls)")
                                .foregroundColor(vmProtectCalls == 0 ? .green : .red)
                                .bold()
                        }
                        HStack {
                            Text("RWX Region Violations:")
                            Spacer()
                            Text("\(regionViolations)")
                                .foregroundColor(regionViolations == 0 ? .green : .red)
                                .bold()
                        }
                    }
                    .padding(.vertical, 4)
                }

                Spacer()
            }
            .padding()
            .navigationTitle("MemForge Dummy")
            .onReceive(ticker) { _ in
                MemForgeDummyState.shared.tick(0.1)
                sync()
            }
        }
    }

    private func sync() {
        let s = MemForgeDummyState.shared
        gold = s.gold
        hp = s.hp
        ammo = s.ammo
        timer = s.timerSeconds
        vmProtectCalls = s.vmProtectCallCount
        regionViolations = s.regionViolationCount
        startupStatus = s.startupTamperStatus
    }
}
