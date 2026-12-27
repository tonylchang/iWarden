import SwiftUI

/// One-time offer after the first unlocked session: set up quick unlock
/// (biometrics and/or a PIN) without hunting through Settings. Nothing is
/// enrolled unless the user opts in here; the controls mirror the Settings
/// toggles, so whatever is enabled here is immediately reflected there.
struct QuickUnlockSetupSheet: View {
    @Bindable var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var settingPin = false
    // Scales the header glyph with Dynamic Type at large accessibility sizes.
    @ScaledMetric(relativeTo: .largeTitle) private var iconSize: CGFloat = 40

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(spacing: 8) {
                        Image(systemName: "bolt.shield")
                            // Scales with Dynamic Type so the glyph grows
                            // alongside the caption at large accessibility sizes.
                            .font(.system(size: iconSize))
                            .foregroundStyle(.tint)
                        Text("Unlock your vault quickly without typing your master password.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .listRowBackground(Color.clear)
                }

                Section {
                    if model.biometricsAvailable {
                        Toggle(
                            "Unlock with \(model.biometryLabel)",
                            isOn: Binding(
                                get: { model.isBiometricUnlockEnabled },
                                set: { $0 ? model.enableBiometricUnlock() : model.disableBiometricUnlock() }
                            )
                        )
                    }
                    Toggle(
                        "Unlock with PIN",
                        isOn: Binding(
                            get: { model.isPinUnlockEnabled },
                            set: { $0 ? (settingPin = true) : model.removePin() }
                        )
                    )
                } footer: {
                    if let message = model.quickUnlockError {
                        Text(message).foregroundStyle(.red)
                    } else {
                        Text("Both re-derive the vault key on this device only. You can change these anytime in Settings.")
                    }
                }
            }
            // Grouped, matching the Settings sheets — the macOS default
            // columns style renders the header section with stray padding
            // and lets rows outgrow the sheet.
            .formStyle(.grouped)
            .harborScreen()
            .harborSectionSpacing()
            .sheetTitle("Quick Unlock")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    // UX-39: Done only dismisses, so it takes Escape.
                    Button("Done") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
            }
            .sheet(isPresented: $settingPin) {
                SetPinSheet(model: model)
            }
        }
        .macSheetFrame(width: 440, height: 310)
        .mediumDetent()
        .onAppear { model.quickUnlockError = nil }
    }
}
