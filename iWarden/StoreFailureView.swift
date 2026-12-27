import SwiftUI

/// Replaces every other screen when the vault store couldn't be opened.
/// Signing in would appear to work, but no sync or edit could be saved.
struct StoreFailureView: View {
    let failure: AppModel.StoreFailure

    var body: some View {
        // Scrolls only when large text doesn't fit.
        ViewThatFits(in: .vertical) {
            content
            ScrollView { content }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var content: some View {
        VStack(spacing: 14) {
            BrandMark(size: 60)
                .accessibilityHidden(true)
            Text(title)
                .font(.wardenTitle(.title2))
                .accessibilityAddTraits(.isHeader)
            Text(explanation)
            Text("Don't delete iWarden. Edits that haven't synced yet would be lost.")
                .foregroundStyle(.secondary)
        }
        .multilineTextAlignment(.center)
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: 420)
        .padding(28)
        .accessibilityIdentifier("store-failure")
    }

    private var title: String {
        switch failure {
        case .newerVersion: "Update iWarden"
        case .unreadable: "Can't Open Your Vault"
        }
    }

    private var explanation: String {
        switch failure {
        case .newerVersion:
            "A newer version of iWarden upgraded the vault on this device, and this version can't open it. "
                + "Your data is still here. Install the latest version of iWarden to open it."
        case .unreadable:
            "iWarden couldn't open its data on this device. It hasn't deleted anything. "
                + "Quit iWarden and open it again. If that doesn't help, restart the device."
        }
    }
}

#Preview("Newer version") { StoreFailureView(failure: .newerVersion) }
#Preview("Unreadable") { StoreFailureView(failure: .unreadable) }
