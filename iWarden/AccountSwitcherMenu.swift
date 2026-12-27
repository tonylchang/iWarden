import SwiftUI

/// A menu to switch between signed-in accounts and add another. Switching
/// locks the current account and presents the target locked (one account
/// unlocked at a time). Shown on the lock screen and in Settings.
struct AccountSwitcherMenu: View {
    let model: AppModel
    /// The email to show on the menu's label (the active/target account).
    let currentEmail: String

    var body: some View {
        Menu {
            let accounts = model.knownAccounts
            let current = model.currentProfileId
            if accounts.count > 1 {
                Section("Switch Account") {
                    ForEach(accounts) { account in
                        Button {
                            model.switchTo(profileId: account.profileId)
                        } label: {
                            if account.profileId == current {
                                Label(account.menuTitle, systemImage: "checkmark")
                            } else {
                                Text(account.menuTitle)
                            }
                        }
                        .disabled(account.profileId == current)
                    }
                }
            }
            Button("Add Account", systemImage: "plus") { model.addAccount() }
        } label: {
            Label(currentEmail, systemImage: "person.crop.circle")
                .lineLimit(1)
        }
        .accessibilityLabel("Account: \(currentEmail)")
        .accessibilityHint("Switch accounts or add an account")
        .accessibilityIdentifier("account-switcher")
    }
}
