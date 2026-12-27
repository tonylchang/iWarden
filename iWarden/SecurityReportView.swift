import SwiftUI

/// Password-health report: reused, weak, unsecured, and not-recently-updated
/// logins. Computed on-device from the unlocked session; see ``PasswordHealth``
/// for why no plaintext leaves the build step.
struct SecurityReportView: View {
    let model: AppModel
    let session: VaultSession

    @State private var report: PasswordHealth?
    /// The duplicate group awaiting merge confirmation.
    @State private var mergeCandidate: PasswordHealth.DuplicateGroup?
    @Environment(\.dismiss) private var dismiss

    // Breach monitoring (opt-in; the only network reach in the report).
    @State private var breach: BreachCheck.Result?
    @State private var breachRunning = false
    /// One-time consent that the partial-hash check may contact Have I Been
    /// Pwned. Persisted so a repeat check runs without re-asking.
    @AppStorage("breach.consented") private var breachConsented = false
    @State private var showBreachConsent = false

    var body: some View {
        NavigationStack {
            content
                .sheetTitle("Security Report")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        // UX-39: Done only dismisses, so it takes Escape.
                        Button("Done") { dismiss() }
                            .keyboardShortcut(.cancelAction)
                    }
                }
        }
        // Decrypts passwords transiently to score them; runs when the sheet
        // opens so it reflects the current vault.
        .task { report = PasswordHealth.build(session: session) }
        .confirmationDialog(
            "Merge Duplicates?",
            isPresented: Binding(get: { mergeCandidate != nil }, set: { if !$0 { mergeCandidate = nil } }),
            titleVisibility: .visible,
            presenting: mergeCandidate
        ) { group in
            Button("Merge \(group.itemIds.count) Items") {
                Task {
                    if await model.mergeDuplicates(group.itemIds), case .unlocked(let s) = model.state {
                        report = PasswordHealth.build(session: s)
                    }
                }
            }
        } message: { group in
            Text("\"\(group.name)\" appears \(group.itemIds.count) times. The most recently updated one is kept; the others move to the trash.")
        }
        .alert("Check for Breaches?", isPresented: $showBreachConsent) {
            Button("Check") { startBreachCheck() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("iWarden will check your passwords against Have I Been Pwned. Only the first five characters of each password's SHA-1 hash are sent, never your passwords. This is the only feature that contacts a server other than your own.")
        }
    }

    @ViewBuilder
    private var content: some View {
        if let report {
            if report.totalLogins == 0 {
                ContentUnavailableView(
                    "No Logins",
                    systemImage: "checkmark.shield",
                    description: Text("Add some logins and iWarden will check their health here.")
                )
            } else {
                Form {
                    scoreHeader(report)
                    Section {
                        LabeledContent("Logins checked", value: "\(report.totalLogins)")
                        LabeledContent("Issues found", value: "\(report.issueCount)")
                    } footer: {
                        if report.isAllClear {
                            Label("No weak, reused, unsecured, or outdated logins.", systemImage: "checkmark.shield.fill")
                                .foregroundStyle(.green)
                        }
                    }
                    section(
                        "Reused Passwords", count: report.reused,
                        symbol: "key.horizontal",
                        blurb: "The same password is used by more than one login; a breach of one exposes them all."
                    )
                    section(
                        "Weak Passwords", count: report.weak,
                        symbol: "exclamationmark.shield",
                        blurb: "Short or low-variety passwords that are easier to guess or brute-force."
                    )
                    section(
                        "Unsecured Websites", count: report.unsecured,
                        symbol: "lock.open",
                        blurb: "Login URLs that use http://, so traffic to them isn't encrypted in transit."
                    )
                    section(
                        "Not Updated Recently", count: report.stale,
                        symbol: "clock.arrow.circlepath",
                        blurb: "Logins not changed in over a year. Consider rotating the high-value ones."
                    )
                    duplicatesSection(report.duplicates)
                    breachSection
                }
                .harborScreen()
                .harborSectionSpacing()
            }
        } else {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    /// UX-29: closes the report and jumps the vault to the finding's item, so
    /// "Weak Passwords: example.com" is one tap from fixing instead of a
    /// memorize-close-search scavenger hunt. The dismissal must land before
    /// VaultView's pending-command handler runs its sheet-modal guard (a
    /// command arriving while a sheet is up is dropped, not queued), so the
    /// request goes out on the next run-loop tick — by then the sheet flag
    /// is down and `.openItem` routes normally (switching to the Vault tab
    /// first on compact width).
    private func openItem(_ id: String) {
        dismiss()
        Task { @MainActor in model.request(.openItem(id)) }
    }

    @ViewBuilder
    private func section(
        _ title: String, count findings: [PasswordHealth.Finding], symbol: String, blurb: String
    ) -> some View {
        if !findings.isEmpty {
            Section {
                ForEach(findings) { finding in
                    // Styled like a NavigationLink row (primary label +
                    // trailing chevron) so it reads as "opens the item".
                    Button {
                        openItem(finding.id)
                    } label: {
                        HStack {
                            Label(finding.name, systemImage: finding.iconName)
                                .lineLimit(1)
                            Spacer(minLength: 8)
                            Image(systemName: "chevron.forward")
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(.tertiary)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityHint("Opens this item in the vault.")
                }
            } header: {
                Label("\(title) (\(findings.count))", systemImage: symbol)
            } footer: {
                Text(blurb)
            }
        }
    }

    @ViewBuilder
    private func duplicatesSection(_ groups: [PasswordHealth.DuplicateGroup]) -> some View {
        if !groups.isEmpty {
            Section {
                ForEach(groups) { group in
                    HStack {
                        // The label opens the group's first (kept-on-merge)
                        // item; .plain alongside the borderless Merge keeps
                        // the two targets distinct within one row (UX-29).
                        Button {
                            if let first = group.itemIds.first { openItem(first) }
                        } label: {
                            Label("\(group.name) (\(group.itemIds.count))", systemImage: "square.on.square")
                                .lineLimit(1)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityHint("Opens the first duplicate in the vault.")
                        Spacer(minLength: 8)
                        Button("Merge") { mergeCandidate = group }
                            .buttonStyle(.borderless)
                            .disabled(model.isWorking)
                    }
                }
            } header: {
                Label("Duplicates (\(groups.count))", systemImage: "square.on.square")
            } footer: {
                Text("Logins that look like the same account entered more than once. Merging keeps the most recently updated one and moves the rest to the trash.")
            }
        }
    }

    // MARK: Breach monitoring

    @ViewBuilder
    private var breachSection: some View {
        Section {
            if breachRunning {
                HStack(spacing: 10) {
                    ProgressView().controlSize(.small)
                    Text("Checking against Have I Been Pwned…").foregroundStyle(.secondary)
                }
            } else if let breach {
                if breach.findings.isEmpty {
                    if breach.networkFailed {
                        Label("Couldn't reach Have I Been Pwned. Check your connection and try again.", systemImage: "wifi.exclamationmark")
                            .foregroundStyle(.secondary)
                        Button("Try Again") { startBreachCheck() }
                    } else {
                        Label("No compromised passwords across \(breach.checkedCount) checked.", systemImage: "checkmark.shield.fill")
                            .foregroundStyle(.green)
                    }
                } else {
                    ForEach(breach.findings) { finding in
                        Button {
                            openItem(finding.id)
                        } label: {
                            HStack {
                                Label(finding.name, systemImage: "key.fill").lineLimit(1)
                                Spacer(minLength: 8)
                                Text("^[\(finding.count) breach](inflect: true)")
                                    .font(.footnote).foregroundStyle(.secondary)
                                Image(systemName: "chevron.forward")
                                    .font(.footnote.weight(.semibold)).foregroundStyle(.tertiary)
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityHint("Opens this item in the vault.")
                    }
                    if breach.networkFailed {
                        Label("Some passwords couldn't be checked (network error).", systemImage: "wifi.exclamationmark")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
            } else {
                Button {
                    if breachConsented { startBreachCheck() } else { showBreachConsent = true }
                } label: {
                    Label("Check for Breaches", systemImage: "shield.lefthalf.filled.badge.checkmark")
                }
            }
        } header: {
            Label("Compromised Passwords", systemImage: "exclamationmark.shield.fill")
        } footer: {
            Text("Checks your passwords against the Have I Been Pwned database. Only the first five characters of each password's SHA-1 hash are sent, never your passwords or logins. This is the only iWarden feature that contacts a server other than your own.")
        }
    }

    private func startBreachCheck() {
        breachConsented = true
        breach = nil
        breachRunning = true
        Task {
            let result = await BreachCheck.run(session: session)
            breach = result
            breachRunning = false
        }
    }

    // MARK: Health score

    @ViewBuilder
    private func scoreHeader(_ report: PasswordHealth) -> some View {
        Section {
            HStack(spacing: 16) {
                ScoreRing(score: report.healthScore, color: scoreColor(report.healthScore))
                    .frame(width: 74, height: 74)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(scoreRating(report.healthScore))
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(scoreColor(report.healthScore))
                    Text("\(report.healthyLoginCount) of \(report.totalLogins) logins healthy")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 4)
            }
            .padding(.vertical, 6)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Vault health \(report.healthScore) out of 100, \(scoreRating(report.healthScore)). \(report.healthyLoginCount) of \(report.totalLogins) logins healthy.")
        }
    }

    private func scoreColor(_ score: Int) -> Color {
        switch score {
        case 85...: .green
        case 50..<85: .orange
        default: .red
        }
    }

    private func scoreRating(_ score: Int) -> String {
        switch score {
        case 100: "Excellent"
        case 85..<100: "Very good"
        case 50..<85: "Needs attention"
        default: "At risk"
        }
    }
}

/// The vault-health gauge: a ring that fills to the score, the number in the
/// middle.
private struct ScoreRing: View {
    let score: Int
    let color: Color

    var body: some View {
        ZStack {
            Circle().stroke(color.opacity(0.18), lineWidth: 7)
            Circle()
                .trim(from: 0, to: CGFloat(min(max(score, 0), 100)) / 100)
                .stroke(color, style: StrokeStyle(lineWidth: 7, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.easeOut(duration: 0.5), value: score)
            Text("\(score)")
                .font(.title2.weight(.bold))
                .monospacedDigit()
                .contentTransition(.numericText())
        }
    }
}
