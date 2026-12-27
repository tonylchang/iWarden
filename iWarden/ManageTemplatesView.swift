import SwiftUI
import WardenAPI

/// Lists the saved new-item templates with swipe-to-delete. Templates are
/// created from the item editor ("Save as Template…").
struct ManageTemplatesView: View {
    let model: AppModel

    var body: some View {
        Group {
            if model.itemTemplates.isEmpty {
                ContentUnavailableView {
                    Label("No Templates", systemImage: "doc.on.doc")
                } description: {
                    Text("Create a template from an item's editor with “Save as Template…”.")
                }
            } else {
                List {
                    ForEach(model.itemTemplates) { template in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(template.name).lineLimit(1)
                            Text(Self.subtitle(template))
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        .swipeActions(edge: .trailing) {
                            Button("Delete", systemImage: "trash", role: .destructive) {
                                model.deleteTemplate(template.id)
                            }
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
                .harborScreen()
            }
        }
        .navigationTitle("Item Templates")
        .inlineNavigationTitle()
    }

    private static func subtitle(_ template: ItemTemplate) -> String {
        var parts = [typeLabel(template.type)]
        if !template.customFieldNames.isEmpty {
            let n = template.customFieldNames.count
            parts.append("\(n) field\(n == 1 ? "" : "s")")
        }
        return parts.joined(separator: " · ")
    }

    private static func typeLabel(_ type: CipherType) -> String {
        switch type {
        case .login: "Login"
        case .card: "Card"
        case .identity: "Identity"
        case .secureNote: "Secure Note"
        case .sshKey: "SSH Key"
        }
    }
}
