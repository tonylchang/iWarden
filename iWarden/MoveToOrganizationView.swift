import SwiftUI

/// A reusable organization + collection selector: pick one organization the
/// user can write to, then one or more of its writable collections. Shared by
/// the move-to-org sheet and the new-item editor's create-into-org path.
///
/// `writable` is ``VaultSession/writableOrganizations`` — organizations whose
/// key is held and that have at least one writable collection. When the
/// selected organization changes, the caller resets `collectionIds`.
struct OrganizationTargetPicker: View {
    let writable: [(organization: VaultOrganization, collections: [VaultCollection])]
    @Binding var organizationId: String?
    @Binding var collectionIds: Set<String>

    private var selectedCollections: [VaultCollection] {
        writable.first { $0.organization.id == organizationId }?.collections ?? []
    }

    var body: some View {
        Section("Organization") {
            Picker("Organization", selection: $organizationId) {
                ForEach(writable, id: \.organization.id) { entry in
                    Text(entry.organization.name).tag(Optional(entry.organization.id))
                }
            }
            .onChange(of: organizationId) { _, _ in collectionIds = [] }
        }
        Section {
            ForEach(selectedCollections) { collection in
                let isSelected = collectionIds.contains(collection.id)
                Button {
                    if isSelected {
                        collectionIds.remove(collection.id)
                    } else {
                        collectionIds.insert(collection.id)
                    }
                } label: {
                    HStack {
                        Text(collection.name).foregroundStyle(.primary)
                        Spacer()
                        if isSelected {
                            Image(systemName: "checkmark")
                                .foregroundStyle(.tint)
                                .accessibilityHidden(true)
                        }
                    }
                }
                // VoiceOver conveys membership as a trait, since the checkmark
                // is the only visual cue.
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        } header: {
            Text("Collections")
        } footer: {
            Text("Choose at least one collection to file the item into.")
        }
    }
}

/// Moves a personal item into an organization — a one-way ownership transfer.
/// After the move the item is owned by the organization and encrypted under
/// its key; anyone with access to the chosen collections can see it.
struct MoveToOrganizationView: View {
    let model: AppModel
    let item: VaultItem
    let session: VaultSession

    @State private var organizationId: String?
    @State private var collectionIds: Set<String> = []
    @State private var isWorking = false
    @State private var errorMessage: String?
    @Environment(\.dismiss) private var dismiss

    private var writable: [(organization: VaultOrganization, collections: [VaultCollection])] {
        session.writableOrganizations
    }

    private var canMove: Bool {
        !isWorking && organizationId != nil && !collectionIds.isEmpty
    }

    var body: some View {
        NavigationStack {
            Form {
                OrganizationTargetPicker(
                    writable: writable,
                    organizationId: $organizationId,
                    collectionIds: $collectionIds
                )
                Section {
                    Button {
                        Task { await move() }
                    } label: {
                        HStack { Text("Move to Organization"); if isWorking { Spacer(); ProgressView() } }
                    }
                    .disabled(!canMove)
                } footer: {
                    if let errorMessage {
                        Text(errorMessage).foregroundStyle(.red)
                    } else {
                        Text("This is one-way. \"\(item.name)\" will belong to the organization and can be seen by everyone with access to the selected collections.")
                    }
                }
            }
            .harborScreen()
            .harborSectionSpacing()
            .sheetTitle("Move to Organization")
            .toolbar {
                // UX-39: Escape cancels. The one-way Move confirm stays off ⏎.
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
            }
            #if os(macOS)
            .frame(minWidth: 420, minHeight: 360)
            #endif
        }
        .onAppear {
            if organizationId == nil { organizationId = writable.first?.organization.id }
        }
    }

    private func move() async {
        guard let organizationId else { return }
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        let moved = await model.shareItem(
            item, toOrganization: organizationId, collectionIds: Array(collectionIds)
        )
        if moved {
            dismiss()
        } else {
            errorMessage = model.syncError ?? "Couldn't move the item. Try again."
        }
    }
}
