import SwiftUI

/// Folder management: create, rename (tap), delete (swipe). Items in a
/// deleted folder survive with their folder cleared.
struct FoldersView: View {
    let model: AppModel

    @State private var addingFolder = false
    @State private var newFolderName = ""
    @State private var renamingFolder: VaultFolder?
    @State private var renameText = ""
    @State private var folderPendingDeletion: VaultFolder?

    /// Read from the live session so writes reflect immediately.
    private var folders: [VaultFolder] {
        if case .unlocked(let session) = model.state { return session.folders }
        return []
    }

    var body: some View {
        Group {
            if folders.isEmpty {
                ContentUnavailableView(
                    "No Folders",
                    systemImage: "folder",
                    description: Text("Folders you create will appear here.")
                )
            } else {
                List {
                    ForEach(folders) { folder in
                        Button {
                            renameText = folder.name
                            renamingFolder = folder
                        } label: {
                            Label(folder.name, systemImage: "folder")
                        }
                        .foregroundStyle(.primary)
                        .swipeActions(edge: .trailing) {
                            Button("Delete", systemImage: "trash", role: .destructive) {
                                folderPendingDeletion = folder
                            }
                        }
                    }
                }
                .harborScreen()
            }
        }
        .navigationTitle("Folders")
        .inlineNavigationTitle()
        .toolbar {
            ToolbarItem(placement: .iwTrailing) {
                Button("Add Folder", systemImage: "plus") {
                    newFolderName = ""
                    addingFolder = true
                }
                .disabled(model.isWorking)
            }
        }
        .alert("New Folder", isPresented: $addingFolder) {
            TextField("Name", text: $newFolderName)
            Button("Create") {
                Task { _ = await model.createFolder(named: newFolderName) }
            }
            Button("Cancel", role: .cancel) {}
        }
        .alert(
            "Rename Folder",
            isPresented: Binding(
                get: { renamingFolder != nil },
                set: { if !$0 { renamingFolder = nil } }
            )
        ) {
            TextField("Name", text: $renameText)
            Button("Rename") {
                if let folder = renamingFolder {
                    Task { _ = await model.renameFolder(folder, to: renameText) }
                }
            }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog(
            "Delete Folder?",
            isPresented: Binding(
                get: { folderPendingDeletion != nil },
                set: { if !$0 { folderPendingDeletion = nil } }
            ),
            titleVisibility: .visible,
            presenting: folderPendingDeletion
        ) { folder in
            Button("Delete Folder", role: .destructive) {
                Task { _ = await model.deleteFolder(folder) }
            }
        } message: { folder in
            Text("Items in \"\(folder.name)\" will be kept and moved out of the folder.")
        }
        .alert(
            "Folder Change Failed",
            isPresented: Binding(
                get: { model.folderError != nil },
                set: { if !$0 { model.folderError = nil } }
            )
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.folderError ?? "")
        }
    }
}
