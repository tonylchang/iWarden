import Foundation
import os
import WardenAPI
import WardenCrypto
import WardenStore
import WardenVault

/// Vault item and folder writes: building encrypted write requests from
/// plaintext drafts and sending them. When the session is offline, in-scope
/// personal-item writes are queued (already encrypted) and applied to the
/// local cache instead — see docs/design/OFFLINE_EDITING.md. Stateless
/// otherwise — ``AppModel`` resyncs (online) or refreshes from the cache
/// (offline) after a successful write.
@MainActor
struct VaultService {
    struct NotOnline: Error {}

    /// Whether a write reached the server or was queued for later — so the
    /// caller knows to resync (online) vs. refresh from the cache (queued).
    enum WriteOutcome: Equatable { case sent, queued }

    /// A vault cache both coordinates online mutations and holds offline edits.
    var store: VaultStore? = nil

    /// Exchanges an expired access token, returning the updated session, or nil
    /// when that isn't possible (offline, or the sign-in itself has expired).
    var refreshSession: (@MainActor (VaultSession) async -> VaultSession?)? = nil

    /// Online-only writes use the original unlocked account and retain shared
    /// access until the request and its local follow-up finish. Callers with
    /// multiple phases recheck the binding before the next write or cache save.
    ///
    /// Access tokens last about an hour, so the first write after a pause can
    /// meet a 401. The operation then runs once more with a fresh token, but
    /// only if the server had accepted none of its requests: repeating a
    /// half-finished operation could upload a file or create an item twice.
    func withOnlineMutation<T>(session: VaultSession,
        _ operation: @MainActor (WardenClient, String, () throws -> Void) async throws -> T) async throws -> T {
        let accepted = OSAllocatedUnfairLock(initialState: false)
        do {
            return try await performOnlineMutation(session: session, onAccepted: { accepted.withLock { $0 = true } }, operation)
        } catch let error as WardenAPIError {
            guard case .httpFailure(401, _) = error, !accepted.withLock({ $0 }),
                  let refreshed = await refreshSession?(session) else { throw error }
            return try await performOnlineMutation(session: refreshed, onAccepted: nil, operation)
        }
    }

    private func performOnlineMutation<T>(session: VaultSession, onAccepted: (@Sendable () -> Void)?,
        _ operation: @MainActor (WardenClient, String, () throws -> Void) async throws -> T) async throws -> T {
        guard let store, var client = session.client, let token = session.accessToken else { throw NotOnline() }
        client.onAccepted = onAccepted
        func check() throws { try session.validateBoundAccount(in: store) }
        try check()
        let access = try await store.acquireSharedAccountSecurityAccess()
        defer { access?.release() }
        try check()
        let result = try await operation(client, token, check)
        try check()
        return result
    }

    @discardableResult
    func createItem(draft: ItemDraft, name: String, session: VaultSession) async throws -> WriteOutcome {
        try await create(makeWriteRequest(draft: draft, name: name, original: nil, session: session), session: session)
    }

    /// Creates a personal copy of an organization item with everything it
    /// holds, including passkeys, SSH key material, and password history.
    /// Attachments stay behind: their files belong to the original item.
    ///
    /// Online only, unlike other personal creates: the caller trashes the
    /// original next, so returning must mean the server has the copy. A copy
    /// left in the queue could still be rejected later.
    func copyToPersonalVault(_ item: VaultItem, session: VaultSession) async throws {
        var request = try makeWriteRequest(draft: ItemDraft.from(item, session: session), name: item.name,
            original: item, session: session, toPersonalVault: true)
        request.lastKnownRevisionDate = nil // a new item, not an update
        let copy = request
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            _ = try await client.createCipher(copy, accessToken: accessToken)
        }
    }

    private func create(_ request: CipherWriteRequest, session: VaultSession) async throws -> WriteOutcome {
        let localId = "local-\(UUID().uuidString)"
        if canQueueOffline(request: request, session: session) {
            return try await journalPersonalWrite(.create, cipherId: localId, request: request,
                baseRevisionDate: nil, session: session)
        }
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            _ = try await client.createCipher(request, accessToken: accessToken)
        }
        return .sent
    }

    @discardableResult
    func updateItem(_ original: VaultItem, draft: ItemDraft, name: String, session: VaultSession) async throws -> WriteOutcome {
        let request = try makeWriteRequest(draft: draft, name: name, original: original, session: session)
        if canQueueOffline(request: request, session: session) {
            return try await journalPersonalWrite(.update, cipherId: original.id, request: request,
                baseRevisionDate: original.revisionDate, session: session)
        }
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            _ = try await client.updateCipher(id: original.id, request, accessToken: accessToken)
        }
        return .sent
    }

    /// A setup link changes only the authenticator key. Fetch the current
    /// encrypted login so unrelated fields, even unknown ones, are preserved.
    func setVerificationCode(_ field: String, on item: VaultItem, session: VaultSession) async throws {
        guard let store, let profileID = session.profileId else { throw NotOnline() }
        try await withOnlineMutation(session: session) { client, token, check in
            let snapshot = try await client.cipherUpdateSnapshot(id: item.id, accessToken: token)
            try check()
            let cipher = snapshot.cipher
            guard cipher.organizationId == item.organizationId, cipher.revisionDate == item.revisionDate,
                  let login = cipher.login, login.totp == item.encryptedTotp,
                  let key = session.orgKeyring.contentKey(forOrganization: cipher.organizationId,
                                                          cipherKey: cipher.key, userKey: session.userKey) else {
                throw VerificationCodeSetup.Failure.destinationChanged
            }
            guard try store.pendingWrites(profileId: profileID).allSatisfy({ $0.cipherId != item.id }) else {
                throw VerificationCodeSetup.Failure.pendingEdit
            }
            let encrypted = try key.encrypt(Data(field.utf8)).serialized
            let saved: Cipher
            do {
                saved = try await client.updateVerificationCode(encrypted, in: snapshot, encryptedFor: profileID,
                                                                accessToken: token)
                try check()
                guard saved.id == item.id, saved.login?.totp == encrypted else {
                    throw VerificationCodeSetup.Failure.saveUnconfirmed
                }
                try store.upsertCipher(profileId: profileID, cipher: saved)
            } catch {
                throw VerificationCodeSetup.Failure.saveUnconfirmed
            }
        }
    }

    /// Creates a brand-new item that belongs to an organization from the
    /// start, encrypted under that org's key and filed into `collectionIds`
    /// (`POST /ciphers/create`).
    func createItemInOrganization(
        draft: ItemDraft, name: String, organizationId: String,
        collectionIds: [String], session: VaultSession
    ) async throws {
        let request = try makeWriteRequest(
            draft: draft, name: name, original: nil, session: session,
            targetOrganizationId: organizationId
        )
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            _ = try await client.createCipherInOrganization(request, collectionIds: collectionIds, accessToken: accessToken)
        }
    }

    /// Moves an existing personal item into an organization: re-encrypts every
    /// field under the org's key and files it into `collectionIds`
    /// (`PUT /ciphers/{id}/share`). A one-way ownership transfer — the item is
    /// no longer personal afterward.
    func shareItemToOrganization(
        _ item: VaultItem, organizationId: String,
        collectionIds: [String], session: VaultSession
    ) async throws {
        let draft = ItemDraft.from(item, session: session)
        var request = try makeWriteRequest(
            draft: draft, name: item.name, original: item, session: session,
            targetOrganizationId: organizationId
        )
        guard let oldKey = session.contentKey(for: item),
              let newKey = session.orgKeyring.contentKey(forOrganization: organizationId, userKey: session.userKey) else {
            throw AppError.organizationKeyUnavailable
        }
        var attachments: [String: CipherWriteRequest.AttachmentWrite] = [:]
        for attachment in item.attachments ?? [] {
            guard let rekeyed = AttachmentEngine.rekeyed(attachment, from: oldKey, to: newKey) else {
                throw AppError.attachmentCannotMove
            }
            attachments[attachment.id] = rekeyed
        }
        if !attachments.isEmpty { request.attachments2 = attachments }
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            _ = try await client.shareCipher(id: item.id, request, collectionIds: collectionIds, accessToken: accessToken)
        }
    }

    /// Archives the item (hidden from the main vault + AutoFill, not trashed).
    func archiveItem(_ item: VaultItem, session: VaultSession) async throws {
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            try await client.archiveCipher(id: item.id, accessToken: accessToken)
        }
    }

    /// Restores an archived item to the active vault.
    func unarchiveItem(_ item: VaultItem, session: VaultSession) async throws {
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            try await client.unarchiveCipher(id: item.id, accessToken: accessToken)
        }
    }

    /// Moves the item to the server-side trash (recoverable from other
    /// clients until purged there). Offline, the delete is queued and the
    /// cached copy marked trashed.
    @discardableResult
    func deleteItem(_ item: VaultItem, session: VaultSession) async throws -> WriteOutcome {
        try session.authorization.check()
        if canQueueSoftDelete(item, session: session) {
            return try await journalPersonalWrite(.softDelete, cipherId: item.id, request: nil,
                baseRevisionDate: item.revisionDate, session: session)
        }
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            try await client.softDeleteCipher(id: item.id, accessToken: accessToken)
        }
        return .sent
    }

    private func canQueueSoftDelete(_ item: VaultItem, session: VaultSession) -> Bool {
        !item.isOrgItem && store != nil && session.profileId != nil
    }

    // MARK: Offline queueing

    /// Personal creates/updates/deletes are durable before transmission, even
    /// online. A lost reply or process death cannot turn into a blind replay.
    private func journalPersonalWrite(_ operation: PendingWriteOperation, cipherId: String,
                                      request: CipherWriteRequest?, baseRevisionDate: String?,
                                      session: VaultSession) async throws -> WriteOutcome {
        try session.authorization.check()
        guard let store, let profileId = session.profileId else { throw NotOnline() }
        let previousWrites = try store.pendingWrites(profileId: profileId)
        let previousAttempt = try store.pendingWriteAttempt(profileId: profileId)
        let alreadyPending = !previousWrites.isEmpty || previousAttempt != nil
        let payload = try request.map { String(decoding: try JSONEncoder().encode($0), as: UTF8.self) }
        let id = try store.appendPendingWrite(accountProfileId: profileId, operation: operation,
            cipherId: cipherId, payloadJSON: payload, baseRevisionDate: baseRevisionDate) {
                try session.validateBoundAccount(in: store)
            }.writeId
        guard !alreadyPending, let client = session.client, let token = session.accessToken else {
            try store.reapplyPendingWrites(profileId: profileId)
            return .queued
        }
        func send(_ client: WardenClient, _ token: String) async throws {
            try await SyncService.deliver(store: store, session: session, client: client, accessToken: token,
                operation: operation, cipherId: cipherId, request: request, writeIds: [id], discardRejectedWrite: true)
        }
        do {
            do {
                try await send(client, token)
            } catch WardenAPIError.httpFailure(401, let message) {
                // The token had expired. Nothing was applied and the edit is
                // still queued, so if it can't be refreshed now, a later sync
                // delivers it.
                guard let refreshed = await refreshSession?(session), let client = refreshed.client,
                      let token = refreshed.accessToken, try store.pendingWriteAttempt(profileId: profileId) == nil else {
                    throw WardenAPIError.httpFailure(statusCode: 401, message: message)
                }
                // A sync may have delivered it while the token was refreshing.
                if try store.pendingWrites(profileId: profileId).contains(where: { $0.writeId == id }) {
                    try await send(client, token)
                }
            }
            try session.authorization.check()
            return .sent
        } catch SyncService.PendingWriteFailure.uncertain {
            // The intent and its delivery boundary are already durable. Updating
            // the cache is best effort; a later pull overlays the same bytes.
            try? store.reapplyPendingWrites(profileId: profileId)
            throw SyncService.PendingWriteFailure.uncertain
        } catch {
            // Before-transmission failures may leave a safely queued edit. A
            // definite server/TLS rejection has atomically removed this batch.
            if try store.pendingWriteAttempt(profileId: profileId) == nil,
               try store.pendingWrites(profileId: profileId).contains(where: { $0.writeId == id }) {
                try store.reapplyPendingWrites(profileId: profileId)
                try session.authorization.check()
                return .queued
            }
            throw error
        }
    }

    /// Personal writes can be journaled before sending. Organization items
    /// remain online-only.
    private func canQueueOffline(request: CipherWriteRequest, session: VaultSession) -> Bool {
        request.organizationId == nil && store != nil && session.profileId != nil
    }

    /// Converts an encrypted write request into a `Cipher` for the cache by
    /// injecting the id/revision into its JSON. Every content value is already
    /// EncString ciphertext.
    nonisolated static func cipher(
        from request: CipherWriteRequest, id: String, revisionDate: String?
    ) throws -> Cipher {
        var object = try JSONSerialization.jsonObject(
            with: JSONEncoder().encode(request)
        ) as? [String: Any] ?? [:]
        object["id"] = id
        object["revisionDate"] = revisionDate
        let data = try JSONSerialization.data(withJSONObject: object)
        return try JSONDecoder().decode(Cipher.self, from: data)
    }


    /// Removes one passkey from a login and writes the item back with the
    /// rest of its data preserved. Matches on the (encrypted) credential id,
    /// which is unique per credential.
    func deletePasskey(_ passkey: Fido2Credential, from item: VaultItem, session: VaultSession) async throws {
        let remaining = (item.fido2Credentials ?? []).filter { $0.credentialId != passkey.credentialId }
        let draft = ItemDraft.from(item, session: session)
        let request = try makeWriteRequest(
            draft: draft, name: item.name, original: item, session: session, fido2Override: remaining
        )
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            _ = try await client.updateCipher(id: item.id, request, accessToken: accessToken)
        }
    }

    // MARK: Folder writes

    func createFolder(named name: String, session: VaultSession) async throws {
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            _ = try await client.createFolder(encryptedName: Self.encryptFolderName(name, userKey: session.userKey),
                                              accessToken: accessToken)
        }
    }

    func renameFolder(_ folder: VaultFolder, to name: String, session: VaultSession) async throws {
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            _ = try await client.updateFolder(id: folder.id, encryptedName: Self.encryptFolderName(name, userKey: session.userKey),
                                              accessToken: accessToken)
        }
    }

    /// Deletes the folder; its items survive with the folder cleared.
    func deleteFolder(_ folder: VaultFolder, session: VaultSession) async throws {
        try await withOnlineMutation(session: session) { client, accessToken, _ in
            try await client.deleteFolder(id: folder.id, accessToken: accessToken)
        }
    }

    // MARK: Request building

    func makeWriteRequest(
        draft: ItemDraft,
        name: String,
        original: VaultItem?,
        session: VaultSession,
        /// When non-nil, encrypt for this organization instead of the item's
        /// current owner — the target of a create-into-org or a move-to-org
        /// share. The item lands (or re-encrypts) under that org's key.
        targetOrganizationId: String? = nil,
        /// Encrypt an organization's item for the user's own vault.
        toPersonalVault: Bool = false,
        /// When non-nil, replaces the login's passkeys (an empty array clears
        /// them). When nil, the original's passkeys echo back verbatim. Used by
        /// passkey management to drop one without touching the rest.
        fido2Override: [Fido2Credential]? = nil
    ) throws -> CipherWriteRequest {
        try session.authorization.check()
        if let original, original.type == nil { throw AppError.unsupportedItemType }
        // Encrypt under the item's content key: the org key for a shared
        // item (keyed by the organization it belongs to), the user key for a
        // personal one. A create-into-org / move-to-org share overrides the
        // owner with `targetOrganizationId`. Refuse rather than mis-encrypt if
        // the key isn't held — the editor is gated on `session.canEdit`, so
        // this is a defensive backstop.
        let ownerOrganizationId = toPersonalVault ? nil : targetOrganizationId ?? original?.organizationId
        // Preserve the item's per-cipher key on an in-place edit (owner
        // unchanged): the fields this builder echoes verbatim — SSH material,
        // passkeys, password history, an unreadable custom field or seed — were
        // encrypted under that key, so the request must encrypt its edited
        // fields under the same key and carry the wrapped key back, or those
        // echoed fields would be orphaned under a key the item no longer
        // declares. A create, or a move/share into a different owner,
        // re-encrypts under that owner's key instead (no per-cipher key).
        let keepsCipherKey = original != nil && ownerOrganizationId == original?.organizationId
        let cipherKey = keepsCipherKey ? original?.encryptedKey : nil
        guard let contentKey = session.orgKeyring.contentKey(
            forOrganization: ownerOrganizationId, cipherKey: cipherKey, userKey: session.userKey
        ) else {
            throw AppError.organizationKeyUnavailable
        }
        // A move/share to a different owner re-encrypts the draft-derived fields
        // under the new key, but this builder still echoes some fields verbatim
        // from the original — SSH material, passkeys, extra/undecryptable URIs,
        // an unreadable TOTP seed, password history, preserved custom fields —
        // which are under the *previous* owner's key. They get re-wrapped into
        // the new key at the end (see below), or the move would orphan them.
        let isOwnerChange = original != nil && ownerOrganizationId != original?.organizationId
        func encrypt(_ value: String) throws -> String? {
            guard !value.isEmpty else { return nil }
            return try contentKey.encrypt(Data(value.utf8)).serialized
        }
        guard let encryptedName = try encrypt(name) else {
            throw CryptoError.encryptionFailed
        }

        // Tags (docs/design/TAGS.md): the tag UI's list, plus the value of
        // any NEW text row the user named `tags` — the editor routes those
        // into the tag set instead of minting a competing field. Marked
        // pre-existing duplicates stay ordinary fields.
        var tagSet = Tags.parse(draft.tagsText)
        for field in draft.customFields
        where field.preserved == nil && !field.isReservedDuplicate
            && field.kind == .text && Tags.isReservedFieldName(field.name) {
            tagSet = Tags.parse((tagSet + Tags.parse(field.value)).joined(separator: ","))
        }

        // Editable custom fields re-encrypt from the draft; preserved kinds
        // (boolean, linked, undecryptable) echo verbatim. Blank rows the
        // user added but never filled in are dropped, as are new rows that
        // were routed into the tag set above.
        var customFields: [CustomField] = try draft.customFields.compactMap { field in
            if let preserved = field.preserved { return preserved }
            let name = field.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !(name.isEmpty && field.value.isEmpty) else { return nil }
            if field.kind == .text, !field.isReservedDuplicate, Tags.isReservedFieldName(name) {
                return nil // routed into the tag set
            }
            return CustomField(
                type: field.kind == .hidden ? 1 : 0,
                name: try encrypt(name),
                value: try encrypt(field.value)
            )
        }
        // The managed tags field writes FIRST, so the read path's
        // first-match adoption deterministically picks it over any
        // preserved duplicates.
        if !tagSet.isEmpty {
            customFields.insert(CustomField(
                type: 0,
                name: try encrypt(Tags.reservedFieldName),
                value: try encrypt(tagSet.joined(separator: ", "))
            ), at: 0)
        }

        let type = original?.type ?? draft.type
        var request = CipherWriteRequest(
            type: type.rawValue,
            name: encryptedName,
            notes: try encrypt(draft.notes),
            favorite: draft.favorite,
            folderId: draft.folderId,
            organizationId: ownerOrganizationId,
            reprompt: draft.reprompt ? 1 : 0,
            fields: customFields.isEmpty ? nil : customFields,
            key: cipherKey,
            lastKnownRevisionDate: original?.revisionDate
        )
        // Other clients record changed hidden fields here for every item type.
        request.passwordHistory = knownHistory(of: original, session: session)
        switch type {
        case .sshKey:
            if let original {
                // Existing items: key material isn't edited in the editor; echo
                // the original payload back verbatim so a metadata edit (name,
                // favorite, folder, notes) never drops the key.
                request.sshKey = original.sshKey
            } else {
                // New items (UX-23): the draft's generated-or-pasted material,
                // encrypted field-for-field in the synced shape
                // (privateKey / publicKey / keyFingerprint).
                request.sshKey = Cipher.SshKey(
                    privateKey: try encrypt(draft.sshKey.privateKey),
                    publicKey: try encrypt(draft.sshKey.publicKey),
                    keyFingerprint: try encrypt(draft.sshKey.fingerprint)
                )
            }
        case .login:
            // Each editable URI re-encrypts with its match type; a URI that
            // failed to decrypt echoes verbatim; blank rows are dropped.
            let uris: [CipherWriteRequest.UriWrite] = try draft.uris.compactMap { uriDraft -> CipherWriteRequest.UriWrite? in
                if let preserved = uriDraft.preserved { return preserved }
                let trimmed = uriDraft.uri.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { return nil }
                return try .encrypting(trimmed, match: uriDraft.match?.rawValue, using: contentKey)
            }
            // A seed we couldn't decrypt is preserved rather than clobbered
            // by the editor's empty field.
            let totp = draft.totpUnreadable ? original?.encryptedTotp : try encrypt(draft.totp)
            // Passkeys aren't edited in the ordinary editor; echo them back
            // verbatim so an edit never drops a login's passkeys. Passkey
            // management passes an explicit override to remove one.
            let fido2Credentials: [Fido2Credential]?
            if let fido2Override {
                fido2Credentials = fido2Override.isEmpty ? nil : fido2Override
            } else {
                fido2Credentials = original?.fido2Credentials
            }
            request.login = .init(
                username: try encrypt(draft.username),
                password: try encrypt(draft.password),
                totp: totp,
                uris: uris.isEmpty ? nil : uris,
                fido2Credentials: fido2Credentials
            )
            request.passwordHistory = passwordHistory(draft: draft, original: original, session: session)
        case .secureNote:
            request.secureNote = .init()
        case .card:
            request.card = Cipher.Card(
                cardholderName: try encrypt(draft.card.cardholderName),
                brand: try encrypt(draft.card.brand),
                number: try encrypt(draft.card.number),
                expMonth: try encrypt(draft.card.expMonth),
                expYear: try encrypt(draft.card.expYear),
                code: try encrypt(draft.card.code)
            )
        case .identity:
            var identity = Cipher.Identity()
            identity.title = try encrypt(draft.identity.title)
            identity.firstName = try encrypt(draft.identity.firstName)
            identity.middleName = try encrypt(draft.identity.middleName)
            identity.lastName = try encrypt(draft.identity.lastName)
            identity.address1 = try encrypt(draft.identity.address1)
            identity.address2 = try encrypt(draft.identity.address2)
            identity.address3 = try encrypt(draft.identity.address3)
            identity.city = try encrypt(draft.identity.city)
            identity.state = try encrypt(draft.identity.state)
            identity.postalCode = try encrypt(draft.identity.postalCode)
            identity.country = try encrypt(draft.identity.country)
            identity.company = try encrypt(draft.identity.company)
            identity.email = try encrypt(draft.identity.email)
            identity.phone = try encrypt(draft.identity.phone)
            identity.ssn = try encrypt(draft.identity.ssn)
            identity.username = try encrypt(draft.identity.username)
            identity.passportNumber = try encrypt(draft.identity.passportNumber)
            identity.licenseNumber = try encrypt(draft.identity.licenseNumber)
            request.identity = identity
        }
        guard isOwnerChange else { return request }
        // Re-wrap the verbatim-echoed fields from the original item's content
        // key into the new owner's key. Refuse rather than move if that key
        // isn't held (the item would be unreadable anyway) — silently orphaning
        // SSH/passkey material and password history is worse than a failed move.
        guard let previousContentKey = session.orgKeyring.contentKey(
            forOrganization: original?.organizationId, cipherKey: original?.encryptedKey, userKey: session.userKey
        ) else {
            throw AppError.organizationKeyUnavailable
        }
        return Self.rewrappingEchoedFields(request, from: previousContentKey, to: contentKey)
    }

    /// Re-wraps a single field from `from`-key ciphertext to `to`-key
    /// ciphertext. Best-effort: a value that isn't a parseable EncString, or
    /// doesn't decrypt under `from` (already re-encrypted under `to`, or a plain
    /// non-encrypted value like a passkey's `creationDate`), is returned
    /// unchanged — so the pass transforms exactly the fields a move echoed
    /// verbatim under the previous owner's key, and no others.
    private static func rewrap(_ value: String?, from: SymmetricCryptoKey, to: SymmetricCryptoKey) -> String? {
        guard let value, let parsed = try? EncString(parsing: value),
              let plaintext = try? from.decrypt(parsed) else { return value }
        return (try? to.encrypt(plaintext).serialized) ?? value
    }

    /// Re-wraps every field a move echoes verbatim from the original item into
    /// the new owner's content key `to`, so an owner change never orphans SSH
    /// material, passkeys, extra/undecryptable URIs, an unreadable TOTP seed,
    /// password history, or preserved custom fields under a key the item no
    /// longer declares. Draft-derived fields are already under `to` and pass
    /// through ``rewrap`` untouched.
    private static func rewrappingEchoedFields(
        _ request: CipherWriteRequest, from: SymmetricCryptoKey, to: SymmetricCryptoKey
    ) -> CipherWriteRequest {
        func rw(_ value: String?) -> String? { rewrap(value, from: from, to: to) }
        var request = request
        if let ssh = request.sshKey {
            request.sshKey = Cipher.SshKey(
                privateKey: rw(ssh.privateKey), publicKey: rw(ssh.publicKey),
                keyFingerprint: rw(ssh.keyFingerprint)
            )
        }
        if var login = request.login {
            login.totp = rw(login.totp)
            login.uris = login.uris?.map { .init(uri: rw($0.uri), match: $0.match, uriChecksum: rw($0.uriChecksum)) }
            login.fido2Credentials = login.fido2Credentials?.map { credential in
                Fido2Credential(
                    credentialId: rw(credential.credentialId), keyType: rw(credential.keyType),
                    keyAlgorithm: rw(credential.keyAlgorithm), keyCurve: rw(credential.keyCurve),
                    keyValue: rw(credential.keyValue), rpId: rw(credential.rpId),
                    userHandle: rw(credential.userHandle), userName: rw(credential.userName),
                    userDisplayName: rw(credential.userDisplayName), counter: rw(credential.counter),
                    rpName: rw(credential.rpName), discoverable: rw(credential.discoverable),
                    creationDate: credential.creationDate
                )
            }
            request.login = login
        }
        request.passwordHistory = request.passwordHistory?.map {
            PasswordHistoryEntry(lastUsedDate: $0.lastUsedDate, password: rw($0.password) ?? $0.password)
        }
        request.fields = request.fields?.map {
            CustomField(type: $0.type, name: rw($0.name), value: rw($0.value), linkedId: $0.linkedId)
        }
        return request
    }

    private static func encryptFolderName(_ name: String, userKey: SymmetricCryptoKey) throws -> String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw AppError.emptyFolderName }
        return try userKey.encrypt(Data(trimmed.utf8)).serialized
    }

    /// Existing history plus the outgoing password (still ciphertext) when it
    /// changed. Keeps the 5 most recent, newest first, like the official
    /// clients, which would otherwise trim the wrong end.
    /// The item's history, including any a sync filled in after the editor was
    /// opened: the editor's own copy may predate it.
    private func knownHistory(of original: VaultItem?, session: VaultSession) -> [PasswordHistoryEntry]? {
        guard let original, let current = session.allItems.first(where: { $0.id == original.id }),
              current.encryptedKey == original.encryptedKey, current.organizationId == original.organizationId else {
            return original?.passwordHistory
        }
        return PasswordHistoryEntry.merged(original.passwordHistory, current.passwordHistory)
    }

    private func passwordHistory(draft: ItemDraft, original: VaultItem?, session: VaultSession) -> [PasswordHistoryEntry]? {
        guard let original else { return nil }
        var history = knownHistory(of: original, session: session) ?? []
        if let oldEncrypted = original.encryptedPassword,
           let oldPassword = session.revealPassword(for: original),
           oldPassword != draft.password {
            history.insert(PasswordHistoryEntry(lastUsedDate: Self.iso8601Now(), password: oldEncrypted), at: 0)
        }
        return PasswordHistoryEntry.merged(history, nil)
    }

    private static func iso8601Now() -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: Date())
    }
}
