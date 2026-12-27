import Foundation
import WardenCrypto

/// A stateless client for the Bitwarden-compatible HTTP API.
public struct WardenClient: Sendable {
    public let environment: ServerEnvironment
    private let session: URLSession
    /// Carries attachment and file Send bodies only; see ``makeSession(resourceTimeout:)``.
    let transferSession: URLSession
    /// Called when a server accepts a request (2xx). Lets a caller tell an
    /// operation that was refused outright from one that failed partway, which
    /// must not simply be run again.
    public var onAccepted: (@Sendable () -> Void)?

    /// Bitwarden cloud rejects requests without these client identity
    /// headers ("required to prevent encryption errors"), and Vaultwarden
    /// refuses sign-ins without the version from 1.38.0.
    static let clientName = "mobile"
    static let clientVersion = "2025.6.0"

    /// Hard ceiling on a single response body. A hostile server cannot make
    /// the client buffer an unbounded sync payload into memory (the AutoFill
    /// extension's jetsam limit is only tens of MB).
    static let maxResponseBytes: Int64 = 50 * 1024 * 1024

    /// A private, ephemeral session with explicit timeouts and no on-disk
    /// cache or cookie storage, so a stalled self-hosted server can't hang the
    /// UI (or the extension) indefinitely on `URLSession.shared`'s defaults.
    private static let defaultSession = makeSession(resourceTimeout: 90)

    /// File bodies reach 500 MB, which a 90-second total limit would abort on
    /// an ordinary connection. The 30-second idle timeout still ends a stalled
    /// transfer, and downloads stay bounded by ``maxAttachmentBytes``. Every
    /// other call keeps the short limit: `/sync` runs unattended, so a server
    /// must not be able to hold that response open.
    private static let defaultTransferSession = makeSession(resourceTimeout: 4 * 60 * 60)

    private static func makeSession(resourceTimeout: TimeInterval) -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 30
        configuration.timeoutIntervalForResource = resourceTimeout
        configuration.waitsForConnectivity = false
        configuration.httpCookieStorage = nil
        configuration.urlCache = nil
        return URLSession(configuration: configuration)
    }

    public init(environment: ServerEnvironment, session: URLSession? = nil) {
        self.environment = environment
        self.session = session ?? Self.defaultSession
        self.transferSession = session ?? Self.defaultTransferSession
    }

    /// Adds the client identity headers every Bitwarden endpoint expects.
    func applyClientHeaders(to request: inout URLRequest) {
        request.setValue(Self.clientName, forHTTPHeaderField: "Bitwarden-Client-Name")
        request.setValue(Self.clientVersion, forHTTPHeaderField: "Bitwarden-Client-Version")
        request.setValue("1", forHTTPHeaderField: "Device-Type") // iOS
    }

    // MARK: Endpoints

    /// Asks the identity server which KDF and parameters the account uses.
    public func prelogin(email: String) async throws -> PreloginResponse {
        func discover(_ path: String) async throws -> PreloginResponse {
            try Task.checkCancellation()
            var request = URLRequest(url: environment.identityBaseURL.appendingPathComponent(path))
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONEncoder().encode(["email": email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()])
            return try await send(request)
        }
        do { return try await discover("accounts/prelogin/password") }
        catch WardenAPIError.httpFailure(404, _), WardenAPIError.httpFailure(405, _) {
            return try await discover("accounts/prelogin")
        }
    }

    /// Exchanges the master password authorization hash for tokens and the
    /// protected user key. Throws ``WardenAPIError/twoFactorRequired(providers:)``
    /// when the account needs a second factor that wasn't provided.
    public func login(
        email: String,
        masterPasswordHash: String,
        deviceIdentifier: String,
        deviceName: String = "iWarden",
        twoFactor: TwoFactorCredentials? = nil,
        newDeviceOtp: String? = nil
    ) async throws -> IdentityTokenResponse {
        var request = URLRequest(url: environment.identityBaseURL.appendingPathComponent("connect/token"))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded; charset=utf-8", forHTTPHeaderField: "Content-Type")
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        request.setValue(base64Url(normalizedEmail), forHTTPHeaderField: "Auth-Email")
        applyClientHeaders(to: &request)
        var fields: [(String, String)] = [
            ("grant_type", "password"),
            // Use the same normalized email as the Auth-Email header — the
            // previous raw `email` could differ in whitespace/casing, causing
            // server-side account lookup mismatches.
            ("username", normalizedEmail),
            ("password", masterPasswordHash),
            ("scope", "api offline_access"),
            ("client_id", "mobile"),
            ("deviceType", "1"), // iOS
            ("deviceIdentifier", deviceIdentifier),
            ("deviceName", deviceName),
        ]
        if let twoFactor {
            fields.append(("twoFactorProvider", String(twoFactor.provider)))
            fields.append(("twoFactorToken", twoFactor.token))
            fields.append(("twoFactorRemember", twoFactor.remember ? "1" : "0"))
        }
        if let newDeviceOtp {
            fields.append(("newDeviceOtp", newDeviceOtp))
        }
        request.httpBody = Data(formEncoded(fields).utf8)

        let (data, http) = try await loadData(for: request)
        if (200..<300).contains(http.statusCode) {
            do {
                return try JSONDecoder().decode(IdentityTokenResponse.self, from: data)
            } catch let error as WardenAPIError {
                throw error
            } catch {
                throw WardenAPIError.decodingFailure(String(describing: error))
            }
        }
        throw Self.loginError(statusCode: http.statusCode, data: data)
    }

    /// Classifies a failed token response into the most actionable error,
    /// preserving the server's own human-readable message.
    static func loginError(statusCode: Int, data: Data) -> WardenAPIError {
        let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        if let providers = twoFactorProviders(in: data) {
            return .twoFactorRequired(providers: providers, securityKey: securityKeyChallenge(in: data))
        }
        if body?["HCaptcha_SiteKey"] != nil || body?["captchaToken"] != nil {
            return .captchaRequired
        }
        let errorModelMessage = (body?["ErrorModel"] as? [String: Any])?["Message"] as? String
        let description = body?["error_description"] as? String
        let message = errorModelMessage ?? description
        // New-device login protection: the server emails a code and rejects
        // the grant until it is resubmitted as `newDeviceOtp`. Neither
        // Bitwarden nor Vaultwarden expose a dedicated machine-readable code
        // for this state (both ride on `invalid_grant`), so classification
        // falls back to message text — pinned by fixture tests, with both
        // spaced and snake_case spellings in case the wording shifts.
        let haystack = "\(description ?? "") \(errorModelMessage ?? "")".lowercased()
        if haystack.contains("new device") || haystack.contains("new_device")
            || haystack.contains("device verification") || haystack.contains("device_verification")
            || haystack.contains("verify your identity") || haystack.contains("newdeviceotp") {
            return .newDeviceVerificationRequired(message: message)
        }
        return .httpFailure(
            statusCode: statusCode,
            message: message ?? String(data: data.prefix(512), encoding: .utf8)
        )
    }

    /// Extracts the provider list from a two-factor challenge body,
    /// tolerating both string and numeric ids.
    private static func twoFactorProviders(in data: Data) -> [Int]? {
        guard let body = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let raw = body["TwoFactorProviders"] as? [Any], !raw.isEmpty else {
            return nil
        }
        let providers = raw.compactMap { value -> Int? in
            if let number = value as? Int { return number }
            if let string = value as? String { return Int(string) }
            return nil
        }
        return providers.isEmpty ? nil : providers
    }

    /// Extracts the WebAuthn assertion challenge (provider 7) from a two-factor
    /// challenge body's `TwoFactorProviders2["7"]` object, tolerant of string
    /// or numeric provider keys. Nil when provider 7 is absent or unparseable.
    private static func securityKeyChallenge(in data: Data) -> SecurityKeyChallenge? {
        guard let body = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let providers2 = body["TwoFactorProviders2"] as? [String: Any] else {
            return nil
        }
        guard let blob = providers2["7"] ?? providers2[String(7)] else { return nil }
        return SecurityKeyChallenge(providerBlob: blob)
    }

    /// Asks the server to email a two-factor login code (provider 1) to the
    /// account's address. Anonymous by design — the user has no session yet —
    /// so it authenticates with the master-password authorization hash, like
    /// the token grant itself. Official clients call this when the email
    /// method is selected; servers do not reliably send the code unprompted.
    public func sendTwoFactorEmailCode(
        email: String,
        masterPasswordHash: String,
        deviceIdentifier: String
    ) async throws {
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("two-factor/send-email-login"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode([
            "email": email,
            "masterPasswordHash": masterPasswordHash,
            "deviceIdentifier": deviceIdentifier,
        ])
        try await sendExpectingSuccess(request)
    }

    /// Exchanges a refresh token for a fresh access token (and usually a
    /// rotated refresh token). Throws ``WardenAPIError/refreshTokenExpired``
    /// (not a generic failure) when the server rejects the token as
    /// `invalid_grant`, so the caller can distinguish "log in again" from a
    /// retryable transient error.
    public func refresh(refreshToken: String) async throws -> IdentityTokenResponse {
        var request = URLRequest(url: environment.identityBaseURL.appendingPathComponent("connect/token"))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded; charset=utf-8", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(formEncoded([
            ("grant_type", "refresh_token"),
            ("client_id", "mobile"),
            ("refresh_token", refreshToken),
        ]).utf8)
        applyClientHeaders(to: &request)

        let (data, http) = try await loadData(for: request)
        if (200..<300).contains(http.statusCode) {
            do {
                return try JSONDecoder().decode(IdentityTokenResponse.self, from: data)
            } catch let error as WardenAPIError {
                throw error
            } catch {
                throw WardenAPIError.decodingFailure(String(describing: error))
            }
        }
        let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        if (body?["error"] as? String) == "invalid_grant" {
            throw WardenAPIError.refreshTokenExpired
        }
        throw WardenAPIError.httpFailure(
            statusCode: http.statusCode,
            message: (body?["error_description"] as? String) ?? String(data: data.prefix(512), encoding: .utf8)
        )
    }

    /// Registers on servers with open signups, including the verification-token
    /// handshake on current Vaultwarden. Email/captcha challenges require web
    /// completion. Only a missing verification route enables legacy routes.
    public func register(_ request: RegisterRequest) async throws {
        var request = request
        var verification = URLRequest(url: environment.identityBaseURL.appendingPathComponent("accounts/register/send-verification-email"))
        verification.httpMethod = "POST"
        verification.setValue("application/json", forHTTPHeaderField: "Content-Type")
        verification.setValue("application/json", forHTTPHeaderField: "Accept")
        verification.httpBody = try JSONEncoder().encode(["email": request.email, "name": request.name ?? ""])
        applyClientHeaders(to: &verification)
        let (verificationData, verificationHTTP) = try await loadData(for: verification)
        let legacy = verificationHTTP.statusCode == 404
        if !legacy {
            guard (200..<300).contains(verificationHTTP.statusCode) else {
                throw Self.loginError(statusCode: verificationHTTP.statusCode, data: verificationData)
            }
            guard verificationHTTP.statusCode != 204, !verificationData.isEmpty else {
                throw WardenAPIError.registrationVerificationRequired
            }
            guard let token = try? JSONDecoder().decode(String.self, from: verificationData), !token.isEmpty else {
                throw WardenAPIError.invalidServerResponse("registration verification token missing")
            }
            request.emailVerificationToken = token
        }
        func post(to url: URL) async throws -> (Data, HTTPURLResponse) {
            try Task.checkCancellation()
            var httpRequest = URLRequest(url: url)
            httpRequest.httpMethod = "POST"
            httpRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
            applyClientHeaders(to: &httpRequest)
            httpRequest.httpBody = try JSONEncoder().encode(request)
            return try await loadData(for: httpRequest)
        }
        let path = legacy ? "accounts/register" : "accounts/register/finish"
        var (data, http) = try await post(to: environment.identityBaseURL.appendingPathComponent(path))
        if legacy, http.statusCode == 404 {
            (data, http) = try await post(to: environment.apiBaseURL.appendingPathComponent("accounts/register"))
        }
        guard (200..<300).contains(http.statusCode) else {
            throw Self.loginError(statusCode: http.statusCode, data: data)
        }
    }

    /// Pulls the full vault.
    public func sync(accessToken: String) async throws -> SyncResponse {
        try await syncWithRawData(accessToken: accessToken).snapshot
    }

    /// The decoded snapshot and the exact response used to validate recovery.
    public func syncWithRawData(accessToken: String) async throws -> (snapshot: SyncResponse, rawData: Data) {
        let data = try await rawSync(accessToken: accessToken)
        return (try decodeResponse(SyncResponse.self, from: data), data)
    }

    /// Authenticated account identity, used to verify refresh-token ownership
    /// before an offline queue can mutate the server's vault.
    public func profile(accessToken: String) async throws -> Profile {
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("accounts/profile"))
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        return try await send(request)
    }

    /// Millisecond timestamp of the account's last server-side change.
    /// Clients compare it to the value seen at the last sync to skip
    /// pulling an unchanged vault.
    public func accountRevisionDate(accessToken: String) async throws -> Int64 {
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("accounts/revision-date"))
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let data = try await sendExpectingSuccess(request)
        let body = String(data: data, encoding: .utf8)?
            .trimmingCharacters(in: CharacterSet(charactersIn: "\" \n")) ?? ""
        guard let millis = Int64(body) else {
            throw WardenAPIError.decodingFailure("revision-date was not a timestamp")
        }
        return millis
    }

    // MARK: Folder writes

    public func createFolder(encryptedName: String, accessToken: String) async throws -> Folder {
        try await send(authorizedJSONRequest(
            path: "folders", method: "POST", body: ["name": encryptedName], accessToken: accessToken
        ))
    }

    public func updateFolder(id: String, encryptedName: String, accessToken: String) async throws -> Folder {
        let id = try validatedPathID(id)
        return try await send(authorizedJSONRequest(
            path: "folders/\(id)", method: "PUT", body: ["name": encryptedName], accessToken: accessToken
        ))
    }

    /// Deletes the folder; the server clears the folder from its items
    /// without deleting them.
    public func deleteFolder(id: String, accessToken: String) async throws {
        let id = try validatedPathID(id)
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("folders/\(id)"))
        request.httpMethod = "DELETE"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        try await sendExpectingSuccess(request)
    }

    // MARK: Cipher writes

    private func routedCipher(_ cipher: CipherWriteRequest, token: String) -> CipherWriteRequest {
        var cipher = cipher
        // Routing metadata only: the server authenticates this token and
        // checks encryptedFor. This claim does not authorize local key use.
        let pieces = token.split(separator: ".", omittingEmptySubsequences: false)
        if cipher.encryptedFor == nil, pieces.count == 3, pieces[1].count < 16384 {
            var base64 = pieces[1].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
            if let data = Data(base64Encoded: base64),
               let claims = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let subject = claims["sub"] as? String, !subject.isEmpty {
                cipher.encryptedFor = subject
            }
        }
        return cipher
    }

    public func createCipher(_ cipher: CipherWriteRequest, accessToken: String) async throws -> Cipher {
        try await send(authorizedJSONRequest(path: "ciphers", method: "POST", body: routedCipher(cipher, token: accessToken), accessToken: accessToken))
    }

    public func updateCipher(id: String, _ cipher: CipherWriteRequest, accessToken: String) async throws -> Cipher {
        let id = try validatedPathID(id)
        return try await send(authorizedJSONRequest(path: "ciphers/\(id)", method: "PUT", body: routedCipher(cipher, token: accessToken), accessToken: accessToken))
    }

    /// Fetch the current revision and encrypted fields for a narrow login edit.
    public func cipherUpdateSnapshot(id: String, accessToken: String) async throws -> CipherUpdateSnapshot {
        let id = try validatedPathID(id)
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("ciphers/\(id)"))
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let (data, http) = try await loadData(for: request)
        guard (200..<300).contains(http.statusCode) else {
            throw WardenAPIError.httpFailure(statusCode: http.statusCode, message: nil)
        }
        let cipher = try JSONDecoder().decode(Cipher.self, from: data)
        guard cipher.id == id else { throw WardenAPIError.invalidServerResponse("cipher identity mismatch") }
        return CipherUpdateSnapshot(cipher: cipher, data: data)
    }

    /// Append without replacing existing passkeys or unknown encrypted fields.
    /// A revision conflict is returned to the caller; never retry by overwriting.
    public func appendPasskey(_ credential: Fido2Credential, to snapshot: CipherUpdateSnapshot,
                              encryptedFor: String, accessToken: String) async throws -> Cipher {
        guard snapshot.cipher.organizationId == nil else {
            throw WardenAPIError.invalidServerResponse("login is not eligible for passkey registration")
        }
        return try await updateLogin(snapshot, encryptedFor: encryptedFor, accessToken: accessToken) { login in
            let encoded = try JSONSerialization.jsonObject(with: JSONEncoder().encode(credential))
            var credentials = (login["fido2Credentials"] as? [[String: Any]]) ?? []
            if let value = login["fido2Credentials"], !(value is NSNull), !(value is [[String: Any]]) {
                throw WardenAPIError.invalidServerResponse("invalid existing passkey payload")
            }
            guard let entry = encoded as? [String: Any] else {
                throw WardenAPIError.invalidServerResponse("invalid new passkey payload")
            }
            credentials.append(entry)
            login["fido2Credentials"] = credentials
        }
    }

    /// Changes the encrypted authenticator key without re-encoding any other fields.
    public func updateVerificationCode(_ encryptedTotp: String, in snapshot: CipherUpdateSnapshot,
                                       encryptedFor: String, accessToken: String) async throws -> Cipher {
        try await updateLogin(snapshot, encryptedFor: encryptedFor, accessToken: accessToken) { login in
            login["totp"] = encryptedTotp
        }
    }

    private func updateLogin(_ snapshot: CipherUpdateSnapshot, encryptedFor: String, accessToken: String,
                             _ edit: (inout [String: Any]) throws -> Void) async throws -> Cipher {
        let cipher = snapshot.cipher
        let id = try validatedPathID(cipher.id)
        guard cipher.type == 1, cipher.deletedDate == nil, cipher.archivedDate == nil,
              let revision = cipher.revisionDate, !revision.isEmpty,
              var root = try JSONSerialization.jsonObject(with: snapshot.data) as? [String: Any],
              var login = root["login"] as? [String: Any] else {
            throw WardenAPIError.invalidServerResponse("login is not eligible for a credential update")
        }
        try edit(&login)
        root["login"] = login
        root["encryptedFor"] = encryptedFor
        root["lastKnownRevisionDate"] = revision
        for field in ["id", "object", "revisionDate", "creationDate", "deletedDate", "archivedDate", "attachments"] {
            root.removeValue(forKey: field)
        }
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("ciphers/\(id)"))
        request.httpMethod = "PUT"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: root)
        return try await send(request)
    }

    /// Creates a cipher owned by an organization from the start, filed into
    /// `collectionIds` (`POST /ciphers/create`). The cipher must already be
    /// encrypted under the organization's key with `organizationId` set.
    public func createCipherInOrganization(
        _ cipher: CipherWriteRequest, collectionIds: [String], accessToken: String
    ) async throws -> Cipher {
        struct Body: Encodable { let cipher: CipherWriteRequest; let collectionIds: [String] }
        return try await send(authorizedJSONRequest(
            path: "ciphers/create", method: "POST",
            body: Body(cipher: routedCipher(cipher, token: accessToken), collectionIds: collectionIds), accessToken: accessToken
        ))
    }

    /// Moves a personal cipher into an organization (`PUT /ciphers/{id}/share`).
    /// The cipher must be re-encrypted under the org key with `organizationId`
    /// set; `collectionIds` files it into the org's collections. One-way: the
    /// item is no longer personal afterward.
    public func shareCipher(
        id: String, _ cipher: CipherWriteRequest, collectionIds: [String], accessToken: String
    ) async throws -> Cipher {
        let id = try validatedPathID(id)
        struct Body: Encodable { let cipher: CipherWriteRequest; let collectionIds: [String] }
        return try await send(authorizedJSONRequest(
            path: "ciphers/\(id)/share", method: "PUT",
            body: Body(cipher: routedCipher(cipher, token: accessToken), collectionIds: collectionIds), accessToken: accessToken
        ))
    }

    /// The account's registered devices/sessions (`GET /devices`), newest
    /// first. Read-only — for showing where the account is signed in.
    public func devices(accessToken: String) async throws -> [Device] {
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("devices"))
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        struct List: Decodable { let data: [Device] }
        let list: List = try await send(request)
        return list.data.sorted { ($0.creationDate ?? "") > ($1.creationDate ?? "") }
    }

    /// Archives the cipher (`PUT /ciphers/{id}/archive`): sets its
    /// `archivedDate` so clients hide it from the main vault and AutoFill
    /// without trashing it.
    public func archiveCipher(id: String, accessToken: String) async throws {
        let id = try validatedPathID(id)
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("ciphers/\(id)/archive"))
        request.httpMethod = "PUT"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        try await sendExpectingSuccess(request)
    }

    /// Restores an archived cipher to the active vault
    /// (`PUT /ciphers/{id}/unarchive`), clearing its `archivedDate`.
    public func unarchiveCipher(id: String, accessToken: String) async throws {
        let id = try validatedPathID(id)
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("ciphers/\(id)/unarchive"))
        request.httpMethod = "PUT"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        try await sendExpectingSuccess(request)
    }

    /// Moves the cipher to the trash (recoverable from other clients).
    public func softDeleteCipher(id: String, accessToken: String) async throws {
        let id = try validatedPathID(id)
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("ciphers/\(id)/delete"))
        request.httpMethod = "PUT"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        try await sendExpectingSuccess(request)
    }

    /// Restores a trashed cipher to the active vault
    /// (`PUT /ciphers/{id}/restore`), clearing its `deletedDate`.
    public func restoreCipher(id: String, accessToken: String) async throws {
        let id = try validatedPathID(id)
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("ciphers/\(id)/restore"))
        request.httpMethod = "PUT"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        try await sendExpectingSuccess(request)
    }

    /// Bulk-imports folders and ciphers in a single request via
    /// `POST /ciphers/import`. The server creates the folders, the ciphers, and
    /// the folder assignments together (atomically on Bitwarden; best-effort on
    /// Vaultwarden). A 404/405/501 means the server does not implement the
    /// endpoint — the caller can fall back to per-item ``createCipher(_:accessToken:)``
    /// by catching ``WardenAPIError/httpFailure(statusCode:message:)``.
    public func importCiphers(_ request: CipherImportRequest, accessToken: String) async throws {
        var request = request
        request.ciphers = request.ciphers.map { routedCipher($0, token: accessToken) }
        try await sendExpectingSuccess(authorizedJSONRequest(
            path: "ciphers/import", method: "POST", body: request, accessToken: accessToken
        ))
    }

    /// Permanently deletes the cipher.
    public func permanentlyDeleteCipher(id: String, accessToken: String) async throws {
        let id = try validatedPathID(id)
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("ciphers/\(id)"))
        request.httpMethod = "DELETE"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        try await sendExpectingSuccess(request)
    }

    // MARK: Attachments

    /// Encrypted attachment blobs get their own budget: they are the one
    /// payload legitimately larger than any JSON response.
    static let maxAttachmentBytes: Int64 = 512 * 1024 * 1024

    /// Characters an EncString can contain: base64 plus the `.`/`|` separators
    /// (and `-`/`_` for the url-safe variant). Used to validate server-echoed
    /// values before they are interpolated into a request header.
    static let encStringAllowed = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=.|-_"
    )

    /// Registers a new attachment on a cipher (the v2 flow) and returns the
    /// upload ticket. `encryptedKey`/`encryptedFileName` are EncStrings under
    /// the user key; `fileSize` is the size of the **encrypted** blob, which
    /// the server checks against the actual upload.
    public func createAttachment(
        cipherId: String,
        encryptedKey: String,
        encryptedFileName: String,
        fileSize: Int,
        accessToken: String
    ) async throws -> AttachmentUploadTicket {
        struct Body: Encodable {
            let key: String
            let fileName: String
            let fileSize: Int
            let adminRequest = false
        }
        let id = try validatedPathID(cipherId)
        return try await send(authorizedJSONRequest(
            path: "ciphers/\(id)/attachment/v2",
            method: "POST",
            body: Body(key: encryptedKey, fileName: encryptedFileName, fileSize: fileSize),
            accessToken: accessToken
        ))
    }

    /// Uploads the encrypted blob for a registered attachment. Direct tickets
    /// (Vaultwarden, self-hosted Bitwarden) post multipart to the API server —
    /// the destination is derived from the ids, like official clients, rather
    /// than trusting the ticket's URL. Azure tickets (Bitwarden cloud) PUT to
    /// the ticket's SAS URL, which authorizes via its own query token.
    public func uploadAttachment(
        cipherId: String,
        ticket: AttachmentUploadTicket,
        data: Data,
        accessToken: String
    ) async throws {
        if ticket.fileUploadType == 1 {
            guard let urlString = ticket.url, let url = URL(string: urlString),
                  url.scheme == "https" else {
                throw WardenAPIError.invalidServerResponse("invalid Azure upload URL")
            }
            var request = URLRequest(url: url)
            request.httpMethod = "PUT"
            request.setValue("BlockBlob", forHTTPHeaderField: "x-ms-blob-type")
            request.httpBody = data
            try await sendExpectingSuccess(request, over: transferSession)
            return
        }
        let cipherId = try validatedPathID(cipherId)
        let attachmentId = try validatedPathID(ticket.attachmentId)
        var request = URLRequest(
            url: environment.apiBaseURL.appendingPathComponent("ciphers/\(cipherId)/attachment/\(attachmentId)")
        )
        request.httpMethod = "POST"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let boundary = "iwarden-\(UUID().uuidString)"
        request.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        var body = Data("--\(boundary)\r\n".utf8)
        body.append(Data("Content-Disposition: form-data; name=\"data\"; filename=\"data\"\r\n".utf8))
        body.append(Data("Content-Type: application/octet-stream\r\n\r\n".utf8))
        body.append(data)
        body.append(Data("\r\n--\(boundary)--\r\n".utf8))
        request.httpBody = body
        try await sendExpectingSuccess(request, over: transferSession)
    }

    /// Fetches a fresh download descriptor for an attachment (sync-time URLs
    /// can carry expired tokens).
    public func attachmentDownloadInfo(
        cipherId: String,
        attachmentId: String,
        accessToken: String
    ) async throws -> AttachmentDownloadInfo {
        let cipherId = try validatedPathID(cipherId)
        let attachmentId = try validatedPathID(attachmentId)
        var request = URLRequest(
            url: environment.apiBaseURL.appendingPathComponent("ciphers/\(cipherId)/attachment/\(attachmentId)")
        )
        request.httpMethod = "GET"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        return try await send(request)
    }

    /// Downloads an encrypted attachment blob. The URL comes from
    /// ``attachmentDownloadInfo(cipherId:attachmentId:accessToken:)`` and
    /// authorizes via its own embedded token, so no Authorization header is
    /// attached (it must not leak to cloud storage hosts).
    public func downloadAttachment(from urlString: String) async throws -> Data {
        // `https` only, matching the upload paths. The previous allowance for
        // `http` was inconsistent with those and with
        // `ServerEnvironment.selfHosted(validating:)`; ATS blocks the load in
        // practice, so this only closes the gap that would open if an ATS
        // exception were ever added.
        guard let url = URL(string: urlString), url.scheme == "https" else {
            throw WardenAPIError.invalidServerResponse("invalid attachment download URL")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        applyClientHeaders(to: &request)
        // Same bounded reader as every other response: the 512 MB ceiling has
        // to bound the allocation, not just reject the result afterwards.
        // No Authorization header is attached (see the doc comment).
        let (data, http) = try await loadData(for: request, limit: Self.maxAttachmentBytes, over: transferSession)
        guard (200..<300).contains(http.statusCode) else {
            throw WardenAPIError.httpFailure(statusCode: http.statusCode, message: nil)
        }
        return data
    }

    // MARK: Sends

    /// Creates a Send (text in v1; the content fields arrive pre-encrypted).
    public func createSend(_ send: SendCreateRequest, accessToken: String) async throws -> Send {
        try await self.send(authorizedJSONRequest(
            path: "sends", method: "POST", body: send, accessToken: accessToken
        ))
    }

    /// Lists the account's Sends.
    public func sends(accessToken: String) async throws -> [Send] {
        struct SendList: Decodable { let data: [Send] }
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("sends"))
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let list: SendList = try await send(request)
        return list.data
    }

    /// Deletes a Send.
    public func deleteSend(id: String, accessToken: String) async throws {
        let id = try validatedPathID(id)
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("sends/\(id)"))
        request.httpMethod = "DELETE"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        try await sendExpectingSuccess(request)
    }

    /// Recipient access without an account. Current servers exchange the
    /// Send id/password hash for a short-lived, Send-scoped token. Legacy
    /// servers accept the hash directly. 401 means a required/incorrect
    /// password; 404 means missing, expired, or over its access limit.
    public func accessSend(accessId: String, passwordHash: String? = nil) async throws -> SendAccess {
        // Access ids are base64url, so underscore is legal — but path
        // metacharacters still are not.
        let allowed = CharacterSet(charactersIn:
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        guard !accessId.isEmpty, accessId.unicodeScalars.allSatisfy(allowed.contains) else {
            throw WardenAPIError.invalidServerResponse("unsafe identifier in request path")
        }
        struct AccessBody: Encodable { let password: String? }
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("sends/access/\(accessId)"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(AccessBody(password: passwordHash))
        do { return try await send(request) }
        catch WardenAPIError.httpFailure(let status, let message) where status == 404 || status == 405 {
            let legacyError = WardenAPIError.httpFailure(statusCode: status, message: message)
            guard let token = try await sendRecipientToken(accessId: accessId, passwordHash: passwordHash) else {
                throw legacyError
            }
            try Task.checkCancellation()
            request.url = environment.apiBaseURL.appendingPathComponent("sends/access")
            request.httpBody = nil
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            return try await send(request)
        }
    }

    /// This is a recipient credential, never an account access/refresh token.
    /// Nil means the server explicitly does not implement this grant.
    private func sendRecipientToken(accessId: String, passwordHash: String?) async throws -> String? {
        try Task.checkCancellation()
        var request = URLRequest(url: environment.identityBaseURL.appendingPathComponent("connect/token"))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded; charset=utf-8", forHTTPHeaderField: "Content-Type")
        applyClientHeaders(to: &request)
        var fields = [("grant_type", "send_access"), ("client_id", "mobile"),
                      ("scope", "api.send.access"), ("send_id", accessId)]
        if let passwordHash { fields.append(("password_hash_b64", passwordHash)) }
        request.httpBody = Data(formEncoded(fields).utf8)
        let (data, http) = try await loadData(for: request)
        if (200..<300).contains(http.statusCode) {
            struct Token: Decodable { let access_token: String; let token_type: String }
            let token = try JSONDecoder().decode(Token.self, from: data)
            guard !token.access_token.isEmpty, token.token_type.caseInsensitiveCompare("Bearer") == .orderedSame else {
                throw WardenAPIError.invalidServerResponse("invalid Send recipient token")
            }
            return token.access_token
        }
        let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        // Current Send grants distinguish password challenges from unavailable
        // links. Keep the public API's existing password-error convention.
        if let kind = body?["send_access_error_type"] as? String,
           ["password_hash_b64_required", "password_hash_b64_invalid"].contains(kind) {
            throw WardenAPIError.httpFailure(statusCode: 401, message: "Send password required or incorrect")
        }
        let model = (body?["ErrorModel"] ?? body?["errorModel"]) as? [String: Any]
        let message = (model?["Message"] ?? model?["message"]) as? String
        if http.statusCode == 400,
           body?["error"] as? String == "unsupported_grant_type" || message == "Invalid type" { return nil }
        throw WardenAPIError.httpFailure(statusCode: http.statusCode, message: nil)
    }

    // MARK: File Sends

    /// Registers a file Send (the v2 flow, `POST /sends/file/v2`) and returns
    /// the upload ticket. The request carries `file.fileName` (an EncString
    /// under the Send key) and `fileLength` — the size of the **encrypted**
    /// blob, which the server checks against the actual upload.
    public func createFileSend(_ send: SendCreateRequest, accessToken: String) async throws -> SendFileUploadTicket {
        try await self.send(authorizedJSONRequest(
            path: "sends/file/v2", method: "POST", body: send, accessToken: accessToken
        ))
    }

    /// Uploads the encrypted blob for a registered file Send. Direct tickets
    /// (Vaultwarden, self-hosted Bitwarden) post multipart to
    /// `POST /sends/{id}/file/{fileId}` — the destination is derived from the
    /// ticket's ids, like official clients, rather than trusting the ticket's
    /// URL (Vaultwarden returns a relative path there anyway). Azure tickets
    /// (Bitwarden cloud) PUT to the ticket's SAS URL, which authorizes via
    /// its own query token.
    public func uploadSendFile(ticket: SendFileUploadTicket, data: Data, accessToken: String) async throws {
        if ticket.fileUploadType == 1 {
            guard let urlString = ticket.url, let url = URL(string: urlString),
                  url.scheme == "https" else {
                throw WardenAPIError.invalidServerResponse("invalid Azure upload URL")
            }
            var request = URLRequest(url: url)
            request.httpMethod = "PUT"
            request.setValue("BlockBlob", forHTTPHeaderField: "x-ms-blob-type")
            request.httpBody = data
            try await sendExpectingSuccess(request, over: transferSession)
            return
        }
        guard let file = ticket.sendResponse.file else {
            throw WardenAPIError.invalidServerResponse("file Send ticket without a file id")
        }
        let sendId = try validatedPathID(ticket.sendResponse.id)
        let fileId = try validatedPathID(file.id)
        var request = URLRequest(
            url: environment.apiBaseURL.appendingPathComponent("sends/\(sendId)/file/\(fileId)")
        )
        request.httpMethod = "POST"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let boundary = "iwarden-\(UUID().uuidString)"
        request.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        // Unlike attachments, the part's filename matters: official clients
        // send the *encrypted* file name and Vaultwarden rejects the upload
        // ("Send file name does not match") when it differs from the create
        // request's. An EncString is base64 + `.`/`|`, so it is safe to embed
        // in the quoted header verbatim — but this value is echoed back by the
        // server, so check it rather than assume it. A quote or CRLF here would
        // let the response terminate the header and inject extra MIME parts
        // into our own outgoing request.
        let partFileName = file.fileName ?? "data"
        guard partFileName.unicodeScalars.allSatisfy(Self.encStringAllowed.contains) else {
            throw WardenAPIError.invalidServerResponse("unsafe file name in the upload ticket")
        }
        var body = Data("--\(boundary)\r\n".utf8)
        body.append(Data("Content-Disposition: form-data; name=\"data\"; filename=\"\(partFileName)\"\r\n".utf8))
        body.append(Data("Content-Type: application/octet-stream\r\n\r\n".utf8))
        body.append(data)
        body.append(Data("\r\n--\(boundary)--\r\n".utf8))
        request.httpBody = body
        try await sendExpectingSuccess(request, over: transferSession)
    }

    /// Anonymous recipient request for a file Send's download URL
    /// using the current Send-scoped token or the legacy password hash. This
    /// takes the access response's `id` (UUID or base64url across versions),
    /// and each call counts toward `maxAccessCount`. 401 means a
    /// required password is missing; 400 a wrong one (Vaultwarden); 404
    /// missing, expired, or over its access limit.
    public func sendFileDownloadInfo(
        sendId: String,
        fileId: String,
        passwordHash: String? = nil
    ) async throws -> SendFileDownloadInfo {
        // Current access responses carry the base64url access id; older ones
        // carry a UUID. Canonicalize both without allowing path characters.
        var legacySendId = sendId
        var recipientAccessId: String?
        if let uuid = UUID(uuidString: sendId) {
            var bytes = uuid.uuid
            recipientAccessId = withUnsafeBytes(of: &bytes) { Data($0) }.base64EncodedString()
                .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        } else if sendId.count == 22,
                  sendId.unicodeScalars.allSatisfy(CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_").contains),
                  let bytes = Data(base64Encoded: sendId.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + "=="),
                  bytes.count == 16 {
            recipientAccessId = sendId
            legacySendId = bytes.withUnsafeBytes { raw -> String in
                // bytes.count == 16 is guarded above, so baseAddress is non-nil.
                guard let base = raw.baseAddress else { return sendId }
                return NSUUID(uuidBytes: base.bindMemory(to: UInt8.self, capacity: 16)).uuidString.lowercased()
            }
        }
        let sendId = try validatedPathID(legacySendId)
        let fileId = try validatedPathID(fileId)
        struct AccessBody: Encodable { let password: String? }
        var request = URLRequest(
            url: environment.apiBaseURL.appendingPathComponent("sends/\(sendId)/access/file/\(fileId)")
        )
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(AccessBody(password: passwordHash))
        do { return try await send(request) }
        catch WardenAPIError.httpFailure(let status, let message) where status == 404 || status == 405 {
            let legacyError = WardenAPIError.httpFailure(statusCode: status, message: message)
            guard let accessId = recipientAccessId else { throw legacyError }
            guard let token = try await sendRecipientToken(accessId: accessId, passwordHash: passwordHash) else {
                throw legacyError
            }
            try Task.checkCancellation()
            request.url = environment.apiBaseURL.appendingPathComponent("sends/access/file/\(fileId)")
            request.httpBody = nil
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            return try await send(request)
        }
    }

    /// Downloads an encrypted Send file blob. The URL comes from
    /// ``sendFileDownloadInfo(sendId:fileId:passwordHash:)`` and authorizes
    /// via its own embedded short-lived token, so no Authorization header is
    /// attached (it must not leak to cloud storage hosts). Shares the
    /// attachment transport and its ``maxAttachmentBytes`` budget.
    public func downloadSendFile(from urlString: String) async throws -> Data {
        try await downloadAttachment(from: urlString)
    }

    /// Deletes an attachment from a cipher.
    public func deleteAttachment(cipherId: String, attachmentId: String, accessToken: String) async throws {
        let cipherId = try validatedPathID(cipherId)
        let attachmentId = try validatedPathID(attachmentId)
        var request = URLRequest(
            url: environment.apiBaseURL.appendingPathComponent("ciphers/\(cipherId)/attachment/\(attachmentId)")
        )
        request.httpMethod = "DELETE"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        try await sendExpectingSuccess(request)
    }

    /// Rejects a server-supplied identifier that isn't shaped like a GUID, so
    /// a value containing `/`, `..`, or other path metacharacters (from a
    /// malicious sync response) cannot redirect the authenticated request to a
    /// different endpoint. Real Bitwarden ids are hyphenated hex GUIDs.
    private func validatedPathID(_ id: String) throws -> String {
        let allowed = CharacterSet(charactersIn:
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-")
        guard !id.isEmpty, id.unicodeScalars.allSatisfy(allowed.contains) else {
            throw WardenAPIError.invalidServerResponse("unsafe identifier in request path")
        }
        return id
    }

    private func authorizedJSONRequest(
        path: String,
        method: String,
        body: some Encodable,
        accessToken: String
    ) throws -> URLRequest {
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent(path))
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.httpBody = try JSONEncoder().encode(body)
        return request
    }

    // MARK: Transport

    private func send<Response: Decodable>(_ request: URLRequest) async throws -> Response {
        let data = try await sendExpectingSuccess(request)
        return try decodeResponse(Response.self, from: data)
    }

    private func decodeResponse<Response: Decodable>(_ type: Response.Type, from data: Data) throws -> Response {
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch let error as WardenAPIError {
            throw error
        } catch {
            throw WardenAPIError.decodingFailure(String(describing: error))
        }
    }

    @discardableResult
    private func sendExpectingSuccess(_ request: URLRequest, over session: URLSession? = nil) async throws -> Data {
        var request = request
        applyClientHeaders(to: &request)
        let (data, http) = try await loadData(for: request, over: session)
        guard (200..<300).contains(http.statusCode) else {
            throw WardenAPIError.httpFailure(
                statusCode: http.statusCode,
                message: String(data: data.prefix(1024), encoding: .utf8)
            )
        }
        return data
    }

    /// Fetches a response, rejecting one that exceeds ``maxResponseBytes``.
    ///
    /// The declared Content-Length alone is not trustworthy — it is absent on
    /// chunked responses and a gzipped body can decompress far past it — so
    /// the running total is checked as the body arrives.
    ///
    /// Streaming matters here rather than being a nicety: `session.data(for:)`
    /// buffers the entire body before returning, so a post-hoc check bounds
    /// only what is *parsed*, not what is *allocated*. Against a server that
    /// never closes the response the sole remaining limit is
    /// `timeoutIntervalForResource`, i.e. roughly bandwidth × 90 s resident —
    /// past the jetsam threshold on WiFi. `/sync` runs unattended after
    /// unlock, on foreground, on every write, and on every push, so this is
    /// reachable without any user action.
    func loadData(for request: URLRequest, limit: Int64? = nil,
                  over session: URLSession? = nil) async throws -> (Data, HTTPURLResponse) {
        let limit = limit ?? Self.maxResponseBytes
        let (stream, response) = try await (session ?? self.session).bytes(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw WardenAPIError.invalidServerResponse("non-HTTP response")
        }
        if (200..<300).contains(http.statusCode) { onAccepted?() }
        // Reject an over-long declared length before reading a single byte.
        if response.expectedContentLength > limit {
            throw WardenAPIError.invalidServerResponse("server response exceeds the size limit")
        }
        let data = try await Self.collect(stream, expecting: response.expectedContentLength, limit: limit)
        return (data, http)
    }

    /// Accumulates a response body, aborting as soon as the running total
    /// passes `limit`. Bytes are gathered through a fixed staging buffer so
    /// the check runs every 64 KiB rather than once per byte; the overshoot is
    /// therefore bounded by one buffer.
    private static func collect(
        _ stream: URLSession.AsyncBytes,
        expecting expectedLength: Int64,
        limit: Int64
    ) async throws -> Data {
        let stagingSize = 64 * 1024
        var data = Data()
        if expectedLength > 0 {
            data.reserveCapacity(Int(min(expectedLength, 1 << 20)))
        }
        var staging = [UInt8]()
        staging.reserveCapacity(stagingSize)

        func flush() throws {
            guard !staging.isEmpty else { return }
            data.append(contentsOf: staging)
            staging.removeAll(keepingCapacity: true)
            guard data.count <= limit else {
                throw WardenAPIError.invalidServerResponse("server response exceeds the size limit")
            }
        }

        for try await byte in stream {
            staging.append(byte)
            if staging.count >= stagingSize { try flush() }
        }
        try flush()
        return data
    }

    func formEncoded(_ fields: [(String, String)]) -> String {
        fields
            .map { key, value in
                // Force-unwrap is safe: addingPercentEncoding only returns nil
                // for characters that cannot be represented, which cannot occur
                // for String input. The previous `?? value` silently emitted
                // unescaped &/= into form bodies on encoding failure.
                "\(key)=\(value.addingPercentEncoding(withAllowedCharacters: Self.formAllowed)!)"
            }
            .joined(separator: "&")
    }

    /// RFC 3986 unreserved characters; everything else (notably the +/= in
    /// base64 password hashes) gets percent-encoded.
    private static let formAllowed = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    )

    private func base64Url(_ text: String) -> String {
        Data(text.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

// MARK: High-level login flow

/// Everything a successful master-password login produces.
public struct MasterPasswordLoginResult: Sendable {
    /// Authentication discovery. Cache unlockParameters separately for offline
    /// recovery; authentication and unlock can use different salts/KDFs.
    public let prelogin: PreloginResponse
    /// Parameters for local key recovery; they can differ from authentication.
    public var unlockParameters: PreloginResponse { token.masterPasswordUnlock?.parameters ?? prelogin }
    public let token: IdentityTokenResponse
    public let masterKey: MasterKey
    public let userKey: SymmetricCryptoKey
}

extension WardenClient {
    /// The full email + master password flow: prelogin KDF discovery, master
    /// key derivation, token exchange, and user key unwrap.
    ///
    /// `pinnedKdf` is the KDF this account used at a previous (cached) login.
    /// When set, a freshly reported configuration that is *weaker* is refused
    /// as ``WardenAPIError/insecureKdfParameters`` before the master key is
    /// derived, so a MITM cannot downgrade an established account's key
    /// derivation on a later sign-in (prelogin being unauthenticated).
    public func loginWithMasterPassword(
        email: String,
        masterPassword: String,
        deviceIdentifier: String,
        deviceName: String = "iWarden",
        twoFactor: TwoFactorCredentials? = nil,
        newDeviceOtp: String? = nil,
        pinnedKdf: KdfConfiguration? = nil,
        pinnedUnlockKdf: KdfConfiguration? = nil
    ) async throws -> MasterPasswordLoginResult {
        let prelogin = try await prelogin(email: email)
        let kdf = try prelogin.kdfConfiguration()
        if let pinnedKdf, kdf.isWeaker(than: pinnedKdf) {
            throw WardenAPIError.insecureKdfParameters(
                reason: "server reported weaker KDF parameters than this account previously used"
            )
        }
        let masterKey = try prelogin.deriveMasterKey(masterPassword: masterPassword, email: email)
        let token = try await login(
            email: email,
            masterPasswordHash: masterKey.serverAuthorizationHash(masterPassword: masterPassword),
            deviceIdentifier: deviceIdentifier,
            deviceName: deviceName,
            twoFactor: twoFactor,
            newDeviceOtp: newDeviceOtp
        )
        return try passwordLoginResult(token: token, prelogin: prelogin, email: email,
            masterPassword: masterPassword, pinnedUnlockKdf: pinnedUnlockKdf, authenticationKey: masterKey)
    }

    func passwordLoginResult(token: IdentityTokenResponse, prelogin: PreloginResponse, email: String,
                             masterPassword: String, pinnedUnlockKdf: KdfConfiguration?,
                             authenticationKey: MasterKey? = nil) throws -> MasterPasswordLoginResult {
        try Task.checkCancellation()
        let parameters = token.masterPasswordUnlock?.parameters ?? prelogin
        let kdf = try parameters.kdfConfiguration()
        if let pinnedUnlockKdf, kdf.isWeaker(than: pinnedUnlockKdf) {
            throw WardenAPIError.insecureKdfParameters(reason: "server reported weaker unlock KDF parameters")
        }
        guard let protectedUserKey = token.key else {
            throw WardenAPIError.invalidServerResponse("login response missing the protected user key")
        }
        let masterKey: MasterKey
        if let authenticationKey, kdf == (try prelogin.kdfConfiguration()),
           parameters.derivationSalt(email: email) == prelogin.derivationSalt(email: email) {
            masterKey = authenticationKey
        } else {
            masterKey = try parameters.deriveMasterKey(masterPassword: masterPassword, email: email)
        }
        let userKey = try masterKey.decryptUserKey(EncString(parsing: protectedUserKey))
        try Task.checkCancellation()
        return MasterPasswordLoginResult(prelogin: prelogin, token: token, masterKey: masterKey, userKey: userKey)
    }

    /// Creates a new account: derives the master key, generates the user key and
    /// an RSA keypair, wraps them client-side (the server sees only ciphertext +
    /// the server-authorization hash), and registers. Everything is Apple-native
    /// crypto — the same primitives login uses, mirroring the reference
    /// registration in `scripts/setup_vaultwarden_fixtures.py`. The caller signs
    /// in normally afterward. Default KDF is Argon2id (Bitwarden's current
    /// default for new accounts).
    public func createAccount(
        email: String,
        masterPassword: String,
        hint: String? = nil,
        name: String? = nil,
        kdf: KdfConfiguration = .argon2id(iterations: 3, memoryMiB: 64, parallelism: 4)
    ) async throws {
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let masterKey = try MasterKey.derive(masterPassword: masterPassword, email: normalizedEmail, kdf: kdf)
        let userKey = try SymmetricCryptoKey.generate()
        let protectedUserKey = try masterKey.encryptUserKey(userKey)
        let rsa = try RsaPrivateKey.generate()
        let encryptedPrivateKey = try userKey.encrypt(rsa.privateKeyPKCS8())

        let fields: (kdf: Int, iterations: UInt32, memory: UInt32?, parallelism: UInt32?)
        switch kdf {
        case .pbkdf2(let iterations):
            fields = (0, iterations, nil, nil)
        case .argon2id(let iterations, let memoryMiB, let parallelism):
            fields = (1, iterations, memoryMiB, parallelism)
        }

        try await register(RegisterRequest(
            email: normalizedEmail,
            name: name,
            masterPasswordHash: try masterKey.serverAuthorizationHash(masterPassword: masterPassword),
            masterPasswordHint: hint,
            key: protectedUserKey.serialized,
            kdf: fields.kdf,
            kdfIterations: fields.iterations,
            kdfMemory: fields.memory,
            kdfParallelism: fields.parallelism,
            keys: RegisterRequest.Keys(
                publicKey: try rsa.publicKeySPKI().base64EncodedString(),
                encryptedPrivateKey: encryptedPrivateKey.serialized
            )
        ))
    }
}

// MARK: - Emergency access (grantor side)

extension WardenClient {
    /// The grantor's trusted emergency contacts.
    public func emergencyAccessTrusted(accessToken: String) async throws -> [EmergencyAccessGrantee] {
        struct List: Decodable { let data: [EmergencyAccessGrantee] }
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("emergency-access/trusted"))
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let list: List = try await send(request)
        return list.data
    }

    /// Invites a grantee by email with a wait period and access type. The
    /// server emails the invite; existing accounts may be auto-accepted.
    public func inviteEmergencyAccess(
        email: String, type: EmergencyAccessType, waitTimeDays: Int, accessToken: String
    ) async throws {
        struct Body: Encodable { let email: String; let type: Int; let waitTimeDays: Int }
        _ = try await sendExpectingSuccess(authorizedJSONRequest(
            path: "emergency-access/invite", method: "POST",
            body: Body(email: email, type: type.rawValue, waitTimeDays: waitTimeDays),
            accessToken: accessToken
        ))
    }

    /// Re-sends a pending invite.
    public func reinviteEmergencyAccess(id: String, accessToken: String) async throws {
        let id = try validatedPathID(id)
        struct Empty: Encodable {}
        _ = try await sendExpectingSuccess(authorizedJSONRequest(
            path: "emergency-access/\(id)/reinvite", method: "POST", body: Empty(), accessToken: accessToken
        ))
    }

    /// Fetches another user's public key (SPKI DER, base64) — the grantee's,
    /// to encrypt the grantor's key to it at confirm time. The caller MUST
    /// verify its fingerprint out of band before trusting it.
    public func userPublicKey(userId: String, accessToken: String) async throws -> String {
        let id = try validatedPathID(userId)
        struct Key: Decodable { let publicKey: String }
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("users/\(id)/public-key"))
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let key: Key = try await send(request)
        return key.publicKey
    }

    /// Confirms a grantee, uploading the grantor's user key RSA-encrypted to
    /// the grantee's public key (a type-4 `EncString`). Only call after
    /// fingerprint verification.
    public func confirmEmergencyAccess(id: String, encryptedKey: String, accessToken: String) async throws {
        let id = try validatedPathID(id)
        struct Body: Encodable { let key: String }
        _ = try await sendExpectingSuccess(authorizedJSONRequest(
            path: "emergency-access/\(id)/confirm", method: "POST", body: Body(key: encryptedKey), accessToken: accessToken
        ))
    }

    /// Removes an emergency-access relationship (cancel invite / revoke).
    public func removeEmergencyAccess(id: String, accessToken: String) async throws {
        let id = try validatedPathID(id)
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("emergency-access/\(id)"))
        request.httpMethod = "DELETE"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        _ = try await sendExpectingSuccess(request)
    }
}

// MARK: - Emergency access (grantee side + recovery)

extension WardenClient {
    /// Grantors who have trusted this account with emergency access.
    public func emergencyAccessGranted(accessToken: String) async throws -> [EmergencyAccessGrantor] {
        struct List: Decodable { let data: [EmergencyAccessGrantor] }
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("emergency-access/granted"))
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let list: List = try await send(request)
        return list.data
    }

    /// Grantee starts a recovery request; the grantor's wait period begins.
    public func initiateEmergencyAccess(id: String, accessToken: String) async throws {
        try await postEmergencyAccess(id: id, action: "initiate", accessToken: accessToken)
    }

    /// Grantor approves a pending recovery request.
    public func approveEmergencyAccess(id: String, accessToken: String) async throws {
        try await postEmergencyAccess(id: id, action: "approve", accessToken: accessToken)
    }

    /// Grantor rejects a pending recovery request.
    public func rejectEmergencyAccess(id: String, accessToken: String) async throws {
        try await postEmergencyAccess(id: id, action: "reject", accessToken: accessToken)
    }

    /// Grantee reads the grantor's vault once recovery is approved: the
    /// grantor's ciphers plus their user key wrapped to the grantee.
    public func emergencyAccessView(id: String, accessToken: String) async throws -> EmergencyAccessViewData {
        let id = try validatedPathID(id)
        struct Empty: Encodable {}
        return try await send(authorizedJSONRequest(
            path: "emergency-access/\(id)/view", method: "POST", body: Empty(), accessToken: accessToken
        ))
    }

    private func postEmergencyAccess(id: String, action: String, accessToken: String) async throws {
        let id = try validatedPathID(id)
        struct Empty: Encodable {}
        _ = try await sendExpectingSuccess(authorizedJSONRequest(
            path: "emergency-access/\(id)/\(action)", method: "POST", body: Empty(), accessToken: accessToken
        ))
    }
}

// MARK: - Key rotation

extension WardenClient {
    /// The raw `/sync` response body — needed by key rotation to re-encrypt
    /// every field verbatim without a lossy decode/encode round trip.
    public func rawSync(accessToken: String) async throws -> Data {
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("sync"))
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        return try await sendExpectingSuccess(request)
    }

    /// Rotates the account's user key, posting the pre-built payload (see
    /// `WardenVault.KeyRotation`). On success the server deauthorizes all
    /// sessions, so the caller must re-authenticate.
    public func rotateUserAccountKeys(jsonPayload: Data, accessToken: String) async throws {
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("accounts/key-management/rotate-user-account-keys"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.httpBody = jsonPayload
        _ = try await sendExpectingSuccess(request)
    }

    /// Logs out every session on the account by rotating the security stamp
    /// (Bitwarden's "Deauthorize sessions"). Every device's tokens — including
    /// this one's — become invalid, so the caller must re-authenticate.
    /// Master-password gated server-side via the authorization hash.
    public func deauthorizeSessions(masterPasswordHash: String, accessToken: String) async throws {
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("accounts/security-stamp"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.httpBody = try JSONEncoder().encode(["masterPasswordHash": masterPasswordHash])
        _ = try await sendExpectingSuccess(request)
    }

    /// Permanently deletes the account and all of its server-side data
    /// (Bitwarden's "Delete account"). Irreversible. Master-password gated
    /// server-side via the authorization hash.
    public func deleteAccount(masterPasswordHash: String, accessToken: String) async throws {
        var request = URLRequest(url: environment.apiBaseURL.appendingPathComponent("accounts"))
        request.httpMethod = "DELETE"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.httpBody = try JSONEncoder().encode(["masterPasswordHash": masterPasswordHash])
        _ = try await sendExpectingSuccess(request)
    }
}

// MARK: - Emergency access (takeover)

extension WardenClient {
    /// Grantee fetches the grantor's key + KDF to take over the account (reset
    /// its master password). Only valid once recovery is approved.
    public func emergencyAccessTakeover(id: String, accessToken: String) async throws -> EmergencyAccessTakeover {
        let id = try validatedPathID(id)
        struct Empty: Encodable {}
        return try await send(authorizedJSONRequest(
            path: "emergency-access/\(id)/takeover", method: "POST", body: Empty(), accessToken: accessToken
        ))
    }

    /// Sets a new master password for the grantor's account: the grantor's user
    /// key re-wrapped under the new master key, plus the new auth hash.
    public func emergencyAccessSetPassword(
        id: String, newMasterPasswordHash: String, key: String, accessToken: String
    ) async throws {
        let id = try validatedPathID(id)
        struct Body: Encodable { let newMasterPasswordHash: String; let key: String }
        _ = try await sendExpectingSuccess(authorizedJSONRequest(
            path: "emergency-access/\(id)/password", method: "POST",
            body: Body(newMasterPasswordHash: newMasterPasswordHash, key: key), accessToken: accessToken
        ))
    }
}
