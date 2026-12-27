import AuthenticationServices
import AppKit
import LocalAuthentication

/// Generated localhost reference only. No identity index, vault or Keychain
/// access. Every reference assertion requires actual device-owner verification.
final class PeerCredentialProvider: ASCredentialProviderViewController {
    private struct Request {
        let rpID: String
        let allowed: [Data]
        let clientDataHash: Data
    }
    private var request: Request?
    private var operation = UUID()
    private var work: Task<Void, Never>?
    private var authentication: LAContext?
    private var signButton: NSButton?

    override func loadView() {
        view = NSView(frame: NSRect(x: 0, y: 0, width: 440, height: 240))
        preferredContentSize = view.frame.size
        let title = NSTextField(labelWithString: "Generated localhost passkey only")
        title.font = .boldSystemFont(ofSize: 18)
        let note = NSTextField(wrappingLabelWithString: "Independent PUBLIC test key. No saved vault credentials are accessed.")
        let use = NSButton(title: "Use Generated Passkey", target: self, action: #selector(signFixture))
        let cancel = NSButton(title: "Cancel", target: self, action: #selector(cancelFixture))
        signButton = use
        let stack = NSStackView(views: [title, note, use, cancel])
        stack.orientation = .vertical; stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -24),
            stack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])
    }
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        cancel()
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier],
                                       requestParameters: ASPasskeyCredentialRequestParameters) {
        present(.init(rpID: requestParameters.relyingPartyIdentifier,
            allowed: requestParameters.allowedCredentials, clientDataHash: requestParameters.clientDataHash))
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: ASCredentialRequest) {
        guard let passkey = credentialRequest as? ASPasskeyCredentialRequest,
              let identity = passkey.credentialIdentity as? ASPasskeyCredentialIdentity else { cancel(); return }
        present(.init(rpID: identity.relyingPartyIdentifier, allowed: [identity.credentialID],
            clientDataHash: passkey.clientDataHash))
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: ASCredentialRequest) { cancel() }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: ASCredentialRequest) {
        cancel(.userInteractionRequired)
    }

    private func present(_ request: Request) {
        invalidate()
        guard ReferencePasskey.matches(rpID: request.rpID, allowed: request.allowed),
              request.clientDataHash.count == 32 else { cancel(.credentialIdentityNotFound); return }
        self.request = request
        _ = view
        signButton?.isEnabled = true
    }

    @objc private func signFixture() {
        guard let request, work == nil else { return }
        signButton?.isEnabled = false
        let id = operation, context = LAContext()
        authentication = context
        work = Task {
            do {
                guard try await context.evaluatePolicy(.deviceOwnerAuthentication,
                    localizedReason: "Use the generated localhost reference passkey") else { throw CancellationError() }
                guard operation == id, !Task.isCancelled else { return }
                let credential = try ReferencePasskey.assertion(rpID: request.rpID,
                    allowed: request.allowed, clientDataHash: request.clientDataHash)
                self.request = nil
                _ = await extensionContext.completeAssertionRequest(using: credential)
            } catch {
                guard operation == id, !Task.isCancelled else { return }
                cancel()
            }
            if operation == id { work = nil; authentication = nil }
        }
    }

    @objc private func cancelFixture() { cancel() }

    private func invalidate() {
        operation = UUID(); work?.cancel(); work = nil
        authentication?.invalidate(); authentication = nil; request = nil
    }

    override func viewDidDisappear() {
        super.viewDidDisappear()
        invalidate()
    }

    private func cancel(_ code: ASExtensionError.Code = .userCanceled) {
        invalidate()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain,
            code: code.rawValue))
    }
}
