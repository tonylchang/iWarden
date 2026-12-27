import AuthenticationServices
import os
import SwiftUI
import WardenPasskey
import WardenVault

/// The AutoFill credential provider. Hosts a SwiftUI unlock + picker UI and
/// fills the selected login into the requesting app or page. The vault is
/// read from the shared App Group container the main app writes to.
///
/// `ASCredentialProviderViewController` is a UIViewController on iOS and an
/// NSViewController on macOS; only the hosting glue differs.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    /// Algorithm identifiers and outcomes only; never credential material.
    private static let logger = Logger(subsystem: "net.1x0.iWarden", category: "AutoFillRegistration")
    private var activeModel: ExtensionModel?
    #if os(macOS)
    /// NSViewController requires a view when there is no nib; size it to a
    /// comfortable panel (the system honors preferredContentSize).
    override func loadView() {
        view = NSView(frame: NSRect(x: 0, y: 0, width: 460, height: 560))
        preferredContentSize = NSSize(width: 460, height: 560)
    }
    #endif

    /// Invoked when the user picks credentials to fill from the QuickType
    /// bar or the app's AutoFill list.
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        present(serviceIdentifiers: serviceIdentifiers, targetRecordIdentifier: nil)
    }

    /// A *generic* passkey request ("More from iWarden…", or a specific
    /// identity not yet in the identity store): no credential id — the
    /// extension matches the relying party itself. Leaving this
    /// unimplemented was Round 2 finding B.5: the system presented the
    /// sheet with nothing hosted in it, permanently blank.
    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        let request = PasskeyParametersRequest(
            relyingPartyIdentifier: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash,
            allowedCredentialIds: requestParameters.allowedCredentials,
            userVerificationRequired: requestParameters.userVerificationPreference == .required
        )
        let model = ExtensionModel(
            configuration: .shared,
            passkeyParameters: request,
            onAssert: { [weak self] assertion in
                self?.completeAssertion(assertion, clientDataHash: requestParameters.clientDataHash)
            },
            onCancel: { [weak self] in self?.cancel(.userCanceled) }
        )
        host(model)
    }

    /// The system asks for a specific credential with no UI. Decryption
    /// always needs an unlock, so we require interaction.
    override func provideCredentialWithoutUserInteraction(for credentialRequest: ASCredentialRequest) {
        cancel(.userInteractionRequired)
    }

    /// The system asks for a specific credential and allows UI (unlock).
    override func prepareInterfaceToProvideCredential(for credentialRequest: ASCredentialRequest) {
        if let passkeyRequest = credentialRequest as? ASPasskeyCredentialRequest {
            presentPasskeyAssertion(passkeyRequest)
            return
        }
        present(
            serviceIdentifiers: [credentialRequest.credentialIdentity.serviceIdentifier],
            targetRecordIdentifier: credentialRequest.credentialIdentity.recordIdentifier
        )
    }

    /// The system asks us to create (register) a new passkey. Only invoked
    /// when the extension declares `ProvidesPasskeys`.
    override func prepareInterface(forPasskeyRegistration registrationRequest: ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            cancel(.failed)
            return
        }
        // Algorithm negotiation: the system intersects the relying party's
        // requested algorithms with what the platform supports, so an
        // RS256-only RP arrives here as an *empty* list. Treating empty as
        // "no constraint" minted an unusable credential and wrote it to the
        // vault (Round 2 finding C.4), so at least one algorithm we can mint
        // (ES256 or EdDSA) must be explicitly offered.
        //
        // The platform may not pass EdDSA (-8) through even when the RP
        // offers it (the SDK only names ES256), in which case the Ed25519
        // preference falls back to ES256. The offered list is logged so that
        // can be confirmed on device.
        let offered = request.supportedAlgorithms.map { Int($0.rawValue) }
        let preferred = PasskeySettings.defaultAlgorithm
        guard let selectedAlgorithm = PasskeyAlgorithm.negotiate(preferred: preferred, offered: offered) else {
            Self.logger.notice("passkey registration: no supported algorithm offered \(offered, privacy: .public)")
            cancel(.failed)
            return
        }
        if selectedAlgorithm != preferred {
            Self.logger.notice("passkey registration: preferred \(preferred.rawValue, privacy: .public) not offered \(offered, privacy: .public); using \(selectedAlgorithm.rawValue, privacy: .public)")
        }
        let registration = PasskeyRegistrar.Request(
            relyingPartyIdentifier: identity.relyingPartyIdentifier,
            relyingPartyName: nil,
            userName: identity.userName,
            userHandle: identity.userHandle,
            clientDataHash: request.clientDataHash,
            userVerified: request.userVerificationPreference == .required
        )
        let model = ExtensionModel(
            configuration: .shared,
            registrationRequest: registration,
            algorithm: selectedAlgorithm,
            preferredAlgorithm: preferred,
            onRegister: { [weak self] result in
                let credential = ASPasskeyRegistrationCredential(
                    relyingParty: result.relyingParty,
                    clientDataHash: result.clientDataHash,
                    credentialID: result.credentialId,
                    attestationObject: result.attestationObject
                )
                self?.extensionContext.completeRegistrationRequest(using: credential)
            },
            onCancel: { [weak self] in self?.cancel(.userCanceled) }
        )
        host(model)
    }

    // MARK: Hosting

    private func present(serviceIdentifiers: [ASCredentialServiceIdentifier], targetRecordIdentifier: String?) {
        let model = ExtensionModel(
            configuration: .shared,
            serviceIdentifiers: serviceIdentifiers.map(\.identifier),
            targetRecordIdentifier: targetRecordIdentifier,
            onFill: { [weak self] username, password in
                self?.extensionContext.completeRequest(
                    withSelectedCredential: ASPasswordCredential(user: username, password: password)
                )
            },
            onCancel: { [weak self] in self?.cancel(.userCanceled) }
        )
        host(model)
    }

    /// Unlock, sign a WebAuthn assertion for the requested passkey, and return
    /// it to the system.
    private func presentPasskeyAssertion(_ request: ASPasskeyCredentialRequest) {
        guard let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            cancel(.failed)
            return
        }
        let assertionRequest = PasskeyAssertionRequest(
            relyingPartyIdentifier: identity.relyingPartyIdentifier,
            credentialId: identity.credentialID,
            clientDataHash: request.clientDataHash,
            userVerificationRequired: request.userVerificationPreference == .required,
            recordIdentifier: identity.recordIdentifier
        )
        let model = ExtensionModel(
            configuration: .shared,
            passkeyRequest: assertionRequest,
            onAssert: { [weak self] assertion in
                self?.completeAssertion(assertion, clientDataHash: request.clientDataHash)
            },
            onCancel: { [weak self] in self?.cancel(.userCanceled) }
        )
        host(model)
    }

    /// Returns a signed assertion to the system (shared by the targeted and
    /// generic passkey paths).
    private func completeAssertion(_ assertion: PasskeyAssertion, clientDataHash: Data) {
        let credential = ASPasskeyAssertionCredential(
            userHandle: assertion.userHandle,
            relyingParty: assertion.relyingParty,
            signature: assertion.signature,
            clientDataHash: clientDataHash,
            authenticatorData: assertion.authenticatorData,
            credentialID: assertion.credentialId
        )
        extensionContext.completeAssertionRequest(using: credential)
    }

    /// Hosts the credential-provider SwiftUI in the extension's view.
    private func host(_ model: ExtensionModel) {
        activeModel?.invalidate()
        activeModel = model
        for child in children {
            #if os(iOS)
            child.willMove(toParent: nil)
            #endif
            child.view.removeFromSuperview()
            child.removeFromParent()
        }
        #if os(iOS)
        let controller = UIHostingController(rootView: CredentialProviderView(model: model))
        addChild(controller)
        controller.view.frame = view.bounds
        controller.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(controller.view)
        controller.didMove(toParent: self)
        #else
        // Grouped form style matches the app (iOS gets it by default).
        let controller = NSHostingController(rootView: CredentialProviderView(model: model).formStyle(.grouped))
        addChild(controller)
        controller.view.frame = view.bounds
        controller.view.autoresizingMask = [.width, .height]
        view.addSubview(controller.view)
        #endif
        model.start()
    }

    private func cancel(_ code: ASExtensionError.Code) {
        activeModel?.invalidate()
        activeModel = nil
        extensionContext.cancelRequest(
            withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue)
        )
    }
}
