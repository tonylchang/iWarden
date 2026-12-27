import Foundation
import Security
import XCTest

/// Test-only transport. Production clients never link this product or read
/// these variables. A generated fixture CA is scoped to its exact host/port.
public enum LiveVaultwarden {
    public static let baseURL = URL(string:
        ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] ?? "http://localhost:8888")!

    public static let session: URLSession = {
        let certificate = ProcessInfo.processInfo.environment["VAULTWARDEN_CA_CERTIFICATE"].map(URL.init(fileURLWithPath:))
        return makeSession(baseURL: baseURL, certificate: certificate)
    }()

    public static func totpSecret(email: String) throws -> String {
        guard let path = ProcessInfo.processInfo.environment["VAULTWARDEN_TOTP_SECRET_FILE"] else {
            return "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        }
        let secrets = try JSONDecoder().decode([String: String].self, from: Data(contentsOf: URL(fileURLWithPath: path)))
        return try XCTUnwrap(secrets[email], "Fixture account has no recorded authenticator secret")
    }

    public static func makeSession(baseURL: URL, certificate: URL?) -> URLSession {
        let delegate = certificate.map { FixtureTrust(baseURL: baseURL, certificateURL: $0) }
        return URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
    }

    public static func requireServer() async throws {
        var request = URLRequest(url: baseURL.appendingPathComponent("alive"))
        request.timeoutInterval = 3
        do {
            let (_, response) = try await session.data(for: request)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
        } catch {
            // An explicitly configured rig must fail, rather than silently
            // skip every live check because its certificate/setup is broken.
            if ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] != nil { throw error }
            throw XCTSkip("No local Vaultwarden fixture; run scripts/with_vaultwarden_fixture.sh")
        }
    }
}

private final class FixtureTrust: NSObject, URLSessionDelegate, @unchecked Sendable {
    let baseURL: URL
    let certificate: SecCertificate?

    init(baseURL: URL, certificateURL: URL) {
        self.baseURL = baseURL
        let data = try? Data(contentsOf: certificateURL)
        let der = data.flatMap { bytes -> Data? in
            guard let pem = String(data: bytes, encoding: .utf8), pem.contains("-----BEGIN CERTIFICATE-----") else { return bytes }
            return Data(base64Encoded: pem.components(separatedBy: .newlines).filter { !$0.hasPrefix("-----") }.joined())
        }
        certificate = der.flatMap { SecCertificateCreateWithData(nil, $0 as CFData) }
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              challenge.protectionSpace.host == baseURL.host,
              challenge.protectionSpace.port == (baseURL.port ?? 443) else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        guard let trust = challenge.protectionSpace.serverTrust, let certificate,
              SecTrustSetAnchorCertificates(trust, [certificate] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}
