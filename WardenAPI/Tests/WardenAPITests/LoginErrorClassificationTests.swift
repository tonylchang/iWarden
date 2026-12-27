import Foundation
import WardenAPI
import XCTest

/// URLProtocol stub that returns a canned status + body for any request (and
/// records the last request), so login error classification and request
/// shapes can be tested without a server.
private final class StubURLProtocol: URLProtocol {
    nonisolated(unsafe) static var statusCode = 400
    nonisolated(unsafe) static var body = Data()
    nonisolated(unsafe) static var lastRequestURL: URL?
    nonisolated(unsafe) static var lastRequestBody: Data?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        Self.lastRequestURL = request.url
        Self.lastRequestBody = request.streamedBody
        let response = HTTPURLResponse(
            url: request.url!,
            statusCode: Self.statusCode,
            httpVersion: nil,
            headerFields: ["Content-Type": "application/json"]
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Self.body)
        client?.urlProtocolDidFinishLoading(self)
    }
}

private extension URLRequest {
    /// URLSession converts httpBody into a stream before URLProtocol sees the
    /// request; drain it so tests can assert on what was actually sent.
    var streamedBody: Data? {
        if let httpBody { return httpBody }
        guard let stream = httpBodyStream else { return nil }
        stream.open()
        defer { stream.close() }
        var data = Data()
        let bufferSize = 4096
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: bufferSize)
        defer { buffer.deallocate() }
        while stream.hasBytesAvailable {
            let read = stream.read(buffer, maxLength: bufferSize)
            guard read > 0 else { break }
            data.append(buffer, count: read)
        }
        return data
    }
}

final class LoginErrorClassificationTests: XCTestCase {
    private func client() -> WardenClient {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        return WardenClient(
            environment: .selfHosted(URL(string: "https://example.test")!),
            session: URLSession(configuration: configuration)
        )
    }

    private func login(status: Int, body: String) async -> Error? {
        StubURLProtocol.statusCode = status
        StubURLProtocol.body = Data(body.utf8)
        do {
            _ = try await client().login(
                email: "user@example.com",
                masterPasswordHash: "hash",
                deviceIdentifier: "device"
            )
            return nil
        } catch {
            return error
        }
    }

    func testInvalidPasswordIsHttpFailure() async {
        let error = await login(
            status: 400,
            body: #"{"error":"invalid_grant","error_description":"invalid_username_or_password","ErrorModel":{"Message":"Username or password is incorrect. Try again."}}"#
        )
        guard case WardenAPIError.httpFailure(400, let message)? = error else {
            return XCTFail("expected httpFailure, got \(String(describing: error))")
        }
        XCTAssertEqual(message, "Username or password is incorrect. Try again.")
    }

    func testCaptchaRequired() async {
        let error = await login(
            status: 400,
            body: #"{"HCaptcha_SiteKey":"abc123","error":"invalid_grant"}"#
        )
        guard case WardenAPIError.captchaRequired? = error else {
            return XCTFail("expected captchaRequired, got \(String(describing: error))")
        }
    }

    func testNewDeviceVerificationDetected() async {
        let error = await login(
            status: 400,
            body: #"{"error":"invalid_grant","error_description":"new device verification required","ErrorModel":{"Message":"Verify your identity. We emailed a code to confirm this device."}}"#
        )
        guard case WardenAPIError.newDeviceVerificationRequired(let message)? = error else {
            return XCTFail("expected newDeviceVerificationRequired, got \(String(describing: error))")
        }
        XCTAssertEqual(message, "Verify your identity. We emailed a code to confirm this device.")
    }

    func testNewDeviceVerificationDetectedFromSnakeCaseDescription() async {
        // Server wording is the only signal (no structured code exists), so
        // the snake_case spelling must classify too.
        let error = await login(
            status: 400,
            body: #"{"error":"invalid_grant","error_description":"new_device_verification_required"}"#
        )
        guard case WardenAPIError.newDeviceVerificationRequired? = error else {
            return XCTFail("expected newDeviceVerificationRequired, got \(String(describing: error))")
        }
    }

    func testTwoFactorTakesPrecedence() async {
        let error = await login(
            status: 400,
            body: #"{"error":"invalid_grant","TwoFactorProviders":[0],"TwoFactorProviders2":{"0":null}}"#
        )
        guard case WardenAPIError.twoFactorRequired(let providers, _)? = error else {
            return XCTFail("expected twoFactorRequired, got \(String(describing: error))")
        }
        XCTAssertEqual(providers, [0])
    }

    func testRefreshInvalidGrantIsDistinctError() async {
        StubURLProtocol.statusCode = 400
        StubURLProtocol.body = Data(#"{"error":"invalid_grant","error_description":"refresh token expired"}"#.utf8)
        do {
            _ = try await client().refresh(refreshToken: "stale")
            XCTFail("expected an error")
        } catch WardenAPIError.refreshTokenExpired {
            // Expected: caller should discard the session and re-login.
        } catch {
            XCTFail("expected refreshTokenExpired, got \(error)")
        }
    }

    func testRefreshTransientFailureIsNotTreatedAsExpiry() async {
        StubURLProtocol.statusCode = 503
        StubURLProtocol.body = Data(#"{"error":"server_error"}"#.utf8)
        do {
            _ = try await client().refresh(refreshToken: "valid")
            XCTFail("expected an error")
        } catch WardenAPIError.refreshTokenExpired {
            XCTFail("a 503 must not be classified as an expired token")
        } catch WardenAPIError.httpFailure(503, _) {
            // Expected: retryable, not a logout.
        } catch {
            XCTFail("expected httpFailure(503), got \(error)")
        }
    }

    // MARK: Two-factor provider handling

    func testLoginSendsSelectedTwoFactorProvider() async throws {
        StubURLProtocol.statusCode = 200
        StubURLProtocol.body = Data(#"{"access_token":"tok","token_type":"Bearer","Key":"2.a|b|c"}"#.utf8)
        _ = try await client().login(
            email: "user@example.com",
            masterPasswordHash: "hash",
            deviceIdentifier: "device",
            twoFactor: TwoFactorCredentials(provider: 1, token: "123456", remember: false)
        )
        let form = String(data: try XCTUnwrap(StubURLProtocol.lastRequestBody), encoding: .utf8) ?? ""
        // An emailed code must be labeled provider 1; sending it as TOTP
        // (provider 0) makes the server reject a valid code.
        XCTAssertTrue(form.contains("twoFactorProvider=1"), "form was: \(form)")
        XCTAssertTrue(form.contains("twoFactorToken=123456"))
    }

    func testSendTwoFactorEmailCodePostsAuthorizationHash() async throws {
        StubURLProtocol.statusCode = 200
        StubURLProtocol.body = Data()
        try await client().sendTwoFactorEmailCode(
            email: "user@example.com",
            masterPasswordHash: "hash123",
            deviceIdentifier: "device"
        )
        XCTAssertEqual(StubURLProtocol.lastRequestURL?.path.hasSuffix("/two-factor/send-email-login"), true)
        let body = try JSONDecoder().decode(
            [String: String].self,
            from: try XCTUnwrap(StubURLProtocol.lastRequestBody)
        )
        XCTAssertEqual(body["email"], "user@example.com")
        XCTAssertEqual(body["masterPasswordHash"], "hash123")
        XCTAssertEqual(body["deviceIdentifier"], "device")
    }

    func testSendTwoFactorEmailCodeFailureSurfaces() async {
        StubURLProtocol.statusCode = 400
        StubURLProtocol.body = Data(#"{"ErrorModel":{"Message":"nope"}}"#.utf8)
        do {
            try await client().sendTwoFactorEmailCode(
                email: "user@example.com", masterPasswordHash: "hash", deviceIdentifier: "device"
            )
            XCTFail("expected an error")
        } catch WardenAPIError.httpFailure(400, _) {
            // Expected.
        } catch {
            XCTFail("expected httpFailure(400), got \(error)")
        }
    }

    func testSuccessDecodes() async {
        StubURLProtocol.statusCode = 200
        StubURLProtocol.body = Data(#"{"access_token":"tok","token_type":"Bearer","Key":"2.a|b|c"}"#.utf8)
        do {
            let token = try await client().login(
                email: "user@example.com",
                masterPasswordHash: "hash",
                deviceIdentifier: "device"
            )
            XCTAssertEqual(token.accessToken, "tok")
            XCTAssertEqual(token.key, "2.a|b|c")
        } catch {
            XCTFail("expected success, got \(error)")
        }
    }
}
