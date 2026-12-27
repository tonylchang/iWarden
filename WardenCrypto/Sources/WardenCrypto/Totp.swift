import CryptoKit
import Foundation

/// Time-based one-time passwords (RFC 6238, built on RFC 4226 HOTP), as
/// used by Bitwarden's vault TOTP seeds and authenticator two-factor login.
public struct TotpGenerator: Equatable, Sendable {
    public enum Algorithm: String, Equatable, Sendable {
        case sha1 = "SHA1"
        case sha256 = "SHA256"
        case sha512 = "SHA512"
    }

    public let key: Data
    public let digits: Int
    public let period: TimeInterval
    public let algorithm: Algorithm

    /// The RFC-permitted digit range. Bitwarden and standard authenticators
    /// use 6–8; the upper bound is capped at 9 so the truncation modulus
    /// (`10^digits`) always fits in the code path's integer types.
    public static let digitRange = 1...9

    /// The accepted time step, one second to one day. Seeds arrive from synced
    /// and organization-shared items, so an infinite, enormous, or vanishing
    /// period must never reach the integer conversions below, which would trap.
    public static let periodRange: ClosedRange<TimeInterval> = 1...86_400

    /// Parameters are clamped to safe ranges rather than trapping: `digits`
    /// into `digitRange`, and a `period` outside `periodRange` back to the RFC
    /// default of 30 seconds. This keeps construction total so malformed synced data
    /// can never crash the caller. Compare `init?(bitwardenField:)`, which
    /// rejects rather than clamps.
    public init(key: Data, digits: Int = 6, period: TimeInterval = 30, algorithm: Algorithm = .sha1) {
        self.key = key
        self.digits = min(max(digits, Self.digitRange.lowerBound), Self.digitRange.upperBound)
        self.period = Self.periodRange.contains(period) ? period : 30
        self.algorithm = algorithm
    }

    /// Parses Bitwarden's `totp` field: either a bare base32 secret or an
    /// `otpauth://totp/...` URI. Returns nil for unsupported or malformed
    /// values (including `steam://` seeds, which are not supported yet).
    public init?(bitwardenField: String) {
        let trimmed = bitwardenField.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if trimmed.lowercased().hasPrefix("otpauth://") {
            guard let components = URLComponents(string: trimmed),
                  let secret = components.queryItems?.first(where: { $0.name.lowercased() == "secret" })?.value,
                  let key = Data(base32Encoded: secret) else {
                return nil
            }
            func query(_ name: String) -> String? {
                components.queryItems?.first { $0.name.lowercased() == name }?.value
            }
            let algorithm = query("algorithm").flatMap { Algorithm(rawValue: $0.uppercased()) } ?? .sha1
            let digits = query("digits").flatMap(Int.init) ?? 6
            let period = query("period").flatMap(TimeInterval.init) ?? 30
            // Reject (rather than clamp) out-of-range values here so a
            // malformed seed is surfaced as "no TOTP" instead of silently
            // producing a code of the wrong length.
            guard Self.digitRange.contains(digits), Self.periodRange.contains(period) else { return nil }
            self.init(key: key, digits: digits, period: period, algorithm: algorithm)
        } else if trimmed.lowercased().hasPrefix("steam://") {
            return nil
        } else {
            guard let key = Data(base32Encoded: trimmed) else { return nil }
            self.init(key: key)
        }
    }

    public func code(at date: Date = Date()) -> String {
        // Clamp to a non-negative time step: pre-1970 dates would otherwise
        // trap converting a negative Double to UInt64.
        let elapsed = max(0, date.timeIntervalSince1970)
        return hotp(counter: UInt64(elapsed / period))
    }

    /// Seconds until the current code rotates.
    public func secondsUntilRotation(at date: Date = Date()) -> Int {
        let elapsed = date.timeIntervalSince1970.truncatingRemainder(dividingBy: period)
        return max(1, Int((period - elapsed).rounded(.up)))
    }

    /// RFC 4226 HOTP with dynamic truncation.
    public func hotp(counter: UInt64) -> String {
        var counterBytes = withUnsafeBytes(of: counter.bigEndian) { Data($0) }
        let mac = authenticationCode(for: counterBytes)
        counterBytes.removeAll()

        let offset = Int(mac[mac.count - 1] & 0x0F)
        let value = (UInt32(mac[offset]) & 0x7F) << 24
            | UInt32(mac[offset + 1]) << 16
            | UInt32(mac[offset + 2]) << 8
            | UInt32(mac[offset + 3])
        // Compute the modulus in UInt64: 10^digits for digits >= 10 overflows
        // UInt32 and would trap. `digits` is already clamped to `digitRange`.
        var modulus: UInt64 = 1
        for _ in 0..<digits { modulus *= 10 }
        return String(format: "%0\(digits)llu", UInt64(value) % modulus)
    }

    private func authenticationCode(for message: Data) -> Data {
        let symmetricKey = SymmetricKey(data: key)
        switch algorithm {
        case .sha1:
            return Data(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: symmetricKey))
        case .sha256:
            return Data(HMAC<SHA256>.authenticationCode(for: message, using: symmetricKey))
        case .sha512:
            return Data(HMAC<SHA512>.authenticationCode(for: message, using: symmetricKey))
        }
    }
}

extension Data {
    /// RFC 4648 base32 decoding: case-insensitive, tolerant of padding and
    /// whitespace. Apple provides no base32 API.
    public init?(base32Encoded string: String) {
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        var values: [UInt8] = []
        for character in string.uppercased() {
            if character == "=" || character == " " { continue }
            guard let index = alphabet.firstIndex(of: character) else { return nil }
            values.append(UInt8(alphabet.distance(from: alphabet.startIndex, to: index)))
        }
        guard !values.isEmpty else { return nil }

        var bytes: [UInt8] = []
        bytes.reserveCapacity(values.count * 5 / 8)
        var buffer: UInt32 = 0
        var bitsInBuffer = 0
        for value in values {
            buffer = (buffer << 5) | UInt32(value)
            bitsInBuffer += 5
            if bitsInBuffer >= 8 {
                bitsInBuffer -= 8
                bytes.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bitsInBuffer)))
            }
        }
        // Leftover bits are padding and must be zero in canonical encodings;
        // tolerate nonzero remainders as authenticator apps often do.
        self.init(bytes)
    }
}
