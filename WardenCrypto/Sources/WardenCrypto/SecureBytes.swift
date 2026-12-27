import Foundation

/// Heap storage for secret bytes that is zeroed when the last reference goes
/// away.
///
/// `Data` and `String` never scrub their contents on deallocation, so key
/// material held in them survives in freed heap memory until the allocator
/// happens to reuse it. Long-lived keys (the vault user key, the master key)
/// are therefore backed by `SecureBytes`, whose buffer is wiped with
/// `memset_s` — which the optimizer may not elide — in `deinit`, e.g. when
/// the vault locks and the session drops its key.
///
/// Consumers should read through `withUnsafeBytes` (`ContiguousBytes`), which
/// exposes the single canonical buffer without copying. The `data` accessor
/// escapes an ordinary unscrubbed copy and exists for cold paths only
/// (keychain enrollment, protected-key blobs, tests).
///
/// This is best-effort by design: transient copies made by APIs that take
/// `Data`, CoW copies, and plaintext held in `String` (decrypted fields,
/// TOTP seeds) are outside its reach.
public final class SecureBytes: @unchecked Sendable {
    private let buffer: UnsafeMutableRawBufferPointer

    public init(_ bytes: some ContiguousBytes) {
        buffer = bytes.withUnsafeBytes { raw in
            let allocated = UnsafeMutableRawBufferPointer.allocate(byteCount: raw.count, alignment: 1)
            allocated.copyMemory(from: raw)
            return allocated
        }
    }

    deinit {
        if let base = buffer.baseAddress, buffer.count > 0 {
            memset_s(base, buffer.count, 0, buffer.count)
        }
        buffer.deallocate()
    }

    public var count: Int { buffer.count }
    public var isEmpty: Bool { buffer.isEmpty }

    /// An ordinary `Data` copy that will *not* be scrubbed on release. Tests
    /// only; crypto paths use `withUnsafeBytes`, and anything handing secret
    /// bytes to a `Data`-taking API should scrub its copy afterwards (see
    /// `SymmetricCryptoKey.withKeyMaterial`).
    public var data: Data {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return Data() }
        return Data(bytes: base, count: buffer.count)
    }
}

extension SecureBytes: ContiguousBytes {
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeRawBufferPointer(buffer))
    }
}

extension SecureBytes: Equatable {
    /// Timing-safe, like every comparison of secret bytes in this module.
    public static func == (lhs: SecureBytes, rhs: SecureBytes) -> Bool {
        lhs.withUnsafeBytes { left in
            rhs.withUnsafeBytes { right in
                constantTimeEquals(left, right)
            }
        }
    }
}

extension Data {
    /// Best-effort scrub of secret bytes in a buffer this instance owns.
    /// Only effective while the storage is uniquely referenced (a shared
    /// buffer would be CoW-copied instead of wiped), so call it on locals
    /// right after their contents have been captured into `SecureBytes`.
    public mutating func zeroize() {
        resetBytes(in: 0..<count)
    }
}
