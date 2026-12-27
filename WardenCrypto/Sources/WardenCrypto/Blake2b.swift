/// BLAKE2b (RFC 7693), unkeyed, with variable digest length 1...64 bytes.
///
/// Argon2 is built on BLAKE2b and Apple provides no implementation, so per
/// the spec it lives here in Swift, pinned to the RFC 7693 vector and
/// Python-hashlib-generated vectors covering block boundaries and
/// non-standard digest lengths.
/// Public so the `warden-crypto-vectors` executable (used by the scheduled
/// upstream differential check) can exercise it; app code should not need
/// BLAKE2b directly outside Argon2.
public enum Blake2b {
    private static let iv: [UInt64] = [
        0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179,
    ]

    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]

    public static func hash(_ message: [UInt8], outputByteCount: Int) -> [UInt8] {
        precondition((1...64).contains(outputByteCount), "BLAKE2b digest length must be 1...64 bytes")
        var h = iv
        h[0] ^= 0x0101_0000 ^ UInt64(outputByteCount)

        var t: UInt64 = 0
        var offset = 0
        while message.count - offset > 128 {
            t &+= 128
            compress(&h, message: message, blockOffset: offset, t: t, isFinal: false)
            offset += 128
        }
        // The final block is always compressed with the finalization flag,
        // zero-padded — including the single all-zero block of empty input.
        let remaining = message.count - offset
        var lastBlock = [UInt8](repeating: 0, count: 128)
        if remaining > 0 {
            lastBlock.replaceSubrange(0..<remaining, with: message[offset...])
        }
        t &+= UInt64(remaining)
        compress(&h, message: lastBlock, blockOffset: 0, t: t, isFinal: true)

        var digest = [UInt8]()
        digest.reserveCapacity(outputByteCount)
        for word in h {
            for shift in stride(from: 0, to: 64, by: 8) {
                digest.append(UInt8(truncatingIfNeeded: word >> UInt64(shift)))
                if digest.count == outputByteCount { return digest }
            }
        }
        return digest
    }

    private static func compress(_ h: inout [UInt64], message: [UInt8], blockOffset: Int, t: UInt64, isFinal: Bool) {
        var m = [UInt64](repeating: 0, count: 16)
        for i in 0..<16 {
            var word: UInt64 = 0
            for byte in 0..<8 {
                word |= UInt64(message[blockOffset + i * 8 + byte]) << (8 * byte)
            }
            m[i] = word
        }

        var v = h + iv
        v[12] ^= t
        // v[13] carries the high 64 bits of the offset; inputs here are far
        // below 2^64 bytes.
        if isFinal { v[14] = ~v[14] }

        for round in 0..<12 {
            let s = sigma[round % 10]
            g(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            g(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            g(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            g(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            g(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            g(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            g(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            g(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }

        for i in 0..<8 {
            h[i] ^= v[i] ^ v[i + 8]
        }
    }

    private static func g(_ v: inout [UInt64], _ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
        v[a] = v[a] &+ v[b] &+ x
        v[d] = rotateRight(v[d] ^ v[a], 32)
        v[c] = v[c] &+ v[d]
        v[b] = rotateRight(v[b] ^ v[c], 24)
        v[a] = v[a] &+ v[b] &+ y
        v[d] = rotateRight(v[d] ^ v[a], 16)
        v[c] = v[c] &+ v[d]
        v[b] = rotateRight(v[b] ^ v[c], 63)
    }

    private static func rotateRight(_ value: UInt64, _ amount: UInt64) -> UInt64 {
        (value >> amount) | (value << (64 - amount))
    }
}
