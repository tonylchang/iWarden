import Foundation

/// Argon2id (RFC 9106), the memory-hard KDF Bitwarden offers alongside
/// PBKDF2. Apple provides no Argon2 primitive, so it is implemented here in
/// Swift and pinned to the RFC 9106 test vectors.
public enum Argon2id {
    public static func hash(
        password: Data,
        salt: Data,
        iterations: UInt32,
        memoryKiB: UInt32,
        parallelism: UInt32,
        outputByteCount: Int
    ) throws -> Data {
        try Argon2.hash(
            variant: .id,
            password: [UInt8](password),
            salt: [UInt8](salt),
            iterations: iterations,
            memoryKiB: memoryKiB,
            parallelism: parallelism,
            outputByteCount: outputByteCount
        )
    }
}

/// Argon2d (RFC 9106) — data-dependent indexing. Exposed primarily so the
/// differential CI (`scripts/check_crypto_references.sh`) can cross-check
/// all three variants against the upstream C reference, not just Argon2id.
/// **Not for production use** — Argon2d is vulnerable to side-channel
/// attacks; Argon2id is the recommended variant.
public enum Argon2d {
    public static func hash(
        password: Data,
        salt: Data,
        iterations: UInt32,
        memoryKiB: UInt32,
        parallelism: UInt32,
        outputByteCount: Int
    ) throws -> Data {
        try Argon2.hash(
            variant: .d,
            password: [UInt8](password),
            salt: [UInt8](salt),
            iterations: iterations,
            memoryKiB: memoryKiB,
            parallelism: parallelism,
            outputByteCount: outputByteCount
        )
    }
}

/// Argon2i (RFC 9106) — data-independent indexing. Exposed primarily so the
/// differential CI can cross-check all three variants. **Not for production
/// use** — Argon2i is vulnerable to GPU-based attacks; Argon2id hybridizes
/// the best properties of both.
public enum Argon2i {
    public static func hash(
        password: Data,
        salt: Data,
        iterations: UInt32,
        memoryKiB: UInt32,
        parallelism: UInt32,
        outputByteCount: Int
    ) throws -> Data {
        try Argon2.hash(
            variant: .i,
            password: [UInt8](password),
            salt: [UInt8](salt),
            iterations: iterations,
            memoryKiB: memoryKiB,
            parallelism: parallelism,
            outputByteCount: outputByteCount
        )
    }
}

/// The full Argon2 family. Argon2d and Argon2i exist so the RFC 9106 vectors
/// can pin both the data-dependent and data-independent indexing paths that
/// Argon2id hybridizes, and so the differential CI can cross-check all three
/// variants against the upstream C reference.
enum Argon2 {
    enum Variant: UInt32 {
        case d = 0
        case i = 1
        case id = 2
    }

    static let version: UInt32 = 0x13

    static func hash(
        variant: Variant,
        password: [UInt8],
        salt: [UInt8],
        iterations: UInt32,
        memoryKiB: UInt32,
        parallelism: UInt32,
        outputByteCount: Int,
        secret: [UInt8] = [],
        associatedData: [UInt8] = []
    ) throws -> Data {
        guard (1...0xFF_FFFF).contains(parallelism) else {
            throw CryptoError.invalidKdfParameters(reason: "Argon2 parallelism must be 1...2^24-1")
        }
        guard iterations >= 1 else {
            throw CryptoError.invalidKdfParameters(reason: "Argon2 iterations must be >= 1")
        }
        guard salt.count >= 8 else {
            throw CryptoError.invalidKdfParameters(reason: "Argon2 salt must be at least 8 bytes")
        }
        guard outputByteCount >= 4 else {
            throw CryptoError.invalidKdfParameters(reason: "Argon2 output must be at least 4 bytes")
        }
        guard memoryKiB >= 8 * parallelism else {
            throw CryptoError.invalidKdfParameters(reason: "Argon2 memory must be at least 8 blocks per lane")
        }

        let lanes = Int(parallelism)
        let blockCount = 4 * lanes * (Int(memoryKiB) / (4 * lanes))
        let laneLength = blockCount / lanes
        let segmentLength = laneLength / 4

        // H0: BLAKE2b-64 over the parameter and input lengths/values.
        var h0Input = [UInt8]()
        appendLE32(&h0Input, parallelism)
        appendLE32(&h0Input, UInt32(outputByteCount))
        appendLE32(&h0Input, memoryKiB)
        appendLE32(&h0Input, iterations)
        appendLE32(&h0Input, version)
        appendLE32(&h0Input, variant.rawValue)
        appendLE32(&h0Input, UInt32(password.count))
        h0Input += password
        appendLE32(&h0Input, UInt32(salt.count))
        h0Input += salt
        appendLE32(&h0Input, UInt32(secret.count))
        h0Input += secret
        appendLE32(&h0Input, UInt32(associatedData.count))
        h0Input += associatedData
        var h0 = Blake2b.hash(h0Input, outputByteCount: 64)

        var memory = [UInt64](repeating: 0, count: blockCount * 128)
        defer {
            // Best-effort scrubbing of password-derived state.
            for i in memory.indices { memory[i] = 0 }
            for i in h0.indices { h0[i] = 0 }
            for i in h0Input.indices { h0Input[i] = 0 }
        }

        // First two columns of every lane come from H'(H0 || column || lane).
        for lane in 0..<lanes {
            for column in 0..<2 {
                var seed = h0
                appendLE32(&seed, UInt32(column))
                appendLE32(&seed, UInt32(lane))
                storeBlock(hPrime(seed, outputByteCount: 1024), into: &memory, blockIndex: lane * laneLength + column)
            }
        }

        for pass in 0..<Int(iterations) {
            for slice in 0..<4 {
                for lane in 0..<lanes {
                    fillSegment(
                        memory: &memory,
                        variant: variant,
                        pass: pass,
                        lane: lane,
                        slice: slice,
                        lanes: lanes,
                        laneLength: laneLength,
                        segmentLength: segmentLength,
                        blockCount: blockCount,
                        iterations: Int(iterations)
                    )
                }
            }
        }

        // XOR the last column across lanes, then hash to the tag.
        var final = [UInt64](repeating: 0, count: 128)
        for lane in 0..<lanes {
            let base = (lane * laneLength + laneLength - 1) * 128
            for i in 0..<128 { final[i] ^= memory[base + i] }
        }
        var finalBytes = [UInt8]()
        finalBytes.reserveCapacity(1024)
        for word in final { appendLE64(&finalBytes, word) }
        defer {
            for i in final.indices { final[i] = 0 }
            for i in finalBytes.indices { finalBytes[i] = 0 }
        }
        return Data(hPrime(finalBytes, outputByteCount: outputByteCount))
    }

    // MARK: Segment filling

    private static func fillSegment(
        memory: inout [UInt64],
        variant: Variant,
        pass: Int,
        lane: Int,
        slice: Int,
        lanes: Int,
        laneLength: Int,
        segmentLength: Int,
        blockCount: Int,
        iterations: Int
    ) {
        // Argon2id: data-independent addressing for the first two slices of
        // the first pass, data-dependent afterwards.
        let dataIndependent = variant == .i || (variant == .id && pass == 0 && slice < 2)

        var inputBlock = [UInt64](repeating: 0, count: 128)
        var addressBlock = [UInt64](repeating: 0, count: 128)
        if dataIndependent {
            inputBlock[0] = UInt64(pass)
            inputBlock[1] = UInt64(lane)
            inputBlock[2] = UInt64(slice)
            inputBlock[3] = UInt64(blockCount)
            inputBlock[4] = UInt64(iterations)
            inputBlock[5] = UInt64(variant.rawValue)
        }

        var startIndex = 0
        if pass == 0, slice == 0 {
            startIndex = 2 // the first two blocks were seeded from H0
            if dataIndependent {
                nextAddresses(input: &inputBlock, addresses: &addressBlock)
            }
        }

        for index in startIndex..<segmentLength {
            let column = slice * segmentLength + index
            let previousColumn = column == 0 ? laneLength - 1 : column - 1
            let previousOffset = (lane * laneLength + previousColumn) * 128

            let pseudoRandom: UInt64
            if dataIndependent {
                // A fresh address block serves 128 indices. When startIndex
                // is 2 the block was pregenerated above and index never hits
                // 0, so this fires next at 128 — matching the reference.
                if index % 128 == 0 {
                    nextAddresses(input: &inputBlock, addresses: &addressBlock)
                }
                pseudoRandom = addressBlock[index % 128]
            } else {
                pseudoRandom = memory[previousOffset]
            }

            let j1 = pseudoRandom & 0xFFFF_FFFF
            let j2 = pseudoRandom >> 32

            var referenceLane = Int(j2 % UInt64(lanes))
            if pass == 0, slice == 0 { referenceLane = lane }
            let sameLane = referenceLane == lane

            let referenceAreaSize: Int
            if pass == 0 {
                if slice == 0 {
                    referenceAreaSize = index - 1
                } else if sameLane {
                    referenceAreaSize = slice * segmentLength + index - 1
                } else {
                    referenceAreaSize = slice * segmentLength - (index == 0 ? 1 : 0)
                }
            } else if sameLane {
                referenceAreaSize = laneLength - segmentLength + index - 1
            } else {
                referenceAreaSize = laneLength - segmentLength - (index == 0 ? 1 : 0)
            }

            var relativePosition = (j1 &* j1) >> 32
            relativePosition = UInt64(referenceAreaSize) &- 1 &- ((UInt64(referenceAreaSize) &* relativePosition) >> 32)
            let startPosition = (pass != 0 && slice != 3) ? (slice + 1) * segmentLength : 0
            let referenceColumn = (startPosition + Int(relativePosition)) % laneLength

            let referenceOffset = (referenceLane * laneLength + referenceColumn) * 128
            let currentOffset = (lane * laneLength + column) * 128
            fillBlock(
                memory: &memory,
                previousOffset: previousOffset,
                referenceOffset: referenceOffset,
                destinationOffset: currentOffset,
                withXor: pass > 0
            )
        }
    }

    /// Generates the next 128 data-independent J1||J2 values:
    /// addresses = G(zero, G(zero, input)) with an incremented counter.
    private static func nextAddresses(input: inout [UInt64], addresses: inout [UInt64]) {
        input[6] &+= 1
        let zero = [UInt64](repeating: 0, count: 128)
        fillBlockArrays(previous: zero, reference: input, into: &addresses, withXor: false)
        let intermediate = addresses
        fillBlockArrays(previous: zero, reference: intermediate, into: &addresses, withXor: false)
    }

    // MARK: The G compression function

    private static func fillBlock(
        memory: inout [UInt64],
        previousOffset: Int,
        referenceOffset: Int,
        destinationOffset: Int,
        withXor: Bool
    ) {
        var r = [UInt64](repeating: 0, count: 128)
        for i in 0..<128 { r[i] = memory[referenceOffset + i] ^ memory[previousOffset + i] }
        var tmp = r
        if withXor {
            for i in 0..<128 { tmp[i] ^= memory[destinationOffset + i] }
        }
        permute(&r)
        for i in 0..<128 { memory[destinationOffset + i] = tmp[i] ^ r[i] }
    }

    private static func fillBlockArrays(previous: [UInt64], reference: [UInt64], into destination: inout [UInt64], withXor: Bool) {
        var r = [UInt64](repeating: 0, count: 128)
        for i in 0..<128 { r[i] = reference[i] ^ previous[i] }
        var tmp = r
        if withXor {
            for i in 0..<128 { tmp[i] ^= destination[i] }
        }
        permute(&r)
        for i in 0..<128 { destination[i] = tmp[i] ^ r[i] }
    }

    /// The 8x8 register matrix indices for the row-wise and column-wise
    /// applications of the BlaMka permutation.
    private static let rowIndices: [[Int]] = (0..<8).map { row in
        (0..<16).map { 16 * row + $0 }
    }

    private static let columnIndices: [[Int]] = (0..<8).map { column in
        var indices = [Int]()
        for row in 0..<8 {
            let base = 2 * column + 16 * row
            indices.append(base)
            indices.append(base + 1)
        }
        return indices
    }

    private static func permute(_ v: inout [UInt64]) {
        for indices in rowIndices { round(&v, indices) }
        for indices in columnIndices { round(&v, indices) }
    }

    private static func round(_ v: inout [UInt64], _ i: [Int]) {
        gBlamka(&v, i[0], i[4], i[8], i[12])
        gBlamka(&v, i[1], i[5], i[9], i[13])
        gBlamka(&v, i[2], i[6], i[10], i[14])
        gBlamka(&v, i[3], i[7], i[11], i[15])
        gBlamka(&v, i[0], i[5], i[10], i[15])
        gBlamka(&v, i[1], i[6], i[11], i[12])
        gBlamka(&v, i[2], i[7], i[8], i[13])
        gBlamka(&v, i[3], i[4], i[9], i[14])
    }

    private static func gBlamka(_ v: inout [UInt64], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        v[a] = blamka(v[a], v[b])
        v[d] = rotateRight(v[d] ^ v[a], 32)
        v[c] = blamka(v[c], v[d])
        v[b] = rotateRight(v[b] ^ v[c], 24)
        v[a] = blamka(v[a], v[b])
        v[d] = rotateRight(v[d] ^ v[a], 16)
        v[c] = blamka(v[c], v[d])
        v[b] = rotateRight(v[b] ^ v[c], 63)
    }

    /// BlaMka: a + b + 2 * lo32(a) * lo32(b), all mod 2^64.
    private static func blamka(_ x: UInt64, _ y: UInt64) -> UInt64 {
        let product = (x & 0xFFFF_FFFF) &* (y & 0xFFFF_FFFF)
        return x &+ y &+ (product &* 2)
    }

    private static func rotateRight(_ value: UInt64, _ amount: UInt64) -> UInt64 {
        (value >> amount) | (value << (64 - amount))
    }

    // MARK: H' variable-length hash

    /// H'(X, T): BLAKE2b for T <= 64, otherwise chained 64-byte BLAKE2b
    /// digests contributing 32 bytes each, with a final partial digest.
    static func hPrime(_ input: [UInt8], outputByteCount: Int) -> [UInt8] {
        var prefixed = [UInt8]()
        prefixed.reserveCapacity(4 + input.count)
        appendLE32(&prefixed, UInt32(outputByteCount))
        prefixed += input

        if outputByteCount <= 64 {
            return Blake2b.hash(prefixed, outputByteCount: outputByteCount)
        }

        let fullBlocks = (outputByteCount + 31) / 32 - 2
        var out = [UInt8]()
        out.reserveCapacity(outputByteCount)
        var v = Blake2b.hash(prefixed, outputByteCount: 64)
        out += v[0..<32]
        for _ in 1..<fullBlocks {
            v = Blake2b.hash(v, outputByteCount: 64)
            out += v[0..<32]
        }
        out += Blake2b.hash(v, outputByteCount: outputByteCount - 32 * fullBlocks)
        return out
    }

    // MARK: Little-endian helpers

    private static func storeBlock(_ bytes: [UInt8], into memory: inout [UInt64], blockIndex: Int) {
        let base = blockIndex * 128
        for i in 0..<128 {
            var word: UInt64 = 0
            for byte in 0..<8 {
                word |= UInt64(bytes[i * 8 + byte]) << (8 * byte)
            }
            memory[base + i] = word
        }
    }

    private static func appendLE32(_ output: inout [UInt8], _ value: UInt32) {
        for shift in stride(from: 0, to: 32, by: 8) {
            output.append(UInt8(truncatingIfNeeded: value >> UInt32(shift)))
        }
    }

    private static func appendLE64(_ output: inout [UInt8], _ value: UInt64) {
        for shift in stride(from: 0, to: 64, by: 8) {
            output.append(UInt8(truncatingIfNeeded: value >> UInt64(shift)))
        }
    }
}
