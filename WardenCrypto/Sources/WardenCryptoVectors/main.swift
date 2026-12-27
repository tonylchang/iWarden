import Foundation
import WardenCrypto

/// Prints hex digests for the differential checker
/// (`scripts/check_crypto_references.sh`), which compares WardenCrypto's
/// Argon2id and BLAKE2b against the upstream C reference implementations
/// over randomized inputs.
///
///     warden-crypto-vectors argon2id <password-hex> <salt-hex> <iterations> <memoryKiB> <parallelism> <outputByteCount>
///     warden-crypto-vectors blake2b <input-hex> <outputByteCount>
///
/// Also runs timing benchmarks for `scripts/benchmark_crypto.sh`, which
/// compares the Swift implementations against the C references. The loop
/// runs inside one process so process-startup cost never enters the
/// measurement; the bare median nanoseconds-per-op is printed to stdout and
/// human detail to stderr.
///
///     warden-crypto-vectors bench argon2id <password-hex> <salt-hex> <iterations> <memoryKiB> <parallelism> <outputByteCount> <reps>
///     warden-crypto-vectors bench blake2b <input-hex> <outputByteCount> <reps>

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(64)
}

/// Runs `reps` timed samples of `batch` back-to-back `body` calls (after a
/// warm-up), then prints the median per-op nanoseconds. Batching keeps each
/// sample well above the clock's resolution so sub-microsecond operations
/// are measured accurately (the C-side clock quantizes to ~1 µs otherwise);
/// the median makes the number robust to scheduler and thermal noise.
func benchmark(_ label: String, reps: Int, batch: Int = 1, _ body: () throws -> Void) rethrows {
    let batch = max(1, batch)
    for _ in 0..<max(1, reps / 5 * batch) { try body() }
    let clock = ContinuousClock()
    var samples = [Int64]()
    samples.reserveCapacity(reps)
    for _ in 0..<reps {
        let start = clock.now
        for _ in 0..<batch { try body() }
        let elapsed = clock.now - start
        let ns = elapsed.components.seconds * 1_000_000_000 + elapsed.components.attoseconds / 1_000_000_000
        samples.append(ns / Int64(batch))
    }
    samples.sort()
    let median = samples[samples.count / 2]
    FileHandle.standardError.write(Data(
        "[\(label)] median=\(median)ns min=\(samples[0])ns max=\(samples[samples.count - 1])ns reps=\(reps) batch=\(batch)\n".utf8
    ))
    print(median)
}

func bytes(fromHex hex: String) -> [UInt8] {
    guard hex.count.isMultiple(of: 2) else { fail("odd-length hex: \(hex)") }
    var bytes = [UInt8]()
    bytes.reserveCapacity(hex.count / 2)
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        guard let byte = UInt8(hex[index..<next], radix: 16) else { fail("invalid hex: \(hex)") }
        bytes.append(byte)
        index = next
    }
    return bytes
}

func hex(_ bytes: some Sequence<UInt8>) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

let arguments = CommandLine.arguments
guard arguments.count >= 2 else { fail("usage: warden-crypto-vectors argon2id|argon2d|argon2i|blake2b ...") }

switch arguments[1] {
case "argon2id", "argon2d", "argon2i":
    guard arguments.count == 8,
          let iterations = UInt32(arguments[4]),
          let memoryKiB = UInt32(arguments[5]),
          let parallelism = UInt32(arguments[6]),
          let outputByteCount = Int(arguments[7]) else {
        fail("usage: warden-crypto-vectors argon2id|argon2d|argon2i <password-hex> <salt-hex> <iterations> <memoryKiB> <parallelism> <outputByteCount>")
    }
    do {
        let password = Data(bytes(fromHex: arguments[2]))
        let salt = Data(bytes(fromHex: arguments[3]))
        let digest: Data
        switch arguments[1] {
        case "argon2id":
            digest = try Argon2id.hash(password: password, salt: salt, iterations: iterations,
                memoryKiB: memoryKiB, parallelism: parallelism, outputByteCount: outputByteCount)
        case "argon2d":
            digest = try Argon2d.hash(password: password, salt: salt, iterations: iterations,
                memoryKiB: memoryKiB, parallelism: parallelism, outputByteCount: outputByteCount)
        default:
            digest = try Argon2i.hash(password: password, salt: salt, iterations: iterations,
                memoryKiB: memoryKiB, parallelism: parallelism, outputByteCount: outputByteCount)
        }
        print(hex(digest))
    } catch {
        fail("\(arguments[1]) failed: \(error)")
    }
case "blake2b":
    guard arguments.count == 4, let outputByteCount = Int(arguments[3]) else {
        fail("usage: warden-crypto-vectors blake2b <input-hex> <outputByteCount>")
    }
    print(hex(Blake2b.hash(bytes(fromHex: arguments[2]), outputByteCount: outputByteCount)))
case "encrypt":
    // Produces a type-2 EncString so the decrypt benchmark and the OpenSSL
    // driver can be fed matching inputs.
    guard arguments.count == 4 else {
        fail("usage: warden-crypto-vectors encrypt <key-hex-64> <plaintext-hex>")
    }
    do {
        let key = try SymmetricCryptoKey(keyMaterial: Data(bytes(fromHex: arguments[2])))
        print(try key.encrypt(Data(bytes(fromHex: arguments[3]))).serialized)
    } catch {
        fail("encrypt failed: \(error)")
    }
case "bench":
    guard arguments.count >= 3 else { fail("usage: warden-crypto-vectors bench argon2id|blake2b|decrypt ...") }
    switch arguments[2] {
    case "decrypt":
        // The production bulk-decrypt path: HMAC-SHA256 verify (CryptoKit)
        // + AES-256-CBC decrypt (CommonCrypto), the per-item cost on unlock.
        guard arguments.count >= 6, let reps = Int(arguments[5]) else {
            fail("usage: warden-crypto-vectors bench decrypt <key-hex-64> <encstring> <reps> [batch]")
        }
        let batch = arguments.count >= 7 ? (Int(arguments[6]) ?? 1) : 1
        do {
            let key = try SymmetricCryptoKey(keyMaterial: Data(bytes(fromHex: arguments[3])))
            let encString = try EncString(parsing: arguments[4])
            try benchmark("decrypt-swift", reps: reps, batch: batch) {
                _ = try key.decrypt(encString)
            }
        } catch {
            fail("bench decrypt failed: \(error)")
        }
    case "argon2id":
        guard arguments.count == 10,
              let iterations = UInt32(arguments[5]),
              let memoryKiB = UInt32(arguments[6]),
              let parallelism = UInt32(arguments[7]),
              let outputByteCount = Int(arguments[8]),
              let reps = Int(arguments[9]) else {
            fail("usage: warden-crypto-vectors bench argon2id <password-hex> <salt-hex> <iterations> <memoryKiB> <parallelism> <outputByteCount> <reps>")
        }
        let password = Data(bytes(fromHex: arguments[3]))
        let salt = Data(bytes(fromHex: arguments[4]))
        try? benchmark("argon2id-swift", reps: reps) {
            _ = try Argon2id.hash(
                password: password, salt: salt,
                iterations: iterations, memoryKiB: memoryKiB,
                parallelism: parallelism, outputByteCount: outputByteCount
            )
        }
    case "blake2b":
        guard arguments.count >= 6,
              let outputByteCount = Int(arguments[4]),
              let reps = Int(arguments[5]) else {
            fail("usage: warden-crypto-vectors bench blake2b <input-hex> <outputByteCount> <reps> [batch]")
        }
        let batch = arguments.count >= 7 ? (Int(arguments[6]) ?? 1) : 1
        let input = bytes(fromHex: arguments[3])
        benchmark("blake2b-swift", reps: reps, batch: batch) {
            _ = Blake2b.hash(input, outputByteCount: outputByteCount)
        }
    default:
        fail("unknown bench primitive \(arguments[2])")
    }
default:
    fail("unknown mode \(arguments[1])")
}
