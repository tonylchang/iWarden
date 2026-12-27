/// Timing-safe byte comparison.
///
/// Comparisons of secret material (derived keys, fingerprints, MACs when no
/// CryptoKit verifier applies) must not reveal how many leading bytes matched,
/// so equal-length inputs are always inspected in full.
public func constantTimeEquals(_ lhs: some Collection<UInt8>, _ rhs: some Collection<UInt8>) -> Bool {
    guard lhs.count == rhs.count else { return false }
    var difference: UInt8 = 0
    for (left, right) in zip(lhs, rhs) {
        difference |= left ^ right
    }
    return difference == 0
}
