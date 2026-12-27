import Foundation

/// A counting Encoder visits native CEF's entire Codable graph without making
/// an intermediate JSON copy of passwords/keys, including unsupported fields.
/// It bounds our mapping work; OS decoding/allocation precedes this boundary.
enum ExchangeBudget {
    static func validate<T: Encodable>(_ value: T) throws {
        try CounterEncoder().consume(value)
    }
}

private final class Counter {
    var bytes = 0
    var nodes = 0
    func add(_ size: Int) throws {
        guard size <= 2 * 1024 * 1024 else { throw CredentialExchangeAdapter.Failure.tooLarge }
        bytes += size; nodes += 1
        guard bytes <= 64 * 1024 * 1024, nodes <= 500_000 else { throw CredentialExchangeAdapter.Failure.tooLarge }
    }
}

private struct CounterEncoder: Encoder {
    var codingPath: [any CodingKey] = []
    var userInfo: [CodingUserInfoKey: Any] = [:]
    let counter: Counter
    let depth: Int
    init(counter: Counter = Counter(), depth: Int = 0) { self.counter = counter; self.depth = depth }
    func child() -> Self { Self(counter: counter, depth: depth + 1) }
    func consume<T: Encodable>(_ value: T) throws {
        try Task.checkCancellation()
        guard depth <= 64 else { throw CredentialExchangeAdapter.Failure.tooLarge }
        if let value = value as? String { try counter.add(value.utf8.count) }
        else if let value = value as? Data { try counter.add(value.count) }
        else if let value = value as? URL { try counter.add(value.absoluteString.utf8.count) }
        else if value is Date || value is any BinaryInteger || value is any BinaryFloatingPoint || value is Bool {
            try counter.add(8)
        } else {
            try counter.add(1)
            try value.encode(to: self)
        }
    }
    func container<Key: CodingKey>(keyedBy type: Key.Type) -> KeyedEncodingContainer<Key> {
        KeyedEncodingContainer(CountingKeyed<Key>(encoder: self))
    }
    func unkeyedContainer() -> any UnkeyedEncodingContainer { CountingUnkeyed(encoder: self) }
    func singleValueContainer() -> any SingleValueEncodingContainer { CountingSingle(encoder: self) }
}

private struct CountingKeyed<Key: CodingKey>: KeyedEncodingContainerProtocol {
    let encoder: CounterEncoder
    var codingPath: [any CodingKey] { [] }
    mutating func encodeNil(forKey key: Key) throws { try encoder.counter.add(1) }
    mutating func encode<T: Encodable>(_ value: T, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: Bool, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: String, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: Double, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: Float, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: Int, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: Int8, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: Int16, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: Int32, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: Int64, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: UInt, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: UInt8, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: UInt16, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: UInt32, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: UInt64, forKey key: Key) throws { try encoder.child().consume(value) }
    mutating func nestedContainer<NestedKey: CodingKey>(keyedBy: NestedKey.Type, forKey key: Key) -> KeyedEncodingContainer<NestedKey> {
        encoder.child().container(keyedBy: keyedBy)
    }
    mutating func nestedUnkeyedContainer(forKey key: Key) -> any UnkeyedEncodingContainer { encoder.child().unkeyedContainer() }
    mutating func superEncoder() -> any Encoder { encoder.child() }
    mutating func superEncoder(forKey key: Key) -> any Encoder { encoder.child() }
}

private struct CountingUnkeyed: UnkeyedEncodingContainer {
    let encoder: CounterEncoder
    var codingPath: [any CodingKey] { [] }
    var count = 0
    mutating func append<T: Encodable>(_ value: T) throws { try encoder.child().consume(value); count += 1 }
    mutating func encodeNil() throws { try encoder.counter.add(1); count += 1 }
    mutating func encode<T: Encodable>(_ value: T) throws { try append(value) }
    mutating func encode(_ value: Bool) throws { try append(value) }
    mutating func encode(_ value: String) throws { try append(value) }
    mutating func encode(_ value: Double) throws { try append(value) }
    mutating func encode(_ value: Float) throws { try append(value) }
    mutating func encode(_ value: Int) throws { try append(value) }
    mutating func encode(_ value: Int8) throws { try append(value) }
    mutating func encode(_ value: Int16) throws { try append(value) }
    mutating func encode(_ value: Int32) throws { try append(value) }
    mutating func encode(_ value: Int64) throws { try append(value) }
    mutating func encode(_ value: UInt) throws { try append(value) }
    mutating func encode(_ value: UInt8) throws { try append(value) }
    mutating func encode(_ value: UInt16) throws { try append(value) }
    mutating func encode(_ value: UInt32) throws { try append(value) }
    mutating func encode(_ value: UInt64) throws { try append(value) }
    mutating func nestedContainer<Key: CodingKey>(keyedBy: Key.Type) -> KeyedEncodingContainer<Key> {
        count += 1; return encoder.child().container(keyedBy: keyedBy)
    }
    mutating func nestedUnkeyedContainer() -> any UnkeyedEncodingContainer { count += 1; return encoder.child().unkeyedContainer() }
    mutating func superEncoder() -> any Encoder { count += 1; return encoder.child() }
}

private struct CountingSingle: SingleValueEncodingContainer {
    let encoder: CounterEncoder
    var codingPath: [any CodingKey] { [] }
    mutating func encodeNil() throws { try encoder.counter.add(1) }
    mutating func encode<T: Encodable>(_ value: T) throws { try encoder.child().consume(value) }
    mutating func encode(_ value: Bool) throws { try encoder.consume(value) }
    mutating func encode(_ value: String) throws { try encoder.consume(value) }
    mutating func encode(_ value: Double) throws { try encoder.consume(value) }
    mutating func encode(_ value: Float) throws { try encoder.consume(value) }
    mutating func encode(_ value: Int) throws { try encoder.consume(value) }
    mutating func encode(_ value: Int8) throws { try encoder.consume(value) }
    mutating func encode(_ value: Int16) throws { try encoder.consume(value) }
    mutating func encode(_ value: Int32) throws { try encoder.consume(value) }
    mutating func encode(_ value: Int64) throws { try encoder.consume(value) }
    mutating func encode(_ value: UInt) throws { try encoder.consume(value) }
    mutating func encode(_ value: UInt8) throws { try encoder.consume(value) }
    mutating func encode(_ value: UInt16) throws { try encoder.consume(value) }
    mutating func encode(_ value: UInt32) throws { try encoder.consume(value) }
    mutating func encode(_ value: UInt64) throws { try encoder.consume(value) }
}
