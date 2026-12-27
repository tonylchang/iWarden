import Foundation
import XCTest
@testable import WardenAPI

final class PushNotificationsTests: XCTestCase {
    private func hex(_ string: String) -> Data {
        var data = Data()
        var i = string.startIndex
        while i < string.endIndex {
            let j = string.index(i, offsetBy: 2)
            data.append(UInt8(string[i..<j], radix: 16)!)
            i = j
        }
        return data
    }

    /// A real folder-create push captured from Vaultwarden 1.36 (see
    /// docs/design/PUSH_SYNC.md). Varint length `c1 01` (193) + a MessagePack
    /// SignalR Invocation of `ReceiveMessage` with `Type = 7` (SyncFolderCreate).
    private let capturedFolderCreateFrame =
        "c101950180c0ae526563656976654d6573736167659183a9436f6e746578744964d924" +
        "62353865666430622d616335312d343063372d613732372d663438656233373938373833" +
        "a45479706507a75061796c6f616483a24964d9243434393333663565" +
        "2d316334632d346231352d396466382d363965636337623036626361a6557365724964d924" +
        "62623739373431322d373131362d343436312d396137342d386539313338653435666633" +
        "ac5265766973696f6e44617465d7ff7c76bd006a5b166f"

    func testParsesCapturedFolderCreatePush() {
        let notes = NotificationHub.parse(frame: hex(capturedFolderCreateFrame))
        XCTAssertEqual(notes, [.sync(type: 7)])
    }

    func testLogOutTypeMapsToLogOut() {
        // [1, {}, nil, "ReceiveMessage", [ {"Type": 11} ]]
        let target: [UInt8] = Array("ReceiveMessage".utf8)
        let key: [UInt8] = Array("Type".utf8)
        var payload: [UInt8] = [0x95, 0x01, 0x80, 0xc0, 0xae]
        payload += target
        payload += [0x91, 0x81, 0xa4]
        payload += key
        payload += [0x0b] // fixint 11
        // No Payload.UserId in this shape, so the id is absent and the caller
        // must fall back to "the account this socket belongs to".
        XCTAssertEqual(NotificationHub.parse(frame: NotificationHub.frame(payload: payload)), [.logOut(userId: nil)])
    }

    /// The logout push must carry the server's `UserId` when present, so a
    /// destructive server-driven action can be scoped to one account instead
    /// of wiping every account cached on the device.
    func testLogOutCarriesPayloadUserId() {
        // [1, {}, nil, "ReceiveMessage", [ {"Type": 11, "Payload": {"UserId": "abc"}} ]]
        var payload: [UInt8] = [0x95, 0x01, 0x80, 0xc0, 0xae]
        payload += Array("ReceiveMessage".utf8)
        payload += [0x91, 0x82]                       // 1-element array, 2-entry map
        payload += [0xa4] + Array("Type".utf8) + [0x0b]
        payload += [0xa7] + Array("Payload".utf8)
        payload += [0x81, 0xa6] + Array("UserId".utf8)
        payload += [0xa3] + Array("abc".utf8)
        XCTAssertEqual(
            NotificationHub.parse(frame: NotificationHub.frame(payload: payload)),
            [.logOut(userId: "abc")]
        )
    }

    func testMultipleMessagesInOneFrame() {
        // A folder-create push followed by a Ping ([6]) — only the push counts.
        var frame = hex(capturedFolderCreateFrame)
        frame.append(NotificationHub.pingFrame)
        XCTAssertEqual(NotificationHub.parse(frame: frame), [.sync(type: 7)])
    }

    func testPingAndMalformedYieldNothing() {
        XCTAssertEqual(NotificationHub.parse(frame: NotificationHub.pingFrame), [])
        XCTAssertEqual(NotificationHub.parse(frame: Data([0x05, 0xff, 0xff])), [])
        XCTAssertEqual(NotificationHub.parse(frame: Data()), [])
    }

    func testVarintRoundTrip() {
        for value in [0, 1, 65, 127, 128, 193, 300, 16384, 2_000_000] {
            let encoded = NotificationHub.varint(value)
            let decoded = NotificationHub.readVarint(encoded, at: 0)
            XCTAssertEqual(decoded?.value, value, "varint \(value)")
            XCTAssertEqual(decoded?.size, encoded.count)
        }
        // The captured frame's prefix.
        XCTAssertEqual(NotificationHub.varint(193), [0xc1, 0x01])
    }

    func testMessagePackReadsCoreTypes() throws {
        var i = 0
        // fixint, uint8, negative fixint, nil, bool, fixstr, str8, fixarray, fixmap, timestamp ext
        let bytes: [UInt8] = [
            0x07,                                     // 7
            0xcc, 0xff,                               // uint8 255
            0xff,                                     // -1
            0xc0, 0xc3,                               // nil, true
            0xa3, 0x61, 0x62, 0x63,                   // "abc"
            0x91, 0x2a,                               // [42]
            0x81, 0xa1, 0x6b, 0x09,                   // {"k": 9}
            0xd7, 0xff, 0, 0, 0, 0, 0, 0, 0, 0,       // timestamp ext (skipped ok)
        ]
        XCTAssertEqual(try MessagePack.read(bytes, &i), .uint(7))
        XCTAssertEqual(try MessagePack.read(bytes, &i), .uint(255))
        XCTAssertEqual(try MessagePack.read(bytes, &i), .int(-1))
        XCTAssertEqual(try MessagePack.read(bytes, &i), .null)
        XCTAssertEqual(try MessagePack.read(bytes, &i), .bool(true))
        XCTAssertEqual(try MessagePack.read(bytes, &i), .string("abc"))
        XCTAssertEqual(try MessagePack.read(bytes, &i), .array([.uint(42)]))
        let map = try MessagePack.read(bytes, &i)
        XCTAssertEqual(map.value(forKey: "k")?.intValue, 9)
        if case .ext(let t, _) = try MessagePack.read(bytes, &i) { XCTAssertEqual(t, -1) } else { XCTFail("ext") }
    }

    func testNotificationsBaseURL() {
        let selfHosted = ServerEnvironment.selfHosted(URL(string: "https://vw.example.com")!)
        XCTAssertEqual(selfHosted.notificationsBaseURL.absoluteString, "https://vw.example.com/notifications")
        XCTAssertEqual(ServerEnvironment.bitwardenUS.notificationsBaseURL.absoluteString, "https://notifications.bitwarden.com")
        XCTAssertEqual(ServerEnvironment.bitwardenEU.notificationsBaseURL.absoluteString, "https://notifications.bitwarden.eu")
    }

    // MARK: Hostile frames

    /// A deeply nested frame must be rejected, not recursed into. Before the
    /// depth budget this overflowed the stack and killed the process with
    /// SIGBUS — so *reaching* the assertion at all is most of what this test
    /// proves. The frame is tiny (5 KB) and the server is the attacker here,
    /// which is what made it a persistent remote DoS: the push socket
    /// reconnects on every unlock and foreground.
    func testDeeplyNestedFrameIsRejectedNotRecursed() {
        for depth in [MessagePack.maxDepth + 1, 1_000, 5_000] {
            var bytes = [UInt8](repeating: 0x91, count: depth) // fixarray-1, nested
            bytes.append(0xc0)                                 // null leaf
            var index = 0
            XCTAssertThrowsError(try MessagePack.read(bytes, &index), "depth \(depth) must throw") { error in
                XCTAssertEqual(error as? MessagePack.DecodeError, .tooDeep)
            }
        }
        // The map form nests through a different reader; cover it too.
        var mapBytes = [UInt8]()
        for _ in 0..<2_000 { mapBytes.append(contentsOf: [0x81, 0xc0]) } // fixmap-1, null key
        mapBytes.append(0xc0)
        var mapIndex = 0
        XCTAssertThrowsError(try MessagePack.read(mapBytes, &mapIndex)) { error in
            XCTAssertEqual(error as? MessagePack.DecodeError, .tooDeep)
        }
    }

    /// The cap must not reject the traffic it exists to protect: real hub
    /// invocations nest about three levels.
    func testRealisticNestingStillParses() {
        // [1, {}, nil, "ReceiveMessage", [ { "Type": 11 } ]]
        var bytes: [UInt8] = [0x95, 0x01, 0x80, 0xc0, 0xae]
        bytes += Array("ReceiveMessage".utf8)
        bytes += [0x91, 0x81, 0xa4]
        bytes += Array("Type".utf8)
        bytes += [0x0b]
        var index = 0
        XCTAssertNoThrow(try MessagePack.read(bytes, &index))
    }
}
