import Darwin
import Foundation
import WardenCLIProtocol

/// An interactive fuzzy picker for choosing an item when no query is given — so a
/// single hotkey (`iwarden type`) or a bare `iwarden get` can reach any login:
/// run it, type to filter, Enter to pick. Renders to `/dev/tty` so stdout stays
/// clean for the eventual secret. Raw-mode, no third-party dependency.
enum Picker {
    /// Fuzzy match: every character of `query` appears in `haystack` in order
    /// (case-insensitive). Empty query matches everything.
    static func matches(_ haystack: String, _ query: String) -> Bool {
        guard !query.isEmpty else { return true }
        var remaining = Substring(query.lowercased())
        for character in haystack.lowercased() where character == remaining.first {
            remaining = remaining.dropFirst()
            if remaining.isEmpty { return true }
        }
        return remaining.isEmpty
    }

    static func filter(_ items: [ItemSummary], _ query: String) -> [ItemSummary] {
        items.filter { matches("\($0.name) \($0.username ?? "")", query) }
    }

    private enum Key { case up, down, enter, backspace, cancel, char(Character), other, eof }

    /// Present the picker; returns the chosen item, or nil if cancelled. Throws if
    /// there is no controlling terminal to drive it.
    static func choose(from items: [ItemSummary]) throws -> ItemSummary? {
        guard !items.isEmpty else { throw CLIError(.notFound, "the vault has no items to pick from") }
        guard let tty = fopen("/dev/tty", "r+") else {
            throw CLIError(.badRequest, "no item given and no terminal to pick from; pass an item name")
        }
        defer { fclose(tty) }
        let fd = fileno(tty)

        var original = termios()
        tcgetattr(fd, &original)
        var raw = original
        raw.c_lflag &= ~(tcflag_t(ECHO | ICANON))
        tcsetattr(fd, TCSANOW, &raw)
        defer {
            tcsetattr(fd, TCSANOW, &original)
            fputs("\u{1B}[2J\u{1B}[H", tty)   // leave a clean screen
            fflush(tty)
        }

        var query = ""
        var selected = 0
        while true {
            let filtered = filter(items, query)
            selected = min(max(selected, 0), max(filtered.count - 1, 0))
            render(query: query, filtered: filtered, selected: selected, tty: tty)

            switch readKey(fd) {
            case .enter:
                return filtered.isEmpty ? nil : filtered[selected]
            case .cancel, .eof:
                return nil
            case .up:
                selected -= 1
            case .down:
                selected += 1
            case .backspace:
                if !query.isEmpty { query.removeLast(); selected = 0 }
            case .char(let character):
                query.append(character); selected = 0
            case .other:
                break
            }
        }
    }

    private static func render(query: String, filtered: [ItemSummary], selected: Int, tty: UnsafeMutablePointer<FILE>) {
        var out = "\u{1B}[2J\u{1B}[H"   // clear + home
        out += "Pick an item: type to filter, ↑/↓ or Ctrl-N/P, Enter, Esc to cancel\n"
        out += "\u{1B}[1m> \(query)\u{1B}[0m\n"
        if filtered.isEmpty {
            out += "  (no match)\n"
        }
        for (index, item) in filtered.prefix(15).enumerated() {
            let highlighted = index == selected
            var line = item.name
            if let username = item.username, !username.isEmpty { line += "  (\(username))" }
            out += highlighted ? "\u{1B}[7m❯ \(line)\u{1B}[0m\n" : "  \(line)\n"
        }
        if filtered.count > 15 { out += "  … \(filtered.count - 15) more\n" }
        fputs(out, tty)
        fflush(tty)
    }

    private static func readKey(_ fd: Int32) -> Key {
        var byte: UInt8 = 0
        guard read(fd, &byte, 1) == 1 else { return .eof }
        switch byte {
        case 13, 10: return .enter
        case 3, 7: return .cancel                 // Ctrl-C / Ctrl-G
        case 127, 8: return .backspace
        case 14: return .down                     // Ctrl-N
        case 16: return .up                       // Ctrl-P
        case 27:                                  // ESC: maybe an arrow sequence
            var poller = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            if poll(&poller, 1, 40) > 0 {
                var open: UInt8 = 0, code: UInt8 = 0
                if read(fd, &open, 1) == 1, open == UInt8(ascii: "["), read(fd, &code, 1) == 1 {
                    if code == UInt8(ascii: "A") { return .up }
                    if code == UInt8(ascii: "B") { return .down }
                }
                return .other
            }
            return .cancel                        // lone ESC
        default:
            if byte >= 32, byte < 127 { return .char(Character(UnicodeScalar(byte))) }
            return .other
        }
    }
}
