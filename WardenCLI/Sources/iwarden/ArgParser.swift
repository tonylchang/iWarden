import Foundation
import WardenCLIProtocol

/// Parsed arguments: bare positionals, `--key value` / `--key=value` options, and
/// boolean `--flag`s.
struct Args {
    var positionals: [String] = []
    var options: [String: String] = [:]
    var flags: Set<String> = []
}

/// A hand-rolled parser — the surface is tiny and STACK.md steers away from
/// third-party dependencies, so no `swift-argument-parser`.
///
/// The only ambiguity in `--x`-style tokens is flag vs. option; we resolve it
/// with a fixed set of known booleans. Everything else consumes the next token
/// as its value. `--` ends option parsing (all following tokens are positional).
enum ArgParser {
    static let knownFlags: Set<String> = ["json", "pronounceable", "help", "password-only", "submit", "dry-run"]

    static func parse(_ tokens: [String]) throws -> Args {
        var args = Args()
        var index = 0
        var positionalOnly = false

        while index < tokens.count {
            let token = tokens[index]
            defer { index += 1 }

            if positionalOnly {
                args.positionals.append(token)
                continue
            }
            if token == "--" {
                positionalOnly = true
                continue
            }
            if token == "-h" {
                args.flags.insert("help")
                continue
            }
            guard token.hasPrefix("--") else {
                args.positionals.append(token)
                continue
            }

            let body = String(token.dropFirst(2))
            if let eq = body.firstIndex(of: "=") {
                args.options[String(body[..<eq])] = String(body[body.index(after: eq)...])
            } else if knownFlags.contains(body) {
                args.flags.insert(body)
            } else {
                guard index + 1 < tokens.count else {
                    throw CLIError(.badRequest, "--\(body) needs a value")
                }
                args.options[body] = tokens[index + 1]
                index += 1
            }
        }
        return args
    }
}
