import Foundation
import WardenCLIProtocol

/// `iwarden` entry point: parse `argv`, dispatch to a command, translate the
/// outcome into a process exit code. The command layer talks only to
/// `VaultBackend`, so the app-mediated and (future) standalone transports are
/// interchangeable behind it. See `docs/design/CLI.md`.
@main
struct IWarden {
    static func main() {
        exit(run(Array(CommandLine.arguments.dropFirst())))
    }

    static func run(_ argv: [String]) -> Int32 {
        guard let sub = argv.first else { printUsage(); return 2 }
        if sub == "-h" || sub == "--help" || sub == "help" { printUsage(); return 0 }
        if sub == "--version" || sub == "version" { print("iwarden (protocol v\(CLIProtocol.version))"); return 0 }

        let args: Args
        do {
            args = try ArgParser.parse(Array(argv.dropFirst()))
        } catch let error as CLIError {
            failure(error); return 2
        } catch {
            failure(CLIError(.badRequest, "\(error)")); return 2
        }
        if args.flags.contains("help") { printUsage(); return 0 }

        do {
            switch sub {
            case "generate", "gen":
                return try Commands.generate(args)
            case "status":
                return try Commands.status(args, BackendFactory.make(args))
            case "list", "ls":
                return try Commands.list(args, BackendFactory.make(args))
            case "get":
                return try Commands.get(args, BackendFactory.make(args))
            case "password", "pass":
                return try Commands.password(args, BackendFactory.make(args))
            case "totp", "code":
                return try Commands.totp(args, BackendFactory.make(args))
            case "lock":
                return try Commands.lock(args, BackendFactory.make(args))
            case "type":
                return try Commands.type(args, BackendFactory.make(args))
            case "install":
                return try Commands.install(args)
            default:
                FileHandle.standardError.write(Data("Unknown command: \(sub)\n\n".utf8))
                printUsage()
                return 2
            }
        } catch let error as CLIError {
            failure(error)
            return exitCode(for: error.code)
        } catch {
            failure(CLIError(.internalError, "\(error)"))
            return 1
        }
    }

    /// Distinct codes for the common scriptable outcomes; 1 for the rest.
    private static func exitCode(for code: CLIError.Code) -> Int32 {
        switch code {
        case .badRequest, .unsupported: return 2
        case .unreachable, .locked: return 3
        case .notFound: return 4
        case .ambiguous: return 5
        case .denied: return 6
        case .internalError: return 1
        }
    }

    private static func failure(_ error: CLIError) {
        FileHandle.standardError.write(Data("error: \(error.message)\n".utf8))
    }

    private static func printUsage() {
        print("""
        iwarden: command-line access to your iWarden vault (macOS)

        USAGE:
          iwarden <command> [options]

        COMMANDS:
          generate                 Generate a password (no vault needed)
          status                   Show whether the vault is running / unlocked
          list [query]             List items (non-secret summaries)
          get [query]              Show one item's non-secret detail
          password [query]         Print an item's password        (Touch ID)
          totp [query]             Print an item's current code     (Touch ID)
          type <query>             Auto-type an item into the frontmost app
          lock                     Lock the vault
          install [--prefix DIR]   Copy iwarden onto your PATH (default /usr/local/bin)

        Omit the query on get/password/totp to pick interactively (type to filter,
        ↑/↓, Enter). Needs a terminal.

        GENERATE OPTIONS:
          --length N               Password length (default 16)
          --words N                Generate an N-word passphrase instead
          --pattern P              Generate from a template (A a 9 # x *, \\ escapes)
          --pronounceable          Generate a pronounceable password
          --syllables N            Syllable count for --pronounceable

        AUTO-TYPE OPTIONS (macOS; needs Accessibility permission):
          --password-only          Type just the password (no username/tab)
          --submit                 Append Return to submit the form
          --sequence "…"           Custom sequence, e.g. {user}{tab}{pass}{return}
          --dry-run                Preview the sequence; reveal/type nothing

        GLOBAL OPTIONS:
          --json                   Machine-readable JSON output
          --type T                 list: narrow to login/card/identity/note/sshkey
          --folder F               list: narrow to a folder
          --backend app|direct     Where to reach the vault (default: app)
          --socket PATH            Override the CLI socket (or IWARDEN_CLI_SOCK)
          -h, --help               Show this help

        The default (app) backend talks to a running, unlocked iWarden over a local
        socket; password/totp reads prompt for Touch ID. See docs/design/CLI.md.
        """)
    }
}
