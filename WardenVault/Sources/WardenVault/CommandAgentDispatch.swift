import Foundation
import WardenCLIProtocol

/// Pure request → response mapping over a `CommandVaultSource`. Transport-free
/// (no sockets), so it unit-tests with a fake source; `CommandAgentServer` calls
/// it once per framed request. A thrown `CLIError` becomes a `.failure` result;
/// any other error becomes `.internalError` so the socket never leaks a Swift
/// error's details to the client.
public enum CommandAgentDispatch {
    public static func respond(to request: CLIRequest, source: CommandVaultSource) async -> CLIResponse {
        guard request.version == CLIProtocol.version else {
            return CLIResponse(result: .failure(CLIError(
                .badRequest,
                "protocol version mismatch (CLI v\(request.version), app v\(CLIProtocol.version))"
            )))
        }
        do {
            switch request.command {
            case .status:
                return CLIResponse(result: .status(await source.status()))
            case .list(let filter):
                return CLIResponse(result: .items(try await source.list(filter)))
            case .get(let query):
                return CLIResponse(result: .detail(try await source.get(query)))
            case .reveal(let query, let field):
                return CLIResponse(result: .secret(try await source.reveal(query, field: field)))
            case .totp(let query):
                return CLIResponse(result: .secret(try await source.totp(query)))
            case .lock:
                try await source.lock()
                return CLIResponse(result: .ok)
            }
        } catch let error as CLIError {
            return CLIResponse(result: .failure(error))
        } catch {
            return CLIResponse(result: .failure(CLIError(.internalError, "the app failed to serve the request")))
        }
    }
}
