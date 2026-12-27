#!/usr/bin/env python3
"""Inspect an iWarden Release app without installing or launching it.

Use a signed macOS app or the app from a distribution-exported iOS IPA.
--unsigned is for compile-only simulator artifacts and skips signing checks.
This checks known contamination markers; it is not a general security audit.
"""
import argparse
import fnmatch
import hashlib
import json
import plistlib
import subprocess
from pathlib import Path


DEBUG_MARKERS = [
    "IWARDEN_UITEST_RESET", "IWARDEN_UI_TEST_RUN_ID", "IWARDEN_DEBUG_STORE_DIR",
    "XCTestConfigurationFilePath", "IWardenSystemAcceptanceRunID",
    "net.1x0.iWarden.system-acceptance.", "Test Vault · Generated Credentials Only",
    "net.1x0.iWarden.Acceptance",
    "IWARDEN_RECORD_SNAPSHOTS", "IWARDEN_RUN_PLATFORM_ACCEPTANCE",
    "WardenTestSupport", "CredentialExchangeSnapshotSupport",
    "IWARDEN_DEBUG_ENTER_DEMO", "IWARDEN_DEBUG_TIMEOUT", "IWARDEN_DEBUG_ENABLE_CLI",
    "IWARDEN_DEBUG_SERVER_URL", "IWARDEN_DEBUG_ENABLE_PIN", "IWARDEN_DEBUG_CREATE_ITEM",
]
MACHO_MAGIC = {
    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
}
EXPECTED_IDS = {
    "net.1x0.iWarden", "net.1x0.iWarden.AutoFill",
    "net.1x0.iWarden.Share", "net.1x0.iWarden.Widgets",
}
WATCH_ID = "net.1x0.iWarden.watchkitapp"


def command(arguments):
    return subprocess.run(arguments, capture_output=True, check=True)


def provisioning_errors(bundle, entitlements):
    """A valid code seal alone does not authorize restricted entitlements."""
    path = bundle / ("Contents/embedded.provisionprofile" if (bundle / "Contents").is_dir()
                     else "embedded.mobileprovision")
    groups = entitlements.get("com.apple.security.application-groups", [])
    restricted = any(group.startswith("group.") for group in groups) or bool(
        entitlements.get("keychain-access-groups") or
        entitlements.get("com.apple.developer.authentication-services.autofill-credential-provider"))
    if not path.is_file():
        return ["Missing profile for restricted entitlements"] if restricted else []
    profile = plistlib.loads(command(["security", "cms", "-D", "-i", str(path)]).stdout)
    allowed = profile.get("Entitlements", {})
    failures = []
    for key, claims in [("com.apple.security.application-groups", [g for g in groups if g.startswith("group.")]),
                        ("keychain-access-groups", entitlements.get("keychain-access-groups", []))]:
        for claim in claims:
            if not any(fnmatch.fnmatchcase(claim, pattern) for pattern in allowed.get(key, [])):
                failures.append("Profile does not authorize " + key + ": " + claim)
    capability = "com.apple.developer.authentication-services.autofill-credential-provider"
    if entitlements.get(capability) is True and allowed.get(capability) is not True:
        failures.append("Profile does not authorize credential-provider capability")
    return failures


def audit(app, unsigned):
    errors = []
    binaries = []
    bundles = []
    repository = Path(__file__).resolve().parent.parent
    snapshot_directories = [repository / "iWardenTests/__Snapshots__",
                            repository / "WardenVault/Tests/WardenVaultTests/__Snapshots__"]
    snapshot_names = {path.name for directory in snapshot_directories for path in directory.glob("*.png")}
    suspicious_suffixes = {".py", ".pyc", ".js", ".wasm", ".node", ".xctest", ".xctestrun"}
    for path in sorted(app.rglob("*")):
        relative = str(path.relative_to(app))
        if (path.suffix.lower() in suspicious_suffixes or "__Snapshots__" in path.parts or
                path.name in snapshot_names):
            errors.append("Unexpected test/runtime resource: " + relative)
        if not path.is_file() or path.is_symlink():
            continue
        with path.open("rb") as file:
            magic = file.read(4)
        if magic in MACHO_MAGIC:
            content = path.read_bytes()
            hits = [marker for marker in DEBUG_MARKERS if marker.encode() in content]
            errors.extend(relative + ": contains " + marker for marker in hits)
            binaries.append({"path": relative, "sha256": hashlib.sha256(content).hexdigest(),
                             "debugMarkerHits": hits})
    if not binaries:
        errors.append("No Mach-O executable found")

    paths = [app] + sorted(p for p in app.rglob("*") if p.suffix in {".app", ".appex"} and p.is_dir())
    for bundle in paths:
        mac = (bundle / "Contents/Info.plist").is_file()
        info = plistlib.loads((bundle / ("Contents/Info.plist" if mac else "Info.plist")).read_bytes())
        identifier = info["CFBundleIdentifier"]
        if "IWardenSystemAcceptanceRunID" in info:
            errors.append(identifier + ": acceptance-build Info.plist marker present")
        record = {"identifier": identifier, "version": info.get("CFBundleShortVersionString"),
                  "minimumOS": info.get("LSMinimumSystemVersion" if mac else "MinimumOSVersion")}
        if identifier == "net.1x0.iWarden":
            capabilities = info.get("ASCredentialProviderExtensionCapabilities", {})
            if capabilities.get("ProvidesPasskeys") is not True:
                errors.append("Containing app must declare ProvidesPasskeys for passkey registration")
            record["capabilities"] = capabilities
            activities = info.get("NSUserActivityTypes", [])
            if not {"ASCredentialExchangeActivity", "ASCredentialExchangeActivityType"} <= set(activities):
                errors.append("Missing credential-exchange activities")
            record["activities"] = activities
            schemes = sorted(scheme for url_type in info.get("CFBundleURLTypes", [])
                             for scheme in url_type.get("CFBundleURLSchemes", []))
            if not {"otpauth", "apple-otpauth"} <= set(schemes):
                errors.append("Missing verification-code setup URL schemes")
            record["urlSchemes"] = schemes
        if identifier == "net.1x0.iWarden.AutoFill":
            capabilities = info.get("NSExtension", {}).get("NSExtensionAttributes", {}).get(
                "ASCredentialProviderExtensionCapabilities", {})
            if (capabilities.get("SupportsCredentialExchange") is not True or
                    capabilities.get("SupportedCredentialExchangeVersions") != ["1.0"] or
                    capabilities.get("ProvidesPasswords") is not True or
                    capabilities.get("ProvidesPasskeys") is not True):
                errors.append("Unexpected AutoFill/CEF capabilities")
            record["capabilities"] = capabilities
        if not unsigned:
            entitlements = plistlib.loads(command(["codesign", "-d", "--entitlements", ":-", str(bundle)]).stdout)
            record["entitlements"] = entitlements
            profile_failures = provisioning_errors(bundle, entitlements)
            record["provisioningErrors"] = profile_failures
            errors.extend(identifier + ": " + failure for failure in profile_failures)
            signature = command(["codesign", "-dv", "--verbose=2", str(bundle)]).stderr.decode()
            authority = next((line.partition("=")[2] for line in signature.splitlines()
                              if line.startswith("Authority=")), "unknown")
            record["signatureKind"] = authority.partition(":")[0]
            if any(key.startswith("com.apple.security.temporary-exception") or
                   (key.endswith("get-task-allow") and value)
                   for key, value in entitlements.items()):
                errors.append(identifier + ": test/debug signing entitlement present")
            if mac and entitlements.get("com.apple.security.app-sandbox") is not True:
                errors.append(identifier + ": missing sandbox entitlement")
            # The watch companion uses WatchConnectivity and has its own storage.
            if (identifier in EXPECTED_IDS and
                    "group.net.1x0.iWarden" not in entitlements.get("com.apple.security.application-groups", [])):
                errors.append(identifier + ": missing App Group entitlement")
            team = entitlements.get("com.apple.developer.team-identifier")
            if not team:
                errors.append(identifier + ": missing signing team")
            if identifier in EXPECTED_IDS - {"net.1x0.iWarden.Widgets"}:
                if f"{team}.net.1x0.iWarden.shared" not in entitlements.get("keychain-access-groups", []):
                    errors.append(identifier + ": missing shared Keychain entitlement")
            if identifier in {"net.1x0.iWarden", "net.1x0.iWarden.AutoFill"}:
                if entitlements.get("com.apple.developer.authentication-services.autofill-credential-provider") is not True:
                    errors.append(identifier + ": missing credential-provider entitlement")
        bundles.append(record)
    expected_ids = EXPECTED_IDS if (app / "Contents/Info.plist").is_file() else EXPECTED_IDS | {WATCH_ID}
    missing = expected_ids - {bundle["identifier"] for bundle in bundles}
    errors.extend("Missing app/extension: " + identifier for identifier in sorted(missing))
    if not unsigned:
        teams = {bundle["entitlements"].get("com.apple.developer.team-identifier") for bundle in bundles}
        if len(teams) != 1:
            errors.append("App and extensions have different signing teams")
        command(["codesign", "--verify", "--deep", "--strict", str(app)])
    return {"app": str(app), "signatureChecked": not unsigned, "binaries": binaries,
            "bundles": bundles, "errors": errors, "passed": not errors}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("--unsigned", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not args.app.is_dir() or args.app.suffix != ".app":
        parser.error("Specify an existing .app bundle")
    report = audit(args.app.resolve(), args.unsigned)
    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(encoded)
    print(encoded, end="")
    raise SystemExit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
