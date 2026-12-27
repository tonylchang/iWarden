#!/usr/bin/env python3
"""Build a separate DEBUG provider for generated-data native OS validation.

No installation, launch, provider registration or personal vault access occurs.
Signing updates require explicit opt-in. --compile-only produces an unsigned app.
The generated project and support files never modify production source.
"""
import argparse
import json
import plistlib
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from audit_release import provisioning_errors

BASE = "net.1x0.iWarden.Acceptance"
GROUP = "group." + BASE
SETUP_LINK_SCHEMES = {"otpauth", "apple-otpauth"}


def command(arguments, **kwargs):
    return subprocess.run(arguments, check=True, **kwargs)


def workspace(root, output, run, sign_identity, setup_links):
    directory = output / "workspace"
    directory.mkdir()
    sources = ["iWarden", "AutoFillExtension", "ShareExtension", "WidgetExtension",
               "iWardenTests", "iWardenUITests", "iWardenWatch Watch App",
               "iWarden.xctestplan", "iWarden-RecordSnapshots.xctestplan"]
    sources += [path.name for path in root.glob("Warden*") if path.is_dir()]
    for name in sources:
        (directory / name).symlink_to(root / name)
    project = directory / "iWarden.xcodeproj"
    project.mkdir()
    shutil.copytree(root / "iWarden.xcodeproj/xcshareddata", project / "xcshareddata")
    data = json.loads(command(["plutil", "-convert", "json", "-o", "-",
                              str(root / "iWarden.xcodeproj/project.pbxproj")], capture_output=True).stdout)
    objects = data["objects"]
    excluded = {key for key, value in objects.items() if value.get("isa") == "PBXNativeTarget"
                and value.get("name") in {"WidgetExtension", "iWardenWatch Watch App"}}
    products = {objects[key]["productReference"] for key in excluded}
    project_object = objects[data["rootObject"]]
    project_object["targets"] = [key for key in project_object["targets"] if key not in excluded]
    support = directory / "AcceptanceSupport"
    support.mkdir()
    for value in objects.values():
        if value.get("isa") == "PBXNativeTarget":
            value["dependencies"] = [key for key in value.get("dependencies", [])
                                     if objects[key].get("target") not in excluded]
            value["buildPhases"] = [key for key in value.get("buildPhases", [])
                                    if objects[key].get("name") != "Embed Watch Content"]
        if value.get("isa") == "PBXCopyFilesBuildPhase":
            value["files"] = [key for key in value.get("files", []) if objects[key].get("fileRef") not in products]
        settings = value.get("buildSettings", {})
        identifier = settings.get("PRODUCT_BUNDLE_IDENTIFIER", "")
        if identifier.startswith("net.1x0.iWarden"):
            settings["PRODUCT_BUNDLE_IDENTIFIER"] = BASE + identifier.removeprefix("net.1x0.iWarden")
            # Scope the identity to our targets. A command-line override also
            # forces SwiftPM resource bundles to require a development team.
            settings["CODE_SIGN_IDENTITY[sdk=macosx*]"] = sign_identity
            settings["REGISTER_APP_GROUPS"] = "YES"
        for key, original in list(settings.items()):
            if key.startswith("CODE_SIGN_ENTITLEMENTS") or key == "INFOPLIST_FILE":
                content = plistlib.loads((root / original).read_bytes())
                destination = support / (original.replace("/", "-") + ".plist")
                if key.startswith("CODE_SIGN_ENTITLEMENTS"):
                    content["com.apple.security.application-groups"] = [GROUP]
                    if "keychain-access-groups" in content:
                        content["keychain-access-groups"] = ["$(AppIdentifierPrefix)" + BASE + ".shared"]
                else:
                    content["IWardenSystemAcceptanceRunID"] = run
                    content["CFBundleDisplayName"] = "iWarden Acceptance"
                    # Setup links carry real TOTP secrets, and their schemes
                    # can't be renamed. Claim them only when asked to, so a
                    # leftover build can't receive one meant for iWarden.
                    kept = []
                    for url in content.get("CFBundleURLTypes", []):
                        url["CFBundleURLName"] = url["CFBundleURLName"].replace("net.1x0.iWarden", BASE, 1)
                        url["CFBundleURLSchemes"] = ["iwarden-acceptance" if scheme == "iwarden" else scheme
                                                     for scheme in url["CFBundleURLSchemes"]
                                                     if setup_links or scheme not in SETUP_LINK_SCHEMES]
                        if url["CFBundleURLSchemes"]:
                            kept.append(url)
                    if "CFBundleURLTypes" in content:
                        content["CFBundleURLTypes"] = kept
                destination.write_bytes(plistlib.dumps(content))
                settings[key] = str(destination)
    # Xcode also accepts XML property lists; production OpenStep text is untouched.
    (project / "project.pbxproj").write_bytes(plistlib.dumps(data))
    return project


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--derived-data", type=Path)
    parser.add_argument("--sign-identity", default="Apple Development")
    parser.add_argument("--compile-only", action="store_true")
    parser.add_argument("--allow-provisioning-updates", action="store_true")
    parser.add_argument("--register-setup-links", action="store_true",
                        help="Claim otpauth links, which competes with an installed iWarden for real ones. "
                             "Remove the build after testing.")
    args = parser.parse_args()
    if args.compile_only and args.allow_provisioning_updates:
        parser.error("Compile-only validation must not update signing assets")
    root = Path(__file__).resolve().parent.parent
    run = str(uuid.uuid4())
    output = (args.output or root / "test-results" / ("native-system-" + run)).resolve()
    output.mkdir(parents=True, exist_ok=True)
    app = output / "iWarden Acceptance.app"
    if app.exists() or (output / "workspace").exists():
        parser.error("Choose a new output directory; existing validation builds are preserved")
    project = workspace(root, output, run, args.sign_identity, args.register_setup_links)
    derived = args.derived_data or Path(tempfile.mkdtemp(prefix="iwarden-system-acceptance-"))
    arguments = ["xcodebuild", "-project", str(project), "-scheme", "iWarden", "-configuration", "Debug",
                 "-destination", "platform=macOS", "-derivedDataPath", str(derived), "-jobs", "4", "build"]
    if args.compile_only:
        arguments.append("CODE_SIGNING_ALLOWED=NO")
    if args.allow_provisioning_updates:
        arguments.append("-allowProvisioningUpdates")
    with (output / "build.log").open("w") as log:
        command(arguments, cwd=root, stdout=log, stderr=subprocess.STDOUT)
    command(["ditto", str(derived / "Build/Products/Debug/iWarden.app"), str(app)])
    bundles = sorted((app / "Contents/PlugIns").glob("*.appex")) + [app]
    identifiers, teams = [], set()
    for bundle in bundles:
        info = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
        if info.get("IWardenSystemAcceptanceRunID") != run:
            raise RuntimeError("App/extension validation identifiers disagree")
        identifiers.append(info["CFBundleIdentifier"])
        if args.compile_only:
            continue
        signature = command(["codesign", "-dv", "--verbose=2", str(bundle)], capture_output=True, text=True)
        team = re.search(r"^TeamIdentifier=(.+)$", signature.stderr, re.M)
        if not team or team.group(1) == "not set":
            raise RuntimeError("A real development signature is required")
        teams.add(team.group(1))
        entitlements = plistlib.loads(command(["codesign", "-d", "--entitlements", ":-", str(bundle)], capture_output=True).stdout)
        failures = provisioning_errors(bundle, entitlements)
        if failures:
            raise RuntimeError("; ".join(failures))
        if any(key.startswith("com.apple.security.temporary-exception") for key in entitlements):
            raise RuntimeError("Do not use an XCTest host for native OS acceptance")
        if entitlements.get("com.apple.security.application-groups") != [GROUP]:
            raise RuntimeError("Validation bundles must have only their dedicated App Group")
        if entitlements.get("keychain-access-groups") != [team.group(1) + "." + BASE + ".shared"]:
            raise RuntimeError("Validation bundles must have only their dedicated Keychain group")
    if set(identifiers) != {BASE, BASE + ".AutoFill", BASE + ".Share"}:
        raise RuntimeError("Unexpected validation app/provider identities")
    if not args.compile_only:
        if len(teams) != 1:
            raise RuntimeError("Validation bundles must share one signing team")
        command(["codesign", "--verify", "--deep", "--strict", str(app)], capture_output=True)
    manifest = {"runID": run, "configuration": "Debug", "app": str(app), "derivedData": str(derived),
                "teams": sorted(teams), "bundleIdentifiers": identifiers, "appGroup": GROUP,
                "signed": not args.compile_only, "setupLinks": args.register_setup_links, "installed": False, "systemTransferVerified": False,
                "excludedTargets": ["WidgetExtension", "iWardenWatch Watch App"]}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
