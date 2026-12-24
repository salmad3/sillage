"""Check a universal CI archive or sign and notarize it for distribution."""

import argparse
import base64
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bundle
import macos
import precision

SETTINGS = ("APPLE_TEAM_ID", "APPLE_DEVELOPER_ID_P12_BASE64", "APPLE_DEVELOPER_ID_PASSWORD",
            "APPLE_API_KEY_BASE64", "APPLE_API_KEY_ID", "APPLE_API_ISSUER_ID")
IDENTIFIER = "local.macscope.desktop"
# Nested code must be signed before the app that seals it.
EVENTS, EVENTS_IDENTIFIER = "Contents/MacOS/SillageEvents", "local.macscope.events"
ARCHS = ("arm64", "x86_64")
UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"


def credentials():
    # No child process, including the verifier, needs the signing environment.
    values = {key: os.environ.pop(key, "") for key in SETTINGS}
    for key, value in values.items():
        if not value:
            raise ValueError(f"Missing {key}")
    for key in ("APPLE_TEAM_ID", "APPLE_API_KEY_ID", "APPLE_API_ISSUER_ID"):
        pattern = UUID if key == "APPLE_API_ISSUER_ID" else r"[A-Z0-9]{10}"
        if not re.fullmatch(pattern, values[key]):
            raise ValueError(f"Invalid {key}")
    return values


def run(*args, input_text=None, timeout=120):
    # security and notarytool can echo sensitive information on failure.
    step = " ".join(args[:3] if args[0] == "/usr/bin/xcrun" else args[:2])
    try:
        result = subprocess.run(args, input=input_text, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ValueError(f"{step} timed out") from None
    if result.returncode:
        raise ValueError(f"{step} failed (exit {result.returncode})")
    return result


def security(*args):
    # Use security's interactive command parser to keep passwords out of argv.
    command = " ".join('"' + str(arg).replace('\\', '\\\\').replace('"', '\\"') + '"' for arg in args)
    if any(c in command for c in "\r\n\0") or len(command.encode()) >= 4095:
        raise ValueError("Invalid keychain command argument")
    try:
        return run("/usr/bin/security", "-i", input_text=command + "\n").stdout
    except ValueError:
        raise ValueError(f"security {args[0]} failed") from None


def unpack(archive, payload):
    # Start with the checkout's allowlist. Only the native build outputs need
    # to come from the CI artifact. Never execute anything from the download.
    contents = payload / "Sillage.app/Contents"
    contents.mkdir(parents=True)
    bundle.stage_macos(contents / "Resources")
    shutil.copyfile(bundle.ROOT / "Sillage.icns", contents / "Resources/Sillage.icns")
    precision.build(payload)
    names = {p.relative_to(payload).as_posix() for p in payload.rglob("*") if p.is_file()}
    generated = {"Sillage.app/Contents/" + name for name in (
        "Info.plist", "MacOS/Sillage", "MacOS/SillageEvents", "_CodeSignature/CodeResources")}
    with ZipFile(archive) as package:
        if sorted(package.namelist()) != sorted(names | generated):
            raise ValueError("Unexpected Mac archive contents")
        if sum(item.file_size for item in package.infolist()) > 64 * 1024 * 1024:
            raise ValueError("Oversized Mac archive")
        for item in package.infolist():
            name = item.filename
            target = payload / name
            mode = 0o755 if name.endswith(
                ("/MacOS/Sillage", "/MacOS/SillageEvents",
                 *("/Resources/" + script for script in bundle.EXECUTABLE))) else 0o644
            if item.external_attr >> 16 != (0o100000 | mode) or not item.file_size:
                raise ValueError(f"Unexpected file type, mode or size for {name}")
            if name in generated:
                target.parent.mkdir(exist_ok=True)
                target.write_bytes(package.read(item))
            elif package.read(item) != target.read_bytes():
                raise ValueError(f"{name} differs from the checkout")
            target.chmod(mode)
    info = plistlib.loads((contents / "Info.plist").read_bytes())
    if (info.get("CFBundleIdentifier") != IDENTIFIER or info.get("CFBundleExecutable") != "Sillage"
            or info.get("CFBundlePackageType") != "APPL"):
        raise ValueError("Unexpected app identity")
    macos.verify(payload)
    for path in (contents / "MacOS/Sillage", contents.parent / EVENTS):
        if sorted(run("/usr/bin/lipo", "-archs", path).stdout.split()) != list(ARCHS):
            raise ValueError("Unexpected executable architectures")
    for path in (contents.parent, contents.parent / EVENTS):
        for arch in ARCHS:
            if "Signature=adhoc" not in signature(path, arch):
                raise ValueError("Expected an ad hoc CI build")
    return contents.parent


def signature(app, arch):
    return run("/usr/bin/codesign", "-d", "--verbose=4", "--arch", arch, app).stderr.splitlines()


def write_secret(path, encoded):
    data = base64.b64decode("".join(encoded.split()), validate=True)
    if not data:
        raise ValueError("Empty signing file")
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(data)


def sign(app, values):
    team = values["APPLE_TEAM_ID"]
    with tempfile.TemporaryDirectory() as private:
        keychain = Path(private) / "signing.keychain-db"
        p12 = Path(private) / "identity.p12"
        write_secret(p12, values["APPLE_DEVELOPER_ID_P12_BASE64"])
        password = secrets.token_hex(32)
        security("create-keychain", "-p", password, keychain)
        try:
            security("unlock-keychain", "-p", password, keychain)
            security("import", p12, "-k", keychain, "-f", "pkcs12", "-x",
                     "-P", values["APPLE_DEVELOPER_ID_PASSWORD"], "-T", "/usr/bin/codesign")
            p12.unlink()
            security("set-key-partition-list", "-S", "apple-tool:,apple:", "-s", "-k", password, keychain)
            listing = security("find-identity", "-v", "-p", "codesigning", keychain)
            hashes = re.findall(r'^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"Developer ID Application: '
                                rf'.+ \({team}\)"\s*$', listing, re.MULTILINE)
            if len(hashes) != 1:
                raise ValueError("Expected one valid Developer ID Application identity for the team")
            for path, identifier in ((app / EVENTS, EVENTS_IDENTIFIER), (app, IDENTIFIER)):
                run("/usr/bin/codesign", "--force", "--keychain", keychain, "--sign", hashes[0],
                    "--identifier", identifier, "--options", "runtime", "--timestamp", path)
            return hashes[0]
        finally:
            security("delete-keychain", keychain)


def verify_signer(app, team, fingerprint):
    for path, identifier in ((app / EVENTS, EVENTS_IDENTIFIER), (app, IDENTIFIER)):
        verify_code(path, identifier, team, fingerprint)


def verify_code(path, identifier, team, fingerprint):
    requirement = (f'identifier "{identifier}" and anchor apple generic '
                   'and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
                   'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '
                   f'and certificate leaf[subject.OU] = "{team}" and certificate leaf = H"{fingerprint}"')
    run("/usr/bin/codesign", "--verify", "--strict", "--all-architectures", "-R=" + requirement, path)
    for arch in ARCHS:
        lines = signature(path, arch)
        flags = re.search(r"flags=0x([0-9a-fA-F]+)", "\n".join(lines))
        runtime = flags and int(flags[1], 16) & 0x10000  # CS_RUNTIME
        if not runtime or not any(re.match(r"^Timestamp=\S", line) for line in lines):
            raise ValueError(f"Missing hardened runtime or secure timestamp for {arch}")


def notarize(app, values):
    with tempfile.TemporaryDirectory() as private:
        submission = Path(private) / "submission.zip"
        key = Path(private) / "AuthKey.p8"
        run("/usr/bin/ditto", "-c", "-k", "--norsrc", "--keepParent", app, submission)
        write_secret(key, values["APPLE_API_KEY_BASE64"])
        result = run("/usr/bin/xcrun", "notarytool", "submit", submission, "--key", key,
                     "--key-id", values["APPLE_API_KEY_ID"], "--issuer", values["APPLE_API_ISSUER_ID"],
                     "--output-format", "json", "--wait", "--timeout", "60m", timeout=3900)
        receipt = json.loads(result.stdout)
    if not re.fullmatch(UUID, receipt.get("id", "")):
        raise ValueError("Invalid notary submission ID")
    print("Apple notary submission", receipt["id"])
    if receipt.get("status") != "Accepted":
        raise ValueError("Apple did not accept the submission. Check the notary log for its ID.")
    run("/usr/bin/xcrun", "stapler", "staple", app)


def extension(payload):
    return {p.name: p.read_bytes() for p in (payload / "Sillage Precision").iterdir()}


def process(archive, output=None):
    if output and (output.exists() or output.is_symlink()):
        raise ValueError("Choose a new output path")
    values = credentials() if output else None
    with tempfile.TemporaryDirectory(dir=output.parent if output else None) as temp:
        stage = Path(temp)
        payload = stage / "payload"
        app = unpack(archive, payload)
        expected = extension(payload)
        if values:
            fingerprint = sign(app, values)
            verify_signer(app, values["APPLE_TEAM_ID"], fingerprint)
            notarize(app, values)
        package = stage / "distribution.zip"
        restored = stage / "restored"
        # Exclude the runner's metadata. The app's stapled ticket is a bundle file.
        run("/usr/bin/ditto", "-c", "-k", "--norsrc", payload, package)
        run("/usr/bin/ditto", "-x", "-k", package, restored)
        macos.verify(restored)
        if extension(restored) != expected:
            raise ValueError("Precision changed during repackaging")
        if values:
            app = restored / "Sillage.app"
            verify_signer(app, values["APPLE_TEAM_ID"], fingerprint)
            run("/usr/bin/xcrun", "stapler", "validate", app)
            run("/usr/sbin/spctl", "--assess", "--type", "execute", "--verbose=4", app)
            package.replace(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", nargs="?", type=Path)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    if sys.platform != "darwin" or args.check_only == bool(args.output):
        parser.error("On macOS, supply an input archive and either --check-only or a new output ZIP")
    try:
        process(args.archive, args.output)
    except (ValueError, OSError, BadZipFile, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
    print(args.output or "Verified the CI archive and repackaging without signing")
