"""Read-only Sillage installation checks. Run python3 -IB scripts/doctor.py [--json].

No profile, history, network, process list, system tools or activity queries.
A matching bundle is a local reference, not an independent code signature check.
"""

import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import plistlib
import stat
import sys
from xml.parsers.expat import ExpatError

SCHEMA = "macscope.doctor/v1"
APP_VERSION = (Path(__file__).resolve().parents[1] / "VERSION").read_text(encoding="ascii").strip()
COMPANION_VERSION = "1.5.3"
HOST = "local.macscope.brave"
EXT = "mcfgfbcobllidefogjblgbkkjbemmnen"
FILES = (
    "manifest.json", "worker.js", "status.html", "status.js", "status.css",
    "icon16.png", "icon32.png", "icon64.png", "icon128.png",
    "regular.ttf", "sans.ttf", "OFL.txt",
)
POLICY = (
    "default-src 'self'; script-src 'self'; object-src 'none'; connect-src 'none'; "
    "frame-src 'none'; base-uri 'none'; form-action 'none'"
)
APP = Path("Applications/Sillage.app/Contents")
SUPPORT = Path("Library/Application Support")
DATA = SUPPORT / "MacScope"
PREPARED = DATA / "BraveSource"
BUNDLED = APP / "Resources/BraveSource"
HELPER = APP / "Resources/brave_host"
BROWSERS = APP / "Resources/browsers.py"
READER = APP / "Resources/popup_site.py"
REGISTRATION = SUPPORT / "Google/Chrome/NativeMessagingHosts" / (HOST + ".json")

LABELS = {
    "app": "Sillage " + APP_VERSION,
    "companion": "Site Inspector " + COMPANION_VERSION,
    "permissions": "Web access and private window policy",
    "identity": "Expected extension identity",
    "files": "Prepared files match the bundled copies",
    "helper": "Executable local helper and site reader",
    "registration": "Exact per-account helper registration",
    "receiver": "Private receiver socket present",
}
ACTIONS = {
    "install_app": "Check the Sillage installation in your account's Applications folder.",
    "prepare_companion": "If you use Site Inspector, choose Set up again in Sillage and reload the companion in each browser.",
    "review_companion": "Check the packaged companion and its permissions against a trusted build before reloading it.",
    "review_registration": "Review the existing native host registration before replacing it. Sillage may have moved.",
    "review_receiver": "Check the receiver type, owner and private permissions. Leave unexpected files untouched.",
    "check_monitoring": "The receiver may be absent while paused. Check monitoring and the extension link in Sillage.",
    "verify_popup": "For live delivery, check the Site Inspector popup and the last report in Sillage.",
    "check_access": "Check access to your local installation.",
}
LIMIT = "Socket presence alone cannot confirm a running receiver, browser access or report delivery."


class Unsafe(Exception):
    pass


@contextmanager
def _parent(home, relative):
    # Limit file access to known components. macOS can allow a designated
    # native-messaging directory while disallowing enumeration of its parents.
    # Check the ancestor metadata, opening only the registration directory.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    if relative == REGISTRATION:
        prefix = home
        chain = []
        for part in relative.parts[:-1]:
            prefix /= part
            info = prefix.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise Unsafe
            chain.append((prefix, info))
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise Unsafe
        fd = os.open(prefix, flags)
        try:
            if not os.path.samestat(info, os.fstat(fd)):
                raise Unsafe
            for path, before in chain:
                if not os.path.samestat(before, path.lstat()):
                    raise Unsafe
            yield fd
        finally:
            os.close(fd)
        return
    fd = os.open(home, flags)
    try:
        prefix = Path()
        for part in relative.parts[:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            prefix /= part
            info = os.fstat(fd)
            if prefix in (DATA, PREPARED):
                if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                    raise Unsafe
            elif prefix == APP.parent:
                if info.st_uid != os.getuid() or info.st_mode & 0o022:
                    raise Unsafe
        yield fd
    finally:
        os.close(fd)


def _safe(info, kind):
    if (not kind(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or info.st_mode & 0o7022):
        raise Unsafe


def _read(home, path, limit=65536):
    # Refuse links, special files, oversized data and substituted files.
    with _parent(home, path) as parent:
        before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        _safe(before, stat.S_ISREG)
        if not 0 < before.st_size <= limit:
            raise Unsafe
        if path == REGISTRATION or path.parent == PREPARED:
            if before.st_mode & 0o077:
                raise Unsafe
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path.name, flags, dir_fd=parent), "rb") as stream:
            actual = os.fstat(stream.fileno())
            _safe(actual, stat.S_ISREG)
            if not os.path.samestat(before, actual):
                raise Unsafe
            data = stream.read(limit + 1)
            if len(data) != before.st_size:
                raise Unsafe
            return data


def _metadata(home, path, socket=False):
    with _parent(home, path) as parent:
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        _safe(info, stat.S_ISSOCK if socket else stat.S_ISREG)
        if socket:
            return stat.S_IMODE(info.st_mode) == 0o600
        return info.st_size > 0 and bool(info.st_mode & stat.S_IXUSR)


def _app(home):
    p = plistlib.loads(_read(home, APP / "Info.plist"))
    return (isinstance(p, dict)
            and p.get("CFBundleIdentifier") == "local.macscope.desktop"
            and p.get("CFBundleShortVersionString") == APP_VERSION.partition("-")[0]
            and p.get("SillageReleaseVersion") == APP_VERSION
            and p.get("CFBundleExecutable") == "Sillage"
            and _metadata(home, APP / "MacOS/Sillage"))


def _unique(entries):
    obj = dict(entries)
    if len(obj) != len(entries):
        raise Unsafe
    return obj


def _json(data):
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(obj, dict):
        raise Unsafe
    return obj


def _permissions(manifest):
    allowed = {
        "manifest_version", "name", "version", "description", "key", "incognito",
        "permissions", "host_permissions", "background", "action", "options_page",
        "icons", "content_security_policy",
    }
    return (set(manifest) <= allowed
            and manifest.get("incognito") == "not_allowed"
            and manifest.get("content_security_policy") == {"extension_pages": POLICY}
            and type(manifest.get("permissions")) is list
            and sorted(manifest["permissions"]) == ["nativeMessaging", "webRequest"]
            and type(manifest.get("host_permissions")) is list
            and sorted(manifest["host_permissions"]) == ["http://*/*", "https://*/*"])


def _identity(manifest):
    public = base64.b64decode(manifest.get("key", ""), validate=True)
    # Chromium encodes the first 128 bits of the public key digest as a–p.
    letters = str.maketrans("0123456789abcdef", "abcdefghijklmnop")
    return hashlib.sha256(public).hexdigest()[:32].translate(letters) == EXT


def _registration(home):
    return _json(_read(home, REGISTRATION, 4095)) == {
        "name": HOST,
        "description": "Sillage · Site Inspector",
        "path": str(home / HELPER),
        "type": "stdio",
        "allowed_origins": ["chrome-extension://" + EXT + "/"],
    }


def _check(fn):
    # Never surface strings supplied by local files or parser/OS errors.
    try:
        return "ok" if fn() else "invalid"
    except FileNotFoundError:
        return "missing"
    except (Unsafe, OSError, ValueError, TypeError, OverflowError, RecursionError, ExpatError,
            plistlib.InvalidFileException):
        return "invalid"


def inspect(home):
    checks = {}
    checks["app"] = _check(lambda: _app(home))
    prepared = {}

    def companion():
        prepared.update(_json(_read(home, PREPARED / "manifest.json")))
        return (type(prepared.get("manifest_version")) is int
                and prepared.get("manifest_version") == 3
                and prepared.get("version") == COMPANION_VERSION
                and prepared.get("options_page") == "status.html"
                and isinstance(prepared.get("action"), dict)
                and prepared["action"].get("default_popup") == "status.html"
                and prepared.get("background") == {"service_worker": "worker.js"})

    checks["companion"] = _check(companion)
    checks["permissions"] = _check(lambda: _permissions(prepared)) if prepared else "unchecked"
    checks["identity"] = _check(lambda: _identity(prepared)) if prepared else "unchecked"
    # A missing reference copy needs app repair. Re-preparing the companion
    # alone cannot restore that file.
    reference = {}

    def compare():
        for name in FILES:
            reference[name] = _read(home, BUNDLED / name, 1048576)
        return all(
            _read(home, PREPARED / name, 1048576) == reference[name] for name in FILES
        )

    checks["files"] = _check(compare)
    complete_bundle = len(reference) == len(FILES)
    checks["helper"] = _check(lambda: _metadata(home, HELPER)
                              and bool(_read(home, READER)) and bool(_read(home, BROWSERS)))
    checks["registration"] = _check(lambda: _registration(home))
    checks["receiver"] = _check(lambda: _metadata(home, DATA / "brave.sock", True))

    actions = {}

    def suggest(key):
        actions[key] = ACTIONS[key]

    if checks["app"] != "ok" or checks["helper"] != "ok" or not complete_bundle:
        suggest("install_app")
    if any(checks[k] == "invalid" for k in ("permissions", "identity")):
        suggest("review_companion")
    elif checks["companion"] != "ok" or checks["files"] != "ok":
        suggest("prepare_companion")
    if checks["registration"] == "invalid":
        suggest("review_registration")
    elif checks["registration"] == "missing" and "review_companion" not in actions:
        suggest("prepare_companion")
    if checks["receiver"] == "invalid":
        suggest("review_receiver")
    elif checks["receiver"] == "missing":
        suggest("check_monitoring")
    if not actions:
        suggest("verify_popup")
    code = 2 if "invalid" in checks.values() else int("missing" in checks.values())
    return dict(schema=SCHEMA, status=("ok", "incomplete", "attention")[code],
                exitCode=code, checks=checks, actions=actions, limitation=LIMIT)


def main(args=None):
    args = sys.argv[1:] if args is None else args
    usage = "Usage: python3 -IB scripts/doctor.py [--json]"
    if args in (["-h"], ["--help"]):
        print(usage)
        return 0
    if args not in ([], ["--json"]):
        print(usage, file=sys.stderr)
        return 64
    try:
        result = inspect(Path.home())
    except Exception:
        # Avoid an absolute path or environment value escaping via a traceback.
        result = dict(schema=SCHEMA, status="attention", exitCode=2,
                      checks=dict.fromkeys(LABELS, "unchecked"),
                      actions={"check_access": ACTIONS["check_access"]},
                      limitation=LIMIT)
    if args:
        print(json.dumps(result, sort_keys=True, ensure_ascii=True))
    else:
        print("Sillage installation check  |  " + result["status"])
        for key, state in result["checks"].items():
            print("  %-10s %s" % (state, LABELS[key]))
        print()
        for action in result["actions"].values():
            print(action)
        print(LIMIT)
    return result["exitCode"]


if __name__ == "__main__":
    sys.exit(main())
