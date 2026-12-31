#!/usr/bin/env python3
"""List where a computer or a project uses public-key algorithms that an official notice names.

Python 3.11+; standard library only. Read-only and offline: it opens public
material and configuration, never a private key or a secret-like file, and it
makes no connection. What it prints are candidates for a person or an assistant
to weigh with the method in skills/security-remediation; it assigns no priority
and reaches no verdict.

    python3 scripts/crypto_inventory.py                    # this account's SSH and signing keys
    python3 scripts/crypto_inventory.py --project PATH     # also a project folder's dependencies and VPN settings
    python3 scripts/crypto_inventory.py --projects-under DIR --owner NAME   # every repository of yours in a folder
    python3 scripts/crypto_inventory.py --json             # machine-readable
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
DATA = json.loads((ROOT / "scripts" / "named_algorithms.json").read_text(encoding="utf-8"))

# Refused by name alone; such files are never opened.
SECRET_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".npmrc", ".pypirc", ".netrc", ".secrets", "credentials"}
SECRET_PREFIXES = (".env", "credentials.", ".credentials")
SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx")
# Other people's code and generated output inside a project folder: not the project's own choices.
SKIP_DIRS = {"node_modules", "vendor", ".venv", "venv", "dist", "build", "target", "_site", ".git", "__pycache__",
             ".scratch", ".worktrees", "worktrees", "site-packages", ".build", "checkouts", "Pods", "DerivedData",
             "third_party", "deps", ".next", ".tox", "coverage", ".claude", "wp-includes", "wp-admin", "bower_components"}
SSH_READABLE = ("config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2")
SSH_ALGORITHM_DIRECTIVES = {"kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes",
                            "casignaturealgorithms", "hostbasedacceptedalgorithms"}
VPN_FILE = re.compile(r"(ipsec|swanctl|strongswan|ike|vpn).*\.conf$|\.ipsec$", re.I)
VPN_GROUP = re.compile(r"\bmodp(?:1024s160|2048s224|2048s256)\b|\b(?:dh[-_ ]?group|ike[-_ ]?group|group)\s*[:=]?\s*(22|23|24)\b", re.I)
SOURCE_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".rs", ".swift", ".java", ".kt", ".rb",
                   ".php", ".cs", ".c", ".h", ".cc", ".cpp", ".m", ".sh", ".yaml", ".yml", ".tf"}
TEST_PARTS = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "testdata", "mocks", "e2e"}
TEST_NAME = re.compile(r"^test_|_test\.|[.-](?:test|spec)\.|\.node-test\.", re.I)
REMOTE_OWNER = re.compile(r"[:/]([^/:@\s]+)/[^/\s]+$")
MAX_DEPTH = 6
MAX_BYTES = 2_000_000
MAX_SOURCE_BYTES = 400_000
MAX_SOURCE_FILES = 4000

ALWAYS_NOT_CHECKED = (
    "What any connection actually negotiates. Configuration and keys were read; no connection was made.",
    "Passkeys, hardware security keys and keys held by the platform's secure hardware, which cannot be listed this way.",
    "Keys registered on online accounts and on servers, such as a code-hosting account's sign-in and signing keys.",
    "Private key files and other secret-like files, which are never opened; types come from the public halves only.",
    "VPN and other products whose cryptography is fixed by their maker and not visible in a readable setting.",
)


class RefusedPath(Exception):
    """Raised instead of opening a file whose name marks it as a secret."""


def is_secret_name(name: str) -> bool:
    lowered = name.casefold()
    return (lowered in SECRET_NAMES or lowered.startswith(SECRET_PREFIXES) or lowered.endswith(SECRET_SUFFIXES))


def read_public_text(path) -> str:
    """The only way this script opens a file it is inventorying."""
    path = Path(path)
    if is_secret_name(path.name):
        raise RefusedPath(path.name)
    if path.is_symlink():
        # Settings files are often links into a dotfiles folder. Follow one, but judge the name it lands on.
        try:
            path = path.resolve(strict=True)
        except (OSError, RuntimeError):
            return ""
        if is_secret_name(path.name):
            raise RefusedPath(path.name)
    if not path.is_file() or path.stat().st_size > MAX_BYTES:
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _text(path) -> str:
    """For the collectors: a refused file reads as empty. The module attribute is looked up on each call."""
    try:
        return read_public_text(path)
    except RefusedPath:
        return ""


def _table() -> dict[str, tuple[str, str]]:
    table = {}
    for tier, groups in DATA["names"].items():
        for basis, names in groups.items():
            for name in names:
                table[name] = (tier, basis)
    return table


TABLE = _table()
HYBRIDS = DATA["hybrids"]
PAIRING = {name.casefold() for name in DATA["pairing_libraries"]}
CURVE_LIBRARIES = {name.casefold() for name in DATA["curve_libraries"]}
CODE_IDENTIFIERS = [(re.compile(pattern), name) for pattern, name in DATA["code_identifiers"]]
SOURCE_NOTE = ("A name in source code. Read the call site before counting it: a blocklist, a detector, a comment or "
               "a test fixture is not a use, and a use inside a dependency is not found this way.")


def classify(name: str) -> dict:
    """Tier of one algorithm name under the notice in named_algorithms.json."""
    key = name.strip().casefold().split("@", 1)[0]
    key = re.sub(r"-cert(?:-v\d+)?$", "", key)
    if key in HYBRIDS:
        components = HYBRIDS[key]
        classical = classify(components[1])
        note = "Hybrid: keep it enabled."
        if classical["tier"] in ("immediate", "transition"):
            note += f" Its classical half ({components[1]}) is named, so for planning count only {components[0]}."
        return {"tier": "hybrid", "basis": "hybrid", "components": components, "note": note}
    if key in TABLE:
        tier, basis = TABLE[key]
        note = {"immediate": "Named as most vulnerable.", "transition": "Named for quick transition.",
                "not named": "Not named by the notice: neither flagged nor cleared by it."}[tier]
        if tier == "transition" and basis == "class wording":
            note += " Covered by the notice's class wording; it is not one of its listed examples."
        return {"tier": tier, "basis": basis, "components": [], "note": note}
    return {"tier": "unknown", "basis": "unknown", "components": [],
            "note": "Not recognised. Unknown is not clean: find the exact curve, group or size."}


def _short(path: Path, home: Path) -> str:
    try:
        return "~/" + path.resolve().relative_to(home.resolve()).as_posix()
    except ValueError:
        return path.name


def _place(path: Path, root: Path, home: Path) -> str:
    """Where a project file is, without following links: under the home folder, or else under the project's parent."""
    for base, prefix in ((home.resolve(), "~/"), (root.resolve().parent, "")):
        try:
            return prefix + (root.resolve() / path.relative_to(root)).relative_to(base).as_posix()
        except ValueError:
            continue
    return path.name


def _item(layer, location, algorithm, *, parameter="", purpose="", ownership="own", evidence="confirmed presence",
          count=1, verdict=None) -> dict:
    verdict = verdict or classify(algorithm)
    return {"layer": layer, "location": location, "purpose": purpose, "algorithm": algorithm, "parameter": parameter,
            "tier": verdict["tier"], "basis": verdict["basis"], "components": verdict["components"],
            "ownership": ownership, "evidence": evidence, "count": count, "note": verdict["note"]}


def _rsa_bits(encoded: str) -> str:
    try:
        raw = base64.b64decode(encoded, validate=True)
        fields, offset = [], 0
        while offset + 4 <= len(raw) and len(fields) < 3:
            (length,) = struct.unpack(">I", raw[offset:offset + 4])
            fields.append(raw[offset + 4:offset + 4 + length])
            offset += 4 + length
        if len(fields) == 3 and fields[0] == b"ssh-rsa":
            return f"{int.from_bytes(fields[2], 'big').bit_length()} bits"
    except (binascii.Error, struct.error, ValueError):
        pass
    return ""


def _key_lines(text: str):
    """(algorithm, parameter) for each public key line, ignoring options, hosts and comments."""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        for index, part in enumerate(parts):
            if re.fullmatch(r"(ssh|ecdsa|sk)-[a-z0-9@.-]+", part) and index + 1 < len(parts):
                yield part, (_rsa_bits(parts[index + 1]) if part == "ssh-rsa" else "")
                break


def collect_ssh(home: Path) -> tuple[list[dict], list[str]]:
    items, gaps = [], []
    folder = home / ".ssh"
    if not folder.is_dir():
        return items, ["No ~/.ssh folder was found."]
    unopened = 0
    for path in sorted(folder.iterdir()):
        if path.is_symlink() or not path.is_file():
            unopened += path.is_symlink()
            continue
        location = _short(path, home)
        if path.suffix == ".pub":
            for algorithm, parameter in _key_lines(_text(path)):
                items.append(_item("ssh user key", location, algorithm, parameter=parameter, purpose="sign-in or signing"))
        elif path.name in ("authorized_keys", "authorized_keys2"):
            for algorithm, parameter in _key_lines(_text(path)):
                items.append(_item("ssh authorized key", location, algorithm, parameter=parameter,
                                   purpose="may sign in to this computer"))
        elif path.name.startswith("known_hosts"):
            tally: dict[str, int] = {}
            for algorithm, _ in _key_lines(_text(path)):
                tally[algorithm] = tally.get(algorithm, 0) + 1
            for algorithm, count in sorted(tally.items()):
                items.append(_item("ssh known host", location, algorithm, purpose="another party's host key",
                                   ownership="other party", count=count))
        elif path.name == "config":
            items.extend(_ssh_directives(_text(path), location, "ssh client setting"))
        else:
            unopened += 1
    if unopened:
        gaps.append(f"{unopened} other file(s) in ~/.ssh were left unopened: private keys and files of unknown kind.")
    return items, gaps


def _ssh_directives(text: str, location: str, layer: str) -> list[dict]:
    items = []
    for line in text.splitlines():
        parts = line.strip().replace("=", " ", 1).split(None, 1)
        if len(parts) != 2 or parts[0].casefold() not in SSH_ALGORITHM_DIRECTIVES:
            continue
        for token in parts[1].replace(" ", "").split(","):
            token = token.lstrip("+-^")
            if token:
                items.append(_item(layer, location, token, purpose=parts[0], evidence="needs validation"))
    return items


def collect_git_signing(home: Path) -> list[dict]:
    text = "\n".join(_text(path) for path in (home / ".gitconfig", home / ".config" / "git" / "config"))
    values = {}
    for line in text.splitlines():
        match = re.match(r"\s*(signingkey|format|gpgsign)\s*=\s*(\S+)", line, re.I)
        if match:
            values.setdefault(match.group(1).casefold(), match.group(2))
    key = values.get("signingkey", "")
    if not key or values.get("format", "").casefold() != "ssh":
        return []
    path = Path(os.path.expanduser(key.replace("~", str(home), 1))) if key.startswith("~") else Path(key)
    if path.suffix != ".pub":
        path = path.with_name(path.name + ".pub")
    items = []
    for algorithm, parameter in _key_lines(_text(path) if path.suffix == ".pub" else ""):
        items.append(_item("git signing key", _short(path, home), algorithm, parameter=parameter,
                           purpose="signs commits and tags; old signatures must stay verifiable"))
    return items


def _run(args: list[str], timeout: int = 15) -> str:
    if not shutil.which(args[0]):
        return ""
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout + done.stderr


def collect_from_commands(home: Path) -> tuple[list[dict], list[str], dict]:
    """Facts that need a local program. None of these opens a connection or changes anything."""
    items, gaps, environment = [], [], {}
    version = _run(["ssh", "-V"]).strip()
    if version:
        environment["ssh"] = version.splitlines()[0]
    defaults = _run(["ssh", "-G", "inventory.invalid"])
    for line in defaults.splitlines():
        keyword, _, value = line.partition(" ")
        if keyword == "kexalgorithms":
            # Key exchange only: host key types belong to the other end. One row per algorithm, aliases merged.
            seen = set()
            for position, token in enumerate(value.split(",")):
                name = token.split("@", 1)[0]
                if name in seen:
                    continue
                seen.add(name)
                purpose = "key exchange, preferred" if position == 0 else "key exchange, accepted as a fallback"
                item = _item("ssh client default", "ssh -G", name, purpose=purpose, evidence="needs validation")
                if item["tier"] != "not named":
                    items.append(item)
    if not defaults:
        gaps.append("The SSH client's effective defaults (no ssh program answered).")
    openssl = _run(["openssl", "version"]).strip()
    if openssl:
        environment["openssl"] = openssl.splitlines()[0]
    if sys.platform == "darwin" and openssl:
        items.extend(_keychain_tally(home))
    elif sys.platform == "darwin":
        gaps.append("Keychain certificates (no openssl program to read their public-key algorithm).")
    return items, gaps, environment


def _keychain_tally(home: Path) -> list[dict]:
    """Public-key algorithm of each certificate in the login keychain, as counts with no names."""
    keychain = home / "Library" / "Keychains" / "login.keychain-db"
    pem = _run(["security", "find-certificate", "-a", "-p", str(keychain)], timeout=30) if keychain.exists() else ""
    tally: dict[tuple[str, str], int] = {}
    with tempfile.TemporaryDirectory() as scratch:
        for index, body in enumerate(re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)):
            path = Path(scratch) / f"c{index}.crt"
            with open(path, "w", encoding="ascii") as handle:
                handle.write(body + "\n")
            text = _run(["openssl", "x509", "-in", str(path), "-noout", "-text"])
            size = re.search(r"Public-Key: \((\d+) bit", text)
            curve = re.search(r"ASN1 OID: (\S+)", text)
            if "rsaEncryption" in text and size:
                key = ("rsa", f"{size.group(1)} bits")
            elif curve:
                key = (curve.group(1), "")
            elif (named := re.search(r"Public Key Algorithm: (\S+)", text)):
                key = (named.group(1), "")
            else:
                continue
            tally[key] = tally.get(key, 0) + 1
    return [_item("keychain certificate", "login keychain", algorithm, parameter=parameter, count=count,
                  purpose="certificate public key; issuer and owner not determined", evidence="needs validation")
            for (algorithm, parameter), count in sorted(tally.items())]


def _dependency_names(path: Path) -> list[str]:
    text = _text(path)
    names: list[str] = []
    try:
        if path.name == "package.json":
            data = json.loads(text or "{}")
            for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                names += list((data.get(group) or {}).keys()) if isinstance(data, dict) else []
        elif path.name.startswith("requirements") and path.suffix == ".txt":
            names += [m.group(1) for m in (re.match(r"\s*([A-Za-z0-9_.\-]+)", line) for line in text.splitlines()) if m]
        elif path.name == "pyproject.toml":
            project = tomllib.loads(text).get("project", {})
            specs = list(project.get("dependencies", []))
            for extra in (project.get("optional-dependencies") or {}).values():
                specs += list(extra)
            names += [m.group(1) for m in (re.match(r"\s*([A-Za-z0-9_.\-]+)", spec) for spec in specs) if m]
        elif path.name == "Cargo.toml":
            data = tomllib.loads(text)
            for group in ("dependencies", "dev-dependencies", "build-dependencies"):
                names += list((data.get(group) or {}).keys())
        elif path.name == "go.mod":
            names += [m.group(1).rsplit("/", 1)[-1] for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-]+/[\w.\-/]+)\s+v", text, re.M)]
    except (json.JSONDecodeError, tomllib.TOMLDecodeError, AttributeError, TypeError):
        return []
    return names


def collect_project(root: Path, home: Path) -> tuple[list[dict], list[str]]:
    items, gaps = [], []
    if not root.is_dir():
        return items, [f"Project folder not found: {root.name}"]
    skipped_secret = source_files = 0
    named: dict[tuple[str, bool], list[str]] = {}
    base_depth = len(root.resolve().parts)
    for folder, folders, files in os.walk(root):
        here = Path(folder)
        depth = len(here.resolve().parts) - base_depth
        folders[:] = [name for name in folders if name not in SKIP_DIRS and depth < MAX_DEPTH
                      and not (here.name == "examples" and name == "scenarios")
                      and not (here / name / "pyvenv.cfg").is_file()]
        for name in files:
            path = here / name
            if is_secret_name(name):
                skipped_secret += 1
                continue
            if path.is_symlink():
                continue  # a link may lead anywhere; the file it points at is not part of this project
            location = _place(path, root, home)
            if name in ("package.json", "pyproject.toml", "Cargo.toml", "go.mod") or \
                    (name.startswith("requirements") and name.endswith(".txt")):
                for dependency in _dependency_names(path):
                    lowered = dependency.casefold()
                    if lowered in PAIRING:
                        verdict = {"tier": "immediate", "basis": "listed example", "components": [],
                                   "note": "A library for pairing-based cryptography is declared. Confirm that it is "
                                           "installed and called before treating this as a use."}
                    elif lowered in CURVE_LIBRARIES:
                        verdict = {"tier": "unknown", "basis": "unknown", "components": [],
                                   "note": "A general cryptography library. Read the call sites to see which curves or "
                                           "algorithms this project selects."}
                    else:
                        continue
                    items.append(_item("project dependency", location, dependency, purpose="declared dependency",
                                       ownership="project", evidence="needs validation", verdict=verdict))
            elif VPN_FILE.search(name):
                seen = set()
                for match in VPN_GROUP.finditer(_text(path)):
                    token = match.group(0).casefold() if match.group(1) is None else f"ike group {match.group(1)}"
                    if token not in seen:
                        seen.add(token)
                        items.append(_item("vpn configuration", location, token, purpose="key-exchange group",
                                           ownership="project", evidence="needs validation"))
            elif path.suffix in SOURCE_SUFFIXES and not name.endswith((".min.js", ".d.ts")):
                source_files += 1
                if source_files > MAX_SOURCE_FILES:
                    continue
                try:
                    if path.stat().st_size > MAX_SOURCE_BYTES:
                        continue
                except OSError:
                    continue
                relative = path.relative_to(root)
                in_test = bool(TEST_PARTS & {part.casefold() for part in relative.parts[:-1]}) or bool(TEST_NAME.search(name))
                for number, text in enumerate(_text(path).splitlines(), 1):
                    if len(text) > 2000:
                        continue
                    for pattern, algorithm in CODE_IDENTIFIERS:
                        if pattern.search(text):
                            named.setdefault((algorithm, in_test), []).append(f"{location}:{number}")
    for (algorithm, in_test), places in sorted(named.items()):
        verdict = dict(classify(algorithm), note=SOURCE_NOTE)
        shown = ", ".join(places[:3]) + (f" and {len(places) - 3} more" if len(places) > 3 else "")
        items.append(_item("source identifier", shown, algorithm, count=len(places), ownership="project",
                           purpose="named in a test or fixture" if in_test else "named in source",
                           evidence="needs validation", verdict=verdict))
    if skipped_secret:
        gaps.append(f"{skipped_secret} secret-like file(s) in {root.resolve().name} were left unopened.")
    if source_files > MAX_SOURCE_FILES:
        gaps.append(f"{root.resolve().name}: only the first {MAX_SOURCE_FILES} source files were searched.")
    return items, gaps


def remote_owners(repository: Path) -> list[str]:
    """Owner names from a clone's remote addresses. Nothing else in the address is kept: it may carry a token."""
    owners = []
    for line in _text(repository / ".git" / "config").splitlines():
        match = re.match(r"\s*url\s*=\s*(\S+)", line)
        if match:
            address = re.sub(r"\.git/?$", "", match.group(1).rstrip("/"))
            found = REMOTE_OWNER.search(address)
            owners.append(found.group(1).casefold() if found else "")
    return owners


def find_repositories(folder: Path) -> list[Path]:
    """Clones directly in a folder, and one level down inside folders that are not clones themselves."""
    found = []
    try:
        children = sorted(child for child in folder.iterdir() if child.is_dir() and not child.is_symlink())
    except OSError:
        return found
    for child in children:
        if (child / ".git").is_dir():
            found.append(child)
        elif child.name not in SKIP_DIRS:
            try:
                found += sorted(inner for inner in child.iterdir()
                                if inner.is_dir() and not inner.is_symlink() and (inner / ".git").is_dir())
            except OSError:
                continue
    return found


def collect_repositories(folder: Path, home: Path, owners=()) -> tuple[list[dict], list[str], dict]:
    items, gaps, counts = [], [], {}
    wanted = {owner.casefold() for owner in owners}
    others = 0
    for repository in find_repositories(folder):
        remotes = remote_owners(repository)
        if not remotes:
            kind = "no remote"
        elif not wanted:
            kind = "ownership not determined"
        elif wanted & set(remotes):
            kind = "own"
        else:
            kind = "other people's"
        counts[kind] = counts.get(kind, 0) + 1
        if kind == "other people's":
            others += 1
            continue
        found, missing = collect_project(repository, home)
        items += found
        gaps += missing
    if not counts:
        gaps.append(f"No repositories were found in {folder.name} or one level below it.")
    if others:
        noun = "repository" if others == 1 else "repositories"
        verb = "belongs" if others == 1 else "belong"
        gaps.append(f"{others} {noun} under {folder.name} {verb} to other people and "
                    f"{'was' if others == 1 else 'were'} not scanned: their cryptography is their maker's to change. "
                    "What matters here is whether you run them and with what data.")
    if counts and not wanted:
        gaps.append(f"Repositories under {folder.name}: the owner was not told (--owner), so other people's clones "
                    "were searched alongside your own and are not told apart.")
    return items, gaps, counts


def build_report(home: Path | None = None, run_commands: bool = True, projects=(), projects_under=(), owners=()) -> dict:
    home = Path(home) if home else Path.home()
    items, gaps, environment = [], [], {}
    found, missing = collect_ssh(home)
    items += found
    gaps += missing
    items += collect_git_signing(home)
    if run_commands:
        found, missing, environment = collect_from_commands(home)
        items += found
        gaps += missing
    else:
        gaps.append("Local programs were not run, so client defaults and keychain certificates were not read.")
    for project in projects:
        found, missing = collect_project(Path(project), home)
        items += found
        gaps += missing
    repositories: dict[str, int] = {}
    for folder in projects_under:
        found, missing, counts = collect_repositories(Path(folder), home, owners)
        items += found
        gaps += missing
        for kind, count in counts.items():
            repositories[kind] = repositories.get(kind, 0) + count
    if projects or projects_under:
        gaps.append("Source code: names were matched line by line in the project folders. Call sites were not read, "
                    "uses inside dependencies were not traced, and documentation was not searched.")
    order = {"immediate": 0, "transition": 1, "hybrid": 2, "unknown": 3, "not named": 4}
    items.sort(key=lambda i: (order[i["tier"]], i["ownership"] != "own", i["layer"], i["location"], i["algorithm"]))
    counts = {tier: sum(1 for i in items if i["tier"] == tier and i["ownership"] != "other party") for tier in order}
    summary = (f"{counts['immediate']} in the mitigate-immediately tier, {counts['transition']} for transition, "
               f"{counts['hybrid']} hybrid, {counts['unknown']} unknown, {counts['not named']} not named, "
               "not counting other parties' host keys. "
               "These are candidates, not findings: each needs its exposure, owner and purpose weighed, and an item "
               "that is not named is neither flagged nor cleared.")
    report = {"schema_version": 1, "named_as_of": DATA["as_of"], "source": DATA["source"], "environment": environment,
              "summary": summary, "items": items, "not_checked": gaps + list(ALWAYS_NOT_CHECKED)}
    if projects_under:
        report["repositories"] = repositories
    return report


def render_text(report: dict) -> str:
    titles = (("immediate", "Mitigate immediately"), ("transition", "Transition"), ("hybrid", "Hybrid (keep enabled)"),
              ("unknown", "Unknown (find the exact parameter)"), ("not named", "Not named (for the record)"))
    lines = [f"Algorithms named as of {report['named_as_of']} ({report['source']})", report["summary"], ""]
    if report.get("repositories"):
        lines += ["Repositories: " + ", ".join(f"{count} {kind}" for kind, count in sorted(report["repositories"].items())), ""]
    for tier, title in titles:
        rows = [i for i in report["items"] if i["tier"] == tier]
        lines.append(f"{title}: {len(rows)}")
        for row in rows:
            detail = " ".join(part for part in (row["algorithm"], row["parameter"]) if part)
            count = f" x{row['count']}" if row["count"] > 1 else ""
            owner = "" if row["ownership"] == "own" else f" [{row['ownership']}]"
            purpose = f", {row['purpose']}" if row["layer"] in ("ssh client default", "source identifier") else ""
            lines.append(f"  - {row['layer']}: {detail}{count} at {row['location']}{owner} ({row['evidence']}{purpose})")
        lines.append("")
    lines.append("Not checked")
    lines += [f"  - {gap}" for gap in report["not_checked"]]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--home", type=Path, default=None, help="home folder to inventory (default: the current user's)")
    parser.add_argument("--project", type=Path, action="append", default=[], help="project folder to include; repeatable")
    parser.add_argument("--projects-under", type=Path, action="append", default=[],
                        help="folder of repositories to include, one level deep; repeatable")
    parser.add_argument("--owner", action="append", default=[],
                        help="account or organisation whose repositories are yours; others are counted, not scanned")
    parser.add_argument("--no-commands", action="store_true", help="read files only; run no local program")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = parser.parse_args(argv)
    report = build_report(home=args.home, run_commands=not args.no_commands, projects=args.project,
                          projects_under=args.projects_under, owners=args.owner)
    sys.stdout.write(json.dumps(report, indent=2) + "\n" if args.json else render_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
