#!/usr/bin/env python3
"""Inspect, export, and install the complete portable Security Remediation method.

Python 3.11+; standard library only. No host registration, network or model calls.
Adapted from Right Shape's MIT-licensed capability release tooling.
"""
from __future__ import annotations

import argparse
import errno
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sys
import tempfile
from urllib.parse import unquote, urlsplit
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_DATE = (2026, 1, 1, 0, 0, 0)
OMIT = {".git", "__pycache__", ".DS_Store", ".pytest_cache", ".ruff_cache"}
OMIT_FOLDED = {name.casefold() for name in OMIT}
# Refused by name alone; such files are never opened.
SECRET_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".npmrc", ".pypirc", ".netrc", ".secrets", "credentials"}
SECRET_PREFIXES = (".env", "credentials.", ".credentials")
SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
REFUSED_DIRS = {".venv", "venv", "node_modules", "__pycache__"}
REFUSED_DIRS_FOLDED = {name.casefold() for name in REFUSED_DIRS}
BACKUP_MANIFEST = "SKILL.md.backup"


def config() -> dict:
    data = json.loads((ROOT / "capability.json").read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("capability.json must hold a JSON object")
    for key in ("id", "display_name", "kind", "promise", "skill_path"):
        if not isinstance(data.get(key), str) or not data[key]:
            raise ValueError("Missing capability field: " + key)
    if not re.fullmatch(r"[a-z][a-z0-9-]*", data["id"]):
        raise ValueError("Capability id is not a safe folder name")
    return data


def within(path: Path, parent: Path) -> Path:
    target = path.resolve()
    if not target.is_relative_to(parent.resolve()):
        raise ValueError("Path escapes its package: " + str(path))
    return target


def spelled_inside(container: Path, path: Path) -> bool:
    """True when path is container or lies inside it, judged by how the two paths are written."""
    return path == container or path.is_relative_to(container)


def contains(container: Path, path: Path) -> bool:
    """True when path is container or lies inside it, judged by filesystem identity, not spelling."""
    for candidate in (path, *path.parents):
        try:
            if os.path.samefile(candidate, container):
                return True
        except OSError:
            continue
    return False


def secret_like(name: str) -> bool:
    """Judge one file name; the file itself is never opened."""
    lower = name.casefold()
    return lower in SECRET_NAMES or lower.startswith(SECRET_PREFIXES) or lower.endswith(SECRET_SUFFIXES)


def prose(text: str) -> str:
    """Markdown with fenced code and HTML comments blanked, keeping line numbers."""
    lines, fence = [], None
    for line in text.splitlines():
        mark = re.match(r" {0,3}(`{3,}|~{3,})", line)
        if fence is None and mark:
            fence = mark.group(1)
        elif fence is not None:
            if mark and mark.group(1)[0] == fence[0] and len(mark.group(1)) >= len(fence) and not line.strip().strip(fence[0]):
                fence = None
        else:
            lines.append(line)
            continue
        lines.append("")
    return re.sub(r"<!--.*?(?:-->|\Z)", lambda found: re.sub(r"[^\n]", "", found.group()), "\n".join(lines), flags=re.S)


def local_links(text: str) -> list[str]:
    """Targets of Markdown links, images, reference definitions and HTML src/href outside code."""
    text = re.sub(r"`[^`\n]*`", "", prose(text))
    found = re.findall(r"""!?\[[^\]]*\]\(\s*(<[^>\n]*>|[^)\s]+)(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)""", text)
    found += re.findall(r"^ {0,3}\[(?!\^)[^\]\n]+\]:\s*(<[^>\n]*>|\S+)", text, flags=re.M)
    found += re.findall(r"""(?:src|href)\s*=\s*["']([^"']+)["']""", text, flags=re.I)
    return [ref[1:-1] if ref.startswith("<") else ref for ref in found]


def skill_root(data: dict) -> Path:
    raw = ROOT / data["skill_path"]
    if raw.is_symlink():
        raise ValueError("Portable skill root must not be a symlink")
    source = within(raw, ROOT)
    cur = ROOT
    for part in Path(data["skill_path"]).parts:
        if part in ("", ".", ".."):
            continue
        cur = cur / part
        if cur.is_symlink():
            raise ValueError("Portable skill root must not be a symlink")
    if source == ROOT:
        raise ValueError("Portable skill must live in its own folder")
    return source


def portable_files(data: dict) -> list[Path]:
    source = skill_root(data)
    files = []
    seen_folded: set[str] = set()
    for path in sorted(source.rglob("*")):
        relative = path.relative_to(source)
        if any(part.casefold() in REFUSED_DIRS_FOLDED for part in relative.parts):
            raise ValueError("Virtualenv or cache directory in portable package: " + str(relative))
        if any(secret_like(part) for part in relative.parts):
            raise ValueError("Environment or credential file in portable package: " + str(relative))
        if any(part.casefold() in OMIT_FOLDED for part in relative.parts):
            continue
        if path.is_symlink():
            raise ValueError("Portable package contains a symlink: " + str(relative))
        if not path.is_file():
            continue
        folded = relative.as_posix().casefold()
        if folded in seen_folded:
            raise ValueError("Case-colliding paths in portable package: " + relative.as_posix())
        seen_folded.add(folded)
        files.append(path)
    if [p.relative_to(source).as_posix() for p in files if p.name.casefold() == "skill.md"] != ["SKILL.md"]:
        raise ValueError("The portable package needs exactly one canonical SKILL.md at its root")
    if not any(p.name.upper().startswith("LICENSE") for p in files):
        raise ValueError("The portable package must carry its license")
    shipped = {p.resolve() for p in files}
    for path in files:
        if path.suffix.casefold() != ".md":
            continue
        relative = path.relative_to(source).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise ValueError("Portable Markdown file is not UTF-8 text: " + relative) from None
        for ref in local_links(text):
            uri = urlsplit(ref)
            if uri.scheme or uri.netloc or not uri.path:
                continue
            target = within(path.parent / unquote(uri.path), source)
            if target not in shipped:
                raise ValueError("Missing installed reference: " + str(target.relative_to(source)) + " (linked from " + relative + ")")
    return files


def package_name(data: dict) -> str:
    return data["id"]


def file_map(data: dict) -> dict[str, bytes]:
    source = skill_root(data)
    return {p.relative_to(source).as_posix(): p.read_bytes() for p in portable_files(data)}


def file_modes(data: dict) -> dict[str, int]:
    """Normalised archive mode per file: 0o755 when the source has any executable bit, else 0o644."""
    source = skill_root(data)
    return {p.relative_to(source).as_posix(): 0o755 if p.stat().st_mode & 0o111 else 0o644 for p in portable_files(data)}


def export(data: dict, destination: Path) -> dict:
    files = file_map(data)
    modes = file_modes(data)
    destination = destination.expanduser().absolute()
    if destination.exists() or destination.is_symlink():
        raise ValueError("Export destination already exists; choose a fresh archive path")
    destination = destination.resolve()
    source = skill_root(data)
    if spelled_inside(source, destination) or contains(source, destination):
        raise ValueError("Export destination must be outside the portable source")
    destination.parent.mkdir(parents=True, exist_ok=True)
    exists = "Export destination already exists; choose a fresh archive path"
    # Build in a private, exclusively created sibling; cleanup only ever removes that file.
    temp = destination.with_name("." + destination.name + "." + secrets.token_hex(8) + ".tmp")
    handle = os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666), "wb")
    try:
        with handle, zipfile.ZipFile(handle, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, content in files.items():
                info = zipfile.ZipInfo(package_name(data) + "/" + name, ARCHIVE_DATE)
                info.external_attr = (0o100000 | modes[name]) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, content)
        digest = hashlib.sha256(temp.read_bytes()).hexdigest()
        try:
            os.link(temp, destination)  # atomic, and fails rather than replace an existing file
        except FileExistsError:
            raise ValueError(exists) from None
        except OSError as error:
            if error.errno in {errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.ENOSYS}:
                raise ValueError("Export needs atomic hard-link publication; choose a filesystem that supports it") from error
            raise  # permission and I/O failures are not permission to replace a pathname
    finally:
        temp.unlink(missing_ok=True)
    return {"exported": str(destination), "files": len(files), "sha256": digest}


def installed_map(target: Path) -> dict[str, bytes] | None:
    if not target.is_dir():
        return None
    result = {}
    for path in target.rglob("*"):
        if path.is_symlink():
            return None
        if path.is_file():
            relative = path.relative_to(target)
            if any(part.casefold() in OMIT_FOLDED for part in relative.parts):
                continue
            if any(secret_like(part) for part in relative.parts):
                return None  # differs from any package; not opened
            result[relative.as_posix()] = path.read_bytes()
    return result


def rename_manifests(folder: Path, old: str, new: str, renamed: list[tuple[Path, Path]] | None = None) -> list[tuple[Path, Path]]:
    """Rename every manifest in a backup so a host cannot (or again can) load it as a skill."""
    done = renamed if renamed is not None else []
    if folder.is_symlink() or not folder.is_dir():
        return done
    for path in sorted(folder.rglob(old)):
        if path.is_file() and not path.is_symlink():
            dest = path.with_name(new)
            if dest.exists():
                raise ValueError("Backup already holds " + new + ": " + str(path.parent))
            path.rename(dest)
            done.append((path, dest))
    return done


def install(data: dict, destination: Path, replace: bool = False) -> dict:
    files = file_map(data)
    modes = file_modes(data)
    parent = destination.expanduser().resolve()
    target = parent / package_name(data)
    if target.is_symlink():
        raise ValueError("Refusing a symlink skill destination")
    source = skill_root(data)
    if (spelled_inside(source, target) or spelled_inside(target, source)
            or contains(source, target) or contains(target, source)):
        raise ValueError("Installation must not overlap the source skill")
    identical = target.is_dir() and installed_map(target) == files
    if identical:
        return {"installed": str(target), "files": len(files), "unchanged": True}
    backup = None
    if target.exists() and not replace:
        raise ValueError("Existing skill differs. Review it, or use --replace to retain a dated backup")
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="." + package_name(data) + "-install-", dir=parent) as temp:
        staging = Path(temp) / package_name(data)
        staging.mkdir()
        for name, content in files.items():
            dest = staging / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
            if modes[name] & 0o111:  # executable wherever the new file is readable
                mode = dest.stat().st_mode
                dest.chmod(mode | ((mode & 0o444) >> 2))
        if target.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            backup = target.with_name(target.name + ".backup-" + stamp)
            target.rename(backup)
        renamed: list[tuple[Path, Path]] = []
        try:
            if backup is not None:
                rename_manifests(backup, "SKILL.md", BACKUP_MANIFEST, renamed)
            staging.rename(target)
        except BaseException:
            if backup is not None and not target.exists():
                try:
                    for original, moved in reversed(renamed):
                        moved.rename(original)
                finally:
                    backup.rename(target)
            raise
    return {"installed": str(target), "files": len(files), "unchanged": False, "backup": str(backup) if backup else None}


def doctor(data: dict) -> dict:
    files = portable_files(data)
    return {"capability": data["id"], "portable_method": "valid", "portable_files": len(files),
            "runtime_tools": {name: shutil.which(name) is not None for name in ("python3", "semgrep", "osv-scanner")},
            "runtime_verified": False,
            "scope": "Packaging and tool availability only; no host load, vulnerability diagnosis, or remediation is established"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    sub.add_parser("doctor", help="Check portable method integrity and report tool availability")
    create = sub.add_parser("export", help="Create a deterministic complete skill ZIP")
    create.add_argument("--output", required=True, type=Path)
    add = sub.add_parser("install", help="Copy the complete skill to a host's discovery parent folder")
    add.add_argument("--dest", required=True, type=Path)
    add.add_argument("--replace", action="store_true", help="Move a differing existing copy to a sibling <id>.backup-<UTC time> folder before replacing it. "
                          "The backup's SKILL.md is renamed " + BACKUP_MANIFEST + " so a host does not load it as a second "
                          "skill of the same name; rename it back to restore the copy")
    args = parser.parse_args()
    try:
        data = config()
        result = doctor(data) if args.operation == "doctor" else export(data, args.output) if args.operation == "export" else install(data, args.dest, args.replace)
        print(json.dumps(result, indent=2))
        return 0
    except (ValueError, OSError, KeyError, json.JSONDecodeError, zipfile.BadZipFile) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
