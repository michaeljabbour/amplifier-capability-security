#!/usr/bin/env python3
"""Validate capability metadata and the portable skill; standard library only.

Every rule reports a plain message and the run exits non-zero. Nothing here uses
``assert``, so ``python3 -O`` checks exactly the same things.
"""
import json
from pathlib import Path
import re
import sys

import capability

ROOT = capability.ROOT
PROJECT_NAME = "amplifier-capability-security"
REQUIRED_SECTIONS = (
    "Non-negotiables",
    "Workflow",
    "Prioritize by real-world risk",
    "Communicate without jargon",
    "Supplementary Resources",
)
VERSIONED = ("bundle.md", "behaviors/security.yaml")
MAX_DESCRIPTION = 400  # the Agent Skills specification allows 1024; the Amplifier validator caps at 400 and errors above 800
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache", ".worktrees", ".scratch"}


def read(relative: str, problems: list) -> str | None:
    """Text of a repository file, or None with the reason recorded."""
    try:
        return (ROOT / relative).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        problems.append(f"Cannot read {relative}: {error}")
        return None


def frontmatter(text: str) -> dict | None:
    """Top-level keys of a leading ``---`` block; indented lines continue the previous key."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    fields, key = {}, None
    for line in lines[1:]:
        if line.strip() == "---":
            return {name: " ".join(value.split()).strip("\"'") for name, value in fields.items()}
        found = re.match(r"([A-Za-z_][\w-]*):(?:\s+(.*))?$", line)
        if found:
            key = found.group(1)
            fields[key] = found.group(2) or ""
        elif key and line[:1] in (" ", "\t"):
            fields[key] += " " + line.strip()
    return None  # never closed


def headings(text: str) -> list[str]:
    """Real ATX headings: text inside code fences and HTML comments does not count."""
    return [found.group(1) for line in capability.prose(text).splitlines()
            if (found := re.match(r" {0,3}#{1,6}[ \t]+(.*?)[ \t]*#*[ \t]*$", line))]


def declared_version(relative: str, text: str) -> str | None:
    """First ``version:`` value in a YAML file, or in the frontmatter of a Markdown file."""
    if relative.endswith(".md"):
        parts = text.split("\n---", 1)
        text = parts[0] if text.startswith("---") and len(parts) == 2 else ""
    found = re.search(r"^\s*version:\s*[\"']?([^\s\"'#]+)", text, flags=re.M)
    return found.group(1) if found else None


def changelog_version(text: str) -> str | None:
    """Version in the newest release heading; an ``Unreleased`` heading is not a release."""
    for title in headings(text):
        if title.strip("[] ").lower().startswith("unreleased"):
            continue
        found = re.match(r"\[?v?(\d+(?:\.\d+)+[0-9A-Za-z.+-]*)", title)
        if found:
            return found.group(1).rstrip(".")
    return None


def existing(label: str, relative, problems: list, folder: bool = False) -> bool:
    """Record a problem unless ``relative`` names a real path inside the repository."""
    if not isinstance(relative, str) or not relative:
        problems.append(f"{label} must be a non-empty path")
        return False
    try:
        path = capability.within(ROOT / relative, ROOT)
    except ValueError:
        problems.append(f"{label} points outside the repository: {relative}")
        return False
    if not (path.is_dir() if folder else path.is_file()):
        problems.append(f"{label} does not exist: {relative}")
        return False
    return True


def check_skill(data: dict, problems: list) -> None:
    skill_path = data["skill_path"].strip("/")
    folder = Path(skill_path).name
    if data["id"] != folder:
        problems.append(f"capability.json id '{data['id']}' differs from the skill directory name '{folder}'")
    if not existing("capability.json skill_path", skill_path, problems, folder=True):
        return
    manifest = skill_path + "/SKILL.md"
    skill = read(manifest, problems)
    if skill is None:
        return
    fields = frontmatter(skill)
    if fields is None:
        problems.append(f"{manifest} must start with a closed '---' frontmatter block")
        fields = {}
    if fields.get("name") != data["id"]:
        problems.append(f"{manifest} frontmatter name '{fields.get('name')}' differs from capability.json id '{data['id']}'")
    if not fields.get("description"):
        problems.append(f"{manifest} frontmatter needs a description")
    elif "USE WHEN" not in fields["description"]:
        problems.append(f"{manifest} frontmatter description must say 'USE WHEN'")
    elif re.search(r":\s|\s#", fields["description"]):
        problems.append(f"{manifest} frontmatter description contains ': ' or ' #'; a strict YAML reader "
                        "rejects or truncates such a value and the host then drops the skill")
    elif len(fields["description"]) > MAX_DESCRIPTION:
        problems.append(f"{manifest} frontmatter description is {len(fields['description'])} characters; "
                        f"keep it to {MAX_DESCRIPTION} so hosts with a stricter limit than the specification accept it")
    titles = headings(skill)
    for section in REQUIRED_SECTIONS:
        if not any(section in title for title in titles):
            problems.append(f"{manifest} has no Markdown heading for the required section: {section}")
    source = ROOT / skill_path
    cited = set()
    for span in re.findall(r"`([^`\n]+)`", capability.prose(skill)):
        cited.update(re.findall(r"(?<![\w./-])(?:\./)?references/[\w./-]*", span))
    for ref in capability.local_links(skill):
        if re.match(r"(?:\./)?references/", ref):
            cited.add(ref.split("#", 1)[0].split("?", 1)[0])
    for ref in sorted(cited):
        ref = ref.rstrip(".")
        try:
            found = capability.within(source / ref, source).exists()
        except ValueError:
            found = False
        if not found:
            problems.append(f"{manifest} cites a reference that does not exist in the skill: {ref}")


def check_project(data: dict, problems: list) -> None:
    text = read("project.json", problems)
    if text is None:
        return
    try:
        project = json.loads(text)
    except json.JSONDecodeError as error:
        problems.append(f"project.json is not valid JSON: {error}")
        return
    if not isinstance(project, dict):
        problems.append("project.json must hold a JSON object")
        return
    if project.get("name") != PROJECT_NAME:
        problems.append(f"project.json name must be '{PROJECT_NAME}', found '{project.get('name')}'")
    expected = data["skill_path"].strip("/") + "/SKILL.md"
    if project.get("skill") != expected:
        problems.append(f"project.json skill '{project.get('skill')}' differs from capability.json skill_path + /SKILL.md ('{expected}')")
    existing("project.json skill", project.get("skill"), problems)
    existing("project.json amplifierBundle", project.get("amplifierBundle"), problems)
    for optional_key in ("amplifierBehavior", "site"):
        if optional_key in project:
            existing(f"project.json {optional_key}", project.get(optional_key), problems)
    versioned = list(VERSIONED)
    if "recipes" in project:
        recipes = project["recipes"]
        if not isinstance(recipes, list):
            problems.append("project.json recipes must be a list of paths")
        else:
            for index, relative in enumerate(recipes):
                if existing(f"project.json recipes[{index}]", relative, problems):
                    versioned.append(relative)
    for ours, theirs in (("display_name", "displayName"), ("kind", "kind")):
        if project.get(theirs) != data[ours]:
            problems.append(f"project.json {theirs} '{project.get(theirs)}' differs from capability.json {ours} '{data[ours]}'")
    version = project.get("version")
    if not isinstance(version, str) or not version:
        problems.append("project.json needs a version")
        return
    for relative in versioned:
        text = read(relative, problems)
        if text is not None and declared_version(relative, text) != version:
            problems.append(f"{relative} version '{declared_version(relative, text)}' differs from project.json version '{version}'")
    text = read("CHANGELOG.md", problems)
    if text is not None and changelog_version(text) != version:
        problems.append(f"Newest CHANGELOG.md release heading '{changelog_version(text)}' differs from project.json version '{version}'")


def check_docs(data: dict, problems: list) -> None:
    docs = data.get("docs")
    if not isinstance(docs, list):
        problems.append("capability.json docs must be a list of paths")
        docs = []
    for index, relative in enumerate(docs):
        existing(f"capability.json docs[{index}]", relative, problems)
    for path in sorted(ROOT.rglob("*.md")):
        relative = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        text = read(relative.as_posix(), problems)
        if text is not None and "REPLACE_ME" in text:
            problems.append(f"Placeholder REPLACE_ME left in {relative.as_posix()}")


def main() -> int:
    problems = []
    result = {}
    try:
        data = capability.config()
    except (ValueError, OSError, KeyError) as error:
        data = None
        problems.append(f"capability.json: {error}")
    if data is not None:
        for check in (check_skill, check_project, check_docs):
            check(data, problems)
        try:
            result = capability.doctor(data)
        except (ValueError, OSError) as error:
            problems.append(f"Portable skill: {error}")
    if problems:
        for problem in problems:
            print("check failed: " + problem, file=sys.stderr)
        print(f"{len(problems)} problem(s); metadata and skill are not consistent", file=sys.stderr)
        return 1
    result["metadata"] = "valid"
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
