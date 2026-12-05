#!/usr/bin/env python3
"""Offline structural smoke test of the Amplifier bundle, behavior and recipes.

Standard library only. Reads bundle.md, behaviors/*.yaml and recipes/*.yaml
from a checkout and checks that they hang together. It does not load anything
into an Amplifier host, fetch any source, start a session, call a model,
register a bundle, or write outside its own output stream.

If an `amplifier` command is on PATH, the script runs `amplifier --version`
only, with HOME pointed at an empty temporary folder so the command cannot
read or change the user's configuration. No other Amplifier command is run:
the commands that would validate a bundle either register it or need a
composed session.

Exit status: 0 no failures, 1 at least one failure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]

# External sources this capability accepts. Each is pinned to a full commit of
# its upstream repository, reviewed on 2026-12-04. A source that follows a
# moving branch is still listed on every run so that it cannot go unnoticed.
# Anything else fails.
ACCEPTED_SOURCES = {
    "git+https://github.com/microsoft/amplifier-foundation@f67e7093b240b3fb715b9602664ad604177ab80d#subdirectory=bundles/anchors/bundle.md":
        {"kind": "bundle", "namespace": "anchors"},
    "git+https://github.com/microsoft/amplifier-bundle-skills@5f05f98c60b5a1b3d17b7f6038014ab4df858c77#subdirectory=modules/tool-skills":
        {"kind": "module", "module": "tool-skills"},
    "git+https://github.com/microsoft/amplifier-bundle-recipes@49dbbb38c1b80eb92ecc6a635d874ff4f41be42d#subdirectory=modules/tool-recipes":
        {"kind": "module", "module": "tool-recipes"},
}
BEHAVIOR_KEYS = {"bundle", "includes", "tools", "hooks", "agents", "context"}
NAME_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
MENTION_RE = re.compile(r"(?<![\w`/])@([a-z0-9][a-z0-9-]*):([A-Za-z0-9_./-]+)")
TEMPLATE_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
CHANGE_STAGE_RE = re.compile(
    r"remediat|fix|apply|change|upgrade|patch|edit|modify|update|rotate|install|deploy|write|delete|mitigate|harden",
    re.IGNORECASE,
)


# --------------------------------------------------------------------------
# A deliberately small YAML reader
# --------------------------------------------------------------------------

class YamlError(ValueError):
    """The text uses YAML this reader does not accept, or is malformed."""


_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+|\"[^\"]*\"|'[^']*'):(?:\s+(.*))?$")
_BLOCK_RE = re.compile(r"^([|>])([+-]?)$")


def parse_yaml(text: str):
    """Parse the YAML subset these files use; refuse everything else.

    Accepted: block mappings and lists, plain and quoted scalars, block scalars
    (| and >, with - or + chomping), one-line flow lists of scalars, comments.
    Refused with YamlError: tabs for indentation, anchors, aliases, tags, flow
    mappings, multiple documents, duplicate keys and unquoted values that start
    with a reserved character. Nothing is ever executed or constructed.
    """
    return _Yaml(text).document()


class _Yaml:
    def __init__(self, text: str):
        self.lines = text.splitlines()
        self.pos = 0
        for number, line in enumerate(self.lines, 1):
            lead = line[: len(line) - len(line.lstrip())]
            if "\t" in lead:
                raise YamlError(f"line {number}: tab used for indentation")
            if line.strip() in ("---", "...") or line.startswith("%"):
                raise YamlError(f"line {number}: document markers and directives are not accepted")

    def fail(self, message: str):
        raise YamlError(f"line {self.pos + 1}: {message}")

    def skip(self) -> None:
        while self.pos < len(self.lines):
            stripped = self.lines[self.pos].strip()
            if stripped and not stripped.startswith("#"):
                return
            self.pos += 1

    def peek(self):
        self.skip()
        if self.pos >= len(self.lines):
            return None, None
        line = self.lines[self.pos]
        return len(line) - len(line.lstrip()), line.strip()

    def document(self):
        indent, _ = self.peek()
        if indent is None:
            return None
        value = self.node(indent)
        if self.peek()[0] is not None:
            self.fail("unexpected content (check the indentation)")
        return value

    def node(self, indent: int):
        _, content = self.peek()
        if content == "-" or content.startswith("- "):
            return self.sequence(indent)
        return self.mapping(indent)

    def mapping(self, indent: int) -> dict:
        result: dict = {}
        while True:
            current, content = self.peek()
            if current is None or current < indent:
                return result
            if current > indent:
                self.fail("unexpected indentation")
            if content == "-" or content.startswith("- "):
                return result
            match = _KEY_RE.match(content)
            if not match:
                self.fail("expected 'key: value'")
            key = match.group(1)
            if key[0] in "\"'":
                key = key[1:-1]
            if key in result:
                self.fail(f"duplicate key '{key}'")
            self.pos += 1
            result[key] = self.value(match.group(2), indent)

    def sequence(self, indent: int) -> list:
        result = []
        while True:
            current, content = self.peek()
            if current is None or current != indent or not (content == "-" or content.startswith("- ")):
                if current is not None and current > indent:
                    self.fail("unexpected indentation")
                return result
            rest = content[1:].strip()
            if rest and _KEY_RE.match(rest) and rest[0] not in "[{":
                # "- key: value" opens a mapping whose keys sit where 'key' starts.
                column = indent + (len(content) - len(content[1:].lstrip()))
                self.lines[self.pos] = " " * column + rest
                result.append(self.mapping(column))
            else:
                self.pos += 1
                result.append(self.value(rest or None, indent))

    def value(self, rest, parent_indent: int):
        if rest is not None:
            rest = _strip_comment(rest)
        if not rest:
            current, content = self.peek()
            if current is None:
                return None
            if current > parent_indent:
                return self.node(current)
            if current == parent_indent and (content == "-" or content.startswith("- ")):
                return self.sequence(current)
            return None
        block = _BLOCK_RE.match(rest)
        if block:
            return self.block(block.group(1), block.group(2), parent_indent)
        return self.scalar(rest)

    def block(self, style: str, chomp: str, parent_indent: int) -> str:
        raw = []
        while self.pos < len(self.lines):
            line = self.lines[self.pos]
            if line.strip() and len(line) - len(line.lstrip()) <= parent_indent:
                break
            raw.append(line)
            self.pos += 1
        while raw and not raw[-1].strip():
            raw.pop()
        filled = [line for line in raw if line.strip()]
        if not filled:
            return ""
        width = min(len(line) - len(line.lstrip()) for line in filled)
        lines = [line[width:] if line.strip() else "" for line in raw]
        if style == "|":
            text = "\n".join(lines)
        else:
            text, previous_blank = "", True
            for line in lines:
                if not line:
                    text += "\n"
                    previous_blank = True
                else:
                    text += ("" if previous_blank else " ") + line
                    previous_blank = False
        return text if chomp == "-" else text + "\n"

    def scalar(self, text: str):
        first = text[0]
        if first == '"':
            if len(text) < 2 or not text.endswith('"'):
                self.fail("unterminated double-quoted value")
            body = text[1:-1]
            return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), body)
        if first == "'":
            if len(text) < 2 or not text.endswith("'"):
                self.fail("unterminated single-quoted value")
            return text[1:-1].replace("''", "'")
        if first == "[":
            if not text.endswith("]"):
                self.fail("flow lists must fit on one line")
            inner = text[1:-1].strip()
            if not inner:
                return []
            if any(ch in inner for ch in "[]{}"):
                self.fail("nested flow collections are not accepted")
            return [self.scalar(part.strip()) for part in _split_flow(inner)]
        if first == "{":
            if text == "{}":
                return {}
            self.fail("flow mappings are not accepted")
        if first in "&*!|>%@`":
            self.fail(f"unquoted value starts with reserved character '{first}'; quote it")
        if ": " in text or text.endswith(":"):
            self.fail("unquoted value contains ': '; quote it")
        lowered = text.lower()
        if lowered in ("true", "false"):
            return lowered == "true"
        if lowered in ("null", "~"):
            return None
        if re.fullmatch(r"-?\d+", text):
            return int(text)
        if re.fullmatch(r"-?\d+\.\d+", text):
            return float(text)
        return text


def _strip_comment(text: str) -> str:
    quote = None
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or text[index - 1] in " \t"):
            return text[:index].rstrip()
    return text.strip()


def _split_flow(text: str) -> list[str]:
    parts, current, quote = [], "", None
    for char in text:
        if quote:
            current += char
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
            current += char
        elif char == ",":
            parts.append(current)
            current = ""
        else:
            current += char
    parts.append(current)
    return [part for part in parts if part.strip()]


def split_frontmatter(text: str):
    """Return (frontmatter YAML text, body) of a markdown file, or raise YamlError."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise YamlError("file does not start with a '---' frontmatter line")
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            return "\n".join(lines[1:index]), "\n".join(lines[index + 1:])
    raise YamlError("frontmatter is not closed by a '---' line")


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

class Smoke:
    def __init__(self, root: Path):
        self.root = root
        self.rows: list[tuple[str, str, str]] = []
        self.exercised: list[str] = []
        self.not_exercised: list[str] = []
        self.floating: list[str] = []

    def ok(self, check: str, detail: str = "") -> None:
        self.rows.append(("PASS", check, detail))

    def fail(self, check: str, detail: str) -> None:
        self.rows.append(("FAIL", check, detail))

    def note(self, check: str, detail: str) -> None:
        self.rows.append(("NOTE", check, detail))

    def expect(self, condition, check: str, detail: str = "") -> bool:
        if condition:
            self.ok(check)
        else:
            self.fail(check, detail)
        return bool(condition)

    @property
    def failures(self) -> list[tuple[str, str, str]]:
        return [row for row in self.rows if row[0] == "FAIL"]

    # -- helpers ----------------------------------------------------------

    def inside(self, relative: str) -> Path | None:
        """Resolve a relative path inside the checkout; None if it escapes."""
        if not relative or relative.startswith("/") or ".." in Path(relative).parts:
            return None
        return self.root / relative

    def source(self, uri, where: str, kind: str):
        entry = ACCEPTED_SOURCES.get(uri) if isinstance(uri, str) else None
        if entry is None or entry["kind"] != kind:
            self.fail(f"{where}: external source is on the accepted list",
                      f"{uri!r} is not one of the {kind} sources this capability accepts")
            return None
        self.ok(f"{where}: external source is on the accepted list")
        if not re.search(r"@[0-9a-f]{40}#", uri) and uri not in self.floating:
            self.floating.append(uri)
        return entry

    def skill_dirs(self) -> dict[str, Path]:
        found = {}
        skills = self.root / "skills"
        if skills.is_dir():
            for path in sorted(skills.glob("*/SKILL.md")):
                found[path.parent.name] = path
        return found

    # -- bundle.md --------------------------------------------------------

    def bundle(self) -> str | None:
        path = self.root / "bundle.md"
        if not self.expect(path.is_file(), "bundle.md exists", "missing"):
            return None
        try:
            front, body = split_frontmatter(path.read_text(encoding="utf-8"))
            data = parse_yaml(front) or {}
        except YamlError as error:
            self.fail("bundle.md frontmatter parses", str(error))
            return None
        self.ok("bundle.md frontmatter parses")
        meta = data.get("bundle") if isinstance(data, dict) else None
        if not self.expect(isinstance(meta, dict), "bundle.md has a 'bundle:' map", "missing or not a map"):
            return None
        name = meta.get("name")
        if not self.expect(isinstance(name, str) and NAME_RE.fullmatch(name or ""),
                           "bundle.name is a lowercase hyphenated name", f"got {name!r}"):
            return None
        self.expect(name != "security", "bundle.name is not the collision-prone 'security'", "rename the namespace")
        for field in ("version", "description"):
            self.expect(isinstance(meta.get(field), str) and meta[field].strip(), f"bundle.{field} is set", "missing")
        self.expect("skills" not in data, "bundle.md has no top-level 'skills:' key (hosts ignore it)", "remove it")

        namespaces = {name}
        includes = data.get("includes") or []
        if not self.expect(isinstance(includes, list), "bundle.md includes is a list", "not a list"):
            includes = []
        for index, item in enumerate(includes):
            where = f"bundle.md includes[{index}]"
            target = item.get("bundle") if isinstance(item, dict) else None
            if not self.expect(isinstance(target, str), f"{where} is '- bundle: <target>'", f"got {item!r}"):
                continue
            if target.startswith("git+"):
                entry = self.source(target, where, "bundle")
                if entry:
                    namespaces.add(entry["namespace"])
                continue
            namespace, _, relative = target.partition(":")
            if not self.expect(namespace == name and relative, f"{where} uses this bundle's namespace",
                               f"{target!r}: local includes must be '{name}:<path>'"):
                continue
            self.expect(not relative.endswith((".yaml", ".yml", ".md")), f"{where} omits the file extension",
                        f"{target!r}")
            base = self.inside(relative)
            exists = base is not None and any(candidate.is_file() for candidate in (
                base.with_name(base.name + ".yaml"), base.with_name(base.name + ".md"), base / "bundle.md"))
            self.expect(exists, f"{where} resolves to a file in this checkout", f"{target!r} not found")

        mentions = MENTION_RE.findall(body)
        self.expect(bool(body.strip()), "bundle.md has a body (the root instruction)", "empty body")
        for namespace, relative in mentions:
            label = f"bundle.md body mention @{namespace}:{relative}"
            if not self.expect(namespace in namespaces, f"{label} has a matching include",
                               f"no include registers namespace '{namespace}' (known: {sorted(namespaces)})"):
                continue
            if namespace == name:
                target = self.inside(relative)
                self.expect(target is not None and target.exists(), f"{label} exists in this checkout", "not found")
        return name

    # -- behaviors --------------------------------------------------------

    def behaviors(self, name: str) -> None:
        folder = self.root / "behaviors"
        files = sorted(folder.glob("*.yaml")) if folder.is_dir() else []
        if not self.expect(bool(files), "behaviors/ holds at least one behavior", "none found"):
            return
        for path in files:
            where = f"behaviors/{path.name}"
            try:
                data = parse_yaml(path.read_text(encoding="utf-8"))
            except YamlError as error:
                self.fail(f"{where} parses", str(error))
                continue
            if not self.expect(isinstance(data, dict), f"{where} parses", "not a map"):
                continue
            extra = sorted(set(data) - BEHAVIOR_KEYS)
            self.expect(not extra, f"{where} uses only behavior-level keys",
                        f"{extra}: a behavior must not set session, providers or a root instruction")
            meta = data.get("bundle") or {}
            self.expect(isinstance(meta, dict) and all(isinstance(meta.get(f), str) and meta[f].strip()
                                                       for f in ("name", "version", "description")),
                        f"{where} has bundle name, version and description", "missing field")
            for index, item in enumerate(data.get("includes") or []):
                target = item.get("bundle") if isinstance(item, dict) else None
                if isinstance(target, str) and target.startswith("git+"):
                    self.source(target, f"{where} includes[{index}]", "bundle")
                else:
                    self.fail(f"{where} includes[{index}] is an accepted external bundle", f"got {item!r}")
            modules = {}
            for group in ("tools", "hooks"):
                for index, item in enumerate(data.get(group) or []):
                    label = f"{where} {group}[{index}]"
                    if not self.expect(isinstance(item, dict) and isinstance(item.get("module"), str),
                                       f"{label} names a module", f"got {item!r}"):
                        continue
                    entry = self.source(item.get("source"), label, "module")
                    if entry:
                        self.expect(entry["module"] == item["module"], f"{label} source matches module '{item['module']}'",
                                    f"source provides '{entry['module']}'")
                    modules[item["module"]] = item.get("config") or {}
            if self.expect("tool-skills" in modules, f"{where} mounts tool-skills", "missing"):
                sources = modules["tool-skills"].get("skills") or []
                wanted = f"@{name}:skills"
                self.expect(wanted in sources, f"{where} tool-skills reads {wanted}", f"configured: {sources!r}")
                for value in sources:
                    match = MENTION_RE.fullmatch(value) if isinstance(value, str) else None
                    if match:
                        self.expect(match.group(1) == name, f"{where} skills source {value} uses this bundle's namespace",
                                    f"namespace '{match.group(1)}' is not '{name}'")
                self.expect(bool(self.skill_dirs()), "skills/ holds at least one <name>/SKILL.md", "none found")
            self.expect("tool-recipes" in modules, f"{where} mounts tool-recipes (recipe support)", "missing")

    # -- skills (read-only, only what the packaging depends on) ------------

    def skills(self) -> None:
        for directory, path in self.skill_dirs().items():
            try:
                front, _ = split_frontmatter(path.read_text(encoding="utf-8"))
            except YamlError as error:
                self.fail(f"skills/{directory}/SKILL.md has frontmatter", str(error))
                continue
            match = re.search(r"^name:\s*[\"']?([^\"'\n#]+?)[\"']?\s*$", front, re.MULTILINE)
            self.expect(match is not None and match.group(1) == directory,
                        f"skills/{directory}/SKILL.md name matches its folder",
                        f"frontmatter name is {match.group(1)!r}" if match else "no name field")

    # -- recipes ----------------------------------------------------------

    def effect_contracts(self) -> dict:
        """Reviewed declarations and prompt fingerprints, not runtime permissions."""
        path = self.root / "recipes/effects.json"
        try:
            if path.is_symlink():
                raise ValueError("symlink is not accepted")
            data = json.loads(path.read_text(encoding="utf-8"))
            if (not isinstance(data, dict) or set(data) != {"schema_version", "recipes"} or
                    type(data["schema_version"]) is not int or data["schema_version"] != 1 or
                    not isinstance(data["recipes"], dict)):
                raise ValueError("expected schema_version 1 and a recipes map")
            for recipe, steps in data["recipes"].items():
                if not isinstance(steps, dict) or not steps:
                    raise ValueError(recipe + ": expected a non-empty steps map")
                for step, contract in steps.items():
                    if (not isinstance(contract, dict) or set(contract) != {"effect", "prompt_sha256"} or
                            contract["effect"] not in ("read-only", "write", "execute-target") or
                            not isinstance(contract["prompt_sha256"], str) or
                            not re.fullmatch(r"[0-9a-f]{64}", contract["prompt_sha256"])):
                        raise ValueError(recipe + "/" + step + ": invalid effect or prompt fingerprint")
            return data["recipes"]
        except (OSError, ValueError) as error:
            self.fail("recipe effect contract is readable and valid", str(error))
            return {}

    def recipes(self, name: str) -> None:
        folder = self.root / "recipes"
        files = sorted(folder.glob("*.yaml")) if folder.is_dir() else []
        if not self.expect(bool(files), "recipes/ holds at least one recipe", "none found"):
            return
        skills = self.skill_dirs()
        contracts = self.effect_contracts()
        self.expect(set(contracts) == {path.stem for path in files},
                    "recipe effect contract covers exactly the recipe files", "missing or stale recipe declarations")
        for path in files:
            where = f"recipes/{path.name}"
            try:
                data = parse_yaml(path.read_text(encoding="utf-8"))
            except YamlError as error:
                self.fail(f"{where} parses", str(error))
                continue
            if not self.expect(isinstance(data, dict), f"{where} parses", "not a map"):
                continue
            self.expect(data.get("name") == path.stem, f"{where} name matches its file name", f"got {data.get('name')!r}")
            for field in ("description", "version"):
                self.expect(isinstance(data.get(field), str) and data[field].strip(), f"{where} has a {field}", "missing")
            stages = data.get("stages")
            if not self.expect(isinstance(stages, list) and stages, f"{where} has stages", "missing or empty"):
                continue
            contract = contracts.get(path.stem, {})
            known = set((data.get("context") or {}).keys())
            ids: set[str] = set()
            approved = False
            problems: list[str] = []
            steps_total = 0
            def gate(stage_name: str, approval: dict, known: set, problems: list) -> bool:
                # Mirrors the recipes engine: the prompt is rendered when the gate
                # fires, and default 'approve' continues on timeout with no person.
                text = approval.get("prompt")
                if not isinstance(text, str) or not text.strip():
                    problems.append(f"stage '{stage_name}': approval has no prompt")
                else:
                    for variable in TEMPLATE_RE.findall(text):
                        if variable not in known:
                            problems.append(f"stage '{stage_name}': approval uses undefined {{{{{variable}}}}}")
                if approval.get("default", "deny") != "deny":
                    problems.append(f"stage '{stage_name}': approval default {approval.get('default')!r} "
                                    "lets the run continue without a person; it does not count as a checkpoint")
                    return False
                return True

            for stage in stages:
                stage_name = stage.get("name") if isinstance(stage, dict) else None
                if not isinstance(stage_name, str) or not isinstance(stage.get("steps"), list) or not stage["steps"]:
                    problems.append(f"stage {stage_name!r} needs a name and a non-empty steps list")
                    continue
                approval = stage.get("approval")
                gated = isinstance(approval, dict) and approval.get("required") is True
                when = approval.get("when", "after_stage") if gated else None
                if gated and when not in ("after_stage", "before_stage"):
                    problems.append(f"stage '{stage_name}': approval when {when!r} is not a position the engine knows")
                    gated = False
                if gated and when == "before_stage":
                    approved = gate(stage_name, approval, known, problems) or approved
                if CHANGE_STAGE_RE.search(stage_name) and not approved:
                    problems.append(f"stage '{stage_name}' can change the target but no earlier stage requires approval")
                for step in stage["steps"]:
                    steps_total += 1
                    step_id = step.get("id") if isinstance(step, dict) else None
                    label = f"step {step_id!r} in stage '{stage_name}'"
                    if not isinstance(step_id, str) or step_id in ids:
                        problems.append(f"{label}: id missing or repeated")
                        continue
                    ids.add(step_id)
                    declared = contract.get(step_id)
                    if declared is None:
                        problems.append(f"{label}: missing effect contract")
                    elif declared["effect"] != "read-only" and not approved:
                        problems.append(f"{label}: declared {declared['effect']} effect requires approval")
                    if CHANGE_STAGE_RE.search(step_id) and not approved:
                        problems.append(f"{label} can change the target but no earlier stage requires approval")
                    prompt = step.get("prompt")
                    if not isinstance(step.get("agent"), str) or not isinstance(prompt, str) or not prompt.strip():
                        problems.append(f"{label}: needs an agent and a prompt")
                        continue
                    if declared is not None and hashlib.sha256(prompt.encode("utf-8")).hexdigest() != declared["prompt_sha256"]:
                        problems.append(f"{label}: prompt changed; review its effect contract and fingerprint")
                    for variable in TEMPLATE_RE.findall(prompt):
                        if variable not in known:
                            problems.append(f"{label}: uses {{{{{variable}}}}} before it is defined")
                    referenced = False
                    for namespace, relative in MENTION_RE.findall(prompt):
                        target = self.inside(relative)
                        if namespace != name:
                            problems.append(f"{label}: @{namespace}:{relative} is outside this bundle's namespace")
                        elif target is None or not target.is_file():
                            problems.append(f"{label}: @{namespace}:{relative} does not exist")
                        elif relative.startswith("skills/") and relative.endswith("/SKILL.md"):
                            referenced = Path(relative).parent.name in skills
                    # Host-neutral form: the skill's name and its path in this checkout,
                    # with no namespace mention that only one host can resolve.
                    for directory in skills:
                        if f"skill named {directory}" in " ".join(prompt.split()) and f"skills/{directory}/SKILL.md" in prompt:
                            referenced = True
                    if not referenced:
                        problems.append(f"{label}: does not point at an existing skill in skills/")
                    if isinstance(step.get("output"), str):
                        known.add(step["output"])
                if gated and when == "after_stage":
                    approved = gate(stage_name, approval, known, problems) or approved
            if set(contract) != ids:
                problems.append("effect contract must cover exactly the declared step ids")
            self.expect(not problems, f"{where}: {steps_total} steps have reviewed effect contracts, matching prompts, "
                        "valid inputs and structural approval gates", "; ".join(problems))

    # -- amplifier command -------------------------------------------------

    def cli(self, run: bool) -> None:
        if not run:
            self.not_exercised.append("The `amplifier` command (skipped by --no-cli).")
            return
        command = shutil.which("amplifier")
        if not command:
            self.note("amplifier command", "not installed; nothing run")
            self.not_exercised.append("The `amplifier` command (not installed).")
            return
        try:
            with tempfile.TemporaryDirectory(prefix="smoke-home-") as home:
                env = {"PATH": os.environ.get("PATH", ""), "HOME": home, "NO_COLOR": "1"}
                result = subprocess.run([command, "--version"], capture_output=True, text=True, timeout=30,
                                        env=env, cwd=home, check=False)
            text = (result.stdout or result.stderr).strip().splitlines()
            self.note("amplifier --version", text[0] if text else f"no output (exit {result.returncode})")
            self.exercised.append("`amplifier --version`, with HOME set to an empty temporary folder.")
        except (OSError, subprocess.SubprocessError) as error:
            self.note("amplifier --version", f"could not run: {type(error).__name__}")
        self.not_exercised.append("Any other `amplifier` command. No read-only command that validates a bundle file "
                                  "without registering it was identified, so none was run.")

    # -- run ---------------------------------------------------------------

    def run(self, cli: bool) -> None:
        name = self.bundle()
        if name:
            self.behaviors(name)
            self.recipes(name)
        self.skills()
        self.exercised.insert(0, "Offline reading of bundle.md, behaviors/*.yaml, recipes/*.yaml and the skill "
                              "frontmatter names, with this script's own small YAML reader.")
        self.cli(cli)
        self.not_exercised += [
            "Loading the bundle or behavior in a real Amplifier host; namespace and @mention resolution at runtime.",
            "Fetching the external sources; whether the pinned commits still exist upstream.",
            "Skill discovery and loading by tool-skills; recipe validation or execution by tool-recipes.",
            "Any model, provider or session. Whether an assistant follows the skill is a separate question.",
            "Host permission enforcement and approval identity. Effect declarations and prompt hashes cannot prevent tool calls.",
        ]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Offline structural smoke test of bundle.md, the behavior and the recipes.")
    parser.add_argument("--root", type=Path, default=ROOT, help="checkout to inspect (default: this repository)")
    parser.add_argument("--no-cli", action="store_true", help="do not run `amplifier --version`")
    parser.add_argument("--json", action="store_true", help="print a JSON record instead of text")
    args = parser.parse_args(argv)

    smoke = Smoke(args.root.resolve())
    smoke.run(cli=not args.no_cli)
    failed = len(smoke.failures)
    if args.json:
        print(json.dumps({"status": "failed" if failed else "passed",
                          "checks": [{"result": r, "check": c, "detail": d} for r, c, d in smoke.rows],
                          "accepted_floating_sources": smoke.floating,
                          "exercised": smoke.exercised, "not_exercised": smoke.not_exercised}, indent=2))
        return 1 if failed else 0

    for result, check, detail in smoke.rows:
        print(f"{result}  {check}" + (f" -- {detail}" if detail else ""))
    print("\nAccepted external sources that follow a moving branch (not pinned to a commit):")
    for uri in smoke.floating or ["(none in use)"]:
        print("  " + uri)
    print("\nExercised:")
    for line in smoke.exercised:
        print("  - " + line)
    print("\nNot exercised:")
    for line in smoke.not_exercised:
        print("  - " + line)
    passed = sum(1 for row in smoke.rows if row[0] == "PASS")
    print(f"\n{passed} checks passed, {failed} failed. "
          + ("Structure is consistent; this is not evidence that a host loads it." if not failed else "Fix the failures above."))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
