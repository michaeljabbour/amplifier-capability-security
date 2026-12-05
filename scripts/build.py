#!/usr/bin/env python3
"""Build the dependency-free Security Remediation site and its portable skill download.

Python 3.11+; standard library only. Writes only this checkout's _site/ directory.
The method text is rendered from the canonical skill files at build time.
"""
from __future__ import annotations

import argparse
import html
import json
import os
from pathlib import Path
import re
import shutil
import sys
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import publication
import capability  # noqa: E402  (the installer's own package enumeration and exporter)

SITE = ROOT / "site"
FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
ITEM = re.compile(r"^(\s*)(?:[-*+]|(\d+)[.)])(\s+)(.*)")
RULE = re.compile(r"^\s*([-*_])(?:\s*\1){2,}\s*$")
TABLE_RULE = re.compile(r"^\s*\|?\s*:?-+:?\s*(?:\|\s*:?-+:?\s*)*\|?\s*$")
QUOTE = re.compile(r"^\s{0,3}>\s?(.*)")
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
       "connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'")


def found(match: re.Match | None, what: str, line: str) -> re.Match:
    """Return a regex match, or say plainly what the builder expected and did not find."""
    if match is None:
        raise ValueError("Expected " + what + " but found: " + repr(line[:80]))
    return match


def escape(value) -> str:
    return html.escape(str(value), quote=True)


def inline(text: str, resolve=None) -> str:
    """A small escaped Markdown subset; author HTML is never interpreted.

    resolve(destination) returns the href for a local link, or None when the
    target is not part of the site. Without it, only web links stay links.
    """
    tokens: list[str] = []
    sentinel = "\x00"
    while sentinel in text:
        sentinel += "_"

    def save(value: str) -> str:
        tokens.append(value)
        return sentinel + str(len(tokens) - 1) + sentinel

    text = re.sub(r"`([^`]+)`", lambda m: save("<code>" + escape(m[1]) + "</code>"), text)

    def link(match) -> str:
        label, destination = match[2], match[3]
        parsed = urlsplit(destination)
        if match[1] or (parsed.scheme and parsed.scheme not in {"https", "http"}) or (not parsed.scheme and parsed.netloc):
            return save(escape(label))  # images, protocol-relative and unusual schemes degrade to their text
        target = destination if parsed.scheme else resolve(destination) if resolve else None
        if target is None:
            return save(inline(label) + " (<code>" + escape(destination) + "</code>)")  # not part of this site
        return save('<a href="' + escape(target) + '">' + inline(label) + "</a>")

    text = re.sub(r"(!?)\[([^\]]+)\]\(([^)\s]+)\)", link, text)
    text = escape(text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<!\*)\*([^*\s][^*]*)\*(?!\*)", r"<em>\1</em>", text)
    for index in range(len(tokens) - 1, -1, -1):
        text = text.replace(sentinel + str(index) + sentinel, tokens[index])
    return text


def github_slug(text: str) -> str:
    """The fragment Markdown hosts give a heading, so in-document links can be followed."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def plain(text: str) -> str:
    """Heading text without markup, for identifiers and outlines."""
    return html.unescape(re.sub(r"<[^>]+>", "", inline(text))).strip()


class Document:
    """Render one Markdown source and remember its headings and their anchors."""

    def __init__(self, source: str, path: str, page: str, anchor: str, shift: int, published: set[str]):
        self.path, self.page, self.anchor, self.shift = path, page, anchor, shift
        self.prefix = os.path.dirname(path) + "/"
        self.published = published  # site-relative files that exist; other local links become plain text
        self.registry: dict[str, "Document"] = {path: self}  # rendered documents by repository path
        self.front = ""
        self.body = source
        if source.startswith("---\n") and "\n---\n" in source[4:]:
            self.front, self.body = source[4:].split("\n---\n", 1)
        self.render()

    def render(self, registry: dict[str, "Document"] | None = None) -> None:
        """Render once to learn the headings, and again when other documents' anchors are known."""
        if registry is not None:
            self.registry = registry
        for _ in range(2):  # the first pass collects this document's own fragments
            self.headings: list[tuple[int, str, str]] = []  # source level, text, id
            self.used: set[str] = set()
            self.html = self.front_matter() + self.blocks(self.body.splitlines())
            self.fragments: dict[str, str] = {}
            seen: dict[str, int] = {}
            for _, text, ident in self.headings:
                slug = github_slug(text)
                count = seen.get(slug, 0)
                seen[slug] = count + 1
                self.fragments.setdefault(slug if count == 0 else slug + "-" + str(count), ident)

    def resolve(self, destination: str) -> str | None:
        parsed = urlsplit(destination)
        target = os.path.normpath(self.prefix + parsed.path) if parsed.path else self.path
        document = self.registry.get(target)
        if document is not None:  # a link into rendered text stays in the rendered pages
            page = "" if document.page == self.page else document.page
            if not parsed.fragment:
                return page + "#" + document.anchor
            ident = getattr(document, "fragments", {}).get(parsed.fragment.lower())
            return page + "#" + ident if ident else None
        if target in self.published:
            return target + ("#" + parsed.fragment if parsed.fragment else "")
        return None

    def front_matter(self) -> str:
        lines = [line for line in self.front.splitlines() if line.strip()]
        if not lines:
            return ""
        pairs = [re.fullmatch(r"([A-Za-z][\w-]*):\s+(\S.*)", line) for line in lines]
        simple = [pair for pair in pairs if pair is not None]
        if len(simple) == len(lines):
            rows = "".join("<dt>" + escape(p[1]) + "</dt><dd>" + escape(p[2]) + "</dd>" for p in simple)
            return '<dl class="front-matter">' + rows + "</dl>\n"
        return '<pre class="front-matter"><code>' + escape(self.front) + "</code></pre>\n"

    def identifier(self, text: str) -> str:
        slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "section"
        base = candidate = self.anchor + "-" + slug
        count = 1
        while candidate in self.used:
            count += 1
            candidate = base + "-" + str(count)
        self.used.add(candidate)
        return candidate

    def starts_block(self, lines: list[str], index: int) -> bool:
        line = lines[index]
        if FENCE.match(line) or HEADING.match(line) or QUOTE.match(line) or RULE.match(line):
            return True
        item = ITEM.match(line)
        if item is not None and len(item[1]) < 4:
            return True
        return "|" in line and index + 1 < len(lines) and bool(TABLE_RULE.match(lines[index + 1])) and "-" in lines[index + 1]

    def blocks(self, lines: list[str]) -> str:
        result: list[str] = []
        index = 0
        while index < len(lines):
            line = lines[index]
            if not line.strip():
                index += 1
                continue
            fence = FENCE.match(line)
            if fence:
                closing = re.compile(re.escape(fence[1][0]) + "{" + str(len(fence[1])) + r",}\s*")
                code = []
                index += 1
                while index < len(lines) and not closing.fullmatch(lines[index].strip()):
                    code.append(lines[index])
                    index += 1
                result.append("<pre><code>" + escape("\n".join(code)) + "</code></pre>")
                index += 1
                continue
            heading = HEADING.match(line)
            if heading:
                level = len(heading[1])
                text = plain(heading[2])
                ident = self.identifier(text)
                self.headings.append((level, text, ident))
                tag = "h" + str(min(6, level + self.shift))
                result.append("<" + tag + ' id="' + ident + '">' + self.inline(heading[2]) + "</" + tag + ">")
                index += 1
                continue
            if RULE.match(line):
                result.append("<hr>")
                index += 1
                continue
            if QUOTE.match(line):
                quoted = []
                while index < len(lines):
                    quote = QUOTE.match(lines[index])
                    if quote is None:
                        break
                    quoted.append(quote[1])
                    index += 1
                result.append("<blockquote>" + self.blocks(quoted) + "</blockquote>")
                continue
            if "|" in line and index + 1 < len(lines) and TABLE_RULE.match(lines[index + 1]) and "-" in lines[index + 1]:
                rows = [line]
                index += 2
                while index < len(lines) and "|" in lines[index] and lines[index].strip():
                    rows.append(lines[index])
                    index += 1
                result.append(self.table(rows))
                continue
            if ITEM.match(line):
                index, rendered = self.listing(lines, index)
                result.append(rendered)
                continue
            paragraph = [line.strip()]
            index += 1
            while index < len(lines) and lines[index].strip() and not self.starts_block(lines, index):
                paragraph.append(lines[index].strip())
                index += 1
            result.append("<p>" + self.inline(" ".join(paragraph)) + "</p>")
        return "\n".join(result)

    def inline(self, text: str) -> str:
        return inline(text, self.resolve)

    def table(self, rows: list[str]) -> str:
        def cells(row: str) -> list[str]:
            row = row.strip()
            row = row[1:] if row.startswith("|") else row
            row = row[:-1] if row.endswith("|") and not row.endswith("\\|") else row
            return [cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", row)]

        head = "".join('<th scope="col">' + self.inline(c) + "</th>" for c in cells(rows[0]))
        body = "".join("<tr>" + "".join("<td>" + self.inline(c) + "</td>" for c in cells(row)) + "</tr>" for row in rows[1:])
        return ('<div class="table-scroll" tabindex="0" role="region" aria-label="Table; scroll sideways to read every column">'
                "<table><thead><tr>" + head + "</tr></thead><tbody>" + body + "</tbody></table></div>")

    def listing(self, lines: list[str], index: int) -> tuple[int, str]:
        first = found(ITEM.match(lines[index]), "a list item", lines[index])
        base, ordered = len(first[1]), first[2] is not None
        items: list[str] = []

        def indent(value: str) -> int:
            return len(value) - len(value.lstrip())

        while index < len(lines):
            current = ITEM.match(lines[index])
            if not current or (current[2] is not None) != ordered or not base <= len(current[1]) <= base + 1:
                break
            content_at = len(lines[index]) - len(current[4])
            content = [current[4]]
            index += 1
            while index < len(lines):
                line = lines[index]
                if not line.strip():
                    ahead = index
                    while ahead < len(lines) and not lines[ahead].strip():
                        ahead += 1
                    if ahead < len(lines) and indent(lines[ahead]) >= base + 2:
                        content.extend([""] * (ahead - index))
                        index = ahead
                        continue
                    break
                if indent(line) >= base + 2:
                    content.append(line[min(indent(line), content_at):])
                elif content[-1] and not self.starts_block(lines, index):
                    content.append(line.strip())  # a lazily wrapped paragraph line
                else:
                    break
                index += 1
            inner = self.blocks(content)
            if inner.startswith("<p>"):
                inner = inner[3:].replace("</p>", "", 1)
            items.append("<li>" + inner + "</li>")
            ahead = index
            while ahead < len(lines) and not lines[ahead].strip():
                ahead += 1
            following = ITEM.match(lines[ahead]) if ahead < len(lines) else None
            if following and (following[2] is not None) == ordered and base <= len(following[1]) <= base + 1:
                index = ahead
        tag = "ol" if ordered else "ul"
        start = ' start="' + first[2] + '"' if ordered and first[2] != "1" else ""
        return index, "<" + tag + start + ">" + "".join(items) + "</" + tag + ">"

    def outline(self) -> str:
        """The source's own top sections and their subsections, linked into the guide."""
        levels = sorted({level for level, _, _ in self.headings})
        if not levels:
            return ""
        if len(levels) > 1 and sum(1 for level, _, _ in self.headings if level == levels[0]) == 1:
            levels = levels[1:]  # a single top heading is the document title
        top = levels[0]
        child = levels[1] if len(levels) > 1 else None
        items: list[str] = []
        children: list[str] = []

        def close() -> None:
            if items:
                items[-1] += ("<ul>" + "".join(children) + "</ul>" if children else "") + "</li>"
            children.clear()

        for level, text, ident in self.headings:
            entry = '<a href="guide.html#' + escape(ident) + '">' + escape(text) + "</a>"
            if level == top:
                close()
                items.append("<li>" + entry)
            elif level == child and items:
                children.append("<li>" + entry + "</li>")
        close()
        return '<ol class="outline">' + "".join(items) + "</ol>"


def fill(template: str, values: dict[str, str]) -> str:
    """Single-pass placeholder substitution; rendered source text is never rescanned."""
    def replace(match) -> str:
        if match[1] not in values:
            raise ValueError("Unresolved site placeholder: " + match[1])
        return values[match[1]]
    return re.sub(r"@@([A-Z0-9_]+)@@", replace, template)


def head(title: str, description: str, script: bool) -> str:
    return ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            '<meta http-equiv="Content-Security-Policy" content="' + CSP + '">\n'
            "<title>" + escape(title) + "</title>\n"
            '<meta name="description" content="' + escape(description) + '">\n'
            '<meta name="theme-color" content="#f6f4ee">\n'
            '<link rel="icon" type="image/svg+xml" href="assets/favicon.svg">\n'
            '<link rel="stylesheet" href="assets/family.css">\n'
            '<link rel="stylesheet" href="assets/style.css">\n'
            + ('<script src="assets/site.js" defer></script>\n' if script else "") + "</head>\n")


OPTIONAL_DOCS = (  # rendered when another part of the repository provides them; never required
    ("docs/INSTALL.md", "install.html", "install", "Installation details"),
    ("docs/VALIDATION.md", "validation.html", "validation", "What has been checked"),
)


def source_block(identifier: str, label: str, text: str) -> str:
    return ("<details><summary>View the exact " + escape(label) + " source</summary>"
            '<label class="sr-only" for="' + identifier + '">Exact ' + escape(label) + " source</label>"
            '<textarea id="' + identifier + '" readonly spellcheck="false" rows="16">' + escape(text) + "</textarea></details>")


def reader(name: str, title: str, intro: str, parts: list[dict]) -> str:
    """A reading page. Each part: id, source (repository path), label, document, text."""
    jumps = "".join('<a href="#' + part["id"] + '">' + escape(part["label"]) + "</a>" for part in parts)
    sections = "".join(
        '<section id="' + part["id"] + '" class="reference-map" data-canonical-source="' + escape(part["source"]) + '">'
        '<p class="source-note">Rendered from <a href="' + escape(part["source"]) + '"><code>'
        + escape(part["source"]) + "</code></a></p>\n" + part["document"].html + "\n</section>\n"
        for part in parts)
    sources = "".join(source_block(part["id"] + "-source", part["source"], part["text"]) for part in parts)
    return (head(name + ": " + title.lower(), title + " for " + name + ", rendered from the repository's own files.", False)
            + '<body>\n<a class="skip" href="#guide">Skip to the text</a>\n'
            '<header class="masthead"><div class="wrap"><a class="brand" href="index.html" aria-label="' + escape(name) + ' home">'
            '<span class="brand-mark" aria-hidden="true"></span><span><b>Amplifier</b><small>Skills for thoughtful work</small></span></a>'
            '<nav class="nav" aria-label="Page navigation"><a href="index.html">Overview</a><a href="guide.html">Full method</a>'
            '<a class="nav-use" href="index.html#technical">Get the skill</a></nav></div></header>\n'
            '<main class="wrap guide" id="guide">\n<h1>' + escape(title) + "</h1>\n"
            '<p class="guide-intro">' + escape(intro) + "</p>\n"
            + ('<nav class="guide-maps" aria-label="Parts of this page">' + jumps + "</nav>\n" if len(parts) > 1 else "")
            + sections
            + '<section class="exact-sources" aria-labelledby="exact-title"><h2 id="exact-title">Exact source text</h2>' + sources + "</section>\n"
            '<p class="guide-end"><a href="index.html#technical">Get the complete skill</a></p>\n</main>\n</body>\n</html>\n')


def safe_output(output: Path) -> Path:
    """Only this checkout's own _site directory, reached without a symlink."""
    expected = ROOT / "_site"
    candidate = Path(os.path.abspath(Path(output).expanduser()))
    if candidate.is_symlink():
        raise ValueError("Build output must not be a symlink")
    if candidate.resolve() != expected:
        raise ValueError("Build output must be this checkout's _site directory")
    if expected.is_symlink() or (expected.exists() and not expected.is_dir()):
        raise ValueError("Build output must be a real directory, not a symlink or file")
    return expected


def plain_files(folder: Path, pattern: str) -> list[Path]:
    """Top-level regular files only; a symlink is refused, not followed."""
    if folder.is_symlink():
        raise ValueError("Refusing a symlinked folder: " + folder.name)
    if not folder.is_dir():
        return []
    files = []
    for path in sorted(folder.glob(pattern)):
        if path.is_symlink():
            raise ValueError("Refusing a symlinked file: " + folder.name + "/" + path.name)
        if path.is_file() and not path.name.startswith("."):
            files.append(path)
    return files


def build(output: Path) -> dict:
    output = safe_output(output)
    data = capability.config()
    portable = capability.file_map(data)
    project = json.loads((ROOT / "project.json").read_text(encoding="utf-8"))
    site = json.loads((SITE / "site.json").read_text(encoding="utf-8"))
    name, skill_path, archive = data["display_name"], data["skill_path"], data["id"] + ".zip"
    if "references/workflow.md" not in portable:
        raise ValueError("The portable skill needs references/workflow.md for the guide")
    site_assets = plain_files(SITE / "assets", "*")
    docs = publication.documents(ROOT)
    pages = [entry for entry in OPTIONAL_DOCS if (ROOT / entry[0]) in docs]
    published = {skill_path + "/" + filename for filename in portable}
    published |= {path.relative_to(ROOT).as_posix() for path in docs}
    published |= {"index.html", "guide.html", "LICENSE", archive, archive + ".sha256"} | {entry[1] for entry in pages}

    registry: dict[str, Document] = {}

    def part(identifier: str, source: str, label: str, text: str, page: str) -> dict:
        document = registry[source] = Document(text, source, page, identifier, 1, published)
        return {"id": identifier, "source": source, "label": label, "document": document, "text": text}

    skill = part("skill", skill_path + "/SKILL.md", "The skill", portable["SKILL.md"].decode("utf-8"), "guide.html")
    workflow = part("workflow", skill_path + "/references/workflow.md", "The detailed workflow",
                    portable["references/workflow.md"].decode("utf-8"), "guide.html")
    extra = [(page, label, part(identifier, source, label, (ROOT / source).read_text(encoding="utf-8"), page))
             for source, page, identifier, label in pages]
    for document in list(registry.values()):
        document.render(registry)

    if output.exists():
        shutil.rmtree(output)
    assets = output / "assets"
    assets.mkdir(parents=True)
    result = capability.export(data, output / archive)
    (output / (archive + ".sha256")).write_text(result["sha256"] + "  " + archive + "\n", encoding="utf-8")

    example = site["example"]
    values = {
        "NAME": escape(name),
        "TITLE_LINES": "<br>".join(escape(word) for word in name.split()),
        "TAGLINE": "<br>".join(escape(line) for line in site["tagline"]),
        "PROMISE": escape(data["promise"]),
        "VERSION": escape(project["version"]),
        "STATUS": escape(site["status"]),
        "SKILL_OUTLINE": skill["document"].outline(),
        "WORKFLOW_OUTLINE": workflow["document"].outline(),
        "SKILL_SOURCE": escape(skill["source"]),
        "WORKFLOW_SOURCE": escape(workflow["source"]),
        "EXAMPLE_LABEL": escape(example["label"]),
        "EXAMPLE_RAW": escape(example["raw"]),
        "EXAMPLE_PLAIN": "".join("<p>" + escape(paragraph) + "</p>" for paragraph in example["plain"]),
        "EXAMPLE_TECHNICAL": "".join("<dt>" + escape(row["term"]) + "</dt><dd>" + inline(row["detail"]) + "</dd>"
                                     for row in example["technical"]),
        "FIRST_REQUEST": escape(site["first_request"]),
        "PLAIN_REQUEST": escape(site["plain_request"]),
        "INSTALL_COMMANDS": escape("\n".join(["python3 scripts/capability.py doctor"] + list(data.get("install_commands", [])))),
        "DOC_LINKS": "".join('<a href="' + entry[1] + '">' + escape(entry[3]) + "</a>" for entry in pages),
        "ZIP_NAME": escape(archive),
        "ZIP_FOLDER": escape(data["id"]),
        "ZIP_FILES": str(result["files"]),
        "ZIP_SHA256": result["sha256"],
    }
    (output / "index.html").write_text(fill((SITE / "template.html").read_text(encoding="utf-8"), values), encoding="utf-8")
    (output / "guide.html").write_text(reader(
        name, "The complete method",
        "This page is built from the skill’s own files each time the site is built, so it says what the installed "
        "skill says. Nothing here is a separate summary.", [skill, workflow]), encoding="utf-8")
    for page, label, section in extra:
        (output / page).write_text(reader(
            name, label, "Rendered from " + section["source"] + " in the repository when the site was built.",
            [section]), encoding="utf-8")
    for filename, content in portable.items():
        target = output / skill_path / filename  # the same folder the installer ships, at its canonical path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    for path in docs:
        target = output / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
    for source, target in (("theme/style.css", "family.css"), ("theme/LICENSE", "family-LICENSE.txt"),
                           ("style.css", "style.css"), ("site.js", "site.js")):
        shutil.copyfile(SITE / source, assets / target)
    for path in site_assets:
        shutil.copyfile(path, assets / path.name)
    if (ROOT / "LICENSE").is_file():
        shutil.copyfile(ROOT / "LICENSE", output / "LICENSE")
    if (ROOT / "llms.txt").is_file():  # a one-page index for AI agents, served at the site root
        shutil.copyfile(ROOT / "llms.txt", output / "llms.txt")
    (output / ".nojekyll").touch()
    return {"output": str(output), "skill_headings": len(skill["document"].headings),
            "workflow_headings": len(workflow["document"].headings), "optional_pages": len(pages),
            "portable_files": result["files"], "zip": archive, "sha256": result["sha256"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "_site")
    args = parser.parse_args()
    try:
        result = build(args.output)
    except (ValueError, OSError, KeyError, json.JSONDecodeError) as error:
        print("Build refused: " + str(error), file=sys.stderr)
        return 1
    print("Built _site: {skill_headings} skill and {workflow_headings} workflow headings rendered from source; "
          "{optional_pages} optional docs pages; {portable_files} portable files in {zip}; sha256 {sha256}".format(**result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
