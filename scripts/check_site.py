#!/usr/bin/env python3
"""Check the built Security Remediation site; standard library only, read-only.

Validates local links and fragments, that every heading of each canonical source
appears in its rendered page, the portable ZIP against the installer's exporter,
the absence of third-party requests, image alternatives and the example's label.
Run scripts/build.py first. Exits non-zero and lists every problem found.
"""
from __future__ import annotations

import argparse
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys
import tempfile
from urllib.parse import unquote, urlsplit
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import publication
import capability  # noqa: E402

OPTIONAL_PAGES = {"docs/INSTALL.md": "install.html", "docs/VALIDATION.md": "validation.html"}
HEADINGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
LOADING = {"src", "srcset", "poster", "data", "background", "action", "formaction", "ping", "manifest"}
REQUIRED_LIMITS = ("not a scanner", "does not install tools", "does not upload", "cannot prove")
FORBIDDEN_JS = r"\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|localStorage|sessionStorage|indexedDB|importScripts)\b|document\.cookie|\bimport\s*\("


def squash(text: str) -> str:
    return " ".join(text.split())


def is_remote(reference: str) -> bool:
    parsed = urlsplit(reference.strip())
    return bool(parsed.scheme in {"http", "https", "ws", "wss", "ftp"} or parsed.netloc or reference.strip().startswith("//"))


class Page(HTMLParser):
    """Collect what the checks need from one built page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.lang = None
        self.ids: list[str] = []
        self.anchors: list[str] = []            # <a href>
        self.loads: list[tuple[str, str]] = []  # (tag, reference) the browser fetches by itself
        self.problems: list[str] = []
        self.h1 = 0
        self.csp = False
        self.sections: dict[str, list[str]] = {}  # canonical source -> rendered heading texts
        self.textareas: dict[str, str] = {}
        self.labels: list[str] = []               # text of .example-label elements
        self.text: list[str] = []
        self.stack: list[tuple[str, str | None]] = []  # (tag, capture kind)
        self.section: str | None = None
        self.section_depth = 0
        self.capture: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        values = {name: value or "" for name, value in attrs}
        if tag == "html":
            self.lang = values.get("lang")
        if values.get("id"):
            self.ids.append(values["id"])
        for name, value in attrs:
            if name.startswith("on"):
                self.problems.append("inline event handler " + name + " on <" + tag + ">")
            if name == "style":
                self.problems.append("inline style attribute on <" + tag + ">")
            if name in LOADING and value:
                references = [part.split()[0] for part in value.split(",") if part.split()] if name == "srcset" else [value]
                self.loads.extend((tag, reference) for reference in references)
        if tag == "a" and values.get("href") is not None:
            self.anchors.append(values["href"])
        if tag == "link" and values.get("href"):
            self.loads.append((tag, values["href"]))
        if tag in {"image", "use"}:
            for name in ("href", "xlink:href"):
                if values.get(name):
                    self.loads.append((tag, values[name]))
        if tag == "meta":
            if (values.get("http-equiv") or "").lower() == "content-security-policy":
                self.csp = "default-src 'self'" in (values.get("content") or "")
            if (values.get("http-equiv") or "").lower() == "refresh":
                self.problems.append("meta refresh")
            if values.get("property") == "og:image" and values.get("content"):
                self.loads.append((tag, values["content"]))
        if tag == "script" and not values.get("src"):
            self.problems.append("inline <script>")
        if tag in {"iframe", "object", "embed", "video", "audio", "base", "form"}:
            self.problems.append("unexpected <" + tag + "> element")
        if tag == "img" and not (values.get("alt") or "").strip() and values.get("role") != "presentation" and values.get("aria-hidden") != "true":
            self.problems.append("image without a text alternative: " + str(values.get("src")))
        if tag == "svg" and values.get("role") == "img" and not (values.get("aria-label") or values.get("aria-labelledby")):
            self.problems.append("inline SVG image without a label")
        if tag == "h1":
            self.h1 += 1
        if tag in VOID:
            return
        kind = None
        if tag == "section" and values.get("data-canonical-source") and self.section is None:
            self.section = values["data-canonical-source"]
            self.sections[self.section] = []
            self.section_depth = len(self.stack)
        if tag in HEADINGS and self.section is not None:
            kind, self.capture = "heading", []
        elif tag == "textarea" and values.get("id"):
            kind, self.capture = "textarea:" + values["id"], []
        elif "example-label" in (values.get("class") or "").split():
            kind, self.capture = "label", []
        self.stack.append((tag, kind))

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        while self.stack:
            open_tag, kind = self.stack.pop()
            if kind and self.capture is not None:
                text = "".join(self.capture)
                if kind == "heading" and self.section is not None:
                    self.sections[self.section].append(squash(text))
                elif kind == "label":
                    self.labels.append(squash(text))
                elif kind.startswith("textarea:"):
                    self.textareas[kind.split(":", 1)[1]] = text
                self.capture = None
            if self.section is not None and len(self.stack) <= self.section_depth:
                self.section = None
            if open_tag == tag:
                break

    def handle_data(self, data):
        self.text.append(data)
        if self.capture is not None:
            self.capture.append(data)


def source_headings(text: str) -> list[str]:
    """Headings of a Markdown source, read independently of the builder."""
    if text.startswith("---\n") and "\n---\n" in text[4:]:
        text = text[4:].split("\n---\n", 1)[1]  # front matter is metadata, not headings
    lines = text.splitlines()
    headings, fence = [], None
    for line in lines:
        marker = re.match(r"^\s*(`{3,}|~{3,})", line)
        if marker:
            if fence is None:
                fence = marker[1]
            elif marker[1][0] == fence[0] and len(marker[1]) >= len(fence) and not line.strip().strip(fence[0]):
                fence = None
            continue
        if fence is not None:
            continue
        heading = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        if heading:
            text = re.sub(r"!?\[([^\]]+)\]\([^)\s]+\)", r"\1", heading[1])
            text = re.sub(r"`([^`]+)`", r"\1", text)
            text = re.sub(r"\*\*([^*]+)\*\*", r"\1", text)
            text = re.sub(r"(?<!\*)\*([^*\s][^*]*)\*(?!\*)", r"\1", text)
            headings.append(squash(text))
    return headings


def contrast(first: str, second: str) -> float:
    def luminance(colour: str) -> float:
        channels = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]
    high, low = sorted((luminance(first), luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def check(output: Path) -> list[str]:
    errors: list[str] = []
    fail = errors.append
    output = output.resolve()
    if not (output / "index.html").is_file() or not (output / "guide.html").is_file():
        return ["No built site at " + output.name + "/: run python3 scripts/build.py first"]
    data = capability.config()
    portable = capability.file_map(data)
    site = json.loads((ROOT / "site/site.json").read_text(encoding="utf-8"))
    archive_name = data["id"] + ".zip"

    # Pages: structure, links, fragments, and nothing fetched from elsewhere.
    pages: dict[Path, Page] = {}
    raw: dict[Path, str] = {}
    for path in sorted(output.glob("*.html")):
        raw[path] = path.read_text(encoding="utf-8")
        pages[path] = Page()
        pages[path].feed(raw[path])
        pages[path].close()
    for path, page in pages.items():
        name = path.name
        if page.lang != "en":
            fail(name + ": missing lang=\"en\"")
        if page.h1 != 1:
            fail(name + ": expected exactly one h1, found " + str(page.h1))
        if not page.csp:
            fail(name + ": missing a default-src 'self' Content-Security-Policy")
        duplicates = sorted({i for i in page.ids if page.ids.count(i) > 1})
        if duplicates:
            fail(name + ": duplicate ids " + ", ".join(duplicates))
        for problem in page.problems:
            fail(name + ": " + problem)
        outside_textareas = re.sub(r"<textarea\b[^>]*>.*?</textarea>", "", raw[path], flags=re.S | re.I)
        if re.search(r"@@[A-Z0-9_]+@@", outside_textareas):
            fail(name + ": unresolved template placeholder")
        for tag, reference in page.loads:
            if is_remote(reference):
                fail(name + ": remote request from <" + tag + ">: " + reference)
        for reference in [r for _, r in page.loads] + page.anchors:
            parsed = urlsplit(reference)
            if is_remote(reference):
                if parsed.scheme != "https":
                    fail(name + ": external link is not https: " + reference)
                continue
            if parsed.scheme:
                fail(name + ": unexpected link scheme: " + reference)
                continue
            if parsed.path.startswith("/"):
                fail(name + ": root-relative link breaks hosting under a subpath: " + reference)
                continue
            target = (path.parent / unquote(parsed.path)).resolve() if parsed.path else path
            if not target.is_relative_to(output):
                fail(name + ": link leaves the site: " + reference)
            elif not target.is_file():
                fail(name + ": link target does not exist: " + reference)
            elif parsed.fragment and target in pages and unquote(parsed.fragment) not in pages[target].ids:
                fail(name + ": link fragment does not exist: " + reference)

    # Canonical sources: every heading present, in order, and the exact text included.
    expected_sources = {data["skill_path"] + "/SKILL.md": "guide.html", data["skill_path"] + "/references/workflow.md": "guide.html"}
    for source, page_name in OPTIONAL_PAGES.items():
        if (ROOT / source).is_file():
            expected_sources[source] = page_name
            if page_name not in pages[output / "index.html"].anchors:
                fail("index.html: " + source + " exists but the landing page does not link to " + page_name)
        elif (output / page_name).exists():
            fail(page_name + ": built from " + source + ", which no longer exists; rebuild the site")
    for source, page_name in expected_sources.items():
        page = pages.get(output / page_name)
        if page is None:
            fail(page_name + ": missing page for " + source + "; rebuild the site")
            continue
        if source not in page.sections:
            fail(page_name + ": no rendered section for " + source)
            continue
        text = (ROOT / source).read_text(encoding="utf-8")
        wanted, rendered = source_headings(text), page.sections[source]
        if not wanted:
            fail(source + ": no headings found in the canonical source")
        for heading in wanted:
            if heading not in rendered:
                fail(page_name + ": canonical heading missing from " + source + ": " + repr(heading))
        if all(h in rendered for h in wanted) and [h for h in rendered if h in wanted] != wanted:
            fail(page_name + ": headings of " + source + " are out of order or repeated")
        for heading in rendered:
            if heading not in wanted:
                fail(page_name + ": heading not in " + source + ": " + repr(heading))
        if text not in page.textareas.values() and text.replace("\r\n", "\n") not in page.textareas.values():
            fail(page_name + ": exact source text of " + source + " is missing or stale; rebuild the site")
        published = output / source
        if not published.is_file() or published.read_bytes() != (ROOT / source).read_bytes():
            fail(source + ": published copy differs from the source; rebuild the site")
    for name, content in portable.items():
        published = output / data["skill_path"] / name
        if not published.is_file() or published.read_bytes() != content:
            fail(data["skill_path"] + "/" + name + ": published copy differs from the portable skill")

    # Raw Markdown is also a public navigation surface, including for agents.
    document_paths = publication.documents(ROOT)
    allowed_markdown = {path.relative_to(ROOT).as_posix() for path in document_paths}
    allowed_markdown |= {data["skill_path"] + "/" + name for name in portable if name.endswith(".md")}
    actual_markdown = {path.relative_to(output).as_posix() for path in output.rglob("*.md")}
    for name in sorted(actual_markdown - allowed_markdown):
        fail(name + ": not in the publication manifest or portable skill")
    for source in document_paths:
        target = output / source.relative_to(ROOT)
        if not target.is_file() or target.read_bytes() != source.read_bytes():
            fail(source.relative_to(ROOT).as_posix() + ": publication copy missing or stale")
    for name in sorted(actual_markdown):
        path = output / name
        for reference in capability.local_links(path.read_text(encoding="utf-8")):
            parsed = urlsplit(reference)
            if parsed.scheme or parsed.netloc or not parsed.path:
                continue
            target = (path.parent / unquote(parsed.path)).resolve()
            if not target.is_relative_to(output) or not target.is_file():
                fail(name + ": Markdown link target does not exist inside site: " + reference)

    # The download is exactly what the installer's exporter produces.
    archive = output / archive_name
    index_text = squash("".join(pages[output / "index.html"].text))
    if not archive.is_file():
        fail(archive_name + ": missing download")
    else:
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        try:
            with zipfile.ZipFile(archive) as bundle:
                if bundle.namelist() != [data["id"] + "/" + name for name in portable]:
                    fail(archive_name + ": members differ from the installer's package list")
                elif bundle.testzip() is not None:
                    fail(archive_name + ": corrupt member")
                else:
                    for name, content in portable.items():
                        if bundle.read(data["id"] + "/" + name) != content:
                            fail(archive_name + ": member differs from source: " + name)
        except zipfile.BadZipFile:
            fail(archive_name + ": not a valid ZIP")
        with tempfile.TemporaryDirectory(prefix="security-remediation-site-check-") as temp:
            fresh = capability.export(data, Path(temp) / archive_name)
            if fresh["sha256"] != digest:
                fail(archive_name + ": SHA-256 " + digest + " differs from a fresh export " + fresh["sha256"])
        checksum = output / (archive_name + ".sha256")
        if not checksum.is_file() or checksum.read_text(encoding="utf-8") != digest + "  " + archive_name + "\n":
            fail(archive_name + ".sha256: does not match the download")
        if digest not in index_text:
            fail("index.html: the download's SHA-256 is not shown")
        if archive_name not in pages[output / "index.html"].anchors:
            fail("index.html: no link to " + archive_name)

    # Local assets only; the family theme is the unchanged snapshot.
    theme = site["theme"]
    family = output / "assets/family.css"
    for name in ("family.css", "style.css", "site.js", "favicon.svg", "social-card.svg", "family-LICENSE.txt"):
        if not (output / "assets" / name).is_file():
            fail("assets/" + name + ": missing")
    if family.is_file():
        css = family.read_bytes()
        if css != (ROOT / "site/theme/style.css").read_bytes() or hashlib.sha256(css).hexdigest() != theme["sha256"]:
            fail("assets/family.css: differs from the recorded family theme snapshot")
        for token in ("paper", "ink", "muted", "line", "gold", "wash"):
            declared = re.search(r"--" + token + r":\s*([^;]+);", css.decode("utf-8"))
            if not declared or declared[1].strip() != theme[token]:
                fail("site.json theme token differs from the family theme: " + token)
    licence = output / "assets/family-LICENSE.txt"
    if licence.is_file() and not ("MIT License" in licence.read_text(encoding="utf-8") and "Copyright (c) Microsoft Corporation" in licence.read_text(encoding="utf-8")):
        fail("assets/family-LICENSE.txt: the theme's MIT notice is missing")
    product = output / "assets/style.css"
    if product.is_file():
        accent = re.search(r"--accent:\s*(#[0-9a-fA-F]{6})\b", product.read_text(encoding="utf-8"))
        if not accent or accent[1].lower() != theme["product_accent"].lower():
            fail("assets/style.css: product accent differs from site.json")
    for other in (theme["paper"], "#ffffff"):
        if contrast(theme["product_accent"], other) < 4.5:
            fail("site.json: product accent has less than 4.5:1 contrast against " + other)
    for path in sorted(p for p in output.rglob("*") if p.is_file() and p.suffix in {".css", ".js", ".svg"}):
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(output).as_posix()
        if re.search(r"@import|@font-face|url\(\s*['\"]?\s*(?:[a-z][a-z0-9+.-]*:)?//", text, re.I):
            fail(relative + ": remote or font-loading CSS")
        if path.suffix == ".svg":
            if re.search(r"(?:href|src)\s*=\s*['\"]\s*(?:https?:)?//", text, re.I) or re.search(r"<script|<foreignObject|\son\w+\s*=", text, re.I):
                fail(relative + ": SVG loads or runs something")
            if 'role="img"' in text and "<title" not in text:
                fail(relative + ": SVG image without a title")
        if path.suffix == ".js":
            if re.search(FORBIDDEN_JS, text):
                fail(relative + ": network or persistence code")
            if re.search(r"['\"`]\s*(?:https?:|wss?:)?//[\w.-]+\.[a-z]{2,}", text, re.I):
                fail(relative + ": remote address in script")

    # Honest copy: the labelled fictional example, stated limits, local status.
    landing = pages[output / "index.html"]
    landing_raw = raw[output / "index.html"]
    example = site["example"]
    label = squash(example["label"])
    if "fictional" not in label.lower():
        fail("site.json: the example label must say it is fictional")
    if landing.labels != [label]:
        fail("index.html: the fictional example must carry its label exactly once")
    elif not 0 <= landing_raw.find('class="example-label"') < landing_raw.find('class="claim-before"'):
        fail("index.html: the fictional label must come before the example")
    for field in [example["raw"]] + list(example["plain"]):
        if squash(field) not in index_text:
            fail("index.html: example text from site.json is missing")
    for phrase in REQUIRED_LIMITS:
        if phrase not in index_text:
            fail("index.html: required limit statement is missing: " + phrase)
    if squash(site["status"]) not in index_text:
        fail("index.html: the local-source status line is missing")
    if re.search(r"\b(?:endorsed|approved|certified|recommended) by\b|\bguarantee[sd]?\b", index_text, re.I):
        fail("index.html: wording that implies endorsement or a guarantee")
    for path in sorted(p for p in output.rglob("*") if p.is_file() and p.suffix in {".html", ".css", ".js", ".svg", ".json", ".txt", ".md"}):
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(output).as_posix()
        if re.search(r"(?:/Users/|/home/|[A-Za-z]:\\Users\\)[A-Za-z0-9._-]+", text):
            fail(relative + ": contains a local filesystem path")
    for path in [output / "index.html"] + sorted(p for p in (output / "assets").glob("*") if p.is_file()):
        if re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", path.read_text(encoding="utf-8")):
            fail(path.relative_to(output).as_posix() + ": contains an email address")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "_site", help="Built site to check (read-only)")
    args = parser.parse_args()
    try:
        errors = check(args.output)
    except (ValueError, OSError, KeyError, json.JSONDecodeError) as error:
        errors = ["Could not check the site: " + str(error)]
    if errors:
        for error in errors:
            print("FAIL " + error, file=sys.stderr)
        print(str(len(errors)) + " site check(s) failed", file=sys.stderr)
        return 1
    print("Site check passed: links, fragments, canonical headings and source text, portable ZIP and SHA-256, "
          "local-only assets, image alternatives, labelled fictional example.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
