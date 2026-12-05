# Security Remediation website

A dependency-free static site in the Amplifier family. The landing page explains
the skill in plain language first, then gives technical readers the install
paths, the method outline and the checks. A second page renders the complete
method from the skill's own files. The site also offers the portable skill ZIP.

## Build and preview

From the repository root with Python 3.11 or later and nothing installed:

~~~sh
python3 scripts/build.py
python3 scripts/check_site.py
node --check site/site.js
python3 -m http.server 8000 --bind 127.0.0.1 --directory _site
~~~

Then open `http://127.0.0.1:8000`. Node is optional and only checks the browser
script's syntax.

The builder writes only this checkout's `_site/` directory and refuses a symlink
or any other output path. Every link is relative, so the output works under a
repository subpath.

## Source ownership

- `site.json`: the tagline, the status line, two first requests, the theme
  tokens, and one explicitly fictional example written twice (plain words and
  technical evidence).
- `template.html`: the landing page, with `@@PLACEHOLDER@@` slots the build fills.
- `style.css`: product styles over the family theme. `site.js`: copy buttons only.
- `assets/`: original `favicon.svg` and `social-card.svg`. There is no PNG card,
  so link previews that do not accept SVG will show no image.
- `../capability.json` and `../project.json`: the name, promise, install command
  and version shown on the page.
- `../skills/security-remediation/SKILL.md` and `references/workflow.md`: the
  only source of the method. `guide.html` renders both in full and includes the
  exact source text. The outline on the landing page is read from their headings
  at build time. Do not copy method text into `site/`.
- `../scripts/capability.py`: the builder imports the installer's package
  enumeration and exporter, so the ZIP is the same folder the installer ships.
- `../docs/INSTALL.md` and `../docs/VALIDATION.md`: rendered as `install.html`
  and `validation.html` and linked from the landing page when they exist. The
  build does not need them.

`scripts/check_site.py` reads the built site and reports every problem it finds:
local links and fragments, each canonical heading and the exact source text in
the rendered pages, ZIP members and SHA-256 against a fresh export, no remote
scripts, fonts, styles or embedded content, image alternatives, the fictional
label, the stated limits, and no local paths. It does not judge appearance.
Look at the page at desktop and phone widths after changing the template or
styles.

## Design

The layout follows the family: a slim attribution band, the Amplifier masthead,
the product name large on the left with a plain explanation, and actions and
limits on the right. Shared tokens are paper `#f6f4ee`, ink `#252823`, muted
`#64685e`, rules `#d8d8cc`, gold `#80642f` and wash `#e9ede5`. The one product
change is the accent, slate blue `#2f4b66`, about 8:1 against the paper.
Georgia headings and Arial body come from the system; nothing is fetched.

No analytics, remote requests, autoplay, stored data or backend. The page reads
and downloads without JavaScript; the script only adds copy buttons. Native
`details`, visible labels, keyboard focus and reduced-motion handling are
included.

## Provenance and publication

`theme/style.css` is the unchanged Amplifier Smart Tools family v0.1.0 snapshot
(SHA-256 `794600af68c7fc2af0340a5acc13051886441aca4f58870e7d4d110168638d20`,
recorded in `site.json` and verified by the check). Its Microsoft MIT notice is
kept in [theme/LICENSE](theme/LICENSE). The product content and artwork are new.
No agency or vendor endorsement is implied.

This is local source. Nothing here deploys the site. The manual workflow in
`.github/workflows/pages.yml` builds and publishes `_site/` only when someone
dispatches it in a repository with GitHub Pages enabled.

Public documentation is explicitly listed in `site/publication.json`. Adding a
Markdown file under `docs/` does not publish it. The checker validates the list,
exact published copies, and local Markdown link targets as well as HTML links.
Review publication-list changes before running the manual Pages workflow.
