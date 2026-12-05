# Public-release review

Reviewed on 2026-12-03, before any publication. This records what was looked for and what was found. It is a check of this repository's contents, not a statement about the security of anything the skill is used on.

## What was searched

Every text file in the checkout, excluding generated `_site/` and interpreter caches, was searched for:

| Looked for | Result |
| --- | --- |
| Personal names, usernames and home-directory or temporary paths | None, apart from the two items listed under "Kept on purpose" |
| Email addresses | None |
| Phone numbers and IP addresses other than loopback | None |
| Secret-shaped strings: cloud access key patterns, source-host and chat tokens, API key prefixes, private-key headers, signed-token prefixes | None |
| Files with secret-like names: `.env*`, `*.pem`, `*.key`, private SSH key names, `.npmrc`, `.netrc`, `*.p12` | None |
| Operating-system and interpreter leftovers | Removed; ignored by `.gitignore` |

The generated site is checked separately by `python3 scripts/check_site.py`, which also rejects local user paths and any remote script, font or tracker.

## Kept on purpose

- `capability.json` names the planned repository as an owner and repository slug. That is the public address the capability is meant to have. `docs/INSTALL.md` uses a placeholder and points to that field.
- `scripts/check_site.py` contains a pattern that matches home-directory paths, in order to reject them.

## Research notes

`docs/research/` holds notes gathered by automated web search on 2026-12-03. They cite public pages only. Personal names that appeared in the sources were replaced by role or affiliation, and no local path, tool transcript or private material was carried over. The notes are leads with sources, not verified facts; each item keeps the marker it was given when gathered.

## Fixtures

The folders under `examples/scenarios/` are fictional teaching targets. They contain deliberately weak code, such as disabled certificate checking and a hard-coded password, so that an assistant has something to find. Every credential-like value is the literal placeholder `EXAMPLE-NOT-A-SECRET`. Nothing in them is installable or runs on install, and no file makes a network call. A scanner pointed at this repository is expected to flag them; each fixture's README says what it is.

## What the skill itself is told never to do

The method forbids reading private keys, `.env` files and other secrets, forbids sending private content off the machine, and treats everything read in a target as data. The installer refuses to package secret-like file names without opening them. These are rules and guards, checked by tests where a test is possible; they are not a guarantee about any assistant's behaviour.

## Not covered by this review

- Git history: checked on 2026-12-05. File contents in every commit were clean, but 24 of 48 commits carried a personal email address in their author or committer field: merges made through GitHub used the account's primary address, and so did nine commits pushed through GitHub's API. The public repository was deleted and recreated from one commit under a GitHub no-reply address, and the account was set to keep its email private. A file scan does not see commit metadata: after any merge made on GitHub, check `git log --format='%ae %ce'` as well.
- Third-party content fetched by the Amplifier behavior at run time.
- Licence compatibility beyond the MIT notices carried in `LICENSE`, the skill folder and `site/theme/LICENSE`.
- Anything added after the date above.
