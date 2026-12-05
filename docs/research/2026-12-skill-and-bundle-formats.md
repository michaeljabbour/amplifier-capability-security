# Skill and bundle formats, and what hosts read: research note

Gathered 2026-12-03. Read the [README](README.md) first: it explains the evidence markers, how the material was gathered, and why every item must be re-verified at its source before anyone relies on it.

## Summary

This note records what the published Agent Skills specification requires, which directories two hosts document as the places they read skills from, and how the Amplifier bundle format composes bundles, behaviors and skill sources. Everything in it was read on the publishers' own pages or in upstream source; no press search was run, and nothing was loaded in a running host. The main practical finding is that the shared `.agents/skills` directory is a convention that the specification's guide encourages clients to scan, while the Claude Code documentation does not mention it and Amplifier's default helper does not scan it. Limits on a skill's description also differ between the specification and the hosts. In Amplifier, several kinds of mistake fail without an error: an unresolved `@` mention is skipped, a skill source that does not resolve only logs a warning, and a top-level `skills:` key is ignored. No change to the Agent Skills format was found after 2026-08-04; the 2026-11-04 change was to governance.

## What was read at the primary source

All items in this section are **[V]**: read on a primary page or in upstream source on 2026-12-03, through a page-fetch extract. Dates of upstream files come from the repositories' commit history.

### Agent Skills format

Source: <https://agentskills.io/specification> (specification file last changed 2026-08-04, pull requests #479 and #268 in github.com/agentskills/agentskills).

- Frontmatter has six fields. Required: `name` and `description`. Optional: `license`, `compatibility` (maximum 500 characters), `metadata` (a map of string to string), and `allowed-tools` (a space-separated string, experimental). **[V]**
- `name`: 1-64 characters; lowercase `a-z`, `0-9` and hyphens; no leading, trailing or consecutive hyphens; it must match the parent directory name. **[V]**
- `description`: 1-1024 characters; it should say what the skill does and when to use it. **[V]**
- **2026-08-04.** Directories: `scripts/`, `references/` and `assets/` are conventions, and the list is explicitly not exhaustive (clarified in pull request #268). **[V]**
- Progressive disclosure: metadata of about 100 tokens; a `SKILL.md` body under 5,000 tokens recommended and under 500 lines; resources loaded on demand. File references should be relative paths from the skill root, one level deep. **[V]**
- Validation tool: `skills-ref validate ./my-skill`. Its README says it is "for demonstration purposes only" and not for production. **[V]** <https://github.com/agentskills/agentskills/tree/main/skills-ref>
- Best practice: tell the agent when to load each reference file, in place of a generic "see references/". **[V]** <https://agentskills.io/skill-creation/best-practices>
- Description guidance: imperative phrasing ("Use this skill when..."), concise, under 1024 characters. **[V]** <https://agentskills.io/skill-creation/optimizing-descriptions>
- **2026-11-04.** The project adopted governance and is being set up as "Agent Skills a Series of LF Projects, LLC" (commits "AAIF Donation: Add governance and maintainers (#648)" and "(#649)"). This is a governance change. No format change after 2026-08-04 was found. **[V]** <https://github.com/agentskills/agentskills/blob/main/GOVERNANCE.md>
- A top-level `version` is not a standard field. Amplifier's own compatibility matrix says to use `metadata.version`. **[V]** <https://github.com/microsoft/amplifier-bundle-skills/blob/main/skills/skills-assist/compatibility-matrix.md> (checked by its authors 2026-09-20)

### Install directories that hosts read

- The specification does not mandate install paths. The client implementation guide describes `<project>/.agents/skills/` and `~/.agents/skills/` as a "widely-adopted convention for cross-client skill sharing" that clients are encouraged to scan alongside their own `.<client>/skills/` directory. It is a recommendation to client authors, not a guarantee. **[V]** <https://agentskills.io/client-implementation/adding-skills-support>
- Claude Code reads `~/.claude/skills/<name>/SKILL.md` (personal), `.claude/skills/<name>/SKILL.md` (project, plus parent directories up to the repository root), nested and `--add-dir` directories, enterprise managed settings, and plugins. The page contains no mention of `.agents/skills` (zero matches). A skill entry may be a symlink to a directory elsewhere. **[V]** <https://code.claude.com/docs/en/skills>
- Claude Code: all frontmatter fields are optional; `description` plus `when_to_use` is truncated at 1,536 characters in the listing; keep `SKILL.md` under 500 lines. Uploads to claude.ai and the Skills API hard-fail on any field outside the specification's six. **[V]** same page
- Amplifier tool-skills defaults: `AMPLIFIER_SKILLS_DIR`, then `.amplifier/skills/`, then `~/.amplifier/skills/`. "Amplifier's current default helper does not automatically scan" `.agents/skills`. **[V]** compatibility-matrix.md (2026-09-20) and modules/tool-skills/README.md (2026-10-01) in microsoft/amplifier-bundle-skills

### Amplifier bundle format

Sources: <https://github.com/microsoft/amplifier-foundation/blob/main/docs/BUNDLE_GUIDE.md> (last changed 2026-10-06, commit 21ad50f), docs/CONCEPTS.md, `amplifier_foundation/registry.py`, and `amplifier_foundation/mentions/resolver.py` and `loader.py` (2026-09-25).

- `bundle.md` frontmatter: a `bundle:` map with `name`, `version`, `description` and an optional `display_name`; then optional `includes:`, `tools:`, `hooks:`, `agents:`, `context:`, `session:` and `spawn:`. Everything below the frontmatter is sent to the model as system instruction. **[V]**
- `includes:` entries are `- bundle: <git URI with #subdirectory=>` or `- bundle: <namespace>:<path>`. The namespace is always `bundle.name`, never the repository name. Behavior paths omit the extension (`my-bundle:behaviors/name`, not `.yaml`). **[V]**
- A nested bundle loaded by `#subdirectory=` shares the namespace of the root `bundle.md` above it; `registry.py` finds the nearest root bundle file and registers the root namespace. **[V]**
- Behavior YAML top-level keys: `bundle:` (name, version, description), and optional `tools:`, `hooks:`, `agents:`, `context:` and `includes:`. A behavior must not include a complete root, choose a provider, or declare `session.orchestrator`, `session.context`, or a root instruction. **[V]**
- **Last changed 2026-11-13.** Anchors exists and is the recommended base for a new complete host, at `bundles/anchors/bundle.md` in amplifier-foundation (`bundle.name: anchors`, version 0.3.0). `bundles/anchors/context/system.md` exists. The guide's template for a supporting root, as recorded by the researcher, is: **[V]**

  ```markdown
  ---
  bundle:
    name: my-capability
    version: 1.0.0
    description: Runnable composition for my capability

  includes:
    - bundle: git+https://github.com/microsoft/amplifier-foundation@main#subdirectory=bundles/anchors/bundle.md
    - bundle: my-capability:behaviors/my-capability
  ---

  @anchors:context/system.md
  ```

- `@namespace:path` in a markdown body resolves through `BaseMentionResolver.resolve`. If no bundle is registered under that namespace it returns `None`. The `load_mentions` docstring reads: "All mentions are opportunistic - if a file can't be found, it's silently skipped (no error raised)." **[V]**
- Instruction composition: later replaces earlier, so the root's body is the system prompt. A root with no body falls back to the last included body. **[V]**
- `@` in YAML is an anti-pattern for `context.include` and `agents.include` (silent failure). There is one exception: modules/tool-skills/README.md states "The `@<bundle>:skills` form is an explicitly supported value for `tool-skills.config.skills`. It is not general permission to use `@` mentions in arbitrary YAML fields." The authoring guide says "For bundle-owned resources, prefer the bundle's `@namespace:skills` source". **[V]**
- **2026-10-01.** How `@namespace:skills` resolves (tool-skills `__init__.py`): through the `mention_resolver` capability, which is registered after modules mount, so resolution is deferred to the first `provider:request`. Failures log a warning, and the skills are then simply absent. **[V]**
- tool-skills source precedence is an `if/elif` chain: `config.skills`, else `skills_dirs`, else `skills_dir`, else global settings, else defaults. Defaults are used only when no source is configured. The authoring guide: "Configured sources can replace these defaults; do not assume a host scans a directory merely because it exists." BUNDLE_GUIDE: list-valued module configuration (including skill sources) accumulates across composed bundles with deduplication. **[V]**
- A top-level `skills:` key in bundle frontmatter is silently ignored (amplifier-bundle-skills README). **[V]**
- Amplifier's description rule for skills: a cap of 400 characters and an error at 800, enforced by `foundation:recipes/validate-bundle-repo.yaml` Phase 2.82. Catalog lines are condensed at 180 characters with the "Use when" trigger preserved (authoring-guide.md, tool-skills README). "USE WHEN" phrasing is an Amplifier house style from the authoring guide, not a requirement of the Agent Skills specification. **[V]**
- README convention (BUNDLE_GUIDE "Install-Instructions Convention", enforced by `validate-bundle-repo.yaml`): the primary install example should be the behavior, `amplifier bundle add "git+https://.../repo@main#subdirectory=behaviors/<name>.yaml" --app`. A supporting root is registered with `--name` and selected with `amplifier bundle use`. **[V]**
- Bare Anchors "keeps skills visibility off; the app CLI composes its full skills behavior for its own sessions." **[V]**

### Recent Amplifier changes

- **2026-12-02.** The microsoft/amplifier README now leads with the Amplifier desktop app; the former command-line app is the "legacy CLI" (`docs/LEGACY-CLI.md`), in the commit "Lead with the Amplifier app and move the legacy CLI guide (#416)". No change to the bundle or skill declaration format was found in that commit's message. The new product documentation was not read. **[V]**
- **2026-11-29.** amplifier-bundle-skills: "Use Foundation source admission for packaged skills (#89)". Not read in detail. **[V]**
- **2026-10-06.** Anchors manifests moved to nested directories (`bundles/anchors/bundle.md`). "There are no flat Anchors manifests or compatibility wrappers." **[V]**
- The standalone `amplifier-module-tool-skills` repository is deprecated; the module lives at `modules/tool-skills` in amplifier-bundle-skills. **[V]**

### Inferences drawn from the primary items

These are marked **[I]**: inferred from the sources above and not observed in a running host.

- A skill installed only under `~/.agents/skills` will not be seen by a stock Claude Code session or a stock Amplifier session, going by their documented defaults. A machine that links its host-specific skills directory to the shared one would hide this. **[I]**
- A root bundle whose body mentions a namespace that none of its includes registers gets no content from that mention and raises no error, so the failure is quiet. **[I]**
- Because `config.skills` takes precedence over the defaults, a host whose only tool-skills configuration comes from one behavior stops scanning `.amplifier/skills` and `~/.amplifier/skills`. In a host that already composes the skills behavior there is no such effect, because lists accumulate. **[I]**
- A `@namespace:skills` source resolves only if a bundle with that name is registered at the repository root, so the root `bundle.md` is needed for the namespace even when it does nothing else. A generic namespace could collide with another registered bundle of the same name. **[I]**

## Reported by secondary sources only

None. No general web search for press announcements was run for this note. The "announcements" above come from the upstream repositories' own commit history and documentation.

## Could not be read or verified

- Nothing was loaded in a real Amplifier or Agent Skills host. Every statement about runtime behaviour comes from documentation or source, and the inferences above are untested.
- `skills-ref validate` was not run.
- `docs/VALIDATION.md` in amplifier-foundation returned 404.
- The new Amplifier product documentation that accompanied the 2026-12-02 README change was not read.
- The amplifier-bundle-skills change of 2026-11-29 was not read in detail.
- The handling in `registry.py` for a second bundle that declares an already-registered namespace was not traced.
- The local-path form of `amplifier bundle add` was not verified.
- Only two hosts' documentation was checked (Claude Code and Amplifier). What other hosts scan is not covered.

## Discrepancies between sources

- **The shared skills directory.** The Agent Skills client guide encourages clients to scan `.agents/skills`. The Claude Code skills page does not mention it, and Amplifier's documentation says its default helper does not scan it.
- **Required frontmatter.** The specification requires `name` and `description`. Claude Code treats all frontmatter fields as optional, while claude.ai uploads and the Skills API reject any field outside the specification's six.
- **Description length.** The specification allows 1-1024 characters. Amplifier's validator caps at 400 and errors at 800, and condenses catalog lines at 180. Claude Code truncates `description` plus `when_to_use` at 1,536 characters in its listing.
- **Version field.** A top-level `version` is not in the specification; Amplifier's compatibility matrix points to `metadata.version`.
- **`@` mentions in YAML.** The bundle guide treats them as an anti-pattern that fails silently, while the tool-skills README explicitly supports the `@<bundle>:skills` form for one configuration value.
- **Validation tooling.** The specification names `skills-ref validate`, whose own README says it is for demonstration only.

## What this changed in the skill

This note concerns packaging, not the security method. No section of the method's [reference](../../skills/security-remediation/references/workflow.md) carries guidance from it.

- "Working in any host" in the [skill](../../skills/security-remediation/SKILL.md) is the only part of the skill that touches the subject.
- The packaging consequences are recorded outside the skill: under "Where the skill goes" and "Amplifier behavior and recipes" in the [install document](../INSTALL.md), and under "Packaging and validation" in the [changelog](../../CHANGELOG.md).
