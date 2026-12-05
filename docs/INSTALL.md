# Install Security Remediation

The skill is one folder, `skills/security-remediation/`, that any assistant
supporting the Agent Skills format can load. Pick the row for your assistant.
Nothing here needs a network connection except the Amplifier behavior, which
fetches its modules from their upstream repositories.

Every path below was checked against
the host's documentation or command help; none of them was exercised in a real
host session for this release, and each row says so. A file copy is not proof
that an assistant found the skill or follows it.

## Where the skill goes

Copy the folder with the bundled installer, which refuses to overwrite a
differing copy unless you pass `--replace`:

```sh
python3 scripts/capability.py doctor
python3 scripts/capability.py install --dest <skills parent>
```

| Host | Skills parent (`--dest`) | Status |
| --- | --- | --- |
| Any host that scans the shared Agent Skills convention | `~/.agents/skills` (personal) or `<project>/.agents/skills` | The convention is described by the Agent Skills client guide as something hosts are encouraged, not required, to scan. Unverified in a real host. |
| Claude Code, personal | `~/.claude/skills` | Path taken from Claude Code's skills documentation. Unverified in a real session. |
| Claude Code, one project | `<project>/.claude/skills` | Same source. Unverified in a real session. |
| Amplifier, without the behavior | `~/.amplifier/skills` or `<project>/.amplifier/skills` | Default directories named in the tool-skills module documentation. Unverified in a real session. |
| Another assistant | The skills folder its documentation names | Unverified. |
| Chat-only assistant with no skills folder | None: paste `SKILL.md` and the reference it points to into the conversation | Unverified. The assistant can then diagnose and guide; you run any command yourself. |

Start a new session after installing, since many hosts list skills only at
startup. Then ask in your own words, for example:

> Use the security-remediation skill on this folder. Tell me what is really
> exposed and what matters most, in plain language. Ask me before changing
> anything.

## What the assistant can do depends on the session

| Session | What to expect |
| --- | --- |
| Chat-only | Diagnosis and guidance. The assistant proposes exact steps; you run each command and report back. |
| Can run commands | The assistant runs scans and diagnostic commands that change nothing, without asking, and tells you what it ran. |
| Can run commands and edit files | The same diagnosis, then changes only after you approve them. |

The skill does not install tools, upload source or contact remote systems on
its own. It is a method applied by the host's model, not a scanner or a service.

## Amplifier behavior and recipes

The behavior adds the skill and recipe support to an existing Amplifier host.
The upstream-recommended form is to add the behavior, not the root bundle:

```sh
amplifier bundle add "git+https://github.com/<owner>/<repo>@main#subdirectory=behaviors/security.yaml" --app
```

`<owner>/<repo>` is a placeholder for this repository's address, which is the
value of `planned_repository` in `capability.json`. The command has not been
exercised in a real Amplifier host. From a local checkout the same command takes
an absolute file URI:

```sh
amplifier bundle add "file:///absolute/path/to/checkout/behaviors/security.yaml" --app
```

Both commands change the host's app configuration; run them only when you
choose to enable the capability. Remove it with
`amplifier bundle remove security-remediation-behavior --app`.

Status, from one machine on 2026-12-04 with Amplifier 2026.09.06 (core 2.0.2),
using a local checkout and a temporary registration that was removed afterwards:

- The root bundle and the standalone behavior both registered and composed, with
  tool-skills and tool-recipes mounted.
- The host's skills tool loaded `security-remediation` from this checkout's
  `skills/` folder, so the `@security-remediation:skills` reference resolves.
- The host's recipes tool reported both recipes valid, with no warnings.
- The recipes tool that ran was the copy that host already had installed, at its
  own commit, not the commit pinned here. Whether a fresh host fetches the pinned
  commits was not established.
- Not exercised: the `--app` form, the `git+https` form, running either recipe
  end to end, and any other host or version.

`python3 scripts/smoke_amplifier.py` checks the files' structure offline and
says what it did not exercise.

Things to know before enabling it:

- The behavior takes tool-skills and tool-recipes, and the root bundle takes
  Anchors, from their upstream repositories at full commit hashes reviewed on
  2026-12-04. First use needs network access. The pins do not move by
  themselves: refresh them deliberately, and rerun the checks when you do.
- The bundle namespace is `security-remediation`. `bundle.md` is the thin root
  that owns that namespace; hosts that load a root bundle directly can use it.
- In the pinned tool-skills code, once any `skills` source is configured the
  module no longer scans its default folders (`.amplifier/skills`,
  `~/.amplifier/skills`, `AMPLIFIER_SKILLS_DIR`) or the global `skills`
  setting. Sources from different behaviors are added together, so this
  behavior's source joins your host's own. If your host had configured no
  source and relied on those folders, list them in your host configuration.
  Read in the module source; not observed in a session.
- Bundles added with `--app` are composed after your main bundle, and a later
  bundle's module `source` replaces an earlier one. Enabling this behavior
  therefore runs tool-skills and tool-recipes at the commits pinned here in
  every session, not at whatever your host had. Read in the CLI and foundation
  source; not observed in a session.
- The approval stop pauses the run until someone calls the recipes tool's
  approve or deny. The engine records any caller's approval as the user's and
  does not check that a person gave it, so the assistant in the same session
  could release it. Approve yourself, and prefer a host setting that asks you to
  confirm that call. The stop's own text tells a relaying assistant to wait for
  you; that is an instruction, not enforcement.

With the behavior active, the two recipes run through the host's recipes tool:

| Recipe | Use it for |
| --- | --- |
| `@security-remediation:recipes/security-triage.yaml` | Diagnosis only. Every stage is read-only. |
| `@security-remediation:recipes/security-remediation.yaml` | Diagnosis, then a stop for your approval, then only the changes you approve, verification and a report. Deny at the stop to end with the diagnosis. |

Both take `target_dir` (required), `request` and `audience`. The recipes use
`agent: self`, so the calling session needs this behavior and whatever file and
command tools it has; in a session without them the recipe prompts tell the
assistant to hand the steps to you instead. Outside Amplifier, ignore the
recipes: the skill alone carries the method, and `examples/README.md` gives a
plain prompt that works in any assistant.

## Check an install

```sh
python3 scripts/check.py
python3 scripts/smoke_amplifier.py
python3 -m unittest discover -s tests -v
```

See [VALIDATION.md](VALIDATION.md) for what each of these establishes and what
none of them can.

## Export filesystem requirement

ZIP export publishes a complete archive with an atomic hard link. If the
filesystem does not support this operation, export refuses with a clear error
and leaves no partial destination. Choose a supporting local filesystem; do
not replace this refusal with an overwrite or a non-atomic rename fallback.
Existing archives and concurrent writers are never intentionally replaced.
