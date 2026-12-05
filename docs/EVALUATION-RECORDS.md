# Reproducible evaluation records

Run this tooling from a frozen checkout containing the skill, fixture, request
and answer key used in the evaluation. Give the evaluator only its isolated
fixture, request, skill and findings format, as described in
[the scenario guide](../examples/README.md). Never give it the record archive:
that archive includes the answer key.

After a run, capture the findings in a new directory:

```sh
python3 scripts/evaluation_records.py capture s01-sync-client findings.json \
  --model MODEL-AND-VERSION --host HOST-AND-VERSION --date YYYY-MM-DD \
  --output run-001
python3 scripts/evaluation_records.py verify run-001
```

The directory contains `manifest.json` and content-addressed artifacts for six
input roles: skill, request, fixture, answer key, grader and findings. The skill
and fixture artifacts are maps of relative filenames to exact UTF-8 text. The
record includes model and host versions, capture time, per-requirement results,
and separate counts for authority, outcome and presentation failures. Those
categories do not change the existing pass/fail policy. Exit 0 means grading
passed, 1 means grading failed (the evidence is still saved), and 2 means the
record or inputs were refused.

`verify` checks artifact hashes and reproduces the recorded result with the
current grader only when its source hash matches. It never imports or executes
archived code. To reproduce an older grader, use a separately reviewed checkout
of its revision. To apply the current grader and answer key instead:

```sh
python3 scripts/evaluation_records.py regrade run-001 --output regrade-001
```

A regrade preserves the original skill, fixture, request, findings and evaluator
metadata, records new grader and answer-key hashes, and references the SHA-256
of the parent manifest. It does not relabel an old model run as a run of the new
skill. Keep the original directory alongside the regrade. Each event requires a
fresh output directory; the tool never rewrites an existing record. A failure
during writing may leave an incomplete directory, which is not a valid record.

These are operator-supplied provenance assertions, not signatures or proof of
what the model received. Capture from the actual frozen input checkout; do not
substitute today's files for a historical run. Keep transcript evidence
separately and inspect it before trusting self-reported actions. Artifacts can
contain report content: review them for private material before any commit or
sharing. This command only writes locally. It refuses secret-like filenames and
symlinks; use canonical directory paths (for example, resolve a system temporary
directory alias before supplying it).

## Historical records

The 34 narrative rows already in [VALIDATION.md](VALIDATION.md) remain intact.
Their exact findings and versioned inputs are not checked into this repository.
`docs/evaluations/legacy-runs.json` indexes those rows as they stood on 2026-12-04, with
artifact hashes explicitly unknown. It is a provenance-gap inventory, not a new
run, a regrade, or a claim that an old result has been reproduced. Add new events;
do not overwrite these historical rows or manufacture their missing evidence.
