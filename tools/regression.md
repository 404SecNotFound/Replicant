# Compare synthetic cases in CI

Run from a checkout with Replicant installed. Use a new directory for each
invocation. This tool refuses to overwrite evidence.

```bash
python -m tools.regression --suite tools/regression.yaml --out out/first
python -m tools.regression --catalog --out out/all-low
```

The [example suite](regression.yaml) covers three vendor profiles on local TCP
and plan checks for grouped ports, login paths and VPN history. Copy it to
define a different matrix. Each
case needs a unique ID, technique, vendor, intensity, seed and tier. Only
`plan` and `ingest` are accepted. Each case includes both streams where the
catalog supports them. There is no destination or live profile option.

- All cases expect a passing validation. Pin `expected_events` for exact
  counts and `require_checks` for checks that must have run and passed.
  Use the IDs from a previous pack's `result.json`. For example, require
  `control-separated` to make an unmeasured discriminator fail the case.
- `require_fields` names native CEF keys required on every line. The report
  locates the first missing key. A bounded sample cannot establish full field
  coverage, so this option fails on truncated packs. Use family-specific
  validation for mixed cases.
- The catalog mode derives every technique and vendor from the checkout.
  It uses seed 1337 and the low preset for plan checks. No sockets are
  needed for this mode. Historical anchors in the TCP smoke test are expected.

`results.json` records each resolved case, plan hash, check differences,
dimensions and evidence directory. Component hashes are available for
schema 1.1 packs. `junit.xml` provides test failures and infrastructure errors.
Each evidence directory contains the report, sample, contract and recipe.
Exit 0 means every expectation passed, 1 means a measured failure, 2 means
a case could not run and 3 indicates a suite or output error. Failures take
precedence over case errors. Argument parser errors use exit 2.

The workflow runs smoke cases for relevant pull requests and includes the
catalog matrix every Monday at 04:17 UTC and on manual dispatch. GitHub
retains synthetic reports for seven days. Keep any real lab evidence out of
the checkout and CI. The catalog rule ID is a reference and the rule revision
is null. A separate owner-reviewed export is required to claim a detection.

## Compare with a reviewed run

Two runs can pass a count check while generating different events. To
catch this, keep a trusted passing `results.json` from a reviewed revision.
On the next revision use the same suite and a new output directory.

```bash
python -m tools.regression --suite tools/regression.yaml \
  --baseline out/first/results.json --out out/next
```

For all low presets, use `--catalog` and the earlier catalog report.
The comparison reads only the named JSON. It never follows stored evidence
paths. Retain the original packs separately for inspection and replay.

1. The runner checks the baseline before creating output or running cases.
   It needs a complete passing report with the suite digest, unique case
   and run IDs, and plan and component digests. An invalid baseline or
   changed suite exits 3. Cases may move within the suite. Adding or
   removing a case or changing any resolved case field requires review,
   including the order of required checks or fields.
2. For each matching ID, the runner compares the canonical plan hash,
   event count, catalog rule ID, component hashes and validation dimensions.
   Differences appear in `results.json` and JUnit and return exit 1. Other
   cases still run. The local `verdict` can be `pass` while the case
   `status` is `fail` because the baseline changed.
3. Inspect `differences`, `baseline_run_id` and the new `run_id`.
   `baseline_sha256` identifies the prior report bytes. Even a comment in
   a fingerprinted source file can change its digest. Review the source
   and evidence before collecting a replacement baseline with the plain
   command. Preserve the original report.

This is a strict comparison with a trusted, unsigned local summary. It
does not authenticate the report or compare raw packets, live parsers
or deployed rule revisions. Use the [REP-001 comparison](specificity.md)
to check owner-supplied alert changes separately.

## Checking roles

For a case that relies on asset context, pin `control-separated` in
`require_checks`. For example, REP-052 compares a workstation and a software
distribution server writing to many shares. See the [synthetic role lookup](asset_roles.md)
for a separate CSV usable in local rule tests. Keep it out of the CEF stream.
