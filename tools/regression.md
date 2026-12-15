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

## Checking roles

For a case that relies on asset context, pin `control-separated` in
`require_checks`. For example, REP-052 compares a workstation and a software
distribution server writing to many shares. See the [synthetic role lookup](asset_roles.md)
for a separate CSV usable in local rule tests. Keep it out of the CEF stream.
