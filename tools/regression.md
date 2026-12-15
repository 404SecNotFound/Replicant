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

Use integer `version: 1`. Each YAML key may occur once in its mapping.
Repeating `require_fields` can silently drop an expectation in a general
YAML reader. Put all selectors in one list. The runner reports the two
line numbers and stops before creating output if keys collide, including
keys inherited from a YAML merge. Keep shared defaults separate from
fields a case overrides.

- All cases expect a passing validation. Pin `expected_events` for exact
  counts and `require_checks` for checks that must have run and passed.
  Use the IDs from a previous pack's `result.json`. For example, require
  `control-separated` to make an unmeasured discriminator fail the case.
- `require_fields` accepts native CEF keys for every line and keys scoped
  to a logical family. This check requires the full set of CEF rows. A
  sampled pack fails the check.
- The catalog mode derives every technique and vendor from the checkout.
  It uses seed 1337 and the low preset for plan checks. No sockets are
  needed for this mode. Historical anchors in the TCP smoke test are expected.

## Check fields on a mixed stream

Use `log_type:subtype/key` to require a nonblank native key on every row
of a given family. Find logical family names in `expected_event_families`
in the pack's `contract.yaml`. Check the CEF spelling for the selected vendor
in `telemetry.cef`.

The example suite includes a FortiGate REP-018 case with these requirements.

```yaml
require_fields:
  - src
  - event:vpn/FTNTFGTtunnelip
  - event:system/duser
  - traffic:forward/dst
  - traffic:forward/dpt
```

At low intensity and seed 1337, the case checks `src` on all ten records.
It checks the tunnel address on the two VPN events, the user on four
system events and the destination and port on four forwarded sessions.
For the same VPN address check on PAN-OS use `event:vpn/PanOSPrivateIPv4`.
On Check Point use `event:vpn/office_mode_ip`.

The runner reads values from the CEF. A plan supplies the logical family
for each rendered row. On loopback, the runner follows the matched plan
link in receiver order. An ambiguous, repeated or missing link fails a
scoped check. An absent requested family also fails. These tests cover
Replicant's rendering and local parsing only.

## Read the report

In `results.json`, `field_coverage` gives the number of rows checked and
missing for each selector. Missing values include the first affected CEF
line, numbered from one. A selector with zero rows fails even if the
validation verdict passes. An empty object means no field counts are
available. See `differences` and the corresponding JUnit failure for details.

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
   A case with `require_fields` needs a `field_coverage` entry for each
   selector with positive checked counts and zero missing values. Global
   keys must cover every row. Keys on the same family must agree on its
   size. Counts across distinct families cannot exceed the total. For older
   reports without these measurements, retain the originals and collect
   a new baseline before comparing field requirements.
2. For each matching ID, the runner compares the canonical plan hash,
   event count, rows checked per field, catalog rule ID, component hashes
   and validation dimensions. For example, a VPN check that covers two
   rows after previously covering three reports
   `baseline field event:vpn/duser checked 3 -> 2` even if the overall
   record count holds steady.
   Differences appear in `results.json` and JUnit and return exit 1. Other
   cases still run. The local `verdict` can be `pass` while the case
   `status` is `fail` because the baseline changed.
3. Inspect `differences`, `baseline_run_id` and the new `run_id`.
   `baseline_sha256` identifies the prior report bytes. Even a comment in
   a fingerprinted source file can change its digest. Review the source
   and evidence before collecting a replacement baseline with the plain
   command. Preserve the original report.

For `ingest` cases, a baseline from before loopback fingerprinting reports
changes in `syslog`, `receiver` and `receipt`. Review them before refreshing
the baseline. The corresponding plan-only cases do not use these components.

This is a strict comparison with a trusted, unsigned local summary. It
does not authenticate the report or compare raw packets, live parsers
or deployed rule revisions. Use the [REP-001 comparison](specificity.md)
to check owner-supplied alert changes separately.

## Checking roles

For a case that relies on asset context, pin `control-separated` in
`require_checks`. For example, REP-052 compares a workstation and a software
distribution server writing to many shares. See the [synthetic role lookup](asset_roles.md)
for a separate CSV usable in local rule tests. Keep it out of the CEF stream.
