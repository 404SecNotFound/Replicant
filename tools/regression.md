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

Ingest cases accept `transport: tcp` (default) or `transport: udp`.
Both use a local loopback receiver. Omit transport for plan cases.
A changed transport invalidates a baseline comparison. Existing plan
and TCP suite digests stay valid. The [refresh planner](coverage_snapshot.md#export-a-refresh-suite)
can build a suite from the original validation requests.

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

## Rerun selected cases

Use one `--case` per exact case ID to narrow a rerun without editing the
source suite. For example, after reviewing a passing `out/first` above,
check the cadence and login cases against that full baseline.

```bash
python -m tools.regression --suite tools/regression.yaml \
  --case cadence --case login-path --baseline out/first/results.json \
  --out out/recheck
python -m tools.regression --catalog-receipts --case REP-011-checkpoint \
  --out out/receipt
```

- Selection works with `--suite`, `--catalog` and `--catalog-receipts`.
  Catalog IDs use the technique and vendor joined by a hyphen. Cases
  run in suite order with their original checks, fields and transport.
  Unknown, empty or duplicate IDs and repeated `--suite`, `--baseline`
  or `--out` options return exit 3 before creating output.
- The optional baseline must pass validation for the entire source suite.
  Changes to an omitted case still stop comparison. A partial report
  cannot supply the full suite baseline.
- Exit 0 applies only to selected cases. The console gives their count.
  JUnit labels the run `replicant-offline-selection`. In `results.json`,
  `selection` records the source suite digest, total case count, selected
  IDs and omitted IDs. `suite_sha256` identifies the cases actually run.
  Omit `--case` to run and report on the full suite as usual.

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

## Pin the reviewed input

Store the SHA-256 digest from a trusted review alongside the release
configuration. Pass it to a later comparison to detect changes to the
reviewed file, including whitespace and line endings. For example, set
the three variables below from an independently approved record.

```sh
python -m tools.scenario_gate --expect-sha256 "$SCENARIO_SHA256"
python -m tools.signal_gate --expect-sha256 "$SIGNAL_SHA256"
python -m tools.schema_drift --expect-sha256 "$SCHEMA_SHA256"
```

Read `policy_sha256` in the scenario and signal reports, or
`baseline_sha256` in the schema report. The check uses the same file
bytes for hashing and parsing. Use 64 hexadecimal characters in either
case. A missing or malformed file, digest mismatch, repeated digest
or repeated path makes the check inconclusive (exit 2). A rejected
input cannot create a schema candidate. Use full option names.

Omit the digest to review the selected file without pinning it. Computing
a new digest from an unreviewed input at each run cannot establish that
the file is approved. A matching digest does not establish that a policy
is still current. Review it when the catalog or renderer changes.

## Check paired scenario plans

Run `python -m tools.scenario_gate` from a checkout. The offline workflow
saves `scenario-gate.json` in the synthetic regression artifact. This check
only builds plans, with both streams, seed 1337, anchor 1752586800,
catalog intensities and natural durations. It never sends or grades alerts.

- Exit 0 means the catalog matches the [reviewed policy](scenario_policy.json).
  Each ordered stage needs a positive count and every declared benign stream.
  A zero in the policy's negative column means the stage declares no foil.
  REP-008 and REP-011 currently have this limitation.
- Exit 1 means drift. Check `differences` for added or removed scenarios,
  changed zero-based stages, missing controls, truncation, positive tactic
  coverage and measured joins. The digest covers every typed event in
  timeline order, even if total counts and joins stay the same.
- Exit 2 means the policy or plans could not be checked. Check the input
  shape, including duplicate keys. Use `--policy PATH` for a local copy.

For example, inspect a changed stage with
`replicant scenario show SCEN-004 --controls both --seed 1337 --anchor 1752586800 --json`.
Compare both streams and the join indices with the intended change before
editing the policy. Check both supported Python versions. At this preset
the final benign SCEN-003 event differs by one second between Python 3.11
and 3.12. Only 3.11 uses its separate digest. Never refresh the reference
solely to clear a failed check. For parsed fields, use the separate
[scenario checks](scenario_check.md). The offline workflow runs all five
plans on each renderer. It saves SCEN-001 through SCEN-003 summaries
in `joins/` and excludes their large input fixtures from the artifact.

## Review rendered field changes

The workflow also [checks CEF schema drift](schema_drift.md) on every
low-preset record across profiles. Inspect `schema-drift.json` in the
artifact for field changes by family and action. This check runs before
the catalog suite. A failure can stop the workflow before the catalog
summary is generated.

The [signal gate](signal_gate.md) then compares the parsed values with
the plan and checks the mappings against the reviewed policy. Look in
`signal-gate.json` for the first line of a value fault or a change to
a field's mapping or planned count.

## Enforce the offline CI policy

The offline regression workflow now runs the smoke suite and the entire
low-preset catalog for pull requests touching `tools/`, `tests/`,
`replicant/`, `pyproject.toml` or the workflow itself. It also runs on
Monday at 04:17 UTC and on manual dispatch. The job retains available
synthetic reports for seven days even after a failure. Keep private
exports out of this checkout and CI.

To reproduce the policy check in a new directory, generate all inputs
from one checkout. The smoke suite uses local TCP. The other two commands
generate files locally.

```sh
dir=$(mktemp -d)
python -m tools.regression --suite tools/regression.yaml --out "$dir/smoke"
python -m tools.regression --catalog --out "$dir/catalog"
python -m tools.specificity "$dir/cadence" --seed 1337 --exercise
python -m tools.quality_gate "$dir"
```

The gate reads the two complete passing `results.json` files and checks
the cases against the current suites. The [reviewed policy](quality_policy.json)
records the smoke suite digest, native field counts and one canonical
plan per technique across all profiles. A plan has its low-preset event
count, typed event SHA-256 and explicit list of unmeasured controls.
Every other control must pass. Each run ID can appear only once across
all requested suites.

For each case the gate resolves the current catalog rule ID and rebuilds
the component fingerprints using the same code as the evidence writer.
This includes the profile renderer, technique, contract, parser and
validation code, synthetic roles where applicable, and transport,
receiver and receipt checks for ingest. Two old suites can agree with
each other and still fail this check. Unexpected fingerprint names also
block the gate. Differences identify the suite and case. For example,
a changed parser on `smoke/cadence` calls for a new smoke run. Regenerate
all affected suites before reviewing the new results.

These checks detect component drift. Identical fingerprints cannot date
an observation or authenticate the report. Use trusted, newly generated
inputs and [baseline comparison](#compare-with-a-reviewed-run) to inspect
differences against an earlier reviewed run.

The REP-014 baseline uses one source port per TCP session on both
streams. Older plans with per-record port changes have a different
digest. Review engine and validation component changes before
[refreshing prior evidence](coverage_snapshot.md#plan-a-targeted-refresh).

Generate and check the inputs with the same Python interpreter. The report
records its major and minor version. Python 3.12 changed how `sum` adds
floats. On 3.11 the last control event for REP-023 low at seed 1337 lands
one second earlier, changing the sorted plan. The policy selects the
reviewed `plan_sha256_py311` for this case on Python 3.11 only. It still
requires exactly one digest across all three profiles for a given runtime.
When reviewing that plan, compare both versions with the same preset.
Evidence replay and baseline checks continue to compare the original hash.

The gate independently scores `reference.json` and `unchanged.json`
from the [REP-001 exercise](specificity.md#try-the-comparison-without-lab-data).
Generate both exports in the checkout being reviewed. Earlier
[fixture boundaries](specificity.md#what-the-fixture-measures) can
produce a different input digest and leave the gate inconclusive.
The numeric fixture permits zero missed positives and at most six benign
alerts, the six known scheduled services. A per-entity regression still
blocks the check. These limits apply only to this synthetic example.
Neither an offline pass nor a catalog rule ID establishes live detection.

Read `out/quality.json` in the workflow artifact if the gate ran. Exit 0
means the policy matched. Exit 1 lists measured differences. Exit 2 means
the policy or its inputs could not support a decision. Both nonzero
results fail the job. Earlier workflow failures can stop the job before
this file is created. Inspect the individual suite JSON and JUnit reports
first in that case.

For an intentional change, compare the old and new cases and inspect
their validation reports. Review the actual changed events before updating
`plan_sha256`. Confirm that each profile agrees and that `unmeasured`
only includes controls with a justified `not_run` status. Review selector
counts in `field_coverage` and any smoke suite change before updating
`field_counts` or `smoke_sha256` from `suite_sha256`. Commit only the
reviewed expectations with the change and explain the difference in the
PR. The gate never rewrites its policy. These checks rely on freshly
generated CI inputs and review of changes to the policy itself.

## Match full-catalog TCP receipts

The Monday schedule and manual dispatch add a separate loopback run
for every catalog case. Pull requests still run the smoke suite and
all plan cases. The smoke suite exercises TCP on a smaller set of
entries. A pass there establishes no receipt for other cases.

To reproduce the additional check, first run the [offline CI
policy commands](#enforce-the-offline-ci-policy) above. Continue in the
same shell with the same checkout and interpreter. Allow several minutes
and run one sending process at a time. Replicant uses the built-in TCP
receiver at 127.0.0.1. No external collector or SIEM is involved.

```sh
python -m tools.regression --catalog-receipts --out "$dir/receipts"
python -m tools.quality_gate "$dir" --require-receipts
```

- The receipt matrix uses the same case IDs, profiles, low preset and
  seed 1337 as `--catalog`. Each ingest case measures a fresh plan and
  delivery. The other two suites remain mandatory.
- All three suites must have distinct run IDs. Both catalog suites
  must match the reviewed plan hashes, event counts and control policy.
  Each case must match the active checkout's rule ID and component
  fingerprints. All ingest cases, including smoke, must also match
  the current transport, receiver and receipt code.
- In the workflow artifact, use `receipts/results.json` and
  `receipts/junit.xml` to inspect individual cases. If collection succeeds,
  `receipt-quality.json` records the extended decision, the number of
  receipt cases and `receipt_events` for the full matrix only. The
  standard gate leaves that total null. The workflow stops on either
  a measured failure or an inconclusive review and retains available
  evidence for seven days.

After the receipt gate succeeds, the scheduled and manual runs replay
the receipt packs for [evidence scorecards](scorecard.md). Each profile
must have current plan and receipt evidence for every catalog entry.
The job requests a seven-day warning and a
[30-day history](scorecard.md#review-regressions-and-recoveries).
Find the per-profile reports in `scorecards/` in the artifact. Each job
reads only the packs it created. It downloads no prior evidence and
uses no private pilot files.

Use fresh, trusted summaries. The gate does not authenticate them or
reopen raw captures. A loopback pass leaves live detection unmeasured.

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
