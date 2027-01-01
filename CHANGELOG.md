# Changelog

All notable changes to Replicant are recorded here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Claims that have not been validated against a live vendor build or a real host are marked `[Unverified]`, and stay marked until they are.

## [Unreleased]

### Measure the effect of earlier REP-001 activity on one rule

- [Compare two histories](tools/specificity.md#compare-the-same-rule-on-both-histories)
  with the same rule revision. Check individual losses, recoveries, persistent
  misses, delay, repeats and new benign alerts on synthetic exports.
- [Date both history exports](tools/specificity.md#date-both-history-exports)
  and optionally limit the time between observations. Stale evidence
  withholds a current pass while preserving measured losses.

### Measure ongoing REP-001 positives in both queues

- [Test the primary queue](tools/specificity.md#test-ongoing-positives)
  with matching service and positive histories. The optional trial
  counts misses before and after including the separate review queue.

### Check REP-001 alert priority against earlier traffic

- [Compare two analyst queues](tools/specificity.md#prioritize-alerts-with-earlier-observations)
  in a synthetic trial. CI checks that the primary queue retains all
  positives and every original alert remains available for review.

### Review local evidence across vendor profiles

- Use [`--vendor all`](tools/scorecard.md#compare-all-vendor-profiles) on
  a scorecard to compare technique status and expiration across all three
  profiles and export one suite of follow-up checks. An inconclusive
  review withholds the combined results and export.

### Renew local checks in deadline order

- Add [`--expiring-only`](tools/scorecard.md#renew-the-earliest-deadlines-first)
  to single and multi-profile scorecards. A limited suite now shows
  the deadlines it covers and the first deferred renewal in this mode.

### Export checks from the local scorecard

- [Write a regression suite](tools/scorecard.md#export-the-next-checks)
  for missing plans, missing receipts and expiring pairs. Keep the selected
  preset and transport, limit the batch and review the YAML before use.
  An inconclusive review withholds the suite.

### Track local evidence regressions and recoveries

- [Scorecard history](tools/scorecard.md#review-regressions-and-recoveries)
  reports plan and receipt changes from retained evidence. Scheduled
  and manual jobs include a 30-day window and seven-day warnings.
- Scorecard history now measures seconds by status and the number,
  length and start of gaps in passing local evidence for each check.
- Use [a maximum gap](tools/scorecard.md#flag-a-long-interruption-after-recovery)
  to flag a long interruption even after recovery. Only `--technique`
  and `--also-from` can repeat.
- [Limit recurring gaps](tools/scorecard.md#flag-recurring-gaps) by
  total seconds or number of interruptions per plan and receipt, with
  separate decisions for every requested limit.

### Keep REP-014 sessions stable and rank mapping gaps

- REP-014 now reuses one source port throughout each TCP session on
  both streams. Tier 0 rejects broken flow continuity. Review the
  changed plan digest before refreshing affected evidence.
- [Mapping gaps](tools/mapping_gaps.md) ranks missing native signals
  by measurement dependencies and reach. A Check Point flow check
  exposes split and reused tuples without promoting them to session IDs.

### Check paired scenario plans in CI

- [Scenario regression](tools/regression.md#check-paired-scenario-plans)
  compares each catalog scenario with reviewed stage counts, control
  declarations, tactics, joins and a digest of all planned events.

### Check catalog signal values in offline CI

- The [signal gate](tools/signal_gate.md) checks parsed values on every
  low-preset record, including rows beyond the evidence sample. It reports
  the first faulty line and flags changes to mappings and planned counts.

### Check scenario alert evidence for expiration

- [Date all three inputs](tools/scenario_alerts.md#check-the-age-of-all-three-exports)
  to a SCEN-004 or SCEN-005 comparison. Stale evidence blocks a current
  pass while keeping measured regressions visible.

### Compare rule alerts across multi-stage fixtures

- [Limit first-alert slowdowns](tools/scenario_alerts.md#limit-slowdowns-against-the-baseline)
  on a single scenario or each of three profiles. A missing chain
  leaves the delay comparison unmeasured. Other failures remain visible.

- [Scenario alerts](tools/scenario_alerts.md) checks both revisions
  against verified parser output. The report separates full support
  from partial, mixed and benign alerts on SCEN-004 and SCEN-005.
- [Compare benign source lines](tools/scenario_alerts.md#trace-benign-records-across-revisions)
  to spot changes hidden by equal stage counts. Use `--no-new-benign-hits`
  to reject increases for individual records.
- [Check alert groupings](tools/scenario_alerts.md#check-which-records-were-cited-together)
  to see when the same records are combined differently. The optional
  `--no-new-benign-groups` check flags new and repeated combinations.

### Verify rendered signal values across profiles

- [Value review](tools/value_review.md) compares each planned catalog
  signal to the locally parsed value across all three profiles. It
  checks units, data types and labels. `--require-all` also blocks on
  planned signals without a native mapping.

### Check scenario rule changes across vendor profiles

- [Compare both revisions](tools/scenario_alerts.md#compare-the-same-rule-across-profiles)
  on FortiGate, Palo Alto and Check Point using one SCEN-004 or SCEN-005
  plan. Require a clean candidate on each profile and optionally set
  a common alert delay limit.
- [Trace benign records across profiles](tools/scenario_alerts.md#trace-benign-lines-across-profiles)
  with `tools.scenario_matrix --trace-benign`. See shared, persistent
  and resolved citations even when alert totals stay flat.
- [Check all nine observation times](tools/scenario_alerts.md#date-all-nine-exports)
  against an age limit and an optional maximum span. Expired evidence
  blocks a pass and preserves measured failures.

### Compare normalized scenario exports across profiles

- [Parser comparison](tools/scenario_check.md#compare-all-three-profiles)
  checks SCEN-004 or SCEN-005 exports against the same plan. It groups
  fixes by profile and field and flags comparisons where missing or
  repeated rows prevent a field check.
- [Scenario parser observation times](tools/scenario_check.md#compare-observation-times-across-profiles)
  can withhold a pass when one profile expires or the observations
  are too far apart. The report retains observed mapping faults.
- [Scenario revision comparisons](tools/scenario_check.md#compare-two-parser-revisions)
  link each changed line and field to all affected joins and controls
  across the five scenario fixtures.
- [Date individual exports and revision pairs](tools/scenario_check.md#date-saved-parser-exports)
  to retain measured faults while withholding expired or widely spaced
  passes. Repeated source selections and limits are rejected.

### Check DNS conditions after parsing

- [Multi-sample DNS checks](tools/dns_samples.md) find the NXDOMAIN
  share range or history length that works across selected seeds and
  presets. A parser fault on any profile withholds the shared result.
- [DNS review](tools/parser_check.md#review-dns-conditions) measures
  REP-016 on positive, benign and mixed responses and REP-020 against
  a primed name history. The report separates field faults from missed
  conditions and false matches. Tests now verify the REP-016 draft’s
  minimum mean entropy against seeds 1 through 20 at every preset.
- Reports now include the passing NXDOMAIN share interval and the
  shortest passing history with the source lines that set it. Repeated
  DNS thresholds return an inconclusive result.

### Locate missing and degraded REP-001 observations

- [Compare complete parsed rows](tools/specificity.md#find-gaps-in-parsed-telemetry)
  to the synthetic fixture. Separate warm-up and evaluation loss and
  identify positive cases with fewer than eight exact observations.
- [Trace delays in reaching eight callbacks](tools/specificity.md#check-when-the-eighth-callback-is-available)
  on the standard and ongoing fixtures. A missing early row can delay
  eligibility even when the case retains eight or more rows.

### Check parsed values against the plan

- [Parser freshness checks](tools/parser_check.md#check-plan-and-export-freshness)
  date the plan and each parser export. An expired pass becomes
  inconclusive. Historical field failures stay visible.
- [Parser checks](tools/parser_check.md) compare normalized fields by source
  line for four detection references across all three renderers. Use the local
  parser or a complete offline export. Reports identify missing, duplicated
  and changed records without including raw field values.
- For [sampled plans](tools/parser_check.md#check-a-sampled-plan), supply
  `--full-cef` to check every row of a verified file-only render. This
  includes all 12,800 rows of REP-016 high at seed 1337. The original
  evidence archive stays bounded.
- [Compare parser revisions](tools/parser_check.md#compare-parser-revisions)
  on identical input with `--compare`. The report separates new, recovered
  and persistent faults by source line and field. A passing candidate
  must match the entire plan.

### Test count thresholds in rolling windows

- [Count windows](tools/count_windows.md) checks paired REP-002, REP-003
  and REP-010 fixtures across profiles. It reports missed positives,
  benign matches and the inclusive range separating the sampled groups.
- [Find every passing window length](tools/count_windows.md#find-the-window-range-for-one-threshold)
  for a fixed count with `--window-range`. Trace the limiting rows across
  seeds, presets and profiles or on a single verified parser export.

### Compare rule field requirements across profiles

- [Field review](tools/field_review.md) checks required and optional logical
  fields on one shared plan across all profiles. It distinguishes unmapped
  keys from missing values and reports affected actions by family.
- [Scope a requirement to one action](tools/field_review.md#require-fields-for-specific-actions)
  with `family@action/field`. Reports list action counts for each family.
  A required action with no matching rows leaves the result inconclusive.

### Plan private REP-001 query windows

- Calculate the latest query start, minimum observation end and remaining
  wait from one completed run and its scope. The local helper shares the
  pilot reviewer's timeline and gives no detection credit.
- Withhold query windows and [pilot scoring](docs/detection-specs/pilot-review.md#diagnose-a-failed-or-incomplete-pair)
  when the recorded entity summary differs from the default replay.
  A different host pool could previously look like a parser fault.

### Check one session timeout across independent samples

- [Idle review](tools/mapping_gaps.md#check-a-common-timeout-across-samples)
  identifies the two source lines behind each limiting bound. The
  ordinary ranking rejects repeated seeds or intensities that previously
  left only the final option in effect.

### Test Check Point session grouping with idle timeouts

- [Mapping gaps](tools/mapping_gaps.md#test-idle-timeouts-on-check-point-flows)
  now reports which whole-second timeouts preserve planned groups and
  when tuple reuse makes recovery impossible. Session ID gaps stay open.

### Schedule local renewals from the latest passing requests

- Both [validation reports](tools/validation_report.md#schedule-local-renewals)
  show the first renewal deadline and count due within the warning window.
  The analyst page lists the specific runs to renew, keeping earlier
  results and failures in the inventory.

### Distinguish recovered requests from outstanding failures

- Both [validation reports](tools/validation_report.md#identify-recoveries-and-outstanding-failures)
  identify the latest result of each comparable local request while
  retaining run counts and individual failures. Replaced observations
  alone no longer prompt a refresh.

### Keep newer stale evidence visible

- The [ATT&CK backlog](tools/attack_gaps.md) and
  [refresh planner](tools/coverage_snapshot.md#plan-a-targeted-refresh)
  now use the latest matching completion. A newer stale run blocks reuse
  of an older pass. Ties favor verified failures, then stale evidence.

### Check native CEF fields by record family

- The [regression suite](tools/regression.md#check-fields-on-a-mixed-stream)
  can require different fields for VPN, system and traffic records in one
  case. JSON reports per-field counts and JUnit identifies missing values.
  Matched loopback evidence links now include the logical family.

### Check final REP-001 send records

- Require explicit completion fields, a consistent collector and marker,
  and complete send counters before scoring a private pilot. Missing
  evidence now leaves the affected control inconclusive.
- [Pilot manifests](docs/detection-specs/pilot-review.md#check-final-manifests)
  require generated run IDs and nonblank generator versions. Invalid IDs
  can no longer produce passing pilot results that the Coverage board rejects.

### Correct session identifier mappings and receipt checks

- PAN-OS now maps logical `externalId` to `cn1` for IPS. VPN tunnel IDs
  stay separate. [Receipt checks](docs/offline-detection-validation.md#tier-1-ingestion)
  also verify the planned session value and custom slot label. Refresh
  affected evidence after reviewing the component changes.

### Check parser joins on all five scenarios

- [SCEN-001 through SCEN-003](tools/scenario_check.md#check-scen-001-through-scen-003)
  now support complete offline parser checks and three-profile comparison.
  CI checks every local row, including benign DNS queries.

### Restore missing benign streams in composed scenarios

- REP-002 and REP-005 draw control sources from the full synthetic
  workstation pool when the scenario pins a victim. SCEN-001, SCEN-002
  and SCEN-004 now include those records with `both` or `negative`.
  Recheck older fixtures. The engine fingerprint changes across all
  profiles, including for unchanged individual plans.
- [SCEN-004 parser checks](tools/scenario_check.md#check-scen-004-staging-and-egress)
  verify the ordered host handoff, record times and outbound bytes across
  the chain and both benign workloads.

### Reject ambiguous local observations

- [Local validation](docs/offline-detection-validation.md#tier-1-ingestion)
  rejects duplicate CEF keys, conflicting fixture identities and ambiguous
  timestamps. A second marker can no longer hide an invalid receiver row.
  Review the parser digest change before refreshing earlier baselines.

### Measure REP-022 correlation windows on parsed CEF

- [IPS sequence review](tools/ips_sequence.md) measures the shortest
  ordered span across profiles and checks the reversed control. Offline
  CI exercises the high preset, including its outbound final stage.

### Check every export in a REP-001 rule comparison for freshness

- Add [per-seed observation times](tools/specificity.md#check-the-age-of-every-sample)
  to the comparison across samples. A stale export blocks a current pass.
  The report retains the measured outcome and earliest deadline.

### Verify rule improvements on separate REP-001 samples

- [Compare two revisions across fixtures](tools/specificity.md#compare-revisions-across-separate-samples)
  with disjoint plan seeds. Check misses, timing, repeats and false
  alert reductions on each sample before reporting combined counts.
- [Set false alert limits by role on every sample](tools/specificity.md#limit-each-role-on-every-sample)
  with `tools.rule_panel --max-role-alerts ROLE COUNT`. A single noisy
  sample can fail the comparison even if the total meets its limit.
- [Limit observation spacing](tools/specificity.md#limit-the-time-across-all-samples)
  with `tools.rule_panel --max-skew-seconds`. The report identifies every
  seed and revision at the two ends of the observation window.

### Review rule fields across multiple seeds

- [Rule reports](tools/rule_report.md#check-several-seeds-together)
  now evaluate every supplied seed. Use `--min-groups` to flag samples
  with too few distinct values. Missing actions stay visible by seed.

### Report rule compatibility across profiles

- [Rule reports](tools/rule_report.md) combine field presence, typed
  comparisons, grouping and action filters on a shared synthetic plan.
  Markdown and JSON include suggested changes and optional gaps.

### Review scenario coverage in a local dashboard

- [Stage coverage](tools/stage_coverage.md) shows planned controls,
  measured correlations and field mapping gaps for each profile.
  A separate in-memory stage index lets the report count mixed and
  overlapping records without adding labels to CEF.

### Preview scenario controls by stage

- `scenario show` accepts the run's planning flags and `--json`. Review
  [stage counts and gaps](docs/run-manifest.md#preview-scenario-controls)
  before a paired test and in the scenario manifest. Benign-only plans
  no longer report covered tactics. Scenario previews and runs honor
  an explicit Unix epoch of zero.

### Review offline REP-001 release readiness

- [Relative alert limits](tools/release_readiness.md#limit-increases-against-the-baseline)
  can block a candidate when one shared detection slows down or repeats
  more often. Without shared detections the requested checks stay untested.

- [False alert limits by role](tools/release_readiness.md#limit-false-alerts-by-role)
  can block an offline release when scheduled services, workstations or
  short sequences exceed their individual budgets. Unavailable rule
  evidence leaves the checks unmeasured.

- [Candidate alert limits](tools/release_readiness.md#limit-candidate-delay-and-repeats)
  can block releases for delayed first alerts or repeated alerts per
  detected positive. Missing detections remain a separate check.

- [Release readiness](tools/release_readiness.md) rechecks the plan and
  both pairs of exports. It reports parser faults, synthetic rule
  regressions, misses, benign alerts, stale evidence and untested
  requirements together. Live delivery and detection stay unmeasured.
- [Per-export deadlines](tools/release_readiness.md#date-each-export-separately)
  show which parser or rule observations need refreshing. A stale pair
  no longer hides independent results when individual times are supplied.
- [Limit observation spacing](tools/release_readiness.md#limit-the-time-between-observations)
  to withhold an offline pass when current parser and rule exports
  were measured too far apart. Independent failures remain visible.
- [Check evidence through a planned release](tools/release_readiness.md#check-evidence-through-a-planned-release)
  with `--valid-through EPOCH`. See which plans and exports expire too soon
  and how many seconds each falls short.

### Exercise the REP-001 comparison without lab exports

- Run `python -m tools.specificity out/exercise --exercise` to check unchanged
  results, missed positives, increased benign alerts and missing telemetry.
  The offline regression workflow retains the synthetic exports and reports.

### Check synthetic false alerts by benign role

- Use [`--max-role-alerts`](tools/specificity.md#limit-alerts-by-benign-role)
  with REP-001 scoring or comparison to set separate ceilings for
  scheduled services, workstations and seven-event boundary cases.

### Enforce absolute limits on synthetic misses and false alerts

- [REP-001 scoring](tools/specificity.md#set-absolute-limits-on-misses-and-false-alerts)
  can check a single export or candidate against explicit maxima.
  Unchanged but unacceptable results now fail when limits are set.

### Inventory private REP-001 inputs

- [Check all five pilot files](docs/detection-specs/pilot-review.md#inventory-the-pilot-files)
  and an optional current approval with `tools.pilot_inventory`. The checklist
  reports missing or inconsistent inputs without printing lab identifiers.

### Check the scope of a previous REP-001 pilot before scoring

- The [private reviewer](docs/detection-specs/pilot-review.md#check-the-current-pilot-scope)
  accepts an independent `--current-scope` file. Detect changes to settings
  and revisions before reading the run manifests or alert exports.
- [Coverage](tools/coverage_snapshot.md#optional-private-pilot), scorecards
  and validation reports now use the same scope check. A changed scope
  leaves private pilot evidence unopened. A second read of the recorded
  scope can no longer shorten the approved observation window.

### Prioritize repairs for an incomplete or failed REP-001 pilot

- Add [`--actions-only`](docs/detection-specs/pilot-review.md#prioritize-repairs)
  to the paired review. Keep both verdicts and the exit status while
  listing checks for evidence quality, rule outcomes and alert timing.

### Apply optional limits to paired REP-001 exports

- Check evidence age from the earlier run end, first alert delay and
  repeat alerts. Preserve the measured verdict and show each requested
  check. A later query cannot renew stale evidence.
- [Check a pilot deadline](docs/detection-specs/pilot-review.md#check-the-planned-sign-off-time)
  with `--valid-through` and `--max-days`. The private review reports the
  shortfall and adds a renewal action when the pair expires too soon.

### Check REP-001 alert delays and repeats per entity

- The [offline comparison](tools/specificity.md#check-first-alert-delay-and-repeat-alerts)
  shows changes in first-alert delay and repeat counts for each positive
  detected by both revisions. Optional limits can fail a comparison.
  Single-export scoring now rejects alerts before an entity's first event.
- [Absolute per-case limits](tools/specificity.md#limit-delay-and-repeats-on-each-detection)
  check first-alert delay and repeat counts on individual exports and
  candidates, including newly recovered detections. Repeated limits are rejected.

### Preserve distinct PAN-OS IPS actions

- The [constructed PAN-OS profile](docs/paloalto-cef-reference.md#ips-actions)
  emits `drop` for a logical IPS block and keeps `reset-both` for resets.
  The reviewed schema now checks both on REP-022. Prior PAN-OS evidence
  can be stale after this renderer change.

### Assess detection grouping across vendor profiles

- [Rule portability](tools/portability.md) checks whether required logical
  groups split or merge in rendered CEF and whether native action filters
  can isolate the requested events. Optional gaps stay visible.
- [Check Point management operations](tools/portability.md#recover-a-management-action)
  can recover action distinctions on the sampled plan. Use
  `--use-action-alternatives` to evaluate a checked alternative while
  keeping the original result visible.

### Track REP-001 quality over time

- [Track false alerts by benign role](tools/specificity.md#track-false-alerts-by-role-across-revisions)
  with a separate failure history for each role. The latest checks can
  block even an unchanged or improving revision.

- The [synthetic benchmark](tools/specificity.md#what-the-fixture-measures)
  excludes the final irregular callback consistently across Python
  versions. Re-evaluate both revisions if the fixture digest changes.

- [Relative limits](tools/specificity.md#limit-increases-against-both-baselines)
  flag per-case increases in delay and repeats against the previous and
  first revisions. A comparison without shared detections cannot pass
  those checks.

- [Delay and repeat limits](tools/specificity.md#check-delay-and-repeats-across-revisions)
  track failures and recoveries for each rule revision. Missing alerts
  leave these checks unmeasured. Repeated seed options stop the review.
- [Quality trends](tools/specificity.md#track-changes-across-revisions)
  show recall, false alerts by role, repeats and delays across dated
  synthetic rule exports. Incomparable observations stop the series.
- [Optional limits](tools/specificity.md#check-limits-across-revisions)
  expose repeated misses and false alerts in a flat series. Each limit
  tracks consecutive failures independently.
- [Observation gaps](tools/specificity.md#find-gaps-between-observations)
  show how long evidence stayed expired between tests. An optional
  maximum gap can flag late retests even after the latest result is current.
- [Recurring gap limits](tools/specificity.md#limit-recurring-gaps) can
  flag repeated interruptions or excessive total time without current
  observations, even when every individual gap meets its limit.

### Compare REP-001 rule revisions offline

- The [specificity tool](tools/specificity.md) compares alert changes by
  synthetic entity. A new miss or increased benign alert count flags a
  regression even when totals stay flat. Missing or inconsistent parsed
  rows leave the comparison inconclusive.

### Reject conflicting evidence in offline reviews

- [Pin the reviewed input](tools/regression.md#pin-the-reviewed-input)
  with `--expect-sha256` for scenario, signal and schema comparisons.
  Repeated paths or digests now stop the check. Schema reports identify
  the baseline and any newly written candidate by their file digests.

- The [REP-001 pilot](docs/detection-specs/pilot-review.md) requires
  collector runs. Snapshots, scorecards and validation reports reject
  the recorded scope file as its own current approval, including links.
  Snapshot file errors omit private paths.
- Paired reviews check the actual benign start and its event anchor
  against the positive observation end. Conflicting or missing syslog
  settings also prevent a conclusion. The private review lists the
  [pair issues](docs/detection-specs/pilot-review.md#diagnose-a-failed-or-incomplete-pair).

- Private REP-001 reviews, worksheets, Coverage and specificity checks
  reject repeated JSON keys, including nested fields. A later empty alert
  list can no longer conceal a benign alert. [Review guidance](docs/detection-specs/pilot-review.md#check-the-json-inputs)
  explains how to preserve the original evidence.

### Track evidence deadlines

- [Scorecards](tools/scorecard.md) check plan and local receipt readiness,
  flag upcoming expiration and keep any independent REP-001 pilot result
  separate. Scheduled and manual offline runs retain all three profiles.

### Review runs across directories

- [Combine evidence directories](tools/coverage_snapshot.md#review-several-evidence-directories)
  with `--also-from` in snapshots, scorecards, ATT&CK reviews, refresh
  plans and validation reports. Duplicate run IDs or repeated directories
  stop the review before any output files are written.

### Plan a targeted evidence refresh

- [Refresh planning](tools/coverage_snapshot.md#plan-a-targeted-refresh)
  groups stale evidence by validation request and transport. It suggests
  local validation commands, separates failures from expired results and
  keeps ambiguous requests for manual review.
- [Export a refresh suite](tools/coverage_snapshot.md#export-a-refresh-suite)
  for stale requests and expiring passes. Ingest cases preserve UDP or
  TCP loopback and reject baseline comparisons across transports.

### Track the code behind loopback receipt

- [Coverage](tools/coverage_snapshot.md#check-loopback-send-statistics)
  rejects contradictory loopback targets and sender counters even
  after a pack is rehashed. Recovered TCP sends and UDP size warnings
  retain the independent receipt verdict.
- [Replay](docs/offline-detection-validation.md#deterministic-replay)
  checks the syslog emitter, listener and receipt matcher for ingestion.
  Coverage marks earlier 1.1 ingestion packs stale. Plan checks remain
  independent of changes to these three components.

### Reject inconsistent replay recipes

- [Replay](docs/offline-detection-validation.md#deterministic-replay) checks
  recipe 1.1 against the intact manifest. Missing request fields, conflicting
  controls and duplicate keys can no longer yield a successful replay or
  current Coverage entry. Legacy plans retain their limited integrity status.

### Validation and evidence integrity (2026-12-14)

- Tier 1 compares individual CEF payloads with multiplicity and reports ordering.
  Its JSON samples now contain parsed receiver fields and separate plan links.
  Capture and hashing are streamed. Replay checks the unpacked artifacts separately.
- Web downloads and automatic cleanup use `web-evidence/`. Legacy mixed archives
  remain on disk. Web results reset on selection change and retry.
- Validation distinguishes benign control presence from measured separation.
  The CLI supports `validate --json` and consistently uses exit 3 for usage errors.
- Single-technique manifests now record control selection and progress per stream.
  Cards show the full emission window and the pivot subset. Compressed REP-001
  runs report gap variation. Live CLI and web sends default to current event time.
- REP-020 now pairs known and novel FQDNs after a learning pause. Its seeded
  output and counts change. Registration age remains untested.
- The web installer checks the locked Node engine range. The sample cache evicts
  one least recently used entry at capacity.

### Rerun selected regression cases

- [Select exact case IDs](tools/regression.md#rerun-selected-cases)
  with `--case` in suite or catalog runs. Results identify skipped cases.
  Baseline validation still covers the full source suite before any
  selected case runs.

### Keep regression requirements and measured field counts intact

- The [regression runner](tools/regression.md#compare-with-a-reviewed-run)
  rejects duplicate YAML keys and incomplete field baselines. JSON and
  JUnit identify per-field row count changes even if totals stay constant.

### Detect CEF schema drift in offline CI

- [Schema drift](tools/schema_drift.md) checks every low-preset record for
  field additions, losses, representation changes and custom label drift.
  The workflow retains the differences and requires baseline review.

### Enforce reviewed expectations in offline CI

- The [quality gate](tools/regression.md#enforce-the-offline-ci-policy)
  rejects results from changed components or rule IDs, even when all
  reports agree. Run IDs must be distinct across all requested suites.

- The [quality gate](tools/regression.md#enforce-the-offline-ci-policy)
  checks all low-preset plans on relevant pull requests, plus smoke suite
  fields, control status, receipt fingerprints and numeric alert limits.
  REP-023 uses a separate expected digest on Python 3.11 because one
  control timestamp rounds differently.
- Weekly and manual checks now [match every low-preset plan to a TCP
  receipt](tools/regression.md#match-full-catalog-tcp-receipts), comparing
  identifiers, control measurements and component fingerprints.

### Compare offline suites with reviewed results

- The [regression runner](tools/regression.md#compare-with-a-reviewed-run)
  accepts a trusted `--baseline` report and checks plan hashes, component
  digests, event counts, catalog rule IDs and validation dimensions per
  case. A changed suite requires review before execution.

### Update acceptance checks for the current checkout

- [UAT revision 7](tasks/uat-plan.md) uses the current test results and
  installer matrix. Automated checks compare the plan with CI and exercise
  installer failures in isolated shells. The recorded container results
  and live lab requirements remain separate.

### Align detection references with rendered CEF

- The [detection specs](docs/detection-specs/README.md) identify native
  action keys, login success values, event time units and protocol encodings.
  The draft file and plan examples now reproduce the same CEF with pinned
  presets, vendor and seed. Local checks leave rule outcomes unmeasured.

### Correct timing previews for offline renders

- File-only and dry runs now show the rendered event-time span without a
  collector wait. The CLI, menu and web preview distinguish scheduled sends
  from event timestamps. Offline API projections are zero under both paces.
- The README compares rendered REP-001 callback gaps for duration and
  compression with reproducible file-only examples.

### Fixed (catalog review, 2026-11-10): five foils a rule could separate for free

Review record with seeds, presets and measured values: `tasks/catalog-review-2026-11.md`.
Every guard below was run against the unfixed engine first and failed on seeds 1 to 20 at
all three presets (18 of 18 new cases), then passed after the fix. All measurements are
offline, on the plan. No rule fire has been observed and the launch gate is unchanged.

- **REP-022.** Every noise alert was severity low with action reset, so "any alert above
  low" isolated the chain with no notion of order, and no control tested order at all.
  Noise now carries the severities, levels, actions, directions and signature names of the
  stages the chain uses. A second negative control replays the chain's alerts on one other
  pair with the stage blocks reversed over the same span. Kill-chain order on one pair is
  the only separating feature. The positive stream is byte-identical for a given seed.
- **REP-014.** The business-session foil was 12 records at every preset on a hard-coded
  port 443, one session, against 120, 2880 and 25920 miner records on the miner's own port.
  The 2026-10-07 review listed this in its verdict table and never fixed it. The foil now
  uses the miner's port, session count, record count, cadence and span, and only the byte
  profile differs. Each stream takes half of `max_events`, so a plan above 100,000 miner
  records now truncates where it did not before; the largest shipped preset is 25,920.
  The high preset's plan doubles to 51,840 events.
- **REP-008.** Every known destination sat in 198.51.100.0/24 and every first-seen one in
  203.0.113.0/24, so a subnet match found the novel contacts with no history. Standalone,
  the history now spans both external networks and novel destinations come from their
  union minus the history. Under scenario pinning the previous draw is kept, so SCEN-002's
  stage is still separable by subnet; the entry states that limit.
- **REP-016.** The benign trickle was exactly 12 responses, all NXDOMAIN, a failure ratio
  of 1.00 against the cluster's 0.95 to 0.99, on the ratio feature the Tier 0 contract
  names. The foil is now the same host's ordinary resolver traffic at the cluster's
  volume, mostly NOERROR, with a 2 to 8 percent NXDOMAIN trickle over five repeating
  names. The entry's objective sentence is reworded to match.
  `docs/detection-specs/REP-016.md` is updated with it: the draft spec's own finding on the
  trickle is marked resolved, its figures are measured again, and `min_nx_ratio` moves from
  0.8 to 0.25, because the foil shares the attack's host and a default run puts that host's
  NXDOMAIN share at 0.48 to 0.54. The threshold is a draft judgment for the owner to confirm.
- **REP-007, REP-030.** Attack sources came from one external pool and foil sources from
  the other. REP-007's NAT foil now comes from the attack's pool. REP-030's two streams
  each draw half their sources from each pool, with disjoint sets, so REP-030's attack
  sources change for a given seed. Under scenario pinning both keep the previous draw.
- **REP-012, REP-014, REP-023 (disclosure, no behaviour change).** The foil destination
  comes from the benign external pool and the attack's from the adversary pool. Each entry
  now says so and names it as a lab convention a rule must not key on.
- **REP-028, REP-052, REP-053, REP-054 (text only).** `benign_baseline` said "the same
  number". Each stream draws its count independently from the same preset range, and the
  text now says that.

Guards: `tests/test_foil_parity.py` gains rows for REP-014, REP-016, REP-022 and REP-030,
a pool check on REP-007, and a REP-008 network check. One existing test changed:
`test_rep022_chain_is_buried_in_unrelated_alert_noise` pinned the single-control count.
Two more changed after the merge with main. `tests/test_detection_specs.py` pinned the old
REP-016 trickle (12 records, all NXDOMAIN) and went red as designed; it now measures the
new benign stream and the spec's 0.25 threshold. The REP-016 entropy test in
`tests/test_statistical_fidelity.py` covered the medium preset only, with the low preset
0.07 bits under its 3.5 limit; it now covers every preset with the boundary at 4.0 (foil
3.05 to 3.43, cluster 4.98 to 5.00, 24 seeds).

### Show deadlines in printed evidence reviews

- [Validation reports](tools/validation_report.md#plan-the-next-review)
  list the first expiry by evidence type and warn seven days ahead by
  default. The analyst view also dates each current local run.
- Both reports can date baseline and candidate rule exports separately.
  Repeated `--observed-at` values use the oldest time. Invalid times
  withhold scores and duplicate policy or path options stop generation.

### Prepare two private validation reports

- [False alert limits by role](tools/validation_report.md#compare-false-alerts-by-role)
  now show baseline and candidate counts on both pages and identify
  which benign roles exceed their limits.

- [Candidate limits](tools/validation_report.md#show-candidate-limits)
  in both reports highlight missed cases, false alerts, late detections
  and repeats independently of changes from the baseline.

- [Generate a printable executive brief and an analyst review](tools/validation_report.md)
  from local packs. Both separate stale evidence, loopback receipt, synthetic
  rule comparisons and paired lab results. The analyst view adds run IDs,
  per-run actions and benchmark details.

### Diagnose incomplete REP-001 evidence

- The [private review](docs/detection-specs/pilot-review.md#diagnose-a-failed-or-incomplete-pair)
  reports short observation windows, raw count differences, missing and
  extra parsed rows, duplicate copies and field count mismatches. Input
  errors identify the file and hide unknown field names.

### Compare private REP-001 review decisions

- The [review worksheet](docs/detection-specs/pilot-review.md#compare-normal-and-replicant-assisted-review)
  checks that both methods reviewed the same evidence. It records regression
  catches and distinguishes time to approval from time to withhold. The
  paired evidence report now includes the start of each query window.
- [Compare time to flag and total decision time](docs/detection-specs/pilot-review.md#compare-decision-times)
  on correct, separately timed reviews. Overlapping decisions retain
  their correctness scores and withhold timing differences.

### Prioritize offline evidence by ATT&CK mapping

- [Require time before expiry](tools/attack_gaps.md#require-time-before-expiry)
  on focused plan and receipt pairs. Shortfalls identify the limiting
  measurements and the number of seconds missing for the review.

- [Require current local evidence](tools/attack_gaps.md#require-current-evidence-for-selected-mappings)
  for all entries mapped to selected ATT&CK IDs. The optional check
  identifies missing or stale pairs, reports failures and withholds
  a deadline when evidence is incomplete or unreliable.
- [ATT&CK evidence gaps](tools/attack_gaps.md) ranks local validation
  work by evidence status and selected ATT&CK IDs. The report keeps
  field gaps and parser-only limits visible without assigning live coverage.
- [Export the next checks](tools/attack_gaps.md#export-the-next-checks)
  as reviewable regression YAML. Limit by exact IDs or batch size. Invalid
  evidence withholds export and failed or stale cases stay under review.
- Missing and expiring receipt suites now honor the selected TCP or UDP
  transport. Plan cases omit transport. Repeated transport options stop export.

### Reconcile Coverage claims with individual checks

- Coverage and parser review now [recompute plan checks](tools/coverage_snapshot.md#verify-plan-measurements)
  and verify planned and rendered counts for each control. Rehashing
  contradictory evidence can no longer give it current credit.

- [Coverage](tools/coverage_snapshot.md) marks results from a different
  Replicant version stale. A relabeled plan or a receipt verdict that
  contradicts its checks can no longer appear as a current pass.

### Fixed (coverage freshness)

- [Coverage](tools/coverage_snapshot.md) now ages each run, the paired pilot
  and both scenario joins while the board stays open. Pilot age starts
  at the earlier run completion. Late baselines and older snapshots that
  lack pilot completion times cannot establish a current pilot result.
- The board rejects contradictory run IDs and incomplete pilot identities.
  Scope validation errors no longer print private input values.

### Added (coverage evidence, 2026-12-14)

- The Coverage dossier can read a local snapshot for the selected vendor. It
  separates generation and loopback receipt from owner-supplied pilot evidence,
  flags stale history and lists field gaps and the two SCEN-005 plan joins.
  The checkout helper and format are documented in `tools/coverage_snapshot.md`.

### Check SCEN-005 parser output offline

- [Scenario checks](tools/scenario_check.md) locate missing, repeated or
  changed records across VPN assignments, login hops and file-share flows.
  The fixture includes benign events and supports all three renderers.

### Added (scenarios, 2026-11-10): SCEN-005, unfamiliar VPN source to lateral movement to SMB write fan-out

- **SCEN-005.** REP-046 (unfamiliar VPN source), then REP-018 (login chain), then REP-052
  (SMB write fan-out). It adds Lateral Movement and Impact to the curated chains. No
  technique was added and no vendor profile changed.
- **REP-018 now plans under scenario pinning.** It raised `entity pool is exhausted`
  before, because pinning left one workstation and a path needs several. The composer
  keeps the whole workstation pool in `EntityModel.internal_network`, and under pinning
  the path starts at the victim. Standalone REP-018 output is unchanged.
- **Stage option `source_host: previous-path-end`.** The stage's workstation is the last
  host of the most recent earlier stage that emitted a lateral path. SCEN-005's fan-out
  uses it, so the fan-out leaves from where the lateral movement arrived. Composing fails
  if no earlier stage emitted a path. The default, `victim`, is the previous behaviour.
- **The advisory measures the lateral path and both joins around it**:
  `lateral_path_stage_indices`, `lateral_entry_stage_indices` (the path starts at an
  address an earlier stage's VPN logins were assigned) and `lateral_handoff_stage_indices`
  (a later stage's dominant source is the path's last host). The path is read from the
  emitted traffic legs. The four existing chains report none.
- Limits, also stated in the advisory text. The entry join is an address every VPN login
  in the first stage shares under pinning, so it does not single out the unfamiliar
  login. No username is carried between the first two stages by construction.
- Guards: `tests/test_scen005_lateral_chain.py`, seeds 1 to 20. Positive controls: the
  guards went red with the handoff removed, with the victim-first rule removed, and with
  the workstation pool not kept.
- Web scenario support stays deferred (CHAIN-16). The Rich menu `[a]` and
  `replicant scenario list|show|run` pick the new chain up from the catalog.

### Fixed (scenario pinning, 2026-11-10): the pool rule now holds inside a chain

- The entries above disclosed that a scenario-pinned run kept the old pool split. It no
  longer does. `composer._pin_entities` still narrows `adversary_external` to the chain's
  one adversary, and now keeps the whole pool in `EntityModel.adversary_network`. REP-008,
  REP-007 and REP-030 read it through `adversary_wide`.
- **REP-008 in SCEN-002.** The pinned adversary is held out of the history and is the
  first first-seen destination. The history spans both external networks and the stage
  emits the preset's full `novel_dst` (3 at medium, where a pinned run emitted 1).
- **REP-007 in SCEN-003.** The NAT foil's source comes from the adversary's network.
- **REP-030.** In no shipped chain. Under pinning both streams draw from both networks
  and the pinned adversary is one of the attack's sources.
- Standalone runs are unchanged. **Seeded output changes for SCEN-002 and SCEN-003.**
- Guards: nine pinned cases in `tests/test_foil_parity.py`, run on the composer's own
  pinned model over seeds 1 to 20 at three presets. Nine of nine failed on the unfixed
  code.

### Added (scenario advisory, 2026-11-10): the failed-login to login credential join

- The advisory reports `credential_pivot_stage_indices`: stages with a successful VPN
  login for a user that an earlier stage failed logins for, measured from the composed
  positive events. SCEN-003 reports its REP-011 stage; the other three chains report none.
  When a chain has VPN failures and a VPN login and no shared user, the advisory says no
  credential join was measured. This closes the user-continuity item the 2026-09-08 review
  left open. Limits: the join is username overlap, not evidence of how a credential was
  obtained, and it keys on the VPN action names, so REP-007's `event:system` mode would
  not count. No engine change.

### Changed (README, 2026-10-22): the web UI section matches the operations console

- The README's web UI section gains a tour of the six tabs and the status cells and
  footer. Five stale spots are fixed: `connect --test`'s report is now said to match the
  Collector tab's *Send test log* (there is no connection card); the Coverage paragraph's
  log-type list adds `event:system` and states that its "Rule fire" cell reads `Not visible
  to Replicant`; the validation panel is located in the run workspace's *Full technique
  reference*; and the Terminal screenshot's alt text says 31 techniques, not 26. The
  historical progress entries are unchanged.
- `CLAUDE.md` gains the current web UI contract (silver and red, operations console) with
  six binding rules and the verification method for UI changes. The Factory section's rule
  2 and the weight half of rule 1 are marked superseded, since the current contract puts
  red on the primary action and the active tab. Two present-tense rail mentions gain dated
  notes.

### Changed (UAT plan revision 5, 2026-10-20): the operations console is under test

- `tasks/uat-plan.md` r5. UI-01, UI-03 and UI-04 described the retired Factory shell
  (a Connection card, a catalog rail, a Test button that "returned one line") and are
  rewritten against the operations console; their old text is kept in the Suite D note.
  New WEB-17 runs the dissector, Wire view, Coverage tab and catalog-view guards and is
  executed (49 passed at `8688792`). New UI-09..12 cover the Coverage tab, the Wire view,
  the frame's honest labels and the 390-wide layout; they are manual and open. Round 5
  holds their exit criteria and makes no Go/No-Go claim.
- Same day: the plan's catalog counts still said 26. FR-1, FR-15, CORE-01, CORE-13,
  WEB-03, TUI-01 and the Suite C prompt now say 31 techniques, 31 contracts and 93 Tier 0
  presets, checked against the catalog, `tests/test_validation_contracts.py` and
  `replicant list`. DEF-003 keeps its record with a dated note. No executed result changed.

### Changed (lab runbook, 2026-10-20): the web UI's place in the lab

- `tasks/lab-test-runbook.md` gains "Using the web UI during the lab". The phases stay
  CLI-driven, and the section says why: a web run has no `--no-marker` (a web send to a
  non-loopback collector is always marked, which Phase 1's unmarked parsing must not see)
  and no `--controls` (it always emits the attack and its foil, which Phase 4 needs apart),
  and a web run and a CLI run share one send slot per configuration directory. It names
  where the operations console helps: the Collector tab's path-reporting connect test for
  Phase 0.1, the Wire view for reading a marked run's exact fields and run id in Phases 1.2
  and 3, and the Coverage dossier for the held fields and benign baseline a rule should key
  on. No phase command changed.

### Fixed (web start path builds its plan once, 2026-10-20)

- **A web run no longer builds its plan twice.** `POST /api/runs` built the plan to price its
  pacing, then the worker's Orchestrator built the same plan again before emitting it, about
  1.6 seconds of wasted CPU for REP-004 at high intensity. The preview's plan is now handed to
  the worker (`RunManager.start(plan=...)`, `Orchestrator.run(plan=...)`). Building is pure and
  seeded, so the emitted events are unchanged; the manifest's planned count still matches the
  priced count. The CLI and menu paths never built twice and are unchanged.

### Documentation (UAT round 4, automated cases, 2026-10-20)

- **WEB-07..16 are executed and recorded.** They had been authored and never run as UAT. All
  ten passed against `161ae68`. WEB-08's method asks for a follow-up `/api/config` call its
  named test does not make; that step was run directly and returned 401. The manual browser
  cases UI-07..08 stay open for the owner.

### Fixed (web UI: Wire view byte rows, 2026-10-20)

- **The Wire view's hex dump no longer scrolls sideways or clips its ASCII column.** It drew
  16 bytes per row in a box that is narrower than that row on a phone and also on desktop,
  because the wire shares the evidence band with the readout (445px of the roughly 461 a row
  needs at 1440 wide). It now measures its own box and drops to 8 bytes per row when 16 do
  not fit, with hysteresis so it cannot flap. README screenshots regenerated.

### Documentation (owner decisions, 2026-10-20)

- **The repository is public, and the backlog said otherwise.** `tasks/todo.md` still listed
  "flip repository visibility to public" as open; the GitHub API reports the repository as
  public. Closed with a dated note.
- **Three owner decisions recorded.** The web Operations timeline stays unbuilt behind the
  launch gate; REP-054 keeps its id (no renumber to REP-036); reference detection specs past
  REP-001 stay human-authored.
- **The `technique.fortigate` rename is closed as not-doing.** The backlog called its values
  vendor-neutral; `signature_id` is the FortiOS logid suffix, which the other two profiles
  ignore, so a neutral name would mislabel it.

### Changed (web UI: operations console, 2026-10-19)

- **The web UI reads as a security tool.** Handling banners at the top and bottom
  of every screen (`Synthetic telemetry // lab use only // detection unverified`),
  a top command bar with mono tabs and live status cells (profile, egress, UTC)
  in place of the left rail, a status footer, a darker canvas (`#0c0e10`),
  hairline separation, 4px panels and 3px controls. Field labels take a mono
  capitals voice. Red keeps its roles: primary action, selection, live signal.
- **Coverage board replaces the technique list.** ATT&CK tactics as swimlanes in
  kill-chain order with one cell per technique, the tactics no firewall log can
  express named rather than drawn empty, and a dossier (objective, mapping, held
  and varied fields, benign baseline, parser-only disclosure) that loads a
  technique into the run workspace. The tab is now "Coverage".
- **Wire view replaces the plain event stream.** An event list, the selected line
  dissected into syslog prefix, CEF header and extension with the profile's held
  keys marked, and the same line as UTF-8 bytes; selecting a field lights its
  bytes. Parsed from the emitted line (`webui/src/lib/cef.ts`), never from the
  plan. After a run, the evidence (readout, manifest, wire) sits in a full-width
  band above the form, and the full technique reference spans both columns.
- **Not built: an Operations timeline for scenarios.** It was one of the three
  mocked directions, but web scenario support stays deferred (CHAIN-16) and new
  surface stays behind the first observed rule fire (`docs/roadmap-2026-09.md`).
- `scripts/capture-webui-screenshots.py` takes `REPLICANT_CHROME` and
  `REPLICANT_CHROME_ARGS`, waits for the loaded validation contract instead of a
  title the loading card also carries, and was executed to regenerate every
  README screenshot. Validation tiles wrap long dimension names.
- Design contract: the 2026-10-19 revision in `docs/webui-silver-red-design.md`.

Review of 2026-10-07: a fourth adversarial pass over the whole repository at `ef97905`, scoped to what the three closed reviews had not found. Security decision record: `docs/security-review-2026-10-07.md`. Catalog measurement record: `docs/catalog-review-2026-10-07.md`. Every new guard was run against the unfixed code and observed to fail.

### Security (2026-10-07 review)

- **Linear duration parsing (N-01, Medium).** The whole-string check in
  `parse_duration` was `(?:\d+\s*[smhd]?\s*)+`, whose every optional part can
  match empty, so a non-matching tail backtracked through 2^N splits of an
  N-digit run: 1.2 s at 24 digits, 5 s at 26, about a day at 40, from one
  40 byte authenticated `POST /api/plan`, the web terminal's duration prompt or
  `--duration`. The parser now scans tokens from the end of the previous one
  and is linear. Accepted and rejected inputs are unchanged.
- **A malformed web duration is a 422 (N-02).** `RunBody.duration` carries the
  same validator as the CLI and menu models, so `/api/plan` and `/api/runs`
  name the field instead of answering 500.
- **An over-long output name is a refusal (N-03).** `confined_output_path`
  bounds the name at 255 bytes and turns any `OSError` from the lookup into a
  `ConfinementError`, instead of a 500 from the API and a traceback in the
  menu's output prompt.
- **The session id never reaches a log (N-04).** The terminal's per-client cap
  was keyed on the raw cookie value and the bridge logged the key when it
  refused a session, so the 12 hour bearer credential reached the log ring,
  `/api/logs`, the SSE log stream and the journal. The key is a digest now, and
  the redactor also masks `replicant_session=` and `session:` values.
- **The terminal frame bound is applied before the frame is buffered (N-05).**
  `uvicorn_config` passes `ws_max_size=MAX_FRAME_BYTES`; the bridge's own check
  ran after uvicorn had already buffered up to 16 MiB.
- **Send-lock scope stated correctly (N-06, label).** README and the systemd
  unit said one sending run per host; the lock lives under
  `REPLICANT_CONFIG_DIR`, so the unit (which sets its own) and an operator
  shell hold different slots. Both now say per configuration directory and how
  to make one cap cover both. The code was already honest; the labels were not.
- **N-07 closed by the Tailwind 4 migration below.** `npm audit` had reported
  8 advisories in the frontend's development tree, all reached through
  tailwindcss 3.4.x, with tailwindcss 4 the only fix npm offered. It is now
  zero again.

### Changed (web UI toolchain: Tailwind 4)

- **Tailwind CSS 3.4 to 4.3.** The theme that lived in `tailwind.config.js`
  (type scale, palette tokens, radii, fonts, the `rise` animation) is the
  `@theme` block at the top of `webui/src/index.css`; the config file is gone.
  Tailwind runs as the `@tailwindcss/vite` plugin, so `postcss.config.js`,
  `postcss` and `autoprefixer` are gone too (Lightning CSS inside Tailwind
  handles prefixes). `tailwind-merge` 2 to 3 for the v4 class names. The
  official upgrade tool did the mechanical rewrites (`outline-none` to
  `outline-hidden`, `break-words` to `wrap-break-word`, `tracking-[-0.025em]`
  to `tracking-tight`, `data-[disabled]:` to `data-disabled:`); none changes
  a rendered pixel.
- **Verified as a no-op on the rendered page, not assumed.** Sixteen states
  (six views plus two keyboard-focus states, at 1440 and 375 wide) were
  screenshotted on the Tailwind 3 build and again on the Tailwind 4 build and
  compared pixel for pixel. Fifteen were identical; the one difference was a
  doubled focus ring on text inputs, because v4's real cascade layers let the
  project's unlayered global `:focus-visible` outline outrank the per-control
  `outline-hidden` utility that had beaten it under v3 by specificity. That
  rule now sits in `@layer base`, and the sixteenth state is identical too.
  The log view differs only in its timestamp digits.
- Two v4 preflight changes are deliberately reversed to keep the v3 look:
  buttons keep the pointer cursor, and the upgrade tool's gray-200 border
  compatibility block was dropped in favour of the palette's own `--border`
  rule, which already covered every element.
- The frontend tests that read the type scale (`utils.test.ts`,
  `catalogView.test.ts`) read the `--text-<rung>` tokens from `index.css` now.
  Node 20 remains the floor; Tailwind 4 requires it and nothing older.

### Added (scenarios, 2026-10-07 review)

- **`replicant scenario run --controls {positive,both,negative}`.** `compose()`
  dropped every negative-control event, so a scenario run was attack-only, the
  one condition the catalog header says lets any detection score perfectly.
  The default is `positive`, so every existing run, manifest and advisory means
  what it meant. `both` composes each foil-emitting stage's benign foil onto the
  same timeline; `negative` is the foils alone. Stage statistics and the
  advisory describe the attack stream only; the advisory says when foils are on
  the wire; the scenario manifest records `controls` and `negative_event_count`.

### Changed (labels, 2026-10-07 review)

- README's FortiGate badge read "verified". The golden lines it refers to are
  `[Constructed]` from Fortinet's published field rules and confirmed CEF
  examples, not captured from an appliance, and the reference still carries
  `[Unverified]` on some extension keys. The badge now says "golden-line
  checked" and the prose says what the oracle is. The maturity note two lines
  above it was already honest.
- README's safety model now states the reputation blind class in one place:
  synthetic entities are on no threat list, so reputation, Tor, newly
  registered domain feed and certificate reputation detections are out of
  scope by design, and no catalog entry claims them. Round 4 of the catalog
  research asked for this note; it had not been written.
- The systemd unit's comments said the catalog and frontend load by
  repository-relative path. They ship inside the package since v0.3.1.

### Added (detection specs, 2026-10-19): phase 2 drafts for REP-011, REP-016, REP-020

- **Three reference detection specs, drafted for owner review** (roadmap item 8,
  phase 2, the parser-only techniques). Each carries a `Status` row saying it is
  machine-drafted and not final until the owner rewrites or signs it, lists its
  judgment calls, and states sharply what a green result does not prove. Every
  threshold is tied to a measured plan (20 seeds at each preset) or a catalog
  preset, and the spec guards now check each draft's cited presets.
- **REP-011** needs a lab-supplied distance table for its four fictional country
  tags. The spec derives the distance each preset needs to exceed 900 km/h from
  the measured gap between logins.
- **REP-016** keys on distinct failing names, NXDOMAIN share and mean label
  entropy. Finding recorded in the draft, not fixed here. The benign trickle is
  12 NXDOMAIN-only records at every preset, so its NXDOMAIN share is 1.0, and the
  share clause does not separate it from the attack.
- **REP-020** cannot be cleanly run in a lab today, and the draft says so. Every
  history name is itself queried once by one host, first contact follows within
  2 to 18 seconds, and no known name is queried afterwards. A SIEM that has not
  seen the history fires on all of it, and a plain time cutoff scores as well as
  novelty logic. Two new tests pin both findings to the engine, so a fix turns
  them red and forces the spec to be rewritten.
- Positive controls. A wrong preset in each draft failed its citation guard; a
  13-record trickle failed the REP-016 finding guard on every preset; a re-queried
  known name failed the REP-020 finding guard.
- `docs/detection-specs/README.md` counted 27 techniques; it now says 31.

### Changed (lab runbook, 2026-10-19): `tasks/lab-test-runbook.md` matches the code again

- **The parsing phases would have run marked.** Since v0.10.0 a non-loopback
  send carries the synthetic marker by default, and the runbook still said to
  leave out `--mark-synthetic` to get an unmarked line. Those commands now pass
  `--no-marker`.
- **Each lab command took about four hours.** Sending defaults to
  `--pace plan`, and REP-001 spans 240 minutes, so the runbook as written cost
  more than a day of lab time. Every command outside the timing phase now
  carries `--duration`, which keeps the interval a cadence rule reads; the
  Phase 4 pilot emits 16 callbacks in 15 minutes against the reference spec's
  minimum of 8.
- **Phase 4 said REP-001 has no foil.** It has had one since before the
  runbook was written; 26 of 31 techniques emit one. The pilot pair is now
  REP-001 attack, then REP-001 foil.
- **Phase 1.3 could not produce 39947.** It ran REP-007 at low, which emits
  only the confirmed 39426. It now names one short run per `[Unverified]` ID:
  54803, 39947, 32001 and 44547. The UAT plan's SIEM-10 row carries the same
  correction as a dated note.
- The offline pre-flight now rehearses the exact Phase 4 pair, and it was run
  verbatim on `main` with an isolated config directory: `validate` pass, 98 of
  98 lines marked with one run id, 0 on the plain run, controls 32 = 16 + 16.
  Every lab command was parse-checked with `--no-send`; nothing was sent.

### Added (verification, 2026-10-19): catalog-wide statistical fidelity

- **Every technique's attack stream is measured against its own catalog
  entry** (roadmap 2026-09 item 6). v0.10.0 shipped item 6 as four checks on
  REP-001, REP-004 and REP-016; the title promised each technique.
  `tests/test_catalog_fidelity.py` measures at least one `distributions` claim
  for each of the 26 entries that predate the dedicated per-technique files, at
  every preset over five seeds: interval and jitter envelopes, byte bands and
  ratios, preset counts, port sets, label lengths, entropy and qtype mix,
  ordering and joins. The five newest entries are measured by their own files,
  which the suite checks exist. A completeness guard fails when an entry is
  added with neither.
- One claim is stated as not measurable rather than dropped: REP-011's
  "> 900 km/h", because the GeoIP tags are fictional countries with no
  coordinates.
- Positive controls: REP-001 jitter tripled, REP-004 qtype weighted to A,
  REP-023 bytes widened and REP-018's entry join removed each failed all 15 of
  that technique's cases; removing REP-030 from the registry failed the
  completeness guard.

### Fixed (catalog foils, 2026-10-19): REP-018's star enters by VPN

- The chain began with a VPN tunnel-up and the admin-star foil had no VPN
  record, so "the stream contains a VPN login" separated them on 60 of 60
  seed-presets, a feature the contract does not name (it names path shape and
  identity transition). The star now enters by VPN too, from the chain's
  external pool with a drawn address, and its `tunnelip` is the star's source.
  The attack stream is byte-identical. Guards in `tests/test_foil_parity.py`
  assert equal record families and the shared pool and join; both failed on
  every preset against the unfixed builder.

### Fixed (catalog, 2026-10-19): REP-018's entry login joins the chain

- The suite's first run found that REP-018's entry VPN login named no inside
  address, so the path a rule follows began at hop 2 and "a login into hop 1"
  was not observable. The tunnel-up now carries `tunnelip` = hop 1, which is
  the `src` of the next login, the same join REP-011 gained on 2026-10-07.
  No random draw changed, so every other field of every plan is identical; the
  vendor keys are the existing `[Unverified]` optional ones and no golden line
  moved.

### Fixed (catalog follow-ups, 2026-10-07)

- **REP-022's exfil stage leaves the victim.** The high preset's fifth stage,
  an `HTTP.Large.Outbound.Transfer` alert mapped to T1041, rendered with
  `direction=incoming` on the adversary-to-victim pair, the shape of one more
  inbound hit. It is now the same pair reversed: src the victim, dst the
  adversary, direction outgoing, on all three vendors (PAN-OS zones follow the
  flow, Check Point derives it from dst). The catalog's `cef_fields_held` for
  REP-022 is empty now, because the held thing is the unordered pair and the
  schema cannot say so; src and dst are varied with the reversal explained.
  Guard red on 20 of 20 seeds before the fix.
- **SCEN-003 has its join key.** Every REP-011 tunnel-up carries the address
  the VPN assigned to the session (`tunnelip`, from the internal host pool).
  Under scenario pinning that is the victim, so a rule can pivot `duser`, then
  `tunnelip`, then the beacon's `src`; the advisory names the pivot when it
  matches, and the coverage data carries `vpn_pivot_stage_indices`. Rendered
  as `FTNTFGTtunnelip`, `PanOSPrivateIPv4` and `office_mode_ip`, each
  `[Unverified]` as a key name and each optional, so the golden lines are
  unchanged. REP-011's `cef_fields_varied` lists the new field.

### Fixed (catalog foils, 2026-10-07 review)

Record: `docs/catalog-review-2026-10-07.md`. A measurement pass over seeds 1 to
25 at every preset found eleven of twenty benign foils separable on a constant,
a copied value, a hard-coded port or parent, or a count ceiling that did not
scale with the preset, and two in every seed on one feature. Every positive
signal held; the foils were the defect, the class v0.7.0 named. The fix pattern
is one rule: **the foil draws from the attack's own distributions and scales
with its parameters, preserving only the discriminator the catalog names.**
`tests/test_foil_parity.py` pins it as a per-technique table of checks over 20
seeds at 3 presets; every check was run against the unfixed engine and failed.

- **REP-024** the sanctioned-proxy foil copied its bytes verbatim while the
  relay's legs carried a 3% forwarding draw, so foil pairs were byte-identical
  in 20 of 20 seeds and attack pairs never. Both share the draw; the foil's pair
  count now equals the relay's instead of a cap of 20.
- **REP-020** novel names were bare `<label>.invalid` against a baseline under
  one parent, so "not under the baseline parent" scored perfectly. Both draw
  from the same parent pool with the same label envelope; nothing resolves.
- **REP-002, REP-003, REP-010** foil volume was divided over a hard-coded 16
  sources, so at medium and high the foil was itself a scan (250 ports per
  pair, 256 hosts per source, 63 denies per source per minute). Each builder
  now derives the source count from a declared benign ceiling (10 ports, 10
  hosts, 5 denies per minute), the catalog states it, and the guard checks the
  text. REP-002's `gap_ms` parameter is removed: event time is integer seconds,
  so it was accepted and had no effect.
- **REP-005** history windows carried one constant byte value on an exact
  grid. Every window now draws per-session bytes and in-slot jitter.
- **REP-019** the foil was one source on port 445 at fixed spacing. It is now
  as many sources as the probe pool, on the probe port set, at the attack's gap
  distribution and total volume.
- **REP-018** chain and star legs were different constants and the star was
  always 3389. They share one byte, duration and port draw.
- **REP-012** the update-check foil had its own bytes, duration and (at low)
  interval. It uses the beacon's interval, port, byte envelope and duration
  draw, keeping the jitter parity that already existed.
- **REP-013** the server baseline was 12 constant accepts. Servers now probe
  `fanout` targets per generation with the worm's own accept/deny split and
  draws; the source-growth property is unchanged and still asserted.
- **REP-007** the NAT foil at high was 4 events against 401. It carries half
  the attack's pair count.
- **REP-023** the catalog claimed destination count could not separate the
  streams; it could (1 destination against 89 to 184). The text now names
  destination count, per-pair session count and timing regularity as
  legitimate discriminators, and the foil is irregularly timed.
- **Labels.** REP-013 adds T1021.001 (its high preset is RDP); REP-022 adds
  TA0010 and T1041 (its fifth stage is an outbound-transfer alert, whose
  `direction` is still `incoming` and is a recorded follow-up); REP-008 and
  REP-020 state that T1583 is the adversary-side anchor; the header's
  Credential Access count is 2.

### Fixed (vendor profiles, 2026-10-19): inbound traffic direction on PAN-OS and Check Point

- **PAN-OS rendered every traffic record as egress.** An inbound session
  (REP-021, REP-043's inbound stage, REP-053) carried `cs4=trust cs5=untrust`,
  the egress interface pair, and the egress `sourceTranslatedAddress`. It now
  carries `cs4=untrust cs5=trust`, the interfaces swapped, and no source NAT.
  The destination NAT a real inbound session would carry is not emitted.
- **Check Point said every session entered from the internal zone.** An
  inbound session now renders `inzone=External`.
- FortiGate already rendered the reversed pair and is unchanged. No golden line
  is inbound, so no golden line moved; the inbound shape on both vendors is
  `[Unverified]`. Guard: `tests/test_inbound_direction.py`, real plans at every
  preset; with the fix reverted, all 18 PAN-OS and Check Point inbound cases
  failed.

### Added (catalog, 2026-10-09): REP-046, VPN login from an unfamiliar source network

- **REP-046, VPN login from an unfamiliar source network** (Initial Access,
  T1078 and T1133; UC-030). The fifth entry under the tactic-gap rule and the
  round-4 proposal of the same id, built as its hard case: a first login from a
  network absent from the user's history violates no velocity constraint, so
  REP-011 cannot fire on it. Two self-contained populations of users, disjoint
  by name, each with a compressed history (REP-008's convention, stated in the
  run summary) in which every user logs in from a primary and a rarely used
  secondary network. In the window the attack user logs in from one fresh
  address in a network another user uses and the attack user never has.
- **The foil is the user's own rarely used network.** The foil user logs in the
  same number of times from one fresh address in that user's own secondary
  network, which one other user also uses. A new address, a rare network, a
  network the organisation has seen and a network another user uses are true of
  both logins; only per-user network novelty separates them, and
  `tests/test_rep046_unfamiliar_vpn_source.py` asserts every one of those
  verdicts over 20 seeds at 3 presets. The round-4 proposal's foil (other users
  travelling) was set aside because it differs from the attack on nothing; the
  base-rate point it made is in the transferability note instead.
- **Honest about the granularity.** Networks are /28s of one documentation /24,
  because all logins must come from one pool and the documentation ranges hold
  three /24s. No country tag is emitted: the entry needs no GeoIP. The id is
  REP-046 and the use case UC-030, because round 4's UC-028 was since taken.
- **No vendor profile changed.** The login is the existing tunnel-up on all
  three vendors. A `newsrc` diagram glyph is added because the `newdest` glyph
  is labelled "new dst".
- **Catalog id rule clarified.** An entry built from a triaged proposal keeps
  that id (REP-028, REP-046). REP-054 was built from round 3's REP-036 and
  should have kept it; the catalog header records that, and renumbering is the
  owner's call.
- Built behind the launch gate in `CLAUDE.md` by the owner's decision; the gate
  is unchanged.

### Added (catalog, 2026-10-09): REP-054, internal data staging fan-in, and SCEN-004

- **REP-054, internal data staging fan-in** (Collection, T1074.002; UC-029).
  The fourth entry under the tactic-gap rule and the first under Collection,
  which carried nothing. Many distinct internal sources (the target pool) push
  accepted tcp/445 sessions onto one staging host from the workstation pool
  inside the window (6 to 12 sources at low, 40 to 80 at high), each session
  out-heavy with acknowledgements at 1 to 5 percent of the payload. The mirror
  of REP-052's topology. The byte ranges are a design choice, marked
  `[Inference]` in the entry, and the entry says no peer-reviewed flow detector
  is cited: its anchor is the ATT&CK technique and the round-3 topology
  argument.
- **The foil is a nightly backup fan-in onto a backup server** in the server
  pool: same source count range from the same pool, same sessions per source,
  same byte and duration draws, same irregular timing. The destination's asset
  role is the only separating feature, and the catalog says plainly that
  standalone, nothing distinguishes staging from backup except where the data
  lands. `tests/test_rep054_staging_fanin.py` measures parity over 20 seeds at
  3 presets.
- **SCEN-004, staging fan-in to bulk exfil.** REP-054 at medium, then REP-005
  at high in the next off-hours window. Under scenario pinning the staging
  host is the victim and the exfil leaves from the same host, so the chain's
  analytic is the phase transition rather than either stage's volume. The
  advisory now measures that join: `staging_pivot_stage_indices` lists a stage
  the victim dominates as destination when a later stage carries the victim as
  source, the through-line names it, and the correlation section states that
  the host that collected the data becomes the host that sends it. A chain
  with the fan-in alone carries no pivot, which a guard asserts.
- **No vendor profile changed.** The push is the existing `traffic:forward`
  accept on all three vendors. A `fanin` diagram glyph is added because the
  fan-out and inbound glyphs both draw the wrong picture.
- Built behind the launch gate in `CLAUDE.md` by the owner's decision; the gate
  is unchanged.

### Added (catalog, 2026-10-08): REP-053, internal reflector abused for amplification

- **REP-053, internal reflector abused for amplification** (Impact, T1498.002;
  UC-028). The third entry under the tactic-gap rule and the third
  network-visible Impact technique. The firewall sees the reflector's side of
  a reflection attack: inbound udp sessions on 161 (low) or 123 (medium, high)
  from one spoofed external source to one internal server in the server pool,
  each a 60 to 240 byte request answered with a reply 6 to 500 times its size
  by preset. The interface pair is reversed, as for REP-021.
- **The cap statement is on the entry's face.** Safety rule 4 caps events per
  second, so a flood is never expressed as rate here and a run never produces
  a rate spike; the signal is bytes per session only. The round-3 triage made
  this the condition for building the entry, and
  `tests/test_rep053_reflector.py` asserts the statement is present.
- **The foil differs from the backlog sketch.** The sketch had many clients
  with symmetric replies, which differs from the attack on two features
  (ratio and client concentration). The foil is one chatty client (a
  monitoring poller) against the same server with the same session count
  range, request sizes, durations and irregular timing, replies between 0.8x
  and 1.25x; the per-session reply-to-request ratio is the only separating
  feature. Both sources come from the same external pool so pool membership is
  not a free reputation feature. The guard measures count, request-size and
  duration parity and the ratio separation over 20 seeds at 3 presets.
- **No vendor profile changed.** The session is the existing inbound
  `traffic:forward` accept; `_steady_accept` gained a `proto` keyword (default
  TCP) and the engine's port map names `NTP` and `SNMP`, so `FTNTFGTservice`
  reads as the service rather than `tcp/123`.
- **Web UI:** a `reflect` diagram glyph (one source, a thin request line in, a
  thick reply line out, no rate drawn) because neither the inbound-scan nor the
  outbound-volume glyph tells this story.
- Built behind the launch gate in `CLAUDE.md` by the owner's decision; the gate
  is unchanged. Research citations are `[Unverified]` as quoted from memory.

### Added (catalog, 2026-10-08): REP-052, ransomware-like SMB write fan-out

- **REP-052, ransomware-like SMB write fan-out** (Impact, T1486; UC-027). The
  second entry added under the catalog's tactic-gap rule and the second
  network-visible Impact technique. One workstation opens accepted sessions on
  tcp/445 to many distinct internal file servers inside the window (8 to 15 at
  low, 60 to 120 at high), every session large in both directions with out at
  least in, because each file is read and written back. The write-to-read ratio
  is a design choice, marked `[Inference]` in the entry; no capture was
  measured. The foil is the same fan-out from a software-distribution server,
  so the source's asset role is the only separating feature;
  `tests/test_rep052_smb_fanout.py` measures share count, sessions per share,
  bytes, ratio, duration and timing parity over 20 seeds at 3 presets. A backup
  pull was considered as the foil and set aside because it differs on two
  features, role and direction, and a foil may differ on only the one the
  catalog names. `--duration` sets the window and keeps the share count; the
  engine's ceiling binds the count, never the window.
- **Disclosed limit, stated in the entry.** A firewall traffic record carries
  sessions and bytes, not file operations. The published SMB-traffic ransomware
  detectors the entry cites key on file-level overwrites and deletes, which this
  family cannot express, so the records exercise the session-level aggregation
  only. The research citations are `[Unverified]` as quoted from memory.
- **`server_hosts` entity pool** (`EntityConfig.server_subnet`, 10.20.2.0/28):
  infrastructure servers, disjoint from every other pool, so "server role" is
  decidable for every emitted address. The manifest's entity summary carries
  its size.
- **No vendor profile changed.** The fan-out renders as the existing
  `traffic:forward` accept on all three vendors, so no golden line moved and no
  `[Unverified]` key was added.
- The id is REP-052 because REP-029 through REP-051 are named by the triage
  records for the proposals they describe; the catalog header states the rule.
- Built behind the launch gate in `CLAUDE.md` by the owner's decision; the gate
  is unchanged.

### Added (catalog, 2026-10-07): REP-028, firewall admin-plane abuse

- **REP-028, firewall admin login from an unexpected source and config-change
  burst** (Defense Evasion, T1562.004 and T1078; UC-026). The first entry added
  under the catalog's tactic-gap rule: Defense Evasion carried one technique
  as a secondary tactic and nothing used `event:system` as a primary family.
  One successful administrator login from a workstation outside the management
  pool, then a burst of configuration changes (weighted over `firewall.policy`,
  `system.admin`, `log.syslogd.setting`, `system.interface`,
  `firewall.address`, `vpn.ssl.settings`; Edit, Add, Delete) by that account
  from that source inside the window. The foil is the same burst from a
  management jump host under the on-duty administrator, so the source's asset
  role is the only separating feature; `tests/test_rep028_admin_plane.py`
  measures count, vocabulary, mix and timing parity over 20 seeds at 3 presets.
  `--duration` sets the window and keeps the count. Prevalence basis is the
  2024/2025 campaign against internet-exposed FortiGate management interfaces,
  cited in the entry with an `[Unverified]` marker on the quoted title.
- **Configuration-change record on all three vendors.** FortiGate
  `event:system` with Signature ID `44547` and `FTNTFGTcfgpath` and friends;
  PAN-OS as a `CONFIG` log with `PanOSCommand` and the path in `cs2`; Check
  Point as a management audit record with `operation=<action> Object` and
  `object_name`. Each is `[Unverified]` against a live appliance, like the
  other unverified keys in the references, and no golden line changed.
  `FTNTFGTcfgpath` joins the catalog's signal vocabulary in every profile map
  and the evaluator.
- **`mgmt_hosts` entity pool** (`EntityConfig.mgmt_subnet`, 10.20.1.0/28):
  management jump hosts, disjoint from every other pool, so "outside the
  management pool" is decidable for every emitted address.
- Built behind the launch gate in `CLAUDE.md` by the owner's decision; the
  gate is unchanged and nothing here observes a rule fire.

### Added (catalog discovery and authoring)

- Local web catalog filtering now includes reviewed search aliases and each
  technique's objective, alongside the existing IDs and names. Aliases ship in
  the packaged catalog and are exposed by the catalog API.
- A separate source-checkout companion, `python -m tools.typesafe_authoring`,
  suggests catalog techniques (`find`) and reviews coverage claims (`review`).
  It previews its request by default; only explicit `--live` uses TypeSafe and
  the `TYPESAFE_API_KEY` environment variable. Results remain human-reviewed
  suggestions, with catalog evidence and uncertainty visible. It is outside the
  packaged runtime and refuses live use from a confined web terminal.

Review of 2026-09-26: 24 confirmed defects across the web layer, the send path and the engine, found against `1d517fb` and each reproduced before it was fixed. Every new guard was run against the reverted fix and observed to fail. Web decision record: `docs/security-review-2026-09-26.md`.

### Security (web layer, 2026-09-26 review)

Decision record: `docs/security-review-2026-09-26.md`. Each guard was run against
the reverted fix and observed to fail.

- **One validation at a time, never beside a run (H-01).** Twelve concurrent
  REP-004 high validations OOM-killed the server; each peaks at about 830 MB.
  `/api/validate` now answers 409 (`validation_in_progress` or
  `run_in_progress`) instead, and a run is refused while a validation holds the
  slot. Plan pricing, samples and validation share one bounded build gate
  (at most four waiting, 503 past that).
- **Evidence packs are pruned (H-01).** The web server keeps the newest
  `--evidence-keep` packs (default 20) under `manifests/evidence/`. Only
  run-id-named entries are candidates and symlinks are never followed.
- **Request bodies are capped (M-02).** Over 64 KiB, declared or chunked, is a
  413 before the body is read, and an unauthenticated `/api` write is a 401
  before its body is read. A 400 MB unauthenticated POST used to reach about
  1.3 GB RSS.
- **The terminal child gets a minimal environment (M-03, web half).** It no
  longer inherits the server's environment, and it always runs with
  `REPLICANT_WEB_CONFINED=1`.
- **The terminal default follows reachability (M-04).** Off whenever a
  non-loopback `--allowed-host` or any `--collector-allow` is configured, not
  only on a non-loopback bind. `--enable-terminal` still overrides.
- **Connect tests are metered and destinations can be restricted (M-05).** 10
  per session per minute and 30 per server (429 with `Retry-After`). New
  `--collector-allow CIDR[:PORT]`, repeatable, enforced on connect tests and on
  sending runs from the web API; unset keeps today's behaviour with a startup
  warning. Failed and refused connect tests keep their verdict but no longer
  return exception text.
- **Web `tls_cafile` is a file name in `<config>/ca/` (L-06).** A path, a
  symlink or anything outside that directory is refused with one generic
  message. The run form's CA field now says so.
- **Abandoned run reservations expire (L-07)** after 60 seconds instead of
  holding the single-run lock until restart.
- **A non-ASCII token is a 401, not a 500 on every route (L-08).**
- **The per-client terminal cap cannot be dodged with `X-Forwarded-For` (L-09).**
  It is keyed on the browser session, and uvicorn trusts forwarded headers only
  from `--forwarded-allow-ips` (none by default).
- **Live event streams are capped** at 16, run and log streams together (429).
- **The systemd unit is sandboxed (L-10).** `ProtectSystem=strict` with only the
  config, manifests and out directories writable, so the code and venv are
  read-only; `PrivateDevices`, kernel and proc protections, no capabilities,
  `RestrictAddressFamilies`, a `@system-service` syscall filter, `UMask=0077`,
  `MemoryMax=1536M`, `TasksMax=256`. `systemd-analyze security` 8.4 to 1.2.
  `scripts/verify-systemd-unit.sh` asserts the sandbox and opens a real PTY
  under it.

### Added (web)

- `replicant web --collector-allow CIDR[:PORT]` (repeatable).
- `replicant web --evidence-keep N` (default 20).
- `replicant web --forwarded-allow-ips IP` (repeatable).
- A `sends to` line in the web startup banner.

### Changed (web, operator-visible)

- A web caller's `tls_cafile` must now be a bare file name inside
  `<config>/ca/`; a path that used to work is refused. Move the bundle there.
- The unit's writable paths are `/opt/replicant/.config`, `manifests` and `out`
  only. A deployment that wrote elsewhere under `/opt/replicant` must add it to
  `ReadWritePaths`.
- A loopback bind with `--allowed-host proxy.example` no longer has a terminal
  tab unless `--enable-terminal` is given.

### Fixed (send path and CLI, 2026-09-26 review)

- **Plan pacing spreads events that share a second across that second.** `eventtime` is integer seconds, and every event of a second was planned at its start, so REP-004 medium at `--speed 10` left as up to 120 datagrams back to back at the rate floor (6766 of 7000 gaps under 1ms, 146 datagrams per 100ms). The k-th of n events in one second is now planned at `k/n` into it (`replicant/core/pacing.py`). Each event still leaves inside its own second, so the plan-pacing invariant holds, and the rate floor still applies on top.
- **The emit loop no longer drifts permanently late.** It resynchronised the schedule whenever it fell one rate interval (0.5ms) behind, which ordinary render and send cost tripped on every dense stretch, pushing the rest of the run later (1.24s late after 15s at `--speed 10`). The resync bound is now `max(1.0s, interval)`; below it the loop catches up at the rate floor, above it a real stall still moves the run later without squeezing what follows. The floor is still measured against the previous actual send and the catch-up check against the plan deadline.
- **The RFC 3164 header timestamp is UTC by default.** It was host local time with no zone, so a collector reading it as UTC saw events from a Dubai host four hours in the future. New setting `syslog_timezone` / flag `--syslog-timezone {utc,local}` (default `utc`), and `syslog_format` / `--syslog-format {rfc3164,rfc5424}` (default `rfc3164`); RFC 5424 writes an explicit offset. Both are recorded in the run and scenario manifests.
- **`--pace burst` sends of future-dated events are named.** With `--anchor now`, burst delivered a four hour plan in seconds stamped up to four hours ahead and nothing said so. A warning now goes to stderr before the run and into the manifest's new `notes` list whenever any event would reach the collector more than 60s ahead of its own send time; the menu shows it before "Start run?".
- **The Rich menu asks for the event-time anchor** (`now`, `default`, an epoch, or ISO-8601; same meaning as `--anchor`). Menu live sends carried event times about 438 days old.
- **Invalid menu input re-prompts instead of a traceback.** `banana` for a duration and `inf` for a speed raised an uncaught pydantic `ValidationError` out of the menu.
- **`replicant connect --test` and the menu `[c]` flow use the real probe** (`probe_collector`, as the web card does) and print the full report: verdict, what happened, the path, what it proves and what it does not. The old path printed `test log sent` and exited 0 for a UDP datagram to a closed port. `connect --test` now exits 1 when the verdict is `refused`, `failed` or `name_not_resolved`, and 0 for `sent_unconfirmed` or `handshake_ok`.
- **The CLI and menu print the source -> destination path before sending**, on stderr: source address, destination (with the resolved address for a name), interface, and on-link or next-hop gateway. WARNING and above from `replicant.*` loggers now reach stderr through a real handler; the gateway-route warning used to arrive only through Python's `lastResort` fallback.
- **The gateway-route check runs for hostnames and IPv6.** `route_for` received the configured host verbatim, so `localhost`, any DNS name, `::1` and `2001:db8::1` all skipped it. It now gets the resolved address, and IPv6 routes are read from `/proc/net/ipv6_route` (Linux; None elsewhere, reject routes ignored).
- **A dropped TCP or TLS collector is reconnected.** A `BrokenPipeError` used to end the run. The emitter now reconnects with a bounded backoff (0.5s, 1s, 2s) and sends the failed record once more; `send_stats` gains `reconnects` and `resent`. If all three attempts fail the run ends with the error as before. Limitation stated in `docs/run-manifest.md`: TCP has no application acknowledgement, so records the kernel accepted before the peer closed can still be lost silently.
- **SIGTERM finalizes the manifest.** `systemd stop` and `docker stop` left it `status=running`, `ended_at=null`, identical to a crash. `replicant run`, `replicant scenario run` and menu runs now route SIGTERM to the kill switch, finalize as `stopped`, restore the previous handler, and exit 143.
- **A header-unsafe syslog hostname is refused.** `Settings.hostname` is validated (1 to 255 of letters, digits, `.`, `-`, `_`, `:`; no whitespace or control characters) and a bad value in `config.yaml` is a one-line CLI error. CR and LF in CEF header values become a space in the serializer; no golden line changes.
- **The web terminal's menu is confined.** With `REPLICANT_WEB_CONFINED=1` (set by the PTY spawner) the menu writes output only to `<manifest_dir parent>/out/<basename>` and refuses symlinks, accepts a TLS CA bundle only by file name from `<config dir>/ca/`, and does not save collector profiles. The shared logic is `replicant/config/confine.py`.
- **UDP size checks use the family-correct figures.** The fragmentation warning uses 1452 bytes for IPv6 (1472 for IPv4), and a record above the UDP maximum (65507 IPv4, 65527 IPv6) is refused with an error naming the record number and the fix instead of a raw `EMSGSIZE` traceback.
- Scenario manifests now carry `send_stats`, like run manifests.

### Added (2026-09-26 review, send path)

- `--syslog-format {rfc3164,rfc5424}` and `--syslog-timezone {utc,local}` on `replicant run` and `replicant scenario run`; settings `syslog_format` (default `rfc3164`) and `syslog_timezone` (default `utc`).
- Manifest fields `syslog_format`, `syslog_timezone` (null without a collector) and `notes` (list); `send_stats.reconnects` and `send_stats.resent`.

### Changed (2026-09-26 review, send path, operator-visible)

- The RFC 3164 header timestamp moved from host local time to UTC. Operators whose collector was configured to read the header as the sending host's local time should pass `--syslog-timezone local` or set `syslog_timezone: local`.
- `replicant connect --test` exit code now reflects the probe verdict.

### Fixed (2026-09-26 review, engine, profiles and validation)

- **REP-006 and REP-007 plans ran backwards in time.** Both builders appended their co-located benign foil after the attack without sorting, so `--to-file` wrote a non-monotonic log and plan pacing sent foil events up to a whole window late. Both now sort like every other builder. A new guard asserts every plan in the catalog, at every intensity and through every vendor, is non-decreasing in event time, and every scenario too.
- **REP-004 and REP-015 foils were separable by a regex.** Every attack label began `hs`, `id` or `tx` and every foil label began `sv`, while the catalog names unique-label cardinality as the only discriminator. The foil now draws from the same prefix vocabulary, counter ranges and phase sequence as the attack. No 2 to 6 character prefix, and no alternation of 2 to 4 character prefixes, picks either stream with precision and recall above 0.8 on four seeds.
- **REP-012 fleet mode had no fleet period.** Each host's callbacks random-walked, so the aggregate at the destination was indistinguishable from random (summed Rayleigh z below 2 at the preset period). Fleet callbacks are now anchored to a per-host phase on the shared interval grid with bounded jitter, and the period is recoverable in aggregate (z of at least 4 on every tested seed) while no single host stands out. The benign update-check foil was a perfect 1800 s comb with zero variance, more periodic than the attack, and now uses the same jitter process as the beacon.
- **REP-022 severity fell as the kill chain advanced on two vendors.** FortiOS reverses priority, so level `critical` renders CEF 6, below `alert` at 7. The chain rendered 4, 7, 7, 6, 6 on FortiGate and the escalation was not monotonic with `ips_severity` on PAN-OS. Stage levels are now notice, warning, error, alert, alert, which renders 3, 4, 5, 7, 7 on FortiGate, 3, 5, 6, 8, 8 on PAN-OS and Low to Very-High on Check Point. REP-009 had the same inversion (critical hits rendered below high hits on FortiGate) and now emits both at level alert, with the split carried by `ips_severity`.
- **REP-005 planned into the past with `--anchor now`.** The off-hours window used midnight of the anchor's own day, so an afternoon anchor produced events 8 to 14 hours earlier, which plan pacing then sent at once. REP-005 now uses the next 00:00 to 06:00 window at or after its anchor, starting at the anchor itself when it already falls inside the window with at least an hour left. It is still pinned to that window and still capped at what remains of it. SCEN-001 no longer needs the composer's one-day alignment shift, and its duration-overrun note still names the pinned stage.
- **REP-008 claimed a baseline it did not emit.** The warm-up note said "over 30d" for history that sits inside one hour. Spreading it over real days was rejected because plan pacing would then take those days of wall clock. The note and catalog now state that the history is compressed.
- **Foil entities collided with attack entities on some seeds.** The REP-012 update checker was a beaconing host on 15.5% of high-intensity seeds, the REP-019 foil source was a probe source on 6.4%, the REP-018 admin star source sat on the lateral chain on 3.8%, and the REP-024 sanctioned proxy was the relay itself on 0.4%. Foil entities now exclude attack entities, guarded over 500 seeds (1000 for REP-024) at every intensity.
- **FortiGate successful admin login carried the failure signature.** A successful `event:system` login rendered signature 32002, which the reference defines as `login failed`. It now renders 32001 (logid `0100032001`), marked [Unverified] in the reference. The failed-login golden line is unchanged.
- **Check Point successful system login rendered as a Low severity finding.** Success now renders `Unknown` with no `cp_severity`, per reference sections 2.2 and 2.3, matching the Mobile Access path.
- **One bad datagram silently ended Tier 1 ingestion.** A non-UTF-8 datagram raised `UnicodeDecodeError` in the receive thread, which only caught `OSError`, so every later record was lost and the verdict read `fail_no_events`. The receiver now decodes with replacement characters, re-raises any receive-thread failure to the validation run, and accepts successive and concurrent TCP connections (up to 16) instead of exactly one.

### Added (2026-09-26 review, validation)

- **`fail_contract` verdict.** Tier 0 used to report every failed check as `fail_no_events`, including plans whose events were all present but missed a declared property. A truncated plan, a missing signal field, a missed axis threshold or an out-of-order plan is now `fail_contract`. `fail_no_events` is kept for absent telemetry. Both exit with code 1.
- **Generic `event-order` plan check.** Every Tier 0 evaluation now fails a plan whose event times step backwards, the REP-006 and REP-007 defect expressed as a contract.

### Fixed (2026-09-26 review, integration)

- **The web output-path symlink check could never fire.** `_confined_output` in `replicant/web/server.py` called `is_symlink()` on the already-resolved path, which resolving has already followed, so a symlink planted inside `out/` pointing at another file there passed and `FileSink` truncated the target. The server now uses the shared `replicant/config/confine.py` helper, which checks the link before resolving. Guard: `tests/test_web_hardening.py::test_a_symlink_planted_inside_the_output_directory_is_refused`, observed to fail on the old check.
- `webui/src/lib/api.ts` declares the new `fail_contract` verdict in its two type unions. Type accuracy only; the panel already rendered any non-pass verdict as a failure.

### Added

- **Offline validation contracts for all 26 techniques.** `replicant validate
  show REP-NNN` resolves event families, signal fields, control requirements,
  measurement axes, observation windows, and transferability from one packaged
  registry plus the catalog source of truth. `replicant validate REP-NNN --tier
  plan` runs a deterministic, I/O-free evaluator and reports exactly what the
  tier proves and does not prove.
- **Observed loopback ingestion validation.** `--tier ingest` sends through the
  real UDP or TCP syslog implementation, reads run-tagged records back through a
  file telemetry source, and checks exact counts and required native fields.
  Separate telemetry and detection-source protocols prevent a delivery failure
  from becoming a false no-alert result. Tier 1 does not claim a SIEM rule fired.
- **Bounded evidence packs and replay.** Every validation writes the manifest,
  resolved contract, result, sampled CEF and canonical telemetry, derived field
  mapping, report, and replay recipe. Samples are capped at 10,000 records with
  explicit original counts and truncation. `replicant replay PATH` verifies the
  stored canonical plan digest without sending.
- **Web validation panel and evidence download.** Authenticated endpoints mirror
  the Orchestrator validation path. The silver/red technique view shows the
  contract, fields, control mode, axes, limitations, tier, verdict vector, and
  evidence ZIP; `NOT RUN` is neutral and dashed rather than styled as `PASS`.
- **Matched controls for REP-002, REP-003, REP-005, and REP-010.** The controls
  preserve irrelevant counts and field distributions while separating on
  per-pair port cardinality, per-source destination cardinality, per-host volume
  history, or per-source burst shape. REP-011 remains explicitly unsupported
  because credible geovelocity validation needs observed GeoIP or ASN enrichment
  and approved-travel context.

- **Two research-backed catalog exercises.** REP-030 emits distributed,
  low-and-slow VPN failures with a self-correcting authentication control.
  REP-043 correlates an IPS alert and inbound session with later victim egress,
  alongside broken-join and reversed-order controls. The catalog now contains
  26 runnable techniques.
- **Measured controls for REP-001, REP-004 and REP-009.** Beacon timing, DNS
  cardinality and IPS event rate now have addressable negative streams. DNS
  query names progress through setup, idle and transfer phases. REP-009 exposes
  mixed or single-signature runs through the CLI, Rich menu and web UI.

- **Executable catalog signal-contract coverage.** Every technique's held and
  varied fields are now checked against its rendered positive events at all
  three intensities. The dated catalog review records the disposition of all 26
  techniques and all three curated scenarios, including remaining foil and
  live-validation gaps.
- **Scenario definitions now fail early on malformed setup.** Empty stage lists,
  invalid stage offsets, and unknown parameter override names are rejected when
  the scenario catalog loads rather than during or after composition.

- **Crash-safe write-ahead run manifests.** Individual and scenario runs now
  publish a durable `running` manifest before opening any output, checkpoint
  the rendered-event count about once per second, and atomically finalize the
  same file. An interruption before terminal finalization leaves the last
  durable non-terminal record; `partial` is true exactly when that count is below
  `planned_event_count`. A failed preflight manifest write prevents any output.
- **A maintained run-manifest contract.** `docs/run-manifest.md` documents the
  initial, checkpoint, and terminal states; rendered-versus-delivered count
  semantics; nullable rate; and the directory-`fsync` portability boundary. It
  is also available from the web UI's Docs tab in a repository checkout.
  Scenario advisories are written after successful manifest finalization on
  normal completion or handled stop; an emission error retains its finalized
  error manifest without an advisory.

### Changed

- **Silver-and-red web workspace.** Charcoal panels and silver reading text now
  use saturated red actions and selections. A persistent sidebar separates the
  technique library, collector configuration, process logs, documentation, and
  server-permitted terminal. The run form groups technique, settings, and output
  beside real plan estimates, CEF samples, and on-demand detection references.
  Narrow screens use a navigation disclosure and stacked controls.
- **Drafts and run evidence survive workspace navigation and profile changes.**
  Completed results retain their original technique, profile, and destination.
  File results show the server-resolved output path and remain correctly labeled
  uncapped; stale plan estimates clear while updated settings are calculated.

- **REP-019 now carries only the ATT&CK behavior its telemetry represents.** An
  internal source scanning internal targets maps to Discovery and `T1046`, not
  pre-compromise Reconnaissance and `T1595.001`.
- **Curated scenario labels and presets match their builders.** SCEN-001 is now
  named as internal discovery rather than perimeter intrusion, and SCEN-003's
  password-spray stage selects REP-007's spray preset rather than brute mode.

- **`--rate` can only lower the configured `eps_cap`.** CLI, API, pacing preview,
  and web form now reject a per-run value above the collector-protection
  ceiling instead of replacing it with a larger limit.
- **Catalog detection metadata follows the selected vendor profile.** The web UI
  now separates the logical event family from the profile's native match,
  translates signal-field names to keys that profile emits, and names catalog
  fields the profile cannot carry instead of displaying FortiGate identifiers
  for every vendor. Existing catalog API keys retain their compatibility
  meanings; additive `logical_*`, `native_*`, and per-family coverage fields
  make mixed REP-017/018 plans explicit.

### Fixed

- **Catalog signal declarations match emitted telemetry.** REP-005 correctly
  varies destinations, REP-010 no longer advertises a nonexistent traffic
  `cnt`, and REP-017 exposes its 53/UDP to 443/TCP transition as varied fields.
- **REP-018 emits its requested causal identities and REP-019 honors its total
  probe count.** Medium REP-018 no longer silently drops its third user; high
  REP-019 emits 1,500 positive probes rather than multiplying that total by
  `probes_per_dst`.

- **The synthetic-DNS safety wording no longer calls every documentation domain
  non-resolvable.** `example.net` is reserved for examples but does resolve.
  Maintained requirements and lab instructions now state the real invariant:
  emitted names stay under IANA documentation domains or `.invalid`, and
  Replicant performs no DNS lookup or connection to either. Historical run
  records retain their original text with a dated correction beside it.
- **The browser no longer receives, retains, or replays the persistent launch
  token in JavaScript.** The server exchanges the tokenized bootstrap navigation
  for an httpOnly session cookie and redirects to a clean URL before serving the
  SPA. Subsequent requests use only that revocable session. Explicit Bearer and
  `X-Replicant-Token` API clients remain supported. The Vite development proxy
  preserves the browser-facing Host so cookie write and websocket origin checks
  continue to work during source development.
- **Browser-session lifecycle operations are thread-safe.** Concurrent expiry,
  validation, logout, and issuance can no longer race on the session store.
- **Browser-session storage is bounded.** At most 256 unexpired sessions are
  retained, repeated bootstrap-token navigations reuse a live cookie, and logout
  now receives the same Origin protection as other cookie-authenticated writes.
- **Persisted web-token permissions are repaired before reuse.** A restored or
  older token file is returned only after the file and config directory have
  been restored to owner-only access.
- **Invalid run and collector inputs fail at shared boundaries.** Empty collector
  hosts, negative random seeds, and zero-length requested run durations are
  rejected. Invalid ad-hoc collector values now produce a concise CLI error
  instead of a Pydantic traceback.
- **Browserslist is updated to a patched release** for two high severity
  build-tool advisories; the audited frontend dependency tree is clear.
- **An active run can no longer be detached by switching vendor profiles.** The
  selector and tab navigation are locked during run admission. The browser now
  reserves a client-generated, idempotent admission identity before plan
  preview, then starts under that same server-visible owner as it moves through
  `reserved`, `admitting`, and `running`. Lost reservation responses retry the
  same identity, while lost start responses reconcile against that admission
  record rather than an elapsed-time heuristic. A terminal admission retrieves
  its exact run status, count, and final manifest before ownership is released.
  The selector
  stays locked for local and server-reported runs until they reach a terminal
  state and the server confirms active ownership, preserving the SSE stream,
  Stop control, and final manifest. Restored panels follow natural
  completion and requested stops without duplicate watchers, transient status
  failures do not release the lock, and local SSE or fallback-poll completion
  uses the same owner confirmation. An evicted status record after a local SSE
  disconnect also reconciles through active ownership instead of retrying 404
  forever. Restored terminal snapshots retain their final manifest. The UI
  distinguishes an unclaimed `reserved` request from an `admitting` plan being
  prepared. Ownership transfers directly to a successor run. Each handle
  retains its resolved vendor; start, active, status, and 409
  responses expose that identity, and a restored UI aligns its selected profile
  and catalog before presenting the run. Bootstrap ownership survives transient
  duplicate probes and React development effect replay. A successful start
  supersedes any older ownership probe, while a late or unmounted start response
  cannot attach a stream. Worker stop state is reset before a handle becomes
  externally stoppable, so a Stop between thread scheduling and worker entry is
  not erased. SSE completion waits for the terminal item publication barrier,
  including reservation cancellation, admission failure, and thread-start
  failure paths, so a drained reader cannot close in the status-to-item gap.
  Both active/status endpoints also advance the latest rendered count on every
  line without increasing the SSE progress-message cadence. Definitive client
  errors leave ambiguous retry: a known reservation
  is cancelled when the session permits it, or retained as a visible owner when
  the browser can no longer authorize cancellation. An evicted status handle
  reconciles through the active owner, and an initial active-owner discovery
  failure leaves the controls fail-closed.

## [0.10.0] - 2026-09-01

Execution of the 2026-09 five-persona roadmap (`docs/roadmap-2026-09.md`): all 13
buildable survivors of the 16, across ten PRs, each code-reviewed with every new
guard run red against the unfixed code before being accepted. The three that did
not ship are lab-gated (the operational pilot, and the two that refine the
still-unbuilt F2/F5), and stay behind the launch gate. Two changes alter emitted
output, which is why this is a minor bump: the synthetic marker now defaults on
for non-loopback sends, and packet counts now vary per flow.

The keystone holds: every timing and delivery claim remains loopback-only until
the first observed rule fire. External posture stays "generates vendor-accurate
CEF, detection-unverified."

### Added

- **Per-technique validation-transferability property.** Each technique declares
  whether a green result exercises the shipped rule (`transfers`) or only its
  parser (`parser-only`, with a required reason). REP-011, REP-016 and REP-020 are
  parser-only (synthetic GeoIP tag, `.invalid` TLD, no WHOIS registration age);
  surfaced in `replicant list` and the web catalog.
- **Per-run analyst validation card.** A single-technique run writes a
  copy-pasteable `<manifest>.card.md`: the pivot entities, the emitted window, the
  correlate-on fields, a find-events search (keyed on the run id when the run is
  marked), and what a green result does and does not prove.
- **Statistical fidelity-regression suite.** Asserts each technique's emitted
  stream satisfies the quantitative property it claims (DGA/tunnel character
  distribution, NXDOMAIN ratio, beacon interval jitter, and that bytes-per-packet
  is not a fixed fingerprint).
- **Two structural false-positive foils.** REP-006 gains a shared-egress fan-out
  foil and REP-007 a NAT/proxy source-collapse foil: benign traffic that breaks
  the aggregation key, so a rule keyed on that key alone fires on it.
- **CLI-first container image.** A `Dockerfile` and `.dockerignore` plus a CI job
  that builds and drives it. `pip install replicant` / `pip install "replicant[web]"`
  documented.
- **Reference detection specs** (`docs/detection-specs/`), phased on the pilot
  technique: the REP-001 periodicity detection in SIEM-neutral pseudocode, with a
  spec/catalog sync guard. No rule is auto-generated.
- **`docs/deployment-boundary.md`**: detection lab, not production SIEM.

### Changed

- **Synthetic marker is destination-conditional and default-on for a non-loopback
  send** (was opt-in only), off for `--to-file`/loopback; `--no-marker` overrides
  and is logged; the run manifest records the decision in `marker_attestation`.
- **Packet counts (`sentpkt`/`rcvdpkt`) vary per flow** instead of a fixed
  `bytes // 150|1400` divisor, so bytes-per-packet is no longer a constant an
  analyst spots. Emitted values for a given seed differ from prior versions;
  same-seed reproducibility within a version is preserved.
- **Scenarios compose the attack (positive) stream only**, so a foil-emitting
  stage never leaks benign events onto the scenario wire, and scenario runs now
  carry a run id.
- Positioning: identity resolved to OSS detection-as-code (CLI-first); PAN-OS and
  Check Point reframed as beta against the FortiGate verified oracle; the
  AlphaSOC flightsim contrast named in the prior-art survey; external claims
  scoped to generator-verified / delivery-unverified.
- Catalog expansion is now gated on the tactic-gap tally (recorded rule).

### Fixed

- The `wheel` CI job (and the new container job) count distinct technique ids
  rather than raw lines, so a catalog-list footer can no longer inflate the count.

## [0.9.0] - 2026-09-01

A defect release from an end-to-end review of the whole codebase (10 subsystem
finders, every finding adversarially verified against the real code; 10 of 17
raised survived). Gates were green before and after. One change alters rendered
output, which is why this is a minor bump: REP-011 on Check Point now carries the
source country it used to drop.

### Fixed: three techniques or paths behaved against their own contract

- **Scenario runs bypassed the F-08 send lock.** `run()` held the
  one-sending-run-per-host lock; `run_scenario()` called the emit loop directly
  without it, so a `scenario run` sent unlocked and a concurrent `replicant run`
  found the slot free and both streamed up to the eps cap, the doubling F-08
  exists to prevent. The scenario path now holds the same lock. Guarded by a real
  second-process test, with a `--no-send` control proving a dry scenario run is
  not blocked.
- **Check Point dropped the geovelocity source country, blinding REP-011 on one
  vendor.** FortiGate and PAN-OS rendered `srccountry`; the Check Point mobile
  access path had no branch, so a correlation rule keyed on source country never
  fired against Check Point logs, on the one technique whose whole signal is the
  changing country. It now renders a Source Region field (`cs4`, following
  `auth_status`, `[Unverified]` field name against a live exporter). All three
  vendors now carry it; the eight golden lines are unchanged, since REP-011 is
  not among them.
- **A malformed `--duration` crashed with a raw traceback**, and in the Rich menu
  it tore down the whole interactive session. `--duration 30min` now gets the
  same clean refusal every other bad flag does, validated on the request model so
  the CLI, the menu and the web form all reject it identically.

### Fixed: robustness and web hardening

- **`high_entropy_labels` hung forever** when asked for more distinct labels than
  the alphabet can form (reachable through param overrides), pegging a CPU with
  no error. It now refuses like `unique_ints` already did.
- **TLS certificate verification, the secure default, was never tested.** Every
  TLS test set verify off, so flipping the default to `CERT_NONE` would have
  shipped green. A test now asserts verify-on rejects an untrusted certificate,
  with a positive control that the same cert pinned as the CA is accepted.
- **A header-token API client with no cookie jar minted a session per request,**
  retained for the 12-hour TTL, so a once-a-second monitoring poll grew tens of
  thousands of dead sessions in half a day. Only the browser's URL-token
  navigation is promoted to a cookie now; the header path mints nothing.
- **The run-event stream fan-out had no lock,** so a browser tab subscribing at
  the instant of a publish could miss that item, including the terminal
  done/error event, and stay showing an in-progress run. Subscribe, unsubscribe
  and publish are now mutually exclusive.
- **The Docs viewer's link sanitizer allowed protocol-relative URLs,** so a repo
  document containing `[x](//host)` rendered a working off-site link. It now
  rejects a second leading slash. Repo-controlled content plus the page CSP kept
  this open-redirect class, but the sanitizer exists to be defence in depth.

### The theme, and the method

Four of the ten were the class this project keeps relearning: a renderer or guard
that covers one verdict of two, or an invariant asserted but never negatively
tested. The DNS response was rendered in a test only for NXDOMAIN, never the
resolved answer; the synthetic-range guard that stands between a config and a
real-IP log had no rejection test. Both now have one.

Nine of the ten guards were run against the unfixed code and observed to fail
before being trusted. The tenth, the stream fan-out race, has a window that
cannot be forced from Python; its guard is a concurrency load test plus mutual
exclusion by construction, and is labelled as such rather than dressed up as a
forced-red control.


## [0.8.0] - 2026-08-31

### Fixed: the eighth golden line of every vendor was never compared

All three vendor golden tests assert that the reference document contains eight
golden lines, assert that the event fixtures match that count, and then
byte-compare `range(7)`. The eighth line of FortiGate, PAN-OS and Check Point had
never been compared to anything.

Changing all three to `range(8)` leaves 30 of 30 passing, so the lines were
correct and simply unchecked: a coverage hole rather than a live defect, and
still the most important thing found this cycle. This project's correctness story
is the golden oracle, and the oracle was proving seven eighths of what its own
test names claimed. Same class as the REP-013 guard whose seed avoided the
collision it asserted against.

Found by an external roadmap proposal whose triage is recorded in
`docs/10x-roadmap-triage.md`. Roughly 13 person-weeks of 58 to 62 were adopted;
the rejections and their reasons are in that file so they can be argued with
rather than rediscovered.

### Changed: Node 20 is the floor, and the npm advisories are gone (F-14)

`npm audit` reported six advisories, one critical, and the fixes needed vite 8
and vitest 4, both of which drop Node 18. That made it a supported-platform
decision rather than a version bump, and it is now taken: **Node 18 is dropped.**
It left maintenance in April 2025, so the floor the installer declared was
already behind the platform it named.

vite 5 to 8, vitest 2 to 4, `@vitejs/plugin-react` 4 to 6, jsdom 25 to 30.
`npm audit` now reports **0 vulnerabilities**. The installer's `MIN_NODE_MAJOR`
is 20 and the CI frontend matrix is 20 and 22.

`jsdom` is pinned to 26 rather than 30 on purpose: 30 requires Node 22.22+, above
the floor being declared here, and pinning it keeps the test toolchain inside the
platform the installer actually promises. `npm audit` is clean at 26.

**Debian 12 can no longer build the web UI from its own repositories.** It ships
Node 18. The installer refuses correctly and says so, and the CI matrix now
covers it with `--no-web` while `debian:13`, which ships Node 20, carries the
full install case. That is the real cost of dropping Node 18 and it is stated
rather than discovered later.

One config change came with vite 8, which tightened dev-server filesystem
access: `TechniqueDiagram.test.tsx` reads the real technique catalog with `?raw`
so its coverage check sees the shipped 24 entries rather than a fixture that
could drift, and the catalog sits one level up in the Python package. That path
is now allowed explicitly, scoped to the repository root rather than by turning
`fs.strict` off, because the dev server is still a server.

170 frontend tests pass on the new majors, tsc clean, and the build still emits
into `replicant/webui_dist` with its chunks split as before.

### Added: one sending run per host, enforced (security review F-08)

The events-per-second cap is applied by a single process's emit loop, so two
Replicant processes sending at once delivered twice the cap to the operator's
collector and neither was doing anything wrong. Safety rule 4 exists to protect
that collector, and a cap any second invocation silently doubles is not
protecting it.

Two remedies were open. A host-level lease keyed on collector destination would
let runs aimed at different collectors proceed together, and is a
distributed-systems problem in a lab tool: leases expire, clocks drift, a killed
process orphans one. The operator chose the other: state the scope and enforce
it. One sending run per host is the supported configuration, and a second is now
refused rather than allowed to double the rate, with the holding pid named in
the refusal because "another process" is not actionable.

`--no-send` and file-only runs never acquire the slot, because they cannot reach a
collector and so cannot exceed anything. A live collector send mirrored with
`--to-file` does acquire it. The lock is advisory and released by the
kernel when the holder exits, kill -9 included, so there is nothing stale to
clean up. What it does not cover is stated rather than implied: two hosts pointed
at one collector are two caps, and nothing on this machine can see that.

Guarded by `tests/test_sendlock.py`, which spawns a **real second process**: the
finding is precisely that the guard was scoped to one process, so a test that
re-entered the context manager in-process would pass against code that locked
nothing. Positive control run, and the refusal test observed to fail with the
lock neutered.

### Fixed: the test suite no longer reads and writes the operator's real config

`config_dir()` honours `REPLICANT_CONFIG_DIR`, and the suite had no `conftest.py`
telling it to, so running the tests touched the real `~/.config/replicant`: the
saved collector profile, the persistent web token, and now the send lock. Each
test gets its own directory.

This surfaced as five failures rather than as a tidy-up. The send lock is
host-global by design, so a web test that started a run and never stopped it held
a slot the next test's sending run was then correctly refused. Every one of those
failures was a true report about shared global state, which is why the fix is
isolation rather than a weaker lock.

### Changed: REP-018 carries Defense Evasion alongside Lateral Movement

`v0.7.0` removed TA0006 Credential Access from REP-018, because none of its
three techniques carry it. That was correct and it left TA0008 alone, which was
defensible but lost something: `T1078` Valid Accounts and `T1550` Use Alternate
Authentication Material are both Defense Evasion as well, and using valid
accounts and alternate authentication material to move laterally IS the evasion.
The entry is now TA0008 plus TA0005. Operator decision, recorded because the
v0.7.0 note states the narrower list.

## [0.7.0] - 2026-08-30

A defect release, from an external review of the technique catalog. A minor bump
rather than a patch one because the shape of the emitted telemetry changed: plans
for REP-002, REP-013, REP-014, REP-016 and REP-024 differ from every prior release
at the same seed. Determinism is intact; the output is not the same output. No
golden CEF line changed.

### Fixed: three techniques emitted telemetry their own catalog text denies

These matter more than ordinary bugs. The tool's entire claim is that the
telemetry is what the catalog says it is, so a detection validated against the
wrong signal is a false validation, and it validates as a pass.

- **REP-024's relay lag was a constant one second at every preset.**
  `int(ms) // 1000` floor-divided the shipped millisecond ranges to zero and the
  clamp made them one, so the technique whose stated purpose is defeating naive
  fixed-window timing correlation emitted precisely the fixed window it exists to
  defeat, and its foil used a fixed `+1s` on top. The lag is now drawn in float
  seconds with the sub-second remainder dithered to a whole second, so the drawn
  variance survives onto an integer-second timeline with its expected value
  intact. Measured after the fix: inter-leg gaps of 1, 2 and 3 seconds appear at
  every preset where only 1 existed before. The foil draws from the same
  distribution.
- **REP-002 ignored its own `window_s` preset and `--duration` entirely.** The
  builder read `unique_ports` and `gap_ms` and nothing else, so the low preset
  finished in about six seconds against a declared 120-second window, roughly
  twenty times more aggressive than documented, and a one-hour duration override
  returned a byte-identical plan. Probes now spread across the window with
  `gap_ms` surviving as jitter on the spread. Measured after the fix: 119s, 59s
  and 29s spans against declared windows of 120, 60 and 30. A duration override
  keeps preset density and lets the probe count give way, as REP-019 does:
  `--duration 12s` on the low preset yields 20 probes across 11 seconds.
- **REP-014's benign foil was trivially separable on the technique's own primary
  feature.** The catalog makes long duration the property the miner and the foil
  *share*, and byte burstiness the thing that separates them. The foil topped out
  at eleven steps of four share intervals, so a duration threshold alone scored
  perfectly, which is the shortcut the foil exists to deny. Foil spacing now
  tracks the session length. Measured: the foil spans 0.92 of one pool session at
  every preset, against 0.37, 0.046 and 0.010 before.

### Fixed: two ATT&CK mappings that would mislead a detection engineer

- **REP-007 mapped `T1110.004` Credential Stuffing**, which MITRE defines as
  replaying breached credential pairs. Nothing in the builder models that; one
  user against many attempts is `T1110.001` Password Guessing. Now
  `T1110, T1110.001, T1110.003`.
- **REP-012 mapped `T1029` Scheduled Transfer**, an Exfiltration technique, on a
  C2 beacon entry that lists neither TA0010 nor any transfer behaviour. Wrong
  technique and wrong tactic. Dropped; `T1071` already carries the periodicity.
- Three tactic lists claimed a tactic none of their own techniques carry. REP-009
  listed TA0043 while carrying `T1190`, now TA0043 and TA0001. REP-017 listed
  TA0005 with only C2 techniques, now TA0011. REP-018 listed TA0006 while
  carrying `T1021`, `T1078` and `T1550`, none of which MITRE assigns to Credential
  Access, now TA0008.

### Fixed: smaller defects of the same family

REP-016's benign NXDOMAIN trickle ran past the plan window it is meant to blend
into. REP-013's baseline servers could be drawn from the worm's own seed set, so a
control could grow like the worm. `jittered_interval` was unbounded, so a jitter
override above 100 percent produced negative intervals and backward timestamps.
DNS labels were not clamped to the RFC 1035 63-octet limit. The engine docstring
still claimed REP-016 had no builder. Catalog text had drifted from code in six
places, including dead `hours` preset keys and a schema comment describing
`signature_id` as a CEF header input when all three profiles derive the header sig
id from their own logid constants.

`business_hours_weight` is deleted. No builder had ever called it, and the backlog
line keeping it alive is struck in the same change: a helper preserved only by a
to-do entry is dead code with an alibi.

### The finding behind the findings

None of this was caught by 952 passing tests, because **no test asserted that the
code does what the catalog text promises**. Every defect above sat in the gap
between a documented distribution and the one actually emitted. Fourteen tests now
close it, including `tests/test_readme_catalog_sync.py`, which asserts README and
catalog agree on id, name, log type, UC id and ATT&CK ids for all 24 entries.

Two conventions, both earned here:

1. **A guard has to be run against the unfixed code and observed to fail, and the
   seed is part of the guard.** The review's own REP-013 test passed against the
   code containing the bug: seed 1337 draws `10.20.30.139`, which is not a
   baseline server, so the collision it asserts against never occurred. The seed
   draw collides in 2 percent of seeds at the low and medium presets and 4 percent
   at high. Re-pinned to seed 108, which draws `10.20.30.2` at every preset, and
   parametrized across all three. A guard whose seed avoids the defect is a guard
   that has never failed.
2. **A benign foil is a correctness requirement of the technique, not a
   decoration.** Two of the three behavioral defects were foils that a detection
   could separate for free, on the very feature the foil exists to make
   indistinguishable. A foil that is trivially separable is worse than no foil,
   because it reports as coverage.

### Known behaviour change

`replicant run REP-002 --intensity low` now occupies its full 120 seconds instead
of finishing in about six. That is what the preset always declared, and it is why
`tests/test_plan_pacing.py` overrides `window_s` down to five seconds to remain a
fast test rather than a two-minute one.

## [0.6.1] - 2026-08-30

### Fixed: every technique now draws its own signal-path diagram

The web UI's diagram mapped only REP-001..011 to drawings and silently fell
back to the periodic-beacon glyph for everything newer, so a DGA cluster or an
inbound perimeter scan rendered as a fixed-interval beacon with full
confidence. All 24 techniques now have an explicit mapping: eight new glyphs
(fleet beacon, DGA NXDOMAIN cluster, resolver-goes-quiet absence, login chain,
worm spread, inbound fan, kill-chain stages, proxy relay) and six honest
reuses whose captions state their own story (REP-019 reuses the scan fan under
"slow probes, long window", not the burst it is not). The fallback is gone: an
unmapped id renders a labelled gap, and a test that reads the real catalog
fails on any technique added without deciding its diagram.

## [0.6.0] - 2026-08-30

### Changed: the web UI is the Factory system, and dark-only

A visual identity change, not a patch. The web UI now follows the archived
dark-era Factory design ("terminal war room at midnight"), approved from three
standalone mocks that went through a builder/three-critic loop. The design
contract is `docs/webui-factory-design.md`; the amber "signal-instrument"
system it replaces is stamped superseded in `docs/webui-reskin-design.md`.

- **Fonts:** Geist 400/500 (sans) and JetBrains Mono 400, both OFL 1.1,
  self-hosted with their license texts beside the woff2 files so the license
  ships in the wheel. The approved mocks used Switzer, but the ITF Free Font
  License v2.0 that ships with the Fontshare download prohibits distributing
  the font through a repository or publicly accessible server, which is exactly
  what this repo and its releases are. IBM Plex is retired from NOTICE.
- **Palette:** #101010 canvas, #1d1a18 surfaces, #3d3a39 hairlines, bone text,
  and exactly two chromatic colors reserved for live data: signal orange
  #ee6018 and metric green #a0ca92. Weight 400 everywhere. No gradients,
  shadows, or glows. `theme.test.ts` asserts every documented token triplet in
  `index.css` encodes exactly the hex named beside it.
- **Light mode removed** (decision recorded in the design doc): the toggle,
  stored preference, pre-paint script, OS tracking, and the parity guard go
  with it. The screenshot capture script now checks the page painted the
  Factory canvas instead of asserting a theme class.
- **The run panel is a war-room frame:** metric tiles derived from the run's
  own counters, an instrumented sparkline (labeled scale, dotted mean, time
  axis), and a progress track. The mock's bytes tile does not ship because no
  byte counter exists behind it; labels say emitted, never sent or delivered,
  where only rendering is measured.
- **Honesty carried into color:** "sent, unconfirmed" renders neutral rather
  than signal-colored, the armed-collector dot is bone, active filter chips
  recess to the canvas instead of taking the signal color, and log-line
  emphasis is brightness only.

Two defects found by measuring the rendered page, both now guarded:

1. Stock tailwind-merge classifies the custom type-scale rungs as text COLOR
   classes, so `cn("text-label", "text-signal")` silently deleted the size and
   the element inherited its parent's. The vendor segmented control rendered
   16px against a class list saying 12px. `cn()` now registers the rungs and
   `utils.test.ts` pins every rung the config declares.
2. LogsView's info level styled itself with `text-text-2`, a token that does
   not exist, so the class compiled to nothing and the color was inherited by
   accident.

Type scale: `title` 24 to 36 and `lede` 15 to 16 (the approved mock's values),
plus a `stat` rung at 22px for metric-tile values. All four README screenshots
regenerated; the light-theme shot is retired.

A generated near-black circuit/topology backdrop (18 KB WebP, provenance in
NOTICE) sits behind the canvas under a flat scrim; cards are opaque, so it
reads as texture and no text pair loses its measured contrast.

## [0.5.2] - 2026-08-04

A readability release. No behaviour changes, no new techniques, nothing in the
emitted telemetry moves. Upgrading is worthwhile only if you look at the web UI.

### Fixed: more than half the web UI rendered below 12px

Reported plainly as "the text is quite small, you have to really focus your
eyes". Measured on the rendered page rather than argued about:

| | |
|---|---|
| most common size in the whole UI | **10.5px** (30 of 104 elements) |
| below 12px | **58 of 104** |
| at or above the 16px browser default | **3 of 104** |
| smallest text on screen | **8.5px**, a rule id inside the signal-path diagram |
| contrast failures | **1** |

Contrast was fine. It was audited during the reskin and the audit held. Size was
never audited at all, and that was the real gap.

It was also not a design decision. `docs/webui-reskin-design.md` defines a
palette, spacing and a motif and contains no type scale whatsoever, while the
code carried **eleven hardcoded sizes across 84 call sites**. Eleven sizes is not
a scale, it is eleven separate decisions taken one component at a time and never
compared with each other.

The scale added here distinguishes **read** from **scan**, which is the
distinction that was missing. Prose is read in sentences and needs size;
monospace and tabular data is scanned, and density genuinely helps there. So
scanned data stays tight at 12.5px while body prose moves from 13px to 14px, the
technique objective gets its own 15px, and nothing renders below 11px. Six named
rungs replace the eleven ad hoc values, so the next component cannot invent a
twelfth.

Two regressions were introduced by the change and caught by measuring again
afterwards, both recorded because the second one had shipped once before:

- `SIGNAL FIELDS` in the signal-path diagram grew wide enough to sit on top of
  its own values. The values moved rather than the label shrinking back.
- `Check Point` wrapped to two lines in the vendor picker and doubled the
  control height. It needs 84.1px in an 83.7px segment, so half a pixel of
  growth tipped it over; it had always been marginal. Restored to 12px and given
  `nowrap`, so the next long vendor name overflows visibly instead of silently
  reflowing, which is exactly how it shipped that way the first time.

### Fixed: the screenshot script had been broken for months

`scripts/capture-webui-screenshots.py` clicked a button labelled `Start run`.
v0.5.1's predecessor renamed that button to name its destination, so the script
had been failing since, and nobody knew, because it only runs when someone
regenerates screenshots. It now matches on a stable prefix. All five images in
`docs/images/` are regenerated against the new scale.

### Changed

- README test count corrected to 952.

### Unchanged

Every known limitation from 0.5.1 still stands, including **F-08** (the
events-per-second cap is per process) and **F-14** (remaining advisories are
development-only and their fixes drop Node 18). Palo Alto and Check Point vendor
fidelity remains `[Unverified]` against real appliances.

## [0.5.1] - 2026-08-04

A security and correctness release. Everything actionable from two independent
reviews, plus three defects that surfaced during a live LogRhythm lab session and
that neither review found.

**Upgrade from 0.5.0.** That release is affected by every item in the "Security"
section below, including a cross-origin hijack of the embedded terminal.

### Security

- **Cross-site WebSocket hijack of the terminal (F-01).** Origin validation compared
  hostnames and ignored scheme and port, so any other development server on an
  analyst's laptop could drive the PTY using the ambient session cookie. An origin is
  now the `(scheme, host, port)` triple, and it is required on every handshake.
- **The session cookie was the master token (F-04).** It held the persistent launch
  token from `~/.config/replicant/web-token` verbatim: no expiry, no rotation, and no
  way to revoke one browser without regenerating the token file and breaking every
  other client. The cookie now carries a short-lived random session id the server can
  expire and revoke, and `POST /api/session/logout` ends one browser only. The token
  is also gone from EventSource and WebSocket query strings, where URLs reach server
  logs, history and Referer.
- **A terminal child could hang the whole server (F-05).** Termination sent SIGTERM and
  then blocked on `waitpid` on the asyncio event loop, so a child ignoring SIGTERM
  froze every request the server was serving. Termination is now non-blocking with
  SIGKILL escalation. Terminal sessions are also capped, globally and per client.
- **Failed runs wrote no manifest (F-02).** Safety rule 5 says every run writes one, and
  the failure path is the one that most needs it.
- **Markdown in the Docs tab could execute same-origin code (F-03),** plus a
  `javascript:` link protocol hole found while fixing it. A Content-Security-Policy is
  now sent as defence in depth.
- **`--no-auth` opened HTTP but rejected every terminal session (F-06).**
- **Web file output could truncate arbitrary paths (F-07).** Output is confined to a
  server-chosen directory.
- **Malformed duration strings were accepted silently (F-09).** `-1h` parsed as a
  positive hour, `abc123` as 123 seconds. A typo produced a run of a different length
  and no signal.

### Fixed: the telemetry was wrong on two of three vendors

- **A successful login rendered as a failed one.** Check Point hardcoded
  `act=Reject` and `auth_status=Failed Login`, and Palo Alto hardcoded
  `PanOSEventID=auth-fail`, on the `event:system` path. The engine only ever sends
  `status=success` there, so **every** administrative login in REP-018 was
  self-contradictory, wrong in exactly the field a correlation rule matches, on the
  technique whose whole premise is successful logins moving host to host. FortiGate was
  always correct. A detection engineer tuning against this would have concluded their
  rule was broken.

### Fixed: runs that looked like they were working

- **A configured collector did not mean send.** The web form's destination switch
  defaulted off and the API defaulted `no_send=True`, so a verified collector plus a
  technique plus the run button produced a run that rendered every event and delivered
  none, while the stream, the progress and the events-per-second readout all looked
  identical to a working run. Measured after the fix: CLI 200 datagrams, web 200
  datagrams, identical parameters. The send path was never broken, only its default.
- **The single-run lock was invisible.** Only one run may be active, which is correct
  because concurrent runs multiply the eps cap. But the form's `running` flag is
  per-panel state, so a page reload showed an idle form while the server was hours into
  a plan-paced run, and pressing the button produced a 409 naming a run id the operator
  could not resolve, see or stop. `GET /api/runs/active` reports it, and the form names
  the technique holding the lock and offers to stop it.
- **`Send test log` reported `verified` against a collector that could not receive
  anything.** It was set from a UDP `sendto` succeeding, which only proves a route
  exists, and it showed green against an unreachable address across two lab sessions.
  The word is gone from the codebase entirely. What replaced it is disclosure rather
  than a probe: the connect test now reports what it proved and what it did not, and
  shows the source address beside the destination, because that is what makes a
  mistyped address visible. (A connected-UDP probe to the real mistyped lab address
  returns no error at all, so it would not have caught it.)
- **A collector that will not talk to us produced a traceback**, not a message. The
  transports raise `OSError` and every run handler caught only
  `(RuntimeError, NotImplementedError)`. The connect timeout also governed every later
  send, so a collector applying ordinary backpressure raised `socket.timeout` mid-run.
- **Drift messages reversed past and future (F-13),** describing the default historical
  anchor as future-dated.

### Added

- **Every use case states its core objective**, one sentence on what running it is meant
  to establish, shown first in the web UI. The panel used to open with "emits synthetic
  X telemetry that exercises Y", which is true of all 24 entries and so answered nothing.
- **IPv6 collectors (F-10).** Every socket was `AF_INET`; the address family now comes
  from `getaddrinfo`.
- **Run manifests are self-describing:** `vendor`, `duration`, `rate` and `send_stats`.
  `send_stats` counts datagrams the kernel accepted, against `event_count` which counts
  events rendered.

### Changed

- The run event stream fans out (F-12): each consumer gets its own queue seeded with
  bounded history, so two browser tabs no longer split one run between them.
- Progress reports a final callback with the true count, instead of stopping at the last
  multiple of 100.
- Sample lines are cached, so selecting a technique no longer rebuilds a 180,000-event
  plan to show three lines.
- Packaging metadata uses the PEP 639 SPDX form (F-15); LICENSE and NOTICE now ship in
  the wheel.
- A terminal resize below 20 columns is refused rather than honoured.

### Known limitations

- **F-08 is open.** The events-per-second cap is per process, so several processes can
  multiply it against one collector. Terminal sessions are now capped, which bounds it,
  but the remedy (a host-level lease, or an enforced single-process scope) is undecided.
- **F-14 is partially addressed.** Production dependencies audit clean; the remaining
  advisories are development-only and their fixes require dropping Node 18.
- Vendor fidelity for Palo Alto and Check Point remains `[Unverified]` against real
  appliances, as before.

## [0.5.0] - 2026-08-01

Replicant emulates a TTP by writing the telemetry the attack would have produced, so
the shape of that telemetry is the product. v0.4.0 fixed *when* events arrive. This
fixes *how much* of the behaviour you get when you ask for a window of it.

### Fixed: four use cases ignored `--duration`

Replicant emulates a TTP by writing the logs it would have produced, so the shape has
to be faithful, and duration is half the shape. Four of the twenty-four use cases
silently planned the wrong length:

- **REP-005** pinned itself to a fixed six hour off-hours window and ignored the flag.
- **REP-014** read the value as a *per-session* length and then multiplied it by the
  session count, so 2h asked produced 6h planned.
- **REP-019** derived its span from a probe count times a random gap.
- **REP-023** from a session count times a fixed interval.

A catalogue where the flag works on twenty entries is worse than one where it works on
none: an operator learns to trust it and is then wrong four times in twenty-four without
being told which. `tests/test_duration.py` now asserts all 24, by parameter, so a
regression names the technique.

The governing rule, now applied consistently: **`--duration` bounds the span, and where
the interval between events IS the signal, the interval is preserved and the event count
falls.** A two hour beacon is twenty-four callbacks five minutes apart, not two hundred
and forty callbacks fifty seconds apart. REP-005 caps rather than honours a request
longer than its window, because off-hours bulk transfer spilling into the working day
would no longer be the thing it exists to demonstrate.

### Added: `--duration` on scenarios

A scenario's span used to be whatever its catalog stage offsets happened to add up to.
SCEN-001 was 12h 14m and nothing could ask for two hours; the only lever was `--speed`,
which is a different operation.

Duration scales the composition: stage offsets move proportionally and each stage is
planned for a proportionally shorter window, so the chain keeps its order and its
relative spacing while every technique inside it keeps its own interval and emits fewer
events. Two passes, because the scale factor cannot be known until the natural chain has
been built - stage spans come from each technique's preset, not from the catalog. The
untimed path stays a single pass and is byte-identical.

`ScenarioManifest` records the requested duration (safety rule 5).

**A stage pinned to an absolute window is reported, not hidden.** REP-005 advances in
whole days to clear off-hours, so SCEN-001 cannot be compressed below that jump: asked
for 2h it composes 7h 16m and says so in the manifest. Returning a quietly twelve hour
run for a two hour request would be the same class of defect as the pacing one this
release opened with.

## [0.4.0] - 2026-07-31

Two things a live LogRhythm test found, and neither was a bug in what Replicant
generates. The events were always right; when they arrived, and whether the interface
could be read, were not.

### Added: events are sent when the plan says they happen

Measured against a live LogRhythm collector: REP-001 at low intensity delivered **49
events in about 3 seconds**, carrying event times spread over **238 minutes**. The
plan has always held a per-event `eventtime`. The emit loop ignored it and fired as
fast as the rate cap allowed, so what arrived was a snapshot claiming to be four
hours of history. No interval-keyed detection can work on that: a beacon rule asking
for N callbacks at a regular interval over M minutes sees every callback at once.

- **`--pace {burst,plan}`.** `plan` reproduces the gaps the plan's own timeline holds,
  so a four hour beacon takes four hours. `burst` is the previous behaviour, kept
  because a file has no wall clock to reproduce.
- **The default follows the destination**: plan when sending to a collector, burst for
  `--to-file`. An operator who has never heard of the option still gets a stream.
- **`--speed N` compresses the timeline, event times included.** Compressing only the
  schedule would re-create the original defect at 1/60 scale, shipping events stamped
  238 minutes ahead and delivering them in four. Moving both keeps one invariant that
  holds at any speed: with `--pace plan --anchor now`, an event is sent at the moment
  its own timestamp says it happened. Verified over a real socket: a 14280 second plan
  at 1428x delivered 49 datagrams over 10.0 seconds carrying a 10 second event-time
  span, with **nothing future-dated**.
- **The cost is stated, not buried.** Compression preserves relative timing and changes
  absolute intervals, so a rule keyed on five minute gaps will not match a run
  compressed 60x. Real time to validate a rule, compressed for a smoke test.
- **`--rate` is unchanged and composes rather than competes.** It stays the flood guard
  and enters the schedule as a floor on spacing, so a plan holding several events in
  one second still cannot deliver them together. The two answer different questions and
  are kept apart in the UI.
- **The web form prices both options at once.** `POST /api/plan` builds the plan without
  running it, so each option carries its own duration (`Plan time 3h 58m` beside
  `Burst 0.2s`) with the consequence written underneath. Radio buttons rather than a
  dropdown, because a dropdown hides the alternative and the comparison is the point.
- Every run manifest now records `pace` and `speed` (safety rule 5): the same seed and
  technique can now put very different shapes on the wire.

Three things this work established, worth keeping:

1. **A default that is right for the product can still be wrong for the caller.** Making
   plan the default turned four test files into hangs, because a live-send test that
   was never about pacing inherited a 238 minute timeline. The fix was to make those
   tests name `pace="burst"`, which reads better than the silence it replaced.
2. **`eventtime` is integer epoch seconds, so one second is the finest gap a plan can
   express.** That is a real ceiling on compression, not a test artifact: past roughly
   the plan's own gap size, every event collapses into the same second. It also bounds
   how short an honest plan-paced integration test can be.
3. **A rate cap enforced only against a schedule is not enforced.** The first
   implementation computed each event's slot from a fixed baseline, so once real work
   ran late, consecutive events whose slots had both passed fired back to back and the
   cap became a number in a log line. It is now measured against the previous actual
   send.
4. **A default is a change to every caller that never named the value.** The
   installer's loopback verification runs `replicant run REP-001 --intensity low
   --host 127.0.0.1` to prove a socket works. It stopped being a smoke test and became
   a 238 minute wait, and two container jobs in CI sat on it until they were cancelled.
   Shipped, then found by running it, not by review: the local suite was green because
   the four *test* files that broke had already been fixed, and the script had no test.
   `tests/test_shipped_commands.py` now fails if any unattended script sends to a
   collector without naming a pace.
5. **Two guards can cancel each other out.** Adding that runtime floor then masked the
   catch-up check sitting beside it: once the loop ran late the floor set the deadline
   to roughly now, so a lag measured against that deadline read zero and never fired. A
   600ms stall was silently paid back by compressing the gaps that followed, which is
   the shape distortion plan pacing exists to prevent. Each guard was correct on its
   own, and the pair was not. Found by a test that stalls the emitter deliberately.

### Added: a light theme, and a responsive layout

The web UI was dark-only. A light palette existed in the stylesheet but it was the
stock shadcn slate, so the toggle worked and produced a theme that was not
Replicant's.

- **Warm paper, not cold white**, for the same reason the dark theme is warm graphite
  rather than blue-black. Contrast was **measured pair by pair against the dark
  theme's own ratios**, so light reads as the same instrument lit differently rather
  than as a second design.
- **The amber darkens to `#a04c03`.** The dark theme's `#f4b23e` is 1.9:1 on paper,
  and it is used as small text (the "emitting" chip, links in the Docs tab), so it
  needs 4.5:1, not the 3:1 a graphic needs. One `--signal` token, so the rule that
  amber means live signal survives intact.
- **First load follows `prefers-color-scheme`**; an explicit toggle is remembered and
  from then on beats the operating system. A pre-paint script applies the class
  before the bundle loads, so the page never flashes the wrong theme. That script
  cannot import the module holding the rule, so the rule exists twice, and a test
  extracts the script and asserts the two agree for every input.
- **Responsive below 1024px.** The fixed-viewport shell with independently scrolling
  panes is a desktop affordance; on a short screen it traps the run stage in a few
  hundred pixels. It becomes an ordinary scrolling page, the left rail becomes a
  disclosure labelled with the armed technique, the run controls reflow 5 columns to
  4 to 2, and the Docs sidebar becomes a horizontal strip.
- **The terminal follows the theme.** It hardcoded a blue-slate `#0b1120` that matched
  neither theme and would have been a black box on paper. It now resolves its colours
  from the stylesheet and recolours **in place**, because rebuilding it would tear
  down the websocket and kill the operator's running menu process.

### Fixed: contrast defects the audit found in the shipped dark theme

Three of the four were never light-theme bugs. The design spec claimed the tokens
were AA-verified, and they were; their **usage** never had been.

- **`--text-4` was body text in seven places, at 2.78:1**, against its own documented
  "decoration only, never body text" rule. At 9.5px a faint label reads as
  deliberately faint, which is why it survived. Moved to `--text-3`. Genuine
  decoration and the one disabled-control label stay put.
- **Near-white on the red fill is 3.02:1.** Latent rather than live: the only consumer
  is a Button variant nothing currently renders. Fixed so it is not waiting for
  whoever uses that variant first.
- **11 of xterm's 16 default ANSI colours fail on the light card, 6 of 16 on the dark
  one.** The embedded Rich menu was partly illegible before light mode existed. Two
  measured palettes now. ANSI `black` stays low-contrast in dark by design: it is the
  background-adjacent slot programs use for fills, not for text.
- **The page scrolled sideways to 3452px at 375px wide.** A CSS grid item defaults to
  `min-width: auto` and will not shrink below its content, so one 3376px CEF sample
  line inside an `overflow-x-auto` stretched the whole column track instead of
  scrolling inside its own box.
- **The vendor picker's middle segment overflowed.** Three equal segments in a 336px
  rail leave about 92px each, and "Palo Alto (PAN-OS)" wrapped to two lines and spilled
  out of its 28px-tall button. Width-constrained controls now use a short label
  (`PAN-OS`); prose keeps the full name, where there is room and it is clearer.

### Changed: CI actions moved off the deprecated Node 20 runtime

Every job carried a deprecation warning. `actions/checkout@v4`, `actions/setup-python@v5`
and `actions/setup-node@v4` all declare `using: node20`, which the runners deprecated and
were already overriding to Node 24. Pinned to the current majors, `v7` for all three, each
of which declares `using: node24` in its own `action.yml`.

Pinned at the current major rather than the floor. The first Node 24 majors are checkout
v5, setup-python v6 and setup-node v5, so pinning there would clear the warning and leave
two majors of drift to redo. The breaking changes between were checked against this
workflow rather than assumed: checkout v7 blocks fork checkouts for `pull_request_target`
and `workflow_run`, neither of which this workflow uses; setup-python v7 removes the
`pip-install` input, which was never set; setup-node v5 added automatic caching keyed on a
`packageManager` field, and `webui/package.json` has none, no root `package.json` exists,
and `cache: npm` is passed explicitly anyway.

All three require runner v2.327.1 or newer. Every job is `runs-on: ubuntu-latest`, so that
is satisfied by GitHub-hosted runners. A self-hosted runner would need checking.

### Changed: CI no longer runs for a commit it cannot be affected by

A documentation commit queued all ten jobs, including three installer containers and a
wheel build that no prose can change. `push` and `pull_request` now carry a `paths`
filter that skips prose: markdown anywhere, `docs/`, `tasks/`, `LICENSE` and `NOTICE`.
Measured against the last 112 non-merge commits, 34 of them would have skipped the
matrix. `workflow_dispatch` stays unfiltered and forces a full run on any ref.

The filter defaults to running (`"**"` first, exclusions after), so a new kind of file
fails safe rather than silently skipping the gate. Five files under `docs/` are
re-included because they are executable in practice, not prose: the three vendor CEF
references are the golden-line oracle that `tests/test_*_golden.py` parse, and
`tests/test_web_docs.py` asserts all five exist on disk.

`tests/test_ci_paths_filter.py` guards both halves of that. It asserts the `push` and
`pull_request` lists stay identical, that load-bearing paths still trigger, and that
every page in `DOC_PAGES` is re-included, deriving the list from `DOC_PAGES` rather
than repeating it so a new Docs tab page fails the test until the workflow covers it.
The lists are written out twice on purpose: a YAML anchor would say it once, but
GitHub Actions does not support anchors while PyYAML does, so the guard would have
resolved the alias and passed against a workflow GitHub rejected.

### Added: a Logs tab, and logging for it to show

Replicant had no logging. Not a quiet logger, none: `grep -rn "import logging"` over
the package returned nothing. That went unnoticed until the first live LogRhythm test,
where a run reported **921 events per second sent** while the collector received
nothing, and the tool could say no more than that.

It was not lying. For UDP, `sendto` reports that the kernel accepted a datagram, not
that anything received it, so "sent" was the strongest honest claim in the code. The
fix is to record the things that distinguish the cases.

- **`replicant/obs/log.py`**: stdlib logging plus a bounded in-memory ring buffer.
  Four modes, matching the four an operator asked for: `debug`, `verbose`, `info`,
  `warning`. VERBOSE is a custom level at 15, between DEBUG and INFO, because a line
  per datagram is higher volume than a diagnostic and lower value than a warning.
- **Instrumentation that answers the question that prompted it**: the resolved
  destination and transport at connect; the framed byte count per send; cumulative
  sends, bytes, errors and oversize counts; a once-per-second throughput line; and the
  burst width when the rate cap fires, which is the part an events-per-second figure
  hides.
- **Two warnings that name a cause rather than a symptom.** A datagram above 1472
  bytes will fragment, and fragments are dropped by more collectors and middleboxes
  than most people expect, which is a common reason a short connect test arrives and
  full CEF lines do not. And an event time more than two days from now while the
  syslog header is stamped now, which makes events look absent rather than late on a
  SIEM keying on parsed event time.
- **`GET /api/logs`, `GET /api/logs/stream`, `PUT /api/logs/level`**, behind the same
  token guard as everything else, plus a Logs tab with the mode selector, pause,
  copy and follow-tail.

Three deliberate constraints:

1. **Nothing here performs I/O beyond memory.** Safety rule 1 says the only egress is
   the operator's collector, so records live in this process and are read back over
   the existing localhost API.
2. **`propagate` is off.** Under systemd stdout is the journal. This project has
   already leaked the web token that way once; a logger defaulting to writing every
   record there would be the same mistake twice.
3. **Redaction happens on write, not on render.** A record scrubbed at display time is
   still sitting in memory in the clear for every other reader. `test_web_logs.py`
   asserts the token cannot be read back through the API.

`SyslogEmitter.send` now returns the framed byte count instead of `None`, and a failed
send is counted and reported before being re-raised rather than passing silently.

### Notes

The eps signal readout was verified mid-run against a real loopback collector, since
a run with no collector is unthrottled and finishes too fast to observe. Over 108000
events the readout matched the collector exactly at 2000 events per second, and
delivery was exact with no UDP loss.

`scripts/capture-webui-screenshots.py` gained `--theme` and `--views`. The theme is now
**pinned and asserted** rather than inherited: the UI follows `prefers-color-scheme`,
headless Chrome reports light, so the script would otherwise have quietly re-themed
every committed screenshot the first time it ran after this change. The README's
screenshots were regenerated, which also picked up the contrast fixes above.

89 frontend tests (68 before). No backend change: 526 Python tests unchanged.

## [0.3.1] - 2026-07-29

A packaging fix. Nothing changes for anyone running from a git clone, which is how
0.3.0 was tested and how CI runs. Everything in 0.3.0 still applies.

### Fixed: a wheel install produced a tool that could not run

`pip install` of the 0.3.0 artifact succeeded and `replicant --version` printed
`0.3.0`. Every other command then failed with `catalog not found`, and the web UI
served its "build the frontend" placeholder instead of the real interface.

Everything Replicant needs at run time lived **outside** the package and was reached
by repository-relative paths. `pyproject.toml` packages `replicant*` and there is no
`MANIFEST.in`, so the wheel contained 40 entries: the Python modules and `py.typed`,
no catalogs and no built frontend. It was also dependent on the working directory,
because the CLI fell back to `Path.cwd()`. That is why it went unnoticed. From a
checkout it worked and from anywhere else it did not, and every test imports from the
source tree, so the suite stayed green while the artifact was unusable.

- `data/` moved to `replicant/data/`, and the frontend build output moved to
  `replicant/webui_dist/` (vite `outDir`). Both now sit inside the package.
- `replicant/resources.py` is the single place that knows where runtime files live.
  Anything resolving a repository-relative path is now a defect.
- `package-data` covers the catalogs, the built UI, and its fonts.
- Catalog resolution prefers the packaged copy over working-directory guesses, so
  behaviour no longer depends on where you stand. An explicit `catalog_path` setting
  still wins.
- `docs/` is deliberately **not** packaged. It is documentation, it is large, and a
  second copy inside the package would drift from the first.

This closes the "the built wheel is not yet self-contained" limitation recorded
under 0.1.0.

### Added: guards, because unit tests structurally could not catch this

- `tests/test_packaging.py` asserts that runtime files resolve inside the package,
  that `package-data` actually covers them (moving a file and leaving the glob
  behind produces the same broken wheel), and that the catalog resolves from an
  empty working directory.
- A `wheel` CI job builds the frontend, builds a wheel, installs it into a clean
  virtualenv, and runs it from an unrelated directory. A test that imports from the
  source tree cannot fail the way a wheel fails, so the check lives where the
  consequence lands.
- The version is asserted to be single-sourced: `replicant.__version__` and the
  `version` in `pyproject.toml` have to agree. They are two files that must say the
  same thing, which is the same drift risk in miniature.

Verified from a clean virtualenv outside the repository, in a directory containing
no `data/`: `replicant list` shows 24 techniques, a run writes 36000 CEF lines,
`replicant scenario list` works, and the web UI serves the real single-page app.

## [0.3.0] - 2026-07-29

The web UI becomes something you can actually reach and navigate. No change to the
technique catalog, which stays at 24 entries and its own version 0.2.0.

### Changed: the web UI is directly reachable

`replicant web` bound a **random** loopback port, minted a **per-session** token
into the URL, and rejected any `Host` that was not localhost. The URL changed on
every restart and reaching it from another machine meant an SSH tunnel. Driven by
`tasks/webui-access-and-nav-spec.md`.

- **Fixed port.** `--port`, defaulting to **9787**. A busy port is now an error
  naming the port and the flag, not a reason to silently pick another: a fixed port
  is only useful if it is actually fixed. 8787 was the first candidate and was
  dropped after it turned out to be occupied on the author's own machine, which is
  exactly the collision a fixed port has to avoid. [Unverified] against the IANA
  registry.
- **Non-loopback binds are supported.** `--host` accepts any local address or
  `0.0.0.0`. This deliberately relaxes the enforcement added in 0.1.0 (below).
- **The Host allowlist follows the bind address**, plus loopback, plus repeatable
  `--allowed-host`. On a wildcard bind any IP *literal* Host is accepted, because
  DNS rebinding needs a hostname whose resolution the attacker controls; hostnames
  still have to be named.
- **The token persists** to `~/.config/replicant/web-token`, created `0600` in a
  `0700` directory, so a bookmark and a systemd unit keep working across restarts.
  `--rotate-token` mints a new one. A blank or unreadable file is treated as absent
  rather than as a valid empty token.
- **The token is accepted four ways**: `Authorization: Bearer`, the existing
  `X-Replicant-Token`, a query parameter, and an httpOnly `SameSite=Strict` session
  cookie set on the first authenticated load. The frontend then strips the token
  from the address bar.
- **`--no-auth`**, with a loud warning, refused outright on a non-loopback bind
  unless `--i-understand-this-is-unauthenticated` is also passed.
- **The terminal tab is off by default on a non-loopback bind**, restored with
  `--enable-terminal`, and reported to the frontend so the tab is hidden rather
  than offered and broken.
- **`scripts/replicant-web.service`**, a systemd unit template. **Verified** against
  a real systemd (Debian 12, systemd 252, PID 1 in a container): the unit starts,
  runs as a non-root service user, serves, refuses an unauthenticated request,
  writes its token 0600 under `ProtectHome=read-only`, disables the terminal tab on
  its `0.0.0.0` bind, and recovers from `SIGKILL` via `Restart=on-failure` with the
  token intact. `scripts/verify-systemd-unit.sh` is those assertions, and CI runs
  them on every push (job `systemd-unit`), so the unit cannot rot silently.

### Security: the token no longer reaches the systemd journal

Running the unit for real found a defect that no amount of reading it would have.
The startup banner printed the full URL including `?token=...`. Interactively that
is the point. Under systemd, **stdout is the journal**, so every start wrote the
token in cleartext into a file readable by root and the systemd-journal group,
giving away precisely what the `0600` token file protects.

The banner now prints the token only when stdout is a terminal. Otherwise it prints
the URL without it and names the file to read it from, and drops the "stop: Ctrl-C"
hint, since nobody is at a keyboard. Covered by three unit tests and by an assertion
in `scripts/verify-systemd-unit.sh` that greps the journal for the live token.

### Security: what replaces the loopback bind

0.1.0 refused a non-loopback bind because the token was per-session, there was no
origin check, and the transport is plain HTTP. That refusal is now gone, so:

- **A cookie is an ambient credential and the previous ones were not.** A browser
  attaches it to a cross-site request on its own, which a header or query token
  never was. A state-changing request authenticated *by the cookie* must therefore
  carry an `Origin` the Host allowlist accepts; a missing `Origin` is refused.
  Requests authenticated by a header or query parameter are exempt, because nothing
  spends those on a user's behalf.
- **The terminal websocket now performs its own Host, Origin, token, and
  enabled checks.** Websocket scopes never traverse HTTP middleware, so the guard
  protecting every `/api` route did not protect `/ws/terminal`. That was invisible
  while the bind was loopback-only. Recorded at
  `docs/end-to-end-debug-audit-2026-07-21.md:296-298`; now closed.
- **Still plain HTTP.** The token and the traffic are readable on the wire. Put the
  UI on a management segment or behind a TLS-terminating proxy named with
  `--allowed-host`.

### Added: the web UI is navigable at 24 techniques

The left rail was a flat list of 24. Part 2 of the same spec.

- **Grouped by ATT&CK tactic**, collapsible, with a count per group. A technique
  mapped to several tactics appears under each. The order is the kill chain, stated
  explicitly in `webui/src/lib/catalogView.ts`, because it is neither alphabetical
  nor numeric: Reconnaissance is the first tactic and carries the highest number
  (TA0043), and Exfiltration (TA0010) follows Command and Control (TA0011).
- **A filter box** matching technique id, name, use case id, and ATT&CK technique id
  at once, since an engineer arriving from a detection backlog has whichever
  identifier their ticket carried. Groups that empty out disappear.
- **Log-type toggles** for the five render paths the catalog uses.
- **A Docs tab** serving the three vendor CEF references and the two catalog
  expansion research notes from a fixed allowlist. The requested id is a dictionary
  key, never a path fragment, so traversal resolves to nothing. Rendered with
  `marked` (MIT), lazy-loaded the same way xterm already is, so the Emitter view's
  first paint is unchanged. `docs/` ships with the repository rather than the
  package, so on a non-editable install the tab says so instead of failing.
- **An anchor control in the run form**, `now` or `fixed`, defaulting to `now` for a
  live send and `fixed` for file output, with a notice before the run when a live
  send is about to go out with a fixed anchor. `POST /api/runs` now accepts
  `anchor` and returns the resolved `anchor_epoch` and an `anchor_warning`. The web
  path previously had no way to set the anchor at all, so a live send from the UI
  always carried the deterministic default: the CEF `eventtime` sits at the anchor
  while the syslog header is stamped at send time, and on a SIEM that keys on parsed
  event time no recent-window rule fires. That is indistinguishable from a broken
  detection, which is the exact ambiguity this project exists to remove.

### Fixed

- **The run readout claimed a cap that was not being applied.** It printed
  `cap 2000` on every run, including runs with no collector. The events-per-second
  cap is only enforced where there is an emitter to throttle, so a dry run or a
  file-only run is not limited at all, and the readout sat next to a measured rate
  an order of magnitude above the number it displayed. The figure was right and the
  label was false, which reads as the cap being broken. It now shows `uncapped` when
  no collector is attached, with a tooltip saying why, and `cap N` only when sends
  are actually governed by it. The value is frozen when a run starts, so toggling
  the destination mid-run cannot relabel a run already in flight.
- No `webbrowser.open` attempt when there is no display, which printed a `gio`
  "Operation not supported" error over the startup banner on every headless start.
- **UAT case CHAIN-16 could not pass.** It asserted the web UI has no scenario
  surface by grepping `replicant/web/server.py` for the literal string `scenario`,
  expecting zero hits. That file imports `replicant.scenario.engine` for
  `implemented_technique_ids`, so the grep already returned a hit with no scenario
  feature present. Re-expressed as what it meant: five candidate routes 404 and no
  scenario control exists in the UI.

### Docs

- The README safety-model table said the web server "binds to loopback only" and
  "requires a per-session token". Both were true and are not any more; rewritten to
  the controls that now exist.
- `CLAUDE.md`, `AGENTS.md`, and this file each claimed a test asserts the web UI's
  scenario surface is absent. **There is no such test.** The artifact is a manual
  UAT row (`tasks/uat-plan.md`, CHAIN-16). Corrected in all three.

## [0.2.0] - 2026-07-26

Catalog expansion: 11 techniques to 24. Every new entry is anchored to a
peer-reviewed paper with measured results, and the anchors plus the feasibility
analysis are recorded in `docs/technique-catalog-expansion-research.md` (round 1,
strongest anchor regardless of date) and
`docs/technique-catalog-expansion-research-round2.md` (round 2, restricted to
2023-2026 top-venue work with a firewall and IDS focus and a
deployment-evidence bar).

### Added: thirteen techniques

Each was selected because it exercises a detection that no existing entry
exercises. Where a new entry is a harder variant of an old one, the pairing is
deliberate: the existing entry is the easy case and the new one is the graded
version.

- **REP-012 jittered and fleet-aggregate C2 callback.** BAYWATCH (DSN 2016);
  aggregation-based detection across large campus networks (ACSAC 2023, which
  found 43% more periodic domains by aggregating across networks). REP-001 is
  fixed-interval and trips any periodicity test; this widens jitter and spreads a
  rare callback across a fleet so the period exists only in the aggregate.
- **REP-013 self-propagating malware spread.** PORTFILER (IEEE CNS 2021,
  precision above 0.94 on WannaCry-like and Mirai-like patterns from border
  connection logs). REP-003 is one source sweeping many hosts; this grows the
  count of distinct sources geometrically per generation.
- **REP-014 cryptomining pool session.** MineShark (NDSS 2025, ten months on a
  10 Gbps campus network, 105 pools, 17.6% encrypted, over 99.3% of false alarms
  auto-filtered); MineHunter (ACSAC 2021, precision 97.0% and recall 99.7% over
  28 TB). Long-lived, low-rate, roughly symmetric byte ratio.
- **REP-015 low-throughput DNS exfiltration.** Nadler, Aminov and Shabtai
  (Computers & Security, 2019). REP-004 runs at 20-200 queries per second; this
  runs at queries per *hour*, deliberately under the thresholds REP-004 trips.
- **REP-016 DGA NXDOMAIN cluster.** Pleiades (USENIX Security 2012, 15 months in
  a production ISP, twelve previously unknown DGA botnets); Woodbridge et al.
  2016 (AUC 0.9993). Requires the new `dns:dns-response` path, below.
- **REP-017 encrypted DNS (DoH) policy bypass.** CIRA-CIC-DoHBrw-2020 corpus and
  derived detection literature. The signal is an *absence*: resolver traffic stops
  as TLS sessions to a DoH resolver start.
- **REP-018 lateral movement login chain.** Hopper (USENIX Security 2021, 94.5%
  detection at fewer than 9 alerts per day over 780M internal logins). REP-007 is
  failure volume and REP-011 is one user in two countries; neither models a path
  with a mid-path credential switch.
- **REP-019 stealth scan below rate threshold.** Threshold Random Walk (Jung et
  al., IEEE S&P 2004), which is the detector this technique is parameterized to
  defeat. The negative control for REP-002 and REP-003.
- **REP-020 first contact with a newly registered domain.** PREDATOR (CCS 2016,
  70% detection at 0.35% false positive, days to weeks ahead of blacklists).
  REP-008 is a novel destination IP per host; this is organization-wide domain
  novelty.
- **REP-021 inbound perimeter scan reception.** "Have you SYN me?" (IMC 2024, ten
  years of telescope data, over 750M scanning campaigns, more than 45B packets).
  Every prior scan technique is outbound; this is the direction a real perimeter
  mostly logs, and it doubles as the false-positive source for outbound scan
  rules.
- **REP-022 multi-stage IDS alert chain.** Kill Chain State Machines (Wilkens et
  al., 446,458 alerts condensed to 700 scenario graphs); ALERTPRO (Computers &
  Security, 2023); AACT (2025, 61% alert reduction at 1.36% false negative over a
  six-month real SOC deployment). REP-009 is a rate spike with no ordering; this
  is kill-chain ordered on a held entity pair and buried in unrelated alert noise.
- **REP-023 TLS 1.3 C2 with flow-only signal.** "Extending C2 Traffic Detection
  Methodologies: From TLS 1.2 to TLS 1.3-enabled Malware" (RAID 2024, 10.1M flow
  dataset). Emits no handshake metadata at all, so a JA3 or cipher-suite rule has
  nothing to match. Low byte variance is the only signal left, which is the
  condition TLS 1.3 creates.
- **REP-024 internal host as proxy relay.** Adversarially robust residential
  proxy detection (NDSS; 15 months of collection, around 900 GB, 120k gateway and
  110k relayed connections). Models a host used as infrastructure rather than as
  attacker or target: paired inbound and outbound legs with correlated byte
  volumes.

### Added: `dns:dns-response` render path

The only new plumbing this expansion required. `dns:dns-query` carries no
response code, and a DGA's detectable artifact is *failed* resolution, so REP-016
was not expressible without it. Implemented on all three vendor profiles, with an
eighth golden line added to each reference document and to each golden test.

FortiGate signature id `54802` is confirmed. The extension key names
(`FTNTFGTrcode`, `FTNTFGTipaddr`, `PanOSDNSResponseCode`,
`PanOSDNSResolvedAddress`, `dns_rcode`, `dns_resolved_addr`) are `[Unverified]`
against live builds. A resolved address is emitted only when the name resolved,
so its absence is itself the NXDOMAIN signal.

This path also makes fast flux and DNS TTL anomaly techniques possible later, so
it is infrastructure rather than a one-off.

### Changed: benign look-alikes are now a correctness requirement

Bilot et al. (USENIX Security 2025) reimplemented eight state-of-the-art
provenance intrusion detection systems and found none deployment-ready despite
near-perfect published results, with a simple neural network matching them on
five of seven DARPA datasets. The implication for a telemetry generator is direct:
a plan that emits only the malicious pattern lets any detection score perfectly
while teaching the operator nothing.

So the catalog's existing `benign_baseline` field is now treated as a property to
generate, not just to document. REP-012 ships a benign periodic destination,
REP-013 a stable server population on the same port, REP-014 a bursty long-lived
session, REP-015 a same-volume low-cardinality parent, REP-016 a benign NXDOMAIN
trickle, REP-018 an admin star pattern, REP-019 sparse policy denies, REP-022
unrelated alert noise, REP-023 high-variance browsing, and REP-024 a sanctioned
proxy with an identical pattern. Tests assert each control is present.

### Added: `scanner_external` entity pool

Inbound scanner sources for REP-021, on `192.0.2.0/24`, the one IANA
documentation range no other pool drew from. `EntityConfig.scanner_reserve` skips
the low addresses of that range because the Check Point profile's default `origin`
is `192.0.2.1`, and a scan source that is also the reporting gateway's own address
would be nonsense in a log.

The usable ceiling is 500 addresses. This is a safety constraint and not a tuning
limit: the IMC study observed 465,251 unique scanners and Replicant cannot
represent that without leaving synthetic space. When the ceiling binds, the run
summary says `capped` rather than silently emitting fewer sources, and a test
asserts no shipped preset hits it.

### Fixed

- **REP-018 had no `max_events` cap** and produced 25 events against a limit of
  10, violating safety rule 4. Caught by the existing
  `test_builder_never_exceeds_max_events`, which is parameterized over every
  implemented technique and therefore covered the new entries automatically.
- **REP-013's spread factor was degenerate at the low preset.**
  `max(1, fanout // 6)` is 1 when `fanout` is 8, so each infected host spawned
  exactly one more, the population never grew, and the technique was a slow
  REP-003 rather than a propagation pattern. Floored at 2.

### Notes

- REP-022's kill-chain `stage` marker is engine-internal and deliberately never
  rendered. Real FortiOS has no such field, and emitting it would both make the
  record unrealistic and hand the answer to the detection under test. A test
  proves the chain is still recoverable from rendered CEF through attack-name
  order, ascending severity, and the held source and destination pair.
- At 24 entries the deferred backlog item to group the catalog by MITRE tactic in
  the web UI left rail stops being cosmetic and becomes close to a prerequisite
  for the menu staying usable.
- Ideas considered and rejected, with reasons, are recorded in both research
  documents: TLS fingerprinting (needs handshake metadata), malicious file
  download (hash fields invite pasting a real malware hash), Tor egress (the real
  detection is IP reputation, and naming real nodes would break the
  synthetic-entity rule), WAF payloads (moves toward carrying real exploit text,
  against safety rule 3), provenance techniques, LLM triage systems, and full APT
  campaign replay (already the Phase 4 scenario composer's job).

## [0.1.0] - 2026-07-21

First public release.

An earlier `v0.1.0` tag was cut mid-preparation and then re-cut on this commit.
Nothing had consumed it: the repository was private and the release was an
unpublished draft. The entries below therefore ship as part of 0.1.0 rather than
as a 0.1.1 follow-up, and the pre-release validation described in them is what
the tag actually contains.

### Security hardening

A final pre-publication code review found several ways the tool's own safety
claims could be violated. All are fixed here, each with a regression test.

- **The events-per-second cap could be silently disabled.** The emit loop treats
  a non-positive cap as "no limit", and neither `Settings.eps_cap` nor a
  `rate_override` was constrained, so a zero or negative value turned off the
  collector protection (safety rule 4) without any error. Both are now positive
  integers by construction at the model boundary, which the CLI, menu, web API,
  and scenario paths all pass through.
- **Concurrent web runs multiplied the cap, and run handles never expired.** Each
  run gets its own rate limiter, so N simultaneous runs delivered N times the
  configured eps to one collector, and the handle map grew for the life of the
  server. The web layer now allows one active run at a time (a second request
  gets HTTP 409) and retains only a bounded number of completed handles, never
  evicting a live one.
- **The web server's "loopback only" claim was not enforced.** `--host` was bound
  verbatim while the banner always said loopback, so `--host 0.0.0.0` exposed the
  UI on every interface. A non-loopback bind address is now refused before the
  socket is created; the claim is enforced, not just printed.
- **A run's manifest could be overwritten by another in the same second.** The
  manifest filename carried a second-precision timestamp, so two same-id,
  same-seed runs in one second resolved to one path and the second destroyed the
  first run's audit record (safety rule 5). Names now carry a unique token and are
  created exclusively.
- **Alternate-vendor runs claimed FortiGate identity.** A Palo Alto or Check Point
  run wrote a manifest asserting the Fortinet FortiGate log-source parser and
  framed its syslog with the FortiGate lab hostname, both sourced from
  FortiGate-flavoured defaults. Identity now comes from the active vendor profile,
  with an operator override still honoured. The PAN-OS and Check Point log-source
  names are `[Unverified]`, consistent with those profiles' reference docs.
- **A dropped event stream looked like a finished run.** In the web UI, any SSE
  error set the run to complete and removed the Stop control while the backend
  kept emitting. The UI now polls authoritative run status on a stream drop and
  keeps the run (and Stop) active until the backend reports a terminal state.

### Added

- **`--anchor` on `run` and `scenario run`**, accepting `now`, an epoch, or an
  ISO-8601 timestamp. This closes a real trap. Event times derive from a fixed
  anchor so identical seeds give byte-identical output, but that anchor was over
  a year in the past, and the syslog header is stamped at send time. A live run
  therefore delivered records whose header said *now* and whose CEF `eventtime`
  said **371 days ago**. On a SIEM keying on receipt time nothing looked wrong;
  on one keying on the parsed event time, every recent-window rule stayed silent,
  which is indistinguishable from the detection being broken. That ambiguity is
  the exact thing this project exists to remove. Sending with an anchor more than
  two days from now now prints a warning naming the drift and the remedy.

- **Continuous integration.** GitHub Actions across four jobs: Python on 3.11 and
  3.12, frontend on Node 18 and 20, shell linting, and the installer executed
  inside real `debian:12`, `rockylinux:9` and `ubuntu:22.04` containers with
  asserted outcomes. The installer job is a regression guard for the two defects
  found during pre-release validation, both of which are invisible to a dry run.
- **Frontend test suite.** vitest with jsdom and Testing Library, nine tests.
  The Python suite grew to 249.

### Fixed

- **Verification could report success for a command it never ran.** In
  `scripts/install.sh`, `verify_cmd` allocated its stderr capture file with an
  unchecked `mktemp`. Where mktemp failed (read-only or full `/tmp`, hardened
  container), the path was empty, the redirect could not open, the command never
  executed, and the function returned 0 regardless, printing a green `[ok]` for
  verification that had not happened. Temp allocation is now checked and fails
  closed.
- **Duplicated failure banner.** `set -E` propagates the `ERR` trap into
  command-substitution subshells, so an unguarded temp-file assignment printed
  six lines of failure output where three are specified.
- **`/api/catalog` reported every technique as implemented** from a hardcoded id
  set rather than from the engine, making the "not yet implemented" interface
  states unreachable and guaranteeing a wrong answer for any future technique
  added to the catalog without a planner.
- **CLI diagnostics went to stdout.** All nine error paths now write to stderr,
  so redirecting stdout no longer hides the reason a run refused.
- **`vendorLabel` returned functions for prototype keys.** `VENDOR_LABELS[id] ?? id`
  resolved `"constructor"` and `"toString"` through the prototype chain, so the
  `??` fallback never fired. Now an own-property check.
- **The web UI's events-per-second readout aliased against the rate limiter.** It
  sampled every 220ms and reported an instantaneous rate, while the limiter runs
  on a one-second period, so each sample landed either inside a burst or inside a
  sleep. During a run steadily delivering ~1660/s it alternated between 5313/s
  and **0/s, the latter printed next to an "EMITTING" indicator**, and the
  waveform was a sawtooth crashing to zero. The rate is now averaged over a
  trailing second, which spans a full burst-plus-sleep cycle. Display only: the
  limiter itself was always correct.
- **The waveform's window label was hardcoded** to "30s" while the plot held 48
  samples at 220ms, which is 10.6s. It is now derived from the sampling
  parameters.

### Documentation

- README now shows all three surfaces: the web UI catalog and technique detail,
  a live run with the delivered rate plotted against the cap, the embedded
  terminal running the Rich menu, and `replicant list`. All captured from the
  running product against a real loopback collector.

### Changed

- The events-per-second cap is documented as a **fixed-window average** rather
  than an instantaneous ceiling, at the limiter, in the README safety table, and
  below. It was previously stated only as "a cap", which reasonably reads as the
  stronger guarantee.

- **Input domains are constrained at the model boundary.** Collector `port` is
  bounded to 1..65535 and syslog `facility` to 0..23, and the web request bodies
  reject an unknown intensity, transport, or out-of-range port with a 422 instead
  of failing deep in a handler. Malformed-body tests cover each.

- **The web bundle no longer ships xterm.js on first paint.** The terminal view is
  loaded on demand when its tab opens, splitting the single ~578 kB chunk into a
  ~288 kB main chunk and a ~292 kB chunk fetched only if the terminal is used. The
  build no longer trips Vite's size warning.

- **Licensing hygiene for the web UI.** Every first-party frontend source and
  config file now carries the Apache header; the vendored shadcn/ui components
  carry a header crediting their MIT origin. `NOTICE` gains the bundled
  third-party attributions it was missing: IBM Plex (SIL OFL 1.1), shadcn/ui and
  Radix UI (MIT).

### What ships in 0.1.0

**Technique catalog.** Eleven techniques, `REP-001` through `REP-011`, each mapped one-to-one to a named detection use case and to MITRE ATT&CK:

| ID | Technique | Use case | ATT&CK |
|---|---|---|---|
| REP-001 | Periodic C2 callback (low-and-slow) | UC-001 | T1071, T1571 |
| REP-002 | Vertical port scan (one host, many ports) | UC-002a | T1046 |
| REP-003 | Horizontal sweep (one port, many hosts) | UC-002b | T1046, T1018 |
| REP-004 | DNS tunneling / DNS exfil | UC-003 | T1071.004, T1048.003 |
| REP-005 | Outbound exfil volume anomaly | UC-004 | T1041, T1048 |
| REP-006 | Destination fan-out burst | UC-005 | T1018, T1046 |
| REP-007 | Brute force and password spray | UC-006 | T1110, T1110.003, T1110.004 |
| REP-008 | Newly observed external destination per host | UC-007 | T1071, T1583 |
| REP-009 | IDS/IPS event-rate spike | UC-008 | T1595, T1190 |
| REP-010 | Denied outbound connection burst | UC-009 | T1071, T1090 |
| REP-011 | VPN geovelocity anomaly | UC-010 | T1078, T1133 |

**Vendor profiles.** Three, selectable with `--vendor {fortigate,paloalto,checkpoint}`, in the Rich menu (`[v]`), or in the web UI. One technique catalog and one scenario engine drive every vendor; only serialization differs. Each has a reference document with seven golden sample lines used as the correctness oracle, reproduced byte-for-byte by tests.

- **FortiGate (FortiOS).** Modeled first, field-for-field.
- **Palo Alto (PAN-OS)** and **Check Point (Log Exporter).** `[Unverified]` against live builds; the reference docs are grounded in vendor documentation and published samples, and say so.

**Scenario composition.** Three curated chains that compose the existing techniques into one deterministic multi-stage CEF timeline sharing a synthetic through-line:

- `SCEN-001` Perimeter intrusion to exfiltration (3 stages)
- `SCEN-002` Recon, first contact, DNS exfil (3 stages)
- `SCEN-003` External access to foothold (4 stages)

Each run writes an advisory document beside its manifest, mapping the chain to ATT&CK tactics, naming the cross-stage correlation key, and flagging tactics the catalog can exercise but this chain does not. The advisory is deterministic and derived from the composed events; no model generates it. It is coverage context only, and states so in its own header: you author the detection design.

**Three surfaces, one orchestrator.** Headless CLI (`replicant list|connect|run|scenario|web|menu`), a Rich terminal menu, and a browser UI with an embedded terminal. Anything the menu can do, the CLI can do headless.

**Transports.** UDP, TCP, and TLS syslog, with a loopback connectivity test.

**Safety model.** Five non-negotiable rules, verified behaviorally rather than only by inspection: single-collector egress that fails closed when no collector is configured; synthetic entities only (RFC1918 plus the documentation ranges, non-resolvable DNS parents); log strings only, with no command execution, scanning, or data movement; an events-per-second cap; and a manifest written for every run.

**Correction, 2026-09-06.** The preceding historical release text called every
DNS parent non-resolvable. `example.net` is an IANA documentation domain but can
resolve. The maintained invariant is that emitted names stay below IANA
documentation domains or `.invalid`, while Replicant performs no DNS lookup or
connection to them.

**Determinism.** Same seed plus technique plus parameters yields byte-identical output. Verified across 181,071-line scenario runs, advisories included.

**Linux installer.** `scripts/install.sh` handles prerequisites, virtualenv, package install, frontend build, and then verifies the result by loading the catalog, rendering CEF, and sending over loopback UDP. Flags: `--no-web`, `--dev`, `--yes`, `--dry-run`.

### Known limitations

- **Installer coverage.** Verified against live package repositories on Debian 12, Rocky 9, and Ubuntu 22.04 (where the correct behavior is a refusal). `[Unverified]` on AlmaLinux, on RHEL proper as distinct from Rocky, and on Arch and openSUSE, whose package mappings are carried over unexercised. The `sudo` elevation path, the interactive consent prompt, and the no-TTY refusal are also `[Unverified]`, because the container runs that validated everything else execute as root.
- **Ubuntu 22.04, Debian 11, and RHEL-family 8** ship Python below 3.11 and cannot be satisfied from their own repositories. The installer refuses on these with guidance rather than installing packages that would not help. Ubuntu 22.04 offers `python3.11` only as a release candidate (`3.11.0~rc1`), which the installer deliberately declines.
- **The events-per-second cap is a fixed-window cap,** not an instantaneous one. It counts to the cap, sleeps the remainder of the wall second, then resets, so events cluster at the head of each window. A sliding one-second window straddling a boundary was measured once at 59 against a cap of 50; the overall delivered rate held at 49.94/s. Treat the guarantee as a fixed-window average.
- **The web UI has no scenario surface.** Scenario composition is CLI and Rich menu only. Deferred by design. The deferral is checked by a manual UAT row (`tasks/uat-plan.md`, CHAIN-16), not by an automated test. Earlier revisions of this file described it as a test; that was wrong.
- **Signature IDs** for DNS `dns-query` (54803) and SSL-VPN tunnel-up (39947) are `[Unverified]` against a live FortiOS build and carry inline notes saying so. Confirm before customer use.
- **The built wheel is not yet self-contained.** The technique and scenario catalogs live in the repo-root `data/` directory, which the supported install (a git clone plus an editable install) resolves correctly and CI verifies in real containers. A plain `pip install` of the wheel would not bundle them. Relocating the catalogs into the package so the wheel stands alone is deferred to 0.1.1, since the shipping path does not use the wheel.

### Security

Replicant writes log text. It never executes commands, scans hosts, resolves or contacts real infrastructure, or moves real data. Attack names, signature labels, and byte counts are fields in a log line and nothing more.

Installing pulls packages from your distribution's repositories, PyPI, and npm. That is install-time egress and is separate from the runtime rule, which is unchanged: at run time the only network egress is the collector you configure.

### Attribution

This project uses MITRE ATT&CK. Copyright 2026 The MITRE Corporation. Reproduced and distributed with the permission of The MITRE Corporation. ATT&CK is a registered trademark of The MITRE Corporation. Use does not imply endorsement.

Licensed under the Apache License 2.0. Third-party notices are in [`NOTICE`](NOTICE).

[0.9.0]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.9.0
[0.8.0]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.8.0
[0.7.0]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.7.0
[0.6.1]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.6.1
[0.6.0]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.6.0
[0.5.2]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.5.2
[0.5.1]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.5.1
[0.5.0]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.5.0
[0.4.0]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.4.0
[0.3.1]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.3.1
[0.3.0]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.3.0
[0.2.0]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.2.0
[0.1.0]: https://github.com/404SecNotFound/Replicant/releases/tag/v0.1.0
