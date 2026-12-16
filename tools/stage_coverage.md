# Review scenario stages

From a trusted checkout, choose a new output directory and run

```sh
python -m tools.stage_coverage --out out/stages --seed 1337
```

Open `out/stages/index.html` locally in a current browser. The file works
offline, with no scripts or external resources. The adjacent `stages.json`
contains the same counts and the plan SHA-256 for each scenario. Regenerate
after changing checkout, seed or profiles. The UTC timestamp is report
creation time. The plan uses the fixed catalog anchor, natural durations,
each stage's intensity and both streams.

Use the filters to select stages. Counts can overlap. The two totals at
the top always refer to all scenarios. Expand any row to inspect its
positive ATT&CK tactics, correlations measured by the advisory, catalog
limitations and suggested checks. Stage numbers start at zero.

- **Incomplete** means a requested stream is missing, an unexpected
  stream appeared or the stage was truncated. Use the scenario preview
  command under the chain to reproduce the plan. Review the preset,
  generator and [planned controls](../docs/run-manifest.md#preview-scenario-controls).
- **No foil** means the technique declares no benign stream. Provide an
  independent comparison before drawing conclusions about false alerts.
- **Parser only** means a live rule depends on context the synthetic
  records cannot supply. Review the limitation even when all fields map.
- A **profile gap** counts planned values of a declared field without
  a native mapping in that record family. For instance, SCEN-004 stage 1
  has 480 planned session IDs at seed 1337 with no Check Point session
  mapping. A field absent by design on a different family contributes zero.
  Do not add field counts to estimate unique events. Use
  [mapping review](mapping_gaps.md) to investigate a technique separately.

The composer retains zero-based stage indices alongside sorted events only
when requested for local analysis. This keeps overlapping windows separate.
Indices never enter the typed event, rendered lines or run manifest.
A populated mapping says nothing about parsed values, delivery or a rule
firing. Use [scenario parser checks](scenario_check.md) for normalized data.

Exit 0 means all declared control streams were available. Profile gaps,
parser limitations and undeclared foils can remain. Exit 1 writes the
report with incomplete controls. Exit 2 means generation failed or the
output path was unavailable. Existing reports are never overwritten.
