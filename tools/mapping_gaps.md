# Prioritize missing native mappings

Run from a source checkout. The default checks all catalog entries on all
profiles at low intensity, seed 1337, with both controls. Use either filter
repeatedly to narrow the question.

```bash
python -m tools.mapping_gaps
python -m tools.mapping_gaps --vendor checkpoint --technique REP-014 --technique REP-005
python -m tools.mapping_gaps --vendor paloalto --technique REP-043
```

The first two commands exit 1 with gaps. The last exits 0. An invalid
selection, truncated plan, missing family, unreadable flow or signal
absent from every positive event makes the report inconclusive (exit 2).
Each plan digest identifies the actual sample.

## Read the priority list

A gap is a technique, vendor, family and held or varied field with planned
values but no declared native mapping. The report groups gaps by vendor and
field. `affected` lists the families, occurrences and named measurement axes.
Rank first by the number of distinct techniques with an explicit axis field
or grouping dependency, then by the number of affected techniques, then
by planned occurrences. Vendor and field break ties. A large DNS plan
therefore cannot outweigh a direct session-count dependency on volume alone.

These are engineering priorities. An external rule or a custom relationship
check can depend on fields outside the declared axes. Inspect the suggested
next step for each field. Check [values](value_review.md) separately for
mapped fields. This inventory counts declarations and planned occurrences.
Only the flow check below reads rendered CEF. No traffic leaves the process.

## Review a possible grouping change

For Check Point entries missing a native session ID, the tool compares
`src`, `spt`, `dst`, `dpt` and `proto` from parsed CEF with the plan.
It checks each session-bearing event across families and controls together.
The first fault points to a one-based line in the full plan.

| Flow result | What to do |
| --- | --- |
| `preserved` | At least one session repeated and grouping agreed in both directions. Test tuple grouping over more seeds and real parser data before use. |
| `singletons` | Every session appeared once. Add a repeated-session test before drawing conclusions. |
| `collapsed` | Several sessions reused a tuple. Require a session identifier or reconsider the join. |
| `split` | One session produced several tuples. Inspect continuity before grouping. |
| `invalid` | A tuple component or vendor did not match the plan. Inspect the render first. |

REP-014 now holds each source port for its TCP session. At the default
preset the two sessions correspond to two tuples across 240 records.
REP-005 reuses tuples across history windows. A tuple cannot recover a
native identifier or establish a cross-source join. Even a preserved sample
leaves the mapping gap open. Delivery and detection remain unmeasured.

## Test idle timeouts on Check Point flows

Read `idle_checks` beside `flow_checks` in the same JSON. For each
directional tuple, start a new group when the gap since its previous
record **exceeds** a nonnegative whole number of seconds. The tool checks
the parsed time and all five tuple fields against the plan. It uses the
planned session ID only to score the grouping.

```bash
python -m tools.mapping_gaps --vendor checkpoint --seed 1337 --intensity low \
  --technique REP-005 --technique REP-014 --technique REP-017
```

For this sample, REP-005 reuses tuples across 120 session boundaries.
The closest reuse is 5,208 seconds apart. A timeout of 5,207 seconds or
less separates them. REP-017 needs at most 1,669 seconds. REP-014 needs
at least 60 seconds to keep repeated observations together. Each plan is
scored separately. Repeat with other seeds and intensities before choosing
a timeout for a lab test.

| Status | Interpretation |
| --- | --- |
| `feasible` | The inclusive range from `min_seconds` to `max_seconds` reproduces the sampled groups. A null maximum means this sample imposed no upper bound. |
| `unconstrained` | Every row has its own tuple and session. No timeout boundary was exercised. |
| `impossible` | A session changed tuples or reappeared after another session on the same tuple, or the required bounds conflict. Simultaneous distinct sessions on one tuple cannot be separated. |
| `invalid` | Check the reference session IDs, event order, normalized time and tuple fields at `first_fault_line`. No range is offered. |

`same_session` and `different_session` count adjacent pairs on each tuple
across both controls. An invalid input can leave these counts incomplete.
An interval establishes only the grouping of this sample. The native ID
gap, exit status and delivery and detection limits are unchanged.
