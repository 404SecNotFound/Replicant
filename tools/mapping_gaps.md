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
