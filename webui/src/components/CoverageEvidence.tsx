// Copyright 2026 Imran Hafeez (RZA)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import { useEffect, useReducer, useRef, useState } from "react";
import type { Technique } from "@/lib/api";

type Run = {
  technique: string;
  run: string;
  ended: number;
  tier: "plan" | "ingest";
  seed: number;
  intensity: string;
  stale: string[];
  generated: string;
  received: string;
};
type Pilot = {
  parsed: string;
  observed?: number;
  ended?: number;
  reason?: keyof typeof staleReasons;
  alerted: string;
  owner?: string;
  rule?: string;
  revision?: string;
  parser?: string;
  runs?: string[];
};
type Snapshot = {
  vendor: string;
  as_of: number;
  max_days: number;
  runs: Run[];
  pilot: Pilot;
  invalid: string[];
  joins: { vpn_to_path: boolean; path_to_shares: boolean };
};

const staleReasons = {
  age: "Pilot is past the age limit. Repeat the paired runs.",
  baseline: "Check the pre-run baseline for this pilot.",
  components: "Pilot inputs changed. Review the checkout and repeat the paired runs.",
  scope: "Pilot scope changed. Check the owner, parser and rule revisions.",
};
const statuses = ["pass", "not_run", "fail_contract", "fail_no_events", "fail_no_alert", "inconclusive", "fail", "stale"];
const runId = (value: unknown) => typeof value === "string" && /^RUN-\d{8}T\d{6}Z-[a-f0-9]{6}$/.test(value);
const isTime = (value: number) => Number.isSafeInteger(value) && value > 0 && value < 1e11;
const isRun = (r: Run) => r && runId(r.run) && typeof r.technique === "string" && /^REP-\d{3}$/.test(r.technique)
  && isTime(r.ended) && Number.isSafeInteger(r.seed) && ["low", "medium", "high"].includes(r.intensity)
  && ["plan", "ingest"].includes(r.tier) && Array.isArray(r.stale) && r.stale.every((s) => typeof s === "string")
  && statuses.includes(r.generated) && statuses.includes(r.received) && (r.tier === "ingest" || r.received === "not_run");

function validPilot(p: Pilot, vendor: string, asOf: number): boolean {
  if (!p) return false;
  if (p.parsed !== "pass") {
    return p.parsed === p.alerted && ["not_run", "stale", "inconclusive"].includes(p.parsed)
      && (p.reason === undefined || (p.parsed === "stale" && Object.keys(staleReasons).includes(p.reason)))
      && [p.owner, p.rule, p.revision, p.parser, p.observed, p.ended, p.runs].every((v) => v === undefined);
  }
  return vendor === "fortigate" && ["pass", "fail", "inconclusive"].includes(p.alerted)
    && p.reason === undefined
    && [p.owner, p.rule, p.revision, p.parser].every((v) => typeof v === "string" && v.trim().length > 0)
    && p.observed !== undefined && isTime(p.observed) && p.observed <= asOf
    && (p.ended === undefined || (isTime(p.ended) && p.ended <= p.observed))
    && Array.isArray(p.runs) && p.runs.length === 2 && p.runs.every(runId) && p.runs[0] !== p.runs[1];
}

function readSnapshot(text: string, vendor: string): Snapshot {
  const value = JSON.parse(text);
  if (value?.schema !== "replicant-coverage-1" || value.vendor !== vendor
      || !isTime(value.as_of) || !Number.isSafeInteger(value.max_days) || value.max_days < 1
      || !Array.isArray(value.runs) || !value.runs.every(isRun)
      || !Array.isArray(value.invalid) || !value.invalid.every(runId)
      || typeof value.joins?.vpn_to_path !== "boolean" || typeof value.joins?.path_to_shares !== "boolean"
      || !validPilot(value.pilot, vendor, value.as_of)) {
    throw new Error("Unexpected snapshot");
  }
  const ids = new Set(value.invalid);
  if (ids.size !== value.invalid.length) throw new Error("Duplicate pack");
  for (const run of value.runs) {
    if (ids.has(run.run) || (run.ended > value.as_of && !run.stale.includes("age"))) {
      throw new Error("Inconsistent run history");
    }
    ids.add(run.run);
  }
  return value;
}

// One timer for the next visible expiry. Recheck on tab resume and clock changes.
function useEvidenceTime(snapshot: Snapshot, runs: Run[], pilot?: Pilot) {
  const [, refresh] = useReducer((n: number) => n + 1, 0);
  const now = Math.floor(Date.now() / 1000);
  const limit = snapshot.max_days * 86400;
  let next = now + 60;
  for (const stamp of [snapshot.as_of, pilot?.ended, ...runs.map((r) => r.ended)]) {
    if (stamp !== undefined && now <= stamp + limit) next = Math.min(next, stamp + limit + 1);
  }
  useEffect(() => {
    const timer = window.setTimeout(refresh, Math.max(0, next * 1000 - Date.now()));
    return () => window.clearTimeout(timer);
  }, [next]);
  useEffect(() => {
    document.addEventListener("visibilitychange", refresh);
    window.addEventListener("focus", refresh);
    return () => {
      document.removeEventListener("visibilitychange", refresh);
      window.removeEventListener("focus", refresh);
    };
  }, []);
  return { now, outOfDate: (stamp: number) => now - stamp > limit || stamp > now + 300 };
}

const status = (value?: string) => !value || value === "not_run" ? "Unmeasured" : value.replace(/_/g, " ");

function Evidence({ snapshot, technique }: { snapshot: Snapshot; technique: Technique }) {
  const runs = snapshot.runs.filter((r) => r.technique === technique.id);
  const pilot = technique.id === "REP-001" && snapshot.vendor === "fortigate" && technique.transferability === "transfers"
    ? snapshot.pilot : undefined;
  const { now, outOfDate } = useEvidenceTime(snapshot, runs, pilot);
  const expired = outOfDate(snapshot.as_of);
  const missingEnd = pilot?.parsed === "pass" && pilot.ended === undefined;
  const oldPilot = pilot?.ended !== undefined && outOfDate(pilot.ended);
  const join = (joined: boolean) => expired ? "stale" : joined ? "joined" : "broken";
  const pilotStatus = (s?: string) => (expired || oldPilot || missingEnd) && s && s !== "not_run" ? "stale" : status(s);
  return <>
    <p className="mt-3 text-label text-text-3">
      {snapshot.vendor} · snapshot at {new Date(snapshot.as_of * 1000).toISOString()} · {snapshot.max_days} day limit
    </p>
    {expired && <p role="status" className="text-label text-destructive">
      Snapshot is stale. Check the clock and regenerate the snapshot to refresh plan joins.
    </p>}
    {snapshot.invalid.length > 0 && <p className="text-destructive">{snapshot.invalid.length} invalid packs excluded</p>}
    <p className="mt-2 font-mono text-label">Independent parse · {pilotStatus(pilot?.parsed)}</p>
    <p className="font-mono text-label">Paired lab alerts · {pilotStatus(pilot?.alerted)}</p>
    {missingEnd && <p className="text-label">Regenerate this snapshot from the original pilot files to check run age.</p>}
    {(oldPilot || pilot?.reason) && <p className="text-label">{staleReasons[pilot?.reason ?? "age"]}</p>}
    {pilot?.owner && <p className="break-words text-label">{pilot.owner} · {pilot.rule} {pilot.revision} · parser {pilot.parser}<br />{pilot.runs?.join(" / ")}</p>}
    {runs.length === 0 && <p className="mt-3 text-label">No local runs in this snapshot.</p>}
    <div className="mt-2 max-h-52 overflow-y-auto">
      {runs.map((r) => {
        const stale = r.stale.length > 0 || outOfDate(r.ended) || expired;
        return <details key={r.run} className="border-t py-2 text-label">
          <summary className="cursor-pointer font-mono">
            {r.tier} · {r.intensity} · {Math.max(0, Math.floor((now - r.ended) / 86400))}d ago<br />
            {stale ? "Stale · " + (r.stale.join(", ") || "age") : "Generated · " + status(r.generated) + " / Received · " + status(r.received)}
          </summary>
          <p>Seed {r.seed} · recorded plan {status(r.generated)} · receipt {status(r.received)}</p>
          <code className="break-all">{r.run}/REPORT.md</code>
        </details>;
      })}
    </div>
    <p className="mt-2 border-t pt-2 text-label">SCEN-005 plan · seed 1337<br />
      VPN to path · {join(snapshot.joins.vpn_to_path)}<br />
      Path to shares · {join(snapshot.joins.path_to_shares)}
    </p>
  </>;
}

export function CoverageEvidence({ vendor, technique }: { vendor: string; technique: Technique }) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [error, setError] = useState("");
  const request = useRef(0);
  const choose = (file?: File) => {
    const id = ++request.current;
    setSnapshot(null);
    setError("");
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setError("Choose a coverage snapshot smaller than 2 MiB.");
      return;
    }
    const reader = new FileReader();
    reader.onerror = () => { if (request.current === id) setError("Could not read this file."); };
    reader.onload = () => {
      if (request.current !== id) return;
      try {
        setSnapshot(readSnapshot(String(reader.result), vendor));
      } catch {
        setError("Choose a valid " + vendor + " coverage snapshot.");
      }
    };
    reader.readAsText(file);
  };
  const missing = Object.entries(technique.native_cef_fields_by_logical_family)
    .map(([family, f]) => ({ family, fields: [...f.unavailable.held, ...f.unavailable.varied] }))
    .filter((row) => row.fields.length);
  return <div className="border-b p-5">
    <div className="u-label">Evidence · {vendor}</div>
    {missing.map((row) => <p key={row.family} className="mt-2 break-words text-label">
      {row.family} lacks {row.fields.join(", ")}
    </p>)}
    <p className="my-2 text-label text-text-3">Open a trusted coverage snapshot locally. Results reflect the checkout that created it.</p>
    <input type="file" accept=".json" aria-label="Open coverage snapshot" className="w-full text-label"
      onChange={(e) => { choose(e.target.files?.[0]); e.target.value = ""; }} />
    {error && <p role="alert" className="text-label text-destructive">{error}</p>}
    {snapshot && <>
      <Evidence snapshot={snapshot} technique={technique} />
      <button type="button" className="quiet-button mt-2" onClick={() => choose()}>Clear snapshot</button>
    </>}
  </div>;
}
