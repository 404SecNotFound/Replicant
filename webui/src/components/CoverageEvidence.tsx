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

import { useRef, useState } from "react";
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

const statuses = ["pass", "not_run", "fail_contract", "fail_no_events", "fail_no_alert", "inconclusive", "fail", "stale"];
const runId = (value: unknown) => typeof value === "string" && /^RUN-\d{8}T\d{6}Z-[a-f0-9]{6}$/.test(value);
const isTime = (value: number) => Number.isSafeInteger(value) && value > 0 && value < 1e11;
const isRun = (r: Run) => r && runId(r.run) && typeof r.technique === "string" && /^REP-\d{3}$/.test(r.technique)
  && isTime(r.ended) && Number.isSafeInteger(r.seed) && ["low", "medium", "high"].includes(r.intensity)
  && ["plan", "ingest"].includes(r.tier) && Array.isArray(r.stale) && r.stale.every((s) => typeof s === "string")
  && statuses.includes(r.generated) && statuses.includes(r.received) && (r.tier === "ingest" || r.received === "not_run");

function readSnapshot(text: string, vendor: string): Snapshot {
  const value = JSON.parse(text);
  const pilot = value?.pilot;
  if (value?.schema !== "replicant-coverage-1" || value.vendor !== vendor
      || !isTime(value.as_of) || !Number.isSafeInteger(value.max_days) || value.max_days < 1
      || !Array.isArray(value.runs) || !value.runs.every(isRun)
      || !Array.isArray(value.invalid) || !value.invalid.every(runId)
      || typeof value.joins?.vpn_to_path !== "boolean" || typeof value.joins?.path_to_shares !== "boolean"
      || !statuses.includes(pilot?.parsed) || !statuses.includes(pilot?.alerted)
      || [pilot.owner, pilot.rule, pilot.revision, pilot.parser].some((v) => v !== undefined && typeof v !== "string")
      || (pilot.observed !== undefined && !isTime(pilot.observed))
      || (pilot.runs !== undefined && (!Array.isArray(pilot.runs) || !pilot.runs.every(runId)))
      || (pilot.alerted === "pass" && (pilot.parsed !== "pass" || !pilot.observed || !pilot.owner || !pilot.rule || !pilot.revision
        || !pilot.parser || pilot.runs?.length !== 2 || pilot.runs[0] === pilot.runs[1]))) {
    throw new Error("Unexpected snapshot");
  }
  return value;
}

const status = (value?: string) => !value || value === "not_run" ? "Unmeasured" : value.replace(/_/g, " ");

function Evidence({ snapshot, technique }: { snapshot: Snapshot; technique: Technique }) {
  const runs = snapshot.runs.filter((r) => r.technique === technique.id);
  const pilot = technique.id === "REP-001" && snapshot.vendor === "fortigate" && technique.transferability === "transfers"
    ? snapshot.pilot : undefined;
  const now = Date.now() / 1000;
  const expired = now - snapshot.as_of > 86400 * snapshot.max_days || snapshot.as_of > now + 300;
  const oldPilot = pilot?.observed && (now - pilot.observed > 86400 * snapshot.max_days || pilot.observed > now + 300);
  const pilotStatus = (s?: string) => (expired || oldPilot) && s && s !== "not_run" ? "stale" : status(s);
  return <>
    <p className="mt-3 text-label text-text-3">
      {snapshot.vendor} · snapshot at {new Date(snapshot.as_of * 1000).toISOString()} · {snapshot.max_days} day limit
    </p>
    {snapshot.invalid.length > 0 && <p className="text-destructive">{snapshot.invalid.length} invalid packs excluded</p>}
    <p className="mt-2 font-mono text-label">Independent parse · {pilotStatus(pilot?.parsed)}</p>
    <p className="font-mono text-label">Paired lab alerts · {pilotStatus(pilot?.alerted)}</p>
    {pilot?.owner && <p className="break-words text-label">{pilot.owner} · {pilot.rule} {pilot.revision} · parser {pilot.parser}<br />{pilot.runs?.join(" / ")}</p>}
    {runs.length === 0 && <p className="mt-3 text-label">No local runs in this snapshot.</p>}
    <div className="mt-2 max-h-52 overflow-y-auto">
      {runs.map((r) => {
        const aged = now - r.ended > 86400 * snapshot.max_days || r.ended > now + 300;
        const stale = r.stale.length > 0 || aged || expired;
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
      VPN to path · {snapshot.joins.vpn_to_path ? "joined" : "broken"}<br />
      Path to shares · {snapshot.joins.path_to_shares ? "joined" : "broken"}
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
