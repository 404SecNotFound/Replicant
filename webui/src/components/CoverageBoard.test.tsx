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

import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { Technique } from "@/lib/api";
import { CoverageBoard } from "./CoverageBoard";

function technique(id: string, name: string, tactics: string[], extra: Partial<Technique> = {}): Technique {
  return {
    id, name, tactics, ndr_rule: `NDR-${id}`, ndr_uc: `UC-${id}`, objective: `Objective of ${id}.`,
    search_aliases: [], logical_log_type: "traffic", logical_subtype: "forward", logical_families: ["traffic:forward"],
    log_type: "traffic", subtype: "forward", signature_id: "00013", action: "accept",
    native_log_type: "traffic", native_subtype: "forward", native_signature_id: "00013", native_action: "accept",
    native_metadata_scope: "primary", native_metadata_semantics: "", attack: ["T1071"], intensities: ["low", "medium", "high"],
    implemented: true, safety_notes: null, cef_fields_held: ["src"], cef_fields_varied: ["rt"],
    native_cef_fields_held: ["src", "dst"], native_cef_fields_varied: ["rt"],
    native_cef_fields_unavailable: { held: [], varied: [] }, native_cef_fields_by_logical_family: {},
    params: {}, distributions: {}, benign_baseline: `Baseline of ${id}.`, transferability: "transfers",
    transferability_note: null, references: [], ...extra,
  };
}

const CATALOG = [
  technique("REP-001", "Periodic C2 callback", ["TA0011 Command and Control"]),
  technique("REP-002", "Vertical port scan", ["TA0007 Discovery"]),
  technique("REP-005", "Outbound exfil volume", ["TA0010 Exfiltration", "TA0011 Command and Control"]),
  technique("REP-004", "DNS tunneling", ["TA0011 Command and Control"], {
    native_log_type: "dns", native_subtype: "dns-query", transferability: "parser-only", transferability_note: "Needs a DNS parser.",
  }),
];

describe("CoverageBoard", () => {
  it("draws one lane per tactic in kill-chain order, with multi-tactic entries in each", () => {
    render(<CoverageBoard techniques={CATALOG} selectedId="REP-001" onSelect={vi.fn()} />);
    const lanes = screen.getAllByRole("region").map((r) => r.getAttribute("aria-label"));
    expect(lanes).toEqual(["Discovery", "Command and Control", "Exfiltration"]);
    expect(within(screen.getByRole("region", { name: "Exfiltration" })).getByText("Outbound exfil volume")).toBeInTheDocument();
    expect(within(screen.getByRole("region", { name: "Command and Control" })).getByText("Outbound exfil volume")).toBeInTheDocument();
    expect(screen.getByText("4 techniques across 3 tactics")).toBeInTheDocument();
  });

  it("names the tactics no entry reaches instead of drawing them empty", () => {
    render(<CoverageBoard techniques={CATALOG} selectedId={null} onSelect={vi.fn()} />);
    expect(screen.getByText(/No firewall signal: Reconnaissance, Resource Development, Initial Access/)).toBeInTheDocument();
  });

  it("focuses a cell without leaving the board, and loads it only from the dossier", () => {
    const onSelect = vi.fn();
    render(<CoverageBoard techniques={CATALOG} selectedId="REP-001" onSelect={onSelect} />);
    const dossier = screen.getByRole("complementary", { name: "Technique dossier" });
    expect(within(dossier).getByText("Objective of REP-001.")).toBeInTheDocument();

    fireEvent.click(within(screen.getByRole("region", { name: "Discovery" })).getByRole("button", { name: /REP-002/ }));
    expect(onSelect).not.toHaveBeenCalled();
    expect(within(dossier).getByText("Objective of REP-002.")).toBeInTheDocument();
    expect(within(dossier).getByText("Baseline of REP-002.")).toBeInTheDocument();

    fireEvent.click(within(dossier).getByRole("button", { name: "Load into run workspace" }));
    expect(onSelect).toHaveBeenCalledWith(expect.objectContaining({ id: "REP-002" }));
  });

  it("discloses a parser-only entry in the dossier", () => {
    render(<CoverageBoard techniques={CATALOG} selectedId="REP-004" onSelect={vi.fn()} />);
    expect(screen.getByText(/Parser-only: a pass exercises field mapping, not the shipped rule. Needs a DNS parser./)).toBeInTheDocument();
  });

  it("filters by text and by log type, and says when nothing matches", () => {
    render(<CoverageBoard techniques={CATALOG} selectedId={null} onSelect={vi.fn()} />);
    fireEvent.change(screen.getByRole("textbox", { name: "Filter techniques" }), { target: { value: "port scan" } });
    expect(screen.getByRole("region", { name: "Discovery" })).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Command and Control" })).toBeNull();

    fireEvent.change(screen.getByRole("textbox", { name: "Filter techniques" }), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "dns:dns-query" }));
    expect(within(screen.getByRole("region", { name: "Command and Control" })).getAllByRole("button")).toHaveLength(1);

    fireEvent.change(screen.getByRole("textbox", { name: "Filter techniques" }), { target: { value: "nothing like this" } });
    expect(screen.getByText("No techniques match that filter.")).toBeInTheDocument();
  });
});

const runId = "RUN-20261214T100000Z-abc123";
function snapshot(vendor = "fortigate", stale: string[] = []) {
  const now = Math.floor(Date.now() / 1000);
  return {
    schema: "replicant-coverage-1", vendor, max_days: 30, as_of: now,
    joins: { vpn_to_path: true, path_to_shares: false }, invalid: [],
    pilot: { parsed: "not_run", alerted: "not_run" },
    runs: [{ technique: "REP-001", run: runId, tier: "ingest", intensity: "medium",
      seed: 1337, ended: now, stale, generated: "pass", received: "pass" }],
  };
}

function openSnapshot(vendor = "fortigate", stale: string[] = []) {
  upload(snapshot(vendor, stale));
}

function upload(data: unknown) {
  const file = new File([JSON.stringify(data)], "snapshot.json", { type: "application/json" });
  fireEvent.change(screen.getByLabelText("Open coverage snapshot"), { target: { files: [file] } });
}

it("scopes local evidence to one technique and clears it on a profile change", async () => {
  const props = { techniques: CATALOG, selectedId: "REP-001", onSelect: vi.fn() };
  const { rerender } = render(<CoverageBoard {...props} vendor="fortigate" />);
  openSnapshot();
  expect(await screen.findByText(/Generated · pass .*Received · pass/)).toBeInTheDocument();
  expect(screen.getByText("Paired lab alerts · Unmeasured")).toBeInTheDocument();
  expect(screen.getByText(/Path to shares · broken/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /REP-002/ }));
  expect(screen.getByText("No local runs in this snapshot.")).toBeInTheDocument();
  expect(screen.queryByText(/Generated · pass/)).toBeNull();
  rerender(<CoverageBoard {...props} vendor="checkpoint" />);
  expect(screen.queryByText("Clear snapshot")).toBeNull();
});

it("keeps stale history without displaying a current pass", async () => {
  render(<CoverageBoard techniques={CATALOG} selectedId="REP-001" onSelect={vi.fn()} vendor="fortigate" />);
  openSnapshot("fortigate", ["components"]);
  expect(await screen.findByText(/Stale · components/)).toBeInTheDocument();
  expect(screen.queryByText(/Generated · pass/)).toBeNull();
  expect(screen.getByText(runId + "/REPORT.md")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Clear snapshot" }));
  expect(screen.queryByText(/Stale · components/)).toBeNull();
});

it("discards the previous snapshot if its replacement has a different vendor", async () => {
  render(<CoverageBoard techniques={CATALOG} selectedId="REP-001" onSelect={vi.fn()} vendor="fortigate" />);
  openSnapshot();
  await screen.findByText("Clear snapshot");
  openSnapshot("paloalto");
  expect(await screen.findByRole("alert")).toHaveTextContent("valid fortigate coverage snapshot");
  expect(screen.queryByText(/Generated · pass/)).toBeNull();
});

function paired(ended: number) {
  return {
    parsed: "pass", alerted: "pass", ended, observed: ended + 120,
    owner: "team", parser: "2", rule: "fixture", revision: "3",
    runs: ["RUN-20261214T100000Z-123456", "RUN-20261214T110000Z-789abc"],
  };
}

it("expires the older pilot, run and plan joins independently while the board stays open", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] });
  try {
    vi.setSystemTime(new Date("2026-12-16T12:00:00Z"));
    render(<CoverageBoard techniques={CATALOG} selectedId="REP-001" onSelect={vi.fn()} vendor="fortigate" />);
    const data = snapshot();
    data.max_days = 1;
    data.runs[0].ended -= 86400 - 5;
    upload({ ...data, pilot: paired(data.as_of - 86400 + 2) });
    await vi.waitFor(() => screen.getByText("Paired lab alerts · pass"));
    act(() => vi.advanceTimersByTime(2000));
    expect(screen.getByText("Paired lab alerts · pass")).toBeInTheDocument();
    act(() => vi.advanceTimersByTime(1000));
    expect(screen.getByText("Independent parse · stale")).toBeInTheDocument();
    expect(screen.getByText("Paired lab alerts · stale")).toBeInTheDocument();
    expect(screen.getByText(/Generated · pass/)).toBeInTheDocument();
    act(() => vi.advanceTimersByTime(3000));
    expect(screen.getByText(/Stale · age/)).toBeInTheDocument();
    expect(screen.getByText(/VPN to path · joined/)).toBeInTheDocument();
    vi.setSystemTime((data.as_of + 86401) * 1000);
    fireEvent(document, new Event("visibilitychange"));
    expect(screen.getByText(/Snapshot is stale/)).toBeInTheDocument();
    expect(screen.getByText(/VPN to path · stale/)).toBeInTheDocument();
    expect(screen.getByText(/Path to shares · stale/)).toBeInTheDocument();
    expect(screen.queryByText(/VPN to path · joined/)).toBeNull();
    fireEvent.click(screen.getByText("Clear snapshot"));
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});

it("retains an older snapshot but cannot certify a pilot with only a query timestamp", async () => {
  render(<CoverageBoard techniques={CATALOG} selectedId="REP-001" onSelect={vi.fn()} vendor="fortigate" />);
  const data = snapshot();
  upload({ ...data, pilot: { ...paired(data.as_of - 600), ended: undefined } });
  expect(await screen.findByText("Independent parse · stale")).toBeInTheDocument();
  expect(screen.getByText(/Regenerate.*pilot/)).toBeInTheDocument();
  expect(screen.getByText(/Generated · pass/)).toBeInTheDocument();
});

it("shows the reason for a stale baseline without claiming a measurement", async () => {
  render(<CoverageBoard techniques={CATALOG} selectedId="REP-001" onSelect={vi.fn()} vendor="fortigate" />);
  upload({ ...snapshot(), pilot: { parsed: "stale", alerted: "stale", reason: "baseline" } });
  expect(await screen.findByText(/pre-run baseline/)).toBeInTheDocument();
  expect(screen.getByText("Paired lab alerts · stale")).toBeInTheDocument();
});

it.each(["duplicate", "excluded", "future", "missing metadata", "inverted", "same pilot ID"])(
  "discards ambiguous evidence (%s)", async (problem) => {
    render(<CoverageBoard techniques={CATALOG} selectedId="REP-001" onSelect={vi.fn()} vendor="fortigate" />);
    const data = snapshot();
    const pilot = paired(data.as_of - 200);
    if (problem === "duplicate") data.runs.push({ ...data.runs[0] });
    if (problem === "future") data.runs[0].ended++;
    if (problem === "inverted") pilot.ended = pilot.observed + 1;
    if (problem === "same pilot ID") pilot.runs[1] = pilot.runs[0];
    upload({
      ...data,
      invalid: problem === "excluded" ? [runId] : [],
      pilot: problem === "missing metadata" ? { parsed: "pass", alerted: "fail" } : pilot,
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("valid fortigate coverage snapshot");
    expect(screen.queryByText(/Generated · pass/)).toBeNull();
  }
);

it("keeps failed alerts separate from parsing and leaves a future-dated pack stale", async () => {
  render(<CoverageBoard techniques={CATALOG} selectedId="REP-001" onSelect={vi.fn()} vendor="fortigate" />);
  const data = snapshot("fortigate", ["age"]);
  data.runs[0].ended++;
  upload({ ...data, pilot: { ...paired(data.as_of - 300), alerted: "fail" } });
  expect(await screen.findByText("Independent parse · pass")).toBeInTheDocument();
  expect(screen.getByText("Paired lab alerts · fail")).toBeInTheDocument();
  expect(screen.getByText(/Stale · age/)).toBeInTheDocument();
  expect(screen.queryByText(/Generated · pass/)).toBeNull();
});
