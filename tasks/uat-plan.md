# Replicant — User Acceptance Test (UAT) Plan

Owner (QA lead): Claude Code (automated suites) + DJR/RZA (manual suites)
Status: **Revision 5**. Round 1 automated scope executed and signed **GO**, with
manual Suites C/D still open; Round 2 (Phase 4
scenarios + Linux installer) executed to **CONDITIONAL GO**, with manual and
unprivileged-host cases still open; Round 3 (live SIEM
ingestion) authored, blocked on a lab; Round 4 (PR #101 validation trust foundations)
authored and not executed as a UAT round; Round 5 (operations console web UI) authored,
with its automated case executed and its manual cases open.
Authored: 2026-07-19 · Revised: 2026-10-20

**Revision history**
- **r1 (2026-07-19)** — Phases 1, 1.5, 2, 3. Suites A–E. Executed; automated verdict GO; Suites C/D still pending DJR.
- **r2 (2026-07-21)** — adds Suite F (Phase 4 scenario composition, PR #7) and Suite G (Linux installer, PR #8), plus TUI-07..09. Refreshes facts that went stale between the two rounds.
- **r3 (2026-07-29)** — adds Suite H (live SIEM ingestion) and requirements LR-1..LR-6. Moves live SIEM ingestion out of "Out of scope", where it had sat since r1 with no pass criteria attached. This is the oldest open item in the project and it predates v0.1.0; until now the plan gave a tester nothing to measure it against, so the result would have been an opinion rather than a record.
- **r4 (2026-09-06)** adds the PR #101 write-ahead manifest and rate-contract
  checks, plus WEB-07..15 and UI-07..08 for the server-side browser bootstrap,
  cookie-only SPA, session lifecycle, Vite proxy authority, and active-run vendor
  lock. These cases are authored only. Empty Result cells are deliberate and no
  manual pass is claimed.
- **r5 (2026-10-20)** follows the web UI's operations-console revision (PR #123,
  `docs/webui-silver-red-design.md` revision 2026-10-19). UI-01, UI-03 and UI-04
  described the retired Factory shell and are rewritten against the current one; their
  previous text is recorded in the Suite D note. Adds WEB-17 (the new frontend guards,
  executed) and UI-09..12 (Coverage tab, Wire view, handling frame, narrow layout,
  manual and open). Round 5 below holds their exit criteria.
  Same day, follow-up: the catalog counts still said 26, from an earlier revision. FR-1, FR-15, CORE-01,
  CORE-13, WEB-03, TUI-01 and the Suite C prompt now say 31 techniques, 31 contracts and
  93 Tier 0 presets, checked against `replicant/data/technique-catalog.yaml` and
  `tests/test_validation_contracts.py`. No executed result changed.

## 1. Purpose & scope

Validate that Replicant meets its stated requirements and non-negotiable safety rules across **every surface and every claim** before it is treated as production-ready. Round 1 was the quality gate on Phases 1, 1.5, 2, and 3. Round 2 extends that gate over Phase 4 scenario composition and the Linux install script, neither of which existed when this plan was first written. Round 4 adds focused regression criteria for the changed browser trust boundary and vendor identity controls; it does not alter the earlier verdicts.

**Product under test:** Round 4 targets PR #101 on
`codex/validation-trust-foundations`; pin the merge commit in the execution
record before running it. Round 3 targets `main` @ `f9894dc` (v0.3.1 plus the
light theme and screenshot work). Round 2 was authored against `main` @
`0af51f7` (PR #8 merge); Round 1 ran against `main` @ `8fe3d31`. The delta into
Round 3 is the v0.2.0 catalog expansion (11 → 24 techniques), the web UI access
and navigation work, multi-vendor `[Unverified]` references, the v0.3.1
packaging fix, and the light theme.

**In scope — Round 1 (executed)**
- 11 techniques (REP-001..REP-011), each with a unique `ndr_uc`.
- 3 vendor profiles (FortiGate, Palo Alto, Check Point) on all 3 surfaces.
- 3 transports (UDP, TCP, TLS) + loopback connectivity test.
- CEF correctness against the golden-line oracles.
- 3 surfaces: headless CLI, Rich TUI menu, web UI (+ embedded terminal).
- Manifests, determinism, intensity/duration handling.
- The 5 non-negotiable safety rules.
- Quality gate (pytest / black / ruff / mypy / frontend build).

**In scope — Round 2 (new)**
- Phase 4 scenario composition: the 3 curated chains (SCEN-001/002/003), `replicant scenario list|show|run`, and the Rich menu `[a]` flow.
- The paired manifest + advisory artifacts written after normal scenario completion or a handled stop, the error-manifest-only failure path, and the advisory's coverage/correlation boundary.
- `scripts/install.sh` on a real Linux host: flags, consent and sudo scope, the distribution package mappings, and the self-verification step.
- The use-case detail panel shipped in PR #6, to the extent Suite D touches it.

**In scope — Round 3 (new)**
- **Live ingestion into a real LogRhythm deployment.** Every transport test in Rounds 1 and 2 used a loopback receiver, so nothing in this plan has ever proved that a real SIEM identifies the log source, parses the CEF, or fires on it.
- Event-time correctness on a live send: `--anchor now` versus the default fixed anchor, and the stale-anchor warning.
- MPE parsing fidelity against the field-mapping table in `docs/fortigate-cef-reference.md`, which is the oracle for what each field is supposed to become.
- Resolving the two `[Unverified]` FortiGate signature IDs (`dns:dns-query` 54803, SSL-VPN `tunnel-up` 39947) against a real parser.
- Whether the detection a technique targets actually fires on the malicious pattern **and stays quiet on the benign baseline**.

**In scope, Round 4 (authored, not executed)**

- Durable initial, checkpoint, and terminal manifest states; exact rendered-count
  semantics; collision-resistant paths; and the emission-error path that keeps a
  finalized manifest without writing a scenario advisory.
- The configured collector rate as a hard ceiling, with above-cap overrides
  rejected and non-sending runs explicitly unthrottled with `rate=null`.
- The server-side `303` exchange that removes a browser launch token before the
  SPA or its dependencies execute, followed by cookie-only browser traffic.
- Independent, 12-hour in-memory session ids, one-browser logout, and
  thread-safe issuance, validation, expiry, and revocation.
- The Vite development proxy's tokenized-root bootstrap and preservation of the
  browser-facing `Host` for Origin checks on writes and terminal WebSockets.
- Vendor-native catalog refresh while idle, plus the vendor selector lock and
  release around both local and server-discovered active runs.

**Out of scope**
- **Authoring or tuning the LogRhythm AIE rules themselves.** Replicant exercises a detection; it does not write one. A rule that does not exist in the lab is a gap in the lab, not a defect in Replicant, and is recorded as such.
- SIEMs other than LogRhythm. The blueprint is explicit that LogRhythm is first; Splunk, Sentinel and Elastic are not covered here.
- Web UI scenario support. Deferred fast-follow per `docs/phase4-scenario-composition-design.md` §13; the SPA and `web/server.py` carry zero scenario surface today. CHAIN-16 asserts that absence rather than testing function.
- macOS and Windows installer support, container images, systemd units, and system-wide `/opt` deployment. All stated non-goals in `docs/linux-install-script-design.md` §9.
- Ad-hoc scenario chains from CLI arguments (curated catalog only) and the optional LLM advisor seam. Both deferred, §13.

## 2. Environment & entry criteria

Historical setup used before the Round 1/2 Suite A/B execution:

```bash
git checkout main && git pull                 # UAT the shipping product
python3.12 -m venv .venv 2>/dev/null || true  # venv already exists
pip install -e ".[web]"                        # web extra for replicant web + API tests
(cd webui && npm install && npm run build)     # produce webui/dist so replicant web serves the SPA
mkdir -p out                                   # Suite F writes scenario CEF to ./out
```

**Historical Round 1/2 entry criteria**

These criteria applied to their recorded execution. They are not prerequisites
for Round 4, which targets the open validation branch below.

- [ ] On `main` @ `0af51f7`, clean working tree.
- [ ] `.venv` tools runnable: pytest 9.1.1, black, ruff, mypy, Python 3.12.13. Record the exact versions at execution time.
- [ ] `webui/dist` built (else `replicant web` serves a build-me stub).
- [ ] No open PRs against `main` (confirmed 2026-07-21: PR #5, #6, #7, #8 all merged; list empty).
- [ ] `manifests/` snapshotted or emptied before Suite F, so CHAIN-03 can prove `scenario show` writes nothing.
- [ ] **No other session or process holds the working tree during Suite F.** CHAIN-03 and CHAIN-11 assert that nothing was written; a concurrent edit inside the measurement window produces a false FAIL. This happened during the 2026-07-21 run (see OBS-D).

**Round 4 entry criteria (current)**

- [ ] PR #101 or its merge commit is checked out and recorded; do not use the
  historical Round 1 to 3 commit pins above for WEB-07..15 or UI-07..08.
- [ ] For UI-08, ports 8000 and 5173 are free, the backend is loopback-bound with
  the terminal enabled, and browser developer tools are open before navigation.
- [ ] Record automated results and manual results separately. Passing pytest or
  Vitest is not evidence that the live Vite browser flow was driven.

**Suite G entry criteria (installer — additional, and currently unmet)**
- [ ] A disposable Linux VM with sudo and network access. Suite G changes system packages, so it must not run on a host anyone cares about.
- [ ] At minimum one host from each group: a distro shipping Python ≥ 3.11 (Debian 12, Ubuntu 24.04, Fedora) and one shipping < 3.11 (Ubuntu 22.04, RHEL/Rocky 9). The second group is what confirms or clears DEF-004.
- [ ] Ability to snapshot and roll back the VM between cases. INST-06/07/11/17 deliberately leave the host in a changed or failed state.
- [ ] **Status 2026-07-21: NOT MET.** No Linux host is available. Every Suite G case except INST-03 and INST-04 is BLOCKED. `scripts/install.sh` has never been executed on Linux.
- **Later correction, 2026-07-21:** the preceding entry criterion records the
  state before execution. Suite G was subsequently exercised in Debian 12,
  Rocky 9, and Ubuntu 22.04 containers and reached 18/20; the interactive
  consent, no-TTY refusal, and unprivileged `sudo` path remain open. See the
  execution record and Round 2 verdict below.

**Suite H entry criteria (live SIEM — additional)**
- [ ] A LogRhythm deployment DJR controls and is authorised to send test data into. Suite H writes synthetic events into a real log store; they are indistinguishable from production data to anyone who did not run the test, so the destination must be a lab, not a customer or a shared production estate.
- [ ] A syslog log source configured for the sending host, and a FortiGate MPE policy available to it. FortiGate first: it is the only vendor whose golden lines are confirmed rather than `[Unverified]`.
- [ ] Network path from the Replicant host to the collector on the chosen port, and a way to observe arrival independent of the SIEM UI (a packet capture, or the collector's own counters). SIEM-11 needs this to prove the egress claim rather than infer it.
- [ ] At least one AIE rule or alarm in the lab that corresponds to a technique's `ndr_uc`. Without one, SIEM-08 and SIEM-09 cannot run and Round 3 stops at "parses correctly", which is a weaker claim than the one this suite exists to make.
- [ ] A marker to bound the test window (a note of the start time, or a dedicated log source), so events from this suite can be separated from whatever else the lab ingests.
- [ ] **Status 2026-07-29: NOT MET.** No live SIEM has been available at any point in this project. Every Suite H case is **BLOCKED**. Replicant has never sent a single event to a real SIEM.

## 3. Requirement traceability matrix (RTM)

| Req | Requirement (source) | Test case(s) | Owner |
|-----|----------------------|--------------|-------|
| SR-1 | Only egress is the operator-configured collector; fail closed if none (CLAUDE.md safety 1) | SAFE-01, CORE-07, CHAIN-11, INST-14, SIEM-11 | Both |
| SR-2 | All entities synthetic: RFC1918 plus 192.0.2/24, 198.51.100/24, and 203.0.113/24; DNS strings use IANA documentation domains or `.invalid`, and Replicant performs no DNS resolution (safety 2) | SAFE-02, CORE-06, CHAIN-15, SIEM-12 | Both |
| SR-3 | No real attacks — writes log strings only (safety 3) | SAFE-03 | Claude |
| SR-4 | Respect eps cap, default 2000 (safety 4) | SAFE-04, CORE-08, CHAIN-14, SIEM-07 | Both |
| SR-5 | Every run writes a manifest (seed, technique, params, entities, target, counts, times) (safety 5) | SAFE-05, CORE-05, CHAIN-05, INST-16, SIEM-13 | Both |
| FR-1 | 31 techniques (REP-001..024, REP-028, REP-030, REP-043, REP-046, REP-052..054), each with a unique `ndr_uc`; expansion entries retain their evidence metadata | CORE-01 | Claude |
| FR-2 | 3 vendors selectable on CLI, menu, web while idle; the web selection and native catalog metadata stay fixed during an active run | CORE-04, TUI-03, UI-03, UI-07, CHAIN-13 | Both |
| FR-3 | 3 transports UDP/TCP/TLS + loopback test (phase 2) | CORE-03 | Claude |
| FR-4 | CEF golden-line correctness per vendor (blueprint / *-cef-reference.md) | CORE-02 | Claude |
| FR-5 | Menu/CLI parity — anything the menu does, `replicant run` does headless (CLAUDE.md architecture) | CORE-09, TUI-05 | Both |
| FR-6 | Determinism — same seed+technique+params → same plan / byte-identical `--to-file` (CLAUDE.md standards) | CORE-05, CHAIN-06 | Claude |
| FR-7 | Web UI over the same Orchestrator (phase 1.5) | WEB-01..17, UI-01..12 | Both |
| FR-8 | Intensity presets low/medium/high + duration parsing (blueprint) | CORE-05, TUI-04, CHAIN-12 | Both |
| FR-9 | Scenario catalog composes multi-stage chains; `list`/`show`/`run` all reachable headless (phase 4) | CHAIN-01..04 | Claude |
| FR-10 | Normal completion and handled stops write a paired scenario manifest + advisory with matching stems; emission errors retain only the finalized error manifest (phase 4 design §7) | CHAIN-05, CHAIN-06, CORE-12 | Claude |
| FR-11 | Stage offsets, off-hours alignment, and correlation keys surfaced on both CLI and menu (phase 4) | CHAIN-07, CHAIN-08, TUI-07..09 | Both |
| FR-12 | Advisory is coverage/correlation only — humans author detection design (CLAUDE.md phase 4 boundary) | CHAIN-09, CHAIN-10, TUI-08 | Both |
| FR-13 | A browser launch token is exchanged by a clean server redirect before SPA execution; subsequent browser traffic is cookie-only while explicit API credentials remain independent | WEB-07..11, UI-08 | Both |
| FR-14 | Vite preserves the browser-facing Host through bootstrap, API, and WebSocket proxying so the backend Origin comparison remains valid | WEB-12, UI-08 | Both |
| FR-15 | All 31 techniques have machine-readable offline validation contracts; Tier 0 evaluates plans without I/O and Tier 1 observes loopback UDP/TCP delivery and parseability without claiming a rule alert | CORE-13, CORE-14, WEB-16 | Claude |
| FR-16 | Every validation writes a bounded eight-file evidence pack and a replay recipe that reproduces the canonical event-plan bytes | CORE-15 | Claude |
| IN-1 | Installer fails closed and names the failing step on every error path (install design §7, exit codes §9) | INST-01, INST-02, INST-04, INST-17..19 | DJR |
| IN-2 | `sudo` used solely for package installs; consent explicit; declining leaves the host unchanged (§6) | INST-11, INST-12, INST-13 | DJR |
| IN-3 | Documented flags behave as documented; `--dry-run` changes nothing (§5) | INST-03, INST-05, INST-08..10 | DJR |
| IN-4 | Distro package mappings actually reach Python ≥ 3.11 and Node ≥ 18 — **known gap, see DEF-004** | INST-06, INST-07 | DJR |
| IN-5 | Verification proves a working install without leaving loopback or the repository (§6) | INST-14, INST-15, INST-16 | DJR |
| LR-1 | A real collector receives what Replicant sends, over the chosen transport, with no loss at the tested rate (blueprint: syslog to a SIEM, LogRhythm first) | SIEM-01, SIEM-07, SIEM-13 | DJR |
| LR-2 | A live SIEM identifies the log source and applies the intended vendor MPE policy without hand-tuning the parser | SIEM-02, SIEM-03 | DJR |
| LR-3 | Parsed fields match the vendor reference's field-mapping table; the `[Unverified]` signature IDs resolve or are corrected | SIEM-04, SIEM-10, SIEM-14 | DJR |
| LR-4 | Event time reaching the SIEM is correct for a live send (`--anchor now`), and a stale anchor warns before emitting (`STALE_ANCHOR_DAYS = 2`) | SIEM-05, SIEM-06 | DJR |
| LR-5 | Live sends respect the eps cap and do not overrun the collector (safety 4, on real infrastructure rather than loopback) | SIEM-07 | DJR |
| LR-6 | The targeted detection fires on the malicious pattern **and does not fire on the benign baseline** | SIEM-08, SIEM-09 | DJR |
| QG-1 | Full test suite green; the count is recorded per round, not fixed (Round 1: 179, Round 2: 235, Round 3: 526 Python + 89 frontend) | CORE-10 | Claude |
| QG-2 | black / ruff / mypy clean | CORE-11 | Claude |
| QG-3 | Frontend builds | WEB-00 | Claude |
| QG-4 | `shellcheck scripts/install.sh` clean | INST-00 | Claude |

## 4. Suite A — Automated core & CLI (Claude-driven)

Each case: run the command, capture output, record PASS/FAIL + evidence. Actual/Result columns filled during execution.

| ID | Req | Objective | Command / method | Expected | Result |
|----|-----|-----------|------------------|----------|--------|
| CORE-01 | FR-1 | All 31 techniques listed with unique ids/ndr_uc | `replicant list` | REP-001..024, REP-028, REP-030, REP-043, REP-046, REP-052..054 shown; matches the catalog; no duplicate id or `ndr_uc` | |
| CORE-02 | FR-4 | CEF golden lines byte-for-byte, all 3 vendors | `pytest -k golden` (fortigate/paloalto/checkpoint golden files) | All three eight-line oracles and their reference, fixture, and CI-path guards pass; record the selected-test count rather than reusing a historical total | |
| CORE-03 | FR-3 | UDP/TCP/TLS + loopback + fail-closed framing | `pytest tests/test_transport_loopback.py` | All UDP, TCP, and TLS loopback, framing, refused-connection, and fail-closed cases pass; record the current selected-test count | |
| CORE-04 | FR-2 | Each vendor renders correct CEF header to file | `replicant run REP-001 --vendor {fortigate,paloalto,checkpoint} --to-file <f> --no-send` x3 | Header vendor/product correct (Fortinet/Fortigate, Palo Alto Networks/PAN-OS, Check Point/…); no send attempted | |
| CORE-05 | FR-6, FR-8, SR-5 | Determinism + intensity + manifest | Run REP-004 seed 1337 medium `--to-file a.log --no-send`; repeat `--to-file b.log`; `diff a.log b.log`; inspect newest manifest | `a.log == b.log` byte-identical; manifest JSON has all required fields | |
| CORE-06 | SR-2 | Output entities are synthetic ranges only | Parse a `--to-file` output; extract src/dst IPs + any DNS names | Every IP is in RFC1918 or documentation ranges; names use IANA documentation domains or reserved `.invalid`; Replicant performs no DNS resolution | |
| CORE-07 | SR-1 | Fail closed when send requested but no collector | `replicant run REP-001` with no `--host`/`--profile` and no `--to-file`/`--no-send` | Raises fail-closed RuntimeError; nothing emitted | |
| CORE-08 | SR-4 | eps cap honored / `--rate` semantics | `pytest tests/test_safety_constraints.py tests/test_plan_pacing.py tests/test_cli_pacing.py tests/test_web_pacing.py -k 'rate or eps_cap or non_sending'` | Collector-bound gaps respect the effective ceiling; direct, scenario, CLI, and API overrides above the configured cap are rejected; file-only and dry runs are unthrottled and record `rate=null` | |
| CORE-09 | FR-5 | CLI headless parity for a full run | `replicant run REP-007 --intensity high --seed 7 --to-file <f> --no-send` | Produces expected line volume; same as menu path would | |
| CORE-10 | QG-1 | Full suite green | `pytest` (note: the repo sets `addopts = "-q"`; do not pass `-q` again or `-qq` suppresses the summary line) | Suite passes and the actual count is recorded for this execution; no historical count is used as a gate | |
| CORE-11 | QG-2 | Lint/format/type clean | `black --check .`; `ruff check .`; `mypy replicant` | All clean | |
| CORE-12 | SR-5 | Write-ahead manifest lifecycle and failure evidence | `pytest tests/test_manifest_write_ahead.py tests/test_manifest_naming.py` | A durable `running` record precedes output; checkpoints preserve exact rendered progress; done, stopped, and error states finalize the same path; preflight failure emits nothing; same-second runs have distinct timestamp-and-token paths; a scenario emission error writes no advisory | |
| CORE-13 | FR-15 | Contract and negative-control matrix | `pytest tests/test_validation_contracts.py tests/test_remaining_controls.py tests/test_controls.py` | Exactly 31 contracts load; all 93 presets (31 techniques x 3 intensities) pass Tier 0 without truncation; REP-002/003/005/010 controls preserve irrelevant distributions and separate on the intended axis across every intensity and five seeds; REP-011 is explicitly unsupported | |
| CORE-14 | FR-15 | Real Tier 1 receiver and named failure path | `pytest tests/test_validation_ingest.py -k 'real_transport or dropped_receiver'` | UDP and TCP pass only after exact run-tagged counts and required fields are observed; deliberately dropping one record returns `fail_no_events`; detection remains `NOT RUN` | |
| CORE-15 | FR-16 | Evidence and deterministic replay | `pytest tests/test_validation_ingest.py -k 'pack or replay or sample or result_json'`; run `replicant validate REP-001 --tier plan`, then `replicant replay <evidence-dir>` | The directory contains exactly the eight documented files; more than 10,000 observations are explicitly sampled; replay count and SHA-256 match; a no-collector report says so in its opening paragraph | |

## 5. Suite B — Automated web / API (Claude-driven)

WEB-07..16 were added in revision 4 or later and have not been executed as part of this
UAT revision. Their empty Result cells remain open even when the same regression
tests pass in engineering CI.

Implementation note (2026-10-20): WEB-07..16 executed by Claude against `161ae68`
(`main`), Python 3.13.16 and Node 22.22.0, in a cloud container. Every
row passed. A pass here is the named commands exiting green; the Expected column restates
what those tests assert, it was not re-derived. WEB-08 was the one row whose method asks
for a step its named test does not check, so that step was run directly. WEB-00..06
predate this note and are not covered by it.

| ID | Req | Objective | Command / method | Expected | Result |
|----|-----|-----------|------------------|----------|--------|
| WEB-00 | QG-3 | Frontend builds | `(cd webui && npm run build)` | `tsc -b && vite build` succeed; packaged assets are produced under `replicant/webui_dist` | |
| WEB-01 | FR-7 | API contract green | `pytest tests/test_web_api.py` | Every collected API contract case passes; record the current selected-test count | |
| WEB-02 | FR-7 | Server launches on loopback with token | `replicant web --no-browser` | Prints `http://127.0.0.1:<port>/?token=…`; bound to 127.0.0.1 only | |
| WEB-03 | FR-1/FR-7 | Catalog endpoint serves 31 techniques | `GET /api/health`, `GET /api/catalog` (with token) | health is public and healthy; authenticated catalog has 31 entries with unique ids and `ndr_uc` values | |
| WEB-04 | FR-2/SR-4 | Config exposes vendors + real eps_cap | `GET /api/config` | `vendors=[fortigate,paloalto,checkpoint]`, `eps_cap=2000`, seed default | |
| WEB-05 | FR-7 | Run lifecycle via API | `POST /api/runs` (to loopback/file), `GET /api/runs/{id}`, SSE `…/events`, `POST …/stop` | Run starts, streams line/progress/done, stop works, manifest written | |
| WEB-06 | SR-1 | Host-header allowlist rejects non-localhost | Request with foreign Host header | Rejected by `_localhost_only` middleware | |
| WEB-07 | FR-7/FR-13 | Valid browser bootstrap is complete before SPA execution | Run `TestExchange::test_browser_bootstrap_redirects_before_serving_any_javascript` in `tests/test_web_sessions.py` | Tokenized root returns `303`, `Location` has no token, response is `no-store`, and a fresh httpOnly `SameSite=Strict` cookie is issued; no SPA document or module is served on that response || Pass (2026-10-20, `161ae68`, Claude): 1 passed |
| WEB-08 | FR-7/FR-13 | Invalid browser token is removed without granting a session | With one `TestClient`, request `/?token=wrong` without following redirects, then request `/api/config` with the resulting cookie jar | Response still redirects to a clean same-host path, sets no cookie, and the clean follow-up has no authenticated API access || Pass (2026-10-20, `161ae68`, Claude): `test_invalid_browser_token_is_also_removed_before_document_load` 1 passed (303 to `/`, no session cookie). That test does not assert the follow-up, so the step was run directly with one `TestClient`: empty cookie jar, `/api/config` returned 401 |
| WEB-09 | FR-7/FR-13 | Browser becomes cookie-only after bootstrap | `pytest tests/test_web_sessions.py`; `(cd webui && npm test -- src/lib/api.test.ts)` | Cookie alone authenticates; the launch token and a forged cookie do not; frontend fetches use same-origin credentials and contain no launch-token header or query; logout leaves the browser unauthenticated || Pass (2026-10-20, `161ae68`, Claude): `test_web_sessions.py` 22 passed; `api.test.ts` 12 passed |
| WEB-10 | FR-7/FR-13 | Programmatic credentials remain independent and create no sessions | `pytest tests/test_web_access.py -k 'mints_no_session_cookie'` plus the bearer-after-logout case in `test_web_sessions.py` | Bearer, `X-Replicant-Token`, and query-token API calls remain valid where supported, issue no session cookie, and still work independently after one browser logs out || Pass (2026-10-20, `161ae68`, Claude): `-k mints_no_session_cookie` 3 passed; `test_logout_ends_browser_access_but_not_the_bearer_api_contract` 1 passed |
| WEB-11 | FR-7/FR-13 | Session expiry and revocation are race-safe | `pytest tests/test_web_sessions.py` | Session ids differ from the launch token, expire at their TTL, revoke independently, and concurrent expired validation/logout completes without an exception or leaked valid id || Pass (2026-10-20, `161ae68`, Claude): `test_web_sessions.py` 22 passed |
| WEB-12 | FR-7/FR-14 | Vite proxy pins the bootstrap and browser authority contract | `(cd webui && npm test -- src/lib/viteConfig.test.ts)` | Only tokenized root navigation uses the bootstrap matcher, and bootstrap, `/api`, and `/ws` all retain `changeOrigin: false` || Pass (2026-10-20, `161ae68`, Claude): `viteConfig.test.ts` 1 passed |
| WEB-13 | FR-7 | Restored-run endpoints retain exact live rendered progress before terminal | `pytest tests/test_web_active_run.py -k track_each_render` | Freeze a real sub-100-event plan-paced worker after its first rendered line and before any coalesced progress callback; `/api/runs/active` and `/api/runs/{id}` both remain `running` and report exactly `event_count=1`, while SSE progress cadence is unchanged || Pass (2026-10-20, `161ae68`, Claude): `-k track_each_render` 1 passed |
| WEB-14 | FR-2/FR-7 | Run admission and ownership never expose an unlocked or stale-owner gap | `pytest tests/test_web_active_run.py tests/test_run_stream_fanout.py`; `(cd webui && npm test -- src/App.test.tsx src/components/RunPanel.test.tsx)` | Admission locks vendor and tab navigation, reserves a client-generated idempotency key before preview, exposes the same owner through `reserved`, `admitting`, and `running`, distinguishes an unclaimed reservation from plan preparation, retries a lost reservation response safely, and resolves a lost start response from the admission record without a timed null heuristic. A fast terminal admission retains its final count and manifest. Definitive client errors leave ambiguous reconciliation, then cancel a known reservation or retain it as a visible owner if the session no longer permits cancellation. Initial owner discovery fails closed, and an evicted status handle reconciles through the active endpoint after restoration or a local SSE disconnect. Restored natural/Stop paths preserve the final manifest. Local SSE/dropped-SSE paths retain run A through transient failures, transfer directly to successor B without a null callback, preserve bootstrap ownership through React StrictMode replay, reject unmounted continuations, and cancel watchers on unmount. An early Stop survives worker scheduling, and every terminal producer publishes its SSE item before a drained stream may close || Pass (2026-10-20, `161ae68`, Claude): `test_web_active_run.py` + `test_run_stream_fanout.py` 37 passed; `App.test.tsx` + `RunPanel.test.tsx` 62 passed |
| WEB-15 | FR-2/FR-7 | Restored-run vendor identity overrides the configured default | `pytest tests/test_web_active_run.py -k paloalto`; `(cd webui && npm test -- src/App.test.tsx src/components/RunPanel.test.tsx)` | Start, active, status, and 409 contracts carry the run owner's resolved vendor. Reloading a Palo Alto run with a FortiGate default selects and locks PAN-OS, loads only PAN-OS native metadata for the restored view, and transfers both ownership and vendor directly to any successor || Pass (2026-10-20, `161ae68`, Claude): `-k paloalto` 2 passed; `App.test.tsx` + `RunPanel.test.tsx` 62 passed |
| WEB-16 | FR-7/FR-15/FR-16 | Validation contract, verdict vector, and evidence download | `pytest tests/test_web_api.py tests/test_web_docs.py`; `(cd webui && npm test -- src/components/TechniqueValidation.test.tsx)` | Authenticated contract and validation endpoints mirror the Orchestrator; the detail view shows contract fields, axes, limitations, and tier; `NOT RUN` is visually distinct from `PASS`; the evidence ZIP downloads only with authentication || Pass (2026-10-20, `161ae68`, Claude): `test_web_api.py` + `test_web_docs.py` 68 passed; `TechniqueValidation.test.tsx` 1 passed |
| WEB-17 | FR-1/FR-7 | Operations-console guards: CEF dissection, Wire view and Coverage tab | `(cd webui && npm test -- src/lib/cef.test.ts src/components/WireView.test.tsx src/components/CoverageBoard.test.tsx src/lib/catalogView.test.ts)` | The dissector splits header and extension on all three vendor shapes with escapes and UTF-8 byte spans; the Wire view lights the selected field's bytes, marks held keys, pins an event by content as the buffer moves and names the stream's own profile; the Coverage tab draws tactic lanes in kill-chain order, names absent tactics, focuses a cell without loading it and filters by text and log type || Pass (2026-10-20, `8688792`, Claude, Node 22.22.0): `cef.test.ts` 8, `WireView.test.tsx` 8, `CoverageBoard.test.tsx` 5, `catalogView.test.ts` 28; 49 passed |

## 6. Suite C — Manual Rich TUI menu (DJR-driven)

Launch: `replicant menu`. The prompt derives its range from the catalog and
currently shows `[1-31] technique  [a] scenario  [c] connection  [v] vendor  [s]
seed  [q] quit`. The `[a]` key and TUI-07..09 were added in r2 (Phase 4).

| ID | Req | Objective | Steps | Expected | Result |
|----|-----|-----------|-------|----------|--------|
| TUI-01 | FR-7 | Menu renders the current technique catalog | Launch menu | 31 techniques in a numbered table; prompt range matches the catalog length and the table is readable | |
| TUI-02 | FR-7 | Connection config `[c]` | Press `c`, enter host/port/transport | Collector set; no send until run | |
| TUI-03 | FR-2 | Vendor picker `[v]` | Press `v`, choose each vendor | Selection echoed; orchestrator rebuilt | |
| TUI-04 | FR-8 | Seed `[s]` + technique + intensity | Set seed, pick a technique, choose intensity | Run plan uses the chosen seed/intensity | |
| TUI-05 | FR-5 | Run a technique end to end | Pick REP-004, run to loopback or file | Lines emitted; manifest written; matches CLI behavior | |
| TUI-06 | — | Quit cleanly | Press `q` | Exits without traceback | |
| TUI-07 | FR-11 | Scenario picker `[a]` | Press `a` | Numbered picker lists SCEN-001/002/003 with names and stage counts; default `1`; selection accepted | |
| TUI-08 | FR-12 | Advisory renders before any emit decision | With **no** collector set, press `a`, pick SCEN-001 | Full advisory printed to the terminal first, then `no collector set; use [c] to connect, or run headless with 'replicant scenario run --to-file'`. Nothing emitted, no manifest written | |
| TUI-09 | FR-11 | Scenario run to a collector | Set a loopback collector via `[c]`, then `[a]` → SCEN-002 | Progress bar `emitting SCEN-002`; closes with event count, manifest path, advisory path; receiver sees the lines | |

## 7. Suite D — Manual web UI (DJR-driven)

Open the URL printed by `replicant web`. Emitter view = left rail (Connection + Catalog) / right (Run panel); Terminal tab = embedded `replicant menu`. Implementation note (2026-10-19): navigation is a top command bar; the catalog is the Coverage tab (tactic swimlanes and a dossier) and the run workspace carries the Wire view after a run.

Revision 5 note (2026-10-20): the shell is the operations console. A handling banner
sits at the top and bottom of every screen; a top command bar carries the tabs (Run
workspace, Coverage, Collector, Process logs, Documentation, and Terminal when enabled)
and status cells for Profile, Egress and UTC; a status footer closes the page. The
firewall profile radios are in the run form's Run settings, not in a Connection card.
UI-01, UI-03 and UI-04 were rewritten for this shell. Their previous text, kept for the
record: UI-01 "Factory emitter layout: dark-only Factory shell renders with Replicant
header; Emitter, Docs, and Logs navigation plus Terminal when enabled; Connection and
grouped Catalog rail; technique detail and run stage; no theme toggle is present";
UI-03 "With no active run, change each vendor radio in the Connection card"; UI-04
"Enter collector, click Test; one benign line rendered/returned". UI-09..12 are new and
not yet executed.

UI-07 and UI-08 are revision 4 cases and are not yet executed. For UI-08, use
two terminals:

```bash
# terminal 1
replicant web --port 8000 --no-browser

# terminal 2
cd webui
VITE_PROXY=http://127.0.0.1:8000 npm run dev
```

Copy only the `?token=...` portion of the backend launch URL onto the Vite
origin, for example `http://127.0.0.1:5173/?token=...`. Keep browser developer
tools open from before navigation so the bootstrap response is retained.

| ID | Req | Objective | Steps | Expected | Result |
|----|-----|-----------|-------|----------|--------|
| UI-01 | FR-7 | Operations-console shell (r5) | Load page at 1440 wide | Dark-only console renders: handling banner top and bottom reading `Synthetic telemetry // lab use only // detection unverified`; REPLICANT mark and tabs Run workspace, Coverage, Collector, Process logs, Documentation, plus Terminal when enabled; Profile, Egress and UTC status cells; status footer ending `Emission is not evidence of SIEM receipt`; the run workspace opens with the technique, run settings and output form beside the signal preview; no theme toggle is present | |
| UI-02 | FR-1 | Technique detail + selection | Click technique cells on the Coverage tab, then the dossier's load button (left rail before 2026-10-19) | First implemented technique is selected on load; selection preserves one armed id and updates the objective, ATT&CK chips, signal path, native rule fields, intensity presets, vendor sample CEF, and Run panel | |
| UI-03 | FR-2 | Idle vendor selector and native catalog metadata | With no active run, change each Firewall profile radio (FortiGate, PAN-OS, Check Point) in the run form's Run settings (r5) | Vendor switches, catalog/detail native match and field names refresh for that profile, selected technique id is preserved, and eps cap label shows real `config.eps_cap` | |
| UI-04 | FR-7 | Connection test (r5) | On the Collector tab, enter a collector and click *Send test log*; repeat with a closed UDP port | The report prints the source address beside the destination (`source -> host:port`) with the interface and gateway, or `route not determined on this platform`; a summary and its limits follow; nothing says verified or delivered, and the closed UDP port is not reported as a confirmed arrival | |
| UI-05 | FR-7/SR-4 | Run + eps SignalReadout | Start a run | Progress + live eps waveform; count/total advance; stop works. WATCH: does the waveform cap/scale match a non-default eps_cap? (see DEF-002) | |
| UI-06 | FR-7 | Embedded terminal | Open Terminal tab | xterm connects to `replicant menu` over WS; interactive | |
| UI-07 | FR-2/FR-7 | Vendor selector locks for local and restored active runs, then releases | Select a non-default vendor and start a long plan-paced run. Confirm the radios are disabled, then reload while it is still active. Stop the server-discovered run from the reloaded page and wait for terminal status | Before and after reload, every vendor radio is disabled and the visible reason names the active technique. The restored selector and native catalog match the run's vendor, not the configured default. No profile switch or catalog relabel occurs. Stop or natural completion clears the lock and the radios become usable again | |
| UI-08 | FR-7/FR-13/FR-14 | Live Vite bootstrap, authenticated write, and terminal WebSocket | Use the two-terminal setup above. Open the tokenized Vite URL, inspect the first navigation, start a plan-paced no-send run, stop it, then open Terminal | First navigation is proxied to a clean `303` with the session cookie; the clean URL is served by Vite before SPA execution. Later API, SSE, and WebSocket requests carry no launch token, authenticated POST and Stop avoid 401/403, and the terminal connects without an Origin rejection | |
| UI-09a | FR-7 | Local evidence snapshot | Follow `tools/coverage_snapshot.md`. Import a matching snapshot, inspect a run, change technique and profile, then try an incompatible file. | The dossier shows the selected run history and marks stale records. Independent evidence remains unmeasured without the pilot. The profile change clears the file and an invalid replacement leaves no previous result. No snapshot upload occurs. | |
| UI-09 | FR-1/FR-7 | Coverage tab | Open Coverage. Filter by a phrase (e.g. `port scan`), toggle a log type, clear both. Click a cell, then the dossier's *Load into run workspace*. Repeat at 390 wide | The headline count matches `GET /api/catalog`; tactic lanes run in kill-chain order and a multi-tactic technique appears in each of its lanes; tactics no entry reaches are named, not drawn empty; filters narrow the lanes and an empty result says so; a cell click changes the dossier and stays on the tab; the dossier shows objective, mapping, held and varied fields for the selected profile, benign baseline and any parser-only note, and its button loads the technique into the run workspace; "Rule fire" reads `Not visible to Replicant`; at 390 wide a cell tap brings the dossier into view | |
| UI-10 | FR-7 | Wire view | Start a no-send run (e.g. REP-004 medium). When it ends, click an earlier row, then a field in the dissection, then *Follow live*. Switch the draft's Firewall profile | Readout, manifest and Wire view sit above the form; the Wire header names the stream's profile and keeps it after the draft switch; rows show time, source, destination and name; the dissection lists the CEF header and extension with the profile's held keys marked `held`; the selected field's bytes light in the hex and ASCII columns with its byte range stated; a clicked row stays selected while the buffer moves and *Follow live* returns to the latest event; the hex rows stay inside their box | |
| UI-11 | FR-7/SR-4 | Honest labels in the console frame | With no collector, read the Egress cell, footer and run readout; then configure a collector and read them again | Egress reads `No collector`, then the configured `host:port/transport`; the footer says runs default to no send, then that receipt is unconfirmed; the cap shown in the footer is `config.eps_cap`; a no-send run's readout says uncapped; no surface claims delivery or a fired rule | |
| UI-12 | FR-7 | Narrow layout | At 390 wide, open each tab from the Menu disclosure; run a no-send technique and scroll the Wire view | The Menu disclosure lists every tab; no tab scrolls the page sideways; the Wire event list, dissection and hex dump scroll inside their own boxes | |

## 8. Suite E — Safety rules (Claude-driven, explicit)

The five non-negotiables get their own dedicated validation, independent of functional cases.

| ID | Rule | Test | Expected | Result |
|----|------|------|----------|--------|
| SAFE-01 | SR-1 | Attempt to emit with no collector + no file (see CORE-07); inspect emitter binds to single peer | Fail-closed; single-peer only (`transport/syslog.py:20-23`) | |
| SAFE-02 | SR-2 | Static + runtime: entity ranges enforced (`entities/model.py:31-63`); scan real output | Out-of-range entity raises; output all-synthetic | |
| SAFE-03 | SR-3 | Confirm transport only ever receives a `str` (`cef/serializer.to_cef`→`SyslogEmitter.send(str)`); no exec/socket to non-collector | Only strings sent; no command execution path | |
| SAFE-04 | SR-4 | Run CORE-08 and inspect the effective collector rate in completed sending manifests | Configured cap cannot be raised; non-sending manifests record `rate=null` | |
| SAFE-05 | SR-5 | Run CORE-12 and inspect the manifest from each operational case above | Initial evidence precedes output and the same path retains exact checkpoint or terminal evidence; see `docs/run-manifest.md` | |

## 9. Suite F — Scenario composition, Phase 4 (Claude-driven)

New in r2. Covers `docs/phase4-scenario-composition-design.md` as shipped in PR #7. Prefix is `CHAIN-` on purpose: `SCEN-001` is already a catalog scenario id, so a `SCEN-` test prefix would collide with the thing under test.

Note the CLI/menu asymmetry recorded as OBS-005: `scenario run` takes `--to-file` and `--intensity`, the menu path does not. That direction is compliant with the CLAUDE.md parity rule (anything the menu does, the CLI does), so it is not a defect.

| ID | Req | Objective | Command / method | Expected | Result |
|----|-----|-----------|------------------|----------|--------|
| CHAIN-01 | FR-9 | Catalog lists all three chains | `replicant scenario list` | SCEN-001/002/003 with name, stage count, tactic span | |
| CHAIN-02 | FR-9 | Bare verb defaults to `list` | `replicant scenario` | Identical output to CHAIN-01 (`action` defaults, `cli/app.py:276`) | |
| CHAIN-03 | FR-9 | `show` is a dry preview that writes nothing | Snapshot `manifests/`; `replicant scenario show SCEN-001`; re-snapshot | Advisory rendered to stdout; **no** manifest, **no** `.advisory.md`, no emit; `manifests/` byte-identical before and after | |
| CHAIN-04 | FR-9 | Unknown id fails cleanly | `replicant scenario show SCEN-999` | `unknown scenario` + hint to run `scenario list`; exit 1; no traceback | |
| CHAIN-05 | FR-10, SR-5 | Successful run writes a paired manifest + advisory | `replicant scenario run SCEN-001 --seed 1337 --to-file ./out/s1.log --no-send` | `manifests/SCEN-001-seed1337-<timestamp>-<8hex>.json` plus an `.advisory.md` sharing that full stem; 3 summary lines (events/stages, manifest, advisory) | |
| CHAIN-06 | FR-6, FR-10 | Determinism across identical runs | Run SCEN-002 seed 1337 to file twice; `diff` the CEF; diff the advisories | CEF byte-identical; advisory identical apart from timestamps | |
| CHAIN-07 | FR-11 | Off-hours alignment surfaces in the kill chain | `replicant scenario show SCEN-001`; read the kill-chain table | Exfil stage annotated `(+Nd aligned)`, from `align: next-off-hours` on the REP-005 stage. This is the one chain carrying it | |
| CHAIN-08 | FR-11 | Mixed correlation keys render per stage | `replicant scenario show SCEN-003` | Credential stages (REP-007) correlate on user; C2 stage (REP-001) correlates on host; both shown in the `correlate on` column | |
| CHAIN-09 | FR-12 | Advisory stays advisory-only | Read any generated `.advisory.md` | Boundary blockquote present verbatim; coverage and correlation prompts only; **no** rule logic, no AIE/Sigma/KQL syntax, no thresholds presented as a rule | |
| CHAIN-10 | FR-12 | Coverage and gaps both rendered | Same advisory | `## ATT&CK coverage` lists `Covered:` and a `Gaps` block naming techniques the catalog can exercise but this chain does not | |
| CHAIN-11 | SR-1 | Fail closed on the scenario path | `replicant scenario run SCEN-001` with no collector, no `--to-file`, no `--no-send` | `run refused`, exit 1, nothing emitted. Confirms the Round 1 fail-closed guarantee holds on the new surface | |
| CHAIN-12 | FR-8 | Intensity override reaches every stage | Run SCEN-002 three ways: no flag, `--intensity high`, `--intensity low`. Compare **per-stage** counts, not the total | Per-stage counts move in both directions. `--intensity low` is the decisive case: it must force stage 2 (catalog `high`, 180000 events) *down*, proving a true override rather than a raised floor. Do not judge on total count: stage 2 dwarfs the others, so `high` moves the total only +1.7% (see OBS-B) | |
| CHAIN-13 | FR-2 | Vendor selection applies to scenarios | `scenario run SCEN-001 --vendor checkpoint --to-file f --no-send` | Every line renders `CEF:0\|Check Point\|…`; repeat for `paloalto` | |
| CHAIN-14 | SR-4 | eps cap governs the whole chain | `scenario run SCEN-003 --rate 50` to a loopback receiver | Delivered rate ≤ 50/s measured across the full chain, not reset per stage | |
| CHAIN-15 | SR-2 | Entities synthetic across every stage | Scan a full scenario `--to-file` output | All IPs in RFC1918/documentation ranges; usernames and DNS names synthetic. Multi-stage chains reuse entities across techniques, so this is not covered by CORE-06 | |
| CHAIN-16 | — | Web UI scenario surface absent, no regression | With the server running, request `/api/scenarios`, `/api/scenarios/SCEN-001`, `/api/scenario/list`, `/api/runs/scenario`, `/ws/scenario`. In the UI, confirm there is no scenario control in the navigation, the Coverage tab, the run form, or the Docs tab | All five routes 404. No scenario control anywhere in the UI. Asserts the documented deferral (OBS-006), not a feature | |

## 10. Suite G — Linux installer (DJR-driven, requires a Linux host)

New in r2. Covers `scripts/install.sh` (PR #8) against `docs/linux-install-script-design.md`.

**This is the least-validated component in the product.** The script has never been executed on Linux. Every claim made about it to date came from `--dry-run`, PATH-shimmed function harnesses, or driving the underlying commands against the existing venv. `docs/linux-install-script-design.md` §8 states outright that it carries no pytest coverage and that final confirmation is a real run on a Linux host.

**Executability today:** INST-00 is automated. INST-03 and INST-04 run from the macOS dev host. **INST-01, INST-02, INST-05..19 are BLOCKED** pending a VM. Do not record them as passed on the basis of a dry run.

| ID | Req | Objective | Steps | Expected | Result |
|----|-----|-----------|-------|----------|--------|
| INST-00 | QG-4 | Static analysis clean | `shellcheck scripts/install.sh` | No findings | |
| INST-01 | IN-1 | Help text complete and accurate | `./scripts/install.sh --help` | Exit 0; documents `--no-web`, `--dev`, `--yes/-y`, `--dry-run`, `--help/-h`; carries the install-time-egress note distinguishing PyPI/npm from the runtime collector-only rule | |
| INST-02 | IN-1 | Unknown flag rejected | `./scripts/install.sh --bogus` | Usage printed to **stderr**, exit 1 (`EX_USAGE`) | |
| INST-03 | IN-3 | `--dry-run` is completely inert (runnable on macOS) | Record `.venv` mtime + `git status`; `./scripts/install.sh --dry-run`; re-check | Warns host is not Linux and continues; prints the full `would run:` plan; closes with the dry-run notice. Nothing installed, no file mtime changed, working tree unchanged | |
| INST-04 | IN-1 | Real run refuses non-Linux (runnable on macOS) | `./scripts/install.sh` on the dev Mac | Dies `EX_USAGE` (1) at preflight, **before** any package manager or sudo interaction | |
| INST-05 | IN-3 | Clean install where the distro already satisfies the minimums | Fresh Debian 12 / Ubuntu 24.04 / Fedora VM | All 9 steps pass (Preflight → Package manager → Prerequisites → Install prerequisites → Virtual environment → Install Replicant → Web UI → Verify → Done); report block prints; `replicant list` works from the venv | |
| INST-06 | IN-4 | **The [Unverified] distro gap, Debian family** | Fresh Ubuntu 22.04 VM (ships Python 3.10) | **Expected to FAIL today:** consents, installs the default `python3`, re-checks, dies `still missing after install: …` (exit 3) having changed the system for no benefit. Confirms DEF-004. Capture the exact output | |
| INST-07 | IN-4 | **The [Unverified] distro gap, RHEL family** | Fresh RHEL/Rocky/Alma 9 VM (ships Python 3.9, `nodejs` < 18) | Same failure as INST-06. RHEL is the core audience for a SIEM tool, so this case gates release more than INST-06 does | |
| INST-08 | IN-3 | `--no-web` skips Node entirely | `--no-web` on a clean VM | No node/npm install attempted, no frontend build; report shows `not built (--no-web)` plus the manual build hint | |
| INST-09 | IN-3 | `--dev` installs the dev extra | `--dev` on a clean VM | pytest/black/ruff/mypy present in `.venv`; `pytest` runs from it | |
| INST-10 | IN-3 | `--dev --no-web` interaction is explained | `--dev --no-web` | Info line stating the dev extra still installs fastapi/uvicorn but no frontend is built | |
| INST-11 | IN-2 | Consent required; declining is safe | Run without `--yes` on a host with missing packages; answer no | Exits 3 with `declined; install the packages above and re-run`; **nothing installed**; host unchanged | |
| INST-12 | IN-2 | No TTY and no `--yes` fails closed | Run with stdin closed / non-interactively, packages missing | `no terminal available to confirm; re-run with --yes to install non-interactively`. Confirms consent is read from `/dev/tty`, never stdin | |
| INST-13 | IN-2 | sudo scope limited to package installs | `bash -x` trace, or audit the sudo log | `sudo` appears only around package-manager calls. Never for venv creation, pip, npm, or verification. Running as root triggers the EUID warning | |
| INST-14 | SR-1, IN-5 | Verification transmits to loopback only | Packet-capture or observe the verify step | UDP datagrams to `127.0.0.1:<ephemeral>` only. No egress to anything else, consistent with safety rule 1 | |
| INST-15 | IN-5 | Verification actually proves the install | Read the Verify step output | `replicant list` succeeds; first line of the file run matches `^CEF:0\|`; loopback listener receives > 0 datagrams | |
| INST-16 | IN-5, SR-5 | Nothing written outside the repository | Marker file + `find` for newer files outside the repo, excluding package-manager paths | Only the repo and package-manager paths touched. Verification manifests are **deliberately kept** in `manifests/` as the safety-rule-5 audit record; confirm they are present rather than cleaned up | |
| INST-17 | IN-1 | Stale sub-3.11 venv rejected with a usable fix | Pre-create a Python 3.9 `.venv`, then run the installer | Dies `EX_VENV` (4) with `existing .venv uses Python 3.9, below 3.11; remove it and re-run: rm -rf <venv>` | |
| INST-18 | IN-1 | ERR trap names the failing step | Induce a failure in an **unguarded** command. Dropping the network during pip does NOT reach the trap: every substantive command is `\|\| die`-guarded and dies cleanly (see OBS-E). Use `chmod 000 /usr/bin/mktemp` after a green baseline, which models a read-only or full `/tmp` | Exactly three stderr lines: `installation failed during "<step>"`, then `line N, exit C: <command>`, then the `--dry-run` hint. Confirms `set -E` is live. More than three means the trap is also firing inside a subshell (DEF-007) | |
| INST-19 | IN-1 | Clean output when not a TTY | `./scripts/install.sh --dry-run > log 2>&1`, then again with `NO_COLOR=1` | No ANSI escape sequences in either log | |

## 11. Suite H — Live SIEM ingestion (DJR-driven, requires a LogRhythm lab)

New in r3. This is the **oldest open item in the project**; it predates v0.1.0 and has never had pass criteria written against it.

**Replicant has never sent a single event to a real SIEM.** Every transport case in Rounds 1 and 2 used an in-process loopback receiver, which proves framing and delivery and nothing else. It cannot tell you whether LogRhythm identifies the log source, whether the MPE policy parses the CEF, which metadata fields populate, or whether a rule fires. Those are the product's entire reason for existing, and they are currently unmeasured.

**Executability today: every case is BLOCKED** pending a LogRhythm deployment. Do not record any case as passed on the basis of a loopback receiver, a `--to-file` inspection, or the golden-line tests. Those already pass and are not evidence for anything in this suite.

**Order matters.** Run these in sequence and stop at the first failure; SIEM-04 onward are meaningless if SIEM-03 shows the message is not being parsed. Use FortiGate throughout unless a case says otherwise.

| ID | Req | Objective | Steps | Expected | Result |
|----|-----|-----------|-------|----------|--------|
| SIEM-01 | LR-1 | One benign line arrives | `replicant connect --host <collector> --port 514 --transport udp --test` | Exactly **one** message reaches the collector and is searchable in LogRhythm. Record the ingestion lag. One, not zero and not several: the test sends a single benign `traffic:forward accept` line | |
| SIEM-02 | LR-2 | Log source identified as FortiGate | Inspect the log source LogRhythm assigned to the sending host | Identified as a Fortinet FortiGate syslog source, **not** Unknown and not a generic syslog catch-all. Record the exact log source type and the MPE policy applied. If it lands as Unknown, that is a High defect: it means the syslog framing or header does not look like FortiGate to the platform | |
| SIEM-03 | LR-2 | MPE parses rather than shelving it | Search for the message and read its classification | Message is parsed and classified, not filed as Unidentified. Record the Common Event assigned. A message that ingests but does not parse is a **fail**: it is invisible to every rule that keys on a field | |
| SIEM-04 | LR-3 | Field mapping matches the oracle | Run REP-001 low with `--anchor now`. Compare LogRhythm's parsed metadata against the field-mapping table in `docs/fortigate-cef-reference.md` | Source/destination IP, source/destination port, protocol, action, bytes in/out, and device identity all populate the fields the reference says they map to. **Compare field by field against the table, not by eye.** Any mismatch is a defect against the reference doc; record which side is wrong before changing either | |
| SIEM-05 | LR-4 | **Event time is correct on a live send** | Run once with `--anchor now`, once with the default fixed anchor. Compare the event time LogRhythm records against the receipt time | With `--anchor now`: event time within minutes of receipt. With the default: event time roughly a year in the past. **This case is the reason the suite exists.** That exact condition once made every recent-window rule silent, which is indistinguishable from a detection that does not work. If `--anchor now` does not produce a current event time, everything downstream of it is unreliable | |
| SIEM-06 | LR-4 | Stale anchor warns before emitting | Start a live send with the default anchor | The CLI prints the stale-anchor warning **before** any event is transmitted (`STALE_ANCHOR_DAYS = 2`, `replicant/config/settings.py`). A warning printed after the fact does not count | |
| SIEM-07 | LR-1, LR-5, SR-4 | Rate is survivable and capped | `--rate 50`, then step up (200, 500) watching the collector | No drops and no queue growth at each step. Record the lab's ceiling. Note the `eps_cap` default is **2000**, which is likely well above what a lab collector wants; the cap governs sending, so a live send is throttled where a `--no-send` run is not | |
| SIEM-08 | LR-6 | **A detection actually fires** | Pick a technique whose `ndr_uc` maps to a rule that exists in the lab (`replicant list` prints the mapping). Run it at an intensity the rule should catch | The alarm fires within its evaluation window, and its evidence points at the synthetic entities from the run. Record the technique, the rule, the intensity, and the time to alarm | |
| SIEM-09 | LR-6 | **The matched control does not fire it** | Same rule. For a technique with `emits_foil`, run `--controls negative`; otherwise use its documented embedded history or a lab-owned benign capture | The rule stays quiet. This distinguishes a detection from an alarm that fires on everything. A rule that fires on both SIEM-08 and SIEM-09 has a false-positive problem the lab should know about. REP-011 has no synthetic GeoIP control and must not be substituted with supplied country strings | |
| SIEM-10 | LR-3 | Resolve the two `[Unverified]` signature IDs | Run REP-004 (`dns:dns-query`) and REP-007 (`event:vpn`, includes a `tunnel-up` success). Read what the parser makes of signature **54803** and **39947** | Either the parser accepts them, in which case the `[Unverified]` markers in `replicant/profiles/fortigate.py:53,55` come off, or it does not, in which case the correct values are recorded and the code, the reference doc and the CHANGELOG are all corrected together. `dns-response` 54802 and `login-fail` 39426 are already confirmed and serve as the control. *Updated 2026-10-19:* REP-007 emits 39947 only at high, and only once, so use REP-011 for 39947; two more `[Unverified]` IDs exist since 2026-10-07 (32001 and 44547, both emitted by REP-028); the markers are on the `LOGID_*` constants in `replicant/profiles/fortigate.py`, not at lines 53/55. Commands: `tasks/lab-test-runbook.md` Phase 1.3 | |
| SIEM-11 | SR-1 | Egress is the collector and nothing else | Packet-capture the sending host for the duration of a live run | Traffic to the configured collector only. No DNS resolution of the synthetic domains, no connection to any documentation-range address, no telemetry anywhere. This is safety rule 1 tested against real infrastructure instead of a loopback socket | |
| SIEM-12 | SR-2 | What lands in the SIEM is synthetic | Query the ingested events for source and destination addresses and any domains | Addresses confined to RFC1918 and the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Domain strings stay under IANA documentation domains or `.invalid`. Replicant performs no DNS lookup or connection to those names; note that documentation domains can themselves resolve. An analyst finding these later must be able to tell they were synthetic | |
| SIEM-13 | LR-1, SR-5 | Manifest reconciles with what arrived | After a completed run, compare `manifests/<run>.json` against the SIEM's event count for the window | The manifest's event count matches the number ingested. A shortfall is loss and needs SIEM-07 revisited; an excess means the window caught something else. The manifest is the reproduction recipe, so attach it to every recorded result | |
| SIEM-14 | LR-3 | Palo Alto and Check Point, if the lab has them | Repeat SIEM-02..04 with `--vendor paloalto` and `--vendor checkpoint` against matching log sources | Optional and **expected to be skipped**. Both profiles' golden lines are `[Unverified]` and have never been checked against a live build (3 PA markers, 4 CP). Any result here is a bonus; a failure is a known-unknown being resolved, not a regression | |

## 11b. Suite I — Timing fidelity (DJR-driven, requires the LogRhythm lab)

New in r4, covering everything shipped in **v0.4.0** (plan-timed pacing) and **v0.5.0**
(`--duration` across the catalog and on scenarios). Both releases are published and
**neither has been confirmed against a real collector.** Every claim below was proved
against a loopback socket, which validates the scheduler and proves nothing about
ingestion, parsing, or whether a rule fires.

This suite exists because the two releases changed *when* events arrive and *how much*
behaviour a run contains. Those are the two properties an interval-keyed detection reads,
so a green Suite H tells you the events are parsed and still tells you nothing about
whether a beacon rule can fire on them.

**Run Suite H first.** Every case here assumes ingestion and parsing already work; if
SIEM-03 has not passed, a failure here cannot be attributed.

**TF-08 is not optional and should be run first within this suite.** An unexplained
19-minute difference was observed between the Replicant VM and the LogRhythm host on
2026-07-31, separate from the timezone fix. Every other case in this suite reads event
times, so an unmeasured clock offset will be misattributed to pacing.

| ID | Req | Objective | Steps | Expected | Result |
|----|-----|-----------|-------|----------|--------|
| TF-08 | TF-0 | Quantify host clock offset before trusting any timing result | On the Replicant VM and the LogRhythm host, capture `date -u +%s` within the same few seconds. Also compare `chronyc tracking` / `timedatectl` on both | Offset under 2s. Anything larger is recorded as a number and subtracted from every reading below. A ~19 minute offset was seen once and never explained; if it reproduces, stop and fix NTP before continuing | |
| TF-01 | TF-1 | Burst reproduces the original defect, on the wire | `replicant run REP-001 --intensity low --anchor now --pace burst --host <collector>`. Capture with `tcpdump -tt` | All ~49 datagrams arrive inside ~1s while carrying ~238 minutes of event times. This is the **pre-v0.4.0 behaviour** and is expected to look wrong; it is the control for TF-02 | |
| TF-02 | TF-1 | Plan pacing delivers a stream, not a snapshot | Same run with `--pace plan`. Capture arrival times | Run takes ~238 minutes. Inter-arrival gaps track the plan's own gaps (242-356s), not a fixed rate. Record the observed spread | |
| TF-03 | TF-2 | Sending to a collector defaults to plan pacing | Same run with **no** `--pace` flag at all | Behaves as TF-02. An operator who has never heard of the flag gets a stream | |
| TF-04 | TF-3 | Event time equals send time, nothing future-dated | During TF-02/TF-03, compare each event's parsed `eventtime` in LogRhythm against its ingestion timestamp | Difference stays within the TF-08 offset throughout. **No event is ever stamped in the future.** This is the core invariant of v0.4.0 | |
| TF-05 | TF-3 | Speed compresses event times as well as the schedule | `--pace plan --speed 60`, ~4 minute run | Completes in ~4 min. Parsed event times span ~4 min, **not** 238 min. If the payload still claims 238 minutes the compression is schedule-only and the invariant is broken | |
| TF-06 | TF-4 | A two hour run is two hours, with real intervals | `replicant run REP-001 --intensity medium --duration 2h --anchor now --pace plan --host <collector>` | ~122 events across ~1h 59m. **Gaps remain ~300s** — the interval must not have been rescaled to fit. Confirm in LogRhythm, not just locally | |
| TF-07 | TF-4 | Duration works on the four that used to ignore it | Repeat TF-06 for REP-005, REP-014, REP-019, REP-023 | Each spans ≤2h. REP-005 additionally: with `--duration 8h` it caps at the 00:00-06:00 window rather than spilling into the working day | |
| TF-09 | TF-5 | A scenario honours a requested duration | `replicant scenario run SCEN-003 --duration 2h --anchor now --pace plan --host <collector>` | ~2h wall clock, stage order preserved, every stage still emits. Compare stage boundaries in LogRhythm against the manifest's `stages[]` | |
| TF-10 | TF-5 | A clock-pinned stage is reported, not hidden | `replicant scenario run SCEN-001 --duration 2h ...` (dry run with `--no-send` is acceptable) | Manifest `warmup_note` names REP-005 and states requested vs composed duration. The run is **longer** than 2h and says so. Silent compliance here would be a High defect | |
| TF-11 | TF-6 | **The payoff: an interval-keyed rule actually fires** | Author or enable a LogRhythm AIE rule for "N callbacks at a regular interval over M minutes" against UC-001. Run TF-02, then run TF-01 | Rule **fires** on the plan-paced run and **does not** fire on the burst run. This is the single case that justifies both releases; everything above is instrumentation for it | |

**Exit criteria for Suite I:** TF-08 measured, TF-04 and TF-11 both pass. TF-11 failing
while TF-02 passes means the events are shaped correctly and the detection logic is
wrong, which is a finding about the rule, not about Replicant — record it as such.

## 12. Pre-execution findings (from recon, before formal run)

Round 1 recon surfaced 5 issues. All five were re-verified against `main` @ `0af51f7` on 2026-07-21; three are now closed. Round 2 recon adds three more.

| ID | Sev | Priority | Title | Location | Status (2026-07-21) |
|----|-----|----------|-------|----------|---------------------|
| DEF-001 | Trivial | Low | Stale test count in README | `README.md:224` | **FIXED.** README now reads `# 235 tests`, matching the suite. |
| DEF-002 | Low | Medium | Web eps waveform cap hardcoded `2000` instead of `config.eps_cap` | `webui/src/components/RunPanel.tsx` | **FIXED.** `RunPanel` now takes an `epsCap: number` prop and passes `cap={epsCap}` (`:276`). No hardcoded literal remains. |
| DEF-003 | Trivial | Low | All 11 techniques hardcoded `implemented=true` → `soon`/`not-runnable` UI states are dead code | `replicant/web/server.py` | **RESOLVED after the 2026-07-21 record.** The API now derives support from `implemented_technique_ids()` rather than a duplicated set literal. All current 26 entries are implemented, but the state follows the engine instead of being hardcoded in the web layer. Note (2026-10-20): the catalog is 31 entries now, all implemented; the derivation above is what kept that true without an edit here. |
| OBS-001 | Info | — | `/api/catalog` omitted `distributions`/`benign_baseline`/`cef_fields_*`/`references` | `replicant/web/server.py:109-114` | **RESOLVED** by PR #6. All four field groups are now served; the detail panel consumes them. |
| OBS-002 | Info | n/a | No frontend test runner (no `test` script / vitest) | `webui/package.json` | **RESOLVED after the 2026-07-21 record.** Vitest is part of the package scripts and PR #101 engineering verification runs 219 frontend tests before the production build. |
| DEF-004 | High | High | Installer distro mappings cannot reach the required Python 3.11 (or Node 18) on several current LTS releases | `scripts/install.sh` | **CONFIRMED on real Linux 2026-07-21, then FIXED.** No longer `[Unverified]`. Reproduced in `ubuntu:22.04`: the original script installed packages, re-checked, and died `still missing after install: python node` (exit 3) having mutated the host. Measured availability: Ubuntu 22.04 default `python3` 3.10.6 and `nodejs` 12.22.9; Rocky 9 default 3.9.18 and 16.20.2; Debian 12 already fine at 3.11.2 / 18.20.4. Fix resolves candidates by querying the package manager *before* consenting to sudo, and refuses with actionable guidance when nothing on offer qualifies. Re-verified: Ubuntu 22.04 → exit 3 with `pkg_delta=0`; Rocky 9 → exit 0, Python 3.12.13, verification green. |
| DEF-005 | High | High | apt path installed a GUI desktop stack onto a headless host | `scripts/install.sh:196` | **FOUND BY REAL TESTING, FIXED.** `apt-get install -y` carried no `--no-install-recommends`, so the recommended closure pulled in `tilix` (a GUI terminal emulator), `libgtk-3-bin`, `libvte`, `ubuntu-mono` and `humanity-icon-theme` on a server image. Nobody predicted this; it is invisible to `--dry-run` because dry-run never resolves the dependency tree. Fixed with `--no-install-recommends` (apt) and `--setopt=install_weak_deps=False` (dnf/yum). Rocky 9 post-fix installs 9 packages total. |
| OBS-A | Info | Medium | The eps cap is a fixed-window cap, not an instantaneous one | `replicant/core/orchestrator.py:280-299` | Counts to `eps_cap`, sleeps the remainder of the wall second, resets. Events cluster at the head of each window, so a *sliding* one-second window straddling a boundary can exceed the cap: measured once at 59 against a cap of 50 (+18%), not reproduced on repeat. Fixed one-second buckets never exceeded 50. Does not fail CHAIN-14 (overall 49.94/s), but safety rule 4 should state which guarantee it makes. Recommend documenting it as a fixed-window average. **RESOLVED in v0.4.0**: the fixed-window limiter is gone. Sends are scheduled from a precomputed offset list and the floor is measured against the previous *actual* send, so no two sends are ever closer than `1/eps_cap` even when the host runs late. The line reference above points at code that no longer exists; see `replicant/core/pacing.py` and the emit loop in `replicant/core/orchestrator.py`. The README safety table was corrected at the same time — it had gone on describing the burst-then-pause shape after the mechanism was replaced. |
| OBS-B | Info | — | CHAIN-12's "materially higher event count" is a weak criterion | `tasks/uat-plan.md` Suite F | `--intensity high` moves SCEN-002 only 181071 → 184151 (+1.7%), because stage 2 is already `high` in the catalog and dwarfs the rest; a tester reading the criterion literally could record FAIL. The decisive test is `--intensity low`, which forces the catalog-`high` stage 180000 → 36000 and so distinguishes a true override from raising a floor. Case text updated accordingly. |
| OBS-C | Info | Low | `scenario show` writes its unknown-id error to stdout, not stderr | `replicant/cli/app.py:296-297` | Exit code is correct (1) and CHAIN-04 does not specify a stream, so this is not a failure. It is inconsistent with INST-02, which requires usage on stderr. Consistency decision, not a defect. |
| OBS-D | Info | Medium | Suite F has no guard against a concurrent session holding the working tree | `tasks/uat-plan.md` §2 | During execution another session edited `README.md` inside the measurement window, which nearly produced a false FAIL on CHAIN-03, the one case whose entire purpose is proving nothing is written. Added to the entry criteria. |
| OBS-005 | Info | — | Menu scenario path cannot write to a file and has no intensity override | `replicant/cli/menu.py:126-132` | Not a defect. `_run_scenario` hardcodes `to_file=None`; the CLI is a strict superset of the menu, which is the direction the CLAUDE.md parity rule requires (anything the menu does, `replicant` does headless). Recorded so it is not re-raised as a bug. |
| OBS-006 | Info | — | Web UI has no scenario surface at all | `webui/src`, `replicant/web/server.py` | Deferred fast-follow per `docs/phase4-scenario-composition-design.md` §13. **CHAIN-16 revised 2026-07-29.** It previously read "grep for `scenario` returns zero hits", which was never a correct test and is now demonstrably wrong: `replicant/web/server.py` imports `replicant.scenario.engine` for `implemented_technique_ids`, so the grep already returns a hit with no scenario feature present. CHAIN-16 now asserts the thing it actually meant, that the candidate routes 404 and no scenario control exists in the UI. |

## 13. Defect management

Severity: **Critical** (safety-rule breach, data leak, crash on core path) → **High** (surface unusable / wrong CEF) → **Medium** (functional deviation w/ workaround) → **Low** (cosmetic/minor) → **Trivial** (docs/typo).
Any Critical against a safety rule is an automatic **No-Go** and blocks release. Each defect logged with: id, severity, priority, steps to reproduce, expected vs actual, location, owner.

## 14. Exit criteria & Go/No-Go

### Round 1 — Phases 1/1.5/2/3 (automated portion signed GO, 2026-07-19)
- [x] Suite A + B + E: 100% pass (Claude).
- [ ] Suite C + D: 100% pass (DJR), or any failure triaged and accepted. **Still outstanding.**
- [x] Zero open Critical/High defects at the time. All 5 safety rules PASS.
- [x] QG-1, QG-2, QG-3 green (against the then-current 179 tests).
- [x] DEF-001..003 dispositioned. DEF-001 and DEF-002 have since been fixed; DEF-003 accepted as Trivial and remains open.

### Round 2: Phase 4 scenarios + installer (conditional go, 2026-07-21)
- [x] Suite F: 16/16 pass (Claude).
- [ ] Suite G: 18/20 pass in Linux containers; INST-11, INST-12, and the
  unprivileged `sudo` clause of INST-13 remain open.
- [ ] TUI-07..09 pass (DJR).
- [x] Recorded quality gate green: 238 Python tests, lint/type checks,
  frontend tests/build, and shellcheck.
- [x] **DEF-004 dispositioned.** Unsupported distro mappings now refuse before
  installing packages.
- [ ] DEF-003 and OBS-002 re-dispositioned (fix now, or accept + ticket).

**Current note:** Round 2 reached conditional go, not unconditional go. The
container evidence validates the recorded distributions and refusal paths; it
does not validate the remaining unprivileged, interactive, or manual TUI cases.

### Round 3 — Live SIEM ingestion (authored 2026-07-29, not started)

- [ ] SIEM-01..06 pass. These are the gate: delivery, identification, parsing, field fidelity, and event time. A failure in any of them stops the round, because the cases after them assume the events are being parsed correctly.
- [ ] SIEM-07 passes and the lab's practical rate ceiling is **recorded**, not just observed.
- [ ] SIEM-08 and SIEM-09 both pass **as a pair**. SIEM-08 alone is not a result: a rule that fires on the technique and also on its benign baseline has told you nothing about whether it detects anything. If the lab has no matching rule, both are marked BLOCKED rather than passed, and Round 3 is explicitly recorded as reaching "parses correctly" and no further.
- [ ] SIEM-10 dispositioned. Either the two `[Unverified]` markers come off, or the correct signature IDs are recorded and `replicant/profiles/fortigate.py`, `docs/fortigate-cef-reference.md`, the technique catalog and the CHANGELOG are corrected **together**. Changing one of the four is the failure mode this project keeps hitting.
- [ ] SIEM-11, SIEM-12, SIEM-13 pass. These are safety rules 1, 2 and 5 tested against real infrastructure for the first time. **Any failure here is Critical and an automatic No-Go**, under the existing rule in §13.
- [ ] SIEM-14 run or explicitly skipped, with the reason recorded.
- [ ] QG-1 (526 Python + 89 frontend green), QG-2, QG-3, QG-4 all green on the commit under test.

**Blocking note:** Round 3 cannot start without a LogRhythm deployment, which is the single dependency and has never been available. Until it runs, the honest status is *Round 3 authored, not run*, and **Replicant must not be described as validated against a SIEM, or as having working detections**. Passing golden-line tests proves the CEF matches a reference document; it does not prove a parser accepts it or a rule fires on it. Those are different claims and only Suite H tests the second one.

### Round 4: PR #101 validation trust foundations (authored 2026-09-06, not started)

- [ ] WEB-07..15 execute on the pinned PR or merge commit and their Result
  cells carry the command output or response evidence.
- [ ] UI-07 proves the vendor selector stays locked across both a local start
  and a reload that discovers the server's active run, then releases on stop or
  terminal completion.
- [ ] UI-08 proves the live Vite bootstrap, same-origin authenticated writes,
  SSE, and terminal WebSocket. A passing source/config test alone is not enough.
- [ ] Any 401/403, token-bearing post-bootstrap request, profile relabel, or
  selector release before terminal state is triaged before a Round 4 verdict.

**Status:** authored only. No Round 4 UAT command or browser walkthrough has
been recorded, so this revision makes no Round 4 Go/No-Go claim.

**Sign-off:** QA lead (Claude) records automated results; DJR signs the manual + overall Go/No-Go.

### Round 5: operations console web UI (authored 2026-10-20)

- [x] WEB-17 executes on `main` and its Result cell carries the test counts.
  Executed 2026-10-20 at `8688792`: 49 passed.
- [ ] UI-01, UI-03 and UI-04 pass against the operations-console shell.
- [ ] UI-09 proves the Coverage tab reports the served catalog, names the absent
  tactics, and loads a technique only from the dossier.
- [ ] UI-10 proves the Wire view reads the emitted line, lights the selected field's
  bytes, and keeps the stream's own profile after a draft change.
- [ ] UI-11 and UI-12 pass, with no label claiming delivery or detection and no
  sideways page scroll at 390 wide.

**Status:** the automated case is executed; the manual cases are authored and open, so
this revision makes no Round 5 Go/No-Go claim.

## 15. Execution log

### Round 4 execution record

Not run. WEB-07..15 and UI-07..08 intentionally have no PASS/FAIL result yet.

### Automated run 1 — 2026-07-19 (on `main` @ `8fe3d31`, PR #5 merge commit)

- **CORE-01 PASS** — `replicant list` shows REP-001..011 with UC-001..010, log types, ATT&CK ids.
- **CORE-02 PASS** — CEF golden lines (fortigate/paloalto/checkpoint) pass within the full suite.
- **CORE-03 PASS** — transport loopback (UDP/TCP/TLS + refused-peer fail-closed) pass within the full suite.
- **CORE-10 PASS** — full suite **179 passed, exit 0**. Non-fatal `StarletteDeprecationWarning` (test dep httpx/testclient) — logged as OBS-003.
- **CORE-11 PASS** — black (44 files unchanged), ruff (all checks passed), mypy (no issues, 30 source files).
- **WEB-01 PASS** — `test_web_api.py` (16) pass within the full suite.
- Env: local `main` fast-forwarded 18 commits to `origin/main` (`8fe3d31`).

### Automated run 2 — Suite A (core/CLI) + Suite E (safety) COMPLETE

- **CORE-04 PASS** — vendor CEF headers: `Fortinet|Fortigate`, `Palo Alto Networks|PAN-OS`, `Check Point|VPN-1 & FireWall-1` (CP severity string `Unknown`).
- **CORE-05 PASS** — REP-004 medium seed 1337 byte-identical across 2 runs (108,000 lines).
- **CORE-06 / SAFE-02 PASS** — entity scan of 5 files (3 vendors + DNS + VPN): 0 IP violations (all RFC1918/doc ranges); DNS names all under non-resolvable `example.net`.
- **Correction, 2026-09-06:** the preceding execution record preserves the wording used in 2026-07, but `example.net` is an IANA documentation domain that does resolve. The result established that emitted names stayed under the documentation parent; it did not establish DNS non-resolution. Replicant itself performs no DNS lookup or connection to the emitted name.
- **CORE-07 / SAFE-01 PASS** — fail-closed, exit 1, when send requested with no collector + no `--to-file`.
- **CORE-08 / SAFE-04 PASS** — eps throttle: N=4000; `--rate 30` → 29.9/s delivered (throttled), `--rate 5000` → 6208/s (unthrottled). Cap governs send rate.
- **CORE-09 PASS** — REP-007 `event:vpn` renders (ssl-login-fail, sev 7, synthetic `duser`/`src`).
- **SAFE-03 PASS** — only socket in the emission path is `transport/syslog.py` (single egress); no `subprocess`/`exec`/`pty`.
- **SAFE-05 PASS** — manifest complete (14 fields) per run.

**Suite A: 11/11 PASS. Suite E: 5/5 PASS. All 5 non-negotiable safety rules verified behaviorally.**
### Automated run 3 — Suite B (web integration) COMPLETE

- **WEB-02 PASS** — server bound loopback `127.0.0.1:<ephemeral>`, 22-char token; `/api/health` 200.
- **WEB-03 PASS** — `/api/catalog` 401 without token, 200 with token, 11 techniques.
- **WEB-04 PASS** — `/api/config`: vendors=[fortigate,paloalto,checkpoint], eps_cap=2000, default_seed=1337.
- **WEB-05 PASS** — run REP-002 high via API: total=4000, live SSE (line×2000 sampled, progress×40, done×1), event_count=4000, loopback sink received all 4000, manifest written.
- **WEB-05b PASS** — stop → `{ok:true}`.
- **WEB-06 PASS** — foreign Host header → 403.
- **OBS-004** (info) — SSE `line` events are sampled/capped at 2000 while the run emitted 4000 (progress + sink confirm the full send). By-design UI flood protection, not a defect.

**Suite B: 6/6 PASS** (plus WEB-00 build, WEB-01 16 API tests within the full suite).

### Automated run 4 — 2026-07-21, Suite F (scenario composition) COMPLETE

Executed against `main` @ `0af51f7`. Every case driven with real commands; no case passed on inspection alone.

- **CHAIN-01/02 PASS** — all 3 chains listed with name, stage count, tactic span. Bare `replicant scenario` output is `diff`-identical to `scenario list`.
- **CHAIN-03 PASS** — `scenario show` wrote nothing. `manifests/` (113 files) sha256 list byte-identical before and after; whole-repo inventory of 338 files showed zero added or removed.
- **CHAIN-04 PASS** — unknown id: exit 1, `unknown scenario: SCEN-999. Try 'replicant scenario list'.`, zero tracebacks.
- **CHAIN-05 PASS** — 1133 events across 3 stages; manifest and advisory share the stem `SCEN-001-seed1337-20260721T131640`. Manifest carries all SR-5 fields plus per-stage records.
- **CHAIN-06 PASS, stronger than specified** — two SCEN-002 seed-1337 runs are byte-identical (sha256 `3ad92c69…`, 181071 lines each) **and the two advisories are byte-identical too** (sha256 `314de1bc…`), not merely "identical apart from timestamps".
- **CHAIN-07 PASS** — `align` appears exactly once in the catalog (`data/scenario-catalog.yaml:15`); the exfil row renders `2025-07-16 00:00 -> 2025-07-16 05:54 (+1d aligned)`.
- **CHAIN-08 PASS** — SCEN-003 correlates per stage: `duser=jsmith`, `duser=mkhan` on the credential stages, `src=10.20.30.139` and `src=203.0.113.224` on the host-keyed stages.
- **CHAIN-09 PASS** — boundary blockquote present verbatim. A regex sweep for `sigma|AIE|KQL|SPL|EventID|index=|sourcetype=|selection:|condition:|logsource|rule that|alert when|threshold` across two generated advisories matched **only the disclaimer line itself**.
- **CHAIN-10 PASS** — Covered: TA0007/TA0011/TA0010; Gaps correctly name TA0006→REP-007, TA0042→REP-008, TA0043→REP-009, TA0001→REP-011.
- **CHAIN-11 PASS** — fail-closed: exit 1, `run refused: fail-closed: sending requested but no collector is configured and no --to-file was given.` Repo inventory unchanged.
- **CHAIN-12 PASS** — per-stage override proven by `--intensity low` (180000→36000 on the catalog-`high` stage), which `--intensity high` alone could not distinguish from raising a floor. See OBS-B.
- **CHAIN-13 PASS** — one distinct header per vendor, zero non-matching lines across 1133 lines each: `Fortinet|Fortigate`, `Palo Alto Networks|PAN-OS`, `Check Point|VPN-1 & FireWall-1`.
- **CHAIN-14 PASS** — real timestamped loopback listener: 653/653 datagrams over 13.076s = **49.94/s** against `--rate 50`; repeat 49.93/s. Not reset per stage, confirmed both by measurement (no bucket spike at stage boundaries) and by `orchestrator.py:366-374` calling `_emit` once on the flattened event list. See OBS-A.
- **CHAIN-15 PASS** — 182,857 lines scanned: **0 non-synthetic IPs** across 1041 distinct addresses; all 180,000 DNS qnames under the single documentation parent `sync.example.net`; usernames from the synthetic pool.
- **CHAIN-16 PASS** — zero `scenario` hits in `replicant/web/server.py`, `webui/src`, or the built SPA. Five candidate scenario routes all 404. Catalog and config endpoints unaffected.

**Suite F: 16/16 PASS.**

### Manual run — 2026-07-21, Suite G (Linux installer) PARTIAL, via containers

The Linux-host entry criterion was met differently than planned: Docker containers (`ubuntu:22.04`, `debian:12`, `rockylinux:9`) rather than VMs. This exercises distro detection, package managers, real package availability, venv creation, pip install, and the verification step. It does **not** exercise `sudo` (containers run as root, so the script's EUID-0 warning path is what runs instead), so INST-13 remains genuinely blocked.

- **INST-00 PASS** — `shellcheck scripts/install.sh` clean, before and after the fix.
- **INST-06 CONFIRMED THE DEFECT, then FIXED** — Ubuntu 22.04 with the original script: exit 3, `still missing after install: python node`, **after** installing packages. Fix verified: exit 3, `pkg_delta=0`, refusal issued before any install.
- **INST-07 PASS (Rocky 9 substituting for RHEL 9)** — original script would have failed identically; fixed script installs Python 3.12.13 and completes. Exit 0, `pkg_delta=9`, verification green (49 CEF lines written, 49 delivered over loopback).
- **INST-05 PASS** — Rocky 9 full run reached `Done` with all 9 step banners in order.
- **INST-05 PASS (Debian 12, full path)** — exit 0, Python 3.11.2, `npm ci` + `vite build` produced `webui/dist/index.html`, verification green. This is the only run that exercised the frontend build end to end.
- **INST-08 PASS** — `--no-web` skipped Node entirely on both Ubuntu and Rocky.
- **INST-15 PASS** — verification proved a working install: catalog loads, first line matched `^CEF:0|`, loopback listener received 49 datagrams.
- **Refusal is all-or-nothing, verified.** Rocky 9 *without* `--no-web` needs both Python and Node. Python resolves (3.12.13 on offer), Node does not (16.20.2). The script refuses on Node with `pkg_delta=0`, so it does not install the Python it could have satisfied and leave the host half-changed. Exit 3.
- **DEF-005 regression check** — post-fix Debian 12 run: `GUI_LEAK=0` (zero of `tilix`, `libgtk-3-0`, `ubuntu-mono`, `humanity-icon-theme` present). Rocky 9 installed 9 packages total.
### Manual run 2 — 2026-07-21, Suite G remainder COMPLETE (11 further cases)

Executed via containers plus the macOS host. **11/11 PASS**, taking Suite G to **18/20**.

- **INST-01 PASS** — all five flags documented, egress note present.
- **INST-02 PASS** — `--bogus`: exit 1, **stdout 0 bytes**, usage on stderr.
- **INST-03 PASS** — `--dry-run` inert, proven twice: a 7,586-entry stat manifest of `.venv` + `webui/dist` byte-identical, and a 16,576-entry full-tree manifest with zero delta. `git status --porcelain` unchanged.
- **INST-04 PASS** — exit 1 at Preflight on macOS. An 80-line `bash -x` trace contains no sudo, apt-get, dnf, yum, pacman, zypper, npm or venv token. It refuses before touching anything.
- **INST-09 PASS** — `--dev` installs pytest 9.1.1, black 26.5.1, ruff 0.15.22, mypy 2.3.0; `.venv/bin/pytest` runs 238 passed.
- **INST-10 PASS** — the `--dev --no-web` info line is accurate: no node/npm anywhere, no `webui/dist`, yet fastapi 0.139.2 and uvicorn 0.51.0 present exactly as the line claims.
- **INST-14 PASS** — tcpdump across the whole run, correlated to the Verify step boundaries: **49 packets, 100% UDP, 100% `127.0.0.1 > 127.0.0.1`, zero non-loopback**, matching the script's own "delivered 49 events". Non-loopback traffic (PyPI, DNS) occurs only *before* Verify, which also demonstrates install-time egress stopping at that boundary.
- **INST-16 PASS** — of 7,604 entries outside the repo, everything after excluding package-manager paths is toolchain cache (`/root/.npm`, `/root/.cache/pip`, apt logs). **Zero** under `/opt`, `/srv`, `/home`, `/usr/local/bin`, `/etc/systemd`. Zero `replicant-*` files left in `/tmp`, so `cleanup_tmp` works. One verification manifest kept in `manifests/` as the expected SR-5 record.
- **INST-17 PASS** — pre-seeded Python 3.9 venv: exit 4 (`EX_VENV`), `existing .venv uses Python 3.9, below 3.11; remove it and re-run: rm -rf /repo/.venv`, and `Install prerequisites` reported nothing to install, so the host was unchanged.
- **INST-18 PASS** — trap fired naming the step, `set -E` confirmed live. Surfaced NEW-2 (below).
- **INST-19 PASS** — 0 ESC bytes redirected, 0 with `NO_COLOR=1`, 0 with `NO_COLOR=1` on a real pty. Control (pty, no `NO_COLOR`) showed 72 ESC bytes, so the negatives are meaningful rather than vacuous.

**Still BLOCKED (2):** INST-11 and INST-12 (interactive consent and the no-TTY refusal) plus the sudo-scope clause of INST-13. All need an unprivileged Linux login. Note every container run did emit the EUID-0 warning, satisfying that one clause of INST-13.

### Findings from manual run 2

| ID | Sev | Title | Status |
|----|-----|-------|--------|
| DEF-006 | Medium | **`verify_cmd` reported success for a command it never ran.** `err="$(mktemp ...)"` was unchecked. When mktemp failed, `err` was empty, the redirect `2>"$err"` could not open, the command never executed, and the function returned 0 regardless. The installer printed a green `[ok]` for verification it had not performed. Observed live during INST-18: stderr showed `mktemp: Permission denied` while stdout printed `[ok] catalog loads`. Directly undermines INST-15's guarantee. | **FIXED.** Temp allocation moved into a checked `new_tmp_file` helper; `verify_cmd` now fails closed with `could not be verified: no writable temporary file available`. Re-verified in a container with a control: the same call now returns non-zero. |
| DEF-007 | Low | **ERR trap output duplicated.** `set -E` propagates the trap into the command-substitution subshell, so an unguarded `tmp_log="$(mktemp ...)"` fired it twice with different `BASH_COMMAND` values. Six stderr lines where the design specifies three. | **FIXED** by the same guard. |
| OBS-E | Info | **INST-18's suggested induction cannot reach the trap.** "Drop the network during pip" produces `[fail] pip install failed` and exit 4 with no trap output, because every substantive command (`apt-get`, pip, `npm ci`, `npm run build`, each verify) is `\|\| die`-guarded. The trap's reachable surface was essentially the two unguarded `mktemp` assignments, both now guarded. | Case text updated to name a reachable induction. |
| OBS-D | Info | **Concurrent-session interference, worse this time.** During execution another session landed 5 commits and moved `HEAD` from `2d0d460` to `18062e1`. The first container copy was a torn mid-edit snapshot, producing a spurious `test_scenario_cli` failure, and a second confound proved a load-dependent flake in `test_scenario_orchestrator::test_scenario_loopback_udp_delivers` (passed 3/3 in isolation). | Entry criterion already added after run 1; **reinforced**: take the tree with `git archive HEAD` rather than copying a live working directory. |

---

## Round 1 automated UAT verdict (Claude-driven, 2026-07-19): **GO**

Scope: Phases 1, 1.5, 2, 3, against `main` @ `8fe3d31`. **This verdict does not cover Phase 4 or the installer**, neither of which existed when it was issued.

- Suite A **11/11** · Suite B **6/6** · Suite E **5/5** · Quality gate (179 pytest / black / ruff / mypy / frontend build) **all green**.
- **All 5 non-negotiable safety rules verified behaviorally** (fail-closed, synthetic entities, strings-only/no-exec, eps throttle, manifest-per-run), not just by code inspection.
- Open defects at the time: **DEF-001** (trivial doc), **DEF-002** (Low — web eps waveform cap hardcoded), **DEF-003** (trivial dead UI state). None Critical/High; none blocked release. DEF-001 and DEF-002 have since been fixed.
- **Pending human sign-off:** Suite C (Rich menu) + Suite D (web UI) manual walkthrough by DJR, and final Go/No-Go. Still outstanding as of 2026-07-21.

---

## Round 2 UAT verdict (2026-07-21): **CONDITIONAL GO**, pending manual sign-off

Scope: Phase 4 scenario composition (Suite F, TUI-07..09) and the Linux installer (Suite G), against `release/v0.1.0-publish-prep` off `main` @ `0af51f7`.

- **Suite F 16/16 PASS.** Every case driven with real commands and concrete evidence; no case accepted on inspection.
- **Suite G 18/20 PASS.** The Linux-host criterion was met with Docker containers rather than VMs. Two cases remain genuinely blocked (INST-11, INST-12, plus the sudo clause of INST-13): they need an unprivileged Linux login, which a root container cannot provide.
- **TUI-07..09 0/3.** Manual, still needs DJR.
- Quality gate: **238 passed**, black / ruff / mypy clean (32 source files), `shellcheck`, `actionlint`, 8 frontend tests, frontend builds.

**Four defects found and fixed by executing rather than reviewing.** DEF-004 (predicted, confirmed destructive), DEF-005 (unpredicted, and structurally invisible to `--dry-run`), DEF-006 (a verification step that reported green for work it never did), DEF-007 (duplicated trap output). Every one required running the thing on a real system.

**What changed the verdict from blocked to conditional go:** DEF-004 was confirmed on real Linux, not merely predicted, and then fixed and re-verified. DEF-005 was found only because the script was executed rather than reasoned about. Both are now closed with evidence. The installer has gone from never-executed to validated on three distributions.

**Conditions remaining before an unconditional GO:**
- [ ] TUI-07..09 and Round 1's Suites C and D signed by DJR. These are the only cases requiring a human at a terminal.
- [ ] INST-11, INST-12, INST-13, INST-16..19 executed on an unprivileged Linux login. Containers run as root, so the `sudo` elevation path, the interactive consent prompt, and the no-TTY refusal are all still unexercised. The README states this limitation rather than hiding it.
- [ ] DEF-003 (dead `implemented` UI state) and OBS-002 (no frontend test runner) dispositioned. Both Trivial/Info; neither blocks.

**Honest scope statement for release:** the installer is verified on Debian 12, Rocky 9, and Ubuntu 22.04 (as a correct refusal). Alma, RHEL proper, Arch, and openSUSE carry unexercised package mappings and are labelled `[Unverified]` in the README.
