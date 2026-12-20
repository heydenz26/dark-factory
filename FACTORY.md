# Dark Factory — FACTORY.md

## Team
- Entrant: Satria (solo), Indonesia
- Event: Dark Factory Hackathon (Starfield Labs x BAND), 14–21 Dec 2026
- Repository: https://github.com/heydenz26/dark-factory
- Track: Exposure

## The band
Three coding-agent seats in one BAND room ("Exposure"), each with its own
generic mandate file in `mandates/`. All three seats share a harness and a
model; each is a separate BAND agent identity so every handoff is visible
in the room log (`room.json`).

| Seat | Mandate | Harness | Model |
|---|---|---|---|
| Planner | `mandates/planner.md` | Codex | gpt-6-luna |
| Builder | `mandates/builder.md` | Codex | gpt-6-luna |
| Checker | `mandates/checker.md` | Codex | gpt-6-luna |

The mandates describe process only: what a seat owns, how it picks work up,
how it hands work on, and when it says no. They name nothing about the
track. A small checker script (`check_mandate.py`, kept with the factory
inputs) mechanically flags endpoint paths, status codes, field names, URLs
and superlatives in mandate files; it reported 0 findings on all three
mandates before the run.

## How the run worked
1. One dispatch message from the human, mentioning the planner, naming the
   workspace, the result repository, the four spec files and the working
   rules. After that message there was no human steering of design,
   verdicts or fixes. The single later human message in the room is an
   infrastructure note: the host machine restarted mid-stage-3, the seats
   were reconnected, and the planner was told the dispatch was unchanged
   and to resume. It is in `room.json` for the judges to read.
2. The planner opened one stage at a time. For each stage it created a
   builder task and a checker task on the room board and posted the
   complete spec to both seats in two numbered handoff messages, so the
   handoff itself carries the whole task.
3. The checker wrote its acceptance matrix from the spec before the
   builder's code landed, so verification criteria were fixed before there
   was anything to pass.
4. The builder implemented in `stage-N/` (copied forward from the previous
   stage, earlier folders never touched again), committed as it went, and
   handed the checker the exact committed revision with raw evidence.
5. The checker re-ran everything itself from a clean state — direct HTTP
   against a fresh data file, restart/SIGKILL durability, 50-way
   concurrency against the 1-second limit, malformed-input and idempotency
   cases, and headless-Chromium dashboard checks from stage 2 — and posted
   a pass/fail verdict with raw results. A fail went back to the builder
   with reproduction steps; the fix and recheck happened in the room.

## Design choices and what they cost
- **Generic mandates, spec in the handoff.** The factory can be pointed at
  a different problem unchanged; the price is long handoff messages (each
  stage's full spec, twice, in the room).
- **One room, one repository, stages in order.** Delivery time and the
  whole collaboration are readable from one log; the price is that a later
  stage waits for the earlier gate even when seats are idle. Checker
  matrix preparation overlaps builder work to claw some of that back.
- **Same model on every seat.** Cheap and simple, and it means the
  checker's independence comes from its mandate and its own clean-state
  reruns, not from a different model's blind spots. That is a real limit:
  a spec misreading shared by builder and checker would not be caught by
  model diversity. The mitigation used was fixing the acceptance matrix
  from the spec before code existed.
- **Standard-library-only services.** Each stage is a single Python
  service with no third-party dependencies, so the Dockerfile builds
  offline-reproducibly and the container needs no outbound network. The
  price is hand-rolled HTTP/persistence code the band had to get right
  itself — which is also where the one real failure below came from.
- **Durability before response.** State-changing responses are persisted
  atomically before they are sent, so a hard kill cannot make a sent
  response untrue. The first implementation paid for this with latency
  under concurrency (below); the fix kept the guarantee and removed the
  redundant work around it.

## A bad result the factory caught
Stage 1, first submission (`b8fb55b`): the builder's own 17-assertion
smoke suite passed, but the checker's independent 50-worker concurrency
run found 8 of 50 requests exceeding the spec's 1-second limit. Verdict:
FAIL, with reproduction steps in the room. The builder reproduced it,
raised the accept backlog, removed redundant state copies and skipped
disk writes on unchanged reads, and committed `03b803a`. Recheck on the
exact revision: 50×201, batch 0.156 s, max response 0.094 s, all 50
writes surviving SIGKILL/restart. PASS. The whole loop — fail, fix,
recheck — is in `room.json`.

## The run record
- Room: "Exposure" in BAND, exported unchanged as `room.json`
- Stages: 1 PASS `03b803a` · 2 PASS `a615196` · 3 PASS `150c818` ·
  4 committed `c6031e7` (see below)
- Timeline: dispatch 20 Dec 2026 01:09 UTC → stage 4 committed 03:07 UTC;
  the checker's stage-4 verdict was cut off at 03:15 UTC (below)
- Human interventions after dispatch: one infrastructure restart note
  (see above); no design, verdict or debugging input
- Known process discrepancy, recorded by the planner in the room: the
  stage-3 commit's Git author is the entrant's name rather than the
  builder seat identity the dispatch specified. History was not rewritten
  to hide it.
- Stage 4 ending, honestly: the builder committed `c6031e7` with its
  inherited-plus-stage-4 suite passing, and the checker's independent
  temporal fixtures passed (severity-based fix-by, knowledge cutoffs,
  late-scan history, accepted risk, withdrawal bounds). Before the
  checker could finish its concurrency/browser regression and post a
  verdict, the seats' shared Codex account hit its usage limit
  (reset 9 Jan 2027), ending all three seats at once. Stage 4 is
  therefore submitted on builder evidence plus partial independent
  evidence, not a checker PASS. The error is in `room.json`. Lesson
  recorded for the next factory: seats sharing one model account share
  one failure domain; a checker on a separate account or provider would
  have survived.

## Runtime, models and cost
- BAND Desktop/CLI v0.6.3 on a small Linux VM (1.5 shared vCPU, 6 GiB)
- Seats: Codex harness, model gpt-6-luna on all three seats
- Token usage: see `usage.json` (per model, from the seats' session logs)
- Cash cost of the run: no per-token API spend; seats ran on the
  entrant's existing Codex plan. The measured cost is the token counts in
  `usage.json` and the wall-clock delivery time in the room log.

## Verification evidence and its limits
- Each stage folder carries the builder's own spec-derived suite
  (`verify.py`); the checker's independent evidence is in `room.json`
  and on the room's task board.
- Honest limit: the build machine has no Docker daemon, so no stage was
  verified by building its Dockerfile locally. Verification was direct
  HTTP against the same entry point the Dockerfile runs, from clean
  state, plus Dockerfile/RUN.md review. The services are
  standard-library-only, so the image needs nothing fetched at build or
  run time beyond the Python base image.
- The band built to the specifications as written and did not read the
  shipped test files; its suites are its own, derived from the specs.

## The service
Exposure tracks which software a fleet runs, which advisories it is
exposed to, and which upgrades to make each day with the maintenance
slots available. Stage 1: deployments, releases, advisories, scans,
exposures with fix-by days, daily patch plan. Stage 2: four package
ecosystems with their own version ordering, shared-slot upgrades, and an
operations dashboard. Stage 3: release requirements/dependencies,
top-level provenance of exposures, historical reads. Stage 4: amended and
withdrawn advisories, late scans, accepted risk, failed upgrades.

Build and start any stage from a clean container (see each `RUN.md`):

```
cd stage-4
docker build -t exposure-stage-4 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4
curl localhost:8080/health
```

Configuration is environment-only (`PORT`, `DATA_FILE`); no credentials in
the repository. The service runs with no outbound network.

## Reused work
- Prepared before kick-off (allowed): the three mandates, this factory
  design, seat setup, the mandate checker, and a rehearsal room on
  12 Dec 2026 that proved the handoff loop end to end.
- Everything task-specific was produced inside the submitted run, in the
  room, starting from an empty result repository on 20 Dec 2026.
- Open-source libraries: none at runtime (Python standard library only).
  The kickoff package is Apache-2.0; no code was copied from it.
