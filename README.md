# Dark Factory — a three-seat agent factory builds Exposure

Entry for the Dark Factory Hackathon (Starfield Labs x BAND), 14–21 Dec
2026. Entrant: Satria (solo), Indonesia. Track: **Exposure**.

Three coding-agent seats — planner, builder, checker — each with its own
generic mandate (`mandates/`), worked in one BAND room. The job was
dispatched once, mentioning the planner; after that there was no human
steering of design, verdicts or fixes. The planner staged the work and
posted each stage's complete spec to both other seats, the builder
implemented and committed with evidence, and the checker independently
re-ran everything from a clean state and returned pass/fail verdicts —
including one real FAIL it caught in stage 1 (50 concurrent requests
breaching the 1-second limit), which the builder fixed and the checker
rechecked to PASS. The full room log is `room.json`.

## Layout

- `FACTORY.md` — the factory: seats, design choices, costs, failure
  handling, run record, and how to stand it up again.
- `mandates/` — one generic mandate per seat (process only, no track
  detail), each naming the seat's harness and model.
- `room.json` — the BAND room, downloaded unchanged (full session).
- `usage.json` — tokens the seats used, per model.
- `stage-1/` … `stage-4/` — one complete, buildable service per stage,
  each carried forward from the previous stage and never changed after
  the next stage opened. Each has its own `Dockerfile`, `RUN.md`, source
  and the band's own spec-derived `verify.py` suite.
- `check_mandate.py` — mechanically flags track-specific detail in
  mandate files (0 findings on the three mandates here).

## The service

Exposure tracks which software a fleet runs, which published advisories
it is exposed to, and which upgrades to make each day with the
maintenance slots available. Stage 1: deployments, releases, advisories,
scans, exposures with fix-by days, daily patch plan. Stage 2: four
package ecosystems with their own version ordering, shared-slot upgrades,
operations dashboard. Stage 3: release requirements/dependencies,
top-level exposure provenance, historical reads. Stage 4: amended and
withdrawn advisories, late scans, accepted risk, failed upgrades.

Run any stage (see its `RUN.md`):

```
cd stage-4
docker build -t exposure-stage-4 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4
curl localhost:8080/health
```

Python standard library only; no outbound network needed at build or run
time beyond the base image. Configuration is environment-only.

## Run record

- Stage 1 PASS `03b803a` · Stage 2 PASS `a615196` · Stage 3 PASS
  `150c818` · Stage 4 committed `c6031e7` (builder suite and the
  checker's independent temporal fixtures passed; the checker's final
  verdict was cut off when the seats' shared model account hit its usage
  limit — recorded honestly in `FACTORY.md` and visible in `room.json`).
- One human message after dispatch: an infrastructure note after the
  host machine restarted mid-stage-3. No design or debugging input.
