# Dark Factory — a three-seat agent factory in BAND

Entry for the Dark Factory Hackathon (Starfield Labs x BAND),
14–21 Dec 2026. Entrant: Satria (solo).

Three coding-agent seats — planner, builder, checker — each with its own
generic mandate (`mandates/`), run in one BAND room. The job is posted
once, mentioning the planner; after that there is no human steering.
Planner stages the work, builder implements with evidence, checker
re-runs everything itself and returns a pass/fail verdict.

## Status

- Pre-kick-off preparation (12–14 Dec 2026): seats registered and
  connected, mandates installed, rehearsal handoff passed end to end
  (see `room-export/rehearsal-summary.md`).
- The submitted run starts at kick-off (15 Dec 2026 00:00 WIB /
  14 Dec 18:00 GMT+1) in a fresh room. `FACTORY.md` sections marked
  _(run)_ are filled from that run's actual record — nothing here
  describes the task in advance, and the mandates stay generic by
  design. `check_mandate.py` mechanically flags task-specific detail
  (endpoint paths, status codes, field names, URLs, superlatives) in
  mandate files:

  ```
  python3 check_mandate.py mandates/planner.md mandates/builder.md mandates/checker.md
  # checked 3 files, 0 findings
  ```

- Rehearsal proof of the handoff loop:

  ```
  ./rehearsal/check.sh
  # PASS: rehearsal/hello.txt matches the exact expected bytes
  ```

## Layout

- `FACTORY.md` — the run record: band, models, timeline, evidence.
- `mandates/` — generic per-seat mandates (process only).
- `check_mandate.py` — mandate genericity checker.
- `rehearsal/` — exact-byte file + check produced in the rehearsal room.
- `room-export/` — rehearsal summary and work board; the submitted
  run's export lands here after the run.
