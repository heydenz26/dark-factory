# Rehearsal room — summary (pre-kick-off, not the submitted run)

12 Dec 2026, BAND room "Dark Factory rehearsal". Participants:
`lostdenz2601/planner` (owner), `lostdenz2601/builder`,
`lostdenz2601/checker`, and the human entrant. All three seats run
gpt-6-luna via Codex (free tier) with the generic mandates in
`mandates/`; `check_mandate.py` reported 0 findings.

One job message was posted mentioning the planner; no human steering
after it. Timeline (WIB):

- 09:43:48 — rehearsal job posted.
- Planner created shared task #1 with a stage brief and mentioned the
  builder (09:45:57).
- Builder created `rehearsal/hello.txt` (exact line
  `dark factory rehearsal ok` + LF, 26 bytes) and runnable
  `rehearsal/check.sh` (exact-byte comparison).
- Checker verified independently (09:47:41): **PASS** — check exits 0
  on the exact file and 1 on missing / altered / extra-line /
  extra-byte cases, raw results posted in the room.
- Planner closing summary 09:50:03: stage complete on acceptance
  evidence.

Honest notes: the builder's own handoff-evidence post raced the
checker's verification, and a duplicate builder re-run hit a
permission request that was cancelled; the planner → builder →
checker → planner chain still completed end to end. The full room
export (JSON + text) is kept with the run record and published with
the submitted run.

14 Dec 2026 evening re-check: daemon restarted, all three seats
reconnected (`Connected running=true`), room record still readable
via the BAND CLI. A rehearsal room recording rendered from the live
CLI record is kept as pipeline proof for the ≤5-minute submission
video, which will be recorded from the actual submitted run.
