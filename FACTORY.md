# Dark Factory — FACTORY.md

> Skeleton prepared before kick-off. Sections marked _(run)_ are filled from
> the actual room record during the submitted run; nothing here describes
> the task, and the mandates stay generic by design.

## Team
- Entrant: Satria (solo)
- Event: Dark Factory Hackathon (Starfield Labs x BAND), 14–21 Dec 2026
- Repository: https://github.com/heydenz26/dark-factory

## The band
Three coding-agent seats in BAND Desktop, each with its own mandate file
(see `mandates/`). Seats may share a runtime and a model; each seat is a
separate BAND agent identity so handoffs are visible in the room.

| Seat | Mandate | Runtime | Model |
|---|---|---|---|
| Planner | `mandates/planner.md` | Codex (BAND remote agent) | gpt-6-luna |
| Builder | `mandates/builder.md` | Codex (BAND remote agent) | gpt-6-luna |
| Checker | `mandates/checker.md` | Codex (BAND remote agent) | gpt-6-luna |

Mandates are generic: they describe ownership, pickup, handoff, and refusal
rules only. Task detail lives in the job message posted into the room, never
in a mandate. `check_mandate.py` mechanically flags endpoint paths, status
codes, field names, URLs, and superlatives in mandate files.

## How a run works
1. The job is posted into the room once, mentioning the planner. After that
   message there is no human steering: no edits, no hints, no approvals.
2. Planner turns the job into ordered stages, each with acceptance checks,
   and hands one stage at a time to the builder (mention = handoff).
3. Builder implements the stage, runs its checks, proves the service builds
   and starts from a clean container with no outbound network, and hands
   evidence to the checker.
4. Checker re-runs everything itself from a clean state and returns a pass
   or fail verdict with raw results. Fail goes back to the builder with
   reproduction steps; three failures with the same root cause force a
   re-plan.
5. Planner closes each stage, maps every job requirement to its evidence,
   and writes the closing summary. Checker writes the final verification
   report, naming anything unproven as unproven.

## Runtime and models
- BAND Desktop / CLI version: 0.6.3
- Seat runtimes: BAND remote agents on the entrant VM, Codex app-server transport, approval policy `never` so the unsteered run cannot stall on permission requests
- Models per seat: gpt-6-luna (free Codex tier) for all three seats in rehearsal; final per-seat models recorded at submit. Note: gpt-6-luna is not a verified open-weight/small model, and the organizer small-model definition was not published as of 14 Dec 2026.
- Cost so far: zero (free tiers); final run cost recorded at submit.

## The run record _(run)_
- Room export: `room-export/` _(export of the BAND Desktop room)_
- Video: _(run — link, up to 5 minutes, includes room recording)_
- Stages attempted / passed: _(run)_
- Timeline: job posted _(time)_ → final verdict _(time)_
- Human interventions after the job message: none _(confirm at submit)_

## The service _(run)_
- What was built: _(one paragraph)_
- Build and start from a clean container:
  ```
  _(exact commands a judge can copy)_
  ```
- Health check: _(exact command / request and expected answer)_
- Configuration: environment variables only, listed in `.env.example`;
  no credentials in the repository.
- Offline behaviour: service runs with no outbound network; dependencies
  are pinned and vendored or preinstalled at build time.

## Verification evidence _(run)_
- Checker final report: _(path or section)_
- Test suite: _(how to run, last result)_
- Clean-container proof: _(command + result, network disabled)_

## Reused work
- Prepared before kick-off (allowed): mandates, this skeleton, seat setup,
  mandate checker.
- Everything task-specific was produced inside the run, in the room.
- Open-source libraries used: _(run — list with licences; MIT-compliant)_
