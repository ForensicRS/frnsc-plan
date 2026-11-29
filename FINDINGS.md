# Findings

Shared notes between sessions. Read at the start of every session; update before stopping.
Committed: no secrets, no personal or client data, no third-party file contents.

## Status

| Area | State | Notes |
|---|---|---|
| Canonical JSON | done | JCS subset (ADR-0007); RFC 8785 sort vector passes |
| Keys | done | Ed25519, own key files, 0600 on Unix |
| DSSE seals | done | seal + cosign refuse a run that does not hold together |
| Verify | done | 5 checks here; the `rerun` check lives in frnsc-pipeline (`plan::execute::rerun_check`) |
| Plan/lock engine | not started | still in frnsc-pipeline `src/plan/` (ADR-0002: moves here once stable) |

## Pending

- No GitHub remote yet (`ForensicRS/frnsc-plan`); create it only when Samuel asks. Then add it
  to frnsc-pipeline's CI patch list and `ForensicWorkspace/scripts/repos.sh`.

## Findings

<!-- One entry per non-obvious fact, dead end or decision: date, what, evidence (file:line, command). -->

- 2026-11-29: on the Unizar W10-PC5 triage (28-task lock, 244 inputs), `plan verify` over the
  files takes 2.6 s at 7 MB peak; with the re-run, 16.7 s at 25 MB. One flipped byte in an output
  fails only `outputs`. Sealed with throwaway keys; nothing of the case is in this repo.
- 2026-11-29: integration-test helpers in `tests/` are not covered by clippy's
  `allow-unwrap-in-tests` (only `#[test]` fns and `cfg(test)` are): the test files allow the
  three lints at the top.
