# Findings

Shared notes between sessions. Read at the start of every session; update before stopping.
Committed: no secrets, no personal or client data, no third-party file contents.

## Status

| Area | State | Notes |
|---|---|---|
| Canonical JSON | done | JCS subset (ADR-0007); RFC 8785 sort vector passes |
| Keys | done | Ed25519, own key files, 0600 on Unix |
| DSSE seals | done | seal + cosign refuse a run that does not hold together |
| Approvals | done | ADR-0009: a DSSE approval of a lock, the run gate, the `approval` verify check |
| Verify | done | 5 checks here; the `rerun` check lives in frnsc-pipeline (`plan::execute::rerun_check`) |
| Plan/lock engine | not started | still in frnsc-pipeline `src/plan/` (ADR-0002: moves here once stable) |

## Pending

- No GitHub remote yet (`ForensicRS/frnsc-plan`); create it only when Samuel asks. Then add it
  to frnsc-pipeline's CI patch list and `ForensicWorkspace/scripts/repos.sh`.

## Findings

<!-- One entry per non-obvious fact, dead end or decision: date, what, evidence (file:line, command). -->

- 2026-11-29: approvals (ADR-0009) on the Unizar W10-PC5 triage: approve < 0.01 s; the gated
  run's outputs equal the ungated run's, its manifest differs only by `approval`; verify with
  the approval 2.5 s / 7 MB, with the re-run 17.8 s / 25 MB. Untrusted approver, a one-byte lock
  edit, a flipped approval byte, a conflicting `--after` and an approval passed as a seal are
  all refused. Throwaway keys; nothing of the case is in this repo.
- 2026-11-29: on the Unizar W10-PC5 triage (28-task lock, 244 inputs), `plan verify` over the
  files takes 2.6 s at 7 MB peak; with the re-run, 16.7 s at 25 MB. One flipped byte in an output
  fails only `outputs`. Sealed with throwaway keys; nothing of the case is in this repo.
- 2026-11-29: integration-test helpers in `tests/` are not covered by clippy's
  `allow-unwrap-in-tests` (only `#[test]` fns and `cfg(test)` are): the test files allow the
  three lints at the top.
