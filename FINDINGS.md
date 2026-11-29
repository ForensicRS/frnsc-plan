# Findings

Shared notes between sessions. Read at the start of every session; update before stopping.
Committed: no secrets, no personal or client data, no third-party file contents.

## Status

| Area | State | Notes |
|---|---|---|
| Canonical JSON | done | JCS subset (ADR-0007); RFC 8785 sort vector passes |
| Keys | done | Ed25519, own key files, 0600 on Unix |
| DSSE seals | done | seal + cosign refuse a run that does not hold together |
| Verify | not started | re-run check lives in frnsc-pipeline |
| Plan/lock engine | not started | still in frnsc-pipeline `src/plan/` (ADR-0002: moves here once stable) |

## Pending

- No GitHub remote yet (`ForensicRS/frnsc-plan`); create it only when Samuel asks. Then add it
  to frnsc-pipeline's CI patch list and `ForensicWorkspace/scripts/repos.sh`.

## Findings

<!-- One entry per non-obvious fact, dead end or decision: date, what, evidence (file:line, command). -->
