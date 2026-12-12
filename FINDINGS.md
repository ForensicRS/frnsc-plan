# Findings

Shared notes between sessions. Read at the start of every session; update before stopping.
Committed: no secrets, no personal or client data, no third-party file contents.

## Status

| Area | State | Notes |
|---|---|---|
| Canonical JSON | done | JCS subset (ADR-0007); RFC 8785 sort vector passes |
| Keys | done | Ed25519, own key files, 0600 on Unix |
| DSSE seals | done | seal + cosign refuse a run that does not hold together, or whose re-run (`Reproduction`) gives another manifest; `seal_version` 2 |
| Approvals | done | ADR-0009: a DSSE approval of a lock, the run gate, the `approval` verify check |
| Verify | done | 5 checks here; the `rerun` check lives in frnsc-pipeline (`plan::execute::rerun_check`) |
| Plan/lock engine | not started | still in frnsc-pipeline `src/plan/` (ADR-0002: moves here once stable) |

## Pending

- None. The remote `ForensicRS/frnsc-plan` exists since 2026-12-07; frnsc-pipeline's CI fetches
  it.

## Findings

<!-- One entry per non-obvious fact, dead end or decision: date, what, evidence (file:line, command). -->

- 2026-12-12: the 0.14 review forged a seal that passed every check: an appended finding, the
  manifest hash updated, sealed with a new key (`seal` only checked the files on disk, and the
  engine identity is copied from the lock). Fixed by ADR-0007's amendment: `seal`/`cosign` take a
  `Reproduction` (the engine's re-run manifest digest) and refuse a mismatch; `seal_version` 2
  is the claim; v1 seals still verify. Also: `digest_json` kept the last of two members with one
  name, so a plan with a decoy `tasks` above the real one verified; `parse_strict` refuses it.

- 2026-12-07: RUSTSEC-2026-0620 (curve25519-dalek AVX-512 backend) has no fixed release: every
  version 1.1.0-5.0.0 is affected, and ed25519-dalek 2 needs `^4`. On 4.x the backend is only
  compiled on nightly; this crate and frnsc-pipeline build on stable (1.97), and archolos's CPU
  has no AVX-512 anyway. Ignored in `deny.toml` with that reason. Revisit if the toolchain goes
  nightly or dalek 4.x ships a fix. serde_json moved to 1.0.157 (RUSTSEC-2026-0649, -0650).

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
