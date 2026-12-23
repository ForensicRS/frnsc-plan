# Roadmap

1. ~~Seals (forensic-rs ADR-0007): canonical JSON, keys, DSSE statement, verify.~~ Done 2026-11-29.
2. ~~Approvals of a lock before it runs (ADR-0009).~~ Done 2026-11-29. Deferred: co-signing
   an approval (two approvers), a trust list for approvers separate from sealers.
3. RFC 3161 timestamps on seals (deferred in ADR-0007).
4. Move the plan/lock model and executor here from frnsc-pipeline `src/plan/` once stable
   (ADR-0002), behind traits so the engine stays independent of the parser catalog.

## Handoff log

<!-- Newest first: date, what was done, what is next. -->

- 2026-12-23: **frozen.** Sealing and plan/lock were an experiment; do not pick up the items
  above, or the P1 follow-ups below, unless the owner reopens it.

- 2026-12-12: trust fixes from the 0.14 review: a signature follows a re-run (`Reproduction`,
  `seal_version` 2, ADR-0007 amended), duplicate JSON members refused. frnsc-pipeline wires
  `plan seal|cosign --evidence` and the INTEGRITY VERIFIED / REPRODUCED verdicts. Next (review
  P1): separate approver and sealer trust, approvals that expire, key files behind a passphrase,
  verifying the `after` chain.

- 2026-12-07: `cargo deny` green again: serde_json 1.0.157, dalek advisory ignored with its
  reason (FINDINGS). frnsc-pipeline took the same bump; with forensic-rs's ADR-0005 amendment, a
  seal now re-runs on another host's filesystem. Next: live run 1 (frnsc-pipeline MCP mode).

- 2026-12-07: remote `ForensicRS/frnsc-plan` created and pushed; work continues on archolos.

- 2026-11-29: approvals (ADR-0009): `approval::{approve, check_for_lock, check_for_seal}`;
  `verify` takes the approval; `seal` defaults `after` to the run's approval. frnsc-pipeline
  wires `plan approve` and `plan run --approval`. Next: MCP forensic mode (in frnsc-pipeline).

- 2026-11-29: created the crate (no remote yet). Seals done: canonical JSON, keys, DSSE, seal,
  cosign, verify; frnsc-pipeline wires `plan keygen | seal | cosign | verify` and the re-run.
  Next: RFC 3161 timestamps, or moving the plan/lock engine here.
