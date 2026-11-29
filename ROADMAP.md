# Roadmap

1. ~~Seals (forensic-rs ADR-0007): canonical JSON, keys, DSSE statement, verify.~~ Done 2026-11-29.
2. RFC 3161 timestamps on seals (deferred in ADR-0007).
3. Move the plan/lock model and executor here from frnsc-pipeline `src/plan/` once stable
   (ADR-0002), behind traits so the engine stays independent of the parser catalog.

## Handoff log

<!-- Newest first: date, what was done, what is next. -->

- 2026-11-29: created the crate (no remote yet). Seals done: canonical JSON, keys, DSSE, seal,
  cosign, verify; frnsc-pipeline wires `plan keygen | seal | cosign | verify` and the re-run.
  Next: RFC 3161 timestamps, or moving the plan/lock engine here.
