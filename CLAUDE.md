# CLAUDE.md

frnsc-plan: seals for forensic-rs plans and locked runs (forensic-rs ADR-0007), and later the
plan/lock engine itself (ADR-0002). Approvals of a lock before it runs: ADR-0009.

Shared rules (git, Rust, security, docs, no AI attribution) come from the global
secsamdev-private context (`~/Workspace/secsamdev-private/CLAUDE.md`). The forensic hub's
rules are in `../../CLAUDE.md` (ForensicWorkspace). Only project-specific facts go here.

## Read first, every session

1. `FINDINGS.md`: status, pending, findings.
2. `ROADMAP.md`: the next item and the latest handoff entry.
3. The design: the hub's `docs/design_doc.md` (`../design_doc.md` is a link to it) and `../forensic-rs/docs/adr/0006-plan-and-lock.md`,
   `0007-sealing.md`.

## Commands

```bash
scripts/ci.sh                 # the gate: fmt, clippy -D warnings, tests, docs, cargo deny
scripts/ci.sh --fast
cargo test -- name
```

frnsc-pipeline uses this crate for `plan keygen | approve | seal | cosign | verify` and the
`plan run --approval` gate. It is not on crates.io: build frnsc-pipeline with a `[patch.crates-io]` entry pointing here (pass
`--config <file>` after the cargo subcommand).

## Rules the code depends on

- **Deterministic:** the same inputs and key give byte-identical statements and envelopes.
  No host time, no hash-map order (`clippy.toml`). Ed25519 signatures are deterministic.
- **Independent of the engine:** no forensic-rs, parser or format dependency. Verifying a
  seal's signatures, digest chain and outputs must not need the 33 parsers. Only the optional
  re-run lives in frnsc-pipeline.
- **No panics on input:** seals, locks, manifests and plans are untrusted files
  (`unwrap_used`, `expect_used` and `panic` are denied outside tests).
- **The canonical form is a strict subset of RFC 8785 (JCS):** integers up to 2^53 only, no
  floats. Changing it changes every digest and signature: it needs an ADR.
- **Secrets:** a signing key is never printed, logged or put in an error message.

## Layout

| Path | What |
|---|---|
| `src/canonical.rs` | Canonical JSON (JCS subset) and digests over it |
| `src/digest.rs` | `sha256:<hex>` helpers |
| `src/keys.rs` | Ed25519 examiner keys: generate, files, key ids |
| `src/dsse.rs` | DSSE v1 envelopes: PAE, sign, co-sign, verify |
| `src/statement.rs` | The seal statement: plan, lock, manifest digests, engine, proposer |
| `src/run.rs` | Minimal views of a lock and a run manifest, and the run checks |
| `src/approval.rs` | Approvals of a lock before it runs (ADR-0009): approve, the run gate, the verify check |
| `src/verify.rs` | `seal` and `verify`: every check, as a report |
