# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- The crate is frozen: it was an experiment and is not being developed further.

### Security

- serde_json 1.0.157 in `Cargo.lock` (RUSTSEC-2026-0649, RUSTSEC-2026-0650): seals, statements
  and locks read by `verify` come from other people. RUSTSEC-2026-0620 (curve25519-dalek AVX-512)
  is ignored in `deny.toml` with its reason: that backend is nightly-only on 4.x, and the
  toolchain is pinned stable.

### Added

- `statement::Engine::{build, binary}` and `statement::Build`: how the engine was compiled
  (`rustc -V`, target, profile, opt-level, debug assertions, features, the sha256 of
  `RUSTFLAGS`) and the sha256 of its executable (forensic-rs ADR-0006, amended 2026-12-12). Both
  are optional, so locks and seals made before them still parse. An engine whose binary is
  `unknown` is not sealable (`Engine::uncommitted`). The `engine` check names the build and
  binary a re-run needs.
- `seal::Reproduction`: the sha256 of the `manifest.json` a re-run of the lock wrote, handed in by
  the engine. `canonical::parse_strict`.
- `statement::OLDEST_SEAL_VERSION` and `Statement::reproduced_at_seal`.

- `statement::EngineSource` and `Engine::sources`: the crates an engine was built from a local
  checkout of, each with its git commit and whether the checkout was dirty. `Cargo.lock` names
  those crates only by version, so this is what names their code. Absent from the JSON when
  empty, so existing locks and seals read and verify as before.
- The `engine` check (in `seal`, `cosign` and `verify`): a run whose engine was built from
  uncommitted or unknown sources is not sealed, and such a seal fails `verify`.
  `RunFiles::allow_dirty_engine` accepts it, for tests and development; the statement still
  records each source as dirty.

- Initial project skeleton: crate manifest, pinned toolchain, gate (`scripts/ci.sh`), CI, `cargo deny`, determinism lints.
- `canonical`: canonical JSON, a strict subset of RFC 8785 (JCS). No whitespace; members
  sorted by UTF-16 code units; JCS string escaping; integers up to 2^53 - 1 only (floats and
  larger integers are refused, so no ECMAScript number formatting is needed). `digest` and
  `digest_json` give `sha256:<hex>` of the canonical bytes; `is_canonical` checks bytes are
  already canonical (duplicate member names never are).
- `digest`: `sha256:<hex>` of bytes, readers and files, streamed; hex helpers.
- `SealError` / `SealResult`.
- `keys`: Ed25519 examiner keys. `ExaminerKey::generate` (OS randomness), `write_files`
  (`<stem>.key` hex seed with mode 0600, created new; `<stem>.pub` hex), `read`; `PublicKey`
  with `key_id()` = `sha256:<hex>` of the key and strict verification. A key's `Debug` shows
  only its id.
- `dsse`: DSSE v1 envelopes: the PAE (matching the specification's vector), `sign`,
  `add_signature` (co-signing; signatures stay sorted by key id), `check_signatures` against
  trusted keys (valid / invalid / unknown key), canonical JSON output. The same payload and
  keys give the same envelope bytes.
- `statement`: the seal statement (`seal_version`, plan, lock and manifest digests, engine,
  proposer `human` or `ai` with the model and the prompt's sha256, optional `after` to chain
  seals). Its payload must be canonical JSON; unknown fields are refused. It carries no time.
- `run`: minimal views of a lock and a run manifest, and `check_run`: the digest chain (plan
  file → lock → manifest, reproducible, locked) and the outputs (every file listed, hashed and
  present, nothing extra).
- `seal::seal` signs a run only when `check_run` passes; `seal::cosign` adds a reviewer's
  signature only to a seal of exactly these files.
- `verify::verify`: checks a seal with no AI, network or engine, and reports each check by name:
  `envelope` (a DSSE seal with a canonical statement), `signatures` (every signature by a
  trusted key verifies, and at least one does; others are reported as not trusted here),
  `digests` (the plan, lock and manifest files are the sealed ones, and so is the engine),
  `chain` and `outputs` (`run::check_run`). `Report::push` lets the engine add its re-run
  check. `run::Check::new` is public for that.
- `approval`: approving a lock before it runs (forensic-rs ADR-0009). An `Approval`
  (`approval_version`, plan and lock digests, engine, proposer, optional `after`; no manifest,
  no time) in a DSSE envelope of its own payload type,
  `application/vnd.forensic-rs.approval+json`. `approve` refuses a lock that was not resolved
  from the plan. `check_for_lock` is the gate a locked run applies: a trusted signature, and an
  approval of exactly this lock, of its plan and engine. `check_for_seal` is the `approval`
  check of `verify`. A seal never passes as an approval, nor an approval as a seal.

### Changed

- **Breaking:** `seal::seal` and `seal::cosign` take a `&Reproduction` and refuse to sign unless
  it is the run's own manifest (forensic-rs ADR-0007, amended 2026-12-12). `SEAL_VERSION` is 2:
  every new seal was signed after a re-run. Version 1 seals are still read and verified, and
  `reproduced_at_seal()` is `false` for them.
- `canonical::canonicalize` and `digest_json` refuse an object that names a member twice, at any
  depth: a plan with a decoy `tasks` above the real one used to digest to the real plan, so it
  verified against a seal while a reader saw the decoy.

- `verify::verify` takes the approval file's bytes (`Option<&[u8]>`). It adds an `approval`
  check when the run's manifest names an approval or one is given. It fails when the manifest
  names an approval that was not given, or when the approval is not trusted, is not the one
  the manifest and the seal's `after` name, or approves another plan, lock, engine or proposer.
- `seal::seal` seals a run gated on an approval `after` that approval: `after` defaults to it,
  and any other `after` is refused.
- `run::ManifestView` and `run::RunDigests` carry the manifest's optional `approval`.
