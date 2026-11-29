# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial project skeleton: crate manifest, pinned toolchain, gate (`scripts/ci.sh`), CI, `cargo deny`, determinism lints.
- `canonical`: canonical JSON, a strict subset of RFC 8785 (JCS). No whitespace; members
  sorted by UTF-16 code units; JCS string escaping; integers up to 2^53 - 1 only (floats and
  larger integers are refused, so no ECMAScript number formatting is needed). `digest` and
  `digest_json` give `sha256:<hex>` of the canonical bytes; `is_canonical` checks bytes are
  already canonical (duplicate member names never are).
- `digest`: `sha256:<hex>` of bytes, readers and files, streamed; hex helpers.
- `SealError` / `SealResult`.
