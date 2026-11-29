//! Seals for forensic-rs plans and locked runs (forensic-rs `docs/adr/0007-sealing.md`).
//!
//! A **seal** is a DSSE envelope ([`dsse`]) around a [`statement::Statement`]: the digests of a
//! plan, the lock it was resolved into, and the manifest of the locked run (which holds the
//! sha256 of every output), plus who proposed the plan. Examiners sign with Ed25519 keys
//! ([`keys`]); reviewers co-sign. Everything signed or digested is canonical JSON
//! ([`canonical`]), so any program can recompute it.
//!
//! * [`seal::seal`] refuses to sign a run whose chain or outputs do not hold together
//!   ([`run::check_run`]); [`seal::cosign`] adds a reviewer's signature.
//! * [`verify::verify`] checks a seal, its signatures, its digest chain and every output, and
//!   reports each check by name.
//! * An **approval** ([`approval`]) is signed over a plan and its lock *before* the run: a
//!   reviewer approves the exact files the run will read. A gated run's manifest and its seal
//!   name the approval, and `verify` checks it.
//!
//! The crate depends on no forensic parser or format: checking a seal does not need the engine
//! that produced it.

pub mod approval;
pub mod canonical;
pub mod digest;
pub mod dsse;
pub mod error;
pub mod keys;
pub mod run;
pub mod seal;
pub mod statement;
pub mod verify;

pub use error::{SealError, SealResult};
