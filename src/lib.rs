//! Seals for forensic-rs plans and locked runs (forensic-rs `docs/adr/0007-sealing.md`).
//!
//! * [`canonical`]: the canonical JSON form (a strict subset of RFC 8785) that digests and
//!   signatures are computed over.
//! * [`digest`]: `sha256:<hex>` helpers.
//!
//! The crate depends on no forensic parser or format: checking a seal does not need the engine
//! that produced it.

pub mod canonical;
pub mod digest;
pub mod error;

pub use error::{SealError, SealResult};
