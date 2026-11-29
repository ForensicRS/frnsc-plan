//! The crate's error type. Messages name what is wrong and where, never a secret.

use std::fmt;

/// What went wrong reading, writing, sealing or verifying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    /// Not JSON, or not the JSON shape expected.
    Json(String),
    /// JSON outside the canonical subset (a float, an integer beyond 2^53), or bytes that are
    /// not in canonical form where they must be.
    NotCanonical(String),
    /// A key file that cannot be read or used.
    Key(String),
    /// A file that cannot be read or written.
    Io(String),
    /// Inputs that do not fit together (a seal over the wrong lock, a run that is not
    /// reproducible).
    Invalid(String),
}

/// Shorthand for results of this crate.
pub type SealResult<T> = Result<T, SealError>;

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::Json(m) => write!(f, "invalid JSON: {m}"),
            SealError::NotCanonical(m) => write!(f, "not canonical: {m}"),
            SealError::Key(m) => write!(f, "key: {m}"),
            SealError::Io(m) => write!(f, "io: {m}"),
            SealError::Invalid(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SealError {}

impl From<std::io::Error> for SealError {
    fn from(e: std::io::Error) -> Self {
        SealError::Io(e.to_string())
    }
}

impl From<serde_json::Error> for SealError {
    fn from(e: serde_json::Error) -> Self {
        SealError::Json(e.to_string())
    }
}
