//! The seal statement: what one examiner's signature vouches for.

use serde::{Deserialize, Serialize};

use crate::canonical::{is_canonical, to_canonical_of};
use crate::error::{SealError, SealResult};

/// Bumped whenever a field changes meaning.
pub const SEAL_VERSION: u32 = 1;

/// The DSSE payload type of a seal.
pub const SEAL_PAYLOAD_TYPE: &str = "application/vnd.forensic-rs.seal+json";

/// A locked run, by digest: the plan it ran, the lock it ran under, and the run's manifest
/// (which itself holds the sha256 of every output). It carries no time: the same inputs give
/// the same statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub seal_version: u32,
    /// The plan's digest: sha256 of its canonical JSON.
    pub plan: String,
    /// sha256 of the lock file.
    pub lock: String,
    /// sha256 of the run's `manifest.json`.
    pub manifest: String,
    /// The engine that resolved the lock and ran it.
    pub engine: Engine,
    /// Who proposed the plan.
    pub proposer: Proposer,
    /// sha256 of the seal this run follows from, when a plan was proposed from an earlier
    /// sealed run's findings: the iterative loop is a chain of seals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// The engine identity, as the lock records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Engine {
    pub tool: String,
    pub version: String,
    /// sha256 of the engine's `Cargo.lock`.
    pub cargo_lock: String,
}

/// Who proposed the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Proposer {
    /// An examiner wrote or chose it.
    Human,
    /// A model proposed it from a prompt. Only the prompt's sha256 is sealed: the prompt may
    /// hold case data, and its holder can show it matches.
    Ai { model: String, prompt: String },
}

impl Statement {
    /// The statement's canonical bytes: the DSSE payload.
    pub fn to_payload(&self) -> SealResult<Vec<u8>> {
        to_canonical_of(self)
    }

    /// Parses a payload, which must be canonical and of a version this build reads.
    pub fn from_payload(payload: &[u8]) -> SealResult<Self> {
        if !is_canonical(payload) {
            return Err(SealError::NotCanonical(
                "the seal payload is not canonical JSON".into(),
            ));
        }
        let statement: Statement = serde_json::from_slice(payload)?;
        if statement.seal_version != SEAL_VERSION {
            return Err(SealError::Invalid(format!(
                "seal_version {} is not supported (this build reads {SEAL_VERSION})",
                statement.seal_version
            )));
        }
        Ok(statement)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statement(proposer: Proposer) -> Statement {
        Statement {
            seal_version: SEAL_VERSION,
            plan: "sha256:p".into(),
            lock: "sha256:l".into(),
            manifest: "sha256:m".into(),
            engine: Engine {
                tool: "frnsc-pipeline".into(),
                version: "0.14.0".into(),
                cargo_lock: "sha256:c".into(),
            },
            proposer,
            after: None,
        }
    }

    #[test]
    fn a_statement_round_trips_through_its_canonical_payload() {
        for proposer in [
            Proposer::Human,
            Proposer::Ai {
                model: "claude-opus-5-5".into(),
                prompt: "sha256:q".into(),
            },
        ] {
            let s = statement(proposer);
            let payload = s.to_payload().unwrap();
            assert_eq!(Statement::from_payload(&payload).unwrap(), s);
        }
        let human = String::from_utf8(statement(Proposer::Human).to_payload().unwrap()).unwrap();
        assert!(human.contains(r#""proposer":{"kind":"human"}"#), "{human}");
        assert!(!human.contains("after"), "{human}");
    }

    #[test]
    fn a_payload_that_is_not_canonical_or_has_extra_fields_is_refused() {
        let payload = statement(Proposer::Human).to_payload().unwrap();
        let mut spaced = payload.clone();
        spaced.insert(1, b' ');
        assert!(Statement::from_payload(&spaced).is_err());
        let extra = br#"{"extra":1,"seal_version":1}"#;
        assert!(Statement::from_payload(extra).is_err());
    }
}
