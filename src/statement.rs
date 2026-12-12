//! The seal statement: what one examiner's signature vouches for.

use serde::{Deserialize, Serialize};

use crate::canonical::{is_canonical, to_canonical_of};
use crate::error::{SealError, SealResult};

/// Bumped whenever a field changes meaning.
///
/// - 2: the statement was signed after re-running the lock over the evidence gave the sealed
///   manifest byte for byte ([`crate::seal::Reproduction`]; forensic-rs ADR-0007, amended
///   2026-12-12). Every new seal is version 2.
/// - 1: signed without that re-run. Still read and verified, and reported as such
///   ([`Statement::reproduced_at_seal`]).
pub const SEAL_VERSION: u32 = 2;

/// The oldest `seal_version` this build reads.
pub const OLDEST_SEAL_VERSION: u32 = 1;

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
    /// The crates built from a local checkout instead of a pinned registry or git source,
    /// the engine's own crate included. `Cargo.lock` pins every other crate; it names these
    /// only by version, so a change to their code would not change `cargo_lock`. Empty (and
    /// absent from the JSON) when every crate is pinned.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<EngineSource>,
    /// How the engine was compiled. Absent from locks and seals made before 2026-12-12.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<Build>,
    /// `sha256:<hex>` of the engine's executable, or [`UNKNOWN_BINARY`] when it could not be
    /// read. It is what catches a difference the sources and `Cargo.lock` cannot show: a patch
    /// given on the command line, dependencies resolved without `--locked`, an edited registry
    /// source, an ignored file compiled in (forensic-rs ADR-0006, amended 2026-12-12). Absent
    /// from locks and seals made before then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
}

/// [`Engine::binary`] when the engine could not read its own executable.
pub const UNKNOWN_BINARY: &str = "unknown";

/// How an engine was compiled: the parts of a build that change the code without changing a
/// source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    /// `rustc -V` of the compiler, e.g. `rustc 1.97.0 (… 2026-…)`.
    pub rustc: String,
    /// The target triple.
    pub target: String,
    /// Cargo's profile (`release`, `debug`).
    pub profile: String,
    pub opt_level: String,
    pub debug_assertions: bool,
    /// The engine crate's enabled features, sorted.
    pub features: Vec<String>,
    /// `sha256:<hex>` of the extra compiler flags (`RUSTFLAGS`), or empty when there were none.
    pub rustflags: String,
}

/// A crate the engine was built from a local checkout of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineSource {
    /// The crate's package name.
    pub name: String,
    /// The checkout's git commit (40 hex digits), or [`UNKNOWN_COMMIT`] when it could not be
    /// read.
    pub commit: String,
    /// The checkout had changes git does not have committed (edits or untracked files).
    pub dirty: bool,
}

/// [`EngineSource::commit`] when the build could not tell which commit a crate came from.
pub const UNKNOWN_COMMIT: &str = "unknown";

impl EngineSource {
    /// Built from a known, clean commit: the code is exactly what that commit holds.
    pub fn is_committed(&self) -> bool {
        !self.dirty && self.commit.len() == 40 && self.commit.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

impl Engine {
    /// Why this engine's code cannot be named exactly: one line per crate built from
    /// uncommitted or unknown sources. Empty when every crate is pinned or committed.
    pub fn uncommitted(&self) -> Vec<String> {
        let binary = (self.binary.as_deref() == Some(UNKNOWN_BINARY))
            .then(|| "the engine could not hash its own executable".to_string());
        self.sources
            .iter()
            .filter(|s| !s.is_committed())
            .map(|s| {
                if s.commit == UNKNOWN_COMMIT || !s.dirty {
                    format!("{} was built from an unknown commit ({})", s.name, s.commit)
                } else {
                    format!(
                        "{} was built from uncommitted changes on {}",
                        s.name, s.commit
                    )
                }
            })
            .chain(binary)
            .collect()
    }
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
        if !(OLDEST_SEAL_VERSION..=SEAL_VERSION).contains(&statement.seal_version) {
            return Err(SealError::Invalid(format!(
                "seal_version {} is not supported (this build reads {OLDEST_SEAL_VERSION} to \
                 {SEAL_VERSION})",
                statement.seal_version
            )));
        }
        Ok(statement)
    }

    /// Whether the sealer re-ran the lock over the evidence and got the sealed manifest before
    /// signing (`seal_version` 2 and later). It is the sealer's statement, signed: a verifier
    /// who does not take their word re-runs the lock too.
    pub fn reproduced_at_seal(&self) -> bool {
        self.seal_version >= 2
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
                sources: Vec::new(),
                build: None,
                binary: None,
            },
            proposer,
            after: None,
        }
    }

    #[test]
    fn the_build_and_binary_round_trip_and_an_unknown_binary_is_not_sealable() {
        let mut s = statement(Proposer::Human);
        s.engine.build = Some(Build {
            rustc: "rustc 1.97.0 (0123456789 2026-10-01)".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            profile: "release".into(),
            opt_level: "3".into(),
            debug_assertions: false,
            features: vec![],
            rustflags: String::new(),
        });
        s.engine.binary = Some("sha256:b".into());
        assert_eq!(
            Statement::from_payload(&s.to_payload().unwrap()).unwrap(),
            s
        );
        assert!(s.engine.uncommitted().is_empty());
        s.engine.binary = Some(UNKNOWN_BINARY.into());
        assert_eq!(
            s.engine.uncommitted(),
            vec!["the engine could not hash its own executable".to_string()]
        );
    }

    #[test]
    fn a_version_1_statement_is_read_and_says_it_was_not_reproduced_at_seal() {
        let mut old = statement(Proposer::Human);
        old.seal_version = 1;
        let read = Statement::from_payload(&old.to_payload().unwrap()).unwrap();
        assert!(!read.reproduced_at_seal());
        assert!(statement(Proposer::Human).reproduced_at_seal());
        let mut future = statement(Proposer::Human);
        future.seal_version = SEAL_VERSION + 1;
        assert!(Statement::from_payload(&future.to_payload().unwrap()).is_err());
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
