//! Approving a lock before it runs (forensic-rs `docs/adr/0009-approval.md`).
//!
//! An **approval** is a DSSE envelope of its own payload type around an [`Approval`]: the
//! digests of a plan and of the lock it was resolved into, the engine, and who proposed the
//! plan. A reviewer signs it after reading the lock, so what they approve is the exact list of
//! files the run will read, not only the plan's intent.
//!
//! ```text
//! approval ─► lock ─► plan            (signed before anything is parsed)
//!     ▲
//!     └── manifest.approval, seal.after   (the run and its seal name the approval)
//! ```
//!
//! * [`approve`] signs an approval for a plan and its lock.
//! * [`check_for_lock`] is the gate a locked run applies before reading anything.
//! * [`check_for_seal`] is the `approval` check of [`crate::verify::verify`].
//!
//! An approval is never a seal and a seal is never an approval: the payload type is signed
//! (DSSE PAE) and checked on both sides.

use serde::{Deserialize, Serialize};

use crate::canonical::{digest_json, is_canonical, to_canonical_of};
use crate::digest::sha256;
use crate::dsse::{Envelope, SignatureStatus};
use crate::error::{SealError, SealResult};
use crate::keys::{ExaminerKey, PublicKey};
use crate::run::{Check, LockView};
use crate::statement::{Engine, Proposer, Statement};

/// Bumped whenever a field changes meaning.
pub const APPROVAL_VERSION: u32 = 1;

/// The DSSE payload type of an approval.
pub const APPROVAL_PAYLOAD_TYPE: &str = "application/vnd.forensic-rs.approval+json";

/// A lock, approved to run. It carries no time and no results: the same plan, lock, proposer
/// and key give the same approval bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub approval_version: u32,
    /// The plan's digest: sha256 of its canonical JSON.
    pub plan: String,
    /// sha256 of the lock file.
    pub lock: String,
    /// The engine that resolved the lock and will run it.
    pub engine: Engine,
    /// Who proposed the plan, fixed before any evidence is parsed.
    pub proposer: Proposer,
    /// sha256 of the seal whose findings this plan was proposed from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

impl Approval {
    /// The approval's canonical bytes: the DSSE payload.
    pub fn to_payload(&self) -> SealResult<Vec<u8>> {
        to_canonical_of(self)
    }

    /// Parses a payload, which must be canonical and of a version this build reads.
    pub fn from_payload(payload: &[u8]) -> SealResult<Self> {
        if !is_canonical(payload) {
            return Err(SealError::NotCanonical(
                "the approval payload is not canonical JSON".into(),
            ));
        }
        let approval: Approval = serde_json::from_slice(payload)?;
        if approval.approval_version != APPROVAL_VERSION {
            return Err(SealError::Invalid(format!(
                "approval_version {} is not supported (this build reads {APPROVAL_VERSION})",
                approval.approval_version
            )));
        }
        Ok(approval)
    }
}

/// The plan and the lock an approval is for.
pub struct LockFiles<'a> {
    /// The plan file's bytes.
    pub plan: &'a [u8],
    /// The lock file's bytes.
    pub lock: &'a [u8],
}

/// Signs an approval of `files.lock`. Refuses a lock that was not resolved from this plan.
pub fn approve(
    files: &LockFiles<'_>,
    proposer: Proposer,
    after: Option<String>,
    key: &ExaminerKey,
) -> SealResult<Envelope> {
    let lock = read_lock(files.lock)?;
    let plan = digest_json(files.plan)?;
    if lock.plan != plan {
        return Err(SealError::Invalid(format!(
            "the lock resolves plan {}, the plan file is {plan}; not approved",
            lock.plan
        )));
    }
    let approval = Approval {
        approval_version: APPROVAL_VERSION,
        plan,
        lock: sha256(files.lock),
        engine: lock.engine,
        proposer,
        after,
    };
    Ok(Envelope::sign(
        APPROVAL_PAYLOAD_TYPE,
        &approval.to_payload()?,
        key,
    ))
}

/// An approval that passed [`check_for_lock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approved {
    /// sha256 of the approval file: what the run's manifest and seal name.
    pub digest: String,
    pub approval: Approval,
}

/// The gate a locked run applies before reading anything: `approval` (the file's bytes) is an
/// approval, a `trusted` key's signature on it verifies, and it approves exactly this lock (by
/// sha256), of the plan and engine the lock names. The caller still checks the lock against its
/// own build and the evidence.
pub fn check_for_lock(approval: &[u8], lock: &[u8], trusted: &[PublicKey]) -> SealResult<Approved> {
    let (envelope, statement) = read(approval).map_err(SealError::Invalid)?;
    let view = read_lock(lock)?;
    let mut problems = trusted_signature(&envelope, trusted);
    let lock_digest = sha256(lock);
    if statement.lock != lock_digest {
        problems.push(format!(
            "it approves lock {}, the lock file is {lock_digest}",
            statement.lock
        ));
    }
    if statement.plan != view.plan {
        problems.push(format!(
            "it approves plan {}, the lock is for {}",
            statement.plan, view.plan
        ));
    }
    if statement.engine != view.engine {
        problems.push("it and the lock name different engines".into());
    }
    if !problems.is_empty() {
        return Err(SealError::Invalid(format!(
            "the lock is not approved: {}",
            problems.join("; ")
        )));
    }
    Ok(Approved {
        digest: sha256(approval),
        approval: statement,
    })
}

/// The `approval` check of a sealed run, or `None` when neither the run nor the caller names
/// an approval.
///
/// A run whose manifest names an approval fails this check when the approval is not given: the
/// run claims a gate the verifier did not check. When given, the approval must be one a
/// `trusted` key signed, its sha256 must be the one the manifest and the seal's `after` name, and
/// it must approve the sealed plan and lock, by the sealed engine, proposed by the sealed
/// proposer.
pub fn check_for_seal(
    approval: Option<&[u8]>,
    statement: Option<&Statement>,
    manifest_approval: Option<&str>,
    trusted: &[PublicKey],
) -> Option<Check> {
    let bytes = match (approval, manifest_approval) {
        (None, None) => return None,
        (None, Some(named)) => {
            return Some(Check::new(
                "approval",
                vec![format!(
                    "the run was approved by {named}; pass that approval to check it"
                )],
                "",
            ));
        }
        (Some(bytes), _) => bytes,
    };
    let digest = sha256(bytes);
    let mut problems = Vec::new();
    match manifest_approval {
        Some(named) if named == digest => {}
        Some(named) => problems.push(format!(
            "the run was approved by {named}, the approval file is {digest}"
        )),
        None => problems.push("the run's manifest names no approval".into()),
    }
    match read(bytes) {
        Err(e) => problems.push(e),
        Ok((envelope, approved)) => {
            problems.extend(trusted_signature(&envelope, trusted));
            match statement {
                None => problems.push("no seal statement to compare with".into()),
                Some(s) => {
                    if s.after.as_deref() != Some(digest.as_str()) {
                        problems.push(format!(
                            "the seal follows {}, not this approval",
                            s.after.as_deref().unwrap_or("nothing")
                        ));
                    }
                    for (what, approved, sealed) in [
                        ("plan", &approved.plan, &s.plan),
                        ("lock", &approved.lock, &s.lock),
                    ] {
                        if approved != sealed {
                            problems.push(format!(
                                "it approves {what} {approved}, the seal names {sealed}"
                            ));
                        }
                    }
                    if approved.engine != s.engine {
                        problems.push("it and the seal name different engines".into());
                    }
                    if approved.proposer != s.proposer {
                        problems.push("it and the seal name different proposers".into());
                    }
                }
            }
        }
    }
    Some(Check::new(
        "approval",
        problems,
        format!("the run was approved by a trusted key ({digest})"),
    ))
}

/// Reads an approval file: a DSSE envelope of the approval type with a canonical approval.
fn read(bytes: &[u8]) -> Result<(Envelope, Approval), String> {
    let envelope = Envelope::from_json(bytes).map_err(|e| format!("no approval envelope: {e}"))?;
    if envelope.payload_type != APPROVAL_PAYLOAD_TYPE {
        return Err(format!(
            "payload type is {}, not an approval",
            envelope.payload_type
        ));
    }
    let body = envelope.body().map_err(|e| e.to_string())?;
    let approval = Approval::from_payload(&body).map_err(|e| e.to_string())?;
    Ok((envelope, approval))
}

fn read_lock(lock: &[u8]) -> SealResult<LockView> {
    serde_json::from_slice(lock).map_err(|e| SealError::Json(format!("lock: {e}")))
}

/// Problems with the signatures: any trusted signature that does not verify, or none that does.
fn trusted_signature(envelope: &Envelope, trusted: &[PublicKey]) -> Vec<String> {
    if trusted.is_empty() {
        return vec!["no trusted key given".into()];
    }
    let checks = match envelope.check_signatures(trusted) {
        Ok(checks) => checks,
        Err(e) => return vec![e.to_string()],
    };
    let mut problems: Vec<String> = checks
        .iter()
        .filter(|c| c.status == SignatureStatus::Invalid)
        .map(|c| {
            format!(
                "the signature by trusted key {} does not verify: the approval was altered",
                c.keyid
            )
        })
        .collect();
    if problems.is_empty() && !checks.iter().any(|c| c.status == SignatureStatus::Valid) {
        problems.push(format!(
            "no signature by a trusted key ({} signature(s) by other keys)",
            checks.len()
        ));
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approval(proposer: Proposer) -> Approval {
        Approval {
            approval_version: APPROVAL_VERSION,
            plan: "sha256:p".into(),
            lock: "sha256:l".into(),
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
    fn an_approval_round_trips_through_its_canonical_payload() {
        for proposer in [
            Proposer::Human,
            Proposer::Ai {
                model: "claude-opus-5-5".into(),
                prompt: "sha256:q".into(),
            },
        ] {
            let a = approval(proposer);
            let payload = a.to_payload().unwrap();
            assert_eq!(Approval::from_payload(&payload).unwrap(), a);
        }
        let text = String::from_utf8(approval(Proposer::Human).to_payload().unwrap()).unwrap();
        assert!(text.starts_with(r#"{"approval_version":1,"#), "{text}");
        assert!(
            !text.contains("manifest") && !text.contains("after"),
            "{text}"
        );
    }

    #[test]
    fn a_payload_that_is_not_canonical_has_extra_fields_or_another_version_is_refused() {
        let payload = approval(Proposer::Human).to_payload().unwrap();
        let mut spaced = payload.clone();
        spaced.insert(1, b' ');
        assert!(Approval::from_payload(&spaced).is_err());
        let text = String::from_utf8(payload).unwrap();
        let extra = text.replacen('{', r#"{"a":1,"#, 1);
        assert!(Approval::from_payload(extra.as_bytes()).is_err());
        let v2 = text.replace(r#""approval_version":1"#, r#""approval_version":2"#);
        assert!(Approval::from_payload(v2.as_bytes()).is_err());
    }
}
