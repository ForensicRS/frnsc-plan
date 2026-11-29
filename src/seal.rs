//! Making a seal, and adding a reviewer's signature to one.

use crate::dsse::Envelope;
use crate::error::{SealError, SealResult};
use crate::keys::ExaminerKey;
use crate::run::{RunFiles, check_run};
use crate::statement::{Proposer, SEAL_PAYLOAD_TYPE, SEAL_VERSION, Statement};

/// Seals a locked run: checks its chain and every output first, and refuses to sign a run that
/// does not hold together, so a tampered or unlocked run is never sealed.
///
/// A run gated on an approval is sealed `after` that approval: `after` defaults to it, and any
/// other `after` is refused.
pub fn seal(
    files: &RunFiles<'_>,
    proposer: Proposer,
    after: Option<String>,
    key: &ExaminerKey,
) -> SealResult<Envelope> {
    let (digests, checks) = check_run(files)?;
    refuse_failed(&checks)?;
    let after = match (after, &digests.approval) {
        (None, approval) => approval.clone(),
        (Some(after), Some(approval)) if after != *approval => {
            return Err(SealError::Invalid(format!(
                "the run was approved by {approval}; it cannot be sealed after {after}"
            )));
        }
        (after, _) => after,
    };
    let statement = Statement {
        seal_version: SEAL_VERSION,
        plan: digests.plan,
        lock: digests.lock,
        manifest: digests.manifest,
        engine: digests.engine,
        proposer,
        after,
    };
    Ok(Envelope::sign(
        SEAL_PAYLOAD_TYPE,
        &statement.to_payload()?,
        key,
    ))
}

/// Adds `key`'s signature to `envelope`, after checking that it is a seal of exactly these
/// files and that the run still holds together: a reviewer co-signs what they checked.
pub fn cosign(envelope: &mut Envelope, files: &RunFiles<'_>, key: &ExaminerKey) -> SealResult<()> {
    if envelope.payload_type != SEAL_PAYLOAD_TYPE {
        return Err(SealError::Invalid(format!(
            "not a seal: payload type {}",
            envelope.payload_type
        )));
    }
    let statement = Statement::from_payload(&envelope.body()?)?;
    let (digests, checks) = check_run(files)?;
    refuse_failed(&checks)?;
    let mut problems = Vec::new();
    for (what, sealed, actual) in [
        ("plan", &statement.plan, &digests.plan),
        ("lock", &statement.lock, &digests.lock),
        ("manifest", &statement.manifest, &digests.manifest),
    ] {
        if sealed != actual {
            problems.push(format!(
                "the seal names {what} {sealed}, the file is {actual}"
            ));
        }
    }
    if !problems.is_empty() {
        return Err(SealError::Invalid(problems.join("; ")));
    }
    envelope.add_signature(key)
}

fn refuse_failed(checks: &[crate::run::Check]) -> SealResult<()> {
    let failed: Vec<String> = checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(SealError::Invalid(format!(
            "the run does not hold together; not sealed: {}",
            failed.join(" | ")
        )))
    }
}
