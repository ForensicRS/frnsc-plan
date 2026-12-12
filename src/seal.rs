//! Making a seal, and adding a reviewer's signature to one.

use crate::digest::sha256;
use crate::dsse::Envelope;
use crate::error::{SealError, SealResult};
use crate::keys::ExaminerKey;
use crate::run::{RunFiles, check_run};
use crate::statement::{Proposer, SEAL_PAYLOAD_TYPE, SEAL_VERSION, Statement};

/// What re-running a run's lock over the evidence produced: the sha256 of the new
/// `manifest.json`. This crate cannot run the engine (it needs the parsers); the engine re-runs
/// the lock and hands the result here, and [`seal`] and [`cosign`] refuse to sign unless it is
/// the run's own manifest. That is what makes a signature mean "these outputs are what the
/// engine makes of this evidence", not only "these files were not changed after I signed".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reproduction {
    /// `sha256:<hex>` of the re-run's `manifest.json`.
    pub manifest: String,
}

impl Reproduction {
    /// The re-run's result, from the bytes of the `manifest.json` it wrote.
    pub fn of_manifest(manifest: &[u8]) -> Self {
        Self {
            manifest: sha256(manifest),
        }
    }

    fn refuse_unless(&self, manifest: &str) -> SealResult<()> {
        if self.manifest == manifest {
            return Ok(());
        }
        Err(SealError::Invalid(format!(
            "re-running the lock over the evidence gives manifest {}, the run's is {manifest}; \
             not signed",
            self.manifest
        )))
    }
}

/// Seals a locked run: checks its chain and every output first, then that re-running its lock
/// gave its manifest (`reproduction`), and refuses to sign a run that fails either, so a tampered
/// or unlocked run is never sealed.
///
/// A run gated on an approval is sealed `after` that approval: `after` defaults to it, and any
/// other `after` is refused.
pub fn seal(
    files: &RunFiles<'_>,
    proposer: Proposer,
    after: Option<String>,
    reproduction: &Reproduction,
    key: &ExaminerKey,
) -> SealResult<Envelope> {
    let (digests, checks) = check_run(files)?;
    refuse_failed(&checks)?;
    reproduction.refuse_unless(&digests.manifest)?;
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
/// files, that the run still holds together, and that re-running its lock gave its manifest
/// (`reproduction`): a reviewer co-signs what they checked and reproduced.
pub fn cosign(
    envelope: &mut Envelope,
    files: &RunFiles<'_>,
    reproduction: &Reproduction,
    key: &ExaminerKey,
) -> SealResult<()> {
    if envelope.payload_type != SEAL_PAYLOAD_TYPE {
        return Err(SealError::Invalid(format!(
            "not a seal: payload type {}",
            envelope.payload_type
        )));
    }
    let statement = Statement::from_payload(&envelope.body()?)?;
    let (digests, checks) = check_run(files)?;
    refuse_failed(&checks)?;
    reproduction.refuse_unless(&digests.manifest)?;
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
