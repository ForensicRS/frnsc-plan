//! Verifying a seal: no AI, no network, no engine.
//!
//! [`verify`] reports every check by name, so a reader sees what held and what did not:
//!
//! 1. `envelope`: a DSSE seal with a canonical statement this build reads;
//! 2. `signatures`: every signature by a trusted key verifies, and at least one does;
//! 3. `digests`: the plan, lock and manifest files are the ones the statement names;
//! 4. `chain`: the plan, lock and manifest agree with each other ([`crate::run::check_run`]);
//! 5. `engine`: the engine's code is named exactly: every crate built from a local checkout
//!    came from a clean commit (refused unless [`RunFiles::allow_dirty_engine`]);
//! 6. `outputs`: every output file is the one the manifest names, and nothing else is there;
//! 7. `approval`, when the run names one or the caller gives one: the run was gated on an
//!    approval a trusted key signed, for the sealed plan, lock, engine and proposer
//!    ([`crate::approval::check_for_seal`]).
//!
//! Re-running the lock over the evidence and comparing manifests is the engine's job (it
//! needs the parsers); a caller adds that check to the report with [`Report::push`].

use crate::approval::check_for_seal;
use crate::dsse::{Envelope, SignatureStatus};
use crate::keys::PublicKey;
use crate::run::{Check, RunFiles, check_run};
use crate::statement::{SEAL_PAYLOAD_TYPE, Statement};

/// What verifying a seal found.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub checks: Vec<Check>,
    /// The sealed statement, when the envelope could be read.
    pub statement: Option<Statement>,
}

impl Report {
    /// Whether there are checks and every one passed.
    pub fn passed(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| c.ok)
    }

    /// Adds a check (e.g. the engine's re-run comparison).
    pub fn push(&mut self, check: Check) {
        self.checks.push(check);
    }
}

/// Verifies `seal` (the envelope file's bytes) against a run's files and the `trusted` keys, and
/// the `approval` file's bytes when the run was gated on one. Never fails as a function: every
/// problem is a failed check in the report.
pub fn verify(
    seal: &[u8],
    files: &RunFiles<'_>,
    approval: Option<&[u8]>,
    trusted: &[PublicKey],
) -> Report {
    let mut report = Report::default();

    let envelope = Envelope::from_json(seal);
    let statement = envelope
        .as_ref()
        .map_err(|e| e.to_string())
        .and_then(|env| {
            if env.payload_type != SEAL_PAYLOAD_TYPE {
                return Err(format!("payload type is {}, not a seal", env.payload_type));
            }
            let body = env.body().map_err(|e| e.to_string())?;
            Statement::from_payload(&body).map_err(|e| e.to_string())
        });
    report.push(match &statement {
        Ok(s) => Check::new(
            "envelope",
            vec![],
            format!("DSSE seal, statement v{}", s.seal_version),
        ),
        Err(e) => Check::new("envelope", vec![e.clone()], ""),
    });

    report.push(match &envelope {
        Err(e) => Check::new("signatures", vec![format!("no envelope: {e}")], ""),
        Ok(_) if trusted.is_empty() => {
            Check::new("signatures", vec!["no trusted key given".into()], "")
        }
        Ok(env) => signatures_check(env, trusted),
    });

    match check_run(files) {
        Ok((digests, checks)) => {
            let mut problems = Vec::new();
            match &statement {
                Ok(s) => {
                    for (what, sealed, actual) in [
                        ("plan", &s.plan, &digests.plan),
                        ("lock", &s.lock, &digests.lock),
                        ("manifest", &s.manifest, &digests.manifest),
                    ] {
                        if sealed != actual {
                            problems.push(format!(
                                "the seal names {what} {sealed}, the file is {actual}"
                            ));
                        }
                    }
                    if s.engine != digests.engine {
                        problems.push("the seal and the lock name different engines".into());
                    }
                }
                Err(_) => problems.push("no statement to compare with".into()),
            }
            report.push(Check::new(
                "digests",
                problems,
                "the plan, lock and manifest are the sealed ones",
            ));
            for check in checks {
                report.push(check);
            }
            if let Some(check) = check_for_seal(
                approval,
                statement.as_ref().ok(),
                digests.approval.as_deref(),
                trusted,
            ) {
                report.push(check);
            }
        }
        Err(e) => {
            report.push(Check::new("digests", vec![e.to_string()], ""));
            if approval.is_some() {
                report.push(Check::new(
                    "approval",
                    vec!["the run's manifest could not be read".into()],
                    "",
                ));
            }
        }
    }
    report.statement = statement.ok();
    report
}

fn signatures_check(envelope: &Envelope, trusted: &[PublicKey]) -> Check {
    let checks = match envelope.check_signatures(trusted) {
        Ok(checks) => checks,
        Err(e) => return Check::new("signatures", vec![e.to_string()], ""),
    };
    let short = |id: &str| id.chars().take(19).collect::<String>();
    let mut problems = Vec::new();
    let (mut valid, mut unknown) = (Vec::new(), Vec::new());
    for c in &checks {
        match c.status {
            SignatureStatus::Valid => valid.push(short(&c.keyid)),
            SignatureStatus::UnknownKey => unknown.push(short(&c.keyid)),
            SignatureStatus::Invalid => problems.push(format!(
                "the signature by trusted key {} does not verify: the seal was altered",
                c.keyid
            )),
        }
    }
    if valid.is_empty() && problems.is_empty() {
        problems.push(format!(
            "no signature by a trusted key ({} signature(s) by other keys)",
            unknown.len()
        ));
    }
    let mut fine = format!(
        "{} valid by trusted key(s): {}",
        valid.len(),
        valid.join(", ")
    );
    if !unknown.is_empty() {
        fine.push_str(&format!("; {} by keys not trusted here", unknown.len()));
    }
    Check::new("signatures", problems, fine)
}
