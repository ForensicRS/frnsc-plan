#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Sealing a locked run: only a run whose chain and outputs hold together is signed.

mod common;

use common::{Run, files};
use frnsc_plan::dsse::SignatureStatus;
use frnsc_plan::keys::ExaminerKey;
use frnsc_plan::seal::{cosign, seal};
use frnsc_plan::statement::{Proposer, SEAL_PAYLOAD_TYPE, Statement};

#[test]
fn a_locked_run_is_sealed_with_its_digests_and_proposer() {
    let run = Run::new("seal-ok");
    let (plan, lock, dir) = run.files();
    let key = ExaminerKey::from_seed([1; 32]);
    let proposer = Proposer::Ai {
        model: "claude-opus-5-5".into(),
        prompt: frnsc_plan::digest::sha256(b"find the ransomware"),
    };
    let envelope = seal(&files(&plan, &lock, &dir), proposer.clone(), None, &key).unwrap();
    assert_eq!(envelope.payload_type, SEAL_PAYLOAD_TYPE);
    let statement = Statement::from_payload(&envelope.body().unwrap()).unwrap();
    assert_eq!(
        statement.plan,
        frnsc_plan::canonical::digest_json(&plan).unwrap()
    );
    assert_eq!(statement.lock, frnsc_plan::digest::sha256(&lock));
    assert_eq!(statement.proposer, proposer);
    assert_eq!(statement.engine.tool, "frnsc-pipeline");
    let checks = envelope.check_signatures(&[key.public()]).unwrap();
    assert_eq!(checks[0].status, SignatureStatus::Valid);

    // Deterministic: no time, deterministic signatures.
    let again = seal(&files(&plan, &lock, &dir), proposer, None, &key).unwrap();
    assert_eq!(envelope.to_json().unwrap(), again.to_json().unwrap());
}

#[test]
fn a_changed_output_or_an_extra_file_is_not_sealed() {
    let key = ExaminerKey::from_seed([1; 32]);
    let run = Run::new("seal-changed");
    let (plan, lock, dir) = run.files();
    std::fs::write(
        dir.join("00-src").join("timeline.jsonl"),
        b"{\"record\":{\"x\":1}}\n",
    )
    .unwrap();
    let err = seal(&files(&plan, &lock, &dir), Proposer::Human, None, &key).unwrap_err();
    assert!(
        err.to_string().contains("00-src/timeline.jsonl changed"),
        "{err}"
    );

    let run = Run::new("seal-extra");
    let (plan, lock, dir) = run.files();
    std::fs::write(dir.join("planted.txt"), b"x").unwrap();
    let err = seal(&files(&plan, &lock, &dir), Proposer::Human, None, &key).unwrap_err();
    assert!(
        err.to_string()
            .contains("planted.txt is not in the manifest"),
        "{err}"
    );
}

#[test]
fn a_run_that_is_not_the_locks_or_not_reproducible_is_not_sealed() {
    let key = ExaminerKey::from_seed([1; 32]);
    let run = Run::new("seal-chain");
    let (plan, lock, dir) = run.files();
    let mut other_lock = lock.clone();
    other_lock.push(b'\n');
    let err = seal(
        &files(&plan, &other_lock, &dir),
        Proposer::Human,
        None,
        &key,
    )
    .unwrap_err();
    assert!(err.to_string().contains("the run ran lock"), "{err}");

    let other_plan = plan.replace_first(b"WindowsXMLEventLogSecurity", b"WindowsXMLEventLogSystem");
    let err = seal(
        &files(&other_plan, &lock, &dir),
        Proposer::Human,
        None,
        &key,
    )
    .unwrap_err();
    assert!(err.to_string().contains("the lock resolves plan"), "{err}");

    let manifest = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
    std::fs::write(
        dir.join("manifest.json"),
        manifest.replace("\"reproducible\": true", "\"reproducible\": false"),
    )
    .unwrap();
    let err = seal(&files(&plan, &lock, &dir), Proposer::Human, None, &key).unwrap_err();
    assert!(err.to_string().contains("not reproducible"), "{err}");
}

#[test]
fn a_reviewer_cosigns_only_the_seal_of_these_files() {
    let (examiner, reviewer) = (
        ExaminerKey::from_seed([1; 32]),
        ExaminerKey::from_seed([2; 32]),
    );
    let run = Run::new("seal-cosign");
    let (plan, lock, dir) = run.files();
    let mut envelope = seal(&files(&plan, &lock, &dir), Proposer::Human, None, &examiner).unwrap();
    cosign(&mut envelope, &files(&plan, &lock, &dir), &reviewer).unwrap();
    let checks = envelope
        .check_signatures(&[examiner.public(), reviewer.public()])
        .unwrap();
    assert_eq!(checks.len(), 2);
    assert!(checks.iter().all(|c| c.status == SignatureStatus::Valid));

    // Another run's seal is not co-signed for this one.
    let other = Run::new("seal-cosign-other");
    let (plan2, lock2, dir2) = other.files();
    std::fs::write(dir2.join("00-src").join("extra.jsonl"), b"").unwrap();
    let manifest = std::fs::read_to_string(dir2.join("manifest.json")).unwrap();
    let with_extra = manifest.replace(
        "\"outputs\": {",
        &format!(
            "\"outputs\": {{\n    \"00-src/extra.jsonl\": \"{}\",",
            frnsc_plan::digest::sha256(b"")
        ),
    );
    std::fs::write(dir2.join("manifest.json"), with_extra).unwrap();
    let err = cosign(&mut envelope, &files(&plan2, &lock2, &dir2), &reviewer).unwrap_err();
    assert!(err.to_string().contains("the seal names manifest"), "{err}");
}

trait ReplaceFirst {
    fn replace_first(&self, from: &[u8], to: &[u8]) -> Vec<u8>;
}

impl ReplaceFirst for Vec<u8> {
    fn replace_first(&self, from: &[u8], to: &[u8]) -> Vec<u8> {
        let at = self
            .windows(from.len())
            .position(|w| w == from)
            .expect("pattern present");
        let mut out = self[..at].to_vec();
        out.extend_from_slice(to);
        out.extend_from_slice(&self[at + from.len()..]);
        out
    }
}
