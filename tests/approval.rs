#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Approving a lock before it runs: the gate a locked run applies, and the `approval` check of a
//! sealed run.

mod common;

use common::{Run, files, reproduced};
use frnsc_plan::approval::{APPROVAL_PAYLOAD_TYPE, Approval, LockFiles, approve, check_for_lock};
use frnsc_plan::digest::sha256;
use frnsc_plan::dsse::Envelope;
use frnsc_plan::keys::ExaminerKey;
use frnsc_plan::seal::{cosign, seal};
use frnsc_plan::statement::{Proposer, Statement};
use frnsc_plan::verify::{Report, verify};

fn failed(report: &Report) -> Vec<&'static str> {
    report
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.name)
        .collect()
}

fn ai() -> Proposer {
    Proposer::Ai {
        model: "claude-opus-5-5".into(),
        prompt: sha256(b"find the ransomware"),
    }
}

fn approved(run: &Run, proposer: Proposer, key: &ExaminerKey) -> Vec<u8> {
    approve(
        &LockFiles {
            plan: &run.plan,
            lock: &run.lock,
        },
        proposer,
        None,
        key,
    )
    .unwrap()
    .to_json()
    .unwrap()
}

#[test]
fn an_approval_names_the_plan_lock_engine_and_proposer_and_is_deterministic() {
    let run = Run::new("approval-ok");
    let key = ExaminerKey::from_seed([4; 32]);
    let bytes = approved(&run, ai(), &key);
    let envelope = Envelope::from_json(&bytes).unwrap();
    assert_eq!(envelope.payload_type, APPROVAL_PAYLOAD_TYPE);
    let approval = Approval::from_payload(&envelope.body().unwrap()).unwrap();
    assert_eq!(
        approval.plan,
        frnsc_plan::canonical::digest_json(&run.plan).unwrap()
    );
    assert_eq!(approval.lock, sha256(&run.lock));
    assert_eq!(approval.engine.tool, "frnsc-pipeline");
    assert_eq!(approval.proposer, ai());
    assert_eq!(bytes, approved(&run, ai(), &key));
}

#[test]
fn a_lock_of_another_plan_is_not_approved() {
    let run = Run::new("approval-other-plan");
    let other_plan = common::PLAN.replace("Security", "System");
    let err = approve(
        &LockFiles {
            plan: other_plan.as_bytes(),
            lock: &run.lock,
        },
        Proposer::Human,
        None,
        &ExaminerKey::from_seed([4; 32]),
    )
    .unwrap_err();
    assert!(err.to_string().contains("not approved"), "{err}");
}

#[test]
fn the_gate_passes_only_a_trusted_approval_of_this_lock() {
    let run = Run::new("approval-gate");
    let (approver, stranger) = (
        ExaminerKey::from_seed([4; 32]),
        ExaminerKey::from_seed([5; 32]),
    );
    let bytes = approved(&run, Proposer::Human, &approver);

    let ok = check_for_lock(&bytes, &run.lock, &[approver.public()]).unwrap();
    assert_eq!(ok.digest, sha256(&bytes));

    let err = |approval: &[u8], lock: &[u8], trusted: &[frnsc_plan::keys::PublicKey]| {
        check_for_lock(approval, lock, trusted)
            .unwrap_err()
            .to_string()
    };
    assert!(err(&bytes, &run.lock, &[stranger.public()]).contains("no signature by a trusted key"));
    assert!(err(&bytes, &run.lock, &[]).contains("no trusted key given"));

    let mut other_lock = run.lock.clone();
    other_lock.extend_from_slice(b" ");
    assert!(err(&bytes, &other_lock, &[approver.public()]).contains("it approves lock"));

    // The approval edited inside its envelope.
    let mut envelope = Envelope::from_json(&bytes).unwrap();
    let body = String::from_utf8(envelope.body().unwrap()).unwrap();
    use base64::Engine as _;
    envelope.payload = base64::engine::general_purpose::STANDARD
        .encode(body.replace("0.14.0", "0.14.1").into_bytes());
    let altered = envelope.to_json().unwrap();
    assert!(err(&altered, &run.lock, &[approver.public()]).contains("does not verify"));
}

#[test]
fn a_seal_is_never_an_approval_and_an_approval_is_never_a_seal() {
    let run = Run::new("approval-confusion");
    let key = ExaminerKey::from_seed([4; 32]);
    let (plan, lock, dir) = run.files();

    let seal_bytes = seal(
        &files(&plan, &lock, &dir),
        Proposer::Human,
        None,
        &reproduced(&dir),
        &key,
    )
    .unwrap()
    .to_json()
    .unwrap();
    let err = check_for_lock(&seal_bytes, &lock, &[key.public()]).unwrap_err();
    assert!(err.to_string().contains("not an approval"), "{err}");

    let approval_bytes = approved(&run, Proposer::Human, &key);
    let report = verify(
        &approval_bytes,
        &files(&plan, &lock, &dir),
        None,
        &[key.public()],
    );
    assert!(failed(&report).contains(&"envelope"), "{report:?}");
    let mut as_seal = Envelope::from_json(&approval_bytes).unwrap();
    assert!(
        cosign(
            &mut as_seal,
            &files(&plan, &lock, &dir),
            &reproduced(&dir),
            &key
        )
        .is_err()
    );
}

#[test]
fn a_gated_run_is_sealed_after_its_approval_and_verifies_with_it() {
    let (approver, examiner) = (
        ExaminerKey::from_seed([4; 32]),
        ExaminerKey::from_seed([1; 32]),
    );
    let trusted = [approver.public(), examiner.public()];
    let run = Run::new("approval-chain");
    let approval = approved(&run, ai(), &approver);
    let digest = sha256(&approval);
    run.set_approval(&digest);
    let (plan, lock, dir) = run.files();

    // `after` defaults to the approval; another `after` is refused.
    let err = seal(
        &files(&plan, &lock, &dir),
        ai(),
        Some(sha256(b"another seal")),
        &reproduced(&dir),
        &examiner,
    )
    .unwrap_err();
    assert!(err.to_string().contains("cannot be sealed after"), "{err}");
    let envelope = seal(
        &files(&plan, &lock, &dir),
        ai(),
        None,
        &reproduced(&dir),
        &examiner,
    )
    .unwrap();
    let statement = Statement::from_payload(&envelope.body().unwrap()).unwrap();
    assert_eq!(statement.after.as_deref(), Some(digest.as_str()));
    let seal_bytes = envelope.to_json().unwrap();

    let report = verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        Some(&approval),
        &trusted,
    );
    assert!(report.passed(), "{report:?}");
    let names: Vec<&str> = report.checks.iter().map(|c| c.name).collect();
    assert_eq!(
        names,
        [
            "envelope",
            "signatures",
            "digests",
            "chain",
            "engine",
            "outputs",
            "approval"
        ]
    );

    // Without the approval, the gate the run claims is not checked.
    let report = verify(&seal_bytes, &files(&plan, &lock, &dir), None, &trusted);
    assert_eq!(failed(&report), ["approval"], "{report:?}");

    // One flipped byte in the approval file fails only `approval`.
    let mut flipped = approval.clone();
    let at = flipped.len() / 2;
    flipped[at] ^= 0x01;
    let report = verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        Some(&flipped),
        &trusted,
    );
    assert_eq!(failed(&report), ["approval"], "{report:?}");

    // An approval by a key the verifier does not trust.
    let report = verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        Some(&approval),
        &[examiner.public()],
    );
    assert_eq!(failed(&report), ["approval"], "{report:?}");
}

#[test]
fn an_approval_of_another_proposer_or_for_an_ungated_run_fails_the_check() {
    let (approver, examiner) = (
        ExaminerKey::from_seed([4; 32]),
        ExaminerKey::from_seed([1; 32]),
    );
    let trusted = [approver.public(), examiner.public()];

    // Approved as proposed by a person, sealed as proposed by a model.
    let run = Run::new("approval-proposer");
    let approval = approved(&run, Proposer::Human, &approver);
    run.set_approval(&sha256(&approval));
    let (plan, lock, dir) = run.files();
    let seal_bytes = seal(
        &files(&plan, &lock, &dir),
        ai(),
        None,
        &reproduced(&dir),
        &examiner,
    )
    .unwrap()
    .to_json()
    .unwrap();
    let report = verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        Some(&approval),
        &trusted,
    );
    assert_eq!(failed(&report), ["approval"], "{report:?}");
    let detail = &report
        .checks
        .iter()
        .find(|c| c.name == "approval")
        .unwrap()
        .detail;
    assert!(detail.contains("different proposers"), "{detail}");

    // An approval handed in for a run that was not gated on it.
    let run = Run::new("approval-ungated");
    let approval = approved(&run, Proposer::Human, &approver);
    let (plan, lock, dir) = run.files();
    let seal_bytes = seal(
        &files(&plan, &lock, &dir),
        Proposer::Human,
        None,
        &reproduced(&dir),
        &examiner,
    )
    .unwrap()
    .to_json()
    .unwrap();
    let report = verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        Some(&approval),
        &trusted,
    );
    assert_eq!(failed(&report), ["approval"], "{report:?}");
}
