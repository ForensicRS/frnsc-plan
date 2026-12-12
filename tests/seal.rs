#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Sealing a locked run: only a run whose chain and outputs hold together is signed.

mod common;

use common::{Run, files, reproduced};
use frnsc_plan::dsse::SignatureStatus;
use frnsc_plan::keys::ExaminerKey;
use frnsc_plan::seal::{Reproduction, cosign, seal};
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
    let envelope = seal(
        &files(&plan, &lock, &dir),
        proposer.clone(),
        None,
        &reproduced(&dir),
        &key,
    )
    .unwrap();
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
    let again = seal(
        &files(&plan, &lock, &dir),
        proposer,
        None,
        &reproduced(&dir),
        &key,
    )
    .unwrap();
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
    let err = seal(
        &files(&plan, &lock, &dir),
        Proposer::Human,
        None,
        &reproduced(&dir),
        &key,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("00-src/timeline.jsonl changed"),
        "{err}"
    );

    let run = Run::new("seal-extra");
    let (plan, lock, dir) = run.files();
    std::fs::write(dir.join("planted.txt"), b"x").unwrap();
    let err = seal(
        &files(&plan, &lock, &dir),
        Proposer::Human,
        None,
        &reproduced(&dir),
        &key,
    )
    .unwrap_err();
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
        &reproduced(&dir),
        &key,
    )
    .unwrap_err();
    assert!(err.to_string().contains("the run ran lock"), "{err}");

    let other_plan = plan.replace_first(b"WindowsXMLEventLogSecurity", b"WindowsXMLEventLogSystem");
    let err = seal(
        &files(&other_plan, &lock, &dir),
        Proposer::Human,
        None,
        &reproduced(&dir),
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
    let err = seal(
        &files(&plan, &lock, &dir),
        Proposer::Human,
        None,
        &reproduced(&dir),
        &key,
    )
    .unwrap_err();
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
    let mut envelope = seal(
        &files(&plan, &lock, &dir),
        Proposer::Human,
        None,
        &reproduced(&dir),
        &examiner,
    )
    .unwrap();
    cosign(
        &mut envelope,
        &files(&plan, &lock, &dir),
        &reproduced(&dir),
        &reviewer,
    )
    .unwrap();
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
    let err = cosign(
        &mut envelope,
        &files(&plan2, &lock2, &dir2),
        &reproduced(&dir2),
        &reviewer,
    )
    .unwrap_err();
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

const COMMIT: &str = "0a05cb6e1f6c3b4b7a9d2c1e0f9a8b7c6d5e4f3a";

fn engine_with(dirty: bool, commit: &str) -> String {
    format!(
        r#"{{"tool": "frnsc-pipeline", "version": "0.14.0", "cargo_lock": "sha256:00", "sources": [{{"name": "forensic-rs", "commit": "{commit}", "dirty": {dirty}}}]}}"#
    )
}

#[test]
fn an_engine_from_committed_sources_is_sealed_and_named_in_the_statement() {
    let run = Run::with_engine("seal-engine-clean", &engine_with(false, COMMIT));
    let (plan, lock, dir) = run.files();
    let key = ExaminerKey::from_seed([1; 32]);
    let envelope = seal(
        &files(&plan, &lock, &dir),
        Proposer::Human,
        None,
        &reproduced(&dir),
        &key,
    )
    .unwrap();
    let statement = Statement::from_payload(&envelope.body().unwrap()).unwrap();
    assert_eq!(statement.engine.sources.len(), 1);
    assert_eq!(statement.engine.sources[0].commit, COMMIT);
    let report = frnsc_plan::verify::verify(
        &envelope.to_json().unwrap(),
        &files(&plan, &lock, &dir),
        None,
        &[key.public()],
    );
    assert!(report.passed(), "{:?}", report.checks);
}

#[test]
fn an_engine_from_dirty_or_unknown_sources_is_not_sealed() {
    let key = ExaminerKey::from_seed([1; 32]);
    for (name, engine) in [
        ("seal-engine-dirty", engine_with(true, COMMIT)),
        ("seal-engine-unknown", engine_with(false, "unknown")),
    ] {
        let run = Run::with_engine(name, &engine);
        let (plan, lock, dir) = run.files();
        let err = seal(
            &files(&plan, &lock, &dir),
            Proposer::Human,
            None,
            &reproduced(&dir),
            &key,
        )
        .unwrap_err();
        assert!(err.to_string().contains("forensic-rs"), "{err}");
    }
}

#[test]
fn a_dirty_engine_is_sealed_only_when_asked_and_still_fails_a_default_verify() {
    let run = Run::with_engine("seal-engine-allowed", &engine_with(true, COMMIT));
    let (plan, lock, dir) = run.files();
    let key = ExaminerKey::from_seed([1; 32]);
    let mut allowed = files(&plan, &lock, &dir);
    allowed.allow_dirty_engine = true;
    let envelope = seal(&allowed, Proposer::Human, None, &reproduced(&dir), &key).unwrap();
    let statement = Statement::from_payload(&envelope.body().unwrap()).unwrap();
    assert!(statement.engine.sources[0].dirty, "the seal records it");

    let seal_bytes = envelope.to_json().unwrap();
    let strict = frnsc_plan::verify::verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        None,
        &[key.public()],
    );
    let engine = strict.checks.iter().find(|c| c.name == "engine").unwrap();
    assert!(!engine.ok && !strict.passed(), "{:?}", strict.checks);
    let lenient = frnsc_plan::verify::verify(&seal_bytes, &allowed, None, &[key.public()]);
    assert!(lenient.passed(), "{:?}", lenient.checks);
}

#[test]
fn a_statement_without_local_sources_has_no_sources_field() {
    let run = Run::new("seal-engine-pinned");
    let (plan, lock, dir) = run.files();
    let key = ExaminerKey::from_seed([1; 32]);
    let envelope = seal(
        &files(&plan, &lock, &dir),
        Proposer::Human,
        None,
        &reproduced(&dir),
        &key,
    )
    .unwrap();
    let payload = String::from_utf8(envelope.body().unwrap()).unwrap();
    assert!(!payload.contains("sources"), "{payload}");
}

#[test]
fn a_run_whose_re_run_gives_another_manifest_is_neither_sealed_nor_co_signed() {
    let run = Run::new("seal-reproduction");
    let (plan, lock, dir) = run.files();
    let (examiner, reviewer) = (
        ExaminerKey::from_seed([1; 32]),
        ExaminerKey::from_seed([2; 32]),
    );
    let other = Reproduction::of_manifest(b"{\"a different\":\"manifest\"}");
    let err = seal(
        &files(&plan, &lock, &dir),
        Proposer::Human,
        None,
        &other,
        &examiner,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("re-running the lock over the evidence gives"),
        "{err}"
    );

    let mut envelope = seal(
        &files(&plan, &lock, &dir),
        Proposer::Human,
        None,
        &reproduced(&dir),
        &examiner,
    )
    .unwrap();
    let statement = Statement::from_payload(&envelope.body().unwrap()).unwrap();
    assert!(statement.reproduced_at_seal());
    let err = cosign(&mut envelope, &files(&plan, &lock, &dir), &other, &reviewer).unwrap_err();
    assert!(err.to_string().contains("not signed"), "{err}");
    assert_eq!(envelope.signatures.len(), 1);
}
