#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Verifying a seal without AI, network or engine: every check by name.

mod common;

use common::{Run, files, reproduced};
use frnsc_plan::keys::ExaminerKey;
use frnsc_plan::seal::{cosign, seal};
use frnsc_plan::statement::Proposer;
use frnsc_plan::verify::{Report, verify};

fn failed(report: &Report) -> Vec<&'static str> {
    report
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.name)
        .collect()
}

fn sealed(run: &Run, key: &ExaminerKey) -> Vec<u8> {
    let (plan, lock, dir) = run.files();
    seal(
        &files(&plan, &lock, &dir),
        Proposer::Human,
        None,
        &reproduced(&dir),
        key,
    )
    .unwrap()
    .to_json()
    .unwrap()
}

#[test]
fn an_intact_sealed_run_verifies() {
    let key = ExaminerKey::from_seed([1; 32]);
    let run = Run::new("verify-ok");
    let seal_bytes = sealed(&run, &key);
    let (plan, lock, dir) = run.files();
    let report = verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        None,
        &[key.public()],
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
            "outputs"
        ]
    );
    assert!(report.statement.is_some());
}

#[test]
fn each_kind_of_tampering_fails_its_own_check() {
    let key = ExaminerKey::from_seed([1; 32]);

    // An output changed after sealing.
    let run = Run::new("verify-output");
    let seal_bytes = sealed(&run, &key);
    let (plan, lock, dir) = run.files();
    std::fs::write(dir.join("00-src").join("timeline.jsonl"), b"{}\n").unwrap();
    let report = verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        None,
        &[key.public()],
    );
    assert_eq!(failed(&report), ["outputs"], "{report:?}");

    // The manifest rewritten to match a changed output: the seal no longer names it.
    let manifest = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
    let rewritten = manifest.replace(
        &frnsc_plan::digest::sha256(b"{\"record\":{}}\n"),
        &frnsc_plan::digest::sha256(b"{}\n"),
    );
    std::fs::write(dir.join("manifest.json"), rewritten).unwrap();
    let report = verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        None,
        &[key.public()],
    );
    assert_eq!(failed(&report), ["digests"], "{report:?}");

    // A different lock file.
    let run = Run::new("verify-lock");
    let seal_bytes = sealed(&run, &key);
    let (plan, mut lock, dir) = run.files();
    lock.extend_from_slice(b" ");
    let report = verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        None,
        &[key.public()],
    );
    assert_eq!(failed(&report), ["digests", "chain"], "{report:?}");

    // The statement edited inside the envelope.
    let run = Run::new("verify-envelope");
    let seal_bytes = sealed(&run, &key);
    let (plan, lock, dir) = run.files();
    let mut envelope = frnsc_plan::dsse::Envelope::from_json(&seal_bytes).unwrap();
    let body = String::from_utf8(envelope.body().unwrap()).unwrap();
    use base64::Engine as _;
    envelope.payload = base64::engine::general_purpose::STANDARD.encode(
        body.replace("\"kind\":\"human\"", "\"kind\":\"human\" ")
            .into_bytes(),
    );
    let report = verify(
        &envelope.to_json().unwrap(),
        &files(&plan, &lock, &dir),
        None,
        &[key.public()],
    );
    assert!(failed(&report).contains(&"envelope"), "{report:?}");
    assert!(failed(&report).contains(&"signatures"), "{report:?}");
}

#[test]
fn trust_decides_which_signatures_count() {
    let (examiner, reviewer, stranger) = (
        ExaminerKey::from_seed([1; 32]),
        ExaminerKey::from_seed([2; 32]),
        ExaminerKey::from_seed([3; 32]),
    );
    let run = Run::new("verify-trust");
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
    let seal_bytes = envelope.to_json().unwrap();

    let only_reviewer = verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        None,
        &[reviewer.public()],
    );
    assert!(only_reviewer.passed(), "{only_reviewer:?}");
    assert!(
        only_reviewer.checks[1]
            .detail
            .contains("1 by keys not trusted here")
    );

    let nobody = verify(
        &seal_bytes,
        &files(&plan, &lock, &dir),
        None,
        &[stranger.public()],
    );
    assert_eq!(failed(&nobody), ["signatures"]);
    let none = verify(&seal_bytes, &files(&plan, &lock, &dir), None, &[]);
    assert_eq!(failed(&none), ["signatures"]);
}
