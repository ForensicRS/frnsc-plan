#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

use frnsc_plan::canonical::digest_json;
use frnsc_plan::digest::sha256;
use frnsc_plan::run::RunFiles;

/// A scratch directory removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("frnsc-plan-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub const PLAN: &str = r#"{
  "plan_version": 1,
  "tasks": [ { "parser": "windows.evtx", "select": [ { "definition": "WindowsXMLEventLogSecurity" } ] } ],
  "analyzers": []
}
"#;

/// A locked run as frnsc-pipeline writes it: plan, lock, and a run directory with one output
/// and a manifest naming the plan, the lock and the output's hash.
pub struct Run {
    pub dir: TempDir,
    pub plan: Vec<u8>,
    pub lock: Vec<u8>,
}

impl Run {
    pub fn new(name: &str) -> Self {
        Self::with_engine(
            name,
            r#"{"tool": "frnsc-pipeline", "version": "0.14.0", "cargo_lock": "sha256:00"}"#,
        )
    }

    /// A run whose lock names `engine` (its JSON).
    pub fn with_engine(name: &str, engine: &str) -> Self {
        let dir = TempDir::new(name);
        let plan = PLAN.as_bytes().to_vec();
        let plan_digest = digest_json(&plan).unwrap();
        let lock = format!(
            "{{\n  \"lock_version\": 1,\n  \"plan\": \"{plan_digest}\",\n  \"engine\": {engine},\n  \"sources\": []\n}}\n"
        )
        .into_bytes();
        let run_dir = dir.path().join("run");
        std::fs::create_dir_all(run_dir.join("00-src")).unwrap();
        let timeline = b"{\"record\":{}}\n";
        std::fs::write(run_dir.join("00-src").join("timeline.jsonl"), timeline).unwrap();
        let manifest = serde_json::json!({
            "manifest_version": 1,
            "reproducible": true,
            "plan": plan_digest,
            "lock": sha256(&lock),
            "outputs": { "00-src/timeline.jsonl": sha256(timeline) },
        });
        std::fs::write(
            run_dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap() + "\n",
        )
        .unwrap();
        Run { dir, plan, lock }
    }

    pub fn run_dir(&self) -> PathBuf {
        self.dir.path().join("run")
    }

    /// Records in the manifest that the run was gated on the approval with this digest, as
    /// frnsc-pipeline does for `plan run --approval`.
    pub fn set_approval(&self, digest: &str) {
        let path = self.run_dir().join("manifest.json");
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        manifest["approval"] = serde_json::Value::String(digest.to_string());
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&manifest).unwrap() + "\n",
        )
        .unwrap();
    }

    pub fn files(&self) -> (Vec<u8>, Vec<u8>, PathBuf) {
        (self.plan.clone(), self.lock.clone(), self.run_dir())
    }
}

pub fn files<'a>(plan: &'a [u8], lock: &'a [u8], run_dir: &'a Path) -> RunFiles<'a> {
    RunFiles {
        plan,
        lock,
        run_dir,
        allow_dirty_engine: false,
    }
}

/// What a faithful re-run of the run in `run_dir` gives: its own manifest.
pub fn reproduced(run_dir: &Path) -> frnsc_plan::seal::Reproduction {
    frnsc_plan::seal::Reproduction::of_manifest(
        &std::fs::read(run_dir.join("manifest.json")).unwrap(),
    )
}
