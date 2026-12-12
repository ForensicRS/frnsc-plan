//! What a seal checks about a locked run, from its files alone.
//!
//! The chain a seal vouches for:
//!
//! ```text
//! seal ─► manifest.json ─► every output file      (manifest.outputs: path -> sha256)
//!               │
//!               ├─► lock  (manifest.lock = sha256 of the lock file)
//!               └─► plan  (manifest.plan = lock.plan = canonical digest of the plan file)
//! ```
//!
//! Only the fields of the lock and manifest the chain needs are read ([`LockView`],
//! [`ManifestView`]), so checking a seal does not need the engine that wrote them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::canonical::digest_json;
use crate::digest::{sha256, sha256_file};
use crate::error::{SealError, SealResult};
use crate::statement::Engine;

/// A run's manifest file name.
pub const MANIFEST_FILE: &str = "manifest.json";

/// At most this many differences are listed in one check's detail.
const MAX_LISTED: usize = 10;

/// The fields of a lock a seal needs.
#[derive(Debug, Clone, Deserialize)]
pub struct LockView {
    /// The digest of the plan the lock resolves.
    pub plan: String,
    pub engine: Engine,
}

/// The fields of a run manifest a seal needs.
#[derive(Debug, Clone, Deserialize)]
pub struct ManifestView {
    pub reproducible: bool,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub lock: Option<String>,
    /// sha256 of the approval the run was gated on (`crate::approval`), if any.
    #[serde(default)]
    pub approval: Option<String>,
    /// Every output file, relative to the run directory with `/` separators, and its
    /// `sha256:<hex>`.
    pub outputs: BTreeMap<String, String>,
}

/// The files of one locked run.
pub struct RunFiles<'a> {
    /// The plan file's bytes.
    pub plan: &'a [u8],
    /// The lock file's bytes.
    pub lock: &'a [u8],
    /// The run's output directory (holding `manifest.json`).
    pub run_dir: &'a Path,
    /// Accept an engine built from uncommitted or unknown sources (the `engine` check then
    /// passes and says so). For tests and development only: such a seal does not name the code
    /// that ran, and the statement still records each source as dirty.
    pub allow_dirty_engine: bool,
}

/// The digests of a run's files, as a statement names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunDigests {
    pub plan: String,
    pub lock: String,
    pub manifest: String,
    pub engine: Engine,
    /// The approval the manifest names, if the run was gated on one.
    pub approval: Option<String>,
}

/// One named check and what it found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

impl Check {
    /// A passed check with `fine` as its detail when `problems` is empty, else a failed one
    /// listing the first problems.
    pub fn new(name: &'static str, problems: Vec<String>, fine: impl Into<String>) -> Self {
        if problems.is_empty() {
            return Check {
                name,
                ok: true,
                detail: fine.into(),
            };
        }
        let more = problems.len().saturating_sub(MAX_LISTED);
        let mut listed: Vec<String> = problems.into_iter().take(MAX_LISTED).collect();
        if more > 0 {
            listed.push(format!("... and {more} more"));
        }
        Check {
            name,
            ok: false,
            detail: listed.join("; "),
        }
    }
}

/// Reads a run's files and checks its chain and outputs. `Err` only when a file cannot be read
/// or parsed at all; a broken chain or a changed output is a failed [`Check`].
pub fn check_run(files: &RunFiles<'_>) -> SealResult<(RunDigests, Vec<Check>)> {
    let manifest_path = files.run_dir.join(MANIFEST_FILE);
    let manifest_bytes = std::fs::read(&manifest_path)
        .map_err(|e| SealError::Io(format!("{}: {e}", manifest_path.display())))?;
    let lock: LockView =
        serde_json::from_slice(files.lock).map_err(|e| SealError::Json(format!("lock: {e}")))?;
    let manifest: ManifestView = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| SealError::Json(format!("manifest: {e}")))?;
    let digests = RunDigests {
        plan: digest_json(files.plan)?,
        lock: sha256(files.lock),
        manifest: sha256(&manifest_bytes),
        engine: lock.engine.clone(),
        approval: manifest.approval.clone(),
    };

    let mut chain = Vec::new();
    if lock.plan != digests.plan {
        chain.push(format!(
            "the lock resolves plan {}, the plan file is {}",
            lock.plan, digests.plan
        ));
    }
    match &manifest.plan {
        Some(plan) if *plan == lock.plan => {}
        Some(plan) => chain.push(format!(
            "the run ran plan {plan}, the lock is for {}",
            lock.plan
        )),
        None => chain.push("the manifest names no plan: not a locked run".into()),
    }
    match &manifest.lock {
        Some(l) if *l == digests.lock => {}
        Some(l) => chain.push(format!(
            "the run ran lock {l}, the lock file is {}",
            digests.lock
        )),
        None => chain.push("the manifest names no lock: not a locked run".into()),
    }
    if !manifest.reproducible {
        chain.push("the manifest says the run is not reproducible".into());
    }
    let chain = Check::new("chain", chain, "plan -> lock -> manifest agree");

    let outputs = check_outputs(files.run_dir, &manifest.outputs)?;
    let engine = engine_check(&lock.engine, files.allow_dirty_engine);
    Ok((digests, vec![chain, engine, outputs]))
}

/// `engine`: the engine's code is named exactly, by `Cargo.lock` and, for every crate built
/// from a local checkout, by a clean commit.
fn engine_check(engine: &Engine, allow_dirty: bool) -> Check {
    let uncommitted = engine.uncommitted();
    if uncommitted.is_empty() {
        let mut fine = if engine.sources.is_empty() {
            // Either every crate is pinned, or the lock predates `sources`: say only what is
            // known.
            "the lock names no local crates".to_string()
        } else {
            format!(
                "Cargo.lock and {} committed local crate(s)",
                engine.sources.len()
            )
        };
        // What a re-run needs: the same binary (a verifier fetches the release it names).
        match (&engine.build, &engine.binary) {
            (Some(build), Some(binary)) => fine.push_str(&format!(
                "; {} {} {}, binary {binary}",
                build.rustc, build.target, build.profile
            )),
            _ => fine.push_str("; the lock predates build and binary names"),
        }
        return Check::new("engine", vec![], fine);
    }
    if allow_dirty {
        return Check::new(
            "engine",
            vec![],
            format!(
                "accepted as asked, not reproducible: {}",
                uncommitted.join("; ")
            ),
        );
    }
    Check::new("engine", uncommitted, "")
}

/// Every file under `run_dir` except the manifest must be in `expected` with its hash, and
/// every expected file must be there.
fn check_outputs(run_dir: &Path, expected: &BTreeMap<String, String>) -> SealResult<Check> {
    let mut found = BTreeMap::new();
    let mut pending: Vec<PathBuf> = vec![run_dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                pending.push(path);
                continue;
            }
            let relative = relative_name(run_dir, &path)?;
            if relative == MANIFEST_FILE {
                continue;
            }
            if !file_type.is_file() {
                found.insert(relative, "not a regular file".to_string());
                continue;
            }
            found.insert(relative, sha256_file(&path)?);
        }
    }
    let mut problems = Vec::new();
    for (name, hash) in expected {
        match found.get(name) {
            None => problems.push(format!("{name} is missing")),
            Some(actual) if actual != hash => problems.push(format!("{name} changed")),
            Some(_) => {}
        }
    }
    for name in found.keys().filter(|n| !expected.contains_key(*n)) {
        problems.push(format!("{name} is not in the manifest"));
    }
    Ok(Check::new(
        "outputs",
        problems,
        format!("{} file(s) match the manifest", expected.len()),
    ))
}

fn relative_name(root: &Path, path: &Path) -> SealResult<String> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| SealError::Io(format!("{} is outside the run", path.display())))?;
    let parts: Vec<String> = relative
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Ok(parts.join("/"))
}
