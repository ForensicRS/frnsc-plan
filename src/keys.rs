//! Ed25519 examiner keys.
//!
//! A key is two files: `<stem>.key`, the 32-byte secret seed as hex (created with mode 0600 on
//! Unix, never overwritten), and `<stem>.pub`, the 32-byte public key as hex. A key's id is
//! `sha256:<hex>` of its public key bytes. Who trusts which public key, and for how long, is the
//! examiner's organisation's policy, not this crate's (ADR-0007).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;

use crate::digest::{hex, sha256, unhex};
use crate::error::{SealError, SealResult};

/// An examiner's signing key. Its `Debug` shows only the key id; the secret is never printed.
pub struct ExaminerKey(SigningKey);

/// A public key: what a verifier trusts.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl ExaminerKey {
    /// A new key from the operating system's random source.
    pub fn generate() -> Self {
        ExaminerKey(SigningKey::generate(&mut OsRng))
    }

    /// The key from its 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        ExaminerKey(SigningKey::from_bytes(&seed))
    }

    /// Reads a `.key` file (hex seed).
    pub fn read(path: &Path) -> SealResult<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| SealError::Key(format!("{}: {e}", path.display())))?;
        let seed: [u8; 32] = unhex(&text)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| {
                SealError::Key(format!(
                    "{}: not a 32-byte hex Ed25519 seed",
                    path.display()
                ))
            })?;
        Ok(Self::from_seed(seed))
    }

    /// Writes `<stem>.key` and `<stem>.pub`, refusing to overwrite either. Returns their paths.
    pub fn write_files(&self, stem: &Path) -> SealResult<(PathBuf, PathBuf)> {
        let key_path = with_extension(stem, "key");
        let pub_path = with_extension(stem, "pub");
        if pub_path.exists() {
            return Err(SealError::Key(format!(
                "{} already exists",
                pub_path.display()
            )));
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&key_path)
            .map_err(|e| SealError::Key(format!("{}: {e}", key_path.display())))?;
        file.write_all(format!("{}\n", hex(self.0.as_bytes())).as_bytes())?;
        file.sync_all()?;
        std::fs::write(&pub_path, format!("{}\n", self.public().to_hex()))?;
        Ok((key_path, pub_path))
    }

    /// The public half.
    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }

    /// `sha256:<hex>` of the public key.
    pub fn key_id(&self) -> String {
        self.public().key_id()
    }

    /// The Ed25519 signature of `message` (deterministic: the same key and message give the same
    /// signature).
    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

impl std::fmt::Debug for ExaminerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ExaminerKey({})", self.key_id())
    }
}

impl PublicKey {
    /// The key from its 32 bytes as hex.
    pub fn from_hex(text: &str) -> SealResult<Self> {
        let bytes: [u8; 32] = unhex(text)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| SealError::Key("not a 32-byte hex Ed25519 public key".into()))?;
        VerifyingKey::from_bytes(&bytes)
            .map(PublicKey)
            .map_err(|_| SealError::Key("not a valid Ed25519 public key".into()))
    }

    /// Reads a `.pub` file.
    pub fn read(path: &Path) -> SealResult<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| SealError::Key(format!("{}: {e}", path.display())))?;
        Self::from_hex(&text).map_err(|e| SealError::Key(format!("{}: {e}", path.display())))
    }

    /// The key as hex.
    pub fn to_hex(&self) -> String {
        hex(self.0.as_bytes())
    }

    /// `sha256:<hex>` of the key's 32 bytes.
    pub fn key_id(&self) -> String {
        sha256(self.0.as_bytes())
    }

    /// Whether `signature` is this key's signature of `message` (strict verification: no
    /// malleable or small-order encodings).
    pub fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        Signature::from_slice(signature).is_ok_and(|s| self.0.verify_strict(message, &s).is_ok())
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({})", self.key_id())
    }
}

fn with_extension(stem: &Path, extension: &str) -> PathBuf {
    let mut name = stem.as_os_str().to_owned();
    name.push(".");
    name.push(extension);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_signs_deterministically_and_its_public_half_verifies() {
        let key = ExaminerKey::from_seed([7; 32]);
        let a = key.sign(b"message");
        assert_eq!(a, key.sign(b"message"));
        assert!(key.public().verifies(b"message", &a));
        assert!(!key.public().verifies(b"messagE", &a));
        assert!(
            !ExaminerKey::from_seed([8; 32])
                .public()
                .verifies(b"message", &a)
        );
        assert!(format!("{key:?}").starts_with("ExaminerKey(sha256:"));
        assert!(!format!("{key:?}").contains(&hex(&[7; 32])));
    }

    #[test]
    fn key_files_round_trip_and_are_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("frnsc-plan-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = ExaminerKey::generate();
        let (key_path, pub_path) = key.write_files(&dir.join("examiner")).unwrap();
        assert_eq!(ExaminerKey::read(&key_path).unwrap().key_id(), key.key_id());
        assert_eq!(PublicKey::read(&pub_path).unwrap(), key.public());
        assert!(key.write_files(&dir.join("examiner")).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn garbage_keys_are_errors() {
        assert!(PublicKey::from_hex("abcd").is_err());
        assert!(PublicKey::from_hex(&"zz".repeat(32)).is_err());
    }
}
