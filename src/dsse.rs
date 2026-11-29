//! DSSE v1 envelopes (Dead Simple Signing Envelope, the in-toto / sigstore format).
//!
//! ```json
//! {"payload":"<base64>","payloadType":"application/vnd.forensic-rs.seal+json",
//!  "signatures":[{"keyid":"sha256:...","sig":"<base64>"}]}
//! ```
//!
//! Each signature is Ed25519 over the pre-authentication encoding
//! `PAE = "DSSEv1" SP len(type) SP type SP len(body) SP body`, so the payload type is signed
//! too. Signatures are kept sorted by key id and the envelope is written as canonical JSON, so
//! the same payload and keys give the same bytes.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::canonical::to_canonical_of;
use crate::error::{SealError, SealResult};
use crate::keys::{ExaminerKey, PublicKey};

/// A signed payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// The payload, standard base64.
    pub payload: String,
    pub signatures: Vec<EnvelopeSignature>,
}

/// One signature of an [`Envelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeSignature {
    /// `sha256:<hex>` of the signer's public key.
    pub keyid: String,
    /// The Ed25519 signature over the PAE, standard base64.
    pub sig: String,
}

/// What checking one signature found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    /// A trusted key's valid signature.
    Valid,
    /// The key id is trusted, but the signature does not verify: the envelope was altered.
    Invalid,
    /// No trusted key has this id, so the signature cannot be checked.
    UnknownKey,
}

/// One signature and its status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureCheck {
    pub keyid: String,
    pub status: SignatureStatus,
}

/// The DSSE pre-authentication encoding of `body` under `payload_type`.
pub fn pae(payload_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {payload_type} {} ",
        payload_type.len(),
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

impl Envelope {
    /// `body` under `payload_type`, signed by `key`.
    pub fn sign(payload_type: &str, body: &[u8], key: &ExaminerKey) -> Self {
        let mut envelope = Envelope {
            payload_type: payload_type.to_string(),
            payload: STANDARD.encode(body),
            signatures: Vec::new(),
        };
        envelope.push_signature(body, key);
        envelope
    }

    /// The payload's bytes.
    pub fn body(&self) -> SealResult<Vec<u8>> {
        STANDARD
            .decode(&self.payload)
            .map_err(|e| SealError::Json(format!("payload is not base64: {e}")))
    }

    /// Adds `key`'s signature (replacing an earlier one by the same key).
    pub fn add_signature(&mut self, key: &ExaminerKey) -> SealResult<()> {
        let body = self.body()?;
        self.push_signature(&body, key);
        Ok(())
    }

    fn push_signature(&mut self, body: &[u8], key: &ExaminerKey) {
        let keyid = key.key_id();
        self.signatures.retain(|s| s.keyid != keyid);
        self.signatures.push(EnvelopeSignature {
            keyid,
            sig: STANDARD.encode(key.sign(&pae(&self.payload_type, body))),
        });
        self.signatures.sort_by(|a, b| a.keyid.cmp(&b.keyid));
    }

    /// Checks every signature against the `trusted` keys.
    pub fn check_signatures(&self, trusted: &[PublicKey]) -> SealResult<Vec<SignatureCheck>> {
        let message = pae(&self.payload_type, &self.body()?);
        Ok(self
            .signatures
            .iter()
            .map(|s| {
                let status = match trusted.iter().find(|k| k.key_id() == s.keyid) {
                    None => SignatureStatus::UnknownKey,
                    Some(key) => match STANDARD.decode(&s.sig) {
                        Ok(sig) if key.verifies(&message, &sig) => SignatureStatus::Valid,
                        _ => SignatureStatus::Invalid,
                    },
                };
                SignatureCheck {
                    keyid: s.keyid.clone(),
                    status,
                }
            })
            .collect())
    }

    /// The envelope as canonical JSON plus a newline.
    pub fn to_json(&self) -> SealResult<Vec<u8>> {
        let mut out = to_canonical_of(self)?;
        out.push(b'\n');
        Ok(out)
    }

    /// Parses an envelope.
    pub fn from_json(bytes: &[u8]) -> SealResult<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pae_matches_the_dsse_specification_vector() {
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec()
        );
    }

    #[test]
    fn a_signed_envelope_verifies_and_a_changed_one_does_not() {
        let key = ExaminerKey::from_seed([1; 32]);
        let envelope = Envelope::sign("t", b"{\"a\":1}", &key);
        let checks = envelope.check_signatures(&[key.public()]).unwrap();
        assert_eq!(checks[0].status, SignatureStatus::Valid);

        let mut changed = envelope.clone();
        changed.payload = STANDARD.encode(b"{\"a\":2}");
        let checks = changed.check_signatures(&[key.public()]).unwrap();
        assert_eq!(checks[0].status, SignatureStatus::Invalid);

        let mut retyped = envelope.clone();
        retyped.payload_type = "u".into();
        let checks = retyped.check_signatures(&[key.public()]).unwrap();
        assert_eq!(
            checks[0].status,
            SignatureStatus::Invalid,
            "the type is signed too"
        );

        let other = ExaminerKey::from_seed([2; 32]);
        let checks = envelope.check_signatures(&[other.public()]).unwrap();
        assert_eq!(checks[0].status, SignatureStatus::UnknownKey);
    }

    #[test]
    fn cosigning_appends_sorted_and_envelopes_are_deterministic() {
        let (a, b) = (
            ExaminerKey::from_seed([1; 32]),
            ExaminerKey::from_seed([2; 32]),
        );
        let mut envelope = Envelope::sign("t", b"body", &a);
        envelope.add_signature(&b).unwrap();
        envelope.add_signature(&b).unwrap();
        assert_eq!(envelope.signatures.len(), 2);
        assert!(envelope.signatures[0].keyid < envelope.signatures[1].keyid);
        let checks = envelope
            .check_signatures(&[a.public(), b.public()])
            .unwrap();
        assert!(checks.iter().all(|c| c.status == SignatureStatus::Valid));

        let mut again = Envelope::sign("t", b"body", &b);
        again.add_signature(&a).unwrap();
        assert_eq!(envelope.to_json().unwrap(), again.to_json().unwrap());
        assert_eq!(
            Envelope::from_json(&envelope.to_json().unwrap()).unwrap(),
            envelope
        );
    }
}
