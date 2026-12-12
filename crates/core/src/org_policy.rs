//! Signed team policy (Phase C, C8a): an organization's policy, signed by
//! the team server with the org's policy key, pinned on each laptop at
//! `helmlock login`. The hook loads it as the **org floor**: no local
//! setting can make a rule it decides on weaker. Exemptions loosen a rule
//! for a project until a time, and only the org can grant them.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// A time-limited exception to a rule, granted by the org.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exemption {
    pub id: String,
    pub rule: String,
    /// Only this project (a directory and everything under it); none: all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Expiry (ms since the epoch).
    pub until: i64,
    #[serde(default)]
    pub reason: String,
}

impl Exemption {
    /// Whether it lifts `rule` for an action in `project` at `now`.
    pub fn applies(&self, rule: &str, project: Option<&str>, now: i64) -> bool {
        let norm = |p: &str| p.replace('\\', "/").trim_end_matches('/').to_owned();
        self.rule == rule
            && now < self.until
            && self.project.as_deref().is_none_or(|p| {
                project.is_some_and(|q| {
                    let (p, q) = (norm(p), norm(q));
                    q == p || q.starts_with(&format!("{p}/"))
                })
            })
    }
}

/// An organization's policy, as the server signs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgPolicy {
    pub org: String,
    pub version: u64,
    /// The policy itself, in the `rules.toml` format.
    pub policy: String,
    #[serde(default)]
    pub exemptions: Vec<Exemption>,
    /// Whether developers may `helmlock pause` enforcement.
    #[serde(default = "yes")]
    pub allow_pause: bool,
    pub created_at: i64,
    /// Ed25519 (hex) over [`OrgPolicy::signed_bytes`].
    #[serde(default)]
    pub signature: String,
}

fn yes() -> bool {
    true
}

impl OrgPolicy {
    /// The canonical bytes the signature covers (everything but itself).
    pub fn signed_bytes(&self) -> String {
        crate::jcs::canonicalize(&json!({
            "org": self.org,
            "version": self.version,
            "policy": self.policy,
            "exemptions": self.exemptions,
            "allow_pause": self.allow_pause,
            "created_at": self.created_at,
        }))
        .unwrap_or_default()
    }

    pub fn sign(&mut self, key: &SigningKey) {
        self.signature = hex::encode(key.sign(self.signed_bytes().as_bytes()).to_bytes());
    }

    /// Whether `public_key` (hex) signed it.
    pub fn verify(&self, public_key: &str) -> bool {
        let Some(key) = crate::ledger::verifying_key_from_hex(public_key) else {
            return false;
        };
        let Ok(sig) = hex::decode(&self.signature) else {
            return false;
        };
        let Ok(sig) = <[u8; 64]>::try_from(sig.as_slice()) else {
            return false;
        };
        key.verify(self.signed_bytes().as_bytes(), &Signature::from_bytes(&sig))
            .is_ok()
    }
}

/// A key's short id, shown to people to compare out of band.
pub fn key_fingerprint(public_key: &str) -> Option<String> {
    let key: VerifyingKey = crate::ledger::verifying_key_from_hex(public_key)?;
    Some(crate::ledger::key_id(&key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> OrgPolicy {
        OrgPolicy {
            org: "acme".into(),
            version: 3,
            policy: "[decisions]\n\"secret-read.ssh\" = \"block\"\n".into(),
            exemptions: vec![Exemption {
                id: "exm_1".into(),
                rule: "secret-read.env-file".into(),
                project: Some("/tmp/demo/api".into()),
                until: 2_000,
                reason: "migration".into(),
            }],
            allow_pause: false,
            created_at: 1_000,
            signature: String::new(),
        }
    }

    #[test]
    fn signatures_cover_everything_that_matters() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let public = hex::encode(key.verifying_key().as_bytes());
        let mut d = doc();
        d.sign(&key);
        assert!(d.verify(&public));
        for tamper in [
            |d: &mut OrgPolicy| {
                d.policy = "[decisions]\n\"secret-read.ssh\" = \"observe\"\n".into()
            },
            |d: &mut OrgPolicy| d.exemptions[0].until = i64::MAX,
            |d: &mut OrgPolicy| d.allow_pause = true,
            |d: &mut OrgPolicy| d.version = 2,
        ] {
            let mut t = d.clone();
            tamper(&mut t);
            assert!(!t.verify(&public));
        }
        let other = hex::encode(
            SigningKey::from_bytes(&[4u8; 32])
                .verifying_key()
                .as_bytes(),
        );
        assert!(!d.verify(&other));
    }

    #[test]
    fn exemptions_expire_and_stay_in_their_project() {
        let e = &doc().exemptions[0];
        assert!(e.applies("secret-read.env-file", Some("/tmp/demo/api/sub"), 1_500));
        assert!(
            !e.applies("secret-read.env-file", Some("/tmp/demo/api"), 2_000),
            "expired"
        );
        assert!(!e.applies("secret-read.env-file", Some("/tmp/demo/apiary"), 1_500));
        assert!(!e.applies("secret-read.ssh", Some("/tmp/demo/api"), 1_500));
        assert!(!e.applies("secret-read.env-file", None, 1_500));
    }
}
