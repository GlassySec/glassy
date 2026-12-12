//! Signed team policy and exemptions on the team server (Phase C, C8a).
//!
//! Each organization has a policy key: an Ed25519 seed sealed with the
//! organization's data key (itself wrapped by the master key). Every
//! published version is a signed [`OrgPolicy`] document; laptops pin the
//! public key at `helmlock login` and accept only documents it signed.

use ed25519_dalek::SigningKey;
use helmlock_core::org_policy::{Exemption, OrgPolicy};

use super::{Control, now_ms, random_hex};
use crate::Error;

/// The longest exemption the server grants.
pub const MAX_EXEMPTION_MS: i64 = 90 * 86_400_000;

/// An exemption request, as admins see it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ExemptionRequest {
    pub id: String,
    pub user_id: String,
    pub rule: String,
    pub project: Option<String>,
    pub until: i64,
    pub reason: String,
    pub status: String,
    pub created_at: i64,
}

impl Control {
    /// The organization's policy signing key, created on first use.
    pub(super) fn policy_signing_key(&self, org: &str) -> Result<SigningKey, Error> {
        let cipher = self
            .org_cipher(org)?
            .ok_or_else(|| Error::Db(format!("organization {org} has no data key")))?;
        let sealed: Option<Vec<u8>> = self.with(|c| {
            Ok(c.query_opt(
                "SELECT sealed_seed FROM org_policy_keys WHERE org_id = $1",
                &[&org],
            )?
            .map(|r| r.get(0)))
        })?;
        if let Some(sealed) = sealed {
            let seed = cipher.open("policy-key", org, &sealed)?;
            let seed = <[u8; 32]>::try_from(seed.as_slice())
                .map_err(|_| Error::Db("policy key: bad seed".into()))?;
            return Ok(SigningKey::from_bytes(&seed));
        }
        let seed_hex = random_hex(32)?;
        let seed = hex::decode(&seed_hex).map_err(|e| Error::Db(e.to_string()))?;
        let key = SigningKey::from_bytes(
            &<[u8; 32]>::try_from(seed.as_slice()).map_err(|_| Error::Db("policy key".into()))?,
        );
        let public = hex::encode(key.verifying_key().as_bytes());
        let sealed = cipher.seal("policy-key", org, &seed)?;
        self.with(|c| {
            c.execute(
                "INSERT INTO org_policy_keys (org_id, sealed_seed, public_key, created_at)
                 VALUES ($1, $2, $3, $4) ON CONFLICT (org_id) DO NOTHING",
                &[&org, &sealed, &public, &now_ms()],
            )
        })?;
        // Another server process may have won the race: use the stored key.
        self.policy_signing_key_existing(org)
            .map(|k| k.unwrap_or(key))
    }

    fn policy_signing_key_existing(&self, org: &str) -> Result<Option<SigningKey>, Error> {
        let sealed: Option<Vec<u8>> = self.with(|c| {
            Ok(c.query_opt(
                "SELECT sealed_seed FROM org_policy_keys WHERE org_id = $1",
                &[&org],
            )?
            .map(|r| r.get(0)))
        })?;
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let cipher = self
            .org_cipher(org)?
            .ok_or_else(|| Error::Db(format!("organization {org} has no data key")))?;
        let seed = cipher.open("policy-key", org, &sealed)?;
        let seed = <[u8; 32]>::try_from(seed.as_slice())
            .map_err(|_| Error::Db("policy key: bad seed".into()))?;
        Ok(Some(SigningKey::from_bytes(&seed)))
    }

    /// The organization's policy public key (hex), created on first use.
    pub fn policy_public_key(&self, org: &str) -> Result<String, Error> {
        Ok(hex::encode(
            self.policy_signing_key(org)?.verifying_key().as_bytes(),
        ))
    }

    /// The newest published policy.
    pub fn current_policy(&self, org: &str) -> Result<Option<OrgPolicy>, Error> {
        let doc: Option<String> = self.with(|c| {
            Ok(c.query_opt(
                "SELECT document FROM org_policies WHERE org_id = $1 ORDER BY version DESC LIMIT 1",
                &[&org],
            )?
            .map(|r| r.get(0)))
        })?;
        doc.map(|d| serde_json::from_str(&d).map_err(Error::from))
            .transpose()
    }

    fn publish(&self, mut doc: OrgPolicy, by: Option<&str>) -> Result<OrgPolicy, Error> {
        doc.sign(&self.policy_signing_key(&doc.org)?);
        let body = serde_json::to_string(&doc)?;
        let version = i64::try_from(doc.version).unwrap_or(i64::MAX);
        self.with(|c| {
            c.execute(
                "INSERT INTO org_policies (org_id, version, document, created_at, created_by)
                 VALUES ($1, $2, $3, $4, $5)",
                &[&doc.org, &version, &body, &doc.created_at, &by],
            )
        })?;
        Ok(doc)
    }

    /// Publish a new version of the organization's policy (`rules.toml`
    /// format). Unexpired exemptions carry over.
    pub fn push_policy(
        &self,
        org: &str,
        policy: &str,
        allow_pause: bool,
        by: Option<&str>,
    ) -> Result<OrgPolicy, Error> {
        helmlock_core::risk::RuleSet::load_layers(Some(policy), None)
            .map_err(|e| Error::Db(format!("the policy doesn't load: {e}")))?;
        let now = now_ms();
        let prev = self.current_policy(org)?;
        let doc = OrgPolicy {
            org: org.to_owned(),
            version: prev.as_ref().map_or(1, |p| p.version + 1),
            policy: policy.to_owned(),
            exemptions: prev
                .map(|p| p.exemptions.into_iter().filter(|e| e.until > now).collect())
                .unwrap_or_default(),
            allow_pause,
            created_at: now,
            signature: String::new(),
        };
        self.publish(doc, by)
    }

    /// A developer asks to be exempted from a rule.
    pub fn request_exemption(
        &self,
        org: &str,
        user_id: &str,
        rule: &str,
        project: Option<&str>,
        until: i64,
        reason: &str,
    ) -> Result<String, Error> {
        let now = now_ms();
        if until <= now || until - now > MAX_EXEMPTION_MS {
            return Err(Error::Db(
                "an exemption lasts between now and 90 days".into(),
            ));
        }
        let rules = helmlock_core::risk::RuleSet::load_layers(
            self.current_policy(org)?
                .as_ref()
                .map(|p| p.policy.as_str()),
            None,
        )
        .map_err(|e| Error::Db(e.to_string()))?;
        if rules.rule_policy(rule).is_none() {
            return Err(Error::Db(format!("no rule {rule:?}")));
        }
        let reason = reason.trim();
        if reason.is_empty() || reason.len() > 500 {
            return Err(Error::Db("give a reason (up to 500 characters)".into()));
        }
        let id = format!("exm_{}", random_hex(8)?);
        self.with(|c| {
            c.execute(
                "INSERT INTO exemption_requests (id, org_id, user_id, rule, project, until, reason, status, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8)",
                &[&id, &org, &user_id, &rule, &project, &until, &reason, &now],
            )
        })?;
        Ok(id)
    }

    /// Exemption requests, newest first.
    pub fn exemption_requests(&self, org: &str) -> Result<Vec<ExemptionRequest>, Error> {
        self.with(|c| {
            Ok(c.query(
                "SELECT id, user_id, rule, project, until, reason, status, created_at
                 FROM exemption_requests WHERE org_id = $1 ORDER BY created_at DESC LIMIT 500",
                &[&org],
            )?
            .into_iter()
            .map(|r| ExemptionRequest {
                id: r.get(0),
                user_id: r.get(1),
                rule: r.get(2),
                project: r.get(3),
                until: r.get(4),
                reason: r.get(5),
                status: r.get(6),
                created_at: r.get(7),
            })
            .collect())
        })
    }

    /// Grant (a new signed version carrying the exemption) or deny a
    /// pending request. Returns the new policy when granted.
    pub fn decide_exemption(
        &self,
        org: &str,
        id: &str,
        grant: bool,
    ) -> Result<Option<OrgPolicy>, Error> {
        let Some(req) = self
            .exemption_requests(org)?
            .into_iter()
            .find(|r| r.id == id && r.status == "pending")
        else {
            return Err(Error::Db(format!("no pending exemption request {id}")));
        };
        let status = if grant { "granted" } else { "denied" };
        self.with(|c| {
            c.execute(
                "UPDATE exemption_requests SET status = $1, decided_at = $2 WHERE id = $3 AND org_id = $4",
                &[&status, &now_ms(), &id, &org],
            )
        })?;
        if !grant {
            return Ok(None);
        }
        let now = now_ms();
        let prev = self.current_policy(org)?;
        let mut exemptions: Vec<Exemption> = prev
            .as_ref()
            .map(|p| {
                p.exemptions
                    .iter()
                    .filter(|e| e.until > now)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        exemptions.push(Exemption {
            id: req.id,
            rule: req.rule,
            project: req.project,
            until: req.until,
            reason: req.reason,
        });
        let doc = OrgPolicy {
            org: org.to_owned(),
            version: prev.as_ref().map_or(1, |p| p.version + 1),
            policy: prev.as_ref().map(|p| p.policy.clone()).unwrap_or_default(),
            exemptions,
            allow_pause: prev.as_ref().is_none_or(|p| p.allow_pause),
            created_at: now,
            signature: String::new(),
        };
        self.publish(doc, None).map(Some)
    }
}
