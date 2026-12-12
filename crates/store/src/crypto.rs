//! Encryption at rest for the team server (V1 B2b).
//!
//! - A **master key** (32 random bytes, kept outside the database: a key
//!   file) wraps one random **organization key** per org.
//! - Organization keys encrypt full content (blobs) with AES-256-GCM. The
//!   associated data binds each ciphertext to its organization, purpose and
//!   id, so a sealed blob can't be moved to another org or another address.
//! - Deleting an organization destroys its wrapped key first
//!   (crypto-shredding): anything left behind (backups, a bucket) is
//!   unreadable.
//!
//! Redacted previews and search text stay unencrypted so the server can
//! search them (DECISIONS #112, `docs/threat-model.md`).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::Error;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| Error::Db(format!("random: {e}")))?;
    Ok(b)
}

fn cipher(key: &[u8; KEY_LEN]) -> Result<Aes256Gcm, Error> {
    Aes256Gcm::new_from_slice(key).map_err(|_| Error::Db("bad key length".into()))
}

/// `nonce || ciphertext+tag`.
fn seal(key: &[u8; KEY_LEN], aad: &str, plain: &[u8]) -> Result<Vec<u8>, Error> {
    let nonce: [u8; NONCE_LEN] = random()?;
    let ct = cipher(key)?
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| Error::Db("encryption failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open(key: &[u8; KEY_LEN], aad: &str, sealed: &[u8]) -> Result<Vec<u8>, Error> {
    if sealed.len() < NONCE_LEN + 16 {
        return Err(Error::Db("encrypted data is truncated".into()));
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| Error::Db("bad nonce".into()))?;
    cipher(key)?
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            Error::Db("decryption failed (wrong key, or the data was altered or moved)".into())
        })
}

/// The server's master key. Never stored in the database.
pub struct MasterKey([u8; KEY_LEN]);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(..)")
    }
}

impl MasterKey {
    /// A new random key, as the 64 hex characters a key file holds.
    pub fn generate_hex() -> Result<String, Error> {
        Ok(hex::encode(random::<KEY_LEN>()?))
    }

    /// From 64 hex characters (surrounding whitespace ignored).
    pub fn from_hex(s: &str) -> Result<Self, Error> {
        let bytes = hex::decode(s.trim())
            .map_err(|_| Error::Db("master key must be 64 hex characters".into()))?;
        let key: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| Error::Db("master key must be 64 hex characters".into()))?;
        Ok(Self(key))
    }

    /// Read a key file. On Unix, refuses files other users can read.
    pub fn load_file(path: &std::path::Path) -> Result<Self, Error> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(Error::Db(format!(
                    "master key file {} is readable by other users; run chmod 600 on it",
                    path.display()
                )));
            }
        }
        Self::from_hex(&std::fs::read_to_string(path)?)
    }

    /// Make a new organization key; returns it and its wrapped form.
    pub fn new_org_key(&self, org: &str) -> Result<(OrgCipher, Vec<u8>), Error> {
        let key: [u8; KEY_LEN] = random()?;
        // Storage identifier from before the rename to helmlock: existing data depends on it. Never rename (docs/RENAMING.md).
        let wrapped = seal(&self.0, &format!("glassbox:org-key:{org}"), &key)?;
        Ok((
            OrgCipher {
                org: org.to_owned(),
                key,
            },
            wrapped,
        ))
    }

    /// Unwrap an organization key stored by [`MasterKey::new_org_key`].
    pub fn unwrap_org_key(&self, org: &str, wrapped: &[u8]) -> Result<OrgCipher, Error> {
        // Storage identifier from before the rename to helmlock: existing data depends on it. Never rename (docs/RENAMING.md).
        let key = open(&self.0, &format!("glassbox:org-key:{org}"), wrapped)?;
        let key: [u8; KEY_LEN] = key
            .try_into()
            .map_err(|_| Error::Db("bad organization key".into()))?;
        Ok(OrgCipher {
            org: org.to_owned(),
            key,
        })
    }
}

/// One organization's data key.
pub struct OrgCipher {
    org: String,
    key: [u8; KEY_LEN],
}

impl std::fmt::Debug for OrgCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrgCipher")
            .field("org", &self.org)
            .finish_non_exhaustive()
    }
}

impl OrgCipher {
    fn aad(&self, purpose: &str, id: &str) -> String {
        // Storage identifier from before the rename to helmlock: existing data depends on it. Never rename (docs/RENAMING.md).
        format!("glassbox:{purpose}:{}:{id}", self.org)
    }
    /// Encrypt `plain`, bound to this org, `purpose` and `id`.
    pub fn seal(&self, purpose: &str, id: &str, plain: &[u8]) -> Result<Vec<u8>, Error> {
        seal(&self.key, &self.aad(purpose, id), plain)
    }
    /// Decrypt what [`OrgCipher::seal`] produced for the same org, purpose and id.
    pub fn open(&self, purpose: &str, id: &str, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        open(&self.key, &self.aad(purpose, id), sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master() -> Result<MasterKey, Error> {
        MasterKey::from_hex(&MasterKey::generate_hex()?)
    }

    #[test]
    fn org_keys_wrap_and_seal() -> Result<(), Error> {
        let m = master()?;
        let (c, wrapped) = m.new_org_key("acme")?;
        let sealed = c.seal("blob", "h1", b"secret output")?;
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
        let c2 = m.unwrap_org_key("acme", &wrapped)?;
        assert_eq!(c2.open("blob", "h1", &sealed)?, b"secret output");
        // Bound to org, purpose and id; tampering is detected.
        assert!(m.unwrap_org_key("other", &wrapped).is_err());
        assert!(c2.open("blob", "h2", &sealed).is_err());
        assert!(c2.open("other", "h1", &sealed).is_err());
        let mut bad = sealed.clone();
        if let Some(b) = bad.last_mut() {
            *b ^= 1;
        }
        assert!(c2.open("blob", "h1", &bad).is_err());
        assert!(c2.open("blob", "h1", &sealed[..10]).is_err());
        // Another master key can't unwrap it.
        assert!(master()?.unwrap_org_key("acme", &wrapped).is_err());
        // Each seal uses a fresh nonce.
        assert_ne!(c.seal("blob", "h1", b"x")?, c.seal("blob", "h1", b"x")?);
        Ok(())
    }

    #[test]
    fn master_keys_parse_and_never_print() -> Result<(), Error> {
        let hex = MasterKey::generate_hex()?;
        assert_eq!(hex.len(), 64);
        let m = MasterKey::from_hex(&format!("  {hex}\n"))?;
        assert!(!format!("{m:?}").contains(&hex[..8]));
        assert!(MasterKey::from_hex("abcd").is_err());
        assert!(MasterKey::from_hex(&"zz".repeat(32)).is_err());
        let (c, _) = m.new_org_key("acme")?;
        assert!(!format!("{c:?}").contains("key"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn key_files_must_be_private() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("master.key");
        std::fs::write(&p, MasterKey::generate_hex()?)?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644))?;
        assert!(MasterKey::load_file(&p).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
        assert!(MasterKey::load_file(&p).is_ok());
        Ok(())
    }
}
