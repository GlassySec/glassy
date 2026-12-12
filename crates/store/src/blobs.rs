//! Blob storage outside the database (V1 B1c): full tool outputs and other
//! large content, addressed by the SHA-256 of their bytes.
//!
//! Local installs keep blobs in SQLite's `blobs` table. A team server can
//! put them in any S3-compatible object store (AWS S3, Cloudflare R2, MinIO)
//! with [`S3Blobs`], so the database stays small.
//!
//! Objects are content-addressed, so writes are idempotent and every read is
//! checked: [`S3Blobs::get`] fails if the bytes don't hash to the requested
//! address. A bucket operator can delete blobs but can't swap one silently.
//!
//! Object layout: `<prefix>blobs/<hash[0..2]>/<hash>`; the body is one zstd
//! frame. (B2's envelope encryption will add its own header; zstd frames
//! start with a fixed magic number, so old objects stay readable.)

use std::io::Read;
use std::time::Duration;

use helmlock_core::ids::{hmac_sha256, sha256_hex};
use std::sync::Arc;

use crate::crypto::OrgCipher;

use crate::Error;

/// Largest blob a reader accepts (decompressed or not).
pub const MAX_BLOB_BYTES: u64 = 256 * 1024 * 1024;
const ZSTD_LEVEL: i32 = 3;

/// Somewhere to keep content-addressed blobs.
pub trait BlobStore: Send + Sync + std::fmt::Debug {
    /// A short name for logs (`"s3"`).
    fn kind(&self) -> &'static str;
    /// The bytes stored under `hash`, verified, or `None` if absent.
    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>, Error>;
    /// Store `bytes` (whose SHA-256 is `hash`). Idempotent.
    fn put(&self, hash: &str, bytes: &[u8]) -> Result<(), Error>;
}

/// Is `hash` a lowercase hex SHA-256? (Also keeps object keys path-safe.)
pub fn valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn check_hash(hash: &str) -> Result<(), Error> {
    if valid_hash(hash) {
        Ok(())
    } else {
        Err(Error::Blob(
            "blob address must be a lowercase hex SHA-256".into(),
        ))
    }
}

/// Copy every blob in `src`'s `blobs` table to `dst`. Returns how many were
/// copied. Used to move a database's blobs into object storage.
pub fn copy_db_blobs(src: &dyn crate::db::Db, dst: &dyn BlobStore) -> Result<u64, Error> {
    const PAGE: i64 = 500;
    let mut after = String::new();
    let mut n = 0;
    loop {
        let rows = src.query(
            "SELECT hash FROM blobs WHERE hash > ?1 ORDER BY hash LIMIT ?2",
            &[after.clone().into(), PAGE.into()],
        )?;
        let Some(last) = rows.last() else {
            return Ok(n);
        };
        after = last.text(0)?;
        for r in &rows {
            let hash = r.text(0)?;
            if let Some(bytes) = crate::ingest::read_blob(src, &hash)? {
                dst.put(&hash, &bytes)?;
                n += 1;
            }
        }
    }
}

/// Connection settings for an S3-compatible bucket.
///
/// Requests use path-style URLs (`<endpoint>/<bucket>/<key>`), which AWS S3,
/// R2 and MinIO all accept, and AWS Signature Version 4.
#[derive(Clone)]
pub struct S3Config {
    /// `https://s3.<region>.amazonaws.com`, `https://<account>.r2.cloudflarestorage.com`,
    /// `http://127.0.0.1:9000`, …
    pub endpoint: String,
    pub bucket: String,
    /// `us-east-1`, `auto` (R2), …
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    /// Key prefix inside the bucket (e.g. `"helmlock/"`); may be empty.
    pub prefix: String,
    /// Allow a plain-HTTP endpoint that isn't on loopback (e.g. MinIO on a
    /// private Docker network). Off by default: blobs would cross the
    /// network unencrypted.
    pub allow_insecure_http: bool,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the secret.
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

/// Blobs in an S3-compatible bucket.
pub struct S3Blobs {
    cfg: S3Config,
    /// `scheme://authority`, no trailing slash.
    base: String,
    /// The `Host` header value, exactly as signed.
    host: String,
    agent: ureq::Agent,
    /// Encrypts objects at rest (team server: the org's data key).
    cipher: Option<Arc<OrgCipher>>,
}

/// Marks an object encrypted with an organization key.
const SEALED_MAGIC: &[u8; 4] = b"GBE1";

impl std::fmt::Debug for S3Blobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Blobs").field("cfg", &self.cfg).finish()
    }
}

impl S3Blobs {
    pub fn new(cfg: S3Config) -> Result<Self, Error> {
        let bad = |m: &str| Error::Blob(format!("S3 endpoint {:?}: {m}", cfg.endpoint));
        let (scheme, rest) = cfg
            .endpoint
            .split_once("://")
            .ok_or_else(|| bad("must start with https://"))?;
        let authority = rest.trim_end_matches('/');
        if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
            return Err(bad("must be scheme://host[:port] with no path"));
        }
        let (hostname, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => {
                match p.parse::<u16>() {
                    Ok(p) => (h, Some(p)),
                    Err(_) => (authority, None),
                }
            }
            _ => (authority, None),
        };
        let default_port = match scheme {
            "https" => 443,
            "http" => 80,
            _ => return Err(bad("scheme must be https or http")),
        };
        if scheme == "http" && !cfg.allow_insecure_http {
            let loopback = matches!(hostname, "localhost" | "127.0.0.1" | "[::1]");
            if !loopback {
                return Err(bad(
                    "plain http is only allowed on loopback; use https (or allow_insecure_http on a private network)",
                ));
            }
        }
        if cfg.bucket.is_empty()
            || !cfg
                .bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return Err(Error::Blob(
                "S3 bucket names use lowercase letters, digits, '-' and '.'".into(),
            ));
        }
        if cfg.region.is_empty() || cfg.access_key_id.is_empty() || cfg.secret_access_key.is_empty()
        {
            return Err(Error::Blob(
                "S3 region, access key id and secret access key are required".into(),
            ));
        }
        let host = match port {
            Some(p) if p != default_port => format!("{hostname}:{p}"),
            _ => hostname.to_owned(),
        };
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(300)))
            .max_redirects(0)
            .build()
            .into();
        Ok(Self {
            base: format!("{scheme}://{host}"),
            cipher: None,
            host,
            cfg,
            agent,
        })
    }

    /// This bucket for one organization: objects under `<prefix>org_<id>/`,
    /// encrypted with the organization's key.
    pub fn for_org(&self, org: &str, cipher: Arc<OrgCipher>) -> Result<Self, Error> {
        let mut cfg = self.cfg.clone();
        cfg.prefix = format!("{}{}/", cfg.prefix, crate::pg::org_schema(org)?);
        Ok(Self {
            cfg,
            base: self.base.clone(),
            host: self.host.clone(),
            agent: self.agent.clone(),
            cipher: Some(cipher),
        })
    }

    fn key(&self, hash: &str) -> String {
        format!("{}blobs/{}/{hash}", self.cfg.prefix, &hash[..2])
    }

    /// `/<bucket>/<key>`, URI-encoded per segment.
    fn path(&self, key: &str) -> String {
        let mut p = format!("/{}", self.cfg.bucket);
        for seg in key.split('/') {
            p.push('/');
            p.push_str(&uri_encode(seg));
        }
        p
    }

    /// Send a signed request; returns (status, body) with the body capped.
    fn request(&self, method: &str, key: &str, body: &[u8]) -> Result<(u16, Vec<u8>), Error> {
        let path = self.path(key);
        let payload_hash = sha256_hex(body);
        let amz_date = amz_date_now();
        let headers = [
            ("host", self.host.as_str()),
            ("x-amz-content-sha256", payload_hash.as_str()),
            ("x-amz-date", amz_date.as_str()),
        ];
        let auth = sign_v4(&SignInput {
            method,
            path: &path,
            query: "",
            headers: &headers,
            payload_hash: &payload_hash,
            amz_date: &amz_date,
            region: &self.cfg.region,
            access_key_id: &self.cfg.access_key_id,
            secret_access_key: &self.cfg.secret_access_key,
        });
        let url = format!("{}{path}", self.base);
        let net = |e: ureq::Error| Error::Blob(format!("S3 {method} failed: {e}"));
        let with = |b: ureq::RequestBuilder<ureq::typestate::WithoutBody>| {
            b.header("host", &self.host)
                .header("x-amz-content-sha256", &payload_hash)
                .header("x-amz-date", &amz_date)
                .header("authorization", &auth)
        };
        let mut resp = match method {
            "GET" => with(self.agent.get(&url)).call().map_err(net)?,
            "HEAD" => with(self.agent.head(&url)).call().map_err(net)?,
            "PUT" => self
                .agent
                .put(&url)
                .header("host", &self.host)
                .header("x-amz-content-sha256", &payload_hash)
                .header("x-amz-date", &amz_date)
                .header("authorization", &auth)
                .send(body)
                .map_err(net)?,
            _ => return Err(Error::Blob(format!("unsupported S3 method {method}"))),
        };
        let status = resp.status().as_u16();
        let mut out = Vec::new();
        if method != "HEAD" {
            resp.body_mut()
                .as_reader()
                .take(MAX_BLOB_BYTES + 1)
                .read_to_end(&mut out)?;
        }
        Ok((status, out))
    }

    /// Write an object at `<prefix><key>` (SIEM archives, C7).
    pub fn put_object(&self, key: &str, bytes: &[u8]) -> Result<(), Error> {
        let key = format!("{}{key}", self.cfg.prefix);
        let (status, body) = self.request("PUT", &key, bytes)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(Self::fail("PUT", status, &body))
        }
    }

    fn fail(method: &str, status: u16, body: &[u8]) -> Error {
        // S3 error bodies are XML with a <Code>; show only that, never the
        // whole (untrusted) body.
        let text = String::from_utf8_lossy(body);
        let code: String = text
            .split_once("<Code>")
            .and_then(|(_, r)| r.split_once("</Code>"))
            .map(|(c, _)| {
                c.chars()
                    .filter(char::is_ascii_alphanumeric)
                    .take(64)
                    .collect()
            })
            .unwrap_or_default();
        Error::Blob(
            format!("S3 {method} returned HTTP {status} {code}")
                .trim_end()
                .to_owned(),
        )
    }
}

impl BlobStore for S3Blobs {
    fn kind(&self) -> &'static str {
        "s3"
    }

    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>, Error> {
        check_hash(hash)?;
        let (status, body) = self.request("GET", &self.key(hash), b"")?;
        match status {
            200 => {}
            404 => return Ok(None),
            _ => return Err(Self::fail("GET", status, &body)),
        }
        let body = match (&self.cipher, body.strip_prefix(SEALED_MAGIC.as_slice())) {
            (Some(c), Some(sealed)) => c.open("blob", hash, sealed)?,
            (None, None) => body,
            (Some(_), None) => {
                return Err(Error::Blob(format!(
                    "blob {hash} is not encrypted; refusing it"
                )));
            }
            (None, Some(_)) => {
                return Err(Error::Blob(format!(
                    "blob {hash} is encrypted and no key is set"
                )));
            }
        };
        let mut bytes = Vec::new();
        zstd::stream::read::Decoder::new(body.as_slice())?
            .take(MAX_BLOB_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BLOB_BYTES {
            return Err(Error::Blob(format!("blob {hash} is too large")));
        }
        if sha256_hex(&bytes) != hash {
            return Err(Error::Blob(format!(
                "blob {hash} failed its integrity check (contents don't match the address)"
            )));
        }
        Ok(Some(bytes))
    }

    fn put(&self, hash: &str, bytes: &[u8]) -> Result<(), Error> {
        check_hash(hash)?;
        if sha256_hex(bytes) != hash {
            return Err(Error::Blob("blob contents don't match the address".into()));
        }
        let key = self.key(hash);
        let (status, body) = self.request("HEAD", &key, b"")?;
        match status {
            200 => return Ok(()),
            404 => {}
            _ => return Err(Self::fail("HEAD", status, &body)),
        }
        let data = zstd::bulk::compress(bytes, ZSTD_LEVEL)?;
        let data = match &self.cipher {
            Some(c) => [SEALED_MAGIC.as_slice(), &c.seal("blob", hash, &data)?].concat(),
            None => data,
        };
        let (status, body) = self.request("PUT", &key, &data)?;
        if status == 200 {
            Ok(())
        } else {
            Err(Self::fail("PUT", status, &body))
        }
    }
}

/// Percent-encode everything except RFC 3986 unreserved characters, as
/// SigV4 requires.
fn uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `YYYYMMDDTHHMMSSZ` for now.
fn amz_date_now() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    helmlock_core::time::format_rfc3339_utc(ms).replace(['-', ':'], "")
}

/// What AWS Signature Version 4 signs.
#[doc(hidden)]
pub struct SignInput<'a> {
    pub method: &'a str,
    /// Already URI-encoded.
    pub path: &'a str,
    /// Canonical query string (sorted, encoded), or empty.
    pub query: &'a str,
    /// Lowercase names, sorted by name; every header listed is signed.
    pub headers: &'a [(&'a str, &'a str)],
    pub payload_hash: &'a str,
    pub amz_date: &'a str,
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
}

/// The `Authorization` header value for an S3 request (SigV4).
#[doc(hidden)]
pub fn sign_v4(i: &SignInput<'_>) -> String {
    let canonical_headers: String = i
        .headers
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect();
    let signed: Vec<&str> = i.headers.iter().map(|(k, _)| *k).collect();
    let signed = signed.join(";");
    let canonical = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed}\n{}",
        i.method, i.path, i.query, i.payload_hash
    );
    let date = &i.amz_date[..8.min(i.amz_date.len())];
    let scope = format!("{date}/{}/s3/aws4_request", i.region);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        i.amz_date,
        sha256_hex(canonical.as_bytes())
    );
    let k = hmac_sha256(
        format!("AWS4{}", i.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    let k = hmac_sha256(&k, i.region.as_bytes());
    let k = hmac_sha256(&k, b"s3");
    let k = hmac_sha256(&k, b"aws4_request");
    let sig = hex::encode(hmac_sha256(&k, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}",
        i.access_key_id
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // AWS's published SigV4 examples for S3 (example credentials from the
    // AWS documentation, assembled at runtime so secret scanners don't trip).
    fn example_keys() -> (String, String) {
        (
            ["AKIA", "IOSFODNN7EXAMPLE"].concat(),
            ["wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY"].concat(),
        )
    }
    const EMPTY_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn sigv4_matches_aws_get_object_example() {
        let (ak, sk) = example_keys();
        let auth = sign_v4(&SignInput {
            method: "GET",
            path: "/test.txt",
            query: "",
            headers: &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                ("x-amz-content-sha256", EMPTY_SHA),
                ("x-amz-date", "20130524T000000Z"),
            ],
            payload_hash: EMPTY_SHA,
            amz_date: "20130524T000000Z",
            region: "us-east-1",
            access_key_id: &ak,
            secret_access_key: &sk,
        });
        assert!(auth.ends_with(
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        ));
        assert!(auth.contains("/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,"));
    }

    #[test]
    fn sigv4_matches_aws_get_lifecycle_example() {
        let (ak, sk) = example_keys();
        let auth = sign_v4(&SignInput {
            method: "GET",
            path: "/",
            query: "lifecycle=",
            headers: &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("x-amz-content-sha256", EMPTY_SHA),
                ("x-amz-date", "20130524T000000Z"),
            ],
            payload_hash: EMPTY_SHA,
            amz_date: "20130524T000000Z",
            region: "us-east-1",
            access_key_id: &ak,
            secret_access_key: &sk,
        });
        assert!(auth.ends_with(
            "Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
        ));
    }

    fn cfg(endpoint: &str) -> S3Config {
        S3Config {
            endpoint: endpoint.into(),
            bucket: "b".into(),
            region: "us-east-1".into(),
            access_key_id: "id".into(),
            secret_access_key: "s".into(),
            prefix: String::new(),
            allow_insecure_http: false,
        }
    }

    #[test]
    fn endpoints_are_validated() {
        let host = |e: &str| S3Blobs::new(cfg(e)).map(|s| s.host).ok();
        assert_eq!(
            host("https://s3.example.com"),
            Some("s3.example.com".to_owned())
        );
        assert_eq!(
            host("https://s3.example.com:443/"),
            Some("s3.example.com".to_owned())
        );
        assert_eq!(
            host("https://s3.example.com:8443"),
            Some("s3.example.com:8443".to_owned())
        );
        assert_eq!(
            host("http://127.0.0.1:9000"),
            Some("127.0.0.1:9000".to_owned())
        );
        assert!(
            host("http://minio:9000").is_none(),
            "plain http off loopback"
        );
        assert!(host("ftp://x").is_none());
        assert!(host("https://x/path").is_none());
        assert!(host("https://user@x").is_none());
        assert!(host("s3.example.com").is_none());
        let mut c = cfg("http://minio:9000");
        c.allow_insecure_http = true;
        assert!(S3Blobs::new(c).is_ok());
        let mut c = cfg("https://x");
        c.bucket = "Bad_Bucket".into();
        assert!(S3Blobs::new(c).is_err());
    }

    #[test]
    fn debug_output_hides_the_secret() -> Result<(), Error> {
        let mut c = cfg("https://x");
        c.secret_access_key = "very-secret-value".into();
        let s = S3Blobs::new(c)?;
        assert!(!format!("{s:?}").contains("very-secret-value"));
        Ok(())
    }

    #[test]
    fn hashes_are_checked_before_any_request() -> Result<(), Error> {
        assert!(valid_hash(EMPTY_SHA));
        assert!(!valid_hash("../../etc/passwd"));
        assert!(!valid_hash(&EMPTY_SHA.to_uppercase()));
        let s = S3Blobs::new(cfg("https://x.invalid"))?;
        assert!(matches!(s.get("../x"), Err(Error::Blob(_))));
        assert!(matches!(
            s.put(EMPTY_SHA, b"not empty"),
            Err(Error::Blob(_))
        ));
        Ok(())
    }

    #[test]
    fn keys_and_paths() -> Result<(), Error> {
        let mut c = cfg("https://x");
        c.prefix = "team a/".into();
        let s = S3Blobs::new(c)?;
        let key = s.key(EMPTY_SHA);
        assert_eq!(key, format!("team a/blobs/e3/{EMPTY_SHA}"));
        assert_eq!(s.path(&key), format!("/b/team%20a/blobs/e3/{EMPTY_SHA}"));
        Ok(())
    }
}
