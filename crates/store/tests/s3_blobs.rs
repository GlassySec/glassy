//! S3-compatible blob storage (V1 B1c) against an in-process mock S3 server
//! that checks every request's SigV4 signature and payload hash. (The
//! signing code itself is checked against AWS's published examples in the
//! unit tests.)

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use glassbox_ingest::ClaudeCodeAdapter;
use glassbox_store::blobs::{self, BlobStore, S3Blobs, S3Config, SignInput};
use glassbox_store::{DataDir, Error, IngestWriter, Store};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

const KEY_ID: &str = "test-key-id";
const SECRET: &str = "test-secret-not-real";

#[derive(Default)]
struct Mock {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    puts: Mutex<u32>,
}

fn start_mock() -> R<(Arc<Mock>, String)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let mock = Arc::new(Mock::default());
    let m = mock.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let m = m.clone();
            std::thread::spawn(move || {
                let _ = serve(&m, conn);
            });
        }
    });
    Ok((mock, format!("http://{addr}")))
}

fn serve(m: &Mock, conn: TcpStream) -> std::io::Result<()> {
    conn.set_nodelay(true)?;
    let mut out = conn.try_clone()?;
    let mut r = BufReader::new(conn);
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let mut parts = line.split_whitespace();
        let (method, path) = (
            parts.next().unwrap_or("").to_owned(),
            parts.next().unwrap_or("").to_owned(),
        );
        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let mut h = String::new();
            r.read_line(&mut h)?;
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0; len];
        r.read_exact(&mut body)?;

        let (status, resp) = handle(m, &method, &path, &headers, &body);
        let head = method == "HEAD";
        // One write per response (split writes hit delayed-ACK stalls).
        let mut msg = format!(
            "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n\r\n",
            if head { 0 } else { resp.len() }
        )
        .into_bytes();
        if !head {
            msg.extend_from_slice(&resp);
        }
        out.write_all(&msg)?;
        out.flush()?;
    }
}

fn handle(
    m: &Mock,
    method: &str,
    path: &str,
    h: &HashMap<String, String>,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let get = |k: &str| h.get(k).map(String::as_str).unwrap_or("");
    let payload_hash = glassbox_core::ids::sha256_hex(body);
    let expected = blobs::sign_v4(&SignInput {
        method,
        path,
        query: "",
        headers: &[
            ("host", get("host")),
            ("x-amz-content-sha256", get("x-amz-content-sha256")),
            ("x-amz-date", get("x-amz-date")),
        ],
        payload_hash: &payload_hash,
        amz_date: get("x-amz-date"),
        region: "us-east-1",
        access_key_id: KEY_ID,
        secret_access_key: SECRET,
    });
    if get("x-amz-content-sha256") != payload_hash || get("authorization") != expected {
        return (
            403,
            b"<Error><Code>SignatureDoesNotMatch</Code><Message>no</Message></Error>".to_vec(),
        );
    }
    let mut objects = m.objects.lock().unwrap_or_else(|e| e.into_inner());
    match method {
        "PUT" => {
            *m.puts.lock().unwrap_or_else(|e| e.into_inner()) += 1;
            objects.insert(path.to_owned(), body.to_vec());
            (200, Vec::new())
        }
        "GET" | "HEAD" => match objects.get(path) {
            Some(o) => (200, o.clone()),
            None => (404, b"<Error><Code>NoSuchKey</Code></Error>".to_vec()),
        },
        _ => (405, Vec::new()),
    }
}

fn config(endpoint: &str, secret: &str) -> S3Config {
    S3Config {
        endpoint: endpoint.into(),
        bucket: "glassbox-test".into(),
        region: "us-east-1".into(),
        access_key_id: KEY_ID.into(),
        secret_access_key: secret.into(),
        prefix: "org_a/".into(),
        allow_insecure_http: false,
    }
}

fn store_with_blobs(tmp: &std::path::Path) -> R<Store> {
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects");
    let mut store = Store::open_data_dir(&DataDir::at(tmp.join("data")))?;
    {
        let mut w = IngestWriter::new(&mut store);
        ClaudeCodeAdapter::new(&fixtures).poll(&mut w)?;
    }
    Ok(store)
}

#[test]
fn blobs_round_trip_through_s3_and_are_verified() -> R {
    let (mock, endpoint) = start_mock()?;
    let tmp = tempfile::tempdir()?;
    let store = store_with_blobs(tmp.path())?;
    let s3 = S3Blobs::new(config(&endpoint, SECRET))?;

    // Copy every blob of a real store; each reads back identical.
    let copied = blobs::copy_db_blobs(store.conn(), &s3)?;
    assert!(copied > 0, "fixtures have blobs");
    assert_eq!(
        *mock.puts.lock().unwrap_or_else(|e| e.into_inner()) as u64,
        copied
    );
    let hashes: Vec<String> = store
        .conn()
        .prepare("SELECT hash FROM blobs")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for h in &hashes {
        assert_eq!(s3.get(h)?, store.read_blob(h)?, "blob {h}");
    }
    // Objects live under the prefix, sharded by hash, compressed.
    {
        let objects = mock.objects.lock().unwrap_or_else(|e| e.into_inner());
        let first = &hashes[0];
        let key = format!("/glassbox-test/org_a/blobs/{}/{first}", &first[..2]);
        assert!(objects.contains_key(&key), "{key}");
    }

    // Idempotent: a second copy uploads nothing.
    blobs::copy_db_blobs(store.conn(), &s3)?;
    assert_eq!(
        *mock.puts.lock().unwrap_or_else(|e| e.into_inner()) as u64,
        copied
    );

    // Missing → None.
    let absent = glassbox_core::ids::sha256_hex(b"never stored");
    assert_eq!(s3.get(&absent)?, None);

    // A swapped object fails its integrity check instead of being served.
    {
        let mut objects = mock.objects.lock().unwrap_or_else(|e| e.into_inner());
        let key = format!(
            "/glassbox-test/org_a/blobs/{}/{}",
            &hashes[0][..2],
            hashes[0]
        );
        objects.insert(key, zstd::bulk::compress(b"forged content", 3)?);
    }
    match s3.get(&hashes[0]) {
        Err(e) => assert!(e.to_string().contains("integrity"), "{e}"),
        Ok(_) => panic!("a swapped object must not be served"),
    }
    Ok(())
}

#[test]
fn wrong_credentials_are_reported_without_leaking_the_response() -> R {
    let (_mock, endpoint) = start_mock()?;
    let s3 = S3Blobs::new(config(&endpoint, "wrong-secret"))?;
    let hash = glassbox_core::ids::sha256_hex(b"x");
    assert!(matches!(s3.put(&hash, b"x"), Err(Error::Blob(m)) if m.contains("403")));
    match s3.get(&hash) {
        Err(Error::Blob(m)) => {
            assert!(
                m.contains("403") && m.contains("SignatureDoesNotMatch"),
                "{m}"
            );
            assert!(!m.contains("<Message>"), "{m}");
        }
        other => panic!("expected a blob error, got {other:?}"),
    }
    Ok(())
}

#[test]
fn per_org_objects_are_encrypted_and_isolated() -> R {
    use glassbox_store::crypto::MasterKey;
    let (mock, endpoint) = start_mock()?;
    let master = MasterKey::from_hex(&MasterKey::generate_hex()?)?;
    let (a, _) = master.new_org_key("acme")?;
    let (b, _) = master.new_org_key("beta")?;
    let base = S3Blobs::new(config(&endpoint, SECRET))?;
    let acme = base.for_org("acme", Arc::new(a))?;
    let content = b"full tool output with a marker: PLAINTEXT-MARKER".repeat(20);
    let hash = glassbox_core::ids::sha256_hex(&content);
    acme.put(&hash, &content)?;
    assert_eq!(acme.get(&hash)?, Some(content.clone()));
    {
        let objects = mock.objects.lock().unwrap_or_else(|e| e.into_inner());
        let (key, body) = objects.iter().next().ok_or("one object")?;
        assert!(
            key.starts_with("/glassbox-test/org_a/org_acme/blobs/"),
            "{key}"
        );
        assert!(body.starts_with(b"GBE1"));
        assert!(!body.windows(17).any(|w| w == b"PLAINTEXT-MARKER:"));
    }
    // Another org (own prefix, own key) doesn't see it; moving the object
    // there doesn't help; a reader without a key is refused.
    let beta = base.for_org("beta", Arc::new(b))?;
    assert_eq!(beta.get(&hash)?, None);
    {
        let mut objects = mock.objects.lock().unwrap_or_else(|e| e.into_inner());
        let (key, body) = objects
            .iter()
            .next()
            .map(|(k, v)| (k.clone(), v.clone()))
            .ok_or("object")?;
        objects.insert(key.replace("org_acme", "org_beta"), body);
    }
    assert!(beta.get(&hash).is_err(), "another org's key can't open it");
    let plain = S3Blobs::new(S3Config {
        prefix: "org_a/org_acme/".into(),
        ..config(&endpoint, SECRET)
    })?;
    assert!(plain.get(&hash).is_err(), "no key, no content");
    Ok(())
}
