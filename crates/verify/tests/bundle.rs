//! Evidence bundles (Phase C, C9): a bundle exported by the store verifies
//! offline, and every kind of tampering is caught, even when the forger
//! re-signs with the device key (the chain and checkpoints still catch it).

use std::time::Instant;

use ed25519_dalek::Signer;
use helmlock_hooks::agents::AgentKind;
use helmlock_store::evidence::Scope;
use helmlock_store::{DataDir, IngestWriter, Store};
use serde_json::{Value, json};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Data {
    _tmp: tempfile::TempDir,
    dir: DataDir,
}

/// A session with two blocked actions (signed receipts) and a harmless one.
fn recorded() -> R<Data> {
    let tmp = tempfile::tempdir()?;
    let dir = DataDir::at(tmp.path().join("data"));
    // Opening the store creates the signing key the hook signs with.
    drop(Store::open_data_dir(&dir)?);
    std::fs::write(
        dir.root().join("rules.toml"),
        "[decisions]\n\"secret-read.ssh\" = \"block\"\n",
    )?;
    for (id, cmd) in [
        ("t1", "cat ~/.ssh/id_rsa"),
        ("t2", "ls -la"),
        ("t3", "cat ~/.ssh/id_ed25519"),
    ] {
        let p = json!({"session_id": "ev-1", "hook_event_name": "PreToolUse", "cwd": "/tmp/demo",
            "tool_name": "Bash", "tool_use_id": id, "tool_input": {"command": cmd}, "permission_mode": "default"});
        helmlock_hooks::run_for(
            AgentKind::ClaudeCode,
            &|_| None,
            Some(dir.root()),
            p.to_string().as_bytes(),
            1_790_000_000_000,
            Instant::now(),
        );
    }
    let mut store = Store::open_data_dir(&dir)?;
    {
        let mut w = IngestWriter::new(&mut store);
        helmlock_ingest::HookSpoolAdapter::new(dir.spool_dir()).poll(&mut w)?;
    }
    Ok(Data { _tmp: tmp, dir })
}

fn export(d: &Data) -> R<Value> {
    let mut store = Store::open_data_dir(&d.dir)?;
    Ok(store.evidence(&Scope::Session("ev-1".into()), 1_790_000_100_000)?)
}

/// What a forger with the device key could do: recompute every section
/// hash and re-sign the manifest.
fn resign(d: &Data, b: &mut Value) -> R {
    let key = helmlock_store::ledger::read_signing_key(&d.dir.signing_key_path()).ok_or("key")?;
    for name in ["ledger", "checkpoints", "receipts", "policies", "events"] {
        let c = helmlock_core::jcs::canonicalize(&b[name])?;
        b["manifest"]["sections"][name] = json!(helmlock_core::ids::sha256_hex(c.as_bytes()));
    }
    let signed = helmlock_core::jcs::canonicalize(&b["manifest"])?;
    b["signature"]["ed25519"] = json!(hex::encode(key.sign(signed.as_bytes()).to_bytes()));
    Ok(())
}

#[test]
fn an_exported_bundle_verifies() -> R {
    let d = recorded()?;
    let b = export(&d)?;
    let r = helmlock_verify::verify(&b).map_err(|e| e.to_string())?;
    assert!(r.records >= 3, "{r:?}");
    assert!(r.receipts >= 2 && r.signed_receipts >= 2, "{r:?}");
    assert!(r.checkpoints >= 1);
    assert_eq!(r.sessions, ["ev-1"]);
    Ok(())
}

#[test]
fn tampering_is_caught() -> R {
    let d = recorded()?;
    let good = export(&d)?;
    let fails = |b: &Value| helmlock_verify::verify(b).err().unwrap_or_default();

    // Edited after signing, without re-signing.
    let mut b = good.clone();
    b["events"] = json!([]);
    assert!(fails(&b).contains("changed after signing"), "{}", fails(&b));

    // A record edited and everything re-signed: the chain breaks.
    let mut b = good.clone();
    let rec = b["ledger"][0]["record"]
        .as_str()
        .unwrap_or("")
        .replace("\"ev-1\"", "\"ev-2\"");
    b["ledger"][0]["record"] = json!(rec);
    resign(&d, &mut b)?;
    assert!(fails(&b).contains("was modified"), "{}", fails(&b));

    // A record deleted from the middle, re-signed.
    let mut b = good.clone();
    if let Some(l) = b["ledger"].as_array_mut() {
        l.remove(1);
    }
    resign(&d, &mut b)?;
    assert!(fails(&b).contains("missing"), "{}", fails(&b));

    // A receipt rewritten (block → observe), re-signed.
    let mut b = good.clone();
    let line = b["receipts"][0]
        .as_str()
        .unwrap_or("")
        .replace("\"block\"", "\"observe\"");
    b["receipts"][0] = json!(line);
    resign(&d, &mut b)?;
    assert!(
        fails(&b).contains("isn't part of the chain"),
        "{}",
        fails(&b)
    );

    // Truncated: the last records dropped, the manifest adjusted, re-signed.
    let mut b = good.clone();
    let last = b["manifest"]["chain"]["last_seq"].as_u64().unwrap_or(0);
    if let Some(l) = b["ledger"].as_array_mut() {
        l.pop();
    }
    b["manifest"]["chain"]["last_seq"] = json!(last - 1);
    resign(&d, &mut b)?;
    assert!(
        fails(&b).contains("no signed checkpoint covers"),
        "{}",
        fails(&b)
    );

    // Another key altogether.
    let mut b = good.clone();
    let other = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    b["manifest"]["device_key"] = json!(hex::encode(other.verifying_key().as_bytes()));
    assert!(!fails(&b).is_empty());
    Ok(())
}

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample-bundle.json"
);

/// Regenerate the committed fixture (synthetic): `cargo test -p
/// helmlock-verify -- --ignored write_fixture`.
#[test]
#[ignore]
fn write_fixture() -> R {
    let d = recorded()?;
    let b = export(&d)?;
    std::fs::create_dir_all(std::path::Path::new(FIXTURE).parent().ok_or("dir")?)?;
    std::fs::write(FIXTURE, serde_json::to_string_pretty(&b)?)?;
    Ok(())
}

/// The fixture `verify.html` is tested against (web/src) verifies here too.
#[test]
fn the_committed_fixture_verifies() -> R {
    let b: Value = serde_json::from_str(&std::fs::read_to_string(FIXTURE)?)?;
    helmlock_verify::verify(&b).map_err(|e| e.to_string())?;
    Ok(())
}

/// A bundle exported before the rename (format `glassbox-evidence`) still
/// verifies (docs/RENAMING.md); `verify.html` is checked against it too.
#[test]
fn bundles_from_before_the_rename_verify() -> R {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/legacy-glassbox-bundle.json"
    );
    let b: Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    assert_eq!(b["manifest"]["format"], "glassbox-evidence");
    helmlock_verify::verify(&b).map_err(|e| e.to_string())?;
    Ok(())
}

/// `verify.html`'s CSP pins its one script by hash.
#[test]
fn verify_html_csp_pins_its_script() -> R {
    use sha2::Digest;
    let html = include_str!("../verify.html");
    let start = html.find("<script>").ok_or("script")? + "<script>".len();
    let end = html.find("</script>").ok_or("script end")?;
    let digest = sha2::Sha256::digest(&html.as_bytes()[start..end]);
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in digest.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            b64.push(if i <= chunk.len() {
                T[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    assert!(
        html.contains(&format!("script-src 'sha256-{b64}'")),
        "regenerate the CSP hash"
    );
    assert!(
        !html.contains("http://") && !html.contains("https://"),
        "no network"
    );
    Ok(())
}
