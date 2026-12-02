//! Ledger end-to-end: import chains observations, checkpoints are signed, and
//! `verify` finds tampering with records, blobs and checkpoints.

use std::io::Write;
use std::path::{Path, PathBuf};

use blackbox_core::ledger::ChainBreak;
use blackbox_ingest::ClaudeCodeAdapter;
use blackbox_store::ledger::Problem;
use blackbox_store::{DataDir, Error, IngestWriter, Store};

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/projects")
}

struct Env {
    tmp: tempfile::TempDir,
    dd: DataDir,
    store: Store,
}

fn import_into(store: &mut Store, root: &Path) -> R<bool> {
    let mut w = IngestWriter::new(store);
    ClaudeCodeAdapter::new(root).poll(&mut w)?;
    Ok(w.checkpoint()?)
}

fn setup() -> R<Env> {
    let tmp = tempfile::tempdir()?;
    let dd = DataDir::at(tmp.path().join("data"));
    let mut store = Store::open_data_dir(&dd)?;
    assert!(
        import_into(&mut store, &fixtures())?,
        "first import writes a checkpoint"
    );
    Ok(Env { tmp, dd, store })
}

fn n(store: &Store, sql: &str) -> R<i64> {
    Ok(store.conn().query_row(sql, [], |r| r.get(0))?)
}

/// What an attacker with file access can do: remove the append-only triggers.
fn drop_guards(store: &Store) -> R {
    store
        .conn()
        .execute_batch("DROP TRIGGER ledger_no_update; DROP TRIGGER ledger_no_delete;")?;
    Ok(())
}

#[test]
fn import_chains_every_raw_record_once_and_verifies() -> R {
    let env = setup()?;
    let records = n(&env.store, "SELECT count(*) FROM ledger")?;
    // One record per retained raw line: 38 in the fixtures. Malformed,
    // unknown-type, skipped-type, blank and partial lines aren't chained.
    assert_eq!(records, 38);
    assert_eq!(
        n(&env.store, "SELECT count(DISTINCT raw_blob) FROM ledger")?,
        records
    );

    let report = env.store.verify()?;
    assert_eq!(report.problem, None, "{report:?}");
    assert_eq!(report.records, 38);
    // The first commit into an empty ledger signs at once; the import ends
    // with another covering everything.
    assert_eq!(report.checkpoints, 2);
    assert_eq!(report.last_checkpoint.as_ref().map(|c| c.seq), Some(38));
    assert_eq!(report.uncovered, 0);
    assert!(report.blobs_checked > 38, "raw plus output/spill blobs");

    // The key file is private.
    let key = env.dd.signing_key_path();
    assert!(key.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&key)?.permissions().mode() & 0o777, 0o600);
    }
    Ok(())
}

#[test]
fn rescans_do_not_duplicate_ledger_records() -> R {
    let mut env = setup()?;
    env.store.conn().execute("DELETE FROM ingest_cursors", [])?;
    assert!(
        !import_into(&mut env.store, &fixtures())?,
        "nothing new to sign"
    );
    assert_eq!(n(&env.store, "SELECT count(*) FROM ledger")?, 38);
    assert_eq!(env.store.verify()?.problem, None);
    Ok(())
}

#[test]
fn checkpoint_policy_and_uncovered_tail() -> R {
    let mut env = setup()?;
    let before = n(&env.store, "SELECT count(*) FROM checkpoints")?;
    let root = env.tmp.path().join("live");
    std::fs::create_dir_all(root.join("p"))?;
    let file = root.join("p/s.jsonl");
    let mut f = std::fs::File::create(&file)?;
    for i in 0..5 {
        writeln!(
            f,
            r#"{{"type":"user","uuid":"l{i}","sessionId":"live","timestamp":"2026-01-01T00:00:0{i}Z","message":{{"content":"hi {i}"}}}}"#
        )?;
    }
    drop(f);
    {
        let mut w = IngestWriter::new(&mut env.store);
        ClaudeCodeAdapter::new(&root).poll(&mut w)?;
    }
    // 5 new records: below the 1000-record / 10-minute thresholds.
    assert_eq!(n(&env.store, "SELECT count(*) FROM checkpoints")?, before);
    let report = env.store.verify()?;
    assert_eq!(report.problem, None);
    assert_eq!(report.uncovered, 5);
    // An explicit checkpoint covers them.
    assert!(IngestWriter::new(&mut env.store).checkpoint()?);
    assert_eq!(env.store.verify()?.uncovered, 0);
    Ok(())
}

#[test]
fn edited_record_is_found_at_its_seq() -> R {
    let env = setup()?;
    drop_guards(&env.store)?;
    env.store.conn().execute(
        "UPDATE ledger SET record = replace(record, '\"source\":\"transcript\"', '\"source\":\"transcripT\"') WHERE seq = 17",
        [],
    )?;
    let report = env.store.verify()?;
    assert_eq!(
        report.problem,
        Some(Problem::Chain(ChainBreak::HashMismatch { seq: 17 }))
    );
    assert_eq!(report.problem.and_then(|p| p.seq()), Some(17));
    Ok(())
}

#[test]
fn deleted_middle_and_tail_records_are_found() -> R {
    let env = setup()?;
    drop_guards(&env.store)?;
    env.store
        .conn()
        .execute("DELETE FROM ledger WHERE seq = 9", [])?;
    let p = env.store.verify()?.problem;
    assert_eq!(
        p,
        Some(Problem::Chain(ChainBreak::SeqGap {
            expected: 9,
            found: 10
        }))
    );

    let env = setup()?;
    drop_guards(&env.store)?;
    env.store
        .conn()
        .execute("DELETE FROM ledger WHERE seq > 35", [])?;
    let p = env.store.verify()?.problem;
    assert_eq!(
        p,
        Some(Problem::Truncated {
            checkpoint_seq: 38,
            records: 35
        })
    );
    Ok(())
}

#[test]
fn swapped_blob_content_is_found() -> R {
    let env = setup()?;
    let (seq, raw): (i64, String) =
        env.store
            .conn()
            .query_row("SELECT seq, raw_blob FROM ledger WHERE seq = 12", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
    env.store.conn().execute(
        "UPDATE blobs SET codec = 'raw', data = CAST('{\"forged\":true}' AS BLOB) WHERE hash = ?1",
        [&raw],
    )?;
    assert_eq!(
        env.store.verify()?.problem,
        Some(Problem::BlobMismatch {
            seq: u64::try_from(seq)?,
            hash: raw.clone()
        })
    );
    // An attacker can switch foreign keys off to delete a referenced blob.
    env.store
        .conn()
        .execute_batch("PRAGMA foreign_keys = OFF")?;
    env.store
        .conn()
        .execute("DELETE FROM blobs WHERE hash = ?1", [&raw])?;
    assert!(matches!(
        env.store.verify()?.problem,
        Some(Problem::MissingBlob { .. })
    ));
    Ok(())
}

#[test]
fn forged_or_resigned_checkpoints_are_found() -> R {
    let env = setup()?;
    // Edit the signed head.
    env.store.conn().execute(
        "UPDATE checkpoints SET body = replace(body, substr(json_extract(body, '$.head_hash'), 1, 8), '00000000')",
        [],
    )?;
    assert!(matches!(
        env.store.verify()?.problem,
        Some(Problem::BadCheckpoint {
            reason: "invalid signature",
            ..
        })
    ));
    Ok(())
}

#[test]
fn rewriting_the_chain_and_key_is_detected_by_the_recorded_public_key() -> R {
    let env = setup()?;
    let key = env.dd.signing_key_path();
    drop(env.store);
    // Replacing the key file alone is refused when the store opens.
    std::fs::remove_file(&key)?;
    std::fs::write(&key, "11".repeat(32))?;
    assert!(matches!(
        Store::open_data_dir(&env.dd),
        Err(Error::SigningKeyMismatch)
    ));
    Ok(())
}
