//! A throwaway Postgres for tests (shared by the store and server test
//! suites via `#[path]`). Uses `GLASSBOX_TEST_PG_URL` (CI service) or the
//! dev container's binaries (a server in a temp dir on a unix socket).
//! Without either, tests skip, unless `GLASSBOX_REQUIRE_PG=1`.

use std::path::PathBuf;
use std::process::Command;

pub type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub struct Pg {
    pub url: String,
    dir: Option<(tempfile::TempDir, PathBuf)>,
}

impl Drop for Pg {
    fn drop(&mut self) {
        if let Some((d, bin)) = &self.dir {
            let _ = Command::new(bin.join("pg_ctl"))
                .args(["-D"])
                .arg(d.path().join("data"))
                .args(["stop", "-m", "immediate", "-w"])
                .output();
        }
    }
}

pub fn start_pg() -> R<Option<Pg>> {
    if let Ok(url) = std::env::var("GLASSBOX_TEST_PG_URL") {
        return Ok(Some(Pg { url, dir: None }));
    }
    let bin = std::fs::read_dir("/usr/lib/postgresql")
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().join("bin"))
        .find(|b| b.join("initdb").exists());
    let Some(bin) = bin else {
        if std::env::var("GLASSBOX_REQUIRE_PG").as_deref() == Ok("1") {
            return Err("GLASSBOX_REQUIRE_PG=1 but no Postgres is available".into());
        }
        eprintln!("skipping: no Postgres (set GLASSBOX_TEST_PG_URL or install postgresql)");
        return Ok(None);
    };
    let d = tempfile::tempdir()?;
    let data = d.path().join("data");
    let out = Command::new(bin.join("initdb"))
        .arg("-D")
        .arg(&data)
        .args(["-U", "glassbox", "--auth=trust", "-E", "UTF8", "--locale=C"])
        .output()?;
    if !out.status.success() {
        return Err(format!("initdb: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    let sock = d.path().to_string_lossy().into_owned();
    let out = Command::new(bin.join("pg_ctl"))
        .arg("-D")
        .arg(&data)
        .arg("-o")
        .arg(format!("-k {sock} -c listen_addresses='' -p 5432"))
        .arg("-l")
        .arg(d.path().join("log"))
        .args(["start", "-w"])
        .output()?;
    if !out.status.success() {
        return Err(format!("pg_ctl: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(Some(Pg {
        url: format!("host={sock} port=5432 user=glassbox dbname=postgres"),
        dir: Some((d, bin)),
    }))
}
