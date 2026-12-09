//! `glassbox-verify <bundle.json>`: check a glassbox evidence bundle
//! offline. Exit code 0 when it verifies, 1 when it doesn't, 2 on bad usage.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path] = args.as_slice() else {
        eprintln!("usage: glassbox-verify <evidence.json>");
        return ExitCode::from(2);
    };
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("can't read {path}: {e}");
            return ExitCode::from(2);
        }
    };
    let bundle: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{path} isn't JSON: {e}");
            return ExitCode::FAILURE;
        }
    };
    match glassbox_verify::verify(&bundle) {
        Ok(r) => {
            println!(
                "VERIFIED: ledger records {}..{} ({} records), {} checkpoints, {} receipts ({} signed), {} events.",
                r.first_seq,
                r.last_seq,
                r.records,
                r.checkpoints,
                r.receipts,
                r.signed_receipts,
                r.events
            );
            println!(
                "Signed by device key {}; compare this id with the one you expect.",
                r.key_id
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("NOT VERIFIED: {e}");
            ExitCode::FAILURE
        }
    }
}
