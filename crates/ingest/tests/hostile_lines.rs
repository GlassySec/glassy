//! The new agent parsers never panic on hostile or truncated input (a quick
//! local stand-in for the CI fuzz targets).

use std::path::Path;

use glassbox_ingest::adapters::{codex, cursor, gemini};

fn lines() -> Vec<Vec<u8>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut out = Vec::new();
    for dir in ["codex", "gemini", "cursor"] {
        let mut stack = vec![root.join(dir)];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Ok(bytes) = std::fs::read(&p) {
                    out.extend(bytes.split(|b| *b == b'\n').map(<[u8]>::to_vec));
                    out.push(bytes);
                }
            }
        }
    }
    out.extend(
        [
            &br#"{"type":"response_item","payload":{"type":"function_call","arguments":"{\"command\":[1,2,null]}","call_id":7}}"#[..],
            br#"{"id":"x","type":"gemini","toolCalls":[{"id":"t","args":null,"result":[{"functionResponse":{"response":42}}]}]}"#,
            br#"{"$set":{"messages":[{"id":1},{"id":"a","type":"user","content":[[[]]]}]}}"#,
            br#"{"role":"assistant","message":{"content":[{"type":"tool_use","input":"not an object"}]}}"#,
            br#"{"type":2,"toolFormerData":{"rawArgs":"{","result":{"a":[1]}},"thinking":7}"#,
            &[0xff, 0xfe, 0x00, b'{'],
            &[b'['; 10_000],
        ]
        .map(<[u8]>::to_vec),
    );
    out
}

#[test]
fn parsers_survive_hostile_and_truncated_lines() {
    for line in lines() {
        for cut in (0..=line.len()).step_by(line.len() / 16 + 1) {
            let b = &line[..cut];
            let _ = codex::fuzz_line(b);
            let _ = gemini::fuzz_line(b);
            let _ = cursor::fuzz_line(b);
        }
    }
}
