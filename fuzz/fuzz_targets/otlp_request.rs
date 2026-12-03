#![no_main]
// The local OTLP receiver decodes untrusted protobuf and JSON.
use glassbox_ingest::otlp::{Signal, decode_protobuf, parse_line, spool_lines};
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    for signal in [Signal::Traces, Signal::Logs] {
        let decoded = decode_protobuf(signal, data)
            .or_else(|| serde_json::from_slice(data).ok());
        if let Some(req) = decoded {
            for line in spool_lines(signal, &req, 0) {
                let _ = parse_line("otlp/fuzz.jsonl", 1, &line);
            }
        }
    }
});
