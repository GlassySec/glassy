#![no_main]
// Hostile hook payloads must never panic the spool importer.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = helmlock_ingest::adapters::claude_hook::parse_line("spool/fuzz.jsonl", 1, data);
});
