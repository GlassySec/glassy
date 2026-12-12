#![no_main]
// Hostile codex transcript content must never panic the importer.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = helmlock_ingest::adapters::codex::fuzz_line(data);
});
