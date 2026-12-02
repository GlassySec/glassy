#![no_main]
// Hostile transcript lines must never panic the importer.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = glassbox_ingest::adapters::claude_code::fuzz_line(data);
});
