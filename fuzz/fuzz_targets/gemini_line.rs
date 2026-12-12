#![no_main]
// Hostile gemini transcript content must never panic the importer.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = helmlock_ingest::adapters::gemini::fuzz_line(data);
});
