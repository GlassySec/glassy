#![no_main]
// Hostile cursor transcript content must never panic the importer.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = glassbox_ingest::adapters::cursor::fuzz_line(data);
});
