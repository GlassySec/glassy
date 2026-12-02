#![no_main]
// Any search string must parse or fail cleanly, never panic.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = glassbox_store::search::parse(s);
    }
});
