#![no_main]
// The risk engine's shell lexer sees attacker-controlled commands.
use helmlock_core::shell::{Flavor, split};
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = split(s, Flavor::Posix);
        let _ = split(s, Flavor::PowerShell);
    }
});
