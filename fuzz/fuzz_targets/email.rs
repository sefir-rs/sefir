#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = std::str::from_utf8(data) else {
        return;
    };
    if sefir_core::is_valid_email(value) {
        assert!(value.len() <= 254);
        assert!(value.is_ascii());
        assert_eq!(value.matches('@').count(), 1);
        assert!(!value.chars().any(char::is_whitespace));
        assert!(!value.chars().any(char::is_control));
    }
});
