//! Compile-fail tests that keep macro diagnostics clear and actionable.

#[test]
fn macro_diagnostics_are_clear() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/*.rs");
}
