//! Fixtures compile-fail/compile-pass da fronteira publica do nucleo.
#![allow(missing_docs, reason = "harness de teste")]

#[test]
fn ui_contract_fixtures() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/*.rs");
    cases.pass("tests/ui-pass/*.rs");
}
