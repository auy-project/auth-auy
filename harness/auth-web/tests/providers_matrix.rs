//! Provedor OIDC de referência (Apple) com fixture determinística.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::significant_drop_tightening,
    reason = "testes de protocolo deterministicos usam fixtures e asserts"
)]

mod support;

use auth_auy::{AssuranceLevel, ProviderKind, VerifiedEmail};
use auth_auy_harness::{OidcProvider, ProviderError};
use support::{ACCESS, EMAIL, ISSUER, TokenOptions, config, exchange_with};

#[test]
fn apple_oidc_identity_is_aal2_and_preserves_verified_relay_email() {
    let provider = OidcProvider::new(config(ProviderKind::Apple)).unwrap();
    let identity =
        exchange_with(&provider, &TokenOptions::default(), Some(ISSUER), ACCESS).unwrap();
    assert_eq!(identity.provider(), ProviderKind::Apple);
    assert_eq!(identity.assurance().level(), AssuranceLevel::Aal2);
    assert_eq!(identity.email().map(VerifiedEmail::as_str), Some(EMAIL));
    let mut cfg = config(ProviderKind::Apple);
    cfg.assurance = AssuranceLevel::Aal3;
    assert_eq!(
        OidcProvider::new(cfg).unwrap_err(),
        ProviderError::InvalidConfiguration
    );
}
