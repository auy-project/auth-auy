//! Provas de claims, e-mail, `nbf`, respostas e erros genéricos do adaptador OIDC.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::significant_drop_tightening,
    clippy::too_many_lines,
    reason = "testes de protocolo deterministicos com dublê HTTP local"
)]

mod support;

use auth_auy::ProviderKind;
use auth_auy_harness::{OidcProvider, ProviderError};
use serde_json::json;

use support::{
    ACCESS, CLIENT_ID, FakeHttp, ISSUER, NONCE, NOW, TokenOptions, VERIFIER, config, exchange_with,
    provider, response,
};

#[test]
fn login_email_verified_only_and_multi_audience_azp() {
    let provider = provider();
    let identity = exchange_with(
        &provider,
        &TokenOptions {
            email_verified: false,
            ..Default::default()
        },
        Some(ISSUER),
        ACCESS,
    )
    .unwrap();
    assert!(identity.email().is_none());

    assert_eq!(
        exchange_with(
            &provider,
            &TokenOptions {
                extra_audience: true,
                ..Default::default()
            },
            Some(ISSUER),
            ACCESS,
        )
        .unwrap_err(),
        ProviderError::AudienceMismatch
    );
    // Mesmo com azp correto, audiência extra não confiada continua rejeitada.
    assert_eq!(
        exchange_with(
            &provider,
            &TokenOptions {
                extra_audience: true,
                azp: Some(CLIENT_ID),
                ..Default::default()
            },
            Some(ISSUER),
            ACCESS,
        )
        .unwrap_err(),
        ProviderError::AudienceMismatch
    );
    let mut cfg = config(ProviderKind::Google);
    cfg.trusted_audiences = vec!["other-audience".to_owned()];
    let trusted = OidcProvider::new(cfg).unwrap();
    let with_azp = exchange_with(
        &trusted,
        &TokenOptions {
            extra_audience: true,
            azp: Some(CLIENT_ID),
            ..Default::default()
        },
        Some(ISSUER),
        ACCESS,
    )
    .unwrap();
    assert_eq!(with_azp.provider(), ProviderKind::Google);
    assert_eq!(
        exchange_with(
            &provider,
            &TokenOptions {
                azp: Some("other-azp"),
                ..Default::default()
            },
            Some(ISSUER),
            ACCESS,
        )
        .unwrap_err(),
        ProviderError::AudienceMismatch
    );
}

#[test]
fn login_nbf_and_skew_bounded() {
    let provider = provider();
    assert_eq!(
        exchange_with(
            &provider,
            &TokenOptions {
                nbf: Some(NOW + 31),
                ..Default::default()
            },
            Some(ISSUER),
            ACCESS,
        )
        .unwrap_err(),
        ProviderError::TokenExpired
    );
    let within = exchange_with(
        &provider,
        &TokenOptions {
            nbf: Some(NOW + 30),
            ..Default::default()
        },
        Some(ISSUER),
        ACCESS,
    )
    .unwrap();
    assert_eq!(within.provider(), ProviderKind::Google);
    // exp dentro do skew é aceito; além do skew, não.
    let within_exp = exchange_with(
        &provider,
        &TokenOptions {
            exp: NOW - 29,
            ..Default::default()
        },
        Some(ISSUER),
        ACCESS,
    )
    .unwrap();
    assert_eq!(within_exp.provider(), ProviderKind::Google);
    assert_eq!(
        exchange_with(
            &provider,
            &TokenOptions {
                exp: NOW - 31,
                ..Default::default()
            },
            Some(ISSUER),
            ACCESS,
        )
        .unwrap_err(),
        ProviderError::TokenExpired
    );
}

#[test]
fn login_token_endpoint_errors_are_generic() {
    let provider = provider();
    let http = FakeHttp::new(vec![response(
        400,
        "{\"error\":\"invalid_grant\"}".to_owned(),
    )]);
    assert_eq!(
        provider
            .exchange_and_verify(&http, "auth-code-123", VERIFIER, NONCE, NOW)
            .unwrap_err(),
        ProviderError::TokenEndpointRejected
    );
    let http = FakeHttp::new(vec![response(200, "not-json".to_owned())]);
    assert_eq!(
        provider
            .exchange_and_verify(&http, "auth-code-123", VERIFIER, NONCE, NOW)
            .unwrap_err(),
        ProviderError::InvalidTokenResponse
    );
    // Resposta sem id_token.
    let http = FakeHttp::new(vec![response(
        200,
        json!({"access_token": ACCESS, "token_type": "Bearer"}).to_string(),
    )]);
    assert_eq!(
        provider
            .exchange_and_verify(&http, "auth-code-123", VERIFIER, NONCE, NOW)
            .unwrap_err(),
        ProviderError::InvalidTokenResponse
    );
}
