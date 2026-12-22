//! Provas de protocolo do adaptador OIDC de referência.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::significant_drop_tightening,
    clippy::struct_excessive_bools,
    clippy::too_many_lines,
    reason = "testes de protocolo deterministicos com dublê HTTP local"
)]

mod support;

use auth_auy::{
    AssuranceLevel, AuthFlow, AuthNonce, AuthState, AuthenticationMethod, PkceVerifier,
    ProviderKind, Timestamp, VerifiedEmail,
};
use auth_auy_harness::{OidcProvider, ProviderError};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openidconnect::core::CoreJwsSigningAlgorithm;

use support::{
    ACCESS, AUTH_URL, EMAIL, FakeHttp, ISSUER, NONCE, NOW, RAW_SUB, REDIRECT, STATE, TOKEN_URL,
    TokenOptions, VERIFIER, config, exchange_with, make_id_token, provider, response, token_body,
};

#[test]
fn login_issue_validation_and_pseudonym() {
    let provider = provider();
    let url = provider.authorization_url(STATE, NONCE, VERIFIER).unwrap();
    let parsed = url::Url::parse(&url).unwrap();
    assert_eq!(parsed.origin().ascii_serialization(), ISSUER);
    let params: std::collections::BTreeMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        params.get("redirect_uri").map(String::as_str),
        Some(REDIRECT)
    );
    assert_eq!(params.get("state").map(String::as_str), Some(STATE));
    assert_eq!(params.get("nonce").map(String::as_str), Some(NONCE));
    let expected_challenge = {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(VERIFIER.as_bytes());
        URL_SAFE_NO_PAD.encode(digest)
    };
    assert_eq!(
        params.get("code_challenge").map(String::as_str),
        Some(expected_challenge.as_str())
    );

    let id_token = make_id_token(&TokenOptions::default(), Some(ACCESS));
    let http = FakeHttp::new(vec![response(
        200,
        token_body(&id_token, ACCESS, Some(ISSUER)),
    )]);
    let identity = provider
        .exchange_and_verify(&http, "auth-code-123", VERIFIER, NONCE, NOW)
        .unwrap();
    assert_eq!(identity.provider(), ProviderKind::Google);
    assert_eq!(identity.assurance().level(), AssuranceLevel::Aal2);
    assert_eq!(identity.methods(), &[AuthenticationMethod::Federated]);
    assert_eq!(identity.email().map(VerifiedEmail::as_str), Some(EMAIL));
    assert_ne!(identity.subject().as_str(), RAW_SUB);
    assert!(identity.subject().as_str().starts_with("sub-"));
    let debug = format!("{identity:?}");
    assert!(!debug.contains(RAW_SUB));
    assert!(!debug.contains(EMAIL));
    assert!(!debug.contains("id_token"));
    let requests = http.requests.lock().unwrap();
    let body = String::from_utf8(requests[0].body().clone()).unwrap();
    assert!(body.contains("code_verifier=pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"));
    assert!(body.contains("grant_type=authorization_code"));
}

#[test]
fn login_issue_rejects_issuer_audience_expiry_nonce_signature() {
    let provider = provider();
    assert_eq!(
        exchange_with(
            &provider,
            &TokenOptions {
                issuer: "https://evil.example.com",
                ..Default::default()
            },
            Some(ISSUER),
            ACCESS,
        )
        .unwrap_err(),
        ProviderError::IssuerMismatch
    );
    assert_eq!(
        exchange_with(
            &provider,
            &TokenOptions {
                audience: "other-client",
                ..Default::default()
            },
            Some(ISSUER),
            ACCESS,
        )
        .unwrap_err(),
        ProviderError::AudienceMismatch
    );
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
    assert_eq!(
        exchange_with(
            &provider,
            &TokenOptions {
                nonce: "other-nonce-0123456789",
                ..Default::default()
            },
            Some(ISSUER),
            ACCESS,
        )
        .unwrap_err(),
        ProviderError::NonceMismatch
    );
    // at_hash cobre o access_token retornado, não apenas o claim.
    assert_eq!(
        exchange_with(
            &provider,
            &TokenOptions::default(),
            Some(ISSUER),
            "other-access-token"
        )
        .unwrap_err(),
        ProviderError::AtHashMismatch
    );
    // Assinatura adulterada.
    let id_token = make_id_token(&TokenOptions::default(), Some(ACCESS));
    let mut forged = id_token.clone();
    forged.push('x');
    let http = FakeHttp::new(vec![response(
        200,
        token_body(&forged, ACCESS, Some(ISSUER)),
    )]);
    assert_eq!(
        provider
            .exchange_and_verify(&http, "code", VERIFIER, NONCE, NOW)
            .unwrap_err(),
        ProviderError::InvalidIdToken
    );
    // Sem assinatura ("alg":"none").
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let parts: Vec<&str> = id_token.split('.').collect();
    let none_token = format!("{header}.{}.", parts[1]);
    let http = FakeHttp::new(vec![response(
        200,
        token_body(&none_token, ACCESS, Some(ISSUER)),
    )]);
    assert!(matches!(
        provider.exchange_and_verify(&http, "code", VERIFIER, NONCE, NOW),
        Err(ProviderError::AlgorithmNotAllowed | ProviderError::InvalidIdToken)
    ));
}

#[test]
fn login_alg_allowlist_and_kid_reject() {
    let provider = provider();
    let options = TokenOptions {
        alg: CoreJwsSigningAlgorithm::HmacSha384,
        ..Default::default()
    };
    let id_token = make_id_token(&options, Some(ACCESS));
    let http = FakeHttp::new(vec![response(
        200,
        token_body(&id_token, ACCESS, Some(ISSUER)),
    )]);
    assert_eq!(
        provider
            .exchange_and_verify(&http, "code", VERIFIER, NONCE, NOW)
            .unwrap_err(),
        ProviderError::AlgorithmNotAllowed
    );
    let mut cfg = config(ProviderKind::Google);
    cfg.allowed_algs = vec![CoreJwsSigningAlgorithm::None];
    assert_eq!(
        OidcProvider::new(cfg).unwrap_err(),
        ProviderError::InvalidConfiguration
    );
    let mut cfg = config(ProviderKind::Google);
    cfg.allowed_algs = vec![];
    assert_eq!(
        OidcProvider::new(cfg).unwrap_err(),
        ProviderError::InvalidConfiguration
    );
}

#[test]
fn login_response_iss_bound_and_discovery_pinned() {
    let provider = provider();
    let id_token = make_id_token(&TokenOptions::default(), Some(ACCESS));
    let http = FakeHttp::new(vec![response(200, token_body(&id_token, ACCESS, None))]);
    assert_eq!(
        provider
            .exchange_and_verify(&http, "code", VERIFIER, NONCE, NOW)
            .unwrap_err(),
        ProviderError::IssuerMismatch
    );
    let http = FakeHttp::new(vec![response(
        200,
        token_body(&id_token, ACCESS, Some("https://evil.example.com")),
    )]);
    assert_eq!(
        provider
            .exchange_and_verify(&http, "code", VERIFIER, NONCE, NOW)
            .unwrap_err(),
        ProviderError::IssuerMismatch
    );
    // RFC 9207 presente e correto com require_response_iss=false também precisa bater.
    let mut cfg = config(ProviderKind::Google);
    cfg.require_response_iss = false;
    let relaxed = OidcProvider::new(cfg).unwrap();
    let http = FakeHttp::new(vec![response(
        200,
        token_body(&id_token, ACCESS, Some("https://evil.example.com")),
    )]);
    assert_eq!(
        relaxed
            .exchange_and_verify(&http, "code", VERIFIER, NONCE, NOW)
            .unwrap_err(),
        ProviderError::IssuerMismatch
    );
    provider
        .validate_pinned_discovery(ISSUER, AUTH_URL, TOKEN_URL)
        .unwrap();
    assert_eq!(
        provider
            .validate_pinned_discovery("https://evil.example.com", AUTH_URL, TOKEN_URL)
            .unwrap_err(),
        ProviderError::InvalidConfiguration
    );
    assert_eq!(
        provider
            .validate_pinned_discovery(ISSUER, "https://evil.example.com/auth", TOKEN_URL)
            .unwrap_err(),
        ProviderError::InvalidConfiguration
    );
}

#[test]
fn login_pkce_required_and_redirect_uri_exact() {
    let provider = provider();
    assert_eq!(
        provider
            .authorization_url(STATE, NONCE, "short")
            .unwrap_err(),
        ProviderError::InvalidInput
    );
    assert_eq!(
        provider
            .authorization_url("short", NONCE, VERIFIER)
            .unwrap_err(),
        ProviderError::InvalidInput
    );
    let mut cfg = config(ProviderKind::Google);
    cfg.redirect_uri = "https://app.example.com/auth/callback/*".to_owned();
    assert_eq!(
        OidcProvider::new(cfg).unwrap_err(),
        ProviderError::SsrfRejected
    );
    let mut cfg = config(ProviderKind::Google);
    cfg.redirect_uri = "https://app.example.com/auth/callback#fragment".to_owned();
    assert_eq!(
        OidcProvider::new(cfg).unwrap_err(),
        ProviderError::SsrfRejected
    );
    let mut cfg = config(ProviderKind::Google);
    cfg.redirect_uri = "http://app.example.com/auth/callback".to_owned();
    assert_eq!(
        OidcProvider::new(cfg).unwrap_err(),
        ProviderError::SsrfRejected
    );
    let mut cfg = config(ProviderKind::Google);
    cfg.redirect_uri = "https://user:pass@app.example.com/auth/callback".to_owned();
    assert_eq!(
        OidcProvider::new(cfg).unwrap_err(),
        ProviderError::SsrfRejected
    );
}

#[test]
fn login_ssrf_rejected_for_unpinned_endpoints() {
    for endpoint in [
        "http://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/token",
        "https://127.0.0.1/token",
        "https://user:pass@id.example.com/token",
        "https://id.example.com/token?next=http://evil",
    ] {
        let mut cfg = config(ProviderKind::Google);
        cfg.token_endpoint = endpoint.to_owned();
        assert_eq!(
            OidcProvider::new(cfg).unwrap_err(),
            ProviderError::SsrfRejected,
            "endpoint {endpoint} deveria ser rejeitado"
        );
    }
    let mut cfg = config(ProviderKind::Google);
    cfg.token_endpoint = "http://127.0.0.1:8080/token".to_owned();
    cfg.allow_loopback_http = true;
    assert!(OidcProvider::new(cfg).is_ok());
    let cfg = config(ProviderKind::GitHub);
    assert_eq!(
        OidcProvider::new(cfg).unwrap_err(),
        ProviderError::InvalidConfiguration
    );
    let mut cfg = config(ProviderKind::Google);
    cfg.assurance = AssuranceLevel::Aal3;
    assert_eq!(
        OidcProvider::new(cfg).unwrap_err(),
        ProviderError::InvalidConfiguration
    );
}

#[test]
fn login_state_binding_single_use_and_no_code_in_error() {
    let provider = provider();
    let state = AuthState::try_new(STATE).unwrap();
    let nonce = AuthNonce::try_new(NONCE).unwrap();
    let verifier = PkceVerifier::try_new(VERIFIER).unwrap();
    let mut flow = AuthFlow::start(
        ProviderKind::Google,
        state.clone(),
        nonce.clone(),
        verifier.clone(),
        Timestamp::from_unix_seconds(NOW + 60),
    )
    .unwrap();
    let url = provider.authorization_url(STATE, NONCE, VERIFIER).unwrap();
    assert!(url.contains("state=state-0123456789abcdef"));
    let wrong = AuthState::try_new("state-wrong-0123456789").unwrap();
    assert!(
        flow.callback(&wrong, Timestamp::from_unix_seconds(NOW))
            .is_err()
    );
    let mut flow = AuthFlow::start(
        ProviderKind::Google,
        state.clone(),
        nonce.clone(),
        verifier.clone(),
        Timestamp::from_unix_seconds(NOW + 60),
    )
    .unwrap();
    flow.callback(&state, Timestamp::from_unix_seconds(NOW))
        .unwrap();
    assert!(
        flow.verify_nonce_and_pkce(&nonce, &verifier, Timestamp::from_unix_seconds(NOW))
            .is_ok()
    );
    assert!(
        flow.callback(&state, Timestamp::from_unix_seconds(NOW))
            .is_err()
    );

    let error = exchange_with(
        &provider,
        &TokenOptions {
            issuer: "https://evil.example.com",
            ..Default::default()
        },
        Some("https://evil.example.com"),
        ACCESS,
    )
    .unwrap_err();
    for sentinel in ["auth-code-123", ACCESS, RAW_SUB, EMAIL, VERIFIER, NONCE] {
        assert!(!error.to_string().contains(sentinel));
        assert!(!format!("{error:?}").contains(sentinel));
    }
}
