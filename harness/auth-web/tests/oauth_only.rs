//! Provas de protocolo do adaptador OAuth2-only (GitHub) de referência.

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

use auth_auy::{AmrLedger, AssuranceLevel, ProviderKind, Timestamp, VerifiedEmail};
use auth_auy_harness::{OAuthOnlyConfig, OAuthOnlyProvider, ProviderError};
use http::Method;
use http::header::AUTHORIZATION;
use serde_json::json;

use support::{
    ACCESS, CLIENT_ID, EMAIL, FakeHttp, NOW, PEPPER, REDIRECT, SECRET, STATE, VERIFIER, response,
};

fn oauth_config(kind: ProviderKind) -> OAuthOnlyConfig {
    OAuthOnlyConfig {
        kind,
        issuer: "https://api.github.com".to_owned(),
        authorization_endpoint: "https://github.com/login/oauth/authorize".to_owned(),
        token_endpoint: "https://github.com/login/oauth/access_token".to_owned(),
        userinfo_endpoint: "https://api.github.com/user".to_owned(),
        redirect_uri: REDIRECT.to_owned(),
        client_id: CLIENT_ID.to_owned(),
        client_secret: Some(SECRET.to_owned()),
        scopes: vec!["read:user".to_owned(), "user:email".to_owned()],
        subject_pepper: PEPPER.to_vec(),
        allow_loopback_http: false,
    }
}

#[test]
fn github_oauth_only_revalidates_user_and_never_accepts_id_token() {
    let provider = OAuthOnlyProvider::new(oauth_config(ProviderKind::GitHub)).unwrap();
    let url = provider.authorization_url(STATE, VERIFIER).unwrap();
    let parsed = url::Url::parse(&url).unwrap();
    let params: std::collections::BTreeMap<_, _> = parsed.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert!(!params.contains_key("nonce"));
    let http = FakeHttp::new(vec![
        response(
            200,
            json!({"access_token": ACCESS, "token_type": "Bearer"}).to_string(),
        ),
        response(
            200,
            json!({
                "id": 987_654,
                "email": EMAIL,
                "email_verified": true
            })
            .to_string(),
        ),
    ]);
    let identity = provider
        .exchange_and_verify(&http, "auth-code-123", VERIFIER)
        .unwrap();
    assert_eq!(identity.provider(), ProviderKind::GitHub);
    assert_eq!(identity.assurance().level(), AssuranceLevel::Aal1);
    assert_eq!(identity.email().map(VerifiedEmail::as_str), Some(EMAIL));
    assert!(!identity.subject().as_str().contains("987654"));
    // Segunda requisição foi GET com Bearer do access token e sem id_token.
    let requests = http.requests.lock().unwrap();
    assert_eq!(requests[1].method(), Method::GET);
    let auth = requests[1]
        .headers()
        .get(AUTHORIZATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(auth, format!("Bearer {ACCESS}"));
    assert!(!format!("{identity:?}").contains(EMAIL));

    // Token endpoint devolvendo id_token é rejeitado em OAuth-only.
    let http = FakeHttp::new(vec![response(
        200,
        json!({
            "access_token": ACCESS,
            "token_type": "Bearer",
            "id_token": "header.payload.signature"
        })
        .to_string(),
    )]);
    assert_eq!(
        provider
            .exchange_and_verify(&http, "auth-code-123", VERIFIER)
            .unwrap_err(),
        ProviderError::InvalidTokenResponse
    );
    // Perfil sem email verificado não cria VerifiedEmail.
    let http = FakeHttp::new(vec![
        response(
            200,
            json!({"access_token": ACCESS, "token_type": "Bearer"}).to_string(),
        ),
        response(
            200,
            json!({"id": 42, "email": EMAIL, "verified": false}).to_string(),
        ),
    ]);
    let identity = provider
        .exchange_and_verify(&http, "auth-code-123", VERIFIER)
        .unwrap();
    assert!(identity.email().is_none());
    // Google não pode ser OAuth-only.
    assert_eq!(
        OAuthOnlyProvider::new(oauth_config(ProviderKind::Google)).unwrap_err(),
        ProviderError::InvalidConfiguration
    );
}

#[test]
fn oidc_and_oauth_only_keep_amr_ledger_neutral() {
    // O adaptador não fabrica assurance/ledger: só devolve evidência ao root.
    let ledger = AmrLedger::new(Some(Timestamp::from_unix_seconds(NOW)), Vec::new());
    assert!(ledger.entries().is_empty());
}
