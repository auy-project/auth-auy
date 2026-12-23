//! Fixtures e dublê HTTP determinísticos dos testes de protocolo de provedores.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::missing_const_for_fn,
    clippy::significant_drop_tightening,
    clippy::struct_excessive_bools,
    reason = "fixtures deterministicas compartilhadas pelos testes de protocolo"
)]

use std::io;
use std::sync::Mutex;

use auth_auy::{AssuranceLevel, ProviderKind, VerifiedIdentity};
use auth_auy_harness::{OidcProvider, OidcProviderConfig, ProviderError};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use oauth2::{HttpRequest, HttpResponse, SyncHttpClient};
use openidconnect::core::{
    CoreHmacKey, CoreIdToken, CoreIdTokenClaims, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
};
use openidconnect::{
    AccessToken, Audience, ClientId, EmptyAdditionalClaims, EndUserEmail, IssuerUrl, Nonce,
    StandardClaims, SubjectIdentifier,
};
use serde_json::{Value, json};

pub mod adapters;

pub const NOW: u64 = 1_700_000_000;
pub const ISSUER: &str = "https://id.example.com";
pub const AUTH_URL: &str = "https://id.example.com/authorize";
pub const TOKEN_URL: &str = "https://id.example.com/token";
pub const REDIRECT: &str = "https://app.example.com/auth/callback";
pub const CLIENT_ID: &str = "client-123";
pub const SECRET: &str = "0123456789abcdef0123456789abcdef";
pub const PEPPER: &[u8] = b"harness-pseudonym-pepper-0123456789";
pub const RAW_SUB: &str = "raw-provider-subject-sentinel";
pub const EMAIL: &str = "user@example.invalid";
pub const STATE: &str = "state-0123456789abcdef";
pub const NONCE: &str = "nonce-0123456789abcdef";
pub const VERIFIER: &str = "pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
pub const ACCESS: &str = "access-token-sentinel";

fn ts(secs: u64) -> DateTime<Utc> {
    DateTime::from_timestamp(i64::try_from(secs).unwrap(), 0).unwrap()
}

pub fn config(kind: ProviderKind) -> OidcProviderConfig {
    OidcProviderConfig {
        kind,
        issuer: ISSUER.to_owned(),
        authorization_endpoint: AUTH_URL.to_owned(),
        token_endpoint: TOKEN_URL.to_owned(),
        jwks: CoreJsonWebKeySet::new(vec![]),
        redirect_uri: REDIRECT.to_owned(),
        client_id: CLIENT_ID.to_owned(),
        client_secret: Some(SECRET.to_owned()),
        scopes: vec!["email".to_owned(), "profile".to_owned()],
        trusted_audiences: vec![],
        allowed_algs: vec![CoreJwsSigningAlgorithm::HmacSha256],
        assurance: AssuranceLevel::Aal2,
        subject_pepper: PEPPER.to_vec(),
        clock_skew_secs: 30,
        require_response_iss: true,
        allow_loopback_http: false,
    }
}

pub fn provider() -> OidcProvider {
    OidcProvider::new(config(ProviderKind::Google)).unwrap()
}

pub struct TokenOptions<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub nonce: &'a str,
    pub subject: &'a str,
    pub email: &'a str,
    pub email_verified: bool,
    pub iat: u64,
    pub exp: u64,
    pub alg: CoreJwsSigningAlgorithm,
    pub azp: Option<&'a str>,
    pub extra_audience: bool,
    pub nbf: Option<u64>,
    pub with_at_hash: bool,
}

impl Default for TokenOptions<'_> {
    fn default() -> Self {
        Self {
            issuer: ISSUER,
            audience: CLIENT_ID,
            nonce: NONCE,
            subject: RAW_SUB,
            email: EMAIL,
            email_verified: true,
            iat: NOW - 10,
            exp: NOW + 300,
            alg: CoreJwsSigningAlgorithm::HmacSha256,
            azp: None,
            extra_audience: false,
            nbf: None,
            with_at_hash: true,
        }
    }
}

pub fn make_id_token(options: &TokenOptions<'_>, access_token: Option<&str>) -> String {
    let key = CoreHmacKey::new(SECRET.as_bytes().to_vec());
    let mut audiences = vec![Audience::new(options.audience.to_owned())];
    if options.extra_audience {
        audiences.push(Audience::new("other-audience".to_owned()));
    }
    let standard = StandardClaims::new(SubjectIdentifier::new(options.subject.to_owned()))
        .set_email(Some(EndUserEmail::new(options.email.to_owned())))
        .set_email_verified(Some(options.email_verified));
    let mut claims = CoreIdTokenClaims::new(
        IssuerUrl::new(options.issuer.to_owned()).unwrap(),
        audiences,
        ts(options.exp),
        ts(options.iat),
        standard,
        EmptyAdditionalClaims {},
    )
    .set_nonce(Some(Nonce::new(options.nonce.to_owned())));
    if let Some(azp) = options.azp {
        claims = claims.set_authorized_party(Some(ClientId::new(azp.to_owned())));
    }
    let access = access_token.map(|token| AccessToken::new(token.to_owned()));
    let token = CoreIdToken::new(
        claims,
        &key,
        options.alg.clone(),
        if options.with_at_hash {
            access.as_ref()
        } else {
            None
        },
        None,
    )
    .unwrap();
    let encoded = token.to_string();
    if let Some(nbf) = options.nbf {
        use openidconnect::PrivateSigningKey;
        let parts: Vec<&str> = encoded.split('.').collect();
        let payload = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        let mut value: Value = serde_json::from_slice(&payload).unwrap();
        value["nbf"] = Value::from(nbf);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value).unwrap());
        let header = parts[0].to_owned();
        let signing_input = format!("{header}.{payload}");
        let signature = key
            .sign(
                &CoreJwsSigningAlgorithm::HmacSha256,
                signing_input.as_bytes(),
            )
            .unwrap();
        let signature = URL_SAFE_NO_PAD.encode(signature);
        return format!("{header}.{payload}.{signature}");
    }
    encoded
}

pub fn token_body(id_token: &str, access_token: &str, response_iss: Option<&str>) -> String {
    let mut value = json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token,
    });
    if let Some(iss) = response_iss {
        value["iss"] = Value::from(iss);
    }
    value.to_string()
}

pub fn response(status: u16, body: String) -> HttpResponse {
    http::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(body.into_bytes())
        .unwrap()
}

pub struct FakeHttp {
    pub responses: Mutex<Vec<HttpResponse>>,
    pub requests: Mutex<Vec<HttpRequest>>,
}

impl FakeHttp {
    pub fn new(responses: Vec<HttpResponse>) -> Self {
        Self {
            responses: Mutex::new(responses),
            requests: Mutex::new(Vec::new()),
        }
    }
}

impl SyncHttpClient for FakeHttp {
    type Error = io::Error;

    fn call(&self, request: HttpRequest) -> Result<HttpResponse, Self::Error> {
        self.requests.lock().unwrap().push(request);
        let mut responses = self.responses.lock().unwrap();
        if responses.is_empty() {
            return Err(io::Error::other("sem resposta fake"));
        }
        Ok(responses.remove(0))
    }
}

pub fn exchange_with(
    provider: &OidcProvider,
    options: &TokenOptions<'_>,
    response_iss: Option<&str>,
    access_token_in_response: &str,
) -> Result<VerifiedIdentity, ProviderError> {
    let id_token = make_id_token(options, Some(ACCESS));
    let http = FakeHttp::new(vec![response(
        200,
        token_body(&id_token, access_token_in_response, response_iss),
    )]);
    provider.exchange_and_verify(&http, "auth-code-123", VERIFIER, NONCE, NOW)
}
