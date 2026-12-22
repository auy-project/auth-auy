//! Adaptador de referência para provedores OAuth2-only (GitHub e Discord).
//!
//! Não aceita nem produz `id_token`: troca o authorization code com PKCE S256 e
//! revalida o perfil no endpoint `/user` fixado na configuração. O `access_token`
//! existe apenas nesta função e nunca é devolvido, logado ou encaminhado a APIs.

use std::fmt;

use auth_auy::{
    AssuranceLevel, AuthenticationMethod, FlowCapability, ProviderKind, VerifiedEmail,
    VerifiedIdentity,
};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use oauth2::{HttpResponse, PkceCodeChallenge, PkceCodeVerifier, SyncHttpClient};
use serde_json::Value;
use url::Url;

use crate::provider_error::ProviderError;
use crate::provider_support::{
    UrlPolicy, pseudonymize, token_payload, token_value, validate_endpoint_url, validate_handle,
    validate_pkce_verifier, validate_redirect_uri, validate_token_type,
};

/// Configuração fixa de um provedor OAuth2-only.
pub struct OAuthOnlyConfig {
    /// `GitHub` ou `Discord` (política `OAuthOnly`).
    pub kind: ProviderKind,
    /// Namespace fixo do provedor para pseudonimização (ex.: `https://api.github.com`).
    pub issuer: String,
    /// Authorization endpoint fixado.
    pub authorization_endpoint: String,
    /// Token endpoint fixado.
    pub token_endpoint: String,
    /// Endpoint de perfil fixado (revalidado a cada login).
    pub userinfo_endpoint: String,
    /// `redirect_uri` exato registrado.
    pub redirect_uri: String,
    /// Identificador do cliente registrado.
    pub client_id: String,
    /// Segredo do cliente, quando sigiloso.
    pub client_secret: Option<String>,
    /// Escopos solicitados.
    pub scopes: Vec<String>,
    /// Segredo/chave de pseudonimização do id do provedor.
    pub subject_pepper: Vec<u8>,
    /// Exceção explícita de loopback HTTP para desenvolvimento local.
    pub allow_loopback_http: bool,
}

/// Adaptador OAuth2-only validado e imutável.
pub struct OAuthOnlyProvider {
    kind: ProviderKind,
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    userinfo_endpoint: Url,
    redirect_uri: String,
    client_id: String,
    client_secret: Option<String>,
    scopes: Vec<String>,
    subject_pepper: Vec<u8>,
}

impl fmt::Debug for OAuthOnlyProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuthOnlyProvider")
            .field("kind", &self.kind)
            .field("client_id", &"<redacted>")
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("subject_pepper", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl OAuthOnlyProvider {
    /// Valida a configuração fixa e constrói o adaptador.
    ///
    /// # Errors
    ///
    /// Devolve [`ProviderError::InvalidConfiguration`] ou [`ProviderError::SsrfRejected`]
    /// para provedor/URL/escopo fora do contrato.
    pub fn new(config: OAuthOnlyConfig) -> Result<Self, ProviderError> {
        if config.kind.policy().capability() != FlowCapability::OAuthOnly
            || config.kind == ProviderKind::Unknown
        {
            return Err(ProviderError::InvalidConfiguration);
        }
        if config.client_id.is_empty()
            || config.client_id.len() > 256
            || config.subject_pepper.len() < 16
        {
            return Err(ProviderError::InvalidConfiguration);
        }
        if config.scopes.len() > 32
            || config.scopes.iter().any(|scope| {
                scope.is_empty()
                    || scope.len() > 64
                    || scope.bytes().any(|byte| !byte.is_ascii_graphic())
            })
        {
            return Err(ProviderError::InvalidConfiguration);
        }
        let url_policy = if config.allow_loopback_http {
            UrlPolicy::AllowLoopbackHttp
        } else {
            UrlPolicy::HttpsOnly
        };
        let authorization_endpoint =
            validate_endpoint_url(&config.authorization_endpoint, url_policy)?;
        let token_endpoint = validate_endpoint_url(&config.token_endpoint, url_policy)?;
        let userinfo_endpoint = validate_endpoint_url(&config.userinfo_endpoint, url_policy)?;
        let redirect_uri = validate_redirect_uri(&config.redirect_uri, url_policy)?;
        let issuer = validate_endpoint_url(&config.issuer, url_policy)?;
        Ok(Self {
            kind: config.kind,
            issuer: issuer.to_string(),
            authorization_endpoint,
            token_endpoint,
            userinfo_endpoint,
            redirect_uri: redirect_uri.to_string(),
            client_id: config.client_id,
            client_secret: config.client_secret,
            scopes: config.scopes,
            subject_pepper: config.subject_pepper,
        })
    }

    /// Provedor configurado.
    #[must_use]
    pub const fn kind(&self) -> ProviderKind {
        self.kind
    }

    /// Monta a URL de autorização `OAuth2` com code + PKCE S256 (sem nonce OIDC).
    ///
    /// # Errors
    ///
    /// Devolve [`ProviderError::InvalidInput`] para state/PKCE inválidos.
    pub fn authorization_url(
        &self,
        state: &str,
        pkce_verifier: &str,
    ) -> Result<String, ProviderError> {
        validate_handle(state, 16, 256)?;
        validate_pkce_verifier(pkce_verifier)?;
        let verifier = PkceCodeVerifier::new(pkce_verifier.to_owned());
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        let mut url = self.authorization_endpoint.clone();
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("response_type", "code");
            query.append_pair("client_id", &self.client_id);
            query.append_pair("redirect_uri", &self.redirect_uri);
            query.append_pair("state", state);
            query.append_pair("code_challenge", challenge.as_str());
            query.append_pair("code_challenge_method", "S256");
            if !self.scopes.is_empty() {
                query.append_pair("scope", &self.scopes.join(" "));
            }
        }
        Ok(url.to_string())
    }

    /// Troca o código e revalida o perfil em `userinfo_endpoint`.
    ///
    /// # Errors
    ///
    /// Devolve erro genérico de protocolo sem token, código, id ou e-mail.
    pub fn exchange_and_verify<C>(
        &self,
        http: &C,
        code: &str,
        pkce_verifier: &str,
    ) -> Result<VerifiedIdentity, ProviderError>
    where
        C: SyncHttpClient,
    {
        validate_handle(code, 1, 4096)?;
        validate_pkce_verifier(pkce_verifier)?;
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.append_pair("grant_type", "authorization_code");
        serializer.append_pair("code", code);
        serializer.append_pair("redirect_uri", &self.redirect_uri);
        serializer.append_pair("code_verifier", pkce_verifier);
        serializer.append_pair("client_id", &self.client_id);
        if let Some(secret) = &self.client_secret {
            serializer.append_pair("client_secret", secret);
        }
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(self.token_endpoint.as_str())
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(serializer.finish().into_bytes())
            .map_err(|_| ProviderError::InvalidConfiguration)?;
        let response = http.call(request).map_err(|_| ProviderError::Transport)?;
        let payload = token_payload(&response)?;
        validate_token_type(payload.get("token_type"))?;
        if payload.contains_key("id_token") {
            return Err(ProviderError::InvalidTokenResponse);
        }
        let access_token = payload
            .get("access_token")
            .ok_or(ProviderError::InvalidTokenResponse)
            .and_then(|value| token_value(value, "access_token"))?;
        let user_request = http::Request::builder()
            .method(http::Method::GET)
            .uri(self.userinfo_endpoint.as_str())
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, "auth-auy-harness/0.1")
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .body(Vec::new())
            .map_err(|_| ProviderError::InvalidConfiguration)?;
        let user_response = http
            .call(user_request)
            .map_err(|_| ProviderError::Transport)?;
        self.profile_from_response(&user_response)
    }

    /// Constrói a identidade a partir do perfil revalidado; sem `id_token` no contrato.
    ///
    /// # Errors
    ///
    /// Devolve erro genérico de protocolo/sujeito/e-mail sem PII.
    fn profile_from_response(
        &self,
        response: &HttpResponse,
    ) -> Result<VerifiedIdentity, ProviderError> {
        if !response.status().is_success() {
            return Err(ProviderError::TokenEndpointRejected);
        }
        if response.body().is_empty() || response.body().len() > 32_768 {
            return Err(ProviderError::InvalidTokenResponse);
        }
        let value: Value = serde_json::from_slice(response.body())
            .map_err(|_| ProviderError::InvalidTokenResponse)?;
        let id = value.get("id").ok_or(ProviderError::InvalidSubject)?;
        let raw_id = if let Some(text) = id.as_str() {
            text.to_owned()
        } else if let Some(number) = id.as_u64() {
            number.to_string()
        } else {
            return Err(ProviderError::InvalidSubject);
        };
        if raw_id.is_empty() || raw_id.len() > 255 {
            return Err(ProviderError::InvalidSubject);
        }
        let subject = pseudonymize(self.kind, &self.issuer, &raw_id, &self.subject_pepper)?;
        let email = verified_email_from_profile(&value)?;
        VerifiedIdentity::from_provider_evidence(
            self.kind,
            subject,
            AssuranceLevel::Aal1,
            AuthenticationMethod::Federated,
            email,
        )
        .map_err(|_| ProviderError::InvalidConfiguration)
    }
}

/// Converte e-mail verificado do perfil OAuth2-only, sem aceitar `false`/ausente.
///
/// # Errors
///
/// Devolve [`ProviderError::InvalidEmail`] se o e-mail marcado verificado for inválido.
fn verified_email_from_profile(value: &Value) -> Result<Option<VerifiedEmail>, ProviderError> {
    let verified = value
        .get("email_verified")
        .or_else(|| value.get("verified"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !verified {
        return Ok(None);
    }
    let email = value
        .get("email")
        .and_then(Value::as_str)
        .ok_or(ProviderError::InvalidEmail)?;
    VerifiedEmail::try_new_verified(email)
        .map(Some)
        .map_err(|_| ProviderError::InvalidEmail)
}
