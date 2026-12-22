//! Adaptador de referência para provedores OIDC (Google, Apple, gov.br).
//!
//! Usa `openidconnect`/`oauth2` fixados no workspace para montar a autorização
//! code + PKCE S256, trocar o código por tokens e validar o `id_token`. Endpoints,
//! JWKS, `redirect_uri`, algoritmo permitido e relógio são fixados pela
//! configuração; nenhuma URL ou parâmetro de requisição escolhe destino.
//! Tokens e códigos nunca aparecem em erro, `Debug` ou log.

use std::collections::BTreeSet;
use std::fmt;

use auth_auy::{
    AssuranceLevel, AuthenticationMethod, FlowCapability, ProviderKind, VerifiedIdentity,
};
use http::header::{ACCEPT, CONTENT_TYPE};
use oauth2::{PkceCodeVerifier, SyncHttpClient};
use openidconnect::core::{
    CoreClient, CoreIdToken, CoreIdTokenClaims, CoreJsonWebKey, CoreJsonWebKeySet,
    CoreJwsSigningAlgorithm, CoreResponseType,
};
use openidconnect::{
    AccessToken, AccessTokenHash, AuthUrl, AuthenticationFlow, ClientId, ClientSecret, CsrfToken,
    EndpointNotSet, EndpointSet, IdTokenVerifier, IssuerUrl, JsonWebKey, Nonce, PkceCodeChallenge,
    RedirectUrl, Scope, TokenUrl,
};

use crate::provider_support::{
    ResponseIssuerRule, UrlPolicy, map_claims_error, pseudonymize, timestamp_from_secs,
    token_payload, token_value, valid_scope, validate_endpoint_url, validate_handle,
    validate_jws_compact, validate_pkce_verifier, validate_redirect_uri, validate_response_issuer,
    validate_token_type, verified_email, verify_azp,
};

use crate::provider_error::ProviderError;

/// Configuração fixa de um provedor OIDC; sem `Default` e sem endpoint vindo de request.
#[allow(
    clippy::struct_excessive_bools,
    reason = "configuração imutável e explícita; booleans não têm default seguro"
)]
pub struct OidcProviderConfig {
    /// Provedor OIDC suportado (Google, Apple ou gov.br).
    pub kind: ProviderKind,
    /// Emissor fixado (HTTPS, sem query/fragmento).
    pub issuer: String,
    /// Authorization endpoint fixado.
    pub authorization_endpoint: String,
    /// Token endpoint fixado.
    pub token_endpoint: String,
    /// JWKS fixado (publicado por `openidconnect::core::CoreJsonWebKeySet`).
    pub jwks: CoreJsonWebKeySet,
    /// `redirect_uri` exato registrado no provedor.
    pub redirect_uri: String,
    /// Identificador do cliente registrado.
    pub client_id: String,
    /// Segredo do cliente (somente root); `None` para cliente público com PKCE.
    pub client_secret: Option<String>,
    /// Escopos além de `openid`.
    pub scopes: Vec<String>,
    /// Outras audiências explicitamente confiadas (exigem `azp` igual ao cliente).
    pub trusted_audiences: Vec<String>,
    /// Algoritmos de assinatura aceitos; `none` é sempre rejeitado.
    pub allowed_algs: Vec<CoreJwsSigningAlgorithm>,
    /// Assurance declarada pela política local, limitada pela política do provedor.
    pub assurance: AssuranceLevel,
    /// Chave/segredo de pseudonimização do `sub`; nunca sai do adaptador.
    pub subject_pepper: Vec<u8>,
    /// Skew tolerado para `exp`/`iat`/`nbf`, em segundos.
    pub clock_skew_secs: u64,
    /// Exige `iss` na resposta de token (RFC 9207) mesmo quando opcional no provedor.
    pub require_response_iss: bool,
    /// Exceção explícita de loopback HTTP para desenvolvimento local.
    pub allow_loopback_http: bool,
}

/// Adaptador OIDC validado e imutável.
pub struct OidcProvider {
    kind: ProviderKind,
    issuer: IssuerUrl,
    authorization_endpoint: AuthUrl,
    token_endpoint: TokenUrl,
    redirect_uri: RedirectUrl,
    client_id: ClientId,
    client_secret: Option<ClientSecret>,
    jwks: CoreJsonWebKeySet,
    scopes: Vec<Scope>,
    trusted_audiences: BTreeSet<String>,
    allowed_algs: Vec<CoreJwsSigningAlgorithm>,
    assurance: AssuranceLevel,
    subject_pepper: Vec<u8>,
    clock_skew_secs: u64,
    require_response_iss: bool,
    client: CoreClient<
        EndpointSet,
        EndpointNotSet,
        EndpointNotSet,
        EndpointNotSet,
        EndpointSet,
        EndpointNotSet,
    >,
}

impl fmt::Debug for OidcProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcProvider")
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

impl OidcProvider {
    /// Valida a configuração fixa e constrói o adaptador.
    ///
    /// # Errors
    ///
    /// Devolve [`ProviderError::InvalidConfiguration`] ou [`ProviderError::SsrfRejected`]
    /// para provedor/URL/algoritmo/JWKS/redirect fora do contrato.
    #[allow(
        clippy::too_many_lines,
        reason = "validação coesa da configuração fixa de segurança"
    )]
    pub fn new(config: OidcProviderConfig) -> Result<Self, ProviderError> {
        if config.kind.policy().capability() != FlowCapability::Oidc
            || config.kind.policy().kind() == ProviderKind::Unknown
        {
            return Err(ProviderError::InvalidConfiguration);
        }
        let max = config.kind.policy().max_assurance();
        if !max.satisfies(config.assurance) {
            return Err(ProviderError::InvalidConfiguration);
        }
        if config.client_id.is_empty()
            || config.client_id.len() > 256
            || config.subject_pepper.is_empty()
            || config.subject_pepper.len() < 16
        {
            return Err(ProviderError::InvalidConfiguration);
        }
        if config.allowed_algs.is_empty()
            || config.allowed_algs.contains(&CoreJwsSigningAlgorithm::None)
        {
            return Err(ProviderError::InvalidConfiguration);
        }
        if config.scopes.len() > 32 || config.scopes.iter().any(|scope| !valid_scope(scope)) {
            return Err(ProviderError::InvalidConfiguration);
        }
        if config.trusted_audiences.len() > 32
            || config.trusted_audiences.iter().any(|aud| {
                aud.is_empty()
                    || aud.len() > 128
                    || aud.bytes().any(|byte| !byte.is_ascii_graphic())
            })
        {
            return Err(ProviderError::InvalidConfiguration);
        }
        let url_policy = if config.allow_loopback_http {
            UrlPolicy::AllowLoopbackHttp
        } else {
            UrlPolicy::HttpsOnly
        };
        validate_endpoint_url(&config.issuer, url_policy)?;
        validate_endpoint_url(&config.authorization_endpoint, url_policy)?;
        validate_endpoint_url(&config.token_endpoint, url_policy)?;
        validate_redirect_uri(&config.redirect_uri, url_policy)?;
        let issuer =
            IssuerUrl::new(config.issuer).map_err(|_| ProviderError::InvalidConfiguration)?;
        let authorization_endpoint = AuthUrl::new(config.authorization_endpoint)
            .map_err(|_| ProviderError::InvalidConfiguration)?;
        let token_endpoint = TokenUrl::new(config.token_endpoint)
            .map_err(|_| ProviderError::InvalidConfiguration)?;
        let redirect_uri = RedirectUrl::new(config.redirect_uri)
            .map_err(|_| ProviderError::InvalidConfiguration)?;
        let mut scopes = Vec::with_capacity(config.scopes.len());
        for scope in config.scopes {
            scopes.push(Scope::new(scope));
        }
        let trusted_audiences = config.trusted_audiences.into_iter().collect();
        let client_id = ClientId::new(config.client_id);
        let client_secret = config.client_secret.map(ClientSecret::new);
        let mut client = CoreClient::new(client_id.clone(), issuer.clone(), config.jwks.clone())
            .set_auth_uri(authorization_endpoint.clone())
            .set_token_uri(token_endpoint.clone())
            .set_redirect_uri(redirect_uri.clone());
        if let Some(secret) = &client_secret {
            client = client.set_client_secret(secret.clone());
        }
        Ok(Self {
            kind: config.kind,
            issuer,
            authorization_endpoint,
            token_endpoint,
            redirect_uri,
            client_id,
            client_secret,
            jwks: config.jwks,
            scopes,
            trusted_audiences,
            allowed_algs: config.allowed_algs,
            assurance: config.assurance,
            subject_pepper: config.subject_pepper,
            clock_skew_secs: config.clock_skew_secs,
            require_response_iss: config.require_response_iss,
            client,
        })
    }

    /// Provedor configurado.
    #[must_use]
    pub const fn kind(&self) -> ProviderKind {
        self.kind
    }

    /// Confere que um documento de discovery fixado coincide com os endpoints já configurados.
    ///
    /// O adaptador nunca descobre endpoints a partir do request; o chamador só registra
    /// um discovery pré-carregado se `issuer`, `authorization_endpoint` e `token_endpoint`
    /// forem exatamente os fixados.
    ///
    /// # Errors
    ///
    /// Devolve [`ProviderError::InvalidConfiguration`] se algum campo divergir.
    pub fn validate_pinned_discovery(
        &self,
        issuer: &str,
        authorization_endpoint: &str,
        token_endpoint: &str,
    ) -> Result<(), ProviderError> {
        if issuer != self.issuer.as_str()
            || authorization_endpoint != self.authorization_endpoint.as_str()
            || token_endpoint != self.token_endpoint.as_str()
        {
            return Err(ProviderError::InvalidConfiguration);
        }
        Ok(())
    }

    /// Monta a URL de autorização com code + PKCE S256 e devolve o `redirect_uri` exato.
    ///
    /// O chamador deve persistir `state`, `nonce` e verifier em estado transitório
    /// single-use ligado ao navegador/sessão; o adaptador não guarda segredo de fluxo.
    ///
    /// # Errors
    ///
    /// Devolve [`ProviderError::InvalidInput`] para handles vazios/fora do alfabeto ou
    /// PKCE verifier fora de 43..=128 caracteres RFC 7636.
    pub fn authorization_url(
        &self,
        state: &str,
        nonce: &str,
        pkce_verifier: &str,
    ) -> Result<String, ProviderError> {
        validate_handle(state, 16, 256)?;
        validate_handle(nonce, 16, 256)?;
        validate_pkce_verifier(pkce_verifier)?;
        let verifier = PkceCodeVerifier::new(pkce_verifier.to_owned());
        let challenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        let state_owned = state.to_owned();
        let nonce_owned = nonce.to_owned();
        let state_for_url = state_owned.clone();
        let nonce_for_url = nonce_owned.clone();
        let (url, returned_state, returned_nonce) =
            commons_auy::auy_trace!(public, "auth", "auth.oidc.authorize_url", {
                self.client
                    .authorize_url(
                        AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                        move || CsrfToken::new(state_for_url),
                        move || Nonce::new(nonce_for_url),
                    )
                    .set_pkce_challenge(challenge)
                    .add_scopes(self.scopes.iter().cloned())
                    .url()
            });
        if returned_state.secret() != &state_owned || returned_nonce.secret() != &nonce_owned {
            return Err(ProviderError::InvalidInput);
        }
        let loopback = url.host_str() == Some("127.0.0.1") || url.host_str() == Some("localhost");
        if url.scheme() != "https" && !loopback {
            return Err(ProviderError::SsrfRejected);
        }
        Ok(url.to_string())
    }

    /// Troca o código e valida o `id_token` e o `iss` RFC 9207.
    ///
    /// `now_unix_secs` é o relógio injetado pelo root; nenhum tempo global é lido aqui.
    ///
    /// # Errors
    ///
    /// Devolve erro genérico de protocolo sem token, código, subject ou e-mail.
    #[allow(
        clippy::too_many_arguments,
        reason = "parâmetros de protocolo explícitos na fronteira OAuth/OIDC"
    )]
    pub fn exchange_and_verify<C>(
        &self,
        http: &C,
        code: &str,
        pkce_verifier: &str,
        expected_nonce: &str,
        now_unix_secs: u64,
    ) -> Result<VerifiedIdentity, ProviderError>
    where
        C: SyncHttpClient,
    {
        validate_handle(code, 1, 4096)?;
        validate_pkce_verifier(pkce_verifier)?;
        validate_handle(expected_nonce, 16, 256)?;
        let body = build_token_request(self, code, pkce_verifier);
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(self.token_endpoint.as_str())
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body.into_bytes())
            .map_err(|_| ProviderError::InvalidConfiguration)?;
        let response = http.call(request).map_err(|_| ProviderError::Transport)?;
        let payload = token_payload(&response)?;
        let access_token = payload
            .get("access_token")
            .map(|value| token_value(value, "access_token"))
            .transpose()?;
        let id_token_jwt = payload
            .get("id_token")
            .ok_or(ProviderError::InvalidTokenResponse)
            .and_then(|value| token_value(value, "id_token"))?;
        let response_issuer = if self.require_response_iss {
            ResponseIssuerRule::Required
        } else {
            ResponseIssuerRule::Optional
        };
        validate_response_issuer(self.issuer.as_str(), response_issuer, payload.get("iss"))?;
        validate_token_type(payload.get("token_type"))?;
        commons_auy::auy_trace_result!(public, "auth", "auth.oidc.verify_id_token", {
            self.verify_id_token(id_token_jwt, access_token, expected_nonce, now_unix_secs)
        })
    }

    /// Verifica assinatura, claims, nonce, `nbf`, `azp` e `at_hash` do `id_token`.
    ///
    /// # Errors
    ///
    /// Devolve erro genérico de validação de `id_token`.
    #[allow(
        clippy::too_many_arguments,
        reason = "contexto de verificação já agrupado no adaptador"
    )]
    fn verify_id_token(
        &self,
        id_token_jwt: &str,
        access_token: Option<&str>,
        expected_nonce: &str,
        now_unix_secs: u64,
    ) -> Result<VerifiedIdentity, ProviderError> {
        validate_jws_compact(id_token_jwt, now_unix_secs, self.clock_skew_secs)?;
        let id_token: CoreIdToken = id_token_jwt
            .parse()
            .map_err(|_| ProviderError::InvalidIdToken)?;
        let verifier = self.build_verifier(now_unix_secs);
        let alg = id_token
            .signing_alg()
            .map_err(|_| ProviderError::AlgorithmNotAllowed)?
            .clone();
        if !self.allowed_algs.contains(&alg) || alg == CoreJwsSigningAlgorithm::None {
            return Err(ProviderError::AlgorithmNotAllowed);
        }
        let nonce = Nonce::new(expected_nonce.to_owned());
        let claims = id_token
            .claims(&verifier, &nonce)
            .map_err(|error| map_claims_error(&error))?;
        verify_azp(claims, &self.client_id)?;
        if let Some(expected_at_hash) = claims.access_token_hash() {
            let token = access_token.ok_or(ProviderError::AtHashMismatch)?;
            let token = AccessToken::new(token.to_owned());
            let symmetric = CoreJsonWebKey::new_symmetric(
                self.client_secret
                    .as_ref()
                    .map(|secret| secret.secret().as_bytes().to_vec())
                    .unwrap_or_default(),
            );
            let asymmetric;
            let key = match alg {
                CoreJwsSigningAlgorithm::HmacSha256
                | CoreJwsSigningAlgorithm::HmacSha384
                | CoreJwsSigningAlgorithm::HmacSha512 => &symmetric,
                _ => {
                    asymmetric = id_token
                        .signing_key(&verifier)
                        .map_err(|_| ProviderError::InvalidIdToken)?
                        .clone();
                    &asymmetric
                }
            };
            let actual = AccessTokenHash::from_token(&token, &alg, key)
                .map_err(|_| ProviderError::InvalidIdToken)?;
            if &actual != expected_at_hash {
                return Err(ProviderError::AtHashMismatch);
            }
        }
        self.build_identity(claims)
    }

    fn build_verifier(&self, now_unix_secs: u64) -> IdTokenVerifier<'_, CoreJsonWebKey> {
        let verifier = self.client_secret.as_ref().map_or_else(
            || {
                IdTokenVerifier::new_public_client(
                    self.client_id.clone(),
                    self.issuer.clone(),
                    self.jwks.clone(),
                )
            },
            |secret| {
                IdTokenVerifier::new_confidential_client(
                    self.client_id.clone(),
                    secret.clone(),
                    self.issuer.clone(),
                    self.jwks.clone(),
                )
            },
        );
        let skew = self.clock_skew_secs;
        let now_i64 = i64::try_from(now_unix_secs).unwrap_or(i64::MAX);
        let skew_i64 = i64::try_from(skew).unwrap_or(i64::MAX);
        let check_time = now_i64.saturating_sub(skew_i64);
        let iat_limit = now_i64.saturating_add(skew_i64);
        let trusted = self.trusted_audiences.clone();
        verifier
            .set_allowed_algs(self.allowed_algs.iter().cloned())
            .set_time_fn(move || timestamp_from_secs(check_time))
            .set_issue_time_verifier_fn(move |issue_time| {
                if issue_time.timestamp() > iat_limit {
                    Err("iat no futuro".to_owned())
                } else {
                    Ok(())
                }
            })
            .require_issuer_match(true)
            .require_audience_match(true)
            .set_other_audience_verifier_fn(move |audience| trusted.contains(audience.as_str()))
    }

    /// Constrói a identidade pseudônima e assurance declarada a partir das claims.
    ///
    /// # Errors
    ///
    /// Devolve erro genérico para sujeito/e-mail/assurance inválidos.
    fn build_identity(
        &self,
        claims: &CoreIdTokenClaims,
    ) -> Result<VerifiedIdentity, ProviderError> {
        let raw_subject = claims.subject().as_str();
        if raw_subject.is_empty() || raw_subject.len() > 255 {
            return Err(ProviderError::InvalidSubject);
        }
        let subject = pseudonymize(
            self.kind,
            self.issuer.as_str(),
            raw_subject,
            &self.subject_pepper,
        )?;
        let email = verified_email(claims.email(), claims.email_verified())?;
        VerifiedIdentity::from_provider_evidence(
            self.kind,
            subject,
            self.assurance,
            AuthenticationMethod::Federated,
            email,
        )
        .map_err(|_| ProviderError::InvalidConfiguration)
    }
}

fn build_token_request(provider: &OidcProvider, code: &str, pkce_verifier: &str) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("grant_type", "authorization_code");
    serializer.append_pair("code", code);
    serializer.append_pair("redirect_uri", provider.redirect_uri.as_str());
    serializer.append_pair("code_verifier", pkce_verifier);
    serializer.append_pair("client_id", provider.client_id.as_str());
    if let Some(secret) = &provider.client_secret {
        serializer.append_pair("client_secret", secret.secret());
    }
    serializer.finish()
}
