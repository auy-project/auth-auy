//! Validação pura compartilhada pelos adaptadores OIDC e OAuth2-only.
//!
//! URL fixa, SSRF, handles, payload de token, JWS compacto, `nbf`/`azp`/`iss`
//! e pseudonimização de sujeito ficam em funções sem I/O e sem estado global.

#![allow(
    clippy::redundant_pub_crate,
    reason = "módulo interno compartilhado entre providers e oauth_only"
)]

use std::fmt::Write as _;

use auth_auy::{ProviderKind, SubjectId, VerifiedEmail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use oauth2::HttpResponse;
use openidconnect::core::CoreIdTokenClaims;
use openidconnect::{ClaimsVerificationError, ClientId, EndUserEmail, SignatureVerificationError};
use serde_json::{Map, Value};
use url::{Host, Url};

use crate::provider_error::ProviderError;

/// Política de loopback para URLs fixas; HTTP só é aceito com exceção explícita.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UrlPolicy {
    /// Somente HTTPS; loopback/privado também rejeitados.
    HttpsOnly,
    /// Permite loopback explícito (HTTP/HTTPS) para desenvolvimento local.
    AllowLoopbackHttp,
}

impl UrlPolicy {
    const fn allows_loopback(self) -> bool {
        matches!(self, Self::AllowLoopbackHttp)
    }
}

#[derive(Clone, Copy)]
enum UrlKind {
    Endpoint,
    Redirect,
}

/// Valida endpoint fixo (HTTPS, sem query/fragmento/credenciais, sem SSRF).
///
/// # Errors
///
/// Devolve [`ProviderError::InvalidConfiguration`] para URL inválida ou
/// [`ProviderError::SsrfRejected`] para esquema/host/loopback fora da política.
pub(crate) fn validate_endpoint_url(value: &str, policy: UrlPolicy) -> Result<Url, ProviderError> {
    validate_url(value, policy, UrlKind::Endpoint)
}

/// Valida `redirect_uri` exato registrado (sem wildcard/fragmento/credenciais).
///
/// # Errors
///
/// Devolve [`ProviderError::InvalidConfiguration`] ou [`ProviderError::SsrfRejected`].
pub(crate) fn validate_redirect_uri(value: &str, policy: UrlPolicy) -> Result<Url, ProviderError> {
    if value.contains('*') {
        return Err(ProviderError::SsrfRejected);
    }
    validate_url(value, policy, UrlKind::Redirect)
}

/// Valida URL fixa conforme política e tipo endpoint/redirect.
///
/// # Errors
///
/// Devolve [`ProviderError::InvalidConfiguration`] ou [`ProviderError::SsrfRejected`].
fn validate_url(value: &str, policy: UrlPolicy, kind: UrlKind) -> Result<Url, ProviderError> {
    let parsed = Url::parse(value).map_err(|_| ProviderError::InvalidConfiguration)?;
    let reject_query = matches!(kind, UrlKind::Endpoint);
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || (reject_query && parsed.query().is_some())
    {
        return Err(ProviderError::SsrfRejected);
    }
    let host = parsed.host().ok_or(ProviderError::SsrfRejected)?;
    let host_text = parsed.host_str().unwrap_or_default();
    let loopback = matches!(host, Host::Ipv4(ip) if ip.is_loopback())
        || matches!(host, Host::Ipv6(ip) if ip.is_loopback())
        || host_text.eq_ignore_ascii_case("localhost");
    if loopback && !policy.allows_loopback() {
        return Err(ProviderError::SsrfRejected);
    }
    match parsed.scheme() {
        "https" => {}
        "http" if policy.allows_loopback() && loopback => {}
        _ => return Err(ProviderError::SsrfRejected),
    }
    match host {
        Host::Ipv4(ip) => {
            if !ip.is_loopback()
                && (ip.is_private()
                    || ip.is_link_local()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast())
            {
                return Err(ProviderError::SsrfRejected);
            }
        }
        Host::Ipv6(ip) => {
            if !ip.is_loopback() {
                return Err(ProviderError::SsrfRejected);
            }
        }
        Host::Domain(domain) => {
            if domain.is_empty() || domain.len() > 253 || domain.chars().any(char::is_whitespace) {
                return Err(ProviderError::SsrfRejected);
            }
        }
    }
    Ok(parsed)
}

/// Valida handle opaco (state/nonce/código) por tamanho e alfabeto unreserved.
///
/// # Errors
///
/// Devolve [`ProviderError::InvalidInput`] fora dos limites/alfabeto.
pub(crate) fn validate_handle(value: &str, min: usize, max: usize) -> Result<(), ProviderError> {
    if value.len() < min
        || value.len() > max
        || value.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
        })
    {
        return Err(ProviderError::InvalidInput);
    }
    Ok(())
}

/// Valida PKCE verifier S256 RFC 7636 (43..=128 caracteres unreserved).
///
/// # Errors
///
/// Devolve [`ProviderError::InvalidInput`] para verifier inválido.
pub(crate) fn validate_pkce_verifier(value: &str) -> Result<(), ProviderError> {
    validate_handle(value, 43, 128)
}

/// Escopo OAuth válido e limitado a ASCII gráfico sem aspas/barra invertida.
pub(crate) fn valid_scope(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
}

/// Lê o JSON de resposta de token com limite de tamanho e status 2xx.
///
/// # Errors
///
/// Devolve erro genérico conforme status/limite/JSON inválido.
pub(crate) fn token_payload(response: &HttpResponse) -> Result<Map<String, Value>, ProviderError> {
    if !response.status().is_success() {
        return Err(ProviderError::TokenEndpointRejected);
    }
    let body = response.body();
    if body.is_empty() || body.len() > 65_536 {
        return Err(ProviderError::InvalidTokenResponse);
    }
    serde_json::from_slice(body).map_err(|_| ProviderError::InvalidTokenResponse)
}

/// Extrai token string limitado e sem controle; nunca inclui o valor em erro.
///
/// # Errors
///
/// Devolve [`ProviderError::InvalidTokenResponse`] para valor inválido/longo.
pub(crate) fn token_value<'a>(value: &'a Value, field: &str) -> Result<&'a str, ProviderError> {
    let text = value.as_str().ok_or(ProviderError::InvalidTokenResponse)?;
    let max = if field == "id_token" { 16_384 } else { 4_096 };
    if text.is_empty() || text.len() > max || text.chars().any(char::is_control) {
        return Err(ProviderError::InvalidTokenResponse);
    }
    Ok(text)
}

/// Valida `token_type` quando presente (`Bearer`, case-insensitive).
///
/// # Errors
///
/// Devolve [`ProviderError::InvalidTokenResponse`] para tipo diferente de bearer.
pub(crate) fn validate_token_type(value: Option<&Value>) -> Result<(), ProviderError> {
    let Some(value) = value else {
        return Ok(());
    };
    let token_type = value.as_str().ok_or(ProviderError::InvalidTokenResponse)?;
    if !token_type.eq_ignore_ascii_case("bearer") {
        return Err(ProviderError::InvalidTokenResponse);
    }
    Ok(())
}

/// Exigência do parâmetro `iss` de resposta RFC 9207.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResponseIssuerRule {
    /// Aceita ausência; se presente, precisa bater com o emissor fixado.
    Optional,
    /// Exige presença e igualdade com o emissor fixado.
    Required,
}

/// Valida `iss` da resposta de token (RFC 9207) contra o emissor fixado.
///
/// # Errors
///
/// Devolve [`ProviderError::IssuerMismatch`] para valor divergente ou ausência
/// quando [`ResponseIssuerRule::Required`]; [`ProviderError::InvalidTokenResponse`]
/// para tipo inválido.
pub(crate) fn validate_response_issuer(
    expected: &str,
    rule: ResponseIssuerRule,
    value: Option<&Value>,
) -> Result<(), ProviderError> {
    match value {
        Some(value) => {
            let iss = value.as_str().ok_or(ProviderError::InvalidTokenResponse)?;
            if iss != expected {
                return Err(ProviderError::IssuerMismatch);
            }
        }
        None if rule == ResponseIssuerRule::Required => return Err(ProviderError::IssuerMismatch),
        None => {}
    }
    Ok(())
}

/// Mapeia erro de verificação de claims para erro genérico sem detalhe sensível.
pub(crate) const fn map_claims_error(error: &ClaimsVerificationError) -> ProviderError {
    match error {
        ClaimsVerificationError::Expired(_) => ProviderError::TokenExpired,
        ClaimsVerificationError::InvalidAudience(_) => ProviderError::AudienceMismatch,
        ClaimsVerificationError::InvalidIssuer(_) => ProviderError::IssuerMismatch,
        ClaimsVerificationError::InvalidNonce(_) => ProviderError::NonceMismatch,
        ClaimsVerificationError::SignatureVerification(
            SignatureVerificationError::DisallowedAlg(_) | SignatureVerificationError::NoSignature,
        ) => ProviderError::AlgorithmNotAllowed,
        _ => ProviderError::InvalidIdToken,
    }
}

/// Verifica estrutura compacta JWS e tamanho de assinatura antes do parser/verificador.
///
/// Evita slices inválidos em MAC/ECDSA/EdDSA e rejeita `alg=none` cedo.
///
/// # Errors
///
/// Devolve [`ProviderError::AlgorithmNotAllowed`] ou [`ProviderError::InvalidIdToken`].
pub(crate) fn validate_jws_compact(
    token: &str,
    now_unix_secs: u64,
    skew_secs: u64,
) -> Result<(), ProviderError> {
    let mut parts = token.split('.');
    let header = parts.next().ok_or(ProviderError::InvalidIdToken)?;
    let payload = parts.next().ok_or(ProviderError::InvalidIdToken)?;
    let signature = parts.next().ok_or(ProviderError::InvalidIdToken)?;
    if parts.next().is_some() || header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err(ProviderError::InvalidIdToken);
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| ProviderError::InvalidIdToken)?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| ProviderError::InvalidIdToken)?;
    if header_bytes.is_empty() || header_bytes.len() > 8_192 {
        return Err(ProviderError::InvalidIdToken);
    }
    let header_json: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| ProviderError::InvalidIdToken)?;
    let alg = header_json
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(ProviderError::InvalidIdToken)?;
    let expected = match alg {
        "HS256" => Some(32),
        "HS384" => Some(48),
        "HS512" | "ES256" | "EdDSA" => Some(64),
        "ES384" => Some(96),
        "ES512" => Some(132),
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => None,
        _ => return Err(ProviderError::AlgorithmNotAllowed),
    };
    if let Some(expected) = expected
        && signature_bytes.len() != expected
    {
        return Err(ProviderError::InvalidIdToken);
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| ProviderError::InvalidIdToken)?;
    if payload_bytes.is_empty() || payload_bytes.len() > 65_536 {
        return Err(ProviderError::InvalidIdToken);
    }
    let claims: Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| ProviderError::InvalidIdToken)?;
    if let Some(nbf) = claims.get("nbf") {
        let nbf = nbf.as_u64().ok_or(ProviderError::InvalidIdToken)?;
        if nbf > now_unix_secs.saturating_add(skew_secs) {
            return Err(ProviderError::TokenExpired);
        }
    }
    Ok(())
}

/// Valida `azp` em múltiplas audiências e coerência com o cliente.
///
/// # Errors
///
/// Devolve [`ProviderError::AudienceMismatch`] quando `azp` diverge ou falta.
pub(crate) fn verify_azp(
    claims: &CoreIdTokenClaims,
    client_id: &ClientId,
) -> Result<(), ProviderError> {
    if let Some(azp) = claims.authorized_party() {
        if azp != client_id {
            return Err(ProviderError::AudienceMismatch);
        }
    } else if claims.audiences().len() > 1 {
        return Err(ProviderError::AudienceMismatch);
    }
    Ok(())
}

/// Converte segundos Unix em `DateTime<Utc>` com fallback determinístico na época.
#[allow(
    clippy::missing_const_for_fn,
    reason = "conversão de timestamp do chrono não é const na MSRV"
)]
pub(crate) fn timestamp_from_secs(seconds: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(seconds, 0).unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

/// Deriva pseudônimo interno estável do sujeito do provedor (nunca retorna `sub` cru).
///
/// # Errors
///
/// Devolve [`ProviderError::InvalidSubject`] se o pseudônimo não for um `SubjectId` válido.
pub(crate) fn pseudonymize(
    kind: ProviderKind,
    issuer: &str,
    raw_subject: &str,
    pepper: &[u8],
) -> Result<SubjectId, ProviderError> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"auth-auy/pseudonym/v1\0");
    hasher.update(pepper);
    hasher.update([0]);
    hasher.update(kind.as_str().as_bytes());
    hasher.update([0]);
    hasher.update(issuer.as_bytes());
    hasher.update([0]);
    hasher.update(raw_subject.as_bytes());
    let digest = hasher.finalize();
    let mut encoded = String::with_capacity(digest.len().saturating_mul(2).saturating_add(4));
    encoded.push_str("sub-");
    for byte in digest {
        write!(&mut encoded, "{byte:02x}").map_err(|_| ProviderError::InvalidSubject)?;
    }
    SubjectId::try_new(&encoded).map_err(|_| ProviderError::InvalidSubject)
}

/// Converte e-mail/flag de verificação em `VerifiedEmail` somente quando verdadeiro.
///
/// # Errors
///
/// Devolve [`ProviderError::InvalidEmail`] para e-mail marcado verificado inválido.
pub(crate) fn verified_email(
    email: Option<&EndUserEmail>,
    verified: Option<bool>,
) -> Result<Option<VerifiedEmail>, ProviderError> {
    if verified != Some(true) {
        return Ok(None);
    }
    let email = email.ok_or(ProviderError::InvalidEmail)?;
    VerifiedEmail::try_new_verified(email.as_str())
        .map(Some)
        .map_err(|_| ProviderError::InvalidEmail)
}
