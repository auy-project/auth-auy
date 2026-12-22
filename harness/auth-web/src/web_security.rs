//! Baseline de segurança web do composition root de referência.
//!
//! Cookies, CSRF, `Origin`/`Sec-Fetch-*`, CORS, cache e headers são decididos aqui
//! como funções puras testáveis; o handler nunca monta `Location`, cookie ou
//! header sensível por texto livre. Nenhum token/código/PII entra em erro ou log.

use http::HeaderMap;
use subtle::ConstantTimeEq;

/// Modo de cookie de estado OAuth; `FormPost` só é aceito com binding server-side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthStateCookieMode {
    /// Callback top-level GET: `SameSite=Lax` acompanha a navegação.
    Query,
    /// Callback `form_post` cross-site: exige `SameSite=None; Secure` e binding explícito.
    FormPost,
}

/// Binding server-side do estado OAuth em callback `form_post`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormPostBinding {
    /// Sem binding verificado (cookie `Lax` não acompanha POST cross-site).
    Absent,
    /// Binding single-use verificado no servidor para o navegador/sessão.
    Verified,
}

/// Política de popup OAuth para `Cross-Origin-Opener-Policy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PopupPolicy {
    /// Sem popup: COOP `same-origin`.
    Deny,
    /// Popup OAuth permitido: COOP `same-origin-allow-popups`.
    AllowOAuthPopup,
}

/// Classe de cache de resposta.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheClass {
    /// Login/callback/step-up/token/decisão sensível: `no-store`.
    NoStore,
    /// Página autenticada navegável: `private, no-cache` (preserva `bfcache`).
    PrivateNavigable,
    /// Público sem dado autenticado: `no-cache`.
    Default,
}

/// Lista de headers (`nome`, `valor`) produzida pelo root.
pub type HeaderPairs = Vec<(&'static str, String)>;

fn valid_cookie_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b';' && byte != b',')
}

/// Cookie `__Host-oauth-state` de estado transitório single-use.
///
/// # Errors
///
/// Devolve `Err` para valor vazio, longo ou com controle/`;`.
pub fn oauth_state_cookie(
    value: &str,
    max_age_secs: u64,
    mode: OAuthStateCookieMode,
) -> Result<String, &'static str> {
    if !valid_cookie_value(value) {
        return Err("estado OAuth inválido");
    }
    let same_site = match mode {
        OAuthStateCookieMode::Query => "Lax",
        OAuthStateCookieMode::FormPost => "None",
    };
    Ok(format!(
        "__Host-oauth-state={value}; Path=/; Max-Age={max_age_secs}; Secure; HttpOnly; SameSite={same_site}"
    ))
}

/// Valida o `state` apresentado em tempo constante e exige binding server-side em `form_post`.
#[must_use]
pub fn oauth_state_binding_valid(
    presented: Option<&str>,
    expected: &str,
    mode: OAuthStateCookieMode,
    binding: FormPostBinding,
) -> bool {
    if expected.is_empty() {
        return false;
    }
    if mode == OAuthStateCookieMode::FormPost && binding != FormPostBinding::Verified {
        return false;
    }
    let Some(presented) = presented else {
        return false;
    };
    if presented.len() != expected.len() {
        return false;
    }
    bool::from(presented.as_bytes().ct_eq(expected.as_bytes()))
}

/// Rotaciona a sessão: o novo id precisa ser diferente e válido; devolve o novo cookie.
///
/// # Errors
///
/// Devolve `Err` para id vazio/igual ou caracteres inválidos.
pub fn rotated_session_cookie(
    previous: &str,
    fresh: &str,
    max_age_secs: u64,
) -> Result<String, &'static str> {
    if previous.is_empty() || !valid_cookie_value(fresh) || previous == fresh {
        return Err("rotação exige nova sessão opaca");
    }
    crate::session_set_cookie(fresh, max_age_secs)
}

/// Verifica `Origin` exato contra uma origem configurada (sem wildcard/`null`).
#[must_use]
pub fn origin_matches(origin: Option<&str>, expected_origin: &str) -> bool {
    let Some(origin) = origin else {
        return false;
    };
    if origin == "null" || origin.contains('*') {
        return false;
    }
    let Ok(parsed) = url::Url::parse(origin) else {
        return false;
    };
    let Ok(expected) = url::Url::parse(expected_origin) else {
        return false;
    };
    parsed.origin() == expected.origin()
}

/// Defesa em profundidade: bloqueia `Sec-Fetch-*` cross-site não navegacional.
///
/// Ausência de headers não é prova de origem; o token CSRF e `Origin` continuam
/// obrigatórios para mutações.
#[must_use]
pub fn fetch_metadata_allows(headers: &HeaderMap) -> bool {
    let site = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok());
    if site != Some("cross-site") {
        return true;
    }
    let mode = headers
        .get("sec-fetch-mode")
        .and_then(|value| value.to_str().ok());
    mode == Some("navigate")
}

/// Headers baseline de resposta autenticada; CSP usa nonce por resposta, sem `unsafe-inline`.
///
/// # Errors
///
/// Devolve `Err` para nonce vazio ou fora de base64url/ASCII seguro.
pub fn security_headers(csp_nonce: &str, popup: PopupPolicy) -> Result<HeaderPairs, &'static str> {
    if csp_nonce.is_empty()
        || csp_nonce.len() > 128
        || csp_nonce
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    {
        return Err("nonce CSP inválido");
    }
    let coop = match popup {
        PopupPolicy::AllowOAuthPopup => "same-origin-allow-popups",
        PopupPolicy::Deny => "same-origin",
    };
    let csp = format!(
        "default-src 'self'; script-src 'self' 'nonce-{csp_nonce}' 'strict-dynamic'; \
         style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; \
         base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    );
    Ok(vec![
        (
            "Strict-Transport-Security",
            "max-age=63072000; includeSubDomains; preload".to_owned(),
        ),
        ("Content-Security-Policy", csp),
        ("X-Content-Type-Options", "nosniff".to_owned()),
        (
            "Referrer-Policy",
            "strict-origin-when-cross-origin".to_owned(),
        ),
        ("Cross-Origin-Opener-Policy", coop.to_owned()),
        ("Cross-Origin-Resource-Policy", "same-origin".to_owned()),
        (
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), publickey-credentials-get=(self), publickey-credentials-create=(self)"
                .to_owned(),
        ),
    ])
}

/// Cache coerente: callback/login/step-up usam `no-store`; página autenticada navegável
/// usa `private, no-cache` para preservar `bfcache`.
#[must_use]
pub const fn cache_control_header(class: CacheClass) -> &'static str {
    match class {
        CacheClass::NoStore => "no-store",
        CacheClass::PrivateNavigable => "private, no-cache",
        CacheClass::Default => "no-cache",
    }
}

/// Headers de callback OAuth: sem cache, sem Referer e sem código em histórico de terceiros.
#[must_use]
pub fn callback_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Cache-Control", "no-store"),
        ("Referrer-Policy", "no-referrer"),
        ("Pragma", "no-cache"),
    ]
}

/// CORS de origem exata; nunca reflete origem arbitrária nem combina `*` com credenciais.
#[must_use]
pub fn cors_headers(origin: Option<&str>, allowed_origins: &[&str]) -> Vec<(String, String)> {
    let Some(origin) = origin else {
        return vec![(String::from("Vary"), String::from("Origin"))];
    };
    let allowed = allowed_origins
        .iter()
        .any(|candidate| origin_matches(Some(origin), candidate));
    if !allowed {
        return vec![(String::from("Vary"), String::from("Origin"))];
    }
    vec![
        (
            String::from("Access-Control-Allow-Origin"),
            origin.to_owned(),
        ),
        (
            String::from("Access-Control-Allow-Credentials"),
            String::from("true"),
        ),
        (String::from("Vary"), String::from("Origin")),
    ]
}

/// Header `Retry-After` aplicado somente quando há throttle/indisponibilidade temporária.
#[must_use]
pub fn retry_after_header(seconds: u64) -> (&'static str, String) {
    ("Retry-After", seconds.to_string())
}
