//! Harness de referência (não publicado) para a integração web do `auth-auy`.
//!
//! O root traduz `Authorizer::decide` para a única `AuthzPolicy` do domínio, mantém a
//! confirmação de efeitos consequentes ligada ao `Grant` e compõe formulários com
//! `template-auy`/`html-auy`. Tipos de autenticação nunca entram no contrato do router.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![allow(
    clippy::excessive_nesting,
    reason = "harness de referencia encadeia decisoes de politica com early-return explicito"
)]

use std::sync::Arc;

mod hardening;
mod oauth_only;
mod outbox;
mod provider_error;
pub(crate) mod provider_support;
mod providers;
mod web_security;

pub use hardening::{BlockingRecoveryKdf, MemoryHardeningGate};
pub use oauth_only::{OAuthOnlyConfig, OAuthOnlyProvider};
pub use outbox::ReceiptOutbox;
pub use provider_error::ProviderError;
pub use providers::{OidcProvider, OidcProviderConfig};
pub use web_security::{
    CacheClass, FormPostBinding, HeaderPairs, OAuthStateCookieMode, PopupPolicy,
    cache_control_header, callback_headers, cors_headers, fetch_metadata_allows,
    oauth_state_binding_valid, oauth_state_cookie, origin_matches, retry_after_header,
    rotated_session_cookie, security_headers,
};

use auth_auy::{
    AccessContext, AccessRequest, AssuranceLevel, Authority, AuthzPolicy, Decision, EffectClass,
    SubjectId, subject_of,
};
use http::{HeaderMap, Method};
use router_auy::authority::{
    AuthContext, AuthMechanism, Authorization, Authorizer, AuthorizerFuture, ConfirmationFuture,
    ConfirmationLedger, EffectDecision, EffectRequest,
};
use router_auy::contract::{EffectClass as RouteEffectClass, OperationId};
use router_auy::error::RouteError;

/// Contexto opaco mínimo anexado ao `Grant`, sem token, cookie ou PII.
#[derive(Clone, Debug)]
pub struct BridgeContext {
    subject: SubjectId,
    assurance: AssuranceLevel,
}

impl BridgeContext {
    /// Cria o contexto verificado.
    #[must_use]
    pub const fn new(subject: SubjectId, assurance: AssuranceLevel) -> Self {
        Self { subject, assurance }
    }

    /// Sujeito pseudônimo.
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// Nível de garantia declarado.
    #[must_use]
    pub const fn assurance(&self) -> AssuranceLevel {
        self.assurance
    }
}

/// Declara se o root configurou um `ConfirmationLedger` para efeitos consequentes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationLedgerMode {
    /// Ledger presente; `Confirm` consequente pode prosseguir até a confirmação.
    Required,
    /// Ledger ausente; qualquer `Confirm` é negado.
    Absent,
}

/// Ponte única entre `router_auy::authority::Authorizer` e `auth_auy::AuthzPolicy`.
pub struct AuthBridge {
    policy: Arc<dyn AuthzPolicy>,
    context: AccessContext,
    request: AccessRequest,
    ledger_mode: ConfirmationLedgerMode,
}

impl AuthBridge {
    /// Compõe a ponte com autoridade/requisição já verificadas pelo root.
    #[must_use]
    pub const fn new(
        policy: Arc<dyn AuthzPolicy>,
        context: AccessContext,
        request: AccessRequest,
        ledger_mode: ConfirmationLedgerMode,
    ) -> Self {
        Self {
            policy,
            context,
            request,
            ledger_mode,
        }
    }

    fn bridge_context(&self) -> Option<BridgeContext> {
        let subject = subject_of(&self.context)?.clone();
        let assurance = match self.context.authority() {
            Authority::Human(human) => human.session().assurance().level(),
            Authority::Delegated(delegated) => delegated.assurance_at_grant().level(),
        };
        Some(BridgeContext::new(subject, assurance))
    }
}

impl Authorizer for AuthBridge {
    fn decide<'a>(&'a self, _context: &'a AuthContext<'_>) -> AuthorizerFuture<'a> {
        Box::pin(async move {
            match self.policy.decide(&self.context, &self.request) {
                Decision::Permit => {
                    let context = self.bridge_context().ok_or(RouteError::Forbidden)?;
                    Ok(Authorization::session().with_context(context))
                }
                Decision::Deny { .. } => Err(RouteError::Forbidden),
                Decision::StepUp { .. } => Err(RouteError::StepUpRequired),
                Decision::RequireEnrollment { .. } => Err(RouteError::EnrollmentRequired),
                Decision::Review { .. } => Err(RouteError::ReviewRequired),
                Decision::Confirm { effect } => {
                    if self.ledger_mode == ConfirmationLedgerMode::Required
                        && effect == EffectClass::Consequential
                    {
                        let context = self.bridge_context().ok_or(RouteError::Forbidden)?;
                        Ok(Authorization::session().with_context(context))
                    } else {
                        Err(RouteError::Forbidden)
                    }
                }
            }
        })
    }
}

/// Ledger em memória de referência; amarra confirmação ao sujeito do `Grant`.
#[derive(Default)]
pub struct BridgeLedger {
    approved: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
}

impl BridgeLedger {
    /// Cria ledger vazio; toda confirmação exige aprovação explícita.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Aprova um id de confirmação para o sujeito; o id não é prova por si.
    ///
    /// # Errors
    ///
    /// Devolve erro para sujeito/id vazios ou lock envenenado.
    pub fn approve(&self, subject: &SubjectId, confirmation_id: &str) -> Result<(), RouteError> {
        if subject.as_str().is_empty() || confirmation_id.is_empty() {
            return Err(RouteError::InvalidRequest {
                reason: "confirmação inválida",
            });
        }
        let mut approved = self.approved.lock().map_err(|_| RouteError::Forbidden)?;
        approved.insert(
            String::from(confirmation_id),
            String::from(subject.as_str()),
        );
        drop(approved);
        Ok(())
    }
}

impl ConfirmationLedger for BridgeLedger {
    fn decide_async<'a>(&'a self, request: &'a EffectRequest<'a>) -> ConfirmationFuture<'a> {
        Box::pin(async move {
            if request.effect != RouteEffectClass::Consequential {
                return Ok(EffectDecision::Denied);
            }
            let Some(grant) = request.grant else {
                return Ok(EffectDecision::Denied);
            };
            if grant.mechanism() != AuthMechanism::Session {
                return Ok(EffectDecision::Denied);
            }
            let Some(context) = grant.context::<BridgeContext>() else {
                return Ok(EffectDecision::Denied);
            };
            let Some(confirmation) = request.confirmation else {
                return Ok(EffectDecision::Pending {
                    id: String::from("confirmation-required"),
                    diff: String::from("diff redigido pelo root"),
                });
            };
            let decision = {
                let Ok(approved) = self.approved.lock() else {
                    return Ok(EffectDecision::Denied);
                };
                let Some(subject) = approved.get(confirmation) else {
                    return Ok(EffectDecision::Denied);
                };
                if subject == context.subject().as_str() {
                    EffectDecision::Confirmed
                } else {
                    EffectDecision::Denied
                }
            };
            Ok(decision)
        })
    }
}

/// Cabeçalho `Set-Cookie` de sessão opaca com prefixo `__Host-` e atributos obrigatórios.
///
/// # Errors
///
/// Devolve `Err` para nome fora de `__Host-` ou valor vazio/controle.
pub fn session_set_cookie(value: &str, max_age_secs: u64) -> Result<String, &'static str> {
    if value.is_empty()
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || byte == b';')
    {
        return Err("cookie de sessão inválido");
    }
    Ok(format!(
        "__Host-session={value}; Path=/; Max-Age={max_age_secs}; Secure; HttpOnly; SameSite=Lax"
    ))
}

/// Headers de logout que limpam estado e cache no navegador.
#[must_use]
pub fn logout_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "Set-Cookie",
            "__Host-session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
        ),
        ("Clear-Site-Data", "\"cookies\", \"storage\", \"cache\""),
        ("Cache-Control", "no-store"),
        ("Referrer-Policy", "no-referrer"),
    ]
}

/// Valida `returnTo` contra allowlist exata de origens, sem path traversal nem userinfo.
#[must_use]
pub fn return_to_allowed(return_to: &str, allowed_origins: &[&str]) -> bool {
    if return_to.starts_with("//") {
        return false;
    }
    let Ok(parsed) = url::Url::parse(return_to) else {
        return false;
    };
    if !matches!(parsed.scheme(), "https" | "http") {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let origin = parsed.origin().ascii_serialization();
    if origin.is_empty() || origin == "null" {
        return false;
    }
    allowed_origins.iter().any(|allowed| {
        url::Url::parse(allowed)
            .is_ok_and(|allowed_url| allowed_url.origin().ascii_serialization() == origin)
    })
}

/// Renderiza o formulário de login sem jamais repreenchê-lo com senha.
///
/// # Errors
///
/// Devolve erro para ação/token inválidos.
pub fn render_login_form(
    action: &str,
    csrf_token: &str,
    email: &str,
    error: Option<&str>,
) -> Result<html_auy::Markup, &'static str> {
    use html_auy::LUrl;
    use template_auy::prelude::{
        AttrVal, Autocomplete, CsrfToken, EnterKeyHint, Field, FieldName, FieldState, Form,
        InputMode, InputType, Method, Text, view,
    };
    let action = LUrl::new(action).ok_or("ação inválida")?;
    let token = CsrfToken::new(csrf_token).ok_or("csrf inválido")?;
    let email_state = FieldState::new(AttrVal::new(email))
        .required(true)
        .autocomplete(Autocomplete::parse("username").ok_or("autocomplete")?)
        .inputmode(InputMode::Email)
        .enterkeyhint(EnterKeyHint::Next);
    let password_state = FieldState::new(AttrVal::new(""))
        .required(true)
        .autocomplete(Autocomplete::parse("current-password").ok_or("autocomplete")?);
    let mut email_state = email_state;
    if let Some(error) = error {
        email_state = email_state.error(Text::new(error));
    }
    let fields = view! {
        (Field::input(FieldName::new("email"), "E-mail", InputType::Email, &email_state));
        (Field::input(FieldName::new("password"), "Senha", InputType::Password, &password_state));
        button type="submit" { Text::new("Entrar") }
    }
    .into_markup();
    Ok(Form::open(
        &html_auy::Action::new(action),
        Method::Post(token),
        fields,
    ))
}

/// Renderiza o formulário de OTP em um único input colável, com teclado numérico.
///
/// # Errors
///
/// Devolve erro para ação/token inválidos.
pub fn render_otp_form(action: &str, csrf_token: &str) -> Result<html_auy::Markup, &'static str> {
    use html_auy::LUrl;
    use template_auy::prelude::{
        AttrVal, Autocapitalize, Autocomplete, Autocorrect, CsrfToken, EnterKeyHint, Field,
        FieldName, FieldState, Form, InputMode, InputType, Method, Text, view,
    };
    let action = LUrl::new(action).ok_or("ação inválida")?;
    let token = CsrfToken::new(csrf_token).ok_or("csrf inválido")?;
    let state = FieldState::new(AttrVal::new(""))
        .required(true)
        .autocomplete(Autocomplete::parse("one-time-code").ok_or("autocomplete")?)
        .inputmode(InputMode::Numeric)
        .enterkeyhint(EnterKeyHint::Done)
        .spellcheck(false)
        .autocapitalize(Autocapitalize::None)
        .autocorrect(Autocorrect::Off);
    let fields = view! {
        (Field::input(FieldName::new("code"), "Código", InputType::Text, &state));
        button type="submit" { Text::new("Confirmar") }
    }
    .into_markup();
    Ok(Form::open(
        &html_auy::Action::new(action),
        Method::Post(token),
        fields,
    ))
}

/// Constrói um `AuthContext` de teste/root para uma operação e headers.
#[must_use]
pub const fn auth_context<'a>(
    operation: OperationId,
    method: &'a Method,
    path: &'a str,
    headers: &'a HeaderMap,
    effect: RouteEffectClass,
) -> AuthContext<'a> {
    AuthContext {
        operation,
        method,
        path,
        headers,
        client_ip: None,
        effect,
    }
}
