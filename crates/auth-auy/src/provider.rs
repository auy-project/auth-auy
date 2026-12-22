//! Provedores como política, e-mail verificado e identidade verificada.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::assurance::{Assurance, AssuranceLevel, AssuranceSource, AuthenticationMethod};
use crate::contract::SubjectId;
use crate::error::AuthError;

/// Provedor de identidade conhecido; Gmail não é provedor separado.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProviderKind {
    /// Provedor local do root (senha, recuperação e fatores locais).
    Local,
    /// Google (domínio da conta é política, não provedor).
    Google,
    /// Apple (e-mail relay não é identidade; `amr` não é usado).
    Apple,
    /// GitHub OAuth-only.
    GitHub,
    /// Discord OAuth-only.
    Discord,
    /// gov.br com selos/assurance explícitos.
    GovBr,
    /// Provedor desconhecido, menor confiança e falha fechada.
    Unknown,
}

impl ProviderKind {
    /// Todos os provedores fechados.
    pub const ALL: [Self; 7] = [
        Self::Local,
        Self::Google,
        Self::Apple,
        Self::GitHub,
        Self::Discord,
        Self::GovBr,
        Self::Unknown,
    ];

    /// Token estável.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Google => "google",
            Self::Apple => "apple",
            Self::GitHub => "github",
            Self::Discord => "discord",
            Self::GovBr => "gov_br",
            Self::Unknown => "unknown",
        }
    }

    /// Política declarada do provedor; provedor novo é configuração + ADR, não protocolo no crate.
    #[must_use]
    pub const fn policy(self) -> ProviderPolicy {
        match self {
            Self::Local => Self::local_policy(),
            Self::Google => ProviderPolicy::new(
                self,
                FlowCapability::Oidc,
                true,
                true,
                true,
                AssuranceLevel::Aal2,
                true,
                true,
            ),
            Self::Apple => ProviderPolicy::new(
                self,
                FlowCapability::Oidc,
                true,
                true,
                false,
                AssuranceLevel::Aal2,
                true,
                true,
            ),
            Self::GitHub | Self::Discord => Self::oauth_only_policy(self),
            Self::GovBr => Self::gov_br_policy(),
            Self::Unknown => Self::unknown_policy(),
        }
    }

    const fn local_policy() -> ProviderPolicy {
        ProviderPolicy::new(
            Self::Local,
            FlowCapability::Local,
            false,
            false,
            false,
            AssuranceLevel::Aal2,
            false,
            false,
        )
    }

    const fn oauth_only_policy(kind: Self) -> ProviderPolicy {
        ProviderPolicy::new(
            kind,
            FlowCapability::OAuthOnly,
            false,
            true,
            false,
            AssuranceLevel::Aal1,
            false,
            true,
        )
    }

    const fn gov_br_policy() -> ProviderPolicy {
        ProviderPolicy::new(
            Self::GovBr,
            FlowCapability::Oidc,
            true,
            false,
            true,
            AssuranceLevel::Aal3,
            true,
            true,
        )
    }

    const fn unknown_policy() -> ProviderPolicy {
        ProviderPolicy::new(
            Self::Unknown,
            FlowCapability::Unknown,
            false,
            false,
            false,
            AssuranceLevel::Aal1,
            true,
            true,
        )
    }
}

/// Capacidade declarada do protocolo do provedor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlowCapability {
    /// OIDC com id_token validado.
    Oidc,
    /// OAuth2 sem id_token; perfil revalidado no provedor.
    OAuthOnly,
    /// Autenticação local do root (senha/fatores locais), sem fluxo OAuth.
    Local,
    /// Desconhecido; falha fechada.
    Unknown,
}

/// Política de domínio de e-mail (política, nunca identidade).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmailDomainPolicy {
    /// Root decide pelo domínio/allowlist.
    Any,
    /// Somente domínios explicitamente listados.
    Allowed(&'static [&'static str]),
}

/// Política de provedor; dados declarados, sem protocolo nem HTTP.
#[allow(
    clippy::struct_excessive_bools,
    reason = "tabela política declarativa de provedor, sem entrada de usuário"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderPolicy {
    kind: ProviderKind,
    capability: FlowCapability,
    emits_id_token: bool,
    verified_email_supported: bool,
    amr_supported: bool,
    max_assurance: AssuranceLevel,
    requires_nonce: bool,
    requires_pkce: bool,
}

impl ProviderPolicy {
    #[allow(
        clippy::fn_params_excessive_bools,
        clippy::too_many_arguments,
        reason = "tabela política declarativa de provedor, sem entrada de usuário"
    )]
    const fn new(
        kind: ProviderKind,
        capability: FlowCapability,
        emits_id_token: bool,
        verified_email_supported: bool,
        amr_supported: bool,
        max_assurance: AssuranceLevel,
        requires_nonce: bool,
        requires_pkce: bool,
    ) -> Self {
        Self {
            kind,
            capability,
            emits_id_token,
            verified_email_supported,
            amr_supported,
            max_assurance,
            requires_nonce,
            requires_pkce,
        }
    }

    /// Provedor dono da política.
    #[must_use]
    pub const fn kind(&self) -> ProviderKind {
        self.kind
    }

    /// Capacidade do protocolo.
    #[must_use]
    pub const fn capability(&self) -> FlowCapability {
        self.capability
    }

    /// Se o provedor emite `id_token` (nunca usado como autorização de API).
    #[must_use]
    pub const fn emits_id_token(&self) -> bool {
        self.emits_id_token
    }

    /// Se `VerifiedEmail` é possível com `email_verified` verdadeiro.
    #[must_use]
    pub const fn verified_email_supported(&self) -> bool {
        self.verified_email_supported
    }

    /// Se `amr`/selos do provedor são considerados pela política.
    #[must_use]
    pub const fn amr_supported(&self) -> bool {
        self.amr_supported
    }

    /// Assurance máxima declarada pelo provedor.
    #[must_use]
    pub const fn max_assurance(&self) -> AssuranceLevel {
        self.max_assurance
    }

    /// Se nonce é obrigatório.
    #[must_use]
    pub const fn requires_nonce(&self) -> bool {
        self.requires_nonce
    }

    /// Se PKCE S256 é obrigatório.
    #[must_use]
    pub const fn requires_pkce(&self) -> bool {
        self.requires_pkce
    }

    /// Política de domínio de e-mail.
    #[must_use]
    pub const fn email_domain_policy(&self) -> EmailDomainPolicy {
        EmailDomainPolicy::Any
    }
}

/// E-mail com evidência verificada do provedor; PII nunca aparece em `Debug`/`Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedEmail(String);

impl VerifiedEmail {
    /// Cria e-mail somente a partir de evidência verificada pelo adaptador/root.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para texto vazio, longo ou inválido.
    pub fn try_new_verified(email: &str) -> Result<Self, AuthError> {
        if email.is_empty()
            || email.len() > 254
            || email.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
            || !email.contains('@')
            || email.starts_with('@')
            || email.ends_with('@')
        {
            return Err(AuthError::invalid_input("e-mail verificado inválido"));
        }
        Ok(Self(String::from(email)))
    }

    /// Valor do e-mail para o root; nunca logar ou projetar.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for VerifiedEmail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedEmail(<redacted>)")
    }
}

impl fmt::Display for VerifiedEmail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedEmail(<redacted>)")
    }
}

/// Identidade verificada; somente fluxo/adaptador verificado a constrói.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    provider: ProviderKind,
    subject: SubjectId,
    email: Option<VerifiedEmail>,
    assurance: Assurance,
    methods: Vec<AuthenticationMethod>,
}

impl VerifiedIdentity {
    /// Cria identidade a partir de resultado de fluxo verificado.
    ///
    /// # Errors
    ///
    /// Devolve erro para provedor/método desconhecido ou assurance acima da capacidade declarada.
    pub fn from_verified_flow(
        provider: ProviderKind,
        subject: SubjectId,
        assurance: Assurance,
        method: AuthenticationMethod,
        email: Option<VerifiedEmail>,
    ) -> Result<Self, AuthError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.identity.from_verified_flow", {
                Self::from_verified_flow_inner(provider, subject, assurance, method, email)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            Self::from_verified_flow_inner(provider, subject, assurance, method, email)
        }
    }

    fn from_verified_flow_inner(
        provider: ProviderKind,
        subject: SubjectId,
        assurance: Assurance,
        method: AuthenticationMethod,
        email: Option<VerifiedEmail>,
    ) -> Result<Self, AuthError> {
        if provider == ProviderKind::Unknown {
            return Err(AuthError::invalid_input("provedor desconhecido"));
        }
        if method == AuthenticationMethod::Unknown {
            return Err(AuthError::invalid_input("método desconhecido"));
        }
        if assurance.level() > provider.policy().max_assurance() {
            return Err(AuthError::invalid_input(
                "assurance acima da política do provedor",
            ));
        }
        if provider == ProviderKind::Local {
            validate_local_method(method, &assurance)?;
        } else if matches!(
            method,
            AuthenticationMethod::Password | AuthenticationMethod::RecoveryCode
        ) {
            return Err(AuthError::invalid_input(
                "método local exige provedor local",
            ));
        }
        if email.is_some() && !provider.policy().verified_email_supported() {
            return Err(AuthError::invalid_input(
                "provedor não fornece e-mail verificado",
            ));
        }
        Ok(Self {
            provider,
            subject,
            email,
            assurance,
            methods: alloc::vec![method],
        })
    }

    /// Constrói a partir de uma política declarada, fixando a fonte de assurance em `Provider`.
    ///
    /// # Errors
    ///
    /// Mesmas validações de [`Self::from_verified_flow`].
    pub fn from_provider_evidence(
        provider: ProviderKind,
        subject: SubjectId,
        level: AssuranceLevel,
        method: AuthenticationMethod,
        email: Option<VerifiedEmail>,
    ) -> Result<Self, AuthError> {
        Self::from_verified_flow(
            provider,
            subject,
            Assurance::new(level, AssuranceSource::Provider),
            method,
            email,
        )
    }

    /// Provedor verificado.
    #[must_use]
    pub const fn provider(&self) -> ProviderKind {
        self.provider
    }

    /// Subject pseudônimo.
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// E-mail verificado, quando houver evidência.
    #[must_use]
    pub const fn email(&self) -> Option<&VerifiedEmail> {
        self.email.as_ref()
    }

    /// Assurance declarada.
    #[must_use]
    pub const fn assurance(&self) -> &Assurance {
        &self.assurance
    }

    /// Métodos declarados do login.
    #[must_use]
    pub fn methods(&self) -> &[AuthenticationMethod] {
        &self.methods
    }
}

fn validate_local_method(
    method: AuthenticationMethod,
    assurance: &Assurance,
) -> Result<(), AuthError> {
    if matches!(
        method,
        AuthenticationMethod::Federated | AuthenticationMethod::Unknown
    ) {
        return Err(AuthError::invalid_input(
            "provedor local exige método local",
        ));
    }
    if matches!(
        method,
        AuthenticationMethod::Password | AuthenticationMethod::RecoveryCode
    ) && assurance.level() > AssuranceLevel::Aal1
    {
        return Err(AuthError::invalid_input(
            "método local de primeiro fator não declara AAL2+",
        ));
    }
    Ok(())
}

impl fmt::Debug for VerifiedIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedIdentity")
            .field("provider", &self.provider)
            .field("assurance", &self.assurance)
            .field("methods", &self.methods)
            .field("subject", &"<redacted>")
            .field("email", &self.email.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl fmt::Display for VerifiedIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedIdentity(<redacted>)")
    }
}
