//! Contexto de autoridade, autorização e decisão fechada.

use crate::amr::{DenyReason, FactorSet, StepUpPolicy};
use crate::contract::{ActionId, DestinationId, PurposeId, ResourceRef, SubjectId, TenantId};
use crate::delegation::{VerifiedDelegation, VerifiedMandate};
use crate::session::HumanSession;

pub use crate::risk::{
    ConsistencyChecker, IdentityEvidence, IdentityResolution, Inconsistency, InconsistencyKind,
    RiskAction, RiskAssessment, RiskPolicy, RiskSignal, RiskSignalKind, RiskThresholds, Severity,
};

/// Escopo de tenant explícito; nunca inferido de header/query/texto.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TenantScope {
    /// Escopo global explícito.
    Global,
    /// Tenant nomeado.
    Tenant(TenantId),
}

/// Classe de efeito de uma operação.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EffectClass {
    /// Somente leitura.
    ReadOnly,
    /// Muta estado sem consequência externa.
    Mutating,
    /// Efeito consequente (exige confirmação/ledger).
    Consequential,
}

impl EffectClass {
    /// Token estável.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Mutating => "mutating",
            Self::Consequential => "consequential",
        }
    }
}

/// Alvo tipado de uma requisição de autorização.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestTarget {
    action: ActionId,
    resource: ResourceRef,
    scope: TenantScope,
    audience: DestinationId,
    purpose: PurposeId,
}

impl RequestTarget {
    /// Cria alvo com ação, recurso, tenant, audiência e finalidade explícitos.
    #[must_use]
    pub const fn try_new(
        action: ActionId,
        resource: ResourceRef,
        scope: TenantScope,
        audience: DestinationId,
        purpose: PurposeId,
    ) -> Self {
        Self {
            action,
            resource,
            scope,
            audience,
            purpose,
        }
    }

    /// Ação.
    #[must_use]
    pub const fn action(&self) -> &ActionId {
        &self.action
    }

    /// Recurso.
    #[must_use]
    pub const fn resource(&self) -> &ResourceRef {
        &self.resource
    }

    /// Tenant explícito.
    #[must_use]
    pub fn scope(&self) -> TenantScope {
        self.scope.clone()
    }

    /// Audiência/destino.
    #[must_use]
    pub const fn audience(&self) -> &DestinationId {
        &self.audience
    }

    /// Finalidade.
    #[must_use]
    pub const fn purpose(&self) -> &PurposeId {
        &self.purpose
    }
}

/// Requisição de autorização com efeito declarado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessRequest {
    target: RequestTarget,
    effect: EffectClass,
}

impl AccessRequest {
    /// Cria requisição explícita.
    #[must_use]
    pub const fn try_new(target: RequestTarget, effect: EffectClass) -> Self {
        Self { target, effect }
    }

    /// Alvo tipado.
    #[must_use]
    pub const fn target(&self) -> &RequestTarget {
        &self.target
    }

    /// Classe de efeito.
    #[must_use]
    pub const fn effect(&self) -> EffectClass {
        self.effect
    }
}

/// Autoridade verificada da requisição.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authority {
    /// Sessão humana verificada.
    Human(HumanSession),
    /// Delegação de agente verificada.
    Delegated(VerifiedDelegation),
}

/// Contexto de autoridade: quem age e, opcionalmente, mandato verificado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessContext {
    authority: Authority,
    mandate: Option<VerifiedMandate>,
}

impl AccessContext {
    /// Cria contexto com autoridade e mandato explícitos.
    #[must_use]
    pub const fn try_new(authority: Authority, mandate: Option<VerifiedMandate>) -> Self {
        Self { authority, mandate }
    }

    /// Autoridade verificada.
    #[must_use]
    pub const fn authority(&self) -> &Authority {
        &self.authority
    }

    /// Mandato verificado, quando houver.
    #[must_use]
    pub const fn mandate(&self) -> Option<&VerifiedMandate> {
        self.mandate.as_ref()
    }
}

/// Motivo de revisão humana/risco.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReviewReason {
    /// Sinal de risco.
    Risk,
    /// Inconsistência de identidade.
    Inconsistency,
    /// Política local.
    Policy,
    /// Outro motivo declarado pelo root.
    Other,
}

impl ReviewReason {
    /// Token estável.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Risk => "risk",
            Self::Inconsistency => "inconsistency",
            Self::Policy => "policy",
            Self::Other => "other",
        }
    }
}

/// Decisão fechada de autorização; só `Permit` libera handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Permite a operação declarada.
    Permit,
    /// Nega com motivo estável.
    Deny {
        /// Motivo da negativa.
        reason: DenyReason,
    },
    /// Exige step-up; não é permissão.
    StepUp {
        /// Política de elevação avaliada.
        policy: StepUpPolicy,
    },
    /// Exige inscrição de fator; não é permissão.
    RequireEnrollment {
        /// Fatores candidatos.
        factors: FactorSet,
    },
    /// Envia para revisão; não é permissão.
    Review {
        /// Motivo da revisão.
        reason: ReviewReason,
    },
    /// Exige confirmação humana de efeito consequente; não é permissão.
    Confirm {
        /// Efeito que precisa confirmação.
        effect: EffectClass,
    },
}

impl Decision {
    /// Se a decisão concede permissão direta (somente `Permit`).
    #[must_use]
    pub const fn is_permit(&self) -> bool {
        matches!(self, Self::Permit)
    }
}

/// Porta única de autorização; ausência/erro fecha em `Deny`, nunca em `Permit`.
pub trait AuthzPolicy: Send + Sync {
    /// Decide por requisição com contexto verificado e alvo explícito.
    fn decide(&self, context: &AccessContext, request: &AccessRequest) -> Decision;
}

/// Política de referência que nega tudo.
#[derive(Clone, Copy, Debug)]
pub struct DenyAllPolicy;

/// Adaptador para declarar uma política pura a partir de uma função/clausura.
///
/// ```
/// use auth_auy::{Decision, PolicyFn};
/// let policy = PolicyFn::new(|_context, _request| Decision::Deny {
///     reason: auth_auy::DenyReason::PolicyDenied,
/// });
/// let _: &dyn auth_auy::AuthzPolicy = &policy;
/// ```
pub struct PolicyFn<F>(F);

impl<F> PolicyFn<F>
where
    F: Fn(&AccessContext, &AccessRequest) -> Decision + Send + Sync,
{
    /// Embrulha a função de decisão; ela deve ser pura e determinística.
    pub const fn new(function: F) -> Self {
        Self(function)
    }
}

impl<F> AuthzPolicy for PolicyFn<F>
where
    F: Fn(&AccessContext, &AccessRequest) -> Decision + Send + Sync,
{
    fn decide(&self, context: &AccessContext, request: &AccessRequest) -> Decision {
        (self.0)(context, request)
    }
}

#[allow(
    clippy::new_without_default,
    reason = "política de referência exige construção explícita; Default sugeriria permissão implícita"
)]
impl DenyAllPolicy {
    /// Cria política negadora.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl AuthzPolicy for DenyAllPolicy {
    fn decide(&self, _context: &AccessContext, _request: &AccessRequest) -> Decision {
        Decision::Deny {
            reason: DenyReason::PolicyDenied,
        }
    }
}

/// Sujeito humano associado a uma sessão, útil para mensagens sem PII.
#[must_use]
pub fn subject_of(context: &AccessContext) -> Option<&SubjectId> {
    match context.authority() {
        Authority::Human(human) => Some(human.session().subject()),
        Authority::Delegated(_) => None,
    }
}
