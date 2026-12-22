//! Políticas de delegação, mandato e aceite de confirmação humana.

use crate::amr::DenyReason;
use crate::assurance::AssuranceLevel;
use crate::authz::{AccessContext, AccessRequest, Authority, EffectClass};
use crate::contract::{ConfirmationId, Duration, ServiceId, SubjectId, Timestamp};
use crate::error::AuthError;

pub use crate::mandate::{
    CurrencyCode, DelegationGrant, DelegationParties, GrantScope, MandateScope, MandateTerms,
    Money, RevocationRef, Scope, Scopes, VerifiedDelegation, VerifiedMandate,
};

/// Validação pura de delegação contra a requisição e a época de revogação atual.
#[derive(Clone, Copy, Debug)]
pub struct DelegationPolicy;

impl DelegationPolicy {
    /// Cria política sem estado.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Valida delegação e escopo/audiência/finalidade/tenant.
    ///
    /// # Errors
    ///
    /// Devolve o motivo estável da negativa, sem ecoar valores sensíveis.
    pub fn validate(
        &self,
        context: &AccessContext,
        request: &AccessRequest,
        now: Timestamp,
        current_revocation: RevocationRef,
    ) -> Result<(), DenyReason> {
        let Authority::Delegated(verified) = context.authority() else {
            return Err(DenyReason::Unauthenticated);
        };
        let grant = verified.grant();
        if verified.revocation_ref().epoch() != current_revocation.epoch() {
            return Err(DenyReason::Revoked);
        }
        let validity = grant.validity();
        if now.as_unix_seconds() < validity.issued_at().as_unix_seconds()
            || now.as_unix_seconds() >= validity.expires_at().as_unix_seconds()
        {
            return Err(DenyReason::Expired);
        }
        let target = request.target();
        let scope = grant.scope();
        if scope.audience() != target.audience() {
            return Err(DenyReason::AudienceMismatch);
        }
        if scope.purpose() != target.purpose() {
            return Err(DenyReason::PolicyMismatch);
        }
        if scope.tenant() != target.scope() {
            return Err(DenyReason::ScopeMismatch);
        }
        if !scope.scopes().allows_action(target.action()) {
            return Err(DenyReason::ScopeMismatch);
        }
        Ok(())
    }
}

impl Default for DelegationPolicy {
    fn default() -> Self {
        Self
    }
}

/// Política pura de validação de mandato econômico.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MandatePolicy {
    trusted_issuer: ServiceId,
    currency: CurrencyCode,
    max_minor_units: i128,
}

impl MandatePolicy {
    /// Cria política com emissor confiável, moeda e teto inteiro.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] se o teto for negativo.
    pub fn try_new(
        trusted_issuer: ServiceId,
        currency: CurrencyCode,
        max_minor_units: i128,
    ) -> Result<Self, AuthError> {
        if max_minor_units < 0 {
            return Err(AuthError::invalid_input("teto de mandato negativo"));
        }
        Ok(Self {
            trusted_issuer,
            currency,
            max_minor_units,
        })
    }

    /// Valida presença, emissor, validade, moeda, valor e escopo do mandato.
    ///
    /// # Errors
    ///
    /// Devolve motivo estável de negativa.
    pub fn validate(
        &self,
        context: &AccessContext,
        request: &AccessRequest,
        now: Timestamp,
    ) -> Result<(), DenyReason> {
        let Some(mandate) = context.mandate() else {
            return Err(DenyReason::MandateMismatch);
        };
        if mandate.issuer() != &self.trusted_issuer {
            return Err(DenyReason::MandateMismatch);
        }
        let terms = mandate.terms();
        if now.as_unix_seconds() >= terms.expires_at().as_unix_seconds() {
            return Err(DenyReason::Expired);
        }
        let money = terms.money();
        if money.currency() != &self.currency
            || !money.is_non_negative()
            || money.minor_units() > self.max_minor_units
        {
            return Err(DenyReason::MandateMismatch);
        }
        let scope = terms.scope();
        let target = request.target();
        let target_tenant = target.scope();
        if scope.audience() != target.audience()
            || scope.purpose() != target.purpose()
            || scope.tenant() != target_tenant
            || !scope.scopes().allows_action(target.action())
        {
            return Err(DenyReason::MandateMismatch);
        }
        Ok(())
    }
}

/// Política de garantia/frescor para aceite de confirmação humana.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmationPolicy {
    min_assurance: AssuranceLevel,
    max_age: Duration,
}

impl ConfirmationPolicy {
    /// Cria política explícita.
    #[must_use]
    pub const fn new(min_assurance: AssuranceLevel, max_age: Duration) -> Self {
        Self {
            min_assurance,
            max_age,
        }
    }

    /// Assurance mínima.
    #[must_use]
    pub const fn min_assurance(&self) -> AssuranceLevel {
        self.min_assurance
    }

    /// Idade máxima da autenticação/prova para aceite.
    #[must_use]
    pub const fn max_age(&self) -> Duration {
        self.max_age
    }
}

/// Prova de aceite humano de efeito consequente; não executa o efeito.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedEffect {
    confirmation_id: ConfirmationId,
    effect: EffectClass,
    subject: SubjectId,
}

impl ConfirmedEffect {
    /// Confirmação aceita.
    #[must_use]
    pub const fn confirmation_id(&self) -> &ConfirmationId {
        &self.confirmation_id
    }

    /// Classe do efeito confirmado.
    #[must_use]
    pub const fn effect(&self) -> EffectClass {
        self.effect
    }

    /// Sujeito humano que confirmou.
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }
}

/// Porta/validação do aceite de confirmação humana.
#[derive(Clone, Copy, Debug)]
pub struct ConfirmationAcceptance;

impl ConfirmationAcceptance {
    /// Valida que o aceite vem de sessão humana ativa, com assurance e frescor mínimos.
    ///
    /// # Errors
    ///
    /// Devolve motivo estável; agente/delegação nunca confirma efeito consequente.
    pub fn try_accept(
        context: &AccessContext,
        effect: EffectClass,
        confirmation_id: &ConfirmationId,
        policy: &ConfirmationPolicy,
        now: Timestamp,
    ) -> Result<ConfirmedEffect, DenyReason> {
        if !matches!(effect, EffectClass::Consequential) {
            return Err(DenyReason::ConfirmationRequired);
        }
        let Authority::Human(human) = context.authority() else {
            return Err(DenyReason::ConfirmationInvalid);
        };
        let session = human.session();
        if !session.is_active_at(now)
            || !session
                .assurance()
                .level()
                .satisfies(policy.min_assurance())
        {
            return Err(DenyReason::InsufficientAssurance);
        }
        let Some(authenticated_at) = session.amr().authenticated_at() else {
            return Err(DenyReason::AuthTimeMissing);
        };
        let Some(elapsed) = now.checked_sub(authenticated_at) else {
            return Err(DenyReason::FutureProof);
        };
        if policy.max_age().as_secs() == 0 || elapsed.as_secs() >= policy.max_age().as_secs() {
            return Err(DenyReason::ConfirmationInvalid);
        }
        Ok(ConfirmedEffect {
            confirmation_id: confirmation_id.clone(),
            effect,
            subject: human.session().subject().clone(),
        })
    }
}
