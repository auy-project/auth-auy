//! Engine ergonômico: sessão, autorização e step-up com portas injetadas.
//!
//! O caminho simples usa [`AuthEngine`] com [`SessionStore`] (em memória há
//! `MemorySessionStore` sob feature `std`). O controle avançado continua disponível
//! pelas portas e tipos de baixo nível: `AuthFlow`, `AmrLedger`, `StepUpPolicy`,
//! `SecondFactor`, `AuthzPolicy` e `SessionStore`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::max;
use core::fmt;
use core::marker::PhantomData;

use crate::amr::{
    AmrEntry, AmrLedger, DenyReason, FactorSet, ProofPurpose, StepUpOutcome, StepUpPolicy,
};
use crate::assurance::{Assurance, AssuranceSource, AuthenticationMethod, FactorProfile};
use crate::authz::{AccessContext, AccessRequest, Authority, AuthzPolicy, Decision, DenyAllPolicy};
use crate::contract::{ChallengeHandle, Duration, SessionId, Timestamp};
use crate::error::AuthError;
use crate::factor::{ChallengeOffer, FactorError, FactorProof, FactorProofResult, SecondFactor};
use crate::login::VerifiedIdentity;
use crate::session::{HumanSession, SessionStatus, SessionStore, SessionView, Validity};

/// Política de criação de sessão: validade explícita, sem `Default` implícito.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionPolicy {
    lifetime: Duration,
}

impl SessionPolicy {
    /// Cria política com validade explícita; `sign_in` rejeita duração zero.
    #[must_use]
    pub const fn new(lifetime: Duration) -> Self {
        Self { lifetime }
    }

    /// Validade da sessão.
    #[must_use]
    pub const fn lifetime(&self) -> Duration {
        self.lifetime
    }
}

/// Prova de segundo fator para `AuthEngine::complete_step_up`.
pub struct StepUpProof {
    method: AuthenticationMethod,
    handle: ChallengeHandle,
    proof: FactorProof,
}

impl StepUpProof {
    /// Monta prova a partir de método, handle e material transitório.
    #[must_use]
    pub const fn new(
        method: AuthenticationMethod,
        handle: ChallengeHandle,
        proof: FactorProof,
    ) -> Self {
        Self {
            method,
            handle,
            proof,
        }
    }

    /// Monta prova a partir da oferta emitida por `require_step_up`.
    #[must_use]
    pub fn from_offer(offer: &ChallengeOffer, proof: FactorProof) -> Self {
        Self {
            method: offer.method(),
            handle: offer.handle().clone(),
            proof,
        }
    }

    /// Método declarado.
    #[must_use]
    pub const fn method(&self) -> AuthenticationMethod {
        self.method
    }

    /// Handle do desafio.
    #[must_use]
    pub const fn handle(&self) -> &ChallengeHandle {
        &self.handle
    }
}

impl fmt::Debug for StepUpProof {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StepUpProof")
            .field("method", &self.method)
            .field("handle", &"<redacted>")
            .field("proof", &self.proof)
            .finish()
    }
}

/// Resultado de alto nível de `AuthEngine::require_step_up`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepUpAction {
    /// A política já está satisfeita por prova fresca no ledger.
    Satisfied,
    /// É necessário enviar a `offer` ao cliente e receber a prova.
    Challenge {
        /// Oferta de desafio opaca emitida pelo fator escolhido; o conteúdo público de
        /// apresentação (quando houver) fica em `offer.presentation()`.
        offer: ChallengeOffer,
    },
    /// Nenhum fator elegível inscrito; o root deve orientar enrollment.
    EnrollmentRequired {
        /// Fatores candidatos na ordem declarada pelo engine.
        eligible: FactorSet,
    },
    /// Nenhum fator foi registrado no engine.
    NotConfigured,
    /// A sessão não existe/expirou ou a política negou.
    Denied {
        /// Motivo estável da negativa.
        reason: DenyReason,
    },
    /// O fator escolhido falhou por indisponibilidade/throttle antes do desafio.
    FactorUnavailable {
        /// Método que falhou.
        method: AuthenticationMethod,
        /// Erro uniforme do fator.
        error: FactorError,
    },
}

impl StepUpAction {
    /// Se a política já está satisfeita.
    #[must_use]
    pub const fn is_satisfied(&self) -> bool {
        matches!(self, Self::Satisfied)
    }
}

/// Estado de builder sem política de autorização; não é possível chamar `build`.
#[derive(Clone, Copy, Debug)]
pub struct MissingPolicy;

/// Estado de builder com política obrigatória configurada.
#[derive(Clone, Copy, Debug)]
pub struct PolicyConfigured;

/// Builder tipado de [`AuthEngine`]: a política de autorização é obrigatória em compilação.
pub struct AuthEngineBuilder<State> {
    store: Arc<dyn SessionStore>,
    policy: Option<Arc<dyn AuthzPolicy>>,
    factors: Vec<Arc<dyn SecondFactor>>,
    future_skew: Duration,
    state: PhantomData<State>,
}

impl AuthEngineBuilder<MissingPolicy> {
    /// Configura a política única de autorização por requisição.
    #[must_use]
    pub fn policy(self, policy: Arc<dyn AuthzPolicy>) -> AuthEngineBuilder<PolicyConfigured> {
        AuthEngineBuilder {
            store: self.store,
            policy: Some(policy),
            factors: self.factors,
            future_skew: self.future_skew,
            state: PhantomData,
        }
    }
}

impl<State> AuthEngineBuilder<State> {
    /// Registra um fator para step-up; a ordem de registro é preservada.
    #[must_use]
    pub fn factor(mut self, factor: Arc<dyn SecondFactor>) -> Self {
        self.factors.push(factor);
        self
    }

    /// Tolerância de skew para provas no futuro; default de 30 segundos.
    #[must_use]
    pub const fn future_skew(mut self, skew: Duration) -> Self {
        self.future_skew = skew;
        self
    }
}

impl AuthEngineBuilder<PolicyConfigured> {
    /// Fecha o builder e devolve o engine pronto.
    #[must_use]
    pub fn build(self) -> AuthEngine {
        AuthEngine {
            store: self.store,
            policy: self
                .policy
                .unwrap_or_else(|| Arc::new(DenyAllPolicy::new())),
            factors: self.factors,
            future_skew: self.future_skew,
        }
    }
}

/// Orquestrador ergonômico de sessão, autorização e step-up.
///
/// O engine não implementa protocolo de provedor nem crypto; ele coordena as portas
/// injetadas e mantém o caminho padrão seguro. Para controle agressivo, use diretamente
/// as portas e tipos de baixo nível.
#[derive(Clone)]
pub struct AuthEngine {
    store: Arc<dyn SessionStore>,
    policy: Arc<dyn AuthzPolicy>,
    factors: Vec<Arc<dyn SecondFactor>>,
    future_skew: Duration,
}

impl AuthEngine {
    /// Inicia o builder exigindo política antes de `build`.
    #[must_use]
    pub fn builder(store: Arc<dyn SessionStore>) -> AuthEngineBuilder<MissingPolicy> {
        AuthEngineBuilder {
            store,
            policy: None,
            factors: Vec::new(),
            future_skew: Duration::from_secs(30),
            state: PhantomData,
        }
    }

    /// Cria uma sessão verificada a partir de uma identidade já validada pelo provedor.
    ///
    /// O ledger recebe uma entrada `Login` para cada método declarado na identidade e
    /// `auth_time` é o instante lógico `now`.
    ///
    /// # Errors
    ///
    /// Devolve erro de entrada para validade zero/overflow ou erro da porta de sessão.
    pub async fn sign_in(
        &self,
        identity: VerifiedIdentity,
        session_id: SessionId,
        policy: &SessionPolicy,
        now: Timestamp,
    ) -> Result<HumanSession, AuthError> {
        if policy.lifetime().as_secs() == 0 {
            return Err(AuthError::invalid_input("validade de sessão obrigatória"));
        }
        let expires_at = now
            .checked_add(policy.lifetime())
            .ok_or_else(|| AuthError::invalid_input("validade de sessão inválida"))?;
        let validity = Validity::try_new(now, expires_at)?;
        let mut ledger = AmrLedger::new(Some(now), Vec::new());
        for method in identity.methods() {
            let entry = AmrEntry::new(
                *method,
                identity.assurance().level(),
                now,
                ProofPurpose::Login,
            )?;
            ledger.record(entry);
        }
        let session = SessionView::new(
            session_id,
            identity.subject().clone(),
            identity.assurance().clone(),
            ledger,
            validity,
        )
        .with_credential_epoch(self.store.credential_epoch(identity.subject()).await?);
        let human = HumanSession::try_new(identity, session)?;
        self.store.save(&human).await?;
        Ok(human)
    }

    /// Carrega uma sessão pelo id, sem avaliar tempo (para inspeção/adaptação avançada).
    ///
    /// # Errors
    ///
    /// Propaga o erro redigido da porta de sessão.
    pub async fn session(&self, id: &SessionId) -> Result<Option<HumanSession>, AuthError> {
        self.store.load(id).await
    }

    /// Carrega a sessão somente se estiver ativa no instante lógico informado.
    ///
    /// # Errors
    ///
    /// Propaga o erro redigido da porta de sessão.
    pub async fn active_session(
        &self,
        id: &SessionId,
        now: Timestamp,
    ) -> Result<Option<HumanSession>, AuthError> {
        let Some(session) = self.store.load(id).await? else {
            return Ok(None);
        };
        let current_epoch = self
            .store
            .credential_epoch(session.session().subject())
            .await?;
        if session.session().is_active_at(now)
            && session.session().credential_epoch() == current_epoch
        {
            Ok(Some(session))
        } else {
            Ok(None)
        }
    }

    /// Marca a sessão como revogada; idempotente para sessão inexistente.
    ///
    /// # Errors
    ///
    /// Propaga erro da porta de sessão ou de coerência da sessão.
    pub async fn revoke(&self, id: &SessionId) -> Result<(), AuthError> {
        let Some(session) = self.store.load(id).await? else {
            return Ok(());
        };
        let view = session
            .session()
            .clone()
            .with_status(SessionStatus::Revoked);
        let revoked = HumanSession::try_new(session.identity().clone(), view)?;
        self.store.save(&revoked).await
    }

    /// Decisão única de autorização para a sessão humana no instante `now`.
    ///
    /// Sessão inexistente/expirada/revogada devolve `Deny(Unauthenticated)`. Delegação
    /// e mandato continuam no caminho de baixo nível (`AuthzPolicy::decide`).
    ///
    /// # Errors
    ///
    /// Propaga erro redigido da porta de sessão.
    pub async fn authorize(
        &self,
        id: &SessionId,
        request: &AccessRequest,
        now: Timestamp,
    ) -> Result<Decision, AuthError> {
        let Some(session) = self.active_session(id, now).await? else {
            return Ok(Decision::Deny {
                reason: DenyReason::Unauthenticated,
            });
        };
        let context = AccessContext::try_new(Authority::Human(session), None);
        Ok(self.policy.decide(&context, request))
    }

    /// Avalia step-up e, se necessário, inicia o desafio do primeiro fator elegível.
    ///
    /// # Errors
    ///
    /// Propaga erro redigido da porta de sessão.
    pub async fn require_step_up(
        &self,
        id: &SessionId,
        policy: &StepUpPolicy,
        now: Timestamp,
    ) -> Result<StepUpAction, AuthError> {
        let Some(session) = self.active_session(id, now).await? else {
            return Ok(StepUpAction::Denied {
                reason: DenyReason::Unauthenticated,
            });
        };
        let profiles: Vec<FactorProfile> =
            self.factors.iter().map(|factor| factor.profile()).collect();
        let outcome = policy.evaluate(session.session().amr(), now, &profiles, self.future_skew);
        match outcome {
            StepUpOutcome::Satisfied => Ok(StepUpAction::Satisfied),
            StepUpOutcome::Denied { reason } => Ok(StepUpAction::Denied { reason }),
            StepUpOutcome::NotConfigured => Ok(StepUpAction::NotConfigured),
            StepUpOutcome::EnrollmentRequired { eligible } => {
                Ok(StepUpAction::EnrollmentRequired { eligible })
            }
            StepUpOutcome::ChallengeRequired { eligible, .. } => {
                self.begin_challenge(&session, &eligible).await
            }
        }
    }

    #[allow(
        clippy::excessive_nesting,
        reason = "loop de despacho tenta fatores em ordem e retorna o primeiro desafio/erro disponível"
    )]
    async fn begin_challenge(
        &self,
        session: &HumanSession,
        eligible: &FactorSet,
    ) -> Result<StepUpAction, AuthError> {
        for method in eligible.as_slice() {
            if let Some(action) = self.begin_for_method(session, *method).await {
                return Ok(action);
            }
        }
        Ok(StepUpAction::EnrollmentRequired {
            eligible: eligible.clone(),
        })
    }

    async fn begin_for_method(
        &self,
        session: &HumanSession,
        method: AuthenticationMethod,
    ) -> Option<StepUpAction> {
        let factor = self.factor_for(method)?;
        match factor.begin(session.identity(), ProofPurpose::StepUp).await {
            Ok(offer) => Some(StepUpAction::Challenge { offer }),
            Err(FactorError::NotEnrolled) => None,
            Err(error) => Some(StepUpAction::FactorUnavailable { method, error }),
        }
    }

    /// Verifica a prova de step-up, registra no ledger e atualiza a assurance da sessão.
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError`] (não [`AuthError`]): `Unavailable`/`Rejected` para falha de
    /// sessão/porta e as variantes do fator, sem repetir prova, sujeito ou handle.
    pub async fn complete_step_up(
        &self,
        session_id: &SessionId,
        proof: StepUpProof,
        now: Timestamp,
    ) -> Result<HumanSession, FactorError> {
        let Some(session) = self
            .active_session(session_id, now)
            .await
            .map_err(|_| FactorError::Unavailable)?
        else {
            return Err(FactorError::Rejected);
        };
        let method = proof.method;
        let factor = self.factor_for(method).ok_or(FactorError::NotEnrolled)?;
        let result: FactorProofResult = factor
            .verify(session.identity(), &proof.handle, proof.proof)
            .await?;
        if result.method() != method || result.purpose() != ProofPurpose::StepUp {
            return Err(FactorError::Rejected);
        }
        let entry = AmrEntry::new(
            result.method(),
            result.level(),
            result.completed_at(),
            result.purpose(),
        )
        .map_err(|_| FactorError::InvalidInput)?;
        let current = session.session().assurance().level();
        let next = max(current, result.level());
        let mut view = session.session().clone();
        view.record_factor(entry);
        if next > current {
            view = view.with_assurance(Assurance::new(next, AssuranceSource::Policy));
        }
        let updated = HumanSession::try_new(session.identity().clone(), view)
            .map_err(|_| FactorError::Internal)?;
        self.store
            .save(&updated)
            .await
            .map_err(|_| FactorError::Unavailable)?;
        Ok(updated)
    }

    /// Fator registrado para o método, se houver.
    #[must_use]
    pub fn factor_for(&self, method: AuthenticationMethod) -> Option<&Arc<dyn SecondFactor>> {
        self.factors
            .iter()
            .find(|factor| factor.profile().method() == method)
    }

    /// Fatores registrados na ordem de configuração.
    #[must_use]
    pub fn factors(&self) -> &[Arc<dyn SecondFactor>] {
        &self.factors
    }

    /// Porta de sessão compartilhada; útil para adaptadores avançados.
    #[must_use]
    pub const fn store(&self) -> &Arc<dyn SessionStore> {
        &self.store
    }

    /// Política única configurada.
    #[must_use]
    pub const fn policy(&self) -> &Arc<dyn AuthzPolicy> {
        &self.policy
    }
}

impl fmt::Debug for AuthEngine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthEngine")
            .field("factors", &self.factors.len())
            .field("future_skew", &self.future_skew)
            .finish_non_exhaustive()
    }
}
