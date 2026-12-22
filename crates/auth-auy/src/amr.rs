//! Ledger de fatores, step-up e seus conjuntos fechados.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::assurance::{AssuranceLevel, AuthenticationMethod, FactorProfile};
use crate::contract::{Duration, Timestamp};
use crate::error::AuthError;

/// Conjunto de métodos permitidos, não vazio.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MethodSet(Vec<AuthenticationMethod>);

impl MethodSet {
    /// Cria conjunto validado; rejeita vazio e `Unknown`.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para conjunto vazio ou método desconhecido.
    pub fn try_new(methods: Vec<AuthenticationMethod>) -> Result<Self, AuthError> {
        if methods.is_empty() {
            return Err(AuthError::invalid_input("method set vazio"));
        }
        if methods.contains(&AuthenticationMethod::Unknown) {
            return Err(AuthError::invalid_input("method set contém Unknown"));
        }
        Ok(Self(methods))
    }

    /// Se contém o método.
    #[must_use]
    pub fn contains(&self, method: AuthenticationMethod) -> bool {
        self.0.contains(&method)
    }

    /// Métodos na ordem declarada.
    #[must_use]
    pub fn as_slice(&self) -> &[AuthenticationMethod] {
        &self.0
    }
}

/// Conjunto de fatores para enrollment, não vazio.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactorSet(Vec<AuthenticationMethod>);

impl FactorSet {
    /// Cria conjunto validado.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] quando vazio ou contém `Unknown`.
    pub fn try_new(methods: Vec<AuthenticationMethod>) -> Result<Self, AuthError> {
        if methods.is_empty() || methods.contains(&AuthenticationMethod::Unknown) {
            return Err(AuthError::invalid_input("factor set inválido"));
        }
        Ok(Self(methods))
    }

    /// Métodos na ordem declarada.
    #[must_use]
    pub fn as_slice(&self) -> &[AuthenticationMethod] {
        &self.0
    }
}

/// Propósito de uma prova de fator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProofPurpose {
    /// Login primário.
    Login,
    /// Elevação de garantia.
    StepUp,
    /// Inscrição de novo fator.
    Enrollment,
}

/// Entrada do livro-razão de fatores satisfeitos.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmrEntry {
    method: AuthenticationMethod,
    level: AssuranceLevel,
    completed_at: Timestamp,
    purpose: ProofPurpose,
}

impl AmrEntry {
    /// Cria uma entrada de prova verificada.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para método desconhecido ou prova sem nível explícito.
    pub fn new(
        method: AuthenticationMethod,
        level: AssuranceLevel,
        completed_at: Timestamp,
        purpose: ProofPurpose,
    ) -> Result<Self, AuthError> {
        if method == AuthenticationMethod::Unknown {
            return Err(AuthError::invalid_input(
                "método desconhecido não entra no AmrLedger",
            ));
        }
        if level == AssuranceLevel::Aal1 && method.is_strong() {
            return Err(AuthError::invalid_input(
                "fator forte não pode declarar AAL1",
            ));
        }
        Ok(Self {
            method,
            level,
            completed_at,
            purpose,
        })
    }

    /// Método provado.
    #[must_use]
    pub const fn method(&self) -> AuthenticationMethod {
        self.method
    }

    /// Nível declarado da prova.
    #[must_use]
    pub const fn level(&self) -> AssuranceLevel {
        self.level
    }

    /// Momento da conclusão.
    #[must_use]
    pub const fn completed_at(&self) -> Timestamp {
        self.completed_at
    }

    /// Propósito da prova.
    #[must_use]
    pub const fn purpose(&self) -> ProofPurpose {
        self.purpose
    }
}

/// Livro-razão ordenado e determinístico dos fatores satisfeitos em uma sessão.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmrLedger {
    authenticated_at: Option<Timestamp>,
    entries: Vec<AmrEntry>,
}

impl AmrLedger {
    /// Cria o ledger; `authenticated_at` ausente é representável para fechar em falha.
    #[must_use]
    pub const fn new(authenticated_at: Option<Timestamp>, entries: Vec<AmrEntry>) -> Self {
        Self {
            authenticated_at,
            entries,
        }
    }

    /// Momento do login primário, quando conhecido.
    #[must_use]
    pub const fn authenticated_at(&self) -> Option<Timestamp> {
        self.authenticated_at
    }

    /// Entradas na ordem em que foram registradas.
    #[must_use]
    pub fn entries(&self) -> &[AmrEntry] {
        &self.entries
    }

    /// Registra prova nova (sem alterar `authenticated_at`).
    pub fn record(&mut self, entry: AmrEntry) {
        self.entries.push(entry);
    }

    /// Última prova registrada, se houver.
    #[must_use]
    pub fn latest_proof(&self) -> Option<&AmrEntry> {
        self.entries.iter().max_by_key(|entry| entry.completed_at)
    }

    /// Maior nível entre provas conhecidas, ignorando métodos desconhecidos.
    #[must_use]
    pub fn max_level(&self) -> Option<AssuranceLevel> {
        self.entries
            .iter()
            .filter(|entry| entry.method != AuthenticationMethod::Unknown)
            .map(|entry| entry.level)
            .max()
    }

    /// Se o ledger contém prova do método.
    #[must_use]
    pub fn has_method(&self, method: AuthenticationMethod) -> bool {
        self.entries.iter().any(|entry| entry.method == method)
    }

    /// Idade da prova mais recente do método, se houver e não estiver no futuro.
    #[must_use]
    pub fn freshness_for(&self, method: AuthenticationMethod, now: Timestamp) -> Option<Duration> {
        self.entries
            .iter()
            .filter(|entry| entry.method == method)
            .filter_map(|entry| now.checked_sub(entry.completed_at))
            .min()
    }

    /// Claims `amr` deduplicados preservando a ordem de registro.
    #[must_use]
    pub fn amr_claim(&self) -> Vec<&'static str> {
        let mut claims: Vec<&'static str> = Vec::new();
        for entry in &self.entries {
            push_unique_claim(&mut claims, entry.method.as_str());
        }
        claims
    }
}

fn push_unique_claim(claims: &mut Vec<&'static str>, token: &'static str) {
    if !claims.contains(&token) {
        claims.push(token);
    }
}

/// Política de elevação de garantia; todos os campos são obrigatórios.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepUpPolicy {
    min_level: AssuranceLevel,
    max_age: Duration,
    allowed_methods: MethodSet,
}

impl StepUpPolicy {
    /// Cria política explícita.
    #[must_use]
    pub const fn new(
        min_level: AssuranceLevel,
        max_age: Duration,
        allowed_methods: MethodSet,
    ) -> Self {
        Self {
            min_level,
            max_age,
            allowed_methods,
        }
    }

    /// Nível mínimo exigido.
    #[must_use]
    pub const fn min_level(&self) -> AssuranceLevel {
        self.min_level
    }

    /// Idade máxima aceita (inclusiva como stale).
    #[must_use]
    pub const fn max_age(&self) -> Duration {
        self.max_age
    }

    /// Métodos permitidos.
    #[must_use]
    pub const fn allowed_methods(&self) -> &MethodSet {
        &self.allowed_methods
    }

    /// Avalia a política contra o ledger e os fatores registrados no root.
    #[must_use]
    pub fn evaluate(
        &self,
        ledger: &AmrLedger,
        now: Timestamp,
        registered: &[FactorProfile],
        max_future_skew: Duration,
    ) -> StepUpOutcome {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace!(public, "auth", "auth.step_up.evaluate", {
                self.evaluate_inner(ledger, now, registered, max_future_skew)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.evaluate_inner(ledger, now, registered, max_future_skew)
        }
    }

    fn evaluate_inner(
        &self,
        ledger: &AmrLedger,
        now: Timestamp,
        registered: &[FactorProfile],
        max_future_skew: Duration,
    ) -> StepUpOutcome {
        if ledger.authenticated_at().is_none() {
            return StepUpOutcome::Denied {
                reason: DenyReason::AuthTimeMissing,
            };
        }
        if registered.is_empty() {
            return StepUpOutcome::NotConfigured;
        }
        let future_limit = now
            .as_unix_seconds()
            .saturating_add(max_future_skew.as_secs());
        if ledger
            .entries()
            .iter()
            .any(|entry| entry.completed_at().as_unix_seconds() > future_limit)
        {
            return StepUpOutcome::Denied {
                reason: DenyReason::FutureProof,
            };
        }
        if self.has_fresh_proof(ledger, now, registered) {
            return StepUpOutcome::Satisfied;
        }
        self.challenge_or_enrollment(registered)
    }

    fn has_fresh_proof(
        &self,
        ledger: &AmrLedger,
        now: Timestamp,
        registered: &[FactorProfile],
    ) -> bool {
        ledger
            .entries()
            .iter()
            .any(|entry| self.entry_satisfies(entry, now, registered))
    }

    fn entry_satisfies(
        &self,
        entry: &AmrEntry,
        now: Timestamp,
        registered: &[FactorProfile],
    ) -> bool {
        if entry.purpose() == ProofPurpose::Enrollment
            || entry.level() < self.min_level
            || !self.allowed_methods.contains(entry.method())
        {
            return false;
        }
        let Some(profile) = registered
            .iter()
            .find(|profile| profile.method() == entry.method())
        else {
            return false;
        };
        if !profile.step_up_eligible() || !profile.mfa_equivalent() {
            return false;
        }
        let elapsed = if entry.completed_at() <= now {
            now.checked_sub(entry.completed_at())
                .unwrap_or(Duration::ZERO)
        } else {
            Duration::ZERO
        };
        self.max_age().as_secs() > 0 && elapsed.as_secs() < self.max_age().as_secs()
    }

    fn is_challenge_eligible(&self, profile: FactorProfile) -> bool {
        profile.step_up_eligible()
            && profile.mfa_equivalent()
            && self.allowed_methods.contains(profile.method())
            && profile.level() >= self.min_level
    }

    fn challenge_or_enrollment(&self, registered: &[FactorProfile]) -> StepUpOutcome {
        let eligible: Vec<AuthenticationMethod> = registered
            .iter()
            .filter(|profile| self.is_challenge_eligible(**profile))
            .map(FactorProfile::method)
            .collect();
        FactorSet::try_new(eligible).map_or_else(
            |_| Self::enrollment_outcome(registered),
            |factors| StepUpOutcome::ChallengeRequired {
                policy: Box::new(self.clone()),
                eligible: factors,
            },
        )
    }

    fn enrollment_outcome(registered: &[FactorProfile]) -> StepUpOutcome {
        let eligible: Vec<AuthenticationMethod> = registered
            .iter()
            .filter(|profile| profile.method() != AuthenticationMethod::Unknown)
            .map(FactorProfile::method)
            .collect();
        FactorSet::try_new(eligible).map_or(StepUpOutcome::NotConfigured, |factors| {
            StepUpOutcome::EnrollmentRequired { eligible: factors }
        })
    }
}

/// Resultado fechado de uma avaliação de step-up; nunca há variante permissiva.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepUpOutcome {
    /// Prova fresca e elegível satisfaz a política.
    Satisfied,
    /// É preciso desafiar um fator elegível.
    ChallengeRequired {
        /// Política avaliada.
        policy: Box<StepUpPolicy>,
        /// Fatores elegíveis para desafio.
        eligible: FactorSet,
    },
    /// Nenhum fator elegível cadastrado; é preciso inscrever um.
    EnrollmentRequired {
        /// Fatores candidatos à inscrição.
        eligible: FactorSet,
    },
    /// Não há fator/porta configurado.
    NotConfigured,
    /// Negado por motivo estável.
    Denied {
        /// Motivo da negativa.
        reason: DenyReason,
    },
}

impl StepUpOutcome {
    /// Se a política está satisfeita.
    #[must_use]
    pub const fn is_satisfied(&self) -> bool {
        matches!(self, Self::Satisfied)
    }
}

/// Motivo estável de negação de autorização/step-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DenyReason {
    /// Sem identidade/sessão válida.
    Unauthenticated,
    /// Política negou explicitamente.
    PolicyDenied,
    /// Escopo/tenant divergente.
    ScopeMismatch,
    /// Audiência divergente.
    AudienceMismatch,
    /// Escopo/operação fora da política.
    PolicyMismatch,
    /// Delegação/mandato expirado.
    Expired,
    /// Delegação revogada na época atual.
    Revoked,
    /// `auth_time` ausente ou inválido.
    AuthTimeMissing,
    /// Prova com timestamp no futuro além do skew.
    FutureProof,
    /// Nenhum fator elegível para a política.
    NoEligibleFactor,
    /// Assurance insuficiente.
    InsufficientAssurance,
    /// Efeito consequente exige confirmação humana.
    ConfirmationRequired,
    /// Confirmação apresentada não é humana ou não corresponde ao efeito.
    ConfirmationInvalid,
    /// Mandato com valor/moeda divergente.
    MandateMismatch,
    /// Entrada inválida ou desconhecida.
    InvalidInput,
}

impl DenyReason {
    /// Token estável.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::PolicyDenied => "policy_denied",
            Self::ScopeMismatch => "scope_mismatch",
            Self::AudienceMismatch => "audience_mismatch",
            Self::PolicyMismatch => "policy_mismatch",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::AuthTimeMissing => "auth_time_missing",
            Self::FutureProof => "future_proof",
            Self::NoEligibleFactor => "no_eligible_factor",
            Self::InsufficientAssurance => "insufficient_assurance",
            Self::ConfirmationRequired => "confirmation_required",
            Self::ConfirmationInvalid => "confirmation_invalid",
            Self::MandateMismatch => "mandate_mismatch",
            Self::InvalidInput => "invalid_input",
        }
    }
}
