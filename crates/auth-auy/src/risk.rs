//! Risco, consistência e resolução de identidade.

use alloc::vec::Vec;
use core::cmp::max;

use crate::assurance::{Assurance, AssuranceLevel};
use crate::contract::EvidenceRef;
use crate::error::AuthError;
use crate::login::VerifiedIdentity;

/// Tipo fechado de sinal de risco minimizado.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RiskSignalKind {
    /// Dispositivo novo/desconhecido.
    NewDevice,
    /// Deslocamento temporalmente impossível.
    ImpossibleTravel,
    /// Horário fora do padrão.
    UnusualTime,
    /// Tentativas falhas recentes.
    FailedAttempts,
    /// Credencial encontrada em vazamento.
    BreachedCredential,
    /// Canal não verificado.
    UnverifiedChannel,
    /// Desconhecido; não reduz requisito.
    Unknown,
}

/// Sinal de risco minimizado, sem PII, IP ou device fingerprint cru.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RiskSignal {
    kind: RiskSignalKind,
    weight: u32,
    source: EvidenceRef,
}

impl RiskSignal {
    /// Cria sinal com peso explícito e referência opaca.
    #[must_use]
    pub const fn new(kind: RiskSignalKind, weight: u32, source: EvidenceRef) -> Self {
        Self {
            kind,
            weight,
            source,
        }
    }

    /// Tipo do sinal.
    #[must_use]
    pub const fn kind(&self) -> RiskSignalKind {
        self.kind
    }

    /// Peso não negativo do sinal.
    #[must_use]
    pub const fn weight(&self) -> u32 {
        self.weight
    }

    /// Evidência opaca.
    #[must_use]
    pub const fn source(&self) -> &EvidenceRef {
        &self.source
    }
}

/// Limiares monotônicos de política de risco.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RiskThresholds {
    step_up: u32,
    reauthenticate: u32,
    deny: u32,
    lock: u32,
}

impl RiskThresholds {
    /// Cria limiares estritamente ordenados e positivos.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para ordem inválida ou limiar zero.
    pub const fn try_new(
        step_up: u32,
        reauthenticate: u32,
        deny: u32,
        lock: u32,
    ) -> Result<Self, AuthError> {
        if step_up == 0 || reauthenticate < step_up || deny < reauthenticate || lock < deny {
            return Err(AuthError::invalid_input("limiares de risco inválidos"));
        }
        Ok(Self {
            step_up,
            reauthenticate,
            deny,
            lock,
        })
    }

    /// Limiar de step-up.
    #[must_use]
    pub const fn step_up(&self) -> u32 {
        self.step_up
    }

    /// Limiar de reautenticação.
    #[must_use]
    pub const fn reauthenticate(&self) -> u32 {
        self.reauthenticate
    }

    /// Limiar de negação.
    #[must_use]
    pub const fn deny(&self) -> u32 {
        self.deny
    }

    /// Limiar de bloqueio.
    #[must_use]
    pub const fn lock(&self) -> u32 {
        self.lock
    }
}

/// Ação de risco; só eleva requisito e nunca concede permissão.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RiskAction {
    /// Prosseguir para a política normal (que ainda pode negar/desafiar).
    Continue,
    /// Exigir step-up.
    StepUp,
    /// Exigir reautenticação.
    Reauthenticate,
    /// Negar.
    Deny,
    /// Bloquear/lock.
    Lock,
}

impl RiskAction {
    /// Token estável.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Continue => "continue",
            Self::StepUp => "step_up",
            Self::Reauthenticate => "reauthenticate",
            Self::Deny => "deny",
            Self::Lock => "lock",
        }
    }
}

/// Avaliação de risco; não contém variante de permissão.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RiskAssessment {
    signals: Vec<RiskSignal>,
    required_assurance: AssuranceLevel,
    action: RiskAction,
}

impl RiskAssessment {
    /// Sinais considerados, na ordem recebida.
    #[must_use]
    pub fn signals(&self) -> &[RiskSignal] {
        &self.signals
    }

    /// Nível mínimo demandado, nunca abaixo do baseline informado.
    #[must_use]
    pub const fn required_assurance(&self) -> AssuranceLevel {
        self.required_assurance
    }

    /// Ação de risco recomendada.
    #[must_use]
    pub const fn action(&self) -> RiskAction {
        self.action
    }
}

/// Política pura de risco: soma determinística e apenas eleva requisitos.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RiskPolicy {
    thresholds: RiskThresholds,
}

impl RiskPolicy {
    /// Cria política a partir de limiares validados.
    #[must_use]
    pub const fn new(thresholds: RiskThresholds) -> Self {
        Self { thresholds }
    }

    /// Avalia sinais contra um baseline de assurance.
    #[must_use]
    pub fn evaluate(&self, signals: &[RiskSignal], baseline: AssuranceLevel) -> RiskAssessment {
        let total = signals
            .iter()
            .fold(0_u32, |acc, signal| acc.saturating_add(signal.weight()));
        let action = if total >= self.thresholds.lock() {
            RiskAction::Lock
        } else if total >= self.thresholds.deny() {
            RiskAction::Deny
        } else if total >= self.thresholds.reauthenticate() {
            RiskAction::Reauthenticate
        } else if total >= self.thresholds.step_up() {
            RiskAction::StepUp
        } else {
            RiskAction::Continue
        };
        let required_assurance = match action {
            RiskAction::Continue => baseline,
            RiskAction::StepUp
            | RiskAction::Reauthenticate
            | RiskAction::Deny
            | RiskAction::Lock => max(baseline, AssuranceLevel::Aal2),
        };
        RiskAssessment {
            signals: signals.to_vec(),
            required_assurance,
            action,
        }
    }
}

/// Severidade de uma inconsistência de identidade.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Baixa.
    Low,
    /// Média.
    Medium,
    /// Alta.
    High,
}

/// Tipo fechado de inconsistência.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InconsistencyKind {
    /// Documento divergente (sem valor no contrato).
    DocumentMismatch,
    /// Contato divergente (sem valor no contrato).
    ContactMismatch,
    /// Dispositivo/canal novo.
    DeviceNovelty,
    /// Localização anômala (sem coordenada no contrato).
    LocationAnomaly,
    /// Emissor divergente.
    IssuerMismatch,
    /// Desconhecida; não reduz risco.
    Unknown,
}

/// Achado de consistência com referências opacas, sem PII.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inconsistency {
    kind: InconsistencyKind,
    severity: Severity,
    source: EvidenceRef,
    evidence_ref: EvidenceRef,
}

impl Inconsistency {
    /// Cria achado genérico e minimizado.
    #[must_use]
    pub const fn new(
        kind: InconsistencyKind,
        severity: Severity,
        source: EvidenceRef,
        evidence_ref: EvidenceRef,
    ) -> Self {
        Self {
            kind,
            severity,
            source,
            evidence_ref,
        }
    }

    /// Tipo.
    #[must_use]
    pub const fn kind(&self) -> InconsistencyKind {
        self.kind
    }

    /// Severidade.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Referência de origem.
    #[must_use]
    pub const fn source(&self) -> &EvidenceRef {
        &self.source
    }

    /// Referência da evidência confrontada.
    #[must_use]
    pub const fn evidence_ref(&self) -> &EvidenceRef {
        &self.evidence_ref
    }
}

/// Evidências minimizadas entregues ao consistência checker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityEvidence {
    refs: Vec<EvidenceRef>,
}

impl IdentityEvidence {
    /// Cria conjunto de referências opacas.
    #[must_use]
    pub const fn new(refs: Vec<EvidenceRef>) -> Self {
        Self { refs }
    }

    /// Referências na ordem recebida.
    #[must_use]
    pub fn refs(&self) -> &[EvidenceRef] {
        &self.refs
    }
}

/// Porta opcional de verificação de consistência de identidade.
pub trait ConsistencyChecker: Send + Sync {
    /// Confronta referências e devolve inconsistências minimizadas.
    fn check(&self, evidence: &IdentityEvidence) -> Result<Vec<Inconsistency>, AuthError>;
}

/// Resolução de identidade que carrega inconsistencies sem PII.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityResolution {
    identity: VerifiedIdentity,
    assurance: Assurance,
    inconsistencies: Vec<Inconsistency>,
}

impl IdentityResolution {
    /// Cria resolução a partir de identidade verificada e achados.
    #[must_use]
    pub fn new(
        identity: VerifiedIdentity,
        assurance: Assurance,
        inconsistencies: Vec<Inconsistency>,
    ) -> Self {
        Self {
            identity,
            assurance,
            inconsistencies,
        }
    }

    /// Identidade verificada.
    #[must_use]
    pub const fn identity(&self) -> &VerifiedIdentity {
        &self.identity
    }

    /// Assurance resolvida.
    #[must_use]
    pub const fn assurance(&self) -> &Assurance {
        &self.assurance
    }

    /// Inconsistências minimizadas.
    #[must_use]
    pub fn inconsistencies(&self) -> &[Inconsistency] {
        &self.inconsistencies
    }
}
