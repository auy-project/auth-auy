//! Política pura de admissão e hardening antes de KDF/criptografia caras.

use alloc::boxed::Box;

use crate::contract::Duration;
use crate::error::AuthError;
use crate::factor::FactorError;

/// Permissão de admissão; solta a vaga ao sair do escopo.
///
/// Implementações vivem no composition root/adaptador e liberam concorrência/orçamento no `Drop`.
pub trait HardeningPermit: Send {}

/// Porta atômica de admissão para operações caras (KDF/criptografia/cerimônia).
///
/// O adaptador chama [`HardeningGate::admit`] antes de consumir desafio ou executar trabalho caro;
/// a implementação do root aplica [`HardeningPolicy`] sobre contadores compartilhados. A negação
/// é uniforme e acontece sem KDF.
pub trait HardeningGate: Send + Sync {
    /// Tenta admitir uma operação; a permissão libera a vaga ao ser descartada.
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::Locked`], [`FactorError::LimitExceeded`],
    /// [`FactorError::Throttled`] ou [`FactorError::Unavailable`] conforme a política.
    fn admit(&self) -> Result<Box<dyn HardeningPermit + '_>, FactorError>;
}

/// Política de hardening/admissão; obrigatória, sem `Default`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardeningPolicy {
    max_attempts: u32,
    window: Duration,
    max_in_flight: u32,
    queue_limit: u32,
    budget_units: u32,
}

impl HardeningPolicy {
    /// Cria política explícita.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] se qualquer limite for zero.
    pub const fn try_new(
        max_attempts: u32,
        window: Duration,
        max_in_flight: u32,
        queue_limit: u32,
        budget_units: u32,
    ) -> Result<Self, AuthError> {
        if max_attempts == 0
            || window.as_secs() == 0
            || max_in_flight == 0
            || queue_limit == 0
            || budget_units == 0
        {
            return Err(AuthError::invalid_input(
                "hardening exige limites positivos",
            ));
        }
        Ok(Self {
            max_attempts,
            window,
            max_in_flight,
            queue_limit,
            budget_units,
        })
    }

    /// Preset conservador para senha/TOTP/recovery.
    ///
    /// # Errors
    ///
    /// Retorna o erro de validação caso os limites do preset sejam inválidos.
    pub const fn recommended() -> Result<Self, AuthError> {
        Self::try_new(10, Duration::from_secs(900), 8, 32, 1000)
    }

    /// Tentativas permitidas na janela.
    #[must_use]
    pub const fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// Janela de rate-limit.
    #[must_use]
    pub const fn window(&self) -> Duration {
        self.window
    }

    /// Concorrência máxima de operações caras.
    #[must_use]
    pub const fn max_in_flight(&self) -> u32 {
        self.max_in_flight
    }

    /// Fila máxima de espera.
    #[must_use]
    pub const fn queue_limit(&self) -> u32 {
        self.queue_limit
    }

    /// Orçamento de unidades caras.
    #[must_use]
    pub const fn budget_units(&self) -> u32 {
        self.budget_units
    }

    /// Decide admissão antes de KDF/criptografia caras.
    #[must_use]
    pub const fn admit(&self, state: HardeningState) -> HardeningDecision {
        if state.attempts_in_window >= self.max_attempts {
            return HardeningDecision::Locked;
        }
        if state.budget_used >= self.budget_units {
            return HardeningDecision::LimitExceeded;
        }
        if state.in_flight >= self.max_in_flight && state.queued < self.queue_limit {
            return HardeningDecision::Busy;
        }
        if state.in_flight >= self.max_in_flight {
            return HardeningDecision::Throttled;
        }
        HardeningDecision::Allowed
    }
}

/// Estado observável de admissão fornecido pelo adaptador/root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardeningState {
    attempts_in_window: u32,
    in_flight: u32,
    queued: u32,
    budget_used: u32,
}

impl HardeningState {
    /// Constrói o estado a partir das contagens atuais.
    #[must_use]
    pub const fn new(
        attempts_in_window: u32,
        in_flight: u32,
        queued: u32,
        budget_used: u32,
    ) -> Self {
        Self {
            attempts_in_window,
            in_flight,
            queued,
            budget_used,
        }
    }

    /// Tentativas na janela.
    #[must_use]
    pub const fn attempts_in_window(&self) -> u32 {
        self.attempts_in_window
    }

    /// Operações em curso.
    #[must_use]
    pub const fn in_flight(&self) -> u32 {
        self.in_flight
    }

    /// Operações na fila.
    #[must_use]
    pub const fn queued(&self) -> u32 {
        self.queued
    }

    /// Orçamento consumido.
    #[must_use]
    pub const fn budget_used(&self) -> u32 {
        self.budget_used
    }
}

/// Decisão de admissão de hardening.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HardeningDecision {
    /// Pode prosseguir para a operação cara.
    Allowed,
    /// Limitado por tentativas/rate-limit.
    Locked,
    /// Capacidade ocupada; pode haver Retry-After.
    Busy,
    /// Excedeu fila/orçamento; recusar imediatamente.
    Throttled,
    /// Orçamento esgotado.
    LimitExceeded,
}

impl HardeningDecision {
    /// Converte a decisão em erro fechado de fator para o adaptador.
    ///
    /// `Busy` e `Throttled` viram `Throttled` (retryável); o root decide `Retry-After`.
    ///
    /// # Errors
    ///
    /// Devolve o erro correspondente quando a admissão não é `Allowed`.
    pub const fn check(self) -> Result<(), FactorError> {
        match self {
            Self::Allowed => Ok(()),
            Self::Locked => Err(FactorError::Locked),
            Self::LimitExceeded => Err(FactorError::LimitExceeded),
            Self::Busy | Self::Throttled => Err(FactorError::Throttled),
        }
    }
}
