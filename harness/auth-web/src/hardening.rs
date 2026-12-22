//! Adaptadores de referência para admissão/hardening e execução bloqueante de KDF.
//!
//! A política pura vive no núcleo; este módulo só mantém contadores atômicos no composition
//! root e move CPU-bound do Argon2 para `spawn_blocking`, liberando o executor async.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::task::spawn_blocking;

use auth_auy::{
    BoxFuture, FactorError, HardeningGate, HardeningPermit, HardeningPolicy, HardeningState,
};
use auth_auy_recovery::{RecoveryKdf, RecoveryKdfEngine, RecoveryVerifier};

struct GateState {
    attempts: u32,
    budget_used: u32,
    in_flight: u32,
    window_start: Instant,
}

struct GateInner {
    policy: HardeningPolicy,
    state: Mutex<GateState>,
}

/// Gate em memória para um único processo; em produção troque por contadores compartilhados.
pub struct MemoryHardeningGate {
    inner: Arc<GateInner>,
}

impl MemoryHardeningGate {
    /// Cria gate a partir da política explícita do root.
    #[must_use]
    #[allow(
        clippy::disallowed_methods,
        reason = "gate de referência usa janela de parede; testes de domínio não dependem de reset"
    )]
    pub fn new(policy: HardeningPolicy) -> Self {
        Self {
            inner: Arc::new(GateInner {
                policy,
                state: Mutex::new(GateState {
                    attempts: 0,
                    budget_used: 0,
                    in_flight: 0,
                    window_start: Instant::now(),
                }),
            }),
        }
    }

    /// Operações caras admissíveis neste instante.
    #[must_use]
    pub fn in_flight(&self) -> u32 {
        self.inner.state.lock().map_or(0, |state| state.in_flight)
    }
}

struct MemoryPermit {
    inner: Arc<GateInner>,
}

impl HardeningPermit for MemoryPermit {}

impl Drop for MemoryPermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.in_flight = state.in_flight.saturating_sub(1);
        }
    }
}

impl HardeningGate for MemoryHardeningGate {
    fn admit(&self) -> Result<Box<dyn HardeningPermit + '_>, FactorError> {
        commons_auy::auy_trace_result!(public, "auth", "auth.hardening.admit", {
            self.admit_inner()
        })
    }
}

impl MemoryHardeningGate {
    /// Aplica a política sobre os contadores em memória.
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::Unavailable`] com mutex envenenado ou o erro de
    /// [`HardeningPolicy::admit`] quando negado.
    #[allow(
        clippy::disallowed_methods,
        reason = "janela de referência usa Instant; produção troca por relógio/borda"
    )]
    fn admit_inner(&self) -> Result<Box<dyn HardeningPermit + '_>, FactorError> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| FactorError::Unavailable)?;
        let now = Instant::now();
        if now.duration_since(state.window_start).as_secs() >= self.inner.policy.window().as_secs()
        {
            state.attempts = 0;
            state.budget_used = 0;
            state.window_start = now;
        }
        let snapshot = HardeningState::new(state.attempts, state.in_flight, 0, state.budget_used);
        self.inner.policy.admit(snapshot).check()?;
        state.attempts = state.attempts.saturating_add(1);
        state.budget_used = state.budget_used.saturating_add(1);
        state.in_flight = state.in_flight.saturating_add(1);
        drop(state);
        Ok(Box::new(MemoryPermit {
            inner: Arc::clone(&self.inner),
        }))
    }
}

/// Executor bloqueante de referência para o KDF de recuperação (Argon2id CPU-bound).
pub struct BlockingRecoveryKdf<E> {
    engine: Arc<E>,
}

impl<E> BlockingRecoveryKdf<E> {
    /// Envolve o motor síncrono já configurado pelo root.
    pub const fn new(engine: Arc<E>) -> Self {
        Self { engine }
    }
}

impl<E> RecoveryKdf for BlockingRecoveryKdf<E>
where
    E: RecoveryKdfEngine + 'static,
{
    fn verify_code<'a>(
        &'a self,
        code: &'a str,
        verifier: &'a RecoveryVerifier,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        let engine = Arc::clone(&self.engine);
        let code = code.to_owned();
        let verifier = verifier.clone();
        Box::pin(async move {
            spawn_blocking(move || {
                commons_auy::auy_trace_result!(public, "auth", "auth.recovery.kdf.verify", {
                    engine.verify_code(&code, &verifier)
                })
            })
            .await
            .unwrap_or(Err(FactorError::Unavailable))
        })
    }

    fn dummy_derive<'a>(&'a self, salt: &'a [u8]) -> BoxFuture<'a, Result<(), FactorError>> {
        let engine = Arc::clone(&self.engine);
        let salt = salt.to_vec();
        Box::pin(async move {
            spawn_blocking(move || {
                commons_auy::auy_trace_result!(public, "auth", "auth.recovery.kdf.dummy", {
                    engine.dummy_derive(&salt)
                })
            })
            .await
            .unwrap_or(Err(FactorError::Unavailable))
        })
    }
}
