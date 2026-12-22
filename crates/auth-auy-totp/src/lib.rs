//! Adaptador TOTP (RFC 6238) para o contrato auth-auy.
//!
//! O segredo vive no `TotpStore` injetado; o relógio é uma porta explícita; passos e desafios
//! são consumidos atomicamente pelo store. Nenhuma política de autorização vive aqui.

#![no_std]
#![forbid(unsafe_code)]
#![allow(
    clippy::missing_const_for_fn,
    clippy::must_use_candidate,
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::excessive_nesting,
    reason = "adaptador deterministico com validacao sequencial de fator e portas injetadas"
)]

extern crate alloc;

#[cfg(any(test, feature = "std"))]
extern crate std;

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use core::fmt;

use auth_auy::{
    AssuranceLevel, AuthError, AuthenticationMethod, BoxFuture, ChallengeHandle, ChallengeOffer,
    EvidenceRef, FactorError, FactorProfile, FactorProof, FactorProofResult, HardeningGate,
    ProofPurpose, SecondFactor, SecretBytes, SubjectId, Timestamp, VerifiedIdentity,
};
use totp_rs::{Algorithm, Builder, Totp};

/// Configuração explícita do TOTP; limites fechados evitam skew/step permissivos demais.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotpConfig {
    step_secs: u64,
    digits: u8,
    skew_steps: u16,
    challenge_ttl_secs: u64,
}

impl TotpConfig {
    /// Cria configuração validada.
    ///
    /// # Errors
    ///
    /// Devolve `InvalidInput` para step fora de 15..=120s, dígitos fora de 6..=8,
    /// skew acima de 2 passos ou TTL zero/acima de 600s.
    pub fn new(
        step_secs: u64,
        digits: u8,
        skew_steps: u16,
        challenge_ttl_secs: u64,
    ) -> Result<Self, FactorError> {
        if !(15..=120).contains(&step_secs) {
            return Err(FactorError::InvalidInput);
        }
        if !(6..=8).contains(&digits) {
            return Err(FactorError::InvalidInput);
        }
        if skew_steps > 2 {
            return Err(FactorError::InvalidInput);
        }
        if challenge_ttl_secs == 0 || challenge_ttl_secs > 600 {
            return Err(FactorError::InvalidInput);
        }
        Ok(Self {
            step_secs,
            digits,
            skew_steps,
            challenge_ttl_secs,
        })
    }

    /// Período do passo em segundos.
    #[must_use]
    pub const fn step_secs(self) -> u64 {
        self.step_secs
    }

    /// Dígitos do código.
    #[must_use]
    pub const fn digits(self) -> u8 {
        self.digits
    }

    /// Passos de tolerância explícitos (0..=2).
    #[must_use]
    pub const fn skew_steps(self) -> u16 {
        self.skew_steps
    }

    /// TTL do desafio em segundos.
    #[must_use]
    pub const fn challenge_ttl_secs(self) -> u64 {
        self.challenge_ttl_secs
    }
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            step_secs: 30,
            digits: 6,
            skew_steps: 1,
            challenge_ttl_secs: 300,
        }
    }
}

/// Registro de desafio vinculado a sujeito, propósito e expiração.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeRecord {
    subject: SubjectId,
    purpose: ProofPurpose,
    expires_at: Timestamp,
}

impl ChallengeRecord {
    /// Cria registro explícito.
    #[must_use]
    pub const fn new(subject: SubjectId, purpose: ProofPurpose, expires_at: Timestamp) -> Self {
        Self {
            subject,
            purpose,
            expires_at,
        }
    }

    /// Sujeito vinculado.
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// Propósito vinculado.
    #[must_use]
    pub const fn purpose(&self) -> ProofPurpose {
        self.purpose
    }

    /// Expiração do desafio.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

/// Porta de persistência TOTP; o store real deve consumir desafio/passo atomicamente.
pub trait TotpStore: Send + Sync {
    /// Carrega o segredo inscrito do sujeito, se existir.
    fn load_secret<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<SecretBytes>, FactorError>>;

    /// Salva/substitui o segredo do sujeito após confirmação do enrollment.
    fn save_secret<'a>(
        &'a self,
        subject: &'a SubjectId,
        secret: SecretBytes,
    ) -> BoxFuture<'a, Result<(), FactorError>>;

    /// Remove o segredo do sujeito; idempotente.
    fn delete_secret<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), FactorError>>;

    /// Marca um passo como consumido; devolve `true` apenas na primeira marcação atômica.
    fn consume_step<'a>(
        &'a self,
        subject: &'a SubjectId,
        step: u64,
    ) -> BoxFuture<'a, Result<bool, FactorError>>;

    /// Persiste um desafio de uso único.
    fn store_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        record: ChallengeRecord,
    ) -> BoxFuture<'a, Result<(), FactorError>>;

    /// Consome atomicamente o desafio; devolve `None` para inexistente/vencido/outro sujeito.
    fn consume_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<ChallengeRecord>, FactorError>>;
}

/// Relógio lógico injetado pelo root.
pub trait TotpClock: Send + Sync {
    /// Instante lógico atual.
    fn now(&self) -> Timestamp;
}

/// Fator TOTP plugável no `auth-auy`.
pub struct TotpFactor {
    config: TotpConfig,
    store: Arc<dyn TotpStore>,
    gate: Arc<dyn HardeningGate>,
    clock: Arc<dyn TotpClock>,
}

impl TotpFactor {
    /// Compõe o fator com configuração, store e relógio explícitos.
    #[must_use]
    pub fn new(
        config: TotpConfig,
        store: Arc<dyn TotpStore>,
        gate: Arc<dyn HardeningGate>,
        clock: Arc<dyn TotpClock>,
    ) -> Self {
        Self {
            config,
            store,
            gate,
            clock,
        }
    }

    fn map_error(error: FactorError) -> FactorError {
        error
    }

    fn check_code(
        &self,
        secret: &[u8],
        code: &str,
        now: Timestamp,
    ) -> Result<Option<u64>, FactorError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(internal, "auth", "auth.totp.check_code", {
                self.check_code_inner(secret, code, now)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.check_code_inner(secret, code, now)
        }
    }

    fn check_code_inner(
        &self,
        secret: &[u8],
        code: &str,
        now: Timestamp,
    ) -> Result<Option<u64>, FactorError> {
        let totp = build_totp(secret, self.config)?;
        let now_secs = now.as_unix_seconds();
        if let Some(step) = totp.check(code, now_secs) {
            return Ok(Some(step));
        }
        for offset in 1..=self.config.skew_steps {
            let delta = self.config.step_secs.saturating_mul(u64::from(offset));
            if let Some(step) = now_secs
                .checked_sub(delta)
                .and_then(|candidate| totp.check(code, candidate))
            {
                return Ok(Some(step));
            }
            if let Some(step) = now_secs
                .checked_add(delta)
                .and_then(|candidate| totp.check(code, candidate))
            {
                return Ok(Some(step));
            }
        }
        Ok(None)
    }

    fn dummy_code_check(&self, code: &str, now: Timestamp) -> Result<(), FactorError> {
        let dummy = [0x5a; 20];
        let _matched = self.check_code(&dummy, code, now)?;
        Ok(())
    }
}

impl fmt::Debug for TotpFactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpFactor")
            .field("config", &self.config)
            .field("profile", &FactorProfile::totp())
            .finish_non_exhaustive()
    }
}

impl SecondFactor for TotpFactor {
    fn profile(&self) -> FactorProfile {
        FactorProfile::totp()
    }

    fn has_enrolled<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        Box::pin(async move {
            match self.store.load_secret(identity.subject()).await {
                Ok(Some(_)) => Ok(true),
                Ok(None) => Ok(false),
                Err(error) => Err(Self::map_error(error)),
            }
        })
    }

    fn begin<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        purpose: ProofPurpose,
    ) -> BoxFuture<'a, Result<ChallengeOffer, FactorError>> {
        Box::pin(async move {
            let secret = match self.store.load_secret(identity.subject()).await {
                Ok(Some(secret)) => secret,
                Ok(None) => return Err(FactorError::NotEnrolled),
                Err(error) => return Err(Self::map_error(error)),
            };
            if secret.as_bytes().len() < 16 || secret.as_bytes().len() > 64 {
                return Err(FactorError::InvalidInput);
            }
            let mut random = [0_u8; 16];
            getrandom::fill(&mut random).map_err(|_| FactorError::Unavailable)?;
            let handle = ChallengeHandle::try_new(&format!(
                "totp-{}-{}",
                hex(&random[..8]),
                hex(&random[8..])
            ))
            .map_err(|_error: AuthError| FactorError::Internal)?;
            let now = self.clock.now();
            let expires_at = Timestamp::from_unix_seconds(
                now.as_unix_seconds()
                    .saturating_add(self.config.challenge_ttl_secs),
            );
            self.store
                .store_challenge(
                    &handle,
                    ChallengeRecord::new(identity.subject().clone(), purpose, expires_at),
                )
                .await
                .map_err(Self::map_error)?;
            ChallengeOffer::try_new(handle, AuthenticationMethod::Totp, purpose, expires_at)
                .map_err(|_error: AuthError| FactorError::Internal)
        })
    }

    fn verify<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        handle: &'a ChallengeHandle,
        proof: FactorProof,
    ) -> BoxFuture<'a, Result<FactorProofResult, FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            let now = self.clock.now();
            let record = self
                .store
                .consume_challenge(handle, identity.subject())
                .await
                .map_err(Self::map_error)?
                .ok_or(FactorError::Replay)?;
            if record.subject() != identity.subject() {
                return Err(FactorError::InvalidProof);
            }
            if now >= record.expires_at() {
                return Err(FactorError::Expired);
            }
            let code =
                core::str::from_utf8(proof.as_bytes()).map_err(|_| FactorError::InvalidInput)?;
            if code.is_empty() || code.len() > 16 {
                return Err(FactorError::InvalidInput);
            }
            let secret = match self.store.load_secret(identity.subject()).await {
                Ok(Some(secret)) => secret,
                Ok(None) => {
                    self.dummy_code_check(code, now)?;
                    return Err(FactorError::InvalidProof);
                }
                Err(error) => return Err(Self::map_error(error)),
            };
            let Some(step) = self.check_code(secret.as_bytes(), code, now)? else {
                return Err(FactorError::InvalidProof);
            };
            if !self
                .store
                .consume_step(identity.subject(), step)
                .await
                .map_err(Self::map_error)?
            {
                return Err(FactorError::Replay);
            }
            let evidence = EvidenceRef::try_new("totp-proof")
                .map_err(|_error: AuthError| FactorError::Internal)?;
            FactorProofResult::try_new(
                AuthenticationMethod::Totp,
                AssuranceLevel::Aal2,
                now,
                record.purpose(),
                evidence,
            )
            .map_err(|_error: AuthError| FactorError::Internal)
        })
    }
}

fn build_totp(secret: &[u8], config: TotpConfig) -> Result<Totp, FactorError> {
    if secret.len() < 16 || secret.len() > 64 {
        return Err(FactorError::InvalidInput);
    }
    Builder::new()
        .with_secret(secret.to_vec())
        .with_algorithm(Algorithm::SHA1)
        .with_digits(config.digits())
        .with_skew(0)
        .with_step_duration(config.step_secs())
        .build()
        .map_err(|_error| FactorError::Internal)
}

fn hex(bytes: &[u8]) -> alloc::string::String {
    let mut output = alloc::string::String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        output.push(char::from_digit(u32::from(*byte >> 4), 16).unwrap_or('0'));
        output.push(char::from_digit(u32::from(*byte & 0x0f), 16).unwrap_or('0'));
    }
    output
}

mod lifecycle;

#[cfg(feature = "qr")]
mod qr;
#[cfg(feature = "qr")]
mod qr_render;
#[cfg(feature = "qr")]
mod qr_style;
#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(feature = "qr")]
pub use qr::{ProvisioningUri, TotpProvisioning};
#[cfg(feature = "qr")]
pub use qr_style::{
    QrColor, QrFinderCenterShape, QrFinderShape, QrLogo, QrModuleShape, TotpQrOptions,
};
