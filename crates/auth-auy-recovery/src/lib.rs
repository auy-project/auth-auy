//! Adaptador de códigos de recuperação de uso único com entropia de 256 bits e Argon2id.
//!
//! O código nunca é exibido em `Debug`/erros. O root injeta o pepper e o store atômico; o
//! perfil default não é elegível para step-up sem opt-in explícito.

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

mod hashing;
pub use crate::hashing::{RecoveryCode, RecoveryHasher, RecoveryParams, RecoveryVerifier};

#[cfg(test)]
extern crate std;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt;

use crate::hashing::SALT_LEN;
use auth_auy::{
    AuthError, AuthenticationMethod, BoxFuture, ChallengeHandle, ChallengeOffer, CredentialReset,
    EvidenceRef, FactorError, FactorProfile, FactorProof, FactorProofResult, HardeningGate,
    ProofPurpose, SecondFactor, SubjectId, Timestamp, VerifiedIdentity,
};

/// Registro de desafio de recuperação.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryChallenge {
    subject: SubjectId,
    purpose: ProofPurpose,
    expires_at: Timestamp,
}

impl RecoveryChallenge {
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

/// Porta de persistência de verifiers, desafios e consumo atômico de códigos.
pub trait RecoveryStore: Send + Sync {
    /// Carrega o verifier ativo do sujeito, se houver.
    fn load_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<RecoveryVerifier>, FactorError>>;

    /// Salva/substitui o verifier ativo do sujeito (emissão/rotação).
    fn save_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: RecoveryVerifier,
    ) -> BoxFuture<'a, Result<(), FactorError>>;

    /// Remove o verifier do sujeito; idempotente.
    fn delete_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), FactorError>>;

    /// Consome atomicamente um verifier; devolve `true` apenas se ainda estava ativo.
    fn consume_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: &'a RecoveryVerifier,
    ) -> BoxFuture<'a, Result<bool, FactorError>>;

    /// Persiste desafio de uso único.
    fn store_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        challenge: RecoveryChallenge,
    ) -> BoxFuture<'a, Result<(), FactorError>>;

    /// Consome atomicamente desafio do sujeito.
    fn consume_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<RecoveryChallenge>, FactorError>>;
}

/// Relógio lógico injetado.
pub trait RecoveryClock: Send + Sync {
    /// Instante lógico atual.
    fn now(&self) -> Timestamp;
}

/// Motor síncrono de KDF (CPU-bound); chamado pelo executor dedicado do adaptador/root.
pub trait RecoveryKdfEngine: Send + Sync {
    /// Verifica código normalizado contra verifier em tempo constante.
    ///
    /// # Errors
    ///
    /// Propaga erro de KDF/entrada malformada sem ecoar segredo.
    fn verify_code(&self, code: &str, verifier: &RecoveryVerifier) -> Result<bool, FactorError>;

    /// Executa derivação dummy com o mesmo custo para sujeito inexistente.
    ///
    /// # Errors
    ///
    /// Propaga erro de KDF/parâmetros.
    fn dummy_derive(&self, salt: &[u8]) -> Result<(), FactorError>;
}

/// Porta assíncrona de KDF; o root decide se executa inline ou em pool bloqueante.
pub trait RecoveryKdf: Send + Sync {
    /// Verifica o código sem bloquear o executor quando o root usa pool dedicado.
    fn verify_code<'a>(
        &'a self,
        code: &'a str,
        verifier: &'a RecoveryVerifier,
    ) -> BoxFuture<'a, Result<bool, FactorError>>;

    /// Executa derivação dummy no mesmo orçamento do caminho real.
    fn dummy_derive<'a>(&'a self, salt: &'a [u8]) -> BoxFuture<'a, Result<(), FactorError>>;
}

/// Adaptador síncrono explícito para contextos sem runtime async ou testes.
///
/// Em runtime async use um executor bloqueante do root (ex.: `BlockingRecoveryKdf` no harness);
/// este tipo existe para provas determinísticas e chamadas já fora do executor.
pub struct InlineRecoveryKdf<E> {
    engine: Arc<E>,
}

impl<E> InlineRecoveryKdf<E> {
    /// Envolve o motor de KDF síncrono.
    pub fn new(engine: Arc<E>) -> Self {
        Self { engine }
    }
}

impl<E: RecoveryKdfEngine + 'static> RecoveryKdf for InlineRecoveryKdf<E> {
    fn verify_code<'a>(
        &'a self,
        code: &'a str,
        verifier: &'a RecoveryVerifier,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        let engine = Arc::clone(&self.engine);
        Box::pin(async move { engine.verify_code(code, verifier) })
    }

    fn dummy_derive<'a>(&'a self, salt: &'a [u8]) -> BoxFuture<'a, Result<(), FactorError>> {
        let engine = Arc::clone(&self.engine);
        Box::pin(async move { engine.dummy_derive(salt) })
    }
}

#[allow(
    clippy::use_self,
    reason = "desambigua o método inerente do método homônimo da porta RecoveryKdfEngine"
)]
impl RecoveryKdfEngine for RecoveryHasher {
    fn verify_code(&self, code: &str, verifier: &RecoveryVerifier) -> Result<bool, FactorError> {
        RecoveryHasher::verify_code(self, code, verifier)
    }

    fn dummy_derive(&self, salt: &[u8]) -> Result<(), FactorError> {
        RecoveryHasher::dummy_derive(self, salt)
    }
}

/// Fator de recuperação plugável no `auth-auy`.
pub struct RecoveryFactor {
    store: Arc<dyn RecoveryStore>,
    kdf: Arc<dyn RecoveryKdf>,
    gate: Arc<dyn HardeningGate>,
    clock: Arc<dyn RecoveryClock>,
    profile: FactorProfile,
    challenge_ttl_secs: u64,
}

impl RecoveryFactor {
    /// Cria fator com perfil default (não elegível a step-up).
    ///
    /// # Errors
    ///
    /// Devolve erro para TTL zero/acima de 600s.
    pub fn new(
        store: Arc<dyn RecoveryStore>,
        kdf: Arc<dyn RecoveryKdf>,
        gate: Arc<dyn HardeningGate>,
        clock: Arc<dyn RecoveryClock>,
        challenge_ttl_secs: u64,
    ) -> Result<Self, FactorError> {
        if challenge_ttl_secs == 0 || challenge_ttl_secs > 600 {
            return Err(FactorError::InvalidInput);
        }
        Ok(Self {
            store,
            kdf,
            gate,
            clock,
            profile: FactorProfile::recovery_code_default(),
            challenge_ttl_secs,
        })
    }

    /// Opt-in explícito para aceitar recovery em step-up.
    ///
    /// O perfil passa a declarar `Aal2`/elegível e a prova resultante usa o mesmo nível
    /// declarado. O root só deve habilitar isto com decisão explícita de política; o default
    /// continua `Aal1` e não elegível a step-up.
    #[must_use]
    pub const fn with_explicit_step_up(mut self) -> Self {
        self.profile = FactorProfile::recovery_code_explicit_step_up();
        self
    }

    fn map_error(error: FactorError) -> FactorError {
        error
    }

    /// Instala/substitui o verifier ativo do sujeito (emissão ou rotação de código).
    ///
    /// O código em claro deve ser gerado por `RecoveryHasher::issue_code` e entregue uma vez;
    /// este método persiste somente o verifier. Para invalidar sessões após rotação, chame
    /// `AuthEngine::revoke_subject`.
    ///
    /// # Errors
    ///
    /// Devolve erro redigido de hardening ou store.
    pub fn install_verifier<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        verifier: RecoveryVerifier,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            self.store.save_verifier(identity.subject(), verifier).await
        })
    }

    /// Inicia recuperação/step-up diretamente pelo subject, para login sem fator primário.
    ///
    /// O root resolve o subject pseudônimo a partir do identificador e deve responder de
    /// forma uniforme quando `NotEnrolled`; nunca devolva a existência da conta na borda.
    ///
    /// # Errors
    ///
    /// Devolve `NotEnrolled` sem verifier ou erro redigido do store/entropia.
    pub fn begin_for_subject<'a>(
        &'a self,
        subject: &'a SubjectId,
        purpose: ProofPurpose,
    ) -> BoxFuture<'a, Result<ChallengeOffer, FactorError>> {
        Box::pin(async move {
            match self.store.load_verifier(subject).await {
                Ok(Some(_)) => {}
                Ok(None) => return Err(FactorError::NotEnrolled),
                Err(error) => return Err(Self::map_error(error)),
            }
            let mut random = [0_u8; 16];
            getrandom::fill(&mut random).map_err(|_| FactorError::Unavailable)?;
            let handle = ChallengeHandle::try_new(&format!("recovery-{}", hex(&random)))
                .map_err(|_error: AuthError| FactorError::Internal)?;
            let now = self.clock.now();
            let expires_at = Timestamp::from_unix_seconds(
                now.as_unix_seconds()
                    .saturating_add(self.challenge_ttl_secs),
            );
            self.store
                .store_challenge(
                    &handle,
                    RecoveryChallenge::new(subject.clone(), purpose, expires_at),
                )
                .await
                .map_err(Self::map_error)?;
            ChallengeOffer::try_new(
                handle,
                AuthenticationMethod::RecoveryCode,
                purpose,
                expires_at,
            )
            .map_err(|_error: AuthError| FactorError::Internal)
        })
    }

    /// Verifica a prova de recuperação diretamente pelo subject.
    ///
    /// Use somente depois de resolver o subject no root; o `FactorProofResult` devolvido
    /// permite construir a identidade local (`RecoveryCode`, Aal1 por padrão) e chamar
    /// `AuthEngine::sign_in`. A prova é consumida atomicamente pelo store.
    ///
    /// # Errors
    ///
    /// Devolve erro uniforme de prova/challenge ou erro redigido de KDF/store.
    pub fn verify_for_subject<'a>(
        &'a self,
        subject: &'a SubjectId,
        handle: &'a ChallengeHandle,
        proof: FactorProof,
    ) -> BoxFuture<'a, Result<FactorProofResult, FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            let now = self.clock.now();
            let Some(challenge) = self
                .store
                .consume_challenge(handle, subject)
                .await
                .map_err(Self::map_error)?
            else {
                return Err(FactorError::InvalidProof);
            };
            if now >= challenge.expires_at() || challenge.subject() != subject {
                return Err(FactorError::InvalidProof);
            }
            let code =
                core::str::from_utf8(proof.as_bytes()).map_err(|_| FactorError::InvalidProof)?;
            let verifier = match self.store.load_verifier(subject).await {
                Ok(Some(verifier)) => verifier,
                Ok(None) => {
                    let dummy_salt = [0_u8; SALT_LEN];
                    self.kdf.dummy_derive(&dummy_salt).await?;
                    return Err(FactorError::InvalidProof);
                }
                Err(error) => return Err(Self::map_error(error)),
            };
            if !self.kdf.verify_code(code, &verifier).await? {
                return Err(FactorError::InvalidProof);
            }
            if !self
                .store
                .consume_verifier(subject, &verifier)
                .await
                .map_err(Self::map_error)?
            {
                return Err(FactorError::InvalidProof);
            }
            let evidence = EvidenceRef::try_new("recovery-proof")
                .map_err(|_error: AuthError| FactorError::Internal)?;
            FactorProofResult::try_new(
                AuthenticationMethod::RecoveryCode,
                self.profile.level(),
                now,
                challenge.purpose(),
                evidence,
            )
            .map_err(|_error: AuthError| FactorError::Internal)
        })
    }
}

impl CredentialReset for RecoveryFactor {
    fn reset_credentials<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            self.store
                .delete_verifier(subject)
                .await
                .map_err(|_error| AuthError::unavailable("recovery_store"))
        })
    }
}

impl fmt::Debug for RecoveryFactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryFactor")
            .field("profile", &self.profile)
            .field("challenge_ttl_secs", &self.challenge_ttl_secs)
            .finish_non_exhaustive()
    }
}

impl SecondFactor for RecoveryFactor {
    fn profile(&self) -> FactorProfile {
        self.profile
    }

    fn has_enrolled<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        Box::pin(async move {
            match self.store.load_verifier(identity.subject()).await {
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
        self.begin_for_subject(identity.subject(), purpose)
    }

    fn verify<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        handle: &'a ChallengeHandle,
        proof: FactorProof,
    ) -> BoxFuture<'a, Result<FactorProofResult, FactorError>> {
        self.verify_for_subject(identity.subject(), handle, proof)
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        output.push(char::from_digit(u32::from(*byte >> 4), 16).unwrap_or('0'));
        output.push(char::from_digit(u32::from(*byte & 0x0f), 16).unwrap_or('0'));
    }
    output
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
