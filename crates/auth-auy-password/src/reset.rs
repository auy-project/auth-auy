//! Tokens de reset de senha de uso único, com KDF, expiração e invalidação de sessões.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt;

use auth_auy::{
    AuthError, BoxFuture, CredentialEpoch, CredentialReset, Duration, FactorError, HardeningGate,
    SessionStore, SubjectId, Timestamp,
};
use zeroize::Zeroizing;

use crate::hashing::{PasswordHasher, PasswordVerifier};
use crate::manager::PasswordStore;

const MAX_RESET_TTL_SECS: u64 = 3_600;
const TOKEN_HEX_LEN: usize = 64;

/// Token de reset de 256 bits; `Debug`/`Display` nunca expõem o valor.
pub struct PasswordResetToken(Zeroizing<String>);

impl PasswordResetToken {
    /// Gera 32 bytes de CSPRNG e apresenta em hexadecimal minúsculo.
    ///
    /// # Errors
    ///
    /// Devolve `Unavailable` se a entropia do sistema falhar.
    pub fn generate() -> Result<Self, FactorError> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| FactorError::Unavailable)?;
        let token = hex(&bytes);
        bytes.fill(0);
        Ok(Self(Zeroizing::new(token)))
    }

    /// Material do token para entrega única ao usuário; nunca logar nem persistir em claro.
    #[must_use]
    pub fn expose_for_delivery(&self) -> &str {
        self.0.as_str()
    }

    /// Entropia nominal em bits.
    #[must_use]
    pub const fn entropy_bits(&self) -> u16 {
        256
    }
}

impl fmt::Debug for PasswordResetToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PasswordResetToken(<redacted>)")
    }
}

impl fmt::Display for PasswordResetToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PasswordResetToken(<redacted>)")
    }
}

/// Política de expiração do token de reset; explícita, entre 1s e uma hora.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordResetPolicy {
    ttl: Duration,
}

impl PasswordResetPolicy {
    /// Cria política de TTL validada.
    ///
    /// # Errors
    ///
    /// Devolve `InvalidInput` para TTL zero ou acima de 3600s.
    pub const fn try_new(ttl: Duration) -> Result<Self, FactorError> {
        if ttl.as_secs() == 0 || ttl.as_secs() > MAX_RESET_TTL_SECS {
            return Err(FactorError::InvalidInput);
        }
        Ok(Self { ttl })
    }

    /// Janela recomendada de 15 minutos.
    #[must_use]
    pub const fn recommended() -> Self {
        Self {
            ttl: Duration::from_secs(900),
        }
    }

    /// TTL configurado.
    #[must_use]
    pub const fn ttl(&self) -> Duration {
        self.ttl
    }
}

/// Registro persistido de reset: verifier do token e expiração lógica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordResetRecord {
    verifier: PasswordVerifier,
    expires_at: Timestamp,
}

impl PasswordResetRecord {
    /// Reconstrói registro vindo do store.
    #[must_use]
    pub const fn new(verifier: PasswordVerifier, expires_at: Timestamp) -> Self {
        Self {
            verifier,
            expires_at,
        }
    }

    /// Verifier do token.
    #[must_use]
    pub const fn verifier(&self) -> &PasswordVerifier {
        &self.verifier
    }

    /// Expiração lógica.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

/// Porta de persistência do reset de senha; `consume` deve ser atômico.
pub trait PasswordResetStore: Send + Sync {
    /// Carrega o registro ativo do sujeito.
    fn load<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<PasswordResetRecord>, FactorError>>;

    /// Salva/substitui o registro do sujeito.
    fn save<'a>(
        &'a self,
        subject: &'a SubjectId,
        record: PasswordResetRecord,
    ) -> BoxFuture<'a, Result<(), FactorError>>;

    /// Consome o registro somente se o verifier ainda for o ativo; `true` só uma vez.
    fn consume<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: &'a PasswordVerifier,
    ) -> BoxFuture<'a, Result<bool, FactorError>>;

    /// Remove o registro; idempotente.
    fn delete<'a>(&'a self, subject: &'a SubjectId) -> BoxFuture<'a, Result<(), FactorError>>;
}

/// Fluxo de reset de senha por token de uso único.
///
/// `issue` gera um token aleatório e persiste apenas o verifier Argon2id; `complete`
/// verifica o token, consome-o atomicamente, invalida todas as sessões do sujeito e só
/// então grava a nova senha. Falha de gravação depois do consumo deixa as sessões antigas
/// invalidadas e exige um novo token, nunca reabre o token usado.
pub struct PasswordResetService {
    resets: Arc<dyn PasswordResetStore>,
    passwords: Arc<dyn PasswordStore>,
    hasher: Arc<PasswordHasher>,
    gate: Arc<dyn HardeningGate>,
    policy: PasswordResetPolicy,
    sessions: Arc<dyn SessionStore>,
}

impl PasswordResetService {
    /// Compõe o serviço com portas explícitas e política validada.
    #[must_use]
    pub fn new(
        resets: Arc<dyn PasswordResetStore>,
        passwords: Arc<dyn PasswordStore>,
        hasher: Arc<PasswordHasher>,
        gate: Arc<dyn HardeningGate>,
        policy: PasswordResetPolicy,
        sessions: Arc<dyn SessionStore>,
    ) -> Self {
        Self {
            resets,
            passwords,
            hasher,
            gate,
            policy,
            sessions,
        }
    }

    /// Emite um novo token, invalidando qualquer token anterior do sujeito.
    ///
    /// # Errors
    ///
    /// Devolve erro redigido de hardening, entropia, tempo, KDF ou store.
    pub fn issue<'a>(
        &'a self,
        subject: &'a SubjectId,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<PasswordResetToken, FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            let token = PasswordResetToken::generate()?;
            let expires_at = now
                .checked_add(self.policy.ttl())
                .ok_or(FactorError::InvalidInput)?;
            let verifier = self.hasher.hash_password(token.expose_for_delivery())?;
            self.resets
                .save(subject, PasswordResetRecord::new(verifier, expires_at))
                .await?;
            Ok(token)
        })
    }

    /// Valida e consome o token, invalida sessões e grava a nova senha.
    ///
    /// # Errors
    ///
    /// Devolve `InvalidProof` para token/sujeito inválido, `Expired`, `Replay` para corrida
    /// de consumo, `InvalidInput` para nova senha inválida ou `Unavailable` para portas.
    pub fn complete<'a>(
        &'a self,
        subject: &'a SubjectId,
        token: &'a str,
        new_password: &'a str,
        now: Timestamp,
    ) -> BoxFuture<'a, Result<CredentialEpoch, FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            let Some(record) = self.resets.load(subject).await? else {
                self.hasher.dummy_verify(token)?;
                return Err(FactorError::InvalidProof);
            };
            if now >= record.expires_at() {
                self.resets.delete(subject).await?;
                return Err(FactorError::Expired);
            }
            if !self.hasher.verify_password(token, record.verifier())? {
                return Err(FactorError::InvalidProof);
            }
            if !self.resets.consume(subject, record.verifier()).await? {
                return Err(FactorError::Replay);
            }
            let new_verifier = self.hasher.hash_password(new_password)?;
            let epoch = self
                .sessions
                .invalidate_subject(subject)
                .await
                .map_err(|_error: AuthError| FactorError::Unavailable)?;
            self.passwords.save(subject, new_verifier).await?;
            Ok(epoch)
        })
    }

    /// Revoga o token pendente do sujeito; idempotente.
    ///
    /// # Errors
    ///
    /// Propaga erro redigido do store.
    pub fn revoke<'a>(&'a self, subject: &'a SubjectId) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move { self.resets.delete(subject).await })
    }
}

impl fmt::Debug for PasswordResetService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordResetService")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl CredentialReset for PasswordResetService {
    fn reset_credentials<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            self.resets
                .delete(subject)
                .await
                .map_err(|_error| AuthError::unavailable("password_reset_store"))?;
            self.passwords
                .delete(subject)
                .await
                .map_err(|_error| AuthError::unavailable("password_store"))
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(TOKEN_HEX_LEN);
    for byte in bytes {
        output.push(char::from_digit(u32::from(*byte >> 4), 16).unwrap_or('0'));
        output.push(char::from_digit(u32::from(*byte & 0x0f), 16).unwrap_or('0'));
    }
    output
}
