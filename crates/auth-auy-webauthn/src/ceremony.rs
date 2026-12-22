//! Cerimônias, desafios e portas de persistência WebAuthn.

use alloc::vec::Vec;
use core::fmt;

use auth_auy::{
    BoxFuture, ChallengeHandle, ChallengeOffer, FactorError, ProofPurpose, SubjectId, Timestamp,
};
use webauthn_rs::prelude::{Passkey, PasskeyAuthentication, PasskeyRegistration};

/// Estado server-side de uma cerimônia WebAuthn (consumido atomicamente).
pub enum WebauthnCeremonyState {
    /// Inscrição de passkey.
    Registration(PasskeyRegistration),
    /// Autenticação de passkey.
    Authentication(PasskeyAuthentication),
}

impl fmt::Debug for WebauthnCeremonyState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Registration(_) => formatter.write_str("Registration(<redacted>)"),
            Self::Authentication(_) => formatter.write_str("Authentication(<redacted>)"),
        }
    }
}

/// Cerimônia vinculada a sujeito, propósito e expiração.
pub struct WebauthnCeremony {
    subject: SubjectId,
    purpose: ProofPurpose,
    expires_at: Timestamp,
    state: WebauthnCeremonyState,
}

impl WebauthnCeremony {
    /// Cria cerimônia explícita.
    #[must_use]
    pub const fn new(
        subject: SubjectId,
        purpose: ProofPurpose,
        expires_at: Timestamp,
        state: WebauthnCeremonyState,
    ) -> Self {
        Self {
            subject,
            purpose,
            expires_at,
            state,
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

    /// Expiração.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    /// Decompõe a cerimônia para o store.
    #[must_use]
    pub fn into_parts(self) -> (SubjectId, ProofPurpose, Timestamp, WebauthnCeremonyState) {
        (self.subject, self.purpose, self.expires_at, self.state)
    }
}

impl fmt::Debug for WebauthnCeremony {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebauthnCeremony")
            .field("subject", &"<redacted>")
            .field("purpose", &self.purpose)
            .field("expires_at", &self.expires_at)
            .field("state", &self.state)
            .finish()
    }
}

/// Porta de persistência de passkeys e cerimônias single-use.
pub trait WebauthnStore: Send + Sync {
    /// Lista as passkeys ativas do sujeito.
    fn load_passkeys<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Vec<Passkey>, FactorError>>;

    /// Salva/atualiza uma passkey do sujeito.
    fn save_passkey<'a>(
        &'a self,
        subject: &'a SubjectId,
        passkey: Passkey,
    ) -> BoxFuture<'a, Result<(), FactorError>>;

    /// Remove uma passkey específica do sujeito; devolve `true` se existia.
    fn remove_passkey<'a>(
        &'a self,
        subject: &'a SubjectId,
        passkey: &'a Passkey,
    ) -> BoxFuture<'a, Result<bool, FactorError>>;

    /// Remove todas as passkeys do sujeito; idempotente.
    fn delete_passkeys<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), FactorError>>;

    /// Persiste cerimônia single-use.
    fn store_ceremony<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        ceremony: WebauthnCeremony,
    ) -> BoxFuture<'a, Result<(), FactorError>>;

    /// Consome atomicamente cerimônia do sujeito; `None` para inexistente/vencida/outro sujeito.
    fn consume_ceremony<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<WebauthnCeremony>, FactorError>>;
}

/// Relógio lógico injetado.
pub trait WebauthnClock: Send + Sync {
    /// Instante lógico atual.
    fn now(&self) -> Timestamp;
}

/// Desafio WebAuthn com opções JSON para o navegador e oferta do contrato.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebauthnChallenge {
    offer: ChallengeOffer,
}

impl WebauthnChallenge {
    pub(crate) const fn new(offer: ChallengeOffer) -> Self {
        Self { offer }
    }

    /// Oferta do contrato (handle, método, propósito, expiração e apresentação pública).
    #[must_use]
    pub const fn offer(&self) -> &ChallengeOffer {
        &self.offer
    }

    /// Opções `PublicKeyCredentialRequestOptions`/`CreationOptions` serializadas.
    #[must_use]
    pub fn options_json(&self) -> &str {
        self.offer
            .presentation()
            .map_or("", |presentation| presentation.as_str())
    }
}
