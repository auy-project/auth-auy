//! Autenticação, troca e reset de senha sobre portas injetadas.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::fmt;

use auth_auy::{
    Assurance, AssuranceLevel, AssuranceSource, AuthError, AuthenticationMethod, BoxFuture,
    CredentialReset, FactorError, HardeningGate, ProviderKind, SubjectId, VerifiedIdentity,
};

use crate::hashing::{PasswordHasher, PasswordVerifier};

/// Porta de persistência de verifiers de senha, indexada pelo subject pseudônimo.
pub trait PasswordStore: Send + Sync {
    /// Carrega o verifier do sujeito, se existir.
    fn load<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<PasswordVerifier>, FactorError>>;

    /// Salva ou substitui o verifier atomicamente; o root deve serializar `enroll` concorrente
    /// por sujeito (ou o store rejeitar criação concorrente).
    fn save<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: PasswordVerifier,
    ) -> BoxFuture<'a, Result<(), FactorError>>;

    /// Remove a senha do sujeito; idempotente.
    fn delete<'a>(&'a self, subject: &'a SubjectId) -> BoxFuture<'a, Result<(), FactorError>>;
}

/// Autenticador e gerenciador de senha local.
///
/// O root deve chamar `AuthEngine::revoke_subject` depois de `change`/`reset`/`remove`
/// para invalidar todas as sessões existentes; `PasswordResetService` já faz a invalidação
/// ao concluir o token de reset.
pub struct PasswordAuthenticator {
    store: Arc<dyn PasswordStore>,
    hasher: Arc<PasswordHasher>,
    gate: Arc<dyn HardeningGate>,
}

impl PasswordAuthenticator {
    /// Compõe autenticador com store, hasher e hardening explícitos.
    #[must_use]
    pub fn new(
        store: Arc<dyn PasswordStore>,
        hasher: Arc<PasswordHasher>,
        gate: Arc<dyn HardeningGate>,
    ) -> Self {
        Self {
            store,
            hasher,
            gate,
        }
    }

    /// Autentica a senha e devolve a identidade local de primeiro fator (`Aal1`).
    ///
    /// Sujeito inexistente e senha errada devolvem o mesmo `InvalidProof`; o caminho ausente
    /// executa KDF dummy. Verifier com parâmetros antigos é re-hasheado e salvo após sucesso.
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError`] redigido; falha de store é `Unavailable`, nunca login.
    pub fn authenticate<'a>(
        &'a self,
        subject: &'a SubjectId,
        password: &'a str,
    ) -> BoxFuture<'a, Result<VerifiedIdentity, FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            let Some(verifier) = self.store.load(subject).await? else {
                self.hasher.dummy_verify(password)?;
                return Err(FactorError::InvalidProof);
            };
            if !self.hasher.verify_password(password, &verifier)? {
                return Err(FactorError::InvalidProof);
            }
            if verifier.needs_rehash(self.hasher.params()) {
                let upgraded = self.hasher.hash_password(password)?;
                self.store.save(subject, upgraded).await?;
            }
            VerifiedIdentity::from_verified_flow(
                ProviderKind::Local,
                subject.clone(),
                Assurance::new(AssuranceLevel::Aal1, AssuranceSource::Policy),
                AuthenticationMethod::Password,
                None,
            )
            .map_err(|_error: AuthError| FactorError::Internal)
        })
    }

    /// Inscreve a senha inicial; falha se já houver senha para o sujeito.
    ///
    /// # Errors
    ///
    /// Devolve `Rejected` se já inscrito, `InvalidInput` para senha vazia/longa ou erro
    /// redigido do store/KDF.
    pub fn enroll<'a>(
        &'a self,
        subject: &'a SubjectId,
        new_password: &'a str,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            if self.store.load(subject).await?.is_some() {
                return Err(FactorError::Rejected);
            }
            let verifier = self.hasher.hash_password(new_password)?;
            self.store.save(subject, verifier).await
        })
    }

    /// Troca a senha somente após provar a senha atual.
    ///
    /// # Errors
    ///
    /// Devolve `InvalidProof` para senha atual incorreta, `InvalidInput` para a nova senha
    /// ou erro redigido do store/KDF.
    pub fn change<'a>(
        &'a self,
        subject: &'a SubjectId,
        current_password: &'a str,
        new_password: &'a str,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            let Some(verifier) = self.store.load(subject).await? else {
                self.hasher.dummy_verify(current_password)?;
                return Err(FactorError::InvalidProof);
            };
            if !self.hasher.verify_password(current_password, &verifier)? {
                return Err(FactorError::InvalidProof);
            }
            let replacement = self.hasher.hash_password(new_password)?;
            self.store.save(subject, replacement).await
        })
    }

    /// Substitui a senha sem provar a anterior; use apenas depois de recovery/reset válido.
    ///
    /// # Errors
    ///
    /// Devolve erro redigido para senha inválida ou falha do store/KDF.
    pub fn reset_password<'a>(
        &'a self,
        subject: &'a SubjectId,
        new_password: &'a str,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            let verifier = self.hasher.hash_password(new_password)?;
            self.store.save(subject, verifier).await
        })
    }

    /// Remove a senha do sujeito; idempotente.
    ///
    /// # Errors
    ///
    /// Devolve erro redigido do store.
    pub fn remove<'a>(&'a self, subject: &'a SubjectId) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            self.store.delete(subject).await
        })
    }
}

impl fmt::Debug for PasswordAuthenticator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordAuthenticator")
            .finish_non_exhaustive()
    }
}

impl CredentialReset for PasswordAuthenticator {
    fn reset_credentials<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            self.store
                .delete(subject)
                .await
                .map_err(|_error| AuthError::unavailable("password_store"))
        })
    }
}
