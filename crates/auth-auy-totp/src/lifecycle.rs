//! Enrollment, confirmação, rotação e reset de segredo TOTP.

use alloc::boxed::Box;
use auth_auy::{
    AuthError, BoxFuture, CredentialReset, FactorError, SecretBytes, SubjectId, VerifiedIdentity,
};

use crate::TotpFactor;

impl TotpFactor {
    /// Gera um segredo CSPRNG de 160 bits para enrollment/rotação TOTP.
    ///
    /// # Errors
    ///
    /// Devolve `Unavailable` se a fonte de entropia falhar.
    pub fn generate_secret() -> Result<SecretBytes, FactorError> {
        let mut bytes = [0_u8; 20];
        getrandom::fill(&mut bytes).map_err(|_| FactorError::Unavailable)?;
        let secret = SecretBytes::from_bytes(bytes.to_vec());
        bytes.fill(0);
        Ok(secret)
    }

    /// Confirma um código contra um segredo candidato antes de instalá-lo.
    ///
    /// Não consome passo nem substitui o segredo ativo; serve à confirmação de enrollment
    /// ou rotação. O root deve instalar o segredo somente após `Ok`.
    ///
    /// # Errors
    ///
    /// Devolve `InvalidInput` para segredo/código malformado ou `InvalidProof` se o código
    /// não corresponder ao segredo no relógio lógico atual.
    pub fn confirm_enrollment_code(
        &self,
        secret: &SecretBytes,
        code: &str,
    ) -> Result<(), FactorError> {
        let _permit = self.gate.admit()?;
        if !(16..=64).contains(&secret.as_bytes().len()) || code.is_empty() || code.len() > 16 {
            return Err(FactorError::InvalidInput);
        }
        let now = self.clock.now();
        let _step = self
            .check_code(secret.as_bytes(), code, now)?
            .ok_or(FactorError::InvalidProof)?;
        Ok(())
    }

    /// Instala/substitui o segredo confirmado do sujeito.
    ///
    /// Para rotação, confirme o novo segredo e depois chame `AuthEngine::revoke_subject`
    /// para invalidar sessões antigas. Para remoção, use `remove_secret`.
    ///
    /// # Errors
    ///
    /// Devolve erro redigido de hardening, validação ou store.
    pub fn set_secret<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        secret: SecretBytes,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            if !(16..=64).contains(&secret.as_bytes().len()) {
                return Err(FactorError::InvalidInput);
            }
            self.store.save_secret(identity.subject(), secret).await
        })
    }

    /// Remove o segredo TOTP do sujeito; idempotente.
    ///
    /// # Errors
    ///
    /// Devolve erro redigido do store.
    pub fn remove_secret<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move {
            let _permit = self.gate.admit()?;
            self.store.delete_secret(identity.subject()).await
        })
    }
}

impl CredentialReset for TotpFactor {
    fn reset_credentials<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            self.store
                .delete_secret(subject)
                .await
                .map_err(|_error| AuthError::unavailable("totp_store"))
        })
    }
}
