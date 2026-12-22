//! Porta de cofre de tokens/segredos; cifra, KMS e rotação ficam no adaptador/root.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::contract::{BoxFuture, SubjectId};
use crate::error::AuthError;

/// Bytes secretos transitórios, sem `Debug`/`Display` e com limpeza no drop.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Embrulha bytes secretos recebidos do adaptador/root.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Empresta os bytes apenas para o cofre/adaptador autorizado.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretBytes(<redacted>)")
    }
}

/// Tipo de token/segredo persistido no cofre.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenKind {
    /// Token de acesso.
    Access,
    /// Token de refresh (nunca no cliente).
    Refresh,
    /// ID token (nunca autoriza API).
    IdToken,
    /// Segredo/código de recuperação.
    Recovery,
}

/// Handle opaco de um segredo no cofre.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TokenHandle(String);

impl TokenHandle {
    /// Valida handle.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para valor vazio ou inválido.
    pub fn try_new(value: &str) -> Result<Self, AuthError> {
        if value.is_empty()
            || value.len() > 256
            || value.bytes().any(|byte| {
                !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
            })
        {
            return Err(AuthError::invalid_input("handle de token inválido"));
        }
        Ok(Self(String::from(value)))
    }

    /// Valor opaco para o cofre.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TokenHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenHandle(<redacted>)")
    }
}

impl fmt::Display for TokenHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenHandle(<redacted>)")
    }
}

/// Porta de armazenamento cifrado/revogável de tokens e segredos.
pub trait TokenVault: Send + Sync {
    /// Armazena segredo associado a sujeito e tipo; o backend cifra/guarda fora do núcleo.
    fn store<'a>(
        &'a self,
        subject: &'a SubjectId,
        kind: TokenKind,
        secret: SecretBytes,
    ) -> BoxFuture<'a, Result<TokenHandle, AuthError>>;

    /// Carrega segredo pelo handle; `None` se inexistente/revogado.
    fn load<'a>(
        &'a self,
        handle: &'a TokenHandle,
    ) -> BoxFuture<'a, Result<Option<SecretBytes>, AuthError>>;

    /// Revoga/remove o segredo; idempotente.
    fn revoke<'a>(&'a self, handle: &'a TokenHandle) -> BoxFuture<'a, Result<(), AuthError>>;
}
