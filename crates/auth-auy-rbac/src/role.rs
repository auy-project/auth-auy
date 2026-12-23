//! Identificador de papel e conjunto não vazio de permissões.

use alloc::collections::BTreeSet;
use alloc::string::String;
use core::fmt;

use auth_auy::AuthError;

use crate::permission::Permission;

const MAX_ROLE_ID_LEN: usize = 64;

/// Identificador opaco de papel.
///
/// Aceita de 1 a 64 bytes ASCII dentre `A-Z`, `a-z`, `0-9`, `_`, `-` e `.`. O valor é
/// validado na construção e preservado exatamente para persistência pelo root.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoleId(String);

impl RoleId {
    /// Valida e cria o identificador de papel.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para valor vazio, acima de 64 bytes ou com byte
    /// fora de `A-Z a-z 0-9 _ - .`.
    pub fn try_new(value: &str) -> Result<Self, AuthError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.rbac.role_id", {
                Self::build(value)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            Self::build(value)
        }
    }

    fn build(value: &str) -> Result<Self, AuthError> {
        if value.is_empty() {
            return Err(AuthError::invalid_input("papel vazio"));
        }
        if value.len() > MAX_ROLE_ID_LEN {
            return Err(AuthError::invalid_input("papel acima de 64 bytes"));
        }
        if !value.bytes().all(is_role_id_byte) {
            return Err(AuthError::invalid_input("papel com caractere proibido"));
        }
        Ok(Self(String::from(value)))
    }

    /// Valor validado do papel.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RoleId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn is_role_id_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

/// Papel nomeado com conjunto não vazio de permissões em ordem canônica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Role {
    id: RoleId,
    permissions: BTreeSet<Permission>,
}

impl Role {
    /// Cria o papel com pelo menos uma permissão.
    ///
    /// Permissões repetidas no iterador são deduplicadas pelo `BTreeSet`, que também fixa a
    /// ordem canônica de iteração.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] quando o iterador não produz nenhuma permissão.
    pub fn try_new(
        id: RoleId,
        permissions: impl IntoIterator<Item = Permission>,
    ) -> Result<Self, AuthError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.rbac.role", {
                Self::build(id, permissions)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            Self::build(id, permissions)
        }
    }

    fn build(
        id: RoleId,
        permissions: impl IntoIterator<Item = Permission>,
    ) -> Result<Self, AuthError> {
        let permissions: BTreeSet<Permission> = permissions.into_iter().collect();
        if permissions.is_empty() {
            return Err(AuthError::invalid_input("papel sem permissoes"));
        }
        Ok(Self { id, permissions })
    }

    /// Identificador do papel.
    #[must_use]
    pub fn id(&self) -> &RoleId {
        &self.id
    }

    /// Permissões do papel em ordem canônica.
    #[must_use]
    pub fn permissions(&self) -> &BTreeSet<Permission> {
        &self.permissions
    }
}
