//! Permissão validada no formato `{module}.{action}`.

use alloc::string::String;
use core::fmt;

use auth_auy::AuthError;

/// Tamanho máximo do token de permissão em bytes, incluindo o ponto separador.
const MAX_PERMISSION_LEN: usize = 128;

/// Permissão validada no formato exato `{module}.{action}`.
///
/// Módulo e ação são não vazios e usam somente bytes ASCII `A-Z`, `a-z`, `0-9`, `_` e `-`.
/// O token completo tem no máximo 128 bytes e contém exatamente um ponto separador; não há
/// espaços, caracteres de controle, wildcard ou segundo ponto. A ordem é lexicográfica sobre
/// o token completo.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Permission(String);

impl Permission {
    /// Valida e cria a permissão.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para token vazio, acima de 128 bytes, sem o
    /// formato `{module}.{action}` com ambos os segmentos não vazios e um único ponto, ou
    /// com caractere fora de `A-Z a-z 0-9 _ -`.
    pub fn try_new(token: &str) -> Result<Self, AuthError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.rbac.permission", {
                Self::build(token)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            Self::build(token)
        }
    }

    fn build(token: &str) -> Result<Self, AuthError> {
        validate_token(token)?;
        Ok(Self(String::from(token)))
    }

    /// Token completo `{module}.{action}`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Segmento do módulo, antes do ponto.
    #[must_use]
    pub fn module(&self) -> &str {
        self.0.split_once('.').map_or("", |(module, _)| module)
    }

    /// Segmento da ação, depois do ponto.
    #[must_use]
    pub fn action(&self) -> &str {
        self.0.split_once('.').map_or("", |(_, action)| action)
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn validate_token(token: &str) -> Result<(), AuthError> {
    if token.is_empty() {
        return Err(AuthError::invalid_input("permissao vazia"));
    }
    if token.len() > MAX_PERMISSION_LEN {
        return Err(AuthError::invalid_input("permissao acima de 128 bytes"));
    }
    let Some((module, action)) = token.split_once('.') else {
        return Err(AuthError::invalid_input("permissao exige modulo.acao"));
    };
    if module.is_empty() || action.is_empty() {
        return Err(AuthError::invalid_input("permissao exige modulo e acao"));
    }
    if !module.bytes().all(is_segment_byte) || !action.bytes().all(is_segment_byte) {
        return Err(AuthError::invalid_input(
            "permissao com caractere ou separador proibido",
        ));
    }
    Ok(())
}

fn is_segment_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}
