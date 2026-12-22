//! Tipos de base: tempo lógico, identificadores opacos e futuros das portas.

use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;
use core::future::Future;
use core::pin::Pin;

use crate::error::AuthError;

/// Future das portas assíncronas do contrato, sempre `Send` e sem captura de lock.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Duração lógica em segundos, injetada pela porta de relógio do root.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Duration(u64);

impl Duration {
    /// Duração zero explícita.
    pub const ZERO: Self = Self(0);

    /// Constrói a partir de segundos.
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs)
    }

    /// Segundos representados.
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        self.0
    }
}

/// Instante lógico em segundos desde a época Unix, injetado pelo root.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    /// Época zero (não usar como relógio real).
    pub const ZERO: Self = Self(0);

    /// Constrói a partir de segundos Unix.
    #[must_use]
    pub const fn from_unix_seconds(secs: u64) -> Self {
        Self(secs)
    }

    /// Segundos Unix representados.
    #[must_use]
    pub const fn as_unix_seconds(self) -> u64 {
        self.0
    }

    /// Soma duração com checagem de overflow.
    #[must_use]
    pub const fn checked_add(self, duration: Duration) -> Option<Self> {
        match self.0.checked_add(duration.0) {
            Some(secs) => Some(Self(secs)),
            None => None,
        }
    }

    /// Subtrai instante anterior; devolve `None` se `earlier` for posterior.
    #[must_use]
    pub const fn checked_sub(self, earlier: Self) -> Option<Duration> {
        match self.0.checked_sub(earlier.0) {
            Some(secs) => Some(Duration(secs)),
            None => None,
        }
    }
}

/// Época de credencial do sujeito; incrementada quando qualquer credencial muda.
///
/// Sessões guardam a época em que nasceram; uma sessão com época anterior é inválida
/// mesmo que o store ainda a contenha. O valor é opaco e monotônico.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialEpoch(u64);

impl CredentialEpoch {
    /// Época inicial de um sujeito sem credenciais alteradas.
    pub const INITIAL: Self = Self(0);

    /// Constrói a partir do valor persistido pelo root.
    #[must_use]
    pub const fn from_u64(value: u64) -> Self {
        Self(value)
    }

    /// Valor bruto para persistência pelo root.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Próxima época com checagem de overflow.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }
}

/// Identificador opaco do administrador/suporte que autoriza uma recuperação confiada.
///
/// Nunca é e-mail, nome ou subject cru; o root deriva o pseudônimo depois de autenticar
/// e autorizar o operador.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdministratorId(String);

impl AdministratorId {
    /// Constrói identificador validado.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para texto vazio, longo ou fora do alfabeto.
    pub fn try_new(value: &str) -> Result<Self, AuthError> {
        validate_id(value, 128)?;
        Ok(Self(String::from(value)))
    }

    /// Valor opaco para persistência/auditoria pelo root.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AdministratorId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AdministratorId(<redacted>)")
    }
}

impl fmt::Display for AdministratorId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AdministratorId(<redacted>)")
    }
}

/// Valida texto de identificador opaco: 1..=128 bytes, ASCII seguro, sem espaços.
fn validate_id(value: &str, max_len: usize) -> Result<(), AuthError> {
    if value.is_empty() {
        return Err(AuthError::invalid_input("identificador vazio"));
    }
    if value.len() > max_len {
        return Err(AuthError::invalid_input("identificador acima do limite"));
    }
    if value.bytes().any(|byte| {
        !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'-' | b':' | b'/'))
    }) {
        return Err(AuthError::invalid_input(
            "identificador com caractere proibido",
        ));
    }
    Ok(())
}

macro_rules! opaque_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Constrói o identificador validado.
            ///
            /// # Errors
            ///
            /// Devolve [`AuthError::invalid_input`] para texto vazio, longo ou fora do alfabeto.
            pub fn try_new(value: &str) -> Result<Self, AuthError> {
                validate_id(value, 128)?;
                Ok(Self(String::from(value)))
            }

            /// Valor bruto opaco, para persistência pelo adaptador/root.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}

opaque_id!(
    /// Pseudônimo interno derivado pelo adaptador/root; nunca é e-mail, CPF ou subject cru.
    SubjectId
);
opaque_id!(
    /// Identidade de agente/processo, separada da identidade humana.
    AgentId
);
opaque_id!(
    /// Identificador de operação declarada no mapa confiável do root.
    OperationId
);
opaque_id!(
    /// Identificador de ação de negócio.
    ActionId
);
opaque_id!(
    /// Referência opaca a recurso; nunca URL livre.
    ResourceRef
);
opaque_id!(
    /// Identificador de tenant.
    TenantId
);
opaque_id!(
    /// Identificador de sessão opaca no servidor.
    SessionId
);
opaque_id!(
    /// Identificador de confirmação humana de efeito consequente.
    ConfirmationId
);
opaque_id!(
    /// Referência a intenção de confirmação registrada pelo root.
    ConfirmationRef
);
opaque_id!(
    /// Identificador de delegação emitida/verificada pelo root.
    DelegationId
);
opaque_id!(
    /// Referência a mandate verificado pelo root.
    MandateRef
);
opaque_id!(
    /// Identificador de chave pública/privada no key ring do adaptador/root.
    KeyId
);
opaque_id!(
    /// Chave de idempotência de efeito/recibo.
    IdempotencyKey
);
opaque_id!(
    /// Identificador de serviço emissor (issuer).
    ServiceId
);
opaque_id!(
    /// Destino nomeado (audiência) de token, delegação ou mandato; nunca URL livre.
    DestinationId
);
opaque_id!(
    /// Finalidade declarada de uma delegação ou mandato.
    PurposeId
);
opaque_id!(
    /// Referência opaca a evidência/sinal minimizado, sem PII.
    EvidenceRef
);

/// Handle opaco de desafio de fator, vinculado a sujeito, propósito e validade pelo adaptador.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChallengeHandle(String);

impl ChallengeHandle {
    /// Constrói handle validado.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para valor vazio ou inválido.
    pub fn try_new(value: &str) -> Result<Self, AuthError> {
        validate_id(value, 256)?;
        Ok(Self(String::from(value)))
    }

    /// Valor opaco para o store do adaptador.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ChallengeHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChallengeHandle(<redacted>)")
    }
}

impl fmt::Display for ChallengeHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChallengeHandle(<redacted>)")
    }
}
