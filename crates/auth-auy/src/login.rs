//! Máquina de estados pura do login single-use.

use alloc::string::String;
use core::fmt;

use crate::contract::Timestamp;
use crate::error::AuthError;

pub use crate::provider::{
    EmailDomainPolicy, FlowCapability, ProviderKind, ProviderPolicy, VerifiedEmail,
    VerifiedIdentity,
};

macro_rules! flow_handle {
    ($(#[$meta:meta])* $name:ident, $min:expr, $max:expr, $label:literal) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name(String);

        impl $name {
            /// Valida o valor opaco.
            ///
            /// # Errors
            ///
            /// Devolve [`AuthError::invalid_input`] para tamanho ou caractere inválido.
            pub fn try_new(value: &str) -> Result<Self, AuthError> {
                if value.len() < $min
                    || value.len() > $max
                    || value.bytes().any(|byte| {
                        !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
                    })
                {
                    return Err(AuthError::invalid_input($label));
                }
                Ok(Self(String::from(value)))
            }

            /// Valor bruto para o adaptador de protocolo/root montar URL/cookie.
            ///
            /// Nunca logar, projetar ou repetir em erro; `Debug`/`Display` continuam redigidos.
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

flow_handle!(
    /// Estado OAuth/OIDC de uso único, ligado à tentativa de login.
    AuthState,
    16,
    256,
    "state inválido"
);
flow_handle!(
    /// Nonce OIDC de uso único, vinculado ao id_token.
    AuthNonce,
    16,
    256,
    "nonce inválido"
);
flow_handle!(
    /// Verifier PKCE S256 de uso único.
    PkceVerifier,
    43,
    128,
    "pkce verifier inválido"
);

/// Estágio observável da máquina de login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthFlowStage {
    /// Tentativa iniciada.
    Initiated,
    /// Callback recebido e `state` consumido.
    CallbackReceived,
    /// `nonce` e PKCE verifier consumidos.
    Verified,
    /// Fluxo concluído.
    Completed,
    /// Fluxo cancelado.
    Cancelled,
    /// Fluxo falhou por replay/mismatch.
    Failed,
}

/// Máquina de estados pura do login single-use; sem I/O, relógio ou store.
pub struct AuthFlow {
    provider: ProviderKind,
    state: Option<AuthState>,
    nonce: Option<AuthNonce>,
    pkce_verifier: Option<PkceVerifier>,
    expires_at: Timestamp,
    stage: AuthFlowStage,
}

/// Dados privados que diferenciam as entradas OIDC e OAuth-only.
struct StartParts {
    nonce: Option<AuthNonce>,
    capability: FlowCapability,
}

impl AuthFlow {
    /// Inicia tentativa OIDC com handles de uso único, nonce e expiração explícita.
    ///
    /// # Errors
    ///
    /// Devolve erro para provedor incompatível/desconhecido ou expiração zero.
    pub fn start(
        provider: ProviderKind,
        state: AuthState,
        nonce: AuthNonce,
        pkce_verifier: PkceVerifier,
        expires_at: Timestamp,
    ) -> Result<Self, AuthError> {
        Self::start_with_capability(
            provider,
            state,
            pkce_verifier,
            expires_at,
            StartParts {
                nonce: Some(nonce),
                capability: FlowCapability::Oidc,
            },
        )
    }

    /// Inicia tentativa OAuth2-only (sem nonce) com `state`, PKCE e expiração explícita.
    ///
    /// # Errors
    ///
    /// Devolve erro para provedor incompatível/desconhecido ou expiração zero.
    pub fn start_oauth_only(
        provider: ProviderKind,
        state: AuthState,
        pkce_verifier: PkceVerifier,
        expires_at: Timestamp,
    ) -> Result<Self, AuthError> {
        Self::start_with_capability(
            provider,
            state,
            pkce_verifier,
            expires_at,
            StartParts {
                nonce: None,
                capability: FlowCapability::OAuthOnly,
            },
        )
    }

    fn start_with_capability(
        provider: ProviderKind,
        state: AuthState,
        pkce_verifier: PkceVerifier,
        expires_at: Timestamp,
        parts: StartParts,
    ) -> Result<Self, AuthError> {
        if provider == ProviderKind::Unknown {
            return Err(AuthError::invalid_input("provedor desconhecido"));
        }
        if provider.policy().capability() != parts.capability {
            return Err(AuthError::invalid_input(
                "provedor incompatível com o fluxo",
            ));
        }
        if expires_at == Timestamp::ZERO {
            return Err(AuthError::invalid_input("expiração do login obrigatória"));
        }
        Ok(Self {
            provider,
            state: Some(state),
            nonce: parts.nonce,
            pkce_verifier: Some(pkce_verifier),
            expires_at,
            stage: AuthFlowStage::Initiated,
        })
    }

    /// Provedor da tentativa.
    #[must_use]
    pub const fn provider(&self) -> ProviderKind {
        self.provider
    }

    /// Estágio atual.
    #[must_use]
    pub const fn stage(&self) -> AuthFlowStage {
        self.stage
    }

    /// Expiração da tentativa.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    /// Consome `state` no callback; replay ou mismatch falham e envenenam o fluxo.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::single_use`] para estágio inválido, expiração ou state divergente.
    pub fn callback(&mut self, presented: &AuthState, now: Timestamp) -> Result<(), AuthError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.login.callback", {
                self.callback_inner(presented, now)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.callback_inner(presented, now)
        }
    }

    fn callback_inner(&mut self, presented: &AuthState, now: Timestamp) -> Result<(), AuthError> {
        if self.stage != AuthFlowStage::Initiated {
            return Err(AuthError::single_use("callback repetido"));
        }
        if now >= self.expires_at {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("tentativa expirada"));
        }
        let Some(expected) = self.state.take() else {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("state já consumido"));
        };
        if expected != *presented {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("state divergente"));
        }
        self.stage = AuthFlowStage::CallbackReceived;
        Ok(())
    }

    /// Consome `nonce` e PKCE verifier após o callback.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::single_use`] para ordem inválida, expiração ou valores divergentes.
    pub fn verify_nonce_and_pkce(
        &mut self,
        presented_nonce: &AuthNonce,
        presented_pkce: &PkceVerifier,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if self.stage != AuthFlowStage::CallbackReceived {
            return Err(AuthError::single_use(
                "verificação fora de ordem ou repetida",
            ));
        }
        if now >= self.expires_at {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("tentativa expirada"));
        }
        let Some(expected_nonce) = self.nonce.take() else {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("nonce já consumido"));
        };
        let Some(expected_pkce) = self.pkce_verifier.take() else {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("pkce já consumido"));
        };
        if expected_nonce != *presented_nonce || expected_pkce != *presented_pkce {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("nonce ou PKCE divergente"));
        }
        self.stage = AuthFlowStage::Verified;
        Ok(())
    }

    /// Consome o verifier PKCE após o callback em fluxo OAuth-only sem nonce.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::single_use`] para estágio inválido, expiração, fluxo OIDC ou
    /// verifier divergente.
    pub fn verify_pkce(
        &mut self,
        presented_pkce: &PkceVerifier,
        now: Timestamp,
    ) -> Result<(), AuthError> {
        if self.stage != AuthFlowStage::CallbackReceived {
            return Err(AuthError::single_use(
                "verificação fora de ordem ou repetida",
            ));
        }
        if now >= self.expires_at {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("tentativa expirada"));
        }
        if self.nonce.is_some() {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("fluxo OIDC exige nonce"));
        }
        let Some(expected_pkce) = self.pkce_verifier.take() else {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("pkce já consumido"));
        };
        if expected_pkce != *presented_pkce {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("pkce divergente"));
        }
        self.stage = AuthFlowStage::Verified;
        Ok(())
    }

    /// Conclui o fluxo devolvendo a identidade somente se todas as provas foram consumidas.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::single_use`] para estágio inválido, expiração ou provedor divergente.
    pub fn complete(
        mut self,
        identity: VerifiedIdentity,
        now: Timestamp,
    ) -> Result<VerifiedIdentity, AuthError> {
        if self.stage != AuthFlowStage::Verified
            || self.state.is_some()
            || self.nonce.is_some()
            || self.pkce_verifier.is_some()
        {
            return Err(AuthError::single_use("fluxo incompleto"));
        }
        if now >= self.expires_at {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("tentativa expirada"));
        }
        if identity.provider() != self.provider {
            self.stage = AuthFlowStage::Failed;
            return Err(AuthError::single_use("provedor divergente"));
        }
        self.stage = AuthFlowStage::Completed;
        Ok(identity)
    }

    /// Cancela o fluxo antes de concluído.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::single_use`] se já concluído/cancelado.
    pub fn cancel(&mut self) -> Result<(), AuthError> {
        if matches!(
            self.stage,
            AuthFlowStage::Completed | AuthFlowStage::Cancelled
        ) {
            return Err(AuthError::single_use("fluxo já encerrado"));
        }
        self.state = None;
        self.nonce = None;
        self.pkce_verifier = None;
        self.stage = AuthFlowStage::Cancelled;
        Ok(())
    }

    /// Se a tentativa já expirou no instante lógico informado.
    #[must_use]
    pub const fn is_expired(&self, now: Timestamp) -> bool {
        now.as_unix_seconds() >= self.expires_at.as_unix_seconds()
    }
}

impl fmt::Debug for AuthFlow {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthFlow")
            .field("provider", &self.provider)
            .field("stage", &self.stage)
            .field("expires_at", &self.expires_at)
            .field("state", &"<redacted>")
            .field("nonce", &"<redacted>")
            .field("pkce", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "login.test.rs"]
mod tests;
