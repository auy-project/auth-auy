//! Portas e tipos opacos de segundo fator.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::amr::ProofPurpose;
use crate::assurance::{AssuranceLevel, AuthenticationMethod, FactorProfile};
use crate::contract::{BoxFuture, ChallengeHandle, EvidenceRef, Timestamp};
use crate::error::AuthError;
use crate::login::VerifiedIdentity;

/// Erro de porta de fator, uniforme e sem PII/segredo.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FactorError {
    /// Sujeito não inscrito no fator.
    NotEnrolled,
    /// Prova inválida.
    InvalidProof,
    /// Desafio expirado.
    Expired,
    /// Replay de desafio/passo/código.
    Replay,
    /// Limitado por política.
    Throttled,
    /// Bloqueado/locked.
    Locked,
    /// Porta ou backend indisponível.
    Unavailable,
    /// Limite de tamanho/fila/orçamento excedido.
    LimitExceeded,
    /// Requisição rejeitada de forma uniforme.
    Rejected,
    /// Entrada inválida.
    InvalidInput,
    /// Falha interna redigida.
    Internal,
}

impl FactorError {
    /// Código estável para mapeamento na borda, sem repetir segredo ou PII.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotEnrolled => "factor.not_enrolled",
            Self::InvalidProof => "factor.invalid_proof",
            Self::Expired => "factor.expired",
            Self::Replay => "factor.replay",
            Self::Throttled => "factor.throttled",
            Self::Locked => "factor.locked",
            Self::Unavailable => "factor.unavailable",
            Self::LimitExceeded => "factor.limit_exceeded",
            Self::Rejected => "factor.rejected",
            Self::InvalidInput => "factor.invalid_input",
            Self::Internal => "factor.internal",
        }
    }

    /// Se a operação pode ser repetida com segurança; `Throttled`/`Unavailable`/
    /// `LimitExceeded` exigem backoff/`Retry-After` na borda.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::Throttled | Self::Unavailable | Self::LimitExceeded
        )
    }
}

impl fmt::Display for FactorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotEnrolled => "fator não inscrito",
            Self::InvalidProof => "prova inválida",
            Self::Expired => "desafio expirado",
            Self::Replay => "prova repetida",
            Self::Throttled => "tentativa limitada",
            Self::Locked => "conta temporariamente bloqueada",
            Self::Unavailable => "fator indisponível",
            Self::LimitExceeded => "limite excedido",
            Self::Rejected => "requisição rejeitada",
            Self::InvalidInput => "entrada inválida",
            Self::Internal => "falha interna",
        })
    }
}

impl core::error::Error for FactorError {}

/// Material transitório de prova; nunca deve ser logado, persistido ou exibido.
pub struct FactorProof(Vec<u8>);

impl FactorProof {
    /// Embrulha o material transitório entregue pelo formulário/cerimônia.
    #[must_use]
    pub fn transient_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Empresta o material apenas para o adaptador que valida a prova.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for FactorProof {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FactorProof(<redacted>)")
    }
}

/// Dados públicos de apresentação do desafio, como o JSON de opções WebAuthn.
///
/// Não é segredo nem prova: o root pode entregar o valor ao browser/UI, mas não deve
/// registrá-lo em log, telemetria ou erro. `Debug` é redigido.
#[derive(Clone, PartialEq, Eq)]
pub struct ChallengePresentation(String);

impl ChallengePresentation {
    /// Valida apresentação pública de 1..=65.536 bytes.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para texto vazio ou acima do limite.
    pub fn try_new(value: &str) -> Result<Self, AuthError> {
        if value.is_empty() {
            return Err(AuthError::invalid_input("apresentação de desafio vazia"));
        }
        if value.len() > 65_536 {
            return Err(AuthError::invalid_input(
                "apresentação de desafio acima do limite",
            ));
        }
        Ok(Self(String::from(value)))
    }

    /// Conteúdo bruto para o adaptador/root entregar ao cliente.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ChallengePresentation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChallengePresentation(<redacted>)")
    }
}

/// Oferta de desafio emitida pelo adaptador.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeOffer {
    handle: ChallengeHandle,
    method: AuthenticationMethod,
    purpose: ProofPurpose,
    expires_at: Timestamp,
    presentation: Option<ChallengePresentation>,
}

impl ChallengeOffer {
    /// Cria oferta explícita.
    ///
    /// # Errors
    ///
    /// Devolve erro para método desconhecido.
    pub fn try_new(
        handle: ChallengeHandle,
        method: AuthenticationMethod,
        purpose: ProofPurpose,
        expires_at: Timestamp,
    ) -> Result<Self, AuthError> {
        if method == AuthenticationMethod::Unknown {
            return Err(AuthError::invalid_input("desafio com método desconhecido"));
        }
        Ok(Self {
            handle,
            method,
            purpose,
            expires_at,
            presentation: None,
        })
    }

    /// Acrescenta dados públicos de apresentação ao desafio.
    #[must_use]
    pub fn with_presentation(mut self, presentation: ChallengePresentation) -> Self {
        self.presentation = Some(presentation);
        self
    }

    /// Dados públicos que o cliente precisa para responder ao desafio, quando houver.
    #[must_use]
    pub const fn presentation(&self) -> Option<&ChallengePresentation> {
        self.presentation.as_ref()
    }

    /// Handle opaco para o store.
    #[must_use]
    pub const fn handle(&self) -> &ChallengeHandle {
        &self.handle
    }

    /// Método desafiado.
    #[must_use]
    pub const fn method(&self) -> AuthenticationMethod {
        self.method
    }

    /// Propósito do desafio.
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

/// Resultado verificado de uma prova de fator; não carrega segredo nem prova bruta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactorProofResult {
    method: AuthenticationMethod,
    level: AssuranceLevel,
    completed_at: Timestamp,
    purpose: ProofPurpose,
    evidence: EvidenceRef,
}

impl FactorProofResult {
    /// Cria resultado de prova já verificado pelo adaptador.
    ///
    /// # Errors
    ///
    /// Devolve erro para método desconhecido ou nível incoerente.
    pub fn try_new(
        method: AuthenticationMethod,
        level: AssuranceLevel,
        completed_at: Timestamp,
        purpose: ProofPurpose,
        evidence: EvidenceRef,
    ) -> Result<Self, AuthError> {
        if method == AuthenticationMethod::Unknown {
            return Err(AuthError::invalid_input("resultado de prova desconhecido"));
        }
        if method.is_strong() && level == AssuranceLevel::Aal1 {
            return Err(AuthError::invalid_input(
                "fator forte não pode declarar AAL1",
            ));
        }
        Ok(Self {
            method,
            level,
            completed_at,
            purpose,
            evidence,
        })
    }

    /// Método provado.
    #[must_use]
    pub const fn method(&self) -> AuthenticationMethod {
        self.method
    }

    /// Nível declarado.
    #[must_use]
    pub const fn level(&self) -> AssuranceLevel {
        self.level
    }

    /// Conclusão da prova.
    #[must_use]
    pub const fn completed_at(&self) -> Timestamp {
        self.completed_at
    }

    /// Propósito.
    #[must_use]
    pub const fn purpose(&self) -> ProofPurpose {
        self.purpose
    }

    /// Evidência opaca.
    #[must_use]
    pub const fn evidence(&self) -> &EvidenceRef {
        &self.evidence
    }
}

/// Porta object-safe de segundo fator; futures são boxed e `Send`.
pub trait SecondFactor: Send + Sync {
    /// Perfil declarado do fator.
    fn profile(&self) -> FactorProfile;

    /// Se o sujeito tem fator inscrito.
    fn has_enrolled<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
    ) -> BoxFuture<'a, Result<bool, FactorError>>;

    /// Emite um desafio de uso único.
    fn begin<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        purpose: ProofPurpose,
    ) -> BoxFuture<'a, Result<ChallengeOffer, FactorError>>;

    /// Verifica a prova contra o desafio emitido.
    fn verify<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        handle: &'a ChallengeHandle,
        proof: FactorProof,
    ) -> BoxFuture<'a, Result<FactorProofResult, FactorError>>;
}
