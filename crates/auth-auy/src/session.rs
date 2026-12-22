//! Sessão opaca verificada e estados de domínio da superfície semântica.

use alloc::string::String;
use core::fmt;

use crate::amr::{AmrEntry, AmrLedger};
use crate::assurance::Assurance;
use crate::contract::{BoxFuture, CredentialEpoch, SessionId, SubjectId, Timestamp};
use crate::error::AuthError;
use crate::login::VerifiedIdentity;

/// Etiqueta de idioma BCP 47 simplificada, validada no domínio.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lang(String);

impl Lang {
    /// Valida a etiqueta de idioma.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para vazio, longo ou caractere fora de `[A-Za-z0-9-]`.
    pub fn try_new(value: &str) -> Result<Self, AuthError> {
        if value.is_empty()
            || value.len() > 35
            || value.starts_with('-')
            || value.ends_with('-')
            || value.contains("--")
            || value
                .bytes()
                .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'-'))
        {
            return Err(AuthError::invalid_input("lang BCP 47 inválido"));
        }
        Ok(Self(String::from(value)))
    }

    /// Texto da etiqueta.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Lang {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Lang").field(&self.0).finish()
    }
}

impl fmt::Display for Lang {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Estados semânticos de sessão que viajam no `SemanticNode` do root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionState {
    /// Sessão bloqueada por política.
    Locked,
    /// Sessão prestes a expirar.
    Expiring,
    /// Sessão expirada.
    Expired,
    /// Há caminho de recuperação disponível.
    RecoveryAvailable,
    /// Sessão encerrada.
    LoggedOut,
}

impl SessionState {
    /// Todos os estados exigidos, em ordem canônica.
    pub const ALL: [Self; 5] = [
        Self::Locked,
        Self::Expiring,
        Self::Expired,
        Self::RecoveryAvailable,
        Self::LoggedOut,
    ];

    /// Token estável compatível com `commons_auy::semantic::Status`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Expiring => "expiring",
            Self::Expired => "expired",
            Self::RecoveryAvailable => "recovery-available",
            Self::LoggedOut => "logged-out",
        }
    }

    /// Texto acessível padrão, sem depender de cor/ícone/posição.
    #[must_use]
    pub const fn accessible_label(self) -> &'static str {
        match self {
            Self::Locked => "Sessão bloqueada",
            Self::Expiring => "Sessão prestes a expirar",
            Self::Expired => "Sessão expirada",
            Self::RecoveryAvailable => "Recuperação de acesso disponível",
            Self::LoggedOut => "Sessão encerrada",
        }
    }
}

/// Status operacional da sessão no store/root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionStatus {
    /// Ativa.
    Active,
    /// Expirada.
    Expired,
    /// Revogada.
    Revoked,
}

/// Janela de validade de uma sessão.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validity {
    issued_at: Timestamp,
    expires_at: Timestamp,
}

impl Validity {
    /// Cria janela válida; exige `issued_at < expires_at`.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para janela vazia ou invertida.
    pub const fn try_new(issued_at: Timestamp, expires_at: Timestamp) -> Result<Self, AuthError> {
        if issued_at.as_unix_seconds() >= expires_at.as_unix_seconds() {
            return Err(AuthError::invalid_input("janela de validade inválida"));
        }
        Ok(Self {
            issued_at,
            expires_at,
        })
    }

    /// Emissão.
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.issued_at
    }

    /// Expiração.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

/// Visão de sessão derivada do store; não contém `authorized`, token, cookie ou segredo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionView {
    session: SessionId,
    subject: SubjectId,
    assurance: Assurance,
    amr: AmrLedger,
    validity: Validity,
    status: SessionStatus,
    credential_epoch: CredentialEpoch,
}

impl SessionView {
    /// Cria a visão com status `Active`.
    #[must_use]
    pub const fn new(
        session: SessionId,
        subject: SubjectId,
        assurance: Assurance,
        amr: AmrLedger,
        validity: Validity,
    ) -> Self {
        Self {
            session,
            subject,
            assurance,
            amr,
            validity,
            status: SessionStatus::Active,
            credential_epoch: CredentialEpoch::INITIAL,
        }
    }

    /// Ajusta status observado pelo store.
    #[must_use]
    pub const fn with_status(mut self, status: SessionStatus) -> Self {
        self.status = status;
        self
    }

    /// Ajusta a época de credencial que a sessão referencia.
    #[must_use]
    pub const fn with_credential_epoch(mut self, epoch: CredentialEpoch) -> Self {
        self.credential_epoch = epoch;
        self
    }

    /// Época de credencial capturada no momento do login.
    #[must_use]
    pub const fn credential_epoch(&self) -> CredentialEpoch {
        self.credential_epoch
    }

    /// Ajusta assurance declarada (por exemplo, após step-up).
    #[must_use]
    pub fn with_assurance(mut self, assurance: Assurance) -> Self {
        self.assurance = assurance;
        self
    }

    /// Registra uma prova verificada no ledger desta sessão.
    pub fn record_factor(&mut self, entry: AmrEntry) {
        self.amr.record(entry);
    }

    /// Identificador opaco da sessão.
    #[must_use]
    pub const fn session(&self) -> &SessionId {
        &self.session
    }

    /// Subject pseudônimo dono da sessão.
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// Assurance declarada da sessão.
    #[must_use]
    pub const fn assurance(&self) -> &Assurance {
        &self.assurance
    }

    /// Ledger de fatores da sessão.
    #[must_use]
    pub const fn amr(&self) -> &AmrLedger {
        &self.amr
    }

    /// Janela de validade.
    #[must_use]
    pub const fn validity(&self) -> Validity {
        self.validity
    }

    /// Status operacional.
    #[must_use]
    pub const fn status(&self) -> SessionStatus {
        self.status
    }

    /// Se a sessão está ativa e dentro da janela no instante informado.
    #[must_use]
    pub const fn is_active_at(&self, now: Timestamp) -> bool {
        matches!(self.status, SessionStatus::Active)
            && now.as_unix_seconds() >= self.validity.issued_at.as_unix_seconds()
            && now.as_unix_seconds() < self.validity.expires_at.as_unix_seconds()
    }
}

/// Sessão humana verificada: identidade e visão de sessão do mesmo subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HumanSession {
    identity: VerifiedIdentity,
    session: SessionView,
}

impl HumanSession {
    /// Monta a sessão humana coerente.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] se identidade e sessão tiverem subjects diferentes.
    pub fn try_new(identity: VerifiedIdentity, session: SessionView) -> Result<Self, AuthError> {
        if identity.subject() != session.subject() {
            return Err(AuthError::invalid_input("identidade e sessão divergem"));
        }
        Ok(Self { identity, session })
    }

    /// Identidade verificada.
    #[must_use]
    pub const fn identity(&self) -> &VerifiedIdentity {
        &self.identity
    }

    /// Visão de sessão.
    #[must_use]
    pub const fn session(&self) -> &SessionView {
        &self.session
    }

    /// Registra uma prova verificada na sessão.
    pub fn record_factor(&mut self, entry: AmrEntry) {
        self.session.record_factor(entry);
    }
}

/// Porta de persistência de sessões verificadas; o adaptador decide backend e serialização.
///
/// O núcleo permanece `no_std`: a implementação em memória `MemorySessionStore` vive
/// em `auth_auy::std_support` sob feature `std`; Redis/DB ficam no root.
pub trait SessionStore: Send + Sync {
    /// Salva ou atualiza a sessão completa (identidade verificada + visão).
    fn save<'a>(&'a self, session: &'a HumanSession) -> BoxFuture<'a, Result<(), AuthError>>;

    /// Carrega a sessão pelo id opaco; `None` para inexistente.
    fn load<'a>(
        &'a self,
        id: &'a SessionId,
    ) -> BoxFuture<'a, Result<Option<HumanSession>, AuthError>>;

    /// Remove a sessão; operação idempotente.
    fn remove<'a>(&'a self, id: &'a SessionId) -> BoxFuture<'a, Result<(), AuthError>>;

    /// Época atual de credencial do sujeito; `INITIAL` se nunca invalidado.
    fn credential_epoch<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<CredentialEpoch, AuthError>>;

    /// Invalida todas as sessões do sujeito e avança a época de credencial atomicamente.
    ///
    /// O retorno é a nova época; sessões antigas passam a ser rejeitadas por
    /// `AuthEngine::active_session` mesmo que o backend ainda as preserve. Implementações
    /// devem ser idempotentes e monotônicas.
    fn invalidate_subject<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<CredentialEpoch, AuthError>>;
}
