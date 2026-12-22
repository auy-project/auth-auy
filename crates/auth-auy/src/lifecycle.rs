//! Recuperação manual confiada e reset de credenciais com autorização explícita.
//!
//! O fluxo é deliberadamente separado do login: um administrador autenticado e autorizado
//! pelo root emite um objeto opaco [`TrustedAdministrator`], que autoriza um
//! [`ManualTrustedVerification`] para um sujeito específico, com referência de caso e
//! validade curta. A execução invalida todas as sessões do sujeito e chama as portas de
//! reset registradas.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use crate::contract::{
    AdministratorId, BoxFuture, CredentialEpoch, Duration, EvidenceRef, SessionId, SubjectId,
    Timestamp,
};
use crate::engine::AuthEngine;
use crate::error::AuthError;
use crate::session::{HumanSession, SessionStore};

const MANUAL_POLICY_MAX_SECS: u64 = 3_600;

/// Administrador/suporte autenticado que autoriza uma recuperação por confiança.
///
/// Só deve ser construído pelo composition root depois de verificar a sessão ativa e a
/// autorização administrativa (`AuthzPolicy`/RBAC do root). O objeto não é um booleano:
/// carrega identidade administrativa, sessão de origem e instante da autorização.
pub struct TrustedAdministrator {
    id: AdministratorId,
    subject: SubjectId,
    session: SessionId,
    authorized_at: Timestamp,
}

impl TrustedAdministrator {
    /// Registra um administrador a partir da sessão humana ativa no instante informado.
    ///
    /// # Errors
    ///
    /// Devolve erro se a sessão administrativa não estiver ativa no instante informado.
    pub fn try_new(
        id: AdministratorId,
        admin_session: &HumanSession,
        authorized_at: Timestamp,
    ) -> Result<Self, AuthError> {
        if !admin_session.session().is_active_at(authorized_at) {
            return Err(AuthError::new(
                "auth.manual_verification_admin_inactive",
                "sessão administrativa inativa",
                "cargo test -p auth-auy --test lifecycle",
            ));
        }
        Ok(Self {
            id,
            subject: admin_session.session().subject().clone(),
            session: admin_session.session().session().clone(),
            authorized_at,
        })
    }

    /// Identificador de administrador opaco.
    #[must_use]
    pub const fn id(&self) -> &AdministratorId {
        &self.id
    }

    /// Subject pseudônimo do administrador.
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// Sessão ativa que originou a autorização.
    #[must_use]
    pub const fn session(&self) -> &SessionId {
        &self.session
    }

    /// Instante em que o root verificou a identidade administrativa.
    #[must_use]
    pub const fn authorized_at(&self) -> Timestamp {
        self.authorized_at
    }
}

impl fmt::Debug for TrustedAdministrator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrustedAdministrator")
            .field("id", &"<redacted>")
            .field("subject", &"<redacted>")
            .field("session", &"<redacted>")
            .field("authorized_at", &self.authorized_at)
            .finish()
    }
}

/// Política de validade curta da verificação manual confiada.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManualRecoveryPolicy {
    max_age: Duration,
}

impl ManualRecoveryPolicy {
    /// Cria política explícita com janela entre 1s e 3600s.
    ///
    /// # Errors
    ///
    /// Devolve erro para duração zero ou acima de uma hora.
    pub const fn try_new(max_age: Duration) -> Result<Self, AuthError> {
        if max_age.as_secs() == 0 || max_age.as_secs() > MANUAL_POLICY_MAX_SECS {
            return Err(AuthError::new(
                "auth.manual_verification_policy",
                "validade da verificação manual fora do limite",
                "cargo test -p auth-auy --test lifecycle",
            ));
        }
        Ok(Self { max_age })
    }

    /// Janela recomendada de cinco minutos.
    #[must_use]
    pub const fn recommended() -> Self {
        Self {
            max_age: Duration::from_secs(300),
        }
    }

    /// Validade máxima da autorização.
    #[must_use]
    pub const fn max_age(&self) -> Duration {
        self.max_age
    }
}

/// Autorização de reset total de credenciais de um sujeito por suporte humano.
///
/// O tipo é opaco e não clonável: contém o administrador, o sujeito-alvo, a referência de
/// caso/auditoria e a janela de validade. A autorização não é um booleano nem uma string
/// “MANUAL_TRUSTED_VERIFICATION” solta.
pub struct ManualTrustedVerification {
    administrator: TrustedAdministrator,
    target: SubjectId,
    authorization_ref: EvidenceRef,
    issued_at: Timestamp,
    expires_at: Timestamp,
}

impl ManualTrustedVerification {
    /// Cria a autorização vinculada ao administrador, ao alvo e à política de validade.
    ///
    /// # Errors
    ///
    /// Devolve erro para alvo igual ao administrador, instante anterior à autorização
    /// administrativa ou overflow da validade.
    pub fn try_new(
        administrator: TrustedAdministrator,
        target: SubjectId,
        authorization_ref: EvidenceRef,
        issued_at: Timestamp,
        policy: &ManualRecoveryPolicy,
    ) -> Result<Self, AuthError> {
        if administrator.subject() == &target {
            return Err(AuthError::new(
                "auth.manual_verification_self",
                "administrador não pode autorizar reset de si mesmo",
                "cargo test -p auth-auy --test lifecycle",
            ));
        }
        if issued_at < administrator.authorized_at() {
            return Err(AuthError::new(
                "auth.manual_verification_time",
                "autorização anterior ao registro do administrador",
                "cargo test -p auth-auy --test lifecycle",
            ));
        }
        let expires_at = issued_at.checked_add(policy.max_age()).ok_or_else(|| {
            AuthError::new(
                "auth.manual_verification_time",
                "validade da autorização em overflow",
                "cargo test -p auth-auy --test lifecycle",
            )
        })?;
        Ok(Self {
            administrator,
            target,
            authorization_ref,
            issued_at,
            expires_at,
        })
    }

    /// Administrador que autorizou o reset.
    #[must_use]
    pub const fn administrator(&self) -> &TrustedAdministrator {
        &self.administrator
    }

    /// Sujeito que terá todas as credenciais removidas e sessões invalidadas.
    #[must_use]
    pub const fn target(&self) -> &SubjectId {
        &self.target
    }

    /// Referência opaca do caso/ticket de suporte, sem PII.
    #[must_use]
    pub const fn authorization_ref(&self) -> &EvidenceRef {
        &self.authorization_ref
    }

    /// Instante de emissão da autorização.
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.issued_at
    }

    /// Fim da janela de validade.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

impl fmt::Debug for ManualTrustedVerification {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManualTrustedVerification")
            .field("administrator", &self.administrator)
            .field("target", &"<redacted>")
            .field("authorization_ref", &self.authorization_ref)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Porta de reset de credenciais de um sujeito; cada adaptador remove o que possui.
pub trait CredentialReset: Send + Sync {
    /// Remove/desabilita todas as credenciais do sujeito; deve ser idempotente.
    fn reset_credentials<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), AuthError>>;
}

/// Composição ordenada de portas de reset; vazia é rejeitada em compilação de runtime.
pub struct CredentialResetRegistry {
    resets: Vec<Arc<dyn CredentialReset>>,
}

impl CredentialResetRegistry {
    /// Registra pelo menos uma porta de reset na ordem de execução.
    ///
    /// # Errors
    ///
    /// Devolve erro para lista vazia; um reset sem portas daria falsa sensação de segurança.
    pub fn try_new(resets: Vec<Arc<dyn CredentialReset>>) -> Result<Self, AuthError> {
        if resets.is_empty() {
            return Err(AuthError::new(
                "auth.credential_reset_empty",
                "registro de reset sem portas",
                "cargo test -p auth-auy --test lifecycle",
            ));
        }
        Ok(Self { resets })
    }

    /// Quantidade de portas registradas.
    #[must_use]
    pub fn len(&self) -> usize {
        self.resets.len()
    }

    /// Sempre falso após `try_new`; mantido para inspeção.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.resets.is_empty()
    }
}

impl fmt::Debug for CredentialResetRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialResetRegistry")
            .field("resets", &self.resets.len())
            .finish()
    }
}

impl CredentialReset for CredentialResetRegistry {
    fn reset_credentials<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move { reset_all(&self.resets, subject).await })
    }
}

async fn reset_all(
    resets: &[Arc<dyn CredentialReset>],
    subject: &SubjectId,
) -> Result<(), AuthError> {
    for reset in resets {
        reset.reset_credentials(subject).await?;
    }
    Ok(())
}

impl AuthEngine {
    /// Revoga todas as sessões do sujeito e avança a época de credencial.
    ///
    /// Use após troca/reset de senha, remoção/rotação de fator ou recuperação; qualquer
    /// sessão antiga deixa de ser ativa, inclusive em outros dispositivos.
    ///
    /// # Errors
    ///
    /// Propaga erro redigido da porta de sessão.
    pub async fn revoke_subject(&self, subject: &SubjectId) -> Result<CredentialEpoch, AuthError> {
        self.store().invalidate_subject(subject).await
    }
}

/// Resultado observável da recuperação manual confiada.
#[derive(Clone, PartialEq, Eq)]
pub struct ManualRecoveryOutcome {
    target: SubjectId,
    administrator: AdministratorId,
    authorization_ref: EvidenceRef,
    epoch: CredentialEpoch,
    completed_at: Timestamp,
}

impl ManualRecoveryOutcome {
    /// Sujeito resetado.
    #[must_use]
    pub const fn target(&self) -> &SubjectId {
        &self.target
    }

    /// Administrador que autorizou.
    #[must_use]
    pub const fn administrator(&self) -> &AdministratorId {
        &self.administrator
    }

    /// Referência de auditoria.
    #[must_use]
    pub const fn authorization_ref(&self) -> &EvidenceRef {
        &self.authorization_ref
    }

    /// Nova época de credencial após a invalidação.
    #[must_use]
    pub const fn epoch(&self) -> CredentialEpoch {
        self.epoch
    }

    /// Instante de conclusão.
    #[must_use]
    pub const fn completed_at(&self) -> Timestamp {
        self.completed_at
    }
}

impl fmt::Debug for ManualRecoveryOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManualRecoveryOutcome")
            .field("target", &"<redacted>")
            .field("administrator", &self.administrator)
            .field("authorization_ref", &self.authorization_ref)
            .field("epoch", &self.epoch)
            .field("completed_at", &self.completed_at)
            .finish()
    }
}

/// Executa o reset total de credenciais somente com verificação manual confiada válida.
#[derive(Clone)]
pub struct ManualRecoveryEngine {
    sessions: Arc<dyn SessionStore>,
    credentials: Arc<dyn CredentialReset>,
}

impl ManualRecoveryEngine {
    /// Compõe o engine com sessões e portas de reset de credenciais.
    #[must_use]
    pub fn new(sessions: Arc<dyn SessionStore>, credentials: Arc<dyn CredentialReset>) -> Self {
        Self {
            sessions,
            credentials,
        }
    }

    /// Valida a autorização, invalida sessões do alvo e remove suas credenciais.
    ///
    /// A invalidação de sessões ocorre antes do reset das credenciais: se uma porta falhar
    /// no meio, o alvo continua sem sessões ativas e o administrador deve repetir o reset.
    ///
    /// # Errors
    ///
    /// Devolve erro redigido para autorização expirada, sessão administrativa inválida ou
    /// falha das portas de sessão/reset.
    pub async fn execute(
        &self,
        verification: ManualTrustedVerification,
        now: Timestamp,
    ) -> Result<ManualRecoveryOutcome, AuthError> {
        if now < verification.issued_at() || now >= verification.expires_at() {
            return Err(AuthError::new(
                "auth.manual_verification_expired",
                "autorização de recuperação fora da validade",
                "cargo test -p auth-auy --test lifecycle",
            ));
        }
        let administrator = verification.administrator();
        if administrator.subject() == verification.target() {
            return Err(AuthError::new(
                "auth.manual_verification_self",
                "administrador não pode resetar a própria conta",
                "cargo test -p auth-auy --test lifecycle",
            ));
        }
        let admin_session = self
            .sessions
            .load(administrator.session())
            .await?
            .ok_or_else(invalid_admin)?;
        if !admin_session.session().is_active_at(now)
            || admin_session.session().subject() != administrator.subject()
        {
            return Err(invalid_admin());
        }
        let epoch = self
            .sessions
            .invalidate_subject(verification.target())
            .await?;
        self.credentials
            .reset_credentials(verification.target())
            .await?;
        Ok(ManualRecoveryOutcome {
            target: verification.target().clone(),
            administrator: administrator.id().clone(),
            authorization_ref: verification.authorization_ref().clone(),
            epoch,
            completed_at: now,
        })
    }
}

impl fmt::Debug for ManualRecoveryEngine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManualRecoveryEngine")
            .finish_non_exhaustive()
    }
}

fn invalid_admin() -> AuthError {
    AuthError::new(
        "auth.manual_verification_admin_invalid",
        "sessão administrativa inválida no momento da execução",
        "cargo test -p auth-auy --test lifecycle",
    )
}
