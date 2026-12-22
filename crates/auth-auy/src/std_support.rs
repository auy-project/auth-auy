//! Adaptadores `std` opcionais: store em memória e relógio real para o composition root.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use alloc::boxed::Box;

use crate::contract::{BoxFuture, CredentialEpoch, SessionId, SubjectId, Timestamp};
use crate::error::AuthError;
use crate::session::{HumanSession, SessionStatus, SessionStore};

/// Store de sessões em memória para testes, protótipos e aplicações de processo único.
///
/// Produção multi-instância deve injetar um `SessionStore` durável (Redis/DB) no engine.
#[derive(Default)]
pub struct MemorySessionStore {
    sessions: Mutex<BTreeMap<SessionId, HumanSession>>,
    epochs: Mutex<BTreeMap<SubjectId, CredentialEpoch>>,
}

impl MemorySessionStore {
    /// Cria um store vazio.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sessions: Mutex::new(BTreeMap::new()),
            epochs: Mutex::new(BTreeMap::new()),
        }
    }

    /// Quantidade de sessões armazenadas; lock envenenado devolve `0`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.lock().map_or(0, |sessions| sessions.len())
    }

    /// Se não há sessões armazenadas; lock envenenado devolve `true`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl SessionStore for MemorySessionStore {
    fn save<'a>(&'a self, session: &'a HumanSession) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let mut sessions = self.sessions.lock().map_err(|_| store_unavailable())?;
            sessions.insert(session.session().session().clone(), session.clone());
            drop(sessions);
            Ok(())
        })
    }

    fn load<'a>(
        &'a self,
        id: &'a SessionId,
    ) -> BoxFuture<'a, Result<Option<HumanSession>, AuthError>> {
        Box::pin(async move {
            let sessions = self.sessions.lock().map_err(|_| store_unavailable())?;
            let session = sessions.get(id).cloned();
            drop(sessions);
            Ok(session)
        })
    }

    fn remove<'a>(&'a self, id: &'a SessionId) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let mut sessions = self.sessions.lock().map_err(|_| store_unavailable())?;
            sessions.remove(id);
            drop(sessions);
            Ok(())
        })
    }

    fn credential_epoch<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<CredentialEpoch, AuthError>> {
        Box::pin(async move {
            let epochs = self.epochs.lock().map_err(|_| store_unavailable())?;
            let epoch = epochs
                .get(subject)
                .copied()
                .unwrap_or(CredentialEpoch::INITIAL);
            drop(epochs);
            Ok(epoch)
        })
    }

    fn invalidate_subject<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<CredentialEpoch, AuthError>> {
        Box::pin(async move {
            let mut sessions = self.sessions.lock().map_err(|_| store_unavailable())?;
            revoke_subject_sessions(&mut sessions, subject)?;
            drop(sessions);
            let mut epochs = self.epochs.lock().map_err(|_| store_unavailable())?;
            let current = epochs
                .get(subject)
                .copied()
                .unwrap_or(CredentialEpoch::INITIAL);
            let next = current.checked_next().ok_or_else(store_unavailable)?;
            epochs.insert(subject.clone(), next);
            drop(epochs);
            Ok(next)
        })
    }
}

impl core::fmt::Debug for MemorySessionStore {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MemorySessionStore")
            .field("len", &self.len())
            .finish()
    }
}

/// Relógio real do adaptador `std`; o domínio puro continua recebendo `Timestamp` explícito.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl SystemClock {
    /// Instante atual em segundos Unix; relógio anterior à época satura em `ZERO`.
    #[must_use]
    #[allow(
        clippy::disallowed_methods,
        reason = "adaptador std fornece o relógio real ao root; o núcleo não lê tempo global"
    )]
    pub fn now() -> Timestamp {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(Timestamp::ZERO, |duration| {
                Timestamp::from_unix_seconds(duration.as_secs())
            })
    }
}

fn revoke_subject_sessions(
    sessions: &mut BTreeMap<SessionId, HumanSession>,
    subject: &SubjectId,
) -> Result<(), AuthError> {
    for session in sessions.values_mut() {
        if session.session().subject() != subject
            || session.session().status() == SessionStatus::Revoked
        {
            continue;
        }
        let view = session
            .session()
            .clone()
            .with_status(SessionStatus::Revoked);
        let revoked = HumanSession::try_new(session.identity().clone(), view)
            .map_err(|_| store_unavailable())?;
        *session = revoked;
    }
    Ok(())
}

const fn store_unavailable() -> AuthError {
    AuthError::new(
        "auth.session_store_unavailable",
        "store de sessão indisponível",
        "cargo test -p auth-auy --all-features",
    )
    .retryable()
}
