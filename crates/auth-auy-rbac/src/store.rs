//! Store em memória de grants por sujeito, disponível sob feature `std`.

use alloc::boxed::Box;
use core::fmt;
use std::collections::BTreeMap;
use std::sync::Mutex;

use auth_auy::{AuthError, BoxFuture, SubjectId};

use crate::grants::Grants;
use crate::policy::GrantSource;

/// Store em memória de grants por sujeito.
///
/// Destina-se a testes, protótipos e aplicações de processo único. Produção
/// multi-instância deve injetar um `GrantSource` durável. `Debug` expõe apenas a quantidade
/// de sujeitos, nunca sujeitos ou permissões; mutex envenenado vira
/// `AuthError::unavailable("rbac grant store")`.
pub struct MemoryGrantStore {
    grants: Mutex<BTreeMap<SubjectId, Grants>>,
}

impl MemoryGrantStore {
    /// Cria um store vazio.
    #[allow(
        clippy::new_without_default,
        reason = "store vazio exige construcao explicita na composicao"
    )]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            grants: Mutex::new(BTreeMap::new()),
        }
    }

    /// Substitui integralmente os grants do sujeito.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::unavailable`] com `rbac grant store` se o mutex estiver
    /// envenenado.
    pub fn replace(&self, subject: SubjectId, grants: Grants) -> Result<(), AuthError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.rbac.store.replace", {
                self.replace_inner(subject, grants)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.replace_inner(subject, grants)
        }
    }

    fn replace_inner(&self, subject: SubjectId, grants: Grants) -> Result<(), AuthError> {
        {
            let mut stored = self.grants.lock().map_err(|_| store_unavailable())?;
            stored.insert(subject, grants);
        }
        Ok(())
    }

    /// Remove os grants do sujeito; remover sujeito ausente é idempotente.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::unavailable`] com `rbac grant store` se o mutex estiver
    /// envenenado.
    pub fn remove(&self, subject: &SubjectId) -> Result<(), AuthError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.rbac.store.remove", {
                self.remove_inner(subject)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.remove_inner(subject)
        }
    }

    fn remove_inner(&self, subject: &SubjectId) -> Result<(), AuthError> {
        {
            let mut stored = self.grants.lock().map_err(|_| store_unavailable())?;
            let _removed = stored.remove(subject);
        }
        Ok(())
    }

    fn load_inner(&self, subject: &SubjectId) -> Result<Grants, AuthError> {
        let stored = self.grants.lock().map_err(|_| store_unavailable())?;
        Ok(stored.get(subject).cloned().unwrap_or_else(Grants::empty))
    }

    fn stored_len(&self) -> usize {
        self.grants.lock().map_or(0, |stored| stored.len())
    }
}

impl GrantSource for MemoryGrantStore {
    fn load<'a>(&'a self, subject: &'a SubjectId) -> BoxFuture<'a, Result<Grants, AuthError>> {
        Box::pin(async move {
            #[cfg(feature = "telemetry")]
            {
                commons_auy::auy_trace_result!(public, "auth", "auth.rbac.store.load", {
                    self.load_inner(subject)
                })
            }
            #[cfg(not(feature = "telemetry"))]
            {
                self.load_inner(subject)
            }
        })
    }
}

impl fmt::Debug for MemoryGrantStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryGrantStore")
            .field("len", &self.stored_len())
            .finish()
    }
}

fn store_unavailable() -> AuthError {
    AuthError::unavailable("rbac grant store")
}
