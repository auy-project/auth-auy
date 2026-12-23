//! Porta de carga de grants e política RBAC fechada.

use alloc::sync::Arc;

use auth_auy::{
    AccessContext, AccessRequest, AuthError, AuthzPolicy, BoxFuture, Decision, DenyReason,
    SubjectId,
};

use crate::grants::Grants;
use crate::permission::Permission;

/// Porta assíncrona que carrega o snapshot de grants de um sujeito.
///
/// O adaptador resolve o snapshot antes de construir/invocar a política; `RbacPolicy::decide`
/// permanece síncrono. Erros da porta devem fechar em negação no adaptador, nunca em `Permit`.
pub trait GrantSource: Send + Sync {
    /// Carrega os grants efetivos do sujeito.
    fn load<'a>(&'a self, subject: &'a SubjectId) -> BoxFuture<'a, Result<Grants, AuthError>>;
}

/// Política de autorização RBAC baseada em grants efetivos do sujeito.
///
/// A política interpreta o `ActionId` do alvo como token [`Permission`]. Ação fora do
/// formato `{module}.{action}` nega fechado com `DenyReason::PolicyDenied`. Em seguida
/// consulta os grants exatamente no escopo do alvo: `Global` só considera o conjunto global
/// e `Tenant(id)` só considera o conjunto daquele tenant. O contexto de autoridade é
/// ignorado aqui; assurance, step-up, inscrição de fator e confirmação pertencem ao
/// adaptador/produto, não a esta política.
#[derive(Clone, Debug)]
pub struct RbacPolicy {
    grants: Arc<Grants>,
}

impl RbacPolicy {
    /// Cria a política a partir de grants próprios.
    #[must_use]
    pub fn new(grants: Grants) -> Self {
        Self {
            grants: Arc::new(grants),
        }
    }

    /// Cria a política compartilhando grants já alocados.
    #[must_use]
    pub fn from_shared(grants: Arc<Grants>) -> Self {
        Self { grants }
    }

    fn decide_inner(&self, request: &AccessRequest) -> Decision {
        let Ok(permission) = Permission::try_new(request.target().action().as_str()) else {
            return Decision::Deny {
                reason: DenyReason::PolicyDenied,
            };
        };
        if self.grants.allows(&request.target().scope(), &permission) {
            Decision::Permit
        } else {
            Decision::Deny {
                reason: DenyReason::PolicyDenied,
            }
        }
    }
}

impl AuthzPolicy for RbacPolicy {
    fn decide(&self, _context: &AccessContext, request: &AccessRequest) -> Decision {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace!(public, "auth", "auth.rbac.decide", {
                self.decide_inner(request)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.decide_inner(request)
        }
    }
}
