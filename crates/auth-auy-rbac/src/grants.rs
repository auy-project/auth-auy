//! Concessões efetivas separadas por escopo global e por tenant.

use alloc::collections::{BTreeMap, BTreeSet};

use auth_auy::{TenantId, TenantScope};

use crate::permission::Permission;
use crate::role::Role;

/// Conjunto efetivo de permissões de um sujeito.
///
/// Permissões globais e por tenant vivem em conjuntos separados. Não há fallback entre
/// escopos: `TenantScope::Global` consulta apenas o conjunto global e
/// `TenantScope::Tenant(id)` consulta apenas o conjunto daquele tenant. Não existe wildcard
/// nem concessão global que valha automaticamente em tenants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grants {
    global: BTreeSet<Permission>,
    tenants: BTreeMap<TenantId, BTreeSet<Permission>>,
}

impl Grants {
    /// Conjunto vazio de permissões.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            global: BTreeSet::new(),
            tenants: BTreeMap::new(),
        }
    }

    /// Verifica se a permissão exata é concedida no escopo informado.
    ///
    /// Somente o conjunto do escopo é consultado; escopos distintos permanecem isolados.
    #[must_use]
    pub fn allows(&self, scope: &TenantScope, permission: &Permission) -> bool {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace!(public, "auth", "auth.rbac.grants.allows", {
                self.allows_inner(scope, permission)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.allows_inner(scope, permission)
        }
    }

    fn allows_inner(&self, scope: &TenantScope, permission: &Permission) -> bool {
        match scope {
            TenantScope::Global => self.global.contains(permission),
            TenantScope::Tenant(tenant) => self
                .tenants
                .get(tenant)
                .is_some_and(|permissions| permissions.contains(permission)),
        }
    }

    /// Inicia um construtor vazio.
    #[must_use]
    pub const fn builder() -> GrantsBuilder {
        GrantsBuilder::new()
    }

    /// Inicia um construtor encadeável a partir destes grants, consumindo-os.
    #[must_use]
    pub fn into_builder(self) -> GrantsBuilder {
        GrantsBuilder { grants: self }
    }
}

/// Construtor encadeável de [`Grants`] por valor.
///
/// Não implementa `Default`: um conjunto vazio só nasce por `Grants::empty()` ou
/// `GrantsBuilder::new()`.
#[derive(Clone, Debug)]
pub struct GrantsBuilder {
    grants: Grants,
}

impl GrantsBuilder {
    /// Construtor vazio.
    #[allow(
        clippy::new_without_default,
        reason = "GrantsBuilder sem Default por contrato; construcao explicita via new/empty"
    )]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            grants: Grants::empty(),
        }
    }

    /// Concede uma permissão no escopo global.
    #[must_use]
    pub fn grant_global(mut self, permission: Permission) -> Self {
        self.grants.global.insert(permission);
        self
    }

    /// Concede uma permissão no escopo do tenant informado.
    #[must_use]
    pub fn grant_tenant(mut self, tenant: TenantId, permission: Permission) -> Self {
        self.grants
            .tenants
            .entry(tenant)
            .or_default()
            .insert(permission);
        self
    }

    /// Concede todas as permissões do papel no escopo global.
    #[must_use]
    pub fn grant_role_global(mut self, role: &Role) -> Self {
        self.grants
            .global
            .extend(role.permissions().iter().cloned());
        self
    }

    /// Concede todas as permissões do papel no escopo do tenant informado.
    #[must_use]
    pub fn grant_role_tenant(mut self, tenant: TenantId, role: &Role) -> Self {
        self.grants
            .tenants
            .entry(tenant)
            .or_default()
            .extend(role.permissions().iter().cloned());
        self
    }

    /// Finaliza e devolve os grants.
    #[must_use]
    pub fn build(self) -> Grants {
        self.grants
    }
}
