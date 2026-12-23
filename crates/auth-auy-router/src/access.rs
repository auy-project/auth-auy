//! Tabela explícita de acesso por operação e validação contra o registry do router.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use auth_auy::{ActionId, AssuranceLevel, AuthError, DestinationId, PurposeId, ResourceRef};
use router_auy::adapter::App;
use router_auy::contract::{AuthRequirement, CookiePolicy, OperationId, RouteSpec};
use router_auy::registry::RouteEntry;

/// Fonte do escopo de tenant para uma operação.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeRule {
    /// Operação global; usa `TenantScope::Global` sem consultar resolver.
    Global,
    /// Operação de tenant; exige `TenantResolver` configurado e tenant ativo resolvido.
    Tenant,
}

/// Entrada textual validada de [`RouteAccess`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteAccessParts<'a> {
    /// Ação/permissão da requisição (por exemplo `vehicles.edit`).
    pub action: &'a str,
    /// Recurso lógico da operação (por exemplo `vehicles` ou `orders:42`).
    pub resource: &'a str,
    /// Escopo global ou de tenant.
    pub scope: ScopeRule,
    /// Audiência/destino autorizado.
    pub audience: &'a str,
    /// Finalidade declarada da operação.
    pub purpose: &'a str,
}

/// Regra de acesso de uma operação autenticada.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteAccess {
    pub(crate) action: ActionId,
    pub(crate) resource: ResourceRef,
    pub(crate) scope: ScopeRule,
    pub(crate) audience: DestinationId,
    pub(crate) purpose: PurposeId,
    pub(crate) min_assurance: AssuranceLevel,
}

impl RouteAccess {
    /// Valida as partes e exige assurance mínima explicitamente.
    ///
    /// Não há valores default para escopo, audiência, finalidade ou assurance.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] se algum identificador for inválido.
    pub fn try_new(
        parts: RouteAccessParts<'_>,
        min_assurance: AssuranceLevel,
    ) -> Result<Self, AuthError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.router.access.try_new", {
                Self::try_new_inner(parts, min_assurance)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            Self::try_new_inner(parts, min_assurance)
        }
    }

    fn try_new_inner(
        parts: RouteAccessParts<'_>,
        min_assurance: AssuranceLevel,
    ) -> Result<Self, AuthError> {
        Ok(Self {
            action: ActionId::try_new(parts.action)?,
            resource: ResourceRef::try_new(parts.resource)?,
            scope: parts.scope,
            audience: DestinationId::try_new(parts.audience)?,
            purpose: PurposeId::try_new(parts.purpose)?,
            min_assurance,
        })
    }

    /// Ação/permissão.
    #[must_use]
    pub const fn action(&self) -> &ActionId {
        &self.action
    }

    /// Recurso lógico.
    #[must_use]
    pub const fn resource(&self) -> &ResourceRef {
        &self.resource
    }

    /// Escopo exigido.
    #[must_use]
    pub const fn scope(&self) -> ScopeRule {
        self.scope
    }

    /// Audiência.
    #[must_use]
    pub const fn audience(&self) -> &DestinationId {
        &self.audience
    }

    /// Finalidade.
    #[must_use]
    pub const fn purpose(&self) -> &PurposeId {
        &self.purpose
    }

    /// Assurance mínima.
    #[must_use]
    pub const fn min_assurance(&self) -> AssuranceLevel {
        self.min_assurance
    }
}

/// Tabela fechada de regras de acesso por operação.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessTable {
    entries: BTreeMap<OperationId, RouteAccess>,
}

impl AccessTable {
    /// Inicia o builder explícito; não há `Default` nem regra implícita.
    #[must_use]
    pub const fn builder() -> AccessTableBuilder {
        AccessTableBuilder {
            entries: BTreeMap::new(),
        }
    }

    pub(crate) fn rule(&self, operation: OperationId) -> Option<&RouteAccess> {
        self.entries.get(&operation)
    }

    pub(crate) fn needs_tenant_resolver(&self) -> bool {
        self.entries
            .values()
            .any(|access| access.scope == ScopeRule::Tenant)
    }

    /// Recusa no boot operação autenticada sem regra e regra sem rota autenticada.
    ///
    /// A verificação percorre o registry fechado em ordem determinística; ausência ou
    /// sobra de regra vira erro estruturado, nunca `403` silencioso em runtime.
    ///
    /// # Errors
    ///
    /// Devolve [`ManifestError::UnmappedOperation`] ou [`ManifestError::UnexpectedRule`].
    pub fn bind_app(&self, app: &App) -> Result<(), ManifestError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.router.access.bind_app", {
                self.bind_app_inner(app)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.bind_app_inner(app)
        }
    }

    fn bind_app_inner(&self, app: &App) -> Result<(), ManifestError> {
        let authenticated: BTreeSet<OperationId> = app
            .registry()
            .entries()
            .iter()
            .filter(|entry| entry.auth() == AuthRequirement::Authenticated)
            .map(RouteEntry::op)
            .collect();
        if let Some(operation) = authenticated
            .iter()
            .find(|operation| !self.entries.contains_key(*operation))
        {
            return Err(ManifestError::UnmappedOperation(*operation));
        }
        if let Some(operation) = self
            .entries
            .keys()
            .find(|operation| !authenticated.contains(*operation))
        {
            return Err(ManifestError::UnexpectedRule(*operation));
        }
        Ok(())
    }

    pub(crate) fn bind_app_with_cookie(
        &self,
        app: &App,
        expected: CookiePolicy,
    ) -> Result<(), ManifestError> {
        self.bind_app(app)?;
        let mut declared = BTreeMap::new();
        for entry in app.registry().entries() {
            declared.insert(entry.op(), (entry.auth(), entry.policy().cookie()));
        }
        for (operation, (auth, cookie)) in declared {
            validate_cookie(operation, auth, cookie, expected)?;
        }
        Ok(())
    }
}

fn validate_cookie(
    operation: OperationId,
    auth: AuthRequirement,
    cookie: CookiePolicy,
    expected: CookiePolicy,
) -> Result<(), ManifestError> {
    if auth == AuthRequirement::Authenticated && cookie.is_none() {
        return Err(ManifestError::MissingSessionCookie(operation));
    }
    if !cookie.is_none() && cookie != expected {
        return Err(ManifestError::SessionCookieMismatch(operation));
    }
    Ok(())
}

/// Builder de [`AccessTable`]; uma operação só entra uma vez.
pub struct AccessTableBuilder {
    entries: BTreeMap<OperationId, RouteAccess>,
}

impl AccessTableBuilder {
    /// Registra a regra da operação `R`.
    ///
    /// # Errors
    ///
    /// Devolve [`ManifestError::DuplicateAccess`] se a operação já tiver regra.
    pub fn route<R: RouteSpec>(mut self, access: RouteAccess) -> Result<Self, ManifestError> {
        #[cfg(feature = "telemetry")]
        let inserted =
            commons_auy::auy_trace_result!(public, "auth", "auth.router.access.route", {
                self.insert_rule::<R>(access)
            });
        #[cfg(not(feature = "telemetry"))]
        let inserted = self.insert_rule::<R>(access);
        inserted?;
        Ok(self)
    }

    fn insert_rule<R: RouteSpec>(&mut self, access: RouteAccess) -> Result<(), ManifestError> {
        if self.entries.contains_key(&R::OP) {
            return Err(ManifestError::DuplicateAccess(R::OP));
        }
        self.entries.insert(R::OP, access);
        Ok(())
    }

    /// Fecha a tabela; a validação contra o registry ocorre em [`AccessTable::bind_app`].
    #[must_use]
    pub fn build(self) -> AccessTable {
        AccessTable {
            entries: self.entries,
        }
    }
}

/// Inconsistência entre a tabela de acesso e o registry do router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestError {
    /// A mesma operação recebeu mais de uma regra.
    DuplicateAccess(OperationId),
    /// Rota autenticada sem regra de acesso.
    UnmappedOperation(OperationId),
    /// Rota autenticada sem cookie de sessão declarado.
    MissingSessionCookie(OperationId),
    /// Cookie de sessão declarado difere do cookie do runtime.
    SessionCookieMismatch(OperationId),
    /// Regra para operação inexistente ou pública.
    UnexpectedRule(OperationId),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateAccess(operation) => {
                write!(
                    formatter,
                    "regra de acesso duplicada para {}",
                    operation.as_str()
                )
            }
            Self::UnmappedOperation(operation) => {
                write!(
                    formatter,
                    "rota autenticada sem regra: {}",
                    operation.as_str()
                )
            }
            Self::MissingSessionCookie(operation) => {
                write!(
                    formatter,
                    "rota autenticada sem cookie de sessão compatível: {}",
                    operation.as_str()
                )
            }
            Self::SessionCookieMismatch(operation) => {
                write!(
                    formatter,
                    "cookie de sessão divergente do runtime: {}",
                    operation.as_str()
                )
            }
            Self::UnexpectedRule(operation) => {
                write!(
                    formatter,
                    "regra para operação não autenticada: {}",
                    operation.as_str()
                )
            }
        }
    }
}

impl std::error::Error for ManifestError {}
