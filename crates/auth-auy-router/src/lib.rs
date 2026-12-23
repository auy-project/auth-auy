//! Adaptador publicado entre `auth-auy` e `router-auy`.
//!
//! O crate entrega a cola HTTP de autorização e sessão para o `router-auy 0.5.0`:
//! `HttpAuthorizer` implementa `Authorizer::decide`, resolve sessão por cookie opaco,
//! monta `AccessContext`/`AccessRequest` e traduz `Decision` para `RouteError`; um
//! `AccessTable` explícito liga cada `RouteSpec` a ação, recurso, escopo, audiência,
//! finalidade e assurance mínima.
//!
//! O critério de segurança é declarativo: tabela ausente, operação sem regra, cookie
//! inválido, tenant sem resolução, assurance insuficiente ou erro de store falham fechado.
//! Nenhum handler recebe cookie, token ou segredo; o contexto anexado ao `Grant` contém só
//! sujeito pseudônimo e assurance.
//!
//! ```
//! use auth_auy::{AuthEngine, DenyAllPolicy, MemorySessionStore};
//! use auth_auy_router::{AccessTable, ConfirmationMode, SessionCookieName, SessionRuntime};
//! use auth_auy_router::{HttpAuthorizer, StaticPolicyLoader, SystemClock};
//! use std::sync::Arc;
//!
//! # fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! let engine = AuthEngine::builder(Arc::new(MemorySessionStore::new()))
//!     .policy(Arc::new(DenyAllPolicy::new()))
//!     .build();
//! let cookie = SessionCookieName::try_new("__Host-session")?;
//! let sessions = SessionRuntime::new(Arc::new(engine), cookie, Arc::new(SystemClock));
//! let access = AccessTable::builder();
//! let authorizer = HttpAuthorizer::builder(
//!     sessions,
//!     Arc::new(StaticPolicyLoader::new(Arc::new(DenyAllPolicy::new()))),
//! )
//! .access(access.build())
//! .confirmation(ConfirmationMode::Absent)
//! .build()?;
//! # let _ = authorizer;
//! # Ok(())
//! # }
//! ```
//!
//! **Campo de aplicação neste lote:** sessão por cookie, autorização por operação e
//! RBAC explícito. Login/logout completos, API bearer, OIDC e stores persistentes
//! pertencem às fases seguintes (ver `ADR-auth-028`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "erros são documentados nos tipos públicos; o crate não usa panic"
)]

mod access;
mod authorizer;
mod cookie;

pub use access::{
    AccessTable, AccessTableBuilder, ManifestError, RouteAccess, RouteAccessParts, ScopeRule,
};
pub use authorizer::{
    AccessConfigured, Clock, ConfigError, ConfirmationConfigured, ConfirmationMode, HttpAuthorizer,
    HttpAuthorizerBuilder, HttpPrincipal, PolicyFuture, PolicyLoader, RbacPolicyLoader,
    SessionRuntime, StaticPolicyLoader, SystemClock, TenantResolver,
};
pub use cookie::SessionCookieName;
