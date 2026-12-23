//! RBAC explícito para `auth-auy`: permissões validadas, papéis, grants por escopo e política.
//!
//! O crate é `no_std + alloc` por padrão. `Permission` exige exatamente
//! `{module}.{action}` em ASCII seguro; `Grants` separa permissões globais das permissões de
//! cada tenant, sem fallback, wildcard ou inferência de escopo. `RbacPolicy` usa o `ActionId`
//! da requisição como token de permissão e nega fechado qualquer ação fora do formato.
//!
//! A construção de estado (`GrantsBuilder`, `RoleId`, `Role`) é explícita; não existe
//! `Default` para grants, política ou builder. `MemoryGrantStore` é opcional sob feature
//! `std` e serve testes, protótipos e processos únicos. A feature `telemetry` liga a
//! instrumentação opt-in via `commons-auy`, sem instalar subscriber global.
//!
//! ```
//! use auth_auy::TenantScope;
//! use auth_auy_rbac::{Grants, Permission, Role, RoleId};
//!
//! let read = Permission::try_new("billing.read").expect("permissao valida");
//! let role = Role::try_new(
//!     RoleId::try_new("viewer").expect("papel valido"),
//!     [read.clone()],
//! )
//! .expect("papel com permissao");
//! let grants = Grants::builder().grant_role_global(&role).build();
//! assert!(grants.allows(&TenantScope::Global, &read));
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![allow(
    clippy::missing_const_for_fn,
    clippy::must_use_candidate,
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::excessive_nesting,
    reason = "crate de politica RBAC deterministico com validacao declarada em rustdoc"
)]

extern crate alloc;

#[cfg(any(test, feature = "std"))]
extern crate std;

mod grants;
mod permission;
mod policy;
mod role;

#[cfg(feature = "std")]
mod store;

pub use grants::{Grants, GrantsBuilder};
pub use permission::Permission;
pub use policy::{GrantSource, RbacPolicy};
pub use role::{Role, RoleId};

#[cfg(feature = "std")]
pub use store::MemoryGrantStore;
