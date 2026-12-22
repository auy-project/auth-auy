//! Adaptador de senha local para `auth-auy`: Argon2id, login e ciclo de vida.
//!
//! O crate não guarda plaintext, não impõe regras hostis de composição/rotação e não
//! escolhe política de sessão; o root injeta stores, pepper, relógio lógico e sessões.
//! `PasswordAuthenticator` autentica ou altera a credencial; `PasswordResetService`
//! implementa o fluxo de token de uso único com invalidação de sessões via época.

#![no_std]
#![forbid(unsafe_code)]
#![allow(
    clippy::missing_const_for_fn,
    clippy::must_use_candidate,
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::excessive_nesting,
    clippy::too_many_arguments,
    reason = "adaptador deterministico com portas injetadas e erros redigidos"
)]

extern crate alloc;

mod hashing;
mod manager;
mod reset;

pub use crate::hashing::{PasswordHasher, PasswordParams, PasswordVerifier};
pub use crate::manager::{PasswordAuthenticator, PasswordStore};
pub use crate::reset::{
    PasswordResetPolicy, PasswordResetRecord, PasswordResetService, PasswordResetStore,
    PasswordResetToken,
};

#[cfg(test)]
extern crate std;
