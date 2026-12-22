//! Adaptador WebAuthn/passkey para o contrato auth-auy.
//!
//! RP ID, nome e origens vêm da configuração fixa do servidor. A cerimônia e o estado
//! single-use vivem no store injetado; o navegador só recebe opções e devolve a cerimônia.

#![no_std]
#![forbid(unsafe_code)]
#![allow(
    clippy::missing_const_for_fn,
    clippy::must_use_candidate,
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::excessive_nesting,
    reason = "adaptador deterministico com validacao sequencial de fator e portas injetadas"
)]

extern crate alloc;

mod ceremony;
mod config;
mod factor;

pub use crate::ceremony::{
    WebauthnCeremony, WebauthnCeremonyState, WebauthnChallenge, WebauthnClock, WebauthnStore,
};
pub use crate::config::{LocalhostPolicy, WebauthnConfig};
pub use crate::factor::WebauthnFactor;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
