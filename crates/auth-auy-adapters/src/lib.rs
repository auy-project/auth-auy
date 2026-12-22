//! Fachada opcional que reexporta o núcleo e os adaptadores habilitados por feature.
//!
//! Nenhuma feature muda o default de segurança: apenas habilita/reexporta capacidad
//! explicitamente pedida pelo consumidor.

#![no_std]
#![forbid(unsafe_code)]

pub use auth_auy::*;

#[cfg(feature = "std")]
pub use auth_auy::std_support;

#[cfg(feature = "mfa-totp")]
/// Adaptador opcional `totp` reexportado pela feature correspondente.
pub mod totp {
    pub use auth_auy_totp::*;
}

#[cfg(feature = "mfa-webauthn")]
/// Adaptador opcional `webauthn` reexportado pela feature correspondente.
pub mod webauthn {
    pub use auth_auy_webauthn::*;
}

#[cfg(feature = "mfa-recovery-codes")]
/// Adaptador opcional `recovery` reexportado pela feature correspondente.
pub mod recovery {
    pub use auth_auy_recovery::*;
}

#[cfg(feature = "mfa-password")]
/// Adaptador opcional `password` reexportado pela feature correspondente.
pub mod password {
    pub use auth_auy_password::*;
}

#[cfg(feature = "action-receipts")]
/// Adaptador opcional `receipts` reexportado pela feature correspondente.
pub mod receipts {
    pub use auth_auy_receipts::*;
}
