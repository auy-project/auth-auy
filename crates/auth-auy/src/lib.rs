//! Contrato puro de autenticação, identidade verificada, autorização e recibos de ação.
//!
//! O crate não implementa protocolo OAuth/OIDC, JWT/JWKS, HTTP, cookies, hash, KDF, crypto,
//! TOTP, WebAuthn ou framework. Portas assíncronas usam futuros boxed (`Send`) e adaptadores
//! opcionais ficam em crates separados.
//!
//! ```
//! use auth_auy::{Assurance, AssuranceLevel, AssuranceSource, VerifiedEmail};
//!
//! let assurance = Assurance::new(AssuranceLevel::Aal2, AssuranceSource::Policy);
//! assert_eq!(assurance.level(), AssuranceLevel::Aal2);
//! assert!(VerifiedEmail::try_new_verified("user@example.invalid").is_ok());
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![allow(
    clippy::missing_const_for_fn,
    clippy::must_use_candidate,
    clippy::return_self_not_must_use,
    clippy::needless_pass_by_value,
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    reason = "contrato puro com construtores explicitos e documentacao de cabecalho"
)]

extern crate alloc;

#[cfg(any(test, feature = "std"))]
extern crate std;

mod amr;
mod assurance;
mod authz;
mod contract;
mod delegation;
mod engine;
mod error;
pub mod factor;
mod hardening;
mod lifecycle;
mod login;
mod mandate;
mod provider;
mod receipt;
mod receipt_body;
mod risk;
mod session;
#[cfg(feature = "std")]
pub mod std_support;
mod vault;

pub use amr::{
    AmrEntry, AmrLedger, DenyReason, FactorSet, MethodSet, ProofPurpose, StepUpOutcome,
    StepUpPolicy,
};
pub use assurance::{
    Assurance, AssuranceLevel, AssuranceSource, AuthenticationMethod, FactorProfile, OtpChannel,
    PhishingResistance, StepUpEligibility,
};
pub use authz::{
    AccessContext, AccessRequest, Authority, AuthzPolicy, ConsistencyChecker, Decision,
    DenyAllPolicy, EffectClass, IdentityEvidence, IdentityResolution, Inconsistency,
    InconsistencyKind, PolicyFn, RequestTarget, ReviewReason, RiskAction, RiskAssessment,
    RiskPolicy, RiskSignal, RiskSignalKind, RiskThresholds, Severity, TenantScope, subject_of,
};
pub use contract::{
    ActionId, AdministratorId, AgentId, BoxFuture, ChallengeHandle, ConfirmationId,
    ConfirmationRef, CredentialEpoch, DelegationId, DestinationId, Duration, EvidenceRef,
    IdempotencyKey, KeyId, MandateRef, OperationId, PurposeId, ResourceRef, ServiceId, SessionId,
    SubjectId, TenantId, Timestamp,
};
pub use delegation::{
    ConfirmationAcceptance, ConfirmationPolicy, ConfirmedEffect, CurrencyCode, DelegationGrant,
    DelegationParties, DelegationPolicy, GrantScope, MandatePolicy, MandateScope, MandateTerms,
    Money, RevocationRef, Scope, Scopes, VerifiedDelegation, VerifiedMandate,
};
pub use engine::{
    AuthEngine, AuthEngineBuilder, MissingPolicy, PolicyConfigured, SessionPolicy, StepUpAction,
    StepUpProof,
};
pub use error::{AuthError, ReceiptError};
pub use factor::{
    ChallengeOffer, ChallengePresentation, FactorError, FactorProof, FactorProofResult,
    SecondFactor,
};
pub use hardening::{
    HardeningDecision, HardeningGate, HardeningPermit, HardeningPolicy, HardeningState,
};
pub use lifecycle::{
    CredentialReset, CredentialResetRegistry, ManualRecoveryEngine, ManualRecoveryOutcome,
    ManualRecoveryPolicy, ManualTrustedVerification, TrustedAdministrator,
};
pub use login::{
    AuthFlow, AuthFlowStage, AuthNonce, AuthState, EmailDomainPolicy, FlowCapability, PkceVerifier,
    ProviderKind, ProviderPolicy, VerifiedEmail, VerifiedIdentity,
};
pub use receipt::{
    ActionClaim, ActorRefs, ActorSnapshot, DecisionSummary, Digest, HashAlgorithm, ReceiptBody,
    ReceiptBodyBuilder, ReceiptContext, ReceiptEvidence, ReceiptHeader, ReceiptId, ReceiptIssuer,
    ReceiptVerifier, SchemaVersion, SignatureBytes, SignatureSuiteId, SignedReceipt,
    VerifiedReceipt, operation_id,
};
pub use session::{
    HumanSession, Lang, SessionState, SessionStatus, SessionStore, SessionView, Validity,
};
#[cfg(feature = "std")]
pub use std_support::{MemorySessionStore, SystemClock};
pub use vault::{SecretBytes, TokenHandle, TokenKind, TokenVault};
