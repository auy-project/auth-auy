//! Provas de frescor mais recente do `AmrLedger` e mapeamento de `HardeningDecision`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::missing_panics_doc,
    reason = "testes de contrato usam asserts e dados deterministicos"
)]

use auth_auy::{
    AmrEntry, AmrLedger, AssuranceLevel, AuthenticationMethod, ChallengePresentation, Duration,
    FactorError, HardeningDecision, ProofPurpose, Timestamp,
};

#[test]
fn amr_freshness_for_returns_most_recent_proof_age() {
    let older = AmrEntry::new(
        AuthenticationMethod::Totp,
        AssuranceLevel::Aal2,
        Timestamp::from_unix_seconds(100),
        ProofPurpose::Login,
    )
    .unwrap();
    let newer = AmrEntry::new(
        AuthenticationMethod::Totp,
        AssuranceLevel::Aal2,
        Timestamp::from_unix_seconds(150),
        ProofPurpose::StepUp,
    )
    .unwrap();
    let ledger = AmrLedger::new(Some(Timestamp::from_unix_seconds(100)), vec![older, newer]);
    let age = ledger
        .freshness_for(
            AuthenticationMethod::Totp,
            Timestamp::from_unix_seconds(200),
        )
        .unwrap();
    assert_eq!(age, Duration::from_secs(50));
}

#[test]
fn hardening_decision_check_maps_denials() {
    assert_eq!(HardeningDecision::Allowed.check(), Ok(()));
    assert_eq!(HardeningDecision::Locked.check(), Err(FactorError::Locked));
    assert_eq!(
        HardeningDecision::LimitExceeded.check(),
        Err(FactorError::LimitExceeded)
    );
    assert_eq!(HardeningDecision::Busy.check(), Err(FactorError::Throttled));
    assert_eq!(
        HardeningDecision::Throttled.check(),
        Err(FactorError::Throttled)
    );
}

#[test]
fn factor_error_codes_retryability_and_presentation_limits() {
    assert_eq!(FactorError::InvalidProof.code(), "factor.invalid_proof");
    assert_eq!(FactorError::Throttled.code(), "factor.throttled");
    assert!(FactorError::Throttled.is_retryable());
    assert!(FactorError::Unavailable.is_retryable());
    assert!(FactorError::LimitExceeded.is_retryable());
    assert!(!FactorError::Locked.is_retryable());
    assert!(!FactorError::InvalidProof.is_retryable());
    assert!(ChallengePresentation::try_new("{}").is_ok());
    assert!(ChallengePresentation::try_new("").is_err());
    assert!(ChallengePresentation::try_new(&"x".repeat(65_537)).is_err());
}
