#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::missing_panics_doc,
    reason = "testes colocalizados usam asserts e fixtures deterministicas"
)]

use super::*;
use crate::assurance::{Assurance, AssuranceLevel, AssuranceSource, AuthenticationMethod};
use crate::contract::{SubjectId, Timestamp};
use alloc::format;

fn state() -> AuthState {
    AuthState::try_new("state-0123456789abcdef").unwrap()
}

fn nonce() -> AuthNonce {
    AuthNonce::try_new("nonce-0123456789abcdef").unwrap()
}

fn pkce() -> PkceVerifier {
    PkceVerifier::try_new(
        "pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    )
    .unwrap()
}

fn identity(provider: ProviderKind) -> VerifiedIdentity {
    VerifiedIdentity::from_verified_flow(
        provider,
        SubjectId::try_new("subject-7f3a9c2d4e").unwrap(),
        Assurance::new(AssuranceLevel::Aal1, AssuranceSource::Provider),
        AuthenticationMethod::Federated,
        None,
    )
    .unwrap()
}

#[test]
fn login_handles_expose_raw_for_redirect_and_keep_debug_redacted() {
    let state = AuthState::try_new("state-0123456789abcdef").unwrap();
    let nonce = AuthNonce::try_new("nonce-0123456789abcdef").unwrap();
    let pkce = PkceVerifier::try_new(
        "pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    )
    .unwrap();
    assert_eq!(state.as_str(), "state-0123456789abcdef");
    assert_eq!(nonce.as_str(), "nonce-0123456789abcdef");
    assert_eq!(
        pkce.as_str(),
        "pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    );
    assert_eq!(format!("{state:?}"), "AuthState(<redacted>)");
    assert_eq!(format!("{nonce:?}"), "AuthNonce(<redacted>)");
    assert_eq!(format!("{pkce:?}"), "PkceVerifier(<redacted>)");
}

#[test]
fn login_replay_is_rejected() {
    let expiry = Timestamp::from_unix_seconds(1_000);
    let mut flow = AuthFlow::start(ProviderKind::Google, state(), nonce(), pkce(), expiry).unwrap();
    flow.callback(&state(), Timestamp::from_unix_seconds(100))
        .unwrap();
    assert!(
        flow.callback(&state(), Timestamp::from_unix_seconds(101))
            .is_err()
    );
}

#[test]
fn login_flow_consumes_nonce_and_pkce_once() {
    let expiry = Timestamp::from_unix_seconds(1_000);
    let mut flow =
        AuthFlow::start_oauth_only(ProviderKind::GitHub, state(), pkce(), expiry).unwrap();
    assert!(
        flow.verify_pkce(&pkce(), Timestamp::from_unix_seconds(100))
            .is_err()
    );
    flow.callback(&state(), Timestamp::from_unix_seconds(100))
        .unwrap();
    flow.verify_pkce(&pkce(), Timestamp::from_unix_seconds(101))
        .unwrap();
    assert!(
        flow.verify_pkce(&pkce(), Timestamp::from_unix_seconds(102))
            .is_err()
    );
    let verified = flow.complete(
        identity(ProviderKind::GitHub),
        Timestamp::from_unix_seconds(103),
    );
    assert!(verified.is_ok());
}

#[test]
fn login_flow_capability_must_match_provider_and_nonce() {
    let expiry = Timestamp::from_unix_seconds(1_000);
    assert!(AuthFlow::start(ProviderKind::GitHub, state(), nonce(), pkce(), expiry).is_err());
    assert!(AuthFlow::start_oauth_only(ProviderKind::Google, state(), pkce(), expiry).is_err());
    assert!(AuthFlow::start(ProviderKind::Unknown, state(), nonce(), pkce(), expiry).is_err());
    assert!(AuthFlow::start_oauth_only(ProviderKind::Unknown, state(), pkce(), expiry).is_err());

    let mut oauth_only =
        AuthFlow::start_oauth_only(ProviderKind::GitHub, state(), pkce(), expiry).unwrap();
    oauth_only
        .callback(&state(), Timestamp::from_unix_seconds(100))
        .unwrap();
    assert!(
        oauth_only
            .verify_nonce_and_pkce(&nonce(), &pkce(), Timestamp::from_unix_seconds(101))
            .is_err()
    );
    assert_eq!(oauth_only.stage(), AuthFlowStage::Failed);

    let mut oidc = AuthFlow::start(ProviderKind::Google, state(), nonce(), pkce(), expiry).unwrap();
    oidc.callback(&state(), Timestamp::from_unix_seconds(100))
        .unwrap();
    assert!(
        oidc.verify_pkce(&pkce(), Timestamp::from_unix_seconds(101))
            .is_err()
    );
    assert_eq!(oidc.stage(), AuthFlowStage::Failed);
}

#[test]
fn login_expired_provider_mismatch_and_cancel_fail_closed() {
    let expiry = Timestamp::from_unix_seconds(100);
    let mut flow = AuthFlow::start(ProviderKind::Google, state(), nonce(), pkce(), expiry).unwrap();
    assert!(flow.callback(&state(), expiry).is_err());

    let expiry = Timestamp::from_unix_seconds(1_000);
    let mut flow = AuthFlow::start(ProviderKind::Google, state(), nonce(), pkce(), expiry).unwrap();
    flow.callback(&state(), Timestamp::from_unix_seconds(10))
        .unwrap();
    flow.verify_nonce_and_pkce(&nonce(), &pkce(), Timestamp::from_unix_seconds(11))
        .unwrap();
    assert!(
        flow.complete(
            identity(ProviderKind::GitHub),
            Timestamp::from_unix_seconds(12)
        )
        .is_err()
    );

    let mut flow = AuthFlow::start(ProviderKind::Google, state(), nonce(), pkce(), expiry).unwrap();
    flow.cancel().unwrap();
    assert!(
        flow.callback(&state(), Timestamp::from_unix_seconds(10))
            .is_err()
    );
}

#[test]
fn golden_no_raw_subject() {
    let sentinel = "sentinel.person@example.invalid";
    let email = VerifiedEmail::try_new_verified(sentinel).unwrap();
    let identity = VerifiedIdentity::from_provider_evidence(
        ProviderKind::Google,
        SubjectId::try_new("pseudo-6e9bd1c7").unwrap(),
        AssuranceLevel::Aal1,
        AuthenticationMethod::Federated,
        Some(email),
    )
    .unwrap();
    let debug = format!("{identity:?}");
    assert!(!debug.contains(sentinel));
    assert!(!debug.contains("pseudo-6e9bd1c7"));
    assert!(!format!("{identity}").contains(sentinel));
}

#[test]
fn identity_email_requires_verified_claim() {
    assert!(VerifiedEmail::try_new_verified("not-an-email").is_err());
    let email = VerifiedEmail::try_new_verified("ok@example.invalid").unwrap();
    let result = VerifiedIdentity::from_provider_evidence(
        ProviderKind::GovBr,
        SubjectId::try_new("pseudo-6e9bd1c7").unwrap(),
        AssuranceLevel::Aal1,
        AuthenticationMethod::Federated,
        Some(email),
    );
    assert!(result.is_err());
}

#[test]
fn assurance_explicit_per_provider() {
    let assurance = Assurance::new(AssuranceLevel::Aal2, AssuranceSource::Policy);
    assert_eq!(assurance.source(), &AssuranceSource::Policy);
    let subject = SubjectId::try_new("pseudo-6e9bd1c7").unwrap();
    assert!(
        VerifiedIdentity::from_provider_evidence(
            ProviderKind::GitHub,
            subject,
            AssuranceLevel::Aal2,
            AuthenticationMethod::Federated,
            None,
        )
        .is_err()
    );
}

#[test]
fn provider_policy_matrix_is_closed_and_no_gmail() {
    assert!(
        ProviderKind::ALL
            .iter()
            .all(|kind| kind.as_str() != "gmail")
    );
    assert_eq!(
        ProviderKind::Google.policy().capability(),
        FlowCapability::Oidc
    );
    assert_eq!(
        ProviderKind::GitHub.policy().capability(),
        FlowCapability::OAuthOnly
    );
    assert!(ProviderKind::Apple.policy().emits_id_token());
    assert!(!ProviderKind::Apple.policy().amr_supported());
    assert_eq!(
        ProviderKind::GovBr.policy().max_assurance(),
        AssuranceLevel::Aal3
    );
}
