#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    reason = "testes deterministicos de configuracao"
)]

use super::*;
use crate::{LocalhostPolicy, WebauthnClock, WebauthnConfig, WebauthnFactor, WebauthnStore};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use auth_auy::{
    AssuranceLevel, AuthenticationMethod, BoxFuture, ChallengeHandle, ChallengePresentation,
    FactorError, HardeningGate, HardeningPermit, ProofPurpose, SecondFactor, SubjectId, Timestamp,
    VerifiedIdentity,
};
use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use webauthn_rs::prelude::Passkey;

struct AllowAllGate;
struct AllowAllPermit;
impl HardeningPermit for AllowAllPermit {}
impl HardeningGate for AllowAllGate {
    fn admit(&self) -> Result<Box<dyn HardeningPermit + '_>, FactorError> {
        Ok(Box::new(AllowAllPermit))
    }
}

fn allow_all() -> Arc<dyn HardeningGate> {
    Arc::new(AllowAllGate)
}

struct EmptyStore;
impl WebauthnStore for EmptyStore {
    fn load_passkeys<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Vec<Passkey>, FactorError>> {
        Box::pin(async move { Ok(Vec::new()) })
    }
    fn save_passkey<'a>(
        &'a self,
        _subject: &'a SubjectId,
        _passkey: Passkey,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move { Ok(()) })
    }
    fn remove_passkey<'a>(
        &'a self,
        _subject: &'a SubjectId,
        _passkey: &'a Passkey,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        Box::pin(async move { Ok(false) })
    }
    fn delete_passkeys<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move { Ok(()) })
    }
    fn store_ceremony<'a>(
        &'a self,
        _handle: &'a ChallengeHandle,
        _ceremony: WebauthnCeremony,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move { Ok(()) })
    }
    fn consume_ceremony<'a>(
        &'a self,
        _handle: &'a ChallengeHandle,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<WebauthnCeremony>, FactorError>> {
        Box::pin(async move { Ok(None) })
    }
}

struct FixedClock;
impl WebauthnClock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_seconds(1_000)
    }
}

struct RecordingDeleteStore {
    deletes: Arc<AtomicUsize>,
}

impl WebauthnStore for RecordingDeleteStore {
    fn load_passkeys<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Vec<Passkey>, FactorError>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn save_passkey<'a>(
        &'a self,
        _subject: &'a SubjectId,
        _passkey: Passkey,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move { Ok(()) })
    }

    fn remove_passkey<'a>(
        &'a self,
        _subject: &'a SubjectId,
        _passkey: &'a Passkey,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        Box::pin(async move { Ok(false) })
    }

    fn delete_passkeys<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        self.deletes.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(()) })
    }

    fn store_ceremony<'a>(
        &'a self,
        _handle: &'a ChallengeHandle,
        _ceremony: WebauthnCeremony,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move { Ok(()) })
    }

    fn consume_ceremony<'a>(
        &'a self,
        _handle: &'a ChallengeHandle,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<WebauthnCeremony>, FactorError>> {
        Box::pin(async move { Ok(None) })
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let mut pinned = Box::pin(future);
    loop {
        match pinned.as_mut().poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => core::hint::spin_loop(),
        }
    }
}

fn identity(subject: &SubjectId) -> VerifiedIdentity {
    VerifiedIdentity::from_provider_evidence(
        auth_auy::ProviderKind::Google,
        subject.clone(),
        AssuranceLevel::Aal1,
        AuthenticationMethod::Federated,
        None,
    )
    .unwrap()
}

#[test]
fn webauthn_rp_id_server_fixed() {
    let config = WebauthnConfig::new(
        "login.example.com",
        "Example",
        "https://login.example.com",
        LocalhostPolicy::Forbid,
    )
    .unwrap();
    assert_eq!(config.rp_id(), "login.example.com");
    assert!(
        WebauthnConfig::new(
            "example.com",
            "Example",
            "http://login.example.com",
            LocalhostPolicy::Forbid
        )
        .is_err()
    );
    assert!(
        WebauthnConfig::new(
            "other.example.com",
            "Example",
            "https://login.example.com",
            LocalhostPolicy::Forbid
        )
        .is_err()
    );
    assert!(
        WebauthnConfig::new(
            "localhost",
            "Dev",
            "http://localhost:8080",
            LocalhostPolicy::Allow
        )
        .is_ok()
    );
    let factor = WebauthnFactor::new(
        config,
        Arc::new(EmptyStore),
        allow_all(),
        Arc::new(FixedClock),
        120,
    )
    .unwrap();
    assert_eq!(factor.profile().method(), AuthenticationMethod::WebAuthn);
    assert!(factor.profile().phishing_resistant());
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let identity = identity(&subject);
    assert!(!block_on(factor.has_enrolled(&identity)).unwrap());
    assert_eq!(
        block_on(factor.begin_authentication(&identity, ProofPurpose::Login)),
        Err(FactorError::NotEnrolled)
    );
}

#[test]
fn webauthn_offer_carries_options_json_presentation() {
    let config = WebauthnConfig::new(
        "login.example.com",
        "Example",
        "https://login.example.com",
        LocalhostPolicy::Forbid,
    )
    .unwrap();
    let factor = WebauthnFactor::new(
        config,
        Arc::new(EmptyStore),
        allow_all(),
        Arc::new(FixedClock),
        120,
    )
    .unwrap();
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let identity = identity(&subject);
    let challenge = block_on(factor.begin_registration(&identity, ProofPurpose::Enrollment))
        .expect("registration challenge");
    assert!(!challenge.options_json().is_empty());
    assert_eq!(
        challenge
            .offer()
            .presentation()
            .map(ChallengePresentation::as_str),
        Some(challenge.options_json())
    );
}

#[test]
fn webauthn_origin_allowlist_rejects_userinfo_and_wildcards() {
    assert!(
        WebauthnConfig::new(
            "example.com",
            "Example",
            "https://user:pass@example.com",
            LocalhostPolicy::Forbid
        )
        .is_err()
    );
    assert!(
        WebauthnConfig::new(
            "example.com",
            "Example",
            "https://example.com/path",
            LocalhostPolicy::Forbid
        )
        .is_err()
    );
    assert!(
        WebauthnConfig::new(
            "example.com",
            "Example",
            "https://*.example.com",
            LocalhostPolicy::Forbid
        )
        .is_err()
    );
    let config = WebauthnConfig::new(
        "example.com",
        "Example",
        "https://example.com",
        LocalhostPolicy::Forbid,
    )
    .unwrap();
    assert_eq!(
        config
            .with_origin("https://app.example.com")
            .unwrap()
            .origins()
            .len(),
        2
    );
}

#[test]
fn webauthn_delete_and_reset_remove_passkeys() {
    let config = WebauthnConfig::new(
        "login.example.com",
        "Example",
        "https://login.example.com",
        LocalhostPolicy::Forbid,
    )
    .unwrap();
    let deletes = Arc::new(AtomicUsize::new(0));
    let store: Arc<dyn WebauthnStore> = Arc::new(RecordingDeleteStore {
        deletes: Arc::clone(&deletes),
    });
    let factor =
        WebauthnFactor::new(config, store, allow_all(), Arc::new(FixedClock), 120).unwrap();
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let identity = identity(&subject);
    block_on(factor.delete_passkeys(&identity)).unwrap();
    block_on(auth_auy::CredentialReset::reset_credentials(
        &factor, &subject,
    ))
    .unwrap();
    assert_eq!(deletes.load(Ordering::SeqCst), 2);
}
