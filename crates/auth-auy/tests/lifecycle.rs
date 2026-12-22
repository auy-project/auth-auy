//! Prova o ciclo de vida: época de sessão, provedor local e recuperação manual confiada.

#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    reason = "testes deterministicos com fixtures validas e asserts"
)]

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use auth_auy::AuthenticationMethod;
use auth_auy::{
    AdministratorId, AssuranceLevel, AuthEngine, BoxFuture, CredentialReset,
    CredentialResetRegistry, DenyAllPolicy, Duration, EvidenceRef, ManualRecoveryEngine,
    ManualRecoveryPolicy, ManualTrustedVerification, MemorySessionStore, ProviderKind, SessionId,
    SessionPolicy, SessionStore, SubjectId, Timestamp, TrustedAdministrator, VerifiedIdentity,
};

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let mut pinned = Box::pin(future);
    loop {
        match pinned.as_mut().poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::hint::spin_loop(),
        }
    }
}

fn subject(value: &str) -> SubjectId {
    SubjectId::try_new(value).unwrap()
}

fn identity(subject: &SubjectId) -> VerifiedIdentity {
    VerifiedIdentity::from_provider_evidence(
        ProviderKind::Google,
        subject.clone(),
        AssuranceLevel::Aal1,
        AuthenticationMethod::Federated,
        None,
    )
    .unwrap()
}

fn engine(store: Arc<MemorySessionStore>) -> AuthEngine {
    AuthEngine::builder(store)
        .policy(Arc::new(DenyAllPolicy::new()))
        .build()
}

fn sign_in(
    engine: &AuthEngine,
    subject: &SubjectId,
    session: &str,
    now: Timestamp,
) -> auth_auy::HumanSession {
    block_on(engine.sign_in(
        identity(subject),
        SessionId::try_new(session).unwrap(),
        &SessionPolicy::new(Duration::from_secs(600)),
        now,
    ))
    .unwrap()
}

fn assert_active(engine: &AuthEngine, session: &SessionId, now: Timestamp) {
    assert!(
        block_on(engine.active_session(session, now))
            .unwrap()
            .is_some()
    );
}

fn assert_inactive(engine: &AuthEngine, session: &SessionId, now: Timestamp) {
    assert!(
        block_on(engine.active_session(session, now))
            .unwrap()
            .is_none()
    );
}

fn revoke_subject_advances_epoch(engine: &AuthEngine, target: &SubjectId) {
    let fresh = sign_in(
        engine,
        target,
        "session-target-0002",
        Timestamp::from_unix_seconds(1_012),
    );
    assert_eq!(fresh.session().credential_epoch().as_u64(), 1);
    let epoch = block_on(engine.revoke_subject(target)).unwrap();
    assert_eq!(epoch.as_u64(), 2);
    assert_inactive(
        engine,
        fresh.session().session(),
        Timestamp::from_unix_seconds(1_013),
    );
}

struct RecordingReset {
    subjects: Arc<Mutex<Vec<String>>>,
}

impl CredentialReset for RecordingReset {
    fn reset_credentials<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), auth_auy::AuthError>> {
        self.subjects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(String::from(subject.as_str()));
        Box::pin(async move { Ok(()) })
    }
}

fn registry(subjects: Arc<Mutex<Vec<String>>>) -> Arc<dyn CredentialReset> {
    let reset: Arc<dyn CredentialReset> = Arc::new(RecordingReset { subjects });
    Arc::new(CredentialResetRegistry::try_new(vec![reset]).unwrap())
}

#[test]
fn local_provider_is_explicit_and_restricted_to_local_methods() {
    let subject = subject("subject-9a1f3c");
    let local_password = VerifiedIdentity::from_provider_evidence(
        ProviderKind::Local,
        subject.clone(),
        AssuranceLevel::Aal1,
        AuthenticationMethod::Password,
        None,
    );
    assert!(local_password.is_ok());
    assert!(
        VerifiedIdentity::from_provider_evidence(
            ProviderKind::Local,
            subject.clone(),
            AssuranceLevel::Aal2,
            AuthenticationMethod::Password,
            None,
        )
        .is_err()
    );
    assert!(
        VerifiedIdentity::from_provider_evidence(
            ProviderKind::Local,
            subject.clone(),
            AssuranceLevel::Aal2,
            AuthenticationMethod::WebAuthn,
            None,
        )
        .is_ok()
    );
    assert!(
        VerifiedIdentity::from_provider_evidence(
            ProviderKind::Google,
            subject,
            AssuranceLevel::Aal1,
            AuthenticationMethod::Password,
            None,
        )
        .is_err()
    );
}

#[test]
fn manual_trusted_reset_revokes_target_sessions_and_runs_all_resets() {
    let store = Arc::new(MemorySessionStore::new());
    let store_dyn: Arc<dyn SessionStore> = store.clone();
    let engine = engine(Arc::clone(&store));
    let admin_subject = subject("admin-00000001");
    let target = subject("subject-00000002");
    let now = Timestamp::from_unix_seconds(1_000);
    let admin_session = sign_in(&engine, &admin_subject, "session-admin-0001", now);
    let target_session = sign_in(&engine, &target, "session-target-0001", now);
    assert_active(&engine, target_session.session().session(), now);

    let admin = TrustedAdministrator::try_new(
        AdministratorId::try_new("support-op-01").unwrap(),
        &admin_session,
        now,
    )
    .unwrap();
    assert_eq!(admin.subject(), &admin_subject);
    let policy = ManualRecoveryPolicy::recommended();
    let verification = ManualTrustedVerification::try_new(
        admin,
        target.clone(),
        EvidenceRef::try_new("case-2026-0001").unwrap(),
        Timestamp::from_unix_seconds(1_010),
        &policy,
    )
    .unwrap();
    let reset_calls = Arc::new(Mutex::new(Vec::new()));
    let recovery = ManualRecoveryEngine::new(store_dyn, registry(Arc::clone(&reset_calls)));
    let outcome =
        block_on(recovery.execute(verification, Timestamp::from_unix_seconds(1_011))).unwrap();
    assert_eq!(outcome.target(), &target);
    assert_eq!(outcome.epoch().as_u64(), 1);
    assert_eq!(
        *reset_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        vec![String::from(target.as_str())]
    );
    assert_inactive(
        &engine,
        target_session.session().session(),
        Timestamp::from_unix_seconds(1_011),
    );
    assert_active(
        &engine,
        admin_session.session().session(),
        Timestamp::from_unix_seconds(1_011),
    );

    revoke_subject_advances_epoch(&engine, &target);
}

#[test]
fn manual_trusted_reset_rejects_expired_and_revoked_admin() {
    let store = Arc::new(MemorySessionStore::new());
    let engine = engine(Arc::clone(&store));
    let admin_subject = subject("admin-00000003");
    let target = subject("subject-00000004");
    let now = Timestamp::from_unix_seconds(2_000);
    let admin_session = sign_in(&engine, &admin_subject, "session-admin-0002", now);
    let target_session = sign_in(&engine, &target, "session-target-0003", now);
    let policy = ManualRecoveryPolicy::try_new(Duration::from_secs(60)).unwrap();
    let admin = TrustedAdministrator::try_new(
        AdministratorId::try_new("support-op-02").unwrap(),
        &admin_session,
        now,
    )
    .unwrap();
    let verification = ManualTrustedVerification::try_new(
        admin,
        target.clone(),
        EvidenceRef::try_new("case-2026-0002").unwrap(),
        now,
        &policy,
    )
    .unwrap();
    let store_dyn: Arc<dyn SessionStore> = store.clone();
    let recovery = ManualRecoveryEngine::new(store_dyn, registry(Arc::new(Mutex::new(Vec::new()))));
    let error =
        block_on(recovery.execute(verification, Timestamp::from_unix_seconds(2_061))).unwrap_err();
    assert_eq!(error.code(), "auth.manual_verification_expired");
    assert_active(&engine, target_session.session().session(), now);

    let admin = TrustedAdministrator::try_new(
        AdministratorId::try_new("support-op-03").unwrap(),
        &admin_session,
        now,
    )
    .unwrap();
    let verification = ManualTrustedVerification::try_new(
        admin,
        target,
        EvidenceRef::try_new("case-2026-0003").unwrap(),
        now,
        &policy,
    )
    .unwrap();
    block_on(engine.revoke(admin_session.session().session())).unwrap();
    let store_dyn: Arc<dyn SessionStore> = store;
    let recovery = ManualRecoveryEngine::new(store_dyn, registry(Arc::new(Mutex::new(Vec::new()))));
    let error = block_on(recovery.execute(verification, now)).unwrap_err();
    assert_eq!(error.code(), "auth.manual_verification_admin_invalid");
    assert_active(&engine, target_session.session().session(), now);
}

#[test]
fn manual_verification_requires_distinct_admin_and_nonempty_reset_registry() {
    let store = Arc::new(MemorySessionStore::new());
    let engine = engine(store);
    let subject = subject("subject-00000005");
    let now = Timestamp::from_unix_seconds(3_000);
    let session = sign_in(&engine, &subject, "session-subject-0005", now);
    let admin = TrustedAdministrator::try_new(
        AdministratorId::try_new("support-op-04").unwrap(),
        &session,
        now,
    )
    .unwrap();
    let policy = ManualRecoveryPolicy::recommended();
    let error = ManualTrustedVerification::try_new(
        admin,
        subject,
        EvidenceRef::try_new("case-2026-0004").unwrap(),
        now,
        &policy,
    )
    .unwrap_err();
    assert_eq!(error.code(), "auth.manual_verification_self");
    assert!(CredentialResetRegistry::try_new(Vec::new()).is_err());
}
