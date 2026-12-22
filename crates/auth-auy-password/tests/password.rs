#![allow(missing_docs, reason = "harness de teste de integracao")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    reason = "testes deterministicos com parametros baixos de KDF e fixtures"
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use auth_auy::{
    AssuranceLevel, AuthError, AuthenticationMethod, BoxFuture, CredentialEpoch, CredentialReset,
    FactorError, HardeningGate, HardeningPermit, HumanSession, ProviderKind, SessionId,
    SessionStore, SubjectId, Timestamp,
};
use auth_auy_password::{
    PasswordAuthenticator, PasswordHasher, PasswordParams, PasswordResetPolicy,
    PasswordResetRecord, PasswordResetService, PasswordResetStore, PasswordStore, PasswordVerifier,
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

struct AllowAllGate;
struct AllowAllPermit;
impl HardeningPermit for AllowAllPermit {}
impl HardeningGate for AllowAllGate {
    fn admit(&self) -> Result<Box<dyn HardeningPermit + '_>, FactorError> {
        Ok(Box::new(AllowAllPermit))
    }
}

#[derive(Default)]
struct TestPasswordStore {
    values: Mutex<BTreeMap<String, PasswordVerifier>>,
}

impl TestPasswordStore {
    fn len(&self) -> usize {
        self.values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

impl PasswordStore for TestPasswordStore {
    fn load<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<PasswordVerifier>, FactorError>> {
        let verifier = self
            .values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(subject.as_str())
            .cloned();
        Box::pin(async move { Ok(verifier) })
    }

    fn save<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: PasswordVerifier,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        self.values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(String::from(subject.as_str()), verifier);
        Box::pin(async move { Ok(()) })
    }

    fn delete<'a>(&'a self, subject: &'a SubjectId) -> BoxFuture<'a, Result<(), FactorError>> {
        self.values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(subject.as_str());
        Box::pin(async move { Ok(()) })
    }
}

#[derive(Default)]
struct TestResetStore {
    values: Mutex<BTreeMap<String, PasswordResetRecord>>,
}

impl PasswordResetStore for TestResetStore {
    fn load<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<PasswordResetRecord>, FactorError>> {
        let record = self
            .values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(subject.as_str())
            .cloned();
        Box::pin(async move { Ok(record) })
    }

    fn save<'a>(
        &'a self,
        subject: &'a SubjectId,
        record: PasswordResetRecord,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        self.values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(String::from(subject.as_str()), record);
        Box::pin(async move { Ok(()) })
    }

    fn consume<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: &'a PasswordVerifier,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        let mut values = self
            .values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matched = match values.get(subject.as_str()) {
            Some(record) if record.verifier() == verifier => {
                values.remove(subject.as_str());
                true
            }
            _ => false,
        };
        drop(values);
        Box::pin(async move { Ok(matched) })
    }

    fn delete<'a>(&'a self, subject: &'a SubjectId) -> BoxFuture<'a, Result<(), FactorError>> {
        self.values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(subject.as_str());
        Box::pin(async move { Ok(()) })
    }
}

#[derive(Default)]
struct TestSessionStore {
    epoch: Mutex<u64>,
    invalidations: Mutex<usize>,
}

impl SessionStore for TestSessionStore {
    fn save<'a>(&'a self, _session: &'a HumanSession) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move { Ok(()) })
    }

    fn load<'a>(
        &'a self,
        _id: &'a SessionId,
    ) -> BoxFuture<'a, Result<Option<HumanSession>, AuthError>> {
        Box::pin(async move { Ok(None) })
    }

    fn remove<'a>(&'a self, _id: &'a SessionId) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move { Ok(()) })
    }

    fn credential_epoch<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<CredentialEpoch, AuthError>> {
        let epoch = *self
            .epoch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Box::pin(async move { Ok(CredentialEpoch::from_u64(epoch)) })
    }

    fn invalidate_subject<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<CredentialEpoch, AuthError>> {
        let mut epoch = self
            .epoch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *epoch = epoch.checked_add(1).unwrap_or(*epoch);
        let next = *epoch;
        drop(epoch);
        *self
            .invalidations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
        Box::pin(async move { Ok(CredentialEpoch::from_u64(next)) })
    }
}

fn hasher(params: PasswordParams) -> Arc<PasswordHasher> {
    Arc::new(PasswordHasher::new(params, vec![0x42; 32]).unwrap())
}

fn params() -> PasswordParams {
    PasswordParams::new(1, 64, 1, 1).unwrap()
}

fn subject() -> SubjectId {
    SubjectId::try_new("subject-password-01").unwrap()
}

#[test]
fn password_kdf_hashes_verifies_and_redacts() {
    let hasher = hasher(params());
    let salt = [0x11_u8; 16];
    let verifier = hasher
        .hash_password_with_salt("correct horse battery staple", &salt)
        .unwrap();
    assert!(
        hasher
            .verify_password("correct horse battery staple", &verifier)
            .unwrap()
    );
    assert!(!hasher.verify_password("wrong", &verifier).unwrap());
    assert!(!hasher.verify_password("", &verifier).unwrap());
    assert!(!verifier.needs_rehash(params()));
    assert!(verifier.needs_rehash(PasswordParams::new(1, 128, 2, 1).unwrap()));
    assert_eq!(verifier.salt(), &salt);
    assert!(format!("{verifier:?}").contains("<redacted>"));
    assert!(format!("{hasher:?}").contains("<redacted>"));
    assert!(PasswordParams::new(0, 64, 1, 1).is_err());
    assert!(PasswordHasher::new(params(), vec![0; 15]).is_err());
}

#[test]
fn password_authenticator_enroll_login_rehash_change_and_reset() {
    let store = Arc::new(TestPasswordStore::default());
    let hasher = hasher(params());
    let authenticator = PasswordAuthenticator::new(store.clone(), hasher, Arc::new(AllowAllGate));
    let subject = subject();

    block_on(authenticator.enroll(&subject, "first-pass")).unwrap();
    assert_eq!(
        block_on(authenticator.enroll(&subject, "second-pass")),
        Err(FactorError::Rejected)
    );
    let identity = block_on(authenticator.authenticate(&subject, "first-pass")).unwrap();
    assert_eq!(identity.provider(), ProviderKind::Local);
    assert_eq!(identity.assurance().level(), AssuranceLevel::Aal1);
    assert_eq!(identity.methods(), &[AuthenticationMethod::Password]);
    assert_eq!(
        block_on(authenticator.authenticate(&subject, "wrong")),
        Err(FactorError::InvalidProof)
    );
    assert_eq!(
        block_on(authenticator.authenticate(
            &SubjectId::try_new("subject-unknown-01").unwrap(),
            "first-pass"
        )),
        Err(FactorError::InvalidProof)
    );
    assert_eq!(
        block_on(authenticator.change(&subject, "wrong", "new-pass")),
        Err(FactorError::InvalidProof)
    );
    block_on(authenticator.change(&subject, "first-pass", "second-pass")).unwrap();
    assert_eq!(
        block_on(authenticator.authenticate(&subject, "first-pass")),
        Err(FactorError::InvalidProof)
    );
    assert!(block_on(authenticator.authenticate(&subject, "second-pass")).is_ok());

    block_on(authenticator.reset_password(&subject, "third-pass")).unwrap();
    assert!(block_on(authenticator.authenticate(&subject, "third-pass")).is_ok());
    assert_eq!(store.len(), 1);
    block_on(CredentialReset::reset_credentials(&authenticator, &subject)).unwrap();
    assert_eq!(store.len(), 0);
    assert_eq!(
        block_on(authenticator.authenticate(&subject, "third-pass")),
        Err(FactorError::InvalidProof)
    );
}

#[test]
fn password_unknown_and_wrong_are_indistinguishable() {
    let passwords = Arc::new(TestPasswordStore::default());
    let hasher = hasher(params());
    let gate: Arc<dyn HardeningGate> = Arc::new(AllowAllGate);
    let authenticator = PasswordAuthenticator::new(passwords.clone(), hasher, gate);
    let subject = subject();
    assert_eq!(
        block_on(authenticator.authenticate(&subject, "any-pass")),
        Err(FactorError::InvalidProof)
    );
    block_on(authenticator.enroll(&subject, "right-pass")).unwrap();
    assert_eq!(
        block_on(authenticator.authenticate(&subject, "wrong-pass")),
        Err(FactorError::InvalidProof)
    );
    assert_eq!(passwords.len(), 1);
    assert!(PasswordResetPolicy::try_new(auth_auy::Duration::from_secs(0)).is_err());
}

#[test]
fn password_reset_token_is_single_use_expires_and_invalidates_sessions() {
    let passwords = Arc::new(TestPasswordStore::default());
    let reset_store = Arc::new(TestResetStore::default());
    let sessions = Arc::new(TestSessionStore::default());
    let hasher = hasher(params());
    let gate: Arc<dyn HardeningGate> = Arc::new(AllowAllGate);
    let authenticator = PasswordAuthenticator::new(passwords.clone(), hasher.clone(), gate.clone());
    let subject = subject();
    block_on(authenticator.enroll(&subject, "old-pass")).unwrap();
    let service = PasswordResetService::new(
        reset_store,
        passwords,
        hasher,
        gate,
        PasswordResetPolicy::recommended(),
        sessions.clone(),
    );
    let now = Timestamp::from_unix_seconds(10_000);
    let token = block_on(service.issue(&subject, now)).unwrap();
    assert!(format!("{token:?}").contains("<redacted>"));
    assert_eq!(token.entropy_bits(), 256);
    assert_eq!(
        block_on(service.complete(&subject, "not-the-token", "new-pass", now)),
        Err(FactorError::InvalidProof)
    );
    let epoch =
        block_on(service.complete(&subject, token.expose_for_delivery(), "new-pass", now)).unwrap();
    assert_eq!(epoch.as_u64(), 1);
    assert_eq!(
        *sessions
            .invalidations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        1
    );
    assert_eq!(
        block_on(service.complete(&subject, token.expose_for_delivery(), "other-pass", now)),
        Err(FactorError::InvalidProof)
    );
    assert_eq!(
        block_on(authenticator.authenticate(&subject, "old-pass")),
        Err(FactorError::InvalidProof)
    );
    assert!(block_on(authenticator.authenticate(&subject, "new-pass")).is_ok());
    let expired = block_on(service.issue(&subject, now)).unwrap();
    assert_eq!(
        block_on(service.complete(
            &subject,
            expired.expose_for_delivery(),
            "late-pass",
            Timestamp::from_unix_seconds(10_900)
        )),
        Err(FactorError::Expired)
    );
    let first = block_on(service.issue(&subject, now)).unwrap();
    let second = block_on(service.issue(&subject, now)).unwrap();
    assert_eq!(
        block_on(service.complete(&subject, first.expose_for_delivery(), "x-pass", now)),
        Err(FactorError::InvalidProof)
    );
    block_on(service.complete(&subject, second.expose_for_delivery(), "x-pass", now)).unwrap();
}
