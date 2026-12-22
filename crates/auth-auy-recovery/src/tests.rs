#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    reason = "testes deterministicos com fixtures e parametros de KDF baixos"
)]

use super::*;
use crate::hashing::{CODE_HEX_LEN, SALT_LEN, normalize_code};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

struct FixedClock(AtomicU64);
impl RecoveryClock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_seconds(self.0.load(Ordering::SeqCst))
    }
}

struct TestStore {
    verifiers: Mutex<BTreeMap<String, RecoveryVerifier>>,
    challenges: Mutex<BTreeMap<String, RecoveryChallenge>>,
    consumed: AtomicUsize,
}
impl TestStore {
    fn new(subject: &SubjectId, verifier: RecoveryVerifier) -> Self {
        let mut verifiers = BTreeMap::new();
        verifiers.insert(String::from(subject.as_str()), verifier);
        Self {
            verifiers: Mutex::new(verifiers),
            challenges: Mutex::new(BTreeMap::new()),
            consumed: AtomicUsize::new(0),
        }
    }
    fn without_verifier() -> Self {
        Self {
            verifiers: Mutex::new(BTreeMap::new()),
            challenges: Mutex::new(BTreeMap::new()),
            consumed: AtomicUsize::new(0),
        }
    }
    fn consumed(&self) -> usize {
        self.consumed.load(Ordering::SeqCst)
    }
}
impl RecoveryStore for TestStore {
    fn load_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<RecoveryVerifier>, FactorError>> {
        let verifier = self
            .verifiers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(subject.as_str())
            .cloned();
        Box::pin(async move { Ok(verifier) })
    }
    fn consume_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: &'a RecoveryVerifier,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        let mut verifiers = self
            .verifiers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = match verifiers.get(subject.as_str()) {
            Some(existing) if existing == verifier => {
                verifiers.remove(subject.as_str());
                true
            }
            _ => false,
        };
        drop(verifiers);
        Box::pin(async move { Ok(result) })
    }

    fn save_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: RecoveryVerifier,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        self.verifiers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(String::from(subject.as_str()), verifier);
        Box::pin(async move { Ok(()) })
    }

    fn delete_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        self.verifiers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(subject.as_str());
        Box::pin(async move { Ok(()) })
    }
    fn store_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        challenge: RecoveryChallenge,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        self.challenges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(String::from(handle.as_str()), challenge);
        Box::pin(async move { Ok(()) })
    }
    fn consume_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<RecoveryChallenge>, FactorError>> {
        let mut challenges = self
            .challenges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = challenges
            .get(handle.as_str())
            .filter(|record| record.subject() == subject)
            .cloned();
        challenges.remove(handle.as_str());
        drop(challenges);
        if result.is_some() {
            self.consumed.fetch_add(1, Ordering::SeqCst);
        }
        Box::pin(async move { Ok(result) })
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
        ProviderKind::Google,
        subject.clone(),
        AssuranceLevel::Aal1,
        AuthenticationMethod::Federated,
        None,
    )
    .unwrap()
}

use auth_auy::{AssuranceLevel, HardeningGate, HardeningPermit, ProviderKind};

struct AllowAllGate;
struct AllowAllPermit;
impl HardeningPermit for AllowAllPermit {}
impl HardeningGate for AllowAllGate {
    fn admit(&self) -> Result<Box<dyn HardeningPermit + '_>, FactorError> {
        Ok(Box::new(AllowAllPermit))
    }
}

struct DenyGate;
impl HardeningGate for DenyGate {
    fn admit(&self) -> Result<Box<dyn HardeningPermit + '_>, FactorError> {
        Err(FactorError::Locked)
    }
}

struct CountingKdf {
    inner: Arc<dyn RecoveryKdf>,
    verify_calls: AtomicUsize,
    dummy_calls: AtomicUsize,
}
impl CountingKdf {
    fn new(inner: Arc<dyn RecoveryKdf>) -> Self {
        Self {
            inner,
            verify_calls: AtomicUsize::new(0),
            dummy_calls: AtomicUsize::new(0),
        }
    }
    fn verify_calls(&self) -> usize {
        self.verify_calls.load(Ordering::SeqCst)
    }
    fn dummy_calls(&self) -> usize {
        self.dummy_calls.load(Ordering::SeqCst)
    }
}
impl RecoveryKdf for CountingKdf {
    fn verify_code<'a>(
        &'a self,
        code: &'a str,
        verifier: &'a RecoveryVerifier,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.verify_code(code, verifier)
    }
    fn dummy_derive<'a>(&'a self, salt: &'a [u8]) -> BoxFuture<'a, Result<(), FactorError>> {
        self.dummy_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.dummy_derive(salt)
    }
}

fn inline_kdf(hasher: Arc<RecoveryHasher>) -> Arc<dyn RecoveryKdf> {
    Arc::new(InlineRecoveryKdf::new(hasher))
}

fn allowing_gate() -> Arc<dyn HardeningGate> {
    Arc::new(AllowAllGate)
}

fn params() -> RecoveryParams {
    RecoveryParams::new(1, 256, 1, 1).unwrap()
}

fn pepper() -> Vec<u8> {
    vec![0x42; 32]
}

#[test]
fn recovery_code_has_256_bits_and_is_redacted() {
    let code = RecoveryCode::generate().unwrap();
    assert_eq!(code.entropy_bits(), 256);
    let raw = normalize_code(code.expose_for_delivery()).unwrap();
    assert_eq!(raw.len(), CODE_HEX_LEN);
    assert_eq!(format!("{code:?}"), "RecoveryCode(<redacted>)");
    assert!(!format!("{code:?}").contains(&hex(&[0x42; 4])));
}

#[test]
fn recovery_uses_argon2id_verifier_and_is_single_use() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let clock = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let hasher = Arc::new(RecoveryHasher::new(params(), pepper()).unwrap());
    let code = RecoveryCode::generate().unwrap();
    let verifier = hasher
        .hash_code_with_salt(&code, &[7_u8; SALT_LEN])
        .unwrap();
    assert_eq!(verifier.params(), params());
    let debug = format!("{verifier:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("0707"));
    let store = Arc::new(TestStore::new(&subject, verifier));
    let factor =
        RecoveryFactor::new(store, inline_kdf(hasher), allowing_gate(), clock, 120).unwrap();
    let identity = identity(&subject);
    let offer = block_on(factor.begin(&identity, ProofPurpose::Login)).unwrap();
    let proof = FactorProof::transient_bytes(code.expose_for_delivery().as_bytes().to_vec());
    let result = block_on(factor.verify(&identity, offer.handle(), proof)).unwrap();
    assert_eq!(result.method(), AuthenticationMethod::RecoveryCode);
    assert_eq!(result.level(), AssuranceLevel::Aal1);
    let replay = block_on(factor.begin(&identity, ProofPurpose::Login));
    assert_eq!(replay, Err(FactorError::NotEnrolled));
}

#[test]
fn recovery_failure_is_uniform_and_does_not_echo_code() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let clock = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let hasher = Arc::new(RecoveryHasher::new(params(), pepper()).unwrap());
    let code = RecoveryCode::generate().unwrap();
    let verifier = hasher
        .hash_code_with_salt(&code, &[7_u8; SALT_LEN])
        .unwrap();
    let store = Arc::new(TestStore::new(&subject, verifier));
    let factor =
        RecoveryFactor::new(store, inline_kdf(hasher), allowing_gate(), clock, 120).unwrap();
    let identity = identity(&subject);
    let offer = block_on(factor.begin(&identity, ProofPurpose::Login)).unwrap();
    let sentinel = "sage-sentinel-123";
    let result = block_on(factor.verify(
        &identity,
        offer.handle(),
        FactorProof::transient_bytes(sentinel.as_bytes().to_vec()),
    ));
    assert_eq!(result, Err(FactorError::InvalidProof));
    assert!(!format!("{result:?}").contains(sentinel));
}

#[test]
fn recovery_default_is_not_step_up_eligible() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let clock = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let hasher = Arc::new(RecoveryHasher::new(params(), pepper()).unwrap());
    let verifier = hasher
        .hash_code_with_salt(&RecoveryCode::generate().unwrap(), &[7_u8; SALT_LEN])
        .unwrap();
    let store = Arc::new(TestStore::new(&subject, verifier));
    let factor =
        RecoveryFactor::new(store, inline_kdf(hasher), allowing_gate(), clock, 120).unwrap();
    assert!(!factor.profile().step_up_eligible());
    let explicit = factor.with_explicit_step_up();
    assert!(explicit.profile().step_up_eligible());
    assert!(explicit.profile().mfa_equivalent());
}

#[test]
fn recovery_explicit_step_up_returns_declared_aal2() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let clock = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let hasher = Arc::new(RecoveryHasher::new(params(), pepper()).unwrap());
    let code = RecoveryCode::generate().unwrap();
    let verifier = hasher
        .hash_code_with_salt(&code, &[7_u8; SALT_LEN])
        .unwrap();
    let store = Arc::new(TestStore::new(&subject, verifier));
    let factor =
        RecoveryFactor::new(store, inline_kdf(hasher), allowing_gate(), clock, 120).unwrap();
    let explicit = factor.with_explicit_step_up();
    assert_eq!(explicit.profile().level(), AssuranceLevel::Aal2);
    let identity = identity(&subject);
    let offer = block_on(explicit.begin(&identity, ProofPurpose::StepUp)).unwrap();
    let proof = FactorProof::transient_bytes(code.expose_for_delivery().as_bytes().to_vec());
    let result = block_on(explicit.verify(&identity, offer.handle(), proof)).unwrap();
    assert_eq!(result.method(), AuthenticationMethod::RecoveryCode);
    assert_eq!(result.level(), AssuranceLevel::Aal2);
}

#[test]
fn recovery_gate_denial_blocks_kdf_and_preserves_challenge() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let clock: Arc<dyn RecoveryClock> = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let hasher = Arc::new(RecoveryHasher::new(params(), pepper()).unwrap());
    let verifier = hasher
        .hash_code_with_salt(&RecoveryCode::generate().unwrap(), &[7_u8; SALT_LEN])
        .unwrap();
    let store = Arc::new(TestStore::new(&subject, verifier));
    let counting = Arc::new(CountingKdf::new(inline_kdf(Arc::clone(&hasher))));
    let store_dyn: Arc<dyn RecoveryStore> = store.clone();
    let counting_dyn: Arc<dyn RecoveryKdf> = counting.clone();
    let factor =
        RecoveryFactor::new(store_dyn, counting_dyn, Arc::new(DenyGate), clock, 120).unwrap();
    let identity = identity(&subject);
    let offer = block_on(factor.begin(&identity, ProofPurpose::Login)).unwrap();
    let result = block_on(factor.verify(
        &identity,
        offer.handle(),
        FactorProof::transient_bytes(vec![b'0'; 64]),
    ));
    assert_eq!(result, Err(FactorError::Locked));
    assert_eq!(counting.verify_calls(), 0);
    assert_eq!(counting.dummy_calls(), 0);
    assert_eq!(store.consumed(), 0);
}

#[test]
fn recovery_unknown_and_wrong_code_spend_same_kdf_call() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let clock: Arc<dyn RecoveryClock> = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let hasher = Arc::new(RecoveryHasher::new(params(), pepper()).unwrap());
    let verifier = hasher
        .hash_code_with_salt(&RecoveryCode::generate().unwrap(), &[7_u8; SALT_LEN])
        .unwrap();
    let known_store = Arc::new(TestStore::new(&subject, verifier));
    let known_counting = Arc::new(CountingKdf::new(inline_kdf(Arc::clone(&hasher))));
    let known_store_dyn: Arc<dyn RecoveryStore> = known_store;
    let known_counting_dyn: Arc<dyn RecoveryKdf> = known_counting.clone();
    let known_factor = RecoveryFactor::new(
        known_store_dyn,
        known_counting_dyn,
        allowing_gate(),
        Arc::clone(&clock),
        120,
    )
    .unwrap();
    let identity = identity(&subject);
    let offer = block_on(known_factor.begin(&identity, ProofPurpose::Login)).unwrap();
    let wrong = block_on(known_factor.verify(
        &identity,
        offer.handle(),
        FactorProof::transient_bytes(vec![b'0'; 64]),
    ));
    assert_eq!(wrong, Err(FactorError::InvalidProof));
    assert_eq!(known_counting.verify_calls(), 1);
    assert_eq!(known_counting.dummy_calls(), 0);

    let unknown_store = Arc::new(TestStore::without_verifier());
    let handle = ChallengeHandle::try_new("recovery-unknown-01").unwrap();
    block_on(unknown_store.store_challenge(
        &handle,
        RecoveryChallenge::new(
            subject,
            ProofPurpose::Login,
            Timestamp::from_unix_seconds(1_120),
        ),
    ))
    .unwrap();
    let unknown_counting = Arc::new(CountingKdf::new(inline_kdf(Arc::clone(&hasher))));
    let unknown_store_dyn: Arc<dyn RecoveryStore> = unknown_store;
    let unknown_counting_dyn: Arc<dyn RecoveryKdf> = unknown_counting.clone();
    let unknown_factor = RecoveryFactor::new(
        unknown_store_dyn,
        unknown_counting_dyn,
        allowing_gate(),
        clock,
        120,
    )
    .unwrap();
    let unknown = block_on(unknown_factor.verify(
        &identity,
        &handle,
        FactorProof::transient_bytes(vec![b'0'; 64]),
    ));
    assert_eq!(unknown, Err(FactorError::InvalidProof));
    assert_eq!(unknown_counting.verify_calls(), 0);
    assert_eq!(unknown_counting.dummy_calls(), 1);
}

#[test]
fn recovery_issues_code_installs_and_verifies_by_subject() {
    let subject = SubjectId::try_new("subject-recovery-001").unwrap();
    let clock: Arc<dyn RecoveryClock> = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let hasher = Arc::new(RecoveryHasher::new(params(), pepper()).unwrap());
    let store = Arc::new(TestStore::without_verifier());
    let store_dyn: Arc<dyn RecoveryStore> = store;
    let kdf: Arc<dyn RecoveryKdf> = inline_kdf(Arc::clone(&hasher));
    let factor = RecoveryFactor::new(store_dyn, kdf, allowing_gate(), clock, 120).unwrap();
    let (code, verifier) = hasher.issue_code().unwrap();
    let verified = identity(&subject);
    block_on(factor.install_verifier(&verified, verifier)).unwrap();
    assert!(block_on(factor.has_enrolled(&verified)).unwrap());
    let offer = block_on(factor.begin_for_subject(&subject, ProofPurpose::Login)).unwrap();
    let result = block_on(factor.verify_for_subject(
        &subject,
        offer.handle(),
        FactorProof::transient_bytes(code.expose_for_delivery().as_bytes().to_vec()),
    ))
    .unwrap();
    assert_eq!(result.method(), AuthenticationMethod::RecoveryCode);
    assert_eq!(result.purpose(), ProofPurpose::Login);
    assert!(!block_on(factor.has_enrolled(&verified)).unwrap());
    let (second_code, second_verifier) = hasher.issue_code().unwrap();
    block_on(factor.install_verifier(&verified, second_verifier)).unwrap();
    block_on(CredentialReset::reset_credentials(&factor, &subject)).unwrap();
    assert!(!block_on(factor.has_enrolled(&verified)).unwrap());
    assert_eq!(second_code.expose_for_delivery().len(), CODE_HEX_LEN + 7);
}
