//! Prova de hardening, backpressure e offload de KDF no harness.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "testes deterministicos de hardening e backpressure"
)]

use core::future::Future;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use auth_auy::{
    AssuranceLevel, AuthenticationMethod, BoxFuture, ChallengeHandle, Duration as CoreDuration,
    FactorError, FactorProof, HardeningGate, HardeningPolicy, ProofPurpose, ProviderKind,
    SecondFactor, SubjectId, Timestamp, VerifiedIdentity,
};
use auth_auy_harness::{BlockingRecoveryKdf, MemoryHardeningGate};
use auth_auy_recovery::{
    RecoveryChallenge, RecoveryClock, RecoveryFactor, RecoveryKdf, RecoveryKdfEngine,
    RecoveryParams, RecoveryStore, RecoveryVerifier,
};
use tokio::runtime::Builder as RuntimeBuilder;

struct FixedClock(AtomicU64);
impl RecoveryClock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_seconds(self.0.load(Ordering::SeqCst))
    }
}

struct TestStore {
    verifier: Mutex<Option<RecoveryVerifier>>,
    challenges: Mutex<BTreeMap<String, RecoveryChallenge>>,
    consumed: AtomicUsize,
}
impl TestStore {
    const fn new(verifier: RecoveryVerifier) -> Self {
        Self {
            verifier: Mutex::new(Some(verifier)),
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
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<RecoveryVerifier>, FactorError>> {
        let verifier = self
            .verifier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Box::pin(async move { Ok(verifier) })
    }
    fn consume_verifier<'a>(
        &'a self,
        _subject: &'a SubjectId,
        verifier: &'a RecoveryVerifier,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        let mut slot = self
            .verifier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matched = slot.as_ref().is_some_and(|existing| existing == verifier);
        if matched {
            *slot = None;
        }
        drop(slot);
        Box::pin(async move { Ok(matched) })
    }
    fn save_verifier<'a>(
        &'a self,
        _subject: &'a SubjectId,
        verifier: RecoveryVerifier,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        *self
            .verifier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(verifier);
        Box::pin(async move { Ok(()) })
    }
    fn delete_verifier<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        *self
            .verifier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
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
            .insert(handle.as_str().to_owned(), challenge);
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
            .filter(|challenge| challenge.subject() == subject)
            .cloned();
        challenges.remove(handle.as_str());
        if result.is_some() {
            self.consumed.fetch_add(1, Ordering::SeqCst);
        }
        drop(challenges);
        Box::pin(async move { Ok(result) })
    }
}

struct CountingEngine {
    calls: AtomicUsize,
    worker_thread: Mutex<Option<std::thread::ThreadId>>,
}
impl CountingEngine {
    const fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            worker_thread: Mutex::new(None),
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}
impl RecoveryKdfEngine for CountingEngine {
    fn verify_code(&self, _code: &str, _verifier: &RecoveryVerifier) -> Result<bool, FactorError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self
            .worker_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::thread::current().id());
        Ok(true)
    }
    fn dummy_derive(&self, _salt: &[u8]) -> Result<(), FactorError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn verifier() -> RecoveryVerifier {
    RecoveryVerifier::from_parts(
        RecoveryParams::new(1, 256, 1, 1).unwrap(),
        vec![7_u8; 16],
        vec![9_u8; 32],
    )
    .unwrap()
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

#[test]
fn memory_gate_enforces_concurrency_and_releases_permit() {
    let policy = HardeningPolicy::try_new(3, CoreDuration::from_secs(60), 1, 1, 10).unwrap();
    let gate = MemoryHardeningGate::new(policy);
    let permit = gate.admit().unwrap();
    assert_eq!(gate.in_flight(), 1);
    assert_eq!(gate.admit().err(), Some(FactorError::Throttled));
    drop(permit);
    assert_eq!(gate.in_flight(), 0);
    let _permit = gate.admit().unwrap();
    assert_eq!(gate.in_flight(), 1);
}

#[test]
fn saturated_gate_rejects_before_kdf_and_keeps_challenge() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let gate: Arc<dyn HardeningGate> = Arc::new(MemoryHardeningGate::new(
        HardeningPolicy::try_new(3, CoreDuration::from_secs(60), 1, 1, 10).unwrap(),
    ));
    let held = gate.admit().unwrap();
    let engine = Arc::new(CountingEngine::new());
    let kdf: Arc<dyn RecoveryKdf> = Arc::new(BlockingRecoveryKdf::new(Arc::clone(&engine)));
    let store = Arc::new(TestStore::new(verifier()));
    let store_dyn: Arc<dyn RecoveryStore> = store.clone();
    let factor = RecoveryFactor::new(
        store_dyn,
        kdf,
        Arc::clone(&gate),
        Arc::new(FixedClock(AtomicU64::new(1_000))),
        120,
    )
    .unwrap();
    let identity = identity(&subject);
    let offer = block_on(factor.begin(&identity, ProofPurpose::Login)).unwrap();
    let result = block_on(factor.verify(
        &identity,
        offer.handle(),
        FactorProof::transient_bytes(vec![b'1'; 64]),
    ));
    assert_eq!(result, Err(FactorError::Throttled));
    assert_eq!(engine.calls(), 0);
    assert_eq!(store.consumed(), 0);
    drop(held);
}

#[test]
fn blocking_kdf_runs_off_executor_thread() {
    let engine = Arc::new(CountingEngine::new());
    let kdf: Arc<dyn RecoveryKdf> = Arc::new(BlockingRecoveryKdf::new(Arc::clone(&engine)));
    let verifier = verifier();
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let main_thread = std::thread::current().id();
    runtime.block_on(async {
        let matched = kdf
            .verify_code("0000000000000000", &verifier)
            .await
            .unwrap();
        assert!(matched);
    });
    assert_eq!(engine.calls(), 1);
    let worker = *engine
        .worker_thread
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(worker.is_some());
    assert_ne!(worker, Some(main_thread));
}

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = core::task::Waker::noop();
    let mut context = core::task::Context::from_waker(waker);
    let mut pinned = Box::pin(future);
    loop {
        match pinned.as_mut().poll(&mut context) {
            core::task::Poll::Ready(value) => return value,
            core::task::Poll::Pending => core::hint::spin_loop(),
        }
    }
}
