#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    reason = "testes deterministicos com fixtures"
)]

use super::*;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use auth_auy::{AssuranceLevel, HardeningGate, HardeningPermit, ProviderKind, Timestamp};
use core::future::Future;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

struct FixedClock(AtomicU64);

impl TotpClock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_seconds(self.0.load(Ordering::SeqCst))
    }
}

type StepLedger = Mutex<BTreeMap<(String, u64), bool>>;

struct TestStore {
    secrets: Mutex<BTreeMap<String, Vec<u8>>>,
    challenges: Mutex<BTreeMap<String, ChallengeRecord>>,
    steps: StepLedger,
}

impl TestStore {
    fn new(subject: &SubjectId, secret: Vec<u8>) -> Self {
        let mut secrets = BTreeMap::new();
        secrets.insert(String::from(subject.as_str()), secret);
        Self {
            secrets: Mutex::new(secrets),
            challenges: Mutex::new(BTreeMap::new()),
            steps: Mutex::new(BTreeMap::new()),
        }
    }
}

impl TotpStore for TestStore {
    fn load_secret<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<SecretBytes>, FactorError>> {
        let result = self
            .secrets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(subject.as_str())
            .cloned()
            .map(SecretBytes::from_bytes);
        Box::pin(async move { Ok(result) })
    }

    fn consume_step<'a>(
        &'a self,
        subject: &'a SubjectId,
        step: u64,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        let mut steps = self
            .steps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (String::from(subject.as_str()), step);
        let inserted = steps.insert(key, true).is_none();
        drop(steps);
        Box::pin(async move { Ok(inserted) })
    }

    fn save_secret<'a>(
        &'a self,
        subject: &'a SubjectId,
        secret: SecretBytes,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        self.secrets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(String::from(subject.as_str()), secret.as_bytes().to_vec());
        Box::pin(async move { Ok(()) })
    }

    fn delete_secret<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        self.secrets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(subject.as_str());
        Box::pin(async move { Ok(()) })
    }

    fn store_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        record: ChallengeRecord,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        self.challenges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(String::from(handle.as_str()), record);
        Box::pin(async move { Ok(()) })
    }

    fn consume_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<ChallengeRecord>, FactorError>> {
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
        Box::pin(async move { Ok(result) })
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

fn allow_all() -> Arc<dyn HardeningGate> {
    Arc::new(AllowAllGate)
}

fn secret() -> Vec<u8> {
    (0_u8..20)
        .map(|value| value.wrapping_mul(7).wrapping_add(3))
        .collect()
}

fn code_at(secret: &[u8], now: u64) -> String {
    let totp = build_totp(secret, TotpConfig::default()).unwrap();
    totp.generate(now).to_string()
}

#[test]
fn totp_verifies_once_and_rejects_replay() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let clock = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let store = Arc::new(TestStore::new(&subject, secret()));
    let factor = TotpFactor::new(
        TotpConfig::new(30, 6, 1, 120).unwrap(),
        store,
        allow_all(),
        clock,
    );
    let identity = identity(&subject);
    assert!(block_on(factor.has_enrolled(&identity)).unwrap());
    let offer = block_on(factor.begin(&identity, ProofPurpose::StepUp)).unwrap();
    let code = code_at(&secret(), 1_000);
    let proof = FactorProof::transient_bytes(code.clone().into_bytes());
    let result = block_on(factor.verify(&identity, offer.handle(), proof)).unwrap();
    assert_eq!(result.method(), AuthenticationMethod::Totp);
    let replay = block_on(factor.verify(
        &identity,
        offer.handle(),
        FactorProof::transient_bytes(code.into_bytes()),
    ));
    assert_eq!(replay, Err(FactorError::Replay));
}

#[test]
fn totp_skew_is_bounded_and_secret_absent_from_errors() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let clock = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let store = Arc::new(TestStore::new(&subject, secret()));
    let factor = TotpFactor::new(TotpConfig::default(), store, allow_all(), clock);
    let identity = identity(&subject);
    let offer = block_on(factor.begin(&identity, ProofPurpose::Login)).unwrap();
    let future_code = code_at(&secret(), 1_000 + 90);
    let result = block_on(factor.verify(
        &identity,
        offer.handle(),
        FactorProof::transient_bytes(future_code.into_bytes()),
    ));
    assert_eq!(result, Err(FactorError::InvalidProof));
    assert!(!format!("{factor:?}").contains("subject"));
    let offer = block_on(factor.begin(&identity, ProofPurpose::Login)).unwrap();
    let result = block_on(factor.verify(
        &identity,
        offer.handle(),
        FactorProof::transient_bytes(b"000000".to_vec()),
    ));
    assert_eq!(result, Err(FactorError::InvalidProof));
    assert!(!format!("{result:?}").contains("000000"));
}

#[test]
fn totp_gate_denial_preserves_challenge() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let clock = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let store = Arc::new(TestStore::new(&subject, secret()));
    let store_dyn: Arc<dyn TotpStore> = store.clone();
    let factor = TotpFactor::new(TotpConfig::default(), store_dyn, Arc::new(DenyGate), clock);
    let identity = identity(&subject);
    let offer = block_on(factor.begin(&identity, ProofPurpose::Login)).unwrap();
    let result = block_on(factor.verify(
        &identity,
        offer.handle(),
        FactorProof::transient_bytes(b"000000".to_vec()),
    ));
    assert_eq!(result, Err(FactorError::Locked));
    assert!(
        store
            .challenges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(offer.handle().as_str())
    );
}

#[cfg(feature = "qr")]
#[test]
fn totp_factor_provisioning_loads_enrolled_secret() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let clock = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let store = Arc::new(TestStore::new(&subject, secret()));
    let factor = TotpFactor::new(TotpConfig::default(), store, allow_all(), clock);
    let verified = identity(&subject);
    let provisioning =
        block_on(factor.provisioning(&verified, "Auy", "alice@example.com")).unwrap();
    let svg = provisioning.qr_svg(&TotpQrOptions::default()).unwrap();
    assert!(svg.contains("<svg"));
    let other = SubjectId::try_new("subject-other-0001").unwrap();
    let missing = block_on(factor.provisioning(&identity(&other), "Auy", "alice@example.com"));
    assert_eq!(missing.err(), Some(FactorError::NotEnrolled));
}

#[test]
fn totp_enrollment_confirmation_rotation_and_reset() {
    let subject = SubjectId::try_new("subject-7f3a9c2d4e").unwrap();
    let clock = Arc::new(FixedClock(AtomicU64::new(1_000)));
    let store = Arc::new(TestStore::new(&subject, secret()));
    let factor = TotpFactor::new(TotpConfig::default(), store.clone(), allow_all(), clock);
    let verified = identity(&subject);
    let generated = TotpFactor::generate_secret().unwrap();
    assert_eq!(generated.as_bytes().len(), 20);
    let code = code_at(generated.as_bytes(), 1_000);
    assert!(factor.confirm_enrollment_code(&generated, &code).is_ok());
    assert_eq!(
        factor.confirm_enrollment_code(&generated, "000000"),
        Err(FactorError::InvalidProof)
    );
    block_on(factor.set_secret(
        &verified,
        SecretBytes::from_bytes(generated.as_bytes().to_vec()),
    ))
    .unwrap();
    let loaded = block_on(store.load_secret(&subject)).unwrap().unwrap();
    assert_eq!(loaded.as_bytes(), generated.as_bytes());
    block_on(factor.remove_secret(&verified)).unwrap();
    assert!(!block_on(factor.has_enrolled(&verified)).unwrap());
    block_on(factor.set_secret(
        &verified,
        SecretBytes::from_bytes(generated.as_bytes().to_vec()),
    ))
    .unwrap();
    block_on(auth_auy::CredentialReset::reset_credentials(
        &factor, &subject,
    ))
    .unwrap();
    assert!(!block_on(factor.has_enrolled(&verified)).unwrap());
}
