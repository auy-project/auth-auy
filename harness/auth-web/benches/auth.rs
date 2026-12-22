//! Benchmarks de referência: recibos, step-up, hardening e KDF (Argon2id/executor).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "benchmarks usam fixtures validas e falham cedo se o fixture quebrar"
)]

use std::sync::Arc;

use auth_auy::{
    ActionClaim, ActionId, ActorRefs, ActorSnapshot, AmrEntry, AmrLedger, Assurance,
    AssuranceLevel, AssuranceSource, AuthenticationMethod, Digest, Duration, EffectClass,
    FactorProfile, HardeningGate, HardeningPolicy, HashAlgorithm, IdempotencyKey, KeyId, MethodSet,
    ProofPurpose, PurposeId, ReceiptBody, ReceiptContext, ReceiptEvidence, ReceiptHeader,
    ReceiptVerifier, ResourceRef, ServiceId, StepUpPolicy, SubjectId, TenantId, TenantScope,
    Timestamp,
};
use auth_auy_harness::{BlockingRecoveryKdf, MemoryHardeningGate};
use auth_auy_receipts::{
    Ed25519ReceiptIssuer, Ed25519ReceiptVerifier, canonical_bytes, receipt_id,
};
use auth_auy_recovery::{RecoveryCode, RecoveryHasher, RecoveryKdf, RecoveryParams};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use tokio::runtime::Builder as RuntimeBuilder;
use tracing::Dispatch;
use tracing::dispatcher::set_default;
use tracing::span;
use tracing::{Event, Id, Level, Metadata, Subscriber};

struct NoopSubscriber;
impl Subscriber for NoopSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target().starts_with("auy-") && *metadata.level() <= Level::DEBUG
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, _: &Event<'_>) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

fn receipt_body(hash: HashAlgorithm) -> ReceiptBody {
    let header = ReceiptHeader::new(ServiceId::try_new("svc-orders").unwrap(), hash);
    let actor = ActorSnapshot::try_new(
        SubjectId::try_new("subject-7f3a9c2d4e").unwrap(),
        ActorRefs::new(None, None, None),
        Assurance::new(AssuranceLevel::Aal2, AssuranceSource::Policy),
        Some(Digest::try_from_bytes(vec![3; 32]).unwrap()),
    );
    let claim = ActionClaim::new(
        ActionId::try_new("orders:create").unwrap(),
        ResourceRef::try_new("orders:42").unwrap(),
        TenantScope::Tenant(TenantId::try_new("tenant-a").unwrap()),
        EffectClass::Mutating,
        PurposeId::try_new("checkout").unwrap(),
    );
    let context = ReceiptContext::new(
        Timestamp::from_unix_seconds(100),
        IdempotencyKey::try_new("idem-0123456789").unwrap(),
        None,
        None,
    );
    let evidence = ReceiptEvidence::new(
        Digest::try_from_bytes(vec![5; 32]).unwrap(),
        auth_auy::DecisionSummary::Permit,
        context,
    );
    ReceiptBody::try_new(header, actor, claim, evidence)
}

fn bench_receipts(criterion: &mut Criterion) {
    let body = receipt_body(HashAlgorithm::Sha256);
    let blake_body = receipt_body(HashAlgorithm::Blake3);
    let key_id = KeyId::try_new("key-01").unwrap();
    let issuer = Ed25519ReceiptIssuer::from_seed(key_id.clone(), [9; 32]);
    let signed = issuer.issue_sync(body.clone()).unwrap();
    let mut verifier = Ed25519ReceiptVerifier::new();
    verifier
        .insert_key(key_id, issuer.public_key_bytes())
        .unwrap();

    let mut group = criterion.benchmark_group("receipts");
    group.bench_function("canonical_sha256", |bench| {
        bench.iter(|| black_box(canonical_bytes(&body)));
    });
    group.bench_function("canonical_blake3", |bench| {
        bench.iter(|| black_box(canonical_bytes(&blake_body)));
    });
    group.bench_function("receipt_id_sha256", |bench| {
        bench.iter(|| black_box(receipt_id(&body)));
    });
    group.bench_function("issue_ed25519", |bench| {
        bench.iter(|| black_box(issuer.issue_sync(body.clone())));
    });
    group.bench_function("verify_ed25519", |bench| {
        bench.iter(|| black_box(verifier.verify(&signed)));
    });
    group.finish();
}

fn bench_step_up(criterion: &mut Criterion) {
    let entry = AmrEntry::new(
        AuthenticationMethod::Totp,
        AssuranceLevel::Aal2,
        Timestamp::from_unix_seconds(100),
        ProofPurpose::Login,
    )
    .unwrap();
    let ledger = AmrLedger::new(Some(Timestamp::from_unix_seconds(100)), vec![entry]);
    let policy = StepUpPolicy::new(
        AssuranceLevel::Aal2,
        Duration::from_secs(300),
        MethodSet::try_new(vec![AuthenticationMethod::Totp]).unwrap(),
    );
    let profiles = [FactorProfile::totp()];
    let mut group = criterion.benchmark_group("step_up");
    group.bench_function("evaluate", |bench| {
        bench.iter(|| {
            black_box(policy.evaluate(
                &ledger,
                Timestamp::from_unix_seconds(150),
                &profiles,
                Duration::from_secs(5),
            ))
        });
    });
    group.finish();
}

fn bench_hardening(criterion: &mut Criterion) {
    let policy =
        HardeningPolicy::try_new(1_000_000, Duration::from_secs(900), 8, 32, 1_000_000).unwrap();
    let gate = MemoryHardeningGate::new(policy);
    let dispatch = Dispatch::new(NoopSubscriber);
    let mut group = criterion.benchmark_group("hardening");
    group.bench_function("admit_telemetry_disabled", |bench| {
        bench.iter(|| black_box(gate.admit().is_ok()));
    });
    group.bench_function("admit_telemetry_enabled", |bench| {
        let _guard = set_default(&dispatch);
        bench.iter(|| black_box(gate.admit().is_ok()));
    });
    group.finish();
}

fn bench_kdf(criterion: &mut Criterion) {
    let hasher =
        RecoveryHasher::new(RecoveryParams::new(1, 256, 1, 1).unwrap(), vec![0x42; 32]).unwrap();
    let code = RecoveryCode::generate().unwrap();
    let verifier = hasher.hash_code_with_salt(&code, &[7_u8; 16]).unwrap();
    let secret = code.expose_for_delivery().to_owned();
    let shared = Arc::new(hasher);
    let blocking = BlockingRecoveryKdf::new(Arc::clone(&shared));
    let recommended_hasher =
        RecoveryHasher::new(RecoveryParams::recommended(), vec![0x42; 32]).unwrap();
    let recommended_code = RecoveryCode::generate().unwrap();
    let recommended_verifier = recommended_hasher
        .hash_code_with_salt(&recommended_code, &[7_u8; 16])
        .unwrap();
    let recommended_secret = recommended_code.expose_for_delivery().to_owned();
    let runtime = RuntimeBuilder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dispatch = Dispatch::new(NoopSubscriber);

    let mut group = criterion.benchmark_group("kdf");
    group.sample_size(30);
    group.bench_function("argon2_verify_telemetry_disabled", |bench| {
        bench.iter(|| {
            black_box(
                shared
                    .verify_code(&secret, &verifier)
                    .expect("verifier valido"),
            )
        });
    });
    group.bench_function("argon2_verify_telemetry_enabled", |bench| {
        let _guard = set_default(&dispatch);
        bench.iter(|| {
            black_box(
                shared
                    .verify_code(&secret, &verifier)
                    .expect("verifier valido"),
            )
        });
    });
    group.sample_size(10);
    group.bench_function("argon2_recommended_verify", |bench| {
        bench.iter(|| {
            black_box(
                recommended_hasher
                    .verify_code(&recommended_secret, &recommended_verifier)
                    .expect("verifier valido"),
            )
        });
    });
    group.bench_function(BenchmarkId::new("blocking_dispatch", "argon2"), |bench| {
        bench.iter(|| {
            black_box(
                runtime
                    .block_on(blocking.verify_code(&secret, &verifier))
                    .expect("verifier valido"),
            )
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_receipts,
    bench_step_up,
    bench_hardening,
    bench_kdf
);
criterion_main!(benches);
