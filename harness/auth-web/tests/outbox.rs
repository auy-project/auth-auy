//! Prova de outbox idempotente com falha injetada e sem duplicação no retry.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    reason = "testes deterministicos do outbox de referência"
)]

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use auth_auy::{
    ActionClaim, ActionId, ActorRefs, ActorSnapshot, Assurance, AssuranceLevel, AssuranceSource,
    BoxFuture, DecisionSummary, Digest, EffectClass, HashAlgorithm, IdempotencyKey, KeyId,
    PurposeId, ReceiptBody, ReceiptContext, ReceiptError, ReceiptEvidence, ReceiptHeader,
    ReceiptIssuer, ResourceRef, ServiceId, SignatureBytes, SignatureSuiteId, SignedReceipt,
    SubjectId, TenantId, TenantScope, Timestamp,
};
use auth_auy_harness::ReceiptOutbox;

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

fn body(idempotency: &str) -> ReceiptBody {
    let header = ReceiptHeader::new(
        ServiceId::try_new("svc-orders").unwrap(),
        HashAlgorithm::Sha256,
    );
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
        EffectClass::Consequential,
        PurposeId::try_new("checkout").unwrap(),
    );
    let context = ReceiptContext::new(
        Timestamp::from_unix_seconds(100),
        IdempotencyKey::try_new(idempotency).unwrap(),
        None,
        None,
    );
    let evidence = ReceiptEvidence::new(
        Digest::try_from_bytes(vec![5; 32]).unwrap(),
        DecisionSummary::Confirmed,
        context,
    );
    ReceiptBody::try_new(header, actor, claim, evidence)
}

struct CountingIssuer {
    calls: AtomicUsize,
}

impl ReceiptIssuer for CountingIssuer {
    fn issue(&self, body: ReceiptBody) -> BoxFuture<'_, Result<SignedReceipt, ReceiptError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let key_id = KeyId::try_new("key-01").unwrap();
            let signature = SignatureBytes::try_from_bytes(vec![7; 64]).unwrap();
            Ok(SignedReceipt::from_signed(
                body,
                SignatureSuiteId::Ed25519,
                key_id,
                signature,
            ))
        })
    }
}

#[test]
fn receipt_outbox_idempotent_under_failure_and_retry() {
    let outbox = ReceiptOutbox::new();
    let issuer = CountingIssuer {
        calls: AtomicUsize::new(0),
    };
    outbox.fail_next();
    assert!(block_on(outbox.issue_once(&issuer, body("idem-0123456789"))).is_err());
    assert_eq!(issuer.calls.load(Ordering::SeqCst), 0);
    assert_eq!(outbox.len().unwrap(), 0);
    assert!(outbox.is_empty().unwrap());

    let first = block_on(outbox.issue_once(&issuer, body("idem-0123456789"))).unwrap();
    assert_eq!(issuer.calls.load(Ordering::SeqCst), 1);
    assert_eq!(outbox.len().unwrap(), 1);

    let second = block_on(outbox.issue_once(&issuer, body("idem-0123456789"))).unwrap();
    assert_eq!(issuer.calls.load(Ordering::SeqCst), 1);
    assert_eq!(first, second);
    assert_eq!(outbox.len().unwrap(), 1);

    let other = block_on(outbox.issue_once(&issuer, body("idem-9876543210"))).unwrap();
    assert_ne!(first, other);
    assert_eq!(issuer.calls.load(Ordering::SeqCst), 2);
    assert_eq!(outbox.len().unwrap(), 2);
}
