#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    reason = "testes deterministicos de recibo com fixtures"
)]

use super::*;
use alloc::format;
use alloc::vec;
use auth_auy::{
    ActionClaim, ActionId, ActorRefs, ActorSnapshot, Assurance, AssuranceLevel, AssuranceSource,
    DecisionSummary, Digest, EffectClass, HashAlgorithm, IdempotencyKey, PurposeId, ReceiptBody,
    ReceiptContext, ReceiptEvidence, ReceiptHeader, ReceiptIssuer, ReceiptVerifier, ResourceRef,
    ServiceId, SubjectId, TenantId, TenantScope, Timestamp,
};

fn body(hash: HashAlgorithm) -> ReceiptBody {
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
        DecisionSummary::Permit,
        context,
    );
    ReceiptBody::try_new(header, actor, claim, evidence)
}

#[test]
fn receipt_canonical_is_deterministic_and_ed25519_roundtrips() {
    let first = canonical_bytes(&body(HashAlgorithm::Sha256));
    let second = canonical_bytes(&body(HashAlgorithm::Sha256));
    assert_eq!(first, second);
    assert!(!first.is_empty());
    let key_id = KeyId::try_new("key-01").unwrap();
    let issuer = Ed25519ReceiptIssuer::from_seed(key_id.clone(), [9; 32]);
    let signed = issuer.issue_sync(body(HashAlgorithm::Sha256)).unwrap();
    let mut verifier = Ed25519ReceiptVerifier::new();
    verifier
        .insert_key(key_id, issuer.public_key_bytes())
        .unwrap();
    let verified = verifier.verify(&signed).unwrap();
    assert_eq!(verified.receipt_id(), &receipt_id(signed.body()).unwrap());
    assert!(!format!("{issuer:?}").contains("key-01"));
    assert!(!format!("{signed:?}").contains("key-01"));
}

#[test]
fn receipt_rejects_wrong_key_and_unknown_algorithm_backend() {
    let key_id = KeyId::try_new("key-01").unwrap();
    let other = Ed25519ReceiptIssuer::from_seed(key_id.clone(), [10; 32]);
    let issuer = Ed25519ReceiptIssuer::from_seed(key_id.clone(), [9; 32]);
    let signed = issuer.issue_sync(body(HashAlgorithm::Sha256)).unwrap();
    let mut verifier = Ed25519ReceiptVerifier::new();
    verifier
        .insert_key(key_id, other.public_key_bytes())
        .unwrap();
    assert!(verifier.verify(&signed).is_err());

    #[cfg(not(feature = "blake3"))]
    {
        assert!(digest_for(HashAlgorithm::Blake3, b"data").is_err());
        let body_blake = body(HashAlgorithm::Blake3);
        let fake = SignedReceipt::from_signed(
            body_blake,
            SignatureSuiteId::Ed25519,
            KeyId::try_new("key-01").unwrap(),
            SignatureBytes::try_from_bytes(vec![0; 64]).unwrap(),
        );
        let mut verifier = Ed25519ReceiptVerifier::new();
        verifier
            .insert_key(KeyId::try_new("key-01").unwrap(), issuer.public_key_bytes())
            .unwrap();
        assert!(verifier.verify(&fake).is_err());
    }
}

#[test]
fn async_issue_port_works() {
    let key_id = KeyId::try_new("key-01").unwrap();
    let issuer = Ed25519ReceiptIssuer::from_seed(key_id.clone(), [9; 32]);
    let mut verifier = Ed25519ReceiptVerifier::new();
    verifier
        .insert_key(key_id, issuer.public_key_bytes())
        .unwrap();
    let mut future = issuer.issue(body(HashAlgorithm::Sha256));
    let waker = core::task::Waker::noop();
    let mut context = core::task::Context::from_waker(waker);
    let ready = future.as_mut().poll(&mut context);
    let core::task::Poll::Ready(Ok(signed)) = ready else {
        panic!("future da porta deve resolver imediatamente");
    };
    assert!(verifier.verify(&signed).is_ok());
}
