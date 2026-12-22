//! Orçamento de alocação do canônico de recibo: uma única alocação para o buffer CBOR.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "teste isolado de alocacao com fixture valida"
)]

use auth_auy::{
    ActionClaim, ActionId, ActorRefs, ActorSnapshot, Assurance, AssuranceLevel, AssuranceSource,
    DecisionSummary, Digest, EffectClass, HashAlgorithm, IdempotencyKey, PurposeId, ReceiptBody,
    ReceiptContext, ReceiptEvidence, ReceiptHeader, ResourceRef, ServiceId, SubjectId, TenantId,
    TenantScope, Timestamp,
};
use auth_auy_receipts::canonical_bytes;

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

fn body() -> ReceiptBody {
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
fn canonical_receipt_allocates_one_buffer() {
    let body = body();
    let _profiler = dhat::Profiler::builder().testing().build();
    let before = dhat::HeapStats::get();
    let canonical = canonical_bytes(&body);
    let after = dhat::HeapStats::get();
    assert!(!canonical.is_empty());
    assert_eq!(after.total_blocks.saturating_sub(before.total_blocks), 1);
    assert_eq!(after.total_bytes.saturating_sub(before.total_bytes), 512);
}
