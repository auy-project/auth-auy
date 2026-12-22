//! Prova o caminho ergonômico do `AuthEngine` com store em memória e fator determinístico.

#![cfg(feature = "std")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::excessive_nesting,
    clippy::missing_panics_doc,
    reason = "testes de integracao deterministicos com asserts e fixtures validas"
)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use auth_auy::{
    AccessRequest, ActionClaim, ActionId, ActorRefs, ActorSnapshot, AssuranceLevel, AuthEngine,
    AuthenticationMethod, BoxFuture, ChallengeHandle, ChallengeOffer, ChallengePresentation,
    Decision, DecisionSummary, DenyReason, DestinationId, Digest, EffectClass, EvidenceRef,
    FactorError, FactorProfile, FactorProof, FactorProofResult, HashAlgorithm, IdempotencyKey,
    MemorySessionStore, MethodSet, PolicyFn, ProofPurpose, ProviderKind, PurposeId, ReceiptBody,
    ReceiptContext, ReceiptEvidence, ReceiptHeader, RequestTarget, ResourceRef, SecondFactor,
    ServiceId, SessionId, SessionPolicy, StepUpAction, StepUpPolicy, StepUpProof, SubjectId,
    TenantId, TenantScope, Timestamp, VerifiedIdentity,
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

fn subject() -> SubjectId {
    SubjectId::try_new("subject-7f3a9c2d4e").unwrap()
}

fn identity(level: AssuranceLevel) -> VerifiedIdentity {
    VerifiedIdentity::from_provider_evidence(
        ProviderKind::Google,
        subject(),
        level,
        AuthenticationMethod::Federated,
        None,
    )
    .unwrap()
}

fn request(action: &str) -> AccessRequest {
    let target = RequestTarget::try_new(
        ActionId::try_new(action).unwrap(),
        ResourceRef::try_new("orders:42").unwrap(),
        TenantScope::Tenant(TenantId::try_new("tenant-a").unwrap()),
        DestinationId::try_new("api-orders").unwrap(),
        PurposeId::try_new("checkout").unwrap(),
    );
    AccessRequest::try_new(target, EffectClass::ReadOnly)
}

struct TestFactor;

impl SecondFactor for TestFactor {
    fn profile(&self) -> FactorProfile {
        FactorProfile::totp()
    }

    fn has_enrolled<'a>(
        &'a self,
        _identity: &'a VerifiedIdentity,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        Box::pin(async { Ok(true) })
    }

    fn begin<'a>(
        &'a self,
        _identity: &'a VerifiedIdentity,
        purpose: ProofPurpose,
    ) -> BoxFuture<'a, Result<ChallengeOffer, FactorError>> {
        Box::pin(async move {
            let handle = ChallengeHandle::try_new("challenge-0123456789")
                .map_err(|_| FactorError::Internal)?;
            let presentation = ChallengePresentation::try_new("{\"challenge\":\"demo\"}")
                .map_err(|_| FactorError::Internal)?;
            ChallengeOffer::try_new(
                handle,
                AuthenticationMethod::Totp,
                purpose,
                Timestamp::from_unix_seconds(500),
            )
            .map(|offer| offer.with_presentation(presentation))
            .map_err(|_| FactorError::Internal)
        })
    }

    fn verify<'a>(
        &'a self,
        _identity: &'a VerifiedIdentity,
        _handle: &'a ChallengeHandle,
        proof: FactorProof,
    ) -> BoxFuture<'a, Result<FactorProofResult, FactorError>> {
        Box::pin(async move {
            if proof.as_bytes().is_empty() {
                return Err(FactorError::InvalidProof);
            }
            let evidence =
                EvidenceRef::try_new("evidence-0123456789").map_err(|_| FactorError::Internal)?;
            FactorProofResult::try_new(
                AuthenticationMethod::Totp,
                AssuranceLevel::Aal2,
                Timestamp::from_unix_seconds(100),
                ProofPurpose::StepUp,
                evidence,
            )
            .map_err(|_| FactorError::Internal)
        })
    }
}

fn engine(store: Arc<MemorySessionStore>) -> AuthEngine {
    AuthEngine::builder(store)
        .policy(Arc::new(PolicyFn::new(|_context, request| {
            if request.target().action().as_str() == "orders:read" {
                Decision::Permit
            } else {
                Decision::Deny {
                    reason: DenyReason::PolicyDenied,
                }
            }
        })))
        .factor(Arc::new(TestFactor))
        .build()
}

fn assert_challenge_presentation(offer: &ChallengeOffer) {
    assert_eq!(
        offer.presentation().map(ChallengePresentation::as_str),
        Some("{\"challenge\":\"demo\"}")
    );
}

#[test]
fn engine_sign_in_authorize_step_up_and_revoke() {
    let store = Arc::new(MemorySessionStore::new());
    let engine = engine(store);
    let now = Timestamp::from_unix_seconds(100);
    let session_id = SessionId::try_new("session-0123456789").unwrap();
    let policy = SessionPolicy::new(auth_auy::Duration::from_secs(600));

    let signed = block_on(engine.sign_in(
        identity(AssuranceLevel::Aal1),
        session_id.clone(),
        &policy,
        now,
    ))
    .unwrap();
    assert_eq!(signed.session().subject(), &subject());
    assert_eq!(signed.session().assurance().level(), AssuranceLevel::Aal1);
    assert!(
        block_on(engine.authorize(&session_id, &request("orders:read"), now))
            .unwrap()
            .is_permit()
    );
    assert!(matches!(
        block_on(engine.authorize(&session_id, &request("orders:write"), now)).unwrap(),
        Decision::Deny {
            reason: DenyReason::PolicyDenied
        }
    ));

    let step_up = StepUpPolicy::new(
        AssuranceLevel::Aal2,
        auth_auy::Duration::from_secs(300),
        MethodSet::try_new(vec![AuthenticationMethod::Totp]).unwrap(),
    );
    let action = block_on(engine.require_step_up(&session_id, &step_up, now)).unwrap();
    let StepUpAction::Challenge { offer } = action else {
        return;
    };
    assert_challenge_presentation(&offer);
    let proof = StepUpProof::from_offer(&offer, FactorProof::transient_bytes(vec![1, 2, 3]));
    let updated = block_on(engine.complete_step_up(&session_id, proof, now)).unwrap();
    assert_eq!(updated.session().assurance().level(), AssuranceLevel::Aal2);
    assert!(
        updated
            .session()
            .amr()
            .has_method(AuthenticationMethod::Totp)
    );
    assert_eq!(
        block_on(engine.require_step_up(&session_id, &step_up, now)).unwrap(),
        StepUpAction::Satisfied
    );

    block_on(engine.revoke(&session_id)).unwrap();
    assert!(
        block_on(engine.active_session(&session_id, now))
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        block_on(engine.authorize(&session_id, &request("orders:read"), now)).unwrap(),
        Decision::Deny {
            reason: DenyReason::Unauthenticated
        }
    ));
}

#[test]
fn engine_expired_session_is_not_active_and_invalid_session_policy_fails() {
    let store = Arc::new(MemorySessionStore::new());
    let engine = engine(store);
    let now = Timestamp::from_unix_seconds(100);
    let session_id = SessionId::try_new("session-0123456789").unwrap();
    let policy = SessionPolicy::new(auth_auy::Duration::from_secs(10));
    block_on(engine.sign_in(
        identity(AssuranceLevel::Aal1),
        session_id.clone(),
        &policy,
        now,
    ))
    .unwrap();
    assert!(
        block_on(engine.active_session(&session_id, Timestamp::from_unix_seconds(109)))
            .unwrap()
            .is_some()
    );
    assert!(
        block_on(engine.active_session(&session_id, Timestamp::from_unix_seconds(110)))
            .unwrap()
            .is_none()
    );
    let zero = SessionPolicy::new(auth_auy::Duration::ZERO);
    assert!(
        block_on(engine.sign_in(
            identity(AssuranceLevel::Aal1),
            SessionId::try_new("session-9876543210").unwrap(),
            &zero,
            now
        ))
        .is_err()
    );
}

#[test]
fn receipt_builder_and_actor_from_session_are_ergonomic() {
    let store = Arc::new(MemorySessionStore::new());
    let engine = engine(store);
    let now = Timestamp::from_unix_seconds(100);
    let session_id = SessionId::try_new("session-0123456789").unwrap();
    let session = block_on(engine.sign_in(
        identity(AssuranceLevel::Aal2),
        session_id,
        &SessionPolicy::new(auth_auy::Duration::from_secs(600)),
        now,
    ))
    .unwrap();
    let actor = ActorSnapshot::from_human_session(&session, ActorRefs::new(None, None, None), None);
    let claim = ActionClaim::new(
        ActionId::try_new("orders:create").unwrap(),
        ResourceRef::try_new("orders:42").unwrap(),
        TenantScope::Tenant(TenantId::try_new("tenant-a").unwrap()),
        EffectClass::Mutating,
        PurposeId::try_new("checkout").unwrap(),
    );
    let context = ReceiptContext::new(
        now,
        IdempotencyKey::try_new("idem-0123456789").unwrap(),
        None,
        None,
    );
    let evidence = ReceiptEvidence::new(
        Digest::try_from_bytes(vec![5; 32]).unwrap(),
        DecisionSummary::Permit,
        context,
    );
    let header = ReceiptHeader::new(
        ServiceId::try_new("svc-orders").unwrap(),
        HashAlgorithm::Sha256,
    );
    let body = ReceiptBody::builder(header)
        .actor(actor)
        .claim(claim)
        .evidence(evidence)
        .build()
        .unwrap();
    assert_eq!(body.actor().subject(), &subject());
    assert_eq!(body.actor().assurance().level(), AssuranceLevel::Aal2);
    assert!(
        ReceiptBody::builder(ReceiptHeader::new(
            ServiceId::try_new("svc-orders").unwrap(),
            HashAlgorithm::Sha256
        ))
        .build()
        .is_err()
    );
}
