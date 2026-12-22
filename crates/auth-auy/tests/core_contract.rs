#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::missing_panics_doc,
    reason = "testes de contrato usam asserts e dados deterministicos"
)]

use auth_auy::{
    AccessContext, AccessRequest, ActionClaim, ActionId, AgentId, AmrEntry, AmrLedger, Assurance,
    AssuranceLevel, AssuranceSource, AuthenticationMethod, Authority, AuthzPolicy,
    ConfirmationAcceptance, ConfirmationId, ConfirmationPolicy, CurrencyCode, Decision,
    DelegationGrant, DelegationParties, DelegationPolicy, DenyAllPolicy, DenyReason, Digest,
    Duration, EffectClass, FactorProfile, FactorSet, GrantScope, HardeningDecision,
    HardeningPolicy, HardeningState, HashAlgorithm, HumanSession, IdempotencyKey, Lang,
    MandatePolicy, MandateScope, MandateTerms, MethodSet, Money, ProofPurpose, ProviderKind,
    PurposeId, ReceiptBody, ReceiptContext, ReceiptEvidence, ReceiptHeader, ReceiptId,
    RequestTarget, ResourceRef, RevocationRef, RiskAction, RiskPolicy, RiskSignal, RiskSignalKind,
    RiskThresholds, Scope, Scopes, ServiceId, SessionId, SessionState, SessionStatus, SessionView,
    StepUpOutcome, StepUpPolicy, SubjectId, TenantId, TenantScope, Timestamp, Validity,
    VerifiedDelegation, VerifiedIdentity, VerifiedMandate,
};

fn subject() -> SubjectId {
    SubjectId::try_new("subject-7f3a9c2d4e").unwrap()
}

fn action() -> ActionId {
    ActionId::try_new("orders:read").unwrap()
}

fn resource() -> ResourceRef {
    ResourceRef::try_new("orders:42").unwrap()
}

fn tenant() -> TenantScope {
    TenantScope::Tenant(TenantId::try_new("tenant-a").unwrap())
}

fn audience() -> auth_auy::DestinationId {
    auth_auy::DestinationId::try_new("api-orders").unwrap()
}

fn purpose() -> PurposeId {
    PurposeId::try_new("checkout").unwrap()
}

fn human_session(now: Timestamp) -> HumanSession {
    let identity = VerifiedIdentity::from_provider_evidence(
        ProviderKind::Google,
        subject(),
        AssuranceLevel::Aal2,
        AuthenticationMethod::Federated,
        None,
    )
    .unwrap();
    let entry = AmrEntry::new(
        AuthenticationMethod::WebAuthn,
        AssuranceLevel::Aal2,
        now,
        ProofPurpose::Login,
    )
    .unwrap();
    let ledger = AmrLedger::new(Some(now), vec![entry]);
    let validity = Validity::try_new(
        now,
        Timestamp::from_unix_seconds(now.as_unix_seconds() + 600),
    )
    .unwrap();
    let session = SessionView::new(
        SessionId::try_new("session-0123456789").unwrap(),
        subject(),
        Assurance::new(AssuranceLevel::Aal2, AssuranceSource::Policy),
        ledger,
        validity,
    );
    HumanSession::try_new(identity, session).unwrap()
}

#[test]
fn step_up_freshness_inclusive() {
    let entry = AmrEntry::new(
        AuthenticationMethod::Totp,
        AssuranceLevel::Aal2,
        Timestamp::from_unix_seconds(100),
        ProofPurpose::Login,
    )
    .unwrap();
    let ledger = AmrLedger::new(Some(Timestamp::from_unix_seconds(100)), vec![entry]);
    let methods = MethodSet::try_new(vec![AuthenticationMethod::Totp]).unwrap();
    let policy = StepUpPolicy::new(AssuranceLevel::Aal2, Duration::from_secs(300), methods);
    let profiles = [FactorProfile::totp()];
    let skew = Duration::from_secs(5);
    assert_eq!(
        policy.evaluate(&ledger, Timestamp::from_unix_seconds(399), &profiles, skew),
        StepUpOutcome::Satisfied
    );
    assert!(
        !policy
            .evaluate(&ledger, Timestamp::from_unix_seconds(400), &profiles, skew)
            .is_satisfied()
    );
    let zero = StepUpPolicy::new(
        AssuranceLevel::Aal2,
        Duration::ZERO,
        MethodSet::try_new(vec![AuthenticationMethod::Totp]).unwrap(),
    );
    assert!(
        !zero
            .evaluate(&ledger, Timestamp::from_unix_seconds(100), &profiles, skew)
            .is_satisfied()
    );
}

#[test]
fn step_up_auth_time_missing_fails_closed() {
    let entry = AmrEntry::new(
        AuthenticationMethod::Totp,
        AssuranceLevel::Aal2,
        Timestamp::from_unix_seconds(100),
        ProofPurpose::Login,
    )
    .unwrap();
    let ledger = AmrLedger::new(None, vec![entry]);
    let policy = StepUpPolicy::new(
        AssuranceLevel::Aal2,
        Duration::from_secs(300),
        MethodSet::try_new(vec![AuthenticationMethod::Totp]).unwrap(),
    );
    let outcome = policy.evaluate(
        &ledger,
        Timestamp::from_unix_seconds(150),
        &[FactorProfile::totp()],
        Duration::from_secs(5),
    );
    assert!(matches!(
        outcome,
        StepUpOutcome::Denied {
            reason: DenyReason::AuthTimeMissing
        }
    ));
}

#[test]
fn step_up_recovery_code_not_accepted_by_default() {
    let entry = AmrEntry::new(
        AuthenticationMethod::RecoveryCode,
        AssuranceLevel::Aal2,
        Timestamp::from_unix_seconds(100),
        ProofPurpose::StepUp,
    )
    .unwrap();
    let ledger = AmrLedger::new(Some(Timestamp::from_unix_seconds(100)), vec![entry]);
    let policy = StepUpPolicy::new(
        AssuranceLevel::Aal2,
        Duration::from_secs(300),
        MethodSet::try_new(vec![AuthenticationMethod::RecoveryCode]).unwrap(),
    );
    let outcome = policy.evaluate(
        &ledger,
        Timestamp::from_unix_seconds(150),
        &[FactorProfile::recovery_code_default()],
        Duration::from_secs(5),
    );
    assert!(!outcome.is_satisfied());
    let explicit = policy.evaluate(
        &ledger,
        Timestamp::from_unix_seconds(150),
        &[FactorProfile::recovery_code_explicit_step_up()],
        Duration::from_secs(5),
    );
    assert!(explicit.is_satisfied());
}

#[test]
fn step_up_no_downgrade_after_factor_added() {
    let entry = AmrEntry::new(
        AuthenticationMethod::Password,
        AssuranceLevel::Aal1,
        Timestamp::from_unix_seconds(100),
        ProofPurpose::Login,
    )
    .unwrap();
    let ledger = AmrLedger::new(Some(Timestamp::from_unix_seconds(100)), vec![entry]);
    let policy = StepUpPolicy::new(
        AssuranceLevel::Aal2,
        Duration::from_secs(300),
        MethodSet::try_new(vec![
            AuthenticationMethod::Password,
            AuthenticationMethod::Totp,
        ])
        .unwrap(),
    );
    let outcome = policy.evaluate(
        &ledger,
        Timestamp::from_unix_seconds(150),
        &[FactorProfile::password(), FactorProfile::totp()],
        Duration::from_secs(5),
    );
    assert!(!outcome.is_satisfied());
}

#[test]
fn step_up_future_proof_rejected_and_not_configured() {
    let entry = AmrEntry::new(
        AuthenticationMethod::Totp,
        AssuranceLevel::Aal2,
        Timestamp::from_unix_seconds(200),
        ProofPurpose::Login,
    )
    .unwrap();
    let ledger = AmrLedger::new(Some(Timestamp::from_unix_seconds(100)), vec![entry]);
    let policy = StepUpPolicy::new(
        AssuranceLevel::Aal2,
        Duration::from_secs(300),
        MethodSet::try_new(vec![AuthenticationMethod::Totp]).unwrap(),
    );
    assert!(matches!(
        policy.evaluate(
            &ledger,
            Timestamp::from_unix_seconds(100),
            &[FactorProfile::totp()],
            Duration::from_secs(5)
        ),
        StepUpOutcome::Denied {
            reason: DenyReason::FutureProof
        }
    ));
    assert_eq!(
        policy.evaluate(
            &ledger,
            Timestamp::from_unix_seconds(100),
            &[],
            Duration::from_secs(5)
        ),
        StepUpOutcome::NotConfigured
    );
}

#[test]
fn hardening_rejects_before_kdf() {
    let policy = HardeningPolicy::recommended().unwrap();
    assert_eq!(
        policy.admit(HardeningState::new(policy.max_attempts(), 0, 0, 0)),
        HardeningDecision::Locked
    );
    assert_eq!(
        policy.admit(HardeningState::new(0, policy.max_in_flight(), 0, 0)),
        HardeningDecision::Busy
    );
    assert_eq!(
        policy.admit(HardeningState::new(
            0,
            policy.max_in_flight(),
            policy.queue_limit(),
            0
        )),
        HardeningDecision::Throttled
    );
    assert_eq!(
        policy.admit(HardeningState::new(1, 0, 0, 1)),
        HardeningDecision::Allowed
    );
}

#[test]
fn risk_only_raises_requirement() {
    let policy = RiskPolicy::new(RiskThresholds::try_new(10, 20, 30, 40).unwrap());
    let source = auth_auy::EvidenceRef::try_new("evidence-1").unwrap();
    let clean = policy.evaluate(&[], AssuranceLevel::Aal3);
    assert_eq!(clean.action(), RiskAction::Continue);
    assert_eq!(clean.required_assurance(), AssuranceLevel::Aal3);
    let signal = RiskSignal::new(RiskSignalKind::NewDevice, 35, source);
    let assessed = policy.evaluate(&[signal], AssuranceLevel::Aal1);
    assert_eq!(assessed.action(), RiskAction::Deny);
    assert!(assessed.required_assurance() >= AssuranceLevel::Aal1);
    assert!(!assessed.action().as_str().is_empty());
}

#[test]
fn authz_deny_by_default_and_non_permit_decisions() {
    let policy = DenyAllPolicy::new();
    let context = AccessContext::try_new(
        Authority::Human(human_session(Timestamp::from_unix_seconds(100))),
        None,
    );
    let target = RequestTarget::try_new(action(), resource(), tenant(), audience(), purpose());
    let request = AccessRequest::try_new(target, EffectClass::ReadOnly);
    assert!(matches!(
        policy.decide(&context, &request),
        Decision::Deny {
            reason: DenyReason::PolicyDenied
        }
    ));
    let step_up = Decision::StepUp {
        policy: StepUpPolicy::new(
            AssuranceLevel::Aal2,
            Duration::from_secs(300),
            MethodSet::try_new(vec![AuthenticationMethod::Totp]).unwrap(),
        ),
    };
    assert!(!step_up.is_permit());
    assert!(
        !Decision::RequireEnrollment {
            factors: FactorSet::try_new(vec![AuthenticationMethod::Totp]).unwrap(),
        }
        .is_permit()
    );
    assert!(
        !Decision::Confirm {
            effect: EffectClass::Consequential
        }
        .is_permit()
    );
}

#[test]
fn delegation_and_mandate_validation() {
    let now = Timestamp::from_unix_seconds(100);
    let validity = Validity::try_new(now, Timestamp::from_unix_seconds(500)).unwrap();
    let scope = GrantScope::new(
        Scopes::try_new(vec![Scope::try_new("orders:read").unwrap()]).unwrap(),
        audience(),
        purpose(),
        tenant(),
        None,
    );
    let parties = DelegationParties::new(subject(), AgentId::try_new("agent-01").unwrap());
    let grant = DelegationGrant::new(parties, scope, validity);
    let verified = VerifiedDelegation::from_verified(
        grant,
        RevocationRef::from_epoch(1),
        Assurance::new(AssuranceLevel::Aal2, AssuranceSource::Policy),
    );
    let context = AccessContext::try_new(Authority::Delegated(verified), None);
    let request = AccessRequest::try_new(
        RequestTarget::try_new(action(), resource(), tenant(), audience(), purpose()),
        EffectClass::ReadOnly,
    );
    assert_eq!(
        DelegationPolicy::new().validate(&context, &request, now, RevocationRef::from_epoch(1)),
        Ok(())
    );
    assert_eq!(
        DelegationPolicy::new().validate(&context, &request, now, RevocationRef::from_epoch(2)),
        Err(DenyReason::Revoked)
    );
    assert!(
        DelegationPolicy::new()
            .validate(
                &context,
                &request,
                Timestamp::from_unix_seconds(500),
                RevocationRef::from_epoch(1)
            )
            .is_err()
    );

    let issuer = ServiceId::try_new("svc-billing").unwrap();
    let money = Money::try_new(500, CurrencyCode::try_new("BRL").unwrap());
    let terms = MandateTerms::new(
        money,
        MandateScope::new(
            Scopes::try_new(vec![Scope::try_new("orders:read").unwrap()]).unwrap(),
            audience(),
            purpose(),
            tenant(),
        ),
        Timestamp::from_unix_seconds(500),
    );
    let mandate = VerifiedMandate::from_verified(issuer.clone(), terms);
    let context_with_mandate =
        AccessContext::try_new(Authority::Human(human_session(now)), Some(mandate));
    let mandate_policy =
        MandatePolicy::try_new(issuer, CurrencyCode::try_new("BRL").unwrap(), 1000).unwrap();
    assert_eq!(
        mandate_policy.validate(&context_with_mandate, &request, now),
        Ok(())
    );
}

#[test]
fn confirmation_requires_human_fresh_assurance() {
    let now = Timestamp::from_unix_seconds(100);
    let human = human_session(now);
    let context = AccessContext::try_new(Authority::Human(human), None);
    let id = ConfirmationId::try_new("confirm-0123456789").unwrap();
    let policy = ConfirmationPolicy::new(AssuranceLevel::Aal2, Duration::from_secs(300));
    let accepted = ConfirmationAcceptance::try_accept(
        &context,
        EffectClass::Consequential,
        &id,
        &policy,
        Timestamp::from_unix_seconds(150),
    )
    .unwrap();
    assert_eq!(accepted.effect(), EffectClass::Consequential);
    assert!(
        ConfirmationAcceptance::try_accept(&context, EffectClass::Mutating, &id, &policy, now,)
            .is_err()
    );
}

#[test]
fn errors_no_secret_in_hint_and_redacted_debug() {
    let error = auth_auy::AuthError::new("auth.test", "falha", "cargo test")
        .with_hint("tente novamente sem repetir o segredo");
    assert!(!format!("{error}").contains("secret"));
    let handle = auth_auy::ChallengeHandle::try_new("handle-0123456789").unwrap();
    assert_eq!(format!("{handle:?}"), "ChallengeHandle(<redacted>)");
    let bytes = auth_auy::SignatureBytes::try_from_bytes(vec![1; 64]).unwrap();
    assert_eq!(format!("{bytes:?}"), "SignatureBytes(<redacted>)");
}

#[test]
fn semantic_auth_states_exhaustive_core() {
    assert_eq!(SessionState::ALL.len(), 5);
    let tokens: Vec<_> = SessionState::ALL
        .iter()
        .map(|state| state.as_str())
        .collect();
    assert!(tokens.contains(&"locked"));
    assert!(tokens.contains(&"expiring"));
    assert!(tokens.contains(&"expired"));
    assert!(tokens.contains(&"recovery-available"));
    assert!(tokens.contains(&"logged-out"));
    assert!(
        SessionState::ALL
            .iter()
            .all(|state| !state.accessible_label().is_empty())
    );
    assert_eq!(Lang::try_new("pt-BR").unwrap().as_str(), "pt-BR");
    assert!(Lang::try_new("").is_err());
    let session = SessionView::new(
        SessionId::try_new("session-0123456789").unwrap(),
        subject(),
        Assurance::new(AssuranceLevel::Aal2, AssuranceSource::Policy),
        AmrLedger::new(Some(Timestamp::from_unix_seconds(100)), Vec::new()),
        Validity::try_new(
            Timestamp::from_unix_seconds(100),
            Timestamp::from_unix_seconds(200),
        )
        .unwrap(),
    );
    assert!(session.is_active_at(Timestamp::from_unix_seconds(150)));
    assert!(
        !session
            .with_status(SessionStatus::Revoked)
            .is_active_at(Timestamp::from_unix_seconds(150))
    );
}

#[test]
fn receipt_core_has_no_payload_and_redacts_debug() {
    let now = Timestamp::from_unix_seconds(100);
    let header = ReceiptHeader::new(
        ServiceId::try_new("svc-orders").unwrap(),
        HashAlgorithm::Sha256,
    );
    let actor = auth_auy::ActorSnapshot::try_new(
        subject(),
        auth_auy::ActorRefs::new(None, None, None),
        Assurance::new(AssuranceLevel::Aal2, AssuranceSource::Policy),
        None,
    );
    let claim = ActionClaim::new(
        action(),
        resource(),
        tenant(),
        EffectClass::Mutating,
        purpose(),
    );
    let digest = Digest::try_from_bytes(vec![7; 32]).unwrap();
    let context = ReceiptContext::new(
        now,
        IdempotencyKey::try_new("idem-0123456789").unwrap(),
        None,
        None,
    );
    let evidence = ReceiptEvidence::new(digest, auth_auy::DecisionSummary::Permit, context);
    let body = ReceiptBody::try_new(header, actor, claim, evidence);
    assert_eq!(body.operation(), &action());
    assert_eq!(body.resource(), &resource());
    assert_eq!(body.tenant(), tenant());
    assert_eq!(body.effect(), EffectClass::Mutating);
    assert!(format!("{body:?}").contains("ReceiptBody"));
    let parent = ReceiptId::from_canonical_digest(
        HashAlgorithm::Sha256,
        Digest::try_from_bytes(vec![9; 32]).unwrap(),
    );
    assert_eq!(parent.algorithm(), HashAlgorithm::Sha256);
}
