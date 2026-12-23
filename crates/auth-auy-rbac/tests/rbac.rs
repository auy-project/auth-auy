#![allow(missing_docs, reason = "harness de teste de integracao")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    reason = "testes deterministicos de RBAC com fixtures explicitas"
)]

use std::sync::Arc;

use auth_auy::{
    AccessContext, AccessRequest, ActionId, AmrEntry, AmrLedger, Assurance, AssuranceLevel,
    AssuranceSource, AuthenticationMethod, Authority, AuthzPolicy, Decision, DenyReason,
    EffectClass, HumanSession, ProofPurpose, ProviderKind, PurposeId, RequestTarget, ResourceRef,
    SessionId, SessionView, SubjectId, TenantId, TenantScope, Timestamp, Validity,
    VerifiedIdentity,
};
use auth_auy_rbac::{Grants, Permission, RbacPolicy, Role, RoleId};

fn permission(token: &str) -> Permission {
    Permission::try_new(token).unwrap()
}

fn role(id: &str, tokens: &[&str]) -> Role {
    let permissions = tokens.iter().map(|token| permission(token));
    Role::try_new(RoleId::try_new(id).unwrap(), permissions).unwrap()
}

fn tenant(id: &str) -> TenantId {
    TenantId::try_new(id).unwrap()
}

fn subject() -> SubjectId {
    SubjectId::try_new("subject-7f3a9c2d4e").unwrap()
}

fn context() -> AccessContext {
    let now = Timestamp::from_unix_seconds(1_700_000_000);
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
    let validity = Validity::try_new(now, Timestamp::from_unix_seconds(1_700_000_600)).unwrap();
    let session = SessionView::new(
        SessionId::try_new("session-0123456789").unwrap(),
        subject(),
        Assurance::new(AssuranceLevel::Aal2, AssuranceSource::Policy),
        ledger,
        validity,
    );
    let human = HumanSession::try_new(identity, session).unwrap();
    AccessContext::try_new(Authority::Human(human), None)
}

fn request(action: &str, scope: TenantScope) -> AccessRequest {
    let target = RequestTarget::try_new(
        ActionId::try_new(action).unwrap(),
        ResourceRef::try_new("billing:42").unwrap(),
        scope,
        auth_auy::DestinationId::try_new("api-billing").unwrap(),
        PurposeId::try_new("checkout").unwrap(),
    );
    AccessRequest::try_new(target, EffectClass::ReadOnly)
}

#[test]
fn permission_accepts_exact_module_action() {
    let parsed = permission("billing.read");
    assert_eq!(parsed.as_str(), "billing.read");
    assert_eq!(parsed.module(), "billing");
    assert_eq!(parsed.action(), "read");
    assert_eq!(parsed, permission("billing.read"));
    assert_ne!(parsed, permission("billing.write"));
}

#[test]
fn permission_rejects_invalid_shapes() {
    for token in [
        "",
        "billing",
        "billing.",
        ".read",
        "billing..read",
        "billing.read.extra",
        "billing read",
        "billing.read ",
        " billing.read",
        "billing.read\n",
        "billing/ré",
        "billing:read",
        "billing.read!",
    ] {
        assert!(
            Permission::try_new(token).is_err(),
            "token deveria ser rejeitado: {token:?}"
        );
    }

    let long_module = "a".repeat(64);
    let long_action = "b".repeat(63);
    let long_ok = format!("{long_module}.{long_action}");
    assert_eq!(long_ok.len(), 128);
    assert!(Permission::try_new(&long_ok).is_ok());

    let too_long = format!("{long_module}.{}", "b".repeat(64));
    assert_eq!(too_long.len(), 129);
    assert!(Permission::try_new(&too_long).is_err());
}

#[test]
fn role_id_validation_and_empty_role_rejected() {
    assert_eq!(
        RoleId::try_new("role.editor-1").unwrap().as_str(),
        "role.editor-1"
    );
    for invalid in ["", "role editor", "role:editor", "role/editor"] {
        assert!(
            RoleId::try_new(invalid).is_err(),
            "id invalido: {invalid:?}"
        );
    }
    let too_long = "r".repeat(65);
    assert!(RoleId::try_new(&too_long).is_err());
    assert!(Role::try_new(RoleId::try_new("empty").unwrap(), []).is_err());
}

#[test]
fn role_keeps_canonical_permission_order() {
    let role = role(
        "editor",
        &["billing.write", "billing.read", "billing.write"],
    );
    let tokens: Vec<&str> = role.permissions().iter().map(Permission::as_str).collect();
    assert_eq!(tokens, vec!["billing.read", "billing.write"]);
    assert_eq!(role.id().as_str(), "editor");
}

#[test]
fn grants_keep_global_and_tenant_scopes_isolated() {
    let read = permission("billing.read");
    let write = permission("billing.write");
    let tenant_a = tenant("tenant-a");
    let tenant_b = tenant("tenant-b");

    let grants = Grants::builder()
        .grant_global(read.clone())
        .grant_tenant(tenant_a.clone(), write.clone())
        .build();

    assert!(grants.allows(&TenantScope::Global, &read));
    assert!(!grants.allows(&TenantScope::Global, &write));
    assert!(!grants.allows(&TenantScope::Tenant(tenant_a.clone()), &read));
    assert!(grants.allows(&TenantScope::Tenant(tenant_a), &write));
    assert!(!grants.allows(&TenantScope::Tenant(tenant_b), &write));
    assert!(!Grants::empty().allows(&TenantScope::Global, &read));
}

#[test]
fn roles_can_be_granted_globally_and_per_tenant() {
    let read = permission("billing.read");
    let write = permission("billing.write");
    let viewer = role("viewer", &["billing.read"]);
    let editor = role("editor", &["billing.read", "billing.write"]);
    let tenant_a = tenant("tenant-a");
    let tenant_b = tenant("tenant-b");

    let global = Grants::builder().grant_role_global(&viewer).build();
    assert!(global.allows(&TenantScope::Global, &read));
    assert!(!global.allows(&TenantScope::Global, &write));
    assert!(!global.allows(&TenantScope::Tenant(tenant_a.clone()), &read));

    let scoped = Grants::builder()
        .grant_role_tenant(tenant_a.clone(), &editor)
        .build();
    assert!(!scoped.allows(&TenantScope::Global, &read));
    assert!(scoped.allows(&TenantScope::Tenant(tenant_a), &read));
    assert!(scoped.allows(&TenantScope::Tenant(tenant("tenant-a")), &write));
    assert!(!scoped.allows(&TenantScope::Tenant(tenant_b), &read));
}

fn policy() -> RbacPolicy {
    let read = permission("billing.read");
    let write = permission("billing.write");
    let tenant_a = tenant("tenant-a");
    let grants = Grants::builder()
        .grant_global(read)
        .grant_tenant(tenant_a, write)
        .build();
    RbacPolicy::new(grants)
}

#[test]
fn rbac_policy_permits_exact_permission_in_matching_scope() {
    let policy = policy();
    let context = context();
    assert_eq!(
        policy.decide(&context, &request("billing.read", TenantScope::Global)),
        Decision::Permit
    );
    assert_eq!(
        policy.decide(
            &context,
            &request("billing.write", TenantScope::Tenant(tenant("tenant-a")))
        ),
        Decision::Permit
    );
}

#[test]
fn rbac_policy_denies_absent_or_cross_scope_permission() {
    let policy = policy();
    let context = context();
    let denied = Decision::Deny {
        reason: DenyReason::PolicyDenied,
    };
    assert_eq!(
        policy.decide(&context, &request("billing.write", TenantScope::Global)),
        denied
    );
    assert_eq!(
        policy.decide(
            &context,
            &request("billing.read", TenantScope::Tenant(tenant("tenant-a")))
        ),
        denied
    );
    assert_eq!(
        policy.decide(
            &context,
            &request("billing.write", TenantScope::Tenant(tenant("tenant-b")))
        ),
        denied
    );
    assert_eq!(
        policy.decide(&context, &request("billing.delete", TenantScope::Global)),
        denied
    );
}

#[test]
fn rbac_policy_denies_invalid_action_token() {
    let policy = policy();
    let context = context();
    let denied = Decision::Deny {
        reason: DenyReason::PolicyDenied,
    };
    for action in [
        "billing",
        "billing:read",
        "billing.read.extra",
        "billing~read",
    ] {
        assert_eq!(
            policy.decide(&context, &request(action, TenantScope::Global)),
            denied,
            "acao invalida deveria negar fechado: {action:?}"
        );
    }
}

#[test]
fn rbac_policy_from_shared_uses_same_grants() {
    let grants = Arc::new(
        Grants::builder()
            .grant_global(permission("billing.read"))
            .build(),
    );
    let policy = RbacPolicy::from_shared(grants);
    let context = context();
    assert_eq!(
        policy.decide(&context, &request("billing.read", TenantScope::Global)),
        Decision::Permit
    );
    assert_eq!(
        policy.decide(&context, &request("billing.write", TenantScope::Global)),
        Decision::Deny {
            reason: DenyReason::PolicyDenied,
        }
    );
}
