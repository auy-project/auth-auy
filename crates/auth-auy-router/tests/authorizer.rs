//! Integração do `HttpAuthorizer` com `router-auy`, RBAC e erros fechados.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::too_many_lines,
    reason = "testes de integracao deterministicos"
)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use auth_auy::{
    AccessContext, AccessRequest, AmrLedger, Assurance, AssuranceLevel, AssuranceSource,
    AuthEngine, AuthError, AuthenticationMethod, AuthzPolicy, BoxFuture, Decision, DenyAllPolicy,
    HumanSession, MemorySessionStore, ProviderKind, SessionId, SessionStore, SessionView,
    SubjectId, TenantId, Timestamp, Validity, VerifiedIdentity,
};
use auth_auy_rbac::{Grants, MemoryGrantStore, Permission, RbacPolicy};
use auth_auy_router::{
    AccessTable, Clock, ConfirmationMode, HttpAuthorizer, PolicyLoader, RbacPolicyLoader,
    RouteAccess, RouteAccessParts, ScopeRule, SessionCookieName, SessionRuntime,
    StaticPolicyLoader, TenantResolver,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header::COOKIE};
use router_auy::authority::{AuthContext, Authorizer};
use router_auy::contract::{EffectClass as RouteEffectClass, OperationId};
use router_auy::error::RouteError;
use router_auy::prelude::*;

const SESSION_COOKIE: &str = "__Host-session";

#[route(GET, "/test/read", "auth_test.read", auth = authenticated)]
#[derive(Deserialize)]
struct ReadRoute;

async fn read(_: Ctx<ReadRoute>) -> RouteResult {
    Ok(response::empty())
}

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

fn session() -> HumanSession {
    let now = Timestamp::from_unix_seconds(1_000);
    let identity = VerifiedIdentity::from_provider_evidence(
        ProviderKind::Google,
        subject(),
        AssuranceLevel::Aal2,
        AuthenticationMethod::Federated,
        None,
    )
    .unwrap();
    let view = SessionView::new(
        SessionId::try_new("session-0123456789").unwrap(),
        subject(),
        Assurance::new(AssuranceLevel::Aal2, AssuranceSource::Policy),
        AmrLedger::new(Some(now), Vec::new()),
        Validity::try_new(now, Timestamp::from_unix_seconds(2_000)).unwrap(),
    );
    HumanSession::try_new(identity, view).unwrap()
}

fn store_with_session(store: &Arc<MemorySessionStore>) -> HeaderMap {
    block_on(store.save(&session())).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_static("__Host-session=session-0123456789"),
    );
    headers
}

fn engine(store: &Arc<MemorySessionStore>) -> Arc<AuthEngine> {
    Arc::new(
        AuthEngine::builder(store.clone())
            .policy(Arc::new(DenyAllPolicy::new()))
            .build(),
    )
}

fn runtime(store: &Arc<MemorySessionStore>) -> SessionRuntime {
    let cookie = SessionCookieName::try_new(SESSION_COOKIE).unwrap();
    SessionRuntime::new(engine(store), cookie, Arc::new(FixedClock))
}

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_seconds(1_500)
    }
}

fn route_access(scope: ScopeRule, min_assurance: AssuranceLevel) -> RouteAccess {
    RouteAccess::try_new(
        RouteAccessParts {
            action: "vehicles.view",
            resource: "vehicles",
            scope,
            audience: "api-vehicles",
            purpose: "consultar-frota",
        },
        min_assurance,
    )
    .unwrap()
}

const fn auth_context<'a>(
    operation: OperationId,
    method: &'a Method,
    path: &'a str,
    headers: &'a HeaderMap,
    effect: RouteEffectClass,
) -> AuthContext<'a> {
    AuthContext {
        operation,
        method,
        path,
        headers,
        client_ip: None,
        effect,
    }
}

struct FixedPolicy(Decision);

impl AuthzPolicy for FixedPolicy {
    fn decide(&self, _context: &AccessContext, _request: &AccessRequest) -> Decision {
        self.0.clone()
    }
}

struct FailingPolicyLoader;

impl PolicyLoader for FailingPolicyLoader {
    fn load<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Arc<dyn AuthzPolicy>, AuthError>> {
        Box::pin(async move { Err(AuthError::unavailable("policy store")) })
    }
}

struct FixedTenant(Option<TenantId>);

impl TenantResolver for FixedTenant {
    fn active_tenant<'a>(
        &'a self,
        _subject: &'a SubjectId,
        _session: &'a SessionId,
    ) -> BoxFuture<'a, Result<Option<TenantId>, AuthError>> {
        Box::pin(async move { Ok(self.0.clone()) })
    }
}

#[test]
fn rbac_session_permit_and_deny_are_centralized_in_authorizer() {
    let store = Arc::new(MemorySessionStore::new());
    let headers = store_with_session(&store);
    let grants = Arc::new(MemoryGrantStore::new());
    grants
        .replace(
            subject(),
            Grants::builder()
                .grant_global(Permission::try_new("vehicles.view").unwrap())
                .build(),
        )
        .unwrap();
    let access = AccessTable::builder()
        .route::<ReadRoute>(route_access(ScopeRule::Global, AssuranceLevel::Aal1))
        .unwrap()
        .build();
    let authorizer =
        HttpAuthorizer::builder(runtime(&store), Arc::new(RbacPolicyLoader::new(grants)))
            .access(access)
            .confirmation(ConfirmationMode::Absent)
            .build()
            .unwrap();
    let method = Method::GET;
    let context = auth_context(
        OperationId::from_static("auth_test.read"),
        &method,
        "/test/read",
        &headers,
        RouteEffectClass::ReadOnly,
    );
    let authorization = block_on(authorizer.decide(&context)).unwrap();
    let principal = authorization
        .context::<auth_auy_router::HttpPrincipal>()
        .unwrap();
    assert_eq!(principal.subject(), &subject());
    assert_eq!(principal.assurance(), AssuranceLevel::Aal2);
    assert!(!format!("{principal:?}").contains(subject().as_str()));

    let empty_grants = Arc::new(MemoryGrantStore::new());
    let denied = HttpAuthorizer::builder(
        runtime(&store),
        Arc::new(RbacPolicyLoader::new(empty_grants)),
    )
    .access(
        AccessTable::builder()
            .route::<ReadRoute>(route_access(ScopeRule::Global, AssuranceLevel::Aal1))
            .unwrap()
            .build(),
    )
    .confirmation(ConfirmationMode::Absent)
    .build()
    .unwrap();
    assert!(matches!(
        block_on(denied.decide(&context)),
        Err(RouteError::Forbidden)
    ));
}

#[test]
fn tenant_scope_requires_resolver_and_isolates_grants() {
    let store = Arc::new(MemorySessionStore::new());
    let headers = store_with_session(&store);
    let tenant = TenantId::try_new("tenant-a").unwrap();
    let grants = Arc::new(MemoryGrantStore::new());
    grants
        .replace(
            subject(),
            Grants::builder()
                .grant_tenant(
                    tenant.clone(),
                    Permission::try_new("vehicles.view").unwrap(),
                )
                .build(),
        )
        .unwrap();
    let table = AccessTable::builder()
        .route::<ReadRoute>(route_access(ScopeRule::Tenant, AssuranceLevel::Aal1))
        .unwrap()
        .build();
    let missing = HttpAuthorizer::builder(
        runtime(&store),
        Arc::new(RbacPolicyLoader::new(grants.clone())),
    )
    .access(table.clone())
    .confirmation(ConfirmationMode::Absent)
    .build();
    assert!(matches!(
        missing,
        Err(auth_auy_router::ConfigError::MissingTenantResolver)
    ));

    let authorizer =
        HttpAuthorizer::builder(runtime(&store), Arc::new(RbacPolicyLoader::new(grants)))
            .access(table)
            .confirmation(ConfirmationMode::Absent)
            .tenant_resolver(Arc::new(FixedTenant(Some(tenant))))
            .build()
            .unwrap();
    let method = Method::GET;
    let context = auth_context(
        OperationId::from_static("auth_test.read"),
        &method,
        "/test/read",
        &headers,
        RouteEffectClass::ReadOnly,
    );
    assert!(block_on(authorizer.decide(&context)).is_ok());

    let resolver = HttpAuthorizer::builder(
        runtime(&store),
        Arc::new(StaticPolicyLoader::new(Arc::new(RbacPolicy::new(
            Grants::empty(),
        )))),
    )
    .access(
        AccessTable::builder()
            .route::<ReadRoute>(route_access(ScopeRule::Tenant, AssuranceLevel::Aal1))
            .unwrap()
            .build(),
    )
    .confirmation(ConfirmationMode::Absent)
    .tenant_resolver(Arc::new(FixedTenant(None)))
    .build()
    .unwrap();
    assert!(matches!(
        block_on(resolver.decide(&context)),
        Err(RouteError::Forbidden)
    ));
}

#[test]
fn session_absence_assurance_and_decision_mapping_fail_closed() {
    let store = Arc::new(MemorySessionStore::new());
    let empty_headers = HeaderMap::new();
    let access = AccessTable::builder()
        .route::<ReadRoute>(route_access(ScopeRule::Global, AssuranceLevel::Aal1))
        .unwrap()
        .build();
    let authorizer = HttpAuthorizer::builder(
        runtime(&store),
        Arc::new(StaticPolicyLoader::new(Arc::new(FixedPolicy(
            Decision::Permit,
        )))),
    )
    .access(access.clone())
    .confirmation(ConfirmationMode::Absent)
    .build()
    .unwrap();
    let method = Method::GET;
    let no_cookie = auth_context(
        OperationId::from_static("auth_test.read"),
        &method,
        "/test/read",
        &empty_headers,
        RouteEffectClass::ReadOnly,
    );
    assert!(matches!(
        block_on(authorizer.decide(&no_cookie)),
        Err(RouteError::Unauthenticated)
    ));

    let headers = store_with_session(&store);
    let invalid_headers = HeaderMap::from_iter([(
        COOKIE,
        HeaderValue::from_static("__Host-session=invalid@cookie"),
    )]);
    let invalid = auth_context(
        OperationId::from_static("auth_test.read"),
        &method,
        "/test/read",
        &invalid_headers,
        RouteEffectClass::ReadOnly,
    );
    assert!(matches!(
        block_on(authorizer.decide(&invalid)),
        Err(RouteError::Unauthenticated)
    ));
    let requiring_aal2 = HttpAuthorizer::builder(
        runtime(&store),
        Arc::new(StaticPolicyLoader::new(Arc::new(FixedPolicy(
            Decision::Permit,
        )))),
    )
    .access(
        AccessTable::builder()
            .route::<ReadRoute>(route_access(ScopeRule::Global, AssuranceLevel::Aal3))
            .unwrap()
            .build(),
    )
    .confirmation(ConfirmationMode::Absent)
    .build()
    .unwrap();
    let context = auth_context(
        OperationId::from_static("auth_test.read"),
        &method,
        "/test/read",
        &headers,
        RouteEffectClass::ReadOnly,
    );
    assert!(matches!(
        block_on(requiring_aal2.decide(&context)),
        Err(RouteError::StepUpRequired)
    ));

    for (decision, expected) in [
        (
            Decision::Deny {
                reason: auth_auy::DenyReason::PolicyDenied,
            },
            "forbidden",
        ),
        (
            Decision::StepUp {
                policy: auth_auy::StepUpPolicy::new(
                    AssuranceLevel::Aal2,
                    auth_auy::Duration::from_secs(60),
                    auth_auy::MethodSet::try_new(vec![AuthenticationMethod::Totp]).unwrap(),
                ),
            },
            "step_up",
        ),
        (
            Decision::RequireEnrollment {
                factors: auth_auy::FactorSet::try_new(vec![AuthenticationMethod::Totp]).unwrap(),
            },
            "enrollment",
        ),
        (
            Decision::Review {
                reason: auth_auy::ReviewReason::Policy,
            },
            "review",
        ),
    ] {
        let step = HttpAuthorizer::builder(
            runtime(&store),
            Arc::new(StaticPolicyLoader::new(Arc::new(FixedPolicy(decision)))),
        )
        .access(access.clone())
        .confirmation(ConfirmationMode::Absent)
        .build()
        .unwrap();
        let result = block_on(step.decide(&context));
        match expected {
            "step_up" => assert!(matches!(result, Err(RouteError::StepUpRequired))),
            "enrollment" => assert!(matches!(result, Err(RouteError::EnrollmentRequired))),
            "review" => assert!(matches!(result, Err(RouteError::ReviewRequired))),
            _ => assert!(matches!(result, Err(RouteError::Forbidden))),
        }
    }
}

#[test]
fn unavailable_policy_is_service_unavailable() {
    let store = Arc::new(MemorySessionStore::new());
    let headers = store_with_session(&store);
    let access = AccessTable::builder()
        .route::<ReadRoute>(route_access(ScopeRule::Global, AssuranceLevel::Aal1))
        .unwrap()
        .build();
    let authorizer = HttpAuthorizer::builder(runtime(&store), Arc::new(FailingPolicyLoader))
        .access(access)
        .confirmation(ConfirmationMode::Absent)
        .build()
        .unwrap();
    let method = Method::GET;
    let context = auth_context(
        OperationId::from_static("auth_test.read"),
        &method,
        "/test/read",
        &headers,
        RouteEffectClass::ReadOnly,
    );
    let error = block_on(authorizer.decide(&context)).unwrap_err();
    assert_eq!(error.code(), "auth.unavailable");
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
}
