//! Decisão `Confirm` só prossegue em rota consequente com ledger declarado.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::too_many_lines,
    clippy::panic,
    reason = "teste de integracao deterministico"
)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use auth_auy::{
    AccessContext, AccessRequest, AmrLedger, Assurance, AssuranceLevel, AssuranceSource,
    AuthEngine, AuthenticationMethod, AuthzPolicy, Decision, DenyAllPolicy, HumanSession,
    MemorySessionStore, ProviderKind, SessionId, SessionStore, SessionView, SubjectId, Timestamp,
    Validity, VerifiedIdentity,
};
use auth_auy_router::{
    AccessTable, Clock, ConfirmationMode, HttpAuthorizer, RouteAccess, RouteAccessParts, ScopeRule,
    SessionCookieName, SessionRuntime, StaticPolicyLoader,
};
use http::{HeaderMap, HeaderValue, Method, header::COOKIE};
use router_auy::authority::{AuthContext, Authorizer};
use router_auy::contract::{EffectClass as RouteEffectClass, OperationId};
use router_auy::error::RouteError;
use router_auy::prelude::*;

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

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_seconds(1_500)
    }
}

struct FixedPolicy(Decision);

impl AuthzPolicy for FixedPolicy {
    fn decide(&self, _context: &AccessContext, _request: &AccessRequest) -> Decision {
        self.0.clone()
    }
}

fn runtime(store: &Arc<MemorySessionStore>) -> SessionRuntime {
    let engine = AuthEngine::builder(store.clone())
        .policy(Arc::new(DenyAllPolicy::new()))
        .build();
    let cookie = SessionCookieName::try_new("__Host-session").unwrap();
    SessionRuntime::new(Arc::new(engine), cookie, Arc::new(FixedClock))
}

fn access() -> RouteAccess {
    RouteAccess::try_new(
        RouteAccessParts {
            action: "vehicles.view",
            resource: "vehicles",
            scope: ScopeRule::Global,
            audience: "api-vehicles",
            purpose: "consultar-frota",
        },
        AssuranceLevel::Aal1,
    )
    .unwrap()
}

#[test]
fn confirm_requires_consequential_route_and_ledger_mode() {
    let store = Arc::new(MemorySessionStore::new());
    block_on(store.save(&session())).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_static("__Host-session=session-0123456789"),
    );
    let policy = Decision::Confirm {
        effect: auth_auy::EffectClass::Consequential,
    };
    let authorizer = HttpAuthorizer::builder(
        runtime(&store),
        Arc::new(StaticPolicyLoader::new(Arc::new(FixedPolicy(
            policy.clone(),
        )))),
    )
    .access(
        AccessTable::builder()
            .route::<ReadRoute>(access())
            .unwrap()
            .build(),
    )
    .confirmation(ConfirmationMode::Required)
    .build()
    .unwrap();
    let method = Method::GET;
    let read = auth_context(
        OperationId::from_static("auth_test.read"),
        &method,
        "/test/read",
        &headers,
        RouteEffectClass::ReadOnly,
    );
    assert!(matches!(
        block_on(authorizer.decide(&read)),
        Err(RouteError::Forbidden)
    ));
    let consequential = auth_context(
        OperationId::from_static("auth_test.read"),
        &method,
        "/test/read",
        &headers,
        RouteEffectClass::Consequential,
    );
    assert!(block_on(authorizer.decide(&consequential)).is_ok());

    let absent = HttpAuthorizer::builder(
        runtime(&store),
        Arc::new(StaticPolicyLoader::new(Arc::new(FixedPolicy(policy)))),
    )
    .access(
        AccessTable::builder()
            .route::<ReadRoute>(access())
            .unwrap()
            .build(),
    )
    .confirmation(ConfirmationMode::Absent)
    .build()
    .unwrap();
    assert!(matches!(
        block_on(absent.decide(&consequential)),
        Err(RouteError::Forbidden)
    ));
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
