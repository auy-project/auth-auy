//! Sessão expirada, revogada ou de época antiga falha fechado no adaptador.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    reason = "teste de integracao deterministico de ciclo de vida de sessao"
)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use auth_auy::{
    AmrLedger, Assurance, AssuranceLevel, AssuranceSource, AuthEngine, AuthenticationMethod,
    AuthzPolicy, Decision, DenyAllPolicy, HumanSession, MemorySessionStore, ProviderKind,
    SessionId, SessionStore, SessionView, SubjectId, Timestamp, Validity, VerifiedIdentity,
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

const SESSION_COOKIE: &str = "__Host-session";
const SESSION_ID: &str = "session-0123456789";

#[route(
    GET,
    "/test/read",
    "auth_test.read",
    auth = authenticated,
    cookie = session("__Host-session")
)]
#[derive(Deserialize)]
struct ReadRoute;

async fn read(_: Ctx<ReadRoute>) -> RouteResult {
    Ok(response::empty())
}

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_seconds(1_500)
    }
}

struct AtClock(Timestamp);

impl Clock for AtClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

struct FixedPolicy;

impl AuthzPolicy for FixedPolicy {
    fn decide(
        &self,
        _context: &auth_auy::AccessContext,
        _request: &auth_auy::AccessRequest,
    ) -> Decision {
        Decision::Permit
    }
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
        SessionId::try_new(SESSION_ID).unwrap(),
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

fn runtime(store: &Arc<MemorySessionStore>, clock: Arc<dyn Clock>) -> SessionRuntime {
    let engine = Arc::new(
        AuthEngine::builder(store.clone())
            .policy(Arc::new(DenyAllPolicy::new()))
            .build(),
    );
    let cookie = SessionCookieName::try_new(SESSION_COOKIE).unwrap();
    SessionRuntime::new(engine, cookie, clock)
}

fn authorizer(store: &Arc<MemorySessionStore>, clock: Arc<dyn Clock>) -> HttpAuthorizer {
    let access = AccessTable::builder()
        .route::<ReadRoute>(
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
            .unwrap(),
        )
        .unwrap()
        .build();
    HttpAuthorizer::builder(
        runtime(store, clock),
        Arc::new(StaticPolicyLoader::new(Arc::new(FixedPolicy))),
    )
    .access(access)
    .confirmation(ConfirmationMode::Absent)
    .build()
    .unwrap()
}

fn decide(authorizer: &HttpAuthorizer, headers: &HeaderMap) -> Result<(), RouteError> {
    let method = Method::GET;
    let context = AuthContext {
        operation: OperationId::from_static("auth_test.read"),
        method: &method,
        path: "/test/read",
        headers,
        client_ip: None,
        effect: RouteEffectClass::ReadOnly,
    };
    block_on(authorizer.decide(&context)).map(|_| ())
}

#[test]
fn expired_revoked_and_old_epoch_sessions_are_unauthenticated() {
    let expired_store = Arc::new(MemorySessionStore::new());
    let headers = store_with_session(&expired_store);
    let expired = authorizer(
        &expired_store,
        Arc::new(AtClock(Timestamp::from_unix_seconds(2_000))),
    );
    assert!(matches!(
        decide(&expired, &headers),
        Err(RouteError::Unauthenticated)
    ));

    let revoked_store = Arc::new(MemorySessionStore::new());
    let headers = store_with_session(&revoked_store);
    let engine = Arc::new(
        AuthEngine::builder(revoked_store.clone())
            .policy(Arc::new(DenyAllPolicy::new()))
            .build(),
    );
    let session_id = SessionId::try_new(SESSION_ID).unwrap();
    block_on(engine.revoke(&session_id)).unwrap();
    let revoked = authorizer(&revoked_store, Arc::new(FixedClock));
    assert!(matches!(
        decide(&revoked, &headers),
        Err(RouteError::Unauthenticated)
    ));

    let epoch_store = Arc::new(MemorySessionStore::new());
    block_on(epoch_store.invalidate_subject(&subject())).unwrap();
    let headers = store_with_session(&epoch_store);
    let stale = authorizer(&epoch_store, Arc::new(FixedClock));
    assert!(matches!(
        decide(&stale, &headers),
        Err(RouteError::Unauthenticated)
    ));
}
