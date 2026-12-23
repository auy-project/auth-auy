//! Validação de manifesto da tabela de acesso contra o registry fechado do router.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::too_many_lines,
    clippy::panic,
    reason = "testes deterministicos de manifesto"
)]

use std::sync::Arc;

use auth_auy::AssuranceLevel;
use auth_auy_router::{
    AccessTable, ConfirmationMode, HttpAuthorizer, ManifestError, PolicyLoader, RouteAccess,
    RouteAccessParts, ScopeRule, SessionCookieName, SessionRuntime, StaticPolicyLoader,
};
use router_auy::authority::CsrfConfig;
use router_auy::contract::OperationId;
use router_auy::prelude::*;

const CSRF_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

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

#[route(
    GET,
    "/test/other",
    "auth_test.other",
    auth = authenticated,
    cookie = session("__Host-session")
)]
#[derive(Deserialize)]
struct OtherRoute;

async fn other(_: Ctx<OtherRoute>) -> RouteResult {
    Ok(response::empty())
}

#[route(GET, "/test/public", "auth_test.public", auth = public)]
#[derive(Deserialize)]
struct PublicRoute;

async fn public(_: Ctx<PublicRoute>) -> RouteResult {
    Ok(response::empty())
}

#[route(
    GET,
    "/test/missing-cookie",
    "auth_test.missing_cookie",
    auth = authenticated
)]
#[derive(Deserialize)]
struct MissingCookieRoute;

async fn missing_cookie(_: Ctx<MissingCookieRoute>) -> RouteResult {
    Ok(response::empty())
}

#[route(
    GET,
    "/test/wrong-cookie",
    "auth_test.wrong_cookie",
    auth = authenticated,
    cookie = session("__Host-outro")
)]
#[derive(Deserialize)]
struct WrongCookieRoute;

async fn wrong_cookie(_: Ctx<WrongCookieRoute>) -> RouteResult {
    Ok(response::empty())
}

fn route_access() -> RouteAccess {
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

fn app(authorizer: Arc<HttpAuthorizer>) -> App {
    scope! {
        state: (),
        with: [
            with_authorizer(authorizer),
            with_auth_challenge("Bearer realm=\"test\""),
            with_csrf(CsrfConfig::new(
                CSRF_SECRET.to_vec(),
                "__Host-session",
            )),
        ],
        routes: [ReadRoute, OtherRoute, PublicRoute],
    }
    .finish()
    .unwrap()
}

fn missing_cookie_app(authorizer: Arc<HttpAuthorizer>) -> App {
    scope! {
        state: (),
        with: [
            with_authorizer(authorizer),
            with_auth_challenge("Bearer realm=\"test\""),
            with_csrf(CsrfConfig::new(
                CSRF_SECRET.to_vec(),
                "__Host-session",
            )),
        ],
        routes: [MissingCookieRoute],
    }
    .finish()
    .unwrap()
}

fn wrong_cookie_app(authorizer: Arc<HttpAuthorizer>) -> App {
    scope! {
        state: (),
        with: [
            with_authorizer(authorizer),
            with_auth_challenge("Bearer realm=\"test\""),
            with_csrf(CsrfConfig::new(
                CSRF_SECRET.to_vec(),
                "__Host-session",
            )),
        ],
        routes: [WrongCookieRoute],
    }
    .finish()
    .unwrap()
}

fn runtime(store: Arc<auth_auy::MemorySessionStore>) -> SessionRuntime {
    let engine = Arc::new(
        auth_auy::AuthEngine::builder(store)
            .policy(Arc::new(auth_auy::DenyAllPolicy::new()))
            .build(),
    );
    let cookie = SessionCookieName::try_new("__Host-session").unwrap();
    SessionRuntime::new(engine, cookie, Arc::new(auth_auy_router::SystemClock))
}

fn loader() -> Arc<dyn PolicyLoader> {
    Arc::new(StaticPolicyLoader::new(Arc::new(
        auth_auy::DenyAllPolicy::new(),
    )))
}

#[test]
fn manifest_binding_rejects_missing_extra_and_duplicate_rules() {
    let store = Arc::new(auth_auy::MemorySessionStore::new());
    let runtime = runtime(store);
    let loader = loader();
    let authorizer = Arc::new(
        HttpAuthorizer::builder(runtime, loader)
            .access(AccessTable::builder().build())
            .confirmation(ConfirmationMode::Absent)
            .build()
            .unwrap(),
    );
    let app = app(authorizer);

    let missing = AccessTable::builder()
        .route::<ReadRoute>(route_access())
        .unwrap()
        .build();
    assert_eq!(
        missing.bind_app(&app),
        Err(ManifestError::UnmappedOperation(OperationId::from_static(
            "auth_test.other"
        )))
    );

    let duplicate = AccessTable::builder()
        .route::<ReadRoute>(route_access())
        .unwrap()
        .route::<ReadRoute>(route_access());
    assert!(matches!(duplicate, Err(ManifestError::DuplicateAccess(_))));

    let complete = AccessTable::builder()
        .route::<ReadRoute>(route_access())
        .unwrap()
        .route::<OtherRoute>(route_access())
        .unwrap()
        .build();
    assert_eq!(complete.bind_app(&app), Ok(()));

    let with_public = AccessTable::builder()
        .route::<ReadRoute>(route_access())
        .unwrap()
        .route::<OtherRoute>(route_access())
        .unwrap()
        .route::<PublicRoute>(route_access())
        .unwrap()
        .build();
    assert_eq!(
        with_public.bind_app(&app),
        Err(ManifestError::UnexpectedRule(OperationId::from_static(
            "auth_test.public"
        )))
    );

    let public_only = AccessTable::builder()
        .route::<PublicRoute>(route_access())
        .unwrap()
        .build();
    assert_eq!(
        public_only.bind_app(&app),
        Err(ManifestError::UnmappedOperation(OperationId::from_static(
            "auth_test.other"
        )))
    );
}

#[test]
fn authorizer_binding_requires_matching_session_cookie() {
    let store = Arc::new(auth_auy::MemorySessionStore::new());
    let complete = AccessTable::builder()
        .route::<ReadRoute>(route_access())
        .unwrap()
        .route::<OtherRoute>(route_access())
        .unwrap()
        .build();
    let authorizer = Arc::new(
        HttpAuthorizer::builder(runtime(store.clone()), loader())
            .access(complete)
            .confirmation(ConfirmationMode::Absent)
            .build()
            .unwrap(),
    );
    assert_eq!(authorizer.bind_app(&app(authorizer.clone())), Ok(()));

    let missing_table = AccessTable::builder()
        .route::<MissingCookieRoute>(route_access())
        .unwrap()
        .build();
    let missing = Arc::new(
        HttpAuthorizer::builder(runtime(store.clone()), loader())
            .access(missing_table)
            .confirmation(ConfirmationMode::Absent)
            .build()
            .unwrap(),
    );
    assert_eq!(
        missing.bind_app(&missing_cookie_app(missing.clone())),
        Err(ManifestError::MissingSessionCookie(
            OperationId::from_static("auth_test.missing_cookie")
        ))
    );

    let wrong_table = AccessTable::builder()
        .route::<WrongCookieRoute>(route_access())
        .unwrap()
        .build();
    let wrong = Arc::new(
        HttpAuthorizer::builder(runtime(store), loader())
            .access(wrong_table)
            .confirmation(ConfirmationMode::Absent)
            .build()
            .unwrap(),
    );
    assert_eq!(
        wrong.bind_app(&wrong_cookie_app(wrong.clone())),
        Err(ManifestError::SessionCookieMismatch(
            OperationId::from_static("auth_test.wrong_cookie")
        ))
    );
}
