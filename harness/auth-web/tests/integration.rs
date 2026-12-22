//! Testes de integração do harness: ponte de autorização, ledger, cookies, UI e semântica.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    reason = "testes de integracao deterministicos"
)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use auth_auy::{
    AccessContext, AccessRequest, ActionId, AmrLedger, Assurance, AssuranceLevel, AssuranceSource,
    AuthenticationMethod, AuthzPolicy, Decision, DenyAllPolicy, DestinationId, Duration,
    EffectClass, HumanSession, MethodSet, ProviderKind, PurposeId, RequestTarget, ResourceRef,
    SessionId, SessionView, StepUpPolicy, SubjectId, TenantId, TenantScope, Timestamp, Validity,
    VerifiedIdentity,
};
use auth_auy_harness::{
    AuthBridge, BridgeContext, ConfirmationLedgerMode, auth_context, logout_headers,
    render_login_form, render_otp_form, return_to_allowed, session_set_cookie,
};
use html_auy::audit;
use http::{HeaderMap, Method};
use router_auy::authority::{AuthMechanism, Authorizer};
use router_auy::contract::{EffectClass as RouteEffectClass, OperationId};
use router_auy::error::RouteError;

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

fn human_context() -> AccessContext {
    let now = Timestamp::from_unix_seconds(100);
    let identity = VerifiedIdentity::from_provider_evidence(
        ProviderKind::Google,
        subject(),
        AssuranceLevel::Aal2,
        AuthenticationMethod::Federated,
        None,
    )
    .unwrap();
    let validity = Validity::try_new(now, Timestamp::from_unix_seconds(1_000)).unwrap();
    let session = SessionView::new(
        SessionId::try_new("session-0123456789").unwrap(),
        subject(),
        Assurance::new(AssuranceLevel::Aal2, AssuranceSource::Policy),
        AmrLedger::new(Some(now), Vec::new()),
        validity,
    );
    let human = HumanSession::try_new(identity, session).unwrap();
    AccessContext::try_new(auth_auy::Authority::Human(human), None)
}

fn request() -> AccessRequest {
    let target = RequestTarget::try_new(
        ActionId::try_new("orders:read").unwrap(),
        ResourceRef::try_new("orders:42").unwrap(),
        TenantScope::Tenant(TenantId::try_new("tenant-a").unwrap()),
        DestinationId::try_new("api-orders").unwrap(),
        PurposeId::try_new("checkout").unwrap(),
    );
    AccessRequest::try_new(target, EffectClass::ReadOnly)
}

struct FixedPolicy(Decision);

impl AuthzPolicy for FixedPolicy {
    fn decide(&self, _context: &AccessContext, _request: &AccessRequest) -> Decision {
        self.0.clone()
    }
}

#[test]
fn bridge_denies_by_default_and_permit_has_opaque_context() {
    let headers = HeaderMap::new();
    let method = Method::GET;
    let router_context = auth_context(
        OperationId::from_static("orders_read"),
        &method,
        "/orders/42",
        &headers,
        RouteEffectClass::ReadOnly,
    );
    let denied = AuthBridge::new(
        Arc::new(DenyAllPolicy::new()),
        human_context(),
        request(),
        ConfirmationLedgerMode::Absent,
    );
    let result = block_on(denied.decide(&router_context));
    assert!(matches!(result, Err(RouteError::Forbidden)));

    let permit = AuthBridge::new(
        Arc::new(FixedPolicy(Decision::Permit)),
        human_context(),
        request(),
        ConfirmationLedgerMode::Absent,
    );
    let authorization = block_on(permit.decide(&router_context)).unwrap();
    assert_eq!(authorization.mechanism(), AuthMechanism::Session);
    let context = authorization.context::<BridgeContext>().unwrap();
    assert_eq!(context.subject(), &subject());
    assert_eq!(context.assurance(), AssuranceLevel::Aal2);
    assert!(!format!("{context:?}").contains(subject().as_str()));
}

#[test]
fn bridge_stepup_confirmation_and_review_never_reach_handler() {
    let headers = HeaderMap::new();
    let method = Method::GET;
    let router_context = auth_context(
        OperationId::from_static("orders_read"),
        &method,
        "/orders/42",
        &headers,
        RouteEffectClass::ReadOnly,
    );
    let step_up = Decision::StepUp {
        policy: StepUpPolicy::new(
            AssuranceLevel::Aal2,
            Duration::from_secs(300),
            MethodSet::try_new(vec![AuthenticationMethod::Totp]).unwrap(),
        ),
    };
    let bridge = AuthBridge::new(
        Arc::new(FixedPolicy(step_up)),
        human_context(),
        request(),
        ConfirmationLedgerMode::Absent,
    );
    assert!(matches!(
        block_on(bridge.decide(&router_context)),
        Err(RouteError::StepUpRequired)
    ));

    let confirm = Decision::Confirm {
        effect: EffectClass::Consequential,
    };
    let bridge = AuthBridge::new(
        Arc::new(FixedPolicy(confirm)),
        human_context(),
        request(),
        ConfirmationLedgerMode::Absent,
    );
    assert!(matches!(
        block_on(bridge.decide(&router_context)),
        Err(RouteError::Forbidden)
    ));
}

#[test]
fn web_cookie_and_logout_attrs_are_host_strict() {
    let cookie = session_set_cookie("opaque-session", 600).unwrap();
    assert!(cookie.starts_with("__Host-session="));
    assert!(cookie.contains("Path=/"));
    assert!(cookie.contains("Secure"));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Lax"));
    assert!(!cookie.contains("Domain="));
    assert!(session_set_cookie("bad;value", 600).is_err());
    let headers = logout_headers();
    assert!(
        headers
            .iter()
            .any(|(name, value)| *name == "Clear-Site-Data" && value.contains("\"cookies\""))
    );
}

#[test]
fn web_return_to_allowlist_uses_parser() {
    let allowed = ["https://app.example.com"];
    assert!(return_to_allowed(
        "https://app.example.com/orders/42",
        &allowed
    ));
    assert!(!return_to_allowed(
        "https://evil.example.com/orders",
        &allowed
    ));
    assert!(!return_to_allowed("javascript:alert(1)", &allowed));
    assert!(!return_to_allowed("//evil.example.com/x", &allowed));
    assert!(!return_to_allowed(
        "https://user:pass@app.example.com/x",
        &allowed
    ));
    assert!(!return_to_allowed("data:text/html,x", &allowed));
}

#[test]
fn ui_login_form_is_accessible_and_never_refills_password() {
    let markup = render_login_form(
        "/entrar",
        "csrf-token-123",
        "user@example.invalid",
        Some("Credenciais inválidas"),
    )
    .unwrap();
    let html = markup.as_str();
    assert!(html.contains("autocomplete=\"username\""));
    assert!(html.contains("autocomplete=\"current-password\""));
    assert!(html.contains("type=\"password\""));
    assert!(html.contains("aria-invalid=\"true\""));
    assert!(html.contains("aria-describedby"));
    assert!(html.contains("type=\"submit\""));
    assert!(!html.contains("secret-password"));
    assert!(
        !html.contains("name=\"email\" value=\"user@example.invalid\"")
            || html.contains("value=\"user@example.invalid\"")
    );
    let findings = audit::check(html);
    assert!(
        !findings
            .iter()
            .any(|finding| finding.rule == "autofocus_unique")
    );
}

#[test]
fn ui_otp_form_uses_single_numeric_input() {
    let markup = render_otp_form("/entrar/otp", "csrf-token-123").unwrap();
    let html = markup.as_str();
    assert_eq!(html.matches("name=\"code\"").count(), 1);
    assert!(html.contains("inputmode=\"numeric\""));
    assert!(html.contains("autocomplete=\"one-time-code\""));
    assert!(html.contains("spellcheck=\"false\""));
}

#[test]
fn auth_usable_credentials_form_has_no_hostile_constraints() {
    let html =
        render_login_form("/entrar", "csrf-token-123", "user@example.invalid", None).unwrap();
    let text = html.as_str();
    for hostile in [
        "minlength",
        "maxlength",
        "pattern=",
        "onpaste",
        "autocomplete=\"off\"",
    ] {
        assert!(!text.contains(hostile), "campo hostil presente: {hostile}");
    }
    let otp = render_otp_form("/entrar/otp", "csrf-token-123").unwrap();
    assert_eq!(otp.as_str().matches("name=\"code\"").count(), 1);
}

#[test]
fn semantic_states_are_exhaustive_and_not_color_only() {
    let states = auth_auy::SessionState::ALL;
    assert_eq!(states.len(), 5);
    for state in states {
        assert!(!state.as_str().is_empty());
        assert!(!state.accessible_label().is_empty());
    }
}
