//! Testes de cookies, CSRF/origem, cache, headers, CORS e ledger do root de referência.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::indexing_slicing,
    reason = "testes deterministicos de baseline web"
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::task::{Context, Poll, Waker};

use auth_auy::SubjectId;
use auth_auy_harness::{
    BridgeLedger, CacheClass, FormPostBinding, OAuthStateCookieMode, PopupPolicy,
    cache_control_header, callback_headers, cors_headers, fetch_metadata_allows,
    oauth_state_binding_valid, oauth_state_cookie, origin_matches, retry_after_header,
    rotated_session_cookie, security_headers, session_set_cookie,
};
use http::{HeaderMap, HeaderValue, Method};
use router_auy::authority::{ConfirmationLedger, EffectDecision, EffectRequest};
use router_auy::contract::{EffectClass, OperationId};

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

#[test]
fn web_oauth_state_cookie_lax_and_form_post_binding() {
    let lax =
        oauth_state_cookie("state-0123456789abcdef", 300, OAuthStateCookieMode::Query).unwrap();
    assert!(lax.starts_with("__Host-oauth-state="));
    assert!(lax.contains("Path=/"));
    assert!(lax.contains("Secure"));
    assert!(lax.contains("HttpOnly"));
    assert!(lax.contains("SameSite=Lax"));
    assert!(!lax.contains("Domain="));
    assert!(!lax.contains("SameSite=None"));
    let post = oauth_state_cookie(
        "state-0123456789abcdef",
        300,
        OAuthStateCookieMode::FormPost,
    )
    .unwrap();
    assert!(post.contains("SameSite=None"));
    assert!(post.contains("Secure"));
    assert!(oauth_state_cookie("bad;value", 300, OAuthStateCookieMode::Query).is_err());
    assert!(oauth_state_cookie("", 300, OAuthStateCookieMode::Query).is_err());

    assert!(oauth_state_binding_valid(
        Some("state-0123456789abcdef"),
        "state-0123456789abcdef",
        OAuthStateCookieMode::Query,
        FormPostBinding::Absent,
    ));
    assert!(!oauth_state_binding_valid(
        Some("state-0123456789abcdea"),
        "state-0123456789abcdef",
        OAuthStateCookieMode::Query,
        FormPostBinding::Absent,
    ));
    assert!(!oauth_state_binding_valid(
        None,
        "state-0123456789abcdef",
        OAuthStateCookieMode::Query,
        FormPostBinding::Absent,
    ));
    // form_post sem binding server-side não confia no cookie Lax ausente.
    assert!(!oauth_state_binding_valid(
        Some("state-0123456789abcdef"),
        "state-0123456789abcdef",
        OAuthStateCookieMode::FormPost,
        FormPostBinding::Absent,
    ));
    assert!(oauth_state_binding_valid(
        Some("state-0123456789abcdef"),
        "state-0123456789abcdef",
        OAuthStateCookieMode::FormPost,
        FormPostBinding::Verified,
    ));
}

#[test]
fn web_session_rotation_and_cookie_attributes() {
    let cookie = session_set_cookie("opaque-fresh-session-id", 600).unwrap();
    assert!(cookie.starts_with("__Host-session="));
    assert!(cookie.contains("Secure"));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Lax"));
    assert!(cookie.contains("Path=/"));
    assert!(!cookie.contains("Domain="));
    assert!(
        rotated_session_cookie("old-session-id", "new-session-id", 600)
            .unwrap()
            .contains("__Host-session=new-session-id")
    );
    assert!(rotated_session_cookie("same-session-id", "same-session-id", 600).is_err());
    assert!(rotated_session_cookie("", "new-session-id", 600).is_err());
    assert!(rotated_session_cookie("old", "", 600).is_err());
    assert!(rotated_session_cookie("old", "bad;value", 600).is_err());
}

#[test]
fn web_csrf_fetch_metadata_and_origin_exact() {
    let mut headers = HeaderMap::new();
    assert!(fetch_metadata_allows(&headers));
    headers.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    headers.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
    assert!(!fetch_metadata_allows(&headers));
    headers.insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
    assert!(fetch_metadata_allows(&headers));
    headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    headers.insert("sec-fetch-mode", HeaderValue::from_static("same-origin"));
    assert!(fetch_metadata_allows(&headers));

    assert!(origin_matches(
        Some("https://app.example.com"),
        "https://app.example.com"
    ));
    assert!(!origin_matches(
        Some("https://evil.example.com"),
        "https://app.example.com"
    ));
    assert!(!origin_matches(Some("null"), "https://app.example.com"));
    assert!(!origin_matches(
        Some("https://app.example.com.evil.com"),
        "https://app.example.com"
    ));
    assert!(!origin_matches(None, "https://app.example.com"));
    assert!(!origin_matches(
        Some("https://app.example.com/*"),
        "https://app.example.com"
    ));
}

#[test]
fn web_headers_baseline_and_cache_classes() {
    let headers = security_headers("bm9uY2UtNDU2", PopupPolicy::AllowOAuthPopup).unwrap();
    let map: BTreeMap<_, _> = headers
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    assert!(map["Strict-Transport-Security"].contains("max-age=63072000"));
    assert!(map["Strict-Transport-Security"].contains("includeSubDomains"));
    assert!(!map["Content-Security-Policy"].contains("unsafe-inline"));
    assert!(map["Content-Security-Policy"].contains("'nonce-bm9uY2UtNDU2'"));
    assert!(map["Content-Security-Policy"].contains("object-src 'none'"));
    assert!(map["Content-Security-Policy"].contains("frame-ancestors 'none'"));
    assert!(map["Content-Security-Policy"].contains("form-action 'self'"));
    assert_eq!(map["X-Content-Type-Options"], "nosniff");
    assert_eq!(map["Referrer-Policy"], "strict-origin-when-cross-origin");
    assert_eq!(
        map["Cross-Origin-Opener-Policy"],
        "same-origin-allow-popups"
    );
    assert_eq!(map["Cross-Origin-Resource-Policy"], "same-origin");
    assert!(map["Permissions-Policy"].contains("camera=()"));
    assert!(map["Permissions-Policy"].contains("publickey-credentials-get=(self)"));
    let no_popup = security_headers("bm9uY2UtNDU2", PopupPolicy::Deny).unwrap();
    assert!(
        no_popup
            .iter()
            .any(|(name, value)| *name == "Cross-Origin-Opener-Policy" && value == "same-origin")
    );
    assert!(security_headers("bad nonce", PopupPolicy::AllowOAuthPopup).is_err());
    assert!(security_headers("", PopupPolicy::AllowOAuthPopup).is_err());

    assert_eq!(cache_control_header(CacheClass::NoStore), "no-store");
    assert_eq!(
        cache_control_header(CacheClass::PrivateNavigable),
        "private, no-cache"
    );
    assert_eq!(cache_control_header(CacheClass::Default), "no-cache");
    let callback: BTreeMap<_, _> = callback_headers().into_iter().collect();
    assert_eq!(callback["Cache-Control"], "no-store");
    assert_eq!(callback["Referrer-Policy"], "no-referrer");
}

#[test]
fn web_cors_exact_origin_and_retry_after() {
    let allowed = ["https://app.example.com"];
    let ok = cors_headers(Some("https://app.example.com"), &allowed);
    assert!(
        ok.iter()
            .any(|(name, value)| name == "Access-Control-Allow-Origin"
                && value == "https://app.example.com")
    );
    assert!(
        ok.iter()
            .any(|(name, value)| name == "Access-Control-Allow-Credentials" && value == "true")
    );
    assert!(
        ok.iter()
            .any(|(name, value)| name == "Vary" && value == "Origin")
    );
    let denied = cors_headers(Some("https://evil.example.com"), &allowed);
    assert!(
        !denied
            .iter()
            .any(|(name, _)| name == "Access-Control-Allow-Origin")
    );
    assert!(
        denied
            .iter()
            .any(|(name, value)| name == "Vary" && value == "Origin")
    );
    let wildcard = cors_headers(Some("https://app.example.com"), &["*"]);
    assert!(
        !wildcard
            .iter()
            .any(|(name, value)| name == "Access-Control-Allow-Origin" && value == "*")
    );
    let missing = cors_headers(None, &allowed);
    assert!(
        missing
            .iter()
            .all(|(name, _)| name != "Access-Control-Allow-Origin")
    );
    assert_eq!(retry_after_header(30), ("Retry-After", "30".to_owned()));
}

#[test]
fn receipt_confirm_human_requires_grant_and_never_grants_without_it() {
    let ledger = BridgeLedger::new();
    assert!(
        ledger
            .approve(&SubjectId::try_new("subject-7f3a9c2d4e").unwrap(), "conf-1")
            .is_ok()
    );
    assert!(
        ledger
            .approve(&SubjectId::try_new("subject-7f3a9c2d4e").unwrap(), "")
            .is_err()
    );
    let headers = HeaderMap::new();
    let method = Method::POST;
    let request = EffectRequest {
        operation: OperationId::from_static("orders_create"),
        method: &method,
        path: "/orders",
        client_ip: None,
        effect: EffectClass::Consequential,
        grant: None,
        headers: &headers,
        confirmation: Some("conf-1"),
    };
    assert_eq!(
        block_on(ledger.decide_async(&request)).unwrap(),
        EffectDecision::Denied
    );
}
