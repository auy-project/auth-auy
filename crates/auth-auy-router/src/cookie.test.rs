//! Testes de cookie de sessão do adaptador.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "testes deterministicos de contrato"
)]

use auth_auy::SessionId;
use http::HeaderMap;
use http::header::{COOKIE, HeaderValue};

use super::SessionCookieName;

#[test]
fn cookie_name_requires_host_prefix_and_safe_suffix() {
    assert!(SessionCookieName::try_new("__Host-session").is_ok());
    assert!(SessionCookieName::try_new("session").is_err());
    assert!(SessionCookieName::try_new("__Host-").is_err());
    assert!(SessionCookieName::try_new("__Host-bad;name").is_err());
    assert!(SessionCookieName::try_new("__Host-bad name").is_err());
    assert!(SessionCookieName::try_new("__Host-bad/name").is_err());
    assert!(SessionCookieName::try_new("__Host-bad.name").is_err());
}

#[test]
fn cookie_name_reads_only_the_named_cookie() {
    let cookie = SessionCookieName::try_new("__Host-session").unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_static("outro=valor; __Host-session=session-1; mais=2"),
    );
    assert_eq!(cookie.read(&headers), Some("session-1"));
    assert_eq!(
        cookie.policy().name,
        "__Host-session",
        "politica deve alinhar o nome do router"
    );
}

#[test]
fn session_header_is_host_strict_and_clears_without_domain() {
    let cookie = SessionCookieName::try_new("__Host-session").unwrap();
    let session = SessionId::try_new("session-0123456789").unwrap();
    let header = cookie.session_header(&session).unwrap();
    assert!(header.starts_with("__Host-session=session-0123456789;"));
    assert!(header.contains("Path=/"));
    assert!(header.contains("Secure"));
    assert!(header.contains("HttpOnly"));
    assert!(header.contains("SameSite=Lax"));
    assert!(!header.contains("Domain"));
    assert!(!header.contains("Max-Age"));

    let clear = cookie.clear_header();
    assert!(clear.starts_with("__Host-session=;"));
    assert!(clear.contains("Path=/"));
    assert!(clear.contains("Max-Age=0"));
    assert!(clear.contains("Secure"));
    assert!(clear.contains("HttpOnly"));
    assert!(clear.contains("SameSite=Lax"));
    assert!(!clear.contains("Domain"));
}
