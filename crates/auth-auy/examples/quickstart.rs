//! Exemplo mínimo: sessão, autorização e revogação com store em memória.
//!
//! Rode com `cargo run -p auth-auy --features std --example quickstart`.

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use auth_auy::{
    AccessRequest, ActionId, AssuranceLevel, AuthEngine, AuthenticationMethod, Decision,
    DenyReason, DestinationId, Duration, EffectClass, MemorySessionStore, PolicyFn, ProviderKind,
    PurposeId, RequestTarget, ResourceRef, SessionId, SessionPolicy, SubjectId, TenantId,
    TenantScope, Timestamp, VerifiedIdentity,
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let session_policy = SessionPolicy::new(Duration::from_secs(3_600));
    let store = Arc::new(MemorySessionStore::new());
    let engine = AuthEngine::builder(store)
        .policy(Arc::new(PolicyFn::new(|_context, request| {
            if request.target().action().as_str() == "orders:read" {
                Decision::Permit
            } else {
                Decision::Deny {
                    reason: DenyReason::PolicyDenied,
                }
            }
        })))
        .build();

    let identity = VerifiedIdentity::from_provider_evidence(
        ProviderKind::Google,
        SubjectId::try_new("subject-7f3a9c2d4e")?,
        AssuranceLevel::Aal2,
        AuthenticationMethod::Federated,
        None,
    )?;
    let now = Timestamp::from_unix_seconds(1_700_000_000);
    let session_id = SessionId::try_new("session-0123456789")?;
    let session = block_on(engine.sign_in(identity, session_id.clone(), &session_policy, now))?;
    if session.session().subject().as_str().is_empty() {
        return Err("sessão sem sujeito".into());
    }

    let read = AccessRequest::try_new(
        RequestTarget::try_new(
            ActionId::try_new("orders:read")?,
            ResourceRef::try_new("orders:42")?,
            TenantScope::Tenant(TenantId::try_new("tenant-a")?),
            DestinationId::try_new("api-orders")?,
            PurposeId::try_new("checkout")?,
        ),
        EffectClass::ReadOnly,
    );
    if !block_on(engine.authorize(&session_id, &read, now))?.is_permit() {
        return Err("leitura deveria ser permitida".into());
    }
    block_on(engine.revoke(&session_id))?;
    if block_on(engine.authorize(&session_id, &read, now))?.is_permit() {
        return Err("sessão revogada não deveria ser permitida".into());
    }
    Ok(())
}
