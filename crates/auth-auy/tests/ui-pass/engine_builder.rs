use std::sync::Arc;

use auth_auy::{AuthEngine, DenyAllPolicy, SessionStore};

fn main() {
    let build = |store: Arc<dyn SessionStore>| {
        AuthEngine::builder(store)
            .policy(Arc::new(DenyAllPolicy::new()))
            .future_skew(auth_auy::Duration::from_secs(30))
            .build()
    };
    let _ = build;
}
