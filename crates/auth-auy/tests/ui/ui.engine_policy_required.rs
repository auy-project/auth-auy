use std::sync::Arc;

use auth_auy::{AuthEngine, SessionStore};

fn main() {
    let build = |store: Arc<dyn SessionStore>| AuthEngine::builder(store).build();
    let _ = build;
}
