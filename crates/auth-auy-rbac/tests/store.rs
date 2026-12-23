//! Testes determinísticos do `MemoryGrantStore` sob a feature `std`.

#![cfg(feature = "std")]
#![allow(missing_docs, reason = "harness de teste de integracao")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    reason = "testes deterministicos do store em memoria"
)]

use std::future::Future;
use std::task::{Context, Poll, Waker};

use auth_auy::SubjectId;
use auth_auy_rbac::{GrantSource, Grants, MemoryGrantStore, Permission};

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

fn subject(id: &str) -> SubjectId {
    SubjectId::try_new(id).unwrap()
}

fn grants_with(token: &str) -> Grants {
    Grants::builder()
        .grant_global(Permission::try_new(token).unwrap())
        .build()
}

#[test]
fn memory_store_replace_load_and_remove() {
    let store = MemoryGrantStore::new();
    let subject = subject("subject-7f3a9c2d4e");
    let first = grants_with("billing.read");
    let second = grants_with("billing.write");

    assert_eq!(
        block_on(GrantSource::load(&store, &subject)).unwrap(),
        Grants::empty()
    );

    store.replace(subject.clone(), first).unwrap();
    assert_eq!(
        block_on(GrantSource::load(&store, &subject)).unwrap(),
        grants_with("billing.read")
    );

    store.replace(subject.clone(), second).unwrap();
    let loaded = block_on(GrantSource::load(&store, &subject)).unwrap();
    assert_eq!(loaded, grants_with("billing.write"));
    assert_ne!(loaded, grants_with("billing.read"));

    store.remove(&subject).unwrap();
    assert_eq!(
        block_on(GrantSource::load(&store, &subject)).unwrap(),
        Grants::empty()
    );
    store.remove(&subject).unwrap();
}

#[test]
fn memory_store_unknown_subject_returns_empty_grants() {
    let store = MemoryGrantStore::new();
    let loaded = block_on(GrantSource::load(&store, &subject("unknown-subject"))).unwrap();
    assert_eq!(loaded, Grants::empty());
}

#[test]
fn memory_store_debug_redacts_subjects_and_grants() {
    let store = MemoryGrantStore::new();
    let subject = subject("subject-7f3a9c2d4e");
    store
        .replace(subject.clone(), grants_with("billing.read"))
        .unwrap();

    let rendered = format!("{store:?}");
    assert!(rendered.contains("MemoryGrantStore"));
    assert!(rendered.contains("len: 1"));
    assert!(!rendered.contains(subject.as_str()));
    assert!(!rendered.contains("billing.read"));

    let empty = format!("{:?}", MemoryGrantStore::new());
    assert!(empty.contains("len: 0"));
}
