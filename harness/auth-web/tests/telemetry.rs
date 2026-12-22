//! Prova de telemetria opcional: desligada não lê relógio; ligada emite só allowlist.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::indexing_slicing,
    reason = "teste deterministico de captura de spans e relogio"
)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use auth_auy::{Duration as CoreDuration, HardeningGate, HardeningPolicy};
use auth_auy_harness::MemoryHardeningGate;
use auth_auy_recovery::{RecoveryCode, RecoveryHasher, RecoveryParams};
use commons_auy::telemetry::{Clock, set_clock};
use tracing::dispatcher::set_default;
use tracing::field::{Field, Visit};
use tracing::{Dispatch, Event, Id, Level, Metadata, Subscriber, span};

static TICKS: AtomicU64 = AtomicU64::new(0);

struct StepClock;
impl Clock for StepClock {
    fn now_ns(&self) -> u64 {
        TICKS.fetch_add(1, Ordering::SeqCst)
    }
}
static STEP_CLOCK: StepClock = StepClock;

type FieldLog = Arc<Mutex<Vec<(String, String)>>>;
type OpLog = Arc<Mutex<Vec<String>>>;

#[derive(Clone, Default)]
struct Capture {
    fields: FieldLog,
    ops: OpLog,
}

struct FieldVisitor<'a> {
    capture: &'a Capture,
}

impl Visit for FieldVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record(field.name(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn core::fmt::Debug) {
        let text = format!("{value:?}");
        self.record(field.name(), text.trim_matches('"').to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record(field.name(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record(field.name(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record(field.name(), value.to_string());
    }
}

impl FieldVisitor<'_> {
    fn record(&self, name: &str, value: String) {
        if name == "op" {
            self.capture
                .ops
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(value.clone());
        }
        self.capture
            .fields
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((name.to_owned(), value));
    }
}

impl Subscriber for Capture {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target().starts_with("auy-") && *metadata.level() <= Level::DEBUG
    }

    fn new_span(&self, attrs: &span::Attributes<'_>) -> Id {
        attrs.record(&mut FieldVisitor { capture: self });
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        event.record(&mut FieldVisitor { capture: self });
    }

    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[test]
fn disabled_instrumentation_is_zero_clock_and_fields_are_allowlisted() {
    set_clock(&STEP_CLOCK);
    let gate = MemoryHardeningGate::new(
        HardeningPolicy::try_new(10, CoreDuration::from_secs(900), 8, 32, 1000).unwrap(),
    );
    let permit = gate.admit().unwrap();
    drop(permit);
    assert_eq!(TICKS.load(Ordering::SeqCst), 0);

    let capture = Capture::default();
    let dispatch = Dispatch::new(capture.clone());
    let _guard = set_default(&dispatch);
    let permit = gate.admit().unwrap();
    drop(permit);
    assert!(TICKS.load(Ordering::SeqCst) > 0);

    let hasher =
        RecoveryHasher::new(RecoveryParams::new(1, 256, 1, 1).unwrap(), vec![0x42; 32]).unwrap();
    let code = RecoveryCode::generate().unwrap();
    let verifier = hasher.hash_code_with_salt(&code, &[7_u8; 16]).unwrap();
    let secret = code.expose_for_delivery();
    let matched = hasher.verify_code(secret, &verifier).unwrap();
    assert!(matched);

    let ops = capture
        .ops
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert!(ops.iter().any(|op| op == "auth.hardening.admit"));
    assert!(ops.iter().any(|op| op == "auth.recovery.kdf.hash"));
    assert!(ops.iter().any(|op| op == "auth.recovery.kdf.verify"));

    let fields = capture
        .fields
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let allowed = [
        "op",
        "variant",
        "phase",
        "elapsed_ns",
        "outcome",
        "error_type",
        "message",
    ];
    for (name, value) in fields {
        assert!(
            allowed.contains(&name.as_str()),
            "campo fora da allowlist: {name}"
        );
        assert!(
            !value.contains(secret),
            "segredo vazou em telemetria no campo {name}"
        );
    }
}
