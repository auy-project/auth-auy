//! Portas em memória determinísticas para os testes integrados de login local, 2FA e recuperação.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use auth_auy::{
    BoxFuture, ChallengeHandle, FactorError, HardeningGate, HardeningPermit, SecretBytes,
    SubjectId, Timestamp,
};
use auth_auy_password::{PasswordResetRecord, PasswordResetStore, PasswordStore, PasswordVerifier};
use auth_auy_recovery::{RecoveryChallenge, RecoveryClock, RecoveryStore, RecoveryVerifier};
use auth_auy_totp::{ChallengeRecord, TotpClock, TotpStore};
use auth_auy_webauthn::{WebauthnCeremony, WebauthnClock, WebauthnStore};
use totp_rs::{Algorithm, Builder};
use webauthn_rs::prelude::Passkey;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Executa um future pronto dos ports em memória sem runtime async.
pub fn block_on<F: Future>(future: F) -> F::Output {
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

/// Gate de referência que admite toda tentativa.
pub struct AllowAllGate;

struct AllowAllPermit;

impl HardeningPermit for AllowAllPermit {}

impl HardeningGate for AllowAllGate {
    fn admit(&self) -> Result<Box<dyn HardeningPermit + '_>, FactorError> {
        Ok(Box::new(AllowAllPermit))
    }
}

/// Relógio lógico fixo compartilhado por TOTP, recovery e WebAuthn.
pub struct FixedClock(AtomicU64);

impl FixedClock {
    /// Fixa o instante lógico em segundos Unix.
    pub fn new(unix_seconds: u64) -> Self {
        Self(AtomicU64::new(unix_seconds))
    }

    fn timestamp(&self) -> Timestamp {
        Timestamp::from_unix_seconds(self.0.load(Ordering::SeqCst))
    }
}

impl TotpClock for FixedClock {
    fn now(&self) -> Timestamp {
        self.timestamp()
    }
}

impl RecoveryClock for FixedClock {
    fn now(&self) -> Timestamp {
        self.timestamp()
    }
}

impl WebauthnClock for FixedClock {
    fn now(&self) -> Timestamp {
        self.timestamp()
    }
}

/// Gera o código TOTP de 6 dígitos do segredo no passo de 30 s do instante informado.
pub fn totp_code(secret: &[u8], now_unix_seconds: u64) -> String {
    let totp = Builder::new()
        .with_secret(secret.to_vec())
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(0)
        .with_step_duration(30)
        .build()
        .unwrap();
    totp.generate(now_unix_seconds).to_string()
}

/// Store de verifiers de senha em memória.
#[derive(Default)]
pub struct MemoryPasswordStore {
    values: Mutex<BTreeMap<String, PasswordVerifier>>,
}

impl PasswordStore for MemoryPasswordStore {
    fn load<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<PasswordVerifier>, FactorError>> {
        let value = lock(&self.values).get(subject.as_str()).cloned();
        Box::pin(async move { Ok(value) })
    }

    fn save<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: PasswordVerifier,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        lock(&self.values).insert(String::from(subject.as_str()), verifier);
        Box::pin(async move { Ok(()) })
    }

    fn delete<'a>(&'a self, subject: &'a SubjectId) -> BoxFuture<'a, Result<(), FactorError>> {
        lock(&self.values).remove(subject.as_str());
        Box::pin(async move { Ok(()) })
    }
}

/// Store de tokens de reset de senha em memória.
#[derive(Default)]
pub struct MemoryResetStore {
    values: Mutex<BTreeMap<String, PasswordResetRecord>>,
}

impl PasswordResetStore for MemoryResetStore {
    fn load<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<PasswordResetRecord>, FactorError>> {
        let value = lock(&self.values).get(subject.as_str()).cloned();
        Box::pin(async move { Ok(value) })
    }

    fn save<'a>(
        &'a self,
        subject: &'a SubjectId,
        record: PasswordResetRecord,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        lock(&self.values).insert(String::from(subject.as_str()), record);
        Box::pin(async move { Ok(()) })
    }

    fn consume<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: &'a PasswordVerifier,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        let mut values = lock(&self.values);
        let matched = match values.get(subject.as_str()) {
            Some(record) if record.verifier() == verifier => {
                values.remove(subject.as_str());
                true
            }
            _ => false,
        };
        drop(values);
        Box::pin(async move { Ok(matched) })
    }

    fn delete<'a>(&'a self, subject: &'a SubjectId) -> BoxFuture<'a, Result<(), FactorError>> {
        lock(&self.values).remove(subject.as_str());
        Box::pin(async move { Ok(()) })
    }
}

type StepLedger = Mutex<BTreeMap<(String, u64), bool>>;

/// Store TOTP em memória com consumo atômico de passo e desafio.
#[derive(Default)]
pub struct MemoryTotpStore {
    secrets: Mutex<BTreeMap<String, Vec<u8>>>,
    challenges: Mutex<BTreeMap<String, ChallengeRecord>>,
    steps: StepLedger,
}

impl TotpStore for MemoryTotpStore {
    fn load_secret<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<SecretBytes>, FactorError>> {
        let secret = lock(&self.secrets)
            .get(subject.as_str())
            .cloned()
            .map(SecretBytes::from_bytes);
        Box::pin(async move { Ok(secret) })
    }

    fn save_secret<'a>(
        &'a self,
        subject: &'a SubjectId,
        secret: SecretBytes,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        lock(&self.secrets).insert(String::from(subject.as_str()), secret.as_bytes().to_vec());
        Box::pin(async move { Ok(()) })
    }

    fn delete_secret<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        lock(&self.secrets).remove(subject.as_str());
        Box::pin(async move { Ok(()) })
    }

    fn consume_step<'a>(
        &'a self,
        subject: &'a SubjectId,
        step: u64,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        let mut steps = lock(&self.steps);
        let inserted = steps
            .insert((String::from(subject.as_str()), step), true)
            .is_none();
        drop(steps);
        Box::pin(async move { Ok(inserted) })
    }

    fn store_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        record: ChallengeRecord,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        lock(&self.challenges).insert(String::from(handle.as_str()), record);
        Box::pin(async move { Ok(()) })
    }

    fn consume_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<ChallengeRecord>, FactorError>> {
        let mut challenges = lock(&self.challenges);
        let result = challenges
            .get(handle.as_str())
            .filter(|record| record.subject() == subject)
            .cloned();
        challenges.remove(handle.as_str());
        drop(challenges);
        Box::pin(async move { Ok(result) })
    }
}

/// Store de verifiers e desafios de recovery codes em memória.
#[derive(Default)]
pub struct MemoryRecoveryStore {
    verifiers: Mutex<BTreeMap<String, RecoveryVerifier>>,
    challenges: Mutex<BTreeMap<String, RecoveryChallenge>>,
}

impl RecoveryStore for MemoryRecoveryStore {
    fn load_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<RecoveryVerifier>, FactorError>> {
        let value = lock(&self.verifiers).get(subject.as_str()).cloned();
        Box::pin(async move { Ok(value) })
    }

    fn save_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: RecoveryVerifier,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        lock(&self.verifiers).insert(String::from(subject.as_str()), verifier);
        Box::pin(async move { Ok(()) })
    }

    fn delete_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        lock(&self.verifiers).remove(subject.as_str());
        Box::pin(async move { Ok(()) })
    }

    fn consume_verifier<'a>(
        &'a self,
        subject: &'a SubjectId,
        verifier: &'a RecoveryVerifier,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        let mut verifiers = lock(&self.verifiers);
        let matched = match verifiers.get(subject.as_str()) {
            Some(existing) if existing == verifier => {
                verifiers.remove(subject.as_str());
                true
            }
            _ => false,
        };
        drop(verifiers);
        Box::pin(async move { Ok(matched) })
    }

    fn store_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        challenge: RecoveryChallenge,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        lock(&self.challenges).insert(String::from(handle.as_str()), challenge);
        Box::pin(async move { Ok(()) })
    }

    fn consume_challenge<'a>(
        &'a self,
        handle: &'a ChallengeHandle,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<RecoveryChallenge>, FactorError>> {
        let mut challenges = lock(&self.challenges);
        let result = challenges
            .get(handle.as_str())
            .filter(|record| record.subject() == subject)
            .cloned();
        challenges.remove(handle.as_str());
        drop(challenges);
        Box::pin(async move { Ok(result) })
    }
}

/// Store WebAuthn mínimo que registra remoções de passkeys.
#[derive(Default)]
pub struct RecordingWebauthnStore {
    /// Quantidade de vezes que `delete_passkeys` foi chamado.
    pub deletes: AtomicUsize,
}

impl WebauthnStore for RecordingWebauthnStore {
    fn load_passkeys<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Vec<Passkey>, FactorError>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn save_passkey<'a>(
        &'a self,
        _subject: &'a SubjectId,
        _passkey: Passkey,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move { Ok(()) })
    }

    fn remove_passkey<'a>(
        &'a self,
        _subject: &'a SubjectId,
        _passkey: &'a Passkey,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        Box::pin(async move { Ok(false) })
    }

    fn delete_passkeys<'a>(
        &'a self,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        self.deletes.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(()) })
    }

    fn store_ceremony<'a>(
        &'a self,
        _handle: &'a ChallengeHandle,
        _ceremony: WebauthnCeremony,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        Box::pin(async move { Ok(()) })
    }

    fn consume_ceremony<'a>(
        &'a self,
        _handle: &'a ChallengeHandle,
        _subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<Option<WebauthnCeremony>, FactorError>> {
        Box::pin(async move { Ok(None) })
    }
}
