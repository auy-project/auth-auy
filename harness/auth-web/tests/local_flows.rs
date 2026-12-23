//! Fluxos integrados com adaptadores reais: senha local, TOTP, recovery, reset e recuperação manual.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::significant_drop_tightening,
    reason = "testes de integracao deterministicos com portas em memoria e asserts"
)]

mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use auth_auy::{
    AdministratorId, Assurance, AssuranceLevel, AssuranceSource, AuthEngine, AuthenticationMethod,
    AuthzPolicy, CredentialReset, CredentialResetRegistry, Decision, Duration, EvidenceRef,
    FactorError, FactorProof, HardeningGate, ManualRecoveryEngine, ManualRecoveryPolicy,
    ManualTrustedVerification, MemorySessionStore, MethodSet, PolicyFn, ProofPurpose, ProviderKind,
    SecondFactor, SessionId, SessionPolicy, SessionStore, StepUpAction, StepUpPolicy, StepUpProof,
    SubjectId, Timestamp, TrustedAdministrator, VerifiedIdentity,
};
use auth_auy_password::{
    PasswordAuthenticator, PasswordHasher, PasswordParams, PasswordResetPolicy,
    PasswordResetService, PasswordResetStore, PasswordStore,
};
use auth_auy_recovery::{
    InlineRecoveryKdf, RecoveryClock, RecoveryFactor, RecoveryHasher, RecoveryKdf, RecoveryParams,
};
use auth_auy_totp::{TotpClock, TotpConfig, TotpFactor, TotpStore};
use auth_auy_webauthn::{
    LocalhostPolicy, WebauthnClock, WebauthnConfig, WebauthnFactor, WebauthnStore,
};
use support::adapters::{
    AllowAllGate, FixedClock, MemoryPasswordStore, MemoryRecoveryStore, MemoryResetStore,
    MemoryTotpStore, RecordingWebauthnStore, block_on, totp_code,
};

fn subject(value: &str) -> SubjectId {
    SubjectId::try_new(value).unwrap()
}

fn password_hasher() -> Arc<PasswordHasher> {
    Arc::new(
        PasswordHasher::new(PasswordParams::new(1, 64, 1, 1).unwrap(), vec![0x42; 32]).unwrap(),
    )
}

fn policy() -> Arc<dyn AuthzPolicy> {
    Arc::new(PolicyFn::new(|_context, _request| Decision::Permit))
}

fn reset_port<T: CredentialReset + 'static>(port: Arc<T>) -> Arc<dyn CredentialReset> {
    port
}

#[test]
fn local_password_login_and_totp_step_up_are_integrated() {
    let store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
    let gate: Arc<dyn HardeningGate> = Arc::new(AllowAllGate);
    let password_store: Arc<dyn PasswordStore> = Arc::new(MemoryPasswordStore::default());
    let hasher = password_hasher();
    let password = Arc::new(PasswordAuthenticator::new(
        Arc::clone(&password_store),
        hasher,
        Arc::clone(&gate),
    ));
    let subject = subject("subject-local-01");
    let now = Timestamp::from_unix_seconds(1_000);

    block_on(password.enroll(&subject, "uma senha longa e legível")).unwrap();
    let identity = block_on(password.authenticate(&subject, "uma senha longa e legível")).unwrap();
    assert_eq!(identity.provider(), ProviderKind::Local);
    assert_eq!(identity.assurance().level(), AssuranceLevel::Aal1);
    assert_eq!(identity.methods(), &[AuthenticationMethod::Password]);

    let totp_store: Arc<dyn TotpStore> = Arc::new(MemoryTotpStore::default());
    let clock: Arc<dyn TotpClock> = Arc::new(FixedClock::new(now.as_unix_seconds()));
    let totp = Arc::new(TotpFactor::new(
        TotpConfig::default(),
        Arc::clone(&totp_store),
        Arc::clone(&gate),
        clock,
    ));
    let secret = TotpFactor::generate_secret().unwrap();
    let code = totp_code(secret.as_bytes(), now.as_unix_seconds());
    totp.confirm_enrollment_code(&secret, &code).unwrap();
    block_on(totp.set_secret(&identity, secret)).unwrap();

    let engine = AuthEngine::builder(store)
        .policy(policy())
        .factor(totp.clone())
        .build();
    let session_id = SessionId::try_new("session-local-01").unwrap();
    let signed = block_on(engine.sign_in(
        identity,
        session_id.clone(),
        &SessionPolicy::new(Duration::from_secs(600)),
        now,
    ))
    .unwrap();
    assert_eq!(signed.session().assurance().level(), AssuranceLevel::Aal1);

    let step_up = StepUpPolicy::new(
        AssuranceLevel::Aal2,
        Duration::from_secs(300),
        MethodSet::try_new(vec![AuthenticationMethod::Totp]).unwrap(),
    );
    let action = block_on(engine.require_step_up(&session_id, &step_up, now)).unwrap();
    let offer = match action {
        StepUpAction::Challenge { offer } => offer,
        other => {
            assert!(
                matches!(other, StepUpAction::Challenge { .. }),
                "esperava desafio TOTP elegível"
            );
            return;
        }
    };
    assert_eq!(offer.method(), AuthenticationMethod::Totp);
    let proof = StepUpProof::from_offer(
        &offer,
        FactorProof::transient_bytes(code.as_bytes().to_vec()),
    );
    let upgraded = block_on(engine.complete_step_up(&session_id, proof, now)).unwrap();
    assert_eq!(upgraded.session().assurance().level(), AssuranceLevel::Aal2);
    assert!(
        upgraded
            .session()
            .amr()
            .has_method(AuthenticationMethod::Totp)
    );
    assert!(matches!(
        block_on(engine.require_step_up(&session_id, &step_up, now)).unwrap(),
        StepUpAction::Satisfied
    ));

    let offer = block_on(SecondFactor::begin(
        totp.as_ref(),
        upgraded.identity(),
        ProofPurpose::StepUp,
    ))
    .unwrap();
    let replay = StepUpProof::from_offer(&offer, FactorProof::transient_bytes(code.into_bytes()));
    assert_eq!(
        block_on(engine.complete_step_up(&session_id, replay, now)).unwrap_err(),
        FactorError::Replay
    );
}

#[test]
fn manual_recovery_composes_all_real_adapters_and_revokes_sessions() {
    let sessions = Arc::new(MemorySessionStore::new());
    let sessions_dyn: Arc<dyn SessionStore> = sessions;
    let gate: Arc<dyn HardeningGate> = Arc::new(AllowAllGate);
    let now = Timestamp::from_unix_seconds(2_000);
    let target = subject("subject-target-01");
    let admin_subject = subject("subject-admin-01");

    let password_store: Arc<dyn PasswordStore> = Arc::new(MemoryPasswordStore::default());
    let reset_store: Arc<dyn PasswordResetStore> = Arc::new(MemoryResetStore::default());
    let hasher = password_hasher();
    let password = Arc::new(PasswordAuthenticator::new(
        Arc::clone(&password_store),
        Arc::clone(&hasher),
        Arc::clone(&gate),
    ));
    let resets = Arc::new(PasswordResetService::new(
        Arc::clone(&reset_store),
        Arc::clone(&password_store),
        Arc::clone(&hasher),
        Arc::clone(&gate),
        PasswordResetPolicy::recommended(),
        Arc::clone(&sessions_dyn),
    ));
    block_on(password.enroll(&target, "senha antiga longa")).unwrap();
    let target_identity = block_on(password.authenticate(&target, "senha antiga longa")).unwrap();
    block_on(resets.issue(&target, now)).unwrap();
    assert!(block_on(reset_store.load(&target)).unwrap().is_some());

    let fixed_clock = Arc::new(FixedClock::new(now.as_unix_seconds()));
    let totp_clock: Arc<dyn TotpClock> = fixed_clock.clone();
    let webauthn_clock: Arc<dyn WebauthnClock> = fixed_clock.clone();
    let recovery_clock: Arc<dyn RecoveryClock> = fixed_clock;
    let totp_store: Arc<dyn TotpStore> = Arc::new(MemoryTotpStore::default());
    let totp = Arc::new(TotpFactor::new(
        TotpConfig::default(),
        Arc::clone(&totp_store),
        Arc::clone(&gate),
        totp_clock,
    ));
    let secret = TotpFactor::generate_secret().unwrap();
    let code = totp_code(secret.as_bytes(), now.as_unix_seconds());
    totp.confirm_enrollment_code(&secret, &code).unwrap();
    block_on(totp.set_secret(&target_identity, secret)).unwrap();

    let webauthn_store = Arc::new(RecordingWebauthnStore::default());
    let webauthn_store_dyn: Arc<dyn WebauthnStore> = webauthn_store.clone();
    let webauthn = Arc::new(
        WebauthnFactor::new(
            WebauthnConfig::new(
                "login.example.com",
                "Auy",
                "https://login.example.com",
                LocalhostPolicy::Forbid,
            )
            .unwrap(),
            webauthn_store_dyn,
            Arc::clone(&gate),
            webauthn_clock,
            120,
        )
        .unwrap(),
    );

    let recovery_hasher = Arc::new(
        RecoveryHasher::new(RecoveryParams::new(1, 256, 1, 1).unwrap(), vec![0x42; 32]).unwrap(),
    );
    let (_recovery_code, verifier) = recovery_hasher.issue_code().unwrap();
    let kdf: Arc<dyn RecoveryKdf> = Arc::new(InlineRecoveryKdf::new(Arc::clone(&recovery_hasher)));
    let recovery = Arc::new(
        RecoveryFactor::new(
            Arc::new(MemoryRecoveryStore::default()),
            kdf,
            Arc::clone(&gate),
            recovery_clock,
            120,
        )
        .unwrap(),
    );
    block_on(recovery.install_verifier(&target_identity, verifier)).unwrap();

    let engine = AuthEngine::builder(Arc::clone(&sessions_dyn))
        .policy(policy())
        .build();
    let session_policy = SessionPolicy::new(Duration::from_secs(600));
    let admin_identity = VerifiedIdentity::from_provider_evidence(
        ProviderKind::Local,
        admin_subject,
        AssuranceLevel::Aal1,
        AuthenticationMethod::Password,
        None,
    )
    .unwrap();
    let admin_session = block_on(engine.sign_in(
        admin_identity,
        SessionId::try_new("session-admin-01").unwrap(),
        &session_policy,
        now,
    ))
    .unwrap();
    let target_session_id = SessionId::try_new("session-target-01").unwrap();
    block_on(engine.sign_in(
        target_identity.clone(),
        target_session_id.clone(),
        &session_policy,
        now,
    ))
    .unwrap();

    let administrator = TrustedAdministrator::try_new(
        AdministratorId::try_new("support-01").unwrap(),
        &admin_session,
        now,
    )
    .unwrap();
    let verification = ManualTrustedVerification::try_new(
        administrator,
        target.clone(),
        EvidenceRef::try_new("case-2026-01").unwrap(),
        now,
        &ManualRecoveryPolicy::recommended(),
    )
    .unwrap();
    let registry = CredentialResetRegistry::try_new(vec![
        reset_port(Arc::clone(&password)),
        reset_port(Arc::clone(&resets)),
        reset_port(Arc::clone(&totp)),
        reset_port(Arc::clone(&webauthn)),
        reset_port(Arc::clone(&recovery)),
    ])
    .unwrap();
    let manual = ManualRecoveryEngine::new(Arc::clone(&sessions_dyn), Arc::new(registry));
    let outcome = block_on(manual.execute(verification, now)).unwrap();

    assert_eq!(outcome.target(), &target);
    assert_eq!(outcome.epoch().as_u64(), 1);
    assert!(
        block_on(engine.active_session(&target_session_id, now))
            .unwrap()
            .is_none()
    );
    assert!(
        block_on(engine.active_session(admin_session.session().session(), now))
            .unwrap()
            .is_some()
    );
    assert_eq!(
        block_on(password.authenticate(&target, "senha antiga longa")).unwrap_err(),
        FactorError::InvalidProof
    );
    assert!(block_on(reset_store.load(&target)).unwrap().is_none());
    assert!(block_on(totp_store.load_secret(&target)).unwrap().is_none());
    assert!(
        !block_on(SecondFactor::has_enrolled(
            recovery.as_ref(),
            &target_identity
        ))
        .unwrap()
    );
    assert_eq!(webauthn_store.deletes.load(Ordering::SeqCst), 1);
}

#[test]
fn recovery_code_login_is_single_use_and_feeds_local_identity() {
    let store: Arc<dyn SessionStore> = Arc::new(MemorySessionStore::new());
    let gate: Arc<dyn HardeningGate> = Arc::new(AllowAllGate);
    let now = Timestamp::from_unix_seconds(4_000);
    let subject = subject("subject-recovery-01");
    let install_identity = VerifiedIdentity::from_provider_evidence(
        ProviderKind::Local,
        subject.clone(),
        AssuranceLevel::Aal1,
        AuthenticationMethod::Password,
        None,
    )
    .unwrap();
    let recovery_hasher = Arc::new(
        RecoveryHasher::new(RecoveryParams::new(1, 256, 1, 1).unwrap(), vec![0x42; 32]).unwrap(),
    );
    let (code, verifier) = recovery_hasher.issue_code().unwrap();
    let kdf: Arc<dyn RecoveryKdf> = Arc::new(InlineRecoveryKdf::new(Arc::clone(&recovery_hasher)));
    let recovery = Arc::new(
        RecoveryFactor::new(
            Arc::new(MemoryRecoveryStore::default()),
            kdf,
            Arc::clone(&gate),
            Arc::new(FixedClock::new(now.as_unix_seconds())),
            120,
        )
        .unwrap(),
    );
    block_on(recovery.install_verifier(&install_identity, verifier)).unwrap();

    let offer = block_on(recovery.begin_for_subject(&subject, ProofPurpose::Login)).unwrap();
    let proof_bytes = code.expose_for_delivery().as_bytes().to_vec();
    let result = block_on(recovery.verify_for_subject(
        &subject,
        offer.handle(),
        FactorProof::transient_bytes(proof_bytes.clone()),
    ))
    .unwrap();
    assert_eq!(result.method(), AuthenticationMethod::RecoveryCode);
    assert_eq!(result.level(), AssuranceLevel::Aal1);
    assert_eq!(result.purpose(), ProofPurpose::Login);

    let identity = VerifiedIdentity::from_verified_flow(
        ProviderKind::Local,
        subject.clone(),
        Assurance::new(
            result.level(),
            AssuranceSource::Evidence(result.evidence().clone()),
        ),
        result.method(),
        None,
    )
    .unwrap();
    let engine = AuthEngine::builder(store)
        .policy(policy())
        .factor(recovery.clone())
        .build();
    let signed = block_on(engine.sign_in(
        identity,
        SessionId::try_new("session-recovery-01").unwrap(),
        &SessionPolicy::new(Duration::from_secs(600)),
        now,
    ))
    .unwrap();
    assert_eq!(signed.identity().provider(), ProviderKind::Local);
    assert_eq!(signed.session().assurance().level(), AssuranceLevel::Aal1);
    assert!(
        signed
            .session()
            .amr()
            .has_method(AuthenticationMethod::RecoveryCode)
    );

    let replay = block_on(recovery.verify_for_subject(
        &subject,
        offer.handle(),
        FactorProof::transient_bytes(proof_bytes),
    ));
    assert_eq!(replay.unwrap_err(), FactorError::InvalidProof);
}

#[test]
fn password_reset_invalidates_engine_sessions_and_accepts_new_password() {
    let sessions = Arc::new(MemorySessionStore::new());
    let store_dyn: Arc<dyn SessionStore> = sessions;
    let gate: Arc<dyn HardeningGate> = Arc::new(AllowAllGate);
    let now = Timestamp::from_unix_seconds(3_000);
    let target = subject("subject-reset-01");

    let password_store: Arc<dyn PasswordStore> = Arc::new(MemoryPasswordStore::default());
    let hasher = password_hasher();
    let password = Arc::new(PasswordAuthenticator::new(
        Arc::clone(&password_store),
        Arc::clone(&hasher),
        Arc::clone(&gate),
    ));
    block_on(password.enroll(&target, "senha antiga longa")).unwrap();
    let identity = block_on(password.authenticate(&target, "senha antiga longa")).unwrap();
    let engine = AuthEngine::builder(Arc::clone(&store_dyn))
        .policy(policy())
        .build();
    let session_id = SessionId::try_new("session-reset-01").unwrap();
    let session = block_on(engine.sign_in(
        identity,
        session_id.clone(),
        &SessionPolicy::new(Duration::from_secs(600)),
        now,
    ))
    .unwrap();
    assert_eq!(session.session().credential_epoch().as_u64(), 0);
    assert!(
        block_on(engine.active_session(&session_id, now))
            .unwrap()
            .is_some()
    );

    let resets = PasswordResetService::new(
        Arc::new(MemoryResetStore::default()),
        Arc::clone(&password_store),
        Arc::clone(&hasher),
        gate,
        PasswordResetPolicy::recommended(),
        Arc::clone(&store_dyn),
    );
    let token = block_on(resets.issue(&target, now)).unwrap();
    let epoch = block_on(resets.complete(
        &target,
        token.expose_for_delivery(),
        "nova senha longa",
        now,
    ))
    .unwrap();
    assert_eq!(epoch.as_u64(), 1);
    assert!(
        block_on(engine.active_session(&session_id, now))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        block_on(password.authenticate(&target, "senha antiga longa")).unwrap_err(),
        FactorError::InvalidProof
    );
    assert_eq!(
        block_on(password.authenticate(&target, "nova senha longa"))
            .unwrap()
            .provider(),
        ProviderKind::Local
    );
}
