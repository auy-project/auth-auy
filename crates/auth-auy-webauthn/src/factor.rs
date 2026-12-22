//! Fator WebAuthn plugável no contrato `auth-auy`.

use alloc::string::String;
use alloc::sync::Arc;
use core::fmt;

use auth_auy::{
    AssuranceLevel, AuthError, AuthenticationMethod, BoxFuture, ChallengeHandle, ChallengeOffer,
    ChallengePresentation, CredentialReset, EvidenceRef, FactorError, FactorProfile, FactorProof,
    FactorProofResult, HardeningGate, ProofPurpose, SecondFactor, SubjectId, Timestamp,
    VerifiedIdentity,
};
use webauthn_rs::prelude::{
    Passkey, PublicKeyCredential, RegisterPublicKeyCredential, Uuid, Webauthn, WebauthnError,
};

use crate::ceremony::{
    WebauthnCeremony, WebauthnCeremonyState, WebauthnChallenge, WebauthnClock, WebauthnStore,
};
use crate::config::WebauthnConfig;

/// Fator WebAuthn plugável no `auth-auy`.
pub struct WebauthnFactor {
    config: WebauthnConfig,
    webauthn: Webauthn,
    store: Arc<dyn WebauthnStore>,
    gate: Arc<dyn HardeningGate>,
    clock: Arc<dyn WebauthnClock>,
    ceremony_ttl_secs: u64,
}

impl WebauthnFactor {
    /// Compõe o fator com configuração fixa, store e relógio.
    ///
    /// # Errors
    ///
    /// Devolve erro para configuração inválida ou TTL zero/acima de 600s.
    pub fn new(
        config: WebauthnConfig,
        store: Arc<dyn WebauthnStore>,
        gate: Arc<dyn HardeningGate>,
        clock: Arc<dyn WebauthnClock>,
        ceremony_ttl_secs: u64,
    ) -> Result<Self, FactorError> {
        if ceremony_ttl_secs == 0 || ceremony_ttl_secs > 600 {
            return Err(FactorError::InvalidInput);
        }
        let webauthn = config.build()?;
        Ok(Self {
            config,
            webauthn,
            store,
            gate,
            clock,
            ceremony_ttl_secs,
        })
    }

    /// Configuração fixa (RP/origens).
    #[must_use]
    pub const fn config(&self) -> &WebauthnConfig {
        &self.config
    }

    fn expires_at(&self, now: Timestamp) -> Timestamp {
        Timestamp::from_unix_seconds(now.as_unix_seconds().saturating_add(self.ceremony_ttl_secs))
    }

    fn challenge_with_options(
        handle: ChallengeHandle,
        purpose: ProofPurpose,
        expires_at: Timestamp,
        options_json: &str,
    ) -> Result<WebauthnChallenge, FactorError> {
        let presentation = ChallengePresentation::try_new(options_json)
            .map_err(|_error: AuthError| FactorError::Internal)?;
        let offer =
            ChallengeOffer::try_new(handle, AuthenticationMethod::WebAuthn, purpose, expires_at)
                .map_err(|_error: AuthError| FactorError::Internal)?
                .with_presentation(presentation);
        Ok(WebauthnChallenge::new(offer))
    }

    fn random_handle(prefix: &str) -> Result<ChallengeHandle, FactorError> {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).map_err(|_| FactorError::Unavailable)?;
        let mut handle = String::from(prefix);
        handle.push('-');
        for byte in random {
            let high = char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0');
            let low = char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0');
            handle.push(high);
            handle.push(low);
        }
        ChallengeHandle::try_new(&handle).map_err(|_error: AuthError| FactorError::Internal)
    }

    /// Inicia autenticação para o sujeito com as passkeys ativas dele.
    ///
    /// # Errors
    ///
    /// Devolve `NotEnrolled` sem passkeys, ou erro de storage/criptografia redigido.
    pub fn begin_authentication<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        purpose: ProofPurpose,
    ) -> BoxFuture<'a, Result<WebauthnChallenge, FactorError>> {
        alloc::boxed::Box::pin(async move {
            let _permit = self.gate.admit()?;
            let passkeys = self
                .store
                .load_passkeys(identity.subject())
                .await
                .map_err(Self::map_error)?;
            if passkeys.is_empty() {
                return Err(FactorError::NotEnrolled);
            }
            #[cfg(feature = "telemetry")]
            let started = commons_auy::auy_trace_result!(
                public,
                "auth",
                "auth.webauthn.start_authentication",
                { self.webauthn.start_passkey_authentication(&passkeys) }
            );
            #[cfg(not(feature = "telemetry"))]
            let started = self.webauthn.start_passkey_authentication(&passkeys);
            let (options, state) = started.map_err(Self::map_webauthn_error)?;
            let handle = Self::random_handle("webauthn-auth")?;
            let now = self.clock.now();
            let expires_at = self.expires_at(now);
            self.store
                .store_ceremony(
                    &handle,
                    WebauthnCeremony::new(
                        identity.subject().clone(),
                        purpose,
                        expires_at,
                        WebauthnCeremonyState::Authentication(state),
                    ),
                )
                .await
                .map_err(Self::map_error)?;
            let options_json =
                serde_json::to_string(&options).map_err(|_| FactorError::Internal)?;
            Self::challenge_with_options(handle, purpose, expires_at, &options_json)
        })
    }

    /// Inicia inscrição de passkey para o sujeito já verificado.
    ///
    /// # Errors
    ///
    /// Devolve erro de storage/criptografia redigido.
    pub fn begin_registration<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        purpose: ProofPurpose,
    ) -> BoxFuture<'a, Result<WebauthnChallenge, FactorError>> {
        alloc::boxed::Box::pin(async move {
            let _permit = self.gate.admit()?;
            let subject = identity.subject();
            let display = subject.as_str();
            let (options, state) = self
                .webauthn
                .start_passkey_registration(Uuid::new_v4(), display, display, None)
                .map_err(Self::map_webauthn_error)?;
            let handle = Self::random_handle("webauthn-reg")?;
            let now = self.clock.now();
            let expires_at = self.expires_at(now);
            self.store
                .store_ceremony(
                    &handle,
                    WebauthnCeremony::new(
                        subject.clone(),
                        purpose,
                        expires_at,
                        WebauthnCeremonyState::Registration(state),
                    ),
                )
                .await
                .map_err(Self::map_error)?;
            let options_json =
                serde_json::to_string(&options).map_err(|_| FactorError::Internal)?;
            Self::challenge_with_options(handle, purpose, expires_at, &options_json)
        })
    }

    /// Conclui inscrição e persiste a passkey ativa.
    ///
    /// # Errors
    ///
    /// Devolve erro uniforme para cerimônia inválida/expirada/replay ou resposta malformada.
    pub fn finish_registration<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        handle: &'a ChallengeHandle,
        response_json: &'a str,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        alloc::boxed::Box::pin(async move {
            let _permit = self.gate.admit()?;
            let now = self.clock.now();
            let Some(ceremony) = self
                .store
                .consume_ceremony(handle, identity.subject())
                .await
                .map_err(Self::map_error)?
            else {
                return Err(FactorError::InvalidProof);
            };
            if now >= ceremony.expires_at() || ceremony.subject() != identity.subject() {
                return Err(FactorError::InvalidProof);
            }
            let WebauthnCeremonyState::Registration(state) = ceremony.into_parts().3 else {
                return Err(FactorError::InvalidProof);
            };
            let response: RegisterPublicKeyCredential =
                serde_json::from_str(response_json).map_err(|_| FactorError::InvalidInput)?;
            let passkey = self
                .webauthn
                .finish_passkey_registration(&response, &state)
                .map_err(Self::map_webauthn_error)?;
            self.store
                .save_passkey(identity.subject(), passkey)
                .await
                .map_err(Self::map_error)
        })
    }

    /// Remove uma passkey específica do sujeito; use após adicionar/substituir outra.
    ///
    /// # Errors
    ///
    /// Devolve erro redigido de hardening ou store.
    pub fn remove_passkey<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        passkey: &'a Passkey,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        alloc::boxed::Box::pin(async move {
            let _permit = self.gate.admit()?;
            self.store
                .remove_passkey(identity.subject(), passkey)
                .await
                .map_err(Self::map_error)
        })
    }

    /// Remove todas as passkeys do sujeito; idempotente.
    ///
    /// # Errors
    ///
    /// Devolve erro redigido de hardening ou store.
    pub fn delete_passkeys<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
    ) -> BoxFuture<'a, Result<(), FactorError>> {
        alloc::boxed::Box::pin(async move {
            let _permit = self.gate.admit()?;
            self.store
                .delete_passkeys(identity.subject())
                .await
                .map_err(Self::map_error)
        })
    }

    fn map_error(error: FactorError) -> FactorError {
        error
    }

    fn map_webauthn_error(_error: WebauthnError) -> FactorError {
        FactorError::InvalidProof
    }
}

impl CredentialReset for WebauthnFactor {
    fn reset_credentials<'a>(
        &'a self,
        subject: &'a SubjectId,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        alloc::boxed::Box::pin(async move {
            self.store
                .delete_passkeys(subject)
                .await
                .map_err(|_error| AuthError::unavailable("webauthn_store"))
        })
    }
}

impl fmt::Debug for WebauthnFactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebauthnFactor")
            .field("config", &self.config)
            .field("ceremony_ttl_secs", &self.ceremony_ttl_secs)
            .finish_non_exhaustive()
    }
}

impl SecondFactor for WebauthnFactor {
    fn profile(&self) -> FactorProfile {
        FactorProfile::webauthn()
    }

    fn has_enrolled<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
    ) -> BoxFuture<'a, Result<bool, FactorError>> {
        alloc::boxed::Box::pin(async move {
            let passkeys = self
                .store
                .load_passkeys(identity.subject())
                .await
                .map_err(Self::map_error)?;
            Ok(!passkeys.is_empty())
        })
    }

    fn begin<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        purpose: ProofPurpose,
    ) -> BoxFuture<'a, Result<ChallengeOffer, FactorError>> {
        alloc::boxed::Box::pin(async move {
            let challenge = self.begin_authentication(identity, purpose).await?;
            Ok(challenge.offer().clone())
        })
    }

    #[allow(
        clippy::too_many_lines,
        reason = "verificação WebAuthn valida cerimônia, prova, UV e atualização de credencial em um único ponto"
    )]
    fn verify<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        handle: &'a ChallengeHandle,
        proof: FactorProof,
    ) -> BoxFuture<'a, Result<FactorProofResult, FactorError>> {
        alloc::boxed::Box::pin(async move {
            let _permit = self.gate.admit()?;
            let now = self.clock.now();
            let Some(ceremony) = self
                .store
                .consume_ceremony(handle, identity.subject())
                .await
                .map_err(Self::map_error)?
            else {
                return Err(FactorError::InvalidProof);
            };
            if now >= ceremony.expires_at() || ceremony.subject() != identity.subject() {
                return Err(FactorError::InvalidProof);
            }
            let purpose = ceremony.purpose();
            let WebauthnCeremonyState::Authentication(state) = ceremony.into_parts().3 else {
                return Err(FactorError::InvalidProof);
            };
            let response: PublicKeyCredential =
                serde_json::from_slice(proof.as_bytes()).map_err(|_| FactorError::InvalidInput)?;
            #[cfg(feature = "telemetry")]
            let finished = commons_auy::auy_trace_result!(
                public,
                "auth",
                "auth.webauthn.finish_authentication",
                {
                    self.webauthn
                        .finish_passkey_authentication(&response, &state)
                }
            );
            #[cfg(not(feature = "telemetry"))]
            let finished = self
                .webauthn
                .finish_passkey_authentication(&response, &state);
            let result = finished.map_err(Self::map_webauthn_error)?;
            if !result.user_verified() {
                return Err(FactorError::InvalidProof);
            }
            let mut passkeys = self
                .store
                .load_passkeys(identity.subject())
                .await
                .map_err(Self::map_error)?;
            if let Some(passkey) = passkeys
                .iter_mut()
                .find(|passkey| passkey.cred_id() == result.cred_id())
            {
                if passkey.update_credential(&result) == Some(true) {
                    let updated = passkey.clone();
                    self.store
                        .save_passkey(identity.subject(), updated)
                        .await
                        .map_err(Self::map_error)?;
                }
            } else {
                return Err(FactorError::InvalidProof);
            }
            let evidence = EvidenceRef::try_new("webauthn-proof")
                .map_err(|_error: AuthError| FactorError::Internal)?;
            FactorProofResult::try_new(
                AuthenticationMethod::WebAuthn,
                AssuranceLevel::Aal2,
                now,
                purpose,
                evidence,
            )
            .map_err(|_error: AuthError| FactorError::Internal)
        })
    }
}
