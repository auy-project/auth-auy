//! Configuração fixa de RP e allowlist de origens WebAuthn.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use auth_auy::FactorError;
use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder};

/// Política explícita de `http://localhost` para desenvolvimento WebAuthn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalhostPolicy {
    /// Exige HTTPS na origem primária e nas origens adicionais.
    Forbid,
    /// Aceita `http://localhost`, `http://127.0.0.1` e `http://[::1]` somente com porta/origem exata.
    Allow,
}

/// Configuração fixa do servidor para WebAuthn; origens e RP nunca vêm do request.
#[derive(Clone)]
pub struct WebauthnConfig {
    rp_id: String,
    rp_name: String,
    origins: Vec<Url>,
    localhost: LocalhostPolicy,
}

impl WebauthnConfig {
    /// Cria configuração com origem primária HTTPS; `localhost` só é aceito com opt-in explícito.
    ///
    /// # Errors
    ///
    /// Devolve `InvalidInput` para RP/origem inválidos, HTTP sem exceção local, userinfo,
    /// query, fragmento ou path não raiz.
    pub fn new(
        rp_id: &str,
        rp_name: &str,
        origin: &str,
        localhost: LocalhostPolicy,
    ) -> Result<Self, FactorError> {
        if rp_id.is_empty() || !rp_id.is_ascii() || rp_id.contains('/') || rp_id.contains(':') {
            return Err(FactorError::InvalidInput);
        }
        if rp_name.is_empty() || rp_name.len() > 256 {
            return Err(FactorError::InvalidInput);
        }
        let parsed = validate_origin(origin, localhost)?;
        if WebauthnBuilder::new(rp_id, &parsed).is_err() {
            return Err(FactorError::InvalidInput);
        }
        Ok(Self {
            rp_id: String::from(rp_id),
            rp_name: String::from(rp_name),
            origins: alloc::vec![parsed],
            localhost,
        })
    }

    /// Acrescenta origem exata adicional da allowlist (ex.: app nativo).
    ///
    /// # Errors
    ///
    /// Valida e rejeita origem fora do esquema/allowlist.
    pub fn with_origin(mut self, origin: &str) -> Result<Self, FactorError> {
        let parsed = validate_origin(origin, self.localhost)?;
        if !self.origins.contains(&parsed) {
            self.origins.push(parsed);
        }
        Ok(self)
    }

    /// RP ID fixo.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Nome exibido ao usuário.
    #[must_use]
    pub fn rp_name(&self) -> &str {
        &self.rp_name
    }

    /// Origens exatas permitidas.
    #[must_use]
    pub fn origins(&self) -> &[Url] {
        &self.origins
    }

    pub(crate) fn build(&self) -> Result<Webauthn, FactorError> {
        let first = self.origins.first().ok_or(FactorError::InvalidInput)?;
        let mut builder = WebauthnBuilder::new(&self.rp_id, first)
            .map_err(|_error| FactorError::InvalidInput)?
            .rp_name(&self.rp_name)
            .timeout(core::time::Duration::from_secs(300));
        for origin in self.origins.iter().skip(1) {
            builder = builder.append_allowed_origin(origin);
        }
        builder.build().map_err(|_error| FactorError::InvalidInput)
    }
}

impl fmt::Debug for WebauthnConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebauthnConfig")
            .field("rp_id", &self.rp_id)
            .field("origins", &self.origins.len())
            .finish_non_exhaustive()
    }
}

fn validate_origin(origin: &str, localhost_policy: LocalhostPolicy) -> Result<Url, FactorError> {
    let parsed = Url::parse(origin).map_err(|_error| FactorError::InvalidInput)?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(FactorError::InvalidInput);
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err(FactorError::InvalidInput);
    }
    let host = parsed.host_str().ok_or(FactorError::InvalidInput)?;
    if host.contains('*') {
        return Err(FactorError::InvalidInput);
    }
    let secure = parsed.scheme() == "https";
    let local = localhost_policy == LocalhostPolicy::Allow
        && parsed.scheme() == "http"
        && matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    if !secure && !local {
        return Err(FactorError::InvalidInput);
    }
    Ok(parsed)
}
