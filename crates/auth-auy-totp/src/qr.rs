//! Provisionamento TOTP e QR Code opcional (`otpauth://`).
//!
//! O módulo só existe com a feature `qr` (que liga `std`). A geração usa
//! `qr-code-styling` sem features de raster/PDF: o resultado é um documento SVG
//! autocontido, com módulos e cantos estilizáveis e logo opcional embutido em
//! data URI. O SVG e a URI contêm o segredo TOTP e devem ser tratados como
//! material sensível: não persista nem registre em log.

use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;

use auth_auy::{BoxFuture, FactorError, SecretBytes, VerifiedIdentity};
use totp_rs::{Algorithm, Builder, Totp};
use zeroize::Zeroize;

use crate::qr_style::TotpQrOptions;
use crate::{TotpConfig, TotpFactor};

/// URI `otpauth://` de provisionamento TOTP.
///
/// Contém o segredo; `Debug`/`Display` são redigidos e o valor é limpo no drop.
pub struct ProvisioningUri(String);

impl ProvisioningUri {
    /// Acesso bruto para renderizar o QR ou exibir o código manual.
    ///
    /// Nunca registre este valor em log, erro ou projeção.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ProvisioningUri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProvisioningUri(<redacted>)")
    }
}

impl fmt::Display for ProvisioningUri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProvisioningUri(<redacted>)")
    }
}

impl Drop for ProvisioningUri {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Material de provisionamento TOTP (segredo + configuração + rótulos).
///
/// O segredo permanece em [`SecretBytes`]; nunca deve ser serializado ou logado.
pub struct TotpProvisioning {
    issuer: String,
    account: String,
    secret: SecretBytes,
    config: TotpConfig,
}

impl TotpProvisioning {
    /// Cria o material a partir do segredo já emitido pelo root/store.
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::InvalidInput`] para issuer/account vazios, longos,
    /// com `:`/controle, ou segredo fora de 16..=64 bytes.
    pub fn new(
        issuer: impl Into<String>,
        account: impl Into<String>,
        secret: SecretBytes,
        config: TotpConfig,
    ) -> Result<Self, FactorError> {
        let issuer = issuer.into();
        let account = account.into();
        validate_label(&issuer)?;
        validate_label(&account)?;
        if !(16..=64).contains(&secret.as_bytes().len()) {
            return Err(FactorError::InvalidInput);
        }
        Ok(Self {
            issuer,
            account,
            secret,
            config,
        })
    }

    /// Configuração TOTP usada no provisionamento.
    #[must_use]
    pub const fn config(&self) -> TotpConfig {
        self.config
    }

    /// Gera a URI `otpauth://` com segredo em Base32 e rótulos percent-encoded.
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::InvalidInput`] se o `totp-rs` rejeitar os parâmetros.
    pub fn uri(&self) -> Result<ProvisioningUri, FactorError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.totp.provisioning_uri", {
                self.uri_inner()
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.uri_inner()
        }
    }

    fn uri_inner(&self) -> Result<ProvisioningUri, FactorError> {
        let totp = provisioning_totp(&self.secret, self.config, &self.issuer, &self.account)?;
        let url = totp.to_url().map_err(|_| FactorError::InvalidInput)?;
        Ok(ProvisioningUri(url))
    }

    /// Renderiza o QR Code em SVG com as opções informadas.
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::InvalidInput`] para URI/opções inválidas ou
    /// [`FactorError::Internal`] se o renderizador SVG falhar de forma redigida.
    pub fn qr_svg(&self, options: &TotpQrOptions) -> Result<String, FactorError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.totp.qr_svg", {
                self.qr_svg_inner(options)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.qr_svg_inner(options)
        }
    }

    fn qr_svg_inner(&self, options: &TotpQrOptions) -> Result<String, FactorError> {
        let uri = self.uri()?;
        options.render(uri.as_str())
    }
}

impl fmt::Debug for TotpProvisioning {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpProvisioning")
            .field("issuer", &"<redacted>")
            .field("account", &"<redacted>")
            .field("secret", &"<redacted>")
            .field("config", &self.config)
            .finish()
    }
}

impl TotpFactor {
    /// Carrega o segredo inscrito e monta o material de provisionamento/QR.
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::NotEnrolled`] se o sujeito não tem segredo, erros
    /// redigidos da porta de store ou [`FactorError::InvalidInput`] para rótulos.
    pub fn provisioning<'a>(
        &'a self,
        identity: &'a VerifiedIdentity,
        issuer: &'a str,
        account: &'a str,
    ) -> BoxFuture<'a, Result<TotpProvisioning, FactorError>> {
        Box::pin(async move {
            let secret = match self.store.load_secret(identity.subject()).await {
                Ok(Some(secret)) => secret,
                Ok(None) => return Err(FactorError::NotEnrolled),
                Err(error) => return Err(error),
            };
            TotpProvisioning::new(issuer, account, secret, self.config)
        })
    }
}

fn validate_label(value: &str) -> Result<(), FactorError> {
    if value.trim().is_empty()
        || value.len() > 128
        || value.contains(':')
        || value.chars().any(char::is_control)
    {
        return Err(FactorError::InvalidInput);
    }
    Ok(())
}

fn provisioning_totp(
    secret: &SecretBytes,
    config: TotpConfig,
    issuer: &str,
    account: &str,
) -> Result<Totp, FactorError> {
    if !(16..=64).contains(&secret.as_bytes().len()) {
        return Err(FactorError::InvalidInput);
    }
    Builder::new()
        .with_secret(secret.as_bytes().to_vec())
        .with_algorithm(Algorithm::SHA1)
        .with_digits(config.digits())
        .with_skew(0)
        .with_step_duration(config.step_secs())
        .with_account_name(account)
        .with_issuer(Some(issuer))
        .build()
        .map_err(|_| FactorError::InvalidInput)
}

#[cfg(test)]
#[path = "qr_tests.rs"]
mod tests;
