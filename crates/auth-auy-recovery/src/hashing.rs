//! Parâmetros, código, verifier e hasher Argon2id de recuperação.

#![allow(
    clippy::redundant_pub_crate,
    reason = "modulo privado expoe constantes e normalizador ao crate sem tornar API publica"
)]

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use auth_auy::FactorError;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::hex;

pub(crate) const CODE_HEX_LEN: usize = 64;
pub(crate) const SALT_LEN: usize = 16;
const OUTPUT_LEN: u32 = 32;
const MAX_M_COST: u32 = 65_536;
const MAX_T_COST: u32 = 4;
const MAX_P_COST: u32 = 4;

pub(crate) fn normalize_code(input: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut output = Zeroizing::new(Vec::with_capacity(CODE_HEX_LEN));
    for byte in input.bytes() {
        if byte == b'-' || byte == b' ' || byte == b'\t' || byte == b'\n' || byte == b'\r' {
            continue;
        }
        if !byte.is_ascii_hexdigit() || output.len() >= CODE_HEX_LEN {
            return None;
        }
        output.push(byte.to_ascii_lowercase());
    }
    if output.len() != CODE_HEX_LEN {
        return None;
    }
    Some(output)
}

/// Parâmetros versionados de Argon2id; limites fechados evitam custo arbitrário de DoS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryParams {
    version: u16,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    output_len: u32,
}

impl RecoveryParams {
    /// Cria parâmetros validados; `m_cost` em KiB.
    ///
    /// # Errors
    ///
    /// Devolve `InvalidInput` fora dos limites ou coerência inválida do Argon2.
    pub fn new(version: u16, m_cost: u32, t_cost: u32, p_cost: u32) -> Result<Self, FactorError> {
        if version != 1 {
            return Err(FactorError::InvalidInput);
        }
        if !(8..=MAX_M_COST).contains(&m_cost)
            || !(1..=MAX_T_COST).contains(&t_cost)
            || !(1..=MAX_P_COST).contains(&p_cost)
        {
            return Err(FactorError::InvalidInput);
        }
        let _validated = Params::new(
            m_cost,
            t_cost,
            p_cost,
            Some(usize::try_from(OUTPUT_LEN).unwrap_or(32)),
        )
        .map_err(|_error| FactorError::InvalidInput)?;
        Ok(Self {
            version,
            m_cost,
            t_cost,
            p_cost,
            output_len: OUTPUT_LEN,
        })
    }

    /// Baseline recomendada (Argon2id, 19 MiB, 2 iterações, 1 lane).
    #[must_use]
    pub const fn recommended() -> Self {
        Self {
            version: 1,
            m_cost: 19_456,
            t_cost: 2,
            p_cost: 1,
            output_len: OUTPUT_LEN,
        }
    }

    /// Versão do formato do verifier.
    #[must_use]
    pub const fn version(self) -> u16 {
        self.version
    }

    /// Memória em KiB.
    #[must_use]
    pub const fn m_cost(self) -> u32 {
        self.m_cost
    }

    /// Iterações.
    #[must_use]
    pub const fn t_cost(self) -> u32 {
        self.t_cost
    }

    /// Paralelismo.
    #[must_use]
    pub const fn p_cost(self) -> u32 {
        self.p_cost
    }

    /// Tamanho do hash em bytes.
    #[must_use]
    pub const fn output_len(self) -> u32 {
        self.output_len
    }
}

/// Código de recuperação de 256 bits; `Debug`/`Display` nunca expõem o segredo.
pub struct RecoveryCode(Zeroizing<String>);

impl RecoveryCode {
    /// Gera 32 bytes de CSPRNG e apresenta em grupos hex legíveis (256 bits de entropia).
    ///
    /// # Errors
    ///
    /// Devolve `Unavailable` se a fonte de entropia do sistema falhar.
    pub fn generate() -> Result<Self, FactorError> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| FactorError::Unavailable)?;
        let raw = hex(&bytes);
        bytes.zeroize();
        let mut grouped = String::with_capacity(CODE_HEX_LEN + 7);
        for (index, chunk) in raw.as_bytes().chunks(8).enumerate() {
            if index > 0 {
                grouped.push('-');
            }
            let part = core::str::from_utf8(chunk).map_err(|_| FactorError::Internal)?;
            grouped.push_str(part);
        }
        Ok(Self(Zeroizing::new(grouped)))
    }

    /// Material do código para entrega única ao usuário; nunca logar nem persistir em claro.
    #[must_use]
    pub fn expose_for_delivery(&self) -> &str {
        self.0.as_str()
    }

    /// Entropia nominal do código em bits.
    #[must_use]
    pub const fn entropy_bits(&self) -> u16 {
        256
    }
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryCode(<redacted>)")
    }
}

impl fmt::Display for RecoveryCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryCode(<redacted>)")
    }
}

/// Verifier persistível: versão, parâmetros, salt e hash; campos privados e redigidos.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryVerifier {
    params: RecoveryParams,
    salt: Vec<u8>,
    hash: Vec<u8>,
}

impl RecoveryVerifier {
    /// Reconstrói verifier vindo do store após validação estrutural.
    ///
    /// # Errors
    ///
    /// Devolve erro para salt/hash com tamanho inválido ou parâmetros fora do schema.
    pub fn from_parts(
        params: RecoveryParams,
        salt: Vec<u8>,
        hash: Vec<u8>,
    ) -> Result<Self, FactorError> {
        if salt.len() != SALT_LEN || hash.len() != usize::try_from(OUTPUT_LEN).unwrap_or(32) {
            return Err(FactorError::InvalidInput);
        }
        Ok(Self { params, salt, hash })
    }

    /// Parâmetros usados.
    #[must_use]
    pub const fn params(&self) -> RecoveryParams {
        self.params
    }

    /// Salt de 16 bytes (necessário ao store para persistir).
    #[must_use]
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// Hash de 32 bytes (necessário ao store para persistir).
    #[must_use]
    pub fn hash(&self) -> &[u8] {
        &self.hash
    }
}

impl fmt::Debug for RecoveryVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryVerifier")
            .field("version", &self.params.version())
            .field("salt", &"<redacted>")
            .field("hash", &"<redacted>")
            .finish()
    }
}

/// Hash/verificação Argon2id com pepper injetado e comparação em tempo constante.
pub struct RecoveryHasher {
    params: RecoveryParams,
    pepper: Zeroizing<Vec<u8>>,
}

impl RecoveryHasher {
    /// Compõe o hasher com parâmetros e pepper não vazios de entropia do root.
    ///
    /// # Errors
    ///
    /// Devolve erro para pepper vazio/curto demais (mínimo 16 bytes).
    pub fn new(params: RecoveryParams, pepper: Vec<u8>) -> Result<Self, FactorError> {
        if pepper.len() < 16 {
            return Err(FactorError::InvalidInput);
        }
        Ok(Self {
            params,
            pepper: Zeroizing::new(pepper),
        })
    }

    /// Gera um código novo de 256 bits e o verifier Argon2id correspondente.
    ///
    /// O root deve guardar apenas o verifier e entregar o código uma única vez.
    ///
    /// # Errors
    ///
    /// Devolve erro para entropia indisponível, KDF ou parâmetros inválidos.
    pub fn issue_code(&self) -> Result<(RecoveryCode, RecoveryVerifier), FactorError> {
        let code = RecoveryCode::generate()?;
        let verifier = self.hash_code(&code)?;
        Ok((code, verifier))
    }

    /// Gera salt CSPRNG e hasheia o código normalizado com Argon2id.
    ///
    /// # Errors
    ///
    /// Devolve erro para entropia indisponível ou entrada inválida.
    pub fn hash_code(&self, code: &RecoveryCode) -> Result<RecoveryVerifier, FactorError> {
        let mut salt = [0_u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| FactorError::Unavailable)?;
        self.hash_code_with_salt(code, &salt)
    }

    /// Hasheia com salt explícito (persistência/testes determinísticos).
    ///
    /// # Errors
    ///
    /// Devolve erro para salt inválido ou código malformado.
    pub fn hash_code_with_salt(
        &self,
        code: &RecoveryCode,
        salt: &[u8],
    ) -> Result<RecoveryVerifier, FactorError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.recovery.kdf.hash", {
                self.hash_code_with_salt_inner(code, salt)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.hash_code_with_salt_inner(code, salt)
        }
    }

    fn hash_code_with_salt_inner(
        &self,
        code: &RecoveryCode,
        salt: &[u8],
    ) -> Result<RecoveryVerifier, FactorError> {
        if salt.len() != SALT_LEN {
            return Err(FactorError::InvalidInput);
        }
        let normalized =
            normalize_code(code.expose_for_delivery()).ok_or(FactorError::InvalidInput)?;
        let hash = self.derive(&normalized, salt)?;
        Ok(RecoveryVerifier {
            params: self.params,
            salt: salt.to_vec(),
            hash: hash.to_vec(),
        })
    }

    /// Verifica código em tempo constante e limpa buffers transitórios.
    ///
    /// # Errors
    ///
    /// Devolve erro para verifier incompatível ou entrada malformada.
    pub fn verify_code(
        &self,
        code: &str,
        verifier: &RecoveryVerifier,
    ) -> Result<bool, FactorError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.recovery.kdf.verify", {
                self.verify_code_inner(code, verifier)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.verify_code_inner(code, verifier)
        }
    }

    fn verify_code_inner(
        &self,
        code: &str,
        verifier: &RecoveryVerifier,
    ) -> Result<bool, FactorError> {
        if verifier.params() != self.params {
            return Err(FactorError::InvalidInput);
        }
        let Some(normalized) = normalize_code(code) else {
            // Executa o mesmo custo de KDF para entrada malformada.
            let dummy_code = Zeroizing::new(vec![b'0'; CODE_HEX_LEN]);
            let _dummy_derived = self.derive(&dummy_code, verifier.salt())?;
            return Ok(false);
        };
        let derived = self.derive(&normalized, verifier.salt())?;
        let matches = derived.ct_eq(verifier.hash()).into();
        Ok(matches)
    }

    /// Executa KDF com custo idêntico para sujeito inexistente/dummy.
    ///
    /// # Errors
    ///
    /// Propaga erro de derivação.
    pub fn dummy_derive(&self, salt: &[u8]) -> Result<(), FactorError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.recovery.kdf.dummy", {
                self.dummy_derive_inner(salt)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.dummy_derive_inner(salt)
        }
    }

    fn dummy_derive_inner(&self, salt: &[u8]) -> Result<(), FactorError> {
        if salt.len() != SALT_LEN {
            return Err(FactorError::InvalidInput);
        }
        let dummy = Zeroizing::new(vec![b'0'; CODE_HEX_LEN]);
        let derived = self.derive(&dummy, salt)?;
        drop(derived);
        Ok(())
    }

    fn derive(
        &self,
        normalized_code: &[u8],
        salt: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, FactorError> {
        let params = Params::new(
            self.params.m_cost(),
            self.params.t_cost(),
            self.params.p_cost(),
            Some(usize::try_from(self.params.output_len()).unwrap_or(32)),
        )
        .map_err(|_| FactorError::InvalidInput)?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut input = Zeroizing::new(Vec::with_capacity(
            normalized_code.len().saturating_add(self.pepper.len()),
        ));
        input.extend_from_slice(normalized_code);
        input.extend_from_slice(&self.pepper);
        let mut output = Zeroizing::new(vec![
            0_u8;
            usize::try_from(self.params.output_len())
                .unwrap_or(32)
        ]);
        argon2
            .hash_password_into(&input, salt, &mut output)
            .map_err(|_| FactorError::Internal)?;
        Ok(output)
    }
}

impl fmt::Debug for RecoveryHasher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryHasher")
            .field("params", &self.params)
            .field("pepper", &"<redacted>")
            .finish()
    }
}
