//! Parâmetros, verifier e KDF Argon2id de senha.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use auth_auy::FactorError;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const SALT_LEN: usize = 16;
const OUTPUT_LEN: u32 = 32;
const MAX_M_COST: u32 = 65_536;
const MAX_T_COST: u32 = 4;
const MAX_P_COST: u32 = 4;
const MAX_PASSWORD_BYTES: usize = 1_024;

fn validate_password(password: &str) -> Result<&[u8], FactorError> {
    let bytes = password.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PASSWORD_BYTES {
        return Err(FactorError::InvalidInput);
    }
    Ok(bytes)
}

/// Parâmetros versionados de Argon2id; limites fechados evitam custo arbitrário.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordParams {
    version: u16,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    output_len: u32,
}

impl PasswordParams {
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
            Some(usize::try_from(OUTPUT_LEN).map_err(|_| FactorError::Internal)?),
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

/// Verifier persistível de senha; `Debug` redige salt e hash.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordVerifier {
    params: PasswordParams,
    salt: Vec<u8>,
    hash: Vec<u8>,
}

impl PasswordVerifier {
    /// Reconstrói verifier vindo do store após validação estrutural.
    ///
    /// # Errors
    ///
    /// Devolve erro para salt/hash com tamanho inválido.
    pub fn from_parts(
        params: PasswordParams,
        salt: Vec<u8>,
        hash: Vec<u8>,
    ) -> Result<Self, FactorError> {
        if salt.len() != SALT_LEN
            || hash.len() != usize::try_from(OUTPUT_LEN).map_err(|_| FactorError::Internal)?
        {
            return Err(FactorError::InvalidInput);
        }
        Ok(Self { params, salt, hash })
    }

    /// Parâmetros usados na derivação.
    #[must_use]
    pub const fn params(&self) -> PasswordParams {
        self.params
    }

    /// Salt de 16 bytes para persistência pelo store.
    #[must_use]
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// Hash de 32 bytes para persistência pelo store.
    #[must_use]
    pub fn hash(&self) -> &[u8] {
        &self.hash
    }

    /// Se o verifier precisa ser re-hasheado com os parâmetros atuais da política.
    #[must_use]
    pub const fn needs_rehash(&self, params: PasswordParams) -> bool {
        self.params.m_cost != params.m_cost
            || self.params.t_cost != params.t_cost
            || self.params.p_cost != params.p_cost
            || self.params.version != params.version
    }
}

impl fmt::Debug for PasswordVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordVerifier")
            .field("version", &self.params.version())
            .field("m_cost", &self.params.m_cost())
            .field("t_cost", &self.params.t_cost())
            .field("p_cost", &self.params.p_cost())
            .field("salt", &"<redacted>")
            .field("hash", &"<redacted>")
            .finish()
    }
}

/// Hash/verificação de senha com Argon2id, pepper injetado e tempo constante.
pub struct PasswordHasher {
    params: PasswordParams,
    pepper: Zeroizing<Vec<u8>>,
}

impl PasswordHasher {
    /// Compõe hasher com parâmetros e pepper não vazios de entropia do root.
    ///
    /// # Errors
    ///
    /// Devolve erro para pepper com menos de 16 bytes.
    pub fn new(params: PasswordParams, pepper: Vec<u8>) -> Result<Self, FactorError> {
        if pepper.len() < 16 {
            return Err(FactorError::InvalidInput);
        }
        Ok(Self {
            params,
            pepper: Zeroizing::new(pepper),
        })
    }

    /// Parâmetros atuais para enrollment/rehash.
    #[must_use]
    pub const fn params(&self) -> PasswordParams {
        self.params
    }

    /// Gera salt CSPRNG e deriva o verifier da senha.
    ///
    /// # Errors
    ///
    /// Devolve erro para senha vazia/acima de 1.024 bytes, entropia indisponível ou KDF.
    pub fn hash_password(&self, password: &str) -> Result<PasswordVerifier, FactorError> {
        let mut salt = [0_u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| FactorError::Unavailable)?;
        self.hash_password_with_salt(password, &salt)
    }

    /// Deriva com salt explícito; útil a testes determinísticos, nunca em produção.
    ///
    /// # Errors
    ///
    /// Devolve erro para senha/salt inválidos ou falha do KDF.
    pub fn hash_password_with_salt(
        &self,
        password: &str,
        salt: &[u8],
    ) -> Result<PasswordVerifier, FactorError> {
        let bytes = validate_password(password)?;
        if salt.len() != SALT_LEN {
            return Err(FactorError::InvalidInput);
        }
        #[cfg(feature = "telemetry")]
        let derived = commons_auy::auy_trace_result!(public, "auth", "auth.password.hash", {
            self.derive(self.params, bytes, salt)
        });
        #[cfg(not(feature = "telemetry"))]
        let derived = self.derive(self.params, bytes, salt);
        let hash = derived?;
        Ok(PasswordVerifier {
            params: self.params,
            salt: salt.to_vec(),
            hash: hash.to_vec(),
        })
    }

    /// Verifica a senha contra o verifier usando os parâmetros declarados nele.
    ///
    /// Entrada inválida executa uma derivação dummy e devolve `Ok(false)` sem vazar a causa.
    ///
    /// # Errors
    ///
    /// Devolve `InvalidInput` para verifier inconsistente ou falha redigida do KDF.
    pub fn verify_password(
        &self,
        password: &str,
        verifier: &PasswordVerifier,
    ) -> Result<bool, FactorError> {
        if verifier.salt().len() != SALT_LEN {
            return Err(FactorError::InvalidInput);
        }
        let bytes = password.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_PASSWORD_BYTES {
            let dummy = [0_u8; 16];
            let _dummy = self.derive(verifier.params(), &dummy, verifier.salt())?;
            return Ok(false);
        }
        #[cfg(feature = "telemetry")]
        let derived = commons_auy::auy_trace_result!(public, "auth", "auth.password.verify", {
            self.derive(verifier.params(), bytes, verifier.salt())
        });
        #[cfg(not(feature = "telemetry"))]
        let derived = self.derive(verifier.params(), bytes, verifier.salt());
        let derived = derived?;
        Ok(bool::from(derived.ct_eq(verifier.hash())))
    }

    /// Executa KDF com custo idêntico para sujeito inexistente.
    ///
    /// # Errors
    ///
    /// Propaga erro de KDF/parâmetros.
    pub fn dummy_verify(&self, password: &str) -> Result<(), FactorError> {
        let bytes = password.as_bytes();
        let input: &[u8] = if bytes.is_empty() || bytes.len() > MAX_PASSWORD_BYTES {
            &[0_u8; 16]
        } else {
            bytes
        };
        let salt = [0x5a_u8; SALT_LEN];
        let _derived = self.derive(self.params, input, &salt)?;
        Ok(())
    }

    fn derive(
        &self,
        params: PasswordParams,
        password: &[u8],
        salt: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, FactorError> {
        let argon2_params = Params::new(
            params.m_cost(),
            params.t_cost(),
            params.p_cost(),
            Some(usize::try_from(params.output_len()).map_err(|_| FactorError::Internal)?),
        )
        .map_err(|_| FactorError::InvalidInput)?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
        let mut input = Zeroizing::new(Vec::with_capacity(
            password.len().saturating_add(self.pepper.len()),
        ));
        input.extend_from_slice(password);
        input.extend_from_slice(&self.pepper);
        let length = usize::try_from(params.output_len()).map_err(|_| FactorError::Internal)?;
        let mut output = Zeroizing::new(vec![0_u8; length]);
        argon2
            .hash_password_into(&input, salt, &mut output)
            .map_err(|_| FactorError::Internal)?;
        Ok(output)
    }
}

impl fmt::Debug for PasswordHasher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordHasher")
            .field("params", &self.params)
            .field("pepper", &"<redacted>")
            .finish()
    }
}
