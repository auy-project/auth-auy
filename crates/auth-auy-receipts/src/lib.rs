//! Adaptador opcional de recibos de ação: CBOR determinístico, SHA-256/BLAKE3 e Ed25519.
//!
//! O corpo canônico e o `ReceiptId` não incluem a assinatura. `HashAlgorithm::Blake3` falha
//! fechado quando a feature `blake3` não está habilitada.

#![no_std]
#![forbid(unsafe_code)]
#![allow(
    clippy::missing_const_for_fn,
    clippy::must_use_candidate,
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    reason = "adaptador deterministico com construtores explicitos e documentacao de cabecalho"
)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

use auth_auy::{
    ActionClaim, ActorSnapshot, Assurance, AssuranceSource, BoxFuture, Digest, HashAlgorithm,
    KeyId, ReceiptBody, ReceiptError, ReceiptEvidence, ReceiptId, ReceiptIssuer, ReceiptVerifier,
    SignatureBytes, SignatureSuiteId, SignedReceipt, TenantScope, VerifiedReceipt,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest as Sha2Digest, Sha256};

const ED25519_KEY_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;

/// Serializa o corpo do recibo em CBOR determinístico com schema fixo e sem payload bruto.
#[must_use]
pub fn canonical_bytes(body: &ReceiptBody) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    map_header(&mut out, 6);
    text(&mut out, "hash");
    text(&mut out, body.hash_algorithm().as_str());
    text(&mut out, "actor");
    encode_actor(&mut out, body.actor());
    text(&mut out, "claim");
    encode_claim(&mut out, body.claim());
    text(&mut out, "issuer");
    text(&mut out, body.issuer().as_str());
    text(&mut out, "schema");
    text(&mut out, body.schema().as_str());
    text(&mut out, "evidence");
    encode_evidence(&mut out, body.evidence());
    out
}

/// Digest do corpo canônico no algoritmo declarado no próprio recibo.
///
/// # Errors
///
/// Devolve erro de backend ausente quando o recibo pede BLAKE3 sem a feature, ou malformado.
pub fn digest_for(algorithm: HashAlgorithm, bytes: &[u8]) -> Result<Digest, ReceiptError> {
    match algorithm {
        HashAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            hasher.update(bytes);
            let digest = hasher.finalize();
            Digest::try_from_bytes(digest.to_vec())
        }
        #[cfg(feature = "blake3")]
        HashAlgorithm::Blake3 => {
            let digest = blake3::hash(bytes);
            Digest::try_from_bytes(digest.as_bytes().to_vec())
        }
        #[cfg(not(feature = "blake3"))]
        HashAlgorithm::Blake3 => Err(ReceiptError::unsupported("blake3 sem feature")),
    }
}

/// Digest determinístico do corpo no algoritmo declarado.
///
/// # Errors
///
/// Propaga falha de backend ou malformação.
pub fn body_digest(body: &ReceiptBody) -> Result<Digest, ReceiptError> {
    digest_for(body.hash_algorithm(), &canonical_bytes(body))
}

/// `ReceiptId` determinístico do corpo.
///
/// # Errors
///
/// Propaga falha de backend ou malformação.
pub fn receipt_id(body: &ReceiptBody) -> Result<ReceiptId, ReceiptError> {
    let digest = body_digest(body)?;
    Ok(ReceiptId::from_canonical_digest(
        body.hash_algorithm(),
        digest,
    ))
}

/// Emissor Ed25519 com chave de posse do root; assina o corpo canônico e inclui `kid`.
pub struct Ed25519ReceiptIssuer {
    key_id: KeyId,
    signing_key: SigningKey,
}

impl Ed25519ReceiptIssuer {
    /// Constrói emissor a partir de seed explícita de 32 bytes.
    #[must_use]
    pub fn from_seed(key_id: KeyId, seed: [u8; ED25519_KEY_LEN]) -> Self {
        Self {
            key_id,
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    /// Chave pública correspondente para o key ring do verificador.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; ED25519_KEY_LEN] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Identificador da chave.
    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// Emissão síncrona para composition roots que já têm a chave; a porta assíncrona envolve.
    ///
    /// # Errors
    ///
    /// Devolve erro de backend/algoritmo ou malformação do digest/assinatura.
    pub fn issue_sync(&self, body: ReceiptBody) -> Result<SignedReceipt, ReceiptError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.receipt.issue", {
                self.issue_sync_inner(body)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.issue_sync_inner(body)
        }
    }

    fn issue_sync_inner(&self, body: ReceiptBody) -> Result<SignedReceipt, ReceiptError> {
        let canonical = canonical_bytes(&body);
        let digest = digest_for(body.hash_algorithm(), &canonical)?;
        debug_assert_eq!(digest.as_bytes().len(), 32);
        let signature = self.signing_key.sign(&canonical);
        let signature_bytes = SignatureBytes::try_from_bytes(signature.to_bytes().to_vec())?;
        Ok(SignedReceipt::from_signed(
            body,
            SignatureSuiteId::Ed25519,
            self.key_id.clone(),
            signature_bytes,
        ))
    }
}

impl fmt::Debug for Ed25519ReceiptIssuer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ed25519ReceiptIssuer")
            .field("key_id", &"<redacted>")
            .field("signing_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl ReceiptIssuer for Ed25519ReceiptIssuer {
    fn issue(&self, body: ReceiptBody) -> BoxFuture<'_, Result<SignedReceipt, ReceiptError>> {
        alloc::boxed::Box::pin(async move { self.issue_sync(body) })
    }
}

/// Verificador síncrono offline com key ring público explícito.
pub struct Ed25519ReceiptVerifier {
    keys: Vec<(KeyId, VerifyingKey)>,
}

impl Ed25519ReceiptVerifier {
    /// Verificador sem chaves; toda verificação falha fechado até inserir a chave confiável.
    #[must_use]
    pub const fn new() -> Self {
        Self { keys: Vec::new() }
    }

    /// Insere chave pública de 32 bytes associada ao `kid`; rejeita duplicata e ponto inválido.
    ///
    /// # Errors
    ///
    /// Devolve erro de chave inválida/duplicada.
    pub fn insert_key(
        &mut self,
        key_id: KeyId,
        public_key: [u8; ED25519_KEY_LEN],
    ) -> Result<(), ReceiptError> {
        if self.keys.iter().any(|(existing, _)| *existing == key_id) {
            return Err(ReceiptError::key_rejected("kid duplicado"));
        }
        let verifying = VerifyingKey::from_bytes(&public_key)
            .map_err(|_| ReceiptError::key_rejected("chave publica invalida"))?;
        self.keys.push((key_id, verifying));
        Ok(())
    }

    /// Remove uma chave do key ring (rotação/revogação).
    pub fn remove_key(&mut self, key_id: &KeyId) {
        self.keys.retain(|(existing, _)| existing != key_id);
    }
}

impl Default for Ed25519ReceiptVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Ed25519ReceiptVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ed25519ReceiptVerifier")
            .field("keys", &self.keys.len())
            .finish()
    }
}

impl ReceiptVerifier for Ed25519ReceiptVerifier {
    fn verify(&self, receipt: &SignedReceipt) -> Result<VerifiedReceipt, ReceiptError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.receipt.verify", {
                self.verify_inner(receipt)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.verify_inner(receipt)
        }
    }
}

impl Ed25519ReceiptVerifier {
    fn verify_inner(&self, receipt: &SignedReceipt) -> Result<VerifiedReceipt, ReceiptError> {
        if receipt.suite() != SignatureSuiteId::Ed25519 {
            return Err(ReceiptError::unsupported("suite de assinatura"));
        }
        let (_, verifying_key) = self
            .keys
            .iter()
            .find(|(key_id, _)| key_id == receipt.key_id())
            .ok_or_else(|| ReceiptError::key_rejected("kid desconhecido"))?;
        let signature_bytes: [u8; ED25519_SIG_LEN] = receipt
            .signature()
            .as_bytes()
            .try_into()
            .map_err(|_| ReceiptError::malformed("assinatura malformada"))?;
        let signature = Signature::from_bytes(&signature_bytes);
        let canonical = canonical_bytes(receipt.body());
        let digest = digest_for(receipt.body().hash_algorithm(), &canonical)?;
        verifying_key
            .verify_strict(&canonical, &signature)
            .map_err(|_| ReceiptError::verification_failed("assinatura invalida"))?;
        let receipt_id = ReceiptId::from_canonical_digest(receipt.body().hash_algorithm(), digest);
        Ok(VerifiedReceipt::from_verifier(receipt.clone(), receipt_id))
    }
}

fn map_header(out: &mut Vec<u8>, len: u64) {
    if len < 24 {
        out.push(0xa0 | u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0xb8);
        out.push(u8::try_from(len).unwrap_or(0));
    }
}

fn array_header(out: &mut Vec<u8>, len: u64) {
    if len < 24 {
        out.push(0x80 | u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0x98);
        out.push(u8::try_from(len).unwrap_or(0));
    }
}

fn uint(out: &mut Vec<u8>, value: u64) {
    if value < 24 {
        out.push(u8::try_from(value).unwrap_or(0));
    } else if value <= 0xff {
        out.push(0x18);
        out.push(u8::try_from(value).unwrap_or(0));
    } else if value <= 0xffff {
        out.push(0x19);
        out.extend_from_slice(&u16::try_from(value).unwrap_or(0).to_be_bytes());
    } else if value <= 0xffff_ffff {
        out.push(0x1a);
        out.extend_from_slice(&u32::try_from(value).unwrap_or(0).to_be_bytes());
    } else {
        out.push(0x1b);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn bytes(out: &mut Vec<u8>, value: &[u8]) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    if len < 24 {
        out.push(0x40 | u8::try_from(len).unwrap_or(0));
    } else if len <= 0xff {
        out.push(0x58);
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0x59);
        out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    }
    out.extend_from_slice(value);
}

fn text(out: &mut Vec<u8>, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    if len < 24 {
        out.push(0x60 | u8::try_from(len).unwrap_or(0));
    } else if len <= 0xff {
        out.push(0x78);
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0x79);
        out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    }
    out.extend_from_slice(value.as_bytes());
}

fn encode_optional_text(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => text(out, value),
        None => out.push(0xf6),
    }
}

fn encode_actor(out: &mut Vec<u8>, actor: &ActorSnapshot) {
    map_header(out, 4);
    text(out, "amr");
    match actor.amr_digest() {
        Some(digest) => bytes(out, digest.as_bytes()),
        None => out.push(0xf6),
    }
    text(out, "assurance");
    encode_assurance(out, actor.assurance());
    text(out, "refs");
    encode_refs(out, actor);
    text(out, "subject");
    text(out, actor.subject().as_str());
}

fn encode_assurance(out: &mut Vec<u8>, assurance: &Assurance) {
    map_header(out, 2);
    text(out, "level");
    text(out, assurance.level().as_str());
    text(out, "source");
    map_header(out, 1);
    match assurance.source() {
        AssuranceSource::Provider => {
            text(out, "provider");
            out.push(0xf5);
        }
        AssuranceSource::Policy => {
            text(out, "policy");
            out.push(0xf5);
        }
        AssuranceSource::Evidence(reference) => {
            text(out, "evidence");
            text(out, reference.as_str());
        }
    }
}

fn encode_refs(out: &mut Vec<u8>, actor: &ActorSnapshot) {
    map_header(out, 3);
    text(out, "agent");
    encode_optional_text(out, actor.refs().agent().map(auth_auy::AgentId::as_str));
    text(out, "mandate");
    encode_optional_text(
        out,
        actor.refs().mandate().map(auth_auy::MandateRef::as_str),
    );
    text(out, "delegation");
    encode_optional_text(
        out,
        actor
            .refs()
            .delegation()
            .map(auth_auy::DelegationId::as_str),
    );
}

fn encode_claim(out: &mut Vec<u8>, claim: &ActionClaim) {
    map_header(out, 5);
    text(out, "action");
    text(out, claim.action().as_str());
    text(out, "effect");
    text(out, claim.effect().as_str());
    text(out, "tenant");
    encode_tenant(out, claim.tenant_ref());
    text(out, "purpose");
    text(out, claim.purpose().as_str());
    text(out, "resource");
    text(out, claim.resource().as_str());
}

fn encode_tenant(out: &mut Vec<u8>, tenant: &TenantScope) {
    match tenant {
        TenantScope::Global => {
            array_header(out, 1);
            text(out, "global");
        }
        TenantScope::Tenant(id) => {
            array_header(out, 2);
            text(out, "tenant");
            text(out, id.as_str());
        }
    }
}

fn encode_evidence(out: &mut Vec<u8>, evidence: &ReceiptEvidence) {
    map_header(out, 3);
    text(out, "input");
    bytes(out, evidence.input_digest().as_bytes());
    text(out, "context");
    encode_context(out, evidence);
    text(out, "decision");
    text(out, evidence.decision().as_str());
}

fn encode_context(out: &mut Vec<u8>, evidence: &ReceiptEvidence) {
    let context = evidence.context();
    map_header(out, 4);
    text(out, "parent");
    match context.parent() {
        Some(parent) => {
            array_header(out, 2);
            text(out, parent.algorithm().as_str());
            bytes(out, parent.digest().as_bytes());
        }
        None => out.push(0xf6),
    }
    text(out, "occurred_at");
    uint(out, context.occurred_at().as_unix_seconds());
    text(out, "idempotency_key");
    text(out, context.idempotency_key().as_str());
    text(out, "confirmation_ref");
    encode_optional_text(
        out,
        context
            .confirmation_ref()
            .map(auth_auy::ConfirmationRef::as_str),
    );
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
