//! Assinatura, verificação e portas do recibo de ação.

use alloc::vec::Vec;
use core::fmt;

use crate::authz::{EffectClass, TenantScope};
use crate::contract::{
    ActionId, BoxFuture, ConfirmationRef, IdempotencyKey, KeyId, OperationId, ResourceRef,
    ServiceId, Timestamp,
};
use crate::error::{AuthError, ReceiptError};

pub use crate::receipt_body::{
    ActionClaim, ActorRefs, ActorSnapshot, DecisionSummary, Digest, HashAlgorithm, ReceiptContext,
    ReceiptHeader, ReceiptId, SchemaVersion,
};

/// Evidências hasheadas/decisão/contexto do corpo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptEvidence {
    input_digest: Digest,
    decision: DecisionSummary,
    context: ReceiptContext,
}

impl ReceiptEvidence {
    /// Cria evidência explícita.
    #[must_use]
    pub const fn new(
        input_digest: Digest,
        decision: DecisionSummary,
        context: ReceiptContext,
    ) -> Self {
        Self {
            input_digest,
            decision,
            context,
        }
    }

    /// Digest do input canônico (hash não é anonimização).
    #[must_use]
    pub const fn input_digest(&self) -> &Digest {
        &self.input_digest
    }

    /// Resumo da decisão.
    #[must_use]
    pub const fn decision(&self) -> DecisionSummary {
        self.decision
    }

    /// Contexto temporal/idempotente.
    #[must_use]
    pub const fn context(&self) -> &ReceiptContext {
        &self.context
    }
}

/// Corpo único do recibo assinado; campos privados e sem payload/PII/segredo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptBody {
    header: ReceiptHeader,
    actor: ActorSnapshot,
    claim: ActionClaim,
    evidence: ReceiptEvidence,
}

impl ReceiptBody {
    /// Cria corpo com todas as partes explícitas.
    #[must_use]
    pub const fn try_new(
        header: ReceiptHeader,
        actor: ActorSnapshot,
        claim: ActionClaim,
        evidence: ReceiptEvidence,
    ) -> Self {
        Self {
            header,
            actor,
            claim,
            evidence,
        }
    }

    /// Inicia builder fluente; `build` rejeita partes obrigatórias ausentes.
    #[must_use]
    pub const fn builder(header: ReceiptHeader) -> ReceiptBodyBuilder {
        ReceiptBodyBuilder {
            header,
            actor: None,
            claim: None,
            evidence: None,
        }
    }

    /// Cabeçalho.
    #[must_use]
    pub const fn header(&self) -> &ReceiptHeader {
        &self.header
    }

    /// Snapshot do ator.
    #[must_use]
    pub const fn actor(&self) -> &ActorSnapshot {
        &self.actor
    }

    /// Claim de ação.
    #[must_use]
    pub const fn claim(&self) -> &ActionClaim {
        &self.claim
    }

    /// Evidências/decisão/contexto.
    #[must_use]
    pub const fn evidence(&self) -> &ReceiptEvidence {
        &self.evidence
    }

    /// Schema do corpo.
    #[must_use]
    pub const fn schema(&self) -> SchemaVersion {
        self.header.schema()
    }

    /// Serviço emissor.
    #[must_use]
    pub const fn issuer(&self) -> &ServiceId {
        self.header.issuer()
    }

    /// Algoritmo de hash do corpo.
    #[must_use]
    pub const fn hash_algorithm(&self) -> HashAlgorithm {
        self.header.hash_algorithm()
    }

    /// Operação registrada (alias de claim.action).
    #[must_use]
    pub const fn operation(&self) -> &ActionId {
        self.claim.action()
    }

    /// Recurso.
    #[must_use]
    pub const fn resource(&self) -> &ResourceRef {
        self.claim.resource()
    }

    /// Tenant.
    #[must_use]
    pub fn tenant(&self) -> TenantScope {
        self.claim.tenant()
    }

    /// Efeito.
    #[must_use]
    pub const fn effect(&self) -> EffectClass {
        self.claim.effect()
    }

    /// Digest do input.
    #[must_use]
    pub const fn input_digest(&self) -> &Digest {
        self.evidence.input_digest()
    }

    /// Decisão.
    #[must_use]
    pub const fn decision(&self) -> DecisionSummary {
        self.evidence.decision()
    }

    /// Instante lógico.
    #[must_use]
    pub const fn occurred_at(&self) -> Timestamp {
        self.evidence.context().occurred_at()
    }

    /// Idempotência.
    #[must_use]
    pub const fn idempotency_key(&self) -> &IdempotencyKey {
        self.evidence.context().idempotency_key()
    }

    /// Pai na cadeia.
    #[must_use]
    pub const fn parent(&self) -> Option<&ReceiptId> {
        self.evidence.context().parent()
    }

    /// Referência de confirmação.
    #[must_use]
    pub const fn confirmation_ref(&self) -> Option<&ConfirmationRef> {
        self.evidence.context().confirmation_ref()
    }
}

/// Builder fluente do corpo canônico; mantém a obrigatoriedade das partes no `build`.
pub struct ReceiptBodyBuilder {
    header: ReceiptHeader,
    actor: Option<ActorSnapshot>,
    claim: Option<ActionClaim>,
    evidence: Option<ReceiptEvidence>,
}

impl ReceiptBodyBuilder {
    /// Define o ator verificado/snapshot.
    #[must_use]
    pub fn actor(mut self, actor: ActorSnapshot) -> Self {
        self.actor = Some(actor);
        self
    }

    /// Define a claim de ação.
    #[must_use]
    pub fn claim(mut self, claim: ActionClaim) -> Self {
        self.claim = Some(claim);
        self
    }

    /// Define a evidência/decisão/contexto.
    #[must_use]
    pub fn evidence(mut self, evidence: ReceiptEvidence) -> Self {
        self.evidence = Some(evidence);
        self
    }

    /// Fecha o corpo; partes ausentes falham com `ReceiptError::malformed`.
    ///
    /// # Errors
    ///
    /// Devolve [`ReceiptError::malformed`] quando ator, claim ou evidência não foram definidos.
    pub fn build(self) -> Result<ReceiptBody, ReceiptError> {
        let Some(actor) = self.actor else {
            return Err(ReceiptError::malformed("recibo sem ator"));
        };
        let Some(claim) = self.claim else {
            return Err(ReceiptError::malformed("recibo sem claim"));
        };
        let Some(evidence) = self.evidence else {
            return Err(ReceiptError::malformed("recibo sem evidência"));
        };
        Ok(ReceiptBody::try_new(self.header, actor, claim, evidence))
    }
}

/// Suíte de assinatura declarada; baseline é Ed25519.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureSuiteId {
    /// Ed25519 (RFC 8032).
    Ed25519,
}

impl SignatureSuiteId {
    /// Token estável.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
        }
    }
}

/// Bytes de assinatura (64 bytes); nunca exibidos em `Debug`/`Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct SignatureBytes(Vec<u8>);

impl SignatureBytes {
    /// Embrulha assinatura de 64 bytes.
    ///
    /// # Errors
    ///
    /// Devolve [`ReceiptError::malformed`] se o tamanho não for 64.
    pub fn try_from_bytes(bytes: Vec<u8>) -> Result<Self, ReceiptError> {
        if bytes.len() != 64 {
            return Err(ReceiptError::malformed("assinatura deve ter 64 bytes"));
        }
        Ok(Self(bytes))
    }

    /// Bytes da assinatura, para verificação no adaptador.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SignatureBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SignatureBytes(<redacted>)")
    }
}

/// Recibo assinado; a assinatura não entra no `ReceiptId`.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedReceipt {
    body: ReceiptBody,
    suite: SignatureSuiteId,
    key_id: KeyId,
    signature: SignatureBytes,
}

impl SignedReceipt {
    /// Monta recibo assinado emitido pelo adaptador.
    #[must_use]
    pub const fn from_signed(
        body: ReceiptBody,
        suite: SignatureSuiteId,
        key_id: KeyId,
        signature: SignatureBytes,
    ) -> Self {
        Self {
            body,
            suite,
            key_id,
            signature,
        }
    }

    /// Corpo assinado.
    #[must_use]
    pub const fn body(&self) -> &ReceiptBody {
        &self.body
    }

    /// Suíte.
    #[must_use]
    pub const fn suite(&self) -> SignatureSuiteId {
        self.suite
    }

    /// Chave identificadora (não autentica por si só).
    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// Assinatura bruta.
    #[must_use]
    pub const fn signature(&self) -> &SignatureBytes {
        &self.signature
    }
}

impl fmt::Debug for SignedReceipt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignedReceipt")
            .field("suite", &self.suite)
            .field("key_id", &"<redacted>")
            .field("signature", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Recibo verificado por `ReceiptVerifier`; não pode ser construído por literal/Default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReceipt {
    receipt: SignedReceipt,
    receipt_id: ReceiptId,
}

impl VerifiedReceipt {
    /// Construtor explícito reservado a implementações de `ReceiptVerifier`.
    #[must_use]
    pub const fn from_verifier(receipt: SignedReceipt, receipt_id: ReceiptId) -> Self {
        Self {
            receipt,
            receipt_id,
        }
    }

    /// Recibo assinado verificado.
    #[must_use]
    pub const fn receipt(&self) -> &SignedReceipt {
        &self.receipt
    }

    /// Id determinístico verificado.
    #[must_use]
    pub const fn receipt_id(&self) -> &ReceiptId {
        &self.receipt_id
    }

    /// Corpo verificado.
    #[must_use]
    pub const fn body(&self) -> &ReceiptBody {
        self.receipt.body()
    }
}

/// Porta assíncrona de emissão (KMS/HSM/ledger podem ser assíncronos).
pub trait ReceiptIssuer: Send + Sync {
    /// Emite recibo assinado para o corpo canônico.
    fn issue(&self, body: ReceiptBody) -> BoxFuture<'_, Result<SignedReceipt, ReceiptError>>;
}

/// Porta síncrona de verificação offline com key ring público já carregado.
pub trait ReceiptVerifier: Send + Sync {
    /// Verifica assinatura, algoritmo, suíte, chave e derive o id.
    fn verify(&self, receipt: &SignedReceipt) -> Result<VerifiedReceipt, ReceiptError>;
}

/// Operação opcional registrada em recibo; mantém o tipo tipado sem string livre.
pub fn operation_id(value: &str) -> Result<OperationId, AuthError> {
    OperationId::try_new(value)
}
