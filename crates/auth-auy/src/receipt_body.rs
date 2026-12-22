//! Corpo canônico do recibo de ação e seus valores tipados.

use alloc::vec::Vec;
use core::fmt;

use crate::assurance::Assurance;
use crate::authz::{Decision, EffectClass, TenantScope};
use crate::contract::{
    ActionId, AgentId, ConfirmationRef, DelegationId, IdempotencyKey, MandateRef, PurposeId,
    ResourceRef, ServiceId, SubjectId, Timestamp,
};
use crate::error::ReceiptError;
use crate::session::HumanSession;

/// Algoritmo de hash declarado no recibo; backend fica no adaptador opcional.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashAlgorithm {
    /// SHA-256 (default portável).
    Sha256,
    /// BLAKE3 (opt-in explícito, sem fallback silencioso).
    Blake3,
}

impl HashAlgorithm {
    /// Token estável.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }
}

/// Digest de 32 bytes; não é segredo, mas sua representação textual fica redigida.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(Vec<u8>);

impl Digest {
    /// Embrulha exatamente 32 bytes.
    ///
    /// # Errors
    ///
    /// Devolve [`ReceiptError::malformed`] se o tamanho não for 32.
    pub fn try_from_bytes(bytes: Vec<u8>) -> Result<Self, ReceiptError> {
        if bytes.len() != 32 {
            return Err(ReceiptError::malformed("digest deve ter 32 bytes"));
        }
        Ok(Self(bytes))
    }

    /// Bytes do digest.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Digest(<redacted>)")
    }
}

/// Identificador de recibo: algoritmo + digest do corpo canônico.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceiptId {
    algorithm: HashAlgorithm,
    digest: Digest,
}

impl ReceiptId {
    /// Constrói o id a partir do algoritmo e do digest canônico calculado pelo adaptador.
    #[must_use]
    pub const fn from_canonical_digest(algorithm: HashAlgorithm, digest: Digest) -> Self {
        Self { algorithm, digest }
    }

    /// Algoritmo usado.
    #[must_use]
    pub const fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }

    /// Digest do corpo canônico.
    #[must_use]
    pub const fn digest(&self) -> &Digest {
        &self.digest
    }
}

/// Claim de ação declarada no recibo; sem payload bruto.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionClaim {
    action: ActionId,
    resource: ResourceRef,
    tenant: TenantScope,
    effect: EffectClass,
    purpose: PurposeId,
}

impl ActionClaim {
    /// Cria claim explícita.
    #[must_use]
    pub const fn new(
        action: ActionId,
        resource: ResourceRef,
        tenant: TenantScope,
        effect: EffectClass,
        purpose: PurposeId,
    ) -> Self {
        Self {
            action,
            resource,
            tenant,
            effect,
            purpose,
        }
    }

    /// Ação.
    #[must_use]
    pub const fn action(&self) -> &ActionId {
        &self.action
    }

    /// Recurso.
    #[must_use]
    pub const fn resource(&self) -> &ResourceRef {
        &self.resource
    }

    /// Tenant.
    #[must_use]
    pub fn tenant(&self) -> TenantScope {
        self.tenant.clone()
    }

    /// Tenant por referência para serialização sem clone.
    #[must_use]
    pub const fn tenant_ref(&self) -> &TenantScope {
        &self.tenant
    }

    /// Classe de efeito.
    #[must_use]
    pub const fn effect(&self) -> EffectClass {
        self.effect
    }

    /// Finalidade.
    #[must_use]
    pub const fn purpose(&self) -> &PurposeId {
        &self.purpose
    }
}

/// Referências de agente/delegação/mandato do ator, sem identidades brutas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActorRefs {
    agent: Option<AgentId>,
    delegation: Option<DelegationId>,
    mandate: Option<MandateRef>,
}

impl ActorRefs {
    /// Cria referências opcionais.
    #[must_use]
    pub const fn new(
        agent: Option<AgentId>,
        delegation: Option<DelegationId>,
        mandate: Option<MandateRef>,
    ) -> Self {
        Self {
            agent,
            delegation,
            mandate,
        }
    }

    /// Agente, quando houver.
    #[must_use]
    pub const fn agent(&self) -> Option<&AgentId> {
        self.agent.as_ref()
    }

    /// Delegação, quando houver.
    #[must_use]
    pub const fn delegation(&self) -> Option<&DelegationId> {
        self.delegation.as_ref()
    }

    /// Mandato, quando houver.
    #[must_use]
    pub const fn mandate(&self) -> Option<&MandateRef> {
        self.mandate.as_ref()
    }
}

/// Snapshot do ator para o corpo do recibo; nunca contém payload/PII/segredo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActorSnapshot {
    subject: SubjectId,
    refs: ActorRefs,
    assurance: Assurance,
    amr_digest: Option<Digest>,
}

impl ActorSnapshot {
    /// Cria snapshot a partir de campos já verificados.
    #[must_use]
    pub const fn try_new(
        subject: SubjectId,
        refs: ActorRefs,
        assurance: Assurance,
        amr_digest: Option<Digest>,
    ) -> Self {
        Self {
            subject,
            refs,
            assurance,
            amr_digest,
        }
    }

    /// Subject pseudônimo.
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// Monta o ator a partir de uma sessão humana verificada, sem PII/segredo.
    #[must_use]
    pub fn from_human_session(
        session: &HumanSession,
        refs: ActorRefs,
        amr_digest: Option<Digest>,
    ) -> Self {
        Self {
            subject: session.session().subject().clone(),
            refs,
            assurance: session.session().assurance().clone(),
            amr_digest,
        }
    }

    /// Referências de ator.
    #[must_use]
    pub const fn refs(&self) -> &ActorRefs {
        &self.refs
    }

    /// Assurance declarada.
    #[must_use]
    pub const fn assurance(&self) -> &Assurance {
        &self.assurance
    }

    /// Digest opcional do ledger `amr` (nunca o ledger bruto).
    #[must_use]
    pub const fn amr_digest(&self) -> Option<&Digest> {
        self.amr_digest.as_ref()
    }
}

/// Resumo fechado da decisão registrada no recibo.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DecisionSummary {
    /// Permissão emitida.
    Permit,
    /// Negada.
    Denied,
    /// Step-up exigido.
    StepUpRequired,
    /// Revisão exigida.
    ReviewRequired,
    /// Efeito confirmado por humano.
    Confirmed,
}

impl DecisionSummary {
    /// Deriva o resumo de uma decisão do contrato.
    #[must_use]
    pub const fn from_decision(decision: &Decision) -> Self {
        match decision {
            Decision::Permit => Self::Permit,
            Decision::Deny { .. } => Self::Denied,
            Decision::StepUp { .. } => Self::StepUpRequired,
            Decision::RequireEnrollment { .. } | Decision::Review { .. } => Self::ReviewRequired,
            Decision::Confirm { .. } => Self::Confirmed,
        }
    }

    /// Token estável.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::Denied => "denied",
            Self::StepUpRequired => "step_up_required",
            Self::ReviewRequired => "review_required",
            Self::Confirmed => "confirmed",
        }
    }
}

/// Schema fechado do corpo de recibo.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SchemaVersion {
    /// `auth-auy/receipt/v1`.
    V1,
}

impl SchemaVersion {
    /// Versão atual.
    pub const CURRENT: Self = Self::V1;

    /// Token de schema.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        "auth-auy/receipt/v1"
    }
}

/// Cabeçalho do corpo: schema, issuer e algoritmo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptHeader {
    schema: SchemaVersion,
    issuer: ServiceId,
    hash_algorithm: HashAlgorithm,
}

impl ReceiptHeader {
    /// Cria cabeçalho com schema atual.
    #[must_use]
    pub const fn new(issuer: ServiceId, hash_algorithm: HashAlgorithm) -> Self {
        Self {
            schema: SchemaVersion::CURRENT,
            issuer,
            hash_algorithm,
        }
    }

    /// Schema.
    #[must_use]
    pub const fn schema(&self) -> SchemaVersion {
        self.schema
    }

    /// Serviço emissor.
    #[must_use]
    pub const fn issuer(&self) -> &ServiceId {
        &self.issuer
    }

    /// Algoritmo de hash do corpo/id.
    #[must_use]
    pub const fn hash_algorithm(&self) -> HashAlgorithm {
        self.hash_algorithm
    }
}

/// Contexto temporal/idempotente do recibo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptContext {
    occurred_at: Timestamp,
    idempotency_key: IdempotencyKey,
    parent: Option<ReceiptId>,
    confirmation_ref: Option<ConfirmationRef>,
}

impl ReceiptContext {
    /// Cria contexto explícito.
    #[must_use]
    pub const fn new(
        occurred_at: Timestamp,
        idempotency_key: IdempotencyKey,
        parent: Option<ReceiptId>,
        confirmation_ref: Option<ConfirmationRef>,
    ) -> Self {
        Self {
            occurred_at,
            idempotency_key,
            parent,
            confirmation_ref,
        }
    }

    /// Instante lógico da operação.
    #[must_use]
    pub const fn occurred_at(&self) -> Timestamp {
        self.occurred_at
    }

    /// Chave de idempotência.
    #[must_use]
    pub const fn idempotency_key(&self) -> &IdempotencyKey {
        &self.idempotency_key
    }

    /// Recibo pai na cadeia.
    #[must_use]
    pub const fn parent(&self) -> Option<&ReceiptId> {
        self.parent.as_ref()
    }

    /// Referência de confirmação humana.
    #[must_use]
    pub const fn confirmation_ref(&self) -> Option<&ConfirmationRef> {
        self.confirmation_ref.as_ref()
    }
}
