//! Tipos de delegação, escopo, mandato e revogação verificados.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::assurance::Assurance;
use crate::authz::TenantScope;
use crate::contract::{
    ActionId, AgentId, DestinationId, MandateRef, PurposeId, ServiceId, SubjectId, Timestamp,
};
use crate::error::AuthError;
use crate::session::Validity;

/// Código de moeda ISO 4217 simples (três letras maiúsculas).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CurrencyCode(String);

impl CurrencyCode {
    /// Valida código de moeda.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] se não tiver exatamente três letras ASCII maiúsculas.
    pub fn try_new(value: &str) -> Result<Self, AuthError> {
        if value.len() != 3 || !value.bytes().all(|byte| byte.is_ascii_uppercase()) {
            return Err(AuthError::invalid_input("moeda inválida"));
        }
        Ok(Self(String::from(value)))
    }

    /// Código textual.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CurrencyCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Valor monetário inteiro em unidades menores + moeda, sem ponto flutuante.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Money {
    minor_units: i128,
    currency: CurrencyCode,
}

impl Money {
    /// Cria valor inteiro com moeda explícita.
    #[must_use]
    pub const fn try_new(minor_units: i128, currency: CurrencyCode) -> Self {
        Self {
            minor_units,
            currency,
        }
    }

    /// Unidades menores (inteiro).
    #[must_use]
    pub const fn minor_units(&self) -> i128 {
        self.minor_units
    }

    /// Moeda.
    #[must_use]
    pub const fn currency(&self) -> &CurrencyCode {
        &self.currency
    }

    /// Se o valor é não negativo.
    #[must_use]
    pub const fn is_non_negative(&self) -> bool {
        self.minor_units >= 0
    }
}

/// Escopo de ação/serviço, sem curinga implícito ou explícito.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Scope(String);

impl Scope {
    /// Valida escopo; `*` é proibido.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para vazio, longo, curinga ou caractere proibido.
    pub fn try_new(value: &str) -> Result<Self, AuthError> {
        if value.is_empty()
            || value.len() > 128
            || value.contains('*')
            || value.bytes().any(|byte| {
                !(byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'_' | b'-' | b'/'))
            })
        {
            return Err(AuthError::invalid_input("escopo inválido ou curinga"));
        }
        Ok(Self(String::from(value)))
    }

    /// Valor textual.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Conjunto não vazio de escopos explícitos.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scopes(Vec<Scope>);

impl Scopes {
    /// Cria conjunto não vazio.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] se vazio.
    pub fn try_new(scopes: Vec<Scope>) -> Result<Self, AuthError> {
        if scopes.is_empty() {
            return Err(AuthError::invalid_input("escopos vazios"));
        }
        Ok(Self(scopes))
    }

    /// Escopos na ordem declarada.
    #[must_use]
    pub fn as_slice(&self) -> &[Scope] {
        &self.0
    }

    /// Se o escopo permite exatamente a ação solicitada.
    #[must_use]
    pub fn allows_action(&self, action: &ActionId) -> bool {
        self.0.iter().any(|scope| scope.as_str() == action.as_str())
    }
}

/// Termos de escopo de uma delegação ou mandato.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantScope {
    scopes: Scopes,
    audience: DestinationId,
    purpose: PurposeId,
    tenant: TenantScope,
    mandate_ref: Option<MandateRef>,
}

impl GrantScope {
    /// Cria escopo explícito de delegação.
    #[must_use]
    pub const fn new(
        scopes: Scopes,
        audience: DestinationId,
        purpose: PurposeId,
        tenant: TenantScope,
        mandate_ref: Option<MandateRef>,
    ) -> Self {
        Self {
            scopes,
            audience,
            purpose,
            tenant,
            mandate_ref,
        }
    }

    /// Escopos permitidos.
    #[must_use]
    pub const fn scopes(&self) -> &Scopes {
        &self.scopes
    }

    /// Destino/audiência nomeado.
    #[must_use]
    pub const fn audience(&self) -> &DestinationId {
        &self.audience
    }

    /// Finalidade.
    #[must_use]
    pub const fn purpose(&self) -> &PurposeId {
        &self.purpose
    }

    /// Tenant explícito (ou global explícito).
    #[must_use]
    pub fn tenant(&self) -> TenantScope {
        self.tenant.clone()
    }

    /// Referência de mandato associada, quando houver.
    #[must_use]
    pub const fn mandate_ref(&self) -> Option<&MandateRef> {
        self.mandate_ref.as_ref()
    }
}

/// Identidades da delegação: sujeito humano e agente distinto.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationParties {
    subject: SubjectId,
    actor: AgentId,
}

impl DelegationParties {
    /// Cria partes explícitas.
    #[must_use]
    pub const fn new(subject: SubjectId, actor: AgentId) -> Self {
        Self { subject, actor }
    }

    /// Sujeito humano delegante.
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// Agente delegado.
    #[must_use]
    pub const fn actor(&self) -> &AgentId {
        &self.actor
    }
}

/// Delegação declarada antes da verificação de assinatura/revogação pelo root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationGrant {
    parties: DelegationParties,
    scope: GrantScope,
    validity: Validity,
}

impl DelegationGrant {
    /// Cria delegação com partes, escopo e validade explícitos.
    #[must_use]
    pub const fn new(parties: DelegationParties, scope: GrantScope, validity: Validity) -> Self {
        Self {
            parties,
            scope,
            validity,
        }
    }

    /// Partes.
    #[must_use]
    pub const fn parties(&self) -> &DelegationParties {
        &self.parties
    }

    /// Escopo.
    #[must_use]
    pub const fn scope(&self) -> &GrantScope {
        &self.scope
    }

    /// Validade.
    #[must_use]
    pub const fn validity(&self) -> Validity {
        self.validity
    }
}

/// Época de revogação observada pelo root; bump invalida delegações antigas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RevocationRef(u64);

impl RevocationRef {
    /// Cria referência de época.
    #[must_use]
    pub const fn from_epoch(epoch: u64) -> Self {
        Self(epoch)
    }

    /// Época representada.
    #[must_use]
    pub const fn epoch(self) -> u64 {
        self.0
    }
}

/// Delegação verificada e opaca; produzida apenas após validação no adaptador/root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDelegation {
    grant: DelegationGrant,
    revocation_ref: RevocationRef,
    assurance_at_grant: Assurance,
}

impl VerifiedDelegation {
    /// Embrulha delegação já verificada pelo root.
    #[must_use]
    pub const fn from_verified(
        grant: DelegationGrant,
        revocation_ref: RevocationRef,
        assurance_at_grant: Assurance,
    ) -> Self {
        Self {
            grant,
            revocation_ref,
            assurance_at_grant,
        }
    }

    /// Grant original.
    #[must_use]
    pub const fn grant(&self) -> &DelegationGrant {
        &self.grant
    }

    /// Época de revogação no momento da verificação.
    #[must_use]
    pub const fn revocation_ref(&self) -> RevocationRef {
        self.revocation_ref
    }

    /// Assurance declarada na emissão.
    #[must_use]
    pub const fn assurance_at_grant(&self) -> &Assurance {
        &self.assurance_at_grant
    }
}

/// Escopo e prazo de um mandato.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MandateScope {
    scopes: Scopes,
    audience: DestinationId,
    purpose: PurposeId,
    tenant: TenantScope,
}

impl MandateScope {
    /// Cria escopo de mandato.
    #[must_use]
    pub const fn new(
        scopes: Scopes,
        audience: DestinationId,
        purpose: PurposeId,
        tenant: TenantScope,
    ) -> Self {
        Self {
            scopes,
            audience,
            purpose,
            tenant,
        }
    }

    /// Escopos permitidos.
    #[must_use]
    pub const fn scopes(&self) -> &Scopes {
        &self.scopes
    }

    /// Audiência.
    #[must_use]
    pub const fn audience(&self) -> &DestinationId {
        &self.audience
    }

    /// Finalidade.
    #[must_use]
    pub const fn purpose(&self) -> &PurposeId {
        &self.purpose
    }

    /// Tenant.
    #[must_use]
    pub fn tenant(&self) -> TenantScope {
        self.tenant.clone()
    }
}

/// Termos econômicos e de escopo de um mandato verificado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MandateTerms {
    money: Money,
    scope: MandateScope,
    expires_at: Timestamp,
}

impl MandateTerms {
    /// Cria termos explícitos.
    #[must_use]
    pub const fn new(money: Money, scope: MandateScope, expires_at: Timestamp) -> Self {
        Self {
            money,
            scope,
            expires_at,
        }
    }

    /// Valor e moeda.
    #[must_use]
    pub const fn money(&self) -> &Money {
        &self.money
    }

    /// Escopo.
    #[must_use]
    pub const fn scope(&self) -> &MandateScope {
        &self.scope
    }

    /// Expiração.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

/// Mandato verificado e opaco; produzido após validação de assinatura/emissor no root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMandate {
    issuer: ServiceId,
    terms: MandateTerms,
}

impl VerifiedMandate {
    /// Embrulha mandato já verificado pelo root.
    #[must_use]
    pub const fn from_verified(issuer: ServiceId, terms: MandateTerms) -> Self {
        Self { issuer, terms }
    }

    /// Emissor verificado.
    #[must_use]
    pub const fn issuer(&self) -> &ServiceId {
        &self.issuer
    }

    /// Termos verificados.
    #[must_use]
    pub const fn terms(&self) -> &MandateTerms {
        &self.terms
    }
}
