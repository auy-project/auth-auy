[← Anterior: Hardening e KDF](04-hardening-kdf-telemetria.md) · [Índice](README.md) · [Próximo →](06-recibos-de-acao.md)

# 05 — Risco, autorização, delegação e confirmação

**Status: operacional local.** Provado por `tests/core_contract.rs`,
`harness/auth-web/tests/integration.rs` e `harness/auth-web/tests/web.rs`. Integração com dados
reais de risco, antifraude, assinatura de delegação/mandato e ledger de confirmação durável é
responsabilidade do root e segue `manual pendente` onde depende de sistema externo.

## Risco só eleva

`RiskPolicy` recebe sinais minimizados e um `baseline` de assurance; nunca devolve permissão.

```rust
use auth_auy::{
    AssuranceLevel, EvidenceRef, RiskPolicy, RiskSignal, RiskSignalKind, RiskThresholds,
};

let policy = RiskPolicy::new(RiskThresholds::try_new(10, 20, 30, 40)?);
let signal = RiskSignal::new(
    RiskSignalKind::NewDevice,
    12,
    EvidenceRef::try_new("evidence-device-1")?,
);
let assessment = policy.evaluate(&[signal], AssuranceLevel::Aal1);
// assessment.action() == RiskAction::StepUp; required_assurance >= Aal2.
// A política de autorização ainda decide; risco não concede Permit.
```

- `RiskSignal` tem tipo fechado (`NewDevice`, `ImpossibleTravel`, `UnusualTime`, `FailedAttempts`,
  `BreachedCredential`, `UnverifiedChannel`, `Unknown`), peso e `EvidenceRef` opaca; sem IP,
  device fingerprint ou PII crua.
- `RiskThresholds::try_new(step_up, reauthenticate, deny, lock)` exige ordem monotônica e limiares
  positivos. `RiskAction` é `Continue`, `StepUp`, `Reauthenticate`, `Deny` ou `Lock`; qualquer ação
  diferente de `Continue` exige pelo menos `Aal2` e é interpretada pelo root/handler.
- O root coleta sinais e os avalia antes/na política, aplicando o fluxo correspondente
  (`StepUpPolicy`, revisão, negação). Não use `RiskAssessment` como autorização direta.
- `ConsistencyChecker::check(&IdentityEvidence)` é uma porta opcional para inconsistências
  minimizadas (`InconsistencyKind`, `Severity`, duas `EvidenceRef`) e devolve `IdentityResolution`
  com os achados; PII/CPF nunca entram no contrato. O root decide o que fazer com os achados
  (revisão, step-up, negação) sem apagar evidências do caminho de decisão.

## Autorização por requisição

`AccessRequest` nomeia ação, recurso, tenant/escopo, audiência, propósito e efeito; `AccessContext`
carrega a autoridade verificada (humano ou delegação) e, opcionalmente, um mandato verificado.

```rust
use auth_auy::{
    AccessContext, AccessRequest, ActionId, Authority, AuthzPolicy, Decision, DenyAllPolicy,
    DestinationId, EffectClass, PurposeId, RequestTarget, ResourceRef, TenantId, TenantScope,
};

let request = AccessRequest::try_new(
    RequestTarget::try_new(
        ActionId::try_new("orders:read")?,
        ResourceRef::try_new("orders:42")?,
        TenantScope::Tenant(TenantId::try_new("tenant-a")?),
        DestinationId::try_new("api-orders")?,
        PurposeId::try_new("checkout")?,
    ),
    EffectClass::ReadOnly,
);
let context = AccessContext::try_new(Authority::Human(session), None);
// `policy` implementa AuthzPolicy; DenyAllPolicy::new() é o default seguro.
let decision = policy.decide(&context, &request);
let deny_all = DenyAllPolicy::new().decide(&context, &request);
assert!(!matches!(deny_all, Decision::Permit));
```

- `AuthzPolicy::decide` é síncrona e pura/determinística na prática; para dados de política
  externos, carregue-os antes no root e deixe a decisão por requisição. Erro/ausência de store ou
  política fecha em `Deny`, nunca em `Permit`.
- `Decision` fechada: `Permit`, `Deny { reason }`, `StepUp { policy }`,
  `RequireEnrollment { factors }`, `Review { reason }`, `Confirm { effect }`. Apenas `Permit` tem
  `is_permit() == true`; as outras nunca executam efeito.
- `EffectClass::{ReadOnly, Mutating, Consequential}` é declarado na requisição e não inferido por
  método HTTP no domínio. `RequestTarget` não aceita URL livre; `ResourceRef` e `TenantId` são
  referências opacas do mapa confiável do root.
- `DenyAllPolicy::new()` nega tudo; `PolicyFn::new(|ctx, req| ...)` adapta uma função pura.
  `AuthEngine::authorize` monta `Authority::Human`; delegação/mandato usam o nível de baixo nível
  abaixo (ou o bridge do router em [`07`](07-integracao-web-router-template.md)).
- Só o `Grant` selado pelo router chega ao handler; `authorization_context::<T>()` é o mínimo
  verificado, nunca cookie/header/token bruto. O bridge não pode transformar `AuthContext` HTTP em
  tenant/escopo livre.

## Delegação de agente

Sujeito humano, agente e delegação são identidades separadas; o agente nunca é tratado como o
humano nem confirma o próprio efeito.

```rust
use auth_auy::{
    AccessContext, Authority, DelegationGrant, DelegationParties, DelegationPolicy, DestinationId,
    GrantScope, PurposeId, RevocationRef, Scope, Scopes, SubjectId, TenantScope, Timestamp,
    Validity, VerifiedDelegation, AgentId, Assurance, AssuranceLevel, AssuranceSource,
};

let validity = Validity::try_new(now, Timestamp::from_unix_seconds(1_700_001_000))?;
let scope = GrantScope::new(
    Scopes::try_new(vec![Scope::try_new("orders:read")?])?,
    audience,
    purpose,
    tenant,
    None,
);
let parties = DelegationParties::new(subject, AgentId::try_new("agent-01")?);
let grant = DelegationGrant::new(parties, scope, validity);
let verified = VerifiedDelegation::from_verified(
    grant,
    RevocationRef::from_epoch(1),
    Assurance::new(AssuranceLevel::Aal2, AssuranceSource::Policy),
);
let context = AccessContext::try_new(Authority::Delegated(verified), None);
let result = DelegationPolicy::new().validate(
    &context,
    &request,
    now,
    RevocationRef::from_epoch(1),
);
```

- `Scope` proíbe curinga/`*`, vazio e caracteres fora do alfabeto; `Scopes` não é vazio. A ação
  precisa corresponder exatamente a um escopo (`allows_action`).
- `VerifiedDelegation::from_verified` é construtor de root/adaptador após verificar assinatura,
  emissor e estado; nunca monte a partir de campos crus do request. `DelegationPolicy::validate`
  confere época de revogação, validade, audiência, propósito, tenant e escopo; retorna o
  `DenyReason` estável (`Revoked`, `Expired`, `AudienceMismatch`, `PolicyMismatch`,
  `ScopeMismatch`, `Unauthenticated`).
- Bump da época de revogação invalida delegações antigas; armazene/rotacione no root. Para o
  humano, a autoridade continua `Authority::Human`; a delegação é um caminho explícito e separado.

## Mandato econômico

```rust
use auth_auy::{
    CurrencyCode, MandatePolicy, MandateScope, MandateTerms, Money, Scope, Scopes, ServiceId,
    VerifiedMandate,
};

let issuer = ServiceId::try_new("svc-billing")?;
let scopes = Scopes::try_new(vec![Scope::try_new("orders:read")?])?;
let terms = MandateTerms::new(
    Money::try_new(500, CurrencyCode::try_new("BRL")?),
    MandateScope::new(scopes, audience, purpose, tenant),
    Timestamp::from_unix_seconds(1_700_001_000),
);
let mandate = VerifiedMandate::from_verified(issuer.clone(), terms);
let context = AccessContext::try_new(Authority::Human(session), Some(mandate));
let policy = MandatePolicy::try_new(issuer, CurrencyCode::try_new("BRL")?, 1_000)?;
policy.validate(&context, &request, now)?;
```

`Money` é inteiro em unidades menores + `CurrencyCode` (três letras maiúsculas), sem float.
`MandatePolicy::try_new` rejeita teto negativo; `validate` exige emissor confiável, não expirado,
moeda igual, valor não negativo dentro do teto, audiência/propósito/tenant/escopo exatos. Valores
fora disso retornam `DenyReason::MandateMismatch`/`Expired`. O mandato não substitui a política de
acesso: ambos precisam permitir.

## Confirmação humana de efeito consequente

```rust
use auth_auy::{
    AccessContext, AssuranceLevel, ConfirmationAcceptance, ConfirmationId, ConfirmationPolicy,
    Duration, EffectClass, Timestamp,
};

let policy = ConfirmationPolicy::new(AssuranceLevel::Aal2, Duration::from_secs(300));
let confirmation_id = ConfirmationId::try_new("confirmation-0123456789")?;
let accepted = ConfirmationAcceptance::try_accept(
    &context,
    EffectClass::Consequential,
    &confirmation_id,
    &policy,
    now,
)?;
```

- Só `EffectClass::Consequential` é confirmável; outro efeito devolve `ConfirmationRequired`.
- Só `Authority::Human` com sessão ativa, assurance >= mínima e `auth_time` presente e fresco
  (`elapsed < max_age`, `max_age > 0`) é aceito; delegação/agente devolve `ConfirmationInvalid` ou
  `InsufficientAssurance`/`AuthTimeMissing`/`FutureProof`/`ConfirmationInvalid`. O agente nunca
  confirma o próprio efeito.
- O aceite devolve `ConfirmedEffect` (id, efeito, subject), não executa o efeito. O root precisa
  ligá-lo ao pedido concreto (`ConfirmationLedger` do router, diff, idempotência) e só então
  executar e emitir o recibo ([`06`](06-recibos-de-acao.md), [`07`](07-integracao-web-router-template.md)).
- `Decision::Confirm { effect }` da `AuthzPolicy` é exigência de confirmação, não `Permit`; sem
  ledger ou rota consequente, o bridge nega/fecha. Não troque `Confirm` por `Permit` para
  “simplificar” o handler.

## Prova local

```bash
cargo test -p auth-auy --test core_contract --locked
cargo test -p auth-auy-harness --test integration --locked
cargo test -p auth-auy-harness --test web --locked
```

[← Anterior: Hardening e KDF](04-hardening-kdf-telemetria.md) · [Índice](README.md) · [Próximo →](06-recibos-de-acao.md)
