[← Anterior: Risco e autoridade](05-risco-autorizacao-delegacao.md) · [Índice](README.md) · [Próximo →](07-integracao-web-router-template.md)

# 06 — Recibos de ação

**Status: operacional local.** Provado por `crates/auth-auy-receipts/src/tests.rs`,
`tests/core_contract.rs`, `harness/auth-web/tests/outbox.rs` e
`harness/auth-web/tests/allocations.rs`. Revisão criptográfica independente, chaves em KMS/HSM e
âncora externa permanecem `manual pendente`.

## O que o recibo prova

Um `SignedReceipt`/`VerifiedReceipt` prova que um serviço, com um par de chaves conhecido, decidiu
e registrou uma ação sobre um recurso/tenant com evidência de decisão, em dado instante e chave de
idempotência. Ele **não** é assinatura pessoal/qualificada do usuário, não prova que o usuário
clicou manualmente e não contém payload bruto nem PII.

## Montar o corpo canônico

O caminho ergonômico é `ReceiptBody::builder`. Todos os campos são explícitos e tipados:

```rust
use auth_auy::{
    ActionClaim, ActionId, ActorRefs, ActorSnapshot, DecisionSummary, Digest, EffectClass,
    HashAlgorithm, IdempotencyKey, PurposeId, ReceiptBody, ReceiptContext, ReceiptEvidence,
    ReceiptHeader, ReceiptId, ResourceRef, ServiceId, TenantId, TenantScope, Timestamp,
};

let header = ReceiptHeader::new(
    ServiceId::try_new("svc-orders")?,
    HashAlgorithm::Sha256, // SHA-256 é o default; Blake3 exige feature no adaptador
);
let actor = ActorSnapshot::from_human_session(
    &session, // HumanSession verificada (01)
    ActorRefs::new(None, None, None), // agent/delegation/mandate, quando houver
    None, // digest opcional do ledger amr, nunca o ledger bruto
);
let claim = ActionClaim::new(
    ActionId::try_new("orders:create")?,
    ResourceRef::try_new("orders:42")?,
    TenantScope::Tenant(TenantId::try_new("tenant-a")?),
    EffectClass::Mutating,
    PurposeId::try_new("checkout")?,
);
let context = ReceiptContext::new(
    Timestamp::from_unix_seconds(1_700_000_000),
    IdempotencyKey::try_new("idem-0123456789")?,
    parent_receipt,      // Option<ReceiptId>: encadeia recibos
    confirmation_ref,    // Option<ConfirmationRef>: confirmação humana, quando houver
);
let input_digest = Digest::try_from_bytes(vec![5; 32])?; // digest do input canônico, não o input
let evidence = ReceiptEvidence::new(input_digest, DecisionSummary::Permit, context);
let body = ReceiptBody::builder(header)
    .actor(actor)
    .claim(claim)
    .evidence(evidence)
    .build()?;
```

`ReceiptBody::try_new(header, actor, claim, evidence)` também existe para código já tipado;
`builder` deixa claro o que é obrigatório e falha com `ReceiptError::malformed` se faltar ator,
claim ou evidência. `ReceiptBody` expõe `schema`, `issuer`, `hash_algorithm`, `operation`,
`resource`, `tenant`, `effect`, `input_digest`, `decision`, `occurred_at`, `idempotency_key`,
`parent` e `confirmation_ref`.

O digest de input é calculado pelo root/adaptador sobre a representação canônica do input;
“hashear” não anonimiza dado de baixa entropia. Não coloque payload, CPF, e-mail, token ou cookie
no corpo. `DecisionSummary::from_decision(&decision)` converte a decisão da política em resumo
(`Permit`, `Denied`, `StepUpRequired`, `ReviewRequired`, `Confirmed`).

## Canonicalização, `ReceiptId` e hash

```rust
use auth_auy_receipts::{body_digest, canonical_bytes, digest_for, receipt_id};
use auth_auy::HashAlgorithm;

let canonical = canonical_bytes(&body);          // CBOR determinístico, schema fixo
let digest = body_digest(&body)?;                // algoritmo declarado no próprio corpo
let id = receipt_id(&body)?;                     // ReceiptId = algoritmo + digest canônico
```

- O CBOR tem ordem de mapa fixa (`hash`, `actor`, `claim`, `issuer`, `schema`, `evidence`) e
  tamanhos/limites fechados; não há campos arbitrários, `Value` solto ou serialização de payload.
- O `ReceiptId` é determinístico e cobre o corpo canônico **sem** a assinatura; o mesmo corpo
  produz o mesmo id em qualquer processo/execução.
- `HashAlgorithm::Sha256` é o default portável. `HashAlgorithm::Blake3` só funciona com a feature
  `blake3` em `auth-auy-receipts` (ou `action-receipts-blake3` na fachada); sem ela,
  `digest_for`/`body_digest`/`receipt_id` devolvem `ReceiptError::unsupported`, sem troca silenciosa
  para SHA-256. O algoritmo vai declarado no corpo, então o verificador sabe qual usar.
- BLAKE3 é escolha de performance/integridade; **não** é NIST/FIPS e ainda não é RFC finalizado.
  Use SHA-256 quando compliance/auditoria exigir FIPS; a escolha é do root, por recibo.
- `Digest` tem 32 bytes; `ReceiptId`/`Digest`/`SignatureBytes` redigem `Debug`. Não dependa de
  `Debug` para persistir nem serialize esses tipos diretamente sem um formato de root documentado.

## Assinar e verificar (Ed25519)

```rust
use auth_auy::{KeyId, ReceiptIssuer, ReceiptVerifier};
use auth_auy_receipts::{Ed25519ReceiptIssuer, Ed25519ReceiptVerifier};

let key_id = KeyId::try_new("key-01")?;
// `kms` é uma porta do root; nunca hardcode a seed nem a coloque em log.
let seed: [u8; 32] = kms.load_seed("key-01")?;
let issuer = Ed25519ReceiptIssuer::from_seed(key_id.clone(), seed);
let signed = issuer.issue_sync(body)?; // ou `issuer.issue(body).await?` pela porta
let expected_id = receipt_id(signed.body())?;

let mut verifier = Ed25519ReceiptVerifier::new();
verifier.insert_key(key_id, issuer.public_key_bytes())?;
let verified = verifier.verify(&signed)?;
assert_eq!(verified.receipt_id(), &expected_id);
```

- `Ed25519ReceiptIssuer::from_seed` guarda a chave privada; `public_key_bytes()` entrega a chave
  pública para o key ring. Em produção a seed/chave privada vive em KMS/HSM/cofre; `from_seed` é
  para o root que já possui a chave e para testes.
- `Ed25519ReceiptIssuer::issue_sync` assina o corpo canônico e anexa `SignatureSuiteId::Ed25519`,
  `KeyId` e 64 bytes de assinatura; a porta `ReceiptIssuer::issue` é o invólucro assíncrono para
  KMS/ledger. A assinatura cobre o CBOR canônico do corpo, não a própria assinatura.
- `Ed25519ReceiptVerifier::new` começa sem chaves e falha fechado; `insert_key(kid, public_key)`
  rejeita `kid` duplicado e chave pública inválida; `remove_key` retira uma chave na rotação.
  `verify` rejeita suíte divergente, `kid` desconhecido, algoritmo sem backend, assinatura
  adulterada e corpo alterado; devolve `VerifiedReceipt` com `receipt_id()`/`body()`.
- `Debug` de emissor, recibo assinado, assinatura e verifier não expõe seed, `kid`, assinatura nem
  corpo sensível. Erros (`ReceiptError`) têm `code`, `message`, `reproduce`, `hint?`, `retryable?`
  e não repetem segredo.
- O adaptador cobre canonicalização, hash e assinatura do corpo em memória. Ele **não** fornece
  codec de leitura/serialização do envelope `SignedReceipt`; o root deve persistir os campos
  tipados (corpo canônico + suíte + `kid` + assinatura) num formato próprio versionado e
  reconstruí-los para `verify`, ou evoluir o adaptador com ADR/teste de vetores. Não invente
  payload extra nem confie em decoder ad hoc sem limites (chaves duplicadas, indefinidos, tags).
- BLAKE3 + Ed25519: o corpo declara BLAKE3 e a assinatura continua Ed25519 sobre o CBOR canônico;
  o verificador precisa da feature `blake3` para recalcular o digest. PQC (ML-DSA/SLH-DSA/híbrido)
  é extensão futura; `SignatureSuiteId` só tem `Ed25519` hoje.

## Outbox, idempotência e cadeia

- A persistência/entrega do recibo é do root. O harness demonstra `ReceiptOutbox::issue_once(&issuer,
  body)` com retry após falha injetada: a mesma `IdempotencyKey` devolve o mesmo recibo sem
  duplicar. Em produção use transação/outbox durável (SQL/fila) ou store equivalente; o outbox em
  memória é referência de prova, não persistência.
- Emita depois da decisão `Permit`/confirmação e antes/depois do efeito conforme a sua estratégia
  de consistência; se o efeito for consequente, amarre `confirmation_ref`/id de confirmação e
  registre o recibo na outbox na mesma transação lógica. O `ConfirmationLedger` do router não é
  emissor de recibo.
- `parent: Option<ReceiptId>` encadeia recibos para trilha de auditoria; cada elo referencia o id
  canônico do anterior. O adapter não mantém ledger nem âncora externa (timestamp/blockchain/HSM
  anchor) — isso é decisão do root, se necessária.
- Chaves: mantenha todas as chaves públicas antigas necessárias para verificar recibos ainda
  retidos; adicione a nova antes de emitir e só remova após a retenção/rotação. Isolamento de
  `kid` por ambiente evita confusão de chave.

## Prova local

```bash
cargo test -p auth-auy-receipts --all-features --locked
cargo test -p auth-auy-receipts --no-default-features --locked
cargo test -p auth-auy-harness --test outbox --locked
cargo test -p auth-auy-harness --test allocations --all-features --locked
```

[← Anterior: Risco e autoridade](05-risco-autorizacao-delegacao.md) · [Índice](README.md) · [Próximo →](07-integracao-web-router-template.md)
