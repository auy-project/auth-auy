# A5–A6 — Recibos de ação: núcleo e adaptador opcional

> **Fases:** A5 (núcleo puro) e A6 (adaptador `auth-auy-receipts`). **Estado:** implementadas no workspace (evidência manual/CI pendente).
> **Entrada:** A5 exige A4 verde 2×; A6 exige A5 verde 2×. **Norma:**
> [`../../MODULE.md`](../../MODULE.md) e
> [`../design/05-recibos-de-acao.md`](../design/05-recibos-de-acao.md). **Fronteira:** o recibo
> prova que o **serviço** atestou ator/assurance/ação no contexto declarado; não é assinatura
> pessoal/qualificada do usuário, não prova leitura/intenção física, não substitui prova
> WebAuthn/ICP-Brasil/eIDAS e não é CRI/identidade legal. `SHA-256` é o default portável;
> `BLAKE3` é opção explícita; `Ed25519` é baseline; PQC é extensão futura sob ADR.

## A5 — Núcleo puro (recibos)

### 1. Objetivo e modelo

- Tipos públicos da frente: `HashAlgorithm { Sha256, Blake3 }` (identificador de protocolo;
  backend fica no adaptador), `Digest` opaco, `ReceiptId { algorithm, digest }`, `ActionClaim`,
  `ActorSnapshot`, `ReceiptBody`, `SchemaVersion`, `ReceiptIssuer`, `ReceiptVerifier`,
  `SignedReceipt`, `VerifiedReceipt`, `ReceiptError`, e enums fechados
  (`OperationId`/registro fechado, `EffectClass`, `SignatureSuiteId`, `TenantScope`,
  `DecisionSummary`, `IdempotencyKey`, `ServiceId`, `KeyId`).
- `ActorSnapshot { subject: SubjectId, agent: Option<AgentId>, delegation: Option<DelegationRef>,
  mandate: Option<MandateRef>, assurance: Assurance, amr_digest: Option<Digest> }` é derivado de
  `AccessContext`/`AccessRequest`; nunca recebe identidade/assurance/escopo livres do handler.
- `ReceiptBody { schema, issuer, hash_algorithm, actor, operation, resource, tenant, effect,
  input_digest, decision, occurred_at, idempotency_key, parent: Option<ReceiptId>,
  confirmation_ref: Option<ConfirmationRef> }`; `ReceiptBody` é a única fonte do conteúdo
  assinado; `ReceiptId = H(domínio || bytes_canônicos_do_corpo)` (hash implementado no adaptador
  A6; assinatura não entra no id).
- `SignedReceipt { body, suite: SignatureSuiteId, key_id: KeyId, signature: SignatureBytes }`;
  `VerifiedReceipt` opaco, produzido somente por `ReceiptVerifier`.
- Portas:
  - `ReceiptIssuer`: future boxed (`BoxFuture`) porque KMS/HSM/ledger podem ser assíncronos;
  - `ReceiptVerifier`: síncrono com key ring público já carregado localmente; resolução remota de
    chave é porta assíncrona separada, não esconde `await` atrás de trait síncrono.
- Proibições: sem `Default`, campos públicos, `From<String>`, `Value`/JSON/`HashMap` no corpo
  seguro, payload bruto, e-mail, CPF, IP, device fingerprint, prompt, documento, segredo, token,
  cookie ou chave privada. `input_digest` é hash de payload canônico (hash não é anonimização);
  sem payload cru no recibo.
- Erros `ReceiptError` estáveis/redigidos; `code/message/reproduce/hint?/retryable?`; `Debug`
  redige `SignedReceipt`/chaves/segredos; `no_std + alloc` no núcleo, sem `unsafe`/`unwrap`/
  `expect`.

### 2. Passos de A5

1. Confirmar A4 verde 2×; escrever primeiro fixtures e testes estruturais:
   `receipt.no_raw_payload`, `receipt.not_forgeable`, `ui.receipt_not_forgeable.rs`,
   `ui.receipt_no_default.rs`, `ui.receipt_no_raw_payload.rs`,
   `ui.receipt_id_not_public_construct.rs`, `ui.receipt_actor_requires_verified.rs`; pares em
   `tests/ui-pass/`; rodar vermelho.
2. Implementar em `crates/auth-auy/src/receipt.rs` (ou módulo equivalente aprovado) os tipos
   acima, identificadores/exames fechados, `ActorSnapshot`/`ReceiptBody`/`SignedReceipt`/
   `VerifiedReceipt` opacos, `ReceiptIssuer`/`ReceiptVerifier` e erros; sem cripto/hash/serialização
   no núcleo.
3. Provar que `ReceiptBody`/`ActorSnapshot`/`ActionClaim` não aceitam `payload`, `actor: &str`,
   `Value`, `f64` ou mapa aberto; `Debug`/erro não vazam PII/segredo; `HashAlgorithm`/suíte
   cobrem allowlist e algoritmo é campo autenticado do corpo, não trilha solta.
4. Registrar na ADR de recibo (própria, antes do adaptador) o schema `auth-auy/receipt/v1`,
   domínio, canonicalização (CBOR determinístico RFC 8949 §4.2; JCS é alternativa por schema,
   nunca os dois), codificador/decodificador, suíte Ed25519 baseline, política de chaves/rotação e
   evolução PQC; nenhuma implementação de hash/assinatura antes dessa decisão.
5. Rodar `./tools/verify.sh --strict` 2×; teste de remoção: remover campo obrigatório/privacidade
   ou `ReceiptId` opaco, aceitar `Value`/payload bruto, permitir `Default`/construtor direto de
   `VerifiedReceipt`; cada mutação deve acusar. Atualizar `MODULE.md`/`auth.contract`.

### 3. DoD de A5

- [ ] `ActionClaim`/`ActorSnapshot`/`ReceiptBody`/`ReceiptId`/`SignedReceipt`/
      `VerifiedReceipt`/portas/erros existem, são opacos e não têm `Default`, campo público,
      `From<String>` ou payload/PII/segredo.
- [ ] `ActorSnapshot` deriva de `AccessContext`/`AccessRequest`; `ReceiptId` é derivado do corpo
      canônico (contrato) e a assinatura não entra nele; `HashAlgorithm`/suíte explicitados.
- [ ] `ReceiptIssuer` assíncrono com `BoxFuture`, `ReceiptVerifier` síncrono com key ring local;
      núcleo sem cripto/hash/canonicalização/serialização/serializador; `no_std` compila.
- [ ] `receipt.no_raw_payload`, fixtures `ui.*`/`ui-pass`, redação e `boundary.imports` verdes;
      `./tools/verify.sh --strict` 2×; teste de remoção registrado.
- [ ] ADR de schema/canonicalização/assinatura anexada; A6 bloqueada até esta ADR.
- [ ] Rollback: remover módulo/testes de A5 preservando A4 verde 2×.

## A6 — Adaptador `auth-auy-receipts`

### 4. Objetivo e decisões antes do código

Criar crate separado `crates/auth-auy-receipts` (`default = []`, `std`, sem `unsafe`), com
dependências fixadas/auditadas (`sha2`, `ed25519-dalek`, codec CBOR/COSE escolhido na ADR,
`blake3` **opcional**). Dependências de hash/assinatura/serialização nunca entram no núcleo;
a feature `blake3`/`action-receipts-blake3` fica desligada por default. BLAKE3 não substitui
Ed25519 nem cadeia/âncora: Ed25519 assina o corpo canônico; BLAKE3/SHA-256 só alimentam
`ReceiptId`/`input_digest`/`parent` quando explicitamente escolhidos.

Regras de implementação:

1. **Canonicalização e decoder hostis:** CBOR determinístico RFC 8949 §4.2; schema fechado
   `auth-auy/receipt/v1`; domínio de hash separado; sem `float`, mapas abertos, chaves duplicadas,
   comprimento indefinido, tags não declaradas, representações não canônicas; limites de tamanho/
   profundidade aplicados **antes** de alocar/parsear; `schema` desconhecido ou campo obrigatório
   ausente falha fechado; uma única codificação canônica por schema; Protobuf não é corpo
   assinado (se usado, só transporte com evolução própria).
2. **Hash:** `Sha256` default; `Blake3` somente com feature habilitada e construtor/verificador
   correspondente; `HashAlgorithm` no corpo/`ReceiptId` é coberto pela assinatura/bytes
   protegidos; `AcceptedHashAlgorithms` é allowlist explícita; algoritmo/suíte fora da allowlist
   ou divergente do `ReceiptId`/corpo falha; sem backend BLAKE3 falha fechado e **nunca** troca
   silenciosamente por SHA-256. `parent` é `ReceiptId` auto-descritivo; elos mistos verificam pelo
   algoritmo do próprio `ReceiptId`, sem conversão de digest. SHA-256 tem vetores conhecidos;
   BLAKE3 tem vetores de referência e comparação cruzada; ganho de performance só com medição no
   caso real (o custo dominante costuma ser assinatura/KMS/ledger).
3. **Assinatura:** Ed25519 (RFC 8032) sobre os bytes canônicos do corpo; suíte e `key_id` entram
   no input assinado/protegido; `key_id` só identifica, não autentica; key ring público confiável
   e política de rotação/revogação ficam no adaptador/root; chave privada em KMS/HSM/root, nunca
   no crate; chave desconhecida/revogada/versão errada falha fechado. Não usar `b3ed25519`/
   EdDSA-BLAKE3 como se fosse Ed25519 padrão sem ADR criptográfica e suíte explícita; se houver
   pré-hash, suíte distinta declarada. PQC (ML-DSA/SLH-DSA/híbrido) é apenas enum/porta/seam
   futuro com feature/ADR; nenhuma implementação ou desempenho PQC é afirmada aqui.
4. **Transação/outbox:** o adaptador não promete atomicidade entre banco e ledger; root usa
   outbox/transação/idempotência: intenção de recibo + emissão/anchor antes do sucesso; falha
   fecha resposta; retry com mesma `IdempotencyKey` não duplica; `ConfirmationLedger` do router
   confirma efeito, mas não emite recibo. `receipt.outbox_idempotent` e `receipt.confirm_human`
   são provados no harness/root de A8 com falha injetada, não por dublê frouxo.
5. **Privacidade e imutabilidade:** golden/erro/log sem subject/e-mail/CPF/IP/payload/segredo;
   hash não anonimiza; retenção/finalidade no root; “imutável” = tamper-evident, ordem/ausência
   exigem cadeia append-only + âncora externa (Merkle/transparency/RFC 3161) no root; rotação de
   chave/rejeição de revogada e key ring fora do crate.

### 5. Passos de A6

1. Confirmar A5 verde 2× e a ADR de canonicalização/assinatura/hashes; criar crate
   `auth-auy-receipts` com `default = []`, `publish = true` (se for publicar adaptador), deps
   pinadas e `deny.toml`/CI.
2. Congelar vetores de referência SHA-256/BLAKE3 e CBOR determinístico em `tests/vectors/`; criar
   testes hostis do decoder (`duplicate map key`, `indefinite length`, `non-canonical integer`,
   `unknown tag`, `depth/size limit`, `missing field`, `unknown schema`, `float`) antes do
   decoder.
3. Implementar canonicalizador/decoder, `Sha256Hasher`/`Blake3Hasher`, `Ed25519` issuer/verifier
   e key ring local com limites, erros fechados e zeroização/redação no adaptador; BLAKE3 atrás
   de feature (`blake3`/nome ratificado); sem `unsafe`; fixed versions.
4. Provar: `receipt.deterministic_id` (mesmo corpo/relógio/entradas ⇒ mesmos bytes/id), round-trip
   offline, `receipt.tamper_detected` (alterar qualquer campo quebra assinatura/id),
   `receipt.unknown_algorithm_rejected`, `receipt.hash_mismatch_rejected`,
   `receipt.schema_unknown_rejected`, `receipt.canonical_decoder_limits`, `receipt.key_rotation`
   (rotação/revogação/desconhecida), `receipt.blake3_vectors`, `receipt.sha256_vectors`,
   `receipt.no_pii`, `receipt.parent_chain` (cadeia alterada/reordenada/elo misto),
   `receipt.no_raw_payload`.
5. Provar a feature matrix: sem feature BLAKE3, `HashAlgorithm::Blake3` falha fechado e
   construtores BLAKE3 não existem (fixture `tests/ui`); com feature, `tests/ui-pass` e vetores
   passam; `cargo test --no-default-features`, `--all-features`, `cargo hack --each-feature`,
   `cargo tree -e features`; nunca fallback silencioso.
6. Adicionar fuzz target do decoder (workspace excluído, nightly, smoke 30 s no CI contínuo;
   crash vira fixture determinística) e teste de limites/DoS de decoder; manter fuzz fora do
   `verify --strict` e registrar cobertura limitada.
7. Rodar `./tools/verify.sh --strict` 2×; teste de remoção: desautorizar assinatura, permitir
   `none`/suíte desconhecida, aceitar chave revogada, trocar algoritmo, remover limite de
   profundidade/tamanho, deixar BLAKE3 cair para SHA-256 sem feature, abrir payload cru; cada
   mutação deve acusar. Atualizar `auth.contract`, `MODULE.md`, ADR e docs de uso.

### 6. DoD de A6

- [ ] Crate `auth-auy-receipts` separado compila com `--no-default-features` e `--all-features`;
      `sha2`/`ed25519-dalek`/codec e `blake3` opcional pinados/auditados; núcleo intacto.
- [ ] Canonicalização/schema/domínio/limites/decoder hostil implementados e provados; nenhuma
      serialização/binário/crypto/hash no núcleo.
- [ ] SHA-256 default e BLAKE3 opt-in com vetores conhecidos; algoritmo autenticado/allowlist;
      mismatch/unknown/sem-feature falham fechado; `parent` misto verificado pelo id.
- [ ] Ed25519 baseline assina corpo canônico; `key_id`/suíte/hash protegidos; key ring público
      local, revogação/rotação/desconhecida falham; chave privada nunca no crate; PQC apenas seam
      futuro com ADR, sem alegação de suporte.
- [ ] Provas `receipt.*` listadas verdes, incluindo decoder hostil; `receipt.outbox_idempotent`
      e `receipt.confirm_human` executados no harness A8 com falha injetada e registrados como
      pendência até A8 (não declarar antes).
- [ ] Golden/erro/`Debug` sem PII/payload/segredo; `tests/ui`/`ui-pass` da feature verdes;
      `cargo package --list` limpo de `_ref/`/docs/vectors pesados; `verify --strict` 2×; teste
      de remoção registrado.
- [ ] ADR de canonicalização/assinatura/hash/rotação e documentação atualizadas; fuzz smoke
      registrado com seed/cobertura limitada.

## 7. Riscos, mitigação e rollback

| Risco | Mitigação |
|---|---|
| Corpo não canônico/ambíguo assinado | CBOR determinístico único por schema, decoder hostil/limites, vetores e fuzz |
| BLAKE3 virar default oculto ou cair para SHA-256 sem feature | feature off default, crate sem backend falha fechado, vetores e fixtures ui/ui-pass |
| `HashAlgorithm`/`key_id` fora da assinatura | campos cobertos pelo corpo/input protegido; alteração quebra verificação; allowlist explícita |
| Chave privada/segredo no crate ou log | chave só KMS/HSM/root; `Debug` redigido; testes de PII/segredo e `secrets.absent` |
| Cadeia “imutável” sem âncora | parent + append-only + anchor externo no root; documentar que o crate só garante tamper-evidence |
| Outbox/ledger tratar recibo como atômico sem prova | falha injetada/idempotência no harness A8; não publicar recibo pendente como efeito concluído |
| PQC/hash secreto prometido sem implementação | enum/seam sem runtime; ADR e feature futuras; limites honestos em A11 |

**Rollback A5:** remover módulo/testes/ADR de recibo do núcleo e voltar A4 verde 2×. **Rollback
A6:** remover crate `auth-auy-receipts`/feature/deps/vetores do workspace; A5 permanece puro e
verde. Nenhuma publicação de adaptador antes do aceite A9 e da ADR de canonicalização/assinatura.
