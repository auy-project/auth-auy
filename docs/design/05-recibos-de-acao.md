# auth-auy — recibos de ação assinados

> **Atualização (2026-12-22):** o desenho foi implementado em `auth-auy`/`auth-auy-receipts` e no
> harness, com SHA-256 default, BLAKE3 opt-in e Ed25519; revisão criptográfica independente,
> anchor externa e PQC seguem `manual pendente`. O texto abaixo preserva o desenho de origem;
> estado atual em [`../usage/06-recibos-de-acao.md`](../usage/06-recibos-de-acao.md).

> **Estado:** proposta de desenho. Não é contrato, não ativa gate, não autoriza release.
> **Norma:** [`../../MODULE.md`](../../MODULE.md) e `../../../MAIA-manifest/manifesto/`; em
> divergência, o `MODULE.md` prevalece.
> **Relacionado:** [`02-integracao-ia-profunda.md`](02-integracao-ia-profunda.md),
> [`04-mfa-assurance-e-liberacao.md`](04-mfa-assurance-e-liberacao.md),
> [`06-integracao-web-e-empacotamento.md`](06-integracao-web-e-empacotamento.md) e
> [`07-consumo-do-router.md`](07-consumo-do-router.md).
> **Referência de conjunto:** [`../../../_NOTES/FRAMEWORK/docs/design/07-integracao-ia-profunda.md`](../../../_NOTES/FRAMEWORK/docs/design/07-integracao-ia-profunda.md).

## 0. Veredito

Fica aprovada a 2ª frente como **recibo de ação assinado pelo serviço** (`action receipt`), opcional
e sem dependências criptográficas no núcleo. O recibo é um objeto tipado, canônico, verificável
offline e vinculado à autoridade verificada (`AccessContext`: humano, agente, delegação e mandate).

O que ele **não** é: não é assinatura pessoal do usuário, não prova que o humano clicou fisicamente
sem prova do usuário e não tem valor de assinatura qualificada ICP-Brasil/eIDAS. O recibo prova que
o serviço, com a chave `key_id`, atestou aquele ator/assurance/ação no contexto declarado; para
não repúdio forte do usuário é necessária prova adicional (WebAuthn/assinatura do usuário ou
assinatura qualificada externa).

**Decisão sobre BLAKE3:** aceito como perfil de hash **opcional**, não obrigatório e não padrão.
`SHA-256` permanece o perfil portável/compliance; `BLAKE3` fica atrás de feature do adaptador de
recibos, escolhido explicitamente, e o recibo declara o algoritmo. Se um consumidor/auditoria não
aceitar BLAKE3 (FIPS/NIST ou interoperabilidade), basta não habilitar a feature; o núcleo não muda.
BLAKE3 não é pré-requisito para a frente de recibos nem para o build básico.

## 1. O que o recibo comprova

| Mecanismo | Comprova | Não comprova |
|---|---|---|
| Recibo assinado pelo serviço | O serviço, dono de `key_id`, atestou ator, assurance, operação, recurso, digest e instante | Que o humano assinou pessoalmente; o próprio serviço pode emitir; assinatura qualificada |
| Assinatura WebAuthn/passkey do usuário | Posse de autenticador do usuário sobre um desafio ligado à ação | Identidade legal por si; legitimidade do conteúdo |
| Assinatura qualificada externa (ICP-Brasil/eIDAS) | Assinatura conforme PKI/regime aplicável | Fraude, adequação do valor ou intenção profunda |

O recibo do app é útil para trilha de auditoria, integridade, correlação e prova de política. Não
deve ser apresentado como “não repúdio do usuário” sem uma assinatura do usuário.

## 2. Modelo proposto

```rust
pub enum HashAlgorithm {
    Sha256, // portável/compliance; default do adaptador
    Blake3, // opcional; só com feature no adaptador
}

pub struct ReceiptId {
    pub algorithm: HashAlgorithm,
    pub digest: Digest, // bytes opacos; nunca String
}

pub struct ActorSnapshot {
    pub subject: SubjectId,                 // pseudônimo
    pub agent: Option<AgentId>,
    pub delegation: Option<DelegationRef>,
    pub mandate: Option<MandateRef>,
    pub assurance: Assurance,               // nível + fonte
    pub amr_digest: Option<Digest>,         // se a política exigir snapshot dos fatores
}

pub struct ReceiptBody {
    pub schema: SchemaVersion,              // auth-auy/receipt/v1
    pub issuer: ServiceId,
    pub hash_algorithm: HashAlgorithm,
    pub actor: ActorSnapshot,
    pub operation: OperationId,             // registro fechado de operações
    pub resource: ResourceRef,
    pub tenant: TenantScope,                // Global ou Tenant(TenantId)
    pub effect: EffectClass,
    pub input_digest: Digest,               // payload canônico, nunca payload bruto
    pub decision: DecisionSummary,          // Permit/Confirm/requer step-up resolvido
    pub occurred_at: Timestamp,             // Clock injetado
    pub idempotency_key: IdempotencyKey,
    pub parent: Option<ReceiptId>,          // opcional; cadeia/stream
    pub confirmation_ref: Option<ConfirmationRef>,
}

pub struct SignedReceipt {
    pub body: ReceiptBody,
    pub suite: SignatureSuiteId,            // ex.: Ed25519; futura ML-DSA/SLH-DSA/híbrido
    pub key_id: KeyId,
    pub signature: SignatureBytes,
}
```

Regras:

- `ReceiptBody` é a única fonte do conteúdo assinado. `ReceiptId` é derivado:
  `H(domínio || bytes_canônicos_do_corpo)`; a assinatura não entra no `ReceiptId`.
- `ActorSnapshot` deriva de `AccessContext`/`AccessRequest`; o handler não passa identidade, assurance
  ou escopo livres para o emissor.
- Nada de payload bruto, e-mail, CPF, IP, device fingerprint, prompt, documento, segredo ou token.

## 3. BLAKE3 vs SHA-256

**Recomendação:** `SHA-256` como default portável do adaptador; `BLAKE3` como perfil opt-in.

| Critério | SHA-256 | BLAKE3 |
|---|---|---|
| Padronização/FIPS | NIST/FIPS; aceito em auditorias que exigem algoritmos aprovados | Não é FIPS/NIST; verificar status IETF antes de auditoria externa |
| Desempenho | Serial (Merkle-Damgård) | Árvore interna, paralelismo/SIMD; ganho depende do tamanho e da plataforma |
| Digest | 32 bytes; alvo clássico de colisão ~128 bits/pré-imagem ~256 bits | 32 bytes; alvos clássicos equivalentes em ordem de grandeza |
| Papel aqui | `receipt_id`, `parent_id`, `input_digest`, cadeia | Mesmos papéis quando habilitado |
| Custo na lib | Sem cripto no núcleo; `sha2` no adaptador | Sem cripto no núcleo; `blake3` atrás de feature no adaptador |

- **O recebido precisa declarar o algoritmo**, e o algoritmo deve estar coberto pela assinatura/
  headers protegidos; não pode ser trilha solta que o verificador usa para escolher bytes sem
  autenticação. O verificador aplica uma **allowlist explícita** (`AcceptedHashAlgorithms`), nunca
  “aceita qualquer algoritmo declarado”.
- `parent: ReceiptId` é auto-descritivo: uma cadeia pode ter elos SHA-256 e BLAKE3, desde que cada
  verificador do elo use o algoritmo do `ReceiptId` e do corpo assinado. Não confunda isso com
  conversão de digest entre algoritmos.
- **BLAKE3 não substitui a cadeia nem a âncora de imutabilidade.** O Merkle interno do BLAKE3 é
  paralelismo de um único input; ele não prova ordem, ausência de reescrita ou timestamp. Isso
  continua sendo `parent`/sequência + armazenamento append-only + âncora externa.
- Ganho de performance de BLAKE3 deve ser **medido** no caso real (recibos normalmente são pequenos
  e o custo dominante costuma ser assinatura/KMS/ledger/network). Sem medição, não afirmar ganho.
- Se BLAKE3 for impeditivo (compliance, interoperabilidade ou superfície), ele pode ser removido
  desligando a feature e migrando recibos; SHA-256 e o contrato comum permanecem.

## 4. Assinatura e suíte

- **Baseline:** Ed25519 (RFC 8032) sobre os bytes canônicos do recibo (ou envelope COSE_Sign1,
  RFC 9052). Ed25519 é determinístico e compacto.
- **Não usar** `b3ed25519`/EdDSA com BLAKE3 como se fosse Ed25519 padrão sem ADR e revisão
  criptográfica: muda o perfil de verificação. Se houver pré-hash, é uma suíte explícita
  (`Ed25519-Prehash-...`) com domínio e bytes definidos; o verificador não deve confundir com
  Ed25519 comum.
- Ed25519 assina a mensagem (e usa SHA-512 internamente); BLAKE3 não é requisito da assinatura
  Ed25519. O caminho mais interoperável é assinar o corpo canônico com Ed25519 e usar `HashAlgorithm`
  para `ReceiptId`/`parent_id`/`input_digest`.
- **PQC:** Ed25519 cai com Shor. Para recibos de vida longa/alta garantia, prever suítes
  `ML-DSA` (FIPS 204), `SLH-DSA` (FIPS 205) ou híbrido Ed25519+ML-DSA no adaptador, com tamanho e
  custo medidos. Determinismo dos bytes de assinatura não é universal em PQC (esquemas hedged podem
  ser mais seguros); determinístico deve ser o corpo canônico/`ReceiptId`, não uma obrigação cega
  sobre a assinatura.
- `key_id` + `suite` + `hash_algorithm` entram no input assinado/protegido; `key_id` só identifica,
  não autentica. A chave pública confiável e a política de rotação ficam no root/adaptador. Chave
  privada nunca mora no crate.

## 5. Canonicalização e determinismo

- **Recomendação:** CBOR determinístico (RFC 8949 §4.2) para o corpo assinado, com schema fechado,
  sem `float`, sem mapas abertos e com domínio `auth-auy/receipt/v1`. JCS (RFC 8785) é alternativa
  se o consumidor exigir JSON canônico; escolher um por versão de schema, nunca os dois. Protobuf
  **não** é o corpo canônico assinado: se aparecer, é transporte/envelope e obedece a evolução
  descrita em [`06:4.4`](06-integracao-web-e-empacotamento.md).
- O decodificador limita tamanho/profundidade antes de alocar, rejeita chaves duplicadas,
  comprimentos indefinidos, tags não declaradas e representações não canônicas; `schema`
  desconhecido ou campo obrigatório ausente falha fechado. Chave/rotação (`key_id`) é resolvida
  por key ring público confiável no adaptador/root, nunca por dica do recibo.
- `ReceiptBody` usa enumerações fechadas (`OperationId`, `EffectClass`, `HashAlgorithm`,
  `SignatureSuiteId`, `TenantScope`); nada de `Value`/string livre no caminho assinado.
- `occurred_at` vem de `Clock` injetado; `IdempotencyKey`/ids são entradas. O mesmo corpo com as
  mesmas entradas produz os mesmos bytes e o mesmo `ReceiptId`.
- Gele vetores conhecidos (`tests/vectors/`) e compare BLAKE3/SHA-256 com implementações de
  referência; rejeite encoding não canônico na verificação.

## 6. Portas, adaptador e transação

**Núcleo puro (`auth-auy`):** tipos `ActionClaim`/`ActorSnapshot`/`ReceiptBody`/`SignedReceipt`
(data only), `HashAlgorithm`, `ReceiptId`, enums fechados, erros e portas:

```rust
use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;

pub type BoxFuture<'a, T> =
    Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ReceiptIssuer {
    fn issue<'a>(
        &'a self,
        claim: ActionClaim,
    ) -> BoxFuture<'a, Result<SignedReceipt, ReceiptError>>;
}

pub trait ReceiptVerifier {
    fn verify(&self, receipt: &SignedReceipt) -> Result<VerifiedReceipt, ReceiptError>;
}
```

`ReceiptIssuer` pode ser assíncrono (KMS/HSM/ledger); o núcleo é `no_std + alloc` proposto e a
porta usa future boxed sem `async-trait`. `ReceiptVerifier` é síncrono quando o key ring público
está local; verificação remota fica em resolvedor/porta assíncrona separada, sem esconder `await`
atrás de trait síncrono. O adaptador concreto decide o armazenamento e a verificação; o núcleo
não implementa hash, assinatura, serialização binária ou rede. Tipos “verificados” são opacos e
pertencem à fronteira de confiança do adaptador/root; tipos não provam honestidade criptográfica
de um adaptador externo.

**Adaptador opcional (`auth-auy-receipts`, feature `action-receipts`; layout em
[`06:4.2`](06-integracao-web-e-empacotamento.md)):**

- implementa canonicalização, `sha2`/`blake3`, Ed25519/COSE e key ring;
- `blake3` é feature própria do adaptador, desligada por default; a superfície só reexporta o
  adaptador sob `action-receipts`/`action-receipts-blake3`, sem lógica sob `cfg`; `HashAlgorithm::Blake3`
  sem backend habilitado falha fechado, nunca cai silenciosamente para SHA-256;
- dependências (`ed25519-dalek`, `sha2`, `blake3`, codec CBOR/COSE, futuras PQC) ficam fora do
  núcleo; `default = []`; o pacote não inclui `_ref/` nem material de estudo no `.crate`.

**Transação e falha fechada:** o `auth-auy` não promete atomicidade entre banco e ledger externo.
Quando uma operação exige recibo, o destino deve usar outbox/transação e idempotência: ação +
intenção de recibo, emissão/ancoragem, só então resposta de sucesso; falha fecha a resposta e não
finge que a ação ocorreu. Se o efeito já foi aplicado e o recibo ficou pendente, o estado precisa
ser explícito. Cadeia global no núcleo criaria serialização; prefira stream por tenant/sujeito ou
lotes Merkle no adaptador. No `router-auy` 0.5.0, `ConfirmationLedger` confirma o efeito com o
`Grant`/`EffectRequest`, mas não emite recibo; a emissão e o vínculo recibo↔confirmação ficam no
adaptador/root, conforme [`07-consumo-do-router.md`](07-consumo-do-router.md).

## 7. Privacidade, imutabilidade e limites

- Hash não é anonimização: `input_digest`/`ip_hash`/`device_hash` de dados de baixa entropia podem
  ser confirmados por dicionário e continuam dados pessoais. Não incluir IP/device por default;
  usar `ResourceRef`/`ContextRef` opacos e somente o mínimo com finalidade e base legal.
- O recibo carrega pseudônimo e referências; sem PII bruta, payload, segredo ou prompt. Retenção e
  finalidade ficam no root; transparência ao usuário quando aplicável.
- “Imutável” significa tamper-evident: alterar o corpo invalida a assinatura; ordem/ausência exige
  cadeia e armazenamento append-only; reescrita completa só é detectável com âncora confiável
  (raiz Merkle publicada, transparency log, timestamp RFC 3161). Compromisso da chave privada
  forja recibos: armazenamento em KMS/HSM e rotação são do root.
- Recibo assinado pelo app não é assinatura qualificada nem prova de que o humano leu o conteúdo;
  para ações sensíveis, combinar com `Confirm`/step-up e eventual prova do usuário.

## 8. Garantias de compilação e provas propostas

- `ReceiptBody`/`ActionClaim` sem `Default`; `HashAlgorithm`, `SignatureSuiteId`, `OperationId`,
  `EffectClass`, `TenantScope` explícitos; `ReceiptIssuer` não aceita `actor: &str` ou payload cru.
- `SignedReceipt`/`VerifiedReceipt` com campos privados/opacos; o consumidor não fabrica recibo
  verificado nem escolhe chave privada no crate.
- `ReceiptIssuer` é object-safe com future boxed, sem `async-trait` no núcleo; `no_std + alloc`
  e ausência de `unsafe`/`unwrap`/`expect` no caminho público são verificados por
  `cargo test --no-default-features` e `tests/ui` (`rust.no_std_feature_matrix`).
- `HashAlgorithm`/`SignatureSuiteId` existem no núcleo apenas como identificadores de protocolo; a
  feature `blake3` do adaptador controla o backend. Constructores/perfis BLAKE3 do adaptador não
  existem sem a feature: `tests/ui` prova a indisponibilidade do caminho gated e `tests/ui-pass`
  prova o caminho habilitado; em runtime, `HashAlgorithm::Blake3` sem backend falha fechado e
  nunca troca o algoritmo declarado por SHA-256.
- Provas comportamentais propostas:
  - `receipt.deterministic_id`: mesmas entradas/relógio produzem mesmo `ReceiptId` e bytes;
  - `receipt.tamper_detected`: alteração de qualquer campo falha verificação;
  - `receipt.unknown_algorithm_rejected`: algoritmo/suíte fora da allowlist falha fechado;
  - `receipt.hash_mismatch_rejected`: `HashAlgorithm` divergente do `ReceiptId`/corpo falha;
  - `receipt.schema_unknown_rejected`: `schema` desconhecido/obrigatório ausente falha fechado;
  - `receipt.canonical_decoder_limits`: chaves duplicadas, indefinidos, tags não declaradas,
    profundidade/tamanho e não canônico são rejeitados antes de alocar;
  - `receipt.key_rotation`: `key_id` resolve pelo key ring público/rotação; chave revogada ou
    desconhecida falha fechada; `key_id` não autentica sozinho;
  - `receipt.blake3_vectors` / `receipt.sha256_vectors`: vetores conhecidos e round-trip offline;
  - `receipt.no_pii`: golden/erro não contém subject/email/IP/payload/segredo;
  - `receipt.parent_chain`: cadeia alterada/reordenada é detectada; elos mistos verificam pelo
    algoritmo do próprio `ReceiptId`;
  - `receipt.no_raw_payload`: `ActionClaim`/`ReceiptBody` não aceitam payload bruto, `actor: &str`
    ou `Value` livre;
  - `receipt.outbox_idempotent`: retry com mesma `IdempotencyKey` não duplica recibo;
  - `receipt.confirm_human`: recibo de efeito consequente só referencia confirmação humana válida.
- `tests/ui` também prova que `ReceiptBody`/`ActionClaim` sem `Default` e enums fechados não são
  construídos por omissão; cada diagnóstico esperado resolve em ≤ 2 passos.
- Nenhum teste existe ainda; a tabela é backlog de prova. A fronteira de confiança é explícita:
  assinatura/verificação criptográfica pertence ao adaptador auditado, não ao núcleo puro.

## 9. Limites honestos

- Nada aqui foi implementado, compilado, medido ou homologado; nomes e assinaturas são proposta.
- BLAKE3 é escolha opcional; não é FIPS/NIST e seu status normativo deve ser conferido antes de uso
  com auditoria externa. Ganho de performance não foi medido.
- A interoperabilidade de canonicalização/assinatura entre linguagens e runtimes (CBOR/JCS/COSE,
  vetores conhecidos, envelope Protobuf se houver) ainda não foi executada; confirme com vetores
  de referência e revisão criptográfica antes de tratá-la como contrato de verificação externa.
- ML-DSA/SLH-DSA/híbridos são extensão futura; não há suíte PQC implementada.
- Recibo do serviço não substitui assinatura do usuário/qualificada, timestamp confiável, WORM ou
  orientação jurídica/LGPD; esses elementos ficam no adaptador/root/consumidor.
- `key_id` não é âncora de confiança; verificação offline depende de key ring público confiável e
  de política de rotação/revogação.
