# Referências: autorização, risco e camadas de liberação

> **Status: levantamento de estudo, não contrato.** Clones fixados em
> [`_ref/SOURCES.md`](../../_ref/SOURCES.md) (segunda captura, 2026-12-22). Leitura estática, sem
> build/teste.

Fontes: `_ref/casbin-rs`, `_ref/cedar`, `_ref/openfga`, `_ref/opa`, `_ref/keyring`,
`_ref/kirino`, `_ref/sui-id`, `_ref/authelia`, `_ref/zitadel`. Complementa
[`06-mfa-stepup-assurance.md`](06-mfa-stepup-assurance.md).

## 1. Quatro formas de expressar “quem pode o quê”

| Abordagem | Modelo e forma | Decisão/default | Onde roda | Encaixe para `auth-auy` |
|---|---|---|---|---|
| **Casbin-RS** | PERM em arquivo (request/policy/effect/matcher), políticas CSV, RBAC/ABAC via matcher Rhai (`_ref/casbin-rs/README.md:125-163`; `src/enforcer.rs:240-262`) | Efeito configurável (`some allow`, `!some deny`, prioridade); sem regra pode dar `Indeterminate` (`src/effector.rs:54-63`); enforcer desabilitado devolve `true` (`src/enforcer.rs:233-236`) | Biblioteca Rust em processo; não thread-safe sem lock (`README.md:106-108`) | Possível adaptador para ACL/RBAC clássico; fraco em validação tipada; cuidado com fail-open |
| **Cedar** | `permit`/`forbid` sobre `(principal, action, resource, context)`; schema de entidades/contexto (`_ref/cedar/cedar-policy/README.md:19-27`; `cedar-policy-core/src/authorizer.rs:96-154`) | Default deny; `forbid` vence; sem `permit` ⇒ Deny; validação de política/schema (`validator.rs:67-140`) | Biblioteca Rust embutida; `EntityLoader`/batched e partial evaluation (`authorizer.rs:80-125`) | **Primeiro candidato** a adaptador opcional em Rust: política declarativa, schema e atributos de assurance/contexto |
| **OpenFGA** | ReBAC estilo Zanzibar; modelo `schema 1.1` com relações e tuplas; ABAC via condição CEL (`_ref/openfga/docs/check/README.md:45-62,210-258`) | Ausência de caminho ⇒ `Allowed: false` (default deny); consistência/configurável (`internal/graph/check.go:185-207`) | Servidor Go (ou embutido em Go); memória é efêmera (`README.md:25-68`) | Adaptador de serviço quando o problema dominante é relação/grafo (times, pastas, tenants) |
| **OPA/Rego** | Política Rego sobre `input`/`data` JSON; sem formato fixo de request (`_ref/opa/docs/docs/comparisons/access-control-systems.md:74-83`; `v1/rego/rego.go:340-348`) | Query pode ser undefined; `default allow := false` é convenção (`docs/docs/cheatsheet.md:47-56`) | Go embutido ou serviço HTTP/gRPC/Wasm; não é biblioteca Rust nativa | Adaptador de serviço quando a organização já padronizou OPA; capabilities restritas |
| **Função pura de tabela** (`sui-id`) | `authorize(role, Action) -> Decision`, enum exaustivo e default deny (`_ref/sui-id/crates/sui-id-core/src/identity/authz.rs`) | Todo par não listado nega; regras puras e totais, sem I/O | In-process, sem dependência | Modelo do **contrato** `AuthzPolicy`: decisão declarativa e fechada; engines concretas são adaptadores |

Conclusão: `auth-auy` não deve escolher um motor de autorização. Deve possuir o **tipo de
decisão** e deixar a linguagem/engine para o adaptador do consumidor. Para política local em Rust,
Cedar é o encaixe mais forte; para ReBAC, OpenFGA; para política organizacional já em Rego, OPA.

## 2. Padrões que o desenho deve absorver

- **Deny by default e enum exaustivo.** `sui-id` demonstra a forma mais legível: um `Action` fechado
  e uma tabela pura cujo braço final é `Deny` (`authz.rs:160-220`). O contrato deve permitir uma
  política local igualmente pura sem exigir DSL.
- **Política valida contra schema/domínio antes de rodar.** Cedar valida políticas, entidades e
  contexto (`cedar-policy-core/src/validator.rs:67-140`; `entities.rs:306-338`; `entities/json/context.rs:54-108`);
  OpenFGA valida modelo/tipos/condições (`pkg/typesystem/typesystem.go:1156-1230,1475-1487`).
  Um adaptador deve validar o modelo e recusar política malformada em vez de confiar em teste manual.
- **Assurance/step-up é atributo de contexto, não decisão do motor.** Em Casbin, assurance entra
  como campo do request/matcher (`src/enforcer.rs:240-262`); em Cedar, como atributo tipado de
  `User`/`context`; em OPA, como `input.user.assurance`. Em todos, o motor confia no valor que o
  chamador montou. Logo, **quem monta o contexto a partir de `VerifiedIdentity`/`AmrLedger` é o
  adaptador confiável**, nunca o cliente.
- **Risco só eleva a exigência.** `keyring` pontua sinais em nível (`Low/Medium/High/Critical`) e
  responde com `Action::{allow, step_up, reauthenticate, deny, lock}` (`docs/rust/risk.md`);
  `kirino` declara que evidência ausente/falha só adiciona penalidade, o veredito não é execução e
  um allow só vale se o `Throttle` for aplicado (`_ref/kirino/src/rbac/dynamic/mod.rs:1-17`).
- **Política de risco é pura e separada da coleta.** `keyring` separa `Signal::assess(&Assessment)`
  (coleta/IO do host) de `risk.respond(&Risk, Checkpoint) -> Action` (função pura) e de
  `Checkpoint::{Login, Request}` (`docs/rust/risk.md`).
- **Autorização é por requisição, não middleware global.** `authelia` avalia regras declarativas
  ordenadas com primeiro match (`internal/authorization/authorizer.go:12-100`); `hanko` recarrega
  roles/orgs do banco a cada validação para que mudança de papel valha sem reemitir token
  (`handler/session.go:200-223`); `zitadel` usa permissões `recurso.ação[:ctxID]`
  (`internal/domain/permission.go:1-140`).
- **Segregação de deveres e proteção do último administrador** podem ser expressas na política pura,
  como no `sui-id` (`AdminChangeUserRole { target_is_last_admin }`, `authz.rs`), sem estado no
  motor.

## 3. Recomendação de fronteira para `auth-auy`

**No contrato puro:**

```rust
pub trait AuthzPolicy {
    fn decide(&self, id: &VerifiedIdentity, request: &AccessRequest) -> Decision;
}

pub enum Decision {
    Permit,
    Deny { reason: DenyReason },
    StepUp { policy: StepUpPolicy },
    RequireEnrollment { factors: FactorSet },
    Confirm { effect: EffectClass },
}
```

- `AccessRequest` é tipado (`Action`, `ResourceRef`, `TenantId?`, `EffectClass`, atributos
  já normalizados pelo adaptador), sem `serde_json::Value` aberto nem `String` de rota livre.
- `DenyReason` é enum fechado (`MissingAssurance`, `StaleProof`, `PolicyNotApplicable`,
  `ConsistencyReview`, `AccountRestricted`, …); ausência de política/erro do adaptador vira `Deny`,
  nunca `Permit`.
- `StepUp` não é `Permit` com aviso: o destino só executa o efeito após o caso de uso concluir a
  elevação e reavaliar.
- `AuthzPolicy` não tem I/O, relógio, store nem engine. Pode ser implementada por função pura,
  tabela exaustiva ou adaptador Cedar/Casbin/OpenFGA/OPA.
- `VerifiedIdentity`/`Assurance`/`AmrLedger` continuam sendo a fonte dos atributos de confiança;
  `AuthzPolicy` não deve receber `acr`/`amr` cru de header/query nem confiar em `AuthSession` como
  autoridade.

**Fora do contrato:**

- DSL/parser de Cedar, Rego, Casbin CONF/CSV, modelo OpenFGA.
- Runtime de qualquer engine e suas dependências transitivas (Rhai, CEL, Rego, Wasm).
- Servidor/cliente HTTP/gRPC, storage de políticas, watcher/bundle, cache de decisão, log de
  decisão, playground.
- Funções customizadas com I/O/estado mutável; plugins.
- Fluxo de step-up/challenge e emissão/validação de token (pertencem ao fluxo de autenticação).

**Adaptador opcional recomendado (fora do crate):** Cedar primeiro, por ser Rust nativo, ter
schema/validação e `forbid` com precedência; OpenFGA apenas para ReBAC; OPA apenas quando a
organização já opera Rego; Casbin se houver requisito específico de PERM/RBAC leve, aceitando
validação mais fraca e o risco de default configurável.

## 4. Risco, LGPD e identificação mais profunda

O rascunho `local://paste-3.md` propõe `RiskEngine`, `AuthContext` com IP/dispositivo/localização,
`ConsistencyChecker`, `IdentityEvidence` e `IdentityResolution` com inconsistências. As
referências confirmam a forma, mas também mostram o limite: **nenhuma biblioteca de autenticação
séria decide identidade/risco sozinha; todas recebem sinais do host e aplicam política explícita**
(`keyring` `Signal`/`Risk`/`Action`; `kirino` dimensões de risco; `sui-id` aceita HIBP e políticas
próprias; `zitadel`/`authentik` têm lockout/políticas, não KYC).

Proposta de fronteira:

- **`RiskEngine`** é porta pura de avaliação:
  `evaluate(&AuthContext, &RiskPolicy) -> RiskAssessment`.
  `AuthContext` deve conter só o mínimo necessário e referências tipadas (`DeviceRef`, `NetworkRef`,
  `LocationBucket`, `ActionSensitivity`, `Instant`), não IP/localização crus em `ctx`/golden/log.
  A coleta de sinais, retenção e base legal são do composition root.
- **Risco só pode elevar.** `RiskAssessment` contém `signals` fechados e um `required_assurance`
  mínimo; `NoSignal`/erro do coletor nunca reduz requisito. O resultado alimenta `StepUpPolicy` e
  `AuthzPolicy`; **não** é um `Allow`.
- **LGPD:** o rascunho invoca o art. 11, II, “g” (prevenção à fraude e segurança na identificação e
  autenticação) e os princípios de finalidade, necessidade, transparência e retenção (art. 6). Isso
  é hipótese legal a validar por jurídico/DPO, não garantia técnica. O desenho deve permitir
  minimização (não coletar/localizar mais que o necessário), retenção curta, registros auditáveis
  sem PII e transparência ao titular; dados sensíveis/biometria não entram no contrato nem em
  golden/ctx.
- **`ConsistencyChecker`/`IdentityResolution`** são opcionais e puros:
  `check(&IdentityEvidence) -> Vec<Inconsistency>`; `Inconsistency { kind, severity, source,
  evidence_ref }` com `kind`/`severity`/`source` enums fechados e `evidence_ref` opaco. O
  `IdentityResolution { identity, assurance, inconsistencies }` **não** contém CPF, e-mail, telefone,
  documento ou selfie; só referências e achados. Inconsistência não prova fraude; ela pode exigir
  `StepUp`, `Review` ou `Deny` conforme política e nunca concede acesso.
- **Assurance mais profunda** (IAL/alto) não pode ser fabricada pelo crate; quem declara é a
  política/adaptador com fonte. O crate só carrega `Assurance` declarada + evidências/achados.

## 5. Anti-padrões a rejeitar

- Tratar `RiskEngine::evaluate` como autorização final, ou deixar sinal ausente baixar o nível.
- Ler `AuthSession`/presença de sessão como `Permit`; middleware global que concede acesso antes do
  destino.
- Expor DSL/engine de autorização na API pública do `auth-auy` ou acoplar Cedar/Casbin/OpenFGA/OPA ao
  contrato puro.
- Aceitar `assurance`, `amr`, `role` ou `tenant` vindos do cliente/header sem validação do adaptador.
- Default allow em enforcer/política (o `enabled=false` do Casbin-RS devolve `true`; o `forbid`
  ignorado do Cedar em erro é risco de adaptador).
- Política stringly (`features: string[]`, `role: string` sem enum) e regra espalhada por handlers.
- Coletar IP/geolocalização/biometria sem finalidade, prazo de retenção, base legal e sem
  transparência; gravar PII em `ctx`, logs, golden ou dica de erro.
- Deixar inconsistência de identidade (documento/e-mail/contato) decidir sozinha por “score” opaco
  sem explicar sinais e sem revisão humana.

## 6. Casos de borda e provas propostas

| Nome proposto | O que deve provar |
|---|---|
| `authz.deny_by_default` | Ação/atributo não coberto pela política resulta `Deny`, nunca `Permit` |
| `authz.step_up_not_permit` | `Decision::StepUp` não executa o efeito; só após elevação e reavaliação |
| `authz.context_from_verified_identity` | Atributos de assurance/AMR usados pela política vêm do ledger verificado, não do request |
| `authz.adapter_failure_denies` | Erro/timeout do engine/loader resulta `Deny`/`Review`, não `Permit` |
| `risk.only_raises_requirement` | Sinal ausente/falho não reduz assurance nem libera |
| `risk.no_pii_in_projection` | `AuthContext`/`RiskAssessment` em golden/ctx/log não contém IP/localização/PII crua |
| `consistency.no_raw_pii` | `IdentityResolution`/`Inconsistency` só carrega referências opacas, sem CPF/e-mail/telefone |
| `consistency.never_grants` | Achado de inconsistência nunca vira `Permit` por si só |
| `privacy.purpose_and_retention` | Cada sinal coletado declara finalidade e prazo; retenção expira e é auditável |

Nenhum desses testes existe ainda; são nomes de desenho.

## 7. Limites honestos

- Não houve execução de Casbin/Cedar/OpenFGA/OPA; afirmações de comportamento são leitura estática.
- As referências não implementam KYC/identidade profunda no sentido brasileiro (ICP-Brasil, gov.br,
  bases cadastrais); `RiskEngine`/`ConsistencyChecker` são proposta, não padrão consolidado.
- A conformidade LGPD depende de base legal, finalidade, minimização, transparência, contrato com
  operadores e decisão humana; uma biblioteca não a certifica.
- A escolha de Cedar/OpenFGA/OPA/Casbin é do consumidor; recomendação acima é ponto de partida, não
  decisão registrada. Qualquer integração exige ADR no diff que a adotar.
