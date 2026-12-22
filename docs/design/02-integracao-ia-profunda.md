# auth-auy — autoridade de agente e integração profunda com IA

> **Atualização (2026-12-22):** o desenho de agente/mandato/confirmação foi implementado no
> contrato e nos testes do workspace `0.1.0`; MCP, loop de agente e PSP continuam fora. O texto
> abaixo preserva o desenho de origem; estado atual em
> [`../implementation/README.md`](../implementation/README.md), [`../usage/README.md`](../usage/README.md)
> e [`../../MODULE.md`](../../MODULE.md).

> **Estado:** proposta de desenho. Não é contrato, não ativa gate, não autoriza release.
> **Norma:** [`../../MODULE.md`](../../MODULE.md) e `../../../MAIA-manifest/manifesto/`; em
> divergência, o `MODULE.md` prevalece.
> **Documento de conjunto:** [`../../../_NOTES/FRAMEWORK/docs/design/07-integracao-ia-profunda.md`](../../../_NOTES/FRAMEWORK/docs/design/07-integracao-ia-profunda.md).
> **Relacionado:** [`04-mfa-assurance-e-liberacao.md`](04-mfa-assurance-e-liberacao.md),
> [`05-recibos-de-acao.md`](05-recibos-de-acao.md),
> [`06-integracao-web-e-empacotamento.md`](06-integracao-web-e-empacotamento.md) e
> [`07-consumo-do-router.md`](07-consumo-do-router.md).

## 0. Veredito

**Cabe abrir a frente de contrato puro de autoridade de agente; não cabe abrir a frente de
protocolo nem de runtime de IA no `auth-auy`.**

O contrato propõe a linguagem de autoridade que nenhum prompt pode fabricar: quem é o humano, quem é o
agente, qual delegação existe, qual mandate foi verificado e quando um efeito exige step-up ou
confirmação humana. Deixar isso inteiramente ao consumidor faria cada aplicação inventar delegação
e permitiria que sessão, token ou texto do modelo virassem autoridade implícita. MCP, WebMCP,
AG-UI, loop de agente, gateway de modelo, RAG, PSP, protocolo de pagamento, HITL e UI continuam
fora do crate.

## 1. O que o contrato propõe neste elo

Para IA, o crate responde três perguntas que nenhum modelo pode responder:

- **quem é o humano** por trás do agente (`VerifiedIdentity`, `Assurance`);
- **o que o agente pode fazer em nome dele** (delegação, escopo, audiência, finalidade, prazo);
- **qual efeito exige confirmação de novo** (step-up/confirm por classe de efeito).

Invariantes do manifesto usadas aqui: `auth.verify.always`, `auth.flow.single_use`,
`auth.no_id_token_in_api`, `auth.subject.pseudonymous`, `auth.assurance.declared`,
`auth.no_crypto_owned`, `auth.status.semantic` ([`../../MODULE.md`](../../MODULE.md)).

## 2. Fronteira

**Entra no contrato puro:** `VerifiedIdentity`, `SessionView`, `Assurance`, `Authority`,
`AccessContext`, `VerifiedDelegation`, `VerifiedMandate`, `AccessRequest`, `AuthzPolicy::decide`,
`Decision`, regras de step-up/confirmação e referências de rastreabilidade.

**Fica no adaptador/root:** verificação de assinatura/token/DPoP/mTLS, audiência, expiração e
revogação; construção dos tipos `VerifiedDelegation`/`VerifiedMandate`; cofre de token, sessão,
delegação e revogação; chaves, criptografia, TLS e envelope PQC; gravação de eventos e trilha.

**Não entra no `auth-auy`:** JWT/JWKS/HTTP/criptografia próprios, tela de login, protocolo
OAuth/OIDC, MCP, WebMCP, AG-UI, gateway de modelo, prompt, RAG, loop/orçamento do agente,
máquina de estado HITL, dry-run/diff/recibo, PSP, protocolo de pagamento, execução de efeito ou
registro de ferramentas.

Uma porta de persistência de delegação/revogação é uma costura nova: se necessária, exige ADR e
adaptador injetado; o núcleo puro não ganha I/O.

## 3. Três identidades, nunca uma

| Identidade | O que prova | O que não prova |
|---|---|---|
| **Humano** | quem é, com qual `Assurance` e fonte | que ele quis esta ação específica |
| **Agente** | qual processo age (`AgentId`) | que ele representa o humano |
| **Delegação** | escopo, audiência, finalidade, prazo e vínculo com o humano | autorização permanente nem legitimidade do valor |

O agente recebe uma **delegação explícita**, de curta duração, com audiência no destino, escopos
mínimos, finalidade declarada e revogação. `SessionView` do humano nunca é credencial do agente;
`id_token` nunca vira token de API; o token do agente tem audiência própria e não é aceito por outro
destino.

`AgentId` identifica o processo/ator; versão de modelo, prompt e descritor de ferramenta são
proveniência em `log-auy`/root, não campos de identidade deste módulo.

## 4. Mandate de comércio (AP2 / UCP)

Mandate assinado é **dado de proveniência**, não autorização:

1. O adaptador/root verifica assinatura, emissor, audiência, validade e integridade e só então
   constrói um `VerifiedMandate` opaco (campos privados). Criptografia não entra no núcleo.
2. O `auth-auy` valida contra a política pura: escopo, destino, prazo, valor máximo, moeda,
   intenção e coerência com a ação; usa `Clock` injetado, nunca relógio global.
3. O destino autoriza a operação concreta por requisição, com a mesma política de qualquer efeito.
4. Efeito consequente exige `dry-run`, diff nomeado e confirmação humana com `Assurance` mínima;
   o agente não confirma o próprio efeito.
5. Mandate expirado, fora de escopo, com valor divergente ou emitido para outro destino falha com
   `DenyReason::PolicyMismatch`/`policy.mismatch`, sem repetir valor sensível na dica.

Valores usam inteiros em unidade mínima + moeda (`Money { minor_units, currency }`), nunca `float`.
O PSP, o protocolo, credenciais e dados de pagamento são do consumidor; o `auth-auy` não os
armazena nem os projeta.

## 5. Contrato proposto (não normativo hoje)

```rust
pub struct HumanSession {
    identity: VerifiedIdentity,
    session: SessionView,
}

pub enum Authority {
    Human(HumanSession),
    Delegated(VerifiedDelegation),
}

pub struct AccessContext {
    authority: Authority,
    mandate: Option<VerifiedMandate>, // só existe depois de verificação do adaptador/root
}

pub trait AuthzPolicy {
    fn decide(&self, context: &AccessContext, request: &AccessRequest) -> Decision;
}

pub struct DelegationGrant {
    subject: SubjectId,              // humano pseudônimo
    actor: AgentId,                  // processo/agente
    scopes: Scopes,                  // conjunto não vazio; sem wildcard implícito
    audience: DestinationId,         // destino nomeado, não URL livre
    purpose: PurposeId,
    issued_at: Timestamp,
    expires_at: Timestamp,
    mandate_ref: Option<MandateRef>,
}

pub struct VerifiedDelegation {
    /* campos privados + grant + revocation_ref + assurance_at_grant */
}

pub struct VerifiedMandate {
    /* campos privados: issuer, intent, Money, audience, scope, expires_at */
}

pub struct AccessRequest {
    action: ActionId,
    resource: ResourceRef,
    scope: TenantScope,              // Global ou Tenant(TenantId), explícito
    effect: EffectClass,
}

pub enum Decision {
    Permit,
    Deny { reason: DenyReason },
    StepUp { policy: StepUpPolicy },
    RequireEnrollment { factors: FactorSet },
    Review { reason: ReviewReason },
    Confirm { effect: EffectClass },
}
```

- `AccessContext`, `Authority`, `VerifiedDelegation` e `VerifiedMandate` têm campos privados e
  construtores reservados ao adaptador/root; não há `Default`, `From<String>` nem literal público.
- `AccessContext` exige escolher `Authority::Human` ou `Authority::Delegated`; não existe
  `AgentAuthzPolicy` paralelo nem autorização por presença de sessão.
- `AccessRequest` usa newtypes opacos e escopo explícito; sem `Value`/string livre. `permit` por
  ausência de política não existe: default é `Deny`.
- `Decision` é fechada e alinhada ao desenho 04; a forma final de `EffectClass` e de
  `Decision::Confirm` ainda depende de decisão aberta registrada lá.

### Garantias de compilação propostas

- `DelegationGrant` não tem `Default`: escopo não vazio, audiência, finalidade e prazo são
  obrigatórios; wildcard e escopo vazio falham em construção/validação.
- `VerifiedDelegation` e `VerifiedMandate` não são fabricáveis pelo consumidor; `Authority` é enum
  fechado e uma ação de agente exige autoridade delegada.
- `AuthzPolicy` é obrigatória no composition root; `Deny`/`Review` exigem motivo; `Confirm` exige
  `EffectClass`; `AccessRequest` exige escopo.
- Cada regra terá fixture `tests/ui/<invariante>.rs` + `.stderr` revisado e par `tests/ui-pass/`
  (`trybuild`, toolchain pinada). O estado de implementação é este: **proposta, não verde**.

## 6. Confirmação humana e HITL

`Decision::Confirm { effect }` é uma **exigência**, não uma execução. O `auth-auy` verifica que o
aceite vem de um humano autenticado, com `VerifiedIdentity` e `Assurance` mínima e prova recente
quando a política exigir; o agente não satisfaz a própria confirmação.

A máquina de estado (`proposed → dry_run → awaiting_confirmation → confirmed/rejected/expired`),
o diff nomeado, o recibo, a idempotência e a retomada pertencem à operação/root sobre o
`router-auy` 0.5.0 ([`07-integracao-ia-profunda.md`](../../../_NOTES/FRAMEWORK/docs/design/07-integracao-ia-profunda.md) §4).
No router, `ConfirmationLedger::decide_async(&EffectRequest)` recebe o `Grant` verificado e a
classe de efeito antes do handler; o encaixe exato, inclusive `Pending`/`Denied` e a relação com
`Decision::Confirm`, está em [`07-consumo-do-router.md`](07-consumo-do-router.md). `ConfirmationId`/
recibo e o ator humano entram na trilha; o `auth-auy` não os persiste.

## 7. Segurança, performance, ergonomia e rastreabilidade

**Segurança**

- Prompt, descrição de ferramenta, saída de modelo, evento AG-UI, documento recuperado e conteúdo
  de mandate não escolhem verbo, destino, escopo, audiência ou permissão.
- Uma única `AuthzPolicy` decide para humano e agente; o que muda é `Authority`, nunca a regra.
- Delegação tem escopo mínimo, audiência, finalidade, prazo curto e revogação; sem escopo global,
  sem herdar sessão e sem refresh de sessão humana para agente.
- Assinatura/token e revogação são verificados no adaptador/root por requisição; o núcleo recebe
  fatos tipados. Erros públicos não revelam existência, segredo ou valor sensível.

**Performance**

- Decisão pura em memória, sem rede, crypto, modelo ou telemetria no núcleo.
- Token/assinatura/revogação verificados uma vez por requisição no adaptador; `VerifiedDelegation`
  circula tipado na requisição, sem cache global de autoridade.
- Escopos e claims têm tamanho máximo e são validados antes de verificação cara; TTL máximo e
  escopo mínimo são política explícita. Cache de revogação, se existir, tem invalidação por epoch e
  medição.

**Ergonomia**

- Caminho humano comum: `Authority::Human`; agente: `Authority::Delegated`, na mesma política e no
  mesmo `AccessRequest`.
- O consumidor escolhe política e adaptadores; não escreve parsing de mandate, comparação de
  audiência ou verificação de assinatura manualmente.
- Diagnósticos de compilação listam o que falta e resolvem em ≤ 2 passos; exemplo mínimo e
  `tests/ui-pass` são gate.

**Rastreabilidade**

- A decisão expõe referências tipadas: `SubjectId` pseudônimo, `AgentId`, `DelegationId`,
  `MandateRef`, `OperationId`, `EffectClass`, `Assurance` e `DecisionReason` estável.
- `log-auy`/root sela a trilha; modelo, prompt, descritor e hash pertencem à proveniência do
  framework. Nenhum prompt, documento ou saída bruta entra em golden, `ctx`, log ou erro do auth.
- Replay usa a política selada na trilha; revogação vale do próximo passo em diante; recibo e
  confirmação pertencem à operação.

**Determinismo e dependências**

- Tempo por `Clock`, ids/random por porta, ordem de escopos canônica e política pura; nenhum
  `now`, `rand`, `env` ou `Instant` no núcleo.
- Cripto, tokens, store e framework ficam em adaptadores; `Cargo.toml` do núcleo não ganha JWT,
  HTTP, criptografia, MCP ou runtime de IA.

## 8. Invariantes propostas

| ID | Regra | Sinal observável |
|---|---|---|
| `auth.agent.delegated` | agente age só sob `VerifiedDelegation` | requisição de agente sem delegação falha |
| `auth.mandate.verified` | mandate só entra após verificação do adaptador/root | mandate expirado/fora de escopo falha |
| `auth.effect.step_up` | efeito consequente exige `Assurance` mínima | `StepUp`/`Confirm` quando a sessão é fraca |
| `auth.token.audience` | token de agente tem audiência no destino | token para outro serviço é recusado |
| `auth.confirm.human` | agente não satisfaz a própria confirmação | aceite com ator `Agent` falha |
| `auth.consent.revocable` | delegação e consentimento revogáveis | revogar invalida o próximo passo |
| `auth.context.single_policy` | humano e agente usam a mesma `AuthzPolicy` | ausência de política nega |
| `auth.delegation.no_wildcard` | escopo não vazio e sem wildcard implícito | escopo vazio/global falha |
| `auth.compile.opaque_authority` | `VerifiedDelegation`/`VerifiedMandate` não são fabricáveis | `tests/ui` + `tests/ui-pass` |
| `auth.trace.references` | decisão referencia ator, delegação, mandate e operação | trilha sem prompt/PII/segredo |

Nenhuma delas entra em `verify` hoje: são proposta, com teste de remoção a fazer.

## 9. Ameaças e provas

| Ameaça | Mecanismo | Prova proposta |
|---|---|---|
| Agente usa a sessão do humano | delegação explícita, audiência e prazo | chamada sem delegação falha |
| Mandate vira autorização | `VerifiedMandate` alimenta política, não executa | mandate válido + política negando → negado |
| Confirmação feita pelo agente | aceite exige humano verificado | evento de aceite com ator `Agent` falha |
| Token de agente reutilizado | audiência + curta duração + rotação | token de outro destino é recusado |
| Prompt injetado muda escopo | escopo vem da delegação, não do texto | texto hostil não altera `scopes` |
| Delegação/mandato forjados | tipos opacos, construtor do adaptador/root | fixtures `tests/ui` de forja falham |
| Escopo global silencioso | `Scopes` não vazio, validação explícita | fixture de wildcard vazio falha |
| `id_token` vira API token | invariante existente | `api.id_token_never_forwarded` |
| PII no golden | subject pseudônimo e refs opacas | `golden.no_raw_subject` |

## 10. Gates

Nenhum gate novo. `auth.verify.always` e os demais já cobrem a forma. Um gate de agente só entra
depois de um caso real, com linha de base e ADR. Candidatos futuros do framework (`agent.budget`,
`agent.confirm.consequential`, `mcp.registry`) continuam condicionados a medição e teste de remoção.

## 11. Limites honestos

- Verificação de mandate prova origem e escopo declarados, não legitimidade do usuário, adequação do
  valor ou fraude.
- `Assurance` depende do provedor; o crate declara, não garante, o selo.
- Revogação só vale no próximo passo; efeito já autorizado não é desfeito retroativamente.
- Nenhum fluxo de autenticação substitui o julgamento de quem confirma.
- As garantias de compilação e os invariantes são proposta; nenhum `trybuild`/teste foi executado
  porque o crate ainda não existe.
- MCP/WebMCP/AG-UI, HITL, PSP, MFA e criptografia não estão implementados neste documento.

## 12. Próximo comando

```bash
cargo run -p auy -- ctx module=auth --brief
cargo nextest run -E 'package(auth-auy)'
cargo run -p auy -- verify module=auth --strict
```
