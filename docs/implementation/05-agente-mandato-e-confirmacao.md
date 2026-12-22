# A4 — Autoridade de agente, delegação, mandate e confirmação humana

> **Fase:** A4. **Estado:** implementada no workspace (gates locais verdes; evidência manual/CI pendente). **Entrada:** A3 verde 2×. **Produto:** identidade de
> agente separada de humano; `DelegationGrant`/`VerifiedDelegation`/`VerifiedMandate` opacos;
> validação pura de escopo/audiência/prazo/valor; confirmação humana que o agente não pode
> satisfazer; mesma `AuthzPolicy`/`Decision` para ambos e trilha por referências. **Saída:**
> testes de agente/mandato/confirmação e fixtures de compilação verdes + `verify --strict` 2×.
> **Norma:** [`../../MODULE.md`](../../MODULE.md) e
> [`../design/02-integracao-ia-profunda.md`](../design/02-integracao-ia-profunda.md).

## 1. Princípio

Nem prompt, documento recuperado, saída de modelo nem descritor de ferramenta escolhem verbo,
destino, escopo, audiência, mandato ou permissão. O agente recebe uma **delegação explícita**, de
curta duração e revogável, com audiência no destino; `SessionView`/cookie do humano nunca é
credencial do agente; `id_token` nunca é token de API. Confirmação de efeito consequente é um
ato de humano autenticado e provado, não do agente que propõe o efeito.

Três identidades, nunca uma:

| Identidade | O que prova | O que não prova |
|---|---|---|
| Humano | `VerifiedIdentity`, `Assurance` e fonte | que ele quis uma ação específica |
| Agente | `AgentId`/processo | representação do humano |
| Delegação/mandato | escopo, audiência, finalidade, prazo, valor | legitimidade do valor ou intenção profunda |

MCP, WebMCP, AG-UI, loop de agente, orçamento de modelo, RAG, gateway de modelo, HITL/diff,
PSP, emissão de recibo e persistência de revogação ficam fora do núcleo; o root/adaptador os
fornece por portas. Nenhuma ferramenta aberta, URL livre, credencial ou destino pelo chamador.

## 2. Modelo puro de A4

- **`DelegationGrant`** (sem `Default`/campos públicos): `subject: SubjectId`, `actor: AgentId`,
  `scopes: Scopes` (não vazio, sem wildcard implícito), `audience: DestinationId` (destino
  nomeado, não URL livre), `purpose: PurposeId`, `issued_at`/`expires_at` (clock injetado),
  `mandate_ref: Option<MandateRef>`.
- **`VerifiedDelegation`** opaco, com campos privados, `grant`, `revocation_ref` (epoch/versão) e
  `assurance_at_grant`; produzido apenas pelo adaptador/root que verificou assinatura, audiência,
  expiração e revogação; sem construtor público literal.
- **`VerifiedMandate`** opaco, produzido apenas após o adaptador/root validar assinatura, emissor,
  audiência, validade, integridade e coerência; carrega `issuer`, `intent`, `Money { minor_units:
  u128/i128, currency: CurrencyCode }` (nunca `f32`/`f64`), `audience`, `scope`, `expires_at`;
  nenhum payload de cartão/conta/PSP.
- **Validação pura no núcleo:** `DelegationPolicy`/`MandatePolicy` (nomes ratificados em ADR)
  recebem `AccessContext` + `AccessRequest` + `Clock`/timestamp injetado e negam por
  `DenyReason::PolicyMismatch`/motivo estável quando:
  - delegação ausente, expirada, revogada na época/versão atual, com audiência diferente do
    destino ou `subject`/`actor` incompatível;
  - escopo vazio/global implícito, finalidade divergente, `ActionId`/`ResourceRef` ou
    `TenantScope` fora do grant;
  - mandate expirado, de outro issuer/audiência, com intenção, escopo, moeda ou valor divergente
    do `ActionClaim`/operação; valores sem moeda/float ou acima do limite declarado;
  - token de agente com audiência de outro serviço, token sem audiência/expiração válida ou
    tentativa de reutilizar sessão/cookie humano.
- **Uma política só:** `Authority::Human` e `Authority::Delegated` entram na mesma
  `AuthzPolicy`/`AccessContext`/`AccessRequest`; não existe `AgentAuthzPolicy`, `AgentAllow` ou
  `SessionView.authorized`. `Decision` continua em A3.
- **Confirmação humana (`Decision::Confirm { effect }`):** é exigência, não execução. O núcleo
  valida que o aceite referencia o efeito/operação e vem de `Authority::Human` com `VerifiedIdentity`
  e `Assurance` mínima/frescor declarados; aceite com ator `Agent`/`Delegated` falha. A máquina
  `proposed → dry_run → awaiting_confirmation → confirmed/rejected/expired`, o diff nomeado, o
  ledger (`ConfirmationLedger` no router em A8), a idempotência e a retomada pertencem ao
  root/operação.
- **Rastreabilidade:** decisão/recibo expõem referências tipadas (`SubjectId`, `AgentId`,
  `DelegationId`, `MandateRef`, `OperationId`), nunca prompt/documento/saída de modelo bruta;
  `log-auy`/root sela a trilha. Revogação vale do próximo passo em diante; efeito já autorizado
  não é desfeito retroativamente. Sem cache global de autoridade no núcleo.

## 3. Passos executáveis de A4

1. Confirmar A3 verde 2× e reler `02-integracao-ia-profunda.md`; anexar ADR que fecha
   `DelegationGrant`/`VerifiedDelegation`/`VerifiedMandate`, `Money`/`CurrencyCode`,
   `EffectClass`/`Confirm` e a forma de aceite humano (incluindo o mapeamento com
   `ConfirmationLedger` do `router-auy 0.5.0`).
2. Escrever testes vermelhos em `crates/auth-auy/src/delegation.test.rs`,
   `mandate.test.rs` e `confirmation.test.rs` com dublês de relógio/verificador e sentinelas de
   PII/prompt:
   `auth.agent.delegated`, `auth.mandate.verified`, `auth.effect.step_up`, `auth.token.audience`,
   `auth.confirm.human`, `auth.consent.revocable`, `auth.context.single_policy`,
   `auth.delegation.no_wildcard`, `auth.trace.references`.
3. Criar fixtures de compilação negativas/positivas (`ui.delegation_no_wildcard.rs`,
   `ui.mandate_no_default.rs`, `ui.mandate_money_float_rejected.rs`,
   `ui.agent_confirm_not_agent.rs`, `ui.compiled_authority_not_forgeable.rs`,
   `ui.agent_authz_policy_absent.rs`) e os pares `tests/ui-pass/`; rodar vermelho.
4. Implementar tipos/políticas puras com `Scopes`/`DestinationId`/`PurposeId`/`Money` validados,
   escopo explícito, prazos e comparações determinísticas; não usar `HashMap`, `f64`, URL/string
   livre, tempo global ou credencial.
5. Implementar validação de delegação/mandato e teste de matriz (válido, expirado, audiência
   errada, escopo fora, valor/moeda divergentes, revogação na época, prompt hostil não altera
   escopo, agente tenta confirmar a própria ação).
6. Implementar a aceitação de confirmação humana como tipo opaco/função pura que exige
   `Authority::Human` + assurance/frescor e rejeita ator agente; negar `Confirm` fora de
   `Consequential`/sem referência de efeito. Registrar que persistência/ledger/outbox serão
   provados em A8/A6.
7. Rodar `./tools/verify.sh --strict` 2×; teste de remoção: permitir escopo wildcard/vazio,
   permitir aceite de agente, retirar audiência, trocar `Money` por float, tirar revogação/expiração
   ou criar `AgentAuthzPolicy`; cada mutação deve acusar. Atualizar `MODULE.md`/`auth.contract`/ADR.
8. Registrar o mapa de testes de A4 que dependem do root (`auth.consent.revocable` com store real,
   ledger/HITL) para fechamento em A8; não declará-los verdes só com dublê.

## 4. Definition of Done de A4

- [ ] `AgentId`/`SubjectId` separados; nenhuma sessão/cookie/`id_token` humano é credencial de
      agente; token de agente exige audiência/expiração/delegação próprias.
- [ ] `DelegationGrant` sem `Default`; `Scopes` não vazio/sem wildcard; `audience`/`purpose`/
      prazos obrigatórios; `VerifiedDelegation`/`VerifiedMandate` opacos e somente construídos
      após verificação/validação explícita.
- [ ] `Money` inteiro + moeda, sem float; mandate divergente/expirado/fora de escopo/audiência
      nega com motivo estável sem ecoar valor sensível.
- [ ] Mesma `AuthzPolicy`/`AccessContext`/`AccessRequest` para humano e agente; nenhum
      `AgentAuthzPolicy`/`Session.authorized`; confirmação consequente é exigência e nunca
      execução; agente não confirma a própria ação.
- [ ] Provas `auth.agent.delegated`, `auth.mandate.verified`, `auth.effect.step_up`,
      `auth.token.audience`, `auth.confirm.human`, `auth.consent.revocable`,
      `auth.context.single_policy`, `auth.delegation.no_wildcard`, `auth.trace.references` com
      casos positivos/negativos; fixtures `ui.*`/`ui-pass` verdes.
- [ ] Nenhum prompt/MCP/loop/PSP/telemetria no núcleo; `boundary.imports` verde;
      `./tools/verify.sh --strict` 2×; teste de remoção registrado.
- [ ] ADR de delegação/mandato/confirmação e `MODULE.md`/`auth.contract` atualizados; pendências
      de ledger/revogação/outbox atribuídas a A8 e registradas.
- [ ] Rollback: reverter A4 preservando A3 verde 2×.

## 5. Riscos, mitigação e rollback

| Risco | Mitigação |
|---|---|
| Prompt/modelo ou sessão humana vira autoridade | `Authority` tipada, prompt fora do contrato, mesma política; testes com texto hostil |
| Escopo global/wildcard silencioso | `Scopes` validado e fixture `ui.delegation_no_wildcard.rs`; default deny |
| Agente confirma o próprio efeito | aceite exige `Authority::Human` + assurance/frescor; `ui.agent_confirm_not_agent.rs` |
| Mandato forjado ou reutilizado | `VerifiedMandate` opaco, verificação no adaptador/root, audiência/prazo/valor/escopo; `auth.mandate.verified` |
| Revogação demorar ou não propagar | época/versão no root; próxima requisição reavalia; efeito já autorizado não é prometido como desfeito |
| PII/prompt em trilha | referências opacas/tipadas; sem payload; teste sentinela em erro/log/golden |

**Rollback:** reverter tipos/políticas/testes/ADR de A4 e manter A3; nenhuma integração de agente
(MCP/loop/PSP) pode ser iniciada antes de A4 verde 2×. Se o contrato de `Confirm` mudar, reabrir
A3/A4 e atualizar o mapeamento do router em A8.
