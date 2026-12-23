# A3 — Risco, consistência, autorização por requisição e `Decision`

> **Fase:** A3. **Estado:** implementada no workspace (gates locais verdes; evidência manual/CI pendente). **Entrada:** A2 verde 2×. **Produto:** `RiskSignal`/
> `RiskPolicy`/`RiskAssessment`, `ConsistencyChecker`/`IdentityResolution`, `SessionView`,
> `AccessContext`, `AccessRequest`, `AuthzPolicy` e `Decision` fechados; política pura testada
> por tabela e fixtures de compilação. **Saída:** testes de risco/negação/escopo/privacidade
> verdes + `ui.*` + `verify --strict` 2×. **Norma:** [`../../MODULE.md`](../../MODULE.md),
> [`../design/04-mfa-assurance-e-liberacao.md`](../design/04-mfa-assurance-e-liberacao.md) e
> [`../design/02-integracao-ia-profunda.md`](../design/02-integracao-ia-profunda.md).

## 1. Objetivo e não-objetivo

Garantir que a autorização seja **uma decisão pura por requisição**, com negação padrão, sem
`authorized: bool` na sessão, sem política implícita por middleware e sem dependência de motor
externo (Cedar/OpenFGA/OPA/Casbin) dentro do crate. O adaptador/root pode implementar
`AuthzPolicy` sobre tabela pura ou sobre motor opcional; o contrato é o mesmo para humano e
agente.

Não entra em A3: motor de políticas, banco, HTTP, sessão/cookies, criptografia, sinais crus de
dispositivo/IP, CPF/e-mail/documento, DDoS de borda ou julgamento jurídico de LGPD. O cálculo de
risco/consistência é uma **porta**; o adaptador colhe sinais minimizados e o núcleo só decide a
partir deles.

## 2. Modelo puro de A3

### 2.1 Risco e consistência

- `RiskSignal`/`Finding { kind, weight, source }` tipados e minimizados; `RiskPolicy` pura recebe
  sinais e devolve `RiskAssessment { signals, required_assurance, action }`.
- `RiskAction` fechado: `Continue`, `StepUp`, `Reauthenticate`, `Deny`, `Lock`. **Só eleva**
  requisito: um sinal ausente, desconhecido, erro de coleta ou `RiskAction::Continue` não reduz o
  mínimo da `AuthzPolicy` nem produz `Permit`; o pior resultado vence por ordem de severidade
  determinística.
- `ConsistencyChecker` (porta opcional) recebe `IdentityEvidence` com referências opacas
  (`EvidenceRef`) e devolve `Inconsistency { kind, severity, source, evidence_ref }`;
  `IdentityResolution { identity, assurance, inconsistencies }` não contém PII/CPF/e-mail/IP/
  localização/documento crus. Achado pode gerar `StepUp`/`Review`/`Deny`, nunca `Permit`.
- Finalidade, necessidade, transparência, retenção e base legal (LGPD art. 11, II, “g” quando
  aplicável) pertencem ao composition root; o contrato só admite referências e sinais tipados.
- Testes de privacidade verificam que `Debug`, projeções, golden/erro não contêm sentinela de
  e-mail/CPF/IP/documento; `risk.no_pii_in_projection` e `consistency.no_raw_pii` são gates de
  A3 (com fixture sentinela).

### 2.2 Sessão e contexto de autoridade

- `SessionView` (derivada do `SessionStore` no root, não do contrato de I/O): `SessionId` opaco,
  `SubjectId`, `Assurance`, `AmrLedger`, `issued_at`, `expires_at`, `status`
  (`Active|Expired|Revoked`). **Nunca** contém `authorized: bool`, token, cookie ou segredo.
- `HumanSession { identity: VerifiedIdentity, session: SessionView }`.
- `Authority` fechado: `Human(HumanSession)` e `Delegated(VerifiedDelegation)`. A definição do
  enum e dos campos opacos de `VerifiedDelegation`/`VerifiedMandate` é fixada em A3 para que
  `AccessContext` compile; construtores e semântica de delegação/mandato são completados em A4.
  Não existe `AgentAuthzPolicy` paralelo nem autorização por presença de sessão.
- `AccessContext { authority: Authority, mandate: Option<VerifiedMandate> }` com campos privados;
  não há `Default` nem construção com `&str`.
- `AccessRequest { action: ActionId, resource: ResourceRef, scope: TenantScope, effect:
  EffectClass, ... }`; `TenantScope` é `Global` ou `Tenant(TenantId)` explícito — o tenant nunca
  é inferido de header/query/texto de modelo; `effect` fechado (`ReadOnly`, `Mutating`,
  `Consequential`); atributos de política, se houver, são dados normalizados e enumerados, não
  `Value`/mapa aberto.
- `AuthzPolicy::decide(&self, context: &AccessContext, request: &AccessRequest) -> Decision` é
  porta obrigatória no composition root; ausência de política/erro de avaliação resulta em
  `Deny`, nunca `Permit`.
- `Decision` fechado: `Permit`, `Deny { reason: DenyReason }`,
  `StepUp { policy: StepUpPolicy }`, `RequireEnrollment { factors: FactorSet }`,
  `Review { reason: ReviewReason }`, `Confirm { effect: EffectClass }` (a forma exata de
  `EffectClass`/`Confirm` é congelada na ADR de A3/A4 e alinhada ao `router-auy 0.5.0` em A8).
  `StepUp`/`RequireEnrollment`/`Review`/`Confirm` **nunca** equivalem a `Permit`; `Deny`/`Review`
  exigem motivo; `Confirm` exige efeito consequente e só o ledger do root o resolve.

### 2.3 Camadas de liberação

A camada é política por requisição, não propriedade da sessão:

| Camada | Requisito de política (exemplo, não default implícito) | Resultado se faltar |
|---|---|---|
| anônimo | nenhuma identidade | rota pública ou `Deny`/`Unauthenticated` |
| autenticado AAL1 | `VerifiedIdentity` + `SessionView` válidos | `Deny` ou `StepUp` |
| MFA/step-up AAL2 | prova fresca elegível/assurance declarada | `StepUp`/`RequireEnrollment` |
| AAL3/atestado | fator phishing-resistant/evidência declarada | `StepUp`/`Review`/`Deny` |
| efeito consequente | `Decision::Confirm` + ledger/dry-run humano | `Confirm` (não executa) |

## 3. Passos executáveis de A3

1. Confirmar A2 verde 2× e reler `04` §4.4–4.6 e `02` §5; abrir ADR que fixa o contrato de
   `AccessContext`/`AccessRequest`/`Decision`/`EffectClass`/`TenantScope` e a relação com A4/A8.
2. Escrever testes vermelhos de política em `crates/auth-auy/src/risk.test.rs`,
   `authz.test.rs` e `session.test.rs`:
   `risk.only_raises_requirement`, `authz.deny_by_default`, `authz.step_up_not_permit`,
   `assurance.never_inferred_from_session`, `risk.no_pii_in_projection`,
   `consistency.no_raw_pii`, `errors.no_secret_in_hint`.
3. Criar fixtures negativas/positivas: `ui.access_request_requires_scope.rs`,
   `ui.session_no_authorized_flag.rs`, `ui.authz_policy_required.rs`,
   `ui.decision_reason_required.rs`, `ui.risk_assessment_no_allow.rs`,
   `ui.access_context_not_forgeable.rs` e pares `tests/ui-pass/`. Rodar vermelho.
4. Implementar `SessionView`, `AccessContext`/`Authority`/`AccessRequest`, `AuthzPolicy`,
   `Decision`, `RiskSignal`/`RiskPolicy`/`RiskAssessment` e `ConsistencyChecker` com tipos
   fechados, campos privados e nenhuma dependência de engine; manter `VerifiedDelegation`/
   `VerifiedMandate` opacos para A4 sem construtor público inseguro.
5. Implementar tabela/propriedades puras: severidade de risco monotônica, negação por default,
   escopo de tenant obrigatório, `StepUp` não é permissão, `Review`/`Deny` com motivo, `Confirm`
   exige efeito consequente; sem `HashMap`, relógio ou I/O.
6. Cobrir privacidade com fixture sentinela (e-mail/CPF/IP/documento) em `Debug`, erro e
   projeção; adicionar teste de que `RiskAction::Continue` não rebaixa exigência.
7. Rodar `./tools/verify.sh --strict` 2×; teste de remoção: remover `Deny` default, trocar
   `StepUp` por `Permit`, permitir `AccessRequest` sem `scope`, introduzir `authorized: bool` ou
   aceitar tenant de header/texto; cada mutação deve acusar. Atualizar `MODULE.md`/`auth.contract`
   e ADR.
8. Entregar a A4 a definição fechada de `AccessContext`/`Authority`/`Decision`; nenhuma variante
   adicional ou bypass pode ser criada fora da ADR.

## 4. Definition of Done de A3

- [ ] `RiskPolicy` só eleva; sinal ausente/erro/`Continue` não reduz exigência; `RiskAction`
      fechado e `RiskAssessment` nunca equivale a `Permit`.
- [ ] `IdentityResolution`/`ConsistencyChecker` usam referências/sinais minimizados; nenhum
      CPF/e-mail/IP/documento cru; testes de PII/redação verdes.
- [ ] `SessionView` sem `authorized`/token/cookie; `Authority` fechado com `Human`/`Delegated`;
      `AccessContext`/`AccessRequest`/`Decision` com campos privados e escopo explícito.
- [ ] `AuthzPolicy` obrigatória e default deny; `StepUp`/`RequireEnrollment`/`Review`/`Confirm`
      não são permissão; `Deny`/`Review` exigem motivo; `Confirm` exige efeito consequente.
- [ ] Fixtures `tests/ui`/`ui-pass` verdes; `risk.only_raises_requirement`,
      `authz.deny_by_default`, `authz.step_up_not_permit`,
      `assurance.never_inferred_from_session`, `risk.no_pii_in_projection`,
      `consistency.no_raw_pii`, `errors.no_secret_in_hint` verdes.
- [ ] Nenhum motor de política/HTTP/cripto/banco no núcleo; `boundary.imports` verde;
      `./tools/verify.sh --strict` 2×; teste de remoção registrado.
- [ ] ADR de contrato/tenant/efeito anexada; `MODULE.md` e `auth.contract` atualizados; A4
      recebe os tipos opacos sem construtor público inseguro.
- [ ] Rollback: reverter módulos/testes/ADR de A3 preservando A2 verde 2×.

## 5. Riscos, mitigação e rollback

| Risco | Mitigação |
|---|---|
| Risco virar autorização paralela | `RiskPolicy` só devolve ação que eleva; `AuthzPolicy` única decide; testes de monotonicidade |
| Sessão carregar `authorized: bool` e virar autoridade | `SessionView` sem flag; autorização por requisição; compile-fail contra campo/construção insegura |
| Tenant/escopo inferido de header/query/LLM | newtype explícito + `AccessRequest` fechado; teste de escopo ausente/ambíguo nega |
| PII/CPF em sinal ou projeção | `EvidenceRef`/sinais minimizados; testes sentinela em erro/projeção; retenção/base legal no root |
| Motor de política capturar regra de negócio | trait pura; adaptador opcional; `boundary.imports` sem Cedar/OPA/OpenFGA no núcleo |
| `Confirm` ser tratado como `Permit` | `Decision` fechada; teste `authz.step_up_not_permit` estendido a `Confirm`; ledger só no A8 |

**Rollback:** remover contratos/políticas/testes de A3 e retornar ao estado de A2; se a ADR de
`AccessContext`/`Decision` for rejeitada, reabrir A3 antes de A4. Nenhum código de A4/A8 pode
fixar semântica de autorização fora desta fase.
