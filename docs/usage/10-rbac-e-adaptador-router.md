# 10 — RBAC explícito e adaptador `auth-auy-router`

**Status:** guia operacional do lote 1 (`auth-auy-rbac` + `auth-auy-router` sobre
`router-auy 0.5.0`). Em conflito, vencem o rustdoc e os testes verdes. Decisão:
[`ADR-auth-028`](../adr/0028-rbac-e-adaptador-router.md).

## Quando usar

- Você tem uma aplicação `router-auy` com rotas marcadas `auth = authenticated` e precisa de
  autorização por operação sem reimplementar resolução de cookie, tabela de acesso ou
  mapeamento de `Decision`.
- As permissões seguem `módulo.ação` (por exemplo `vehicles.view`) e o escopo é global ou de um
  tenant explícito, sem wildcard e sem fallback entre escopos.

Não use este lote para substituir o `AuthBridge` do harness em fluxos completos de login/logout,
CSRF pré-auth, API bearer, OIDC genérico ou stores persistentes; esses itens permanecem fora do
escopo atual.

## `auth-auy-rbac`

- `Permission::try_new("vehicles.view")` valida exatamente dois segmentos ASCII seguros.
- `RoleId::try_new` e `Role::try_new` exigem papel válido e permissões não vazias.
- `Grants::builder()` acumula permissões ou papéis globais (`grant_global`,
  `grant_role_global`) e por tenant (`grant_tenant`, `grant_role_tenant`); `build` fecha o
  snapshot. `grants.allows(&scope, &permission)` consulta somente o escopo pedido.
- `RbacPolicy::new(grants)` transforma o `ActionId` da requisição em permissão; ação inválida
  nega fechado. `MemoryGrantStore` (feature `std`) é referência em processo para
  `GrantSource::load`; não é persistência de produção.
- Sem `std`, o crate é `no_std + alloc`; `telemetry` é opt-in e não instala subscriber global.

## `auth-auy-router`

O composition root monta o runtime e um `HttpAuthorizer` que implementa
`Authorizer::decide` do `router-auy`:

```rust
use std::sync::Arc;
use auth_auy::{AuthEngine, DenyAllPolicy, MemorySessionStore};
use auth_auy_router::{
    AccessTable, ConfirmationMode, HttpAuthorizer, SessionCookieName, SessionRuntime,
    StaticPolicyLoader, SystemClock,
};

fn montar() -> Result<HttpAuthorizer, Box<dyn std::error::Error>> {
    let engine = AuthEngine::builder(Arc::new(MemorySessionStore::new()))
        .policy(Arc::new(DenyAllPolicy::new()))
        .build();
    let cookie = SessionCookieName::try_new("__Host-session")?;
    let sessions = SessionRuntime::new(Arc::new(engine), cookie, Arc::new(SystemClock));
    let authorizer = HttpAuthorizer::builder(
        sessions,
        Arc::new(StaticPolicyLoader::new(Arc::new(DenyAllPolicy::new()))),
    )
    .access(AccessTable::builder().build())
    .confirmation(ConfirmationMode::Absent)
    .build()?;
    Ok(authorizer)
}
```

- `AccessTable::builder().route::<MinhaRota>(RouteAccess::try_new(parts, min_assurance)?)`
  exige ação, recurso, escopo, audiência, finalidade e assurance mínima explícitos; operação
  duplicada é erro de construção.
- `AccessTable::bind_app(&app)` valida o manifesto fechado no boot: operação autenticada
  sem regra, regra sem operação autenticada e operação pública com regra são recusadas como
  `ManifestError`. `HttpAuthorizer::bind_app(&app)` acrescenta a compatibilidade de cookie:
  rota autenticada sem `cookie = session(...)` vira `MissingSessionCookie` e cookie principal
  divergente do `SessionRuntime` vira `SessionCookieMismatch`.
- `AccessTable` com `ScopeRule::Tenant` exige `TenantResolver` no builder do
  `HttpAuthorizer`; sem resolver, `ConfirmationConfigured::build()` devolve
  `ConfigError::MissingTenantResolver`. O resolver recebe apenas sujeito e sessão opacos,
  nunca path, query, header ou corpo.
- Para RBAC dinâmico por sujeito, use `RbacPolicyLoader::new(Arc::new(MemoryGrantStore::new()))`
  em vez de `StaticPolicyLoader`. A carga assíncrona acontece antes de `AuthzPolicy::decide`
  (síncrono), preservando o contrato do núcleo.
- O cookie é sempre `__Host-`; `SessionCookieName::session_header` gera `Set-Cookie` com
  `Path=/; Secure; HttpOnly; SameSite=Lax` e sem `Domain`, e `clear_header` gera a deleção com
  `Max-Age=0`. A rota deve declarar o mesmo cookie em `cookie = session("...")`.
- Mapeamento fechado: `Permit` → `Authorization::session()` com `HttpPrincipal` (só sujeito
  pseudônimo e assurance); `Deny` → `Forbidden`; `StepUp` → `StepUpRequired`;
  `RequireEnrollment` → `EnrollmentRequired`; `Review` → `ReviewRequired`; `Confirm` só passa em
  rota consequente com `ConfirmationMode::Required`; erro de store/policy vira 503
  `auth.unavailable`.
- `HttpAuthorizer::bind_app(&app)` também valida a tabela e o cookie principal contra o
  registry do router; use-o antes de servir para falhar no boot, não na primeira
  requisição.

## Limites e provas

Os testes determinísticos do crate cobrem sucesso e falha de permissão/papel, escopo global e
tenant, isolamento de tenant, ação inválida, sessão ausente/inválida/revogada/epoch, assurance,
step-up/enrollment/review/confirm, store indisponível, tabela duplicada/ausente/extra, cookie
`__Host-`, headers de sessão/clear e redação de `Debug`. Execute:

```bash
cargo test -p auth-auy-rbac --all-features --locked
cargo test -p auth-auy-router --all-features --locked
./tools/verify.sh --strict
```

O lote não cobre login/logout/CSRF completos, desafio web em `401`, bearer/refresh, OIDC genérico,
stores persistentes, rate limit/auditoria nem benchmark comparativo deste adaptador; a
instrumentação fina é opt-in via feature `telemetry`, sem subscriber global e sem segredo/PII nos
campos.
