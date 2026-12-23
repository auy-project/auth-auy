# Lote 14 — RBAC explícito e adaptador `auth-auy-router`

> **Estado:** plano do lote 1 registrado antes do código; validação final nesta página após
> `./tools/verify.sh --strict`. **Entrada:** ADR-auth-028 e harness A8 existente.
> **Produto:** crates publicáveis `auth-auy-rbac` e `auth-auy-router`, testes determinísticos,
> instrumentação opt-in e documentação alinhada. **Norma:** [`../../MODULE.md`](../../MODULE.md),
> [`../design/07-consumo-do-router.md`](../design/07-consumo-do-router.md) e
> [`../adr/0028-rbac-e-adaptador-router.md`](../adr/0028-rbac-e-adaptador-router.md).

## 1. Escopo declarado antes de iniciar

Este lote entrega a fundação de autorização e o adaptador HTTP reutilizável; não substitui
o harness de referência nem promete fluxos ainda fora de escopo.

- `auth-auy-rbac`: `Permission`, `RoleId`, `Role`, `Grants`/builder, `GrantSource`,
  `RbacPolicy`, `MemoryGrantStore` sob `std`; `no_std + alloc` sem `std`; telemetria
  opt-in; sem wildcard, sem fallback global→tenant, sem papel protegido/negócio.
- `auth-auy-router`: `SessionCookieName`/helpers de cookie, `AccessTable`/`RouteAccess`,
  `ScopeRule`, `TenantResolver`, `Clock`, `PolicyLoader`/`RbacPolicyLoader`,
  `HttpAuthorizer` com `Authorizer::decide`, `HttpAuthorizerBuilder` tipado, `bind_app`
  para manifesto e erros estáveis; sem servidor próprio, sem login/OIDC/API bearer.
- Testes: sucesso e falha para permissão, papel, escopo global/tenant, isolamento de
  tenant, ação inválida, sessão ausente/inválida/revogada/epoch, assurance, step-up/
  enrollment/review/confirm, store indisponível, tabela duplicada/ausente/extras, cookie
  `__Host-`, headers de sessão/clear e redação de `Debug`.
- Gates: `verify.sh --strict` (fmt, clippy, testes, doc, links, manifesto, lints, tamanho
  de arquivo, instrumentação, bench-compile, deny, machete, typos e package-list dos
  crates publicáveis) e duas execuções finais; `docs/evidence/` registra o resultado.
- Fora deste lote: login/logout/CSRF completos, desafio web em `401`, bearer/refresh,
  OIDC genérico, stores persistentes, rate limit/auditoria, remoção de recibos/delegação
  do caminho principal. Permanecem como fases posteriores, sem apresentar sucesso falso.

## 2. Regras de execução

1. Contrato e ADR escritos antes do código; nenhuma decisão implícita de segurança.
2. Teste primeiro para cada tipo/porta/erro inseguro; sem `unwrap`/`expect`/`panic` no
   caminho público, sem `Default` de política, cookie, clock, loader ou acesso.
3. Somente crates publicáveis novos recebem `publish.workspace = true`, `include`
   explícito, `[package.metadata.docs.rs]`, `default = []` e `telemetry` opt-in.
4. `auth-auy` continua sem dependência de HTTP/RBAC; `auth-auy-rbac` não conhece
   `router-auy`; `auth-auy-router` é a única cola entre os contratos.
5. Funções públicas síncronas com regra/decisão/I/O de borda instrumentadas com
   `commons_auy::auy_trace*` sob feature `telemetry`; nenhum subscriber global, nenhum
   segredo/PII e nenhum guard de span atravessando `.await`.
6. O router é a camada HTTP: não haverá `auth-auy-web` nem adapter Axum paralelo.

## 3. Passos

| Passo | Entrega | Prova mínima |
|---|---|---|
| 14.1 | ADR, este plano e índices | links e manifesto válidos; diff de docs antes do código |
| 14.2 | `auth-auy-rbac` | testes de permissão/papel/grants e `cargo test --no-default-features` |
| 14.3 | `auth-auy-router` | testes do authorizer/access table/cookie/erros e instrumentação |
| 14.4 | integração no workspace e docs públicas | README/MODULE/CHANGELOG/gates/package-list coerentes |
| 14.5 | validação + revisão | `verify.sh --strict` 2×, revisor independente, evidência e correções |

## 4. Critérios de pronto

- [x] `auth-auy-rbac` e `auth-auy-router` compilam sem default features e com todas as
      features; `telemetry` não puxa `commons-auy` sem opt-in.
- [x] `Permission`/`Role`/`Grants`/`RbacPolicy` rejeitam entrada inválida e não fazem
      fallback de escopo; acesso global/tenant testado isoladamente.
- [x] `HttpAuthorizer` mapeia todas as `Decision` e erros fechados, sem chamar handler em
      `StepUp`/`Enrollment`/`Review`/`Confirm` inseguro nem em erro de store.
- [x] `AccessTable::bind_app` recusa operação autenticada sem regra e regra sem rota;
      `HttpAuthorizer::bind_app` acrescenta cookie ausente/divergente e `Tenant` sem
      resolver falha na construção.
- [x] Cookies usam `__Host-`, `Secure`, `HttpOnly`, `Path=/`, `SameSite=Lax`; valores
      inválidos/control chars são recusados e nenhum segredo aparece em `Debug`/erro.
- [x] Documentação nova sem link morto, arquivos ≤500 linhas, `verify.sh --strict` verde
      duas vezes e evidência final registrada.
- [x] Nenhuma alegação de benchmark ou de funcionalidade fora do lote.

## 5. Validação final e revisão

Evidência completa em
[`../evidence/2026-12-22-lote14-rbac-router.md`](../evidence/2026-12-22-lote14-rbac-router.md).

- Comandos executados:
  - `cargo test -p auth-auy-rbac --all-features --locked` e `--no-default-features`
  - `cargo test -p auth-auy-router --all-features --locked` e `--no-default-features`
  - `cargo clippy -p auth-auy-rbac -p auth-auy-router --all-targets` (`--all-features` e
    `--no-default-features`, `-D warnings`)
  - `RUSTDOCFLAGS='-D warnings' cargo doc -p auth-auy-rbac -p auth-auy-router --no-deps --all-features`
  - `python3 tools/check_instrumentation.py` e `tools/check-file-length.sh .`
  - `./tools/verify.sh --strict` (duas execuções finais consecutivas)
- Resultado: verde. `auth-auy-rbac` com 10 testes de RBAC, 3 de store sob `std` e 1
  doctest; `auth-auy-router` com 3 testes unitários de cookie, 4 de autorizador, 1 de
  confirmação, 2 de manifesto, 1 de ciclo de vida de sessão e 1 doctest. Gate estrito:
  `strict=1`, `external_not_run=6` (cargo-hack, audit, fuzz, mutação, Sonar e
  semver-checks continuam externos); `package-list` inclui os dois crates novos.
- Revisão independente (`ReviewLote14`, somente leitura): 4 achados, todos tratados:
  1. **[P2] cookie divergente não era recusado no boot** — `HttpAuthorizer::bind_app`
     passou a validar o cookie principal contra o `SessionRuntime`; novos erros
     `MissingSessionCookie`/`SessionCookieMismatch` e testes em `tests/manifest.rs`.
  2. **[P2] ausência de testes de ciclo de vida** — adicionado
     `tests/session_lifecycle.rs` cobrindo sessão expirada, revogada e com época antiga,
     todas `Unauthenticated`.
  3. **[P3] atribuição errada do `TenantResolver` no guia** — corrigida para o builder do
     `HttpAuthorizer`/`ConfirmationConfigured::build()`.
  4. **[P3] lacunas de instrumentação** — `RoleId::try_new`, `Grants::allows`,
     `SessionCookieName::read` e `clear_header` receberam `auy_trace*` sob `telemetry`.
- Limites preservados: sem benchmark comparativo do adaptador, sem login/logout/CSRF
  completos, API bearer, OIDC genérico ou stores persistentes neste lote.
