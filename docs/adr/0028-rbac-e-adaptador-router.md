# ADR-auth-028: RBAC explícito e adaptador `auth-auy-router`

- **Status:** aceita (lote 1 — RBAC + adaptador `router-auy 0.5.0`)
- **Contexto:** o desenho de integração web permanecia no harness não publicado
  (`AuthBridge`), sem modelo de permissões/papéis/tenant e sem adaptador publicável. O
  `router-auy 0.5.0` já entrega rotas fechadas, `Authorizer::decide`, `Grant` selado,
  cookies declarados, CSRF, origem, headers e erros estáveis; duplicar HTTP ou criar um
  adaptador por framework não preservaria a fronteira do núcleo `no_std`.
- **Gatilho:** necessidade de reutilizar autenticação em aplicações Rust reais com
  separação de graus de acesso (módulo, ação, tenant) e com o router como única camada
  HTTP.

## Pedido e população afetada

Aplicações Rust cujo composition root usa `auth-auy` para sessão/identidade e
`router-auy` para HTTP. Consumidores do núcleo continuam sem dependência nova; os novos
crates ficam separados e publicáveis.

## Decisões

1. **Dois crates novos, sem inflar o núcleo.**
   - `auth-auy-rbac`: permissões, papéis, grants por sujeito, escopo global/tenant,
     `GrantSource`, `RbacPolicy` e store em memória sob feature `std`. `no_std + alloc`
     no caminho sem `std`; `telemetry` opt-in.
   - `auth-auy-router`: adaptador publicado sobre `router-auy 0.5.0`; implementa
     `Authorizer::decide`, resolve sessão pelo cookie opaco, monta `AccessContext`/
     `AccessRequest`, chama a política e traduz `Decision` para `RouteError`. Não
     implementa servidor HTTP, CSP, CSRF, formulário, OIDC ou banco.
2. **Permissão é token validado, não string livre.**
   `Permission::try_new` exige exatamente `{module}.{action}` com bytes ASCII seguros
   (`A-Z`, `a-z`, `0-9`, `_`, `-`), limites fechados e nenhum wildcard. Papel tem
   permissões não vazias; papéis protegidos, “último administrador” e bypass de suporte
   pertencem ao domínio do produto, não a este crate.
3. **Grants efetivos e escopo sem fallback.**
   `Grants` distingue permissões globais de permissões por `TenantId`. `Global` consulta
   somente o conjunto global; `Tenant(id)` consulta somente aquele tenant. Não existe
   “permissão global vale em qualquer tenant”, wildcard nem tenant vazio. `RbacPolicy`
   usa o `ActionId` da requisição como token de permissão; ação fora do formato nega
   fechado. `GrantSource::load` é a porta assíncrona; o adaptador carrega o snapshot antes
   de construir a política da requisição, preservando `AuthzPolicy::decide` síncrono.
4. **Acesso por operação é declarado e validado no boot.**
   `AccessTable` liga `RouteSpec`/`OperationId` a `RouteAccess` explícito com ação,
   recurso, escopo (`Global` ou `Tenant`), audiência, finalidade e assurance mínima. O
   `HttpAuthorizer` exige política, tabela, cookie de sessão, relógio e modo de confirmação
   explícitos; `Tenant` exige `TenantResolver`. `bind_app(&App)` recusa no boot operação
   autenticada sem regra, regra para operação ausente, operação autenticada sem
   `cookie = session(...)` e cookie principal divergente do `SessionRuntime`; não há
   fallback em runtime.
5. **Sessão é cookie opaco `__Host-`.**
   `SessionCookieName` só aceita prefixo `__Host-`; leitura usa o helper do router; valor
   inválido ou sessão inexistente/expirada/revogada vira `Unauthenticated`. O cabeçalho
   de login/clear é gerado pelo adaptador com `Secure`, `HttpOnly`, `Path=/` e
   `SameSite=Lax`, sem `Domain` e sem `Max-Age` no login de sessão. A rota precisa declarar
   exatamente `cookie = session("<nome>")` para o cookie do `SessionRuntime`; divergência
   ou ausência em rota autenticada é recusada por `HttpAuthorizer::bind_app` no boot, e
   `Set-Cookie` fora do declarado continua sendo recusado pelo router.
6. **Decisão fechada e erros determinísticos.**
   `Permit` devolve `Authorization::session()` com `HttpPrincipal` opaco (somente sujeito
   pseudônimo e assurance; sem cookie, token ou subject cru em `Debug`). `Deny` →
   `Forbidden`; `StepUp` → `StepUpRequired`; `RequireEnrollment` →
   `EnrollmentRequired`; `Review` → `ReviewRequired`; `Confirm` só passa quando rota é
   consequente e o modo de confirmação é `Required`, ficando para o `ConfirmationLedger`
   do router. Erro de store/policy vira `RouteError::Domain(503, auth.unavailable)`;
   ausência de credencial/política/tabela nega fechado.
7. **Instrumentação fina opt-in.**
   Operações síncronas de decisão, validação, headers e store usam
   `commons_auy::auy_trace!`/`auy_trace_result!` sob feature `telemetry`, com nomes
   `auth.rbac.*` e `auth.router.*`, sem segredo/PII. As fronteiras assíncronas não seguram
   guard de span por `await`; o custo medido é o trecho síncrono da decisão.
8. **Limite deste lote.**
   Ficam fora: fluxo completo de login/logout/CSRF pré-auth, redirecionamento de
   navegador em `401` (o router 0.5 só tem `with_auth_challenge` global de header), bearer/
   API tokens, OIDC genérico, stores persistentes, rate limit/audit e separação de recibos/
   delegação. Esses itens exigem fases próprias e não são anunciados como prontos.

## Alternativa real

Manter apenas `AuthBridge` no harness e deixar cada aplicação reimplementar resolução de
sessão, tabela de operações e política de permissões. Isso preserva menos superfície, mas
repete exatamente os pontos de erro que o objetivo pede para eliminar (mapa implícito,
`&str` de permissão, escopo/tenant inferido e mapeamento de decisão copiado).

## Consequências

- Publicar `auth-auy-rbac` antes de `auth-auy-router`; ambos entram em `include`, matriz
  `--no-default-features`/`--all-features`, `verify.sh`, `check_instrumentation.py` e
  `cargo package --list`.
- `auth-auy` permanece sem dependência de HTTP/RBAC; `auth-auy-router` depende de
  `auth-auy`, `auth-auy-rbac`, `router-auy`, `http` e `commons-auy` opcional.
- O consumidor passa a ter uma tabela fechada de acesso e um autorizador reutilizável,
  mas ainda precisa compor sessão real, loja, rotas de login e, quando houver, API/OIDC.

## Não provado

- Redirecionamento de login em navegador, fluxo CSRF pré-auth completo e API bearer.
- Desempenho comparativo do adaptador (será medido em fase de benchmark; apenas a
  instrumentação estática está neste lote).
- Persistência, concorrência multi-instância e homologação manual de navegador/provedor.

## Gatilho de reavaliação

Reavaliar quando `router-auy` ganhar requisito de autenticação por mecanismo/desafio
tipado por rota, ou quando entrarem os lotes de OIDC, tokens, stores persistentes e
desafio web. Nova ADR deve superseder esta para mudar o contrato de `AccessTable`,
`RbacPolicy` ou a fronteira dos adaptadores.
