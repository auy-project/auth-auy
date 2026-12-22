# Referências: aplicações full stack (tabnews e leptos)

> **Status: levantamento de estudo, não contrato.** Clones fixados em
> [`_ref/SOURCES.md`](../../_ref/SOURCES.md).

Fontes: `_ref/tabnews` (Next.js), `_ref/leptos` (Rust SSR + WASM).

## 1. Arquitetura observada

- **tabnews**: rotas de API Next.js montadas com `next-connect`. Toda rota é um pipeline:
  `injectRequestMetadata` → `injectAnonymousOrUser` → `logRequest` → `cacheControl.noCache` → guard
  da rota → handler (`_ref/tabnews/pages/api/v1/sessions/index.js:1-26`). Sessões são tokens opacos
  aleatórios no Postgres; o usuário carrega um array aberto de `features`. Neste snapshot há só
  e-mail/senha — não encontrei OAuth ou linking de provedor em `models/`, `pages/api/` ou `infra/`.
- **leptos**: um código Rust compilado para SSR e hidratação WASM. `#[server]` é a fronteira RPC; a
  integração axum fornece `Parts` da requisição e um `ResponseOptions` por requisição como contexto
  (`_ref/leptos/integrations/axum/src/service.rs:328-330`). Exemplos de auth vão de
  `axum_session_auth` (`projects/session_auth_axum`) a proxy de IdP externo (`projects/ory-kratos`) e
  uma separação limpa DTO/domínio (`projects/login_with_token_csr_only`).

## 2. Decisões e tradeoffs

- **Sessão opaca em cookie:** `session_id` é `HttpOnly`, mais um flag legível `has_session` porque o
  ITP do Safari limpa `localStorage` (`_ref/tabnews/models/session.js:30-38`). O token fica em texto
  claro e é reutilizado na renovação; o logout que limpa cookies tem um `TODO` para invalidar a linha
  no banco (`:83`).
- **CSRF para auth por cookie** é `Origin`/`Sec-Fetch-Site` + content-type JSON, sem token
  (`_ref/tabnews/models/authentication.js:73-84`).
- **Falha de credencial** é colapsada numa mensagem e preenchida até duração fixa
  (`_ref/tabnews/pages/api/v1/sessions/index.js:48,64,76`); recovery devolve token falso para e-mail
  desconhecido (`_ref/tabnews/models/recovery.js:15,24,54`).
- **Autorização = feature gate + filtragem de entrada/saída**
  (`_ref/tabnews/models/authorization.js:6-30`); rate limit é procedure no banco por IP, com efeitos
  colaterais e `429` (`_ref/tabnews/models/firewall/rules.js:9-40`).
- **Tokens de e-mail** são linhas no banco com 15 min de validade, consumidas atomicamente por
  `UPDATE ... WHERE used = false AND expires_at >= now()`
  (`_ref/tabnews/models/email-confirmation.js:65-100`, `models/activation.js:90-125`). A ativação
  troca `read:activation_token` por features de login/conteúdo.
- **Redirect em server fn** não pode ser `3xx` (o navegador seguiria e perderia o corpo): usa header
  `serverfnredirect` + hook no cliente (`_ref/leptos/server_fn/src/redirect.rs:10-13`;
  `server_fn/src/lib.rs:340,475-488`; `server_fn/src/response/http.rs:76`). Cookies são escritos via
  `ResponseOptions::append_header` (`_ref/leptos/projects/ory-kratos/app/src/auth/login.rs:114-119`).
- **Divisão SSR/hidratação:** módulo server-only atrás de `#[cfg(feature = "ssr")]`, e
  `UserPasshash` deliberadamente não `Serialize`
  (`_ref/leptos/projects/session_auth_axum/src/auth.rs:14,30`).
- **Guard como `Option<bool>`:** `None` = carregando (fallback), `Some(false)` = redirecionar,
  `Some(true)` = renderizar (`_ref/leptos/router/src/components.rs:410-425,457-459`). Redirect é
  `302` no servidor e navegação no cliente (`:590+`), testado sob streaming SSR
  (`_ref/leptos/integrations/axum/tests/streaming_redirect.rs`).

## 3. O que trazer para o `auth-auy`

- Construir `VerifiedIdentity` no adaptador/extractor, nunca no DTO compartilhado; manter credenciais
  e hashes fora de tudo que hidrata (padrão `UserPasshash`).
- Uso único de `state`/`nonce`/PKCE como o `UPDATE ... WHERE used = false AND expires_at >= now()` do
  tabnews, e expirar todas as sessões no reset de senha (`_ref/tabnews/models/recovery.js:96-105`).
- Erro uniforme de credencial + equalização de tempo; token falso para e-mail desconhecido.
- Rate limit por IP na borda do adaptador com `429`, sem revelar internals da regra.
- Guard com semântica `Option<bool>` ("desconhecido" vs "negado") e sinal explícito de redirect em
  vez de `3xx` em chamadas de API.
- `ResponseOptions` é o lugar certo para `Set-Cookie`, mas o estado de sessão fica no servidor.

## 4. Anti-padrões a rejeitar

- Tipo de auth cujo default de visitante reporta `is_authenticated() == true`
  (`_ref/leptos/projects/session_auth_axum/src/auth.rs:128`;
  `sso_auth_axum/src/auth.rs:109`) e carrega PII `example@example.com`
  (`sso_auth_axum/src/auth.rs:17`).
- Token de sessão em texto claro, sem rotação, e limpeza de cookie sem invalidação no banco
  (`_ref/tabnews/models/session.js:83`).
- `unwrap()` em extractor de segurança e encaminhamento manual de cookie cru ao upstream
  (`_ref/leptos/projects/ory-kratos/app/src/auth/extractors.rs:21-36`; duplicado em
  `server/src/extract_session.rs`).
- `features: string[]` aberto como modelo de autorização (tabnews) em vez de política pura e fechada.
- Erros distintos de login ("usuário não existe" vs "senha não confere") no exemplo Leptos
  (`session_auth_axum/src/auth.rs:204-226`), e `bcrypt::DEFAULT_COST`/`unwrap()` no caminho da
  requisição (`:240`).
- `MIN_PASSWORD_LEN = 3`, `bcrypt::hash(...).unwrap()` e bearer token em memória sem expiração
  (`login_with_token_csr_only/server/src/application.rs:10,131,153`; `client/src/api.rs:42`).
- CSRF apoiado só em `Origin`/`Sec-Fetch-Site`: tratar como suplemento a tokens de uso único.

## 5. Ameaças e casos de borda a testar

- Requisição de cookie em método inseguro vinda de outra origem, incluindo `Origin` ausente e
  fallback de `Sec-Fetch-Site` (`_ref/tabnews/models/authentication.js:87-100`).
- Replay de token após uso/expiração, token ligado a outro usuário, tokens de confirmação de troca de
  e-mail.
- Renovação/fixação de sessão e "logout em todos os lugares" após reset de senha.
- Redirect emitido antes do flush de headers do streaming SSR (repetir a requisição, como em
  `streaming_redirect.rs`).
- Vazamento na hidratação de campos server-only (`password`, token de sessão, PII do provedor).
- Chamada de server function cross-origin com cookies: verificar camadas de middleware e `SameSite`
  (`server_fn/tests/axum_middleware.rs`).
