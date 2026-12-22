# Referências: clientes OAuth2/OIDC e relying party

> **Status: levantamento de estudo, não contrato.** Clones fixados em
> [`_ref/SOURCES.md`](../../_ref/SOURCES.md).

Fontes: `_ref/oauth2-rs`, `_ref/openidconnect-rs`, `_ref/openid-client`, `_ref/golang-oauth2`,
`_ref/oauth2-proxy`.

## 1. Arquitetura observada

- **oauth2-rs**: primitivas de protocolo com builders tipados por estado. O crate **não armazena nem
  valida `state`**: ele é um closure fornecido pelo chamador (`_ref/oauth2-rs/oauth2/src/code.rs:46-57`).
  O verifier PKCE não é `Clone`, de propósito (`_ref/oauth2-rs/oauth2/src/types.rs:417-425`), e o
  authorization code é consumido por valor (`_ref/oauth2-rs/oauth2/src/client.rs:811-818`).
- **openidconnect-rs**: perfil OIDC sobre oauth2-rs: discovery + JWKS, ID token tipado e verificador,
  logout, userinfo. `authorize_url` devolve `(url, state, nonce)` (`_ref/openidconnect-rs/src/authorization.rs:228-260`).
- **openid-client**: wrapper OIDC fino sobre `oauth4webapi`; funções de grant validam a resposta
  (`state`, `iss`), processam tokens (`nonce`, `maxAge`) e expõem revogação/introspecção/userinfo
  (`_ref/openid-client/src/index.ts:3520-3818`, `3819-3900`, `4373-4454`, `4632-4650`).
- **golang-oauth2**: `Config` + `TokenSource`/`Transport` em memória; o chamador é dono do `state` e
  passa opções PKCE (`_ref/golang-oauth2/oauth2.go:143-222`).
- **oauth2-proxy**: relying party/proxy completo: sessão em cookie cifrado, cookie CSRF, adaptadores
  de provedor, política de autorização e injeção de header no upstream.

## 2. Decisões e tradeoffs

- **`state`/`nonce`/PKCE são capacidades, não metadados.** oauth2-rs recebe `state_fn`;
  golang-oauth2 recebe `state string`; openidconnect-rs devolve o nonce junto da URL. PKCE S256 com
  verifier novo de 32 bytes (`_ref/golang-oauth2/pkce.go:24-62`). Defaults de CSRF/nonce em 128 bits
  (`_ref/oauth2-rs/oauth2/src/types.rs:559-572`, `_ref/openidconnect-rs/src/types/mod.rs:341-354`).
- **Validação de ID token é explícita e em camadas.** `iss` exato; `aud` precisa conter o client ID e
  audiência extra só é aceita se confiável (default falso); allow-list de `alg`; `kid` explicitamente
  não confiável; nonce comparado por digest em tempo ~constante; `exp` e `iat`
  (`_ref/openidconnect-rs/src/verification/mod.rs:159`, `300-430`, `499-505`, `825-836`).
- **Discovery fixa o issuer exatamente e busca JWKS uma vez**
  (`_ref/openidconnect-rs/src/discovery/mod.rs:277-305`, `383-388`); openid-client também rejeita
  mismatch de issuer (`_ref/openid-client/src/index.ts:1407-1470`).
- **oauth2-proxy compõe o estado** como `nonce_hash:app_redirect`, mantendo nonce cru e verifier PKCE
  em cookie CSRF cifrado, assinado e de vida curta (`_ref/oauth2-proxy/oauthproxy.go:1304-1330`,
  `_ref/oauth2-proxy/pkg/cookies/csrf.go:20-70`). Ele resgata o code **antes** de checar `state` e
  então limpa o cookie (`_ref/oauth2-proxy/oauthproxy.go:949-976`): o cookie é de uso único, mas a
  ordem é questionável.
- **Armazenamento de sessão:** oauth2-proxy guarda access/ID/refresh tokens em cookie de navegador
  assinado e cifrado (`_ref/oauth2-proxy/pkg/apis/sessions/session_state.go:19-42`,
  `_ref/oauth2-proxy/pkg/sessions/cookie/session_store.go:43-90`), ou em store server-side com ticket
  no cookie (`_ref/oauth2-proxy/pkg/sessions/persistence/manager.go:22-70`).
- **Refresh** é por idade, com lock distribuído; `invalid_grant`/`invalid_client` limpam a sessão;
  erro transiente não (`_ref/oauth2-proxy/pkg/middleware/stored_session.go:35-60`, `155-240`).
  golang-oauth2 renova sozinho com skew de 10 s (`_ref/golang-oauth2/token.go:22`, `144-156`;
  `_ref/golang-oauth2/oauth2.go:248-320`).

## 3. O que trazer para o contrato do `auth-auy`

- `state`, `nonce` e verifier PKCE como **capacidades de uso único e não reutilizáveis** (verifier
  não-`Clone`, code por valor). O adaptador gera e consome.
- `VerifiedIdentity` é projeção de claims **já verificadas**: `sub` como pseudônimo interno, e-mail
  verificado opcional, `amr` tipado, `assurance` explícita mapeada de `acr`/`amr`.
  openidconnect-rs mantém `acr`/`amr` como strings opacas
  (`_ref/openidconnect-rs/src/id_token/mod.rs:220-235`, `_ref/openidconnect-rs/src/types/mod.rs:85-99`);
  o auth-auy mapeia para enum fechado na fronteira do adaptador.
- `TokenVault` como porta para refresh tokens (`RefreshToken`/`RevocableToken` em
  `_ref/oauth2-rs/oauth2/src/revocation.rs:100-220`).
- `AuthzPolicy` pura e separada da autenticação, como as restrições de e-mail/grupo/domínio do
  oauth2-proxy (`_ref/oauth2-proxy/oauthproxy.go:1240-1300`).
- Estados de sessão **fechados**. O `SessionState` do oauth2-proxy, com `AdditionalClaims`
  arbitrárias (`_ref/oauth2-proxy/pkg/apis/sessions/session_state.go:19-42`), é o shape a rejeitar.

## 4. Anti-padrões a rejeitar

- **Sessão como autoridade:** o oauth2-proxy carrega o cookie, coloca em escopo e depois trata a
  sessão como autenticada; revalidação é periódica
  (`_ref/oauth2-proxy/pkg/middleware/stored_session.go:130`, `_ref/oauth2-proxy/oauthproxy.go:1179-1210`).
- **`id_token` como credencial de API:** o oauth2-proxy injeta `id_token`/`access_token` no upstream
  (`_ref/oauth2-proxy/pkg/header/injector.go:80-114`,
  `_ref/oauth2-proxy/pkg/apis/sessions/session_state.go:139-153`) e apelida bearer ID token nos dois
  campos (`_ref/oauth2-proxy/providers/oidc.go:229-230`).
- **Guardar tokens no navegador**, mesmo cifrados/assinados
  (`_ref/oauth2-proxy/pkg/sessions/cookie/session_store.go:43-90`).
- **Interruptores de segurança opcionais no caminho do contrato:** `SkipNonce`,
  `insecure_disable_signature_check` (`_ref/oauth2-proxy/providers/oidc.go:23`,
  `_ref/openidconnect-rs/src/verification/mod.rs:670-690`).
- **Deixar a verificação de `state` para o chamador**: oauth2-rs e golang-oauth2 só comentam
  (`_ref/oauth2-rs/oauth2/src/code.rs:46`, `_ref/golang-oauth2/oauth2.go:217-222`).
- **Ignorar `azp`**: openidconnect-rs adia explicitamente
  (`_ref/openidconnect-rs/src/verification/mod.rs:786-820`).

## 5. Ameaças e casos de borda a testar

- Confusão de algoritmo: rejeitar `alg` de segredo compartilhado para cliente público; exigir uma
  única chave elegível; nunca confiar em `kid`/`alg` do header
  (`_ref/openidconnect-rs/src/verification/mod.rs:400-500`).
- Comparação exata de issuer, sem canonicalizar URL
  (`_ref/openidconnect-rs/src/discovery/mod.rs:383-388`).
- Replay de nonce: comparar digests de tamanho fixo
  (`_ref/openidconnect-rs/src/verification/mod.rs:499-505`).
- Impersonação por múltiplas audiências: rejeitar audiência extra não confiável por padrão
  (`_ref/openidconnect-rs/src/verification/mod.rs:159`).
- `email_verified` presente e não falso (`_ref/oauth2-proxy/providers/provider_data.go:294-306`).
- Corrida de refresh e revogação: lock, reload, erro fatal vs transiente
  (`_ref/oauth2-proxy/pkg/middleware/stored_session.go:155-240`).
- Logins paralelos: cookie CSRF por requisição com limpeza limitada
  (`_ref/oauth2-proxy/pkg/cookies/csrf.go:100-200`).
- Logout: `id_token_hint` + `state` + `post_logout_redirect_uri` registrado
  (`_ref/openidconnect-rs/src/logout.rs:83-125`); limpar sessão local, opcionalmente chamar
  revogação/end-session, e nunca manter tokens após logout.
- Skew de relógio: delta pequeno de expiração (`_ref/golang-oauth2/token.go:22`) e relógio injetável
  para testar `exp`/`auth_time` (`_ref/openidconnect-rs/src/verification/mod.rs:825-836`).
