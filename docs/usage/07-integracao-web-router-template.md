[← Anterior: Recibos de ação](06-recibos-de-acao.md) · [Índice](README.md) · [Próximo →](08-operacao-diagnostico-producao.md)

# 07 — Integração web: router, template e html

**Status: operacional local; navegador/AT/provedores `manual pendente`.** A ponte de referência
está em `harness/auth-web` (`publish = false`) e foi verificada com `router-auy 0.5.0`,
`template-auy 0.5.0` e `html-auy 0.4.0` em `harness/auth-web/tests/{integration,web}.rs`. Os
testes locais não substituem homologação em navegadores reais, leitores de tela, aparelhos
WebAuthn ou IdPs.

## Fronteira

| Camada | Possui | Não possui |
|---|---|---|
| `router-auy` 0.5.0 | `RouteSpec`/macro, `AuthRequirement`, `Authorizer::decide`, `Grant` selado, `Ctx::authorization*`, `CsrfConfig`, declaração de cookies, `OriginPolicy`/`Sec-Fetch-Site`, `EffectClass`/`ConfirmationLedger::decide_async`, `Redirect`/`link`, headers e orçamento | OAuth/OIDC, JWT/JWKS, sessão, WebAuthn/TOTP, cofre, `AuthzPolicy`, regra de assurance, emissão de recibo, escolha de `returnTo` |
| `auth-auy` | identidade, assurance, AMR/step-up, `AuthzPolicy`/`Decision`, delegação/mandato, confirmação, recibos | HTTP, cookie, framework, I/O, crypto |
| root/adaptador | resolve sessão/credencial, constrói `AccessContext`/`AccessRequest`, chama a política, traduz `Decision`/erro para `Authorization`/`RouteError`, emite/limpa cookies e headers, entrega `BridgeContext` opaco, emite recibo | middleware global de autoridade, header/query como identidade, reimplementar criptografia no núcleo |

`router_auy::authority::AuthContext` é o contexto HTTP da requisição; `auth_auy::AccessContext` é
a autoridade verificada. O root é o único que traduz um no outro. Nenhum tipo de `auth-auy` entra
no contrato público do router.

## 1. Autoridade por requisição com `Authorizer::decide`

O ponto de integração é o `Authorizer` do router. O `AuthBridge` do harness é uma **ponte por
requisição** (recebe `AccessContext`/`AccessRequest` já verificados), não um autorizador global
com contexto fixo. Em produção, registre um `Authorizer` que resolve a sessão e monta a requisição
tipada a cada chamada:

```rust
// Esboço do root; os nomes de estado/consulta são seus.
impl Authorizer for RootAuthorizer {
    fn decide<'a>(&'a self, ctx: &'a AuthContext<'_>) -> AuthorizerFuture<'a> {
        Box::pin(async move {
            let session = self
                .load_session_from_cookie(ctx.headers)
                .await?
                .ok_or(RouteError::Unauthenticated)?;

            // OperationId do registry é a chave confiável; se não houver mapa
            // para ação/recurso/tenant, negue em vez de ler path/query/header.
            let request = self.map_operation(ctx.operation)?;
            let access = AccessContext::try_new(Authority::Human(session), None);
            let bridge = AuthBridge::new(
                Arc::clone(&self.policy),
                access,
                request,
                self.ledger_mode, // Required se with_confirmation foi configurado
            );
            bridge.decide(ctx).await
        })
    }
}
```

- A sessão vem de cookie opaco `__Host-session` (ou bearer/capability validado pelo root) e do
  `SessionStore`; cookie/header ausente ou inválido vira `RouteError::Unauthenticated`. Nunca
  construa `AccessContext` a partir de `Authorization` sem validar a credencial no store/cofre.
- `AuthContext` traz `operation`, `method`, `path`, `headers`, `client_ip` e `effect`, mas não
  tenants/params tipados. Resolva `ResourceRef`/`TenantScope` por um mapa confiável
  (`OperationId` → operação) ou negue; não faça parser de path livre dentro da política.
- `AuthBridge` usa `AuthzPolicy::decide` e devolve:
  - `Permit` → `Authorization::session().with_context(BridgeContext)`;
  - `Deny` → `RouteError::Forbidden`;
  - `StepUp` → `RouteError::StepUpRequired`;
  - `RequireEnrollment` → `RouteError::EnrollmentRequired`;
  - `Review` → `RouteError::ReviewRequired`;
  - `Confirm { effect: Consequential }` → só passa quando `ledger_mode == Required`; caso
    contrário `Forbidden`. O handler ainda será barrado pelo `ConfirmationLedger` até `Confirmed`.
- Para rotas públicas (login/callback), `Authorizer` não é chamado; o adaptador/handler valida o
  protocolo. Não converta `auth = public` em permissão de efeito nem dispensa de CSRF/origem.
- O `Grant` selado é a prova que chega ao handler: `ctx.authorization()` e
  `ctx.authorization_context::<BridgeContext>()`. `BridgeContext` contém só `subject` pseudônimo e
  `assurance`; `Debug` não imprime o valor do subject (o campo `SubjectId` é redigido). Nunca
  coloque token, cookie, e-mail ou `id_token` no contexto.

### Estado do builder (root)

No `router-auy`, configuração vem antes do mount e `finish()` valida o manifesto. O esqueleto do
root com auth se parece com:

```rust
scope! {
    state: AppState,
    with: [
        with_canonical_origin("https://app.example.invalid"),
        with_authorizer(Arc::new(RootAuthorizer::new(/* store, policy, ledger */))),
        with_auth_challenge("Session realm=\"auth\""),
        with_csrf(CsrfConfig::new(csrf_secret, "__Host-session")),
        with_confirmation(Arc::new(ledger)),
        with_nonce_source(Arc::new(nonce_source)),
    ],
    routes: [Login, Callback, Logout, StepUp, OrderRead, OrderCreate],
}
```

Use a sintaxe/versão do [`router-auy`](../../../router-auy/USAGE.md) para o arquivo completo. O
que é obrigatório no boot: `Authorizer` + `WWW-Authenticate` em rotas autenticadas; `CsrfConfig`
e declaração de cookies (`COOKIE`/`COOKIES` ou `cookies = [...]`) para rotas com sessão mutante;
`ConfirmationLedger` para `effect = consequential`; `CsrfConfig::new(secret, "__Host-session")`
com `with_names`/`with_field` alinhado ao formulário SSR; `Set-Cookie` fora do declarado é
recusado. Use `CSRF`/`Origin`/`Sec-Fetch-Site` do router; não replique validação no handler.

`Decision::StepUp`, `RequireEnrollment` e `Review` nunca viram `Authorization`; `Decision::Confirm`
é exigência, não `Permit`. A rota sensível retorna `403`/`409` e o handler não executa. O roteador
também não aceita configuração depois do mount (`UnsafeManifest` em `finish()`).

## 2. Confirmação de efeito consequente

`ConfirmationLedger::decide_async(&EffectRequest)` recebe `operation`, `method`, `path`,
`client_ip`, `effect`, `grant`, `headers` e `confirmation` (id apresentado, normalmente pelo
header padrão/declarado). O ledger do root deve:

1. exigir `effect == Consequential` e `Grant` de sessão (`AuthMechanism::Session`);
2. extrair `BridgeContext` do `grant` e conferir `subject`;
3. amarrar a confirmação ao sujeito **e à operação/idempotência** e, em produção, a validade,
   diff aprovado e uso único;
4. devolver `Confirmed` só após prova de aprovação humana; caso contrário `Pending { id, diff }`
   ou `Denied`.

O `BridgeLedger` do harness é referência mínima em memória: `approve(subject, confirmation_id)`
liga um id a um sujeito; depois `decide_async` exige `Grant` de sessão + `BridgeContext` +
confirmação aprovada para o mesmo sujeito. Ele **não** implementa expiração, vínculo com
operação/idempotência, uso único nem persistência; para produção, substitua-o por um ledger
durável com essas garantias. O `ConfirmationLedger` não emite recibo; a emissão fica na outbox do
root ([`06`](06-recibos-de-acao.md)).

Fluxo típico de efeito consequente:

1. primeira chamada sem confirmação → `Pending { id, diff }` → `409` com diff redigido;
2. humano revisa em tela/`<dialog>` e aprova no ledger ligado ao sujeito/operação;
3. nova chamada com o id confirmado → `Confirmed` → handler executa o efeito → outbox emite o
   recibo com `confirmation_ref` e chave de idempotência;
4. replay com id já consumido é negado (no ledger de produção).

## 3. Cookies, OAuth state e logout

O root emite/limpa cookies; o router valida que `Set-Cookie` está declarado. O harness oferece
funções puras testáveis:

```rust
use auth_auy_harness::{
    FormPostBinding, OAuthStateCookieMode, callback_headers, logout_headers,
    oauth_state_binding_valid, oauth_state_cookie, rotated_session_cookie, session_set_cookie,
};

let cookie = session_set_cookie("opaque-session-id", 3_600)?;
let rotated = rotated_session_cookie("old-session-id", "new-session-id", 3_600)?;
let state_cookie = oauth_state_cookie(
    "state-0123456789abcdef",
    300,
    OAuthStateCookieMode::Query,
)?;
let ok = oauth_state_binding_valid(
    Some("state-0123456789abcdef"),
    "state-0123456789abcdef",
    OAuthStateCookieMode::Query,
    FormPostBinding::Absent,
);
let _ = (cookie, rotated, state_cookie, ok, callback_headers(), logout_headers());
```

- **Sessão:** `__Host-session=...; Path=/; Max-Age=...; Secure; HttpOnly; SameSite=Lax`; sem
  `Domain`. O id é opaco/aleatório e o store guarda o estado completo; cookie cifrado não substitui
  atributos, rotação, CSRF, expiração nem logout. Rotacione o id após login/elevação/troca de
  conta/remoção de fator usando `rotated_session_cookie` (exige id novo diferente e válido).
- **Estado OAuth:** cookie transitório `__Host-oauth-state`, `Path=/`, `Secure`, `HttpOnly`,
  `Max-Age` curto. Para callback top-level GET use `SameSite=Lax` (`Query`); `form_post` cross-site
  usa `SameSite=None; Secure` (`FormPost`) **e** binding server-side verificado
  (`FormPostBinding::Verified`); sem binding, `oauth_state_binding_valid` nega. O cookie carrega
  `state`, não token. Não use `SameSite=None` para sessão principal.
- **Callback:** responda com `callback_headers()` (`Cache-Control: no-store`,
  `Referrer-Policy: no-referrer`, `Pragma: no-cache`); `code`/token não entram em log, histórico de
  terceiros ou analytics. Redirecione com `303` para destino interno tipado (`Redirect`/`link` do
  router); nunca `Location` livre.
- **Logout:** método `POST` com CSRF (não `GET` mutável); revogue a sessão no store, limpe cookie e
  responda `logout_headers()` (`__Host-session=...; Max-Age=0...`, `Clear-Site-Data:
  "cookies", "storage", "cache"`, `no-store`, `no-referrer`). Logout no IdP é melhor esforço.
- `Set-Cookie` de sessão/CSRF/estado deve estar declarado no manifesto da rota; o router recusa
  header fora da união declarada. `CsrfConfig::new(secret, "__Host-session")` usa cookie
  `__Host-csrf`/header `x-csrf-token` por default; alinhe nomes/campo com o formulário.

## 4. Headers, cache, CORS e redirect

```rust
use auth_auy_harness::{
    CacheClass, PopupPolicy, cache_control_header, cors_headers, fetch_metadata_allows,
    origin_matches, retry_after_header, security_headers,
};

let headers = security_headers("bm9uY2UtNDU2", PopupPolicy::AllowOAuthPopup)?;
let no_store = cache_control_header(CacheClass::NoStore);
let cors = cors_headers(Some("https://app.example.invalid"), &["https://app.example.invalid"]);
let fetch_ok = fetch_metadata_allows(&http::HeaderMap::new());
let origin_ok = origin_matches(None, "https://app.example.invalid");
let _ = (headers, no_store, cors, fetch_ok, origin_ok, retry_after_header(30));
```

- `security_headers(nonce, popup)` gera HSTS, CSP com nonce/`'strict-dynamic'`, `object-src
  'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, `form-action 'self'`, `nosniff`,
  `Referrer-Policy`, COOP (`same-origin` ou `same-origin-allow-popups`), CORP `same-origin` e
  `Permissions-Policy` com `publickey-credentials-*` permitido. Nonce inválido (vazio, longo ou
  fora de base64url seguro) é erro; não há `'unsafe-inline'` em `script-src`.
- Cache: login/callback/step-up/token/decisão sensível usam `CacheClass::NoStore` (`no-store`);
  página autenticada navegável usa `PrivateNavigable` (`private, no-cache`, preserva `bfcache`);
  público sem dado autenticado usa `Default` (`no-cache`). Nunca cacheie resposta autenticada em
  cache compartilhado.
- `cors_headers` só devolve `Access-Control-Allow-Origin` para origem exata da allowlist, com
  `Access-Control-Allow-Credentials: true` e `Vary: Origin`; nunca reflete origem arbitrária nem
  combina `*` com credenciais. Origem ausente/negada não recebe header.
- `origin_matches` usa parser de URL (rejeita `null`, wildcard, origem diferente); `Origin`
  ausente não é prova de origem. `fetch_metadata_allows` é defesa em profundidade contra
  `Sec-Fetch-Site: cross-site` não navegacional; ausência de `Sec-Fetch-*` não dispensa CSRF.
- `return_to_allowed(url, allowed_origins)` valida `http(s)`, origem exata, sem `userinfo`, sem
  `//host`, `javascript:`/`data:`. Use allowlist de origens do ambiente e `Redirect` tipado do
  router; não use `startsWith`/recorte de string.
- `retry_after_header(secs)` só em throttle/`429`; o router já aplica `Retry-After` declarado em
  `LimitExceeded`. Erros de auth: 401 para ausência/invalidez de credencial com
  `WWW-Authenticate`; 403 para `Forbidden`/`StepUpRequired`/`EnrollmentRequired`/`ReviewRequired`;
  409 para confirmação pendente (`EffectDecision::Pending`); 429 para limite. Nenhum desses executa
  efeito.

## 5. UI acessível de login, OTP e passkey

A view não abre sessão, não valida credencial, não decide MFA e não emite cookie/CSRF. O harness
demonstra os formulários com `template-auy 0.5.0` + `html-auy 0.4.0`:

```rust
use auth_auy_harness::{render_login_form, render_otp_form};

let login = render_login_form(
    "/entrar",
    "csrf-token-123",
    "alice@example.invalid",
    Some("Credenciais inválidas"),
)?;
let otp = render_otp_form("/entrar/otp", "csrf-token-123")?;
let _ = (login, otp);
```

Regras obrigatórias:

- `<form method="POST">` semântico, `<label for>`, `button type="submit"`; senha com
  `type="password"` e `autocomplete="current-password"` **nunca** re-renderiza valor; usuário com
  `autocomplete="username"`; não bloqueie colagem/autofill nem imponha `minlength`/`maxlength`/
  `pattern` hostis ou `autocomplete="off"`.
- OTP em **um único** `<input type="text" inputmode="numeric" autocomplete="one-time-code">` com
  `spellcheck=false`, `autocapitalize=none`, `autocorrect=off`, colável; sem múltiplos inputs com
  auto-avanço.
- Erro usa `aria-invalid` + `aria-describedby` e texto/ícone, não só cor. Status assíncrono em
  região viva `role="status"` declarada antes da mudança (`PartialResponse::live_region` /
  `ShellData::status_id` para mover o id padrão); não anuncie erro a cada tecla.
- Formulários e diálogos usam HTML nativo: `<dialog>` com `showModal()` para confirmação/step-up
  (foco inicial/retorno ao acionador, `inert` pelo navegador), alvos ≥24 px (44/48 em toque), foco
  visível, contraste 4.5:1 texto/3:1 UI, respeito a `prefers-reduced-motion`, `prefers-contrast`,
  `forced-colors`, `lang` do documento.
- Passkey: `Autocomplete::parse("username webauthn")`; Conditional UI com
  `mediation: "conditional"` só se `PublicKeyCredential.getClientCapabilities()` indicar
  `conditionalGet`; mantenha botão explícito e login por identificador sem JS como fallback. RP ID
  sempre vem das opções do servidor, nunca de `window.location.hostname`; step-up restringe
  `allowCredentials` ao usuário ativo e valida `userHandle`/credencial no servidor. Signal API
  (`signalUnknownCredential`) só após `404` explícito, nunca para inferir conta.
- O compositor de view recebe dados já decididos pelo root; o formulário nativo funciona sem
  JavaScript no envio básico. A cerimônia WebAuthn/OTP e a decisão MFA ficam no adaptador/root.
- **Manual pendente:** teclado completo, AT (NVDA+Chrome, VoiceOver+Safari, TalkBack), contraste,
  zoom, browsers reais, dispositivos WebAuthn e provedores reais; veja
  [`../implementation/11-aceite-release-e-manual.md`](../implementation/11-aceite-release-e-manual.md).

## 6. Referência mínima e provas

```bash
cargo test -p auth-auy-harness --test integration --locked
cargo test -p auth-auy-harness --test web --locked
cargo test -p auth-auy-harness --test providers --locked
cargo test -p auth-auy-harness --test oauth_only --locked
cargo test -p auth-auy-harness --test outbox --locked
cargo test -p auth-auy-harness --test telemetry --locked
```

O harness é `publish = false` e não deve ser copiado como pacote de produção: copie as decisões
testadas e reimplemente/endureça o root com store/ledger/KMS duráveis. Os testes de navegador/AT,
provedores reais e aparelhos são evidência manual separada.

[← Anterior: Recibos de ação](06-recibos-de-acao.md) · [Índice](README.md) · [Próximo →](08-operacao-diagnostico-producao.md)
