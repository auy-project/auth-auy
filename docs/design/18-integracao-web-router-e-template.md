# A8 — Integração web, router, template, provedores e bridge/root

> **Fase:** A8. **Estado:** implementada no workspace (gates locais verdes; evidência manual/CI pendente). **Entrada:** A7 verde 2×. **Produto:** harness/root de
> referência (não publicado) que integra `auth-auy` ao `router-auy 0.5.0`,
> `template-auy 0.5.0` e `html-auy 0.4.0`; adaptadores de provedor OIDC/OAuth2 de referência
> (configuração + validação real em dublê/homologação); cookies/sessão/CSRF/headers/UI/erros;
> provas de protocolo, cache, borda e acessibilidade automatizável. **Saída:** matriz de testes
> A8 verde; homologação manual registrada como pendente em A11; `verify --strict` 2×.
> **Norma:** [`../../MODULE.md`](../../MODULE.md), [`../design/06-integracao-web-e-empacotamento.md`](../design/06-integracao-web-e-empacotamento.md)
> e [`../design/07-consumo-do-router.md`](../design/07-consumo-do-router.md).
>
> O harness é **referência de integração**, não uma superfície a publicar dentro de `auth-auy`:
> ele demonstra o composition root e valida o contrato contra os crates irmãos. O núcleo continua
> sem dependência de router/HTTP/template/cookies.

## 1. Fronteira e divisão de responsabilidades

| Camada | Possui | Não possui / não autoriza |
|---|---|---|
| `auth-auy` | tipos, políticas puras, portas e recibos | HTTP, cookie, sessão efetiva, motor de política, KDF/crypto |
| `router-auy 0.5.0` | registry fechado, `AuthRequirement`, `Authorizer::decide`, `Authorization`/`Grant` selado, `CsrfConfig`, cookies declarados, `OriginPolicy`/`Sec-Fetch-*`, `EffectClass`/`ConfirmationLedger`, `Redirect`/`link`, headers/orçamento | OAuth/OIDC/JWT/JWKS, WebAuthn/TOTP, sessão, cofre, `AuthzPolicy`, assurance, emissão/limpeza de cookie, emissão de recibo |
| `template-auy 0.5.0` + `html-auy 0.4.0` | `view!`, `Form`, `CsrfToken`/`CsrfField`, `Field`/`FieldState`, `Autocomplete`/`InputMode`/`EnterKeyHint`/`Autocapitalize`/`Autocorrect`, `PartialResponse::live_region`, `ShellData::status_id`, `audit` (`autofocus_unique`) | sessão, validação de credencial/CSRF, decisão MFA, cookies, cerimônia WebAuthn/OTP, headers |
| Adaptador/root de referência | valida protocolo/provedor, implementa `Authorizer::decide` e `ConfirmationLedger`; resolve sessão/cookies/CSRF/headers/redirect; monta `AccessContext`/`AccessRequest` e chama `AuthzPolicy`; emite recibo/outbox; redige erros; serve UI | decidir por middleware global, aceitar header/query/texto como identidade, reimplementar cripto no núcleo, criar `AuthzPolicy` paralela |

`router_auy::authority::AuthContext` (operação/método/path/headers/IP/efeito da requisição) **não
é** `auth_auy::AccessContext` (autoridade verificada/delegação/mandato). O root constrói o segundo
a partir de sessão/identidade já verificadas e de mapa confiável de operação/recurso/tenant; não
faz parser aberto de path/tenant dentro da política. Se o mapa confiável não existir, nega.

## 2. Requisitos de sessão, cookies, CSRF, origem, redirects e headers

### 2.1 Sessão e cofre

- Sessão opaca server-side; cookie `__Host-` quando cabível (`Secure`, `Path=/`, sem `Domain`),
  `HttpOnly`, `SameSite=Lax` (Strict só se o retorno cross-site não for necessário); nunca
  `localStorage`/`sessionStorage`; refresh/access/id token nunca no cliente; refresh token no
  `TokenVault` server-side cifrado; `SessionView` sem `authorized: bool`.
- Rotação de sessão em login, elevação, troca de conta, troca de senha/fator; idle e absolute
  timeout explícitos; revogação em logout/troca/remoção/rotação e “sair de todos os dispositivos”;
  epoch/versão no store para credencial/fator revogado.
- Estado transitório OAuth (`state`, `nonce`, PKCE): cookie curto `__Host-`/`Secure`/`HttpOnly`/
  `SameSite=Lax`/`Path=/`, de uso único, ligado à sessão do navegador; valor nunca é token de
  acesso; callback top-level GET não usa `Strict`.
- Callback `form_post` (ex.: Apple): cookie `Lax` não acompanha POST cross-site; preferir
  `response_mode=query` quando aplicável ou binding server-side/single-use explícito com
  `SameSite=None; Secure` validado, testado com third-party cookies bloqueados/ITP/Safari; sem
  binding seguro falha fechado — não trocar `state` por confiança no POST.
- `PrivateCookieJar`/cifra de cookie não substitui atributos, prefixo, rotação, CSRF, domínio,
  expiração ou logout; cookie cifrado continua credencial portadora. Logout é `POST` (nunca `GET`
  mutável) com CSRF, revoga local/limpa cookies/estado transitório e responde
  `Clear-Site-Data: "cookies", "storage", "cache"`; logout no provedor é melhor esforço e nunca
  impede saída local.

### 2.2 CSRF, Origin, redirects e `returnTo`

- Toda mutação de sessão/identidade (logout, troca de fator, vinculação, confirmação) usa método
  não seguro + CSRF token/estado vinculado ao navegador + validação `Origin`/`Host`; `state` OAuth
  não substitui CSRF de logout/ação.
- `Sec-Fetch-Site`/`Sec-Fetch-Mode`/`Sec-Fetch-Dest` são defesa em profundidade: bloquear
  `cross-site` não navegacional antes de autenticar/autorizar; ausência de `Sec-Fetch-*` não é
  prova de origem; `SameSite` não substitui token/Origin.
- `redirect_uri` é allowlist exata registrada no provedor; sem wildcard, fragmento, credenciais
  ou reconstrução a partir do request; HTTPS com exceção local explícita. `returnTo` pós-login só
  destinos permitidos (same-origin/allowlist exata) validados por parser de URL/origem
  normalizado — rejeitar `javascript:`, `data:`, esquemas não `http(s)`, origem opaca/`null`,
  `userinfo` (`user:pass@host`), `//host` ambíguo, credenciais; nunca `startsWith`/`includes`/
  recorte de string.
- Código de autorização/token nunca em log, analytics, histórico de erro ou página de terceiros;
  callback responde `Cache-Control: no-store` e `Referrer-Policy: no-referrer`; quando possível,
  remover `code` do histórico após troca. `POST` mutante redireciona com `303 See Other` para
  destino validado; `Location` nunca vem de texto livre de modelo/usuário.

### 2.3 Headers e cache (baseline do root)

| Cabeçalho/superfície | Regra |
|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` após rollout curto; HTTP→HTTPS `301` |
| `Content-Security-Policy` | CSP estrita com nonce/hash por resposta + `'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`/`'self'`, `form-action 'self'`, Trusted Types quando aplicável; sem `'unsafe-inline'` em `script-src`; Report-Only antes de enforcement quando aplicável |
| `X-Content-Type-Options` | `nosniff`; `Content-Type` correto |
| `Referrer-Policy` | `strict-origin-when-cross-origin` geral; `no-referrer` em callback/páginas com código |
| `Cross-Origin-Opener-Policy` | `same-origin-allow-popups` se popup OAuth; `same-origin` sem popup |
| `Cross-Origin-Resource-Policy` | `same-origin` em respostas internas/autenticadas |
| `Permissions-Policy` | negar câmera/microfone/geolocalização e capacidades não usadas; não bloquear `publickey-credentials-*` |
| `Clear-Site-Data` | `"cookies", "storage", "cache"` no logout |
| CORS | origens exatas por ambiente; nunca `*` com `Access-Control-Allow-Credentials: true`; `Vary: Origin`; preflight correto; login first-party prefere same-origin |
| SRI | `integrity` em scripts/styles versionados de terceiros; login/callback não carrega terceiro não auditado |
| Cache | `no-store` para login/callback/step-up/auth/token/sessão/decisões sensíveis; `Private` + `private, no-cache` + ETag em páginas autenticadas navegáveis (não `no-store`, que mata bfcache); upload/segredo efêmero pode usar `CacheClass::NoStore` sem 304; CORS nunca reflete `Origin` arbitrário; `Vary` fechado |

`StepUp`/`Enrollment`/`Review`/`Confirm` não executam efeito; `401` só para credencial
ausente/inválida e sempre com `WWW-Authenticate` válido (o root escolhe o esquema conforme API
bearer ou sessão web; não reutilizar esquema de API para página HTML); `403` para assurance/
escopo/política insuficientes com `auth.step_up_required`/`auth.enrollment_required`/
`auth.review_required`; `409` para confirmação consequente pendente; `429`/`503` com `Retry-After`
quando houver throttle; `405` com `Allow`; excesso de corpo `413`; logout/login/step-up bem-
sucedidos `303`/`204`/`200` conforme o caso; estado nunca muda por `GET`.

### 2.4 UI acessível com `template-auy`/`html-auy`

- Usar `template_auy::prelude::*` e primitivas `Field`/`FieldState` no root; nunca montar
  `label for`/`id`/`aria-*` à mão na view. `Field::input(..., InputType::Password, ...)` nunca
  emite `value`; `FieldState::autocomplete(Autocomplete::parse(...))` usa os tokens corretos
  (`username`, `current-password`, `new-password`, `username webauthn`, `one-time-code`), sem
  `autocomplete="off"` em login/senha/OTP e sem bloquear paste/autofill.
- `inputmode="numeric"` para OTP/PIN, `enterkeyhint` coerente, `autocorrect="off"`,
  `autocapitalize="none"`, `spellcheck="false"` em identificadores; labels visíveis, placeholder
  nunca é o único rótulo; botão real (`<button type="submit">` ou `type="button"`), nunca
  `div`/`span` clicável/handler inline; toggle “mostrar senha” é `<button type="button"
  aria-pressed>` com nome acessível.
- Erros com `aria-invalid` + `aria-describedby` via `FieldState::error(Text)`/`help(Text)`; texto
  + ícone, nunca só cor; foco no primeiro inválido ou resumo de erros no submit; não anunciar erro
  a cada tecla. Status assíncrono em `role="status"`/`PartialResponse::live_region(Id)` declarado
  antes da mudança; usar `ShellData::status_id(Id)` se `id="status"` colidir; rejeitar id
  duplicado. Confirmação/step-up em `<dialog>` nativo (`showModal()`), foco inicial, retorno ao
  acionador, sem trap manual/`div` modal.
- Contraste ≥4.5:1 texto e ≥3:1 UI/foco; foco visível; alvo ≥24px (48px em toque quando
  possível); `prefers-reduced-motion`/`prefers-contrast`/`forced-colors`; `lang` no documento;
  estados `locked`/`expiring`/`expired`/`recovery-available`/`logged-out` com texto/alternativa
  acessível e `lang`; `html_auy::audit` cobra `autofocus_unique` no documento final (nunca em
  formulário embutido).
- Passkey Conditional UI: `FieldState::autocomplete(Autocomplete::parse("username webauthn"))`; só
  ativar `mediation: "conditional"` após `PublicKeyCredential.getClientCapabilities()` indicar
  `conditionalGet`; sem capability/API, manter botão explícito/identificador sem bloquear login;
  usar `parseRequestOptionsFromJSON()`/`.toJSON()`; botão explícito aborta o `AbortController` da
  Conditional UI e rearma depois; `rpId` sempre das opções do servidor. Step-up/reautenticação
  restringe `allowCredentials` às credenciais do usuário ativo e o servidor confere `userHandle`.
- Signal API progressiva no root: `signalUnknownCredential` só após `404` explícito para
  credencial desconhecida no fluxo correspondente, com `rpId` do servidor, `credentialId`
  Base64URL de `encoded.id` (nunca `rawId`), rate-limit e fallback (Firefox etc.); nunca para
  inferir existência de conta; erro uniforme continua para fluxos por identificador. AAGUID/backup/
  atestação são UX/sinal, não assurance.
- OTP: um único `<input type="text" inputmode="numeric" autocomplete="one-time-code">`, sem
  vários inputs com auto-avanço, permitindo colar; SMS origin-bound na última linha (`@dominio
  #codigo`, sem esquema/porta/path); WebOTP (`navigator.credentials.get({ otp: { transport:
  ["sms"] } })`) e `form.requestSubmit()` são progressivos, nunca obrigatórios; código único,
  curto e com prazo. A superfície deve funcionar sem JavaScript para o envio básico.
- Nenhum terceiro/script pode bloquear login, callback ou confirmação. As referências de
  performance p75 mobile (LCP ≤ 2,5 s, INP ≤ 200 ms, CLS ≤ 0,1) são metas de produto avaliadas
  com RUM do consumidor, não promessa do crate; medir antes, sem terceiros no caminho crítico,
  cadeia de redirect mínima. Telemetria/RUM nunca recebe token, código, e-mail, CPF ou subject cru.

## 3. Integração concreta com `router-auy 0.5.0`

1. Configurar antes de `mount` e só liberar com `finish()`: `with_authorizer(Arc::new(...))`,
   `with_auth_challenge(...)` válido para o esquema, `CsrfConfig::new(segredo,
   "__Host-session")` com `with_names`/`with_field` coerentes com o formulário, origem canônica/
   `OriginPolicy`/allowlist, `with_nonce_source(...)`; configuração depois do mount é erro de
   boot. `auth = public` só em início/callback de login e operações realmente públicas; logout,
   step-up, inscrição e revisão exigem sessão; `effect` explícito; `Consequential` exige
   `ConfirmationLedger`.
2. Implementar `Authorizer::decide` (não apenas `authorize` síncrono) no bridge; o default do
   router deve negar. O `decide` resolve sessão/bearer/capability no store/cofre e devolve
   `Authorization::session()/bearer()/capability()` com contexto opaco mínimo via
   `with_context(...)`; bearer forjado não cria `Grant`; `AuthMechanism::Session` mantém CSRF;
   `Bearer`/`Capability` verificados dispensam CSRF apenas quando vieram do `Authorization`
   devolvido pelo adaptador; `auth = public` não isenta CSRF/orçamento/headers.
3. Construir `AccessContext`/`AccessRequest` a partir do contexto verificado + mapa tipado de
   operação/recurso/tenant (`OperationId`/`ActionId`/`ResourceRef`/`TenantScope` explícito).
   `AuthContext` do router não entrega params tipados/tenant; não inferir de path/query/header/
   texto de modelo; sem mapa confiável, `Deny`. Chamar a **única** `AuthzPolicy` e traduzir:
   `Permit` → `Authorization` contextual; `Deny` → `Forbidden`; `StepUp` →
   `StepUpRequired`/`auth.step_up_required`; `RequireEnrollment` → `EnrollmentRequired`/
   `auth.enrollment_required`; `Review` → `ReviewRequired`/`auth.review_required`; `Confirm` só
   para rota `Consequential` com ledger configurado, nunca como `Permit` direto.
4. `ConfirmationLedger::decide_async(&EffectRequest)`: amarrar confirmação a sujeito/contexto do
   `Grant` e id de operação (confirmação é identificador apresentado, não prova); `Confirmed`
   libera handler; `Pending { id, diff }` → `409 effect.confirmation_required` com diff redigido;
   `Denied` → `403`; erro fecha. `Confirm` em rota não consequente/sem ledger nega; `Diff`/erro
   sem PII/segredo. Emissão de recibo ocorre após confirmação, com outbox/idempotência (A6/A8),
   nunca dentro do ledger como prova de recibo emitido.
5. Evitar deadlock de elevação: rotas de início/verificação de step-up e inscrição precisam ser
   alcançáveis pela sessão de assurance baixa; a política autoriza a operação de elevação, enquanto
   a rota sensível permanece `StepUpRequired` até nova prova/reavaliação. Não exigir o nível-alvo
   para acessar a própria tela de elevação.
6. Cookies/CSRF/headers/redirects/erros: usar `CsrfConfig` (tempo constante, corpo restaurado para
   handler), declarar cookies no manifesto, `Redirect::see_other::<R>(&params)`/`link` para destino
   interno tipado; URLs externas de IdP só construídas pelo adaptador a partir de configuração
   fixada; `WWW-Authenticate` próprio por esquema; `CacheClass::NoStore`/`Private` conforme §2.3;
   `Location`/`hint`/`diff` sem PII/segredo; `RouteError` estáveis sem inventar código paralelo.

## 4. Adaptadores de provedor de referência e provas de protocolo

O harness cria adaptadores de referência fora do pacote publicado (`harness/auth-web/` com
workspace próprio excluído do `.crate`) usando `openidconnect`/`oauth2` pinados. Requisitos
obrigatórios a provar com dublês locais e configuração fixa:

- OAuth/OIDC: authorization code + PKCE **S256** sempre (sem implicit/hybrid); `state`, `nonce`
  e verifier PKCE single-use ligados à sessão/navegador; código de autorização single-use e curto;
  `redirect_uri` exato/allowlist; validar `iss`, `aud`, `exp`/`nbf` com skew explícito, `azp` em
  múltiplas audiências, `at_hash` quando retornado com `access_token`, assinatura com alg
  allowlist sem `none`, `kid`/rotação JWKS, `iss` de resposta RFC 9207 quando suportado e proteção
  contra mix-up; discovery/JWKS/endpoints fixados pela configuração HTTPS, sem URL do request,
  proteção SSRF/DNS rebinding, timeout/limite de resposta; `client_secret`/chave privada só no
  root, Apple `client_secret` curto e rotação; GitHub OAuth-only valida `/user`/PKCE/state;
  Discord segue política de `ProviderKind`; Gmail é Google (domínio é política), Apple e-mail
  relay não é identidade. Certificado ICP-Brasil permanece fora do contrato e fora do harness
  até ADR própria, com lacunas em
  [`../design/08-certificado-digital-icp-e-disponibilidade.md`](../design/08-certificado-digital-icp-e-disponibilidade.md).
- Nenhum `id_token` entra em header de API; só `access_token` autorizado pelo destino; callback
  responde `no-store`/`no-referrer`; código/token não entra em log/Referer/telemetria; erro de
  provedor/protocolo é genérico ao cliente e auditável sem PII.
- Testes de protocolo obrigatórios em A8 (nomes do desenho):
  `login.issue_validation`, `login.alg_allowlist`, `login.response_iss_bound`,
  `login.pkce_required`, `login.state_binding`, `login.replay_is_rejected`,
  `login.redirect_uri_exact`, `login.return_to_allowlist`, `login.discovery_pinned`,
  `login.ssrf_rejected`, `login.no_code_in_log_or_referrer`, `login.form_post_state_binding`,
  `api.id_token_never_forwarded`.
- Testes de borda/root obrigatórios: `web.cookie_attributes_and_prefix`,
  `web.oauth_state_cookie_lax`, `web.session_rotation`, `web.logout_clear_site_data`,
  `web.redirect_return_to_allowlist`, `web.csrf_fetch_metadata`, `web.headers_baseline`,
  `web.auth_no_store_cache`, `web.cors_exact_origin`;
  `ui.login_accessibility`, `ui.autocomplete_tokens`, `ui.live_region_status`,
  `ui.dialog_focus`, `ui.passkey_conditional_mediation`, `ui.otp_single_input`,
  `auth.usable_credentials`, `webauthn.signal_only_explicit_404`,
  `otp.single_input_and_origin_bound_sms`,
  `perf.argon2_backpressure`, `perf.no_kdf_on_session_validation`, `rust.opaque_types`,
  `rust.no_std_feature_matrix`, `rust.async_port_object_safety`,
  `cargo.feature_powerset`, `cargo.package_clean`, `cargo.ci_locked`.
- Testes de UI automatizáveis (markup/atributos/audit/contraste calculável) ficam no harness;
  teclado real, leitor de tela, navegador/dispositivo/provedor e revisão jurídica/LGPD são
  `manual` em A11 e não podem ser declarados verdes por este harness.

## 5. Passos executáveis de A8

1. Confirmar A7 verde 2×; criar `harness/auth-web/` (workspace excluído do `.crate` e do
   `read_first`), com dependências fixadas em `router-auy 0.5.0`, `template-auy 0.5.0`,
   `html-auy 0.4.0`, `openidconnect`/`oauth2` (pins e licenças revisadas).
2. Escrever primeiro testes vermelhos do bridge/root: autorização com contexto opaco,
   `StepUp`/`RequireEnrollment`/`Review`/`Confirm` sem handler, bearer forjado sem `Grant`,
   sessão com CSRF e bearer verificado sem CSRF, `Confirm` só em rota consequente/ledger,
   `EffectRequest` ligado ao `Grant`, tenant/operation não mapeados negam, ausência de PII/
   segredo em contexto/erro, deadlock de step-up ausente.
3. Implementar `Authorizer::decide`, `ConfirmationLedger::decide_async`, mapa tipado de
   operação/tenant, sessão/cookies/CSRF/headers/redirects/erros e adaptadores de provedor de
   referência com validação de protocolo e dublês de IdP (respostas/redirects/JWKS/`iss`).
4. Implementar o elo de view/UI com `template-auy 0.5.0`/`html-auy 0.4.0`: login, OTP, passkey,
   step-up, confirmação, live region, mensagens uniformes, `FieldState`/`autocomplete`/inputmode/
   foco/erro, sem `value` em senha; testar markup/audit/atributos e fallback sem JavaScript;
   manter cerimônia WebAuthn/OTP no root/JS progressivo.
5. Executar testes de borda §2/§4 com servidor local/dublê determinístico (sem `sleep`/relógio
   real), incluindo cookies bloqueados/ITP, `form_post`, `returnTo` hostis, CORS/Origin/CSRF,
   CSP/headers/cache, Signal API só após 404 e ausência de tokens em log/RUM.
6. Implementar testes de outbox/idempotência/crash-injection de recibo no root:
   `receipt.outbox_idempotent`, `receipt.confirm_human`; provar que falha de emissão/âncora fecha
   resposta e retry com mesma idempotência não duplica; ledger não emite recibo.
7. Rodar `./tools/verify.sh --strict` 2× (com workspace/harness conforme script) e testes de
   remoção: remover `Authorizer::decide`/usar middleware global, mapear `StepUp` para `Allow`,
   aceitar bearer sem verificação, pular CSRF/Origin, aceitar `returnTo` aberto/redirect URI
   wildcard, omitir headers/CSP/nosniff, usar `no-store` em página navegável, trocar 303 por GET,
   vazar token/PII, deixar Signal API rodar fora de 404, remover `FieldState`/foco/live region;
   cada mutação deve acusar. Atualizar docs/ADR e listar manual pending.

## 6. Definition of Done de A8

- [ ] Harness não publicado integra `auth-auy` + `router-auy 0.5.0` + `template-auy 0.5.0` +
      `html-auy 0.4.0` sem tipo de auth no contrato do router nem dependência de framework no
      núcleo; `--locked` e pacote limpo.
- [ ] `Authorizer::decide` e `ConfirmationLedger::decide_async` implementados com contexto opaco,
      `Grant` selado, negação padrão, `Decision` fechada e mapeamento de erros/status correto;
      `auth = public` não isenta CSRF/headers/orçamento.
- [ ] Boot fecha todas as configurações obrigatórias (`finish()`): autorizer, challenge 401,
      CSRF/cookies, origem canônica, nonce, effect/ledger; configuração depois do mount falha.
- [ ] Sessão/cookie/CSRF/origin/redirect/headers/cache implementados conforme §2; rotação/
      timeout/revogação/logout e `Clear-Site-Data`; `returnTo`/`redirect_uri` allowlist por parser;
      código/token fora de log/Referer/RUM; `no-store` correto sem matar `bfcache` de página.
- [ ] UI tipada de login/OTP/passkey/step-up/confirmação usa `template-auy`/`html-auy`; `value`
      nunca em senha; autocomplete/inputmode/teclado/erro/live region/foco/dialog/audit corretos;
      fallback sem JS; Signal API somente após 404; manual AT/browser registrado como pendente.
- [ ] Adaptadores de provedor de referência validam PKCE S256/state/nonce/iss/aud/exp/nbf/alg/kid/
      iss RFC 9207/discovery pinado/SSRF/redirect exato/`form_post`; `id_token` nunca em API;
      nenhuma homologação de provedor real é declarada sem A11.
- [ ] Todos os testes `web.*`, `login.*` de protocolo, `api.*`, `ui.*` automatizáveis,
      `webauthn.signal_only_explicit_404`, `otp.*`, `perf.argon2_backpressure`,
      `perf.no_kdf_on_session_validation`, `rust.*`, `cargo.*` e
      `receipt.outbox_idempotent`/`receipt.confirm_human` verdes; `tests/ui`/features verdes;
      `./tools/verify.sh --strict` 2×; teste de remoção registrado.
- [ ] ADRs/docs (`014` e outras), `auth.contract`, `MODULE.md` (se aplicável) e pendências
      manuais atualizados; nenhuma alegação de acessibilidade/desempenho/conformidade além da
      evidência.
- [ ] Rollback: remover harness/bridge/adaptadores de referência e dependências associadas,
      preservando A7/crates publicados verdes 2×.

## 7. Riscos, mitigação e rollback

| Risco | Mitigação |
|---|---|
| Bridge virar segundo motor de autorização/middleware | única `AuthzPolicy`; `Authorizer::decide` só traduz; testes de contexto/tenant/negação |
| Sessão/cookie/CSRF/returnTo/redirect abertos | atributos/prefixo/rotação/CSRF/Origin/Sec-Fetch; parser allowlist; fixtures hostis; 303 em mutação |
| Token/PII vazar em log/Referer/histórico/RUM | `no-store`/`no-referrer`, redação, remoção de `code`, sentinelas em teste, sem terceiros |
| UI inacessível ou dependente de JS/terceiro | usar primitivas `template/html`, teclado/foco/live region/audit; fallback progressivo; manual AT em A11 |
| WebAuthn/OTP no cliente virar segurança | cerimônia/desafio/validação no servidor/adaptador; UI só negocia capacidades; Signal API apenas 404 explícito |
| Headers/CSP/cache incorretos ou regressão furtiva | baseline header no root + testes de headers/cache; Report-Only antes de CSP estrita; remoção de gate testada |
| Outbox/ledger não atômico | falha injetada/idempotência no harness; resposta fecha; ledger não finge recibo |
| DDoS/KDF em validação de sessão | admissão/backpressure antes do KDF; nenhum KDF em sessão já autenticada; DDoS volumétrico na borda; `perf.*` avaliados |

**Rollback:** remover harness/bridge e dependências de integração; `auth-auy` e adaptadores
publicáveis permanecem verdes 2×. Nenhuma publicação antes de A9; evidência manual nunca retroage
para “pass” quando retirada a integração.
