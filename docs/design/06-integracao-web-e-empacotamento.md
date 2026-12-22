# auth-auy — integração web e empacotamento

> **Estado:** proposta de desenho. Não é contrato, não ativa gate, não autoriza release.
> **Norma:** [`../../MODULE.md`](../../MODULE.md) e `../../../MAIA-manifest/manifesto/`; em
> divergência, o `MODULE.md` prevalece.
> **Relacionado:** [`01-defesa-e-desempenho.md`](01-defesa-e-desempenho.md),
> [`03-provedores-e-meios.md`](03-provedores-e-meios.md),
> [`04-mfa-assurance-e-liberacao.md`](04-mfa-assurance-e-liberacao.md),
> [`05-recibos-de-acao.md`](05-recibos-de-acao.md) e
> [`07-consumo-do-router.md`](07-consumo-do-router.md).
> **Escopo:** requisitos transversais do composition root/adaptadores/superfície. Nada aqui
> adiciona I/O, criptografia ou framework ao núcleo `auth-auy`.

## 0. Fronteira

O `auth-auy` decide quem é o ator, qual assurance/fatores foram comprovados e o que a política
autoriza. O **composition root** escolhe armazenamento de sessão, cookies, headers, redirects,
chaves, relógio/ids, adaptadores e superfície de login; o **adaptador** valida protocolo/JWT/JWKS/
WebAuthn/TOTP e executa o desafio; o **destino** autoriza a requisição concreta. Este documento fixa
o mínimo que o root/adaptador precisa cumprir para que essas decisões não sejam anuladas na borda.

Nenhuma regra abaixo transforma `AuthSession` em autoridade, autoriza efeito por middleware ou
substitui `AuthzPolicy`; o núcleo continua sem HTTP, cookies, DOM, crypto ou relógio global.

### 0.1 Encaixe concreto no `router-auy` 0.4.0

O consumo deste baseline no router implementado está em
[`07-consumo-do-router.md`](07-consumo-do-router.md). O `router-auy` 0.4.0 já fornece
`Authorizer::decide` com `Authorization`/`Grant` contextual, `AuthRequirement`, `CsrfConfig`,
`COOKIE`/`COOKIES` (inclusive transitórios), `ConfirmationLedger::decide_async` e os erros estáveis
`auth.step_up_required`, `auth.enrollment_required` e `auth.review_required`. A emissão/limpeza de
cookies, atributos, cabeçalhos, redação e chaves continua no root/adaptador; o router só valida o
manifesto declarado e sela o `Grant`. Nenhum tipo de `auth-auy` entra no router e o núcleo não
depende dele. As regras específicas de rotas, ponte `Authorizer` e limites abertos ficam em `07`.

## 1. Baseline do navegador e do composition root

### 1.1 Cookies, sessão e logout

- **Sessão:** cookie opaco de sessão server-side, de preferência prefixo `__Host-` (exige
  `Secure`, `Path=/` e `Domain` omitido), `Secure`, `HttpOnly`, `SameSite=Lax` e `Path=/`. Usar
  `SameSite=Strict` somente quando o fluxo não depender de navegação cross-site de retorno; o
  cookie de estado OAuth é cross-site no callback. Sem `Domain` amplo.
- **Estado transitório OAuth (`state`, `nonce`, PKCE):** cookie de curta duração, `__Host-` quando
  cabível, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age` curto, ligado à sessão do
  navegador e consumido uma única vez. O callback é uma navegação top-level GET vinda do IdP;
  `SameSite=Strict` nesse cookie o impede de volta ao callback. O valor não é token de acesso.
- **Callback `form_post` (ex.: Apple):** um cookie `SameSite=Lax` não é enviado em POST cross-site;
  o adaptador deve preferir `response_mode=query` quando o provedor/escopo permitirem ou tratar
  `form_post` com decisão explícita (cookie de estado `SameSite=None; Secure`, store server-side
  de uso único e TTL curto, validação de `Origin`/CSRF e teste com bloqueio de third-party cookies
  e Safari ITP). Não assumir que a regra GET/Lax cobre POST cross-site; se o binding ao navegador
  não puder ser mantido, o fluxo falha fechado e exige ADR/homologação.
- **`PrivateCookieJar`** cifra o conteúdo do cookie; não substitui atributos HTTP, prefixo, rotação
  de sessão, CSRF, domínio, expiração ou logout. Cookie cifrado também é credencial portadora: deve
  seguir o mesmo baseline.
- **Sessão do usuário:** `SessionId` aleatório/opaco, lookup server-side por request, rotação do ID
  após login, elevação de privilégio/step-up e troca de conta; idle timeout e absolute timeout
  explícitos; revogação em logout, troca de senha, remoção/rotação de fator e “logout de todos os
  dispositivos”. O `SessionView` não carrega `authorized: bool`.
- **Armazenamento do navegador:** `access_token`, `id_token`, `refresh_token`, código OAuth e
  segredos nunca vão para `localStorage`/`sessionStorage`; refresh token fica no `TokenVault`
  server-side cifrado; o cliente recebe apenas cookie de sessão opaco (ou token de API de curta
  duração quando o destino o exigir, fora do cookie de sessão web).
- **Third-party cookies:** o fluxo de autenticação de primeira parte não pode depender de cookies de
  terceiros. Testar com cookies de terceiros bloqueados; `Partitioned`/CHIPS só para embed real que
  precise de estado particionado, nunca para a sessão principal.
- **Logout:** operação `POST` (nunca `GET` mutável) com CSRF; revogar sessão/tokens locais,
  invalidar cookie de sessão, limpar estado transitório e responder com
  `Clear-Site-Data: "cookies", "storage", "cache"`. Logout no provedor é melhor esforço e nunca
  impede a saída local.

### 1.2 CSRF, Origin e Fetch Metadata

- Toda mutação de sessão/identidade (logout, troca de fator, vinculação de conta, confirmação de
  efeito) usa método HTTP não seguro apenas com CSRF token/estado vinculado ao navegador e validação
  de `Origin`/`Host`. `state` OAuth protege o fluxo OAuth, não substitui CSRF de logout/ações.
- Em rotas sensíveis, usar `Sec-Fetch-Site`/`Sec-Fetch-Mode`/`Sec-Fetch-Dest` como defesa em
  profundidade: bloquear requisições `cross-site` não navegacionais antes de autenticar/autorizar;
  responder com `Vary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site` quando aplicável. Não confiar
  em `Sec-Fetch-*` ausente como prova de origem.
- `SameSite` é defesa em profundidade contra CSRF, não autorização e não substitui token/Origin;
  navegação GET deve ser segura/idempotente.

### 1.3 Redirects, `returnTo` e URIs

- `redirect_uri` de provedor é allowlist exata registrada no provedor; não reconstruir URI a partir
  de header/host do request, query ou configuração do cliente. OAuth/OIDC sem wildcard de redirect,
  sem URI contendo fragmento/credenciais e com HTTPS (exceção de desenvolvimento local explícita).
- `returnTo`/pós-login só aceita destinos previamente permitidos (same-origin ou allowlist exata
  de origens/caminhos configurada, sem “site” amplo). Validar com parser de URL/origem
  normalizado, nunca por `startsWith`/`includes`/recorte de string; rejeitar `javascript:`, `data:`,
  esquemas não `http(s)`, origens opacas/`null`, userinfo `user:pass@host`, `//host` ambíguo e
  credenciais.
- Código de autorização não entra em log, analytics, histórico de erro ou página com recursos de
  terceiros. Callback deve responder com `Cache-Control: no-store`, `Referrer-Policy: no-referrer`
  e, quando o cliente puder, remover o parâmetro `code` do histórico após a troca.
- Após `POST` de login/logout/step-up, redirecionar com `303 See Other` para destino validado;
  `Location` nunca é escolhido por texto livre do modelo/usuário.

### 1.4 Headers de segurança e CORS

Baseline do root para páginas/API de autenticação e sessão; o crate não emite headers, mas o
adaptador/framework precisa de teste de contrato:

| Cabeçalho | Valor/decisão |
|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` após rollout curto; HTTP→HTTPS `301` |
| `Content-Security-Policy` | CSP estrita com nonce/hash por resposta + `'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'` (ou `'self'`), `form-action 'self'`, `require-trusted-types-for 'script'`; nunca `'unsafe-inline'` em `script-src` |
| `X-Content-Type-Options` | `nosniff`; `Content-Type` correto em todas as respostas |
| `Referrer-Policy` | `strict-origin-when-cross-origin` no geral; `no-referrer` em callback/páginas com código |
| `Cross-Origin-Opener-Policy` | `same-origin-allow-popups` se houver popup OAuth; `same-origin` se o fluxo não depender de popup |
| `Cross-Origin-Resource-Policy` | `same-origin` para respostas internas/autenticadas |
| `Permissions-Policy` | negar câmera/microfone/geolocalização e outras capacidades não usadas pelo login |
| `Clear-Site-Data` | `"cookies", "storage", "cache"` na resposta de logout |
| CORS | origens exatas; nunca `*` com `Access-Control-Allow-Credentials: true`; `Vary: Origin`; preflight correto; auth de primeira parte prefere same-origin |
| SRI | `integrity` em scripts/styles versionados de terceiros; login/callback não carrega terceiros não auditados |

CSP/Trusted Types devem ser Report-Only antes de enforcement em superfície existente; a política
enforced não usa `'unsafe-inline'` em script. Tokens/segredos não aparecem em logs, URLs, mensagens
de erro, relatórios CSP ou `hint`.

## 2. Superfície HTML, acessibilidade e performance

### 2.1 Formulários e autenticação acessível

O crate não renderiza HTML; o framework/root precisa cumprir o contrato abaixo para que o fluxo
seja operável por teclado, leitor de tela, password manager e autofill:

- Usar HTML semântico: `<form method="POST" action="...">`, `<label for>`, `<input>` com `type`
  correto (`email`, `tel`, `password`, `text`), `<button type="submit">` e `<button type="button">`
  para ações auxiliares; nunca `div`/`span` clicável ou handler inline.
- `autocomplete`: `username` (inclusive em `type="email"`), `current-password` no login,
  `new-password` em cadastro/troca, `username webauthn` para Conditional UI de passkey e
  `one-time-code` no OTP. Não usar `autocomplete="off"` em login/senha/OTP; se uma política de
  privacidade local exigir `off` para OTP, registrar ADR e ainda permitir colagem/preenchimento
  assistido. A skill de segurança mais antiga sugere `off` para OTP; o padrão moderno de login é
  `one-time-code`, que será o default.
- `inputmode="numeric"` para OTP/PIN, `enterkeyhint` coerente, `autocorrect="off"`,
  `autocapitalize="none"` e `spellcheck="false"` em identificadores; não bloquear eventos `paste`
  nem autofill.
- Toggle “mostrar senha” é `<button type="button" aria-pressed>` com nome acessível; não remover
  rótulo visível; `placeholder` nunca é o único rótulo.
- Erros: `aria-invalid` + `aria-describedby`, texto/ícone (nunca só cor), foco no primeiro campo
  inválido ou resumo de erros no submit; não anunciar erro a cada tecla. Status assíncrono
  (login, step-up, logout) em `role="status"`/`aria-live="polite"` declarado antes da mudança.
- Confirmação/step-up em `<dialog>` nativo (`showModal`), com nome acessível, foco inicial,
  retorno de foco ao acionador e conteúdo fora do diálogo `inert`; não simular modal com `div`.
- Contraste mínimo 4.5:1 para texto e 3:1 para UI/foco; foco visível; alvo mínimo 24px (48px em
  toque quando possível); `prefers-reduced-motion`, `prefers-contrast`, `forced-colors`; `lang` no
  documento; sem elementos obsoletos; links externos com `rel="noopener"`.
- Estados `locked`, `expiring`, `expired`, `recovery-available`, `logged-out` do `SemanticNode`
  precisam de texto/alternativa acessível e `lang`, além de evento live onde a mudança ocorrer.
- Teste manual com teclado, NVDA+Chrome, VoiceOver+Safari e TalkBack; automação não substitui.
  O invariante `auth.no_password_hostile_rules` vale para qualquer superfície que o framework
  exponha, mesmo que este crate não tenha campo de senha.

### 2.2 Passkeys e OTP na superfície

- Passkey Conditional UI usa `autocomplete="username webauthn"` no campo de usuário e
  `mediation: "conditional"` somente após `PublicKeyCredential.getClientCapabilities()` indicar
  `conditionalGet`; `parseRequestOptionsFromJSON` e `toJSON` são obrigatórios no cliente. A
  ausência da API ou da capability desabilita apenas a Conditional UI; o botão explícito e o
  fluxo por identificador continuam funcionando, sem bloquear o login.
- O botão explícito “Entrar com passkey” é `<button>` real, aborta o `AbortController` da
  Conditional UI e a rearma depois; não deriva `rpId` de `window.location.hostname`; usa o `rpId`
  das opções do servidor.
- Signal API é progressiva: chamar `signalUnknownCredential` apenas no `404` pré-autenticação de
  credencial desconhecida, com `rpId` do servidor e `credentialId` Base64URL, nunca com o
  `ArrayBuffer` bruto; se a API não existir (ex.: Firefox), seguir sem erro. A regra de erro
  uniforme continua valendo para fluxos por identificador; `404` de credencial WebAuthn não pode
  vazar existência de conta e deve ser limitado por rate-limit.
- AAGUID é apenas hint de UX; `backup_eligible`/`backed_up` e atestação não elevam `Assurance` por
  si; `userVerification` esperado e challenge ficam no servidor.
- OTP usa um único `<input type="text" inputmode="numeric" autocomplete="one-time-code">`;
  não dividir o código em vários inputs com auto-avanço; permitir colar; se SMS for suportado, a
  mensagem deve ser origin-bound e o código de uso único/curto.

### 2.3 Performance e medição

- Medir primeiro; até haver execução, nenhum ganho é afirmado (`01:12`).
- Superfície de login/callback: orçamento de web vitals em p75 mobile — `LCP ≤ 2,5 s`,
  `INP ≤ 200 ms`, `CLS ≤ 0,1` — como referência de aceite do framework, não do crate. Sem scripts
  de terceiros bloqueando o login/callback; cadeia de redirect mínima; JS mínimo e diferido;
  imagens com dimensões/lazy quando aplicável; fontes com `font-display: swap`; assets estáticos
  com hash e `Cache-Control: public, max-age=31536000, immutable`, compressão Brotli.
- Respostas de auth/token/sessão/step-up: `Cache-Control: no-store`; não cachear decisões de
  autorização; não repetir verificação/crypto por request já verificado no adaptador.
- Custo no servidor: Argon2id calibrado por ambiente, orçamento de CPU/memória, fila limitada com
  backpressure, timeout, limite de concorrência e admissão antes do KDF; nunca aplicar KDF em
  validação de sessão já autenticada. A verificação dummy anti-enumeração entra no mesmo orçamento.
- Telemetria/RUM não recebe token, código, e-mail, CPF ou subject cru; medir taxa de sucesso/falha
  agregada e latência por rota sem PII.

## 3. HTTP, cache e CORS

- `401 Unauthorized` exige `WWW-Authenticate` (por exemplo `Bearer realm=...`) para credencial de API
  ausente/inválida; `403 Forbidden` para credencial válida mas assurance/escopo/política
  insuficientes, com código estável (por exemplo `step_up_required`, `enrollment_required`) e sem
  efeito colateral. `StepUp`, `Review`, `Confirm` e `RequireEnrollment` nunca executam efeito.
- `POST` de login/logout/step-up responde com `303 See Other` e `Location` validado; logout bem
  sucedido pode ser `204`/`200`; estado nunca muda por `GET`; `405` acompanha `Allow`; corpo
  excedente usa `413`; `Retry-After` acompanha `429`/`503` quando houver throttle.
- Erros públicos são dados estruturados `{code, message, reproduce, hint?, retryable?}` sem eco de
  segredo/PII; `stdout` é dado, `stderr` é log; `reproduce` aponta comando existente.
- Cache: `no-store` para páginas de login/step-up/callback, auth/token/sessão/step-up e respostas
  de erro sensíveis; assets estáticos públicos podem ser `immutable`; nunca compartilhar resposta
  autenticada em cache intermediário.
- CORS: origens exatas por ambiente; credenciais não combinam com `*`; `Vary: Origin`; preflight
  antes de efeitos; não refletir `Origin` arbitrário. Autenticação de primeira parte deve preferir
  same-origin.

## 4. Rust, Cargo e evolução

### 4.1 Núcleo e portas

- Núcleo proposto `no_std + alloc`, sem `unsafe` (`#![forbid(unsafe_code)]`), sem `unwrap`/`expect`/
  `panic`/`todo!`/`unimplemented!`; erros implementam `Display` + `core::error::Error` (ou
  `std::error::Error` com feature `std`), `#[non_exhaustive]` onde a evolução for possível;
  `#[must_use]` em decisões/resultados; `Debug` redige segredos; sem `anyhow` em biblioteca.
- Núcleo não tem runtime async, cripto, KDF, relógio, RNG, HTTP ou framework. Tipos sensíveis têm
  campos privados, construtores validados e `tests/ui` de forja + `tests/ui-pass`; nada de `Default`
  em `Assurance`, `AmrLedger`, `StepUpPolicy`, `AccessContext`, `ReceiptBody` ou `SignedReceipt`.
- Portas de I/O object-safe do contrato (`SecondFactor`, `ReceiptIssuer`) usam alias de future
  boxed (`Pin<Box<dyn Future<Output = T> + Send + '_>>`), sem `async-trait` no núcleo; `async fn`
  nativo fica para adaptadores/funções concretas, não para traits guardados em `Box<dyn Trait>`.
  Adaptadores armazenados são `Send + Sync + 'static`; não segurar lock/borrow através de `.await`;
  cancelamento descarta challenge/estado de forma limpa. `ReceiptVerifier` síncrono verifica com
  `KeyRing` local já carregado; resolução remota de chave fica em porta assíncrona separada, não no
  trait síncrono.
- `serde`/serialização binária ficam no adaptador; se o núcleo precisar de projeção, expor DTOs
  validados, nunca derivar `Deserialize` diretamente em tipo com invariantes.
- Features do núcleo não mudam default de segurança; relógio/RNG/ids/store são injetados; testes
  congelam tempo/seed e usam KDF fake para contagem de operações.

### 4.2 Workspace, features e MSRV

- Workspace/crates propostos: `auth-auy` (núcleo puro); adaptadores separados `auth-auy-totp`,
  `auth-auy-webauthn`, `auth-auy-recovery` e `auth-auy-receipts`; features de superfície
  `mfa-totp`, `mfa-webauthn`, `mfa-recovery-codes`, `action-receipts`, `action-receipts-blake3`.
  Nomes/crates exatos são decisão de ADR no primeiro `Cargo.toml`.
- `default = []` para adaptadores/features opcionais; features aditivas; `dep:` para esconder
  dependências internas; ligar feature só reexporta/registra capacidade, nunca torna gate
  `allow` por omissão. Testar `--no-default-features`, `--all-features`, feature powerset
  relevante e `cargo tree -e features`/`--duplicates`.
- `HashAlgorithm`/`SignatureSuiteId` vivem no núcleo como identificadores de protocolo; a feature
  `blake3` do adaptador controla o backend concreto. `HashAlgorithm::Blake3` sem backend falha
  fechado em runtime com erro tipado; o `tests/ui` de indisponibilidade deve mirar o construtor/
  tipo do adaptador, não o enum de domínio.
- Edição 2024, resolver 3, MSRV declarada no `Cargo.toml`; `trybuild` exige toolchain pinada para
  snapshots (como em `html-auy`), sem usar `stable` flutuante no golden de diagnóstico. `cargo fmt`,
  `clippy -D warnings`, docs e feature matrix no CI; `[lints]` herda a política do workspace.

### 4.3 Publicação, CI e supply chain

- Identidade crates.io completa (`description`, `license`, `readme`, `repository`, `keywords`,
  `categories`); `include`/`exclude` evita `_ref/`, `target/` e material de estudo no `.crate`;
  `cargo package --list`/`cargo package` antes de `cargo publish --dry-run --locked`; `.crate`
  < 10 MB; publicar folha→raiz e taguear o commit publicado. `Cargo.lock` versionado no
  workspace/CI; builds com `--locked`; não publicar de árvore suja sem intenção.
- CI: `cargo test/clippy/fmt/doc` com `--locked`, `--no-default-features`, `--all-features`, MSRV,
  `trybuild`, `cargo deny`/`cargo audit` (ou gates equivalentes), SBOM e `cargo package` em PR;
  token de registry só em job de tag/ambiente protegido, nunca em `Cargo.toml`/config/source.
- Dependências fixadas/revisadas, sem git mutável/branch; build scripts/proc-macros revisados;
  `Cargo.toml`/`Cargo.lock`/config como superfície de supply chain; `SECURITY.md` e política de
  reporte; credenciais fora do repositório. `unsafe` proibido; exceção só com ADR, `// SAFETY:` e
  miri/auditoria.

### 4.4 Protobuf e evolução de schema

- **Recusas canônicas atuais:** o corpo assinado de recibo usa CBOR determinístico (RFC 8949 §4.2)
  ou JCS (RFC 8785), com schema fechado; **não usar Protobuf como corpo assinado** sem perfil de
  canonicalização próprio, porque ordem de campos, maps, unknown fields, features de editions e
  implementações não garantem os mesmos bytes entre linguagens/runtimes. Protobuf não cifra nem
  autentica; TLS/mTLS e assinatura/hash ficam fora dele.
- Se Protobuf for adotado para transporte/eventos (`event/1`, gRPC etc.), tratar `.proto` como
  código versionado: `edition = "2023"` ou suportada, pacote versionado `...v1`, números de campo
  nunca reutilizados, `reserved` ao remover, enum com `*_UNSPECIFIED = 0`, presença explícita,
  `bytes` para digest/ID opaco, `Timestamp`/`Duration` (nunca `float` para dinheiro/tempo), limites
  de tamanho/profundidade/tempo no parse, `Any.type_url` validado contra allowlist, `utf8_validation
  = VERIFY`, `debug_redact` para PII, JSON/TextFormat fora de entrada hostil.
- Fixar `protoc`/gencode/runtime na mesma versão, rodar `buf lint`/`buf breaking` e fuzzing de
  entradas malformadas; publicar `.proto` versionado, não gencode como artefato primário. Mudança
  incompatível cria `v2`; não mutar `v1`. Schema de recibo (`auth-auy/receipt/v1`), suíte de
  assinatura e versão do crate evoluem separadamente; recibos antigos precisam continuar
  verificáveis com algorithm/suite permitidos.

## 5. Provas propostas (não executadas)

- `web.cookie_attributes_and_prefix`, `web.oauth_state_cookie_lax`, `web.session_rotation`,
  `web.logout_clear_site_data`, `web.redirect_return_to_allowlist`,
  `web.csrf_fetch_metadata`, `web.headers_baseline`, `web.auth_no_store_cache`,
  `web.cors_exact_origin`.
- `ui.login_accessibility`, `ui.autocomplete_tokens`, `ui.live_region_status`,
  `ui.dialog_focus`, `ui.passkey_conditional_mediation`, `ui.otp_single_input`,
  `ui.assistive_tech_spot_check`.
- `perf.login_budget`, `perf.argon2_backpressure`, `perf.no_kdf_on_session_validation`.
- `rust.opaque_types`, `rust.no_std_feature_matrix`, `rust.public_api_no_panic`,
  `rust.async_port_object_safety`, `rust.receipt_verifier_keyring`.
- `cargo.feature_powerset`, `cargo.package_clean`, `cargo.ci_locked`, `cargo.supply_chain_gate`.
- `proto.receipt_not_proto`, `proto.breaking_check` (quando houver `.proto`).

Nenhum teste foi executado; os nomes acima são backlog de prova, não resultado. Onde a prova
depender de browser/AT real, registrar protocolo, versões e evidência fora de golden.

## 6. Limites honestos

- Nada aqui foi implementado, compilado, medido, homologado ou testado em navegador/AT real; as
  regras são requisitos de projeto para o root/adaptador, não selo de conformidade.
- WebAuthn/Passkeys, OAuth/OIDC, CSP/Trusted Types, cookies e performance dependem do navegador,
  provedor, proxy e ambiente; servidor falso e teste unitário não substituem homologação.
- O baseline de headers/cookies pode variar com o produto (ex.: framing legítimo, popup OAuth);
  exceções exigem decisão explícita e ADR, nunca relaxamento silencioso.
- Protobuf não fornece confidencialidade/integridade; ele só entra em transporte/eventos se a
  decisão de schema e canonicalização for registrada.
- Performance e Argon2id dependem de calibração por hardware; os valores de orçamento web são
  referência de produto até medição real.
