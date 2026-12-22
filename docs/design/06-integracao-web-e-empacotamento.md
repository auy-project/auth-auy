# auth-auy — integração web e empacotamento

> **Atualização (2026-12-22):** os requisitos de borda deste desenho estão implementados no
> harness de referência `auth-auy-harness` (`publish = false`) e o guia operacional está em
> [`../usage/07-integracao-web-router-template.md`](../usage/07-integracao-web-router-template.md);
> a homologação em navegador/AT/provedor real continua `manual pendente`. O texto abaixo preserva
> o desenho de origem.

> **Estado:** proposta de desenho. Não é contrato, não ativa gate, não autoriza release.
> **Norma:** [`../../MODULE.md`](../../MODULE.md), `MAIA-manifest/manifesto/` (03, 07, 23) e
> `project-guidelines/docs/` (03, 04, 06, 13, 14); em divergência, o manifesto prevalece.
> **Relacionado:** [`01`](01-defesa-e-desempenho.md), [`03`](03-provedores-e-meios.md),
> [`04`](04-mfa-assurance-e-liberacao.md), [`05`](05-recibos-de-acao.md),
> [`07`](07-consumo-do-router.md).
> **Escopo:** requisitos de borda do composition root/adaptadores. Nada aqui adiciona I/O,
> criptografia ou framework ao núcleo `auth-auy`.

## 0. Fronteira

O `auth-auy` decide quem é o ator, qual assurance/fatores foram comprovados e o que a política
autoriza. O **composition root** escolhe armazenamento de sessão, cookies, headers, redirects,
chaves, relógio/ids, adaptadores e superfície de login; o **adaptador** valida protocolo/JWT/JWKS/
WebAuthn/TOTP e executa o desafio; o **destino** autoriza a requisição concreta.

O `router-auy` 0.5.0 já fornece `Authorizer::decide` com `Authorization`/`Grant` contextual,
`AuthRequirement`, `CsrfConfig`, `COOKIE`/`COOKIES`, `ConfirmationLedger::decide_async` e os erros
estáveis `auth.step_up_required`, `auth.enrollment_required` e `auth.review_required`. Emissão e
limpeza de cookies, atributos, headers, redação e chaves continuam no root/adaptador; o router só
valida o manifesto declarado e sela o `Grant`. O encaixe concreto está em
[`07`](07-consumo-do-router.md). Nenhuma regra abaixo torna `AuthSession` autoridade, autoriza
efeito por middleware ou substitui `AuthzPolicy`.

A superfície HTML de login/OTP/passkey também já tem primitivas implementadas em
`template-auy` 0.5.0 + `html-auy` 0.4.0: `template_auy::prelude::*` reexporta `Field`,
`FieldName`, `FieldState`, `Autocomplete`, `InputMode`, `EnterKeyHint`, `Autocapitalize`,
`Autocorrect` e `view!`; a view não abre sessão, não valida credencial, não decide MFA e não emite
cookie/CSRF. O root usa essas primitivas para montar o formulário e o router para validar CSRF,
origem, sessão e autorização; a receita completa está em
[`template-auy/docs/usage/README.md`](../../../template-auy/docs/usage/README.md) (versão 0.5.0).

## 1. Cookies, sessão e logout

- **Sessão:** cookie opaco server-side, `__Host-` quando cabível (`Secure`, `Path=/`, sem `Domain`),
  `Secure`, `HttpOnly`, `SameSite=Lax`; `SameSite=Strict` só quando o fluxo não depender de retorno
  cross-site. A sessão é de servidor: `SessionId` aleatório/opaco, lookup por requisição, rotação
  após login/elevação/troca de conta, idle e absolute timeout explícitos, revogação em logout,
  troca de senha, remoção/rotação de fator e “sair de todos os dispositivos”. `SessionView` não
  carrega `authorized: bool`.
- **Estado transitório OAuth (`state`, `nonce`, PKCE):** cookie de curta duração, `__Host-` quando
  cabível, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age` curto, ligado à sessão do
  navegador e consumido uma única vez. O callback GET top-level vem do IdP; não usar `Strict` nesse
  cookie, pois bloquearia o retorno. O valor nunca é token de acesso.
- **Callback `form_post` (ex.: Apple):** cookie `SameSite=Lax` não acompanha POST cross-site. Preferir
  `response_mode=query` quando o provedor/escopo permitirem; caso contrário, usar binding explícito
  de uso único (cookie `SameSite=None; Secure` ou store server-side associado ao navegador), validar
  `Origin`/CSRF e testar com third-party cookies bloqueados/Safari ITP; sem binding seguro o callback
  falha fechado.
- **Armazenamento do navegador:** `access_token`, `id_token`, `refresh_token`, código OAuth e
  segredos nunca vão para `localStorage`/`sessionStorage`; refresh token fica no `TokenVault`
  server-side cifrado; o cliente recebe apenas cookie de sessão opaco (ou token de API de curta
  duração quando o destino o exigir, fora do cookie de sessão web).
- **Third-party cookies/CHIPS:** o login de primeira parte não depende de cookies de terceiros;
  `Partitioned`/CHIPS só para embed real com estado particionado, nunca para a sessão principal.
- **Logout:** operação `POST` (nunca `GET` mutável) com CSRF; revogar sessão/tokens locais,
  invalidar o cookie de sessão, limpar estado transitório e responder com
  `Clear-Site-Data: "cookies", "storage", "cache"`. Logout no provedor é melhor esforço e nunca
  impede a saída local.
- **`PrivateCookieJar`:** cifra o conteúdo do cookie; não substitui atributos HTTP, prefixo, rotação
  de sessão, CSRF, domínio, expiração ou logout. Cookie cifrado também é credencial portadora.

## 2. CSRF, Origin, redirects e headers

- Toda mutação de sessão/identidade (logout, troca de fator, vinculação de conta, confirmação de
  efeito) usa método não seguro apenas com CSRF token/estado vinculado ao navegador e validação de
  `Origin`/`Host`. `state` OAuth protege o fluxo OAuth, não substitui CSRF de logout/ações.
- Em rotas sensíveis, usar `Sec-Fetch-Site`/`Sec-Fetch-Mode`/`Sec-Fetch-Dest` como defesa em
  profundidade: bloquear `cross-site` não navegacional antes de autenticar/autorizar; não confiar em
  `Sec-Fetch-*` ausente como prova de origem. `SameSite` não substitui token/Origin; `GET` deve ser
  seguro/idempotente.
- **`redirect_uri`** é allowlist exata registrada no provedor; nunca reconstruir URI a partir de
  header/host do request, query ou configuração do cliente. OAuth/OIDC sem wildcard, fragmento ou
  credenciais na URI; HTTPS com exceção local explícita.
- **`returnTo`/pós-login** só aceita destinos previamente permitidos (same-origin ou allowlist exata
  de origens/caminhos), validados com parser de URL/origem normalizado — nunca `startsWith`/
  `includes`/recorte de string. Rejeitar `javascript:`, `data:`, esquemas não `http(s)`, origens
  opacas/`null`, `userinfo` (`user:pass@host`), `//host` ambíguo e credenciais.
- Código de autorização não entra em log, analytics, histórico de erro ou página com terceiros.
  Callback responde `Cache-Control: no-store` e `Referrer-Policy: no-referrer`; quando possível,
  remover o parâmetro `code` do histórico após a troca.
- Após `POST` de login/logout/step-up, redirecionar com `303 See Other` para destino validado;
  `Location` nunca é escolhido por texto livre de modelo/usuário.

| Cabeçalho | Valor/decisão do root |
|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` somente após rollout curto; HTTP→HTTPS `301` |
| `Content-Security-Policy` | CSP estrita com nonce/hash por resposta + `'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'` (ou `'self'`), `form-action 'self'`, `require-trusted-types-for 'script'`; nunca `'unsafe-inline'` em `script-src`; Report-Only antes de enforcement quando aplicável |
| `X-Content-Type-Options` | `nosniff`; `Content-Type` correto em todas as respostas |
| `Referrer-Policy` | `strict-origin-when-cross-origin` no geral; `no-referrer` em callback/páginas com código |
| `Cross-Origin-Opener-Policy` | `same-origin-allow-popups` se houver popup OAuth; `same-origin` se o fluxo não depender de popup |
| `Cross-Origin-Resource-Policy` | `same-origin` para respostas internas/autenticadas |
| `Permissions-Policy` | negar câmera/microfone/geolocalização e capacidades não usadas pelo login; não bloquear `publickey-credentials-*` |
| `Clear-Site-Data` | `"cookies", "storage", "cache"` na resposta de logout |
| CORS | origens exatas por ambiente; nunca `*` com `Access-Control-Allow-Credentials: true`; `Vary: Origin`; preflight correto; login de primeira parte prefere same-origin |
| SRI | `integrity` em scripts/styles versionados de terceiros; login/callback não carrega terceiros não auditados |

## 3. Superfície HTML, acessibilidade e performance

O crate não renderiza HTML. O `html-auy` 0.4.0 e o `template-auy` 0.5.0 já entregam a
superfície tipada de formulário, OTP e passkey; o root/adaptador deve usá-la e ainda cumprir sessão,
CSRF, cookies, headers, redirects, CSP e a cerimônia JavaScript de passkey/OTP. A referência geral
de HTML/CSS e Web Vitals é do framework; aqui ficam só as consequências para autenticação.

| Regra de auth | Já garantido por `template-auy` 0.5.0 + `html-auy` 0.4.0 | Continua no root/adaptador |
|---|---|---|
| `<form>` e campos semânticos | `template_auy::Form`, `view!` reexportado no prelude e `Field::{input,text,select,textarea,checkbox}` com `label`/`id`/`name`/`aria-*` coerentes | Escolher rota, `Method::Post`, CSRF, validação de sessão e mensagens de erro |
| Tokens de preenchimento | `FieldState::autocomplete(Autocomplete::parse(...))`; `Autocomplete` inclui `username`, `current-password`, `new-password`, `one-time-code`, `username webauthn` | Fornecer o token correto por fluxo e não bloquear `paste`/autofill |
| Dicas de teclado e correção | `FieldState::inputmode(InputMode::Numeric)`, `enterkeyhint(EnterKeyHint::Done)`, `spellcheck(false)`, `autocapitalize(Autocapitalize::None)` e `autocorrect(Autocorrect::Off)` | Decidir quando a dica se aplica; `inputmode`/`enterkeyhint` só saem em `<input>` de texto |
| Senha e foco | `Field::input(..., InputType::Password, ...)` nunca emite `value`; `FieldState::autofocus(true)` emite foco inicial e `html_auy::audit` cobra `autofocus_unique` | Garantir um único `autofocus` no documento final e nunca em formulário embutido |
| Erro, ajuda e status | `FieldState::error(Text)` + `help(Text)` ligam `aria-invalid`/`aria-describedby`; `PartialResponse::live_region(Id)` e `ShellData::status_id(Id)` movem a região viva (padrão `status`) | Declarar a região antes da mudança, escolher o texto e não duplicar `id` |
| Passkey/OTP | `Autocomplete::parse("username webauthn")` e `one-time-code` são expressáveis na view; o botão é `button type="button"`/`submit` real | Detectar Conditional UI, executar WebAuthn/WebOTP, abortar/retomar e validar no servidor |

### 3.1 Formulários e autenticação acessível

- HTML semântico: `<form method="POST" action="...">`, `<label for>`, `<input>` com `type` correto
  (`email`, `tel`, `password`, `text`), `<button type="submit">` e `<button type="button">` para
  ações auxiliares; nunca `div`/`span` clicável ou handler inline. Use os primitivos `Field` do
  `html-auy`/`template-auy` em vez de montar `label for`/`id` à mão na view.
- `autocomplete`: `username` (inclusive em `type="email"`), `current-password` no login,
  `new-password` em cadastro/troca, `username webauthn` para Conditional UI de passkey e
  `one-time-code` no OTP. Não usar `autocomplete="off"` em login/senha/OTP; não bloquear `paste`
  nem autofill.
- `inputmode="numeric"` para OTP/PIN, `enterkeyhint` coerente, `autocorrect="off"`,
  `autocapitalize="none"` e `spellcheck="false"` em identificadores; labels visíveis; `placeholder`
  nunca é o único rótulo. O `FieldState` tipa essas dicas e `view!` aceita os atributos globais
  correspondentes; toggle “mostrar senha” é `<button type="button" aria-pressed>` com nome
  acessível.
- Erros: `aria-invalid` + `aria-describedby`, texto/ícone (nunca só cor), foco no primeiro campo
  inválido ou resumo de erros no submit; não anunciar erro a cada tecla. Status assíncrono
  (login, step-up, logout) em `role="status"` (aria-live `polite` implícito) declarado antes da
  mudança; em página persistente use `ShellData::status_id(Id)` se o `id` padrão `status` colidir.
- Confirmação/step-up em `<dialog>` nativo (`showModal()`): nome acessível, foco inicial, retorno de
  foco ao acionador; o navegador torna o restante inerte, sem trap de foco manual ou `div` modal.
- Contraste 4.5:1 para texto e 3:1 para UI/foco; foco visível; alvo mínimo 24px (48px em toque
  quando possível); `prefers-reduced-motion`, `prefers-contrast`, `forced-colors`; `lang` no
  documento. Estados `locked`, `expiring`, `expired`, `recovery-available`, `logged-out` têm
  texto/alternativa acessível e `lang`; mudança de estado usa live region quando ocorre.
- Teste manual com teclado, NVDA+Chrome, VoiceOver+Safari e TalkBack; automação não substitui. O
  invariante `auth.no_password_hostile_rules` vale para qualquer superfície que o framework exponha,
  mesmo que este crate não tenha campo de senha.

### 3.2 Passkeys e OTP na superfície

- **Passkey Conditional UI:** usar `FieldState::autocomplete(Autocomplete::parse("username webauthn"))`
  no campo de usuário e `mediation: "conditional"` somente após
  `PublicKeyCredential.getClientCapabilities()` indicar `conditionalGet`; se a API não existir, ou
  a capability não estiver disponível, desabilitar apenas a Conditional UI e manter botão explícito
  e login por identificador, sem bloquear o login. Usar `PublicKeyCredential.parseRequestOptionsFromJSON()`
  e `.toJSON()` para opções/resposta; em página ou diálogo dedicado de login, `FieldState::autofocus(true)`
  no campo de usuário com `FieldState::help`/`aria-describedby` é opcional, nunca em formulário embutido.
- **Botão explícito “Entrar com passkey”:** `<button>` real, aborta o `AbortController` da
  Conditional UI e a rearma depois; `rpId` sempre vem das opções do servidor, nunca de
  `window.location.hostname`. Step-up/reautenticação restringe `allowCredentials` às credenciais do
  usuário ativo e o servidor confere o `userHandle`/credencial ao subject. A view
  `template-auy` 0.5.0 emite apenas o HTML/atributos tipados; a cerimônia e a decisão ficam no
  adaptador/root.
- **Signal API progressiva:** `signalUnknownCredential` só após resposta `404` explícita para
  credencial desconhecida no fluxo correspondente (login pré-auth ou step-up do usuário ativo),
  com `rpId` das opções do servidor, `credentialId` Base64URL de `encoded.id` (nunca `rawId`) e
  rate-limit; se a API não existir (ex.: Firefox), seguir sem erro. Nunca chamar para inferir
  existência de conta; a regra de erro uniforme continua para fluxos por identificador.
- **AAGUID/backup/atestação:** `AAGUID`, `backup_eligible`/`backed_up` e atestação são UX/sinal,
  nunca assurance por si; `userVerification` esperado e challenge ficam no servidor.
- **OTP:** um único `<input type="text" inputmode="numeric" autocomplete="one-time-code">`; não
  dividir o código em vários inputs com auto-avanço; permitir colar. Use
  `FieldState::inputmode(InputMode::Numeric)` e
  `FieldState::autocomplete(Autocomplete::parse("one-time-code"))` na única instância de campo.
  Para SMS, a última linha da mensagem deve ser origin-bound (`@dominio #codigo`, sem
  esquema/porta/path); WebOTP (`navigator.credentials.get({ otp: { transport: ["sms"] } })`) e
  `form.requestSubmit()` são progressivos e nunca obrigatórios; o código é de uso único, curto e
  com prazo.
- Nenhum script de terceiro pode bloquear login, callback ou confirmação; a superfície deve
  funcionar sem JavaScript para o envio básico do formulário.

### 3.3 Desempenho

- Medir primeiro; sem execução não há alegação de ganho (`01`). Para a página de login/callback do
  consumidor, a referência p75 mobile é `LCP ≤ 2,5 s`, `INP ≤ 200 ms`, `CLS ≤ 0,1`, sem terceiros
  bloqueando o caminho crítico e com cadeia de redirect mínima; isso é aceite de UI do framework,
  não promessa do crate.
- Respostas de auth/token/sessão/step-up: `Cache-Control: no-store`; não cachear decisões de
  autorização; não repetir verificação/crypto por requisição já verificada no adaptador. Assets
  estáticos versionados podem ser `public, max-age=31536000, immutable`; logo/ícones com dimensões
  explícitas e lazy quando aplicável.
- Custo no servidor: Argon2id calibrado e dedicado ao adaptador/root, orçamento de CPU/memória,
  fila limitada com backpressure, timeout, limite de concorrência e admissão antes do KDF; nunca
  aplicar KDF em validação de sessão já autenticada. A verificação dummy anti-enumeração entra no
  mesmo orçamento.
- Telemetria/RUM não recebe token, código, e-mail, CPF ou subject cru; medir taxa agregada e
  latência por rota sem PII.

## 4. HTTP, cache e erros

- `401` exige `WWW-Authenticate` para credencial de API ausente/inválida; `403` para credencial
  válida com assurance/escopo/política insuficientes (`auth.step_up_required`,
  `auth.enrollment_required`, `auth.review_required`) e sem efeito colateral; `409` para
  confirmação consequente pendente; `429`/`503` com `Retry-After` quando houver throttle.
  `StepUp`, `Review`, `Confirm` e `RequireEnrollment` nunca executam efeito.
- `POST` de login/logout/step-up responde `303`/`204`/`200` conforme o caso; logout bem-sucedido
  pode ser `200`/`204`; `405` acompanha `Allow`; corpo excedente usa `413`; estado nunca muda por
  `GET`.
- Erros públicos são dados estruturados (`code`, `message`, `reproduce`, `hint?`, `retryable?`) sem
  eco de segredo/PII; `stdout` é dado, `stderr` é log; `reproduce` aponta comando existente.
- Cache: `no-store` para páginas de login/step-up/callback, auth/token/sessão/step-up e respostas
  de erro sensíveis; nunca compartilhar resposta autenticada em cache intermediário; CORS nunca
  reflete `Origin` arbitrário.

## 5. Rust, features e empacotamento

- Núcleo proposto `no_std + alloc`, sem `unsafe` (`#![forbid(unsafe_code)]`), sem `unwrap`/`expect`/
  `panic`/`todo!`/`unimplemented!`; erros implementam `Display` + `core::error::Error` (ou
  `std::error::Error` com feature `std`), `#[non_exhaustive]` onde a evolução for possível;
  `#[must_use]` em decisões/resultados; `Debug` redige segredos; sem `anyhow` em biblioteca.
- Núcleo sem runtime async, cripto, KDF, relógio, RNG, HTTP ou framework. Tipos sensíveis têm
  campos privados, construtores validados, `tests/ui` de forja + `tests/ui-pass`; sem `Default` em
  `Assurance`, `AmrLedger`, `StepUpPolicy`, `AccessContext`, `ReceiptBody` ou `SignedReceipt`.
- Portas de I/O (`SecondFactor`, `ReceiptIssuer`) usam `Pin<Box<dyn Future<Output = T> + Send + '_>>`,
  sem `async-trait` no núcleo; `async fn` nativo fica para adaptadores/funções concretas. Adaptadores
  armazenados são `Send + Sync + 'static`; não segurar lock/borrow através de `.await`; cancelamento
  descarta challenge/estado de forma limpa. `ReceiptVerifier` é síncrono com `KeyRing` local já
  carregado; resolução remota de chave é porta assíncrona separada.
- Workspace/crates propostos: `auth-auy` (núcleo puro) e adaptadores separados
  `auth-auy-totp`, `auth-auy-webauthn`, `auth-auy-recovery` e `auth-auy-receipts`; features de
  superfície `mfa-totp`, `mfa-webauthn`, `mfa-recovery-codes`, `action-receipts`,
  `action-receipts-blake3`. Nomes exatos são decisão de ADR no primeiro `Cargo.toml`.
- `default = []`; features aditivas, `dep:` para esconder dependências internas; ligar feature só
  reexporta/registra capacidade, nunca torna gate `allow` por omissão. Testar
  `--no-default-features`, `--all-features`, powerset relevante e `cargo tree -e features`.
  `HashAlgorithm::Blake3` sem backend falha fechado em runtime, nunca troca silenciosamente para
  SHA-256.
- Publicação: `include`/`exclude` no `Cargo.toml` evita `_ref/`, `docs/ref/`, `target/` e material
  de estudo no `.crate`; `cargo package --list` e `--dry-run --locked` antes de publicar; publicar
  folha→raiz e taguear o commit publicado; `Cargo.lock` no workspace/CI com `--locked`. CI, SBOM,
  dependências fixadas, `cargo deny`, `clippy -D warnings`, `rustfmt`, docs e toolchain pinada
  seguem `project-guidelines/docs/02-verificacao.md` e `11-publicacao-semver.md`; token de registry
  só em ambiente protegido, nunca no repositório.
- `serde`/serialização binária ficam no adaptador; o núcleo não deriva `Deserialize` em tipo com
  invariantes. `CBOR` determinístico/canonicalização e evolução de schema são decididos em
  [`05`](05-recibos-de-acao.md); Protobuf não é corpo assinado.

## 6. Provas propostas (não executadas)

- **Cookies/sessão/HTTP:** `web.cookie_attributes_and_prefix`, `web.oauth_state_cookie_lax`,
  `web.session_rotation`, `web.logout_clear_site_data`, `web.redirect_return_to_allowlist`,
  `web.csrf_fetch_metadata`, `web.headers_baseline`, `web.auth_no_store_cache`,
  `web.cors_exact_origin`.
- **UI/acessibilidade:** `ui.login_accessibility`, `ui.autocomplete_tokens`, `ui.live_region_status`,
  `ui.dialog_focus`, `ui.passkey_conditional_mediation`, `ui.otp_single_input`,
  `ui.assistive_tech_spot_check`.
- **Passkeys/OTP:** `webauthn.rp_id_server_fixed`, `webauthn.step_up_allowlist_active_user`,
  `webauthn.signal_only_explicit_404`, `otp.single_input_and_origin_bound_sms`.
- **Performance/Rust:** `perf.argon2_backpressure`, `perf.no_kdf_on_session_validation`,
  `rust.opaque_types`, `rust.no_std_feature_matrix`, `rust.async_port_object_safety`,
  `cargo.feature_powerset`, `cargo.package_clean`, `cargo.ci_locked`.

Nenhum teste foi executado; os nomes são backlog de prova. Onde depender de navegador/AT real,
registrar protocolo, versões e evidência fora do golden.

## 7. Limites honestos

- Nada aqui foi implementado, compilado, medido, homologado ou testado em navegador/AT real; as
  regras são requisitos de projeto para o root/adaptador, não selo de conformidade.
- WebAuthn/passkeys, OAuth/OIDC, CSP/Trusted Types, cookies e performance dependem do navegador,
  provedor, proxy e ambiente; servidor falso e teste unitário não substituem homologação.
- O baseline de headers/cookies pode variar com o produto (framing legítimo, popup OAuth); exceção
  exige decisão explícita e ADR, nunca relaxamento silencioso.
- O baseline de performance é referência de produto até medição real; Argon2id e WebAuthn dependem
  de calibração e dispositivos homologados.
