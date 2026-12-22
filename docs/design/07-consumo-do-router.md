# auth-auy — consumo e expectativas do router-auy

> **Atualização (2026-12-22):** a ponte `AuthBridge`/`BridgeLedger` foi implementada no harness
> (`publish = false`) e validada contra `router-auy 0.5.0`; o guia de uso está em
> [`../usage/07-integracao-web-router-template.md`](../usage/07-integracao-web-router-template.md).
> Este documento preserva a proposta de origem; em conflito, valem `MODULE.md`, rustdoc e testes.

> **Estado:** proposta de integração. Não é contrato do `auth-auy`, não ativa gate e não autoriza
> release; o crate `auth-auy` ainda não existe. O `router-auy` 0.5.0 é a superfície implementada de
> referência desta integração (ver [`../../../router-auy/MODULE.md`](../../../router-auy/MODULE.md),
> [`USAGE.md`](../../../router-auy/USAGE.md) e
> [`ADR 0018`](../../../router-auy/docs/adr/0018-autorizacao-assincrona-grant-e-cookies-de-auth.md)).
> Para a view, `template-auy` 0.5.0 e `html-auy` 0.4.0 fornecem os primitivos de formulário,
> `FieldState` e live region descritos em [`06`](06-integracao-web-e-empacotamento.md) e em
> [`template-auy/docs/usage/README.md`](../../../template-auy/docs/usage/README.md).
> **Norma:** [`../../MODULE.md`](../../MODULE.md) e `../../../MAIA-manifest/manifesto/`; em
> divergência, o manifesto e o `MODULE.md` prevalecem.
> **Relacionado:** [`04-mfa-assurance-e-liberacao.md`](04-mfa-assurance-e-liberacao.md),
> [`05-recibos-de-acao.md`](05-recibos-de-acao.md) e
> [`06-integracao-web-e-empacotamento.md`](06-integracao-web-e-empacotamento.md).

## 0. Fronteira

O `auth-auy` decide quem é o ator, qual assurance/fatores foram comprovados e o que a política
autoriza; o `router-auy` declara a operação, executa a requisição e chama a porta de autorização
antes do handler. O **composition root/adaptador** é o único lugar que conhece os dois contratos e
faz a tradução entre eles.

Relações que precisam continuar verdadeiras:

- O núcleo `auth-auy` **não depende** de `router-auy`, `axum`, HTTP, cookies, criptografia ou
  relógio global. O `router-auy` **não depende** de `auth-auy`, banco, KMS, OAuth ou sessão.
- Nenhum tipo de `auth-auy` entra no contrato público do router. O adaptador converte fatos
  verificados em `Authorization`/`RouteError` e o router sela `Grant`; o handler lê o contexto
  opaco, nunca um cookie ou token cru como autoridade.
- `router_auy::authority::AuthContext` (contexto HTTP da requisição: operação, método, path,
  headers, IP e efeito) não é o `auth_auy::AccessContext` (autoridade verificada, delegação e
  mandate). O root constrói o segundo a partir do primeiro, de sessão/identidade já verificadas e
  de dados confiáveis do servidor.

Este documento fixa o que o root/adaptador deve consumir do `router-auy` 0.5.0 e o que o router
espera em troca. A arquitetura genérica de navegador, cookies, sessão e headers continua em
[`06-integracao-web-e-empacotamento.md`](06-integracao-web-e-empacotamento.md).

## 1. Divisão de responsabilidades

| Camada | Possui | Não possui |
|---|---|---|
| **`router-auy` 0.5.0** | Registry fechado, `RouteSpec`/macro, `AuthRequirement`, `Authorizer::decide`, `Authorization`/`AuthMechanism`, `Grant` selado, `Ctx::authorization*`, `CsrfConfig`, declaração de cookies, `OriginPolicy`/`Sec-Fetch-Site`, `EffectClass`/`ConfirmationLedger::decide_async`, `Redirect`/`link` tipados, headers e orçamento | OAuth/OIDC/JWT/JWKS, WebAuthn/TOTP, sessão, cofre, `AuthzPolicy`, regra de assurance, encryption de cookie, emissão de recibo, escolha de `returnTo` |
| **Composition root/adaptador** | Implementar `Authorizer::decide` e `ConfirmationLedger`; resolver sessão/credencial; construir `AccessContext`/`AccessRequest`; chamar `AuthzPolicy`; traduzir `Decision`/`AuthError` para `Authorization`/`RouteError`; configurar o builder e emitir/limpar cookies conforme `06`; emitir recibo após confirmação | Regra de protocolo dentro do router, middleware global de autoridade, aceitar header/query como identidade, reimplementar criptografia no núcleo |
| **`auth-auy` núcleo (proposta)** | `VerifiedIdentity`, `Assurance`, `AmrLedger`, `StepUpPolicy`, `AccessContext`, `Authority`, `AccessRequest`, `AuthzPolicy`, `Decision`, `TokenVault` como porta, erros e recibos opcionais | HTTP, cookies, framework, I/O, criptografia, store, política global de acesso |
| **Adaptadores `auth-auy-*` (proposta)** | Validar OIDC/OAuth/JWS, WebAuthn/TOTP/recovery, store/cofre, colher sinais de risco, persistir e consumir desafio | Decidir autorização final, conceder `Grant`, escolher rota/destino |

## 2. O que o root consome do `router-auy`

### 2.1 Declaração da operação e boot

O `router-auy` recebe a declaração tipada e só aceita uma configuração completa em `finish()`.
Pontos observáveis que o root precisa respeitar:

| Contrato do router | Efeito para auth | Regra do root/adaptador |
|---|---|---|
| `#[route(..., auth = public\|authenticated)]`; default `authenticated` | `Authenticated` chama o `Authorizer` antes do handler; `Public` não chama | Declarar `auth = public` apenas em início/callback de login e outras operações realmente não autenticadas; rotas de logout, step-up, inscrição e revisão exigem sessão conforme o fluxo |
| `effect = read_only\|mutating\|consequential`; default derivado do método | `Consequential` obriga `ConfirmationLedger` antes do handler | Declarar explícito quando a política/auth precisar distinguir mutação e efeito consequente; não confiar no default para ação sensível |
| `Authorizer` + `with_auth_challenge(...)` para rota autenticada | Sem `Authorizer` ou sem `WWW-Authenticate` o `finish()` falha | Registrar `with_authorizer(Arc::new(...))` e um desafio RFC 9110 válido para o esquema do serviço; 401 é do router |
| `CsrfConfig` + `COOKIE`/`COOKIES` | Rota com cookie/sessão mutante sem CSRF falha no boot; `Set-Cookie` fora do declarado é recusado | Declarar sessão, CSRF e estado OAuth/PKCE no manifesto; usar `with_csrf(CsrfConfig::new(segredo, "__Host-session"))`; alinhar `with_names`/`with_field` ao formulário |
| `with_canonical_origin(...)`, `OriginPolicy`, `with_nonce_source(...)` | Origem canônica/allowlist e nonce entram na validação e nos headers | Declarar antes de qualquer mount; origem pública, CSP/nonce e CORS são do root; `Origin` fora da allowlist continua negado antes da autenticação |
| `finish()` fecha o registry | Erros de manifesto são acumulados e falham o boot | Não montar rota/configuração depois do mount; corrigir o manifesto em vez de contornar no handler |

O `router-auy` mantém o baseline de segurança, CSRF, origem e orçamento mesmo quando a rota é
pública; `auth = public` **não** é permissão para efeito, isenção de headers nem opt-out de
CSRF/orçamento.

### 2.2 Porta de autorização e prova selada

O root implementa a porta assíncrona (esboço ilustrativo, não compila isoladamente):

```rust
// Forma do contrato do router; o corpo é do adaptador.
impl Authorizer for AuthBridge {
    fn decide<'a>(&'a self, context: &'a AuthContext<'_>) -> AuthorizerFuture<'a> {
        Box::pin(async move {
            // 1. resolver credencial/sessão com o store do root
            // 2. montar AccessContext verificado e AccessRequest tipado
            // 3. chamar AuthzPolicy::decide
            // 4. devolver Authorization/Authorization::with_context ou RouteError
            Ok(Authorization::session())
        })
    }
}
```

- **Usar `Authorizer::decide`**, não apenas `Authorizer::authorize` síncrono. O método síncrono
  continua compatível, mas o default do router só produz `Authorization::session()` sem contexto;
  sessão assíncrona, risco, MFA e bearer/capability precisam de `decide`. O default de autorização
  nega (`Forbidden`).
- `AuthContext` fornece `operation`, `method`, `path`, `headers`, `client_ip` e `effect`. O root
  usa esses dados para resolver a credencial e mapear a operação; não transforma header, query ou
  path livre em `AuthzPolicy` nem em tenant.
- A credencial pode ser cookie de sessão, bearer/API key ou capability. O adaptador valida no
  store/cofre e só então devolve `Authorization::session()`, `Authorization::bearer()` ou
  `Authorization::capability()`. O header `Authorization: Bearer` sozinho é sintaxe, nunca prova:
  bearer forjado não cria `Grant` nem dispensa CSRF.
- O contexto opaco entregue por `Authorization::with_context(valor)` é lido no handler por
  `Ctx::authorization_context::<T>()`; `Ctx::authorization()` devolve o `Grant` selado. O tipo
  concreto deve conter o mínimo verificado (por exemplo, identidade/sessão opacas e assurance) e
  nunca token, cookie, segredo ou PII crua. Se o contexto esperado não existir, o handler falha
  fechado; não cai para header/cookie.
- O router só chama `Authorizer` em rota `Authenticated`. Rotas `Public` (login, callback,
  capability assinada) validam seu protocolo/capability no adaptador ou handler; a ausência de
  `Authorizer` não pode ser suprida por confiança no texto do request.
- `AuthMechanism` decide o gate pós-autenticação: `Session` mantém CSRF; `Bearer`/`Capability`
  verificados dispensam CSRF e `Sec-Fetch-Site` apenas quando vieram do `Authorization` devolvido
  pelo adaptador. `csrf = capability("motivo")` é declaração de rota pública sem cookie de sessão,
  não uma forma de transformar cookie de sessão em capability.

### 2.3 Confirmação de efeito consequente

`ConfirmationLedger::decide_async(&EffectRequest)` é a porta do router para efeitos
`Consequential`; ela recebe `operation`, `method`, `path`, `client_ip`, `effect`, `grant`,
`headers` e `confirmation`:

- O ledger do root deve amarrar a confirmação ao sujeito/contexto do `grant` e ao id de
  operação; `confirmation` é apenas o identificador apresentado, não prova por si.
- `Confirmed` deixa o handler executar; `Pending { id, diff }` vira `409` com
  `effect.confirmation_required` (diff já redigido; sem segredo/PII); `Denied` vira `403`; erro
  do ledger fecha a requisição. O handler nunca executa antes da confirmação.
- `Decision::Confirm { effect }` do `auth-auy` é exigência, não `Permit`: só pode ser atendida
  quando a rota é `effect = consequential` e existe ledger configurado. O bridge pode devolver o
  `Authorization` verificado para que o router chegue ao `ConfirmationLedger`; o handler continua
  bloqueado até `Confirmed`, e `Pending`/`Denied` não executam efeito. Se a rota não é consequente
  ou não há ledger, o bridge nega/falha fechado; nunca troca `Confirm` por permissão direta.
- A emissão de `ActionReceipt` é do adaptador/root após a confirmação e dentro da estratégia de
  outbox/idempotência de [`05-recibos-de-acao.md`](05-recibos-de-acao.md); o ledger não é emissor
  de recibo nem prova de que o recibo já existe.

### 2.4 Erros, cache, redirects e cookies

O router já transforma `RouteError` em envelope estável; o bridge deve usar as variantes
existentes sem inventar `code` paralelo:

| Resultado da política/autenticação | `RouteError` do router | Status/código | Handler |
|---|---|---|---|
| Sem identidade/credencial válida | `Unauthenticated` | `401` · `auth.unauthenticated` + `WWW-Authenticate` | não executa |
| Identidade válida, sem permissão | `Forbidden` | `403` · `auth.forbidden` | não executa |
| Exige segundo fator/step-up | `StepUpRequired` | `403` · `auth.step_up_required` | não executa |
| Exige inscrição de fator | `EnrollmentRequired` | `403` · `auth.enrollment_required` | não executa |
| Exige revisão humana/antifraude | `ReviewRequired` | `403` · `auth.review_required` | não executa |
| Efeito consequente aguarda confirmação | `ConfirmationRequired` | `409` · `effect.confirmation_required` | não executa |
| Limite/rate-limit | `LimitExceeded` | `429` · `route.limit_exceeded` com `Retry-After` declarado | não executa |
| Origem fora da allowlist / CSRF inválido | `OriginDenied` / `CsrfInvalid` | `403` · `origin.denied` / `csrf.invalid` | não executa |

Regras de borda:

- `Decision::StepUp`, `RequireEnrollment` e `Review` nunca viram `Authorization`; o handler não
  executa até nova prova e reavaliação. Não mapeie step-up para `401`: o cliente já tem credencial
  válida, falta assurance/fator.
- O `hint`/`reason`/`diff` nunca repete e-mail, CPF, subject, cookie, token, código OAuth ou outro
  segredo; a política guarda o motivo interno tipado, o envelope público é genérico e a
  observabilidade usa eventos pseudônimos.
- Login/callback/logout/step-up usam `Redirect::see_other::<R>(&params)` (ou `link`) para destino
  interno tipado. URL externa do IdP é construção do adaptador a partir da configuração fixada do
  provedor, não `Redirect` livre; `returnTo` é allowlist validada antes de virar rota tipada.
- Cookies de sessão/CSRF/estado são declarados no manifesto; `CsrfConfig` valida cookie, header e
  campo de formulário em tempo constante, com corpo restaurado para o handler. `PrivateCookieJar`
  ou cifra de cookie, se usados, são decisão do root e não substituem `__Host-`, `Secure`,
  `HttpOnly`, `SameSite`, `Path=/`, rotação nem expiração de [`06`](06-integracao-web-e-empacotamento.md).
- Rotas de autenticação/callback usam cache `no_store` e `referrer_policy = no_referrer` quando a
  superfície os declarar; o adaptador não depende de `auth = public` para headers/CSRF. O logout
  limpa cookies e sessão no store e responde conforme `06`; nunca é `GET` mutável.

### 2.5 Formulário HTML e live region (`template-auy` 0.5.0)

O root monta login, OTP, step-up e status com `template-auy` 0.5.0 sobre `html-auy` 0.4.0; a view
não recebe `Request`, não abre sessão e não decide MFA. O contrato da view é HTML tipado:

- `template_auy::prelude::*` reexporta `view!`, `Form`, `CsrfToken`, `CsrfField`, `Field`,
  `FieldName`, `FieldState`, `Autocomplete`, `InputMode`, `EnterKeyHint`, `Autocapitalize`,
  `Autocorrect` e `InputType`.
- `Field::input`/`Field::text`/`Field::select`/`Field::textarea`/`Field::checkbox` geram
  `label`/`id`/`name`/`aria-*` coerentes; `Field::input(..., InputType::Password, ...)` nunca
  emite `value`. `FieldState` tipa `autocomplete`, `inputmode`, `enterkeyhint`, `spellcheck`,
  `autocapitalize`, `autocorrect`, `autofocus`, `help` e `error` (este liga `aria-invalid` e
  `aria-describedby`).
- `view!` aceita os atributos globais tipados da spec de `html-auy` 0.4.0; `html_auy::audit` cobra
  `autofocus_unique` no documento final. A view não traz script inline nem cerimônia WebAuthn/OTP.
- Live region: `PartialResponse::live_region(Id)` define o alvo de atualização parcial e
  `ShellData::status_id(Id)` move o `id` da região persistente (padrão `status`) para evitar
  colisão; o root declara a região antes da mudança e rejeita `id` duplicado.
- `Form`/`CsrfToken`/`CsrfField` são metadados de formulário; o token real, a validação em tempo
  constante, o cookie e a sessão continuam no router/root (`CsrfConfig`). `Form::open` declara o
  `POST` para rota interna; logout/step-up mutantes nunca usam `GET`.
- Mensagens de erro e status exibidas pela view são escolhidas pelo root com texto uniforme, sem
  PII/segredo; a superfície continua operável sem JavaScript para o envio básico.

A receita concreta de login/OTP/passkey está em
[`template-auy/docs/usage/README.md`](../../../template-auy/docs/usage/README.md).

## 3. O que o router espera do root/adaptador de auth

1. **Autoridade por requisição, não por middleware global.** Uma única `AuthzPolicy` decide para
   humano e agente; `AccessContext` prova autoridade, `AccessRequest` nomeia ação/recurso/tenant/
   efeito, e o destino chama a política na requisição concreta. O `Authorizer` é a porta dessa
   decisão no `router-auy`, não um substituto de `AuthzPolicy`.
2. **Operação fechada e mapa confiável.** `OperationId` e `EffectClass` vêm do registry; o root
   os projeta em `ActionId`/`ResourceRef`/`TenantScope` fechados. `AuthContext` não carrega params
   tipados nem tenant; se a política depender de recurso/tenant de path, o root resolve com o
   contrato tipado da operação ou nega quando não houver mapa confiável. Tenant nunca é inferido
   de header/query/texto do modelo.
3. **Sessão e credencial só depois de verificação.** Cookie opaco é bearer até o `SessionStore`
   confirmar; `id_token` nunca é autorização de API; bearer/capability exigem validação própria.
   A presença de cookie ou `AuthSession` não eleva assurance nem cria `Permit`.
4. **Step-up/MFA sem deadlock.** Rotas de início/verificação de step-up e inscrição precisam ser
   alcançáveis pela sessão que ainda tem assurance baixa; a política deve permitir essas operações
   de elevação para a sessão ativa, enquanto a rota sensível retorna `StepUpRequired` até a nova
   prova. Não exija o nível-alvo para acessar a própria tela de elevação.
5. **Falha fechada no boot e em runtime.** `Authorizer`/ledger ausentes, desafio 401 ausente,
   rota com cookie/sessão sem CSRF, efeito consequente sem ledger, origem canônica ausente ou
   configuração depois do mount são erros de `finish()`, não avisos. Erro de store/política,
   timeout ou contexto opaco ausente nega/review, nunca libera.
6. **Provas no consumidor.** Os testes do router descritos no ADR 0018 provam o gate, o `Grant`,
   os códigos de assurance, cookies e ledger com dublês; eles **não** provam o bridge de auth.
   O root precisa de provas próprias (propostas, ainda não executadas): decisão `Permit` com
   contexto tipado; `StepUp`/`Enrollment`/`Review` sem handler; bearer forjado sem `Grant`; sessão
   com CSRF e bearer verificado sem CSRF; `Confirm` só com rota consequente e ledger; `EffectRequest`
   ligado ao `Grant`; operação/tenant não mapeados negam; ausência de PII/segredo no contexto/erro.

## 4. Pontos abertos e limites honestos

- Nada deste documento foi compilado, executado ou homologado no `auth-auy`; o crate e seus
  adaptadores ainda não existem. O `router-auy` 0.5.0 tem os testes e a superfície descritos no
  ADR 0018, e `template-auy` 0.5.0/`html-auy` 0.4.0 têm os testes de formulário/autenticação de
  campo, mas a ponte concreta `auth-auy ↔ router-auy` e o preenchimento pelo adaptador continuam
  trabalho futuro. Evidência de navegador/AT real segue manual mesmo para os primitivos de view.
- `AuthContext` do router entrega `operation`, `path` e headers, mas não parâmetros tipados nem
  `TenantId`; a forma de obter `ResourceRef`/`TenantScope` para autorização por objeto é decisão
  de contrato/ADR do adaptador. Não criar parser de path ou tenant aberto dentro da política.
- A tradução exata de `Decision::Confirm` quando a rota não é `Consequential` e o formato do
  contexto opaco passado a `with_context` precisam de decisão registrada no primeiro adaptador.
  Até lá, a regra segura é negar/falhar fechado.
- O valor de `WWW-Authenticate` é do root e varia entre API bearer e sessão web; o router só exige
  que exista, seja sintaticamente válido e acompanhe o `401`. Uma superfície de login HTML não
  deve reutilizar um esquema de API por conveniência.
- Testes de navegador/AT, homologação de provedores, performance de Argon2id/WebAuthn e
  comportamento real de `Sec-Fetch-Site`/cookies continuam os limites já declarados em
  [`06`](06-integracao-web-e-empacotamento.md) e [`04`](04-mfa-assurance-e-liberacao.md); testes de
  contrato do router não os substituem.
