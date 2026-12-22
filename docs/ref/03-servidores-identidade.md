# Referências: servidores e bibliotecas de identidade

> **Status: levantamento de estudo, não contrato.** Clones fixados em
> [`_ref/SOURCES.md`](../../_ref/SOURCES.md).

Fontes: `_ref/kratos`, `_ref/keycloak`, `_ref/better-auth`, `_ref/next-auth`, `_ref/lucia`,
`_ref/pow`, `_ref/authlib`.

## 1. Arquitetura observada

Duas famílias. **Servidores de identidade** (`kratos`, `keycloak`) modelam um agregado de usuário com
credenciais tipadas, identidades externas vinculadas e um agregado de sessão que carrega contexto de
autenticação; provedores entram por SPI. **Bibliotecas** (`next-auth`, `better-auth`, `lucia`,
`pow`) expõem uma fronteira estreita de adaptador/plugin e implementam uma estratégia de sessão.
**`authlib`** é um toolkit de protocolo: interfaces mixin e validadores separados, sem modelo de
usuário.

## 2. Decisões e tradeoffs

- **Subject e linking.** `kratos` indexa credencial OIDC por `provider:subject`
  (`_ref/kratos/identity/credentials_oidc.go:26-31,111`); `better-auth` usa `(providerId, accountId)`
  como chave estável (`_ref/better-auth/packages/core/src/db/schema/account.ts:8-20`); `next-auth`
  usa `(provider, providerAccountId)` (`_ref/next-auth/packages/core/src/types.ts:126`); `keycloak`
  guarda alias do provedor + user id + token por vínculo
  (`_ref/keycloak/server-spi/src/main/java/org/keycloak/models/FederatedIdentityModel.java:27-29`).
  Tradeoff: provider-subject é estável, mas é PII do provedor; os quatro o expõem ao núcleo.
- **Assurance.** `kratos` tem enum fechado `aal0/1/2` (`_ref/kratos/identity/credentials.go:37-42`),
  deriva AAL da sessão de entradas AMR tipadas (`_ref/kratos/session/session.go:243`) e registra
  `acr`/`amr` upstream para auditoria (`_ref/kratos/session/session.go:369-393`). `keycloak` mapeia
  strings ACR arbitrárias para LoA inteiro e impõe mínimo por cliente
  (`_ref/keycloak/services/src/main/java/org/keycloak/protocol/oidc/utils/AcrUtils.java:53-95`).
  `authlib` valida `auth_time`, `acr`, `amr` como claims de ID token
  (`_ref/authlib/authlib/oidc/core/claims.py:25-35,73-118`).
- **Ciclo de vida da sessão.** `kratos` guarda token opaco, `active`, expiração, `authenticated_at`,
  AAL, AMR e histórico de dispositivo, com operações de extend/delete/by-identity/by-token
  (`_ref/kratos/session/persistence.go:48-70`). `keycloak` distingue sessão de usuário e sessão por
  cliente, com estados semânticos `LOGGED_IN…LOGGED_OUT_UNCONFIRMED`
  (`_ref/keycloak/server-spi/src/main/java/org/keycloak/models/UserSessionModel.java:114-115`) e
  contadores de reuso de refresh token (`AuthenticatedClientSessionModel.java:90-110`). `lucia`
  guarda só `id, userId, secretHash, tokenLastVerifiedAt, createdAt`, token como `id.secret`,
  SHA-256, comparação em tempo constante e expiração deslizante
  (`_ref/lucia/code/auth_session.ts:53-58,137-152,181`). `pow` mantém `{user, metadata}` num cache de
  credenciais atrás de um session id assinado e rotaciona sessões velhas sob lock global
  (`_ref/pow/lib/pow/plug/session.ex:114`, `_ref/pow/lib/pow/store/credentials_cache.ex:105-133`).
  `next-auth` oferece JWT em cookie JWE ou `sessionToken` no banco
  (`_ref/next-auth/packages/core/src/index.ts:252-280`).
- **Credenciais e tokens.** `keycloak` mantém credenciais opacas (`CredentialModel` com
  `secretData`/`credentialData`, link de federação); `kratos` guarda tokens OIDC cifrados dentro da
  config da credencial (`credentials_oidc.go:31-33,105`); `better-auth` guarda access/refresh/id
  tokens, expirações e escopo concedido na conta
  (`_ref/better-auth/packages/core/src/db/schema/account.ts:20-45`); o `Account` do `next-auth`
  estende a resposta crua do token endpoint, incluindo `id_token`.
- **Política de linking.** `next-auth` vincula implicitamente só se já houver sessão assinada; caso
  contrário recusa link por mesmo e-mail, salvo `allowDangerousEmailAccountLinking`
  (`_ref/next-auth/packages/core/src/lib/actions/callback/handle-login.ts:174,237,291`).
  `better-auth` expõe `trustedProviders`, `allowDifferentEmails`, `disableImplicitLinking`,
  `requireLocalEmailVerified` (`_ref/better-auth/packages/better-auth/src/oauth2/link-account.ts:339-352`).
- **Fronteira de adaptador.** `authlib` separa parsing, autenticação e validação de token, com
  checagem de escopo em `scope_insufficient`
  (`_ref/authlib/authlib/oauth2/rfc6749/resource_protector.py:25,156`); `pow` troca o módulo de
  contexto de usuário; `keycloak` expõe provedores via `KeycloakSession`.

## 3. O que trazer para o `auth-auy`

- **`VerifiedIdentity`:** adotar `(provider, subject)` como restrição de unicidade do vínculo, mas
  `subject` é o pseudônimo interno; nunca persistir ou logar subject/e-mail cru do provedor.
- **`Assurance`:** enum fechado + AMR tipado (kratos). `acr`/`amr` upstream podem ser registrados
  como contexto de auditoria, nunca interpretados como autorização.
- **`TokenVault`:** porta indexada pelo vínculo de identidade; guardar refresh token, expiração,
  escopo e identificador de reuso (modelo de conta do keycloak/better-auth). `id_token` não é
  credencial de API a ser cofrada.
- **`AuthzPolicy`:** funções puras sobre assurance, AMR e escopos, como a checagem de escopo do
  authlib e o mínimo de LoA do keycloak.
- **Estados de sessão:** o enum semântico do keycloak é o shape certo; acrescentar `lang` e manter
  revogação explícita (persister do kratos).
- **Recuperação:** tratar endereço de recuperação como fluxo separado (kratos), produzindo sessão nova
  e revogando todas as anteriores; o TTL curto do token de reset do `pow`
  (`_ref/pow/lib/extensions/reset_password/store/reset_token_cache.ex:4`) é um bom limite.

## 4. Anti-padrões a rejeitar

- **`id_token` como autorização de API** (`next-auth` guarda no `Account`; keycloak mantém token
  notes na sessão de cliente).
- **Provedor como política:** kratos elevando AAL2 a partir de `acr`/`amr` upstream; keycloak
  confiando em ACR fornecido pelo cliente e mapeando para LoA.
- **Estado stringly/booleano:** `authMethod` em string no keycloak, `active` booleano no kratos em
  vez de estados semânticos.
- **Linking implícito por e-mail** (`allowDangerousEmailAccountLinking`, `allowDifferentEmails`):
  vincular só após sessão autenticada ou prova de provedor verificado.
- **Núcleo dono de segredo/cripto:** `CredentialModel.secretData` no keycloak, hashing de senha no
  schema Ecto do `pow`. No auth-auy, hashing, JWT/JWKS e HTTP são dos adaptadores.
- **Sessão deslizante sem limite absoluto:** `pow` não tem timeout absoluto; `lucia` desliza
  indefinidamente.

## 5. Ameaças e casos de borda a testar

- **Detecção de reuso** e rotação de refresh token (contadores do keycloak).
- **Revogação por JTI** mantida pelo tempo de vida restante do token
  (`_ref/keycloak/server-spi/src/main/java/org/keycloak/models/RevokedTokenProvider.java:41-49`).
- **`state`/`nonce`/PKCE de uso único** e validação de `at_hash`/`c_hash` (claims do authlib).
- **Comparação de segredo em tempo constante** e hash de segredo de sessão (lucia).
- **Rotação/fixação de sessão sob lock** (pow), mais logout-all-by-identity (kratos).
- **Verificação de e-mail antes do linking**, exigindo e-mail local verificado (better-auth).
- **Downgrade de assurance** ao remover segundo fator; AAL velho não pode autorizar.
