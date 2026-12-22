# Referências: sessão no ecossistema Rust e WebAuthn

> **Status: levantamento de estudo, não contrato.** Clones fixados em
> [`_ref/SOURCES.md`](../../_ref/SOURCES.md).

Fontes: `_ref/axum-login`, `_ref/tower-sessions`, `_ref/webauthn-rs`, `_ref/SimpleWebAuthn`.

## 1. Arquitetura observada

- **axum-login** compõe três camadas: `AuthUser` (identidade + `session_auth_hash`),
  `AuthnBackend` (checagem de credencial e recarga do usuário) e `AuthzBackend` (permissões)
  (`_ref/axum-login/axum-login/src/backend.rs:38-50,120-160`). `AuthSession` guarda apenas
  `{ user_id, auth_hash }` na sessão (`.../session.rs:84-130`); um middleware recarrega o usuário por
  requisição, compara o hash em tempo constante e invalida a sessão quando diverge (`.../session.rs:181`).
  Guards de rota são predicados separados (`Allow | Unauthenticated | Unauthorized`)
  (`.../require/predicate.rs:1-30`).
- **tower-sessions** é o substrato de armazenamento: `SessionStore::{create,save,load,delete}` sobre
  `Record { id, data: HashMap<String, Value>, expiry_date }`, com `Id` aleatório de 16 bytes
  (`_ref/tower-sessions/tower-sessions-core/src/session_store.rs:109-140`, `.../session.rs:878-925`).
  A sessão hidrata preguiçosamente, tem `flush` e `cycle_id` (defesa contra fixação)
  (`.../session.rs:798,845`).
- **webauthn-rs** separa estado de cerimônia de credencial: `RegistrationState`/`AuthenticationState`
  carregam challenge, política e credenciais permitidas/excluídas; `Passkey` persiste
  `CredentialV5`; `AuthenticationResult` reporta UV, contador e flags de backup
  (`_ref/webauthn-rs/webauthn-rs-core/src/interface.rs:41-70,307-360,711-766`). `start_*` devolve
  opções + estado opaco; `finish_*` os consome (`_ref/webauthn-rs/webauthn-rs/src/lib.rs:537,651,673,715`).
- **SimpleWebAuthn** repete a divisão em JS: geradores de opções e verificadores que recebem
  challenge/origem/RP ID esperados e devolvem `userVerified`, contador e flags
  (`_ref/SimpleWebAuthn/packages/server/src/registration/verifyRegistrationResponse.ts:59`,
  `.../authentication/verifyAuthenticationResponse.ts:43`).

## 2. Decisões e tradeoffs

- **A sessão guarda ID de usuário + hash de revogação, não o objeto do usuário.** Permissões ficam
  frescas, mas toda requisição depende do backend (`_ref/axum-login/axum-login/src/session.rs:160-190`).
- **Estado de auth é ambiente; guard é consultivo.** Qualquer handler extrai `AuthSession`; o layer
  `Require` só decide se a rota roda (`.../extract.rs:1-20`, `.../require/predicate.rs:1-30`). Sem
  rechecagem no destino, identidade autenticada vira autoridade.
- **Cookie padrão estrito:** `HttpOnly`, `SameSite=Strict`, `Secure`, path `/`, nome curto
  (`_ref/tower-sessions/src/service.rs:132-136`); controladores assinados/privados são plugáveis
  (`.../service.rs:33-100`). O cookie é ID de sessão *bearer*, não prova de identidade.
- **Estado de cerimônia é server-side por padrão.** webauthn-rs só permite serialização com a
  feature `danger-allow-state-serialisation` (`_ref/webauthn-rs/webauthn-rs/src/lib.rs:102`,
  `.../src/interface.rs:21,39`); o demo cifra o estado em cookie JWE
  (`_ref/webauthn-rs/demo/src/server/cookie.rs:1-20`); o tutorial usa sessão de servidor e remove o
  estado antes de `finish_*`.
- **UV é política por credencial.** webauthn-rs fixa `UserVerificationPolicy::Required` no início de
  passkey (`.../lib.rs:537,673`) e grava `user_verified` no registro (`.../interface.rs:307-330`);
  SimpleWebAuthn exige UV na verificação mas usa `preferred` na geração
  (`.../generateRegistrationOptions.ts:65`, `.../verifyRegistrationResponse.ts:59`).
- **Challenge tem 32 bytes aleatórios e precisa casar exatamente**
  (`_ref/SimpleWebAuthn/packages/server/src/helpers/generateChallenge.ts:16`,
  `.../verifyAuthenticationResponse.ts:119-130`). Contadores são monotônicos; igual ou menor é
  rejeitado quando algum lado é não-zero (`.../verifyAuthenticationResponse.ts:250-260`).

## 3. O que trazer para o contrato do `auth-auy`

- `AuthUser::Id` ↔ subject pseudônimo interno; nunca PII do provedor.
- `session_auth_hash` ↔ época/versão de revogação da sessão, **não** access token do provedor.
- `Passkey` ↔ registro de credencial do adaptador. O contrato do crate possui só o que precisa:
  ID da credencial, material de chave pública opaco, contador, UV no registro, elegibilidade/estado de
  backup.
- `AuthenticationResult::user_verified` ↔ `Assurance`: mapear `uv=true` + política de registro para
  nível explícito; `uv=false` mapeia para nível menor, nunca para alto por omissão.
- Estado de cerimônia ↔ handle opaco de uso único possuído pelo crate: challenge, RP ID/origem,
  validade, IDs de credencial permitidos, operação pretendida e subject. Guardar no servidor;
  consumir antes de verificar.
- `SessionStore` ↔ porta própria; `TokenVault` continua separado para refresh tokens.

## 4. Anti-padrões a rejeitar

- Amarrar validade da sessão ao access token OAuth
  (`_ref/axum-login/examples/oauth2/src/users.rs:50-65`): a sessão vira autoridade bearer e a rotação
  do token invalida/estende a sessão implicitamente.
- Tratar extractor ou guard de rota como autorização; `AuthzPolicy` permanece pura e é aplicada por
  requisição pelo destino.
- UV `preferred` na geração e depois tratar a credencial como verificada.
- Persistir estado de cerimônia no cliente, mesmo cifrado, quando há store no servidor.
- Cookie de sessão em texto claro por omissão; sessão como blob JSON sem schema tipado.
- Expor internals de credencial ou tokens do provedor via `Debug`/payload de sessão.

## 5. Ameaças e casos de borda

- Rotacionar o ID da sessão no login. axum-login só cicla quando `auth_hash` estava ausente
  (`_ref/axum-login/axum-login/src/session.rs:128`); relogin como outro usuário deve sempre rotacionar.
- Invalidar por mismatch de hash em tempo constante e dar flush, em vez de confiar no cookie.
- Preservar `Secure`/`HttpOnly` ao apagar cookies com prefixo; não salvar sessão em resposta 5xx
  (`_ref/tower-sessions/src/service.rs:240-300`).
- ID de sessão malformado/desconhecido é suspeito: começar sessão nova.
- Impor RP ID hash e esquema de origem; subdomínio/porta são política explícita
  (`_ref/webauthn-rs/webauthn-rs-proto/src/origin.rs:29-90`).
- Rejeitar ID de credencial duplicado entre contas; atualizar contador/flags após autenticar; rejeitar
  challenge ausente ou de tamanho zero.
- Parsear flags UP/UV/BE/BS/AT/ED explicitamente e rejeitar bytes sobrando no authenticator data
  (`_ref/SimpleWebAuthn/packages/server/src/helpers/parseAuthenticatorData.ts:31-46`).

## 6. Divisão de dono

| Camada | Dono |
|---|---|
| `VerifiedIdentity`, `Assurance`, AMR tipado, semântica de estado de sessão, forma/ciclo de vida do estado de cerimônia, contrato de credencial, `TokenVault`, `AuthzPolicy` pura | `auth-auy` |
| Atributos de cookie, escolha do store, RP ID/origem, entropia/validade do challenge, persistência do estado | composition root |
| Execução WebAuthn/OIDC/JWT/JWKS/HTTP/crypto e política de atestação | adaptadores |
