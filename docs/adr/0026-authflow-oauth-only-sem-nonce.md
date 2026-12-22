# ADR-auth-026 — `AuthFlow` OIDC e OAuth-only com nonce só quando aplicável

- **Status:** aceita
- **Data:** 2026-12-22
- **Escopo:** `auth-auy` (login) e documentação de login/provedores

## Contexto

O `AuthFlow::start` exigia `AuthNonce` para todos os provedores e
`verify_nonce_and_pkce` sempre comparava nonce + PKCE. Porém `ProviderPolicy::requires_nonce()`
é `false` para GitHub/Discord (OAuth2-only), cujo `authorization_url` nem inclui `nonce`. O root
precisava gerar, armazenar e verificar um nonce sem vínculo com o token do provedor. A
verificação de PKCE e a máquina single-use precisam continuar obrigatórias.

## Decisão

1. `AuthFlow::start` continua sendo a entrada OIDC: recebe `AuthState`, `AuthNonce`,
   `PkceVerifier` e expiração; rejeita provedor que não seja `FlowCapability::Oidc`.
2. Nova entrada `AuthFlow::start_oauth_only(provider, state, pkce_verifier, expires_at)` para
   provedores `FlowCapability::OAuthOnly`; não há nonce no estado nem na URL.
3. `verify_nonce_and_pkce` é a etapa OIDC após o callback; `verify_pkce` é a etapa OAuth-only e
   consome somente o `PkceVerifier`. Chamar a etapa errada para a capacidade do fluxo falha em
   `Failed`, sem reabrir a tentativa.
4. `callback`, `complete`, `cancel`, estágios e descarte single-use permanecem os mesmos;
   `complete` continua exigindo `state`, nonce (quando OIDC) e PKCE consumidos, além de provedor
   igual ao iniciado.
5. Testes em `login.test.rs` cobrem OAuth-only sem nonce, rejeição de incompatibilidade de
   provedor/capacidade, uso da etapa errada e replay; o harness continua usando `start` para
   Google. `ProviderKind::Unknown` continua rejeitado em ambas as entradas.

## Consequências

- OAuth-only deixa de inventar nonce; o contrato expressa a diferença de capacidade de forma
  explícita e o root não precisa de valores fictícios.
- OIDC continua exigindo nonce em compilação pela assinatura de `start`; não há flag booleana
  que permita omitir nonce em OIDC por descuido.
- A superfície ganha uma segunda entrada nomeada por capacidade, sem protocolo HTTP no núcleo;
  `AuthFlow` continua uma máquina pura e única.
- Documentação de login e formatos para agentes passam a separar os dois fluxos; mudança é
  registrada no mesmo diff porque altera a assinatura pública de `AuthFlow`.
