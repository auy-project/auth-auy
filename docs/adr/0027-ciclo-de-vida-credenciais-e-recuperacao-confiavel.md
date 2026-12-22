# ADR-auth-027: ciclo de vida de credenciais, época de sessão e recuperação confiada

- **Status:** aceita (2026-12-22)
- **Contexto:** o candidato `0.1.0` cobria login, step-up/MFA e revogação pontual, mas não
  fechava a cadeia de erro humano do usuário final: perder a senha, perder o segundo fator,
  trocar/remover credencial e, no último caso, resetar tudo com autorização de suporte. Também
  faltava um jeito determinístico de invalidar todas as sessões de um sujeito quando uma
  credencial muda.

## Decisões

1. **Época de credencial no contrato de sessão.** `SessionStore` ganha `credential_epoch` e
   `invalidate_subject`; `SessionView` carrega `credential_epoch`. `AuthEngine::sign_in` grava
   a época atual, `active_session`/`authorize` rejeitam sessão de época antiga e
   `AuthEngine::revoke_subject` invalida todas as sessões do sujeito. Implementações em memória
   (`MemorySessionStore`) e a sessão de teste dos adaptadores atualizam a época de forma
   monotônica. A mudança é intencionalmente breaking dentro do workspace ainda não publicado.
2. **Provedor local explícito.** `ProviderKind::Local` + `FlowCapability::Local` aceitam apenas
   `Password`, `RecoveryCode`, `Totp` e `Passkey` (não `Federated`/`Unknown`); `Password` e
   `RecoveryCode` são sempre `Aal1`; `Totp`/`Passkey` locais podem declarar `Aal2` dentro do teto
   do provedor. Senha local nunca se disfarça de identidade federada.
3. **Adaptador `auth-auy-password`.** Argon2id 19 MiB/2 iterações/1 lane (parâmetros
   versionados e rehash após login), pepper do root, `PasswordStore`, `PasswordAuthenticator`
   (`enroll`/`authenticate`/`change`/`reset_password`/`remove`/`CredentialReset`) e
   `PasswordResetService` com token aleatório de 256 bits, verifier Argon2id, TTL de 15 min,
   consumo atômico e invalidação de sessões via `invalidate_subject`. Sujeito inexistente e
   senha errada gastam KDF equivalente e devolvem `InvalidProof`; falha de store nunca vira
   login. O root entrega o token por canal próprio; o adaptador não envia e-mail.
4. **Ciclo de vida dos fatores.** TOTP ganha store com `save_secret`/`delete_secret` e as
   primitivas `generate_secret`/`confirm_enrollment_code`/`set_secret`/`remove_secret`;
   WebAuthn ganha `remove_passkey` e `delete_passkeys`; recovery passa a aceitar verifier no
   store (`save_verifier`/`delete_verifier`), emite código por `RecoveryHasher::issue_code`,
   instala por `install_verifier` e autentica por `begin_for_subject`/`verify_for_subject`,
   mantendo `CredentialReset` para reset total. Código de recuperação continua single-use e um
   verifier ativo por sujeito; rotação substitui o anterior.
5. **Recuperação manual confiada.** O tipo explícito `ManualTrustedVerification` substitui
   qualquer flag/string solta: `TrustedAdministrator::try_new` exige `HumanSession` ativa;
   `ManualTrustedVerification::try_new` exige alvo distinto do administrador, referência de
   caso opaca e validade curta (1 s..=3600 s). `ManualRecoveryEngine::execute` revalida a
   sessão administrativa no `SessionStore`, invalida as sessões do alvo e executa cada
   `CredentialReset` registrado em `CredentialResetRegistry` (mínimo um). Falha de uma porta
   deixa o alvo sem sessões e exige repetir o reset, nunca reabre acesso. O root continua
   responsável por autenticar o administrador e por `AuthzPolicy`/RBAC antes de construir o
   objeto.
6. **Fachada.** `auth-auy-adapters` ganha `mfa-password` (e `std` já encaminhado); o workspace
   adiciona o crate publicável `auth-auy-password` sem default features.

## Alternativas rejeitadas

- Flag global/string `MANUAL_TRUSTED_VERIFICATION`: fácil de falsificar e sem vínculo de sessão,
  evidência ou alvo.
- Invalidar apenas a sessão corrente: não cobre outras sessões do mesmo sujeito.
- Deixar o reset manual a cargo do root sem porta composta: cada adaptador ficaria com um
  recorte diferente e o reset poderia “esquecer” um fator.

## Consequências

- Implementações externas de `SessionStore` precisam adicionar os dois métodos; o default
  `MemorySessionStore` já cobre.
- O reset manual exige que o administrador esteja no mesmo `SessionStore` e que todas as
  credenciais relevantes estejam registradas no `CredentialResetRegistry`; o guia
  [`docs/usage/09-recuperacao-e-ciclo-de-vida.md`](../usage/09-recuperacao-e-ciclo-de-vida.md)
  mostra a composição.
- Testes: `tests/lifecycle.rs`, `auth-auy-password/tests/password.rs`, `auth-auy-totp` e
  `auth-auy-webauthn::tests`; `tests/ui/ui.manual_verification_private_fields.rs` prova que
  `ManualTrustedVerification` não é construído por campo.
