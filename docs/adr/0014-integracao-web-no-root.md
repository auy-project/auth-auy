# ADR-auth-014: integração web no root/harness

- **Status:** aceita (A8)

## Decisão

`router-auy 0.5.0`, `template-auy 0.5.0`, `html-auy 0.4.0` e `commons-auy 0.1.1` são integrados
somente em `harness/auth-web` (não publicado). O root implementa `Authorizer::decide` e
`ConfirmationLedger`, monta `AccessContext`/`AccessRequest` a partir de sessão verificada e de mapa
tipado de operação/recurso/tenant, usa uma única `AuthzPolicy` e traduz `Decision` sem converter
`StepUp`/`RequireEnrollment`/`Review`/`Confirm` em permissão. Sessão, cookies `__Host-`, CSRF,
Origin/Sec-Fetch, parser de `returnTo`, headers/CSP/cache, UI acessível e provedores de referência
também vivem no harness. O núcleo continua sem dependência de framework ou HTTP.

## Consequências

Testes `web.*`, `login.*` de protocolo, `api.*`, `ui.*`, `webauthn.signal_only_explicit_404`,
`otp.*`, `perf.argon2_backpressure` e `receipt.outbox_idempotent`/`confirm_human` vivem no harness
ou nos adaptadores correspondentes; evidência manual de navegador/AT/provedor fica `pending`.
