# auth-auy — decisões arquiteturais

Índice das ADRs vigentes. Uma ADR aceita não é reescrita: mudança de decisão cria nova ADR e
marca a anterior como `superseded por`. Números ausentes não são reutilizados.

| ADR | Título | Status |
|---|---|---|
| [002](0002-subject-pseudonimo.md) | Subject pseudônimo e ausência de PII no contrato | aceita |
| [003](0003-cpf-e-certificado-fora.md) | CPF e certificado digital fora do contrato | aceita |
| [004](0004-token-vault-e-chaves.md) | `TokenVault` e chaves no root | aceita |
| [006](0006-login-single-use-e-pkce.md) | Login single-use e PKCE | aceita |
| [012](0012-certificado-digital-adiado.md) | Certificado digital adiado | aceita |
| [014](0014-integracao-web-no-root.md) | Integração web no root/harness | aceita |
| [015](0015-nucleo-no-std-e-futuros.md) | Núcleo `no_std + alloc`, futuros boxed e MSRV | aceita |
| [016](0016-workspace-crates-e-features.md) | Workspace, crates, features e publicação | aceita |
| [017](0017-excecoes-advisories-no-harness.md) | Exceções de advisory restritas ao harness não publicado | aceito |
| [021](0021-observabilidade-hardening-e-benchmarks.md) | Telemetria opt-in, hardening por porta e benchmarks | aceita |
| [022](0022-engine-ergonomico-sessao-memoria.md) | Engine ergonômico, sessão e store em memória | aceito |
| [023](0023-qr-code-totp-estilizado.md) | QR Code TOTP estilizado como feature opcional | aceita |
| [024](0024-challenge-publico-webauthn.md) | Apresentação pública de desafio e WebAuthn no `AuthEngine` | aceita |
| [025](0025-recovery-step-up-explicito.md) | Recovery com step-up explícito coerente com o perfil | aceita |
| [026](0026-authflow-oauth-only-sem-nonce.md) | `AuthFlow` OIDC e OAuth-only com nonce só quando aplicável | aceita |
| [027](0027-ciclo-de-vida-credenciais-e-recuperacao-confiavel.md) | Ciclo de vida de credenciais, época de sessão e recuperação confiada | aceita |
| [028](0028-rbac-e-adaptador-router.md) | RBAC explícito e adaptador `auth-auy-router` | aceita |
| [029](0029-publicacao-0.1.0-risco-residual.md) | Publicação `0.1.0` com escopo de biblioteca/laboratório | aceita |

A autoridade do contrato continua em [`../../MODULE.md`](../../MODULE.md); as ADRs registram o
porquê e o gatilho de reavaliação de cada decisão.
