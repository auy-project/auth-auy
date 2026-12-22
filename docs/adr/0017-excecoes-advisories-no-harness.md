# ADR-auth-017 — Exceções de advisory restritas ao harness não publicado

- **Status:** aceito
- **Data:** 2026-12-22
- **Escopo:** `auth-auy-harness` (não publicado, `publish = false`)
- **Expira em:** 2027-06-30

## Contexto

O harness de referência usa `openidconnect 4.1.0` e `oauth2 5.0.0` pinados para
validar protocolo OIDC/OAuth2 e exercitar o adaptador de referência. O grafo
destes crates inclui duas dependências transitivas sinalizadas por `cargo-deny`:

| Advisory | Crate | Versão | Motivo |
|---|---|---|---|
| `RUSTSEC-2026-0543` | `chrono` | `0.4.46` | crate sinalizado como não mantido; `openidconnect`/`oauth2` dependem de `chrono` sem feature alternativa |
| `RUSTSEC-2023-0071` | `rsa` | `0.9.10` | Marvin Attack em operações com chave privada; `openidconnect` declara `rsa = "0.9.2"` sem versão compatível com o fix `0.10` |

Aplicam-se somente ao harness (`publish = false`). Os crates publicados
(`auth-auy`, `auth-auy-receipts`, `auth-auy-totp`, `auth-auy-recovery`,
`auth-auy-webauthn`, `auth-auy-adapters`) não dependem desses crates. O harness
não usa chave privada RSA do provedor: verifica assinaturas com chaves públicas e
os testes de protocolo usam HMAC/Ed25519.

## Decisão

Adicionar `ignore = ["RUSTSEC-2026-0543", "RUSTSEC-2023-0071"]` em
`[advisories]` do `deny.toml`, mantendo todas as demais políticas e registrando
a exceção aqui com prazo de revisão.

## Consequências

- `cargo deny check` continua obrigatório; qualquer novo advisory falha o gate.
- A exceção não vale para os crates publicados: antes de publicar um crate com
  essas dependências, migrar `openidconnect`/`oauth2` ou remover a dependência e
  reavaliar esta ADR.
- Revisão obrigatória até 2027-06-30 (ou antes, se upstream atualizar
  `openidconnect`/`oauth2` para `rsa >= 0.10` ou remover `chrono`).
