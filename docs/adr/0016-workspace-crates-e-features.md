# ADR-auth-016: workspace, crates, features e publicação

- **Status:** aceita (A-1)
- **Contexto:** o desenho prevê núcleo puro e adaptadores opcionais, sem que o núcleo herde
  dependências de fator, receitas ou integração web.

## Decisão

1. Workspace virtual em `auth-auy/Cargo.toml`, `resolver = "3"`, com os crates publicáveis:
   - `crates/auth-auy` (`auth-auy`): núcleo puro;
   - `crates/auth-auy-receipts`: CBOR determinístico, SHA-256, BLAKE3 opcional e Ed25519;
   - `crates/auth-auy-totp`: TOTP (RFC 6238);
   - `crates/auth-auy-recovery`: recuperação de uso único com Argon2id e 256 bits;
   - `crates/auth-auy-webauthn`: WebAuthn/passkey com RP/origem do servidor;
   - `crates/auth-auy-adapters`: fachada opcional por features (`mfa-totp`, `mfa-webauthn`,
     `mfa-recovery-codes`, `action-receipts`, `action-receipts-blake3`).
2. `harness/auth-web` é membro do workspace com `publish = false`; demonstra e prova a integração
   com `router-auy 0.5.0`, `template-auy 0.5.0`, `html-auy 0.4.0`, `commons-auy 0.1.1` e provedores
   de referência. Não entra em `.crate` publicado.
3. Todos os crates publicáveis têm `default = []`; features só habilitam capacidade explícita.
   `auth-auy-receipts` expõe `blake3`; sem a feature, `HashAlgorithm::Blake3` falha fechado e nunca
   cai para SHA-256. O núcleo nunca depende de adaptador nem de feature de adaptador.
4. Ordem de publicação: `auth-auy` → adaptadores → `auth-auy-adapters`. `Cargo.lock` é commitado e
   CI/verify usam `--locked`.
5. `MODULE.md.read_first` é fixado nos caminhos reais do núcleo, com no máximo 5 arquivos:
   `MODULE.md`, `crates/auth-auy/auth.contract`, `crates/auth-auy/src/login.rs`,
   `crates/auth-auy/src/assurance.rs`, `crates/auth-auy/src/lib.rs`.
6. Exceções de lint pedantic/oficiais ficam locais com `reason`; o bloco `[workspace.lints]`
   permanece idêntico a `project-guidelines/templates/lints.toml` e é conferido por
   `tools/check_lints.py`.
7. Dependências de terceiros: `webauthn-rs 0.6.3` é MPL-2.0 (copyright file-level, uso sem
   modificação); a licença é adicionada à allowlist de `deny.toml` por `ADR-auth-020` e revisada
   por `cargo deny`.

## Nota de emenda

- `ADR-auth-021` autoriza `commons-auy` opcional sob `telemetry` em todos os crates de lógica e
  atualiza o harness não publicado para `router-auy`/`template-auy` 0.5.0; o default continua
  `no_std`/sem dependências normais.

## Consequências

- Nenhum adaptador pode ser importado pelo núcleo; `boundary.imports` e `cargo tree` são gates.
- O harness pode evoluir com os crates irmãos sem ampliar a superfície publicada.
