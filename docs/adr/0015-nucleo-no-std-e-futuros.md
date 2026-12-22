# ADR-auth-015: núcleo `no_std + alloc`, futuros boxed e MSRV

- **Status:** aceita (A-1/A0)
- **Contexto:** o contrato `auth-auy` precisa compilar sem runtime, protocolo, HTTP, framework ou
  criptografia. O planejamento registrou conflito entre a projeção semântica única de
  `commons-auy` (std + deps) e o núcleo `no_std`.

## Decisão

1. `crates/auth-auy` é `#![no_std]` com `extern crate alloc`; features `default = []` e `std = []`.
   `std` só adiciona integração opcional com `std` onde indispensável, sem alterar regra de
   domínio ou de segurança.
2. O núcleo **não** depende de `commons-auy`, HTTP, OAuth/OIDC, JWT, hash, KDF, crypto, TOTP,
   WebAuthn, cookies, banco ou framework. Dependências de teste (`trybuild`, `proptest`) ficam em
   `dev-dependencies`.
3. A projeção semântica de sessão que usa `commons_auy::semantic::SemanticNode`/`Status` fica no
   composition root/harness (`harness/auth-web`) e nos adaptadores de apresentação. O núcleo expõe
   apenas `SessionState` fechado (`Locked`, `Expiring`, `Expired`, `RecoveryAvailable`, `LoggedOut`)
   e `Lang` como dados de domínio; não cria `SemanticNode`, `Status` ou projeção paralela.
4. Portas assíncronas usam `BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>` e
   traits object-safe, sem `async-trait`.
5. MSRV é `rust-version = "1.92"`; o pin de desenvolvimento é `rust-toolchain.toml` em `1.100.1`
   porque snapshots `trybuild` dependem do texto exato do diagnóstico.
6. Conferência de dependência executada no diff: `cargo tree -p auth-auy` não lista nenhuma
   dependência normal.

## Nota de emenda

- `ADR-auth-021` autoriza `commons-auy` opcional sob `telemetry` em todos os crates de lógica e
  atualiza o harness não publicado para `router-auy`/`template-auy` 0.5.0; o default continua
  `no_std`/sem dependências normais.

## Consequências

- O consumidor que quiser `SemanticNode` usa o root/harness documentado em
  `docs/design/06`/`docs/design/07`; o teste `semantic.auth_states_exhaustive` vive no harness e
  consome `commons_auy::semantic` sem cópia local.
- Futuro suporte `no_std` em `commons-auy` pode permitir reexportação sem quebrar este contrato,
  mas exigirá ADR própria.
