# A-1 — Rigor, workspace, lints e gates de base

> **Fase:** A-1 (fundação). **Estado:** implementada no workspace (gates locais verdes; evidência manual/CI pendente). **Entrada:** desenho aprovado e explorado
> em [`../design/`](../design/); `auth-auy` sem crate. **Produto:** workspace vazio, crate
> `auth-auy` sem domínio, lints, toolchain/MSRV, supply chain, CI, script de verificação, links e
> matriz de gates. **Saída:** comandos de base verdes 2×; `tools/verify.sh --strict` executável e
> honesto sobre `not_run`. **Especificação normativa:** [`../../MODULE.md`](../../MODULE.md),
> [`../../../MAIA-manifest/manifesto/`](../../../MAIA-manifest/manifesto/) e
> `project-guidelines/docs/02-verificacao.md`.
>
> O objetivo é fazer o primeiro commit falhar quando qualquer regra de forma, determinismo,
> segurança de dependências ou gate for omitida. Sem esse chão, os invariantes seguintes viram
> convenção opcional.

## 1. Decisões que precisam existir antes do primeiro `Cargo.toml`

1. Abrir `ADR-auth-015` (futures boxed/portas/`no_std + alloc`) e `ADR-auth-016` (workspace,
   crates, features, ordem de publicação) no mesmo diff do workspace; as demais ADRs mínimas
   (`002`, `003`, `004`, `006`, `014`) são anexadas nas fases que as consomem.
2. Fixar a topologia inicial: workspace virtual em `auth-auy/Cargo.toml`, `resolver = "3"`,
   `members = ["crates/auth-auy"]`. Os adaptadores entram nas fases A6/A7 em crates separados;
   o crate de contrato `crates/auth-auy` não ganha dependência de protocolo, criptografia,
   HTTP, framework ou runtime.
3. Ratificar nome exato dos adaptadores e das features na `ADR-auth-016`; recomendação do plano:
   - `crates/auth-auy` (núcleo puro; `default = []`, feature opcional `std`);
   - `crates/auth-auy-totp`, `crates/auth-auy-webauthn`, `crates/auth-auy-recovery`,
     `crates/auth-auy-receipts` (adaptadores opcionais, cada um com `default = []`);
   - se a superfície única com os nomes do desenho for necessária, criar depois
     `crates/auth-auy-adapters` (`publish = true`, `default = []`) com as features
     `mfa-totp`, `mfa-webauthn`, `mfa-recovery-codes`, `action-receipts`,
     `action-receipts-blake3`, reexportando o núcleo e os adaptadores habilitados. O núcleo nunca
     depende de adaptador; isso evita ciclo Cargo e mantém `cargo tree -p auth-auy` limpo.
4. Fixar que `auth-auy` (núcleo) não tem dependências normais de protocolo, crypto, HTTP ou
   framework; eventual `commons-auy` (fonte única de `SemanticNode`) só entra se a `ADR-auth-015`
   resolver o conflito de `no_std`/deps registrado em A0. `trybuild`/`proptest` ficam em
   `dev-dependencies`. Qualquer dependência nova exige justificativa na ADR e passa por
   `cargo deny`/`cargo machete` e `cargo tree`.
5. Fixar MSRV e toolchain: recomendação `rust-version = "1.92"` (alinhada aos crates irmãos) e
   pin exato `1.100.1` em `rust-toolchain.toml` para snapshots `trybuild`; se a MSRV real divergir,
   registrar em `ADR-auth-015` antes de declarar nas quatro superfícies coerentes.
6. Confirmar a resolução de `read_first`: `MODULE.md` lista `[MODULE.md, auth.contract, login.rs,
   login.test, assurance.rs]` como alvo. O primeiro diff cria os arquivos/contrato reais nos
   caminhos fixados pela ADR (ou atualiza a lista via ADR, mantendo ≤ 5 arquivos); um caminho de
   `read_first` que não resolve é falha de `ctx`, não aviso.
7. Registrar que a verificação canônica continua em `cargo run -p auy -- verify module=auth
   --strict`, mas o repositório precisa de um caminho único local enquanto o CLI não existir:
   `./tools/verify.sh --strict`. O script lista `not_run` local com dono e `required_at` e
   imprime gates externos (`external_not_run`: cargo-hack, cargo-audit, fuzz, mutação, Sonar,
   semver) fora do veredito local, nunca inferindo sucesso.

## 2. Estrutura do primeiro commit

```text
auth-auy/
├── Cargo.toml                     # [workspace] virtual, members, resolver = 3, lints, profiles
├── Cargo.lock                     # commitado; CI usa --locked
├── rust-toolchain.toml            # pin 1.100.1 + rustfmt/clippy
├── rustfmt.toml                   # opções estáveis, max_width = 100, Unix
├── clippy.toml                    # msrv, complexidade, tipos/métodos proibidos
├── deny.toml                      # advisory/licença/fonte/wildcard
├── .cargo/config.toml             # nada de registry alternativo; flags reproduzíveis
├── docs/
│   ├── README.md                  # mapa + link para implementation
│   └── implementation/            # este plano
├── tools/
│   ├── verify.sh                  # caminho único; subcomandos e saída estrita
│   ├── check_links.py             # links relativos, sem caminho absoluto
│   ├── check_lints.py             # hash/espelho dos lints do workspace
│   └── check_manifest.py          # MODULE.md e read_first/links
├── .github/workflows/ci.yml       # check, msrv, supply-chain, docs, package
└── crates/auth-auy/
    ├── Cargo.toml                 # [lints] workspace = true; no_std + alloc; default = []
    └── src/lib.rs                 # #![no_std], extern crate alloc; só doc de topo
```

### 2.1 `Cargo.toml` do workspace e do crate

- `[workspace]` com `resolver = "3"`, `members = ["crates/auth-auy"]` e perfis de release com
  `overflow-checks = true`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`.
- `[workspace.package]`: `edition = "2024"`, `rust-version = "1.92"` (ratificar na ADR),
  `license = "MIT OR Apache-2.0"`, e `repository/homepage/documentation` coerentes.
- `[workspace.lints.rust]`: `unsafe_code = "forbid"`, `missing_docs = "warn"`,
  `unused_qualifications = "deny"`, `trivial_casts = "deny"`, `let_underscore_drop = "deny"`,
  `non_ascii_idents = "deny"`.
- `[workspace.lints.clippy]`: `pedantic`, `unwrap_used`, `expect_used`, `panic`, `unreachable`,
  `indexing_slicing`, `arithmetic_side_effects`, `as_conversions`, `print_stdout`,
  `print_stderr`, `exit`, `todo`, `unimplemented`, `dbg_macro`, `wildcard_imports`,
  `allow_attributes_without_reason`, `disallowed_types`, `disallowed_methods`, `future_not_send`
  e `await_holding_lock` com nível `deny` ou `warn` explícito (não deixar lint de segurança como
  default não observado). Cada crate repete `[lints] workspace = true`.
- O crate `crates/auth-auy/Cargo.toml` declara `[lib]`, `#![no_std]` (via `lib.rs`),
  `extern crate alloc`, `[features] default = []` e `std = []`; `no_std` sem `std` continua
  compilando com `cargo check --no-default-features`. `unsafe`/FFI não entram no crate.
- `rustfmt.toml` usa apenas chaves estáveis: `edition = "2024"`, `style_edition = "2024"`,
  `max_width = 100`, `tab_spaces = 4`, `newline_style = "Unix"`, `hex_literal_case = "Lower"`,
  `use_field_init_shorthand = true`, `use_try_shorthand = true`.
- `clippy.toml` fixa `msrv = "1.92"` (coerente com `rust-version` e o job de MSRV), limiares
  de complexidade/argumentos/nesting, e proíbe por lint `HashMap`/`HashSet`/`LinkedList`,
  `SystemTime::now`, `Instant::now`, `std::env::var*`. Testes podem usar `unwrap`/`expect`/
  `panic` apenas conforme política estrita registrada; para `auth-auy`, a preferência é nem em
  teste, usando `?`/`matches!`.
- `deny.toml`: `advisories.yanked = "deny"`, allowlist de licenças copiada do padrão AUY,
  `bans.wildcards = "deny"`, `sources.unknown-registry = "deny"`, `sources.unknown-git = "deny"`.
  Nenhuma dependência nova entra sem licença compatível, advisory limpo e pinagem.

### 2.2 CI e script local

`tools/verify.sh` deve ser o único caminho local para este repositório, com alvos explícitos e
falhas acumuladas (não parar no primeiro erro) e saída JSON opcional em `--json`. O mínimo de
A-1:

| Alvo | Comando/condição | Falha esperada quando mau configurado |
|---|---|---|
| `fmt` | `cargo fmt --all --check` | diff de estilo |
| `lint` | `cargo clippy --workspace --all-targets --all-features -- -D warnings` e o mesmo com `--no-default-features` | warning vira erro |
| `doc` | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked` | link/exemplo/doc ausente |
| `test` | `cargo test --workspace --all-features --locked` e `--no-default-features --locked` | teste/doc-test falho |
| `links` | `python3 tools/check_links.py` | link relativo morto ou caminho absoluto |
| `manifest` | `python3 tools/check_manifest.py` | `MODULE.md` inválido/`read_first` inexistente |
| `instrumentation` | `python3 tools/check_instrumentation.py` | feature `telemetry` ausente/não opcional, subscriber global ou harness sem instrumentação |
| `bench-compile` | `cargo bench --workspace --no-run --locked` | benchmark quebrado/não compilável |
| `deny` | `cargo deny check` | advisory/licença/wildcard/registry proibido |
| `machete` | `cargo machete` | dependência declarada e não usada |
| `features` | `cargo hack check --workspace --each-feature --no-dev-deps` (externo) | feature quebrada isolada |
| `package` | `cargo package --workspace --list`/`--no-verify` quando aplicável | arquivo indesejado no tarball |
| `strict` | promoção de todo aviso/`not_run` local a erro; exit != 0 se faltar ferramenta local exigida | ferramenta ausente local reportada `not_run`; externos em `external_not_run` |

O script inicia sem promoção silenciosa: alvos ainda não aplicáveis (ex.: `package` antes de haver
crate publicável) aparecem em `not_run` com `owner` e `required_at`, nunca em `pass`. Quando o CLI
`auy` existir, o `strict` também chama `cargo run -p auy -- verify module=auth --strict`; se ele
não existir, a linha de comando canônica é documentada como indisponível, com dono `auy-auth`.

CI (`.github/workflows/ci.yml`) mínimo de A-1:

- `check`: `fmt`, `clippy` (com e sem default), `test` (com e sem default), `doc`, `links`,
  `manifest`, `instrumentation`, `bench --no-run`, `package --list`, `--locked`.
- `msrv`: job com toolchain `1.92` executando `cargo build --locked` e `cargo test --lib --locked`.
- `supply-chain`: `cargo deny check`, `cargo audit`, `cargo machete` (ferramentas fixadas).
- `docs`: `check_links.py`, `check_manifest.py`, `check_lints.py`.
- `quality`: `sonar-scanner` com `sonar-project.properties` e quality gate bloqueante no CI
  (token apenas em secret; `SONAR_HOST_URL` em variável). O quality gate é requisito de release;
  sem servidor, o gate reporta `not_run` e não autoriza publicação.
- `miri`/`loom` não são gates padrão do crate sem `unsafe`/primitiva concorrente; se adotados como
  smoke opcional, entram com alvo próprio e não substituem teste comportamental. Fuzz fica em
  workspace excluído e roda em CI contínuo quando existir decodificador/parser (A6).
- Verus é opcional por `project-guidelines/docs/12`; só entra se `ADR` declarar caminho de alta
  criticidade (por exemplo `AmrLedger`/`AuthzPolicy`). Sem ADR, `proof.verus` fica `not_run`, nunca
  verde por omissão.

## 3. Passos executáveis de A-1

1. Criar as ADRs `015`/`016` no mesmo diff do workspace; registrar topologia, MSRV/toolchain,
   `no_std`, futures boxed, crates/features, ordem de publicação e política de exceções.
2. Criar `Cargo.toml` do workspace, `Cargo.lock`, `rust-toolchain.toml` com `1.100.1`,
   `rustfmt.toml`, `clippy.toml`, `deny.toml` e `.cargo/config.toml`.
3. Criar `crates/auth-auy/Cargo.toml` com `[lints] workspace = true`, `default = []`, `std = []`,
   `publish = true` e `src/lib.rs` com `#![no_std]`, `#![forbid(unsafe_code)]` e `extern crate
   alloc;`, apenas documento de topo (sem tipos de domínio).
4. Criar `tools/verify.sh`, `tools/check_links.py`, `tools/check_manifest.py` e
   `tools/check_lints.py` com o contrato de nomes acima; testar intencionalmente um link morto e
   um lint removido para provar que o script acusa falha.
5. Criar `.github/workflows/ci.yml` com os jobs acima; registrar `sonar-project.properties` sem
   token no arquivo.
6. Atualizar `docs/README.md` com este diretório e ajustar `read_first`/`MODULE.md` somente pelo
   diff da ADR de layout; em nenhuma hipótese criar um segundo `MODULE.md` ou front matter em
   docs.
7. Rodar duas vezes, em sequência e sem editar entre elas:

   ```bash
   ./tools/verify.sh --strict
   cargo fmt --all --check
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo clippy --workspace --all-targets --no-default-features -- -D warnings
   cargo test --workspace --all-features --locked
   cargo test --workspace --no-default-features --locked
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
   cargo deny check
   cargo machete
   ```

8. Executar o teste de remoção de A-1: desligar isoladamente cada gate de base (por branch
   descartável/flag interna do script), injetar o erro correspondente (unwrap, `unsafe`,
   advisory/licença sem allowlist, wildcard, link morto, feature quebrada) e verificar que o gate
   acusa. Se um gate não mudar diff/erro/custo, remova-o e registre no ADR.
9. Registrar os números observados (tempo de `verify`, versões de ferramentas, saída de `cargo
   metadata`/`deny`/`package --list`) em `docs/implementation/` sem transformar medição em
   promessa de campanha.

## 4. Provas negativas obrigatórias

- [ ] `unwrap`/`expect`/`panic` em `src` falham `clippy -D warnings`; `unsafe` falha por lint.
- [ ] `HashMap`/`HashSet`, `SystemTime::now`, `Instant::now` e `env::var*` em núcleo falham por
      `clippy.toml`; nenhuma exceção global.
- [ ] `cargo check -p auth-auy --no-default-features` compila em `no_std`; ativar `std` não muda
      o núcleo nem alguma regra.
- [ ] `cargo deny check` falha com licença fora da allowlist/wildcard/registry desconhecido;
      `cargo machete` falha com dependência não usada; `tools/check_links.py` falha com link morto.
- [ ] `tools/verify.sh --strict` falha quando falta ferramenta obrigatória e registra `not_run`
      com dono; tentar chamar `./tools/verify.sh --strict` sem `Cargo.toml` também falha.
- [ ] `read_first` com caminho inexistente falha `check_manifest.py`; `MODULE.md` com campo
      obrigatório ausente falha o mesmo gate.
- [ ] `package --list` não inclui `_ref/`, `docs/ref/` nem `target/` (quando houver package real;
      enquanto não houver, o alvo reporta `not_run`, não `pass`).

## 5. Definition of Done de A-1

- [ ] ADRs `015` e `016` anexadas com decisões de topologia, toolchain/MSRV, features e publish.
- [ ] Workspace e `crates/auth-auy` criados; `[lints] workspace = true` em todo crate; `no_std`
      confirmado com `--no-default-features`.
- [ ] `tools/verify.sh --strict`, `check_links.py`, `check_manifest.py`, `check_lints.py` e CI
      existem; todos os gates de base verdes **duas vezes seguidas**.
- [ ] Todos os passos negativos de §4 foram injetados e acusados; teste de remoção registrado.
- [ ] Nenhuma dependência normal no núcleo no default; `commons-auy` é opcional sob `telemetry`
      (`ADR-auth-021`); `cargo tree -p auth-auy --no-default-features` não lista dependências
      normais (só dev-deps de teste) e `--all-features` adiciona apenas `commons-auy` opcional;
      `cargo package --list` não inclui derivados/estudo.
- [ ] Nenhum `#[allow]` sem `reason`; nenhuma exceção de lint global; `std` opcional não altera
      comportamento de segurança.
- [ ] `docs/README.md` e `MODULE.md` coerentes com os caminhos reais e links verdes; `auth.contract`
      e os demais nomes de `read_first` resolvem (ou a lista atualizada por ADR, ≤ 5 arquivos).
- [ ] Estado honesto publicado: nenhum gate de domínio `auth.*` ainda ativo; todos os comandos
      futuros podem falhar/`not_run` sem serem apresentados como verdes.

## 6. Riscos, mitigação e rollback

| Risco | Mitigação nesta fase |
|---|---|
| Regra de segurança virar apenas documentação | gates de lint/configuração + teste de remoção + CI obrigatório |
| Dependência de protocolo/crypto vazar para o núcleo | `cargo tree`/`boundary.imports` + revisão de `Cargo.toml` no diff + ADR |
| `no_std` quebrar só no consumidor | `--no-default-features` em `check`/`test`/`clippy` e job de features |
| `trybuild` sofrer deriva de compilador | toolchain pinada exata; snapshot revisado em diff |
| `verify` local mascarar ferramenta ausente | `not_run` local com dono; `--strict` nunca converte ausência local em `pass`; externos impressos em `external_not_run` com dono/`required_at` |
| Gate novo sem efeito | teste de remoção obrigatório em cada fase |

**Rollback:** remover o commit de A-1 (workspace, scripts, CI e ADRs de fundação) e retornar ao
estado documental; nenhuma regra de domínio pode depender dele. A fase A0 só começa com A-1
reproduzível a partir do zero em ambiente limpo, duas vezes.
