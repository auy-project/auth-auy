# A0 — Contrato puro, tipos opacos, erros e semântica

> **Fase:** A0. **Estado:** implementada no workspace (gates locais verdes; evidência manual/CI pendente). **Entrada:** A-1 verde 2×. **Produto:** contrato
> público puro do `auth-auy`, tipos opacos, newtypes validados, enums fechados, envelope de erro
> redigido, projeção de estados de sessão em `SemanticNode` e fixtures de garantia de compilação.
> **Saída:** `tests/ui`/`tests/ui-pass`, `boundary.imports`, `semantic.auth_states_exhaustive`,
> `errors.*`, `docs.links`, `verify --strict` 2×. **Norma:** [`../../MODULE.md`](../../MODULE.md),
> [`../design/00-plano-maia.md`](../design/00-plano-maia.md) e
> [`../design/01-defesa-e-desempenho.md`](../design/01-defesa-e-desempenho.md).

## 1. Objetivo e não-objetivo

Definir a linguagem em que toda autenticação e autorização será expressa antes de implementar
fluxo, política ou adaptador. O consumidor não deve conseguir fabricar um `VerifiedIdentity`,
`VerifiedReceipt`, `VerifiedDelegation` ou `VerifiedMandate` por `Default`, literal de campo
público, `From<String>` ou conversão implícita; deve ver o caminho explícito e a evidência que
cada tipo carrega.

Não entra em A0: validação de protocolo OIDC/OAuth/JWT, HTTP, cookies, criptografia, KDF, tempo de
sistema, RNG, store, tela ou adapter de fator. O núcleo apenas define tipos, portas e regras puras;
adaptadores ficam nas fases A6–A8.

## 2. Pré-requisitos e decisões bloqueantes

1. **`read_first` resolvido.** O primeiro diff de A0 cria os arquivos reais e atualiza
   `MODULE.md` (por ADR de layout, ≤ 5 arquivos). Recomendação de caminhos:
   `crates/auth-auy/auth.contract` (mapa legível do contrato, sem front matter) +
   `crates/auth-auy/src/login.rs` + `crates/auth-auy/src/login.test.rs` +
   `crates/auth-auy/src/assurance.rs`; `MODULE.md` passa a nomear caminhos reais ou mantém nomes
   resolvíveis pelo `ctx`. Um `read_first` inexistente bloqueia o diff.
2. **Semântica compartilhada (`commons-auy`).** O estado de sessão deve viajar no
   `SemanticNode` único de `commons-auy` (`Status::{Locked, Expiring, Expired,
   RecoveryAvailable, LoggedOut}` com `Lang` e projeção); não criar `SemanticNode`, `Status` ou
   projeção `a11y`/`security` paralela no `auth-auy`. Antes de escrever o primeiro código,
   registrar na `ADR-auth-015` a verificação de dependência: `commons-auy 0.1.1` é o provedor
   único da semântica, mas hoje não declara `no_std` e traz `tracing`/`hmac`/`sha2` no grafo.
   Decidir explicitamente entre: (a) mover a projeção semântica para o adaptador/root usando
   `commons_auy`, mantendo o núcleo `no_std` sem dependência; (b) aceitar `commons-auy` no núcleo
   e ajustar/rever a afirmativa `no_std` (com ADR e `cargo tree` registrado); ou (c) obter uma
   variante leve/`no_std` do `commons-auy` por mudança no repositório dono, registrada antes. Não
   duplicar o tipo para contornar o conflito. O teste `semantic.auth_states_exhaustive` deve
   consumir o tipo escolhido sem cópia local.
3. **Fronteira de dependências do núcleo.** `crates/auth-auy` não pode ter dependência normal de
   protocolo/cripto/HTTP/framework: `openidconnect`, `oauth2`, `jsonwebtoken`, `jose`, `oauth`,
   `axum`, `router-auy`, `template-auy`, `html-auy`, `totp-rs`, `webauthn-rs`, `sha2`, `blake3`,
   `ed25519-dalek`, `argon2`, `reqwest`, `tokio`, `serde_json`, `serde`/`serde_derive` no caminho
   de contrato (serialização fica em adaptador). `commons-auy`, se adotado, é a única exceção
   transversal e precisa da decisão do item 2; `trybuild`/`proptest` ficam em `dev-dependencies`.
   O teste `boundary.imports` lê `cargo tree`/manifestos e falha se a allowlist for violada.
4. **Opacidade não é sandbox contra código malicioso no mesmo processo.** `tests/ui` prova que
   campos privados, ausência de `Default`, `From<String>`/`From<&str>` e construtores validados
   impedem construção acidental. O limite de confiança é o adaptador/root auditado que chama o
   construtor explícito; nenhum comentário deve prometer mais do que o compilador de fato garante.

## 3. Arquivos e responsabilidades da fase

```text
crates/auth-auy/
├── auth.contract                 # mapa legível: tipos, donos, invariantes, testes, portas
├── Cargo.toml                    # no_std + alloc; default = []; std opcional
├── src/
    ├── lib.rs                    # #![no_std], docs de topo, reexports mínimos
    ├── contract.rs               # newtypes, enums fechados, identificadores, traits seladas
    ├── error.rs                  # AuthError/ReceiptError e envelope redigido
    ├── semantic.rs               # projeção de sessão em SemanticNode (sem cópia local)
    ├── login.rs                  # tipos base de identidade/login (detalhe em A1/A2)
    ├── login.test.rs             # provas colocalizadas iniciais
    └── assurance.rs              # Assurance/AssuranceLevel/Method base
└── tests/
    ├── ui.rs                     # harness trybuild (compile-fail + pass)
    ├── ui/*.rs + *.stderr        # fixtures negativas
    ├── ui-pass/*.rs              # fixtures positivas equivalentes
    ├── boundary_imports.rs       # árvore/manifestos sem dependência proibida
    └── semantic_exhaustive.rs    # estados, lang e projeções em ProjectionKind::ALL
```

`auth.contract` é documentação de contrato legível (não gera código, não tem front matter, não é
fonte de verdade); `MODULE.md` continua sendo o único manifesto.

## 4. Modelo de tipos e garantias de compilação

### 4.1 Identificadores e newtypes

Criar os newtypes públicos mínimos (nomes finais ratificados na ADR de contrato; não usar `String`
cru no caminho de autorização):

- `SubjectId` — pseudônimo interno opaco; **não** aceita CPF, e-mail ou subject cru do provedor;
  `Debug`/`Display` exibem token genérico ou hash redigido, nunca o valor bruto em log/erro;
  igualdade/hash canônicos; construtor validado a partir do pseudônimo já derivado pelo
  adaptador/root.
- `AgentId`, `OperationId`, `ActionId`, `ResourceRef`, `TenantId`, `ConfirmationId`,
  `DelegationId`, `MandateRef`, `SessionId`, `ChallengeHandle`, `ReceiptId`, `KeyId`,
  `IdempotencyKey` — quando entrarem nas fases A1–A6, todos são newtypes opacos/validados; nenhum
  `From<String>` implícito nem `Default` que fabrique valor vazio.
- Cadeias abertas de protocolo ficam fora do contrato; `ProviderKind` e `AuthenticationMethod` são
  enums fechados. Valor upstream desconhecido vira variante explícita de menor confiança
  (`Unknown`/erro), nunca eleva assurance nem vira string livre no tipo.

### 4.2 Tipos opacos e construtores explícitos

- `VerifiedIdentity`, `Assurance` (+ `AssuranceLevel` e `AssuranceSource`), `AmrLedger`,
  `AccessContext`, `Authority`, `VerifiedDelegation`, `VerifiedMandate`, `SignedReceipt`,
  `VerifiedReceipt` e `StepUpPolicy` têm campos privados; **não** implementam `Default`, `Copy`,
  `From<String>`/`From<&str>`, `TryFrom<String>` implícito nem construtor literal.
- Construtores públicos apenas nomeados e documentados como “resultado de verificação/validação”;
  recebem todos os fatos obrigatórios (ex.: `VerifiedIdentity` exige `ProviderKind`, `SubjectId`,
  `Assurance` com fonte e `AuthenticationMethod` coerente; `Assurance` exige `AssuranceSource`;
  `StepUpPolicy` exige `min_level`, `max_age` e `allowed_methods`).
- `AmrLedger` e `AmrEntry` são ordenados e sem `HashMap`; `Assurance` não é `u8` nu.
  `ChallengeHandle`, `FactorProof` e `SignedReceipt`/`VerifiedReceipt` não carregam segredo,
  chave privada ou payload cru; `Debug` é manual/redigido onde houver estrutura sensível.
- `AuthenticationMethod` só é conhecido por evidência declarada; `Unknown` não conta como fator
  forte nem eleva `AssuranceLevel`.
- Testes de compilação obrigatórios (cada um com `tests/ui-pass` equivalente):
  `ui.identity_not_forgeable.rs`, `ui.assurance_requires_source.rs`,
  `ui.authz_policy_no_default.rs`, `ui.contract_no_raw_actor.rs`,
  `ui.challenge_handle_not_constructible.rs`, `ui.receipt_not_forgeable.rs`,
  `ui.delegation_no_public_fields.rs`. Cada fixture cabeçalho declara `// invariant:` e
  `// expected:`; `.stderr` é revisado, nunca aceito às cegas, e a toolchain pinada evita ruído.
- `tests/ui-pass/minimal_contract.rs` e um doctest mínimo provam o caminho correto. Fixture que
  passa a compilar indevidamente é falha de gate; não se “normaliza” o snapshot para aceitar
  regressão.

### 4.3 Enums fechados e erros

- `ProviderKind`, `AuthenticationMethod`, `AssuranceLevel`, `AssuranceSource`, `ProofPurpose`,
  `Decision`, `DenyReason`, `EffectClass`, `HashAlgorithm`, `SignatureSuiteId`, `TenantScope`,
  `ProjectionKind` (o de `commons-auy`), `SessionStatus`/estado semântico: conjuntos fechados,
  `match` exaustivo, `#[non_exhaustive]` somente onde a ADR de evolução justificar; valor
  desconhecido não recebe fallback permissivo.
- Envelope de erro `AuthError`/`ReceiptError` com `code`, `message`, `reproduce`, `hint?`,
  `retryable?`; `code` estável; `reproduce` aponta comando/caminho existente (ou é explicitamente
  interno no domínio puro); `hint` nunca repete segredo/PII; `Display`/`Debug` redigem campos
  sensíveis; `std` feature adiciona `impl std::error::Error`, sem mudar o resultado de domínio.
- Erros de entrada/estado são valores, não `panic!`/`unwrap`/`expect`; `Result` é o caminho normal;
  não capturar `Err` de store/política para devolver `Permit`. `no_std` usa `core::error::Error`.

### 4.4 Semântica de sessão

- Usar o `SemanticNode` único; os estados de sessão exigidos por `MODULE.md` são `Locked`,
  `Expiring`, `Expired`, `RecoveryAvailable`, `LoggedOut` (além dos estados genéricos já
  existentes), sempre com `Lang` e texto/alternativa acessível; estado não é só cor/ícone/posição.
- Nenhum `security.*`, `a11y.capabilities` ou projeção `a11y` paralela; projeção nova exige braço
  em `ProjectionKind::ALL` no crate dono (`commons-auy`), não cópia em `auth-auy`.
- `semantic.auth_states_exhaustive` itera todos os estados e todas as `ProjectionKind`, verifica
  `lang`, ausência de PII/segredo e determinismo da projeção; um estado novo sem braço falha via
  `match` exaustivo do dono + teste.

## 5. Passos executáveis de A0

1. Confirmar A-1 verde 2× e registrar `commons-auy`/`no_std` na `ADR-auth-015` (decisão
   bloqueante); fixar `read_first` real no mesmo diff.
2. Criar `auth.contract` com listas de tipos, portas, invariantes, testes e fronteira (sem
   duplicar `MODULE.md`; apenas mapa de leitura).
3. Implementar `contract.rs`, `error.rs`, `semantic.rs`, `login.rs` e `assurance.rs` apenas com
   tipos puros, construtores explícitos, enums fechados e reexports mínimos; sem `std::time`,
   `std::env`, `std::collections::HashMap`, I/O, cripto ou `unsafe`.
4. Escrever primeiro os testes negativos/positivos de compilação e `login.test.rs`/testes
   colocalizados de construtores, erros e semântica; observar falha vermelha antes de completar
   os tipos.
5. Escrever `tests/boundary_imports.rs`: inspeciona `Cargo.toml`/`cargo tree` e falha diante de
   dependência proibida, `unsafe`, `HashMap`/tempo/ambiente ou projeção semântica duplicada.
6. Escrever `tests/semantic_exhaustive.rs` e `tests/ui.rs`; rever cada `.stderr` em diff, sem
   caminho absoluto/usuário/hash de ambiente.
7. Atualizar `MODULE.md` (se a lista de contratos públicos mudou; adicionar tipo público exige
   entrada/ADR), `docs/implementation` e docs de uso futuros; nunca editar derivados à mão.
8. Rodar `./tools/verify.sh --strict` duas vezes; depois o teste de remoção de A0 (trocar campo
   privado por público, remover `#[non_exhaustive]`/construtor validado, adicionar `Default`,
   `HashMap`/`SystemTime::now`/dependência proibida, omitir braço semântico) e confirmar que os
   gates acusam. Se um gate não acusar, corrigir o teste/gate antes de avançar.

Comandos mínimos de saída:

```bash
./tools/verify.sh --strict
cargo test -p auth-auy --test ui --features '' --locked
cargo test -p auth-auy --test boundary_imports --locked
cargo test -p auth-auy --test semantic_exhaustive --locked
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --workspace --all-targets --no-default-features -- -D warnings
```

## 6. Definition of Done de A0

- [ ] `auth.contract` e `read_first` reais (≤ 5 arquivos) existem; `check_manifest`/`links` verdes.
- [ ] Todos os tipos/portas/enums públicos de A0 têm dono, construtor/regra de validade e doc;
      nenhum campo de segurança é público; nenhum `Default`/`From<String>`/literal perigoso.
- [ ] Fixtures `tests/ui` e pares `tests/ui-pass` verdes para todas as opacidades e ausência de
      defaults; `.stderr` revisado sem ruído de ambiente.
- [ ] `boundary.imports` verde: sem dependência de protocolo/crypto/HTTP/framework no núcleo;
      `cargo tree -p auth-auy` coerente com a decisão de `commons-auy` registrada na ADR.
- [ ] Erros têm `code/message/reproduce/hint/retryable`, são redigidos e não vazam PII/segredo;
      `Display`/`Debug` têm teste negativo; `std` opcional compila e não altera domínio.
- [ ] `semantic.auth_states_exhaustive` cobre os cinco estados exigidos, `Lang`, todas as
      projeções existentes e ausência de `security.*`/`a11y.*` paralelo.
- [ ] Nenhum `panic`/`unwrap`/`expect`/índice/cast/`unsafe`/`HashMap`/`SystemTime::now`/`env` no
      núcleo; `clippy` com e sem `default` verde 2×.
- [ ] `./tools/verify.sh --strict` verde 2×; teste de remoção de cada gate de A0 registrado.
- [ ] Rollback descrito e executado: remover os arquivos de A0 e voltar ao crate vazio de A-1
      ainda verde 2×.

## 7. Riscos, mitigação e rollback

| Risco | Mitigação | Prova |
|---|---|---|
| Tipo opaco ser fabricado por `Default`/literal/`From` | campos privados + construtor validado + fixtures ui/ui-pass | `tests/ui/*`, `ui-pass/*` |
| Duplicar `SemanticNode`/status e divergir do framework | única fonte `commons-auy`; decisão `no_std` registrada; teste de projeção exaustiva | `semantic.auth_states_exhaustive` |
| PII/segredo em erro/`Debug` | campos redigidos + teste negativo de envelope | `errors.no_secret_in_hint`, `golden.no_raw_subject` (A1) |
| Dependência transversal vazar para o núcleo | allowlist em `boundary.imports`, revisão de `Cargo.toml`, ADR | `boundary.imports`, `cargo tree` |
| Implementação começar antes dos testes vermelhos | ordem obrigatória da §5; harness `trybuild` presente no primeiro diff | gate de fase |

**Rollback:** reverter os arquivos de contrato/testes de A0 e a entrada correspondente em
`MODULE.md`/`read_first`; A-1 continua verde. Nenhum adaptador ou fase seguinte pode ser iniciado
enquanto o contrato de A0 não estiver verde duas vezes.
