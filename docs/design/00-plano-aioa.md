# auth-auy — plano AIOA

**Status: rascunho, não é contrato.** Nenhuma afirmação abaixo é resultado medido; todo comando listado ainda precisa ser executado quando o crate existir. Norma: `AIOA-thesis/AGENTS.md:15`, `AIOA-thesis/AGENTS.md:182-193`, `AIOA-thesis/SKILL.md:14`, `AIOA-thesis/SKILL.md:17-25`.

## 1) Estado e critério de pronto para ser membro AIOA

**Estado hoje:** o diretório contém `MODULE.md`, `README.md` e os desenhos [`00`](00-plano-aioa.md)–[`07`](07-consumo-do-router.md) em `docs/design/`; não há crate, `Cargo.toml`, `src`, contrato, caso de uso, teste, adaptador de cofre, golden, sidecar, índice, ADR ou medição. `MODULE.md` já declara `id: auth`, `token: identity`, `owner: auy-auth`, `summary`, `public`, `data`, `commands`, `read_first` e `invariants` (`AIOA-thesis/SKILL.md:45-97`). Porém `read_first: [MODULE.md, auth.contract, login.rs, login.test, assurance.rs]` nomeia quatro arquivos que não existem; os desenhos `01`–`07` são propostas, não contrato nem prova. Portanto **auth-auy não é módulo AIOA hoje**: é uma proposta de fase de desenho, como diz `README.md:3`.

**O que precisa existir para virar membro:**

- **Unidade e papéis:** um dono (`auy-auth`), um token (`identity`) e uma fronteira (identidade verificada + política de autorização por requisição; `AIOA-thesis/AGENTS.md:30-33`). Contrato, caso de uso, mundo (adaptadores de provedor/cofre) e prova colocalizada, com um verbo por arquivo e teste nomeado por comportamento. `MODULE.md` permanece o único lugar com front matter (`AIOA-thesis/AGENTS.md:33`); proibido `security.*` e `a11y.capabilities` (`AIOA-thesis/AGENTS.md:41`).
- **Oito perguntas em ≤ 5 arquivos:** `MODULE.md`, `auth.contract`, `login.rs`, `login.test`, `assurance.rs` precisam responder entrada pública, operação principal, onde estão os testes, comando que verifica, de quem se depende, os meios de perceber/operar/compreender/verificar, quem é excluído nesta camada e qual é a fronteira de confiança (`AIOA-thesis/AGENTS.md:15-27`). Hoje nenhum desses arquivos além do manifesto existe. **Ponto em aberto:** o cofre de tokens é I/O; se o adaptador precisar de arquivo próprio, `read_first` estoura cinco — resolver no contrato (porta + fake colocalizado) ou abrir pasta com gatilho medido e ADR.
- **Gates:** 14 gates base em ordem fixa, falhas acumuladas (`AIOA-thesis/AGENTS.md:119-128`, `AIOA-thesis/SKILL.md:213-225`), mais `secrets.absent` assim que houver CLI e golden de `auth` (`AIOA-thesis/AGENTS.md:126`), e `semantic.contract`/`semantic.exhaustive`/`evidence.semantic` se a superfície de login for produto. `verify` é o único sinal de pronto; teste verde fora dele é informação (`AIOA-thesis/AGENTS.md:36`). Nenhum gate novo entra sem sinal observável, erro acionável, população beneficiada, teste de remoção e linha de base (`AIOA-thesis/SKILL.md:225`).
- **Golden e orçamentos:** golden e sidecar gerados por `repo gen`, nunca editados à mão, com exatamente oito chaves na ordem fixa e hash real do `.json` (`AIOA-thesis/AGENTS.md:166-170`, `AIOA-thesis/SKILL.md:202-212`). Sem segredo, CPF, e-mail cru, subject cru, timestamp gerado ou id aleatório em golden/ctx (`AIOA-thesis/AGENTS.md:43`, `AIOA-thesis/AGENTS.md:161`). Limites: ≤ 5 arquivos, `ctx --brief` ≤ 12.288 bytes, `ctx` < 1 s, `verify --strict` < 60 s, duas execuções idênticas; três costuras no máximo (`AIOA-thesis/AGENTS.md:70`, `AIOA-thesis/AGENTS.md:174-179`, `AIOA-thesis/SKILL.md:241-255`).
- **ADR:** anexada ao mesmo diff quando houver costura extra (cofre), porta de persistência, mudança de contrato público ou evento, novo gate/padrão, ou afrouxamento de default seguro (`AIOA-thesis/AGENTS.md:79-85`, `AIOA-thesis/SKILL.md:227-239`). IDs de ADR na seção 4 são reservas de nome, não documentos existentes.

## 2) O que precisa ser LEVANTADO

| Item | O que levantar | Onde/por quê |
|---|---|---|
| Dono/token | Confirmar `owner: auy-auth` e a unicidade de `token: identity` no manifesto; nomear humano responsável por config de provedor, rotação de chave Apple e política de CPF | `MODULE.md:2-6`; `token.unique` e `manifest.valid` (`AIOA-thesis/AGENTS.md:120-121`) |
| Operações | Enumeração fechada de verbos: `begin_login`, `exchange_callback`, `verify_identity`, `decide_authz`, `issue_session`, `refresh_tokens`, `logout` (≤ 8 entradas; acima disso exige ADR) | `AIOA-thesis/SKILL.md:246`; cada operação precisa de comando que existe no `reproduce` do erro |
| Portas/costuras | Três costuras padrão: relógio/id, integração intermodular (`audit.identity-verified`, `ui.semantic-status`), uma adicional candidata = `token.store` (`swap|fake|failure`, dono, gatilho, ADR) | `MODULE.md:9-17`; `AIOA-thesis/AGENTS.md:70` |
| Dados e jurisdição | `subject` pseudônimo, `email` verificado, `amr`, `assurance`, estado transitório `state/nonce/verifier`, refresh token cifrado, `CPF` do gov.br; dizer qual dado o módulo possui, qual apenas recebe e qual nunca persist | `MODULE.md:18-20`, `MODULE.md:36-38`; `README.md:21`; `AIOA-thesis/AGENTS.md:40-43` |
| Populações e exclusão | Quem fica de fora: sem conta em provedor, sem acesso a gov.br, usuário de leitor de tela, usuário que cola/preenche automaticamente, usuário com timeout curto de sessão; a resposta precisa alterar `SemanticNode`, `operations` e gerador | `AIOA-thesis/AGENTS.md:22`, `AIOA-thesis/SKILL.md:6`, `AIOA-thesis/SKILL.md:188` |
| Meios de uso | Quais projeções do estado de autenticação existem (semantic/json/summary/trace/visual/voice/cli) e se o campo de credencial pertence a este crate ou à superfície do framework; paste/autofill, teclado, voz | `AIOA-thesis/SKILL.md:166-189`; `AIOA-thesis/AGENTS.md:162` |
| Fronteira de confiança | `iss`, `aud`, `exp`, assinatura, `nonce`, `state` e `amr` são **dados** até o adaptador validar; destino autoriza por requisição; `id_token` nunca vira header de API; redação antes da primeira projeção | `MODULE.md:27-50`; `README.md:9-11`; `AIOA-thesis/AGENTS.md:156-162` |
| Bibliotecas upstream | Versões e hashes/commit de `openidconnect`, `oauth2`, `axum-login`, `tower-sessions`, `axum-extra`; qual biblioteca cobre ES256/Apple `kid`, discovery do Discord, RFC 9207 e PKCE do gov.br; GitHub é OAuth-only | `README.md:5`, `README.md:15-21`; `AIOA-thesis/AGENTS.md:159` |
| Orçamentos | Número real de arquivos abertos, bytes de `ctx --brief`, milissegundos de `ctx`/`verify`, número de costuras e de entradas em `operations` | `AIOA-thesis/SKILL.md:241-248` |
| Consumo do `router-auy` 0.4.0 | Confirmar `Authorizer::decide`, `Authorization`/`Grant`, `Ctx::authorization_context`, `CsrfConfig`/cookies, `ConfirmationLedger::decide_async` e as checagens de `finish()` na versão/tag usada | [`07-consumo-do-router.md`](07-consumo-do-router.md); [`../../../router-auy/MODULE.md`](../../../router-auy/MODULE.md); [`../../../router-auy/docs/adr/0018-autorizacao-assincrona-grant-e-cookies-de-auth.md`](../../../router-auy/docs/adr/0018-autorizacao-assincrona-grant-e-cookies-de-auth.md) |

## 3) O que precisa ser INVESTIGADO

Todas as linhas abaixo são **experimentos planejados**, não conclusões. Registrar antes/depois com comando, `git_sha`, versão pinned e população observada.

| Experimento | Comando / protocolo | Fonte primária | Evidência a registrar (antes → depois) |
|---|---|---|---|
| OIDC vs OAuth-only por provedor | Depois do crate: `cargo tree -p auth-auy`, `cargo nextest run -E 'package(auth-auy)' -- OIDC`; teste de integração com servidor falso de discovery e JWS | Documentos oficiais já linkados em `README.md:17-21` (Google, Apple, GitHub, Discord, gov.br) | Quais afirmações cada biblioteca valida; nenhuma afirmação de superioridade sem teste e fonte |
| GitHub sem `id_token` | Teste `api.id_token_never_forwarded` com callback OAuth2 e revalidação via `/user` | `README.md:19` | Headers emitidos antes/depois da política; lista de escopos e permissões fine-grained |
| `state`/`nonce`/PKCE | Testes `login.replay_is_rejected`, callback com `state` trocado, `nonce` trocado, `verifier` errado, `exp` vencido, `aud` errado | `MODULE.md:30-32`; `README.md:17-21`; `AIOA-thesis/AGENTS.md:162` | Número de callbacks aceitos indevidamente antes e depois do teste; tamanho do cookie transitório |
| gov.br, `amr`/selos e CPF | Fixture com selos de confiabilidade e `amr`; verificar mapeamento para `Assurance` e se CPF aparece em `ctx`/golden/log | `README.md:21`; `AIOA-thesis/AGENTS.md:43` | Tabela de mapeamento e contagem de vazamentos de CPF/subject (deve ser zero, medido) |
| Cofre de tokens | Comparar `fake` vs `failure` do `TokenVault`; injetar falha de cifra/rotação e medir custo em testes, bytes de `ctx` e linhas de contrato | `AIOA-thesis/AGENTS.md:70`, `AIOA-thesis/SKILL.md:45` | Diferença de arquivos abertos, tempo de `verify` e cobertura de falha antes/depois da porta |
| Cookie transitório | Medir limite de tamanho e efeito de `SameSite` em redirect cross-site com navegador real; decidir se `PrivateCookieJar` basta | `README.md:5`; `AIOA-thesis/AGENTS.md:162` | Tamanho do cookie, taxa de retorno ao callback por navegador; protocolo manual com população nomeada |
| Paste/autofill e regras de credencial | Se houver campo local: testar token ≥64 caracteres colado e preenchido automaticamente, dez tentativas, dois meios; se não houver, demonstrar que a superfície é do framework | `AIOA-thesis/AGENTS.md:162`, `AIOA-thesis/SKILL.md:199` | Comportamento observado antes/depois; nenhum resultado afirmado sem execução |
| Estados semânticos | Teste `semantic.auth_states_exhaustive` para `locked`, `expiring`, `expired`, `recovery-available`, `logged-out`; introduzir `kind` novo sem projetor e observar `semantic.exhaustive` | `MODULE.md:45-47`; `AIOA-thesis/SKILL.md:166-189` | Quantos estados tinham `lang`/alternativa antes e depois; saída de teclado/voz/CLI |
| Orçamento e gates | `cargo run -p auy -- ctx module=auth --brief | wc -c`; `/usr/bin/time -f '%e' cargo run -p auy -- verify module=auth --strict` (duas vezes); `./run.sh measure`; remover `secrets.absent` isoladamente e comparar diff/erro/custo | `AIOA-thesis/AGENTS.md:174-179`, `AIOA-thesis/SKILL.md:225` | bytes, segundos, mesmo `golden_sha256`, e o que muda quando o gate sai |

Fontes primárias a fixar por hash/commit antes de qualquer publicação de medição: `AIOA-thesis/AGENTS.md:159`, `AIOA-thesis/SKILL.md:256-275`. `medicoes.jsonl` não mede tokens por decisão correta (`AIOA-thesis/AGENTS.md:179`).

## 4) O que precisa ser DECIDIDO

IDs são reservas; a ADR só existe quando anexada ao diff que implementa a escolha (`AIOA-thesis/SKILL.md:227-239`).

| Decisão | Opções | Recomendação (rascunho) | Dono | Gatilho observável | ID da ADR |
|---|---|---|---|---|---|
| Protocolo por provedor | OIDC completo; OAuth-only + revalidação; híbrido | Google/Gmail, Discord e gov.br OIDC; Apple JWS ES256 por `kid`; GitHub OAuth2 + `/user`; certificado adiado (via gov.br) | auy-auth | Novo provedor, discovery mudou, teste de integração falha | `ADR-auth-001` |
| Derivação de `subject` | `sub` cru; pseudônimo por `issuer+sub` com chave no root | Pseudônimo interno; cru nunca em golden/ctx/log | auy-auth | Teste `golden.no_raw_subject` falha | `ADR-auth-002` |
| Jurisdição do CPF | CPF dentro de `VerifiedIdentity`; CPF só no adaptador gov.br; sem CPF no crate | CPF fica no adaptador/consumidor gov.br; o crate exporta apenas `assurance` | auy-auth + dono humano de privacidade (a nomear) | `gov.br` passa a exigir CPF no contrato; `secrets.absent`/`boundary.data` falha | `ADR-auth-003` |
| Backend do `TokenVault` | Cookie cliente; escrita local no módulo; adaptador cifrado injetado | Adaptador cifrado como costura extra, com `fake` e `failure`; chave no composition root | auy-auth | Segundo consumidor, rotação de chave ou auditoria | `ADR-auth-004` |
| Representação de `assurance` | `amr` cru em `Vec<String>`; enum fechado mapeado no adaptador | Enum fechado `Assurance` + `amr` tipado; selos gov.br mapeados explicitamente | auy-auth | Novo `amr` desconhecido, teste `assurance.explicit_per_provider` falha | `ADR-auth-005` |
| Ligação de `state`/`nonce`/PKCE | `PrivateCookieJar`; sessão servidor; ambos | Cookie apenas para estado transitório; verificação e descarte no caso de uso, uso único | auy-auth | `login.replay_is_rejected` falha; cookie estoura limite | `ADR-auth-006` |
| Onde mora a decisão de autorização | Política pura no crate; política no consumidor; middleware global | `AuthzPolicy` puro no contrato; destino autoriza por requisição | auy-auth | Política passa a depender de dado de outro módulo | `ADR-auth-007` |
| Dono da credencial local | Nenhuma (só provedores); campo na superfície do framework; campo no crate | Nenhum campo de senha neste crate; invariante vale para qualquer superfície que o framework expuser | auy-auth + dono da superfície | Framework adiciona login local | `ADR-auth-008` |
| Conjunto de estados semânticos | Cinco estados atuais; ampliar; deixar aberto | Conjunto fechado com `lang` e alternativas; estado novo exige projetor | auy-auth | `semantic.exhaustive` falha | `ADR-auth-009` |
| Composição de `read_first` | Cinco arquivos atuais; fundir cofre no contrato; abrir `adapters/` | Manter cinco; porta do cofre no contrato e fake em `login.test` | auy-auth | `ctx` abre sexto arquivo ou > 12.288 bytes | `ADR-auth-010` |
| Gate específico de auth | Nenhum; gate novo de replay/assurance | Nenhum antes do teste de remoção provar sinal, erro e população | auy-auth | Falha observada não coberta pelos 14 gates base | `ADR-auth-011` |
| Certificado digital nativo | X.509 no crate; adaptador próprio; apenas via gov.br | Adiado: via gov.br primeiro; nativo só com consumidor real e ADR | auy-auth + dono de PKI (a nomear) | Consumidor exige certificado fora do gov.br ou gov.br não expõe o selo necessário | `ADR-auth-012` |
| Semântica de e-mail verificado | `email` cru; `VerifiedEmail` só com `email_verified`; domínio como identidade | `VerifiedEmail` só com `email_verified`; domínio é política; relay da Apple não é identidade | auy-auth | `identity.email_requires_verified_claim` falha | `ADR-auth-013` |
| Integração web no root | Sessão/cookies no crate; baseline no root/adaptador; sem baseline | Cookies/sessão/redirects/CSRF/CORS/headers/UI no root e adaptadores, seguindo [`06`](06-integracao-web-e-empacotamento.md); o consumo concreto no `router-auy` 0.4.0 (`Authorizer::decide`, `Authorization`/`Grant`, `ConfirmationLedger`, cookies/CSRF) segue [`07`](07-consumo-do-router.md); núcleo continua puro | auy-auth + dono da superfície | Novos headers/fluxos ou teste de navegador/SRI/CSRF falhando | `ADR-auth-014` |
| Portas assíncronas e `no_std` | `async-trait` no núcleo; futures boxed no contrato; `std` obrigatório | `no_std + alloc` proposto com `std` opcional; portas async via `Pin<Box<dyn Future + Send + '_>>`; verificação de API pública em `tests/ui` | auy-auth | `cargo tree` entra runtime; teste `ui`/`no-default-features` falha | `ADR-auth-015` |
| Layout de crates, features e publicação | Um crate com tudo; workspace núcleo + adaptadores; facade sem features | Workspace com núcleo + adaptadores opcionais (`mfa-totp`, `mfa-webauthn`, `mfa-recovery-codes`, `action-receipts*`); `default=[]`; publicação leaf→root e Cargo.lock no CI | auy-auth | `cargo package` inclui `_ref/`/dados; feature não é aditiva; publicação de adaptador quebra núcleo | `ADR-auth-016` |

## 5) Rascunho inicial do contrato

Sem implementação: isto é forma proposta, não API publicada.

```rust
// contrato público — sem I/O, sem framework, sem crypto própria
enum ProviderKind { Google, Apple, GitHub, Discord, GovBr }
enum Protocol { Oidc, OauthOnly, AppleJws }
struct ProviderConfig { kind: ProviderKind, protocol: Protocol, issuer: Issuer, scopes: ScopeSet }

trait Provider {
    fn config(&self) -> &ProviderConfig;
    // valida iss/aud/exp/assinatura/nonce conforme o protocolo; sem rede aqui
    fn verify(&self, assertions: Assertions, policy: &VerificationPolicy)
        -> Result<VerifiedClaims, AuthError>;
}

struct LoginAttempt<Phase> { /* state, nonce, pkce_verifier: privados, ligados à sessão */ }
struct Started; struct Exchanged;
struct Callback { code: AuthorizationCode, state: State, /* ... */ }

fn begin_login(cfg: &ProviderConfig, ports: &AuthPorts) -> LoginAttempt<Started>;
fn exchange_callback(a: LoginAttempt<Started>, cb: Callback, ports: &AuthPorts)
    -> Result<LoginAttempt<Exchanged>, AuthError>; // consome o estado: segundo uso falha
fn verify_identity(a: LoginAttempt<Exchanged>, ports: &AuthPorts)
    -> Result<VerifiedIdentity, AuthError>;

struct VerifiedIdentity {
    provider: ProviderKind,
    subject: SubjectId,             // pseudônimo interno
    email: Option<VerifiedEmail>,
    assurance: Assurance,           // explícito; nunca inferido de sessão
    amr: Vec<AuthenticationMethod>, // fechado por adaptador
}

trait TokenVault { // costura extra candidata; chave vem do root
    fn put_refresh(&self, subject: &SubjectId, token: Ciphertext) -> Result<(), AuthError>;
    fn get_refresh(&self, subject: &SubjectId) -> Result<Option<Ciphertext>, AuthError>;
    fn rotate(&self, subject: &SubjectId) -> Result<(), AuthError>;
}

trait AuthzPolicy {
    fn decide(&self, id: &VerifiedIdentity, action: Action) -> Decision; // proposta; destino autoriza
}

struct AuthPorts { clock: Clock, ids: IdGen, vault: TokenVault, /* integração intermodular */ }
```

**Invariantes propostas** (devem virar `invariants[]` com teste nomeado): `auth.verify.always` → `login.verified_identity_requires_valid_token`; `auth.flow.single_use` → `login.replay_is_rejected`; `auth.no_id_token_in_api` → `api.id_token_never_forwarded`; `auth.subject.pseudonymous` → `golden.no_raw_subject`; `auth.assurance.declared` → `assurance.explicit_per_provider`; `auth.no_crypto_owned` → `boundary.imports`; `auth.status.semantic` → `semantic.auth_states_exhaustive`; `auth.no_password_hostile_rules` → `auth.usable_credentials`. Regra de pasta plana: `api/`, `adapters/`, `tests/` só com gatilho observado e ADR (`AIOA-thesis/SKILL.md:27-43`).

**Envelope de erro** — todo erro devolvido ao chamador (`AIOA-thesis/AGENTS.md:38`, `AIOA-thesis/SKILL.md:137-155`):

```json
{"code":"auth.invalid_assertion","message":"Afirmações do provedor não validadas.","reproduce":"cargo run -p auy -- run op=verify_identity --dry-run","hint":"Verifique iss, aud, exp e nonce no adaptador; não reenvie o token.","retryable":false}
```

Outros códigos reservados: `auth.replayed_flow` (`4`), `auth.unsupported_provider` (`2`, com opções válidas), `auth.vault_unavailable` (`5`), `auth.assurance_unknown` (`8`). `stdout` é dado; `stderr` é log. Erro nunca repete valor sensível na dica (`AIOA-thesis/SKILL.md:198`).

**Estados semânticos** — semantic é a base; nenhum estado apenas cor/ícone/posição (`AIOA-thesis/AGENTS.md:150-154`):

```json
{"id":"auth.session.status","name":"Estado da sessão","nature":"status","value":"locked","lang":"pt-BR","status":"locked","alternative":[{"media":"text","kind":"description","text":"Sessão bloqueada; use outro meio de acesso","lang":"pt-BR"}]}
```

Conjunto fechado de `status`: `locked`, `expiring`, `expired`, `recovery-available`, `logged-out` (mais `idle`/`saved` quando a superfície exigir). Sem `a11y.*` ou `security.*`.

**Golden proposto** — `golden/auth/verify-identity.json`: provedor, `assurance`, `amr` e `status`, com subject/email/CPF/token redatados como `<redacted:credential>`; sidecar `.meta.json` com as oito chaves em ordem fixa (`format`, `generator`, `module`, `verb`, `contract_schema`, `input_fingerprint`, `marker`, `golden_sha256`). Derivado: `repo gen` produz, `repo gen --check` compara; nunca editar à mão (`AIOA-thesis/AGENTS.md:35`, `AIOA-thesis/AGENTS.md:166-170`).

## 6) Prova

Comandos a executar; **nenhum está verde hoje**.

| O que provar | Comando | Critério |
|---|---|---|
| Testes colocalizados | `cargo nextest run -E 'package(auth-auy)'` | Nomes de comportamento; segundos; base vermelha corrigida antes de nova regra (`AIOA-thesis/AGENTS.md:76-81`) |
| Gate único de pronto | `cargo run -p auy -- verify module=auth --strict` duas vezes seguidas | Verde nas duas, mesmos golden e relatório acumulado, ordem fixa de gates; < 60 s (`AIOA-thesis/AGENTS.md:36`, `AIOA-thesis/AGENTS.md:83`) |
| Orçamento de contexto | `cargo run -p auy -- ctx module=auth --brief | wc -c` e contagem de arquivos abertos | ≤ 12.288 bytes, ≤ 5 arquivos, termina em `repo verify module=auth` (`AIOA-thesis/AGENTS.md:15`, `AIOA-thesis/AGENTS.md:175`) |
| Golden determinístico | `repo gen --check` + comparar `golden_sha256` entre duas execuções | Byte-idêntico; sem PII/CPF/token; sidecar com 8 chaves na ordem (`AIOA-thesis/AGENTS.md:166-179`) |
| Teste de remoção de gate | Desligar `secrets.absent`, e cada gate tocado, isoladamente; repetir teste e diff | Se nada muda em diff/erro/custo, remover gate (`AIOA-thesis/AGENTS.md:37`, `AIOA-thesis/AGENTS.md:86`) |
| ADR no diff | `git diff --name-only` no mesmo commit da mudança | Toda ADR das seções 1 e 4 disparada está no diff; `verify.only_gate` (`AIOA-thesis/SKILL.md:227-239`) |
| Medição real | `./run.sh measure` e `cd tese/exemplos && ./medir.sh` | Proveniência: instrumento, `git_sha`, população; sem publicar token/decisão correta a partir de `medicoes.jsonl` (`AIOA-thesis/AGENTS.md:179`, `AIOA-thesis/SKILL.md:256-275`) |

## 7) Limites honestos

- A tese prova **forma**, não correção de domínio, resistência a ataque real, conformidade gov.br/LGPD nem uso real por todas as populações (`AIOA-thesis/SKILL.md:6`, `AIOA-thesis/AGENTS.md:193-195`). Nenhum desses selos é reivindicado aqui.
- Não há código, teste, golden ou medição neste diretório: todos os "deve" acima são hipóteses até execução.
- A escolha de `openidconnect`/`oauth2`/`axum-login`/`tower-sessions` e a correção das implementações upstream não foram auditadas; precisam de versão fixada por hash/commit e revisão humana (`AIOA-thesis/AGENTS.md:159`).
- `manifestsHash` prova frescor do índice, não integridade adversária (`AIOA-thesis/AGENTS.md:159`).
- `state`/`nonce`/PKCE e `SameSite` dependem de comportamento real de navegador e provedor; experimentos locais com servidor falso não substituem homologação com Google/Apple/GitHub/Discord/gov.br.
- CPF e nível de assurance em gov.br exigem decisão jurídica/privacidade humana; o enum local não prova equivalência com selos oficiais.
- Leitura por NVDA/VoiceOver/TalkBack, teclado alternativo, ampliador e pessoas reais continua necessária; gate `semantic.exhaustive` verde não prova acessibilidade real (`AIOA-thesis/SKILL.md:188-189`).
- Sem medição `agent-measure/1` com contador de tokens e verificador externo, nada aqui afirma custo em tokens ou decisões corretas (`AIOA-thesis/AGENTS.md:179`).
- Certificado digital não está integrado: a decisão é adiada com gatilho em [`03-provedores-e-meios.md`](03-provedores-e-meios.md); nenhuma prova de X.509, revogação ou mTLS é reivindicada.

## 8) Próximo comando e definição de pronto

**Próximo comando:** `cargo run -p auy -- ctx module=auth --brief` (espera-se falhar: os arquivos de `read_first` não existem). Se falhar, corrigir a base antes de qualquer comportamento novo (`AIOA-thesis/AGENTS.md:77`). Em seguida escrever o teste vermelho `login.replay_is_rejected`, decidir `ADR-auth-002` e `ADR-auth-004` no mesmo diff, e só então implementar o mínimo.

**Definição de pronto:** agente sem memória responde as oito perguntas em até cinco arquivos; `cargo run -p auy -- verify module=auth --strict` verde duas vezes seguidas com o mesmo golden; cada camada tocada respondeu quem fica de fora e isso alterou contrato e gerador; todas as fronteiras de porta/evento/tabela/comando consequente estão em `invariants[]` ou ADR no diff; nenhuma ferramenta aberta no registro de funções; `secrets.absent` passa com CLI e golden; índice e golden gerados; medição publicada vem de execução real com proveniência (`AIOA-thesis/AGENTS.md:184-193`, `AIOA-thesis/SKILL.md:276-293`).
