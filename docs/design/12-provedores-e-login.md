# A1 — Provedores como política, login e identidade verificada

> **Fase:** A1. **Estado:** implementada no workspace (gates locais verdes; evidência manual/CI pendente). **Entrada:** A0 verde 2×. **Produto:** `ProviderKind`
> fechado, política de provedor, fluxo de login puro com `state`/`nonce`/PKCE single-use,
> `VerifiedIdentity`/`VerifiedEmail`, subject pseudônimo, `Assurance` declarada e testes
> colocalizados. **Saída:** provas de identidade/login do núcleo + `provider.config_only` +
> `identity.email_requires_verified_claim` + `golden.no_raw_subject` + `verify --strict` 2×.
> **Norma:** [`../../MODULE.md`](../../MODULE.md) e [`../design/03-provedores-e-meios.md`](../design/03-provedores-e-meios.md).

## 1. Escopo e fronteira

O `auth-auy` **não implementa OIDC/OAuth2/JWT/JWKS/HTTP nem o protocolo de um provedor**. A
validação criptográfica e o transporte ficam no adaptador/root (fase A8), que usa as bibliotecas
adequadas (`openidconnect`, `oauth2`) e é homologado manualmente. O núcleo possui:

- `ProviderKind` fechado e política de provedor; Gmail é configuração/domínio da conta Google,
  não provedor; GitHub é OAuth-only + `/user`; Apple tem e-mail relay e não fornece `amr`
  utilizável.
- `AuthFlow`/tipos de tentativa de login puros: estados de início, callback, conclusão e
  cancelamento; `state`, `nonce` e verifier PKCE são handles opacos de uso único, ligados à
  tentativa/sessão pelo adaptador; replay/consumo repetido falha.
- `VerifiedIdentity` e `VerifiedEmail` opacos, com construtores explícitos que exigem todos os
  fatos verificados e nunca são criados por `Default`, literal ou `From<String>`.
- `SubjectId` pseudônimo interno: o adaptador/root deriva o pseudônimo do subject do provedor
  usando chave/segredo fora do crate; o subject cru, CPF e e-mail não entram em golden, `ctx`,
  log ou dica.
- `Assurance`/`AssuranceLevel`/`AssuranceSource` são declarados por política/provedor; presença
  de sessão, `amr` desconhecido ou texto de token nunca eleva o nível.
- A validação de protocolo propriamente dita (`iss`, `aud`, `exp`/`nbf`, assinatura, `nonce`,
  `state`, PKCE S256, `redirect_uri` exato, `kid`/JWKS, `iss` RFC 9207, discovery/JWKS pinados,
  SSRF/DNS rebinding, limites/timeout, `form_post` binding, ausência de código em log/Referer)
  fica no adaptador/root e é provada em A8 com dublês determinísticos + homologação manual.

## 2. Modelo puro de A1

### 2.1 Provedores e política

- `ProviderKind` fechado: `Local`, `Google`, `Apple`, `GitHub`, `Discord` (mais `Unknown` de
  menor confiança apenas se a ADR de evolução exigir compatibilidade). Não existe `Gmail`.
- Tabela de política por provedor no núcleo: capacidades declaradas (`Oidc`, `OAuthOnly`), se
  emite `id_token` (nunca autoriza API), se fornece `VerifiedEmail` (somente com
  `email_verified`), se fornece `amr`/selos, assurance máxima declarada, requisitos de
  `nonce`/`state`/PKCE e restrições de domínio (`hd`/allowlist) como **política**, não como
  validação de protocolo.
- Provedor novo é: entrada no enum fechado + configuração no root + golden de
  `VerifiedIdentity`/política + ADR se mudar API pública; nunca um módulo de protocolo novo no
  crate. `tests/provider.rs` gera golden com dummy `SubjectId` e afirma que não existe variante
  `Gmail` nem lógica de issuer/HTTP no crate.
- Certificado ICP-Brasil não entra: permanece fora do contrato até ADR própria; lacunas,
  requisitos de certificado e disponibilidade em `docs/design/08-certificado-digital-icp-e-disponibilidade.md`.

### 2.2 Fluxo de login single-use

- `AuthFlow` é uma máquina de estados pura; entradas são dados confiáveis fornecidos pelo
  adaptador (handles de `state`/`nonce`/verifier PKCE/desafio) e um resultado de provedor já
  verificado; relógio/expiração vêm de `Clock` injetado ou de `Timestamp` fornecido, nunca de
  `SystemTime::now`.
- Operações: iniciar tentativa, receber callback, concluir com `VerifiedIdentity`, abortar/expirar;
  cada handle (`state`, `nonce`, PKCE verifier, código) é **consumido uma única vez** mesmo sob
  chamadas concorrentes no adaptador; segunda tentativa devolve erro tipado
  (`auth.flow.single_use`), não reutiliza estado.
- `AuthFlow` não guarda segredo em `Debug`; não implanta store; a persistência/binding ao
  navegador/sessão é porta do adaptador/root (fase A8). A fase A1 prova a semântica de consumo com
  estado em memória do teste (dublê) e compile-fail contra construção direta.
- Falha fechada: callback sem `state`/nonce/PKCE correspondente, desafio expirado, tentativa
  cancelada, replay ou provider mismatch não produz `VerifiedIdentity`; não existe caminho
  “pular verificação” público.

### 2.3 Identidade verificada

- `VerifiedIdentity { provider, subject, email?, assurance, amr, ... }` com campos privados;
  somente o fluxo/adaptador aprovado o constrói. Não carrega `id_token`, `access_token`,
  `refresh_token`, CPF, claims brutas ou payload do provedor.
- `VerifiedEmail` só existe quando a evidência de `email_verified` é verdadeira; e-mail relay da
  Apple continua e-mail, não identidade; domínio de e-mail não vira identidade nem provedor.
- `auth_method`/`amr` usa `AuthenticationMethod` fechado; valor upstream desconhecido vira
  `Unknown` (não eleva assurance) e pode ser registrado apenas em auditoria mínima do root.
- `SubjectId` é pseudônimo; não há `Display` com subject cru, e-mail/CPF em golden; teste
  `golden.no_raw_subject` usa fixture com subject sentinela e verifica ausência byte a byte em
  golden/erro/`Debug`/projeção.
- `Assurance` é declarada no contrato/adaptador com `AssuranceSource` explícita; a fase A1 fornece
  o tipo e a política de provedor, a semântica completa de elevação fica em A2.

## 3. Passos executáveis de A1

1. Confirmar A0 verde 2× e reler [`../design/03-provedores-e-meios.md`](../design/03-provedores-e-meios.md);
   registrar na ADR de contrato qualquer nome/assinatura público que ainda não esteja no
   `MODULE.md`.
2. Escrever primeiro os testes vermelhos em `crates/auth-auy/src/login.test.rs`,
   `tests/provider.rs`, `tests/golden_no_raw_subject.rs` e fixtures `tests/ui` de opacidade; os
   testes que dependem de validação de protocolo real ficam marcados para A8 e não são simulados
   no núcleo.
3. Implementar `ProviderKind`, política de provedor, `VerifiedIdentity`, `VerifiedEmail`,
   `SubjectId` e helpers puros em `login.rs`/`assurance.rs` sem I/O/crypto.
4. Implementar `AuthFlow` e handles opacos com consumo single-use; cobrir replay, expiração,
   provider mismatch, cancelamento e tentativa concorrente no dublê; não usar `HashMap`/tempo
   global.
5. Criar golden de `VerifiedIdentity` com subject pseudônimo e fixture de erro; rodar
   `golden.no_raw_subject`, `identity.email_requires_verified_claim`,
   `assurance.explicit_per_provider` e `provider.config_only` (árvore sem protocolo/provedor).
   Provar que `VerifiedIdentity` só sai de fluxo concluído com resultado verificado; o nome de
   invariante `login.verified_identity_requires_valid_token` só fecha em A8 com a validação real
   de token, nunca por um teste de dublê em A1.
6. Registrar em `auth.contract`/`MODULE.md` as portas e invariantes; atualizar docs de uso quando
   houver API pública (A9 consolida `USAGE`).
7. Rodar `./tools/verify.sh --strict` duas vezes; em seguida, teste de remoção de A1: remover
   consumo single-use, permitir `VerifiedEmail` sem `email_verified`, trocar `ProviderKind` por
   string aberta, colocar subject cru em `Debug`/golden ou adicionar dependência de protocolo ao
   núcleo; cada mutação deve produzir teste/gate vermelho. Sem isso, corrigir os testes.
8. Atualizar `auth.contract` com a lista de testes A1 e o estado; nenhuma afirmação de
   homologação de provedor real (fica em A8/A9 manual).

## 4. Provas mínimas e onde fecham

| Prova | Onde nasce | O que precisa falhar (negativo) |
|---|---|---|
| `provider.config_only` | A1 (`cargo tree`/manifesto) | dependência `openidconnect`/`oauth2`/HTTP no núcleo |
| `login.verified_identity_requires_valid_token` | A8 (protocolo real; A1 só prova saída de fluxo concluído) | identidade construída sem resultado/token verificado |
| `login.replay_is_rejected` | A1 (fluxo single-use) + A8 (cookie/state store) | reutilizar `state`/`nonce`/PKCE/código |
| `identity.email_requires_verified_claim` | A1 | `email_verified=false`/ausente gera `VerifiedEmail` |
| `assurance.explicit_per_provider` | A1 + A2 | assurance inferida de sessão/amr/token |
| `golden.no_raw_subject` | A1 | subject/e-mail/CPF aparece em golden/erro/`Debug` |
| `login.issue_validation`, `login.alg_allowlist`, `login.response_iss_bound`, `login.discovery_pinned`, `login.ssrf_rejected`, `login.pkce_required`, `login.state_binding`, `login.redirect_uri_exact`, `login.return_to_allowlist`, `login.no_code_in_log_or_referrer`, `login.form_post_state_binding` | A8/root (protocolo) | cada validação ausente ou substituída por texto do request |
| `api.id_token_never_forwarded` | A8/root | `id_token` em header/API |

As provas de protocolo marcadas A8 são requisitos de saída de A8; A1 não pode declará-las
“verdes” por teste de dublê que não exercite a verificação real. O dublê de A1 prova apenas a
regra pura do fluxo e a opacidade dos tipos.

## 5. Definition of Done de A1

- [ ] `ProviderKind`/política fechados; Gmail não é provedor; governança de Apple/GitHub/Discord
      refletida em testes/golden; certificado ICP-Brasil fora do contrato.
- [ ] `VerifiedIdentity`/`VerifiedEmail`/`SubjectId` opacos; nenhuma construção por `Default`,
      literal, `From<String>` ou resultado de provedor não verificado; fixtures ui/ui-pass verdes.
- [ ] `AuthFlow` single-use com `state`/`nonce`/PKCE; replay, expiração, mismatch e cancelamento
      negam; nenhum relógio/RNG/armazenamento global no núcleo.
- [ ] Provedor novo apenas via enum+política+golden+ADR; `provider.config_only` e `cargo tree`
      sem protocolo/HTTP/cripto no núcleo.
- [ ] Golden e erros sem subject/e-mail/CPF/token; `golden.no_raw_subject` e redação de `Debug`
      provadas; `auth.email.verified` e `assurance.declared` cobertos.
- [ ] `login.test.rs` colocalizado, `tests/ui`/`ui-pass` e testes de integração verdes;
      `./tools/verify.sh --strict` 2×; teste de remoção registrado.
- [ ] `auth.contract`, `MODULE.md` (se contrato mudou), docs/design de leitura e estado de
      homologação manual atualizados; nenhuma alegação de provedor homologado.
- [ ] Rollback: remover código A1 e manter A0 verde 2×.

## 6. Riscos, mitigação e rollback

| Risco | Mitigação |
|---|---|
| Confundir dublê de fluxo com validação OIDC real | separar provas de núcleo (A1) de protocolo/root (A8); homologação manual em A9 |
| Subject/CPF/e-mail vazar em log/golden/erro | pseudônimo opaco, `Debug` redigido, fixture sentinela, revisão de golden em diff |
| Provedor novo trazer protocolo para o crate | enum/política/golden; `provider.config_only` e allowlist de dependência falham |
| `state`/`nonce`/PKCE reutilizado após callback | handles opacos consumidos atomicamente no adaptador; teste de replay único; binding de sessão em A8 |
| Email não verificado virar identidade | `VerifiedEmail` só via evidência booleana verificada; teste negativo |
| Assurance inferida de `amr`/sessão | `AssuranceSource` obrigatória; teste `assurance.explicit_per_provider` |

**Rollback:** reverter os diffs de A1 (tipos de login/provedor, testes e golden) mantendo A0
intacto; nenhum adaptador/root deve depender de A1 antes do aceite. A2 só inicia após A1 verde
2× e revisão de que nenhum teste de protocolo foi declarado verde indevidamente.
