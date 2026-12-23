# Panorama: como 39 referências tratam autenticação

> **Status: levantamento de estudo, não contrato.** As fontes são clones rasos fixados por commit em
> [`SOURCES.md`](SOURCES.md). As citações valem para os commits capturados.
> Levantamentos por tema: [JOSE](01-jose-jwk-jws.md) · [OAuth2/OIDC](02-oauth-oidc.md) ·
> [servidores de identidade](03-servidores-identidade.md) · [sessão Rust/WebAuthn](04-sessao-rust-webauthn.md) ·
> [aplicações full stack](05-aplicacoes-fullstack.md) · [MFA/step-up/assurance](06-mfa-stepup-assurance.md) ·
> [autorização e risco](07-autorizacao-e-risco.md).

## 1. Método e proveniência

Trinta e nove referências de sete linguagens (Rust, TypeScript, Go, Java, Elixir, Python, PHP),
capturadas em duas ondas: vinte e uma em 2026-12-17 cobrindo JOSE/OAuth2/OIDC/identidade/sessão, e
dezoito em 2026-12-22 cobrindo MFA, step-up, recuperação, risco, identidade e motores de
autorização. A primeira onda foi dividida em cinco fatias exploradas por subagentes; uma amostra de
dez citações foi conferida na fonte e uma estava errada (serialização do estado WebAuthn), corrigida.
A segunda onda foi dividida em quatro fatias (MFA Rust, fatores/identidade, autorização, servidores
MFA) e as sínteses estão nos documentos 06 e 07. O levantamento é leitura estática; nenhuma
biblioteca foi compilada, executada ou auditada.

## 2. O consenso arquitetural

Em linguagens e escalas diferentes, os projetos que envelhecem bem separam **quatro coisas**:

```mermaid
flowchart LR
  P[protocolo: OAuth2/OIDC/JWT/WebAuthn] --> V[verificação: assinatura, issuer, audience, nonce]
  V --> I[identidade verificada: subject, assurance, amr]
  I --> S[sessão: id opaco, revogação, expiração]
  S --> A[autorização: política por requisição no destino]
```

O `auth-auy` já nasce no meio dessa cadeia: possui `VerifiedIdentity`, `Assurance`, a política pura e
as portas de sessão/cofre; não possui protocolo nem criptografia. As referências confirmam essa
fronteira e dão forma aos tipos que faltam.

## 3. Decisões que o contrato deve possuir

| Decisão | Evidência nas referências | Artefato no `auth-auy` |
|---|---|---|
| `state`, `nonce` e verifier PKCE são **capacidades de uso único**, não metadados | verifier não-`Clone` (`_ref/oauth2-rs/oauth2/src/types.rs:417-425`), code por valor (`.../client.rs:811-818`), consumo atômico (`_ref/tabnews/models/activation.js:90-125`) | `LoginAttempt<Started → Exchanged → Verified>`; segundo uso falha |
| Critério de chave é tipado: `kid` + `alg` fixado + `use=sig`, com resultado `Found/NoMatch/Ambiguous` | `kid` sozinho é insuficiente (`_ref/go-jose/jwk.go:951-966`); filtro completo e erro de ambiguidade (`_ref/jose/src/jwks/local.ts`) | tipo de seleção de chave e `AlgorithmAllowList` não vazia |
| Verificação produz **tipo**, nunca `bool` solto | `VerifiedClaims`/ID token tipado (`_ref/openidconnect-rs/src/id_token/mod.rs`); `VerifiedMandate` proposto no desenho de IA | `VerifiedIdentity`, `VerifiedMandate` |
| `Assurance` é **declarada e fechada**; `acr`/`amr` upstream são contexto de auditoria | AAL fechado (`_ref/kratos/identity/credentials.go:37-42`), AMR derivando sessão (`_ref/kratos/session/session.go:243`), ACR arbitrário virando LoA (`_ref/keycloak/.../AcrUtils.java:53-95`) | enum `Assurance` + `amr` tipado; teste `assurance.explicit_per_provider` |
| `subject` é **pseudônimo interno**; o vínculo usa `(provider, subject)` sem expor o subject cru | chaves `provider:subject` (`_ref/kratos/identity/credentials_oidc.go:26-31`), `(providerId, accountId)` (`_ref/better-auth/packages/core/src/db/schema/account.ts:8-20`) | `SubjectId`; `golden.no_raw_subject` |
| A sessão guarda **ID de usuário + época/hash de revogação**, não o token do provedor | `{ user_id, auth_hash }` (`_ref/axum-login/axum-login/src/session.rs:84-130`), hash SHA-256 e comparação constante (`_ref/lucia/code/auth_session.ts:53-58,137-152`) | estado semântico fechado + porta `SessionStore` |
| Rotação de ID no login e invalidação em mismatch | axum-login só cicla quando o hash estava ausente (`.../session.rs:127-128`); ciclo sob lock (`_ref/pow/lib/pow/store/credentials_cache.ex:105-133`) | teste de fixação de sessão |
| Refresh token vive em **cofre server-side**, com rotação e detecção de reuso | tokens em cookie de navegador, mesmo cifrados (`_ref/oauth2-proxy/pkg/sessions/cookie/session_store.go:43-90`); contador de reuso (`_ref/keycloak/.../AuthenticatedClientSessionModel.java:90-110`) | `TokenVault` com `put/get/rotate`, `fake` e `failure` |
| `id_token` **nunca** é credencial de API | oauth2-proxy apelida o mesmo bearer em `AccessToken` e `IDToken` (`_ref/oauth2-proxy/providers/oidc.go:229-230`); next-auth guarda `id_token` na conta | `auth.no_id_token_in_api`; `api.id_token_never_forwarded` |
| Linking de conta só após prova: sessão autenticada ou e-mail verificado do provedor | `allowDangerousEmailAccountLinking` (`_ref/next-auth/.../handle-login.ts:174,237,291`), flags de `better-auth` (`.../link-account.ts:339-352`) | política de linking, não código de protocolo |
| Recuperação é fluxo separado que **revoga sessões** e produz sessão nova | `_ref/kratos` (persister por identidade), reset do tabnews expira sessões (`_ref/tabnews/models/recovery.js:96-105`) | estados `recovery-available` e operação declarada |
| Erro é taxonomia fechada com `claim`/`reason`, sem PII | `ErrorKind` (`_ref/jsonwebtoken/src/errors.rs`), códigos estáveis (`_ref/jose/src/util/errors.ts`) | envelope `code/message/reproduce/hint?/retryable?` |

## 4. O que fica fora do contrato

| Camada | Possui |
|---|---|
| **Adaptador** | execução OAuth2/OIDC/JWT/JWKS/WebAuthn/HTTP/cripto; descoberta; validação de assinatura e claims; hash de senha; atestação |
| **Composition root** | atributos de cookie, store de sessão, chave do cofre, RP ID/origem, entropia/validade do challenge, persistência do estado transitório, redação antes da projeção |
| **Destino da requisição** | autorização concreta por requisição, menor privilégio; sessão e `AuthzPolicy.decide` não concedem acesso |

## 5. Anti-padrões que se repetem

- **Sessão como autoridade:** cookie carregado e tratado como autenticado; revalidação periódica
  (`_ref/oauth2-proxy/pkg/middleware/stored_session.go:130`).
- **Provedor como política:** elevar assurance a partir de `acr`/`amr` fornecidos pelo provedor
  (`_ref/kratos/session/session.go:369-393`, `_ref/keycloak/.../AcrUtils.java:53-95`).
- **Estado stringly/booleano:** `active` booleano, `authMethod` string, `features: string[]` aberto
  (`_ref/kratos/session/persistence.go:48-70`, `_ref/tabnews/models/authorization.js:6-30`).
- **Interruptores de segurança opcionais no caminho do contrato:** `SkipNonce`,
  `insecure_disable_signature_check`
  (`_ref/oauth2-proxy/providers/oidc.go:23`, `_ref/openidconnect-rs/src/verification/mod.rs:670-690`).
- **Confiar no header não verificado:** `alg`/`kid`/`jku`/`jwk`/`x5c` antes da allow-list.
- **Cookie de navegador como cofre:** tokens de acesso/refresh no cliente, ainda que cifrados.
- **Default de visitante autenticado e PII de exemplo** em tipos de auth
  (`_ref/leptos/projects/sso_auth_axum/src/auth.rs:17,109`).
- **`unwrap()` em extractor de segurança** e regra de senha hostil (mínimo 3 caracteres, bloqueio de
  colagem) (`_ref/leptos/projects/login_with_token_csr_only/server/src/application.rs:10`).

## 6. Lacunas e limites

- Nenhuma referência foi executada; o levantamento é leitura estática. Alegações de comportamento
  em runtime continuam `[INFERENCE]` até teste.
- As amostras de JOSE/WebAuthn/OAuth2 vêm majoritariamente de bibliotecas de cliente. Servidor de
  autorização real (keycloak, kratos) foi lido em profundidade menor.
- Serviços públicos de identidade, UCP/AP2, mandates e delegação de agente não foram encontrados como implementação nessas
  referências; o desenho de IA do `auth-auy` segue sem implementação de referência.
- Provedor e navegador reais (SameSite, ITP, rotação de `kid` da Apple) exigem homologação, não
  apenas leitura.

## 7. Próximos passos

1. Transformar as linhas da §3 em `invariants[]` com teste nomeado, como já feito em `MODULE.md`.
2. Escrever as ADRs reservadas que esse levantamento toca: `ADR-auth-002` (pseudônimo),
   `ADR-auth-004` (cofre), `ADR-auth-005` (assurance), `ADR-auth-006` (estado transitório).
3. Decidir o desenho de MFA/step-up/risco/autorização em
   [`../design/04-mfa-assurance-e-liberacao.md`](../design/04-mfa-assurance-e-liberacao.md), com
   destaque para: limite de frescor inclusivo, recovery code não elegível a step-up, assurance
   declarada com fonte, regra de força atual da conta, challenge server-side de uso único e
   `RiskEngine` que só eleva.
4. Criar o primeiro teste vermelho `login.replay_is_rejected` antes de qualquer implementação.
5. Fixar as versões de `openidconnect`, `oauth2`, `axum-login`, `tower-sessions`, `axum-extra`,
   `totp-rs`, `webauthn-rs` e `cedar-policy` por hash/commit quando os adaptadores existirem; hoje
   elas são só nomes.
