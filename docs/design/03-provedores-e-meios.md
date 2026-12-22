# auth-auy — provedores e meios de autenticação

> **Atualização (2026-12-22):** provedores de referência OIDC/OAuth2 foram implementados no
> harness (`publish = false`) e o núcleo cobre `AuthFlow`/`ProviderKind`; homologação real dos
> provedores segue `manual pendente`. O texto abaixo preserva o desenho de origem; estado atual em
> [`../usage/02-login-e-identidade.md`](../usage/02-login-e-identidade.md).

> **Estado:** proposta de desenho. Não é contrato, não ativa gate, não autoriza release.
> **Norma:** [`../../MODULE.md`](../../MODULE.md), `MAIA-manifest/manifesto/` (03, 07, 23) e
> `project-guidelines/docs/06-superficie-publica.md`; em divergência, o manifesto prevalece.
> **Referências de estudo:** [`../ref/00-panorama.md`](../ref/00-panorama.md).
> **Integração de borda:** cookies, headers, redirects, CSRF, UI e HTTP em
> [`06-integracao-web-e-empacotamento.md`](06-integracao-web-e-empacotamento.md); consumo e
> expectativas do `router-auy` 0.5.0 em [`07-consumo-do-router.md`](07-consumo-do-router.md).

## 1. Regra organizadora

> **Provedor é política, não protocolo.** O contrato nomeia o provedor e o resultado esperado; o
> adaptador valida a asserção; o destino autoriza a requisição.

Um provedor novo é configuração (issuer, JWKS, escopos, capacidade OIDC/OAuth-only) mais um golden de
`VerifiedIdentity`. Nenhum protocolo de provedor entra no crate. A única família de protocolo nova
considerada até agora é certificado digital, e ela está **adiada** (§4).

## 2. Matriz de provedores e meios

Nenhuma linha está implementada. A coluna "assurance" descreve a política a declarar, não um valor
medido.

| Provedor/meio | Protocolo (adaptador) | Validação obrigatória | Projeção no contrato | Assurance | Estado |
|---|---|---|---|---|---|
| Google / Gmail | OIDC via `openidconnect` (code + PKCE S256) | `iss`, `aud`, `exp`/`nbf`, assinatura, `nonce`, `state`, `redirect_uri` exato; `iss` de resposta RFC 9207 quando suportado; `email_verified`; `hd` quando houver restrição de domínio | `ProviderKind::Google`, `VerifiedEmail`, `amr` | declarada por política | planejado |
| Apple | OIDC/JWS ES256 por `kid` (code + PKCE S256; `form_post` quando aplicável) | `iss`, `aud`, `exp`, `nonce`, `state`, `redirect_uri` exato; `kid`; `client_secret` JWT curto do root; `iss` de resposta RFC 9207 quando suportado | `ProviderKind::Apple`, `VerifiedEmail` (pode ser relay), `amr` | declarada; a Apple não fornece `amr` utilizável | planejado |
| gov.br | OIDC + PKCE S256 | `iss`, `aud`, `exp`/`nbf`, assinatura, `nonce`, `state`, `redirect_uri` exato; `iss` de resposta RFC 9207 quando suportado; selos/`amr` conforme o roteiro | `ProviderKind::GovBr`, `Assurance`, `amr` | mapeada dos selos, explicitamente | planejado |
| GitHub | OAuth2 puro + `/user` (code + PKCE S256) | `state`, `redirect_uri` exato, PKCE S256; `/user` só revalida atributos | `ProviderKind::GitHub`, subject | declarada (OAuth-only) | planejado |
| Discord | OIDC discovery + `iss` RFC 9207 | `iss`, `aud`, `exp`/`nbf`, assinatura, `nonce`, `state`, `redirect_uri` exato; `iss` de resposta RFC 9207 | `ProviderKind::Discord` | declarada | planejado |
| Certificado digital ICP-Brasil | X.509/CMS/mTLS — nenhum no crate | cadeia, revogação, política OID, validade | não existe hoje | não se aplica | **adiado** (§4) |

Notas:

- **Gmail não é provedor.** É a mesma conta Google. Restringir a `@gmail.com` é predicado de política
  sobre o e-mail verificado, não um `ProviderKind` novo. Gmail como transporte de e-mail (SMTP/API)
  é adaptador do mundo, não identidade, e não entra neste contrato.
- **Apple** entrega e-mail de relay e não entrega `amr` utilizável; assurance é declarada, nunca
  inferida da presença do token.
- **gov.br** é a via pela qual usuários de certificado digital já entram hoje.
- **FedCM** é adaptador opcional/futuro para provedores compatíveis: media o fluxo no navegador,
  reduz dependência de third-party cookies e deve continuar sendo `ProviderKind` + configuração,
  sem protocolo no crate. Só entra com ADR, feature e teste de fallback.
- **Callback `form_post` (Apple):** o cookie de estado `SameSite=Lax` não acompanha POST
  cross-site; o adaptador deve preferir `response_mode=query` quando aplicável ou seguir o
  desenho explícito de `SameSite=None; Secure`/store single-use e teste com third-party cookies
  bloqueados em [`06:1.1`](06-integracao-web-e-empacotamento.md). Sem binding seguro ao navegador,
  o callback falha fechado — não trocar state por confiança no POST.

## 3. Requisitos comuns

| # | Requisito | Onde cai |
|---|---|---|
| R1 | "Gmail" mapeia para Google; domínio de e-mail não é identidade. | `ProviderKind` fechado; política |
| R2 | `VerifiedEmail` só existe com `email_verified` do provedor; relay da Apple continua e-mail, não identidade; gov.br pode não fornecer e-mail. | invariante `auth.email.verified` |
| R3 | `Assurance` é declarada por provedor; `acr`/`amr` upstream são contexto de auditoria, nunca autorização; `amr` desconhecido não eleva assurance. | invariante `auth.assurance.declared` |
| R4 | `AuthenticationMethod` é enum fechado; valor upstream desconhecido vira variante explícita de menor confiança, nunca "alta". | `assurance.rs` + golden |
| R5 | Subject é pseudônimo interno; subject/CPF/e-mail do provedor não aparecem em golden, `ctx` ou log. | invariante `auth.subject.pseudonymous` |
| R6 | `state`, `nonce` e verifier PKCE são de uso único, ligados à sessão e descartados após uso. | invariante `auth.flow.single_use` |
| R7 | `id_token` nunca é credencial de API; só `access_token` autorizado pelo destino. | invariante `auth.no_id_token_in_api` |
| R8 | Logout sempre limpa a sessão local; revogação no provedor é melhor esforço e nunca impede sair. | operação declarada + estado `logged-out`; baseline de logout em [`06`](06-integracao-web-e-empacotamento.md) |
| R9 | Provedor novo é configuração + golden; nenhum protocolo de provedor entra no crate. | invariante `auth.provider.policy_only` |
| R10 | Pelo menos dois meios de autenticação; certificado nunca é o único meio. | invariante `auth.no_password_hostile_rules` (parte "≥2 meios") |
| R11 | `redirect_uri` exato e registrado; sem wildcard, fragmento, credenciais ou reconstrução a partir do request; `returnTo` validado por parser de origem/caminho permitido (sem “site” amplo), nunca `startsWith`/`includes`. | adaptador/root; `login.redirect_uri_exact`, `login.return_to_allowlist` |
| R12 | Todo OAuth/OIDC usa authorization code + PKCE `S256`; sem implicit/hybrid; `state`/`nonce` ligados ao navegador/sessão, single-use; código de autorização single-use e curta duração. | adaptador; `login.replay_is_rejected`, `login.pkce_required` |
| R13 | Validar `iss`, `aud`, `exp`/`nbf` com skew explícito, `azp` quando houver múltiplas audiências, `at_hash` quando retornado com `access_token`, alg allowlist sem `none`, `kid`/rotação de JWKS e `iss` de resposta RFC 9207 quando suportado; proteção contra mix-up. | adaptador; `login.issue_validation`, `login.alg_allowlist`, `login.response_iss_bound` |
| R14 | Discovery/JWKS/token endpoints fixados pela configuração do provedor, HTTPS, sem URL do request; proteção SSRF/DNS rebinding, timeout e limite de resposta; `client_secret`/chave privada no root, rotação e `client_secret` Apple curto. | adaptador/root; `login.discovery_pinned`, `login.ssrf_rejected` |
| R15 | Código/token nunca em query de log, analytics ou Referer; callback com `Cache-Control: no-store`, `Referrer-Policy: no-referrer` e sem terceiros; cookies/CSRF/logout seguem [`06`](06-integracao-web-e-empacotamento.md). | adaptador/root; `login.no_code_in_log_or_referrer` |

## 4. Certificado digital: decisão de adiar

**O que é.** Autenticação por certificado ICP-Brasil (e-CPF/e-CNPJ, A1 em arquivo ou A3 em token) não
é OAuth: é cadeia X.509 até raízes ICP-Brasil, política OID, validade, revogação (CRL/OCSP),
mapeamento do CPF e posse da chave privada. Pode chegar por mTLS (terminado no servidor ou em proxy)
ou por desafio assinado (PKCS#7/CMS).

**Por que adiar:**

1. **O gov.br já autentica quem tem certificado.** Integrar gov.br entrega o resultado sem o crate
   possuir X.509.
2. **O custo real não é criptografia, é política:** raízes e sua atualização, revogação com dono
   (`hard-fail` para assurance alto), fronteira do proxy (header de certificado só é confiável se o
   terminador o define e remove da entrada do cliente), UX de token A3, suporte de celular e
   leitor de tela, CPF como PII.
3. **Não há consumidor concreto.** A tese manda não abrir frente sem caso real e população afetada.
4. **Autenticar não é assinar.** Certificado de login não vira assinatura jurídica de documento.

**Gatilho de reabertura (todos necessários):**

- consumidor concreto que exige certificado **fora** do gov.br, ou gov.br não expõe o selo/assurance
  necessário;
- dono humano de PKI e revogação nomeado;
- `ADR-auth-012` anexada ao diff, cobrindo: raízes de confiança e atualização, política CRL/OCSP e
  falha fechada, fronteira do proxy (`X-Client-Cert`/equivalente removido da entrada), mapeamento
  certificado → subject pseudônimo, CPF fora do contrato, resposta à pergunta de exclusão, fixtures
  (expirado, revogado, cadeia errada, OID divergente);
- atualização de `auth.no_crypto_owned` para nomear o adaptador X.509.

**Nunca fazer, mesmo depois:** parsear X.509/CMS no crate; confiar em header de proxy sem garantia de
que ele foi definido e limpo pelo terminador; tratar certificado como único meio; registrar CPF na
dica de erro.

## 5. Prova

| O que provar | Como | Critério |
|---|---|---|
| Gmail não é provedor separado | golden de `VerifiedIdentity` com `ProviderKind::Google` | não existe variante "Gmail" |
| E-mail só verificado | teste `identity.email_requires_verified_claim` | `email_verified` ausente/falso não produz `VerifiedEmail` |
| Assurance explícita | teste `assurance.explicit_per_provider` | mesmo `amr` vazio não produz assurance alta |
| `amr` fechado | compilar enum sem variante aberta | valor upstream desconhecido não eleva nível |
| Provedor é configuração | teste `provider.config_only` | `cargo tree -p auth-auy` não inclui protocolo de provedor |
| Certificado adiado | ausência no contrato + link a este documento | nenhum tipo X.509/CMS no crate |
| Redirect/returnTo exatos | testes `login.redirect_uri_exact`, `login.return_to_allowlist` | URI fora da allowlist, `javascript:`/`data:`/origem opaca ou `//host` falham; sem open redirect |
| PKCE/state/nonce | testes `login.pkce_required`, `login.replay_is_rejected`, `login.state_binding` | código sem PKCE, callback reutilizado ou state de outra sessão falha |
| JWT/OIDC | testes `login.issue_validation`, `login.alg_allowlist`, `login.response_iss_bound` | `iss`/`aud`/`azp`/`alg`/`none`/`exp`/`nbf` inválidos falham; mix-up rejeitado |
| Discovery/JWKS pinados | testes `login.discovery_pinned`, `login.ssrf_rejected` | endpoint HTTP/fora da config/redirect não é seguido; timeout e limite aplicados |
| Token sem vazamento | teste `login.no_code_in_log_or_referrer` + headers de callback | sem token/código em log, query de log ou Referer; `no-store`/`no-referrer` presentes |
| Callback `form_post` | teste `login.form_post_state_binding` | cookie `Lax` não é assumido em POST cross-site; binding/lifecycle e bloqueio de third-party cookies testados, ou fluxo falha fechado |

## 6. Limites honestos

- Nenhum provedor foi integrado ou homologado; o comportamento real de Google, Apple, Discord,
  GitHub e gov.br depende dos documentos oficiais e de teste com navegador e provedor.
- A equivalência entre selos gov.br e `Assurance` exige decisão humana de privacidade/jurídica; o
  enum local não prova essa equivalência.
- O certificado digital não está integrado. A decisão de adiar reduz escopo; não prova segurança de
  um fluxo de certificado que não existe.
- `Assurance` declarada não prova a força real da autenticação feita pelo provedor.
