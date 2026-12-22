# auth-auy

> **Estado:** proposta de fase de desenho. Ainda não há crate publicado nem implementação.
Plano de adesão AIOA (rascunho): [`docs/design/00-plano-aioa.md`](docs/design/00-plano-aioa.md).
Defesa e desempenho (rascunho): [`docs/design/01-defesa-e-desempenho.md`](docs/design/01-defesa-e-desempenho.md).
Integração com IA (rascunho): [`docs/design/02-integracao-ia-profunda.md`](docs/design/02-integracao-ia-profunda.md).
Provedores e meios (rascunho): [`docs/design/03-provedores-e-meios.md`](docs/design/03-provedores-e-meios.md).
MFA, assurance, risco e liberação de acesso (rascunho): [`docs/design/04-mfa-assurance-e-liberacao.md`](docs/design/04-mfa-assurance-e-liberacao.md).
Recibos de ação assinados (rascunho): [`docs/design/05-recibos-de-acao.md`](docs/design/05-recibos-de-acao.md).
Integração web e empacotamento (rascunho): [`docs/design/06-integracao-web-e-empacotamento.md`](docs/design/06-integracao-web-e-empacotamento.md).
Consumo e expectativas do router (rascunho): [`docs/design/07-consumo-do-router.md`](docs/design/07-consumo-do-router.md).

Identidade verificada e política de autenticação para produtos sob a tese AIOA. O projeto não implementa OAuth/OIDC: adota [`openidconnect`](https://docs.rs/openidconnect/latest/openidconnect/) para Google (incluindo Gmail), Apple, Discord e gov.br, [`oauth2`](https://docs.rs/oauth2/latest/oauth2/) para GitHub, [`axum-login`](https://docs.rs/axum-login/latest/axum_login/) + [`tower-sessions`](https://docs.rs/tower-sessions/latest/tower_sessions/) para sessão e [`PrivateCookieJar`](https://docs.rs/axum-extra/latest/axum_extra/extract/cookie/struct.PrivateCookieJar.html) apenas para o estado transitório do fluxo. Certificado digital ICP-Brasil fica adiado: entra pelo gov.br; fluxo nativo só com `ADR-auth-012` e o gatilho de [`03-provedores-e-meios.md`](docs/design/03-provedores-e-meios.md).

## Fronteira

- **Entra:** typestate do login (`Started → Exchanged → Verified`), `VerifiedIdentity`, `Assurance`, decisão de autorização por requisição, normalização de `subject`, estados semânticos da sessão e cofre de tokens.
- **Não entra:** JWT/JWKS/HTTP/cripto próprios, tela de login, provedor como código de protocolo, `id_token` em header de API, X.509/certificado nativo (adiado; via gov.br).
- **Sentido da dependência:** `auth-auy` não depende de `auy`, de `router-auy` nem de `template-auy`. O composition root consome o `router-auy` 0.4.0 pelas portas `Authorizer::decide`/`Authorization`/`Grant`/`ConfirmationLedger` e traduz decisões, sem que tipos de auth entrem no router; o núcleo permanece puro. O framework traduz `VerifiedIdentity` para `SemanticNode` (`locked`, `expiring`, `expired`, `recovery-available`, `logged-out`). Ver [`07-consumo-do-router.md`](docs/design/07-consumo-do-router.md) e o [`ADR 0018`](../router-auy/docs/adr/0018-autorizacao-assincrona-grant-e-cookies-de-auth.md).

## Provedores como política, não como protocolo

| Provedor | Protocolo adotado | Política que o projeto possui |
|---|---|---|
| Google (Gmail) | OIDC + discovery + `state`/`nonce` | escopos, restrição `hd`, domínio de e-mail como política, revogação no logout ([doc oficial](https://developers.google.com/identity/openid-connect/openid-connect)) |
| Apple | JWS ES256 verificado por `kid` | `client_secret` JWT gerado pela aplicação, rotação de chave, `iss`/`aud`/`nonce` ([doc oficial](https://developer.apple.com/documentation/signinwithapple/verifying-a-user)) |
| GitHub | OAuth2 puro + revalidação via `/user` | PKCE S256, `state`, permissões fine-grained ([doc oficial](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps)) |
| Discord | OIDC discovery + `iss` RFC 9207 | escopos `identify`/`email`/`guilds` ([doc oficial](https://docs.discord.com/developers/topics/oauth2)) |
| gov.br | OIDC + PKCE S256 obrigatório | `amr`/selos de confiabilidade, CPF como dado sensível, sessão própria, `access_token` nas APIs ([roteiro oficial](https://acesso.gov.br/roteiro-tecnico/iniciarintegracao.html)) |
| Certificado digital (ICP-Brasil) | **Adiado** — nenhum no crate | Entra pelo gov.br; nativo só com consumidor real, ADR de revogação/fronteira de proxy e resposta de exclusão ([`03-provedores-e-meios.md`](docs/design/03-provedores-e-meios.md)) |

## Contrato mínimo

```rust
pub trait Provider { /* issuer, scopes, verify -> VerifiedIdentity */ }
pub struct LoginAttempt<Phase> { /* state, nonce, pkce: privados */ }
pub struct VerifiedIdentity {
    pub provider: ProviderKind,
    pub subject: SubjectId,       // pseudônimo interno
    pub email: Option<VerifiedEmail>,
    pub assurance: Assurance,
    pub amr: Vec<AuthenticationMethod>,
}
pub trait TokenVault { /* refresh token criptografado; nunca em cookie de cliente */ }
pub trait AuthzPolicy { fn decide(&self, id: &VerifiedIdentity, action: Action) -> Decision; }
```

## Invariantes

`auth.verify.always` · `auth.flow.single_use` · `auth.no_id_token_in_api` · `auth.subject.pseudonymous` · `auth.assurance.declared` · `auth.no_crypto_owned` · `auth.status.semantic` · `auth.no_password_hostile_rules` (paste/autofill, ≥64 caracteres, ≥10 tentativas, ≥2 meios, sem KBA ou SMS único) · `auth.provider.policy_only` · `auth.email.verified`.

Contrato completo e "Não fazer" em [`MODULE.md`](MODULE.md).
