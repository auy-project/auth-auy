# auth-auy

> **Estado:** proposta de desenho. Ainda não há crate, versão publicada nem implementação.
> Contrato proposto: [`MODULE.md`](MODULE.md). Mapa da documentação: [`docs/README.md`](docs/README.md).

Identidade verificada e política de autenticação para produtos sob o MAIA. O núcleo não implementa
OIDC/OAuth2/JWT/JWKS/HTTP/criptografia; adaptadores/root previstos usam `openidconnect` (Google/Apple/Discord/gov.br),
`oauth2` (GitHub OAuth-only), `axum-login`/`tower-sessions` para sessão e `PrivateCookieJar` apenas para estado
transitório. Certificado digital ICP-Brasil fica adiado: entra pelo gov.br; fluxo nativo só com `ADR-auth-012`.

## Duas frentes

1. **Autenticação e identidade verificada:** provedores como política, `VerifiedIdentity`, `Assurance`, `amr`,
   2FA/MFA e step-up por frescor, risco que só eleva exigência, `AuthzPolicy` por requisição e `TokenVault`;
   delegação/mandate de agente é extensão opcional (`docs/design/02`).
2. **Recibos de ação assinados:** recibo canônico opcional emitido pelo serviço, verificável offline e ligado à
   autoridade; `SHA-256` default, `BLAKE3` opt-in; `Ed25519` baseline e suítes PQC futuras (`docs/design/05`).
   Não é assinatura pessoal/qualificada do usuário.

## Fronteira

- **Entra:** `AuthFlow`, `VerifiedIdentity`, `Assurance`, `AuthenticationMethod`, `SecondFactor`, `AmrLedger`,
  `StepUpPolicy`, `AccessContext`/`AccessRequest`, `AuthzPolicy`, `Decision`, `TokenVault`, `ReceiptIssuer`/`ReceiptVerifier`.
- **Não entra:** JWT/JWKS/HTTP/cripto próprios, tela de login, protocolo de provedor no núcleo, `id_token` como
  autorização de API, X.509/certificado nativo (adiado), `security.*` ou projeção `a11y` paralela.
- **Dependência:** `auth-auy` não depende de `auy`, `router-auy`, `template-auy` ou `html-auy`. O composition root
  consome `router-auy` 0.4.0 por `Authorizer::decide`, `Authorization`/`Grant`, `ConfirmationLedger` e cookies/CSRF;
  tipos de auth não entram no router. A view de login/OTP/passkey usa `template-auy` 0.4.0 + `html-auy` 0.4.0
  (`FieldState`, `Field::input(..., InputType::Password, ...)` sem `value`, `Autocomplete`/`InputMode`/`EnterKeyHint` e
  `ShellData::status_id`); validação de sessão/CSRF, decisão de MFA e cookies continuam no root/adaptador.
  Ver `docs/design/07`, `docs/design/06` e `ADR 0018` do router.

## Provedores como política

| Provedor | Protocolo no adaptador | Política |
|---|---|---|
| Google (Gmail) | OIDC discovery + PKCE S256 | escopos, `hd`, domínio de e-mail como política, logout/revogação |
| Apple | OIDC/JWS ES256 por `kid` | `client_secret` curto no root, rotação de chave, `nonce`/`state` |
| GitHub | OAuth2 puro + `/user` | PKCE S256, `state`, permissões fine-grained; sem `id_token` |
| Discord | OIDC discovery + `iss` RFC 9207 | escopos `identify`/`email`/`guilds` |
| gov.br | OIDC + PKCE S256 | `amr`/selos, CPF fora do contrato, `access_token` nas APIs |
| Certificado digital | adiado — via gov.br | nativo só com consumidor real e `ADR-auth-012` |

## Contrato mínimo (proposta)

```rust
pub trait Provider { /* valida o protocolo do provedor; devolve VerifiedIdentity */ }
pub struct LoginAttempt<Phase> { /* state, nonce, pkce: privados */ }
pub struct VerifiedIdentity { /* provider, subject pseudônimo, email?, assurance, amr */ }
pub trait SecondFactor { /* begin/verify; FactorProof sem segredo */ }
pub trait AuthzPolicy { fn decide(&self, c: &AccessContext, r: &AccessRequest) -> Decision; }
pub trait TokenVault { /* refresh token cifrado; servidor/cofre, nunca cookie cliente */ }
pub trait ReceiptIssuer { /* issue(ActionClaim) -> SignedReceipt */ }
```

## Invariantes

`auth.verify.always` · `auth.flow.single_use` · `auth.no_id_token_in_api` · `auth.subject.pseudonymous` ·
`auth.assurance.declared` · `auth.no_crypto_owned` · `auth.status.semantic` ·
`auth.no_password_hostile_rules` (paste/autofill, ≥64 caracteres, ≥10 tentativas, ≥2 meios; sem KBA, biometria única ou SMS único) ·
`auth.provider.policy_only` · `auth.email.verified`.

Detalhes em [`MODULE.md`](MODULE.md); limites e provas propostas em [`docs/README.md`](docs/README.md).
