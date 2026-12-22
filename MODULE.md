---
id: auth
token: identity
name: Autenticação e identidade verificada
owner: auy-auth
adoption: critical
summary: Compõe fluxos OIDC/OAuth2 em identidades verificadas, com assurance e autorização por requisição.
public:
  contracts: [
    AuthFlow, VerifiedIdentity, Assurance, AssuranceLevel, AuthenticationMethod,
    SecondFactor, ChallengeHandle, FactorProof, AmrLedger, StepUpPolicy,
    AccessContext, AccessRequest, Authority, AuthzPolicy, Decision, TokenVault,
    ReceiptIssuer, ReceiptVerifier, ActionClaim, ReceiptBody, ReceiptId,
    HashAlgorithm, SignedReceipt, VerifiedReceipt
  ]
  events:
    - id: IdentityVerified
      schema: event/1
      listeners: [audit.identity-verified]
      order: 1
    - id: SessionExpired
      schema: event/1
      listeners: [ui.semantic-status]
      order: 1
data:
  tables: []
  migrations: []
commands:
  test: cargo nextest run -E 'package(auth-auy)'
  verify: cargo run -p auy -- verify module=auth --strict
  context: cargo run -p auy -- ctx module=auth --brief
read_first: [MODULE.md, auth.contract, login.rs, login.test, assurance.rs]
invariants:
  - id: auth.verify.always
    rule: "Toda identidade vira VerifiedIdentity somente após validação do protocolo do provedor: OIDC verifica iss, aud, exp, assinatura e nonce; OAuth-only valida state/PKCE e revalidação /user; nenhum id_token é fabricado."
    test: login.verified_identity_requires_valid_token
  - id: auth.flow.single_use
    rule: "state, nonce e verifier PKCE ficam ligados à sessão e são descartados após uso."
    test: login.replay_is_rejected
  - id: auth.no_id_token_in_api
    rule: "id_token nunca entra em header de API; somente access_token autorizado pelo destino."
    test: api.id_token_never_forwarded
  - id: auth.subject.pseudonymous
    rule: "Subject id é pseudônimo interno; CPF/e-mail do provedor não vazam em golden, ctx ou log."
    test: golden.no_raw_subject
  - id: auth.assurance.declared
    rule: "Nível de confiança (amr/selos gov.br) é dado explícito no contrato, nunca inferido por presença de sessão."
    test: assurance.explicit_per_provider
  - id: auth.provider.policy_only
    rule: "Provedor novo é configuração e golden; nenhum protocolo de provedor entra no crate."
    test: provider.config_only
  - id: auth.email.verified
    rule: "VerifiedEmail só existe com email_verified do provedor; domínio de e-mail é política, nunca identidade."
    test: identity.email_requires_verified_claim
  - id: auth.no_crypto_owned
    rule: "O núcleo não implementa JWT, JWKS, HTTP, KDF ou criptografia; isso fica em openidconnect/oauth2 e nos adaptadores opcionais (auth-auy-receipts etc.)."
    test: boundary.imports
  - id: auth.status.semantic
    rule: "Estados locked, expiring, expired, recovery-available e logged-out viajam no SemanticNode com lang."
    test: semantic.auth_states_exhaustive
  - id: auth.no_password_hostile_rules
    rule: "Paste/autofill permitidos; senha ≥64 caracteres, espaços e Unicode; ≥10 tentativas; ≥2 meios; sem KBA, biometria única ou SMS único."
    test: auth.usable_credentials
---

# Autenticação e identidade verificada

## Como mudar
- Novo provedor: módulo de configuração (issuer, JWKS, escopos, capacidade OIDC/OAuth-only) + golden de `VerifiedIdentity`, sem código de protocolo novo.
- Nova regra de risco: política pura em `assurance.rs`, com teste colocalizado e dono declarado.
- Novo estado de sessão: `SemanticNode.status` existente; projeção nova exige projetor em `ProjectionKind::ALL`.
- Novo meio de autenticação (ex.: certificado): exige ADR, invariante própria e atualização de `auth.no_crypto_owned`; adiado até o gatilho de `docs/design/03-provedores-e-meios.md`.
- Integração com o router: seguir `docs/design/07-consumo-do-router.md`; o núcleo continua sem dependência de router, HTTP, cookie ou crypto, e o root/adaptador implementa `Authorizer::decide` e `ConfirmationLedger`.
- View de login/OTP/passkey: usar `template-auy` 0.4.0 + `html-auy` 0.4.0 no root (`FieldState`, `Field::input`, `Autocomplete`, `InputMode`, `EnterKeyHint`, `Autocapitalize`, `Autocorrect`, `ShellData::status_id`); a view não abre sessão, não valida credencial, não decide MFA e não emite cookie/CSRF.

## Não fazer
- Não implementar OAuth, OIDC, JWT, JWKS, HTTP ou cookies criptográficos.
- Não entregar tela de login, `accesskey`, modo acessível paralelo ou campo `security.*`.
- Não aceitar `id_token` como autorização de API nem repetir valor sensível em dica de erro.
- Não tratar presença de `AuthSession` como autoridade: contrato nomeia, adaptador valida, destino autoriza por requisição.
- Não bloquear colagem ou preenchimento automático, nem impor composição ou rotação arbitrária de senha.
- Não implementar X.509, CMS, mTLS ou validação de certificado ICP-Brasil neste crate; certificado entra pelo gov.br até `ADR-auth-012` abrir o fluxo nativo.
- Não tratar Gmail como provedor separado nem domínio de e-mail como identidade.
- Não transformar `auth = public` do router em permissão de efeito nem aceitar `Authorization: Bearer` de header como autoridade; só o `Grant` selado após `Authorizer::decide` chega ao handler (ver `docs/design/07-consumo-do-router.md`).
