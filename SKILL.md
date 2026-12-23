---
name: auth-auy
description: >
  Use auth-auy for pure authentication/authorization contracts, verified identity,
  step-up/MFA, action receipts, RBAC and optional Rust adapters; load when designing,
  implementing, reviewing or migrating code that consumes auth-auy.
category: rust
version: "0.1.0"
tags: [rust, authentication, authorization, mfa, webauthn, receipts, rbac]
license: "MIT OR Apache-2.0"
---

# auth-auy — correct usage

Use this skill when code compiles against the `auth-auy` workspace candidate `0.1.0` (not yet
published). The authority is [`MODULE.md`](MODULE.md); [`USAGE.md`](USAGE.md), `llms*.txt` and
[`docs/`](docs/README.md) are entry points and provenance. When they conflict, `MODULE.md`,
rustdoc and green tests win.

## Goals

- Keep the `auth-auy` core pure: `no_std + alloc`, no I/O, global clock, RNG, HTTP, JWT/JWKS,
  KDF or cryptography; time, stores, keys and protocol enter through ports/adapters.
- Represent identity with opaque `VerifiedIdentity`/`VerifiedEmail` and pseudonymous `SubjectId`
  (`ProviderKind` is closed; Gmail is an email-domain policy, not a provider).
- Consume `AuthFlow` by capability: `AuthFlow::start` is OIDC (`state`/`nonce`/PKCE) and
  `AuthFlow::start_oauth_only` covers OAuth-only providers without a nonce;
  `verify_nonce_and_pkce` (OIDC) and `verify_pkce` (OAuth-only) consume state once. Replay,
  expiry and provider mismatch fail closed. Adapters obtain raw values only through the
  handles' `as_str()` when building URLs/cookies.
- Use `AuthEngine::builder(store).policy(...).factor(...).build()` for the common
  session/authorization/step-up path; `build` requires `PolicyConfigured`, and a store error never
  becomes `Permit`. `MemorySessionStore`/`SystemClock` are process-local `std` conveniences;
  production injects a durable store and edge clock. Custom stores, policies, factors,
  delegation and mandates remain available through the lower-level ports.
- Treat MFA as elevation: `AmrLedger` + `StepUpPolicy` with strict freshness and explicitly
  registered methods. Recovery defaults to `Aal1` and is not step-up; `with_explicit_step_up()`
  is an explicit root opt-in returning an `Aal2` proof. `Aal3` is declared for hardware/attested
  factors with an explicit profile; no bundled adapter claims it. `StepUpAction::Challenge {
  offer }` carries `offer.presentation()` (for example WebAuthn options JSON); in step-up use the
  engine's offer and do not call `begin_authentication` again (that would create a second
  ceremony).
- Make `AuthzPolicy::decide` the only per-request decision; default deny; only `Decision::Permit`
  authorizes; `StepUp`, `RequireEnrollment`, `Review` and `Confirm` are not permission.
- Separate subject, agent and delegation/mandate; `ConfirmationPolicy` requires a fresh human and
  never lets the agent confirm its own effect.
- Emit and verify receipts with canonical `ReceiptBody` and declared `HashAlgorithm`; SHA-256 is
  default, BLAKE3 is a fail-closed feature, Ed25519 lives in the adapter with a public key ring.
  `ReceiptBody::builder()` and `ActorSnapshot::from_human_session` are the ergonomic path.
- Inject `HardeningGate` in adapters and admit before consuming a challenge/KDF; run Argon2id
  outside the async executor (`BlockingRecoveryKdf` is the reference) and keep the same KDF count
  for an unknown subject and a wrong code.
- Instrument only with the opt-in `telemetry` feature (`auy_trace!`/`auy_trace_result!`), with no
  global subscriber and no secret/PII fields; without a subscriber the path reads no clock.
- Add optional adapters through `auth-auy-adapters` features instead of pulling crypto/HTTP into
  the core. For RBAC and HTTP authorization, use the standalone adapter crates: `auth-auy-rbac`
  (`Permission`, `RoleId`, `Role`, `Grants`, `GrantSource`, `RbacPolicy`; `std` adds
  `MemoryGrantStore`) and `auth-auy-router` over `router-auy 0.5.0` (`AccessTable`,
  `RouteAccess`, `ScopeRule`, `HttpAuthorizer`, `SessionRuntime`,
  `StaticPolicyLoader`/`RbacPolicyLoader`, `TenantResolver`, `ConfirmationMode`, `bind_app`).
  `auth-auy-router` maps `Permit` to `Authorization::session()`, `Deny` to `Forbidden`, `StepUp`
  to `StepUpRequired`, `RequireEnrollment` to `EnrollmentRequired`, `Review` to `ReviewRequired`,
  and `Confirm` only on a consequential route with `ConfirmationMode::Required`; storage/policy
  errors become 503 `auth.unavailable`. The session cookie is always `__Host-` with
  `Path=/; Secure; HttpOnly; SameSite=Lax` and no `Domain`. Guide:
  [`docs/usage/10-rbac-e-adaptador-router.md`](docs/usage/10-rbac-e-adaptador-router.md).
- For TOTP enrollment with QR, enable `qr`/`mfa-totp-qr` and use
  `TotpFactor::provisioning` or `TotpProvisioning::new` + `TotpQrOptions`/`QrLogo`; the SVG
  contains the secret and must never go to logs or public cache. Logos accept only
  PNG/JPEG/WebP up to 1 MiB with padding and border.
- Close account recovery: local password lives in `auth-auy-password` (`ProviderKind::Local` is
  always `Aal1`, `PasswordAuthenticator`, `PasswordResetService` with a single-use token); TOTP
  confirms enrollment with `confirm_enrollment_code` before `set_secret`; WebAuthn removes a
  passkey; recovery installs/rotates a verifier and consumes it on login. Credential change,
  reset or removal advances the epoch through `SessionStore::invalidate_subject`
  (`AuthEngine::revoke_subject`). Last-resort manual reset requires a root-issued
  `ManualTrustedVerification` after authenticating/authorizing the administrator and a
  non-empty `CredentialResetRegistry`; never a loose flag/string.

## Non-goals

`auth-auy` is not an OIDC/OAuth server, HTTP client, production session/cookie manager, web
framework, KMS/HSM, login UI, antivirus or personal/qualified signature. ICP-Brasil digital
certificates are not integrated (`ADR-auth-012`); requirements and gaps are in
[`docs/design/08-certificado-digital-icp-e-disponibilidade.md`](docs/design/08-certificado-digital-icp-e-disponibilidade.md).

## Hard constraints

1. No `unwrap`, `expect`, `panic`, indexing, casts, `unsafe` or `HashMap` in decisions; errors are
   closed with `code`, `message`, `reproduce`, `hint?`, `retryable?` and no secret/PII.
2. `ProviderKind::Unknown` and missing policy/store/factor/key deny or return
   `NotConfigured`/`EnrollmentRequired`; there is no permissive fallback.
   `AuthEngineBuilder` without `AuthzPolicy` does not compile; `PolicyFn` is only an adapter for
   a pure policy, not a bypass.
3. `VerifiedEmail` exists only with `email_verified == true`; `VerifiedIdentity` only comes from
   provider evidence; `AuthFlow::complete` requires every proof consumed and provider equality;
   OIDC uses `start` + nonce and OAuth-only uses `start_oauth_only` without a nonce
   (`verify_pkce`).
4. `StepUpPolicy::evaluate` requires `auth_time` present, proof inside strict freshness
   (`elapsed < max_age`), method in `MethodSet` and a registered eligible profile; `max_age = 0`
   never satisfies; future proof beyond skew is `Denied`.
5. `AccessRequest` requires explicit target, tenant/scope, audience and purpose; `AccessContext`
   carries `Authority::Human` or `Authority::Delegated`; `SessionView` has no `authorized`.
6. `Scope` rejects wildcard/empty; `Money` is integer minor units + currency; an expired,
   wrong-audience or divergent-value mandate is denied.
7. `ActionClaim`/`ReceiptBody` carry no raw payload or `Value`; `ReceiptId` is derived from the
   canonical CBOR without the signature; `Debug` redacts subject/secret.
8. `Ed25519ReceiptVerifier` fails closed without a trusted key; duplicate/unknown `kid` and
   mismatched suite are rejected; `blake3` without the feature returns `unsupported`.
9. TOTP: `skew_steps <= 2`, 6..=8 digits, 15..=120 s step; replay/consumption is atomic in the
   store. Recovery: 256-bit, Argon2id, single-use, uniform failure — never reuse a code; default
   `Aal1`/not step-up, `with_explicit_step_up()` is opt-in and returns `Aal2`. WebAuthn: RP ID and
   origins are fixed server-side; reject userinfo/wildcards; in step-up the options JSON reaches
   `ChallengeOffer::presentation()` and `begin_authentication` is not called again.
10. `auth-auy-harness` is a `publish = false` reference; real OIDC/OAuth providers, hardware and
    assistive technology require manual evidence (see
    [`docs/ops/aceite-release-e-manual.md`](docs/ops/aceite-release-e-manual.md)). Do not copy
    `openidconnect`/`oauth2` into the core. Benchmarks: `cargo bench -p auth-auy-harness
    --all-features --bench auth`; evidence in [`docs/evidence/`](docs/evidence/README.md).
11. Epoch and recovery: a custom `SessionStore` implements `credential_epoch` and
    `invalidate_subject`; `SessionView` carries the epoch; credential change/reset/removal calls
    `AuthEngine::revoke_subject` (or the reset service's invalidation). `PasswordResetService`
    uses a random 256-bit token, Argon2id, TTL, atomic consumption and invalidates sessions; a
    failure after consumption never reopens the token. Manual reset requires an active
    `TrustedAdministrator`, an unexpired `ManualTrustedVerification` for a distinct target, a
    non-empty `CredentialResetRegistry` and the admin in the same `SessionStore`; the root
    authenticates/authorizes the administrator before constructing these objects. Under
    `ProviderKind::Local`, password/recovery are always `Aal1`; strong TOTP/passkey may be `Aal2`
    within the provider ceiling; `Federated`/`Unknown` are rejected.
12. RBAC/router gates: `RbacPolicy::new(grants)` denies invalid actions and unknown scopes;
    `AccessTable` rejects duplicate operations and requires explicit action, resource, scope,
    audience, purpose and minimum assurance; `bind_app` validates the closed app manifest at
    boot; a tenant rule requires a `TenantResolver`; missing policy/table/session/clock/tenant
    configuration fails closed. Cookies and CSRF configuration are validated against the router
    manifest before serving.

## Recommended reading

`MODULE.md` → [`USAGE.md`](USAGE.md) → [`docs/usage/README.md`](docs/usage/README.md) →
[`docs/usage/10-rbac-e-adaptador-router.md`](docs/usage/10-rbac-e-adaptador-router.md) →
[`crates/auth-auy/auth.contract`](crates/auth-auy/auth.contract) →
[`src/engine.rs`](crates/auth-auy/src/engine.rs)/[`src/lib.rs`](crates/auth-auy/src/lib.rs) +
rustdoc → `tests/ui` and `tests/core_contract.rs` → [`llms-full.txt`](llms-full.txt). When a name
is uncertain, read the real export in `src/lib.rs`; do not invent helpers.

## Verification

```bash
cd auth-auy
./tools/verify.sh --strict
python3 tools/gen_llms.py --check
```
