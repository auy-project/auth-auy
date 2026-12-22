# ADR-auth-006: fluxo de login single-use e PKCE

- **Status:** aceita (A1/A8)

## Decisão

`AuthFlow` é máquina de estados pura: `state`, `nonce` e verifier PKCE são handles opacos de uso
único, ligados à tentativa e consumidos antes de produzir `VerifiedIdentity`. Replay, expiração,
cancelamento, provider mismatch e callback sem evidência fecham em erro tipado. `AuthFlow` não
guarda relógio global, store ou protocolo; o adaptador/root persiste binding de navegador e faz a
validação real (code + PKCE S256, `iss`, `aud`, `exp`/`nbf`, `nonce`, `kid`/JWKS, `redirect_uri`
exato, RFC 9207 quando suportado, discovery/JWKS pinados, limites e SSRF).

## Consequências

A validação de protocolo é implementada no harness A8 com `openidconnect`/`oauth2` e dublês
determinísticos; os nomes `login.*` de protocolo não são declarados verdes por dublês do núcleo.
