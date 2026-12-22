# Referências: JOSE, JWK/JWKS e JWS

> **Status: levantamento de estudo, não contrato.** Clones rasos fixados em
> [`_ref/SOURCES.md`](../../_ref/SOURCES.md). As citações apontam para o commit capturado; a versão
> upstream pode divergir.

Fontes: `_ref/jose` (TS), `_ref/go-jose` (Go), `_ref/jsonwebtoken` (Rust).

## 1. Arquitetura observada

Os três separam **parsing/verificação JOSE** de **política de claims JWT**:

- `jose` expõe *resolvedores de chave* (`createLocalJWKSet`, `createRemoteJWKSet`) chamados pelo
  verificador com o header ainda não verificado.
- `go-jose` separa `ParseSignedCompact` (allow-list de algoritmo aplicada no parse) de
  `Claims.Validate(Expected)`.
- `jsonwebtoken` separa `Validation` + `DecodingKey` da decodificação.

## 2. Decisões e evidência

| Decisão | Como aparece | Evidência |
|---|---|---|
| Allow-list de algoritmo é do chamador e não pode ser vazia | erro em lista vazia; header `alg` fora da lista é rejeitado | `_ref/go-jose/jws.go:255`, `_ref/go-jose/jws.go:302-304` |
| Default fraco é possível | `Validation` nasce só com `HS256` | `_ref/jsonwebtoken/src/validation.rs` |
| Seleção de chave por `kid` | mas com filtros diferentes entre projetos | `_ref/jose/src/jwks/local.ts` (`isUsableJWK`), `_ref/go-jose/jwk.go:951-966`, `_ref/jsonwebtoken/src/jwk.rs:678-682` |
| `kid` sozinho não basta | `jose` filtra `kty`/`crv`/`use`/`key_ops`/`alg` e exige exatamente um match; ambíguo é erro com iterador assíncrono | `_ref/jose/src/jwks/local.ts` |
| Cache de JWKS remoto é política da biblioteca | `cacheMaxAge` 10 min, *cooldown* 30 s antes de refetch por no-match, dedupe de fetches em voo, nunca segue `jku` | `_ref/jose/src/jwks/remote.ts:420-555` |
| Validação de claims é opt-in | presença de `iss`/`aud`/`sub` só é exigida quando a opção correspondente existe | `_ref/jose/src/lib/jwt_claims_set.ts`, `_ref/jsonwebtoken/src/validation.rs`, `_ref/go-jose/jwt/validation.go` |
| Tempo com leeway e overflow | `exp <= now - tolerance`; `iat` não pode estar no futuro; `NumericDate` limitada | `_ref/go-jose/jwt/validation.go`, `_ref/go-jose/jwt/claims.go:32-75` |
| Erro é taxonomia, não string | `ErrorKind` distingue assinatura, algoritmo, expirado, claim ausente, audiência/emissor inválidos; `jose` usa códigos estáveis | `_ref/jsonwebtoken/src/errors.rs`, `_ref/jose/src/util/errors.ts` |

**Deixado ao chamador:** origem da chave, quais `alg` são confiáveis, `iss`/`aud` esperados,
relógio e todos os provedores criptográficos.

## 3. O que trazer para o contrato do `auth-auy`

- **Critério tipado de seleção de chave** (`kid` + `alg` fixado + `use=sig`), com resultado explícito
  `Found`/`NoMatch`/`Ambiguous` em vez de "primeira chave".
- **`AlgorithmAllowList` não vazia como tipo**, para que "lista vazia" seja irrepresentável.
- **Tipo do token** (`IdToken` vs access token) e **expectativas de claim** (`Issuer`, `Audience`,
  `Subject`, claims obrigatórias, leeway) como dados; validação pura.
- **Classes de erro fechadas** com `claim`/`reason`, sem PII do provedor.
- **Frescor de JWKS** (`fetched_at`, `max_age`, `cooldown`) como valor fornecido pelo adaptador: o
  crate decide *quando um refetch é permitido*, não como buscá-lo.

## 4. Anti-padrões a rejeitar

- `alg` do header como fonte de verdade (confusão de algoritmo, `none`): fixar fora da banda.
- Seleção só por `kid`, sem `alg`/`use`/`kty` (`_ref/go-jose/jwk.go:958`,
  `_ref/jsonwebtoken/src/jwk.rs:678`).
- Confiar em `jku`/`jwk`/`x5c` do header; `jose` explicitamente não segue `jku`.
- Devolver o payload parseado junto de um erro de validação (vaza claims não verificadas).
- Tratar access token opaco como JWT.

## 5. Casos de borda a testar

- `crit` duplicado/desconhecido, `b64=false`, header sem `alg`.
- Duas chaves do JWKS com o mesmo `kid`; JWKS velho com chave rotacionada; `kid` vazio.
- `exp` exatamente igual a agora; `nbf`/`iat` no futuro; `NumericDate` estourada.
- **Apple ES256:** o JWKS tem várias chaves P-256, então `kid` é obrigatório e `alg` deve ser
  fixado em `ES256`; `iss=https://appleid.apple.com`, `aud` = client id, `nonce` de uso único. O
  `id_token` é JWT; o access token é opaco. O contrato deve carregar `PinnedAlg::ES256`, critério de
  `kid`, nonce de uso único e `TokenKind::IdToken` distinto.
