# ADR-auth-029: Publicação `0.1.0` com escopo de biblioteca/laboratório

- **Status:** aceita (decisão humana em 2026-12-23, release `0.1.0`)
- **Contexto:** o workspace `auth-auy 0.1.0` está implementado e verificado localmente, mas os
  itens humanos/externos críticos (navegadores e tecnologia assistiva, dispositivos
  WebAuthn/passkeys, provedores OIDC/OAuth reais, LGPD/DPO, KMS/HSM, carga/DDoS), além de
  Sonar, fuzz/mutação/stress amplo e `cargo semver-checks` pós-baseline, continuam
  `pending`/`not_run`. A política de release de
  [`docs/ops/aceite-release-e-manual.md`](../ops/aceite-release-e-manual.md) §5 exige decisão
  humana explícita de risco residual para publicar nesse estado.
- **Gatilho:** primeira publicação do `auth-auy` e dos crates adaptadores no crates.io, autorizada
  pelo owner em 2026-12-23.

## Decisões

1. Publicar a versão `0.1.0` na ordem folha→raiz: `auth-auy`; depois
   `auth-auy-receipts`, `auth-auy-totp`, `auth-auy-webauthn`, `auth-auy-recovery`,
   `auth-auy-password`, `auth-auy-rbac`; depois `auth-auy-router`; por último
   `auth-auy-adapters`. O harness `auth-auy-harness` continua `publish = false`.
2. Escopo declarado: **biblioteca candidata / laboratório**. A publicação não declara
   “production-ready”, conformidade LGPD, homologação WebAuthn/TOTP/Navegador ou garantia de
   disponibilidade/DDoS; os limites ficam no `README.md` e no `CHANGELOG.md`.
3. Pré-condições: `./tools/verify.sh --strict` verde 2× sem edição entre rodadas; pacote de cada
   crate sem `target/`, segredos ou artefatos; `cargo package --locked` e
   `cargo publish --dry-run --locked` por crate, na ordem acima; tag anotada/assinada
   `v0.1.0` no commit efetivamente publicado.
4. A quarentena de 7 dias de `.cargo/config.toml` permanece inalterada. Enquanto
   `commons-auy 0.1.1` e `router-auy 0.5.0` estiverem na janela de quarentena, a exceção
   explícita `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow` será usada somente nos comandos
   de empacotamento/dry-run/publicação, nunca gravada na configuração versionada.
5. O token do crates.io vem do secret do ambiente (`CARGO_REGISTRY_TOKEN`), nunca do repositório
   ou de log. Falha parcial de publicação será tratada como incidente de release: corrigir e
   publicar versão nova; não reescrever versão nem mover tag existente.

## Consequências

- Consumidores recebem a primeira versão SemVer `0.1.0` com os crates do workspace publicados
  juntos; `auth-auy-router` depende de `router-auy 0.5.0` e `commons-auy 0.1.1`, já no registry.
- Os itens `pending`/`not_run` permanecem no aceite e não viram verdes por esta decisão; o
  próximo release deve reavaliar evidências humanas/externas, semver-checks e os limites
  registrados.
