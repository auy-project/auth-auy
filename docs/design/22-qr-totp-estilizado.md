# auth-auy — melhoria A11: QR Code TOTP estilizado opcional

> **Status:** implementado e verificado localmente; sem publicação. Autoridade:
> [`../../MODULE.md`](../../MODULE.md) e [`../adr/0023-qr-code-totp-estilizado.md`](../adr/0023-qr-code-totp-estilizado.md).

## Objetivo

Permitir que o enrollment TOTP entregue um QR Code em SVG, com formatos de módulos e padrões de
posicionamento ajustáveis e logo centralizado com padding/borda, sem alterar o núcleo
`auth-auy` nem obrigar `qr-code-styling` a quem não usa a feature.

## Passos executados

1. **Dependência isolada.** `qr-code-styling = { version = "0.2.4", default-features = false }`
   no workspace; `auth-auy-totp` ganhou `qr = ["std", "dep:qr-code-styling", "dep:zeroize",
   "totp-rs/otpauth"]`. O default permanece `[]` e `no_std`; `std`/`telemetry` sem `qr` não
   puxam QR.
2. **Provisionamento.** `ProvisioningUri` (redigido em `Debug`/`Display`, `zeroize` no drop) e
   `TotpProvisioning::{new, config, uri, qr_svg}`; `TotpFactor::provisioning(&identity, issuer,
   account)` carrega o segredo do `TotpStore` e devolve `NotEnrolled` quando ausente. Issuer e
   account são validados (não vazios, ≤128 bytes, sem `:` nem controle) e a URI usa o formato
   `otpauth://totp/...` com base32 e percent-encoding do `totp-rs`.
3. **Estilo e logo.** `TotpQrOptions::{new, default, with_size, with_margin,
   with_module_shape, with_finder_shape, with_finder_center_shape, with_colors, with_logo}`;
   `QrLogo::new` exige PNG/JPEG/WebP até 1 MiB e expõe `with_size_ratio` (0.10..=0.35),
   `with_padding` (0..=64), `with_border` (0..=32, cor) e `with_border_radius` (0..=32).
   Cores iguais são recusadas; o SVG usa correção `Q` sem logo e `H` com logo.
4. **Renderização.** `qr-code-styling` gera o SVG (`size` 128..=2048, margem quiet-zone
   validada) com `hide_background_dots`; quando há `border_width > 0`, um `<rect>` é inserido
   imediatamente antes do `<image>` usando as coordenadas emitidas. O caso sem logo/borda não
   pós-processa.
5. **Fachada.** `auth-auy-adapters` ganhou `mfa-totp-qr = ["mfa-totp",
   "auth-auy-totp/qr"]`; o `std` continua encaminhado aos adaptadores habilitados.
6. **Testes.** `src/qr_tests.rs`: URI/base32/percent-encoding, redação, validações e limites,
   SVG padrão/customizado (shapes, cores, viewBox) e logo com data URI + `<rect>` antes da
   imagem. `src/tests.rs` adiciona `totp_factor_provisioning_loads_enrolled_secret` (segredo
   inscrito e `NotEnrolled`). Testes QR ficam sob `#[cfg(feature = "qr")]`; o restante roda
   sem a feature.
7. **Documentação.** `USAGE.md`, `README.md`, `CHANGELOG.md`, `SKILL.md`, `llms.txt`,
   `llms-full.txt`, `docs/README.md`, `docs/usage/README.md`, `docs/adr/0023-...` e
   `docs/design/09-plano-executado.md` atualizados.

## DoD verificável

- [x] `cargo test -p auth-auy-totp --features qr,telemetry` verde (9 testes).
- [x] `cargo clippy -p auth-auy-totp --all-targets --all-features --locked -- -D warnings`
      verde; `qr_render` mantém a borda atrás da imagem e falha fechado em opções inválidas.
- [x] `cargo tree -p auth-auy-totp --no-default-features` sem `qr-code-styling`/`qrcode`/
      `totp-rs/otpauth`; `--features qr` compila SVG sem features raster/PDF do crate.
- [x] Gate local `./tools/verify.sh --strict` 2× verde (fmt, clippy all/no-default, testes
      all/no-default, doc, links, manifesto, lints, file-length, instrumentação, bench-compile,
      deny, machete, typos, package-list).
- [x] Nenhum segredo/PII em `Debug`/erro/telemetria; URI contém o segredo apenas em `as_str()`
      e é limpa no drop; SVG/URI documentados como material sensível.
- [ ] Leitura real do QR por aparelho/provedor e revisão visual do logo ficam como evidência
      manual `pending` (não promovidas a verde por teste unitário).

## Rollback

Remover `mfa-totp-qr` da fachada, a feature `qr` e os módulos `qr*.rs`/testes do
`auth-auy-totp`, `qr-code-styling`/`zeroize` opcional e as entradas de docs/ADR/changelog. O
TOTP básico e o `no_std` permanecem intactos; o núcleo `auth-auy` não foi tocado.
