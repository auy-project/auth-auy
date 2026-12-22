# ADR-auth-023 — QR Code TOTP estilizado como feature opcional

- **Status:** aceita
- **Data:** 2026-12-22
- **Escopo:** `auth-auy-totp` (feature `qr`) e fachada `auth-auy-adapters` (`mfa-totp-qr`)

## Contexto

O TOTP já emite provas e aceita inscrição, mas o enrollment precisa mostrar um QR Code ao
usuário. O requisito é UX opcional: SVG por padrão, formato dos módulos e dos padrões de
posicionamento ajustável, logo centralizado com padding/borda e nenhuma dependência nova no
núcleo `auth-auy` nem no caminho `no_std` de quem não usa QR.

Foram avaliadas implementações disponíveis:
- `qrcode 0.15`: matriz/renderizadores básicos; estilização de finder e logo ficaria por nossa
  conta.
- `fast_qr 0.15`: rápido, com alguns formatos de módulo e SVG, mas sem API dedicada a combinar
  finder pattern estilizado, logo com padding/borda e correção de erro por presença de logo.
- `qrc 0.0.8`: foco em imagem/watermark/formatos raster, não no recorte estrito de SVG e
  estilização de módulos.
- `totp-rs` com feature `qr`: gera somente um QR básico, sem estilos nem logo; sua feature
  `otpauth` fornece a serialização percent-encoded correta de `otpauth://`.
- `qr-code-styling 0.2.4` (MIT): seis estilos de módulo, finders e centros configuráveis,
  embedding de logo por bytes com margem e ocultação de módulos, e SVG puro sem depender de
  `resvg`/PDF quando compilado com `default-features = false`.

## Decisão

1. Adicionar ao `auth-auy-totp` a feature `qr = ["std", "dep:qr-code-styling",
   "dep:zeroize", "totp-rs/otpauth"]`. O default continua `[]`; `qr` exige `std` porque
   `qr-code-styling` é `std`, e `std` continua sendo a única forma de usar o módulo.
2. Depender de `qr-code-styling 0.2.4` com `default-features = false` (somente SVG; sem
   `resvg`, `usvg`, `image` com codecs, PDF ou raster). O caminho normal do `auth-auy-totp`
   (`std`/`telemetry` sem `qr`) não carrega `qr-code-styling`, `qrcode` nem `totp-rs/otpauth`.
3. Expor no crate (e reexportar na fachada sob `mfa-totp-qr`):
   - `ProvisioningUri` (redigido em `Debug`/`Display`, limpo no drop) e
     `TotpProvisioning` (`new`, `uri`, `qr_svg`, `Debug` redigido; `TotpFactor::provisioning`
     carrega o segredo pelo `TotpStore` sem expor PII/segredo em log ou erro);
   - `TotpQrOptions` (lado 128..=2048, margem quiet-zone, cores, `QrModuleShape`,
     `QrFinderShape`, `QrFinderCenterShape`, logo));
   - `QrLogo` com validação de assinatura PNG/JPEG/WebP, limite de 1 MiB, `size_ratio`
     0.10..=0.35, `padding`, `border_width`/cor e raio; nada de URL remota ou SVG/HTML como
     logo. O SVG embute o logo em data URI; com logo a correção é `H`, sem logo é `Q`.
4. A borda do logo é desenhada como um `<rect>` imediatamente antes do `<image>` emitido pelo
   `qr-code-styling`, usando as coordenadas desse `<image>`; o caso sem borda não pós-processa.
   O teste fixa a forma do SVG e falha se o upstream mudar o formato.
5. O SVG e a URI são material sensível (o QR codifica o segredo TOTP): não entram em log,
   `Debug`/`Display`, erro, telemetria ou cache público; o root decide `Content-Type`
   (`image/svg+xml; charset=utf-8`), cache privado e CSP. As operações síncronas `uri`/`qr_svg`
   seguem a instrumentação opt-in `telemetry` com allowlist existente.
6. A fachada `auth-auy-adapters` ganha `mfa-totp-qr = ["mfa-totp", "auth-auy-totp/qr"]`; o
   `std` da fachada continua encaminhando `std` aos adaptadores habilitados.

## Consequências

- Quem não liga `qr` mantém `no_std + alloc` e o grafo de dependências anterior; quem liga ganha
  `std` e o grafo SVG do `qr-code-styling` (`qrcode`, `image` sem codecs, `base64`, `thiserror`)
  mais `url`/`percent-encoding` via `totp-rs/otpauth`.
- O desenho de módulos/finder e o logo são responsabilidade do crate testado; o root só escolhe
  parâmetros e entrega o SVG. Cores iguais, logo fora dos formatos/limites, canvas/margem
  inválidos e parâmetros não finitos falham fechado com `FactorError::InvalidInput`.
- O pós-processamento da borda depende do formato `<image .../>` do `qr-code-styling 0.2.4`;
  atualizar essa dependência exige rodar os testes de QR (já incluídos no gate) e revisar o
  resultado visual.
- Sem QR nativo no `auth-auy`: o núcleo continua sem `qr-code-styling`/`totp-rs`/imagem; a
  superfície pública do core não muda.
