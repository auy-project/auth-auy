//! Renderização SVG do QR TOTP com `qr-code-styling` e borda opcional do logo.

use alloc::format;
use alloc::string::String;

use auth_auy::FactorError;
use qr_code_styling::config::{
    BackgroundOptions, Color, CornersDotOptions, CornersSquareOptions, DotsOptions, ImageOptions,
    QROptions,
};
use qr_code_styling::types::ErrorCorrectionLevel;
use qr_code_styling::{QRCodeStyling, QRError};

use crate::qr_style::{QrColor, QrLogo, TotpQrOptions};

#[allow(
    clippy::redundant_pub_crate,
    reason = "modulo privado; a funcao e visivel apenas ao crate pai qr_style"
)]
pub(super) fn render(options: &TotpQrOptions, uri: &str) -> Result<String, FactorError> {
    if options.foreground == options.background {
        return Err(FactorError::InvalidInput);
    }
    let level = if options.logo.is_some() {
        ErrorCorrectionLevel::H
    } else {
        ErrorCorrectionLevel::Q
    };
    let foreground = to_color(options.foreground);
    let mut builder = QRCodeStyling::builder()
        .data(uri)
        .size(options.size)
        .margin(options.margin)
        .qr_options(QROptions::new().with_error_correction_level(level))
        .dots_options(DotsOptions::new(options.module_shape.to_dot_type()).with_color(foreground))
        .corners_square_options(
            CornersSquareOptions::new(options.finder_shape.to_corner_square_type())
                .with_color(foreground),
        )
        .corners_dot_options(
            CornersDotOptions::new(options.finder_center_shape.to_corner_dot_type())
                .with_color(foreground),
        )
        .background_options(BackgroundOptions::new(to_color(options.background)));
    if let Some(logo) = &options.logo {
        let margin = logo
            .padding
            .checked_add(logo.border_width)
            .ok_or(FactorError::InvalidInput)?;
        if margin > 128 {
            return Err(FactorError::InvalidInput);
        }
        builder = builder.image(logo.bytes.clone()).image_options(
            ImageOptions::new()
                .with_image_size(logo.size_ratio)
                .with_margin(margin)
                .with_hide_background_dots(true),
        );
    }
    let styled = builder.build().map_err(|error| map_qr_error(&error))?;
    let svg = styled.render_svg().map_err(|error| map_qr_error(&error))?;
    if let Some(logo) = &options.logo {
        apply_logo_border(svg, logo)
    } else {
        Ok(svg)
    }
}

fn to_color(color: QrColor) -> Color {
    Color::rgb(color.r, color.g, color.b)
}

fn map_qr_error(error: &QRError) -> FactorError {
    match error {
        QRError::MissingData
        | QRError::DataTooLarge
        | QRError::InvalidVersion(_)
        | QRError::CanvasTooSmall { .. }
        | QRError::InvalidColor(_)
        | QRError::EmptyGradient
        | QRError::QRGenerationError(_)
        | QRError::SvgError(_) => FactorError::InvalidInput,
        _ => FactorError::Internal,
    }
}

fn apply_logo_border(svg: String, logo: &QrLogo) -> Result<String, FactorError> {
    if logo.border_width == 0 {
        return Ok(svg);
    }
    let image_start = svg.find("<image ").ok_or(FactorError::Internal)?;
    let rest = svg.get(image_start..).ok_or(FactorError::Internal)?;
    let offset = rest.find("/>").ok_or(FactorError::Internal)?;
    let image_end = image_start
        .checked_add(offset)
        .and_then(|end| end.checked_add(2))
        .ok_or(FactorError::Internal)?;
    let tag = svg
        .get(image_start..image_end)
        .ok_or(FactorError::Internal)?;
    let x = attr_f64(tag, "x")?;
    let y = attr_f64(tag, "y")?;
    let width = attr_f64(tag, "width")?;
    let height = attr_f64(tag, "height")?;
    let (bx, by, bw, bh, radius) = border_geometry(
        x,
        y,
        width,
        height,
        f64::from(logo.border_width),
        logo.border_radius,
    )?;
    let rect = format!(
        "<rect x=\"{bx:.2}\" y=\"{by:.2}\" width=\"{bw:.2}\" height=\"{bh:.2}\" rx=\"{radius:.2}\" fill=\"{}\"/>",
        logo.border_color.to_hex()
    );
    let before = svg.get(..image_start).ok_or(FactorError::Internal)?;
    let mut output = String::with_capacity(svg.len().saturating_add(rect.len()));
    output.push_str(before);
    output.push_str(&rect);
    output.push_str(svg.get(image_start..).ok_or(FactorError::Internal)?);
    Ok(output)
}

fn attr_f64(tag: &str, name: &str) -> Result<f64, FactorError> {
    let needle = format!(" {name}=\"");
    let start = tag
        .find(needle.as_str())
        .and_then(|index| index.checked_add(needle.len()))
        .ok_or(FactorError::Internal)?;
    let value = tag.get(start..).ok_or(FactorError::Internal)?;
    let end = value.find('"').ok_or(FactorError::Internal)?;
    let raw = value.get(..end).ok_or(FactorError::Internal)?;
    let parsed = raw.parse::<f64>().map_err(|_| FactorError::Internal)?;
    if parsed.is_finite() {
        Ok(parsed)
    } else {
        Err(FactorError::Internal)
    }
}

type BorderRect = (f64, f64, f64, f64, f64);

#[allow(
    clippy::arithmetic_side_effects,
    clippy::too_many_arguments,
    reason = "geometria SVG validada com pontos finitos; overflow de f64 nao ocorre nos limites 128..=2048"
)]
fn border_geometry(
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    stroke: f64,
    radius: f64,
) -> Result<BorderRect, FactorError> {
    if x < 0.0 || y < 0.0 || width <= 0.0 || height <= 0.0 {
        return Err(FactorError::Internal);
    }
    let bx = x - stroke;
    let by = y - stroke;
    if bx < 0.0 || by < 0.0 {
        return Err(FactorError::InvalidInput);
    }
    let bw = width + stroke * 2.0;
    let bh = height + stroke * 2.0;
    let limit = (bw.min(bh) / 2.0).max(0.0);
    Ok((bx, by, bw, bh, radius.min(limit)))
}
