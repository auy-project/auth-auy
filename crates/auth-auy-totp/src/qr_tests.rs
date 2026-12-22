#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::missing_panics_doc,
    reason = "testes deterministicos com fixtures validas"
)]

use super::*;
use crate::qr_style::{
    QrColor, QrFinderCenterShape, QrFinderShape, QrLogo, QrModuleShape, TotpQrOptions,
};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use auth_auy::SecretBytes;

fn provisioning() -> TotpProvisioning {
    let secret = SecretBytes::from_bytes(b"12345678901234567890".to_vec());
    TotpProvisioning::new(
        "Auy Auth",
        "alice@example.com",
        secret,
        TotpConfig::new(60, 8, 1, 300).unwrap(),
    )
    .unwrap()
}

fn png_logo() -> Vec<u8> {
    vec![
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
    ]
}

#[test]
fn provisioning_uri_encodes_labels_and_config() {
    let provisioning = provisioning();
    let uri = provisioning.uri().unwrap();
    let raw = uri.as_str();
    assert!(raw.starts_with("otpauth://totp/Auy%20Auth:alice%40example.com?"));
    assert!(raw.contains("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
    assert!(raw.contains("digits=8"));
    assert!(raw.contains("period=60"));
    assert!(raw.contains("issuer=Auy%20Auth"));
    assert!(!raw.contains("alice@example.com"));
    assert!(!format!("{provisioning:?}").contains("alice"));
    assert!(!format!("{provisioning:?}").contains("Auy"));
    assert_eq!(format!("{uri:?}"), "ProvisioningUri(<redacted>)");
}

#[test]
fn provisioning_rejects_invalid_labels_and_secret() {
    let secret = || SecretBytes::from_bytes(b"12345678901234567890".to_vec());
    assert_eq!(
        TotpProvisioning::new("", "alice", secret(), TotpConfig::default()).unwrap_err(),
        FactorError::InvalidInput
    );
    assert_eq!(
        TotpProvisioning::new("Auy:Auth", "alice", secret(), TotpConfig::default()).unwrap_err(),
        FactorError::InvalidInput
    );
    assert_eq!(
        TotpProvisioning::new("Auy", "alice:admin", secret(), TotpConfig::default()).unwrap_err(),
        FactorError::InvalidInput
    );
    assert_eq!(
        TotpProvisioning::new(
            "Auy",
            "alice",
            SecretBytes::from_bytes(vec![1; 4]),
            TotpConfig::default()
        )
        .unwrap_err(),
        FactorError::InvalidInput
    );
}

#[test]
fn qr_svg_defaults_to_square_svg_and_supports_styles() {
    let provisioning = provisioning();
    let default_svg = provisioning.qr_svg(&TotpQrOptions::default()).unwrap();
    assert!(default_svg.starts_with("<?xml"));
    assert!(default_svg.contains("<svg"));
    assert!(default_svg.contains("viewBox=\"0 0 256 256\""));
    assert!(!default_svg.contains("<image "));

    let custom = TotpQrOptions::new(320, 32)
        .unwrap()
        .with_module_shape(QrModuleShape::Dots)
        .with_finder_shape(QrFinderShape::ExtraRounded)
        .with_finder_center_shape(QrFinderCenterShape::Dot)
        .with_colors(QrColor::rgb(10, 20, 30), QrColor::rgb(250, 250, 250));
    let custom_svg = provisioning.qr_svg(&custom).unwrap();
    assert!(custom_svg.contains("viewBox=\"0 0 320 320\""));
    assert!(custom_svg.contains("#0A141E"));
    assert!(custom_svg.contains("#FAFAFA"));
    assert_ne!(custom_svg, default_svg);
}

#[test]
fn qr_svg_with_logo_embeds_image_and_draws_border_before_it() {
    let provisioning = provisioning();
    let logo = QrLogo::new(png_logo())
        .unwrap()
        .with_padding(8)
        .unwrap()
        .with_border(3, QrColor::rgb(255, 0, 0))
        .unwrap()
        .with_border_radius(4.0)
        .unwrap();
    let options = TotpQrOptions::default().with_logo(logo);
    let svg = provisioning.qr_svg(&options).unwrap();
    assert!(svg.contains("<image href=\"data:image/png;base64,"));
    let border = svg.find("fill=\"#FF0000\"").unwrap();
    let image = svg.find("<image ").unwrap();
    assert!(border < image);
    assert!(svg.contains("rx=\"4.00\""));
}

#[test]
fn qr_options_and_logo_reject_invalid_values() {
    assert_eq!(
        TotpQrOptions::new(127, 4).unwrap_err(),
        FactorError::InvalidInput
    );
    assert_eq!(
        TotpQrOptions::new(256, 128).unwrap_err(),
        FactorError::InvalidInput
    );
    assert_eq!(
        QrLogo::new(Vec::new()).unwrap_err(),
        FactorError::InvalidInput
    );
    assert_eq!(
        QrLogo::new(b"not-an-image".to_vec()).unwrap_err(),
        FactorError::InvalidInput
    );
    let logo = QrLogo::new(png_logo()).unwrap();
    assert_eq!(
        logo.clone().with_padding(65).unwrap_err(),
        FactorError::InvalidInput
    );
    assert_eq!(
        logo.clone().with_border(33, QrColor::BLACK).unwrap_err(),
        FactorError::InvalidInput
    );
    assert_eq!(
        logo.clone().with_size_ratio(0.05).unwrap_err(),
        FactorError::InvalidInput
    );
    assert_eq!(
        logo.with_border_radius(f64::NAN).unwrap_err(),
        FactorError::InvalidInput
    );
    let same = TotpQrOptions::default().with_colors(QrColor::BLACK, QrColor::BLACK);
    let provisioning = provisioning();
    assert_eq!(
        provisioning.qr_svg(&same).unwrap_err(),
        FactorError::InvalidInput
    );
}
