//! Tipos de estilo e opções do QR Code TOTP.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use auth_auy::FactorError;
use qr_code_styling::types::{CornerDotType, CornerSquareType, DotType};

use crate::qr_render;

const MIN_QR_SIZE: u32 = 128;
const MAX_QR_SIZE: u32 = 2_048;
const MAX_QR_MARGIN: u32 = 256;
const MAX_LOGO_BYTES: usize = 1_048_576;
const MAX_LOGO_PADDING: u32 = 64;
const MAX_LOGO_BORDER: u32 = 32;
const MAX_LOGO_RADIUS: f64 = 32.0;
const MIN_LOGO_SIZE_RATIO: f64 = 0.10;
const MAX_LOGO_SIZE_RATIO: f64 = 0.35;

/// Cor RGB opaca para módulos, fundo e borda do logo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QrColor {
    pub(crate) r: u8,
    pub(crate) g: u8,
    pub(crate) b: u8,
}

impl QrColor {
    /// Preto opaco.
    pub const BLACK: Self = Self { r: 0, g: 0, b: 0 };
    /// Branco opaco.
    pub const WHITE: Self = Self {
        r: 255,
        g: 255,
        b: 255,
    };

    /// Cria uma cor RGB opaca.
    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    pub(crate) fn to_hex(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }
}

/// Formato visual dos módulos de dados.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QrModuleShape {
    /// Quadrados tradicionais.
    #[default]
    Square,
    /// Pontos circulares.
    Dots,
    /// Quadrados arredondados com adaptação de vizinhança.
    Rounded,
    /// Estilo classy com um canto arredondado.
    Classy,
    /// Estilo classy com mais bordas arredondadas.
    ClassyRounded,
    /// Cantos extra arredondados.
    ExtraRounded,
}

impl QrModuleShape {
    pub(crate) const fn to_dot_type(self) -> DotType {
        match self {
            Self::Square => DotType::Square,
            Self::Dots => DotType::Dots,
            Self::Rounded => DotType::Rounded,
            Self::Classy => DotType::Classy,
            Self::ClassyRounded => DotType::ClassyRounded,
            Self::ExtraRounded => DotType::ExtraRounded,
        }
    }
}

/// Formato do quadrado externo dos padrões de posicionamento (finder patterns).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QrFinderShape {
    /// Quadrado simples.
    #[default]
    Square,
    /// Anel/dot.
    Dot,
    /// Cantos extra arredondados.
    ExtraRounded,
    /// Desenha o padrão módulo a módulo usando o formato dos dados.
    FromDots,
}

impl QrFinderShape {
    pub(crate) const fn to_corner_square_type(self) -> CornerSquareType {
        match self {
            Self::Square => CornerSquareType::Square,
            Self::Dot => CornerSquareType::Dot,
            Self::ExtraRounded => CornerSquareType::ExtraRounded,
            Self::FromDots => CornerSquareType::FromDots,
        }
    }
}

/// Formato do centro dos padrões de posicionamento.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QrFinderCenterShape {
    /// Quadrado simples (compatível com leitores antigos).
    #[default]
    Square,
    /// Ponto circular.
    Dot,
    /// Desenha o centro usando o formato dos dados.
    FromDots,
}

impl QrFinderCenterShape {
    pub(crate) const fn to_corner_dot_type(self) -> CornerDotType {
        match self {
            Self::Square => CornerDotType::Square,
            Self::Dot => CornerDotType::Dot,
            Self::FromDots => CornerDotType::FromDots,
        }
    }
}

/// Logo centralizado (PNG, JPEG ou WebP em bytes já confiáveis do root).
#[derive(Clone)]
pub struct QrLogo {
    pub(crate) bytes: Vec<u8>,
    pub(crate) size_ratio: f64,
    pub(crate) padding: u32,
    pub(crate) border_width: u32,
    pub(crate) border_color: QrColor,
    pub(crate) border_radius: f64,
}

impl QrLogo {
    /// Cria um logo validado; formatos aceitos: PNG, JPEG e WebP (até 1 MiB).
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::InvalidInput`] para bytes vazios, grandes demais ou
    /// fora dos formatos raster suportados.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, FactorError> {
        let bytes = bytes.into();
        if bytes.is_empty() || bytes.len() > MAX_LOGO_BYTES || !supported_logo(&bytes) {
            return Err(FactorError::InvalidInput);
        }
        Ok(Self {
            bytes,
            size_ratio: 0.25,
            padding: 8,
            border_width: 2,
            border_color: QrColor::WHITE,
            border_radius: 4.0,
        })
    }

    /// Proporção do logo no espaço reservado (0.10..=0.35).
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::InvalidInput`] para valor não finito ou fora do intervalo.
    pub fn with_size_ratio(mut self, size_ratio: f64) -> Result<Self, FactorError> {
        if !size_ratio.is_finite()
            || !(MIN_LOGO_SIZE_RATIO..=MAX_LOGO_SIZE_RATIO).contains(&size_ratio)
        {
            return Err(FactorError::InvalidInput);
        }
        self.size_ratio = size_ratio;
        Ok(self)
    }

    /// Espaço livre (em pixels do SVG) entre o logo e os módulos (0..=64).
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::InvalidInput`] para padding acima do limite.
    pub fn with_padding(mut self, padding: u32) -> Result<Self, FactorError> {
        if padding > MAX_LOGO_PADDING {
            return Err(FactorError::InvalidInput);
        }
        self.padding = padding;
        Ok(self)
    }

    /// Borda ao redor do espaço do logo; `width` 0 desliga a borda.
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::InvalidInput`] para largura acima do limite.
    pub fn with_border(mut self, width: u32, color: QrColor) -> Result<Self, FactorError> {
        if width > MAX_LOGO_BORDER {
            return Err(FactorError::InvalidInput);
        }
        self.border_width = width;
        self.border_color = color;
        Ok(self)
    }

    /// Raio dos cantos da borda do logo (0..=32 pixels).
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::InvalidInput`] para raio não finito ou fora do intervalo.
    pub fn with_border_radius(mut self, radius: f64) -> Result<Self, FactorError> {
        if !radius.is_finite() || !(0.0..=MAX_LOGO_RADIUS).contains(&radius) {
            return Err(FactorError::InvalidInput);
        }
        self.border_radius = radius;
        Ok(self)
    }
}

impl fmt::Debug for QrLogo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QrLogo")
            .field("bytes", &self.bytes.len())
            .field("size_ratio", &self.size_ratio)
            .field("padding", &self.padding)
            .field("border_width", &self.border_width)
            .field("border_color", &self.border_color)
            .field("border_radius", &self.border_radius)
            .finish()
    }
}

/// Opções de renderização do QR Code TOTP em SVG.
#[derive(Clone, Debug)]
pub struct TotpQrOptions {
    pub(crate) size: u32,
    pub(crate) margin: u32,
    pub(crate) module_shape: QrModuleShape,
    pub(crate) finder_shape: QrFinderShape,
    pub(crate) finder_center_shape: QrFinderCenterShape,
    pub(crate) foreground: QrColor,
    pub(crate) background: QrColor,
    pub(crate) logo: Option<QrLogo>,
}

impl Default for TotpQrOptions {
    fn default() -> Self {
        Self {
            size: 256,
            margin: 24,
            module_shape: QrModuleShape::Square,
            finder_shape: QrFinderShape::Square,
            finder_center_shape: QrFinderCenterShape::Square,
            foreground: QrColor::BLACK,
            background: QrColor::WHITE,
            logo: None,
        }
    }
}

impl TotpQrOptions {
    /// Cria opções com lado e margem quiet-zone explícitos (`size` 128..=2048).
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::InvalidInput`] para lado/margem fora dos limites ou
    /// quando a margem não deixa área útil para o QR.
    pub fn new(size: u32, margin: u32) -> Result<Self, FactorError> {
        validate_canvas(size, margin)?;
        Ok(Self {
            size,
            margin,
            ..Self::default()
        })
    }

    /// Ajusta o lado do SVG validando a margem atual.
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::InvalidInput`] para lado fora dos limites.
    pub fn with_size(mut self, size: u32) -> Result<Self, FactorError> {
        validate_canvas(size, self.margin)?;
        self.size = size;
        Ok(self)
    }

    /// Ajusta a margem quiet-zone em pixels.
    ///
    /// # Errors
    ///
    /// Devolve [`FactorError::InvalidInput`] para margem fora dos limites.
    pub fn with_margin(mut self, margin: u32) -> Result<Self, FactorError> {
        validate_canvas(self.size, margin)?;
        self.margin = margin;
        Ok(self)
    }

    /// Define o formato dos módulos de dados.
    #[must_use]
    pub const fn with_module_shape(mut self, shape: QrModuleShape) -> Self {
        self.module_shape = shape;
        self
    }

    /// Define o formato externo dos padrões de posicionamento.
    #[must_use]
    pub const fn with_finder_shape(mut self, shape: QrFinderShape) -> Self {
        self.finder_shape = shape;
        self
    }

    /// Define o formato do centro dos padrões de posicionamento.
    #[must_use]
    pub const fn with_finder_center_shape(mut self, shape: QrFinderCenterShape) -> Self {
        self.finder_center_shape = shape;
        self
    }

    /// Define as cores de frente e fundo.
    #[must_use]
    pub const fn with_colors(mut self, foreground: QrColor, background: QrColor) -> Self {
        self.foreground = foreground;
        self.background = background;
        self
    }

    /// Adiciona um logo centralizado com padding e borda.
    #[must_use]
    pub fn with_logo(mut self, logo: QrLogo) -> Self {
        self.logo = Some(logo);
        self
    }

    pub(crate) fn render(&self, uri: &str) -> Result<String, FactorError> {
        qr_render::render(self, uri)
    }
}

fn validate_canvas(size: u32, margin: u32) -> Result<(), FactorError> {
    if !(MIN_QR_SIZE..=MAX_QR_SIZE).contains(&size)
        || margin > MAX_QR_MARGIN
        || margin
            .checked_mul(2)
            .is_none_or(|double_margin| double_margin >= size)
    {
        return Err(FactorError::InvalidInput);
    }
    Ok(())
}

fn supported_logo(bytes: &[u8]) -> bool {
    const PNG_SIGNATURE: &[u8] = &[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
    bytes.starts_with(PNG_SIGNATURE)
        || bytes.starts_with(&[0xff, 0xd8])
        || (bytes.starts_with(b"RIFF") && bytes.get(8..12).is_some_and(|chunk| chunk == b"WEBP"))
}
