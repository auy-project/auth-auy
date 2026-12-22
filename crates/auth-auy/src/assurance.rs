//! Assurance, ledger de fatores, step-up, hardening e portas de segundo fator.

use crate::contract::EvidenceRef;

/// Nível de garantia declarado (escala fechada inspirada em NIST 800-63B).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssuranceLevel {
    /// Um fator.
    Aal1,
    /// Dois fatores / fator forte.
    Aal2,
    /// Hardware/atestado e política mais forte.
    Aal3,
}

impl AssuranceLevel {
    /// Token estável.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aal1 => "aal1",
            Self::Aal2 => "aal2",
            Self::Aal3 => "aal3",
        }
    }

    /// Se este nível satisfaz o requisito mínimo.
    #[must_use]
    pub const fn satisfies(self, required: Self) -> bool {
        matches!(
            (self, required),
            (Self::Aal3, _) | (Self::Aal2, Self::Aal2 | Self::Aal1) | (Self::Aal1, Self::Aal1)
        )
    }
}

/// Origem explícita da assurance; nunca é inferida de sessão, claim ou `amr` desconhecido.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AssuranceSource {
    /// Declarada pela política do provedor.
    Provider,
    /// Declarada por política local do root.
    Policy,
    /// Derivada de evidência opaca minimizada.
    Evidence(EvidenceRef),
}

/// Assurance com nível e fonte obrigatórios.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assurance {
    level: AssuranceLevel,
    source: AssuranceSource,
}

impl Assurance {
    /// Constrói assurance declarando explicitamente sua fonte.
    #[must_use]
    pub const fn new(level: AssuranceLevel, source: AssuranceSource) -> Self {
        Self { level, source }
    }

    /// Nível declarado.
    #[must_use]
    pub const fn level(&self) -> AssuranceLevel {
        self.level
    }

    /// Fonte declarada.
    #[must_use]
    pub const fn source(&self) -> &AssuranceSource {
        &self.source
    }
}

/// Canal de OTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OtpChannel {
    /// SMS origin-bound.
    Sms,
    /// E-mail.
    Email,
    /// Push em aplicativo.
    Push,
}

/// Método de autenticação fechado; valor upstream desconhecido nunca vira string arbitrária.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthenticationMethod {
    /// Senha.
    Password,
    /// TOTP RFC 6238.
    Totp,
    /// WebAuthn/passkey.
    WebAuthn,
    /// Código de recuperação de uso único.
    RecoveryCode,
    /// OTP por canal declarado.
    Otp {
        /// Canal de entrega.
        channel: OtpChannel,
    },
    /// Link mágico.
    MagicLink,
    /// Identidade federada (OIDC/OAuth).
    Federated,
    /// Valor desconhecido; não eleva assurance nem é fator forte.
    Unknown,
}

impl AuthenticationMethod {
    /// Token canônico (compatível com `amr` quando aplicável).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "pwd",
            Self::Totp => "totp",
            Self::WebAuthn => "webauthn",
            Self::RecoveryCode => "recovery_code",
            Self::Otp {
                channel: OtpChannel::Sms,
            } => "sms",
            Self::Otp {
                channel: OtpChannel::Email,
            } => "email_otp",
            Self::Otp {
                channel: OtpChannel::Push,
            } => "push",
            Self::MagicLink => "magic_link",
            Self::Federated => "federated",
            Self::Unknown => "unknown",
        }
    }

    /// Se o método é forte o bastante para contar como segundo fator.
    #[must_use]
    pub const fn is_strong(self) -> bool {
        matches!(self, Self::Totp | Self::WebAuthn | Self::Otp { .. })
    }
}

/// Elegibilidade explícita de um fator para step-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StepUpEligibility {
    /// Pode satisfazer step-up.
    Eligible,
    /// Não pode satisfazer step-up por padrão.
    NotEligible,
}

/// Resistência declarada a phishing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PhishingResistance {
    /// Resistente (ex.: WebAuthn).
    Resistant,
    /// Não resistente (ex.: TOTP).
    NotResistant,
    /// Não declarada.
    Unknown,
}

/// Perfil declarado de um fator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FactorProfile {
    method: AuthenticationMethod,
    level: AssuranceLevel,
    eligibility: StepUpEligibility,
    resistance: PhishingResistance,
}

impl FactorProfile {
    /// Perfil customizado com decisões explícitas.
    #[must_use]
    pub const fn custom(
        method: AuthenticationMethod,
        level: AssuranceLevel,
        eligibility: StepUpEligibility,
        resistance: PhishingResistance,
    ) -> Self {
        Self {
            method,
            level,
            eligibility,
            resistance,
        }
    }

    /// Perfil TOTP: AAL2, step-up elegível, não resistente a phishing.
    #[must_use]
    pub const fn totp() -> Self {
        Self::custom(
            AuthenticationMethod::Totp,
            AssuranceLevel::Aal2,
            StepUpEligibility::Eligible,
            PhishingResistance::NotResistant,
        )
    }

    /// Perfil WebAuthn: AAL2, step-up elegível, resistente a phishing.
    #[must_use]
    pub const fn webauthn() -> Self {
        Self::custom(
            AuthenticationMethod::WebAuthn,
            AssuranceLevel::Aal2,
            StepUpEligibility::Eligible,
            PhishingResistance::Resistant,
        )
    }

    /// Perfil recovery padrão: não elegível para step-up.
    #[must_use]
    pub const fn recovery_code_default() -> Self {
        Self::custom(
            AuthenticationMethod::RecoveryCode,
            AssuranceLevel::Aal1,
            StepUpEligibility::NotEligible,
            PhishingResistance::NotResistant,
        )
    }

    /// Perfil recovery com opt-in explícito de step-up.
    #[must_use]
    pub const fn recovery_code_explicit_step_up() -> Self {
        Self::custom(
            AuthenticationMethod::RecoveryCode,
            AssuranceLevel::Aal2,
            StepUpEligibility::Eligible,
            PhishingResistance::NotResistant,
        )
    }

    /// Perfil de senha: AAL1, não elegível para step-up.
    #[must_use]
    pub const fn password() -> Self {
        Self::custom(
            AuthenticationMethod::Password,
            AssuranceLevel::Aal1,
            StepUpEligibility::NotEligible,
            PhishingResistance::NotResistant,
        )
    }

    /// Primeiro fator federado: AAL1, não elegível isolado para step-up.
    #[must_use]
    pub const fn federated() -> Self {
        Self::custom(
            AuthenticationMethod::Federated,
            AssuranceLevel::Aal1,
            StepUpEligibility::NotEligible,
            PhishingResistance::Unknown,
        )
    }

    /// Método declarado.
    #[must_use]
    pub const fn method(&self) -> AuthenticationMethod {
        self.method
    }

    /// Nível declarado pelo perfil.
    #[must_use]
    pub const fn level(&self) -> AssuranceLevel {
        self.level
    }

    /// Se conta como multifator.
    #[must_use]
    pub const fn mfa_equivalent(&self) -> bool {
        self.step_up_eligible()
            && (self.method.is_strong()
                || matches!(self.method, AuthenticationMethod::RecoveryCode))
    }

    /// Se pode satisfazer step-up.
    #[must_use]
    pub const fn step_up_eligible(&self) -> bool {
        matches!(self.eligibility, StepUpEligibility::Eligible)
    }

    /// Se é resistente a phishing.
    #[must_use]
    pub const fn phishing_resistant(&self) -> bool {
        matches!(self.resistance, PhishingResistance::Resistant)
    }
}
