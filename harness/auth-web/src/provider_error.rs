//! Erro fechado e redigido dos adaptadores de provedor.

use std::fmt;

/// Erro genérico de protocolo/configuração; nunca carrega token, código, PII ou URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderError {
    /// Configuração fixa inválida (provedor, URL, algoritmo ou tamanho).
    InvalidConfiguration,
    /// Endpoint/redirect/issuer fora da política de URL fixa (SSRF, esquema).
    SsrfRejected,
    /// Entrada do fluxo inválida (state, nonce, PKCE verifier, código).
    InvalidInput,
    /// Falha de transporte injetado.
    Transport,
    /// Endpoint de token recusou a troca.
    TokenEndpointRejected,
    /// Resposta de token fora do contrato mínimo.
    InvalidTokenResponse,
    /// `id_token` inválido, sem assinatura ou com chave desconhecida.
    InvalidIdToken,
    /// Algoritmo de assinatura fora da allowlist ou `none`.
    AlgorithmNotAllowed,
    /// `iss` divergente (claim ou resposta RFC 9207).
    IssuerMismatch,
    /// `aud`/`azp` inválidos.
    AudienceMismatch,
    /// `exp`/`iat`/`nbf` fora da janela com skew declarado.
    TokenExpired,
    /// `nonce` ausente ou divergente.
    NonceMismatch,
    /// `at_hash` divergente do `access_token` retornado.
    AtHashMismatch,
    /// E-mail marcado como verificado é inválido.
    InvalidEmail,
    /// Sujeito do provedor vazio ou inválido.
    InvalidSubject,
}

impl fmt::Display for ProviderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidConfiguration => "configuração de provedor inválida",
            Self::SsrfRejected => "URL de provedor rejeitada pela política",
            Self::InvalidInput => "entrada de login inválida",
            Self::Transport => "falha de transporte do provedor",
            Self::TokenEndpointRejected => "troca de código recusada",
            Self::InvalidTokenResponse => "resposta de token inválida",
            Self::InvalidIdToken => "identidade do provedor inválida",
            Self::AlgorithmNotAllowed => "algoritmo de assinatura não permitido",
            Self::IssuerMismatch => "emissor divergente",
            Self::AudienceMismatch => "audiência divergente",
            Self::TokenExpired => "token fora da validade",
            Self::NonceMismatch => "nonce divergente",
            Self::AtHashMismatch => "hash do access token divergente",
            Self::InvalidEmail => "e-mail verificado inválido",
            Self::InvalidSubject => "sujeito do provedor inválido",
        })
    }
}

impl std::error::Error for ProviderError {}
