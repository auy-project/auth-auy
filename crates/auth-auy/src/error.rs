//! Erros redigidos e estáveis do contrato de autenticação e recibos.

use core::fmt;

/// Envelope de erro do domínio de autenticação.
///
/// `code` é estável, `message` é legível, `reproduce` aponta um comando ou caminho existente
/// (ou uma reprodução interna explícita) e `hint` nunca repete segredo, token ou PII.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthError {
    code: &'static str,
    message: &'static str,
    reproduce: &'static str,
    hint: Option<&'static str>,
    retryable: bool,
}

impl AuthError {
    /// Cria um erro mínimo, sem dica e não retentável.
    #[must_use]
    pub const fn new(code: &'static str, message: &'static str, reproduce: &'static str) -> Self {
        Self {
            code,
            message,
            reproduce,
            hint: None,
            retryable: false,
        }
    }

    /// Acrescenta uma dica redigida.
    #[must_use]
    pub const fn with_hint(mut self, hint: &'static str) -> Self {
        self.hint = Some(hint);
        self
    }

    /// Marca o erro como retentável quando a política permitir.
    #[must_use]
    pub const fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }

    /// Código estável.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Mensagem legível e sem segredo.
    #[must_use]
    pub const fn message(&self) -> &'static str {
        self.message
    }

    /// Reprodução existente ou declaração interna explícita.
    #[must_use]
    pub const fn reproduce(&self) -> &'static str {
        self.reproduce
    }

    /// Próximo passo opcional, sem repetir valor sensível.
    #[must_use]
    pub const fn hint(&self) -> Option<&'static str> {
        self.hint
    }

    /// Se a operação pode ser repetida com segurança.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        self.retryable
    }

    /// Entrada inválida (erro de contrato, não de I/O).
    #[must_use]
    pub const fn invalid_input(field: &'static str) -> Self {
        Self::new(
            "auth.invalid_input",
            field,
            "cargo test -p auth-auy --all-features",
        )
    }

    /// Transição de fluxo inválida, replay ou consumo duplicado.
    #[must_use]
    pub const fn single_use(reason: &'static str) -> Self {
        Self::new(
            "auth.flow.single_use",
            reason,
            "cargo test -p auth-auy login_replay_is_rejected",
        )
    }

    /// Política ou estado exigem challenge em vez de permissão.
    #[must_use]
    pub const fn step_up_required() -> Self {
        Self::new(
            "auth.step_up_required",
            "prova de fator forte obrigatória",
            "cargo test -p auth-auy --test core_contract step_up",
        )
    }

    /// Porta ou adaptador indisponível; fecha em negação, nunca em permissão.
    #[must_use]
    pub const fn unavailable(component: &'static str) -> Self {
        Self::new(
            "auth.unavailable",
            component,
            "cargo test -p auth-auy --all-features",
        )
        .retryable()
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl core::error::Error for AuthError {}

/// Envelope de erro do domínio de recibos de ação.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptError {
    code: &'static str,
    message: &'static str,
    reproduce: &'static str,
    hint: Option<&'static str>,
    retryable: bool,
}

impl ReceiptError {
    /// Cria um erro mínimo, sem dica e não retentável.
    #[must_use]
    pub const fn new(code: &'static str, message: &'static str, reproduce: &'static str) -> Self {
        Self {
            code,
            message,
            reproduce,
            hint: None,
            retryable: false,
        }
    }

    /// Acrescenta uma dica redigida.
    #[must_use]
    pub const fn with_hint(mut self, hint: &'static str) -> Self {
        self.hint = Some(hint);
        self
    }

    /// Marca o erro como retentável.
    #[must_use]
    pub const fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }

    /// Código estável.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Mensagem legível e sem segredo.
    #[must_use]
    pub const fn message(&self) -> &'static str {
        self.message
    }

    /// Reprodução existente ou declaração interna explícita.
    #[must_use]
    pub const fn reproduce(&self) -> &'static str {
        self.reproduce
    }

    /// Próximo passo opcional.
    #[must_use]
    pub const fn hint(&self) -> Option<&'static str> {
        self.hint
    }

    /// Se a operação pode ser repetida com segurança.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        self.retryable
    }

    /// Algoritmo, suíte, schema ou feature não aceitos.
    #[must_use]
    pub const fn unsupported(what: &'static str) -> Self {
        Self::new(
            "receipt.unsupported",
            what,
            "cargo test -p auth-auy-receipts --all-features",
        )
    }

    /// Corpo, digest ou assinatura não conferem.
    #[must_use]
    pub const fn verification_failed(reason: &'static str) -> Self {
        Self::new(
            "receipt.verification_failed",
            reason,
            "cargo test -p auth-auy-receipts --all-features",
        )
    }

    /// Codificação CBOR fora do perfil determinístico ou acima dos limites.
    #[must_use]
    pub const fn malformed(reason: &'static str) -> Self {
        Self::new(
            "receipt.malformed",
            reason,
            "cargo test -p auth-auy-receipts --all-features",
        )
    }

    /// Chave desconhecida, revogada ou algoritmo fora da allowlist.
    #[must_use]
    pub const fn key_rejected(reason: &'static str) -> Self {
        Self::new(
            "receipt.key_rejected",
            reason,
            "cargo test -p auth-auy-receipts --all-features",
        )
    }
}

impl fmt::Display for ReceiptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl core::error::Error for ReceiptError {}
