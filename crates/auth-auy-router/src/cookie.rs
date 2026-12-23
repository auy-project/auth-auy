//! Cookies de sessão opacos e cabeçalhos `Set-Cookie` do adaptador.

use auth_auy::{AuthError, SessionId};
use http::HeaderMap;
use router_auy::contract::CookiePolicy;
use router_auy::policy::cookie_value;

/// Nome estático de cookie de sessão com prefixo `__Host-`.
///
/// O nome é validado uma vez e não pode ser escolhido por requisição, ambiente ou
/// configuração dinâmica. Ele deve coincidir com o declarado pela rota em
/// `cookie = session("<nome>")`; quem garante essa correspondência é o manifesto do
/// `router-auy`, que recusa `Set-Cookie` fora do declarado.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionCookieName(&'static str);

impl SessionCookieName {
    /// Cria o nome validado de cookie de sessão.
    ///
    /// Exige prefixo `__Host-`, sufixo não vazio, até 64 bytes ASCII de
    /// `[A-Za-z0-9_-]` e nenhum separador/controle.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] para nome fora do formato.
    pub fn try_new(name: &'static str) -> Result<Self, AuthError> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.router.cookie_name.try_new", {
                Self::try_new_inner(name)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            Self::try_new_inner(name)
        }
    }

    fn try_new_inner(name: &'static str) -> Result<Self, AuthError> {
        let Some(suffix) = name.strip_prefix("__Host-") else {
            return Err(AuthError::invalid_input(
                "cookie de sessão exige prefixo __Host-",
            ));
        };
        if suffix.is_empty()
            || name.len() > 64
            || !suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(AuthError::invalid_input(
                "nome de cookie de sessão inválido",
            ));
        }
        Ok(Self(name))
    }

    /// Nome estático do cookie.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }

    /// Política de cookie de sessão correspondente para o manifesto do router.
    #[must_use]
    pub const fn policy(self) -> CookiePolicy {
        CookiePolicy::session(self.0)
    }

    /// Lê o valor bruto do cookie da requisição, se presente.
    #[must_use]
    pub fn read(self, headers: &HeaderMap) -> Option<&str> {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace!(public, "auth", "auth.router.cookie_name.read", {
                cookie_value(headers, self.0)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            cookie_value(headers, self.0)
        }
    }

    /// Gera `Set-Cookie` de sessão opaca com atributos fixos seguros.
    ///
    /// O cookie não recebe `Max-Age`: a validade lógica é do `SessionStore`/`AuthEngine`
    /// e o navegador o trata como cookie de sessão. A rota deve declarar
    /// `cookie = session("<nome>")` para que o router aceite este cabeçalho.
    ///
    /// # Errors
    ///
    /// Devolve [`AuthError::invalid_input`] se o identificador contiver caractere que
    /// não pode entrar em `cookie-octet`.
    pub fn session_header(self, session: &SessionId) -> Result<String, AuthError> {
        let raw = session.as_str();
        if raw.is_empty()
            || raw
                .bytes()
                .any(|byte| !byte.is_ascii_graphic() || matches!(byte, b';' | b',' | b'"' | b'\\'))
        {
            return Err(AuthError::invalid_input("identificador de sessão inválido"));
        }
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.router.cookie.session_header", {
                Ok(format!(
                    "{}={raw}; Path=/; Secure; HttpOnly; SameSite=Lax",
                    self.0
                ))
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            Ok(format!(
                "{}={raw}; Path=/; Secure; HttpOnly; SameSite=Lax",
                self.0
            ))
        }
    }

    /// Gera `Set-Cookie` de deleção (`Max-Age=0`) com os mesmos atributos seguros.
    #[must_use]
    pub fn clear_header(self) -> String {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace!(public, "auth", "auth.router.cookie_name.clear_header", {
                format!(
                    "{}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
                    self.0
                )
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            format!(
                "{}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
                self.0
            )
        }
    }
}

#[cfg(test)]
#[path = "cookie.test.rs"]
mod tests;
