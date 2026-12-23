//! `Authorizer` do `router-auy` apoiado em sessão, política e RBAC explícitos.

use std::fmt;
use std::sync::Arc;

use auth_auy::{
    AccessContext, AccessRequest, AssuranceLevel, AuthEngine, AuthError, Authority, AuthzPolicy,
    BoxFuture, Decision, EffectClass, HumanSession, RequestTarget, SessionId, SubjectId, TenantId,
    TenantScope, Timestamp,
};
use auth_auy_rbac::{GrantSource, RbacPolicy};
use http::{HeaderMap, StatusCode};
use router_auy::adapter::App;
use router_auy::authority::{AuthContext, Authorization, Authorizer, AuthorizerFuture};
use router_auy::contract::EffectClass as RouteEffectClass;
use router_auy::error::{ErrorEnvelope, RouteError};

use crate::access::{AccessTable, ManifestError, RouteAccess, ScopeRule};
use crate::cookie::SessionCookieName;

/// Relógio injetado do adaptador; o núcleo continua sem leitura de tempo global.
pub trait Clock: Send + Sync {
    /// Instante lógico atual.
    fn now(&self) -> Timestamp;
}

/// Relógio do sistema para composition roots `std`.
#[derive(Clone, Copy, Debug)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        auth_auy::SystemClock::now()
    }
}

/// Resolve o tenant ativo a partir de fatos do servidor.
///
/// O adaptador entrega o sujeito e a sessão opacos; nunca path, query, header ou corpo.
/// Devolver `Ok(None)` nega a operação de tenant (`Forbidden`); erro vira indisponibilidade.
pub trait TenantResolver: Send + Sync {
    /// Tenant ativo da sessão, se existir.
    fn active_tenant<'a>(
        &'a self,
        subject: &'a SubjectId,
        session: &'a SessionId,
    ) -> BoxFuture<'a, Result<Option<TenantId>, AuthError>>;
}

/// Future de carga de política devolvida por [`PolicyLoader`].
pub type PolicyFuture<'a> = BoxFuture<'a, Result<Arc<dyn AuthzPolicy>, AuthError>>;

/// Carrega a política de autorização aplicável ao sujeito.
///
/// Implementações típicas: [`StaticPolicyLoader`] para uma política fixa ou
/// [`RbacPolicyLoader`] para montar o snapshot de grants do sujeito.
pub trait PolicyLoader: Send + Sync {
    /// Devolve uma política pronta para a decisão da requisição.
    fn load<'a>(&'a self, subject: &'a SubjectId) -> PolicyFuture<'a>;
}

/// Carregador de política fixa compartilhada; nunca altera a política por requisição.
pub struct StaticPolicyLoader {
    policy: Arc<dyn AuthzPolicy>,
}

impl StaticPolicyLoader {
    /// Cria o carregador explícito.
    #[must_use]
    pub fn new(policy: Arc<dyn AuthzPolicy>) -> Self {
        Self { policy }
    }
}

impl PolicyLoader for StaticPolicyLoader {
    fn load<'a>(&'a self, _subject: &'a SubjectId) -> PolicyFuture<'a> {
        Box::pin(async move { Ok(Arc::clone(&self.policy)) })
    }
}

/// Carregador que obtém `Grants` do sujeito e constrói [`RbacPolicy`] por requisição.
pub struct RbacPolicyLoader {
    grants: Arc<dyn GrantSource>,
}

impl RbacPolicyLoader {
    /// Cria o carregador com a fonte de grants injetada.
    #[must_use]
    pub fn new(grants: Arc<dyn GrantSource>) -> Self {
        Self { grants }
    }
}

impl PolicyLoader for RbacPolicyLoader {
    fn load<'a>(&'a self, subject: &'a SubjectId) -> PolicyFuture<'a> {
        Box::pin(async move {
            let snapshot = self.grants.load(subject).await?;
            let policy: Arc<dyn AuthzPolicy> = Arc::new(RbacPolicy::new(snapshot));
            Ok(policy)
        })
    }
}

/// Runtime de sessão por cookie opaco, engine e relógio injetados.
#[derive(Clone)]
pub struct SessionRuntime {
    engine: Arc<AuthEngine>,
    cookie: SessionCookieName,
    clock: Arc<dyn Clock>,
}

impl SessionRuntime {
    /// Compõe o runtime com todos os componentes obrigatórios.
    #[must_use]
    pub fn new(engine: Arc<AuthEngine>, cookie: SessionCookieName, clock: Arc<dyn Clock>) -> Self {
        Self {
            engine,
            cookie,
            clock,
        }
    }

    async fn active(&self, headers: &HeaderMap) -> Result<Option<HumanSession>, AuthError> {
        let Some(raw) = self.cookie.read(headers) else {
            return Ok(None);
        };
        let Ok(session_id) = SessionId::try_new(raw) else {
            return Ok(None);
        };
        self.engine
            .active_session(&session_id, self.clock.now())
            .await
    }
}

/// Modo explícito de confirmação para `Decision::Confirm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationMode {
    /// Nenhum ledger configurado; `Confirm` é negado.
    Absent,
    /// Ledger configurado; `Confirm` só passa na rota consequente para o router decidir.
    Required,
}

/// Identidade verificada entregue ao handler através do `Grant`.
///
/// Contém somente sujeito pseudônimo e assurance; cookie, token e sessão não entram
/// no contexto nem no `Debug`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpPrincipal {
    subject: SubjectId,
    assurance: AssuranceLevel,
}

impl HttpPrincipal {
    const fn new(subject: SubjectId, assurance: AssuranceLevel) -> Self {
        Self { subject, assurance }
    }

    /// Sujeito pseudônimo verificado.
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// Nível de assurance verificado.
    #[must_use]
    pub const fn assurance(&self) -> AssuranceLevel {
        self.assurance
    }
}

/// Erro de configuração detectado antes de servir.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Alguma regra usa `ScopeRule::Tenant`, mas nenhum `TenantResolver` foi injetado.
    MissingTenantResolver,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTenantResolver => {
                formatter.write_str("AccessTable exige TenantResolver para operações de tenant")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Builder inicial de [`HttpAuthorizer`]; exige tabela de acesso em seguida.
pub struct HttpAuthorizerBuilder {
    sessions: SessionRuntime,
    policy_loader: Arc<dyn PolicyLoader>,
}

impl HttpAuthorizerBuilder {
    /// Registra a tabela de acesso explícita.
    #[must_use]
    pub fn access(self, access: AccessTable) -> AccessConfigured {
        AccessConfigured {
            sessions: self.sessions,
            policy_loader: self.policy_loader,
            access,
        }
    }
}

/// Builder com tabela de acesso; exige modo de confirmação em seguida.
pub struct AccessConfigured {
    sessions: SessionRuntime,
    policy_loader: Arc<dyn PolicyLoader>,
    access: AccessTable,
}

impl AccessConfigured {
    /// Declara se há ledger de confirmação para efeitos consequentes.
    #[must_use]
    pub fn confirmation(self, confirmation: ConfirmationMode) -> ConfirmationConfigured {
        ConfirmationConfigured {
            sessions: self.sessions,
            policy_loader: self.policy_loader,
            access: self.access,
            confirmation,
            tenant_resolver: None,
        }
    }
}

/// Builder completo; aceita resolver de tenant e fecha o autorizador.
pub struct ConfirmationConfigured {
    sessions: SessionRuntime,
    policy_loader: Arc<dyn PolicyLoader>,
    access: AccessTable,
    confirmation: ConfirmationMode,
    tenant_resolver: Option<Arc<dyn TenantResolver>>,
}

impl ConfirmationConfigured {
    /// Injeta o resolvedor de tenant; obrigatório quando alguma regra usa tenant.
    #[must_use]
    pub fn tenant_resolver(mut self, resolver: Arc<dyn TenantResolver>) -> Self {
        self.tenant_resolver = Some(resolver);
        self
    }

    /// Fecha o autorizador validando a coerência entre regras e portas.
    ///
    /// # Errors
    ///
    /// Devolve [`ConfigError::MissingTenantResolver`] se houver regra de tenant sem
    /// resolvedor injetado.
    pub fn build(self) -> Result<HttpAuthorizer, ConfigError> {
        if self.access.needs_tenant_resolver() && self.tenant_resolver.is_none() {
            return Err(ConfigError::MissingTenantResolver);
        }
        Ok(HttpAuthorizer {
            sessions: self.sessions,
            policy_loader: self.policy_loader,
            access: self.access,
            confirmation: self.confirmation,
            tenant_resolver: self.tenant_resolver,
        })
    }
}

/// Autorizador HTTP que traduz a porta do `router-auy` para `auth-auy` + RBAC.
#[derive(Clone)]
pub struct HttpAuthorizer {
    sessions: SessionRuntime,
    policy_loader: Arc<dyn PolicyLoader>,
    access: AccessTable,
    confirmation: ConfirmationMode,
    tenant_resolver: Option<Arc<dyn TenantResolver>>,
}

impl HttpAuthorizer {
    /// Inicia o builder explícito; sessão e carregador de política são obrigatórios.
    #[must_use]
    pub fn builder(
        sessions: SessionRuntime,
        policy_loader: Arc<dyn PolicyLoader>,
    ) -> HttpAuthorizerBuilder {
        HttpAuthorizerBuilder {
            sessions,
            policy_loader,
        }
    }

    /// Valida a tabela de acesso e os cookies declarados contra o registry fechado do app.
    ///
    /// Deve ser chamado no boot: operação autenticada sem regra, regra sobrando, rota
    /// autenticada sem `cookie = session(...)` ou cookie de sessão divergente do
    /// `SessionRuntime` viram erro de manifesto, nunca decisão implícita em runtime.
    ///
    /// # Errors
    ///
    /// Propaga [`ManifestError`] da tabela ou de cookie incompatível.
    pub fn bind_app(&self, app: &App) -> Result<(), ManifestError> {
        let expected = self.sessions.cookie.policy();
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace_result!(public, "auth", "auth.router.authorizer.bind_app", {
                self.access.bind_app_with_cookie(app, expected)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            self.access.bind_app_with_cookie(app, expected)
        }
    }

    async fn decide_inner(&self, context: &AuthContext<'_>) -> Result<Authorization, RouteError> {
        let access = self
            .access
            .rule(context.operation)
            .ok_or(RouteError::Forbidden)?;
        let session = self.resolve_session(context.headers).await?;
        if !session
            .session()
            .assurance()
            .level()
            .satisfies(access.min_assurance())
        {
            return Err(RouteError::StepUpRequired);
        }
        let scope = self.resolve_scope(access, &session).await?;
        let request = Self::build_request(context, access, scope)?;
        let subject = session.session().subject();
        let policy = self
            .policy_loader
            .load(subject)
            .await
            .map_err(|_error| unavailable())?;
        let access_context = AccessContext::try_new(Authority::Human(session), None);
        let decision = Self::evaluate(policy.as_ref(), &access_context, &request);
        Self::map_decision(
            &decision,
            &access_context,
            context.effect,
            self.confirmation,
        )
    }

    async fn resolve_session(&self, headers: &HeaderMap) -> Result<HumanSession, RouteError> {
        match self.sessions.active(headers).await {
            Ok(Some(session)) => Ok(session),
            Ok(None) => Err(RouteError::Unauthenticated),
            Err(_error) => Err(unavailable()),
        }
    }

    async fn resolve_scope(
        &self,
        access: &RouteAccess,
        session: &HumanSession,
    ) -> Result<TenantScope, RouteError> {
        match access.scope() {
            ScopeRule::Global => Ok(TenantScope::Global),
            ScopeRule::Tenant => {
                let resolver = self.tenant_resolver.as_ref().ok_or(RouteError::Forbidden)?;
                let subject = session.session().subject();
                let session_id = session.session().session();
                match resolver.active_tenant(subject, session_id).await {
                    Ok(Some(tenant)) => Ok(TenantScope::Tenant(tenant)),
                    Ok(None) => Err(RouteError::Forbidden),
                    Err(_error) => Err(unavailable()),
                }
            }
        }
    }

    fn build_request(
        context: &AuthContext<'_>,
        access: &RouteAccess,
        scope: TenantScope,
    ) -> Result<AccessRequest, RouteError> {
        let effect = auth_effect(context.effect)?;
        let target = RequestTarget::try_new(
            access.action().clone(),
            access.resource().clone(),
            scope,
            access.audience().clone(),
            access.purpose().clone(),
        );
        Ok(AccessRequest::try_new(target, effect))
    }

    fn evaluate(
        policy: &dyn AuthzPolicy,
        context: &AccessContext,
        request: &AccessRequest,
    ) -> Decision {
        #[cfg(feature = "telemetry")]
        {
            commons_auy::auy_trace!(public, "auth", "auth.router.policy.decide", {
                policy.decide(context, request)
            })
        }
        #[cfg(not(feature = "telemetry"))]
        {
            policy.decide(context, request)
        }
    }

    fn map_decision(
        decision: &Decision,
        context: &AccessContext,
        route_effect: RouteEffectClass,
        confirmation: ConfirmationMode,
    ) -> Result<Authorization, RouteError> {
        match decision {
            Decision::Permit => granted(context),
            Decision::Deny { .. } => Err(RouteError::Forbidden),
            Decision::StepUp { .. } => Err(RouteError::StepUpRequired),
            Decision::RequireEnrollment { .. } => Err(RouteError::EnrollmentRequired),
            Decision::Review { .. } => Err(RouteError::ReviewRequired),
            Decision::Confirm { effect } => {
                confirm_authorization(*effect, context, route_effect, confirmation)
            }
        }
    }
}

impl Authorizer for HttpAuthorizer {
    fn decide<'a>(&'a self, context: &'a AuthContext<'_>) -> AuthorizerFuture<'a> {
        Box::pin(async move { self.decide_inner(context).await })
    }
}

fn granted(context: &AccessContext) -> Result<Authorization, RouteError> {
    let Authority::Human(human) = context.authority() else {
        return Err(RouteError::Forbidden);
    };
    let principal = HttpPrincipal::new(
        human.session().subject().clone(),
        human.session().assurance().level(),
    );
    Ok(Authorization::session().with_context(principal))
}

fn confirm_authorization(
    effect: EffectClass,
    context: &AccessContext,
    route_effect: RouteEffectClass,
    confirmation: ConfirmationMode,
) -> Result<Authorization, RouteError> {
    let allowed = effect == EffectClass::Consequential
        && route_effect == RouteEffectClass::Consequential
        && confirmation == ConfirmationMode::Required;
    if allowed {
        granted(context)
    } else {
        Err(RouteError::Forbidden)
    }
}

const fn auth_effect(effect: RouteEffectClass) -> Result<EffectClass, RouteError> {
    match effect {
        RouteEffectClass::ReadOnly => Ok(EffectClass::ReadOnly),
        RouteEffectClass::Mutating => Ok(EffectClass::Mutating),
        RouteEffectClass::Consequential => Ok(EffectClass::Consequential),
        _ => Err(RouteError::Forbidden),
    }
}

fn unavailable() -> RouteError {
    RouteError::Domain {
        status: StatusCode::SERVICE_UNAVAILABLE,
        envelope: ErrorEnvelope {
            code: "auth.unavailable",
            message: "autenticação indisponível".into(),
            reproduce: String::new().into(),
            hint: None,
            retryable: true,
        },
    }
}
