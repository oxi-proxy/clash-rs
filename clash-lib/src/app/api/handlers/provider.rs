use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::Arc,
};

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use std::sync::RwLock;

use crate::{
    RuntimeComponents,
    app::{
        api::{
            AppState,
            handlers::{
                ApiError, Message, proxy::test_delay, rule::RulesResponse,
                utils::DelayRequest,
            },
        },
        outbound::manager::{ProxyEntry, ThreadSafeOutboundManager},
        remote_content_manager::providers::{
            ProviderInfo, proxy_provider::ArcProxyProvider,
            rule_provider::ThreadSafeRuleProvider,
        },
        router::ArcRouter,
    },
    proxy::AnyOutboundHandler,
    session::{Network, Session, SocksAddr, Type},
};
#[derive(Clone)]
struct ProviderState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

impl ProviderState {
    fn outbound_manager(&self) -> ThreadSafeOutboundManager {
        self.components.read().unwrap().outbound_manager.clone()
    }
}

pub fn routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
) -> Router<Arc<AppState>> {
    let state = ProviderState { components };
    Router::new()
        .route("/", get(get_providers))
        .nest(
            "/{provider_name}",
            Router::new()
                .route("/", get(get_provider).put(update_provider))
                .route("/healthcheck", get(provider_healthcheck))
                .nest(
                    "/{proxy_name}",
                    Router::new()
                        .route("/", get(get_proxy))
                        .route("/healthcheck", get(get_proxy_delay))
                        .layer(middleware::from_fn_with_state(
                            state.clone(),
                            find_proxy_provider_proxy_by_name,
                        ))
                        .with_state(state.clone()),
                )
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    find_proxy_provider_by_name,
                ))
                .with_state(state.clone()),
        )
        .with_state(state)
}

#[derive(Serialize)]
struct ProvidersResponse<T> {
    providers: HashMap<String, T>,
}

#[derive(Serialize)]
struct ProxyProviderEntry {
    #[serde(flatten)]
    info: ProviderInfo,
    proxies: Vec<ProxyEntry>,
}

async fn get_providers(State(state): State<ProviderState>) -> impl IntoResponse {
    let outbound_manager = state.outbound_manager();
    let mut providers = HashMap::new();
    for (name, p) in outbound_manager.get_proxy_providers() {
        let proxies = p.proxies().await;
        let proxies = futures::future::join_all(
            proxies.iter().map(|x| outbound_manager.get_proxy(x)),
        )
        .await;
        let info = p.info().await;
        providers.insert(name, ProxyProviderEntry { info, proxies });
    }
    Json(ProvidersResponse { providers })
}

#[derive(Deserialize)]
struct ProviderNamePath {
    provider_name: String,
}
async fn find_proxy_provider_by_name(
    State(state): State<ProviderState>,
    Path(ProviderNamePath { provider_name }): Path<ProviderNamePath>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let provider = state
        .outbound_manager()
        .get_proxy_provider(&provider_name)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("proxy provider {provider_name} not found"),
            )
        })?;
    req.extensions_mut().insert(provider);
    Ok(next.run(req).await)
}

async fn get_provider(
    Extension(provider): Extension<ArcProxyProvider>,
) -> impl IntoResponse {
    Json(provider.info().await)
}

async fn update_provider(
    Extension(provider): Extension<ArcProxyProvider>,
) -> Result<(StatusCode, Json<Message>), ApiError> {
    provider.update().await.map_err(|err| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "update proxy provider {} failed with error {}",
                provider.name(),
                err
            ),
        )
    })?;
    Ok((
        StatusCode::ACCEPTED,
        Json(Message::new("provider update started")),
    ))
}

async fn provider_healthcheck(
    Extension(provider): Extension<ArcProxyProvider>,
) -> impl IntoResponse {
    provider.healthcheck().await;

    (
        StatusCode::ACCEPTED,
        Json(Message::new("provider healthcheck started")),
    )
}

#[derive(Deserialize)]
struct ProviderProxyPath {
    proxy_name: String,
}
async fn find_proxy_provider_proxy_by_name(
    Extension(provider): Extension<ArcProxyProvider>,
    Path(ProviderProxyPath { proxy_name }): Path<ProviderProxyPath>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let proxies = provider.proxies().await;
    let proxy =
        proxies
            .iter()
            .find(|x| x.name() == proxy_name)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    format!(
                        "proxy {} not found in provider {}",
                        proxy_name,
                        provider.name()
                    ),
                )
            })?;
    req.extensions_mut().insert(proxy.clone());
    Ok(next.run(req).await)
}

async fn get_proxy(
    Extension(proxy): Extension<AnyOutboundHandler>,
    State(state): State<ProviderState>,
) -> impl IntoResponse {
    let outbound_manager = state.outbound_manager();
    Json(outbound_manager.get_proxy(&proxy).await)
}

async fn get_proxy_delay(
    State(state): State<ProviderState>,
    Extension(proxy): Extension<AnyOutboundHandler>,
    Query(q): Query<DelayRequest>,
) -> impl IntoResponse {
    test_delay(&state.outbound_manager(), proxy, &q).await
}

// ── Rule provider routes ────────────────────────────────────────────────────

#[derive(Clone)]
struct RuleProviderState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

impl RuleProviderState {
    fn router(&self) -> ArcRouter {
        self.components.read().unwrap().router.clone()
    }
}

fn find_rule_provider(
    router: &ArcRouter,
    name: &str,
) -> Result<ThreadSafeRuleProvider, ApiError> {
    router
        .get_rule_providers()
        .get(name)
        .cloned()
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("rule provider {name} not found"),
            )
        })
}

pub fn rule_routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
) -> Router<Arc<AppState>> {
    let state = RuleProviderState { components };
    Router::new()
        .route("/", get(get_rule_providers))
        .route(
            "/{provider_name}",
            get(get_rule_provider).put(update_rule_provider),
        )
        .route("/{provider_name}/rules", get(get_rule_provider_rules))
        .route("/{provider_name}/match", get(match_rule_provider))
        .with_state(state)
}

async fn get_rule_providers(
    State(state): State<RuleProviderState>,
) -> impl IntoResponse {
    let mut providers = HashMap::new();
    for (name, p) in state.router().get_rule_providers() {
        providers.insert(name.clone(), p.info().await);
    }
    Json(ProvidersResponse { providers })
}

#[derive(Deserialize)]
struct RuleProviderNamePath {
    provider_name: String,
}

async fn get_rule_provider(
    State(state): State<RuleProviderState>,
    Path(RuleProviderNamePath { provider_name }): Path<RuleProviderNamePath>,
) -> Result<impl IntoResponse, ApiError> {
    Ok(Json(
        find_rule_provider(&state.router(), &provider_name)?
            .info()
            .await,
    ))
}

async fn update_rule_provider(
    State(state): State<RuleProviderState>,
    Path(RuleProviderNamePath { provider_name }): Path<RuleProviderNamePath>,
) -> Result<(StatusCode, Json<Message>), ApiError> {
    find_rule_provider(&state.router(), &provider_name)?
        .update()
        .await
        .map_err(|err| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("update rule provider {provider_name} failed: {err}"),
            )
        })?;
    Ok((
        StatusCode::ACCEPTED,
        Json(Message::new("rule provider update started")),
    ))
}

async fn get_rule_provider_rules(
    State(state): State<RuleProviderState>,
    Path(RuleProviderNamePath { provider_name }): Path<RuleProviderNamePath>,
) -> Result<impl IntoResponse, ApiError> {
    let rules = find_rule_provider(&state.router(), &provider_name)?
        .list_rules(500)
        .await;
    Ok(Json(RulesResponse { rules }))
}

#[derive(Deserialize)]
struct MatchQuery {
    target: String,
}

#[derive(Serialize)]
struct MatchResponse {
    #[serde(rename = "match")]
    matched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
}

async fn match_rule_provider(
    State(state): State<RuleProviderState>,
    Path(RuleProviderNamePath { provider_name }): Path<RuleProviderNamePath>,
    Query(q): Query<MatchQuery>,
) -> Result<Json<MatchResponse>, ApiError> {
    // One router for both steps, as a reload may replace it in between.
    let router = state.router();
    let p = find_rule_provider(&router, &provider_name)?;
    let destination = SocksAddr::from_str(&q.target)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid target"))?;

    let mut sess = Session {
        network: Network::Tcp,
        typ: Type::Http,
        source: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        destination,
        ..Default::default()
    };
    router.populate_geo(&mut sess);

    let rule = p.find_rule(&sess);
    Ok(Json(MatchResponse {
        matched: rule.is_some(),
        rule,
    }))
}
