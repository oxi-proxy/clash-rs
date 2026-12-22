use std::{
    sync::{Arc, RwLock},
    time::Instant,
};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    response::IntoResponse,
    routing::get,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    RuntimeComponents,
    app::api::{AppState, handlers::utils::destination_addr},
    config::{
        def::RunMode,
        internal::proxy::{PROXY_DIRECT, PROXY_GLOBAL},
    },
    session::{Network, Session},
};

#[derive(Clone)]
struct DiagnosticState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

#[derive(Deserialize)]
struct NetworkQuery {
    host: String,
    port: Option<u16>,
    network: Option<String>,
}

pub fn routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
) -> Router<Arc<AppState>> {
    Router::new()
        .route("/network", get(network_diagnostic))
        .route("/proxies/quality", get(proxy_quality))
        .route("/proxies/quality/{id}", get(proxy_quality_history))
        .with_state(DiagnosticState { components })
}

async fn proxy_quality(State(state): State<DiagnosticState>) -> impl IntoResponse {
    let components = state
        .components
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    Json(components.statistics_manager.proxy_quality_report())
}

async fn proxy_quality_history(
    State(state): State<DiagnosticState>,
    Path(id): Path<uuid::Uuid>,
) -> impl IntoResponse {
    let components = state
        .components
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    match components.statistics_manager.proxy_quality_history(id) {
        Some(history) => Json(history).into_response(),
        None => axum::http::StatusCode::NOT_FOUND.into_response(),
    }
}

async fn network_diagnostic(
    State(state): State<DiagnosticState>,
    Query(query): Query<NetworkQuery>,
) -> impl IntoResponse {
    let network = match query.network.as_deref() {
        None | Some("tcp") => Network::Tcp,
        Some("udp") => Network::Udp,
        Some(_) => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "network must be tcp or udp",
            )
                .into_response();
        }
    };
    let components = state
        .components
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();

    let dns_started = Instant::now();
    let dns_result = components.dns_resolver.resolve(&query.host, false).await;
    let dns_duration_ms = dns_started.elapsed().as_secs_f64() * 1_000.0;
    let dns_stage = match dns_result {
        Ok(Some(ip)) => json!({
            "name": "dns",
            "status": "success",
            "durationMs": dns_duration_ms,
            "address": ip.to_string(),
        }),
        Ok(None) => json!({
            "name": "dns",
            "status": "no_answer",
            "durationMs": dns_duration_ms,
        }),
        Err(error) => json!({
            "name": "dns",
            "status": "failure",
            "durationMs": dns_duration_ms,
            "error": error.to_string(),
        }),
    };

    let destination = destination_addr(query.host, query.port.unwrap_or(443));
    let mut session = Session {
        network,
        destination,
        ..Default::default()
    };
    let route_started = Instant::now();
    let (target, rule) = match components.dispatcher.get_mode() {
        RunMode::Rule => components.router.match_route(&mut session).await,
        RunMode::Direct => (PROXY_DIRECT, None),
        RunMode::Global => (PROXY_GLOBAL, None),
    };
    let route_duration_ms = route_started.elapsed().as_secs_f64() * 1_000.0;

    let outbound_started = Instant::now();
    let outbound = components.outbound_manager.get_outbound(target).await;
    let (effective_target, outbound) = match outbound {
        Some(outbound) => (target, Some(outbound)),
        None => (
            PROXY_DIRECT,
            components.outbound_manager.get_outbound(PROXY_DIRECT).await,
        ),
    };
    let outbound_stage = match outbound {
        Some(proxy) => {
            let alive = components
                .outbound_manager
                .proxy_health_status(&proxy)
                .await;
            json!({
                "name": "outbound_health",
                "status": match alive { Some(true) => "healthy", Some(false) => "unhealthy", None => "unknown" },
                "durationMs": outbound_started.elapsed().as_secs_f64() * 1_000.0,
                "outbound": effective_target,
                "requestedOutbound": target,
            })
        }
        None => json!({
            "name": "outbound_health",
            "status": "not_found",
            "durationMs": outbound_started.elapsed().as_secs_f64() * 1_000.0,
            "outbound": effective_target,
            "requestedOutbound": target,
        }),
    };

    Json(json!({
        "host": session.destination.host(),
        "network": session.network.to_string(),
        "stages": [
            dns_stage,
            {
                "name": "route_selection",
                "status": "success",
                "durationMs": route_duration_ms,
                "target": effective_target,
                "rule": rule.map(|entry| json!({ "type": entry.matcher().type_name(), "payload": entry.matcher().payload() })),
            },
            outbound_stage,
        ],
    })).into_response()
}
