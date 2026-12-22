use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use axum::{
    Json, Router,
    extract::{Json as JsonBody, Query, State},
    response::IntoResponse,
    routing::get,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    RuntimeComponents,
    app::api::{AppState, handlers::utils::destination_addr},
    session::{Network, Session},
};

#[derive(Clone)]
struct RuleState {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

pub fn routes(
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
) -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(get_rules))
        .route("/preview", get(preview_rule).post(preview_candidate_rules))
        .with_state(RuleState { components })
}

#[derive(Deserialize)]
struct PreviewQuery {
    host: String,
    port: Option<u16>,
    network: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreviewRequest {
    host: String,
    port: Option<u16>,
    network: Option<String>,
    /// Complete candidate rule list in the same comma-separated format as
    /// configuration rules.
    rules: Vec<String>,
}

async fn preview_candidate_rules(
    State(state): State<RuleState>,
    JsonBody(request): JsonBody<PreviewRequest>,
) -> impl IntoResponse {
    let rules = match request
        .rules
        .iter()
        .map(|rule| rule.parse::<crate::config::internal::rule::RuleType>())
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(rules) => rules,
        Err(error) => {
            return (axum::http::StatusCode::BAD_REQUEST, error.to_string())
                .into_response();
        }
    };
    let network = match request.network.as_deref() {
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
    let mut session = Session {
        network,
        destination: destination_addr(request.host, request.port.unwrap_or(443)),
        ..Default::default()
    };
    match components.router.preview_rules(&mut session, rules).await {
        Ok((target, rule)) => Json(json!({
            "target": target,
            "rule": rule.map(|(kind, payload)| json!({ "type": kind, "payload": payload })),
            "source": "candidate",
        }))
        .into_response(),
        Err(error) => (
            axum::http::StatusCode::BAD_REQUEST,
            error.to_string(),
        )
            .into_response(),
    }
}

async fn preview_rule(
    State(state): State<RuleState>,
    Query(query): Query<PreviewQuery>,
) -> impl IntoResponse {
    let components = state
        .components
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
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
    let destination = destination_addr(query.host, query.port.unwrap_or(443));
    let mut session = Session {
        network,
        destination,
        ..Default::default()
    };
    let (target, rule) = components.router.match_route(&mut session).await;
    Json(json!({
        "target": target,
        "rule": rule.map(|entry| json!({ "type": entry.matcher().type_name(), "payload": entry.matcher().payload() })),
    })).into_response()
}

async fn get_rules(State(state): State<RuleState>) -> impl IntoResponse {
    let comps = state.components.read().unwrap().clone();
    let rules = comps.router.get_all_rules();
    let mut r = HashMap::new();
    r.insert(
        "rules",
        rules.iter().map(|r| r.as_map()).collect::<Vec<_>>(),
    );
    axum::response::Json(r)
}
