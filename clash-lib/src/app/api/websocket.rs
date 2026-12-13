use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{Query, State, WebSocketUpgrade, ws::Message},
    response::Response,
    routing::get,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::broadcast::error::RecvError;
use tracing::{debug, warn};

use crate::app::api::{
    AppState,
    handlers::{flows::build_flow_records, memory::GetMemoryResponse},
};

#[derive(Deserialize)]
struct IntervalQuery {
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct FlowsQuery {
    interval: Option<u64>,
    top: Option<usize>,
    include_closed: Option<bool>,
}

pub fn routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/connections", get(connections))
        .route("/traffic", get(traffic))
        .route("/memory", get(memory))
        .route("/logs", get(log))
        .route("/flows", get(flows))
        .with_state(state)
}

fn on_failed_upgrade(e: axum::Error) {
    warn!("ws upgrade error: {}", e);
}

/// Send the JSON of `next()` now and every `interval_secs` (at least one)
/// seconds, until the client is gone.
fn stream_json<T, F, Fut>(
    ws: WebSocketUpgrade,
    interval_secs: u64,
    next: F,
) -> Response
where
    T: Serialize + Send,
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send,
{
    ws.on_failed_upgrade(on_failed_upgrade).on_upgrade(
        move |mut socket| async move {
            // `interval` panics on a zero period.
            let mut ticker =
                tokio::time::interval(Duration::from_secs(interval_secs.max(1)));
            loop {
                ticker.tick().await;
                let body = match serde_json::to_string(&next().await) {
                    Ok(body) => body,
                    Err(e) => {
                        warn!("failed to serialize ws message: {}", e);
                        break;
                    }
                };
                if let Err(e) = socket.send(Message::Text(body.into())).await {
                    debug!("ws connection closed with error: {}", e);
                    break;
                }
            }
        },
    )
}

async fn connections(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Query(query): Query<IntervalQuery>,
) -> Response {
    stream_json(ws, query.interval.unwrap_or(1), move || {
        let mgr = state.statistics_manager();
        async move { mgr.snapshot().await }
    })
}

async fn traffic(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> Response {
    stream_json(ws, 1, move || {
        let (up, down) = state.statistics_manager().now();
        std::future::ready(json!({ "up": up, "down": down }))
    })
}

async fn memory(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Query(query): Query<IntervalQuery>,
) -> Response {
    stream_json(ws, query.interval.unwrap_or(1), move || {
        std::future::ready(GetMemoryResponse::new(&state.statistics_manager()))
    })
}

async fn flows(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Query(query): Query<FlowsQuery>,
) -> Response {
    let top = query.top.unwrap_or(20).clamp(1, 500);
    let include_closed = query.include_closed.unwrap_or(true);
    stream_json(ws, query.interval.unwrap_or(5), move || {
        let mgr = state.statistics_manager();
        async move { build_flow_records(&mgr, top, include_closed).await }
    })
}

async fn log(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> Response {
    ws.on_failed_upgrade(on_failed_upgrade).on_upgrade(
        move |mut socket| async move {
            let mut rx = state.log_source_tx.subscribe();
            loop {
                let evt = match rx.recv().await {
                    Ok(evt) => evt,
                    // A slow client misses events but stays connected.
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                };
                let body = match serde_json::to_string(&evt) {
                    Ok(body) => body,
                    Err(e) => {
                        warn!("Failed to serialize log event: {}", e);
                        continue;
                    }
                };
                if let Err(e) = socket.send(Message::Text(body.into())).await {
                    warn!("ws send error: {}", e);
                    break;
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use axum::{Router, extract::WebSocketUpgrade, routing::get};
    use futures::StreamExt;

    /// `interval=0` used to panic, which aborts a release build.
    #[tokio::test]
    async fn zero_interval_keeps_streaming() -> anyhow::Result<()> {
        let app = Router::new().route(
            "/",
            get(|ws: WebSocketUpgrade| async {
                super::stream_json(ws, 0, || std::future::ready(1))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        let (mut ws, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/")).await?;
        for _ in 0..2 {
            let message = ws
                .next()
                .await
                .ok_or_else(|| anyhow::anyhow!("stream ended"))??;
            assert_eq!(message.to_text()?, "1");
        }
        server.abort();
        Ok(())
    }
}
