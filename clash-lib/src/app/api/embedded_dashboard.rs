use axum::{
    body::Body,
    extract::Path,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use rust_embed::RustEmbed;

/// Embedded dashboard build output resolved by `build.rs` into
/// `CLASH_DASHBOARD_DIST` (either a prebuilt directory passed via the
/// environment or `clash-dashboard/dist/` built by `npm run build`).
#[derive(RustEmbed)]
#[folder = "$CLASH_DASHBOARD_DIST"]
struct Assets;

/// Serves the built-in dashboard at `/ui/` (index).
pub async fn serve_index() -> impl IntoResponse {
    serve_path("index.html")
}

/// Serves a dashboard asset at `/ui/{*path}`, falling back to `index.html`
/// for unknown paths so that React Router's client-side routing works.
pub async fn serve_asset(Path(path): Path<String>) -> impl IntoResponse {
    serve_path(path.trim_start_matches('/'))
}

fn serve_path(path: &str) -> Response {
    match Assets::get(path) {
        Some(asset) => {
            let mime = content_type(path);
            // Vite hashes asset filenames (e.g. main-Abc123.js), so they can
            // be cached indefinitely. index.html must not be cached so the
            // browser always gets the latest entry point.
            let cache = if path == "index.html" {
                "no-cache"
            } else {
                "public, max-age=31536000, immutable"
            };
            (
                [(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, cache)],
                Body::from(asset.data.into_owned()),
            )
                .into_response()
        }
        None => {
            // SPA fallback: any route the React Router doesn't match gets
            // index.html so the client can render the correct page.
            match Assets::get("index.html") {
                Some(asset) => (
                    [
                        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                        (header::CACHE_CONTROL, "no-cache"),
                    ],
                    Body::from(asset.data.into_owned()),
                )
                    .into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
    }
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript",
        Some("css") => "text/css",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("ico") => "image/x-icon",
        Some("json") => "application/json",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("txt") => "text/plain",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn serves_index_and_spa_fallback() -> anyhow::Result<()> {
        let index_resp = serve_index().await.into_response();
        anyhow::ensure!(index_resp.status() == StatusCode::OK);
        anyhow::ensure!(
            index_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                == Some("text/html; charset=utf-8")
        );
        let index_body = to_bytes(index_resp.into_body(), usize::MAX).await?;
        anyhow::ensure!(!index_body.is_empty());

        let fallback_resp = serve_asset(Path("settings/general".to_owned()))
            .await
            .into_response();
        anyhow::ensure!(fallback_resp.status() == StatusCode::OK);
        let fallback_body = to_bytes(fallback_resp.into_body(), usize::MAX).await?;
        anyhow::ensure!(fallback_body == index_body);

        Ok(())
    }
}
