use async_trait::async_trait;
use http::Request;
use std::{collections::HashMap, fmt::Debug};
use tracing::error;

use super::{Transport, h2::Http2Stream, h2_io_error, http_status_error};
use crate::proxy::AnyStream;

#[derive(Clone, Debug)]
pub struct Client {
    pub host: String,
    pub path: http::uri::PathAndQuery,
    pub headers: HashMap<String, String>,
    pub x_padding_bytes: Option<String>,
}

impl Client {
    pub fn new(
        host: String,
        path: http::uri::PathAndQuery,
        headers: HashMap<String, String>,
        x_padding_bytes: Option<String>,
    ) -> Self {
        Self {
            host,
            path,
            headers,
            x_padding_bytes,
        }
    }

    fn req(&self) -> std::io::Result<Request<()>> {
        let uri = http::Uri::builder()
            .scheme("https")
            .authority(self.host.as_str())
            .path_and_query(self.path.clone())
            .build()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        let mut request = Request::builder()
            .uri(uri)
            .method(http::Method::POST)
            .version(http::Version::HTTP_2)
            .header(http::header::CONTENT_TYPE, "application/octet-stream");

        for (k, v) in self.headers.iter() {
            if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("referer")
            {
                request = request.header(k, v);
            }
        }

        let padding = get_padding(self.x_padding_bytes.as_deref());
        if let Some(ref pad) = padding {
            let base = self
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("referer"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("");

            let referer =
                apply_padding_to_referer(base, &self.host, self.path.as_str(), pad);
            request = request.header(http::header::REFERER, referer);
        } else if let Some((_, v)) = self
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("referer"))
        {
            request = request.header(http::header::REFERER, v);
        }

        if let Some(ref padding) = self.x_padding_bytes {
            request = request.header("X-Padding", padding);
        }

        request
            .body(())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

fn apply_padding_to_referer(
    base: &str,
    host: &str,
    path: &str,
    pad: &str,
) -> String {
    let raw = if base.is_empty() {
        format!("https://{host}{path}")
    } else {
        base.to_string()
    };

    if let Ok(mut parsed) = url::Url::parse(&raw) {
        let has_exact_x_padding = parsed
            .query_pairs()
            .any(|(k, v)| k == "x_padding" && !v.is_empty());
        if !has_exact_x_padding {
            let mut pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .filter(|(k, _)| k != "x_padding")
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            pairs.push(("x_padding".to_string(), pad.to_string()));
            parsed.query_pairs_mut().clear().extend_pairs(pairs);
        }
        parsed.to_string()
    } else {
        let sep = if raw.contains('?') { '&' } else { '?' };
        format!("{raw}{sep}x_padding={pad}")
    }
}

fn get_padding(x_padding_bytes: Option<&str>) -> Option<String> {
    match x_padding_bytes {
        None => {
            let len = crate::common::utils::rand_range(100..=1000);
            Some("X".repeat(len))
        }
        Some(s) => {
            let s = s.trim();
            if s == "0" || s == "0-0" {
                return None;
            }
            if let Some((start, end)) = s.split_once('-') {
                let start: usize = start.trim().parse().unwrap_or(0);
                let end: usize = end.trim().parse().unwrap_or(0);
                if start == 0 && end == 0 {
                    None
                } else if start <= end {
                    let min_val = std::cmp::max(start, 1);
                    if min_val <= end {
                        let len = crate::common::utils::rand_range(min_val..=end);
                        Some("X".repeat(len))
                    } else {
                        None
                    }
                } else {
                    let min_val = std::cmp::max(start, 1);
                    Some("X".repeat(min_val))
                }
            } else if let Ok(n) = s.parse::<usize>() {
                if n == 0 { None } else { Some("X".repeat(n)) }
            } else {
                Some(s.to_string())
            }
        }
    }
}

/// Initial HTTP/2 flow-control windows (credits, not eager allocations).
/// RFC 7540's 64 KiB default caps a single stream at ~5 Mbps at 100 ms RTT.
#[cfg(any(target_os = "ios", target_os = "tvos"))]
const XHTTP_INITIAL_STREAM_WINDOW: u32 = 1024 * 1024;
#[cfg(not(any(target_os = "ios", target_os = "tvos")))]
const XHTTP_INITIAL_STREAM_WINDOW: u32 = 8 * 1024 * 1024;

#[cfg(any(target_os = "ios", target_os = "tvos"))]
const XHTTP_INITIAL_CONN_WINDOW: u32 = 2 * 1024 * 1024;
#[cfg(not(any(target_os = "ios", target_os = "tvos")))]
const XHTTP_INITIAL_CONN_WINDOW: u32 = 16 * 1024 * 1024;

#[async_trait]
impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> std::io::Result<AnyStream> {
        let (mut client, h2) = h2::client::Builder::new()
            .initial_window_size(XHTTP_INITIAL_STREAM_WINDOW)
            .initial_connection_window_size(XHTTP_INITIAL_CONN_WINDOW)
            .enable_push(false)
            .handshake(stream)
            .await
            .map_err(h2_io_error)?;
        let req = self.req()?;
        let (resp, send_stream) =
            client.send_request(req, false).map_err(h2_io_error)?;

        tokio::spawn(async move {
            if let Err(e) = h2.await {
                error!("xhttp h2 error: {}", e);
            }
        });

        let response = resp.await.map_err(h2_io_error)?;
        if !response.status().is_success() {
            return Err(http_status_error(
                "xhttp request failed with status",
                response.status(),
            ));
        }
        let recv_stream = response.into_body();

        Ok(Box::new(Http2Stream::new(recv_stream, send_stream)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;

    #[test]
    fn test_xhttp_client_req_creation() -> anyhow::Result<()> {
        let mut headers = HashMap::new();
        headers.insert("User-Agent".into(), "Mozilla/5.0".into());
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into()?,
            headers,
            Some("abcdef".into()),
        );

        let req = client.req().context("request build succeeds")?;
        assert_eq!(req.method(), http::Method::POST);
        assert_eq!(req.uri().path(), "/xhttp-test");
        assert_eq!(
            req.headers().get("content-type").context("missing entry")?,
            "application/octet-stream"
        );
        assert_eq!(
            req.headers().get("user-agent").context("missing entry")?,
            "Mozilla/5.0"
        );
        assert_eq!(
            req.headers().get("x-padding").context("missing entry")?,
            "abcdef"
        );
        assert_eq!(
            req.headers().get("referer").context("missing entry")?,
            "https://example.com/xhttp-test?x_padding=abcdef"
        );

        Ok(())
    }

    #[test]
    fn test_xhttp_client_req_default_padding() -> anyhow::Result<()> {
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into()?,
            HashMap::new(),
            None,
        );

        let req = client.req().context("request build succeeds")?;
        assert_eq!(req.method(), http::Method::POST);
        assert!(req.headers().get("x-padding").is_none());

        let referer = req
            .headers()
            .get("referer")
            .context("missing entry")?
            .to_str()?;
        assert!(referer.starts_with("https://example.com/xhttp-test?x_padding="));
        let padding = referer
            .strip_prefix("https://example.com/xhttp-test?x_padding=")
            .context("missing padding prefix")?;
        assert!(padding.len() >= 100 && padding.len() <= 1000);
        assert!(padding.chars().all(|c| c == 'X'));

        Ok(())
    }

    #[test]
    fn test_xhttp_client_req_range_padding() -> anyhow::Result<()> {
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into()?,
            HashMap::new(),
            Some("150-250".into()),
        );

        let req = client.req().context("request build succeeds")?;
        assert_eq!(
            req.headers().get("x-padding").context("missing entry")?,
            "150-250"
        );

        let referer = req
            .headers()
            .get("referer")
            .context("missing entry")?
            .to_str()?;
        let padding = referer
            .strip_prefix("https://example.com/xhttp-test?x_padding=")
            .context("missing padding prefix")?;
        assert!(padding.len() >= 150 && padding.len() <= 250);
        assert!(padding.chars().all(|c| c == 'X'));

        Ok(())
    }

    #[test]
    fn test_xhttp_client_req_zero_padding() -> anyhow::Result<()> {
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into()?,
            HashMap::new(),
            Some("0-0".into()),
        );

        let req = client.req().context("request build succeeds")?;
        assert!(req.headers().get("referer").is_none());
        assert_eq!(
            req.headers().get("x-padding").context("missing entry")?,
            "0-0"
        );

        Ok(())
    }

    #[test]
    fn test_xhttp_client_req_existing_referer() -> anyhow::Result<()> {
        let mut headers = HashMap::new();
        headers.insert(
            "Referer".into(),
            "https://mycdn.net/prefix?existing=1".into(),
        );
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into()?,
            headers,
            Some("abc".into()),
        );

        let req = client.req().context("request build succeeds")?;
        assert_eq!(
            req.headers().get("referer").context("missing entry")?,
            "https://mycdn.net/prefix?existing=1&x_padding=abc"
        );

        Ok(())
    }

    #[test]
    fn test_xhttp_client_req_referer_with_fragment() -> anyhow::Result<()> {
        let mut headers = HashMap::new();
        headers.insert(
            "Referer".into(),
            "https://mycdn.net/prefix?existing=1#my-frag".into(),
        );
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into()?,
            headers,
            Some("abc".into()),
        );

        let req = client.req().context("request build succeeds")?;
        assert_eq!(
            req.headers().get("referer").context("missing entry")?,
            "https://mycdn.net/prefix?existing=1&x_padding=abc#my-frag"
        );

        Ok(())
    }

    #[test]
    fn test_xhttp_client_req_zero_one_range_padding() -> anyhow::Result<()> {
        let pad = get_padding(Some("0-1"));
        assert!(pad.is_some());
        assert_eq!(pad.context("missing pad")?.len(), 1);

        Ok(())
    }
}
