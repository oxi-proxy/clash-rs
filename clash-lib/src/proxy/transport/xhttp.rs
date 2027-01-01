use async_trait::async_trait;
use http::{HeaderName, HeaderValue, Request, Uri, header};
use rand::distr::{Alphanumeric, Distribution};
use std::{collections::HashMap, fmt::Debug, ops::RangeInclusive};
use tracing::error;
use url::form_urlencoded;

use super::{Transport, h2::Http2Stream, h2_io_error, http_status_error};
use crate::{common::utils::rand_range, proxy::AnyStream};

#[derive(Clone, Debug)]
pub enum Padding {
    /// `x_padding` in the query of `Referer`, sized by `x-padding-bytes`.
    Referer(Option<String>),
    Obfs(PaddingObfs),
}

/// Padding of `x-padding-obfs-mode`. The server checks all of it.
#[derive(Clone, Debug)]
pub struct PaddingObfs {
    pub length: RangeInclusive<usize>,
    pub placement: PaddingPlacement,
    pub method: PaddingMethod,
}

#[derive(Clone, Debug)]
pub enum PaddingPlacement {
    /// In the query of the request's own URL, sent as a header.
    QueryInHeader {
        header: HeaderName,
        key: String,
    },
    Header(HeaderName),
    Cookie(String),
    Query(String),
}

#[derive(Clone, Copy, Debug)]
pub enum PaddingMethod {
    RepeatX,
    /// Random base62 text. Its length is the one after HPACK's Huffman coding.
    Tokenish,
}

impl PaddingMethod {
    fn generate(self, len: usize) -> String {
        match self {
            Self::RepeatX => "X".repeat(len),
            Self::Tokenish => {
                // A character takes at most 8 bits, so this cannot overshoot.
                let mut bits = 0usize;
                Alphanumeric
                    .sample_iter(rand::rng())
                    .take_while(|c| {
                        let short = bits.div_ceil(8) < len;
                        bits += huffman_bits(*c);
                        short
                    })
                    .map(char::from)
                    .collect()
            }
        }
    }
}

/// Bits that HPACK uses for a base62 character (RFC 7541, appendix B).
fn huffman_bits(c: u8) -> usize {
    match c {
        b'0'..=b'2' | b'a' | b'c' | b'e' | b'i' | b'o' | b's' | b't' => 5,
        b'X' | b'Z' => 8,
        b'B'..=b'Y' | b'j' | b'k' | b'q' | b'v'..=b'z' => 7,
        _ => 6,
    }
}

impl PaddingObfs {
    fn apply(&self, request: &mut Request<()>) -> Result<(), http::Error> {
        let padding = self.method.generate(rand_range(self.length.clone()));
        match &self.placement {
            PaddingPlacement::QueryInHeader { header, key } => {
                let uri = request.uri().to_string();
                let base = uri.split_once('?').map_or(&*uri, |(base, _)| base);
                let query = set_query_param("", key, &padding);
                let value = HeaderValue::try_from(format!("{base}?{query}"))?;
                request.headers_mut().insert(header, value);
            }
            PaddingPlacement::Header(header) => {
                request
                    .headers_mut()
                    .insert(header, HeaderValue::try_from(padding)?);
            }
            PaddingPlacement::Cookie(key) => {
                let value = HeaderValue::try_from(format!("{key}={padding}"))?;
                // HTTP/2 allows a header per cookie.
                request.headers_mut().append(header::COOKIE, value);
            }
            PaddingPlacement::Query(key) => {
                let mut uri = request.uri().clone().into_parts();
                let query = request.uri().query().unwrap_or_default();
                let query = set_query_param(query, key, &padding);
                uri.path_and_query =
                    Some(format!("{}?{query}", request.uri().path()).try_into()?);
                *request.uri_mut() = Uri::from_parts(uri)?;
            }
        }
        Ok(())
    }
}

fn set_query_param(query: &str, key: &str, value: &str) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            form_urlencoded::parse(query.as_bytes()).filter(|(k, _)| k != key),
        )
        .append_pair(key, value)
        .finish()
}

#[derive(Clone, Debug)]
pub struct Client {
    pub host: String,
    pub path: http::uri::PathAndQuery,
    pub headers: HashMap<String, String>,
    pub padding: Padding,
}

impl Client {
    pub fn new(
        host: String,
        path: http::uri::PathAndQuery,
        headers: HashMap<String, String>,
        padding: Padding,
    ) -> Self {
        Self {
            host,
            path,
            headers,
            padding,
        }
    }

    pub fn req(&self) -> Result<Request<()>, http::Error> {
        let uri = Uri::builder()
            .scheme("https")
            .authority(self.host.as_str())
            .path_and_query(self.path.clone())
            .build()?;

        let mut request = Request::builder()
            .uri(uri)
            .method(http::Method::POST)
            .version(http::Version::HTTP_2)
            .header(http::header::CONTENT_TYPE, "application/octet-stream");

        let obfs = matches!(self.padding, Padding::Obfs(_));
        for (k, v) in self.headers.iter() {
            if !k.eq_ignore_ascii_case("host")
                && (obfs || !k.eq_ignore_ascii_case("referer"))
            {
                request = request.header(k, v);
            }
        }

        let x_padding_bytes = match &self.padding {
            Padding::Referer(bytes) => bytes.as_deref(),
            Padding::Obfs(obfs) => {
                let mut request = request.body(())?;
                obfs.apply(&mut request)?;
                return Ok(request);
            }
        };
        let padding = get_padding(x_padding_bytes);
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

        if let Some(padding) = x_padding_bytes {
            request = request.header("X-Padding", padding);
        }

        request.body(())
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
            let query = parsed.query().unwrap_or_default();
            let query = set_query_param(query, "x_padding", pad);
            parsed.set_query(Some(&query));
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
            let len = rand_range(100..=1000);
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
                        let len = rand_range(min_val..=end);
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
        let req = self
            .req()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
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
    use anyhow::Context;

    #[test]
    fn test_xhttp_client_req_creation() {
        let mut headers = HashMap::new();
        headers.insert("User-Agent".into(), "Mozilla/5.0".into());
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into().unwrap(),
            headers,
            Padding::Referer(Some("abcdef".into())),
        );

        let req = client.req().expect("request build succeeds");
        assert_eq!(req.method(), http::Method::POST);
        assert_eq!(req.uri().path(), "/xhttp-test");
        assert_eq!(
            req.headers().get("content-type").unwrap(),
            "application/octet-stream"
        );
        assert_eq!(req.headers().get("user-agent").unwrap(), "Mozilla/5.0");
        assert_eq!(req.headers().get("x-padding").unwrap(), "abcdef");
        assert_eq!(
            req.headers().get("referer").unwrap(),
            "https://example.com/xhttp-test?x_padding=abcdef"
        );
    }

    #[test]
    fn test_xhttp_client_req_default_padding() {
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into().unwrap(),
            HashMap::new(),
            Padding::Referer(None),
        );

        let req = client.req().expect("request build succeeds");
        assert_eq!(req.method(), http::Method::POST);
        assert!(req.headers().get("x-padding").is_none());

        let referer = req.headers().get("referer").unwrap().to_str().unwrap();
        assert!(referer.starts_with("https://example.com/xhttp-test?x_padding="));
        let padding = referer
            .strip_prefix("https://example.com/xhttp-test?x_padding=")
            .unwrap();
        assert!(padding.len() >= 100 && padding.len() <= 1000);
        assert!(padding.chars().all(|c| c == 'X'));
    }

    #[test]
    fn test_xhttp_client_req_range_padding() {
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into().unwrap(),
            HashMap::new(),
            Padding::Referer(Some("150-250".into())),
        );

        let req = client.req().expect("request build succeeds");
        assert_eq!(req.headers().get("x-padding").unwrap(), "150-250");

        let referer = req.headers().get("referer").unwrap().to_str().unwrap();
        let padding = referer
            .strip_prefix("https://example.com/xhttp-test?x_padding=")
            .unwrap();
        assert!(padding.len() >= 150 && padding.len() <= 250);
        assert!(padding.chars().all(|c| c == 'X'));
    }

    #[test]
    fn test_xhttp_client_req_zero_padding() {
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into().unwrap(),
            HashMap::new(),
            Padding::Referer(Some("0-0".into())),
        );

        let req = client.req().expect("request build succeeds");
        assert!(req.headers().get("referer").is_none());
        assert_eq!(req.headers().get("x-padding").unwrap(), "0-0");
    }

    #[test]
    fn test_xhttp_client_req_existing_referer() {
        let mut headers = HashMap::new();
        headers.insert(
            "Referer".into(),
            "https://mycdn.net/prefix?existing=1".into(),
        );
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into().unwrap(),
            headers,
            Padding::Referer(Some("abc".into())),
        );

        let req = client.req().expect("request build succeeds");
        assert_eq!(
            req.headers().get("referer").unwrap(),
            "https://mycdn.net/prefix?existing=1&x_padding=abc"
        );
    }

    #[test]
    fn test_xhttp_client_req_referer_with_fragment() {
        let mut headers = HashMap::new();
        headers.insert(
            "Referer".into(),
            "https://mycdn.net/prefix?existing=1#my-frag".into(),
        );
        let client = Client::new(
            "example.com".into(),
            "/xhttp-test".try_into().unwrap(),
            headers,
            Padding::Referer(Some("abc".into())),
        );

        let req = client.req().expect("request build succeeds");
        assert_eq!(
            req.headers().get("referer").unwrap(),
            "https://mycdn.net/prefix?existing=1&x_padding=abc#my-frag"
        );
    }

    fn obfs_request(
        placement: PaddingPlacement,
        method: PaddingMethod,
    ) -> Result<Request<()>, http::Error> {
        let headers = [
            ("Referer", "https://example.net/"),
            ("Cookie", "a=b"),
            ("ecf1a0", "replaced"),
        ];
        Client::new(
            "example.com:8443".into(),
            "/abcd/?k=v&_9c8899=old".try_into()?,
            headers.map(|(k, v)| (k.into(), v.into())).into(),
            Padding::Obfs(PaddingObfs {
                length: 100..=200,
                placement,
                method,
            }),
        )
        .req()
    }

    #[test]
    fn obfs_padding_goes_where_the_options_say() -> anyhow::Result<()> {
        let header = HeaderName::from_static("ecf1a0");
        let key = "_9c8899".to_owned();
        let url = "https://example.com:8443/abcd/";
        for method in [PaddingMethod::RepeatX, PaddingMethod::Tokenish] {
            for placement in [
                PaddingPlacement::QueryInHeader {
                    header: header.clone(),
                    key: key.clone(),
                },
                PaddingPlacement::Header(header.clone()),
                PaddingPlacement::Cookie(key.clone()),
                PaddingPlacement::Query(key.clone()),
            ] {
                let req = obfs_request(placement.clone(), method)?;
                let uri = req.uri().to_string();
                let values = |name| {
                    req.headers()
                        .get_all(name)
                        .iter()
                        .map(|v| v.to_str())
                        .collect::<Result<Vec<_>, _>>()
                };
                let (ecf1a0, cookies) =
                    (values(header.clone())?, values(header::COOKIE)?);

                // Where the padding should be, and what is there before it.
                let (value, prefix) = match placement {
                    PaddingPlacement::QueryInHeader { .. } => {
                        (ecf1a0.last().copied(), format!("{url}?_9c8899="))
                    }
                    PaddingPlacement::Header(_) => {
                        (ecf1a0.last().copied(), String::new())
                    }
                    PaddingPlacement::Cookie(_) => {
                        (cookies.last().copied(), "_9c8899=".to_owned())
                    }
                    PaddingPlacement::Query(_) => {
                        (Some(&*uri), format!("{url}?k=v&_9c8899="))
                    }
                };
                let padding = value
                    .and_then(|v| v.strip_prefix(&*prefix))
                    .with_context(|| format!("{placement:?}: {req:?}"))?;
                let len = match method {
                    PaddingMethod::RepeatX => {
                        assert!(padding.bytes().all(|c| c == b'X'));
                        padding.len()
                    }
                    PaddingMethod::Tokenish => {
                        assert!(padding.bytes().all(|c| c.is_ascii_alphanumeric()));
                        huffman_len(padding)
                    }
                };
                assert!((100..=200).contains(&len), "{placement:?}: {len}");

                // Nothing else changes, and the usual padding is not sent.
                assert_eq!(ecf1a0.len(), 1);
                if !matches!(
                    placement,
                    PaddingPlacement::QueryInHeader { .. }
                        | PaddingPlacement::Header(_)
                ) {
                    assert_eq!(ecf1a0, ["replaced"]);
                }
                if !matches!(placement, PaddingPlacement::Query(_)) {
                    assert_eq!(uri, format!("{url}?k=v&_9c8899=old"));
                }
                assert_eq!(cookies[0], "a=b");
                assert_eq!(values(header::REFERER)?, ["https://example.net/"]);
                assert!(!req.headers().contains_key("x-padding"));
            }
        }
        Ok(())
    }

    #[test]
    fn a_key_in_a_header_is_encoded() -> anyhow::Result<()> {
        let placement = PaddingPlacement::QueryInHeader {
            header: header::REFERER,
            key: "a&b".into(),
        };
        let req = obfs_request(placement, PaddingMethod::RepeatX)?;
        let referer = req.headers().get(header::REFERER).context("no Referer")?;
        let url = url::Url::parse(referer.to_str()?)?;
        let keys: Vec<_> = url.query_pairs().map(|(k, _)| k).collect();
        assert_eq!(keys, ["a&b"]);
        Ok(())
    }

    fn huffman_len(text: &str) -> usize {
        text.bytes().map(huffman_bits).sum::<usize>().div_ceil(8)
    }

    #[test]
    fn tokenish_padding_has_the_wanted_length_after_huffman_coding() {
        // Examples from RFC 7541, appendix C.
        for (text, len) in [("302", 2), ("307", 3), ("private", 5), ("gzip", 3)] {
            assert_eq!(huffman_len(text), len, "{text}");
        }
        for len in 1..=1000 {
            assert_eq!(huffman_len(&PaddingMethod::Tokenish.generate(len)), len);
        }
    }

    #[test]
    fn test_xhttp_client_req_zero_one_range_padding() {
        let pad = get_padding(Some("0-1"));
        assert!(pad.is_some());
        assert_eq!(pad.unwrap().len(), 1);
    }
}
