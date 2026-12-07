//! Low-level HTTP client wrapping `reqwest` with TEA-specific error handling.
//!
//! This module is an implementation detail; consumers use [`TeaClient`](crate::TeaClient).
//! Two `reqwest` clients are kept: one for the API base, which carries credentials,
//! and one for artifact downloads, which never does, so a bearer token cannot leak
//! to third-party hosts (CDNs, Maven Central, ...). Neither follows redirects on its
//! own: download redirects are followed by hand, with SSRF validation at each hop.

use std::path::Path;
use std::time::Duration;

use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Response, StatusCode};
use serde::de::DeserializeOwned;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use url::Url;

use crate::error::{Error, Result};
use crate::hashing::Hasher;
use crate::models::{ChecksumAlgorithm, ErrorType, TokenResponse};
use crate::security::validate_download_url;

/// `User-Agent` sent with every request.
pub(crate) const USER_AGENT: &str = concat!("rust-libtea/", env!("CARGO_PKG_VERSION"), " (hello@sbomify.com)");

const MAX_DOWNLOAD_REDIRECTS: u32 = 10;
/// Cap on a JSON API response body.
const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
/// A TEA error body may carry a long `message`; read enough to parse `error`.
const ERROR_BODY_PARSE_BYTES: usize = 4096;
const ERROR_SNIPPET_CHARS: usize = 200;

/// Credentials for the TEA API base.
#[derive(Clone, Default)]
pub(crate) enum Credentials {
    #[default]
    None,
    /// A bearer token sent as is.
    Bearer(String),
    /// A TEA API key, exchanged at `POST /token` for an access token.
    ApiKey { id: String, secret: String },
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Bearer(_) => "Bearer(<redacted>)",
            Self::ApiKey { .. } => "ApiKey(<redacted>)",
        })
    }
}

/// Settings for [`TeaHttpClient`].
#[derive(Debug, Clone)]
pub(crate) struct HttpConfig {
    pub credentials: Credentials,
    pub timeout: Duration,
    pub max_retries: u32,
    pub backoff: Duration,
}

/// HTTP client bound to one TEA API base.
#[derive(Debug)]
pub(crate) struct TeaHttpClient {
    /// API base URL without a trailing slash.
    base_url: String,
    api: reqwest::Client,
    download: reqwest::Client,
    api_key: Option<(String, String)>,
    /// The bearer token currently presented; replaced after an `invalid_token` challenge.
    token: Mutex<Option<String>>,
    max_retries: u32,
    backoff: Duration,
}

fn build_client(timeout: Duration) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .read_timeout(timeout)
        .build()
        .map_err(|e| Error::Config(format!("failed to build HTTP client: {e}")))
}

/// RFC 6750 section 3: a Bearer challenge whose `error` attribute is `invalid_token`.
fn is_invalid_token_challenge(headers: &HeaderMap) -> bool {
    headers.get_all(WWW_AUTHENTICATE).iter().any(|value| {
        let Ok(value) = value.to_str() else {
            return false;
        };
        let lower = value.to_ascii_lowercase();
        let Some(bearer) = lower.find("bearer") else {
            return false;
        };
        let rest = &lower[bearer..];
        rest.match_indices("error").any(|(i, _)| {
            let after = rest[i + "error".len()..].trim_start();
            let Some(after) = after.strip_prefix('=') else {
                return false;
            };
            let after = after.trim_start();
            let after = after.strip_prefix('"').unwrap_or(after);
            after
                .strip_prefix("invalid_token")
                .is_some_and(|tail| !tail.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
        })
    })
}

/// Whether the response declares a JSON body (`application/json`, parameters allowed).
fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
}

/// Return the `error` value of a TEA error body, or `None`.
fn tea_error_type(body: &[u8]) -> Option<ErrorType> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    value.get("error")?.as_str().map(ErrorType::from)
}

/// Read at most `limit` bytes of the body; `Ok(None)` when it is longer.
async fn read_bounded(response: &mut Response, limit: usize) -> Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| Error::connection(format!("failed to read response body: {e}"), Some(e)))?
    {
        if body.len() + chunk.len() > limit {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// Map a non-success response to an [`Error`]; pass a 2xx response through.
async fn check_status(mut response: Response) -> Result<Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let code = status.as_u16();
    if status.is_redirection() {
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<none>")
            .to_owned();
        return Err(Error::Request {
            status: Some(code),
            message: format!("unexpected redirect to {location}"),
            error_type: None,
        });
    }
    if status.is_server_error() {
        return Err(Error::Server {
            status: Some(code),
            message: format!("HTTP {code}"),
        });
    }

    // 4xx: read the body once, bounded, for the TEA error and a message snippet.
    let json = is_json(response.headers());
    let mut body = Vec::new();
    while body.len() < ERROR_BODY_PARSE_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let room = ERROR_BODY_PARSE_BYTES - body.len();
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            _ => break,
        }
    }
    let error_type = if json { tea_error_type(&body) } else { None };
    let text = String::from_utf8_lossy(&body);
    let mut message: String = text.chars().take(ERROR_SNIPPET_CHARS).collect();
    if text.chars().count() > ERROR_SNIPPET_CHARS {
        message.push_str(" (truncated)");
    }
    if message.is_empty() {
        message = format!("HTTP {code}");
    }

    Err(match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Error::Authentication {
            status: code,
            message,
            error_type,
        },
        StatusCode::NOT_FOUND => Error::NotFound { message, error_type },
        _ => Error::Request {
            status: Some(code),
            message,
            error_type,
        },
    })
}

fn transport_error(url: &str, e: reqwest::Error) -> Error {
    tracing::warn!(%url, error = %e, "request failed");
    Error::connection(format!("request to {url} failed: {e}"), Some(e))
}

impl TeaHttpClient {
    /// Create a client for `base_url` (already validated by the caller).
    pub(crate) fn new(base_url: &Url, config: HttpConfig) -> Result<Self> {
        let (token, api_key) = match config.credentials {
            Credentials::None => (None, None),
            Credentials::Bearer(t) => (Some(t), None),
            Credentials::ApiKey { id, secret } => (None, Some((id, secret))),
        };
        Ok(Self {
            base_url: base_url.as_str().trim_end_matches('/').to_owned(),
            api: build_client(config.timeout)?,
            download: build_client(config.timeout)?,
            api_key,
            token: Mutex::new(token),
            max_retries: config.max_retries,
            backoff: config.backoff,
        })
    }

    /// The API base URL, without a trailing slash.
    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The token to present, exchanging the API key first when none is held, or when
    /// the held one is `rejected`. Concurrent callers share one exchange.
    async fn bearer(&self, rejected: Option<&str>) -> Result<Option<String>> {
        let mut token = self.token.lock().await;
        let Some((id, secret)) = &self.api_key else {
            return Ok(token.clone());
        };
        if token.is_some() && token.as_deref() != rejected {
            return Ok(token.clone());
        }
        let url = format!("{}/token", self.base_url);
        tracing::debug!(%url, "POST");
        // RFC 6749 section 2.3.1: each part is form-encoded before the Basic encoding.
        let id: String = url::form_urlencoded::byte_serialize(id.as_bytes()).collect();
        let secret: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
        let response = self
            .api
            .post(&url)
            .basic_auth(id, Some(secret))
            .form(&[("grant_type", "client_credentials")])
            .send()
            .await
            .map_err(|e| transport_error(&url, e))?;
        let mut response = check_status(response).await?;
        let body = read_bounded(&mut response, MAX_RESPONSE_BYTES)
            .await?
            .ok_or_else(|| Error::validation("/token response too large"))?;
        let parsed: TokenResponse = serde_json::from_slice(&body)
            .map_err(|_| Error::validation("invalid /token response: expected a Bearer access_token"))?;
        if parsed.access_token.is_empty() || !parsed.token_type.eq_ignore_ascii_case("bearer") {
            return Err(Error::validation(
                "invalid /token response: expected a Bearer access_token",
            ));
        }
        *token = Some(parsed.access_token);
        Ok(token.clone())
    }

    /// One authenticated GET; with an API key, a token rejected as `invalid_token` is replaced once.
    async fn send_authenticated(&self, url: &str, query: &[(&str, String)]) -> Result<Response> {
        let get = |token: Option<&str>| {
            let mut request = self.api.get(url).query(query);
            if let Some(token) = token {
                request = request.bearer_auth(token);
            }
            request.send()
        };
        let sent = self.bearer(None).await?;
        let response = get(sent.as_deref()).await.map_err(|e| transport_error(url, e))?;
        if self.api_key.is_some()
            && response.status() == StatusCode::UNAUTHORIZED
            && is_invalid_token_challenge(response.headers())
        {
            drop(response);
            let renewed = self.bearer(sent.as_deref()).await?;
            return get(renewed.as_deref()).await.map_err(|e| transport_error(url, e));
        }
        Ok(response)
    }

    /// GET with retries on connection failures and HTTP 500/502/503/504.
    async fn send_with_retries(&self, url: &str, query: &[(&str, String)]) -> Result<Response> {
        let mut attempt = 0;
        loop {
            let result = self.send_authenticated(url, query).await;
            let retryable = match &result {
                Ok(r) => matches!(r.status().as_u16(), 500 | 502 | 503 | 504),
                Err(Error::Connection { .. }) => true,
                Err(_) => false,
            };
            if !retryable || attempt >= self.max_retries {
                return result;
            }
            let delay = self.backoff * 2u32.saturating_pow(attempt);
            tracing::debug!(%url, attempt, ?delay, "retrying");
            tokio::time::sleep(delay).await;
            attempt += 1;
        }
    }

    /// GET `path` (relative to the API base) and deserialize the JSON body.
    pub(crate) async fn get_json<T: DeserializeOwned>(&self, path: &str, query: &[(&str, String)]) -> Result<T> {
        let url = format!("{}{path}", self.base_url);
        tracing::debug!(%url, ?query, "GET");
        let response = self.send_with_retries(&url, query).await?;
        let mut response = check_status(response).await?;
        if let Some(len) = response.headers().get(CONTENT_LENGTH).and_then(|v| v.to_str().ok())
            && len.parse::<usize>().is_ok_and(|n| n > MAX_RESPONSE_BYTES)
        {
            return Err(Error::validation(format!(
                "response too large: {len} bytes (limit {MAX_RESPONSE_BYTES})"
            )));
        }
        let body = read_bounded(&mut response, MAX_RESPONSE_BYTES)
            .await?
            .ok_or_else(|| Error::validation(format!("response body exceeds limit of {MAX_RESPONSE_BYTES} bytes")))?;
        serde_json::from_slice(&body).map_err(|e| Error::validation(format!("invalid response from {url}: {e}")))
    }

    /// Download `url` to `dest`, computing the requested digests on the fly.
    ///
    /// With `authenticated`, the first request goes to the API base with credentials;
    /// every redirect hop uses the unauthenticated client, so credentials never leave
    /// the API base, not even on a same-host redirect. The file is removed on failure.
    #[expect(
        clippy::too_many_arguments,
        reason = "internal helper mirroring py-libtea's download_with_hashes"
    )]
    pub(crate) async fn download_with_hashes(
        &self,
        url: Url,
        dest: &Path,
        algorithms: &[ChecksumAlgorithm],
        max_bytes: Option<u64>,
        allow_private_ips: bool,
        query: &[(&str, String)],
        authenticated: bool,
    ) -> Result<Vec<(ChecksumAlgorithm, String)>> {
        if authenticated {
            if !url.as_str().starts_with(&format!("{}/", self.base_url)) {
                return Err(Error::Config(format!(
                    "authenticated download URL must be under the API base {}",
                    self.base_url
                )));
            }
        } else {
            validate_download_url(&url, allow_private_ips).await?;
        }
        let mut hashers = algorithms
            .iter()
            .map(|a| Ok((a.clone(), Hasher::new(a)?)))
            .collect::<Result<Vec<_>>>()?;

        tracing::debug!(%url, dest = %dest.display(), "DOWNLOAD");
        let response = self
            .follow_redirects(url, allow_private_ips, query, authenticated)
            .await?;

        if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent).await?;
        }
        let written = Self::write_body(response, dest, &mut hashers, max_bytes).await;
        if let Err(e) = written {
            if let Err(cleanup) = tokio::fs::remove_file(dest).await
                && cleanup.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(dest = %dest.display(), error = %cleanup, "failed to remove partial download");
            }
            return Err(e);
        }
        Ok(hashers.into_iter().map(|(a, h)| (a, h.finalize_hex())).collect())
    }

    async fn follow_redirects(
        &self,
        url: Url,
        allow_private_ips: bool,
        query: &[(&str, String)],
        authenticated: bool,
    ) -> Result<Response> {
        let mut current = url;
        let mut first = true;
        let mut redirects = 0;
        loop {
            let response = if first && authenticated {
                self.send_authenticated(current.as_str(), query).await?
            } else {
                let mut request = self.download.get(current.clone());
                if first {
                    request = request.query(query);
                }
                request.send().await.map_err(|e| transport_error(current.as_str(), e))?
            };
            first = false;
            if !response.status().is_redirection() {
                return check_status(response).await;
            }
            redirects += 1;
            if redirects > MAX_DOWNLOAD_REDIRECTS {
                return Err(Error::connection(
                    format!("too many redirects (max {MAX_DOWNLOAD_REDIRECTS})"),
                    None,
                ));
            }
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| Error::Request {
                    status: Some(response.status().as_u16()),
                    message: "redirect without Location header".into(),
                    error_type: None,
                })?;
            let next = current
                .join(location)
                .map_err(|e| Error::validation(format!("invalid redirect Location {location:?}: {e}")))?;
            validate_download_url(&next, allow_private_ips).await?;
            if current.scheme() == "https" && next.scheme() == "http" {
                return Err(Error::validation(format!(
                    "download redirect downgraded HTTPS to HTTP: {next}"
                )));
            }
            current = next;
        }
    }

    async fn write_body(
        mut response: Response,
        dest: &Path,
        hashers: &mut [(ChecksumAlgorithm, Hasher)],
        max_bytes: Option<u64>,
    ) -> Result<()> {
        let mut file = tokio::fs::File::create(dest).await?;
        let mut downloaded: u64 = 0;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| Error::connection(format!("download interrupted: {e}"), Some(e)))?
        {
            downloaded += chunk.len() as u64;
            if max_bytes.is_some_and(|max| downloaded > max) {
                return Err(Error::validation(format!(
                    "download exceeds size limit of {} bytes",
                    max_bytes.unwrap_or_default()
                )));
            }
            file.write_all(&chunk).await?;
            for (_, h) in hashers.iter_mut() {
                h.update(&chunk);
            }
        }
        file.flush().await?;
        Ok(())
    }
}

/// Check that `url` is a reachable TEA API base: a HEAD with no credentials and no retries.
///
/// Unreachable, HTTP 404/410 and a redirect to another path fail with
/// [`Error::Connection`]; HTTP 5xx with [`Error::Server`]. Anything else, including
/// 401, 403 and 405, means a server is there.
pub(crate) async fn probe_endpoint(url: &str, timeout: Duration) -> Result<()> {
    let client = build_client(timeout)?;
    let response = client
        .head(url)
        .send()
        .await
        .map_err(|e| Error::connection(format!("endpoint probe failed: {e}"), Some(e)))?;
    let status = response.status();
    if status.is_redirection() {
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                Error::connection(
                    format!("endpoint probe returned redirect without Location header: HTTP {status}"),
                    None,
                )
            })?;
        let base = Url::parse(url).map_err(|e| Error::Config(e.to_string()))?;
        let resolved = base
            .join(location)
            .map_err(|e| Error::connection(format!("invalid probe redirect: {e}"), None))?;
        // Trailing-slash redirects (/path -> /path/) are normal server behaviour.
        if resolved.as_str().trim_end_matches('/') != url.trim_end_matches('/') {
            return Err(Error::connection(
                format!("endpoint probe returned redirect: HTTP {status}"),
                None,
            ));
        }
    }
    if matches!(status.as_u16(), 404 | 410) {
        return Err(Error::connection(
            format!("endpoint probe returned HTTP {}", status.as_u16()),
            None,
        ));
    }
    if status.is_server_error() {
        return Err(Error::Server {
            status: Some(status.as_u16()),
            message: "endpoint probe failed".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    fn challenge(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(WWW_AUTHENTICATE, HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn invalid_token_challenge() {
        assert!(is_invalid_token_challenge(&challenge(
            r#"Bearer realm="tea", error="invalid_token""#
        )));
        assert!(is_invalid_token_challenge(&challenge("bearer error=invalid_token")));
        assert!(!is_invalid_token_challenge(&challenge(r#"Bearer realm="tea""#)));
        assert!(!is_invalid_token_challenge(&challenge(
            r#"Bearer error="invalid_token_x""#
        )));
        assert!(!is_invalid_token_challenge(&challenge(
            r#"Basic error="invalid_token""#
        )));
    }

    #[test]
    fn error_type_parsing() {
        assert_eq!(
            tea_error_type(br#"{"error":"OBJECT_UNKNOWN"}"#),
            Some(ErrorType::ObjectUnknown)
        );
        assert_eq!(
            tea_error_type(br#"{"error":"SOMETHING_NEW"}"#),
            Some(ErrorType::Other("SOMETHING_NEW".into()))
        );
        assert_eq!(tea_error_type(br#"{"error":1}"#), None);
        assert_eq!(tea_error_type(b"not json"), None);
        assert_eq!(tea_error_type(b"[]"), None);
    }

    #[test]
    fn credentials_debug_is_redacted() {
        let c = Credentials::Bearer("secret".into());
        assert!(!format!("{c:?}").contains("secret"));
    }
}
