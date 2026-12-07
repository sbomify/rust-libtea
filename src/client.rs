//! [`TeaClient`], the high-level async consumer API for a TEA 1.0.0 server.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::stream::{self, Stream, StreamExt, TryStreamExt};
use semver::Version;
use serde::de::DeserializeOwned;
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use crate::discovery::{self, Scheme};
use crate::error::{Error, Result};
use crate::hashing::WEAK_ALGORITHMS;
use crate::http::{Credentials, HttpConfig, TeaHttpClient, probe_endpoint};
use crate::models::{
    Artifact, Checksum, Cle, Collection, Component, ComponentRelease, ComponentReleaseWithCollection, DiscoveryInfo,
    IdentifierType, Page, Product, ProductRelease, ProductReleaseWithCollection, SortOrder,
};

/// The TEA specification version this library implements.
pub const TEA_SPEC_VERSION: &str = "1.0.0";

/// Spec versions this library can talk to, highest first.
pub const SUPPORTED_SPEC_VERSIONS: &[&str] = &[TEA_SPEC_VERSION];

/// Largest `pageSize` a TEA 1.x server accepts.
pub const MAX_PAGE_SIZE: u32 = 100;

/// Page size used by the auto-paginating streams and the "fetch every page" helpers.
const DEFAULT_PAGE_SIZE: u32 = 100;

/// Upper bound on pages followed by the auto-paginating streams.
const MAX_PAGES: usize = 10_000;

/// Number of concurrent requests in the bulk fetch helpers.
const BULK_CONCURRENCY: usize = 5;

/// Pagination and sorting for list endpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageOptions {
    /// Results per page, 1 to [`MAX_PAGE_SIZE`]. The server default (25) when `None`.
    pub page_size: Option<u32>,
    /// A previous page's [`Page::next_page_token`].
    pub page_token: Option<String>,
    /// Field to sort on; which fields are valid depends on the endpoint
    /// (`name`, `createdDate`, `releaseDate`, `version`).
    pub sort_field: Option<String>,
    /// Sort direction.
    pub sort_order: Option<SortOrder>,
}

impl PageOptions {
    /// Default options: the server's page size, first page, server sort order.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the page size.
    #[must_use]
    pub fn page_size(mut self, page_size: u32) -> Self {
        self.page_size = Some(page_size);
        self
    }

    /// Continue from a previous page's token.
    #[must_use]
    pub fn page_token(mut self, token: impl Into<String>) -> Self {
        self.page_token = Some(token.into());
        self
    }

    /// Sort by `field` in `order`.
    #[must_use]
    pub fn sort(mut self, field: impl Into<String>, order: SortOrder) -> Self {
        self.sort_field = Some(field.into());
        self.sort_order = Some(order);
        self
    }

    fn query(&self) -> Result<Vec<(&'static str, String)>> {
        let mut q = Vec::new();
        if let Some(size) = self.page_size {
            if !(1..=MAX_PAGE_SIZE).contains(&size) {
                return Err(Error::validation(format!(
                    "page_size must be between 1 and {MAX_PAGE_SIZE}, got {size}"
                )));
            }
            q.push(("pageSize", size.to_string()));
        }
        if let Some(token) = &self.page_token {
            q.push(("pageToken", token.clone()));
        }
        if let Some(field) = &self.sort_field {
            q.push(("sortField", field.clone()));
        }
        if let Some(order) = self.sort_order {
            q.push(("sortOrder", order.as_str().to_owned()));
        }
        Ok(q)
    }
}

/// Options for artifact downloads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DownloadOptions {
    /// Checksums to verify; on a mismatch the downloaded file is deleted.
    pub checksums: Vec<Checksum>,
    /// Abort (and delete the file) once more than this many bytes arrive.
    pub max_bytes: Option<u64>,
}

impl DownloadOptions {
    /// No verification and no size limit.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify these checksums, typically [`ArtifactFormat::checksums`](crate::models::ArtifactFormat::checksums).
    #[must_use]
    pub fn verify(mut self, checksums: impl Into<Vec<Checksum>>) -> Self {
        self.checksums = checksums.into();
        self
    }

    /// Limit the download size.
    #[must_use]
    pub fn max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = Some(max_bytes);
        self
    }
}

/// Builder for [`TeaClient`]: credentials, timeouts, and how to reach the server.
///
/// Finish with [`build`](Self::build) for a known API base URL, or with
/// [`from_well_known`](Self::from_well_known) / [`from_tei`](Self::from_tei) to discover it.
#[derive(Debug, Clone)]
pub struct TeaClientBuilder {
    credentials: Credentials,
    timeout: Duration,
    max_retries: u32,
    backoff: Duration,
    allow_private_ips: bool,
    allow_http_credentials: bool,
    spec_version: Option<String>,
    scheme: Scheme,
    port: Option<u16>,
    well_known_domain: Option<String>,
}

impl Default for TeaClientBuilder {
    fn default() -> Self {
        Self {
            credentials: Credentials::None,
            timeout: Duration::from_secs(30),
            max_retries: 3,
            backoff: Duration::from_millis(500),
            allow_private_ips: false,
            allow_http_credentials: false,
            spec_version: None,
            scheme: Scheme::Https,
            port: None,
            well_known_domain: None,
        }
    }
}

impl TeaClientBuilder {
    /// A builder with default settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Authenticate with a bearer token. Replaces any API key.
    #[must_use]
    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.credentials = Credentials::Bearer(token.into());
        self
    }

    /// Authenticate with a TEA API key (py-libtea's `basic_auth` on a 1.x server).
    ///
    /// The key is sent only to `POST /token` (the `client_credentials` grant over
    /// HTTP Basic) and the access token it yields is presented as the bearer token.
    /// A token rejected with an `invalid_token` challenge is replaced, and the
    /// request retried, once. Replaces any bearer token.
    #[must_use]
    pub fn api_key(mut self, key_id: impl Into<String>, secret: impl Into<String>) -> Self {
        self.credentials = Credentials::ApiKey {
            id: key_id.into(),
            secret: secret.into(),
        };
        self
    }

    /// Connect and read timeout for each request (default 30 s).
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Retries on connection failures and HTTP 500/502/503/504 (default 3; 0 disables).
    #[must_use]
    pub fn max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Base delay of the exponential retry backoff (default 500 ms).
    #[must_use]
    pub fn backoff(mut self, backoff: Duration) -> Self {
        self.backoff = backoff;
        self
    }

    /// Allow artifact downloads from private and internal IPs (default `false`).
    ///
    /// Scheme validation and cloud-metadata hostname blocking still apply. Discovery
    /// redirects are always SSRF-checked regardless of this setting.
    #[must_use]
    pub fn allow_private_ips(mut self, allow: bool) -> Self {
        self.allow_private_ips = allow;
        self
    }

    /// Allow credentials over plaintext HTTP. Only for local testing: anyone on the
    /// network path can read the token.
    #[must_use]
    pub fn danger_allow_http_credentials(mut self, allow: bool) -> Self {
        self.allow_http_credentials = allow;
        self
    }

    /// Spec version to talk. [`build`](Self::build) otherwise reads it from a
    /// `/v<semver>` suffix of the base URL, defaulting to [`TEA_SPEC_VERSION`];
    /// discovery otherwise negotiates it.
    #[must_use]
    pub fn spec_version(mut self, version: impl Into<String>) -> Self {
        self.spec_version = Some(version.into());
        self
    }

    /// Scheme used to fetch `.well-known/tea` (default HTTPS). With HTTPS, `http://`
    /// endpoints listed in the document are rejected.
    #[must_use]
    pub fn scheme(mut self, scheme: Scheme) -> Self {
        self.scheme = scheme;
        self
    }

    /// Port used to fetch `.well-known/tea` (default: the scheme's port).
    #[must_use]
    pub fn port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// Resolve this domain's `.well-known/tea` in [`from_tei`](Self::from_tei) instead of the TEI's.
    #[must_use]
    pub fn well_known_domain(mut self, domain: impl Into<String>) -> Self {
        self.well_known_domain = Some(domain.into());
        self
    }

    /// Create a client for a known API base URL, for example
    /// `https://tea.example.com/tea/v1.0.0`.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] if the URL is invalid, credentials would be sent over plaintext
    /// HTTP, or the spec version is not one this library supports.
    pub fn build(self, base_url: &str) -> Result<TeaClient> {
        let url = Url::parse(base_url).map_err(|e| Error::Config(format!("invalid base_url {base_url:?}: {e}")))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(Error::Config(format!(
                "base_url must use http or https scheme, got {:?}",
                url.scheme()
            )));
        }
        if url.host().is_none() {
            return Err(Error::Config(format!("base_url must include a hostname: {base_url:?}")));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(Error::Config(format!(
                "base_url must not have a query or fragment: {base_url:?}"
            )));
        }
        if url.scheme() == "http" {
            if !matches!(self.credentials, Credentials::None) && !self.allow_http_credentials {
                return Err(Error::Config(
                    "cannot send credentials over plaintext HTTP; use https:// or remove them".into(),
                ));
            }
            tracing::warn!(%url, "using plaintext HTTP is insecure; use HTTPS in production");
        }
        let spec_version = resolve_spec_version(&url, self.spec_version.as_deref())?;
        let http = TeaHttpClient::new(
            &url,
            HttpConfig {
                credentials: self.credentials,
                timeout: self.timeout,
                max_retries: self.max_retries,
                backoff: self.backoff,
            },
        )?;
        Ok(TeaClient {
            http,
            spec_version,
            allow_private_ips: self.allow_private_ips,
        })
    }

    /// Discover the API base from `domain`'s `.well-known/tea` and connect to the best
    /// reachable endpoint.
    ///
    /// Endpoints advertising the spec version exactly are tried first, highest priority
    /// first, then endpoints of a compatible lower version. Each is probed with a HEAD
    /// request; an unreachable endpoint, HTTP 404/410 or 5xx moves on to the next.
    ///
    /// # Errors
    ///
    /// [`Error::Discovery`] if no compatible endpoint is reachable; its source is the last failure.
    pub async fn from_well_known(self, domain: &str) -> Result<TeaClient> {
        Ok(self.connect(domain, None).await?.0)
    }

    /// Resolve a TEI end to end: the `.well-known/tea` of its domain, then `/discovery`
    /// with endpoint failover.
    ///
    /// The `/discovery` request is the probe. An endpoint that is unreachable, answers
    /// 5xx or a 404 that is not a TEA error, or returns an invalid body is skipped for the
    /// next one. A TEA error 404 (such as `OBJECT_UNKNOWN`), a 401 or a 403 is an answer
    /// and ends discovery.
    ///
    /// # Errors
    ///
    /// [`Error::Discovery`] if the TEI is invalid or no endpoint resolved it,
    /// [`Error::NotFound`] if an endpoint does not know the TEI, and
    /// [`Error::Authentication`] on HTTP 401/403.
    pub async fn from_tei(self, tei: &str) -> Result<(TeaClient, Vec<DiscoveryInfo>)> {
        let domain = match &self.well_known_domain {
            Some(d) => d.clone(),
            None => discovery::parse_tei(tei)?.domain,
        };
        self.connect(&domain, Some(tei)).await
    }

    /// Ordered `(endpoint URL, advertised version)` candidates for the wanted spec version.
    fn candidates(&self, well_known: &crate::models::TeaWellKnown) -> Result<Vec<(String, String)>> {
        let wanted = self.spec_version.as_deref().unwrap_or(TEA_SPEC_VERSION);
        let mut out: Vec<(String, String)> = Vec::new();
        let mut push = |url: &str, version: String| {
            let entry = (url.to_owned(), version);
            if !out.contains(&entry) {
                out.push(entry);
            }
        };
        let exact = discovery::select_endpoints(well_known, wanted);
        if let Ok(exact) = &exact {
            for ep in exact {
                push(&ep.url, advertised(ep, wanted));
            }
        }
        match discovery::select_best_endpoint(well_known, wanted) {
            Ok(best) => {
                check_supported(&best.matched_version).map_err(|e| {
                    Error::discovery(format!("cannot use negotiated version {:?}: {e}", best.matched_version))
                })?;
                for ep in discovery::select_endpoints(well_known, &best.matched_version)? {
                    push(&ep.url, advertised(ep, &best.matched_version));
                }
            }
            Err(e) if exact.is_err() => return Err(e),
            Err(_) => {}
        }
        Ok(out)
    }

    async fn connect(self, domain: &str, tei: Option<&str>) -> Result<(TeaClient, Vec<DiscoveryInfo>)> {
        let well_known = discovery::fetch_well_known(domain, self.scheme, self.port, self.timeout).await?;
        let candidates = self.candidates(&well_known)?;
        let mut errors: Vec<(String, Error)> = Vec::new();
        for (url, version) in candidates {
            let base_url = format!("{url}/v{version}");
            if self.scheme == Scheme::Https && !base_url.starts_with("https://") {
                // TEA 1.0.0: a client shall reject an http base URL learned from discovery.
                tracing::warn!(%base_url, "endpoint is not HTTPS, trying next");
                errors.push((
                    base_url,
                    Error::discovery("non-HTTPS endpoint learned from .well-known rejected"),
                ));
                continue;
            }
            if tei.is_none()
                && let Err(e) = probe_endpoint(&base_url, self.timeout.min(Duration::from_secs(5))).await
            {
                tracing::warn!(%base_url, error = %e, "endpoint unreachable, trying next");
                errors.push((base_url, e));
                continue;
            }
            let client = match self.clone().spec_version(version).build(&base_url) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(%base_url, error = %e, "endpoint unusable, trying next");
                    errors.push((base_url, e));
                    continue;
                }
            };
            let Some(tei) = tei else {
                return Ok((client, Vec::new()));
            };
            match client.discover_by_tei(tei).await {
                Ok(results) => return Ok((client, results)),
                Err(Error::NotFound {
                    error_type: Some(error_type),
                    ..
                }) => {
                    // A TEA error: the TEI is unknown or withheld here, which another endpoint must not overrule.
                    return Err(Error::NotFound {
                        message: format!("TEI {tei:?} is not resolved at {base_url}: {error_type}"),
                        error_type: Some(error_type),
                    });
                }
                Err(
                    e @ (Error::Connection { .. }
                    | Error::Server { .. }
                    | Error::Validation(_)
                    | Error::NotFound { .. }),
                ) => {
                    tracing::warn!(%base_url, error = %e, "discovery failed, trying next endpoint");
                    errors.push((base_url, e));
                }
                Err(e) => return Err(e),
            }
        }
        let Some((_, last)) = errors.pop() else {
            return Err(Error::discovery(format!(
                "no compatible endpoint found. Available versions: {:?}",
                well_known
                    .endpoints
                    .iter()
                    .flat_map(|e| e.versions.clone())
                    .collect::<Vec<_>>()
            )));
        };
        let mut summary: Vec<String> = errors.iter().map(|(u, e)| format!("{u}: {e}")).collect();
        summary.push(format!("{last}"));
        Err(Error::Discovery {
            message: format!("all {} endpoint(s) failed: {}", summary.len(), summary.join("; ")),
            source: Some(Box::new(last)),
        })
    }
}

/// The version string `ep` advertises for `version` (build metadata may differ).
fn advertised(ep: &crate::models::TeaEndpoint, version: &str) -> String {
    let Ok(target) = Version::parse(version) else {
        return version.to_owned();
    };
    ep.versions
        .iter()
        .find(|v| {
            Version::parse(v).is_ok_and(|v| {
                (v.major, v.minor, v.patch, &v.pre) == (target.major, target.minor, target.patch, &target.pre)
            })
        })
        .cloned()
        .unwrap_or_else(|| version.to_owned())
}

/// Whether this library can talk spec `version`: TEA 1.0.0, any pre-release or build of it.
fn check_supported(version: &str) -> std::result::Result<Version, String> {
    let v = Version::parse(version).map_err(|e| format!("invalid TEA spec version {version:?}: {e}"))?;
    if (v.major, v.minor, v.patch) != (1, 0, 0) {
        return Err(format!(
            "unsupported TEA spec version {version:?}; supported: {SUPPORTED_SPEC_VERSIONS:?}"
        ));
    }
    Ok(v)
}

/// The spec version: explicit, else the base URL's `/v<semver>` suffix, else [`TEA_SPEC_VERSION`].
fn resolve_spec_version(url: &Url, explicit: Option<&str>) -> Result<String> {
    let from_url = url
        .path_segments()
        .and_then(|mut s| s.rfind(|seg| !seg.is_empty()))
        .and_then(|seg| seg.strip_prefix('v'))
        .filter(|v| Version::parse(v).is_ok());
    let version = explicit.or(from_url).unwrap_or(TEA_SPEC_VERSION);
    check_supported(version).map_err(Error::Config)?;
    Ok(version.to_owned())
}

fn check_version_number(version: u32) -> Result<()> {
    if version == 0 {
        return Err(Error::validation("versions start at 1"));
    }
    Ok(())
}

/// Async client for a TEA 1.0.0 server.
///
/// Cheap to share: all methods take `&self`, and the client is `Send + Sync`.
#[derive(Debug)]
pub struct TeaClient {
    http: TeaHttpClient,
    spec_version: String,
    allow_private_ips: bool,
}

impl TeaClient {
    /// A [`TeaClientBuilder`] with default settings.
    #[must_use]
    pub fn builder() -> TeaClientBuilder {
        TeaClientBuilder::new()
    }

    /// Create a client for a known API base URL with default settings.
    ///
    /// # Errors
    ///
    /// See [`TeaClientBuilder::build`].
    pub fn new(base_url: &str) -> Result<Self> {
        TeaClientBuilder::new().build(base_url)
    }

    /// Discover and connect via `domain`'s `.well-known/tea` with default settings.
    ///
    /// # Errors
    ///
    /// See [`TeaClientBuilder::from_well_known`].
    pub async fn from_well_known(domain: &str) -> Result<Self> {
        TeaClientBuilder::new().from_well_known(domain).await
    }

    /// Resolve a TEI end to end with default settings.
    ///
    /// # Errors
    ///
    /// See [`TeaClientBuilder::from_tei`].
    pub async fn from_tei(tei: &str) -> Result<(Self, Vec<DiscoveryInfo>)> {
        TeaClientBuilder::new().from_tei(tei).await
    }

    /// The API base URL, without a trailing slash.
    #[must_use]
    pub fn base_url(&self) -> &str {
        self.http.base_url()
    }

    /// The TEA spec version this client speaks, as advertised by the server.
    #[must_use]
    pub fn spec_version(&self) -> &str {
        &self.spec_version
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.http.get_json(path, &[]).await
    }

    async fn get_page<T: DeserializeOwned>(
        &self,
        path: &str,
        mut query: Vec<(&'static str, String)>,
        page: &PageOptions,
    ) -> Result<Page<T>> {
        query.extend(page.query()?);
        self.http.get_json(path, &query).await
    }

    fn search_query(id_type: &IdentifierType, id_value: &str) -> Vec<(&'static str, String)> {
        vec![
            ("idType", id_type.as_str().to_owned()),
            ("idValue", id_value.to_owned()),
        ]
    }

    /// Follow `nextPageToken` across pages, yielding each result.
    ///
    /// Fails with [`Error::Server`] if the server repeats a token or keeps paging past
    /// 10,000 pages.
    fn paginate<T: DeserializeOwned + 'static>(
        &self,
        path: String,
        query: Vec<(&'static str, String)>,
        page_size: u32,
    ) -> impl Stream<Item = Result<T>> + '_ {
        struct State {
            token: Option<String>,
            seen: HashSet<String>,
            pages: usize,
        }
        let initial = Some(State {
            token: None,
            seen: HashSet::new(),
            pages: 0,
        });
        stream::try_unfold(initial, move |state| {
            let path = path.clone();
            let query = query.clone();
            async move {
                let Some(mut state) = state else {
                    return Ok(None);
                };
                if state.pages >= MAX_PAGES {
                    return Err(Error::server(format!(
                        "pagination exceeded {MAX_PAGES} pages; stopping"
                    )));
                }
                let options = PageOptions {
                    page_size: Some(page_size),
                    page_token: state.token.take(),
                    ..PageOptions::default()
                };
                let page: Page<T> = self.get_page(&path, query, &options).await?;
                state.pages += 1;
                // An empty page may still carry a token; the seen-set and page cap bound the loop.
                let next = if page.has_next {
                    let token = page
                        .next_page_token
                        .ok_or_else(|| Error::server("server set hasNext without a nextPageToken"))?;
                    if !state.seen.insert(token.clone()) {
                        return Err(Error::server(format!(
                            "server repeated pageToken {token:?}; stopping pagination"
                        )));
                    }
                    state.token = Some(token);
                    Some(state)
                } else {
                    None
                };
                Ok(Some((page.results, next)))
            }
        })
        .map_ok(|results| stream::iter(results.into_iter().map(Ok)))
        .try_flatten()
    }

    async fn all_pages<T: DeserializeOwned + 'static>(&self, path: String) -> Result<Vec<T>> {
        self.paginate(path, Vec::new(), DEFAULT_PAGE_SIZE).try_collect().await
    }

    // --- Discovery ---

    /// Resolve a TEI to product releases (`GET /discovery?tei=`). The TEI is sent verbatim.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the server does not resolve it; [`Error::Validation`] if
    /// the response is malformed or empty.
    pub async fn discover_by_tei(&self, tei: &str) -> Result<Vec<DiscoveryInfo>> {
        self.discover(("tei", tei.to_owned())).await
    }

    /// Resolve a PURL within this server's inventory (`GET /discovery?purl=`).
    ///
    /// # Errors
    ///
    /// As for [`discover_by_tei`](Self::discover_by_tei).
    pub async fn discover_by_purl(&self, purl: &str) -> Result<Vec<DiscoveryInfo>> {
        self.discover(("purl", purl.to_owned())).await
    }

    async fn discover(&self, param: (&'static str, String)) -> Result<Vec<DiscoveryInfo>> {
        let results: Vec<DiscoveryInfo> = self.http.get_json("/discovery", &[param]).await?;
        if results.is_empty() {
            return Err(Error::validation(
                "invalid discovery response: expected a non-empty array",
            ));
        }
        if results.iter().any(|r| r.servers.is_empty()) {
            return Err(Error::validation(
                "invalid discovery response: a result lists no servers",
            ));
        }
        Ok(results)
    }

    // --- Products ---

    /// List all products (`GET /products`).
    ///
    /// # Errors
    ///
    /// On HTTP, network or response validation failure.
    pub async fn list_products(&self, page: &PageOptions) -> Result<Page<Product>> {
        self.get_page("/products", Vec::new(), page).await
    }

    /// Search products by identifier (`GET /products?idType=&idValue=`).
    ///
    /// # Errors
    ///
    /// On HTTP, network or response validation failure.
    pub async fn search_products(
        &self,
        id_type: &IdentifierType,
        id_value: &str,
        page: &PageOptions,
    ) -> Result<Page<Product>> {
        self.get_page("/products", Self::search_query(id_type, id_value), page)
            .await
    }

    /// Get a product (`GET /product/{uuid}`).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if it does not exist.
    pub async fn get_product(&self, uuid: Uuid) -> Result<Product> {
        self.get(&format!("/product/{uuid}")).await
    }

    /// One page of a product's releases (`GET /product/{uuid}/releases`).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the product does not exist.
    pub async fn get_product_releases(&self, uuid: Uuid, page: &PageOptions) -> Result<Page<ProductRelease>> {
        self.get_page(&format!("/product/{uuid}/releases"), Vec::new(), page)
            .await
    }

    /// List all product releases (`GET /productReleases`).
    ///
    /// # Errors
    ///
    /// On HTTP, network or response validation failure.
    pub async fn list_product_releases(&self, page: &PageOptions) -> Result<Page<ProductRelease>> {
        self.get_page("/productReleases", Vec::new(), page).await
    }

    /// Search product releases by identifier (`GET /productReleases?idType=&idValue=`).
    ///
    /// # Errors
    ///
    /// On HTTP, network or response validation failure.
    pub async fn search_product_releases(
        &self,
        id_type: &IdentifierType,
        id_value: &str,
        page: &PageOptions,
    ) -> Result<Page<ProductRelease>> {
        self.get_page("/productReleases", Self::search_query(id_type, id_value), page)
            .await
    }

    /// Get a product release with its latest collection (`GET /productRelease/{uuid}`).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if it does not exist.
    pub async fn get_product_release(&self, uuid: Uuid) -> Result<ProductReleaseWithCollection> {
        self.get(&format!("/productRelease/{uuid}")).await
    }

    /// The latest collection of a product release.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the release does not exist.
    pub async fn get_product_release_collection_latest(&self, uuid: Uuid) -> Result<Collection> {
        self.get(&format!("/productRelease/{uuid}/collection/latest")).await
    }

    /// Every collection version of a product release (all pages).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the release does not exist.
    pub async fn get_product_release_collections(&self, uuid: Uuid) -> Result<Vec<Collection>> {
        self.all_pages(format!("/productRelease/{uuid}/collections")).await
    }

    /// One collection version of a product release.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if it does not exist; [`Error::Validation`] for version 0.
    pub async fn get_product_release_collection(&self, uuid: Uuid, version: u32) -> Result<Collection> {
        check_version_number(version)?;
        self.get(&format!("/productRelease/{uuid}/collection/{version}")).await
    }

    // --- Components ---

    /// List all components (`GET /components`).
    ///
    /// # Errors
    ///
    /// On HTTP, network or response validation failure.
    pub async fn list_components(&self, page: &PageOptions) -> Result<Page<Component>> {
        self.get_page("/components", Vec::new(), page).await
    }

    /// Search components by identifier (`GET /components?idType=&idValue=`).
    ///
    /// # Errors
    ///
    /// On HTTP, network or response validation failure.
    pub async fn search_components(
        &self,
        id_type: &IdentifierType,
        id_value: &str,
        page: &PageOptions,
    ) -> Result<Page<Component>> {
        self.get_page("/components", Self::search_query(id_type, id_value), page)
            .await
    }

    /// Get a component (`GET /component/{uuid}`).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if it does not exist.
    pub async fn get_component(&self, uuid: Uuid) -> Result<Component> {
        self.get(&format!("/component/{uuid}")).await
    }

    /// Every release of a component (all pages of `GET /component/{uuid}/releases`).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the component does not exist.
    pub async fn get_component_releases(&self, uuid: Uuid) -> Result<Vec<ComponentRelease>> {
        self.all_pages(format!("/component/{uuid}/releases")).await
    }

    /// List all component releases (`GET /componentReleases`).
    ///
    /// # Errors
    ///
    /// On HTTP, network or response validation failure.
    pub async fn list_component_releases(&self, page: &PageOptions) -> Result<Page<ComponentRelease>> {
        self.get_page("/componentReleases", Vec::new(), page).await
    }

    /// Search component releases by identifier (`GET /componentReleases?idType=&idValue=`).
    ///
    /// # Errors
    ///
    /// On HTTP, network or response validation failure.
    pub async fn search_component_releases(
        &self,
        id_type: &IdentifierType,
        id_value: &str,
        page: &PageOptions,
    ) -> Result<Page<ComponentRelease>> {
        self.get_page("/componentReleases", Self::search_query(id_type, id_value), page)
            .await
    }

    /// Get a component release with its latest collection (`GET /componentRelease/{uuid}`).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if it does not exist.
    pub async fn get_component_release(&self, uuid: Uuid) -> Result<ComponentReleaseWithCollection> {
        self.get(&format!("/componentRelease/{uuid}")).await
    }

    /// The latest collection of a component release.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the release does not exist.
    pub async fn get_component_release_collection_latest(&self, uuid: Uuid) -> Result<Collection> {
        self.get(&format!("/componentRelease/{uuid}/collection/latest")).await
    }

    /// Every collection version of a component release (all pages).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the release does not exist.
    pub async fn get_component_release_collections(&self, uuid: Uuid) -> Result<Vec<Collection>> {
        self.all_pages(format!("/componentRelease/{uuid}/collections")).await
    }

    /// One collection version of a component release.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if it does not exist; [`Error::Validation`] for version 0.
    pub async fn get_component_release_collection(&self, uuid: Uuid, version: u32) -> Result<Collection> {
        check_version_number(version)?;
        self.get(&format!("/componentRelease/{uuid}/collection/{version}"))
            .await
    }

    // --- Common Lifecycle Enumeration ---

    /// Lifecycle events of a product.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the product does not exist.
    pub async fn get_product_cle(&self, uuid: Uuid) -> Result<Cle> {
        self.get(&format!("/product/{uuid}/cle")).await
    }

    /// Lifecycle events of a product release.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the release does not exist.
    pub async fn get_product_release_cle(&self, uuid: Uuid) -> Result<Cle> {
        self.get(&format!("/productRelease/{uuid}/cle")).await
    }

    /// Lifecycle events of a component.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the component does not exist.
    pub async fn get_component_cle(&self, uuid: Uuid) -> Result<Cle> {
        self.get(&format!("/component/{uuid}/cle")).await
    }

    /// Lifecycle events of a component release.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if the release does not exist.
    pub async fn get_component_release_cle(&self, uuid: Uuid) -> Result<Cle> {
        self.get(&format!("/componentRelease/{uuid}/cle")).await
    }

    // --- Artifacts ---

    /// Metadata of the latest revision of an artifact (`GET /artifact/{uuid}/latest`).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if it does not exist.
    pub async fn get_artifact(&self, uuid: Uuid) -> Result<Artifact> {
        self.get(&format!("/artifact/{uuid}/latest")).await
    }

    /// Metadata of one revision of an artifact (`GET /artifact/{uuid}/{version}`).
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if it does not exist; [`Error::Validation`] for version 0.
    pub async fn get_artifact_version(&self, uuid: Uuid, version: u32) -> Result<Artifact> {
        check_version_number(version)?;
        self.get(&format!("/artifact/{uuid}/{version}")).await
    }

    /// Download artifact content from an external URL ([`ArtifactFormat::url`](crate::models::ArtifactFormat::url))
    /// to `dest`, verifying checksums on the fly.
    ///
    /// The request carries no credentials, so the bearer token never reaches
    /// third-party hosts. Redirects are followed with SSRF validation at each hop.
    ///
    /// # Errors
    ///
    /// [`Error::Checksum`] on a mismatch (the file is deleted), [`Error::Validation`]
    /// if the URL is refused or the size limit is exceeded, [`Error::Connection`] on
    /// network failure.
    pub async fn download_artifact(
        &self,
        url: &str,
        dest: impl AsRef<Path>,
        options: &DownloadOptions,
    ) -> Result<PathBuf> {
        let url = Url::parse(url).map_err(|e| Error::validation(format!("invalid download URL {url:?}: {e}")))?;
        self.download(url, dest.as_ref(), options, &[], false).await
    }

    /// Download artifact content hosted by the TEA server itself
    /// (`GET /artifact/{uuid}/{version|latest}/download?mediaType=`), for a format
    /// without an external `url`.
    ///
    /// The token is sent only on the first request, to the API base; a redirect is
    /// followed without credentials and is SSRF-checked, so a redirect to a private
    /// address needs [`TeaClientBuilder::allow_private_ips`].
    ///
    /// # Errors
    ///
    /// [`Error::Request`] with `NO_ACCEPTABLE_FORMAT` if the server has no format for
    /// `media_type`; otherwise as for [`download_artifact`](Self::download_artifact).
    pub async fn download_artifact_content(
        &self,
        uuid: Uuid,
        dest: impl AsRef<Path>,
        media_type: &str,
        version: Option<u32>,
        options: &DownloadOptions,
    ) -> Result<PathBuf> {
        let revision = match version {
            Some(v) => {
                check_version_number(v)?;
                v.to_string()
            }
            None => "latest".to_owned(),
        };
        let url = format!("{}/artifact/{uuid}/{revision}/download", self.base_url());
        let url = Url::parse(&url).map_err(|e| Error::validation(format!("invalid download URL: {e}")))?;
        self.download(
            url,
            dest.as_ref(),
            options,
            &[("mediaType", media_type.to_owned())],
            true,
        )
        .await
    }

    async fn download(
        &self,
        url: Url,
        dest: &Path,
        options: &DownloadOptions,
        query: &[(&str, String)],
        authenticated: bool,
    ) -> Result<PathBuf> {
        let algorithms: Vec<_> = options.checksums.iter().map(|c| c.algorithm.clone()).collect();
        let weak: Vec<_> = algorithms
            .iter()
            .filter(|a| WEAK_ALGORITHMS.contains(a))
            .map(ToString::to_string)
            .collect();
        if !weak.is_empty() {
            tracing::warn!(algorithms = ?weak, "verifying with weak hash algorithm(s); prefer SHA-256 or stronger");
        }
        let computed = self
            .http
            .download_with_hashes(
                url.clone(),
                dest,
                &algorithms,
                options.max_bytes,
                self.allow_private_ips,
                query,
                authenticated,
            )
            .await?;
        for checksum in &options.checksums {
            let expected = checksum.value.to_ascii_lowercase();
            let actual = computed
                .iter()
                .find(|(a, _)| *a == checksum.algorithm)
                .map(|(_, digest)| digest.as_str());
            let matches = actual.is_some_and(|a| bool::from(a.as_bytes().ct_eq(expected.as_bytes())));
            if !matches {
                // Best effort: the mismatch is what the caller needs to hear about.
                let _ = tokio::fs::remove_file(dest).await;
                tracing::error!(%url, algorithm = %checksum.algorithm, %expected, ?actual, "checksum mismatch");
                return Err(Error::Checksum {
                    message: format!(
                        "{} mismatch: expected {expected}, got {}",
                        checksum.algorithm,
                        actual.unwrap_or("<none>")
                    ),
                    algorithm: Some(checksum.algorithm.to_string()),
                    expected: Some(expected),
                    actual: actual.map(str::to_owned),
                });
            }
        }
        Ok(dest.to_path_buf())
    }

    // --- Auto-paginating streams ---

    /// Every product matching an identifier, following page tokens.
    pub fn iter_products(&self, id_type: &IdentifierType, id_value: &str) -> impl Stream<Item = Result<Product>> + '_ {
        self.paginate(
            "/products".into(),
            Self::search_query(id_type, id_value),
            DEFAULT_PAGE_SIZE,
        )
    }

    /// Every product release matching an identifier, following page tokens.
    pub fn iter_product_releases(
        &self,
        id_type: &IdentifierType,
        id_value: &str,
    ) -> impl Stream<Item = Result<ProductRelease>> + '_ {
        self.paginate(
            "/productReleases".into(),
            Self::search_query(id_type, id_value),
            DEFAULT_PAGE_SIZE,
        )
    }

    /// Every release of one product, following page tokens.
    pub fn iter_releases_for_product(&self, uuid: Uuid) -> impl Stream<Item = Result<ProductRelease>> + '_ {
        self.paginate(format!("/product/{uuid}/releases"), Vec::new(), DEFAULT_PAGE_SIZE)
    }

    /// Every component matching an identifier, following page tokens.
    pub fn iter_components(
        &self,
        id_type: &IdentifierType,
        id_value: &str,
    ) -> impl Stream<Item = Result<Component>> + '_ {
        self.paginate(
            "/components".into(),
            Self::search_query(id_type, id_value),
            DEFAULT_PAGE_SIZE,
        )
    }

    /// Every component release matching an identifier, following page tokens.
    pub fn iter_component_releases(
        &self,
        id_type: &IdentifierType,
        id_value: &str,
    ) -> impl Stream<Item = Result<ComponentRelease>> + '_ {
        self.paginate(
            "/componentReleases".into(),
            Self::search_query(id_type, id_value),
            DEFAULT_PAGE_SIZE,
        )
    }

    // --- Bulk fetch ---

    /// Fetch several products concurrently; results keep the input order.
    ///
    /// # Errors
    ///
    /// The first failure.
    pub async fn get_products(&self, uuids: &[Uuid]) -> Result<Vec<Product>> {
        stream::iter(uuids.iter().map(|u| self.get_product(*u)))
            .buffered(BULK_CONCURRENCY)
            .try_collect()
            .await
    }

    /// Fetch several product releases concurrently; results keep the input order.
    ///
    /// # Errors
    ///
    /// The first failure.
    pub async fn get_product_releases_bulk(&self, uuids: &[Uuid]) -> Result<Vec<ProductReleaseWithCollection>> {
        stream::iter(uuids.iter().map(|u| self.get_product_release(*u)))
            .buffered(BULK_CONCURRENCY)
            .try_collect()
            .await
    }

    /// Fetch the latest metadata of several artifacts concurrently; results keep the input order.
    ///
    /// # Errors
    ///
    /// The first failure.
    pub async fn get_artifacts(&self, uuids: &[Uuid]) -> Result<Vec<Artifact>> {
        stream::iter(uuids.iter().map(|u| self.get_artifact(*u)))
            .buffered(BULK_CONCURRENCY)
            .try_collect()
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_version_resolution() {
        let url = |s: &str| Url::parse(s).unwrap();
        assert_eq!(
            resolve_spec_version(&url("https://t.example.com/tea/v1.0.0"), None).unwrap(),
            "1.0.0"
        );
        assert_eq!(
            resolve_spec_version(&url("https://t.example.com/tea/v1.0.0+build.5/"), None).unwrap(),
            "1.0.0+build.5"
        );
        assert_eq!(
            resolve_spec_version(&url("https://t.example.com/v1"), None).unwrap(),
            "1.0.0"
        );
        assert!(resolve_spec_version(&url("https://t.example.com/tea/v0.4.0"), None).is_err());
        assert!(resolve_spec_version(&url("https://t.example.com/tea"), Some("2.0.0")).is_err());
    }

    #[test]
    fn page_options_query() {
        let q = PageOptions::new()
            .page_size(50)
            .page_token("abc")
            .sort("name", SortOrder::Desc)
            .query()
            .unwrap();
        assert_eq!(
            q,
            vec![
                ("pageSize", "50".to_owned()),
                ("pageToken", "abc".to_owned()),
                ("sortField", "name".to_owned()),
                ("sortOrder", "desc".to_owned()),
            ]
        );
        assert!(PageOptions::new().page_size(0).query().is_err());
        assert!(PageOptions::new().page_size(101).query().is_err());
    }

    #[test]
    fn builder_rejects_bad_config() {
        assert!(matches!(TeaClient::new("ftp://x.example.com"), Err(Error::Config(_))));
        assert!(matches!(TeaClient::new("not a url"), Err(Error::Config(_))));
        assert!(matches!(
            TeaClient::new("https://x.example.com/v1.0.0?x=1"),
            Err(Error::Config(_))
        ));
        assert!(matches!(
            TeaClient::builder().token("t").build("http://x.example.com/v1.0.0"),
            Err(Error::Config(_))
        ));
        assert!(
            TeaClient::builder()
                .token("t")
                .danger_allow_http_credentials(true)
                .build("http://x.example.com/v1.0.0")
                .is_ok()
        );
        let c = TeaClient::new("https://x.example.com/tea/v1.0.0/").unwrap();
        assert_eq!(c.base_url(), "https://x.example.com/tea/v1.0.0");
        assert_eq!(c.spec_version(), "1.0.0");
    }

    #[test]
    fn client_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<TeaClient>();
    }
}
