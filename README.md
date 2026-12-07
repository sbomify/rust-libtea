# libtea

[![CI](https://github.com/sbomify/rust-libtea/actions/workflows/ci.yaml/badge.svg)](https://github.com/sbomify/rust-libtea/actions/workflows/ci.yaml)
[![License](https://img.shields.io/github/license/sbomify/rust-libtea.svg)](https://github.com/sbomify/rust-libtea/blob/master/LICENSE)

Async Rust client library for the [Transparency Exchange API (TEA)](https://transparency.exchange/) 1.0.0.

TEA is an open standard for discovering and retrieving software transparency artifacts (SBOMs, VEX, build metadata) for any software product or component. A [TEI identifier](https://github.com/CycloneDX/transparency-exchange-api/blob/main/discovery/readme.md) resolves via DNS to the right endpoint, similar to how email uses MX records, so consumers can fetch artifacts without knowing which server hosts them.

This is the Rust counterpart of [py-libtea](https://github.com/sbomify/py-libtea): the same module layout and API surface, in idiomatic async Rust.

**Specification:** [Ecma TC54-TG1](https://tc54.org/tea/) | [OpenAPI spec](https://github.com/CycloneDX/transparency-exchange-api)

> **Status**: Alpha. The API is subject to change.

### Features

- Auto-discovery via `.well-known/tea` and TEIs (`tei://<domain>/<type>/<identifier>`), plus discovery by PURL
- Endpoint failover with SemVer-compatible version selection, through to `/discovery` (`from_tei`)
- Products, components, releases, versioned collections and artifacts
- Search by PURL, CPE, TEI or compliance document; sorting on list endpoints
- Token-based pagination (`nextPageToken`) with auto-paginating `Stream`s
- Bulk concurrent fetch for products, releases and artifacts, in input order
- Common Lifecycle Enumeration (CLE, ECMA-428) for every entity type
- Artifact download with on-the-fly checksum verification: SHA-1, SHA-2, SHA-3, BLAKE2b and BLAKE3
- Download of artifact content hosted by the TEA server itself
- SSRF protection: blocks private IPs, cloud metadata endpoints and hostnames that resolve to internal addresses
- Bearer token and API key authentication (exchanged at `POST /token`, renewed after an `invalid_token` challenge)
- Bearer token isolation: tokens are never sent to artifact download hosts
- Retries with exponential backoff on connection failures and HTTP 5xx
- Typed `serde` models; unknown enum values from newer spec versions are kept, not rejected
- One `thiserror` error type with a variant per failure class

## Installation

```toml
[dependencies]
libtea = { git = "https://github.com/sbomify/rust-libtea" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

The minimum supported Rust version is 1.88.

## Quick start

```rust,no_run
use libtea::TeaClient;

#[tokio::main]
async fn main() -> libtea::Result<()> {
    // Resolve a TEI: its domain's .well-known/tea, then /discovery, failing over between endpoints
    let (client, results) =
        TeaClient::from_tei("tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1").await?;
    for info in &results {
        println!("{} {:?}", info.product_release_uuid, info.servers);
    }

    let release = client.get_product_release(results[0].product_release_uuid).await?;
    println!("{} {:?}", release.release.version, release.release.product_name);
    Ok(())
}
```

Or connect directly to a known endpoint. The `/v<semver>` suffix of the base URL is the spec version:

```rust,no_run
use std::time::Duration;
use libtea::TeaClient;

# fn main() -> libtea::Result<()> {
let client = TeaClient::new("https://tea.example.com/tea/v1.0.0")?;

let client = TeaClient::builder()
    .timeout(Duration::from_secs(15))
    .max_retries(5)
    .build("https://tea.example.com/tea/v1.0.0")?;
# Ok(())
# }
```

## Usage

All examples run inside an async context (for example `#[tokio::main]`) and use `?` on `libtea::Result`.

### Discovery

```rust,ignore
use libtea::{TeaClient, parse_tei, purl_tei};

// End to end, with failover between the .well-known/tea endpoints
let (client, results) = TeaClient::from_tei("tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1").await?;

// Discover by PURL in this server's inventory
let results = client.discover_by_purl("pkg:github/sbomify/sbomify").await?;

// TEI helpers
let tei = parse_tei("tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1")?;
assert_eq!(tei.tei_type, "uuid");
let purl = purl_tei("example.com", "pkg:maven/org.apache.logging.log4j/log4j-core@2.24.3")?;
```

`from_tei` tries the endpoints `from_well_known` would, in the same order, and sends `/discovery` to each until one answers. An endpoint that is unreachable, answers 5xx or a 404 that is not a TEA error, or returns an invalid body is skipped. A TEA error 404 (such as `OBJECT_UNKNOWN`, returned as `Error::NotFound` with `error_type`), a 401 or a 403 is an answer and ends discovery. `.well_known_domain(...)` on the builder resolves another domain's `.well-known/tea` instead of the TEI's.

The building blocks are public too: `fetch_well_known`, `select_endpoints`, `select_endpoint` and `select_best_endpoint`.

### Search and pagination

```rust,ignore
use futures_util::TryStreamExt;
use libtea::{IdentifierType, PageOptions, SortOrder};

// One page
let page = client
    .search_products(&IdentifierType::Purl, "pkg:github/sbomify/sbomify", &PageOptions::new().page_size(50))
    .await?;
if page.has_next {
    let next = client
        .search_products(
            &IdentifierType::Purl,
            "pkg:github/sbomify/sbomify",
            &PageOptions::new().page_token(page.next_page_token.unwrap()),
        )
        .await?;
}

// Every match, following page tokens
let releases: Vec<_> = client
    .iter_product_releases(&IdentifierType::Purl, "pkg:github/sbomify/sbomify")
    .try_collect()
    .await?;

// Unfiltered listing, sorted
let products = client.list_products(&PageOptions::new().sort("name", SortOrder::Desc)).await?;
```

`page_size` is at most 100. The streams stop with `Error::Server` if a server repeats a page token or keeps paging past 10,000 pages.

### Products, components, collections and artifacts

```rust,ignore
let product = client.get_product(product_uuid).await?;
let releases = client.get_product_releases(product_uuid, &PageOptions::new()).await?;

let release = client.get_product_release(release_uuid).await?;          // with its latest collection
let latest = client.get_product_release_collection_latest(release_uuid).await?;
let all = client.get_product_release_collections(release_uuid).await?;  // every page
let v3 = client.get_product_release_collection(release_uuid, 3).await?;

let component = client.get_component(component_uuid).await?;
let releases = client.get_component_releases(component_uuid).await?;   // every page
let cr = client.get_component_release(component_release_uuid).await?;

let artifact = client.get_artifact(artifact_uuid).await?;              // latest revision
let artifact_v2 = client.get_artifact_version(artifact_uuid, 2).await?;

// Bulk, concurrent, in input order
let products = client.get_products(&[uuid_a, uuid_b]).await?;
```

### Downloading artifacts with checksum verification

```rust,ignore
use libtea::DownloadOptions;

let artifact = client.get_artifact(artifact_uuid).await?;
let format = &artifact.formats[0];
let options = DownloadOptions::new().verify(format.checksums.clone()).max_bytes(50 * 1024 * 1024);

match &format.url {
    // An external location: fetched without credentials
    Some(url) => client.download_artifact(url, "sbom.json", &options).await?,
    // Hosted by the TEA server itself
    None => {
        client
            .download_artifact_content(artifact.uuid, "sbom.json", &format.media_type, Some(artifact.version), &options)
            .await?
    }
};
```

Checksums are computed while the file is written. On a mismatch the file is deleted and `Error::Checksum` reports the algorithm, expected and actual digests. Supported algorithms: SHA-1, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512, BLAKE2b-256, BLAKE2b-384, BLAKE2b-512 and BLAKE3.

`download_artifact` uses a separate HTTP client that never carries credentials, so the bearer token is not leaked to third-party hosts (CDNs, Maven Central, ...). `download_artifact_content` sends the token only on its first request, to the API base, and never on a redirect. Redirects are followed by hand, with SSRF validation and an HTTPS-to-HTTP downgrade check at each hop.

### Common Lifecycle Enumeration (CLE)

```rust,ignore
let cle = client.get_product_release_cle(release_uuid).await?;
for event in &cle.events {
    println!("{} {}", event.event_type, event.effective);
}
// Also: get_product_cle, get_component_cle, get_component_release_cle
```

### Authentication

```rust,ignore
// Bearer token
let client = TeaClient::builder().token("your-token").from_well_known("tea.example.com").await?;

// API key: exchanged at POST /token, and the access token is sent instead
let client = TeaClient::builder().api_key("key-id", "key-secret").from_well_known("tea.example.com").await?;
```

The API key is sent only to `POST /token` (the `client_credentials` grant over HTTP Basic, as the TEA auth baseline requires). A token rejected with an `invalid_token` challenge is replaced, and the request retried, once. Credentials over plaintext HTTP are refused unless `danger_allow_http_credentials(true)` is set, which is meant for local testing only.

### Private network access

Artifact downloads from private and internal IPs are blocked by default. For local development:

```rust,ignore
use libtea::Scheme;

let client = TeaClient::builder()
    .scheme(Scheme::Http)
    .port(8080)
    .allow_private_ips(true)
    .from_well_known("trust.local")
    .await?;
```

Scheme validation and cloud metadata endpoint blocking are always enforced, and discovery redirects are always SSRF-checked.

### Errors

Every operation returns `libtea::Result<T>`. `libtea::Error` has one variant per failure class, matching py-libtea's exceptions:

| Variant | py-libtea | When |
|---|---|---|
| `Connection` | `TeaConnectionError` | DNS, TCP, TLS, timeout |
| `Authentication` | `TeaAuthenticationError` | HTTP 401 / 403 |
| `NotFound` | `TeaNotFoundError` | HTTP 404; `error_type` is the TEA `error` value |
| `Request` | `TeaRequestError` | Unexpected 3xx, other 4xx |
| `Server` | `TeaServerError` | HTTP 5xx, misbehaving pagination |
| `Discovery` | `TeaDiscoveryError` | Invalid TEI, no usable endpoint |
| `Checksum` | `TeaChecksumError` | Digest mismatch, unsupported algorithm |
| `Validation` | `TeaValidationError` | Malformed response, invalid argument, URL refused by SSRF checks |
| `Config` | `ValueError` | Invalid base URL, credentials over HTTP |
| `Io` | `OSError` | Writing a download failed |

`Error::error_type()` and `Error::status()` give the TEA error value and the HTTP status where there is one. Logging uses [`tracing`](https://docs.rs/tracing).

## Scope

This crate targets TEA 1.0.0 consumers. Compared with py-libtea it leaves out the TEA 0.4.0 compatibility layer, the CLI, the conformance suite and response caching; see [docs/FUTURE.md](docs/FUTURE.md).

## Development

```bash
cargo test                                   # unit, integration (wiremock) and doc tests
cargo clippy --all-targets -- -D warnings    # lint (pedantic)
cargo fmt --all --check                      # format check
cargo deny check                             # advisories, licenses, sources
```

## License

Apache-2.0
