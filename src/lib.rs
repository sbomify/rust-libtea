//! Async Rust client for the [Transparency Exchange API (TEA)](https://transparency.exchange/) 1.0.0.
//!
//! TEA is an open standard for discovering and retrieving software transparency
//! artifacts (SBOMs, VEX, build metadata) for any software product or component. A
//! TEI identifier resolves via DNS to the right endpoint, so consumers can fetch
//! artifacts without knowing which server hosts them.
//!
//! This crate is the Rust counterpart of [py-libtea](https://github.com/sbomify/py-libtea)
//! and follows its module layout:
//!
//! | Module | Contents |
//! |---|---|
//! | [`client`] | [`TeaClient`] and [`TeaClientBuilder`]: every consumer endpoint, discovery with endpoint failover, pagination streams, verified downloads |
//! | [`discovery`] | TEI parsing, `.well-known/tea` fetching, SemVer endpoint selection |
//! | [`models`] | Serde models for every TEA 1.0.0 object |
//! | [`error`] | [`Error`], one variant per py-libtea exception |
//!
//! # Example
//!
//! ```no_run
//! use libtea::{DownloadOptions, TeaClient};
//!
//! # async fn run() -> libtea::Result<()> {
//! // Resolve a TEI: its domain's .well-known/tea, then /discovery, with failover.
//! let (client, results) =
//!     TeaClient::from_tei("tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1").await?;
//!
//! let release = client.get_product_release(results[0].product_release_uuid).await?;
//! for artifact in &release.latest_collection.artifacts {
//!     let format = &artifact.formats[0];
//!     let options = DownloadOptions::new().verify(format.checksums.clone());
//!     match &format.url {
//!         Some(url) => client.download_artifact(url, "artifact.json", &options).await?,
//!         None => {
//!             client
//!                 .download_artifact_content(artifact.uuid, "artifact.json", &format.media_type, None, &options)
//!                 .await?
//!         }
//!     };
//! }
//! # Ok(())
//! # }
//! ```

pub mod client;
pub mod discovery;
pub mod error;
mod hashing;
mod http;
pub mod models;
mod security;

pub use client::{
    DownloadOptions, MAX_PAGE_SIZE, PageOptions, SUPPORTED_SPEC_VERSIONS, TEA_SPEC_VERSION, TeaClient, TeaClientBuilder,
};
pub use discovery::{
    Scheme, Tei, VersionedEndpoint, fetch_well_known, parse_tei, purl_from_tei, purl_tei, select_best_endpoint,
    select_endpoint, select_endpoints,
};
pub use error::{Error, Result};
pub use models::*;
