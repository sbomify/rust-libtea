# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**rust-libtea** (crate `libtea`) is a hand-written async Rust client library for the Transparency Exchange API (TEA) 1.0.0. It is the Rust counterpart of [py-libtea](https://github.com/sbomify/py-libtea) and mirrors its module layout and API surface. Consumer-focused (read-only). Licensed Apache 2.0, maintained under sbomify.

## Build & Dev Commands

```bash
cargo test                                   # all tests (unit, wiremock integration, doc)
cargo test --test client bearer_token        # one test
cargo clippy --all-targets -- -D warnings    # lint (clippy::pedantic is on in Cargo.toml)
cargo fmt --all                              # format (max_width 120)
cargo doc --no-deps                          # docs
cargo deny check                             # advisories, licenses, sources
```

MSRV is 1.88 (edition 2024 let-chains); CI tests it. Keep `rust-version` in `Cargo.toml` and the CI matrix in step.

## Architecture

```
lib.rs        Public re-exports
client.rs     TeaClient / TeaClientBuilder: endpoints, from_well_known / from_tei failover (connect),
              pagination streams, bulk fetch, checksum verification         (py: client.py)
http.rs       TeaHttpClient: reqwest wrapper, auth incl. POST /token exchange, error mapping,
              retries, bounded JSON reads, streaming downloads; probe_endpoint (py: _http.py)
discovery.rs  TEI parsing, .well-known/tea fetching, SemVer endpoint selection (py: discovery.py)
models.rs     serde models from spec/openapi.yaml                            (py: models.py)
error.rs      Error enum (thiserror), one variant per py-libtea exception   (py: exceptions.py)
security.rs   SSRF protection for download URLs and discovery redirects     (py: _security.py)
hashing.rs    Streaming hashers per TEA checksum algorithm                   (py: _hashing.py)
```

## Key rules

- `TeaClient` never calls `reqwest` directly; all HTTP goes through `TeaHttpClient`.
- Two `reqwest` clients: the API client carries credentials, the download client never does. Neither follows redirects; downloads follow them by hand with `security::validate_download_url` at each hop and an HTTPS-to-HTTP downgrade check.
- `download_artifact_content` sends the token only on the first request, to the API base.
- An API key is sent only to `POST /token` (each part form-encoded before Basic, RFC 6749 2.3.1). A token rejected with an `invalid_token` challenge is replaced once per request.
- 4xx bodies are read once, bounded to 4 KiB; the TEA `error` value is parsed only for `application/json` responses.
- String enums use the `string_enum!` macro in `models.rs`: unknown wire values become `Other(String)`, never an error. Keep new enums on that macro.
- `Checksum` deserialization normalizes `SHA_256` to `SHA-256`.
- Path parameters are `uuid::Uuid`, so they cannot inject path segments.
- Tests that hit a mock server use `tests/common::builder()` (plaintext HTTP allowed, fast backoff). Downloads from the mock server need `allow_private_ips(true)`.
- Never use `chrono` (RUSTSEC-2026-0543, unmaintained); timestamps are `jiff::Timestamp`.

## TEA Spec Reference

```bash
git clone https://github.com/CycloneDX/transparency-exchange-api /tmp/transparency-exchange-api
```

Key files: `spec/openapi.yaml`, `discovery/readme.md`, `discovery/tea-well-known.schema.json`, `auth/readme.md`.

## Design Docs

- `docs/FUTURE.md`: deferred items (0.4.0 compatibility, CLI, conformance, caching, signatures, ETags).
