# rust-libtea Future Roadmap

Items deferred from the initial release. None is needed to read from a TEA 1.0.0 server.

## Parity with py-libtea

| Item | Notes |
|------|-------|
| TEA 0.4.0 server compatibility | py-libtea negotiates 1.0.0 first and falls back to 0.4.0 (offset pagination, MD5, the legacy `urn:tei:` form, `/artifact/{uuid}` without `/latest`). This crate speaks 1.0.0 only and rejects a `/v0.x` base URL. |
| CLI (`tea-cli`) | A separate binary crate in a workspace, so the library does not pull in CLI dependencies. |
| Conformance suite | Checks a TEA server against the spec; would fit a `libtea-conformance` crate. |
| Response caching | py-libtea has an optional TTL cache for JSON responses. |
| Client trait for test doubles | py-libtea's `TeaClientProtocol`. An async trait over `TeaClient`'s methods would let consumers mock it without a mock server. |
| Server-side helpers | py-libtea's `server.py` (`to_wire`). The models already implement `Serialize`. |

## TEA 1.0.0 deferred items

| Item | Notes |
|------|-------|
| Access-token renewal ahead of expiry | A token is replaced only after a `401` with an `invalid_token` challenge (the spec's recovery path); `expires_in` is not used. Other grant types (JWT or SAML assertions, mutual TLS) are not offered. |
| `ETag` / `If-None-Match` / `304` | Conditional requests for the artifact download endpoints. Downloads always fetch the full body. |
| Signature download endpoints | `/artifact/{uuid}/latest/signature/download` and `/artifact/{uuid}/{artifactVersion}/signature/download`. `signature_url` on a format is exposed but not fetched. |
| Routing follow-up requests to the discovery `servers[].rootUrl` | `discover_by_*` returns the servers hosting a release, but later calls keep using the client's own API base. |
| DNS pinning for SSRF checks | Hostnames are resolved for the SSRF check and again when connecting, so DNS rebinding can slip between the two. A custom `reqwest` DNS resolver could pin the checked addresses. |
