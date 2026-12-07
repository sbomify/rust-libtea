//! Shared fixtures for the integration tests: spec-example JSON and client helpers.

#![allow(dead_code)]

use std::time::Duration;

use libtea::{TeaClient, TeaClientBuilder};
use serde_json::{Value, json};
use wiremock::MockServer;

pub const PRODUCT_UUID: &str = "09e8c73b-ac45-4475-acac-33e6a7314e6d";
pub const PRODUCT_RELEASE_UUID: &str = "123e4567-e89b-12d3-a456-426614174000";
pub const COMPONENT_UUID: &str = "b844c9bd-55d6-478c-af59-954a932b6ad3";
pub const COMPONENT_RELEASE_UUID: &str = "da89e38e-95e7-44ca-aa7d-f3b6b34c7fab";
pub const ARTIFACT_UUID: &str = "1cb47b95-8bf8-3bad-a5a4-0d54d86e10ce";

/// A builder suited to a local mock server: plaintext HTTP, no retry delay.
pub fn builder() -> TeaClientBuilder {
    TeaClient::builder()
        .backoff(Duration::from_millis(1))
        .timeout(Duration::from_secs(5))
        .danger_allow_http_credentials(true)
}

/// API base URL of a mock server.
pub fn base_url(server: &MockServer) -> String {
    format!("{}/tea/v1.0.0", server.uri())
}

pub fn client(server: &MockServer) -> TeaClient {
    builder().build(&base_url(server)).unwrap()
}

pub fn product() -> Value {
    json!({
        "uuid": PRODUCT_UUID,
        "name": "Apache Log4j 2",
        "identifiers": [
            {"idType": "CPE", "idValue": "cpe:2.3:a:apache:log4j"},
            {"idType": "PURL", "idValue": "pkg:maven/org.apache.logging.log4j/log4j-api"}
        ]
    })
}

pub fn artifact() -> Value {
    json!({
        "uuid": ARTIFACT_UUID,
        "version": 1,
        "name": "Build SBOM",
        "type": "BOM",
        "createdDate": "2024-12-13T12:52:29Z",
        "distributionIds": [],
        "formats": [
            {
                "mediaType": "application/vnd.cyclonedx+json",
                "url": "https://repo.maven.apache.org/maven2/org/apache/logging/log4j/log4j-core/2.24.3/log4j-core-2.24.3-cyclonedx.json",
                "checksums": [
                    {"algType": "SHA_256", "algValue": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
                ]
            },
            {"mediaType": "application/vnd.cyclonedx+xml"}
        ]
    })
}

pub fn collection(belongs_to: &str, uuid: &str, version: u32) -> Value {
    json!({
        "uuid": uuid,
        "version": version,
        "createdDate": "2025-04-01T15:43:00Z",
        "belongsTo": belongs_to,
        "updateReason": {"type": "INITIAL_RELEASE", "comment": "first"},
        "artifacts": [artifact()]
    })
}

pub fn product_release() -> Value {
    json!({
        "uuid": PRODUCT_RELEASE_UUID,
        "version": "2.24.3",
        "product": PRODUCT_UUID,
        "productName": "Apache Log4j 2",
        "createdDate": "2025-04-01T15:43:00Z",
        "releaseDate": "2025-04-01T15:43:00.123Z",
        "identifiers": [
            {"idType": "TEI", "idValue": "tei://vendor.example.com/uuid/47f51950-b0e2-11f1-adc2-1a52914d44b2"}
        ],
        "components": [
            {"uuid": "3910e0fd-aff4-48d6-b75f-8bf6b84687f0"},
            {"uuid": COMPONENT_UUID, "release": COMPONENT_RELEASE_UUID}
        ]
    })
}

pub fn product_release_with_collection() -> Value {
    let mut v = product_release();
    v["latestCollection"] = collection("PRODUCT_RELEASE", PRODUCT_RELEASE_UUID, 1);
    v
}

pub fn component_release() -> Value {
    json!({
        "uuid": COMPONENT_RELEASE_UUID,
        "version": "2.24.3",
        "component": COMPONENT_UUID,
        "componentName": "Apache Log4j Core",
        "createdDate": "2024-12-10T10:51:00Z",
        "releaseDate": "2024-12-13T12:52:29Z",
        "preRelease": false,
        "identifiers": [
            {"idType": "PURL", "idValue": "pkg:maven/org.apache.logging.log4j/log4j-core@2.24.3"}
        ],
        "distributions": [
            {
                "distributionId": "6a0d58e1-4896-4f1e-83f7-5feb6c032537",
                "description": "Core binary distribution, zip archive",
                "checksums": [
                    {"algType": "SHA-256", "algValue": "9da736a1cdd27231e70187cbc67398d29ca0b714f885e7032da9f1fb247693c1"}
                ],
                "url": "https://repo.maven.apache.org/maven2/org/apache/tomcat/tomcat/11.0.7/tomcat-11.0.7.zip",
                "signatureUrl": "https://repo.maven.apache.org/maven2/org/apache/tomcat/tomcat/11.0.7/tomcat-11.0.7.zip.asc"
            }
        ]
    })
}

pub fn cle() -> Value {
    json!({
        "events": [
            {"id": 3, "type": "endOfSupport", "effective": "2026-01-01T00:00:00Z", "published": "2025-01-01T00:00:00Z",
             "versions": [{"range": "vers:semver/<3.0.0"}], "supportId": "standard"},
            {"id": 2, "type": "released", "effective": "2025-01-01T00:00:00Z", "published": "2025-01-01T00:00:00Z",
             "version": "2.24.3", "license": "Apache-2.0"},
            {"id": 1, "type": "someFutureEvent", "effective": "2024-01-01T00:00:00Z", "published": "2024-01-01T00:00:00Z"}
        ],
        "definitions": {"support": [{"id": "standard", "description": "Standard support", "url": "https://example.com/support"}]}
    })
}

pub fn tea_error(error: &str) -> Value {
    json!({"error": error, "message": "details"})
}
