//! `.well-known/tea` fetching and endpoint failover (`from_well_known`, `from_tei`).

mod common;

use libtea::{Error, ErrorType, Scheme, TeaClientBuilder, fetch_well_known};
use serde_json::json;
use std::time::Duration;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TEI: &str = "tei://products.example.com/uuid/47f51950-b0e2-11f1-adc2-1a52914d44b2";

fn port(server: &MockServer) -> u16 {
    server.address().port()
}

fn local(server: &MockServer) -> TeaClientBuilder {
    common::builder().scheme(Scheme::Http).port(port(server))
}

async fn mount_well_known(server: &MockServer, endpoints: serde_json::Value) {
    Mock::given(method("GET"))
        .and(path("/.well-known/tea"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"schemaVersion": 1, "endpoints": endpoints})))
        .mount(server)
        .await;
}

fn discovery_body() -> serde_json::Value {
    json!([{
        "productReleaseUuid": common::PRODUCT_RELEASE_UUID,
        "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"]}]
    }])
}

#[tokio::test]
async fn fetches_and_validates_well_known() {
    let server = MockServer::start().await;
    mount_well_known(
        &server,
        json!([{"url": "https://api.example.com", "versions": ["1.0.0"], "priority": 0.5}]),
    )
    .await;
    let doc = fetch_well_known("127.0.0.1", Scheme::Http, Some(port(&server)), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(doc.endpoints[0].url, "https://api.example.com");
    assert_eq!(doc.endpoints[0].effective_priority(), 0.5);
}

#[tokio::test]
async fn invalid_well_known_documents_are_rejected() {
    for body in [
        json!({"schemaVersion": 2, "endpoints": [{"url": "https://a.example.com", "versions": ["1.0.0"]}]}),
        json!({"schemaVersion": 1, "endpoints": []}),
        json!({"schemaVersion": 1, "endpoints": [{"url": "https://a.example.com/", "versions": ["1.0.0"]}]}),
        json!({"endpoints": []}),
    ] {
        let server = MockServer::start().await;
        Mock::given(path("/.well-known/tea"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
            .mount(&server)
            .await;
        let result = fetch_well_known("127.0.0.1", Scheme::Http, Some(port(&server)), Duration::from_secs(5)).await;
        assert!(matches!(result, Err(Error::Discovery { .. })), "{body}");
    }
}

#[tokio::test]
async fn well_known_http_error_and_bad_input() {
    let server = MockServer::start().await;
    Mock::given(path("/.well-known/tea"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;
    let err = fetch_well_known("127.0.0.1", Scheme::Http, Some(port(&server)), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("HTTP 500"), "{err}");
    assert!(
        fetch_well_known("bad domain", Scheme::Https, None, Duration::from_secs(1))
            .await
            .is_err()
    );
    assert!(
        fetch_well_known("example.com", Scheme::Https, Some(0), Duration::from_secs(1))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn well_known_redirect_to_private_ip_is_blocked() {
    let server = MockServer::start().await;
    Mock::given(path("/.well-known/tea"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "http://169.254.169.254/latest/meta-data/"))
        .mount(&server)
        .await;
    let err = fetch_well_known("127.0.0.1", Scheme::Http, Some(port(&server)), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("blocked"), "{err}");
}

#[tokio::test]
async fn from_well_known_fails_over_by_priority() {
    let server = MockServer::start().await;
    let uri = server.uri();
    mount_well_known(
        &server,
        json!([
            {"url": format!("{uri}/backup"), "versions": ["1.0.0"], "priority": 0.5},
            {"url": format!("{uri}/primary"), "versions": ["1.0.0"]},
            {"url": format!("{uri}/legacy"), "versions": ["0.4.0"]}
        ]),
    )
    .await;
    Mock::given(method("HEAD"))
        .and(path("/primary/v1.0.0"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("HEAD"))
        .and(path("/backup/v1.0.0"))
        .respond_with(ResponseTemplate::new(405))
        .expect(1)
        .mount(&server)
        .await;
    let client = local(&server).from_well_known("127.0.0.1").await.unwrap();
    assert_eq!(client.base_url(), format!("{uri}/backup/v1.0.0"));
    assert_eq!(client.spec_version(), "1.0.0");
}

#[tokio::test]
async fn from_well_known_keeps_advertised_build_metadata() {
    let server = MockServer::start().await;
    let uri = server.uri();
    mount_well_known(
        &server,
        json!([{"url": format!("{uri}/tea"), "versions": ["1.0.0+build.7"]}]),
    )
    .await;
    Mock::given(method("HEAD"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let client = local(&server).from_well_known("127.0.0.1").await.unwrap();
    assert_eq!(client.base_url(), format!("{uri}/tea/v1.0.0+build.7"));
    assert_eq!(client.spec_version(), "1.0.0+build.7");
}

#[tokio::test]
async fn from_well_known_reports_all_failures() {
    let server = MockServer::start().await;
    let uri = server.uri();
    mount_well_known(
        &server,
        json!([{"url": format!("{uri}/a"), "versions": ["1.0.0"]}, {"url": format!("{uri}/b"), "versions": ["1.0.0"]}]),
    )
    .await;
    Mock::given(method("HEAD"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let err = local(&server).from_well_known("127.0.0.1").await.unwrap_err();
    let Error::Discovery { message, source } = err else {
        panic!("expected Discovery error");
    };
    assert!(message.contains("all 2 endpoint(s) failed"), "{message}");
    assert!(matches!(source.as_deref(), Some(Error::Server { .. })));
}

#[tokio::test]
async fn from_well_known_without_compatible_version() {
    let server = MockServer::start().await;
    mount_well_known(
        &server,
        json!([{"url": "https://a.example.com", "versions": ["0.4.0", "2.0.0"]}]),
    )
    .await;
    let err = local(&server).from_well_known("127.0.0.1").await.unwrap_err();
    assert!(matches!(err, Error::Discovery { .. }));
}

#[tokio::test]
async fn from_tei_resolves_and_fails_over() {
    let server = MockServer::start().await;
    let uri = server.uri();
    mount_well_known(
        &server,
        json!([
            {"url": format!("{uri}/down"), "versions": ["1.0.0"]},
            {"url": format!("{uri}/up"), "versions": ["1.0.0"], "priority": 0.1}
        ]),
    )
    .await;
    Mock::given(path("/down/v1.0.0/discovery"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    Mock::given(path("/up/v1.0.0/discovery"))
        .and(query_param("tei", TEI))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery_body()))
        .expect(1)
        .mount(&server)
        .await;
    let (client, results) = local(&server)
        .max_retries(0)
        .well_known_domain("127.0.0.1")
        .from_tei(TEI)
        .await
        .unwrap();
    assert_eq!(client.base_url(), format!("{uri}/up/v1.0.0"));
    assert_eq!(results.len(), 1);
}

#[tokio::test]
async fn from_tei_stops_on_tea_not_found() {
    let server = MockServer::start().await;
    let uri = server.uri();
    mount_well_known(
        &server,
        json!([
            {"url": format!("{uri}/first"), "versions": ["1.0.0"]},
            {"url": format!("{uri}/second"), "versions": ["1.0.0"], "priority": 0.1}
        ]),
    )
    .await;
    Mock::given(path("/first/v1.0.0/discovery"))
        .respond_with(ResponseTemplate::new(404).set_body_json(common::tea_error("OBJECT_UNKNOWN")))
        .mount(&server)
        .await;
    Mock::given(path("/second/v1.0.0/discovery"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery_body()))
        .expect(0)
        .mount(&server)
        .await;
    let err = local(&server)
        .well_known_domain("127.0.0.1")
        .from_tei(TEI)
        .await
        .unwrap_err();
    assert_eq!(err.error_type(), Some(&ErrorType::ObjectUnknown));
}

#[tokio::test]
async fn from_tei_skips_non_tea_404() {
    let server = MockServer::start().await;
    let uri = server.uri();
    mount_well_known(
        &server,
        json!([
            {"url": format!("{uri}/wrong"), "versions": ["1.0.0"]},
            {"url": format!("{uri}/right"), "versions": ["1.0.0"], "priority": 0.1}
        ]),
    )
    .await;
    Mock::given(path("/wrong/v1.0.0/discovery"))
        .respond_with(ResponseTemplate::new(404).set_body_string("not here"))
        .mount(&server)
        .await;
    Mock::given(path("/right/v1.0.0/discovery"))
        .respond_with(ResponseTemplate::new(200).set_body_json(discovery_body()))
        .mount(&server)
        .await;
    let (client, _) = local(&server)
        .well_known_domain("127.0.0.1")
        .from_tei(TEI)
        .await
        .unwrap();
    assert!(client.base_url().ends_with("/right/v1.0.0"));
}

#[tokio::test]
async fn from_tei_stops_on_auth_error() {
    let server = MockServer::start().await;
    let uri = server.uri();
    mount_well_known(&server, json!([{"url": format!("{uri}/x"), "versions": ["1.0.0"]}])).await;
    Mock::given(path("/x/v1.0.0/discovery"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    let err = local(&server)
        .well_known_domain("127.0.0.1")
        .from_tei(TEI)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Authentication { status: 403, .. }));
}

#[tokio::test]
async fn from_tei_rejects_invalid_tei() {
    let err = common::builder()
        .from_tei("urn:tei:uuid:example.com:x")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Discovery { .. }));
}
