//! `TeaClient` endpoint, error-mapping, auth and pagination tests against a mock server.

mod common;

use futures_util::TryStreamExt;
use libtea::{Error, ErrorType, IdentifierType, PageOptions, SortOrder};
use serde_json::json;
use uuid::Uuid;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn uuid(s: &str) -> Uuid {
    Uuid::parse_str(s).unwrap()
}

#[tokio::test]
async fn get_product() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/tea/v1.0.0/product/{}", common::PRODUCT_UUID)))
        .and(header(
            "user-agent",
            concat!("rust-libtea/", env!("CARGO_PKG_VERSION"), " (hello@sbomify.com)"),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(common::product()))
        .expect(1)
        .mount(&server)
        .await;
    let client = common::client(&server);
    let product = client.get_product(uuid(common::PRODUCT_UUID)).await.unwrap();
    assert_eq!(product.name, "Apache Log4j 2");
    assert_eq!(client.spec_version(), "1.0.0");
}

#[tokio::test]
async fn all_get_endpoints_hit_the_spec_paths() {
    let server = MockServer::start().await;
    let pr = common::PRODUCT_RELEASE_UUID;
    let c = common::COMPONENT_UUID;
    let cr = common::COMPONENT_RELEASE_UUID;
    let a = common::ARTIFACT_UUID;
    let mut cr_with = common::component_release();
    cr_with["latestCollection"] = common::collection("COMPONENT_RELEASE", cr, 1);
    let mounts = [
        (
            format!("/productRelease/{pr}"),
            common::product_release_with_collection(),
        ),
        (
            format!("/productRelease/{pr}/collection/latest"),
            common::collection("PRODUCT_RELEASE", pr, 2),
        ),
        (
            format!("/productRelease/{pr}/collection/2"),
            common::collection("PRODUCT_RELEASE", pr, 2),
        ),
        (format!("/productRelease/{pr}/cle"), common::cle()),
        (format!("/product/{}/cle", common::PRODUCT_UUID), common::cle()),
        (
            format!("/component/{c}"),
            json!({"uuid": c, "name": "Log4j Core", "identifiers": []}),
        ),
        (format!("/component/{c}/cle"), common::cle()),
        (format!("/componentRelease/{cr}"), cr_with),
        (
            format!("/componentRelease/{cr}/collection/latest"),
            common::collection("COMPONENT_RELEASE", cr, 1),
        ),
        (
            format!("/componentRelease/{cr}/collection/1"),
            common::collection("COMPONENT_RELEASE", cr, 1),
        ),
        (format!("/componentRelease/{cr}/cle"), common::cle()),
        (format!("/artifact/{a}/latest"), common::artifact()),
        (format!("/artifact/{a}/1"), common::artifact()),
    ];
    for (p, body) in mounts {
        Mock::given(method("GET"))
            .and(path(format!("/tea/v1.0.0{p}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
    }
    let client = common::client(&server);
    let release = client.get_product_release(uuid(pr)).await.unwrap();
    assert_eq!(release.latest_collection.artifacts.len(), 1);
    assert_eq!(
        client
            .get_product_release_collection_latest(uuid(pr))
            .await
            .unwrap()
            .version,
        2
    );
    assert_eq!(
        client
            .get_product_release_collection(uuid(pr), 2)
            .await
            .unwrap()
            .version,
        2
    );
    assert_eq!(client.get_product_release_cle(uuid(pr)).await.unwrap().events.len(), 3);
    client.get_product_cle(uuid(common::PRODUCT_UUID)).await.unwrap();
    assert_eq!(client.get_component(uuid(c)).await.unwrap().name, "Log4j Core");
    client.get_component_cle(uuid(c)).await.unwrap();
    let cr_full = client.get_component_release(uuid(cr)).await.unwrap();
    assert_eq!(cr_full.release.version, "2.24.3");
    client.get_component_release_collection_latest(uuid(cr)).await.unwrap();
    client.get_component_release_collection(uuid(cr), 1).await.unwrap();
    client.get_component_release_cle(uuid(cr)).await.unwrap();
    assert_eq!(client.get_artifact(uuid(a)).await.unwrap().version, 1);
    client.get_artifact_version(uuid(a), 1).await.unwrap();

    // Version 0 is rejected locally.
    assert!(matches!(
        client.get_artifact_version(uuid(a), 0).await,
        Err(Error::Validation(_))
    ));
}

#[tokio::test]
async fn search_sends_identifier_and_paging_params() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tea/v1.0.0/products"))
        .and(query_param("idType", "PURL"))
        .and(query_param("idValue", "pkg:github/sbomify/sbomify"))
        .and(query_param("pageSize", "10"))
        .and(query_param("pageToken", "tok"))
        .and(query_param("sortField", "name"))
        .and(query_param("sortOrder", "desc"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"hasNext": true, "nextPageToken": "next", "results": [common::product()]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let client = common::client(&server);
    let page = client
        .search_products(
            &IdentifierType::Purl,
            "pkg:github/sbomify/sbomify",
            &PageOptions::new()
                .page_size(10)
                .page_token("tok")
                .sort("name", SortOrder::Desc),
        )
        .await
        .unwrap();
    assert!(page.has_next);
    assert_eq!(page.next_page_token.as_deref(), Some("next"));
    assert_eq!(page.results.len(), 1);
}

#[tokio::test]
async fn list_endpoints() {
    let server = MockServer::start().await;
    for (p, item) in [
        ("/products", common::product()),
        ("/productReleases", common::product_release()),
        (
            "/components",
            json!({"uuid": common::COMPONENT_UUID, "name": "c", "identifiers": []}),
        ),
        ("/componentReleases", common::component_release()),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/tea/v1.0.0{p}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"hasNext": false, "results": [item]})))
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(format!("/tea/v1.0.0/product/{}/releases", common::PRODUCT_UUID)))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"hasNext": false, "results": [common::product_release()]})),
        )
        .mount(&server)
        .await;
    let client = common::client(&server);
    let p = PageOptions::new();
    assert_eq!(client.list_products(&p).await.unwrap().results.len(), 1);
    assert_eq!(client.list_product_releases(&p).await.unwrap().results.len(), 1);
    assert_eq!(client.list_components(&p).await.unwrap().results.len(), 1);
    assert_eq!(client.list_component_releases(&p).await.unwrap().results.len(), 1);
    assert_eq!(
        client
            .get_product_releases(uuid(common::PRODUCT_UUID), &p)
            .await
            .unwrap()
            .results
            .len(),
        1
    );
    client
        .search_product_releases(&IdentifierType::Cpe, "cpe:2.3:a:apache:log4j", &p)
        .await
        .unwrap();
    client
        .search_components(&IdentifierType::Purl, "pkg:maven/x/y", &p)
        .await
        .unwrap();
    client
        .search_component_releases(&IdentifierType::ComplianceDocument, "SOC_2_TYPE_II", &p)
        .await
        .unwrap();
    assert!(matches!(
        client.list_products(&PageOptions::new().page_size(500)).await,
        Err(Error::Validation(_))
    ));
}

#[tokio::test]
async fn not_found_carries_tea_error_type() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/tea/v1.0.0/product/{}", common::PRODUCT_UUID)))
        .respond_with(ResponseTemplate::new(404).set_body_json(common::tea_error("OBJECT_UNKNOWN")))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/tea/v1.0.0/component/{}", common::COMPONENT_UUID)))
        .respond_with(ResponseTemplate::new(404).set_body_string("<html>nope</html>"))
        .mount(&server)
        .await;
    let client = common::client(&server);

    let err = client.get_product(uuid(common::PRODUCT_UUID)).await.unwrap_err();
    assert!(
        matches!(
            err,
            Error::NotFound {
                error_type: Some(ErrorType::ObjectUnknown),
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(err.status(), Some(404));

    let err = client.get_component(uuid(common::COMPONENT_UUID)).await.unwrap_err();
    assert!(matches!(err, Error::NotFound { error_type: None, ref message } if message.contains("nope")));
}

#[tokio::test]
async fn http_errors_map_to_variants() {
    let server = MockServer::start().await;
    Mock::given(path("/tea/v1.0.0/products"))
        .respond_with(ResponseTemplate::new(400).set_body_json(common::tea_error("INVALID_PAGE_TOKEN")))
        .mount(&server)
        .await;
    Mock::given(path("/tea/v1.0.0/components"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("WWW-Authenticate", "Bearer")
                .set_body_json(json!({"error": "INVALID_REQUEST"})),
        )
        .mount(&server)
        .await;
    Mock::given(path("/tea/v1.0.0/componentReleases"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    Mock::given(path("/tea/v1.0.0/productReleases"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "https://elsewhere.example.com/"))
        .mount(&server)
        .await;
    let client = common::client(&server);
    let p = PageOptions::new();

    let err = client.list_products(&p).await.unwrap_err();
    assert!(matches!(err, Error::Request { status: Some(400), .. }));
    assert_eq!(err.error_type(), Some(&ErrorType::InvalidPageToken));

    let err = client.list_components(&p).await.unwrap_err();
    assert!(matches!(err, Error::Authentication { status: 401, .. }));

    let err = client.list_component_releases(&p).await.unwrap_err();
    assert!(matches!(err, Error::Authentication { status: 403, .. }));

    let err = client.list_product_releases(&p).await.unwrap_err();
    assert!(matches!(err, Error::Request { status: Some(302), .. }));
}

#[tokio::test]
async fn server_errors_are_retried() {
    let server = MockServer::start().await;
    Mock::given(path("/tea/v1.0.0/products"))
        .respond_with(ResponseTemplate::new(503))
        .expect(3)
        .mount(&server)
        .await;
    let client = common::builder()
        .max_retries(2)
        .build(&common::base_url(&server))
        .unwrap();
    let err = client.list_products(&PageOptions::new()).await.unwrap_err();
    assert!(matches!(err, Error::Server { status: Some(503), .. }), "{err:?}");
}

#[tokio::test]
async fn retry_recovers_after_transient_failure() {
    let server = MockServer::start().await;
    Mock::given(path("/tea/v1.0.0/products"))
        .respond_with(ResponseTemplate::new(502))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(path("/tea/v1.0.0/products"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": []})))
        .mount(&server)
        .await;
    let client = common::client(&server);
    let page = client.list_products(&PageOptions::new()).await.unwrap();
    assert_eq!(page.results, []);
}

#[tokio::test]
async fn malformed_json_is_a_validation_error() {
    let server = MockServer::start().await;
    Mock::given(path(format!("/tea/v1.0.0/product/{}", common::PRODUCT_UUID)))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"uuid": "not-a-uuid"})))
        .mount(&server)
        .await;
    let client = common::client(&server);
    let err = client.get_product(uuid(common::PRODUCT_UUID)).await.unwrap_err();
    assert!(matches!(err, Error::Validation(_)));
}

#[tokio::test]
async fn bearer_token_is_sent() {
    let server = MockServer::start().await;
    Mock::given(path(format!("/tea/v1.0.0/product/{}", common::PRODUCT_UUID)))
        .and(header("authorization", "Bearer s3cret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(common::product()))
        .expect(1)
        .mount(&server)
        .await;
    let client = common::builder()
        .token("s3cret")
        .build(&common::base_url(&server))
        .unwrap();
    client.get_product(uuid(common::PRODUCT_UUID)).await.unwrap();
}

#[tokio::test]
async fn api_key_is_exchanged_at_token_endpoint() {
    let server = MockServer::start().await;
    // "key id" / "p&ss" form-encoded: "key+id" / "p%26ss" -> base64("key+id:p%26ss")
    Mock::given(method("POST"))
        .and(path("/tea/v1.0.0/token"))
        .and(header("authorization", "Basic a2V5K2lkOnAlMjZzcw=="))
        .and(|req: &Request| String::from_utf8_lossy(&req.body) == "grant_type=client_credentials")
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "no-store")
                .set_body_json(json!({"access_token": "at-1", "token_type": "Bearer", "expires_in": 3600})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/tea/v1.0.0/product/{}", common::PRODUCT_UUID)))
        .and(header("authorization", "Bearer at-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(common::product()))
        .expect(2)
        .mount(&server)
        .await;
    let client = common::builder()
        .api_key("key id", "p&ss")
        .build(&common::base_url(&server))
        .unwrap();
    // The token is exchanged once and reused.
    client.get_product(uuid(common::PRODUCT_UUID)).await.unwrap();
    client.get_product(uuid(common::PRODUCT_UUID)).await.unwrap();
}

#[tokio::test]
async fn invalid_token_challenge_renews_once() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tea/v1.0.0/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"access_token": "old", "token_type": "Bearer"})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/tea/v1.0.0/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"access_token": "new", "token_type": "bearer"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(header("authorization", "Bearer old"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("WWW-Authenticate", r#"Bearer realm="tea", error="invalid_token""#),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(header("authorization", "Bearer new"))
        .respond_with(ResponseTemplate::new(200).set_body_json(common::product()))
        .expect(1)
        .mount(&server)
        .await;
    let client = common::builder()
        .api_key("id", "secret")
        .build(&common::base_url(&server))
        .unwrap();
    client.get_product(uuid(common::PRODUCT_UUID)).await.unwrap();
}

#[tokio::test]
async fn token_endpoint_failure_is_reported() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tea/v1.0.0/token"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("WWW-Authenticate", "Basic")
                .set_body_json(json!({"error": "invalid_client"})),
        )
        .mount(&server)
        .await;
    let client = common::builder()
        .api_key("id", "wrong")
        .build(&common::base_url(&server))
        .unwrap();
    let err = client.get_product(uuid(common::PRODUCT_UUID)).await.unwrap_err();
    assert!(matches!(err, Error::Authentication { status: 401, .. }), "{err:?}");
}

#[tokio::test]
async fn token_response_must_be_bearer() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/tea/v1.0.0/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"access_token": "x", "token_type": "mac"})))
        .mount(&server)
        .await;
    let client = common::builder()
        .api_key("id", "secret")
        .build(&common::base_url(&server))
        .unwrap();
    let err = client.get_product(uuid(common::PRODUCT_UUID)).await.unwrap_err();
    assert!(matches!(err, Error::Validation(_)), "{err:?}");
}

#[tokio::test]
async fn discover_by_tei_and_purl() {
    let server = MockServer::start().await;
    let tei = "tei://products.example.com/uuid/47f51950-b0e2-11f1-adc2-1a52914d44b2";
    let body = json!([{
        "productReleaseUuid": common::PRODUCT_RELEASE_UUID,
        "servers": [{"rootUrl": "https://tea.example.com", "versions": ["1.0.0"], "priority": 0.8}]
    }]);
    Mock::given(path("/tea/v1.0.0/discovery"))
        .and(query_param("tei", tei))
        .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/tea/v1.0.0/discovery"))
        .and(query_param(
            "purl",
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.24.3",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(1)
        .mount(&server)
        .await;
    let client = common::client(&server);
    let results = client.discover_by_tei(tei).await.unwrap();
    assert_eq!(results[0].product_release_uuid, uuid(common::PRODUCT_RELEASE_UUID));
    assert_eq!(results[0].servers[0].priority, Some(0.8));
    client
        .discover_by_purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.24.3")
        .await
        .unwrap();
}

#[tokio::test]
async fn discover_rejects_empty_array() {
    let server = MockServer::start().await;
    Mock::given(path("/tea/v1.0.0/discovery"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    let client = common::client(&server);
    assert!(matches!(
        client.discover_by_purl("pkg:npm/x").await,
        Err(Error::Validation(_))
    ));
}

#[tokio::test]
async fn pagination_stream_follows_tokens() {
    let server = MockServer::start().await;
    let p2 = json!({"uuid": "00000000-0000-4000-8000-000000000002", "name": "second", "identifiers": []});
    Mock::given(path("/tea/v1.0.0/products"))
        .and(query_param("pageToken", "t2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"hasNext": false, "results": [p2]})))
        .mount(&server)
        .await;
    Mock::given(path("/tea/v1.0.0/products"))
        .and(|req: &Request| !req.url.query_pairs().any(|(k, _)| k == "pageToken"))
        .and(query_param("pageSize", "100"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"hasNext": true, "nextPageToken": "t2", "results": [common::product()]})),
        )
        .mount(&server)
        .await;
    let client = common::client(&server);
    let products: Vec<_> = client
        .iter_products(&IdentifierType::Purl, "pkg:npm/x")
        .try_collect()
        .await
        .unwrap();
    let names: Vec<_> = products.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["Apache Log4j 2", "second"]);
}

#[tokio::test]
async fn pagination_stops_on_repeated_token() {
    let server = MockServer::start().await;
    Mock::given(path(format!("/tea/v1.0.0/product/{}/releases", common::PRODUCT_UUID)))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({"hasNext": true, "nextPageToken": "same", "results": [common::product_release()]}),
            ),
        )
        .mount(&server)
        .await;
    let client = common::client(&server);
    let result: Result<Vec<_>, _> = client
        .iter_releases_for_product(uuid(common::PRODUCT_UUID))
        .try_collect()
        .await;
    assert!(matches!(result, Err(Error::Server { ref message, .. }) if message.contains("repeated")));
}

#[tokio::test]
async fn collections_and_component_releases_fetch_all_pages() {
    let server = MockServer::start().await;
    let pr = common::PRODUCT_RELEASE_UUID;
    Mock::given(path(format!("/tea/v1.0.0/productRelease/{pr}/collections")))
        .and(query_param("pageToken", "2"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"hasNext": false, "results": [common::collection("PRODUCT_RELEASE", pr, 2)]})),
        )
        .mount(&server)
        .await;
    Mock::given(path(format!("/tea/v1.0.0/productRelease/{pr}/collections")))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"hasNext": true, "nextPageToken": "2", "results": [common::collection("PRODUCT_RELEASE", pr, 1)]}),
        ))
        .mount(&server)
        .await;
    Mock::given(path(format!(
        "/tea/v1.0.0/component/{}/releases",
        common::COMPONENT_UUID
    )))
    .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [common::component_release()]})))
    .mount(&server)
    .await;
    Mock::given(path(format!(
        "/tea/v1.0.0/componentRelease/{}/collections",
        common::COMPONENT_RELEASE_UUID
    )))
    .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": []})))
    .mount(&server)
    .await;
    let client = common::client(&server);
    let versions: Vec<_> = client
        .get_product_release_collections(uuid(pr))
        .await
        .unwrap()
        .iter()
        .map(|c| c.version)
        .collect();
    assert_eq!(versions, [1, 2]);
    assert_eq!(
        client
            .get_component_releases(uuid(common::COMPONENT_UUID))
            .await
            .unwrap()
            .len(),
        1
    );
    let collections = client
        .get_component_release_collections(uuid(common::COMPONENT_RELEASE_UUID))
        .await
        .unwrap();
    assert_eq!(collections, []);
}

#[tokio::test]
async fn bulk_fetch_keeps_input_order() {
    let server = MockServer::start().await;
    let ids: Vec<Uuid> = (1..=7)
        .map(|i| uuid(&format!("00000000-0000-4000-8000-00000000000{i}")))
        .collect();
    for id in &ids {
        Mock::given(path(format!("/tea/v1.0.0/product/{id}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"uuid": id, "name": id.to_string(), "identifiers": []})),
            )
            .mount(&server)
            .await;
    }
    let client = common::client(&server);
    let products = client.get_products(&ids).await.unwrap();
    assert_eq!(products.iter().map(|p| p.uuid).collect::<Vec<_>>(), ids);
}
