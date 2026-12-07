//! Artifact downloads: checksum verification, SSRF protection, redirects and token isolation.

mod common;

use libtea::{Checksum, ChecksumAlgorithm, DownloadOptions, Error, ErrorType, TeaClient};
use serde_json::json;
use uuid::Uuid;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const BODY: &[u8] = b"abc";
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const BLAKE3_ABC: &str = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";

fn checksum(algorithm: ChecksumAlgorithm, value: &str) -> Checksum {
    Checksum {
        algorithm,
        value: value.into(),
    }
}

fn private_client(server: &MockServer) -> TeaClient {
    common::builder()
        .allow_private_ips(true)
        .token("api-token")
        .build(&common::base_url(server))
        .unwrap()
}

fn no_authorization(req: &Request) -> bool {
    !req.headers.contains_key("authorization")
}

#[tokio::test]
async fn downloads_and_verifies_checksums() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/files/sbom.json"))
        .and(no_authorization)
        .respond_with(ResponseTemplate::new(200).set_body_bytes(BODY))
        .expect(1)
        .mount(&server)
        .await;
    let client = private_client(&server);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("nested/sbom.json");
    let options = DownloadOptions::new().verify(vec![
        checksum(ChecksumAlgorithm::Sha256, &SHA256_ABC.to_uppercase()),
        checksum(ChecksumAlgorithm::Blake3, BLAKE3_ABC),
    ]);
    let out = client
        .download_artifact(&format!("{}/files/sbom.json", server.uri()), &dest, &options)
        .await
        .unwrap();
    assert_eq!(out, dest);
    assert_eq!(std::fs::read(&dest).unwrap(), BODY);
}

#[tokio::test]
async fn checksum_mismatch_deletes_file() {
    let server = MockServer::start().await;
    Mock::given(path("/f"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(BODY))
        .mount(&server)
        .await;
    let client = private_client(&server);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("f");
    let options = DownloadOptions::new().verify(vec![checksum(ChecksumAlgorithm::Sha256, &"0".repeat(64))]);
    let err = client
        .download_artifact(&format!("{}/f", server.uri()), &dest, &options)
        .await
        .unwrap_err();
    let Error::Checksum { algorithm, actual, .. } = err else {
        panic!("expected checksum error, got {err:?}");
    };
    assert_eq!(algorithm.as_deref(), Some("SHA-256"));
    assert_eq!(actual.as_deref(), Some(SHA256_ABC));
    assert!(!dest.exists());
}

#[tokio::test]
async fn unsupported_algorithm_fails_before_download() {
    let server = MockServer::start().await;
    Mock::given(path("/f"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(BODY))
        .expect(0)
        .mount(&server)
        .await;
    let client = private_client(&server);
    let dir = tempfile::tempdir().unwrap();
    let options = DownloadOptions::new().verify(vec![checksum(ChecksumAlgorithm::Other("MD5".into()), "00")]);
    let err = client
        .download_artifact(&format!("{}/f", server.uri()), dir.path().join("f"), &options)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Checksum { .. }));
}

#[tokio::test]
async fn private_ips_are_blocked_by_default() {
    let server = MockServer::start().await;
    let client = common::client(&server);
    let dir = tempfile::tempdir().unwrap();
    for url in [
        format!("{}/f", server.uri()),
        "http://169.254.169.254/latest/meta-data/".to_owned(),
        "file:///etc/passwd".to_owned(),
    ] {
        let err = client
            .download_artifact(&url, dir.path().join("f"), &DownloadOptions::new())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Validation(_)), "{url}: {err:?}");
    }
}

#[tokio::test]
async fn size_limit_is_enforced() {
    let server = MockServer::start().await;
    Mock::given(path("/big"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0u8; 4096]))
        .mount(&server)
        .await;
    let client = private_client(&server);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("big");
    let err = client
        .download_artifact(
            &format!("{}/big", server.uri()),
            &dest,
            &DownloadOptions::new().max_bytes(1024),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Validation(ref m) if m.contains("size limit")));
    assert!(!dest.exists());
}

#[tokio::test]
async fn redirects_are_followed_without_credentials() {
    let server = MockServer::start().await;
    Mock::given(path("/start"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/final"))
        .mount(&server)
        .await;
    Mock::given(path("/final"))
        .and(no_authorization)
        .respond_with(ResponseTemplate::new(200).set_body_bytes(BODY))
        .expect(1)
        .mount(&server)
        .await;
    let client = private_client(&server);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("f");
    client
        .download_artifact(&format!("{}/start", server.uri()), &dest, &DownloadOptions::new())
        .await
        .unwrap();
    assert_eq!(std::fs::read(dest).unwrap(), BODY);
}

#[tokio::test]
async fn redirect_loops_are_bounded() {
    let server = MockServer::start().await;
    Mock::given(path("/loop"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/loop"))
        .mount(&server)
        .await;
    let client = private_client(&server);
    let dir = tempfile::tempdir().unwrap();
    let err = client
        .download_artifact(
            &format!("{}/loop", server.uri()),
            dir.path().join("f"),
            &DownloadOptions::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Connection { ref message, .. } if message.contains("too many redirects")));
}

#[tokio::test]
async fn server_hosted_content_sends_token_only_to_api_base() {
    let server = MockServer::start().await;
    let artifact = Uuid::parse_str(common::ARTIFACT_UUID).unwrap();
    Mock::given(path(format!("/tea/v1.0.0/artifact/{artifact}/latest/download")))
        .and(query_param("mediaType", "application/vnd.cyclonedx+json"))
        .and(header("authorization", "Bearer api-token"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/storage/blob"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/storage/blob"))
        .and(no_authorization)
        .and(|req: &Request| req.url.query().is_none())
        .respond_with(ResponseTemplate::new(200).set_body_bytes(BODY))
        .expect(1)
        .mount(&server)
        .await;
    let client = private_client(&server);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("sbom.json");
    client
        .download_artifact_content(
            artifact,
            &dest,
            "application/vnd.cyclonedx+json",
            None,
            &DownloadOptions::new().verify(vec![checksum(ChecksumAlgorithm::Sha256, SHA256_ABC)]),
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read(dest).unwrap(), BODY);
}

#[tokio::test]
async fn server_hosted_content_by_version_and_errors() {
    let server = MockServer::start().await;
    let artifact = Uuid::parse_str(common::ARTIFACT_UUID).unwrap();
    Mock::given(path(format!("/tea/v1.0.0/artifact/{artifact}/3/download")))
        .respond_with(ResponseTemplate::new(406).set_body_json(json!({"error": "NO_ACCEPTABLE_FORMAT"})))
        .mount(&server)
        .await;
    let client = private_client(&server);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("x");
    let err = client
        .download_artifact_content(artifact, &dest, "text/plain", Some(3), &DownloadOptions::new())
        .await
        .unwrap_err();
    assert_eq!(err.error_type(), Some(&ErrorType::NoAcceptableFormat));
    assert!(!dest.exists());
    assert!(matches!(
        client
            .download_artifact_content(artifact, &dest, "text/plain", Some(0), &DownloadOptions::new())
            .await,
        Err(Error::Validation(_))
    ));
}
