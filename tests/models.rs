//! Deserialization of the TEA 1.0.0 spec examples into the serde models.

mod common;

use libtea::models::*;
use serde_json::json;
use uuid::Uuid;

#[test]
fn product_release_with_collection() {
    let pr: ProductReleaseWithCollection = serde_json::from_value(common::product_release_with_collection()).unwrap();
    assert_eq!(pr.release.version, "2.24.3");
    assert_eq!(pr.release.product_name.as_deref(), Some("Apache Log4j 2"));
    assert_eq!(pr.release.components.len(), 2);
    assert_eq!(
        pr.release.components[1].release,
        Some(Uuid::parse_str(common::COMPONENT_RELEASE_UUID).unwrap())
    );
    assert_eq!(pr.release.identifiers[0].id_type, IdentifierType::Tei);
    assert_eq!(pr.latest_collection.belongs_to, CollectionBelongsTo::ProductRelease);
    assert_eq!(
        pr.latest_collection.update_reason.reason_type,
        CollectionUpdateReasonType::InitialRelease
    );
    let artifact = &pr.latest_collection.artifacts[0];
    assert_eq!(artifact.artifact_type, ArtifactType::Bom);
    assert_eq!(artifact.formats.len(), 2);
    assert!(artifact.formats[1].url.is_none());
}

#[test]
fn checksum_algorithm_underscores_are_normalized() {
    let artifact: Artifact = serde_json::from_value(common::artifact()).unwrap();
    assert_eq!(artifact.formats[0].checksums[0].algorithm, ChecksumAlgorithm::Sha256);
    let blake: Checksum = serde_json::from_value(json!({"algType": "BLAKE2b_512", "algValue": "00"})).unwrap();
    assert_eq!(blake.algorithm, ChecksumAlgorithm::Blake2b512);
    // Serialization uses the spec spelling.
    assert_eq!(
        serde_json::to_value(&blake).unwrap(),
        json!({"algType": "BLAKE2b-512", "algValue": "00"})
    );
}

#[test]
fn component_release_with_distributions() {
    let cr: ComponentRelease = serde_json::from_value(common::component_release()).unwrap();
    assert_eq!(cr.component_name.as_deref(), Some("Apache Log4j Core"));
    assert_eq!(cr.pre_release, Some(false));
    let dist = &cr.distributions[0];
    assert!(
        std::path::Path::new(dist.signature_url.as_deref().unwrap())
            .extension()
            .is_some_and(|e| e == "asc")
    );
    assert_eq!(dist.checksums[0].algorithm, ChecksumAlgorithm::Sha256);
}

#[test]
fn unknown_enum_values_pass_through() {
    let id: Identifier = serde_json::from_value(json!({"idType": "SWHID", "idValue": "swh:1:cnt:abc"})).unwrap();
    assert_eq!(id.id_type, IdentifierType::Other("SWHID".into()));
    assert_eq!(id.id_type.to_string(), "SWHID");

    let cle: Cle = serde_json::from_value(common::cle()).unwrap();
    assert_eq!(cle.events[0].event_type, CleEventType::EndOfSupport);
    assert_eq!(cle.events[0].versions[0].range.as_deref(), Some("vers:semver/<3.0.0"));
    assert_eq!(cle.events[1].license.as_deref(), Some("Apache-2.0"));
    assert_eq!(cle.events[2].event_type, CleEventType::Other("someFutureEvent".into()));
    assert_eq!(cle.definitions.unwrap().support[0].id, "standard");
}

#[test]
fn unknown_fields_are_ignored() {
    let mut v = common::product();
    v["futureField"] = json!({"nested": true});
    let product: Product = serde_json::from_value(v).unwrap();
    assert_eq!(product.name, "Apache Log4j 2");
}

#[test]
fn missing_required_fields_are_rejected() {
    let mut v = common::product_release();
    v.as_object_mut().unwrap().remove("createdDate");
    assert!(serde_json::from_value::<ProductRelease>(v).is_err());

    let mut a = common::artifact();
    a.as_object_mut().unwrap().remove("formats");
    assert!(serde_json::from_value::<Artifact>(a).is_err());
}

#[test]
fn page_defaults() {
    let page: Page<Product> = serde_json::from_value(json!({"results": [common::product()]})).unwrap();
    assert!(!page.has_next);
    assert!(page.next_page_token.is_none());
    assert_eq!(page.results.len(), 1);
}

#[test]
fn models_roundtrip_to_camel_case() {
    let pr: ProductReleaseWithCollection = serde_json::from_value(common::product_release_with_collection()).unwrap();
    let back = serde_json::to_value(&pr).unwrap();
    assert!(back.get("latestCollection").is_some());
    assert!(back.get("productName").is_some());
    assert_eq!(back["latestCollection"]["belongsTo"], "PRODUCT_RELEASE");
    let again: ProductReleaseWithCollection = serde_json::from_value(back).unwrap();
    assert_eq!(again, pr);
}

#[test]
fn enum_string_conversions() {
    assert_eq!("PURL".parse::<IdentifierType>().unwrap(), IdentifierType::Purl);
    assert_eq!(IdentifierType::from("CPE"), IdentifierType::Cpe);
    assert_eq!(ArtifactType::Unspecified.as_str(), "OTHER");
    assert_eq!(ErrorType::from("OBJECT_UNKNOWN"), ErrorType::ObjectUnknown);
    assert_eq!(ComplianceDocumentType::Soc2TypeII.as_str(), "SOC_2_TYPE_II");
    assert_eq!(TeiType::Purl.to_string(), "purl");
    assert_eq!(SortOrder::Desc.as_str(), "desc");
}
