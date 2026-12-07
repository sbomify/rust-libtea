//! Serde models for every TEA 1.0.0 domain object.
//!
//! Hand-written from the TEA 1.0.0 OpenAPI specification
//! (`spec/openapi.yaml` in CycloneDX/transparency-exchange-api). Field names are
//! `snake_case` in Rust and `camelCase` on the wire. Unknown JSON properties are
//! ignored, and every string enumeration has an `Other(String)` variant so values
//! added by a later spec version still parse.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

/// Timestamp type used by all TEA objects (RFC 3339, UTC).
pub type Timestamp = jiff::Timestamp;

/// Defines a string enumeration with an `Other(String)` fallback, plus `Display`,
/// `FromStr`, `Serialize` and `Deserialize` using the wire spelling.
macro_rules! string_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident => $wire:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )+
            /// A value this version of the library does not know.
            Other(String),
        }

        impl $name {
            /// The wire spelling of this value.
            #[must_use]
            pub fn as_str(&self) -> &str {
                match self {
                    $( Self::$variant => $wire, )+
                    Self::Other(s) => s.as_str(),
                }
            }

            fn from_wire(s: &str) -> Self {
                match s {
                    $( $wire => Self::$variant, )+
                    other => Self::Other(other.to_owned()),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = std::convert::Infallible;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(Self::from_wire(s))
            }
        }

        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                Self::from_wire(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                Ok(Self::from_wire(&s))
            }
        }
    };
}

string_enum! {
    /// Type of an [`Identifier`].
    pub enum IdentifierType {
        /// Common Platform Enumeration.
        Cpe => "CPE",
        /// Transparency Exchange Identifier.
        Tei => "TEI",
        /// Package URL.
        Purl => "PURL",
        /// Marks a component (release) as carrying a compliance document; the value is a
        /// [`ComplianceDocumentType`].
        ComplianceDocument => "COMPLIANCE_DOCUMENT",
    }
}

string_enum! {
    /// Well-known compliance document types, the `idValue` of a `COMPLIANCE_DOCUMENT` identifier.
    pub enum ComplianceDocumentType {
        /// SOC 2 Type I.
        Soc2TypeI => "SOC_2_TYPE_I",
        /// SOC 2 Type II.
        Soc2TypeII => "SOC_2_TYPE_II",
        /// SOC 3.
        Soc3 => "SOC_3",
        /// ISO/IEC 27001.
        Iso27001 => "ISO_27001",
        /// ISO/IEC 27017.
        Iso27017 => "ISO_27017",
        /// ISO/IEC 27018.
        Iso27018 => "ISO_27018",
        /// ISO/IEC 27701.
        Iso27701 => "ISO_27701",
        /// ISO/IEC 42001.
        Iso42001 => "ISO_42001",
        /// PCI DSS.
        PciDss => "PCI_DSS",
        /// HIPAA.
        Hipaa => "HIPAA",
        /// `FedRAMP`.
        Fedramp => "FEDRAMP",
        /// GDPR.
        Gdpr => "GDPR",
        /// CSA STAR.
        CsaStar => "CSA_STAR",
        /// NIST SP 800-53.
        Nist80053 => "NIST_800_53",
        /// NIST SP 800-171.
        Nist800171 => "NIST_800_171",
        /// CMMC.
        Cmmc => "CMMC",
        /// HITRUST.
        Hitrust => "HITRUST",
        /// TISAX.
        Tisax => "TISAX",
        /// Cyber Essentials.
        CyberEssentials => "CYBER_ESSENTIALS",
        /// Cyber Essentials Plus.
        CyberEssentialsPlus => "CYBER_ESSENTIALS_PLUS",
        /// EU Declaration of Conformity.
        EuDeclarationOfConformity => "EU_DECLARATION_OF_CONFORMITY",
    }
}

string_enum! {
    /// TEI types from the TEA TEI registry. Parsing accepts any syntactically valid type.
    pub enum TeiType {
        /// `uuid`
        Uuid => "uuid",
        /// `purl` (identifier is the unpadded Base64URL encoding of the PURL)
        Purl => "purl",
        /// `hash`
        Hash => "hash",
        /// `swid`
        Swid => "swid",
        /// `eanupc`
        Eanupc => "eanupc",
        /// `gtin`
        Gtin => "gtin",
        /// `asin`
        Asin => "asin",
        /// `udi`
        Udi => "udi",
    }
}

string_enum! {
    /// Checksum algorithm of a [`Checksum`].
    ///
    /// Deserialization also accepts the underscore spelling some servers send
    /// (`SHA_256` for `SHA-256`).
    pub enum ChecksumAlgorithm {
        /// SHA-1 (weak).
        Sha1 => "SHA-1",
        /// SHA-256.
        Sha256 => "SHA-256",
        /// SHA-384.
        Sha384 => "SHA-384",
        /// SHA-512.
        Sha512 => "SHA-512",
        /// SHA3-256.
        Sha3_256 => "SHA3-256",
        /// SHA3-384.
        Sha3_384 => "SHA3-384",
        /// SHA3-512.
        Sha3_512 => "SHA3-512",
        /// BLAKE2b-256.
        Blake2b256 => "BLAKE2b-256",
        /// BLAKE2b-384.
        Blake2b384 => "BLAKE2b-384",
        /// BLAKE2b-512.
        Blake2b512 => "BLAKE2b-512",
        /// BLAKE3.
        Blake3 => "BLAKE3",
    }
}

impl ChecksumAlgorithm {
    /// Parse an algorithm name, accepting `_` in place of `-` (`SHA_256`, `BLAKE2b_256`).
    #[must_use]
    pub fn normalized(name: &str) -> Self {
        Self::from_wire(&name.replace('_', "-"))
    }
}

string_enum! {
    /// Type of an [`Artifact`].
    pub enum ArtifactType {
        /// An attestation.
        Attestation => "ATTESTATION",
        /// A bill of materials (SBOM, HBOM, ...).
        Bom => "BOM",
        /// Build metadata.
        BuildMeta => "BUILD_META",
        /// A certification.
        Certification => "CERTIFICATION",
        /// A formulation.
        Formulation => "FORMULATION",
        /// A license.
        License => "LICENSE",
        /// Release notes.
        ReleaseNotes => "RELEASE_NOTES",
        /// A `security.txt` file.
        SecurityTxt => "SECURITY_TXT",
        /// A threat model.
        ThreatModel => "THREAT_MODEL",
        /// Vulnerability information (VEX, VDR, ...).
        Vulnerabilities => "VULNERABILITIES",
        /// The spec's `OTHER` artifact type (distinct from [`ArtifactType::Other`], an unknown value).
        Unspecified => "OTHER",
    }
}

string_enum! {
    /// What kind of release a [`Collection`] belongs to.
    pub enum CollectionBelongsTo {
        /// A component release.
        ComponentRelease => "COMPONENT_RELEASE",
        /// A product release.
        ProductRelease => "PRODUCT_RELEASE",
    }
}

string_enum! {
    /// Why a new [`Collection`] version was published.
    pub enum CollectionUpdateReasonType {
        /// The first collection of a release.
        InitialRelease => "INITIAL_RELEASE",
        /// A VEX document was updated.
        VexUpdated => "VEX_UPDATED",
        /// An artifact was updated.
        ArtifactUpdated => "ARTIFACT_UPDATED",
        /// An artifact was added.
        ArtifactAdded => "ARTIFACT_ADDED",
        /// An artifact was removed.
        ArtifactRemoved => "ARTIFACT_REMOVED",
    }
}

string_enum! {
    /// The `error` value of a TEA error response.
    pub enum ErrorType {
        /// The object is unknown (or concealed from this client).
        ObjectUnknown => "OBJECT_UNKNOWN",
        /// The operation is not implemented by this server.
        NotImplemented => "NOT_IMPLEMENTED",
        /// No artifact format matches the requested media type.
        NoAcceptableFormat => "NO_ACCEPTABLE_FORMAT",
        /// The artifact revision exists but has no signature for the selected format.
        SignatureNotFound => "SIGNATURE_NOT_FOUND",
        /// The request is invalid.
        InvalidRequest => "INVALID_REQUEST",
        /// The page token is invalid or expired.
        InvalidPageToken => "INVALID_PAGE_TOKEN",
    }
}

string_enum! {
    /// Type of a [`CleEvent`] (ECMA-428 Common Lifecycle Enumeration).
    pub enum CleEventType {
        /// The version was released.
        Released => "released",
        /// Development ended.
        EndOfDevelopment => "endOfDevelopment",
        /// Support ended.
        EndOfSupport => "endOfSupport",
        /// End of life.
        EndOfLife => "endOfLife",
        /// Distribution ended.
        EndOfDistribution => "endOfDistribution",
        /// Marketing ended.
        EndOfMarketing => "endOfMarketing",
        /// Superseded by another version.
        SupersededBy => "supersededBy",
        /// The component was renamed.
        ComponentRenamed => "componentRenamed",
        /// A previous event was withdrawn.
        Withdrawn => "withdrawn",
    }
}

/// Sort direction for list endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortOrder {
    /// Ascending (the server default).
    #[default]
    Asc,
    /// Descending.
    Desc,
}

impl SortOrder {
    /// The wire spelling of this value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }
}

/// A TEA error response body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorResponse {
    /// The error type.
    pub error: ErrorType,
    /// Optional human-readable message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// An identifier of a TEA object (CPE, TEI, PURL, ...).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Identifier {
    /// Identifier type.
    pub id_type: IdentifierType,
    /// Identifier value.
    pub id_value: String,
}

/// A checksum of an artifact format or distribution.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Checksum {
    /// Algorithm.
    #[serde(rename = "algType", deserialize_with = "deserialize_algorithm")]
    pub algorithm: ChecksumAlgorithm,
    /// Lowercase hex digest.
    #[serde(rename = "algValue")]
    pub value: String,
}

fn deserialize_algorithm<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ChecksumAlgorithm, D::Error> {
    let s = String::deserialize(deserializer)?;
    Ok(ChecksumAlgorithm::normalized(&s))
}

/// A distribution (download format) of a component release.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseDistribution {
    /// Distribution UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution_id: Option<Uuid>,
    /// Free-text description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Identifiers specific to this distribution.
    #[serde(default)]
    pub identifiers: Vec<Identifier>,
    /// Direct download URL, always outside the TEA API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Direct download URL of a detached signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_url: Option<String>,
    /// Checksums of the distribution.
    #[serde(default)]
    pub checksums: Vec<Checksum>,
}

/// One format (media type) of an artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactFormat {
    /// Media type, for example `application/vnd.cyclonedx+json`.
    pub media_type: String,
    /// External download URL. `None` means the TEA server hosts the content itself
    /// (see [`TeaClient::download_artifact_content`](crate::TeaClient::download_artifact_content)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// External URL of a detached signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_url: Option<String>,
    /// Checksums of the content; required when `url` is set.
    #[serde(default)]
    pub checksums: Vec<Checksum>,
}

/// Metadata of one revision of a TEA artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Artifact {
    /// Artifact UUID.
    pub uuid: Uuid,
    /// Revision number, starting at 1.
    pub version: u32,
    /// Optional name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Artifact type.
    #[serde(rename = "type")]
    pub artifact_type: ArtifactType,
    /// When this revision was created.
    pub created_date: Timestamp,
    /// The release distributions this artifact applies to (all when empty).
    #[serde(default)]
    pub distribution_ids: Vec<Uuid>,
    /// Available formats (at least one).
    pub formats: Vec<ArtifactFormat>,
}

/// Why a collection version was published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionUpdateReason {
    /// Reason type.
    #[serde(rename = "type")]
    pub reason_type: CollectionUpdateReasonType,
    /// Free-text comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

/// A versioned set of artifacts for a product or component release.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Collection {
    /// UUID of the release this collection belongs to.
    pub uuid: Uuid,
    /// Collection version, starting at 1.
    pub version: u32,
    /// When this collection version was created.
    pub created_date: Timestamp,
    /// The kind of release the collection belongs to.
    pub belongs_to: CollectionBelongsTo,
    /// Why this version was published.
    pub update_reason: CollectionUpdateReason,
    /// Artifacts in this collection version.
    pub artifacts: Vec<Artifact>,
}

/// A TEA product.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Product {
    /// Product UUID.
    pub uuid: Uuid,
    /// Product name.
    pub name: String,
    /// Identifiers (TEI, CPE, PURL, ...).
    pub identifiers: Vec<Identifier>,
}

/// A reference from a product release to a component, optionally pinned to a release.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ComponentRef {
    /// Component UUID.
    pub uuid: Uuid,
    /// UUID of a specific component release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<Uuid>,
}

/// A release of a TEA product.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductRelease {
    /// Product release UUID.
    pub uuid: Uuid,
    /// UUID of the product this release belongs to.
    pub product: Uuid,
    /// Name of the product this release belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// Version string.
    pub version: String,
    /// When the release was created in TEA.
    pub created_date: Timestamp,
    /// When the product was released.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_date: Option<Timestamp>,
    /// Pre-release (beta) flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_release: Option<bool>,
    /// Identifiers of the release.
    #[serde(default)]
    pub identifiers: Vec<Identifier>,
    /// The components composing this release.
    pub components: Vec<ComponentRef>,
}

/// A product release together with its latest collection (`GET /productRelease/{uuid}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductReleaseWithCollection {
    /// The product release.
    #[serde(flatten)]
    pub release: ProductRelease,
    /// Its latest collection.
    pub latest_collection: Collection,
}

/// A TEA component.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Component {
    /// Component UUID.
    pub uuid: Uuid,
    /// Component name.
    pub name: String,
    /// Identifiers (CPE, PURL, ...).
    pub identifiers: Vec<Identifier>,
}

/// A release of a TEA component.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentRelease {
    /// Component release UUID.
    pub uuid: Uuid,
    /// UUID of the component this release belongs to.
    pub component: Uuid,
    /// Name of the component this release belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_name: Option<String>,
    /// Version string.
    pub version: String,
    /// When the release was created in TEA.
    pub created_date: Timestamp,
    /// When the component was released.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_date: Option<Timestamp>,
    /// Pre-release (beta) flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_release: Option<bool>,
    /// Identifiers of the release.
    #[serde(default)]
    pub identifiers: Vec<Identifier>,
    /// Distributions (download formats) of the release.
    #[serde(default)]
    pub distributions: Vec<ReleaseDistribution>,
}

/// A component release together with its latest collection (`GET /componentRelease/{uuid}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentReleaseWithCollection {
    /// The component release.
    #[serde(flatten)]
    pub release: ComponentRelease,
    /// Its latest collection.
    pub latest_collection: Collection,
}

/// A version or version range a CLE event applies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleVersionSpecifier {
    /// A single version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// A version range (vers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<String>,
}

/// A support policy referenced by CLE events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleSupportDefinition {
    /// Identifier referenced by [`CleEvent::support_id`].
    pub id: String,
    /// Description of the support policy.
    pub description: String,
    /// URL with details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Definitions referenced by CLE events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleDefinitions {
    /// Support policies.
    #[serde(default)]
    pub support: Vec<CleSupportDefinition>,
}

/// A lifecycle event (ECMA-428).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleEvent {
    /// Event id, unique within the CLE document.
    pub id: i64,
    /// Event type.
    #[serde(rename = "type")]
    pub event_type: CleEventType,
    /// When the event takes effect.
    pub effective: Timestamp,
    /// When the event was published.
    pub published: Timestamp,
    /// Version the event concerns (`released`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Versions the event applies to.
    #[serde(default)]
    pub versions: Vec<CleVersionSpecifier>,
    /// Support policy id (`endOfSupport`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_id: Option<String>,
    /// License (`released`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// The superseding version (`supersededBy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by_version: Option<String>,
    /// New identifiers (`componentRenamed`).
    #[serde(default)]
    pub identifiers: Vec<Identifier>,
    /// Id of the withdrawn event (`withdrawn`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<i64>,
    /// Reason (`withdrawn`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Reference URLs.
    #[serde(default)]
    pub references: Vec<String>,
}

/// Common Lifecycle Enumeration document of a product, component or release.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cle {
    /// Lifecycle events.
    pub events: Vec<CleEvent>,
    /// Definitions referenced by the events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definitions: Option<CleDefinitions>,
}

/// One page of a paginated list response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page<T> {
    /// Whether another page follows.
    #[serde(default)]
    pub has_next: bool,
    /// Opaque token for the next page; pass it back as the page token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page_token: Option<String>,
    /// Results on this page.
    pub results: Vec<T>,
}

/// A page of products.
pub type PaginatedProductResponse = Page<Product>;
/// A page of product releases.
pub type PaginatedProductReleaseResponse = Page<ProductRelease>;
/// A page of components.
pub type PaginatedComponentResponse = Page<Component>;
/// A page of component releases.
pub type PaginatedComponentReleaseResponse = Page<ComponentRelease>;
/// A page of collections.
pub type PaginatedCollectionResponse = Page<Collection>;

/// An endpoint listed in a `.well-known/tea` document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TeaEndpoint {
    /// API base URL, without the `/v<version>` suffix and without a trailing slash.
    pub url: String,
    /// SemVer versions this endpoint supports, as advertised.
    pub versions: Vec<String>,
    /// Priority between 0 and 1; `None` means 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<f64>,
}

impl TeaEndpoint {
    /// The effective priority (1.0 when not advertised).
    #[must_use]
    pub fn effective_priority(&self) -> f64 {
        self.priority.unwrap_or(1.0)
    }
}

/// The `.well-known/tea` discovery document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeaWellKnown {
    /// Document schema version; always 1.
    pub schema_version: u32,
    /// Available endpoints (at least one).
    pub endpoints: Vec<TeaEndpoint>,
}

/// A server hosting a discovered product release.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeaServerInfo {
    /// API root URL of the server.
    pub root_url: String,
    /// SemVer versions the server supports.
    pub versions: Vec<String>,
    /// Priority between 0 and 1; `None` means 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<f64>,
}

/// A `/discovery` result: a product release and the servers that host it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryInfo {
    /// UUID of the product release.
    pub product_release_uuid: Uuid,
    /// Servers hosting it (at least one).
    pub servers: Vec<TeaServerInfo>,
}

/// Response of `POST /token`.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
}
