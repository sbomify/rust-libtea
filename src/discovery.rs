//! TEI parsing, `.well-known/tea` fetching, and SemVer-based endpoint selection.
//!
//! Implements the TEA discovery flow: parse a TEI, fetch the `.well-known/tea`
//! document from the TEI's domain, and select the best-matching endpoint using
//! SemVer 2.0.0 comparison and priority ordering. [`TeaClient::from_tei`] and
//! [`TeaClient::from_well_known`] run the whole flow, with endpoint failover.
//!
//! [`TeaClient::from_tei`]: crate::TeaClient::from_tei
//! [`TeaClient::from_well_known`]: crate::TeaClient::from_well_known

use std::cmp::Ordering;
use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::header::LOCATION;
use semver::Version;
use url::Url;

use crate::error::{Error, Result};
use crate::http::USER_AGENT;
use crate::models::{TeaEndpoint, TeaWellKnown};
use crate::security::validate_download_url;

const TEI_URI_PREFIX: &str = "tei://";
const TEI_EXPECTED_FORMAT: &str = "Expected format: tei://<domain>/<type>/<identifier>";
const MAX_DISCOVERY_REDIRECTS: u32 = 5;
const MAX_WELL_KNOWN_BYTES: usize = 1024 * 1024;

/// URL scheme used to fetch `.well-known/tea`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scheme {
    /// HTTPS (the default, and the only scheme TEA 1.0.0 allows outside local testing).
    #[default]
    Https,
    /// Plaintext HTTP, for local testing only.
    Http,
}

impl Scheme {
    /// `"https"` or `"http"`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Https => 443,
            Self::Http => 80,
        }
    }
}

/// A parsed Transparency Exchange Identifier, `tei://<domain>/<type>/<identifier>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tei {
    /// TEI type, for example `uuid` or `purl`. Any lowercase alphanumeric type is
    /// accepted, so types added to the registry keep working; see [`TeiType`](crate::models::TeiType).
    pub tei_type: String,
    /// Domain whose `.well-known/tea` resolves the TEI.
    pub domain: String,
    /// Type-specific identifier, a single URI path segment.
    pub identifier: String,
}

impl fmt::Display for Tei {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{TEI_URI_PREFIX}{}/{}/{}",
            self.domain, self.tei_type, self.identifier
        )
    }
}

impl std::str::FromStr for Tei {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        parse_tei(s)
    }
}

/// Validate a domain name per RFC 952 / RFC 1123: labels of 1-63 characters of
/// `[A-Za-z0-9-]` without leading or trailing hyphens, 253 characters in total.
pub(crate) fn is_valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn is_valid_tei_type(t: &str) -> bool {
    let mut bytes = t.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase()) && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// A single non-empty RFC 3986 path segment that does not encode `/`.
fn is_valid_tei_identifier(id: &str) -> bool {
    if id.is_empty() || id.to_ascii_lowercase().contains("%2f") {
        return false;
    }
    let bytes = id.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if !(bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
            {
                return false;
            }
            i += 3;
            continue;
        }
        let ok = b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b);
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Parse a TEA 1.0.0 TEI, `tei://<domain>/<type>/<identifier>`.
///
/// The scheme is case-sensitive, the domain is returned unchanged, any lowercase
/// alphanumeric type is accepted, and the identifier must be a single URI path
/// segment: it may contain `:` and percent-escapes, but not `/`, `%2F`, `?`, `#` or
/// spaces. The legacy `urn:tei:` form of TEA 0.4.0 is not supported.
///
/// # Errors
///
/// [`Error::Discovery`] if the TEI is malformed.
pub fn parse_tei(tei: &str) -> Result<Tei> {
    let invalid = || Error::discovery(format!("invalid TEI: {tei:?}. {TEI_EXPECTED_FORMAT}"));
    let rest = tei.strip_prefix(TEI_URI_PREFIX).ok_or_else(invalid)?;
    let mut parts = rest.split('/');
    let (Some(domain), Some(tei_type), Some(identifier), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid());
    };
    // is_valid_domain also rejects ":" (no port allowed).
    if is_valid_domain(domain) && is_valid_tei_type(tei_type) && is_valid_tei_identifier(identifier) {
        Ok(Tei {
            tei_type: tei_type.to_owned(),
            domain: domain.to_owned(),
            identifier: identifier.to_owned(),
        })
    } else {
        Err(invalid())
    }
}

/// Whether `s` starts with what no PURL (ECMA-427) can do without: `pkg:`, a type
/// starting with a letter, then `/`-separated non-empty segments ending in the name.
fn looks_like_purl(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("pkg:") else {
        return false;
    };
    let path_end = rest.find(['@', '?', '#']).unwrap_or(rest.len());
    let rest = &rest[..path_end];
    let Some((purl_type, path)) = rest.split_once('/') else {
        return false;
    };
    let mut type_bytes = purl_type.bytes();
    type_bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && type_bytes.all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
        && path.split('/').all(|segment| !segment.is_empty())
}

/// Build a TEA 1.0.0 `purl` TEI: `tei://<domain>/purl/<PURL as unpadded Base64URL>`.
///
/// The spec asks publishers to canonicalize the PURL before encoding; it is encoded as given.
///
/// # Errors
///
/// [`Error::Discovery`] if `purl` is not a PURL or `domain` is not a valid domain.
pub fn purl_tei(domain: &str, purl: &str) -> Result<String> {
    if !looks_like_purl(purl) {
        return Err(Error::discovery(format!("not a PURL: {purl:?}")));
    }
    let tei = format!("{TEI_URI_PREFIX}{domain}/purl/{}", URL_SAFE_NO_PAD.encode(purl));
    parse_tei(&tei)?;
    Ok(tei)
}

/// Return the PURL carried by a `purl` TEI (the decoded unpadded Base64URL identifier).
///
/// # Errors
///
/// [`Error::Discovery`] if the TEI is invalid, not of type `purl`, not the canonical
/// unpadded Base64URL encoding of its PURL, or does not carry a PURL.
pub fn purl_from_tei(tei: &str) -> Result<String> {
    let parsed = parse_tei(tei)?;
    if parsed.tei_type != "purl" {
        return Err(Error::discovery(format!("not a purl TEI: {tei:?}")));
    }
    let id = &parsed.identifier;
    if !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(Error::discovery(format!(
            "purl TEI identifier is not unpadded Base64URL: {tei:?}"
        )));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(id)
        .map_err(|_| Error::discovery(format!("purl TEI identifier does not decode: {tei:?}")))?;
    let purl = String::from_utf8(bytes)
        .map_err(|_| Error::discovery(format!("purl TEI identifier does not decode: {tei:?}")))?;
    // TEIs compare by their encoded form, so only the canonical encoding names this PURL.
    if URL_SAFE_NO_PAD.encode(&purl) != *id {
        return Err(Error::discovery(format!(
            "purl TEI identifier is not canonical Base64URL: {tei:?}"
        )));
    }
    if !looks_like_purl(&purl) {
        return Err(Error::discovery(format!("purl TEI does not carry a PURL: {tei:?}")));
    }
    Ok(purl)
}

/// Whether `url` matches the `.well-known` endpoint URL pattern
/// `^https?://[^/?#@]+(/[^?#\s]*[^/?#\s])?$`: no userinfo, query, fragment or trailing slash.
fn is_valid_endpoint_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")) else {
        return false;
    };
    let (host, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    if host.is_empty() || host.contains(['?', '#', '@']) {
        return false;
    }
    path.is_empty()
        || (path.len() > 1 && !path.contains(['?', '#']) && !path.contains(char::is_whitespace) && !path.ends_with('/'))
}

/// Check a `.well-known/tea` document against the TEA discovery schema.
pub(crate) fn validate_well_known(doc: &TeaWellKnown) -> std::result::Result<(), String> {
    if doc.schema_version != 1 {
        return Err(format!("unsupported schemaVersion {}", doc.schema_version));
    }
    if doc.endpoints.is_empty() {
        return Err("no endpoints".into());
    }
    for ep in &doc.endpoints {
        if !is_valid_endpoint_url(&ep.url) {
            return Err(format!("invalid endpoint url {:?}", ep.url));
        }
        if ep.versions.is_empty() {
            return Err(format!("endpoint {} lists no versions", ep.url));
        }
        if let Some(p) = ep.priority
            && !(0.0..=1.0).contains(&p)
        {
            return Err(format!("endpoint {} has priority {p} outside 0..=1", ep.url));
        }
    }
    Ok(())
}

/// Fetch and parse the `.well-known/tea` discovery document of `domain`.
///
/// Redirects are followed by hand, at most five, and each hop is checked against
/// SSRF rules (private and internal addresses are always refused here) and an
/// HTTPS-to-HTTP downgrade. `port` defaults to the scheme's default port.
///
/// # Errors
///
/// [`Error::Discovery`] if the domain is invalid or unreachable, or the document is invalid.
pub async fn fetch_well_known(
    domain: &str,
    scheme: Scheme,
    port: Option<u16>,
    timeout: Duration,
) -> Result<TeaWellKnown> {
    if !is_valid_domain(domain) {
        return Err(Error::discovery(format!("invalid domain: {domain:?}")));
    }
    if port == Some(0) {
        return Err(Error::discovery("invalid port: 0"));
    }
    if scheme == Scheme::Http {
        tracing::warn!(%domain, "fetching .well-known/tea over plaintext HTTP; use HTTPS in production");
    }
    let port = port.unwrap_or(scheme.default_port());
    let url = if port == scheme.default_port() {
        format!("{}://{domain}/.well-known/tea", scheme.as_str())
    } else {
        format!("{}://{domain}:{port}/.well-known/tea", scheme.as_str())
    };
    let mut current = Url::parse(&url).map_err(|e| Error::discovery(format!("invalid URL {url}: {e}")))?;

    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .map_err(|e| Error::Config(format!("failed to build HTTP client: {e}")))?;

    tracing::debug!(%url, "fetching well-known discovery document");
    let mut redirects = 0;
    let mut response = loop {
        let response = client.get(current.clone()).send().await.map_err(|e| {
            tracing::warn!(url = %current, error = %e, "discovery connection error");
            Error::discovery(format!("failed to connect to {current}: {e}"))
        })?;
        if !response.status().is_redirection() {
            break response;
        }
        redirects += 1;
        if redirects > MAX_DISCOVERY_REDIRECTS {
            return Err(Error::discovery(format!(
                "too many discovery redirects (max {MAX_DISCOVERY_REDIRECTS})"
            )));
        }
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                Error::discovery(format!(
                    "discovery redirect without Location header: HTTP {}",
                    response.status().as_u16()
                ))
            })?;
        let next = current
            .join(location)
            .map_err(|e| Error::discovery(format!("invalid discovery redirect: {e}")))?;
        if !matches!(next.scheme(), "http" | "https") {
            return Err(Error::discovery(format!(
                "discovery redirected to unsupported scheme: {:?}",
                next.scheme()
            )));
        }
        if scheme == Scheme::Https && next.scheme() == "http" {
            return Err(Error::discovery(format!(
                "discovery for {domain} was downgraded from HTTPS to HTTP via redirect"
            )));
        }
        validate_download_url(&next, false)
            .await
            .map_err(|e| Error::Discovery {
                message: format!("discovery for {domain} redirected to a blocked or disallowed URL"),
                source: Some(Box::new(e)),
            })?;
        current = next;
    };

    let status = response.status();
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| Error::discovery(format!("failed to read {current}: {e}")))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_WELL_KNOWN_BYTES {
            return Err(Error::discovery(format!("{current} response is too large")));
        }
    }
    if status.as_u16() >= 400 {
        let text = String::from_utf8_lossy(&body);
        let snippet: String = text.chars().take(200).collect();
        let mut message = format!("failed to fetch {current}: HTTP {}", status.as_u16());
        if !snippet.is_empty() {
            message.push_str(" — ");
            message.push_str(&snippet);
        }
        return Err(Error::discovery(message));
    }
    let doc: TeaWellKnown = serde_json::from_slice(&body)
        .map_err(|e| Error::discovery(format!("invalid .well-known/tea document from {domain}: {e}")))?;
    validate_well_known(&doc)
        .map_err(|e| Error::discovery(format!("invalid .well-known/tea document from {domain}: {e}")))?;
    Ok(doc)
}

fn parse_version(v: &str) -> Result<Version> {
    Version::parse(v).map_err(|e| Error::discovery(format!("invalid version string {v:?}: {e}")))
}

/// SemVer precedence, which ignores build metadata (unlike `Version`'s `Ord`).
fn precedence(a: &Version, b: &Version) -> Ordering {
    (a.major, a.minor, a.patch)
        .cmp(&(b.major, b.minor, b.patch))
        .then_with(|| match (a.pre.is_empty(), b.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => a.pre.cmp(&b.pre),
        })
}

/// The version string `ep` advertises that equals `target` (ignoring build metadata).
fn matching_version<'a>(ep: &'a TeaEndpoint, target: &Version) -> Option<&'a str> {
    ep.versions
        .iter()
        .map(String::as_str)
        .find(|v| Version::parse(v).is_ok_and(|v| precedence(&v, target) == Ordering::Equal))
}

fn by_priority_desc(a: &TeaEndpoint, b: &TeaEndpoint) -> Ordering {
    b.effective_priority().total_cmp(&a.effective_priority())
}

fn available_versions(well_known: &TeaWellKnown) -> Vec<&str> {
    let mut v: Vec<&str> = well_known
        .endpoints
        .iter()
        .flat_map(|ep| ep.versions.iter().map(String::as_str))
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Select all endpoints that advertise exactly `version` (SemVer equality), highest priority first.
///
/// # Errors
///
/// [`Error::Discovery`] if `version` is not SemVer or no endpoint advertises it.
pub fn select_endpoints<'a>(well_known: &'a TeaWellKnown, version: &str) -> Result<Vec<&'a TeaEndpoint>> {
    let target = parse_version(version)?;
    let mut matches: Vec<&TeaEndpoint> = well_known
        .endpoints
        .iter()
        .filter(|ep| matching_version(ep, &target).is_some())
        .collect();
    if matches.is_empty() {
        return Err(Error::discovery(format!(
            "no endpoint found for version {version:?}. Available versions: {:?}",
            available_versions(well_known)
        )));
    }
    matches.sort_by(|a, b| by_priority_desc(a, b));
    Ok(matches)
}

/// Select the highest-priority endpoint that advertises exactly `version`.
///
/// # Errors
///
/// [`Error::Discovery`] if no endpoint advertises it.
pub fn select_endpoint<'a>(well_known: &'a TeaWellKnown, version: &str) -> Result<&'a TeaEndpoint> {
    Ok(select_endpoints(well_known, version)?[0])
}

/// An endpoint paired with the server version it was matched on.
#[derive(Debug, Clone, PartialEq)]
pub struct VersionedEndpoint {
    /// The endpoint.
    pub endpoint: TeaEndpoint,
    /// The matched version, exactly as the endpoint advertises it (build metadata included),
    /// for use in the `/v<version>` path suffix.
    pub matched_version: String,
}

impl VersionedEndpoint {
    /// The API base URL: the endpoint URL followed by `/v<matched_version>`.
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("{}/v{}", self.endpoint.url, self.matched_version)
    }
}

/// Whether a server version can serve a client of version `client`: same major
/// version, and a core version (`major.minor.patch`) no higher than the client's.
fn is_compatible(client: &Version, server: &Version) -> bool {
    client.major == server.major
        && (server.major, server.minor, server.patch) <= (client.major, client.minor, client.patch)
}

/// Select the best endpoint for `version` with flexible negotiation.
///
/// An exact match wins. Otherwise the client may downgrade to a lower version of
/// the same major line, but never connects to a higher version than it supports;
/// the highest compatible version wins, then the highest priority.
///
/// # Errors
///
/// [`Error::Discovery`] if no compatible endpoint is found.
pub fn select_best_endpoint(well_known: &TeaWellKnown, version: &str) -> Result<VersionedEndpoint> {
    let target = parse_version(version)?;
    if let Ok(exact) = select_endpoints(well_known, version) {
        let endpoint = exact[0];
        let matched = matching_version(endpoint, &target).unwrap_or(version).to_owned();
        return Ok(VersionedEndpoint {
            endpoint: endpoint.clone(),
            matched_version: matched,
        });
    }

    let mut compatible: Vec<(Version, &str, &TeaEndpoint)> = well_known
        .endpoints
        .iter()
        .filter_map(|ep| {
            ep.versions
                .iter()
                .filter_map(|s| Version::parse(s).ok().map(|v| (v, s.as_str())))
                .filter(|(v, _)| is_compatible(&target, v))
                .max_by(|(a, _), (b, _)| precedence(a, b))
                .map(|(v, s)| (v, s, ep))
        })
        .collect();
    compatible.sort_by(|(va, _, ea), (vb, _, eb)| precedence(vb, va).then_with(|| by_priority_desc(ea, eb)));
    let Some((best_version, advertised, endpoint)) = compatible.into_iter().next() else {
        return Err(Error::discovery(format!(
            "no compatible endpoint found for version {version:?}. Available versions: {:?}",
            available_versions(well_known)
        )));
    };
    tracing::warn!(
        requested = version,
        negotiated = %best_version,
        "no exact version match; negotiated to a compatible server version"
    );
    Ok(VersionedEndpoint {
        endpoint: endpoint.clone(),
        matched_version: advertised.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wk(endpoints: Vec<(&str, Vec<&str>, Option<f64>)>) -> TeaWellKnown {
        TeaWellKnown {
            schema_version: 1,
            endpoints: endpoints
                .into_iter()
                .map(|(url, versions, priority)| TeaEndpoint {
                    url: url.into(),
                    versions: versions.into_iter().map(Into::into).collect(),
                    priority,
                })
                .collect(),
        }
    }

    #[test]
    fn parses_tei() {
        let tei = parse_tei("tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1").unwrap();
        assert_eq!(tei.tei_type, "uuid");
        assert_eq!(tei.domain, "example.com");
        assert_eq!(tei.identifier, "d4d9f54a-abcf-11ee-ac79-1a52914d44b1");
        assert_eq!(
            tei.to_string(),
            "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
        );
        assert!(parse_tei("tei://example.com/hash/SHA256:abc%20def").is_ok());
        assert!(parse_tei("tei://example.com/newtype2/x").is_ok());
    }

    #[test]
    fn rejects_bad_teis() {
        for bad in [
            "urn:tei:uuid:example.com:d4d9f54a",
            "TEI://example.com/uuid/x",
            "tei://example.com/uuid",
            "tei://example.com/uuid/a/b",
            "tei://example.com/uuid/",
            "tei://example.com:8443/uuid/x",
            "tei://-bad.com/uuid/x",
            "tei://example.com/UUID/x",
            "tei://example.com/1uuid/x",
            "tei://example.com/uuid/a%2Fb",
            "tei://example.com/uuid/a%2",
            "tei://example.com/uuid/a%zz",
            "tei://example.com/uuid/a b",
            "tei://example.com/uuid/a?b",
            "tei://example.com/uuid/a#b",
        ] {
            assert!(parse_tei(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn purl_tei_roundtrip() {
        let purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.24.3";
        let tei = purl_tei("example.com", purl).unwrap();
        assert!(tei.starts_with("tei://example.com/purl/"));
        assert!(!tei.contains('='));
        assert_eq!(purl_from_tei(&tei).unwrap(), purl);
    }

    #[test]
    fn purl_tei_rejects_non_purls() {
        assert!(purl_tei("example.com", "not-a-purl").is_err());
        assert!(purl_tei("example.com", "pkg:maven").is_err());
        assert!(purl_tei("example.com", "pkg:maven//x").is_err());
        assert!(purl_tei("bad domain", "pkg:npm/x").is_err());
        assert!(purl_from_tei("tei://example.com/uuid/abc").is_err());
        // Padding and non-canonical trailing bits are rejected.
        assert!(purl_from_tei("tei://example.com/purl/cGtnOm5wbS94=").is_err());
        assert!(purl_from_tei("tei://example.com/purl/cGtnOm5wbS95").is_ok());
        assert!(purl_from_tei("tei://example.com/purl/cGtnOm5wbS95z").is_err());
    }

    #[test]
    fn domain_validation() {
        assert!(is_valid_domain("tea.example.com"));
        assert!(is_valid_domain("localhost"));
        assert!(!is_valid_domain(""));
        assert!(!is_valid_domain("a..b"));
        assert!(!is_valid_domain("a_b.com"));
        assert!(!is_valid_domain(&"a".repeat(64)));
        assert!(!is_valid_domain("example.com:443"));
    }

    #[test]
    fn endpoint_url_pattern() {
        assert!(is_valid_endpoint_url("https://api.example.com"));
        assert!(is_valid_endpoint_url("https://api.example.com/mytea"));
        assert!(is_valid_endpoint_url("http://localhost:8080/tea"));
        assert!(!is_valid_endpoint_url("https://api.example.com/"));
        assert!(!is_valid_endpoint_url("https://user@api.example.com"));
        assert!(!is_valid_endpoint_url("https://api.example.com/a?b"));
        assert!(!is_valid_endpoint_url("ftp://api.example.com"));
    }

    #[test]
    fn well_known_validation() {
        assert!(validate_well_known(&wk(vec![("https://a.example.com", vec!["1.0.0"], None)])).is_ok());
        assert!(validate_well_known(&wk(vec![])).is_err());
        assert!(validate_well_known(&wk(vec![("https://a.example.com", vec![], None)])).is_err());
        assert!(validate_well_known(&wk(vec![("https://a.example.com", vec!["1.0.0"], Some(1.5))])).is_err());
        let mut doc = wk(vec![("https://a.example.com", vec!["1.0.0"], None)]);
        doc.schema_version = 2;
        assert!(validate_well_known(&doc).is_err());
    }

    #[test]
    fn selects_by_priority() {
        let doc = wk(vec![
            ("https://low.example.com", vec!["1.0.0"], Some(0.2)),
            ("https://default.example.com", vec!["1.0.0"], None),
            ("https://old.example.com", vec!["0.4.0"], Some(1.0)),
            ("https://mid.example.com", vec!["1.0.0"], Some(0.5)),
        ]);
        let urls: Vec<_> = select_endpoints(&doc, "1.0.0")
            .unwrap()
            .into_iter()
            .map(|e| e.url.as_str())
            .collect();
        assert_eq!(
            urls,
            [
                "https://default.example.com",
                "https://mid.example.com",
                "https://low.example.com"
            ]
        );
        assert!(select_endpoints(&doc, "2.0.0").is_err());
        assert!(select_endpoints(&doc, "nope").is_err());
    }

    #[test]
    fn exact_match_keeps_build_metadata() {
        let doc = wk(vec![("https://a.example.com", vec!["1.0.0+build.5"], None)]);
        let best = select_best_endpoint(&doc, "1.0.0").unwrap();
        assert_eq!(best.matched_version, "1.0.0+build.5");
        assert_eq!(best.base_url(), "https://a.example.com/v1.0.0+build.5");
    }

    #[test]
    fn negotiates_compatible_lower_version() {
        let doc = wk(vec![
            ("https://old.example.com", vec!["1.0.0-rc.1"], None),
            ("https://new.example.com", vec!["1.1.0"], None),
            ("https://legacy.example.com", vec!["0.4.0"], None),
        ]);
        let best = select_best_endpoint(&doc, "1.0.0").unwrap();
        assert_eq!(best.endpoint.url, "https://old.example.com");
        assert_eq!(best.matched_version, "1.0.0-rc.1");

        let none = wk(vec![("https://new.example.com", vec!["1.1.0"], None)]);
        assert!(select_best_endpoint(&none, "1.0.0").is_err());
    }
}
