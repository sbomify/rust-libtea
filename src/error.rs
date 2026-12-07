//! Error type for the TEA client library.
//!
//! Every fallible operation returns [`Result<T>`], whose error is [`Error`]. The
//! variants mirror the exception hierarchy of py-libtea (`TeaConnectionError`,
//! `TeaNotFoundError`, ...), so the same failure is reported the same way by both
//! libraries.

use crate::models::ErrorType;

/// Result alias used throughout the crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Any failure raised by the TEA client.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Network or connection failure (DNS, TCP, TLS, timeout).
    #[error("connection error: {message}")]
    Connection {
        /// What failed.
        message: String,
        /// Underlying transport error, when there is one.
        #[source]
        source: Option<reqwest::Error>,
    },

    /// HTTP 401 (Unauthorized) or 403 (Forbidden) from the TEA server.
    #[error("authentication failed (HTTP {status}): {message}")]
    Authentication {
        /// HTTP status code, 401 or 403.
        status: u16,
        /// Server message, truncated.
        message: String,
        /// The TEA `error` value of the response body, if it carried one.
        error_type: Option<ErrorType>,
    },

    /// HTTP 404 from the TEA server.
    #[error("not found: {message}")]
    NotFound {
        /// Server message, truncated.
        message: String,
        /// The TEA `error` value of the response body (for example `OBJECT_UNKNOWN`).
        ///
        /// `None` means the 404 is not a TEA error, for example a wrong API base.
        error_type: Option<ErrorType>,
    },

    /// Unexpected redirect (3xx) or a client error (4xx other than 401, 403 and 404).
    #[error("request failed{}: {message}", status.map(|s| format!(" (HTTP {s})")).unwrap_or_default())]
    Request {
        /// HTTP status code, if a response was received.
        status: Option<u16>,
        /// What failed.
        message: String,
        /// The TEA `error` value of the response body (for example `INVALID_PAGE_TOKEN`).
        error_type: Option<ErrorType>,
    },

    /// HTTP 5xx from the TEA server, or a server that misbehaves (for example while paginating).
    #[error("server error{}: {message}", status.map(|s| format!(" (HTTP {s})")).unwrap_or_default())]
    Server {
        /// HTTP status code, if the failure came from a response status.
        status: Option<u16>,
        /// What failed.
        message: String,
    },

    /// Discovery failure: invalid TEI, unreachable `.well-known/tea`, or no usable endpoint.
    #[error("discovery failed: {message}")]
    Discovery {
        /// What failed.
        message: String,
        /// The last endpoint failure, when every candidate endpoint failed.
        #[source]
        source: Option<Box<Error>>,
    },

    /// Checksum verification failure on artifact download.
    #[error("checksum verification failed: {message}")]
    Checksum {
        /// What failed.
        message: String,
        /// The algorithm name (for example `SHA-256`), when the failure is specific to one.
        algorithm: Option<String>,
        /// Expected hex digest from the artifact metadata.
        expected: Option<String>,
        /// Hex digest computed over the downloaded bytes.
        actual: Option<String>,
    },

    /// A malformed server response, an invalid argument, or a URL rejected by SSRF protection.
    #[error("validation error: {0}")]
    Validation(String),

    /// The client was configured incorrectly (bad base URL, credentials over plaintext HTTP, ...).
    #[error("invalid configuration: {0}")]
    Config(String),

    /// Local I/O failure while writing a download.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    pub(crate) fn connection(message: impl Into<String>, source: Option<reqwest::Error>) -> Self {
        Self::Connection {
            message: message.into(),
            source,
        }
    }

    pub(crate) fn discovery(message: impl Into<String>) -> Self {
        Self::Discovery {
            message: message.into(),
            source: None,
        }
    }

    pub(crate) fn server(message: impl Into<String>) -> Self {
        Self::Server {
            status: None,
            message: message.into(),
        }
    }

    pub(crate) fn validation(message: impl Into<String>) -> Self {
        Self::Validation(message.into())
    }

    /// The TEA `error` value carried by the response body, for HTTP errors that have one.
    #[must_use]
    pub fn error_type(&self) -> Option<&ErrorType> {
        match self {
            Self::Authentication { error_type, .. }
            | Self::NotFound { error_type, .. }
            | Self::Request { error_type, .. } => error_type.as_ref(),
            _ => None,
        }
    }

    /// The HTTP status code behind this error, if it came from a response.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Authentication { status, .. } => Some(*status),
            Self::NotFound { .. } => Some(404),
            Self::Request { status, .. } | Self::Server { status, .. } => *status,
            _ => None,
        }
    }
}
