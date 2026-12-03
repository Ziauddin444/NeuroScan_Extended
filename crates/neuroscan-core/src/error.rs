use std::io;
use thiserror::Error;

/// Errors that can occur during model scanning.
///
/// This enum covers all failure modes when parsing potentially hostile
/// model files. Each variant represents a distinct attack vector or
/// malformation that could be used to exploit the scanner or the
/// downstream ML framework.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// The safetensors header length exceeds the maximum allowed size (100 MB).
    ///
    /// This prevents OOM attacks where a malicious file declares an enormous
    /// header to force the parser to allocate excessive memory.
    #[error("safetensors header too large: {0} bytes (max 104857600)")]
    HeaderTooLarge(usize),

    /// The safetensors header contains invalid JSON.
    ///
    /// Malformed JSON could indicate a crafted file designed to trigger
    /// parser bugs or denial-of-service via pathological parsing behavior.
    #[error("invalid JSON in safetensors header: {0}")]
    InvalidJson(String),

    /// The safetensors header JSON root is not an object.
    ///
    /// The safetensors spec requires the header to be a JSON object.
    /// Arrays, strings, numbers, or null as root are rejected to prevent
    /// type confusion in downstream consumers.
    #[error("safetensors header root must be a JSON object, got {0}")]
    InvalidHeader(String),

    /// The pickle stream contains malformed or unsupported opcodes.
    ///
    /// This covers truncated streams, invalid opcode sequences, and
    /// opcodes that could indicate malicious payloads.
    #[error("malformed pickle data: {0}")]
    MalformedPickle(String),

    /// An I/O error occurred while reading the model file.
    ///
    /// Wrapped from std::io::Error for file access failures.
    #[error("I/O error: {0}")]
    IoError(String),
}

impl From<io::Error> for ScanError {
    fn from(err: io::Error) -> Self {
        ScanError::IoError(err.to_string())
    }
}

/// Result type alias for scan operations.
pub type ScanResult<T> = Result<T, ScanError>;