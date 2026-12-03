//! neuroscan-core: Core library for AI model supply chain security scanning.
//!
//! This crate provides pure-Rust, zero-I/O parsing and analysis for:
//! - **safetensors** files: Header parsing with strict validation
//! - **pickle** files: Static opcode analysis for malicious payload detection
//!
//! # Security Model
//!
//! All parsers are designed to handle hostile inputs safely:
//! - No unbounded allocations (header size limits)
//! - No code execution (static analysis only)
//! - Comprehensive error types for every failure mode
//! - Zero-copy parsing where possible

pub mod error;
pub mod safetensors;
pub mod pickle;

pub use error::{ScanError, ScanResult};
pub use safetensors::{Header, TensorInfo, parse_safetensors_header, MAX_HEADER_SIZE};
pub use pickle::{
    analysis::{PickleFinding, analyze_pickle_opcodes, PickleThreat, ThreatSeverity, PickleScanResult, scan_pickle},
    opcodes::{self, Severity, dangerous_callables, is_dangerous_import, bytes},
};