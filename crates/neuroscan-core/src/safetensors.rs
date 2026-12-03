use crate::error::{ScanError, ScanResult};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Metadata about a single tensor in a safetensors file.
///
/// Contains the data type, shape, and byte offsets for the tensor's
/// raw data in the file. This is zero-copy where possible — the
/// parser does not read tensor data, only the header metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TensorInfo {
    /// Data type of the tensor (e.g., "F32", "F16", "BF16", "I32", "U8", "BOOL").
    pub dtype: String,
    /// Shape of the tensor as a list of dimensions.
    pub shape: Vec<usize>,
    /// Byte offsets (start, end) of the tensor data in the file.
    /// Offsets are relative to the start of the file (after the header).
    pub data_offsets: (usize, usize),
}

/// Parsed safetensors header containing metadata and tensor information.
///
/// The header is parsed from the first N bytes of the file, where N
/// is encoded as a little-endian u64 in the first 8 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// Optional metadata key-value pairs (e.g., model info, framework version).
    pub metadata: Option<HashMap<String, String>>,
    /// Map of tensor name to tensor information.
    pub tensors: HashMap<String, TensorInfo>,
}

pub const MAX_HEADER_SIZE: usize = 100 * 1024 * 1024; // 100 MB

/// Parses the safetensors header from the given byte slice.
///
/// # Security Considerations
///
/// This function implements multiple defenses against hostile files:
///
/// 1. **Header size limit**: Rejects headers larger than 100 MB to prevent
///    OOM attacks where a malicious file declares an enormous header length.
///
/// 2. **JSON validation**: Uses serde_json's safe parser with depth limits
///    to prevent stack exhaustion from deeply nested structures.
///
/// 3. **Root type enforcement**: Requires the JSON root to be an object.
///    Accepting arrays, strings, or other types could cause type confusion
///    in downstream consumers expecting object semantics.
///
/// 4. **Zero-copy header read**: The header bytes are borrowed, not copied.
///    The caller controls the input buffer lifetime.
///
/// # Arguments
///
/// * `data` - Byte slice containing at least the first 8 bytes (header length)
///   plus the declared header length bytes.
///
/// # Returns
///
/// * `Ok(Header)` - Parsed header with tensor metadata
/// * `Err(ScanError)` - If the header is too large, contains invalid JSON,
///   has a non-object root, or the input is truncated.
///
/// # Errors
///
/// - `ScanError::HeaderTooLarge` if header_len > 100 MB
/// - `ScanError::InvalidJson` if JSON parsing fails
/// - `ScanError::InvalidHeader` if JSON root is not an object
/// - `ScanError::IoError` if the input slice is too short
pub fn parse_safetensors_header(data: &[u8]) -> ScanResult<Header> {
    // Need at least 8 bytes for the header length
    if data.len() < 8 {
        return Err(ScanError::IoError(
            "input too short for safetensors header length (need 8 bytes)".to_string(),
        ));
    }

    // Read header length as little-endian u64 from first 8 bytes
    let header_len_bytes: [u8; 8] = data[0..8]
        .try_into()
        .map_err(|_| ScanError::IoError("failed to read header length".to_string()))?;
    let header_len = u64::from_le_bytes(header_len_bytes) as usize;

    // Validate header size limit to prevent OOM
    if header_len > MAX_HEADER_SIZE {
        return Err(ScanError::HeaderTooLarge(header_len));
    }

    // Check we have enough data for the header
    let header_end = 8 + header_len;
    if data.len() < header_end {
        return Err(ScanError::IoError(format!(
            "input too short for declared header: need {} bytes, have {}",
            header_end,
            data.len()
        )));
    }

    // Parse JSON from header bytes (zero-copy borrow)
    let header_json = &data[8..header_end];

    // Parse as serde_json::Value first to validate root type
    let json_value: serde_json::Value = serde_json::from_slice(header_json)
        .map_err(|e| ScanError::InvalidJson(e.to_string()))?;

    // Enforce object root — reject arrays, strings, numbers, null
    if !json_value.is_object() {
        let type_name = match json_value {
            serde_json::Value::Null => "null",
            serde_json::Value::Bool(_) => "boolean",
            serde_json::Value::Number(_) => "number",
            serde_json::Value::String(_) => "string",
            serde_json::Value::Array(_) => "array",
            serde_json::Value::Object(_) => "object",
        };
        return Err(ScanError::InvalidHeader(type_name.to_string()));
    }

    // Deserialize into typed Header struct
    let header: Header = serde_json::from_value(json_value)
        .map_err(|e| ScanError::InvalidJson(e.to_string()))?;

    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_safetensors_header(header_json: &str) -> Vec<u8> {
        let json_bytes = header_json.as_bytes();
        let mut data = Vec::with_capacity(8 + json_bytes.len());
        data.extend_from_slice(&(json_bytes.len() as u64).to_le_bytes());
        data.extend_from_slice(json_bytes);
        data
    }

    #[test]
    fn test_valid_header_parsing() {
        let json = r#"{
            "metadata": {"framework": "pytorch", "version": "2.0"},
            "tensors": {
                "weight": {"dtype": "F32", "shape": [10, 10], "data_offsets": [0, 400]},
                "bias": {"dtype": "F32", "shape": [10], "data_offsets": [400, 440]}
            }
        }"#;
        let data = make_safetensors_header(json);
        let header = parse_safetensors_header(&data).expect("valid header should parse");

        assert!(header.metadata.is_some());
        let meta = header.metadata.unwrap();
        assert_eq!(meta.get("framework"), Some(&"pytorch".to_string()));

        assert_eq!(header.tensors.len(), 2);
        let weight = header.tensors.get("weight").unwrap();
        assert_eq!(weight.dtype, "F32");
        assert_eq!(weight.shape, vec![10, 10]);
        assert_eq!(weight.data_offsets, (0, 400));

        let bias = header.tensors.get("bias").unwrap();
        assert_eq!(bias.shape, vec![10]);
    }

    #[test]
    fn test_valid_header_minimal() {
        let json = r#"{"tensors": {"x": {"dtype": "F32", "shape": [], "data_offsets": [0, 4]}}}"#;
        let data = make_safetensors_header(json);
        let header = parse_safetensors_header(&data).expect("minimal header should parse");

        assert!(header.metadata.is_none());
        assert_eq!(header.tensors.len(), 1);
    }

    #[test]
    fn test_oversized_header_rejection() {
        // Create a JSON that will exceed MAX_HEADER_SIZE when encoded
        let mut json = String::from(r#"{"tensors": {"x": {"dtype": "F32", "shape": [], "data_offsets": [0, 4]}}, "padding": ""}"#);
        // Add enough padding to exceed MAX_HEADER_SIZE
        let current_len = json.len();
        let needed = MAX_HEADER_SIZE + 100 - current_len;
        if needed > 0 {
            json.insert_str(json.len() - 2, &"x".repeat(needed)); // Insert before closing }
        }
        let data = make_safetensors_header(&json);

        let result = parse_safetensors_header(&data);
        assert!(matches!(result, Err(ScanError::HeaderTooLarge(len)) if len > MAX_HEADER_SIZE));
    }

    #[test]
    fn test_malformed_json_rejection() {
        let json = r#"{ "tensors": { "x": { "dtype": "F32", "shape": [], "data_offsets": [0, 4] } }"#; // missing closing brace
        let data = make_safetensors_header(json);

        let result = parse_safetensors_header(&data);
        assert!(matches!(result, Err(ScanError::InvalidJson(_))));
    }

    #[test]
    fn test_non_object_root_rejection_array() {
        let json = r#"["not", "an", "object"]"#;
        let data = make_safetensors_header(json);

        let result = parse_safetensors_header(&data);
        assert!(matches!(result, Err(ScanError::InvalidHeader(t)) if t == "array"));
    }

    #[test]
    fn test_non_object_root_rejection_string() {
        let json = r#""just a string""#;
        let data = make_safetensors_header(json);

        let result = parse_safetensors_header(&data);
        assert!(matches!(result, Err(ScanError::InvalidHeader(t)) if t == "string"));
    }

    #[test]
    fn test_non_object_root_rejection_number() {
        let json = r#"42"#;
        let data = make_safetensors_header(json);

        let result = parse_safetensors_header(&data);
        assert!(matches!(result, Err(ScanError::InvalidHeader(t)) if t == "number"));
    }

    #[test]
    fn test_non_object_root_rejection_null() {
        let json = r#"null"#;
        let data = make_safetensors_header(json);

        let result = parse_safetensors_header(&data);
        assert!(matches!(result, Err(ScanError::InvalidHeader(t)) if t == "null"));
    }

    #[test]
    fn test_non_object_root_rejection_boolean() {
        let json = r#"true"#;
        let data = make_safetensors_header(json);

        let result = parse_safetensors_header(&data);
        assert!(matches!(result, Err(ScanError::InvalidHeader(t)) if t == "boolean"));
    }

    #[test]
    fn test_truncated_input_rejection() {
        let json = r#"{"tensors": {}}"#;
        let mut data = make_safetensors_header(json);
        data.truncate(5); // Truncate to less than 8 bytes

        let result = parse_safetensors_header(&data);
        assert!(matches!(result, Err(ScanError::IoError(_))));
    }

    #[test]
    fn test_header_len_exceeds_available_data() {
        let json = r#"{"tensors": {}}"#;
        let mut data = make_safetensors_header(json);
        // Corrupt the length to be larger than actual data but within MAX_HEADER_SIZE
        // Original data is 8 + len(json) = 8 + 17 = 25 bytes
        // Set header_len to 100 (which is > 17 but < MAX_HEADER_SIZE)
        let header_len = 100u64;
        data[0..8].copy_from_slice(&header_len.to_le_bytes());

        let result = parse_safetensors_header(&data);
        assert!(matches!(result, Err(ScanError::IoError(_))));
    }
}