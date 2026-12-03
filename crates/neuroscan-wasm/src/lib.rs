//! neuroscan-wasm - WebAssembly bindings for neuroscan

use neuroscan_core::{parse_safetensors_header, analyze_pickle_opcodes, Header, PickleFinding, Severity};
use serde_wasm_bindgen::to_value;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct WasmHeader {
    inner: Header,
}

#[wasm_bindgen]
impl WasmHeader {
    #[wasm_bindgen(getter)]
    pub fn tensors(&self) -> JsValue {
        to_value(&self.inner.tensors).unwrap()
    }

    #[wasm_bindgen(getter)]
    pub fn metadata(&self) -> Option<JsValue> {
        self.inner.metadata.as_ref().map(|m| to_value(m).unwrap())
    }
}

#[wasm_bindgen]
#[derive(Clone)]
pub struct WasmPickleFinding {
    rule_id: String,
    severity: WasmSeverity,
    message: String,
    offset: usize,
}

#[wasm_bindgen]
impl WasmPickleFinding {
    #[wasm_bindgen(getter)]
    pub fn rule_id(&self) -> String {
        self.rule_id.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn severity(&self) -> WasmSeverity {
        self.severity
    }

    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn offset(&self) -> usize {
        self.offset
    }
}

#[wasm_bindgen]
#[derive(Clone, Copy)]
pub enum WasmSeverity {
    Critical,
    High,
    Medium,
    Low,
}

#[wasm_bindgen]
pub struct WasmPickleResult {
    findings: Vec<WasmPickleFinding>,
}

#[wasm_bindgen]
impl WasmPickleResult {
    #[wasm_bindgen(getter)]
    pub fn findings(&self) -> Vec<WasmPickleFinding> {
        self.findings.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn has_threats(&self) -> bool {
        !self.findings.is_empty()
    }
}

#[wasm_bindgen]
pub fn scan_safetensors_header(header_bytes: &[u8]) -> Result<WasmHeader, JsValue> {
    parse_safetensors_header(header_bytes)
        .map(|h| WasmHeader { inner: h })
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn scan_pickle_opcodes(pickle_bytes: &[u8]) -> Result<WasmPickleResult, JsValue> {
    let findings = analyze_pickle_opcodes(pickle_bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;

    let wasm_findings = findings
        .into_iter()
        .map(|f: PickleFinding| WasmPickleFinding {
            rule_id: f.rule_id,
            severity: match f.severity {
                Severity::Critical => WasmSeverity::Critical,
                Severity::High => WasmSeverity::High,
                Severity::Medium => WasmSeverity::Medium,
                Severity::Low => WasmSeverity::Low,
            },
            message: f.message,
            offset: f.offset,
        })
        .collect();

    Ok(WasmPickleResult { findings: wasm_findings })
}