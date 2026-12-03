//! SARIF 2.1.0 output format for neuroscan

use neuroscan_core::PickleFinding;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;

/// SARIF 2.1.0 schema version
const SARIF_VERSION: &str = "2.1.0";
const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

#[derive(Serialize)]
pub struct SarifReport {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

#[derive(Serialize)]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<Vec<SarifArtifact>>,
}

#[derive(Serialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Serialize)]
pub struct SarifDriver {
    pub name: String,
    pub version: String,
    #[serde(rename = "informationUri")]
    pub information_uri: String,
    pub rules: Vec<SarifRule>,
}

#[derive(Serialize)]
pub struct SarifRule {
    pub id: String,
    pub name: String,
    #[serde(rename = "shortDescription")]
    pub short_description: SarifMessage,
    #[serde(rename = "fullDescription", skip_serializing_if = "Option::is_none")]
    pub full_description: Option<SarifMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<SarifMessage>,
    #[serde(rename = "defaultConfiguration")]
    pub default_configuration: SarifDefaultConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<SarifRuleProperties>,
}

#[derive(Serialize)]
pub struct SarifRuleProperties {
    pub category: String,
    #[serde(rename = "security-severity")]
    pub security_severity: String,
}

#[derive(Serialize)]
pub struct SarifDefaultConfig {
    pub level: String,
}

#[derive(Serialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Serialize)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    #[serde(rename = "partialFingerprints", skip_serializing_if = "Option::is_none")]
    pub partial_fingerprints: Option<HashMap<String, String>>,
}

#[derive(Serialize)]
pub struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
pub struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
    pub region: SarifRegion,
}

#[derive(Serialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
    #[serde(rename = "uriBaseId", skip_serializing_if = "Option::is_none")]
    pub uri_base_id: Option<String>,
}

#[derive(Serialize)]
pub struct SarifRegion {
    #[serde(rename = "startLine", skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u64>,
    #[serde(rename = "startColumn", skip_serializing_if = "Option::is_none")]
    pub start_column: Option<u64>,
    #[serde(rename = "byteOffset", skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u64>,
    #[serde(rename = "byteLength", skip_serializing_if = "Option::is_none")]
    pub byte_length: Option<u64>,
}

#[derive(Serialize)]
pub struct SarifArtifact {
    #[serde(rename = "location")]
    pub location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<String>>,
}

fn severity_to_sarif_level(severity: &str) -> &'static str {
    match severity.to_lowercase().as_str() {
        "critical" | "high" => "error",
        "medium" => "warning",
        "low" => "note",
        _ => "warning",
    }
}

fn severity_to_security_severity(severity: &str) -> &'static str {
    match severity.to_lowercase().as_str() {
        "critical" => "9.5",
        "high" => "7.5",
        "medium" => "5.0",
        "low" => "2.5",
        _ => "5.0",
    }
}

fn finding_to_rule_id(finding: &PickleFinding) -> String {
    finding.rule_id.clone()
}

fn finding_to_message(finding: &PickleFinding) -> String {
    finding.message.clone()
}

fn create_rules_from_findings(findings: &[PickleFinding]) -> Vec<SarifRule> {
    let mut rule_map: HashMap<String, SarifRule> = HashMap::new();

    for finding in findings {
        let rule_id = finding_to_rule_id(finding);
        if !rule_map.contains_key(&rule_id) {
            let severity = format!("{:?}", finding.severity).to_lowercase();
            rule_map.insert(rule_id.clone(), SarifRule {
                id: rule_id.clone(),
                name: rule_id.replace('_', " ").replace('-', " "),
                short_description: SarifMessage {
                    text: finding_to_message(finding),
                },
                full_description: Some(SarifMessage {
                    text: format!(
                        "Neuroscan detected a potential security threat: {} (severity: {})",
                        finding_to_message(finding), severity
                    ),
                }),
                help: Some(SarifMessage {
                    text: "This finding indicates the pickle file contains opcodes that could lead to arbitrary code execution when deserialized. Review the flagged import or operation carefully.".to_string(),
                }),
                default_configuration: SarifDefaultConfig {
                    level: severity_to_sarif_level(&severity).to_string(),
                },
                properties: Some(SarifRuleProperties {
                    category: "security".to_string(),
                    security_severity: severity_to_security_severity(&severity).to_string(),
                }),
            });
        }
    }

    rule_map.into_values().collect()
}

fn create_results_from_findings(
    findings: &[PickleFinding],
    _file_path: &str,
    artifact_uri: &str,
) -> Vec<SarifResult> {
    findings
        .iter()
        .map(|finding| {
            let severity = format!("{:?}", finding.severity).to_lowercase();
            let rule_id = finding_to_rule_id(finding);

            SarifResult {
                rule_id: rule_id.clone(),
                level: severity_to_sarif_level(&severity).to_string(),
                message: SarifMessage {
                    text: finding_to_message(finding),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: artifact_uri.to_string(),
                            uri_base_id: None,
                        },
                        region: SarifRegion {
                            start_line: None,
                            start_column: None,
                            byte_offset: Some(finding.offset as u64),
                            byte_length: None,
                        },
                    },
                }],
                partial_fingerprints: {
                    let mut fingerprints = HashMap::new();
                    fingerprints.insert(
                        "rule_id".to_string(),
                        rule_id,
                    );
                    fingerprints.insert(
                        "offset".to_string(),
                        finding.offset.to_string(),
                    );
                    fingerprints.insert(
                        "message".to_string(),
                        finding_to_message(finding),
                    );
                    Some(fingerprints)
                },
            }
        })
        .collect()
}

pub fn generate_sarif_report(
    file_path: &Path,
    findings: &[PickleFinding],
    tool_version: &str,
) -> SarifReport {
    let file_name = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown");

    let artifact_uri = file_name;

    let rules = create_rules_from_findings(findings);
    let results = create_results_from_findings(findings, file_path.to_str().unwrap_or(""), artifact_uri);

    let artifacts = vec![SarifArtifact {
        location: SarifArtifactLocation {
            uri: artifact_uri.to_string(),
            uri_base_id: None,
        },
        roles: Some(vec!["analysisTarget".to_string()]),
    }];

    SarifReport {
        schema: SARIF_SCHEMA.to_string(),
        version: SARIF_VERSION.to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "neuroscan".to_string(),
                    version: tool_version.to_string(),
                    information_uri: "https://github.com/ziauddin/NeuroScan_Extended".to_string(),
                    rules,
                },
            },
            results,
            artifacts: Some(artifacts),
        }],
    }
}

pub fn write_sarif_to_stdout(report: &SarifReport) -> anyhow::Result<()> {
    let json = serde_json::to_string_pretty(report)?;
    println!("{}", json);
    Ok(())
}

pub fn write_sarif_to_file(report: &SarifReport, path: &Path) -> anyhow::Result<()> {
    let json = serde_json::to_string_pretty(report)?;
    std::fs::write(path, json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use neuroscan_core::{PickleFinding, Severity};

    fn sample_findings() -> Vec<PickleFinding> {
        vec![
            PickleFinding {
                rule_id: "os.system".to_string(),
                severity: Severity::Critical,
                message: "Dangerous import: os.system".to_string(),
                offset: 10,
            },
            PickleFinding {
                rule_id: "subprocess.Popen".to_string(),
                severity: Severity::High,
                message: "Dangerous import: subprocess.Popen".to_string(),
                offset: 50,
            },
        ]
    }

    #[test]
    fn test_generate_sarif_report() {
        let findings = sample_findings();
        let report = generate_sarif_report(Path::new("test.pkl"), &findings, "0.1.0");

        assert_eq!(report.version, SARIF_VERSION);
        assert_eq!(report.schema, SARIF_SCHEMA);
        assert_eq!(report.runs.len(), 1);

        let run = &report.runs[0];
        assert_eq!(run.tool.driver.name, "neuroscan");
        assert_eq!(run.tool.driver.version, "0.1.0");
        assert_eq!(run.results.len(), 2);
        assert!(run.artifacts.is_some());
    }

    #[test]
    fn test_sarif_result_structure() {
        let findings = sample_findings();
        let report = generate_sarif_report(Path::new("test.pkl"), &findings, "0.1.0");

        let result = &report.runs[0].results[0];
        assert_eq!(result.rule_id, "os.system");
        assert_eq!(result.level, "error");
        assert_eq!(result.message.text, "Dangerous import: os.system");
        assert_eq!(result.locations.len(), 1);
        assert_eq!(result.locations[0].physical_location.region.byte_offset, Some(10));
        assert!(result.partial_fingerprints.is_some());
    }

    #[test]
    fn test_severity_mapping() {
        assert_eq!(severity_to_sarif_level("critical"), "error");
        assert_eq!(severity_to_sarif_level("high"), "error");
        assert_eq!(severity_to_sarif_level("medium"), "warning");
        assert_eq!(severity_to_sarif_level("low"), "note");

        assert_eq!(severity_to_security_severity("critical"), "9.5");
        assert_eq!(severity_to_security_severity("high"), "7.5");
        assert_eq!(severity_to_security_severity("medium"), "5.0");
        assert_eq!(severity_to_security_severity("low"), "2.5");
    }

    #[test]
    fn test_rules_deduplication() {
        let findings = vec![
            PickleFinding {
                rule_id: "os.system".to_string(),
                severity: Severity::Critical,
                message: "First".to_string(),
                offset: 10,
            },
            PickleFinding {
                rule_id: "os.system".to_string(),
                severity: Severity::Critical,
                message: "Second".to_string(),
                offset: 20,
            },
        ];

        let report = generate_sarif_report(Path::new("test.pkl"), &findings, "0.1.0");
        let rules = &report.runs[0].tool.driver.rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "os.system");
    }
}