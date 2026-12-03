//! neuroscan CLI - AI model supply chain security scanner
//!
//! Usage: neuroscan scan <FILE>

use clap::{Parser, Subcommand, ValueEnum};
use colored::*;
use neuroscan_core::{
    parse_safetensors_header, analyze_pickle_opcodes, PickleFinding, Severity,
};
use std::fs;
use std::path::PathBuf;
use anyhow::Result;

mod sarif;

#[derive(Parser, Debug)]
#[command(name = "neuroscan", version, about = "AI model supply chain security scanner")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Output format
    #[arg(short, long, value_enum, default_value = "text", global = true)]
    format: OutputFormat,

    /// Output file for SARIF format (defaults to stdout)
    #[arg(long, value_name = "FILE", requires = "format", global = true)]
    sarif_output: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a model file for security threats
    Scan {
        /// Input model file to scan
        #[arg(value_name = "FILE")]
        file: PathBuf,
    },
}

#[derive(ValueEnum, Clone, Debug)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(serde::Serialize)]
struct ScanOutput {
    file: String,
    file_type: String,
    safe: bool,
    safetensors: Option<SafetensorsOutput>,
    pickle: Option<PickleOutput>,
}

#[derive(serde::Serialize)]
struct SafetensorsOutput {
    valid: bool,
    tensors: usize,
    metadata_keys: usize,
    error: Option<String>,
}

#[derive(serde::Serialize)]
struct PickleOutput {
    findings: Vec<PickleFindingJson>,
}

#[derive(serde::Serialize)]
struct PickleFindingJson {
    rule_id: String,
    severity: String,
    message: String,
    offset: usize,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan { file } => scan_file(&file, cli.format, cli.sarif_output),
    }
}

fn scan_file(path: &PathBuf, format: OutputFormat, sarif_output: Option<PathBuf>) -> Result<()> {
    let data = fs::read(path)?;
    let file_name = path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();

    let ext = path.extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();

    let is_safetensors = matches!(ext.as_str(), "safetensors" | "st");
    let is_pickle = matches!(ext.as_str(), "pkl" | "pickle" | "bin" | "model");

    let mut output = ScanOutput {
        file: file_name.clone(),
        file_type: if is_safetensors { "safetensors" } else if is_pickle { "pickle" } else { "unknown" }.to_string(),
        safe: true,
        safetensors: None,
        pickle: None,
    };

    let mut pickle_findings: Vec<PickleFinding> = Vec::new();

    if is_safetensors {
        match parse_safetensors_header(&data) {
            Ok(header) => {
                output.safetensors = Some(SafetensorsOutput {
                    valid: true,
                    tensors: header.tensors.len(),
                    metadata_keys: header.metadata.as_ref().map(|m| m.len()).unwrap_or(0),
                    error: None,
                });
            }
            Err(e) => {
                output.safe = false;
                output.safetensors = Some(SafetensorsOutput {
                    valid: false,
                    tensors: 0,
                    metadata_keys: 0,
                    error: Some(e.to_string()),
                });
            }
        }
    } else if is_pickle || ext.is_empty() {
        match analyze_pickle_opcodes(&data) {
            Ok(findings) => {
                if !findings.is_empty() {
                    output.safe = false;
                }
                pickle_findings = findings.clone();
                output.pickle = Some(PickleOutput {
                    findings: findings.into_iter().map(|f| PickleFindingJson {
                        rule_id: f.rule_id,
                        severity: format!("{:?}", f.severity).to_lowercase(),
                        message: f.message,
                        offset: f.offset,
                    }).collect(),
                });
            }
            Err(e) => {
                output.safe = false;
                output.pickle = Some(PickleOutput {
                    findings: vec![PickleFindingJson {
                        rule_id: "parse_error".to_string(),
                        severity: "critical".to_string(),
                        message: format!("Failed to parse pickle: {}", e),
                        offset: 0,
                    }],
                });
            }
        }
    }

    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
        OutputFormat::Text => {
            print_text_output(&output);
        }
        OutputFormat::Sarif => {
            let report = sarif::generate_sarif_report(path, &pickle_findings, env!("CARGO_PKG_VERSION"));
            if let Some(output_path) = sarif_output {
                sarif::write_sarif_to_file(&report, &output_path)?;
            } else {
                sarif::write_sarif_to_stdout(&report)?;
            }
        }
    }

    if !output.safe {
        std::process::exit(1);
    }

    Ok(())
}

fn print_text_output(output: &ScanOutput) {
    println!("{} {}", "Scanning:".bold(), output.file);

    if let Some(st) = &output.safetensors {
        if st.valid {
            println!("  {} {}", "✓".green(), "Valid SafeTensors file".green());
            println!("    Tensors: {}", st.tensors);
            println!("    Metadata keys: {}", st.metadata_keys);
        } else {
            println!("  {} {}", "✗".red(), "Invalid SafeTensors file".red());
            if let Some(e) = &st.error {
                println!("    Error: {}", e);
            }
        }
    }

    if let Some(pk) = &output.pickle {
        if pk.findings.is_empty() {
            println!("  {} {}", "✓".green(), "No threats detected in pickle".green());
        } else {
            println!("  {} {} threat(s) detected:", "✗".red(), pk.findings.len());
            for finding in &pk.findings {
                let severity_color = match finding.severity.as_str() {
                    "critical" => finding.severity.red().bold(),
                    "high" => finding.severity.red(),
                    "medium" => finding.severity.yellow(),
                    "low" => finding.severity.blue(),
                    _ => finding.severity.normal(),
                };
                println!("    [{}] {} (offset: {})", severity_color, finding.message, finding.offset);
                println!("      Rule: {}", finding.rule_id);
            }
        }
    }

    if output.safe {
        println!("\n{}", "Result: CLEAN".green().bold());
    } else {
        println!("\n{}", "Result: THREATS DETECTED".red().bold());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use neuroscan_core::opcodes::bytes;

    #[test]
    fn test_scan_clean_safetensors() {
        // Minimal valid safetensors header: 8-byte length (2) + JSON header + STOP
        let header = r#"{"tensors":{},"__metadata__":{}}"#;
        let header_len = header.len() as u64;
        let mut data = Vec::new();
        data.extend_from_slice(&header_len.to_le_bytes());
        data.extend_from_slice(header.as_bytes());

        let result = parse_safetensors_header(&data);
        assert!(result.is_ok());
    }

    #[test]
    fn test_scan_malicious_pickle() {
        // os.system pickle
        let mut data = vec![bytes::PROTO, 2];
        data.push(bytes::GLOBAL);
        data.extend_from_slice(b"os\nsystem\n");
        data.push(bytes::STOP);

        let findings = analyze_pickle_opcodes(&data).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].message.contains("os.system"));
    }
}