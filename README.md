# NeuroScan — AI Model Supply Chain Security Scanner

NeuroScan is a Rust-based security scanner for AI model files. It performs static analysis on SafeTensors headers and Pickle opcodes to detect dangerous operations (e.g. `os.system`, `subprocess.Popen`, `builtins.eval`) without executing any code — protecting against supply chain attacks via malicious model files.

## Architecture

```text
neuroscan-workspace/
├── crates/
│   ├── neuroscan-core/     # Core library: SafeTensors parsing + Pickle static analysis
│   ├── neuroscan-cli/      # CLI binary with text, JSON, and SARIF output
│   └── neuroscan-wasm/     # WASM bindings for client-side browser scanning
└── web/                    # Client-side web UI (GitHub Pages)
```

### Crates

| Crate | Purpose | Key Features |
|-------|---------|--------------|
| `neuroscan-core` | Core scanning library | SafeTensors header parsing (zero-copy, 100MB limit), Pickle opcode static analysis with stack/memo tracking, dangerous callable detection via `OnceLock` HashMap |
| `neuroscan-cli` | CLI binary | `neuroscan scan <file>`, `--format text\|json\|sarif`, colored output, exit codes (0=clean, 1=threats, 2=error) |
| `neuroscan-wasm` | WASM bindings | `scan_safetensors_header`, `scan_pickle_opcodes` exposed to JavaScript |

## Security Model

- **Static analysis only**: Pickle opcodes are scanned, never executed. No code execution risk.
- **Zero-copy parsing**: SafeTensors headers are parsed without unnecessary allocations.
- **100MB header limit**: Prevents denial of service via oversized headers.
- **Dangerous callable database**: Curated list of dangerous Python callables (`os.system`, `subprocess.Popen`, `builtins.eval`, `pickle.loads`, `ctypes.cdll`, etc.).
- **Stack and memo tracking**: Detects obfuscation techniques like memoization bypass and `REDUCE` on dangerous callables.
- **Client-side WASM**: Web UI scans files entirely in the browser — no uploads to external servers.

## Installation

### From crates.io (when published)

```bash
cargo install neuroscan-cli
```

### From source

```bash
git clone https://github.com/ziauddin/NeuroScan_Extended
cd NeuroScan_Extended
cargo build --release -p neuroscan-cli
./target/release/neuroscan --help
```

### Pre-built binaries

Download from the [Releases](https://github.com/ziauddin/NeuroScan_Extended/releases) page.

## Usage

### CLI

Scan a single file:

```bash
neuroscan scan model.safetensors
neuroscan scan model.pkl
neuroscan scan model.bin
```

Output formats:

```bash
# Text (default, colored)
neuroscan scan model.pkl --format text

# JSON
neuroscan scan model.pkl --format json

# SARIF (for GitHub code scanning)
neuroscan scan model.pkl --format sarif --sarif_output results.sarif
```

Exit codes:

| Code | Meaning |
|------|---------|
| 0 | Clean — no threats detected |
| 1 | Threats detected |
| 2 | Error (file not found, parse failure, etc.) |

### Web App

The client-side web scanner runs entirely in your browser:

1. Open `web/index.html` (or the GitHub Pages deployment)
2. Drag and drop a `.safetensors`, `.pkl`, `.pickle`, `.bin`, or `.model` file
3. Results appear instantly — no file leaves your machine

### GitHub Action

Add `.github/workflows/scan-models.yml` to your repository:

```yaml
name: Scan Models

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo build --release -p neuroscan-cli
      - run: |
          mkdir -p sarif-results
          for file in $(git ls-files '*.safetensors' '*.pkl' '*.pickle' '*.bin' '*.model'); do
            ./target/release/neuroscan scan "$file" --format sarif --sarif_output "sarif-results/$(echo "$file" | tr '/' '_').sarif" || true
          done
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: neuroscan-results.sarif
```

Or use the included workflow in this repo — it auto-discovers model files, scans them, and uploads SARIF results to GitHub code scanning.

## SARIF Output

SARIF 2.1.0 format with:
- `rule_id` — the dangerous callable (e.g. `os.system`)
- `level` — `error` (critical/high), `warning` (medium), `note` (low)
- `message` — human-readable description
- `locations` — byte offset in the pickle file
- `partial_fingerprints` — rule ID, offset, and message for deduplication
- `security-severity` property — CVSS-style score (9.5 critical, 7.5 high, 5.0 medium, 2.5 low)

Example SARIF result:

```json
{
  "ruleId": "os.system",
  "level": "error",
  "message": { "text": "Dangerous import: os.system" },
  "locations": [{
    "physicalLocation": {
      "artifactLocation": { "uri": "model.pkl" },
      "region": { "byteOffset": 10 }
    }
  }]
}
```

## Known Limitations

- **Pickle-only analysis**: Currently scans pickle opcodes. Deep ML model weight inspection is out of scope.
- **WASM file size limit**: The web app reads pickle files up to 10MB in the browser. Larger files are truncated.
- **SafeTensors header only**: Only the header is parsed (first 64KB), not tensor data.
- **No network scanning**: Does not scan models downloaded from URLs — point it at local files only.

## Contributing

1. Fork the repo
2. Create a feature branch
3. Run `cargo test --workspace` and `cargo clippy --workspace -- -D warnings`
4. Submit a pull request


## Testing URL
https://ziauddin444.github.io/NeuroScan_Extended/

## License

MIT License
