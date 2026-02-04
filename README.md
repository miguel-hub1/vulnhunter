# VulnHunter

AI-powered vulnerability detection and patching framework for Python codebases.

## Features

- **Multi-Category Detection**: SQL injection, command injection, hardcoded secrets, insecure configurations, code quality issues
- **LLM Integration**: Deep analysis using OpenAI or Anthropic APIs
- **Auto-Patching**: Generate security fixes with LLM-powered patch generation
- **Multiple Output Formats**: JSON, Markdown, and HTML reports
- **CLI Interface**: Easy-to-use command-line tool

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/vulnhunter.git
cd vulnhunter

# Install in development mode
pip install -e .

# Or install with development dependencies
pip install -e ".[dev]"
```

## Quick Start

### Basic Scan

```bash
# Scan a directory
vulnhunter scan ./my-project

# Scan a single file
vulnhunter scan ./app.py
```

### Output Formats

```bash
# JSON output
vulnhunter scan ./src --format json --output report.json

# HTML report
vulnhunter scan ./src --format html --output report.html

# Markdown (default)
vulnhunter scan ./src --output report.md
```

### Generate Patches

```bash
# Scan and generate patches (requires API key)
vulnhunter scan ./src --patch --llm

# Generate patches only
vulnhunter patch ./src --output patches.diff
```

### Configuration

Initialize configuration:

```bash
vulnhunter init
```

Edit `.env` to add your API keys:

```env
OPENAI_API_KEY=your-openai-key
# or
ANTHROPIC_API_KEY=your-anthropic-key
```

## Vulnerability Types

VulnHunter detects the following vulnerability categories:

### Injection (`injection`)
- Command injection (os.system, subprocess with shell=True)
- SQL injection (string formatting in queries)
- Code injection (eval, exec)

### Secrets (`secrets`)
- Hardcoded API keys (AWS, OpenAI, GitHub, etc.)
- Hardcoded passwords
- Private keys in code
- Database URLs with credentials

### Insecure Configuration (`insecure_config`)
- Debug mode enabled
- Weak cryptography (MD5, SHA1, DES)
- SSL verification disabled
- Permissive CORS settings
- Hardcoded secret keys

### Code Quality (`code_quality`)
- Unsafe deserialization (pickle, yaml.load)
- Path traversal vulnerabilities
- SSRF vulnerabilities
- XML parsing without XXE protection
- Assert statements for security checks
- Insecure random for security purposes

## CLI Commands

### `vulnhunter scan`

Scan files or directories for vulnerabilities.

```
Options:
  -o, --output PATH      Output file path for the report
  -f, --format TEXT      Output format: json, markdown, html
  --patch / --no-patch   Generate security patches
  --vuln-types TEXT      Comma-separated vulnerability types to scan
  --exclude TEXT         Comma-separated directories to exclude
  --llm / --no-llm       Use LLM for deep analysis
  --provider TEXT        LLM provider: openai, anthropic
  -v, --verbose          Enable verbose output
  -q, --quiet            Suppress output except errors
```

### `vulnhunter patch`

Generate security patches for vulnerabilities.

```
Options:
  -o, --output PATH      Output file for patches
  --apply / --no-apply   Apply patches directly (use with caution)
  --provider TEXT        LLM provider: openai, anthropic
```

### `vulnhunter detectors`

List available vulnerability detectors.

### `vulnhunter init`

Initialize configuration in current directory.

## Programmatic Usage

```python
import asyncio
from vulnhunter import Scanner, Config

# Create configuration
config = Config.from_env()

# Create scanner
scanner = Scanner(config=config)

# Scan a directory
result = asyncio.run(scanner.scan_async("./my-project"))

# Process results
print(f"Found {result.stats.vulnerabilities_found} vulnerabilities")

for vuln in result.vulnerabilities:
    print(f"[{vuln.severity.value}] {vuln.title}")
    print(f"  File: {vuln.file_path}:{vuln.line_number}")
    print(f"  {vuln.description}")
```

### Generate Reports

```python
from vulnhunter.reports import ReportGenerator
from vulnhunter.config import OutputFormat

report_gen = ReportGenerator()

# Generate JSON report
json_report = report_gen.generate(result, format=OutputFormat.JSON)

# Generate HTML report
html_report = report_gen.generate(result, format=OutputFormat.HTML)
```

### Generate Patches

```python
from vulnhunter.core import Patcher

patcher = Patcher(config=config)

# Generate patches for all vulnerabilities
patches = asyncio.run(patcher.generate_patches(result.vulnerabilities))

for patch in patches:
    if patch.is_valid:
        print(f"Patch for: {patch.vulnerability.title}")
        print(patch.diff)
```

## Running Tests

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run with coverage
pytest --cov=vulnhunter
```

## Project Structure

```
vulnhunter/
├── vulnhunter/
│   ├── __init__.py
│   ├── cli.py              # CLI interface
│   ├── config.py           # Configuration management
│   ├── core/
│   │   ├── scanner.py      # Main scanning orchestrator
│   │   ├── analyzer.py     # LLM-powered analysis
│   │   └── patcher.py      # Auto-patch generation
│   ├── detectors/
│   │   ├── base.py         # Base detector interface
│   │   ├── injection.py    # Injection vulnerabilities
│   │   ├── secrets.py      # Hardcoded secrets
│   │   ├── insecure_config.py
│   │   └── code_quality.py
│   ├── llm/
│   │   ├── client.py       # LLM API abstraction
│   │   ├── prompts.py      # Security analysis prompts
│   │   └── providers/
│   └── reports/
│       └── generator.py    # Report generation
├── tests/
│   ├── fixtures/           # Vulnerable code samples
│   └── test_*.py
└── pyproject.toml
```

## Security Considerations

- **For authorized internal testing only** - Do not use on systems you don't own
- API keys are stored in environment variables, never in code
- No network scanning or exploitation capabilities
- Patches are suggestions and require human review before applying
- False positives may occur - always validate findings manually

## License

MIT License
