# GitSecScan v2.0

GitSecScan is an enhanced CLI security scanner that analyzes code from URLs, GitHub repositories, and local files for security vulnerabilities. It provides comprehensive security analysis with customizable patterns, multiple output formats, and intelligent filtering options.

## Features

- **Multiple Input Sources**: URLs, GitHub repositories (owner/repo format), local files and directories
- **Enhanced Security Patterns**: 20+ security vulnerability patterns including code injection, RCE, and file inclusion
- **Flexible CLI Interface**: Rich command-line options for customization
- **Multiple Output Formats**: Text, JSON, and CSV reports
- **Smart Filtering**: Include/exclude file extensions, scan depth control
- **Progress Indicators**: Real-time scanning progress
- **Zero Dependencies**: Pure bash implementation (requires only curl/wget)

## Quick Start

### Installation
```bash
git clone https://github.com/yourusername/GitSecScan.git
cd GitSecScan
chmod +x gitsecscan.sh
```

### Basic Usage

**Scan a single file from URL:**
```bash
./gitsecscan.sh https://raw.githubusercontent.com/user/repo/main/file.js
```

**Scan a GitHub repository:**
```bash
./gitsecscan.sh facebook/react
```

**Scan local directory:**
```bash
./gitsecscan.sh ./src/
```

## CLI Options

```
USAGE:
    ./gitsecscan.sh [OPTIONS] [TARGET]

TARGETS:
    URL         Scan a single file from URL
    REPO        Scan a GitHub repository (format: owner/repo)
    FILE        Scan local file or directory

OPTIONS:
    -h, --help          Show this help message
    -v, --verbose       Enable verbose output
    -q, --quiet         Suppress non-error output
    -o, --output FILE   Save report to file
    -f, --format FMT    Output format: text|json|csv (default: text)
    -p, --patterns FILE Custom patterns file
    -d, --depth NUM     Scan depth for repos (default: 3)
    -i, --include EXT   Include file extensions (comma-separated)
    -e, --exclude EXT   Exclude file extensions (comma-separated)
    --no-color          Disable colored output
```

## Examples

### Repository Scanning
```bash
# Scan entire repository
./gitsecscan.sh facebook/react

# Scan with specific depth
./gitsecscan.sh -d 2 facebook/react

# Scan only JavaScript files
./gitsecscan.sh -i js,jsx facebook/react
```

### URL Scanning
```bash
# Basic URL scan
./gitsecscan.sh https://raw.githubusercontent.com/laravel/laravel/master/artisan

# Save JSON report
./gitsecscan.sh -f json -o report.json https://example.com/script.php
```

### Local Scanning
```bash
# Scan local directory
./gitsecscan.sh ./my-project/

# Scan specific file types
./gitsecscan.sh -i php,js,py ./src/

# Exclude test files
./gitsecscan.sh -e test,spec ./src/
```

### Advanced Usage
```bash
# Custom patterns file
./gitsecscan.sh -p custom-patterns.txt facebook/react

# Quiet mode with JSON output
./gitsecscan.sh -q -f json -o security-report.json ./src/

# Verbose scanning with CSV output
./gitsecscan.sh -v -f csv -o scan-results.csv https://github.com/user/repo
```

## Security Patterns

GitSecScan detects these security vulnerabilities:
- Code injection (eval, assert)
- Remote code execution (exec, system, shell_exec)
- File inclusion vulnerabilities
- Base64 encoded payloads
- Dynamic variable execution ($$)
- Unsafe PHP functions
- Unsafe file operations
- Deserialization vulnerabilities

## Custom Patterns

Create a custom patterns file to extend detection:
```
# custom-patterns.txt
malicious_function\s*\(
suspicious_pattern
backdoor_pattern
```

Use with:
```bash
./gitsecscan.sh -p custom-patterns.txt target
```

## Output Formats

### Text (default)
Human-readable colored output with file-by-file results.

### JSON
Machine-readable format for integration:
```json
{
  "scan": {
    "target": "facebook/react",
    "timestamp": "2024-01-15T10:30:00Z",
    "results": [...]
  }
}
```

### CSV
Spreadsheet-compatible format:
```csv
file,line,pattern,severity
file.js,42,eval,dangerous
```

## CI/CD Integration

```yaml
# GitHub Actions example
- name: Security Scan
  run: ./gitsecscan.sh -q -f json -o security-report.json ${{ github.repository }}

- name: Upload Security Report
  uses: actions/upload-artifact@v3
  with:
    name: security-report
    path: security-report.json
```

## Requirements

- Bash 4.0+
- curl or wget
- Git (for repository scanning)

## License

MIT License - see LICENSE file for details.