# ProbePoint

**A lightweight, modular vulnerability scanner for ethical security testing**

ProbePoint is designed for authorized security testing of systems and web applications. Built with Python's asyncio for high performance, it features a plugin-based architecture that makes it easy to extend with custom security checks.

## ⚠️ Legal Notice

**ProbePoint is designed for AUTHORIZED security testing only.**

You MUST have explicit written permission to scan any target system. Unauthorized scanning may be illegal in your jurisdiction. By using this tool, you agree to:
- Only scan systems you own or have explicit permission to test
- Comply with all applicable laws and regulations
- Accept full responsibility for your actions

## Features

- **Asynchronous Port Scanning**: Fast, concurrent TCP port scanning
- **Service Detection**: Banner grabbing and protocol fingerprinting for common services
- **Plugin System**: Extensible architecture for custom security checks
- **Multiple Report Formats**: JSON, CSV, and HTML output
- **Host Discovery**: ICMP and TCP-based network discovery
- **Built-in Security Checks**:
  - HTTP security headers analysis
  - Default credential testing
  - Basic SQL injection probes
  - CVE matching for known vulnerabilities
- **Safety Controls**: Explicit confirmation required for remote target scanning
- **Developer-Friendly**: Clear APIs, comprehensive error handling, and good documentation

## Installation

### Prerequisites

- Python 3.8 or higher
- pip package manager

### Install from Source

```bash
# Clone the repository
git clone https://github.com/yourusername/probepoint.git
cd probepoint

# Create a virtual environment (recommended)
python -m venv .venv

# Activate virtual environment
# On Windows:
.venv\Scripts\activate
# On Linux/Mac:
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Install ProbePoint in development mode
pip install -e .
```

### Verify Installation

```bash
probepoint --version
```

## Quick Start

### 1. Scan Localhost

The simplest way to get started is scanning your local machine (no legal confirmation needed):

```bash
probepoint scan 127.0.0.1
```

This will:
- Scan ports 1-1000 (default range)
- Detect services on open ports
- Run all security check plugins
- Generate a JSON report in the `output/` directory

### 2. Scan Specific Ports

```bash
probepoint scan 127.0.0.1 --ports 80,443,8080
```

### 3. Generate HTML Report

```bash
probepoint scan 127.0.0.1 --format html
```

### 4. Scan Remote Host (Requires Legal Confirmation)

```bash
probepoint scan 192.168.1.100 --confirm-legal --ports 1-1000
```

## Usage

ProbePoint provides four main subcommands:

### `discover` - Host Discovery

Discover reachable hosts on your network using ICMP and TCP ping.

```bash
# Discover single host
probepoint discover 127.0.0.1

# Discover IP range
probepoint discover 192.168.1.1-192.168.1.10 --confirm-legal

# Discover CIDR range
probepoint discover 192.168.1.0/24 --confirm-legal

# Multiple targets
probepoint discover 192.168.1.1 192.168.1.10-192.168.1.20 --confirm-legal
```

**Options:**
- `--confirm-legal`: Required for remote hosts
- `--output DIR`: Output directory for results (default: `output`)

### `scan` - Port Scanning and Service Detection

Perform comprehensive port scanning, service detection, and security checks.

```bash
# Basic scan
probepoint scan 127.0.0.1

# Scan specific ports
probepoint scan 127.0.0.1 --ports 80,443,8080

# Scan port range
probepoint scan 127.0.0.1 --ports 1-1000

# Mixed port specification
probepoint scan 127.0.0.1 --ports 80,443,8000-9000

# Remote host with HTML report
probepoint scan 192.168.1.100 --confirm-legal --format html
```

**Options:**
- `--ports RANGE`: Port specification (default: `1-1000`)
- `--confirm-legal`: Required for remote hosts
- `--output DIR`: Output directory (default: `output`)
- `--format FORMAT`: Report format: `json`, `csv`, or `html` (default: `json`)

### `check` - Run Security Checks Only

Run security check plugins without performing a full port scan.

```bash
# Check specific ports
probepoint check 127.0.0.1 --ports 80,443,8080

# Run specific plugins
probepoint check 127.0.0.1 --ports 80,443 --plugins http_headers

# Use previous scan results
probepoint check 127.0.0.1 --scan-file output/scan_20251103_120000.json

# Remote host check
probepoint check 192.168.1.100 --ports 80,443 --confirm-legal
```

**Options:**
- `--ports PORTS`: Comma-separated list of ports to check
- `--scan-file FILE`: Path to previous scan results JSON file
- `--plugins PLUGINS`: Comma-separated plugin names or `all` (default: `all`)
- `--confirm-legal`: Required for remote hosts
- `--output DIR`: Output directory (default: `output`)
- `--format FORMAT`: Report format (default: `json`)

### `report` - Generate Reports from Scan Results

Convert existing scan results to different report formats.

```bash
# Generate JSON report
probepoint report output/scan_20251103_120000.json

# Generate HTML report
probepoint report output/scan_20251103_120000.json --format html

# Generate CSV report with custom output
probepoint report output/scan_20251103_120000.json --format csv --output ./reports
```

**Options:**
- `--format FORMAT`: Report format: `json`, `csv`, or `html` (default: `json`)
- `--output DIR`: Output directory (default: `output`)

## Built-in Plugins

ProbePoint includes several security check plugins:

### HTTP Security Headers
Checks for missing HTTP security headers:
- X-Frame-Options
- X-Content-Type-Options
- Content-Security-Policy
- Strict-Transport-Security
- X-XSS-Protection

### Default Credentials
Tests for default/common credentials on services:
- SSH
- FTP
- MySQL
- HTTP Basic Authentication

### Simple SQL Injection
Performs non-destructive SQL injection probes on HTTP parameters to detect potential vulnerabilities.

### CVE Matching
Matches detected service versions against CVE databases to identify known vulnerabilities.

## Output Formats

### JSON
Structured data format ideal for automation and integration:
```json
{
  "metadata": {
    "probepoint_version": "0.1.0",
    "scan_time": "2025-11-03T10:30:00",
    "target": "127.0.0.1"
  },
  "open_ports": [22, 80, 443],
  "services": {...},
  "findings": [...]
}
```

### CSV
Tabular format for spreadsheet analysis:
```csv
plugin,port,severity,title,description,remediation
HTTP Security Headers,80,medium,Missing X-Frame-Options Header,...
```

### HTML
Human-readable report with styling and severity color coding.

## Safety Controls

ProbePoint implements several safety mechanisms:

1. **Legal Warning**: Displayed at startup for every command
2. **Explicit Confirmation**: `--confirm-legal` flag required for remote targets
3. **Localhost Exception**: Scanning 127.0.0.1/localhost never requires confirmation
4. **Non-Destructive Checks**: All security checks are read-only
5. **Rate Limiting**: Authentication attempts are limited to prevent lockouts
6. **Timeouts**: All network operations have timeout limits

## Extending ProbePoint

ProbePoint is designed to be easily extended with custom plugins. See [PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md) for a comprehensive guide on creating your own security check plugins.

## Project Structure

```
probepoint/
├── probepoint/
│   ├── cli.py              # Command-line interface
│   ├── engine.py           # Scanner engine and orchestration
│   ├── plugins/            # Security check plugins
│   │   ├── base.py         # Base plugin class
│   │   ├── http_headers.py
│   │   ├── default_creds.py
│   │   ├── simple_sqli.py
│   │   └── cve_check.py
│   ├── reporters/          # Report generators
│   │   ├── json_reporter.py
│   │   ├── csv_reporter.py
│   │   └── html_reporter.py
│   └── utils/              # Utility modules
│       ├── network.py      # Port scanning and banner grabbing
│       ├── service_detection.py
│       ├── discovery.py    # Host discovery
│       └── cve_matcher.py  # CVE database integration
├── templates/              # HTML report templates
├── examples/               # Example scripts and usage
├── tests/                  # Test suite
├── README.md
├── PLUGIN_DEVELOPMENT.md
├── requirements.txt
└── setup.py
```

## Configuration

ProbePoint can be configured through command-line arguments. See [CONFIGURATION.md](CONFIGURATION.md) for a comprehensive guide on all available configuration options.

A sample configuration file is provided at `config.example.json` that documents all available settings including:
- Scanning parameters (timeouts, port ranges, concurrency)
- Service detection options
- Plugin-specific settings
- Discovery configuration
- Reporting preferences
- Logging configuration
- Safety controls

## Demo Environment

ProbePoint includes a Docker-based demo environment with intentionally vulnerable services for testing and learning. See [demo-data/README.md](demo-data/README.md) for details.

Quick start with demo environment:

```bash
# Start demo services
docker-compose -f docker-compose.demo.yml up -d

# Scan the demo environment
probepoint scan 127.0.0.1 --ports 8080,8081,8082,8083,3306,5432

# Stop demo services
docker-compose -f docker-compose.demo.yml down
```

The demo environment includes:
- Web servers (Nginx, Apache, Python HTTP)
- Databases (MySQL, PostgreSQL)
- FTP server
- Vulnerable web application (DVWA)

## Examples

See the [examples/](examples/) directory for sample scripts and usage patterns:
- `scan_localhost.sh` - Shell script demonstrating basic localhost scanning
- `scan_localhost.py` - Basic localhost scanning (Python)
- `scan_network.py` - Network range scanning
- `custom_plugin_example.py` - Creating custom plugins
- `report_generation.py` - Working with different report formats

Quick example:

```bash
# Make the script executable
chmod +x examples/scan_localhost.sh

# Run the example
./examples/scan_localhost.sh
```

## Development

### Running Tests

```bash
# Install development dependencies
pip install -r requirements.txt

# Run tests
pytest tests/

# Run with coverage
pytest --cov=probepoint tests/
```

### Code Style

ProbePoint follows PEP 8 style guidelines. Format code with:

```bash
black probepoint/
flake8 probepoint/
```

## Troubleshooting

### Permission Denied Errors

Some operations (like ICMP ping) require elevated privileges:

```bash
# Windows (run as Administrator)
probepoint discover 192.168.1.0/24 --confirm-legal

# Linux/Mac
sudo probepoint discover 192.168.1.0/24 --confirm-legal
```

### Connection Timeouts

If scans are timing out:
- Check network connectivity
- Verify target is reachable
- Try scanning fewer ports
- Increase timeout values in configuration

### No Plugins Loaded

If plugins aren't loading:
- Verify plugins directory exists
- Check plugin files inherit from `BasePlugin`
- Review logs for import errors

## Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Make your changes with tests
4. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Disclaimer

This tool is provided for educational and authorized security testing purposes only. The authors and contributors are not responsible for any misuse or damage caused by this tool. Always ensure you have explicit permission before scanning any systems you do not own.

## Documentation

- **[README.md](README.md)** - Main documentation (this file)
- **[CONFIGURATION.md](CONFIGURATION.md)** - Configuration guide and options
- **[PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md)** - Plugin development guide
- **[examples/README.md](examples/README.md)** - Usage examples and patterns
- **[demo-data/README.md](demo-data/README.md)** - Demo environment setup

## Support

- **Issues**: Report bugs and request features on GitHub Issues
- **Documentation**: See documentation links above
- **Examples**: Check the [examples/](examples/) directory for usage patterns

## Acknowledgments

ProbePoint was built as a learning project and portfolio demonstration of:
- Asynchronous Python programming
- Security tool development
- Plugin architecture design
- CLI application development with Click

---

**Remember: Only scan systems you have explicit permission to test!**
