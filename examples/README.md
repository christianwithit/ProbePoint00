# ProbePoint Examples

This directory contains example scripts and usage patterns for ProbePoint.

## Examples Overview

- **scan_localhost.sh** - Shell script demonstrating basic localhost scanning
- **scan_localhost.py** - Basic localhost scanning example (Python)
- **scan_network.py** - Network range scanning with discovery
- **custom_plugin_example.py** - Creating and using custom plugins
- **report_generation.py** - Working with different report formats

## Configuration

ProbePoint can be configured using a JSON configuration file. See `config.example.json` in the root directory for all available options.

### Configuration Options

The example configuration includes settings for:

- **Scanning**: Port ranges, timeouts, concurrency limits
- **Service Detection**: Banner grabbing timeouts and options
- **Plugins**: Enable/disable plugins, plugin-specific settings
- **Discovery**: ICMP/TCP ping configuration
- **Reporting**: Output formats and directories
- **Logging**: Log levels and file management
- **Safety**: Legal confirmation requirements

### Using Configuration Files

While ProbePoint currently uses command-line arguments, the configuration file serves as documentation for available options and can be used as a reference for future configuration file support.

## Running Examples

All examples assume ProbePoint is installed and available in your Python environment.

### Prerequisites

```bash
# Install ProbePoint
pip install -e .

# Or ensure it's in your PYTHONPATH
export PYTHONPATH="${PYTHONPATH}:/path/to/probepoint"
```

### Quick Start - Shell Script

The easiest way to get started is with the shell script:

```bash
# Make the script executable (Linux/Mac)
chmod +x examples/scan_localhost.sh

# Run the script
./examples/scan_localhost.sh
```

This script demonstrates:
- Scanning common ports on localhost
- Extended port range scanning
- Running security checks
- Generating reports in different formats

### Basic Usage - Python

```bash
# Run an example script
python examples/scan_localhost.py

# Run with Python module syntax
python -m examples.scan_localhost
```

## Example 1: Scan Localhost (Shell Script)

The simplest example - scan your local machine using the shell script:

```bash
# Make executable (first time only)
chmod +x examples/scan_localhost.sh

# Run the script
./examples/scan_localhost.sh
```

This demonstrates:
- Scanning common ports (80, 443, 8080, etc.)
- Extended port range scanning (1-1000)
- Running security checks on web ports
- Generating reports in JSON, HTML, and CSV formats

### Example 1b: Scan Localhost (Python)

Alternatively, use the Python script:

```bash
python examples/scan_localhost.py
```

This demonstrates:
- Basic port scanning
- Service detection
- Plugin execution
- Report generation

## Example 2: Network Scanning

Discover and scan multiple hosts on your network:

```bash
# Edit the script to set your network range
python examples/scan_network.py
```

This demonstrates:
- Host discovery
- Batch scanning
- Result aggregation
- Network-wide reporting

## Example 3: Custom Plugin

Learn how to create and use custom plugins:

```bash
python examples/custom_plugin_example.py
```

This demonstrates:
- Plugin development
- Plugin registration
- Custom security checks
- Finding generation

## Example 4: Automated Scanning

Set up automated scanning workflows:

```bash
python examples/automated_scanning.py
```

This demonstrates:
- Scheduled scanning
- Result comparison
- Change detection
- Alert generation

## Example 5: Report Generation

Work with different report formats:

```bash
python examples/report_generation.py
```

This demonstrates:
- Loading scan results
- Generating multiple formats
- Custom report templates
- Report customization

## Safety Reminder

All examples that scan remote hosts include the `--confirm-legal` flag. Remember:

- Only scan systems you own or have explicit permission to test
- Unauthorized scanning may be illegal
- Always comply with applicable laws and regulations

## Command-Line Usage Examples

Here are some common command-line usage patterns:

### Basic Scanning

```bash
# Scan localhost on common ports
probepoint scan 127.0.0.1 --ports 80,443,8080

# Scan specific port range
probepoint scan 127.0.0.1 --ports 1-1000

# Scan with HTML report
probepoint scan 127.0.0.1 --ports 1-1000 --format html
```

### Discovery

```bash
# Discover hosts on local network (requires --confirm-legal for remote)
probepoint discover 192.168.1.0/24 --confirm-legal

# Discover specific IP range
probepoint discover 192.168.1.1-192.168.1.50 --confirm-legal
```

### Security Checks

```bash
# Run security checks on specific ports
probepoint check 127.0.0.1 --ports 80,443,8080

# Run specific plugins only
probepoint check 127.0.0.1 --ports 80 --plugins http_headers

# Use previous scan results
probepoint check 127.0.0.1 --scan-file output/scan_20251103_120000.json
```

### Report Generation

```bash
# Generate HTML report from previous scan
probepoint report output/scan_20251103_120000.json --format html

# Generate CSV report
probepoint report output/scan_20251103_120000.json --format csv
```

## Customizing Examples

Feel free to modify these examples for your needs:

1. Copy an example script
2. Modify target IPs, ports, or plugins
3. Add your own logic
4. Run and test

### Configuration Customization

To customize ProbePoint behavior:

1. Copy `config.example.json` to `config.json`
2. Modify settings as needed
3. Reference the configuration for your custom scripts
4. Use the settings in your automation workflows

## Contributing Examples

Have a useful example? Contribute it:

1. Create a new example script
2. Add documentation
3. Test thoroughly
4. Submit a pull request

---

**Remember: Only scan systems you have explicit permission to test!**
