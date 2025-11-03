# ProbePoint Configuration Guide

This document describes all configuration options available in ProbePoint.

## Overview

ProbePoint can be configured through:
1. **Command-line arguments** (currently implemented)
2. **Configuration files** (reference for future implementation)
3. **Environment variables** (future feature)

The `config.example.json` file serves as a reference for all available configuration options.

## Configuration File Structure

```json
{
  "scanning": { ... },
  "service_detection": { ... },
  "plugins": { ... },
  "discovery": { ... },
  "reporting": { ... },
  "logging": { ... },
  "safety": { ... }
}
```

## Configuration Sections

### Scanning Configuration

Controls port scanning behavior and performance.

```json
{
  "scanning": {
    "default_ports": "1-1000",
    "common_ports": "21,22,23,25,53,80,110,143,443,445,3306,3389,5432,5900,8080,8443",
    "timeout_seconds": 3.0,
    "max_concurrent_scans": 100
  }
}
```

**Options:**

- `default_ports` (string): Default port range when not specified
  - Format: "1-1000" or "80,443,8080" or "80,443,8000-9000"
  - Default: "1-1000"
  - CLI equivalent: `--ports`

- `common_ports` (string): Predefined list of commonly used ports
  - Useful for quick scans of standard services
  - Can be referenced in CLI with `--ports common`

- `timeout_seconds` (float): Connection timeout for port scanning
  - Range: 0.5 - 30.0 seconds
  - Default: 3.0
  - Lower values = faster scans but may miss slow services

- `max_concurrent_scans` (integer): Maximum concurrent port scans
  - Range: 1 - 1000
  - Default: 100
  - Higher values = faster scans but more resource usage

### Service Detection Configuration

Controls service fingerprinting and banner grabbing.

```json
{
  "service_detection": {
    "banner_timeout_seconds": 3.0,
    "banner_max_bytes": 1024,
    "enable_http_fingerprinting": true
  }
}
```

**Options:**

- `banner_timeout_seconds` (float): Timeout for banner grabbing
  - Range: 1.0 - 10.0 seconds
  - Default: 3.0
  - Some services may take longer to send banners

- `banner_max_bytes` (integer): Maximum bytes to read from banner
  - Range: 256 - 4096 bytes
  - Default: 1024
  - Larger values capture more information but slower

- `enable_http_fingerprinting` (boolean): Enable HTTP-specific detection
  - Default: true
  - Sends HTTP requests to identify web servers

### Plugin Configuration

Controls plugin loading and execution.

```json
{
  "plugins": {
    "enabled": "all",
    "disabled_plugins": [],
    "plugin_timeout_seconds": 30.0,
    
    "http_headers": { ... },
    "default_credentials": { ... },
    "sqli_probe": { ... },
    "cve_check": { ... }
  }
}
```

**Global Plugin Options:**

- `enabled` (string): Which plugins to load
  - Values: "all", "none", or comma-separated plugin names
  - Default: "all"
  - CLI equivalent: `--plugins`

- `disabled_plugins` (array): List of plugins to explicitly disable
  - Example: ["cve_check", "default_credentials"]
  - Useful when using "all" but excluding specific plugins

- `plugin_timeout_seconds` (float): Maximum execution time per plugin
  - Range: 5.0 - 300.0 seconds
  - Default: 30.0
  - Prevents plugins from hanging indefinitely

#### HTTP Headers Plugin

```json
{
  "http_headers": {
    "enabled": true,
    "required_headers": {
      "X-Frame-Options": "medium",
      "X-Content-Type-Options": "low",
      "Content-Security-Policy": "medium",
      "Strict-Transport-Security": "high",
      "X-XSS-Protection": "low"
    }
  }
}
```

**Options:**

- `enabled` (boolean): Enable/disable this plugin
- `required_headers` (object): Headers to check and their severity levels
  - Severity values: "low", "medium", "high", "critical"
  - Add custom headers as needed

#### Default Credentials Plugin

```json
{
  "default_credentials": {
    "enabled": true,
    "max_attempts_per_service": 3,
    "attempt_delay_seconds": 1.0,
    "credentials": {
      "ssh": [["admin", "admin"], ["root", "root"]],
      "ftp": [["anonymous", ""], ["ftp", "ftp"]],
      "mysql": [["root", ""], ["root", "root"]]
    }
  }
}
```

**Options:**

- `enabled` (boolean): Enable/disable this plugin
- `max_attempts_per_service` (integer): Limit authentication attempts
  - Range: 1 - 10
  - Default: 3
  - Prevents account lockouts

- `attempt_delay_seconds` (float): Delay between attempts
  - Range: 0.5 - 5.0 seconds
  - Default: 1.0
  - Prevents triggering rate limits

- `credentials` (object): Service-specific credential lists
  - Format: [["username", "password"], ...]
  - Customize for your testing needs

#### SQL Injection Probe Plugin

```json
{
  "sqli_probe": {
    "enabled": true,
    "max_payloads_per_param": 5,
    "request_timeout_seconds": 10.0
  }
}
```

**Options:**

- `enabled` (boolean): Enable/disable this plugin
- `max_payloads_per_param` (integer): Limit test payloads
  - Range: 1 - 20
  - Default: 5
  - More payloads = better coverage but slower

- `request_timeout_seconds` (float): HTTP request timeout
  - Range: 5.0 - 30.0 seconds
  - Default: 10.0

#### CVE Check Plugin

```json
{
  "cve_check": {
    "enabled": true,
    "api_url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "cache_enabled": true,
    "cache_ttl_hours": 24,
    "max_cves_per_service": 10
  }
}
```

**Options:**

- `enabled` (boolean): Enable/disable this plugin
- `api_url` (string): CVE database API endpoint
  - Default: NVD API
  - Can use alternative CVE databases

- `cache_enabled` (boolean): Enable local CVE caching
  - Default: true
  - Reduces API calls and improves performance

- `cache_ttl_hours` (integer): Cache time-to-live
  - Range: 1 - 168 hours (1 week)
  - Default: 24
  - How long to keep cached CVE data

- `max_cves_per_service` (integer): Limit CVEs per service
  - Range: 1 - 50
  - Default: 10
  - Prevents overwhelming output

### Discovery Configuration

Controls host discovery behavior.

```json
{
  "discovery": {
    "icmp_enabled": true,
    "tcp_ping_ports": [80, 443, 22],
    "timeout_seconds": 2.0,
    "max_concurrent_pings": 50
  }
}
```

**Options:**

- `icmp_enabled` (boolean): Enable ICMP ping
  - Default: true
  - Requires elevated privileges on most systems
  - Falls back to TCP if unavailable

- `tcp_ping_ports` (array): Ports for TCP-based discovery
  - Default: [80, 443, 22]
  - Used when ICMP is unavailable or disabled

- `timeout_seconds` (float): Discovery timeout per host
  - Range: 0.5 - 10.0 seconds
  - Default: 2.0
  - Lower values = faster but may miss hosts

- `max_concurrent_pings` (integer): Concurrent discovery operations
  - Range: 1 - 500
  - Default: 50
  - Higher values = faster discovery of large ranges

### Reporting Configuration

Controls report generation and output.

```json
{
  "reporting": {
    "default_format": "json",
    "output_directory": "output",
    "include_metadata": true,
    "timestamp_format": "%Y%m%d_%H%M%S"
  }
}
```

**Options:**

- `default_format` (string): Default report format
  - Values: "json", "csv", "html"
  - Default: "json"
  - CLI equivalent: `--format`

- `output_directory` (string): Output directory path
  - Default: "output"
  - CLI equivalent: `--output`
  - Created automatically if doesn't exist

- `include_metadata` (boolean): Include scan metadata in reports
  - Default: true
  - Metadata includes: version, timestamp, duration, target

- `timestamp_format` (string): Filename timestamp format
  - Default: "%Y%m%d_%H%M%S" (e.g., 20251103_120000)
  - Python strftime format

### Logging Configuration

Controls logging behavior and output.

```json
{
  "logging": {
    "level": "INFO",
    "directory": "logs",
    "max_file_size_mb": 10,
    "backup_count": 5
  }
}
```

**Options:**

- `level` (string): Logging level
  - Values: "DEBUG", "INFO", "WARNING", "ERROR"
  - Default: "INFO"
  - CLI equivalent: `--log-level`

- `directory` (string): Log file directory
  - Default: "logs"
  - CLI equivalent: `--log-dir`
  - Created automatically if doesn't exist

- `max_file_size_mb` (integer): Maximum log file size
  - Range: 1 - 100 MB
  - Default: 10
  - Files rotate when this size is reached

- `backup_count` (integer): Number of backup log files
  - Range: 1 - 20
  - Default: 5
  - Older files are deleted when limit is reached

### Safety Configuration

Controls safety and legal confirmation requirements.

```json
{
  "safety": {
    "require_legal_confirmation": true,
    "localhost_bypass": true,
    "display_warning": true
  }
}
```

**Options:**

- `require_legal_confirmation` (boolean): Require --confirm-legal flag
  - Default: true
  - **IMPORTANT:** Should always be true for safety
  - Ensures explicit permission before scanning

- `localhost_bypass` (boolean): Allow localhost without confirmation
  - Default: true
  - Localhost scanning is generally safe
  - Remote targets still require confirmation

- `display_warning` (boolean): Display legal warning at startup
  - Default: true
  - Shows warning banner about authorized scanning
  - Reminds users of legal responsibilities

## Command-Line Arguments

Current CLI arguments and their configuration equivalents:

| CLI Argument | Configuration Path | Description |
|--------------|-------------------|-------------|
| `--ports` | `scanning.default_ports` | Port range to scan |
| `--confirm-legal` | `safety.require_legal_confirmation` | Legal confirmation flag |
| `--output` | `reporting.output_directory` | Output directory |
| `--format` | `reporting.default_format` | Report format |
| `--plugins` | `plugins.enabled` | Plugins to run |
| `--log-level` | `logging.level` | Logging level |
| `--log-dir` | `logging.directory` | Log directory |

## Environment Variables

Future support for environment variables:

```bash
# Example environment variables (not yet implemented)
export PROBEPOINT_CONFIG=/path/to/config.json
export PROBEPOINT_OUTPUT_DIR=./scans
export PROBEPOINT_LOG_LEVEL=DEBUG
export PROBEPOINT_PLUGINS=http_headers,default_credentials
```

## Configuration Precedence

When configuration file support is implemented, precedence will be:

1. **Command-line arguments** (highest priority)
2. **Environment variables**
3. **Configuration file**
4. **Built-in defaults** (lowest priority)

## Best Practices

### Performance Tuning

For faster scans:
```json
{
  "scanning": {
    "timeout_seconds": 1.0,
    "max_concurrent_scans": 200
  },
  "discovery": {
    "timeout_seconds": 1.0,
    "max_concurrent_pings": 100
  }
}
```

For more thorough scans:
```json
{
  "scanning": {
    "timeout_seconds": 5.0,
    "max_concurrent_scans": 50
  },
  "service_detection": {
    "banner_timeout_seconds": 5.0,
    "banner_max_bytes": 2048
  }
}
```

### Security Testing

For comprehensive security testing:
```json
{
  "plugins": {
    "enabled": "all",
    "plugin_timeout_seconds": 60.0,
    "sqli_probe": {
      "max_payloads_per_param": 10
    },
    "cve_check": {
      "enabled": true,
      "max_cves_per_service": 20
    }
  }
}
```

For quick security checks:
```json
{
  "plugins": {
    "enabled": "http_headers,default_credentials",
    "plugin_timeout_seconds": 15.0
  }
}
```

### Production Scanning

**WARNING:** Always ensure you have explicit permission before scanning production systems.

```json
{
  "safety": {
    "require_legal_confirmation": true,
    "localhost_bypass": false,
    "display_warning": true
  },
  "scanning": {
    "timeout_seconds": 3.0,
    "max_concurrent_scans": 50
  },
  "plugins": {
    "disabled_plugins": ["default_credentials", "sqli_probe"]
  }
}
```

## Examples

### Example 1: Quick Localhost Scan

```bash
probepoint scan 127.0.0.1 --ports 80,443,8080 --format html
```

Configuration equivalent:
```json
{
  "scanning": {"default_ports": "80,443,8080"},
  "reporting": {"default_format": "html"}
}
```

### Example 2: Network Discovery

```bash
probepoint discover 192.168.1.0/24 --confirm-legal --output ./network-scan
```

Configuration equivalent:
```json
{
  "discovery": {
    "icmp_enabled": true,
    "tcp_ping_ports": [80, 443, 22]
  },
  "reporting": {"output_directory": "./network-scan"}
}
```

### Example 3: Security Audit

```bash
probepoint scan 192.168.1.100 --confirm-legal --ports 1-65535 --format html
```

Configuration equivalent:
```json
{
  "scanning": {
    "default_ports": "1-65535",
    "timeout_seconds": 2.0,
    "max_concurrent_scans": 200
  },
  "plugins": {"enabled": "all"},
  "reporting": {"default_format": "html"}
}
```

## Troubleshooting

### Scans are too slow

- Reduce `timeout_seconds`
- Increase `max_concurrent_scans`
- Scan fewer ports
- Disable slow plugins (e.g., CVE check)

### Missing services

- Increase `timeout_seconds`
- Increase `banner_timeout_seconds`
- Check network connectivity
- Verify services are actually running

### Too many false positives

- Review plugin configurations
- Adjust severity thresholds
- Disable overly sensitive plugins
- Customize credential lists

### Permission errors

- Run with elevated privileges for ICMP
- Check file system permissions for output directory
- Verify network access to targets

## Future Enhancements

Planned configuration features:

- [ ] Configuration file loading from `~/.probepoint/config.json`
- [ ] Project-specific configuration files
- [ ] Environment variable support
- [ ] Configuration validation and schema
- [ ] Configuration profiles (fast, thorough, stealth, etc.)
- [ ] Plugin-specific configuration files
- [ ] Dynamic configuration reloading

---

For more information, see:
- [README.md](README.md) - Main documentation
- [PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md) - Plugin development guide
- [examples/README.md](examples/README.md) - Usage examples
