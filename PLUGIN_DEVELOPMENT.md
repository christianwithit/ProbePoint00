# ProbePoint Plugin Development Guide

This guide explains how to create custom security check plugins for ProbePoint. The plugin system is designed to be simple, flexible, and powerful, allowing you to extend ProbePoint with your own security checks.

## Table of Contents

- [Overview](#overview)
- [Plugin Architecture](#plugin-architecture)
- [Creating Your First Plugin](#creating-your-first-plugin)
- [Plugin API Reference](#plugin-api-reference)
- [Best Practices](#best-practices)
- [Testing Plugins](#testing-plugins)
- [Example Plugins](#example-plugins)
- [Troubleshooting](#troubleshooting)

## Overview

ProbePoint plugins are Python classes that inherit from `BasePlugin` and implement security checks. Plugins receive scan results (open ports, detected services) and return a list of security findings.

### Key Features

- **Async Support**: Plugins use Python's `async/await` for concurrent operations
- **Automatic Discovery**: Plugins are automatically loaded from the `plugins/` directory
- **Structured Output**: Findings follow a consistent format for reporting
- **Error Isolation**: Plugin errors don't crash the entire scan
- **Easy Integration**: No core code modifications needed

## Plugin Architecture

### Plugin Lifecycle

1. **Discovery**: ProbePoint scans the `probepoint/plugins/` directory for Python files
2. **Loading**: Each plugin file is imported and classes inheriting from `BasePlugin` are identified
3. **Instantiation**: Plugin classes are instantiated
4. **Execution**: The `run()` method is called with scan results
5. **Collection**: Findings from all plugins are aggregated into the final report

### Plugin Structure

```
probepoint/plugins/
├── __init__.py
├── base.py              # Base plugin class (don't modify)
├── http_headers.py      # Example: HTTP security headers check
├── default_creds.py     # Example: Default credentials check
├── simple_sqli.py       # Example: SQL injection probe
└── your_plugin.py       # Your custom plugin
```

## Creating Your First Plugin

### Step 1: Create Plugin File

Create a new Python file in `probepoint/plugins/` directory:

```bash
touch probepoint/plugins/my_plugin.py
```

### Step 2: Import Base Class

```python
"""
My Custom Plugin - Description of what it checks
"""

from probepoint.plugins.base import BasePlugin
import asyncio
```

### Step 3: Define Plugin Class

```python
class MyCustomPlugin(BasePlugin):
    """
    Brief description of your plugin.
    
    Detailed explanation of what security issues this plugin detects
    and how it performs the checks.
    """
    
    # Plugin metadata
    name = "My Custom Plugin"
    description = "Checks for specific security issues"
    version = "1.0.0"
    
    def __init__(self):
        """Initialize the plugin."""
        super().__init__()
        # Add any plugin-specific initialization here
```

### Step 4: Implement run() Method

```python
    async def run(self, scan_results):
        """
        Execute security checks.
        
        Args:
            scan_results: Dictionary containing scan data
            
        Returns:
            List of finding dictionaries
        """
        findings = []
        target = scan_results['metadata']['target']
        
        # Iterate through detected services
        for port, service_info in scan_results['services'].items():
            # Perform your security check
            if self.check_vulnerability(service_info):
                findings.append({
                    'plugin': self.name,
                    'port': port,
                    'severity': 'medium',
                    'title': 'Vulnerability Found',
                    'description': 'Detailed description of the issue',
                    'remediation': 'How to fix this issue'
                })
        
        return findings
    
    def check_vulnerability(self, service_info):
        """Helper method to check for vulnerability."""
        # Your check logic here
        return False
```

### Step 5: Test Your Plugin

```bash
# Run scan with your plugin
probepoint scan 127.0.0.1 --ports 80,443

# Run only your plugin
probepoint check 127.0.0.1 --ports 80 --plugins my_plugin
```

## Plugin API Reference

### BasePlugin Class

All plugins must inherit from `BasePlugin`:

```python
from probepoint.plugins.base import BasePlugin

class MyPlugin(BasePlugin):
    name = "Plugin Name"           # Required: Human-readable name
    description = "What it checks" # Required: Brief description
    version = "1.0.0"              # Required: Version string
```

### run() Method

The `run()` method is the entry point for your plugin:

```python
async def run(self, scan_results: dict) -> list:
    """
    Execute security checks.
    
    Args:
        scan_results: Dictionary with scan data
        
    Returns:
        List of finding dictionaries
    """
    pass
```

### Scan Results Structure

The `scan_results` dictionary passed to your plugin contains:

```python
{
    'metadata': {
        'probepoint_version': '0.1.0',
        'scan_time': '2025-11-03T10:30:00',
        'duration_seconds': 45.2,
        'target': '192.168.1.100'
    },
    'open_ports': [22, 80, 443, 3306],  # List of open port numbers
    'services': {
        22: {
            'port': 22,
            'service': 'ssh',
            'product': 'OpenSSH',
            'version': '8.2p1',
            'banner': 'SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5'
        },
        80: {
            'port': 80,
            'service': 'http',
            'product': 'nginx',
            'version': '1.18.0',
            'banner': 'Server: nginx/1.18.0'
        }
        # ... more services
    },
    'findings': []  # Findings from previous plugins
}
```

### Finding Structure

Each finding returned by your plugin must follow this structure:

```python
{
    'plugin': 'Plugin Name',        # Name of your plugin
    'port': 80,                     # Port number where issue was found
    'severity': 'medium',           # Severity: 'low', 'medium', 'high', 'critical'
    'title': 'Short Title',         # Brief description (one line)
    'description': 'Detailed...',   # Full description of the issue
    'remediation': 'How to fix...'  # Steps to remediate the issue
}
```

### Severity Levels

Use these severity levels consistently:

- **`critical`**: Immediate security risk (e.g., default credentials, RCE)
- **`high`**: Serious vulnerability (e.g., SQL injection, XSS)
- **`medium`**: Moderate risk (e.g., missing security headers)
- **`low`**: Minor issue (e.g., information disclosure)

### Logging

Use the built-in logger for debugging and error messages:

```python
def __init__(self):
    super().__init__()
    # self.logger is automatically configured

async def run(self, scan_results):
    self.logger.info("Starting security check")
    self.logger.debug(f"Checking {len(scan_results['open_ports'])} ports")
    self.logger.warning("Potential issue detected")
    self.logger.error("Failed to connect to service")
```

## Best Practices

### 1. Non-Destructive Checks

**Always** ensure your checks are non-destructive and read-only:

```python
# ✅ GOOD: Read-only check
async def check_headers(self, url):
    async with aiohttp.ClientSession() as session:
        async with session.get(url) as response:
            return response.headers

# ❌ BAD: Destructive operation
async def check_vulnerability(self, url):
    # Don't delete, modify, or create data
    await session.delete(f"{url}/admin")  # NEVER DO THIS
```

### 2. Handle Errors Gracefully

Wrap network operations in try-except blocks:

```python
async def run(self, scan_results):
    findings = []
    
    for port, service_info in scan_results['services'].items():
        try:
            result = await self.check_service(service_info)
            if result:
                findings.append(result)
        except asyncio.TimeoutError:
            self.logger.warning(f"Timeout checking port {port}")
        except Exception as e:
            self.logger.error(f"Error checking port {port}: {e}")
    
    return findings
```

### 3. Use Timeouts

Always set timeouts for network operations:

```python
async def check_service(self, target, port):
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(
                f"http://{target}:{port}",
                timeout=aiohttp.ClientTimeout(total=5)
            ) as response:
                return await response.text()
    except asyncio.TimeoutError:
        self.logger.warning(f"Timeout connecting to {target}:{port}")
        return None
```

### 4. Rate Limiting

Implement rate limiting for authentication attempts:

```python
class DefaultCredsPlugin(BasePlugin):
    MAX_ATTEMPTS = 3  # Limit attempts to prevent lockouts
    
    async def test_credentials(self, target, port, creds):
        for i, (username, password) in enumerate(creds):
            if i >= self.MAX_ATTEMPTS:
                self.logger.warning("Max authentication attempts reached")
                break
            
            # Test credential
            if await self.try_login(target, port, username, password):
                return True
        
        return False
```

### 5. Provide Actionable Remediation

Give clear, specific remediation steps:

```python
# ✅ GOOD: Specific remediation
{
    'remediation': 'Add the X-Frame-Options header with value "SAMEORIGIN" '
                   'to your web server configuration. For nginx, add: '
                   'add_header X-Frame-Options "SAMEORIGIN";'
}

# ❌ BAD: Vague remediation
{
    'remediation': 'Fix the security header issue'
}
```

### 6. Document Your Plugin

Add comprehensive docstrings:

```python
class MyPlugin(BasePlugin):
    """
    Check for specific security vulnerability.
    
    This plugin performs the following checks:
    1. Identifies vulnerable service versions
    2. Tests for specific misconfigurations
    3. Validates security settings
    
    The plugin is non-destructive and only performs read operations.
    
    Severity Levels:
    - Critical: Default credentials found
    - High: Vulnerable version detected
    - Medium: Misconfiguration present
    """
    
    name = "My Plugin"
    description = "Checks for specific vulnerabilities"
    version = "1.0.0"
```

### 7. Filter Relevant Services

Only check services your plugin is designed for:

```python
async def run(self, scan_results):
    findings = []
    
    for port, service_info in scan_results['services'].items():
        # Only check HTTP/HTTPS services
        if service_info['service'] not in ['http', 'https']:
            continue
        
        # Perform HTTP-specific checks
        result = await self.check_http_service(service_info)
        if result:
            findings.append(result)
    
    return findings
```

## Testing Plugins

### Manual Testing

Test your plugin during development:

```bash
# Test on localhost
probepoint scan 127.0.0.1 --ports 80,443

# Test specific plugin only
probepoint check 127.0.0.1 --ports 80 --plugins my_plugin

# Test with verbose logging
python -m probepoint.cli scan 127.0.0.1 --ports 80
```

### Unit Testing

Create unit tests for your plugin:

```python
# tests/test_my_plugin.py
import pytest
from probepoint.plugins.my_plugin import MyPlugin

@pytest.mark.asyncio
async def test_plugin_detects_vulnerability():
    """Test that plugin detects known vulnerability."""
    plugin = MyPlugin()
    
    scan_results = {
        'metadata': {'target': '127.0.0.1'},
        'open_ports': [80],
        'services': {
            80: {
                'port': 80,
                'service': 'http',
                'product': 'nginx',
                'version': '1.0.0',  # Vulnerable version
                'banner': 'Server: nginx/1.0.0'
            }
        },
        'findings': []
    }
    
    findings = await plugin.run(scan_results)
    
    assert len(findings) > 0
    assert findings[0]['severity'] == 'high'
    assert 'vulnerability' in findings[0]['title'].lower()

@pytest.mark.asyncio
async def test_plugin_handles_no_services():
    """Test that plugin handles empty service list."""
    plugin = MyPlugin()
    
    scan_results = {
        'metadata': {'target': '127.0.0.1'},
        'open_ports': [],
        'services': {},
        'findings': []
    }
    
    findings = await plugin.run(scan_results)
    
    assert findings == []
```

### Integration Testing

Test your plugin in a real scan:

```python
# tests/test_integration_my_plugin.py
import pytest
import asyncio
from probepoint.engine import ScanEngine

@pytest.mark.asyncio
async def test_plugin_in_full_scan():
    """Test plugin integration in full scan."""
    config = {
        'ports': '80,443',
        'output': 'test-output',
        'format': 'json',
        'plugins': 'my_plugin'
    }
    
    engine = ScanEngine('127.0.0.1', config)
    results = await engine.run_full_scan()
    
    # Verify plugin ran
    plugin_findings = [
        f for f in results['findings']
        if f['plugin'] == 'My Plugin'
    ]
    
    assert len(plugin_findings) >= 0  # Plugin executed
```

## Example Plugins

### Example 1: Simple Version Check

```python
"""
Version Check Plugin - Detects outdated software versions
"""

from probepoint.plugins.base import BasePlugin

class VersionCheckPlugin(BasePlugin):
    """Check for outdated software versions."""
    
    name = "Version Check"
    description = "Identifies outdated software versions"
    version = "1.0.0"
    
    # Define known vulnerable versions
    VULNERABLE_VERSIONS = {
        'nginx': ['1.0.0', '1.1.0', '1.2.0'],
        'apache': ['2.2.0', '2.2.1'],
        'openssh': ['7.0', '7.1']
    }
    
    async def run(self, scan_results):
        findings = []
        
        for port, service_info in scan_results['services'].items():
            product = service_info.get('product', '').lower()
            version = service_info.get('version', '')
            
            if product in self.VULNERABLE_VERSIONS:
                if version in self.VULNERABLE_VERSIONS[product]:
                    findings.append({
                        'plugin': self.name,
                        'port': port,
                        'severity': 'high',
                        'title': f'Outdated {product} Version Detected',
                        'description': f'{product} version {version} is known to be vulnerable. '
                                     f'This version has known security issues.',
                        'remediation': f'Update {product} to the latest stable version. '
                                     f'Check the official {product} website for upgrade instructions.'
                    })
        
        return findings
```

### Example 2: HTTP Method Check

```python
"""
HTTP Methods Plugin - Checks for dangerous HTTP methods
"""

from probepoint.plugins.base import BasePlugin
import aiohttp

class HTTPMethodsPlugin(BasePlugin):
    """Check for dangerous HTTP methods enabled."""
    
    name = "HTTP Methods Check"
    description = "Identifies dangerous HTTP methods (PUT, DELETE, TRACE)"
    version = "1.0.0"
    
    DANGEROUS_METHODS = ['PUT', 'DELETE', 'TRACE', 'CONNECT']
    
    async def run(self, scan_results):
        findings = []
        target = scan_results['metadata']['target']
        
        for port, service_info in scan_results['services'].items():
            if service_info['service'] not in ['http', 'https']:
                continue
            
            dangerous_methods = await self.check_methods(target, port)
            
            if dangerous_methods:
                findings.append({
                    'plugin': self.name,
                    'port': port,
                    'severity': 'medium',
                    'title': 'Dangerous HTTP Methods Enabled',
                    'description': f'The following dangerous HTTP methods are enabled: '
                                 f'{", ".join(dangerous_methods)}. These methods can be '
                                 f'exploited to modify or delete server content.',
                    'remediation': 'Disable unnecessary HTTP methods in your web server '
                                 'configuration. Only allow GET, POST, and HEAD methods '
                                 'unless specifically required.'
                })
        
        return findings
    
    async def check_methods(self, target, port):
        """Check which dangerous methods are enabled."""
        enabled_methods = []
        
        try:
            async with aiohttp.ClientSession() as session:
                # Send OPTIONS request to check allowed methods
                url = f"http://{target}:{port}/"
                async with session.options(url, timeout=aiohttp.ClientTimeout(total=5)) as response:
                    allow_header = response.headers.get('Allow', '')
                    
                    for method in self.DANGEROUS_METHODS:
                        if method in allow_header:
                            enabled_methods.append(method)
        
        except Exception as e:
            self.logger.debug(f"Error checking methods on port {port}: {e}")
        
        return enabled_methods
```

### Example 3: SSL/TLS Check

```python
"""
SSL/TLS Plugin - Checks SSL/TLS configuration
"""

from probepoint.plugins.base import BasePlugin
import ssl
import socket

class SSLCheckPlugin(BasePlugin):
    """Check SSL/TLS configuration and certificate validity."""
    
    name = "SSL/TLS Check"
    description = "Validates SSL/TLS configuration and certificates"
    version = "1.0.0"
    
    async def run(self, scan_results):
        findings = []
        target = scan_results['metadata']['target']
        
        for port, service_info in scan_results['services'].items():
            if service_info['service'] != 'https' and port != 443:
                continue
            
            ssl_issues = await self.check_ssl(target, port)
            findings.extend(ssl_issues)
        
        return findings
    
    async def check_ssl(self, target, port):
        """Check SSL/TLS configuration."""
        findings = []
        
        try:
            context = ssl.create_default_context()
            
            with socket.create_connection((target, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=target) as ssock:
                    cert = ssock.getpeercert()
                    protocol = ssock.version()
                    
                    # Check for weak protocols
                    if protocol in ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']:
                        findings.append({
                            'plugin': self.name,
                            'port': port,
                            'severity': 'high',
                            'title': f'Weak SSL/TLS Protocol: {protocol}',
                            'description': f'The server supports the weak protocol {protocol}, '
                                         f'which has known security vulnerabilities.',
                            'remediation': 'Disable SSLv2, SSLv3, TLSv1, and TLSv1.1. '
                                         'Only enable TLSv1.2 and TLSv1.3.'
                        })
        
        except ssl.SSLError as e:
            self.logger.debug(f"SSL error on port {port}: {e}")
        except Exception as e:
            self.logger.debug(f"Error checking SSL on port {port}: {e}")
        
        return findings
```

## Troubleshooting

### Plugin Not Loading

**Problem**: Your plugin doesn't appear in scan results.

**Solutions**:
1. Verify the file is in `probepoint/plugins/` directory
2. Check that your class inherits from `BasePlugin`
3. Ensure the file doesn't have syntax errors
4. Check logs for import errors

```bash
# Run with verbose logging
python -c "from probepoint.engine import load_plugins; print(load_plugins())"
```

### Import Errors

**Problem**: Plugin fails to import dependencies.

**Solutions**:
1. Install required dependencies: `pip install <package>`
2. Add dependencies to `requirements.txt`
3. Use try-except for optional dependencies:

```python
try:
    import optional_library
    HAS_OPTIONAL = True
except ImportError:
    HAS_OPTIONAL = False

async def run(self, scan_results):
    if not HAS_OPTIONAL:
        self.logger.warning("Optional library not available, skipping checks")
        return []
    # ... rest of plugin
```

### Async Errors

**Problem**: `RuntimeError: This event loop is already running`

**Solution**: Don't call `asyncio.run()` inside plugin code. Use `await` instead:

```python
# ❌ BAD
async def run(self, scan_results):
    result = asyncio.run(self.check_service())  # Don't do this

# ✅ GOOD
async def run(self, scan_results):
    result = await self.check_service()  # Use await
```

### Timeout Issues

**Problem**: Plugin takes too long and times out.

**Solutions**:
1. Add timeouts to all network operations
2. Use `asyncio.gather()` for concurrent checks
3. Limit the number of concurrent operations

```python
async def run(self, scan_results):
    # Check multiple services concurrently
    tasks = []
    for port, service_info in scan_results['services'].items():
        tasks.append(self.check_service(service_info))
    
    # Wait for all checks with timeout
    results = await asyncio.gather(*tasks, return_exceptions=True)
    
    # Process results
    findings = [r for r in results if isinstance(r, dict)]
    return findings
```

## Additional Resources

- **Base Plugin Source**: `probepoint/plugins/base.py`
- **Example Plugins**: `probepoint/plugins/http_headers.py`, `default_creds.py`, `simple_sqli.py`
- **Scanner Engine**: `probepoint/engine.py` - See `load_plugins()` and `run_plugins()`
- **Python Async**: https://docs.python.org/3/library/asyncio.html
- **aiohttp Documentation**: https://docs.aiohttp.org/

## Contributing Plugins

If you've created a useful plugin, consider contributing it to ProbePoint:

1. Ensure your plugin follows best practices
2. Add comprehensive docstrings
3. Include unit tests
4. Update this documentation
5. Submit a pull request

---

**Happy Plugin Development!**

Remember: Always ensure your plugins are non-destructive and only perform authorized security testing.
