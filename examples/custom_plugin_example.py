#!/usr/bin/env python3
"""
ProbePoint Example: Custom Plugin Development

This example demonstrates how to create and use a custom security check plugin.

Usage:
    python examples/custom_plugin_example.py
"""

import asyncio
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from probepoint.plugins.base import BasePlugin
from probepoint.engine import ScanEngine


# ============================================================================
# CUSTOM PLUGIN DEFINITION
# ============================================================================

class ExampleCustomPlugin(BasePlugin):
    """
    Example custom plugin that checks for insecure service banners.
    
    This plugin demonstrates:
    - Inheriting from BasePlugin
    - Implementing the run() method
    - Checking service information
    - Generating findings with proper structure
    """
    
    name = "Example Custom Plugin"
    description = "Checks for services that expose version information in banners"
    version = "1.0.0"
    
    # Services that shouldn't expose version info
    SENSITIVE_SERVICES = ['ssh', 'ftp', 'smtp', 'mysql', 'postgresql']
    
    def __init__(self):
        """Initialize the plugin."""
        super().__init__()
        self.logger.info(f"Initialized {self.name}")
    
    async def run(self, scan_results):
        """
        Execute the custom security check.
        
        Args:
            scan_results: Dictionary containing scan data
            
        Returns:
            List of finding dictionaries
        """
        findings = []
        target = scan_results['metadata']['target']
        
        self.logger.info(f"Running custom check on {target}")
        
        # Iterate through detected services
        for port, service_info in scan_results['services'].items():
            service = service_info.get('service', 'unknown')
            version = service_info.get('version')
            banner = service_info.get('banner', '')
            
            # Check if sensitive service exposes version
            if service in self.SENSITIVE_SERVICES and version:
                findings.append({
                    'plugin': self.name,
                    'port': port,
                    'severity': 'low',
                    'title': f'{service.upper()} Service Exposes Version Information',
                    'description': (
                        f'The {service} service on port {port} exposes version '
                        f'information ({version}) in its banner. This information '
                        f'can help attackers identify vulnerable versions.'
                    ),
                    'remediation': (
                        f'Configure the {service} service to hide version information '
                        f'in banners. Consult the service documentation for specific '
                        f'configuration options.'
                    )
                })
                
                self.logger.debug(f"Found version disclosure on port {port}: {version}")
            
            # Check for default/generic banners
            if banner and 'default' in banner.lower():
                findings.append({
                    'plugin': self.name,
                    'port': port,
                    'severity': 'low',
                    'title': 'Default Service Banner Detected',
                    'description': (
                        f'The service on port {port} appears to be using a default '
                        f'banner. Default banners can indicate default configurations '
                        f'which may include security weaknesses.'
                    ),
                    'remediation': (
                        'Customize the service banner and review the service '
                        'configuration to ensure it follows security best practices.'
                    )
                })
        
        self.logger.info(f"Custom check complete: {len(findings)} findings")
        return findings


# ============================================================================
# EXAMPLE USAGE
# ============================================================================

async def main():
    """Demonstrate using a custom plugin."""
    
    print("="*75)
    print("ProbePoint Example: Custom Plugin Development")
    print("="*75)
    print()
    print("This example demonstrates:")
    print("  1. Creating a custom security check plugin")
    print("  2. Implementing the BasePlugin interface")
    print("  3. Running the plugin in a scan")
    print("  4. Viewing custom plugin findings")
    print()
    print("="*75)
    print()
    
    # Configuration
    config = {
        'ports': '21,22,80,443,3306,5432,8080',
        'output': 'output',
        'format': 'json'
    }
    
    target = '127.0.0.1'
    
    print(f"[*] Target: {target}")
    print(f"[*] Ports: {config['ports']}")
    print()
    
    try:
        # Create scanner engine
        engine = ScanEngine(target, config)
        
        # Run the scan (this will load all plugins including built-in ones)
        print("[*] Running scan with built-in plugins...")
        results = await engine.run_full_scan()
        
        print()
        print("[*] Now running custom plugin...")
        print()
        
        # Instantiate and run our custom plugin
        custom_plugin = ExampleCustomPlugin()
        custom_findings = await custom_plugin.run(results)
        
        # Display custom plugin results
        print("="*75)
        print("CUSTOM PLUGIN RESULTS")
        print("="*75)
        print()
        print(f"Plugin Name: {custom_plugin.name}")
        print(f"Description: {custom_plugin.description}")
        print(f"Version: {custom_plugin.version}")
        print()
        print(f"Findings: {len(custom_findings)}")
        print()
        
        if custom_findings:
            for i, finding in enumerate(custom_findings, 1):
                print(f"Finding {i}:")
                print(f"  Port: {finding['port']}")
                print(f"  Severity: {finding['severity'].upper()}")
                print(f"  Title: {finding['title']}")
                print(f"  Description: {finding['description']}")
                print(f"  Remediation: {finding['remediation']}")
                print()
        else:
            print("No findings from custom plugin.")
            print()
        
        # Show comparison with built-in plugins
        print("="*75)
        print("COMPARISON WITH BUILT-IN PLUGINS")
        print("="*75)
        print()
        print(f"Built-in Plugin Findings: {len(results['findings'])}")
        print(f"Custom Plugin Findings: {len(custom_findings)}")
        print(f"Total Findings: {len(results['findings']) + len(custom_findings)}")
        print()
        
        # Show how to integrate custom findings
        print("[*] To integrate custom findings into the report:")
        print("    results['findings'].extend(custom_findings)")
        print()
        
        print("="*75)
        print("[✓] Custom plugin example completed!")
        print("="*75)
        print()
        print("Next Steps:")
        print("  1. Save your custom plugin to probepoint/plugins/")
        print("  2. It will be automatically loaded in future scans")
        print("  3. See PLUGIN_DEVELOPMENT.md for more details")
        print()
        
    except KeyboardInterrupt:
        print()
        print("[!] Example interrupted by user")
        sys.exit(130)
    except Exception as e:
        print()
        print(f"[✗] Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    # Run the async main function
    asyncio.run(main())
