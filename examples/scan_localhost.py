#!/usr/bin/env python3
"""
ProbePoint Example: Scan Localhost

This example demonstrates basic localhost scanning with ProbePoint.
Scanning localhost doesn't require the --confirm-legal flag.

Usage:
    python examples/scan_localhost.py
"""

import asyncio
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from probepoint.engine import ScanEngine


async def main():
    """Run a basic localhost scan."""
    
    print("="*75)
    print("ProbePoint Example: Localhost Scan")
    print("="*75)
    print()
    print("This example will:")
    print("  1. Scan common ports on localhost (127.0.0.1)")
    print("  2. Detect services running on open ports")
    print("  3. Run security check plugins")
    print("  4. Generate a JSON report")
    print()
    print("="*75)
    print()
    
    # Configuration for the scan
    config = {
        'ports': '21,22,80,443,3306,5432,8000,8080,8443',  # Common ports
        'output': 'output',
        'format': 'json'
    }
    
    # Target is localhost
    target = '127.0.0.1'
    
    print(f"[*] Starting scan of {target}")
    print(f"[*] Ports to scan: {config['ports']}")
    print()
    
    try:
        # Create scanner engine
        engine = ScanEngine(target, config)
        
        # Run the scan
        print("[*] Running scan...")
        results = await engine.run_full_scan()
        
        # Display results
        print()
        print("="*75)
        print("SCAN RESULTS")
        print("="*75)
        print()
        print(f"Target: {results['metadata']['target']}")
        print(f"Scan Time: {results['metadata']['scan_time']}")
        print(f"Duration: {results['metadata']['duration_seconds']:.2f} seconds")
        print()
        
        # Open ports
        open_ports = results['open_ports']
        print(f"Open Ports: {len(open_ports)}")
        if open_ports:
            print()
            for port in sorted(open_ports):
                service_info = results['services'].get(port, {})
                service_name = service_info.get('service', 'unknown')
                product = service_info.get('product', '')
                version = service_info.get('version', '')
                
                service_desc = service_name
                if product:
                    service_desc += f" ({product}"
                    if version:
                        service_desc += f" {version}"
                    service_desc += ")"
                
                print(f"  • Port {port}/tcp - {service_desc}")
        else:
            print("  No open ports found")
        
        # Findings
        findings = results['findings']
        print()
        print(f"Security Findings: {len(findings)}")
        
        if findings:
            # Group by severity
            severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
            for finding in findings:
                severity = finding.get('severity', 'unknown').lower()
                if severity in severity_counts:
                    severity_counts[severity] += 1
            
            print()
            if severity_counts['critical'] > 0:
                print(f"  🔴 Critical: {severity_counts['critical']}")
            if severity_counts['high'] > 0:
                print(f"  🟠 High: {severity_counts['high']}")
            if severity_counts['medium'] > 0:
                print(f"  🟡 Medium: {severity_counts['medium']}")
            if severity_counts['low'] > 0:
                print(f"  🟢 Low: {severity_counts['low']}")
            
            print()
            print("Top Findings:")
            for i, finding in enumerate(findings[:5], 1):  # Show first 5
                print(f"  {i}. [{finding['severity'].upper()}] {finding['title']}")
                print(f"     Port: {finding['port']} | Plugin: {finding['plugin']}")
            
            if len(findings) > 5:
                print(f"  ... and {len(findings) - 5} more findings")
        
        # Report location
        report_path = results['metadata'].get('report_path')
        if report_path:
            print()
            print(f"[✓] Report saved: {report_path}")
        
        print()
        print("="*75)
        print("[✓] Scan completed successfully!")
        print("="*75)
        
    except KeyboardInterrupt:
        print()
        print("[!] Scan interrupted by user")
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
