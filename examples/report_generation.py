#!/usr/bin/env python3
"""
ProbePoint Example: Report Generation

This example demonstrates working with different report formats and
converting existing scan results to various output formats.

Usage:
    python examples/report_generation.py
"""

import json
import sys
from pathlib import Path
from datetime import datetime

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from probepoint.reporters.json_reporter import JSONReporter
from probepoint.reporters.csv_reporter import CSVReporter
from probepoint.reporters.html_reporter import HTMLReporter


def main():
    """Demonstrate report generation from scan results."""
    
    print("="*75)
    print("ProbePoint Example: Report Generation")
    print("="*75)
    print()
    print("This example demonstrates:")
    print("  1. Loading scan results from JSON file")
    print("  2. Generating reports in multiple formats")
    print("  3. Working with report data")
    print()
    print("="*75)
    print()
    
    # Check if we have any scan results to work with
    output_dir = Path('output')
    
    if not output_dir.exists():
        print("[!] No output directory found.")
        print("[*] Run a scan first to generate results:")
        print("    probepoint scan 127.0.0.1")
        print()
        return
    
    # Find the most recent scan file
    scan_files = list(output_dir.glob('scan_*.json'))
    
    if not scan_files:
        print("[!] No scan results found in output directory.")
        print("[*] Run a scan first to generate results:")
        print("    probepoint scan 127.0.0.1")
        print()
        return
    
    # Get most recent scan file
    latest_scan = max(scan_files, key=lambda p: p.stat().st_mtime)
    
    print(f"[*] Loading scan results from: {latest_scan.name}")
    print()
    
    try:
        # Load scan results
        with open(latest_scan, 'r') as f:
            scan_results = json.load(f)
        
        # Display scan information
        metadata = scan_results.get('metadata', {})
        print("Scan Information:")
        print(f"  Target: {metadata.get('target', 'Unknown')}")
        print(f"  Scan Time: {metadata.get('scan_time', 'Unknown')}")
        print(f"  Duration: {metadata.get('duration_seconds', 0):.2f} seconds")
        print(f"  Open Ports: {len(scan_results.get('open_ports', []))}")
        print(f"  Findings: {len(scan_results.get('findings', []))}")
        print()
        
        # Create reports directory
        reports_dir = Path('output/reports')
        reports_dir.mkdir(exist_ok=True, parents=True)
        
        print("="*75)
        print("GENERATING REPORTS")
        print("="*75)
        print()
        
        # Generate JSON report
        print("[*] Generating JSON report...")
        json_reporter = JSONReporter(str(reports_dir))
        json_path = json_reporter.generate(scan_results)
        print(f"    ✓ JSON report: {json_path}")
        print()
        
        # Generate CSV report
        print("[*] Generating CSV report...")
        csv_reporter = CSVReporter(str(reports_dir))
        csv_path = csv_reporter.generate(scan_results)
        print(f"    ✓ CSV report: {csv_path}")
        print()
        
        # Generate HTML report
        print("[*] Generating HTML report...")
        html_reporter = HTMLReporter(str(reports_dir))
        html_path = html_reporter.generate(scan_results)
        print(f"    ✓ HTML report: {html_path}")
        print()
        
        print("="*75)
        print("REPORT SUMMARY")
        print("="*75)
        print()
        print("Generated Reports:")
        print(f"  • JSON: {Path(json_path).name}")
        print(f"  • CSV:  {Path(csv_path).name}")
        print(f"  • HTML: {Path(html_path).name}")
        print()
        print(f"All reports saved to: {reports_dir}/")
        print()
        
        # Show how to work with report data
        print("="*75)
        print("WORKING WITH REPORT DATA")
        print("="*75)
        print()
        
        # Example: Filter findings by severity
        findings = scan_results.get('findings', [])
        
        if findings:
            print("Findings by Severity:")
            print()
            
            for severity in ['critical', 'high', 'medium', 'low']:
                severity_findings = [
                    f for f in findings
                    if f.get('severity', '').lower() == severity
                ]
                
                if severity_findings:
                    print(f"  {severity.upper()}: {len(severity_findings)} findings")
                    for finding in severity_findings[:2]:  # Show first 2
                        print(f"    • {finding.get('title', 'No title')}")
                    if len(severity_findings) > 2:
                        print(f"    ... and {len(severity_findings) - 2} more")
                    print()
        
        # Example: Services by port
        services = scan_results.get('services', {})
        
        if services:
            print("Detected Services:")
            print()
            
            for port, service_info in sorted(services.items(), key=lambda x: int(x[0]) if isinstance(x[0], (int, str)) and str(x[0]).isdigit() else 0):
                service = service_info.get('service', 'unknown')
                product = service_info.get('product', '')
                version = service_info.get('version', '')
                
                service_desc = service
                if product:
                    service_desc += f" ({product}"
                    if version:
                        service_desc += f" {version}"
                    service_desc += ")"
                
                print(f"  Port {port}: {service_desc}")
            print()
        
        print("="*75)
        print("[✓] Report generation example completed!")
        print("="*75)
        print()
        print("Next Steps:")
        print("  • Open the HTML report in your browser")
        print("  • Import the CSV into a spreadsheet")
        print("  • Process the JSON with custom scripts")
        print()
        
    except json.JSONDecodeError as e:
        print(f"[✗] Error: Invalid JSON in scan file - {e}")
        sys.exit(1)
    except Exception as e:
        print(f"[✗] Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
