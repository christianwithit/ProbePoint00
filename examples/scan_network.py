#!/usr/bin/env python3
"""
ProbePoint Example: Network Scanning

This example demonstrates discovering and scanning multiple hosts on a network.

IMPORTANT: This example scans remote hosts. Ensure you have explicit permission
to scan the target network before running this script.

Usage:
    python examples/scan_network.py
"""

import asyncio
import sys
from pathlib import Path
from datetime import datetime

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from probepoint.utils.discovery import discover_hosts, expand_ip_range
from probepoint.engine import ScanEngine


# CONFIGURATION - Modify these values for your network
NETWORK_RANGE = "192.168.1.1-192.168.1.10"  # Change to your network range
# Or use CIDR notation: NETWORK_RANGE = "192.168.1.0/24"
PORTS_TO_SCAN = "22,80,443,3306,8080"
OUTPUT_DIR = "output"


async def main():
    """Discover and scan multiple hosts on a network."""
    
    print("="*75)
    print("ProbePoint Example: Network Scanning")
    print("="*75)
    print()
    print("⚠️  WARNING: This script scans remote hosts!")
    print("    Ensure you have explicit permission to scan the target network.")
    print()
    print(f"Network Range: {NETWORK_RANGE}")
    print(f"Ports to Scan: {PORTS_TO_SCAN}")
    print()
    
    # Confirm before proceeding
    response = input("Do you have permission to scan this network? (yes/no): ")
    if response.lower() not in ['yes', 'y']:
        print()
        print("[!] Scan cancelled - permission not confirmed")
        sys.exit(0)
    
    print()
    print("="*75)
    print()
    
    try:
        # Step 1: Expand IP range
        print("[*] Step 1: Expanding IP range...")
        ip_list = expand_ip_range(NETWORK_RANGE)
        print(f"[*] Total IPs to check: {len(ip_list)}")
        print()
        
        # Step 2: Discover reachable hosts
        print("[*] Step 2: Discovering reachable hosts...")
        print("[*] This may take a moment...")
        reachable_hosts = await discover_hosts(ip_list)
        
        print()
        print(f"[✓] Discovery complete: {len(reachable_hosts)} reachable hosts found")
        
        if not reachable_hosts:
            print()
            print("[!] No reachable hosts found. Exiting.")
            return
        
        print()
        print("Reachable Hosts:")
        for host in sorted(reachable_hosts):
            print(f"  • {host}")
        
        print()
        print("="*75)
        print()
        
        # Step 3: Scan each reachable host
        print(f"[*] Step 3: Scanning {len(reachable_hosts)} hosts...")
        print()
        
        all_results = []
        
        for i, host in enumerate(sorted(reachable_hosts), 1):
            print(f"[*] Scanning host {i}/{len(reachable_hosts)}: {host}")
            
            config = {
                'ports': PORTS_TO_SCAN,
                'output': OUTPUT_DIR,
                'format': 'json'
            }
            
            try:
                engine = ScanEngine(host, config)
                results = await engine.run_full_scan()
                all_results.append(results)
                
                # Display brief summary
                open_ports = len(results['open_ports'])
                findings = len(results['findings'])
                print(f"    → Open ports: {open_ports}, Findings: {findings}")
                
            except Exception as e:
                print(f"    → Error scanning {host}: {e}")
            
            print()
        
        # Step 4: Display aggregate results
        print("="*75)
        print("NETWORK SCAN SUMMARY")
        print("="*75)
        print()
        
        total_open_ports = sum(len(r['open_ports']) for r in all_results)
        total_findings = sum(len(r['findings']) for r in all_results)
        
        print(f"Hosts Scanned: {len(all_results)}")
        print(f"Total Open Ports: {total_open_ports}")
        print(f"Total Findings: {total_findings}")
        print()
        
        # Show hosts with findings
        hosts_with_findings = [
            r for r in all_results
            if len(r['findings']) > 0
        ]
        
        if hosts_with_findings:
            print("Hosts with Security Findings:")
            print()
            for result in hosts_with_findings:
                target = result['metadata']['target']
                findings = result['findings']
                
                # Count by severity
                critical = sum(1 for f in findings if f['severity'] == 'critical')
                high = sum(1 for f in findings if f['severity'] == 'high')
                medium = sum(1 for f in findings if f['severity'] == 'medium')
                low = sum(1 for f in findings if f['severity'] == 'low')
                
                print(f"  {target}:")
                if critical > 0:
                    print(f"    🔴 Critical: {critical}")
                if high > 0:
                    print(f"    🟠 High: {high}")
                if medium > 0:
                    print(f"    🟡 Medium: {medium}")
                if low > 0:
                    print(f"    🟢 Low: {low}")
                print()
        
        # Show most common findings
        print("Most Common Findings:")
        print()
        
        finding_titles = {}
        for result in all_results:
            for finding in result['findings']:
                title = finding['title']
                finding_titles[title] = finding_titles.get(title, 0) + 1
        
        # Sort by frequency
        sorted_findings = sorted(
            finding_titles.items(),
            key=lambda x: x[1],
            reverse=True
        )
        
        for title, count in sorted_findings[:5]:  # Top 5
            print(f"  • {title} ({count} occurrences)")
        
        print()
        print("="*75)
        print(f"[✓] Network scan completed!")
        print(f"[✓] Individual reports saved in: {OUTPUT_DIR}/")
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
