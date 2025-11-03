"""
ProbePoint CLI - Command-line interface for vulnerability scanning

This module provides the main CLI entry point using Click framework.
"""

import click
import sys
import ipaddress
import asyncio
import json
import time
import signal
import logging
from pathlib import Path
from datetime import datetime
from probepoint.engine import ScanEngine
from probepoint.utils.discovery import discover_hosts, expand_ip_range
from probepoint.utils.network import grab_banner
from probepoint.utils.logging_config import setup_logging

logger = logging.getLogger(__name__)


def display_legal_warning():
    """Display legal warning banner at startup"""
    warning = """
╔═══════════════════════════════════════════════════════════════════════════╗
║                           ⚠️  LEGAL WARNING ⚠️                             ║
╠═══════════════════════════════════════════════════════════════════════════╣
║                                                                           ║
║  ProbePoint is designed for AUTHORIZED security testing only.            ║
║                                                                           ║
║  You MUST have explicit written permission to scan any target system.    ║
║  Unauthorized scanning may be illegal in your jurisdiction.              ║
║                                                                           ║
║  By using this tool, you agree to:                                       ║
║  • Only scan systems you own or have explicit permission to test         ║
║  • Comply with all applicable laws and regulations                       ║
║  • Accept full responsibility for your actions                           ║
║                                                                           ║
╚═══════════════════════════════════════════════════════════════════════════╝
    """
    click.echo(warning)


def is_localhost(target: str) -> bool:
    """
    Check if target is localhost or 127.0.0.1.
    
    Args:
        target: IP address or hostname to check
        
    Returns:
        True if target is localhost, False otherwise
    """
    # Normalize the target
    target_lower = target.lower().strip()
    
    # Check for common localhost representations
    if target_lower in ['localhost', '127.0.0.1', '::1', '0.0.0.0']:
        return True
    
    # Try to resolve as IP address and check if it's loopback
    try:
        ip = ipaddress.ip_address(target_lower)
        return ip.is_loopback
    except ValueError:
        # Not a valid IP address, might be hostname
        # Check if it's a localhost hostname variant
        if 'localhost' in target_lower:
            return True
        return False


def validate_target_and_legal_flag(target: str, confirm_legal: bool) -> None:
    """
    Validate target and ensure legal confirmation for remote hosts.
    
    This function enforces the safety requirement that remote targets
    must be scanned with explicit legal confirmation via the --confirm-legal flag.
    
    Args:
        target: IP address or hostname to validate
        confirm_legal: Whether the --confirm-legal flag was provided
        
    Raises:
        SystemExit: If validation fails (remote target without legal confirmation
                   or invalid target format)
    """
    # First, validate the target format
    try:
        # Try to parse as IP address
        ipaddress.ip_address(target)
    except ValueError:
        # Not a valid IP address, check if it's a valid hostname
        # Basic hostname validation: allow alphanumeric, dots, hyphens
        import re
        hostname_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-\.]*[a-zA-Z0-9])?$'
        if not re.match(hostname_pattern, target):
            click.echo(f"ERROR: Invalid target format: {target}", err=True)
            click.echo("Target must be a valid IP address or hostname.", err=True)
            sys.exit(1)
    
    # Check if target is localhost
    if is_localhost(target):
        # Localhost scanning is always allowed
        return
    
    # Remote target - require legal confirmation
    if not confirm_legal:
        click.echo("\n" + "="*75, err=True)
        click.echo("ERROR: Scanning remote targets requires --confirm-legal flag", err=True)
        click.echo("="*75, err=True)
        click.echo("\nThis flag confirms you have explicit written permission to scan", err=True)
        click.echo("the target system. Unauthorized scanning may be illegal.", err=True)
        click.echo("\nTo scan this target, add the --confirm-legal flag:", err=True)
        click.echo(f"  probepoint scan {target} --confirm-legal", err=True)
        click.echo("\n" + "="*75 + "\n", err=True)
        sys.exit(1)


@click.group()
@click.version_option(version='0.1.0', prog_name='ProbePoint')
@click.option(
    '--log-level',
    type=click.Choice(['DEBUG', 'INFO', 'WARNING', 'ERROR'], case_sensitive=False),
    default='INFO',
    help='Set logging level (default: INFO)'
)
@click.option(
    '--log-dir',
    default='logs',
    help='Directory for log files (default: logs)'
)
@click.pass_context
def cli(ctx, log_level, log_dir):
    """
    ProbePoint - Lightweight Vulnerability Scanner
    
    A modular security scanner for ethical testing of systems and web applications.
    Designed for authorized security testing, learning, and portfolio demonstrations.
    
    Use --help with any subcommand for detailed usage information.
    """
    # Ensure context object exists
    ctx.ensure_object(dict)
    
    # Setup logging
    try:
        log_file = setup_logging(log_level=log_level, log_dir=log_dir)
        ctx.obj['log_file'] = log_file
        logger.info(f"ProbePoint v0.1.0 starting - log level: {log_level}")
    except Exception as e:
        click.echo(f"Warning: Failed to setup logging: {e}", err=True)
        # Continue without logging
    
    # Setup signal handlers for graceful shutdown
    def signal_handler(signum, frame):
        """Handle Ctrl+C gracefully"""
        logger.warning("Received interrupt signal (Ctrl+C)")
        click.echo("\n\n[!] Interrupted by user (Ctrl+C)", err=True)
        sys.exit(130)
    
    signal.signal(signal.SIGINT, signal_handler)
    
    display_legal_warning()


@cli.command()
@click.argument('targets', nargs=-1, required=True)
@click.option(
    '--confirm-legal',
    is_flag=True,
    help='Confirm you have legal authorization to scan the targets (required for remote hosts)'
)
@click.option(
    '--output',
    default='output',
    help='Output directory for discovery results'
)
def discover(targets, confirm_legal, output):
    """
    Discover reachable hosts on the network.
    
    TARGETS: One or more IP addresses, ranges, or CIDR notation
    
    Supported formats:
    - Single IP: 192.168.1.1
    - IP range: 192.168.1.1-192.168.1.10
    - CIDR notation: 192.168.1.0/24
    - Multiple targets: 192.168.1.1 192.168.1.10-192.168.1.20 10.0.0.0/28
    
    Examples:
    
      # Discover single host (localhost)
      probepoint discover 127.0.0.1
      
      # Discover IP range
      probepoint discover 192.168.1.1-192.168.1.10 --confirm-legal
      
      # Discover CIDR range
      probepoint discover 192.168.1.0/24 --confirm-legal
      
      # Discover multiple targets
      probepoint discover 192.168.1.1 192.168.1.10-192.168.1.20 --confirm-legal
      
      # Save results to custom directory
      probepoint discover 192.168.1.0/24 --confirm-legal --output ./my-scans
    
    The discovery process:
    1. Expands IP ranges and CIDR notation to individual IPs
    2. Performs ICMP ping checks (requires elevated privileges)
    3. Falls back to TCP ping if ICMP is unavailable
    4. Displays list of reachable hosts
    5. Saves results to JSON file
    
    Note: Scanning remote hosts requires the --confirm-legal flag to ensure
    you have explicit permission to scan the target systems.
    """
    click.echo("\n[*] Starting host discovery...")
    
    # Expand all target specifications to individual IPs
    all_ips = []
    for target_spec in targets:
        expanded = expand_ip_range(target_spec)
        if not expanded:
            click.echo(f"[!] Warning: Invalid target specification: {target_spec}", err=True)
            continue
        all_ips.extend(expanded)
    
    if not all_ips:
        click.echo("\n[✗] ERROR: No valid targets specified", err=True)
        sys.exit(1)
    
    # Remove duplicates
    all_ips = list(set(all_ips))
    
    click.echo(f"[*] Total targets to check: {len(all_ips)}")
    
    # Check if any targets are remote and require legal confirmation
    has_remote = False
    for ip in all_ips:
        if not is_localhost(ip):
            has_remote = True
            break
    
    if has_remote and not confirm_legal:
        click.echo("\n" + "="*75, err=True)
        click.echo("ERROR: Discovering remote hosts requires --confirm-legal flag", err=True)
        click.echo("="*75, err=True)
        click.echo("\nThis flag confirms you have explicit written permission to scan", err=True)
        click.echo("the target systems. Unauthorized scanning may be illegal.", err=True)
        click.echo("\nTo discover these hosts, add the --confirm-legal flag:", err=True)
        click.echo(f"  probepoint discover {' '.join(targets)} --confirm-legal", err=True)
        click.echo("\n" + "="*75 + "\n", err=True)
        sys.exit(1)
    
    # Perform discovery
    try:
        click.echo("[*] Performing host discovery (ICMP/TCP ping)...")
        click.echo("[*] This may take a moment...\n")
        
        reachable_hosts = asyncio.run(discover_hosts(all_ips))
        
        # Display results
        click.echo("\n" + "="*75)
        click.echo("DISCOVERY RESULTS")
        click.echo("="*75)
        click.echo(f"\nTotal targets checked: {len(all_ips)}")
        click.echo(f"Reachable hosts found: {len(reachable_hosts)}")
        
        if reachable_hosts:
            click.echo("\nReachable Hosts:")
            click.echo("-" * 75)
            for host in sorted(reachable_hosts):
                click.echo(f"  ✓ {host}")
        else:
            click.echo("\nNo reachable hosts found.")
        
        click.echo("\n" + "="*75)
        
        # Save results to JSON file
        output_dir = Path(output)
        output_dir.mkdir(exist_ok=True, parents=True)
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"discovery_{timestamp}.json"
        filepath = output_dir / filename
        
        discovery_results = {
            'metadata': {
                'probepoint_version': '0.1.0',
                'discovery_time': datetime.now().isoformat(),
                'targets_checked': len(all_ips),
                'reachable_count': len(reachable_hosts)
            },
            'targets': all_ips,
            'reachable_hosts': reachable_hosts
        }
        
        with open(filepath, 'w') as f:
            json.dump(discovery_results, f, indent=2)
        
        click.echo(f"\n[✓] Discovery results saved: {filepath}")
        click.echo(f"[✓] Discovery completed successfully!")
        
    except KeyboardInterrupt:
        click.echo("\n\n[!] Discovery interrupted by user (Ctrl+C)", err=True)
        sys.exit(130)
    except Exception as e:
        click.echo(f"\n[✗] ERROR: Discovery failed - {e}", err=True)
        sys.exit(1)


@cli.command()
@click.argument('target')
@click.option(
    '--ports',
    default='1-1000',
    help='Port range to scan (e.g., "80,443" or "1-1000" or "80,443,8000-9000")'
)
@click.option(
    '--confirm-legal',
    is_flag=True,
    help='Confirm you have legal authorization to scan the target (required for remote hosts)'
)
@click.option(
    '--output',
    default='output',
    help='Output directory for scan results and reports'
)
@click.option(
    '--format',
    type=click.Choice(['json', 'csv', 'html'], case_sensitive=False),
    default='json',
    help='Report output format (default: json)'
)
def scan(target, ports, confirm_legal, output, format):
    """
    Scan ports and detect services on a target system.
    
    TARGET: IP address or hostname to scan (e.g., 127.0.0.1 or example.com)
    
    Examples:
    
      # Scan localhost (no legal confirmation needed)
      probepoint scan 127.0.0.1
      
      # Scan specific ports on localhost
      probepoint scan 127.0.0.1 --ports 80,443,8080
      
      # Scan remote host (requires --confirm-legal flag)
      probepoint scan 192.168.1.100 --confirm-legal --ports 1-1000
      
      # Scan with custom output directory and format
      probepoint scan 127.0.0.1 --output ./my-scans --format html
      
      # Generate CSV report
      probepoint scan 127.0.0.1 --format csv
    
    The scan will:
    1. Perform port scanning on the specified ports
    2. Detect services running on open ports
    3. Run security check plugins
    4. Generate a report in the specified format (JSON, CSV, or HTML)
    
    Note: Scanning remote hosts requires the --confirm-legal flag to ensure
    you have explicit permission to scan the target system.
    """
    # Validate target and legal confirmation
    validate_target_and_legal_flag(target, confirm_legal)
    
    # Validate and parse port range
    from probepoint.utils.network import parse_port_range
    try:
        port_list = parse_port_range(ports)
        click.echo(f"\n[*] Starting scan of target: {target}")
        click.echo(f"[*] Ports to scan: {len(port_list)} ports")
        click.echo(f"[*] Output directory: {output}")
        click.echo(f"[*] Legal confirmation: {'Yes' if confirm_legal else 'No (localhost only)'}\n")
    except ValueError as e:
        click.echo(f"\nERROR: Invalid port specification: {e}", err=True)
        sys.exit(1)
    
    # Create configuration for Scanner Engine
    config = {
        'ports': ports,
        'output': output,
        'format': format
    }
    
    # Execute scan with error handling
    try:
        # Instantiate Scanner Engine
        engine = ScanEngine(target, config)
        
        # Run full scan asynchronously
        click.echo("[*] Initiating port scan...")
        results = asyncio.run(engine.run_full_scan())
        
        # Display results to console
        click.echo("\n" + "="*75)
        click.echo("SCAN RESULTS")
        click.echo("="*75)
        click.echo(f"\nTarget: {results['metadata']['target']}")
        click.echo(f"Scan Time: {results['metadata']['scan_time']}")
        click.echo(f"Duration: {results['metadata']['duration_seconds']} seconds")
        
        # Display open ports
        open_ports = results['open_ports']
        click.echo(f"\nOpen Ports Found: {len(open_ports)}")
        
        if open_ports:
            click.echo("\nDetected Services:")
            click.echo("-" * 75)
            
            # Display services with details
            services = results.get('services', {})
            for port in sorted(open_ports):
                service_info = services.get(port, {})
                service_name = service_info.get('service', 'unknown')
                product = service_info.get('product')
                version = service_info.get('version')
                banner = service_info.get('banner', '')
                
                # Build service description
                service_desc = f"{service_name}"
                if product:
                    service_desc += f" ({product}"
                    if version:
                        service_desc += f" {version}"
                    service_desc += ")"
                
                click.echo(f"\n  Port {port}/tcp - {service_desc}")
                
                # Display banner if available (truncate if too long)
                if banner:
                    banner_display = banner[:100] + "..." if len(banner) > 100 else banner
                    # Replace newlines with spaces for cleaner display
                    banner_display = banner_display.replace('\n', ' ').replace('\r', '')
                    click.echo(f"    Banner: {banner_display}")
        else:
            click.echo("\nNo open ports found in the specified range.")
        
        # Display findings summary
        findings = results.get('findings', [])
        click.echo(f"\nSecurity Findings: {len(findings)}")
        
        if findings:
            click.echo("\nFindings Summary:")
            click.echo("-" * 75)
            
            # Group findings by severity
            severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
            for finding in findings:
                severity = finding.get('severity', 'unknown').lower()
                if severity in severity_counts:
                    severity_counts[severity] += 1
            
            # Display severity summary
            if severity_counts['critical'] > 0:
                click.echo(f"  🔴 Critical: {severity_counts['critical']}")
            if severity_counts['high'] > 0:
                click.echo(f"  🟠 High: {severity_counts['high']}")
            if severity_counts['medium'] > 0:
                click.echo(f"  🟡 Medium: {severity_counts['medium']}")
            if severity_counts['low'] > 0:
                click.echo(f"  🟢 Low: {severity_counts['low']}")
            
            # Display individual findings
            click.echo("\nDetailed Findings:")
            click.echo("-" * 75)
            
            for idx, finding in enumerate(findings, 1):
                plugin = finding.get('plugin', 'Unknown Plugin')
                port = finding.get('port', 'N/A')
                severity = finding.get('severity', 'unknown').upper()
                title = finding.get('title', 'No title')
                description = finding.get('description', 'No description')
                
                # Severity indicator
                severity_icon = {
                    'CRITICAL': '🔴',
                    'HIGH': '🟠',
                    'MEDIUM': '🟡',
                    'LOW': '🟢'
                }.get(severity, '⚪')
                
                click.echo(f"\n  [{idx}] {severity_icon} {severity} - {title}")
                click.echo(f"      Plugin: {plugin}")
                click.echo(f"      Port: {port}")
                click.echo(f"      Description: {description}")
                
                # Display remediation if available
                remediation = finding.get('remediation')
                if remediation:
                    click.echo(f"      Remediation: {remediation}")
        
        click.echo("\n" + "="*75)
        
        # Display report path if available
        report_path = results.get('metadata', {}).get('report_path')
        if report_path:
            click.echo(f"\n[✓] Report generated: {report_path}")
        
        click.echo(f"\n[✓] Scan completed successfully!")
        
    except ConnectionError as e:
        click.echo(f"\n[✗] ERROR: Connection failed - {e}", err=True)
        click.echo("    Check that the target is reachable and network connectivity is available.", err=True)
        sys.exit(1)
    except TimeoutError as e:
        click.echo(f"\n[✗] ERROR: Scan timed out - {e}", err=True)
        click.echo("    The target may be unreachable or blocking connections.", err=True)
        sys.exit(1)
    except PermissionError as e:
        click.echo(f"\n[✗] ERROR: Permission denied - {e}", err=True)
        click.echo("    Some operations may require elevated privileges.", err=True)
        sys.exit(1)
    except KeyboardInterrupt:
        click.echo("\n\n[!] Scan interrupted by user (Ctrl+C)", err=True)
        click.echo("[!] Partial results may be incomplete.", err=True)
        sys.exit(130)
    except Exception as e:
        click.echo(f"\n[✗] ERROR: Unexpected error occurred - {e}", err=True)
        click.echo("    Please check your configuration and try again.", err=True)
        sys.exit(1)


@cli.command()
@click.argument('target')
@click.option(
    '--plugins',
    default='all',
    help='Plugins to run (comma-separated plugin names or "all")'
)
@click.option(
    '--ports',
    help='Comma-separated list of ports to check (e.g., "80,443,8080")'
)
@click.option(
    '--scan-file',
    type=click.Path(exists=True),
    help='Path to previous scan results JSON file to use for service information'
)
@click.option(
    '--confirm-legal',
    is_flag=True,
    help='Confirm you have legal authorization to check the target (required for remote hosts)'
)
@click.option(
    '--output',
    default='output',
    help='Output directory for check results and reports'
)
@click.option(
    '--format',
    type=click.Choice(['json', 'csv', 'html'], case_sensitive=False),
    default='json',
    help='Report output format (default: json)'
)
def check(target, plugins, ports, scan_file, confirm_legal, output, format):
    """
    Run security checks on a target without full port scan.
    
    TARGET: IP address or hostname to check (e.g., 127.0.0.1 or example.com)
    
    This command runs security check plugins on a target without performing
    a full port scan. You can either:
    - Provide specific ports to check with --ports
    - Load previous scan results with --scan-file
    
    Examples:
    
      # Check specific ports on localhost
      probepoint check 127.0.0.1 --ports 80,443,8080
      
      # Run only specific plugins
      probepoint check 127.0.0.1 --ports 80,443 --plugins http_headers
      
      # Use previous scan results
      probepoint check 127.0.0.1 --scan-file output/scan_20251103_120000.json
      
      # Check remote host (requires --confirm-legal flag)
      probepoint check 192.168.1.100 --ports 80,443 --confirm-legal
      
      # Generate HTML report
      probepoint check 127.0.0.1 --ports 80 --format html
    
    The check will:
    1. Load specified plugins (or all plugins if not specified)
    2. Use provided ports or scan results for service information
    3. Run security checks without performing port scanning
    4. Generate a report in the specified format
    
    Note: Checking remote hosts requires the --confirm-legal flag to ensure
    you have explicit permission to check the target system.
    """
    # Validate target and legal confirmation
    validate_target_and_legal_flag(target, confirm_legal)
    
    # Validate that either ports or scan-file is provided
    if not ports and not scan_file:
        click.echo("\nERROR: You must provide either --ports or --scan-file", err=True)
        click.echo("\nExamples:", err=True)
        click.echo("  probepoint check 127.0.0.1 --ports 80,443,8080", err=True)
        click.echo("  probepoint check 127.0.0.1 --scan-file output/scan_20251103_120000.json", err=True)
        sys.exit(1)
    
    click.echo(f"\n[*] Starting security checks on target: {target}")
    click.echo(f"[*] Plugins to run: {plugins}")
    click.echo(f"[*] Output directory: {output}")
    click.echo(f"[*] Legal confirmation: {'Yes' if confirm_legal else 'No (localhost only)'}\n")
    
    # Initialize results structure
    results = {
        'metadata': {
            'probepoint_version': '0.1.0',
            'check_time': datetime.now().isoformat(),
            'duration_seconds': 0,
            'target': target,
            'check_mode': 'plugin_only'
        },
        'open_ports': [],
        'services': {},
        'findings': []
    }
    
    try:
        start_time = time.time()
        
        # Load scan results from file if provided
        if scan_file:
            click.echo(f"[*] Loading scan results from: {scan_file}")
            with open(scan_file, 'r') as f:
                previous_results = json.load(f)
            
            # Extract relevant information from previous scan
            results['open_ports'] = previous_results.get('open_ports', [])
            results['services'] = previous_results.get('services', {})
            
            # Convert port keys from strings to integers if needed
            if results['services'] and isinstance(list(results['services'].keys())[0], str):
                results['services'] = {int(k): v for k, v in results['services'].items()}
            
            click.echo(f"[*] Loaded {len(results['open_ports'])} open ports from scan file")
        
        # Parse ports if provided
        elif ports:
            from probepoint.utils.network import parse_port_range
            try:
                port_list = parse_port_range(ports)
                results['open_ports'] = port_list
                click.echo(f"[*] Checking {len(port_list)} specified ports")
                
                # Perform quick service detection on specified ports
                click.echo("[*] Detecting services on specified ports...")
                for port in port_list:
                    banner = asyncio.run(grab_banner(target, port))
                    from probepoint.utils.service_detection import fingerprint_service
                    service_info = fingerprint_service(port, banner)
                    results['services'][port] = service_info
                
            except ValueError as e:
                click.echo(f"\nERROR: Invalid port specification: {e}", err=True)
                sys.exit(1)
        
        # Load and run plugins
        click.echo(f"[*] Loading plugins: {plugins}")
        from probepoint.engine import load_plugins
        plugin_list = load_plugins(plugins)
        
        if not plugin_list:
            click.echo("\n[!] WARNING: No plugins loaded", err=True)
            click.echo("    Check that the specified plugins exist in the plugins directory.", err=True)
        else:
            click.echo(f"[*] Running {len(plugin_list)} plugin(s)...\n")
            
            # Execute each plugin
            for plugin in plugin_list:
                try:
                    click.echo(f"  [*] Running plugin: {plugin.name}")
                    findings = asyncio.run(plugin.run(results))
                    
                    if findings and isinstance(findings, list):
                        results['findings'].extend(findings)
                        click.echo(f"      → Generated {len(findings)} finding(s)")
                    else:
                        click.echo(f"      → No findings")
                
                except Exception as e:
                    click.echo(f"      → Plugin failed: {e}", err=True)
        
        # Calculate duration
        duration = time.time() - start_time
        results['metadata']['duration_seconds'] = round(duration, 2)
        
        # Display results
        click.echo("\n" + "="*75)
        click.echo("CHECK RESULTS")
        click.echo("="*75)
        click.echo(f"\nTarget: {results['metadata']['target']}")
        click.echo(f"Check Time: {results['metadata']['check_time']}")
        click.echo(f"Duration: {results['metadata']['duration_seconds']} seconds")
        click.echo(f"Ports Checked: {len(results['open_ports'])}")
        
        # Display findings summary
        findings = results.get('findings', [])
        click.echo(f"\nSecurity Findings: {len(findings)}")
        
        if findings:
            click.echo("\nFindings Summary:")
            click.echo("-" * 75)
            
            # Group findings by severity
            severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
            for finding in findings:
                severity = finding.get('severity', 'unknown').lower()
                if severity in severity_counts:
                    severity_counts[severity] += 1
            
            # Display severity summary
            if severity_counts['critical'] > 0:
                click.echo(f"  🔴 Critical: {severity_counts['critical']}")
            if severity_counts['high'] > 0:
                click.echo(f"  🟠 High: {severity_counts['high']}")
            if severity_counts['medium'] > 0:
                click.echo(f"  🟡 Medium: {severity_counts['medium']}")
            if severity_counts['low'] > 0:
                click.echo(f"  🟢 Low: {severity_counts['low']}")
            
            # Display individual findings
            click.echo("\nDetailed Findings:")
            click.echo("-" * 75)
            
            for idx, finding in enumerate(findings, 1):
                plugin = finding.get('plugin', 'Unknown Plugin')
                port = finding.get('port', 'N/A')
                severity = finding.get('severity', 'unknown').upper()
                title = finding.get('title', 'No title')
                description = finding.get('description', 'No description')
                
                # Severity indicator
                severity_icon = {
                    'CRITICAL': '🔴',
                    'HIGH': '🟠',
                    'MEDIUM': '🟡',
                    'LOW': '🟢'
                }.get(severity, '⚪')
                
                click.echo(f"\n  [{idx}] {severity_icon} {severity} - {title}")
                click.echo(f"      Plugin: {plugin}")
                click.echo(f"      Port: {port}")
                click.echo(f"      Description: {description}")
                
                # Display remediation if available
                remediation = finding.get('remediation')
                if remediation:
                    click.echo(f"      Remediation: {remediation}")
        else:
            click.echo("\nNo security findings detected.")
        
        click.echo("\n" + "="*75)
        
        # Generate report
        click.echo(f"\n[*] Generating {format.upper()} report...")
        output_dir = Path(output)
        output_dir.mkdir(exist_ok=True, parents=True)
        
        if format == 'json':
            from probepoint.reporters.json_reporter import JSONReporter
            reporter = JSONReporter(output)
            report_path = reporter.generate(results)
        elif format == 'csv':
            from probepoint.reporters.csv_reporter import CSVReporter
            reporter = CSVReporter(output)
            report_path = reporter.generate(results)
        elif format == 'html':
            from probepoint.reporters.html_reporter import HTMLReporter
            reporter = HTMLReporter(output)
            report_path = reporter.generate(results)
        
        click.echo(f"[✓] Report generated: {report_path}")
        click.echo(f"\n[✓] Security check completed successfully!")
        
    except FileNotFoundError as e:
        click.echo(f"\n[✗] ERROR: File not found - {e}", err=True)
        sys.exit(1)
    except json.JSONDecodeError as e:
        click.echo(f"\n[✗] ERROR: Invalid JSON in scan file - {e}", err=True)
        sys.exit(1)
    except KeyboardInterrupt:
        click.echo("\n\n[!] Check interrupted by user (Ctrl+C)", err=True)
        sys.exit(130)
    except Exception as e:
        click.echo(f"\n[✗] ERROR: Unexpected error occurred - {e}", err=True)
        import traceback
        traceback.print_exc()
        sys.exit(1)


@cli.command()
@click.argument('scan_file', type=click.Path(exists=True))
@click.option(
    '--format',
    type=click.Choice(['json', 'csv', 'html'], case_sensitive=False),
    default='json',
    help='Report output format (default: json)'
)
@click.option(
    '--output',
    default='output',
    help='Output directory for generated report'
)
def report(scan_file, format, output):
    """
    Generate report from previous scan results.
    
    SCAN_FILE: Path to a JSON scan results file
    
    This command loads scan results from a previous scan and generates
    a report in the specified format. Useful for converting existing
    scan results to different formats or regenerating reports.
    
    Examples:
    
      # Generate JSON report from scan results
      probepoint report output/scan_20251103_120000.json
      
      # Generate HTML report from scan results
      probepoint report output/scan_20251103_120000.json --format html
      
      # Generate CSV report with custom output directory
      probepoint report output/scan_20251103_120000.json --format csv --output ./reports
      
      # Convert discovery results to HTML
      probepoint report output/discovery_20251103_120000.json --format html
    
    The report command:
    1. Loads scan results from the specified JSON file
    2. Generates a report in the requested format (JSON, CSV, or HTML)
    3. Saves the report to the output directory
    4. Displays the path to the generated report
    
    Note: This command does not require the --confirm-legal flag as it
    only processes existing scan data without performing any network operations.
    """
    click.echo(f"\n[*] Loading scan results from: {scan_file}")
    click.echo(f"[*] Output format: {format.upper()}")
    click.echo(f"[*] Output directory: {output}\n")
    
    try:
        # Load scan results from JSON file
        with open(scan_file, 'r') as f:
            scan_results = json.load(f)
        
        # Validate that the file contains scan results
        if 'metadata' not in scan_results:
            click.echo("[!] WARNING: File does not contain metadata section", err=True)
            click.echo("    This may not be a valid ProbePoint scan results file.", err=True)
            click.echo("    Attempting to generate report anyway...\n", err=True)
        
        # Display basic information about the scan
        metadata = scan_results.get('metadata', {})
        target = metadata.get('target', 'Unknown')
        scan_time = metadata.get('scan_time', metadata.get('check_time', metadata.get('discovery_time', 'Unknown')))
        
        click.echo("[*] Scan Information:")
        click.echo(f"    Target: {target}")
        click.echo(f"    Scan Time: {scan_time}")
        
        # Display counts
        open_ports = scan_results.get('open_ports', [])
        findings = scan_results.get('findings', [])
        reachable_hosts = scan_results.get('reachable_hosts', [])
        
        if open_ports:
            click.echo(f"    Open Ports: {len(open_ports)}")
        if findings:
            click.echo(f"    Findings: {len(findings)}")
        if reachable_hosts:
            click.echo(f"    Reachable Hosts: {len(reachable_hosts)}")
        
        # Create output directory
        output_dir = Path(output)
        output_dir.mkdir(exist_ok=True, parents=True)
        
        # Generate report in specified format
        click.echo(f"\n[*] Generating {format.upper()} report...")
        
        if format == 'json':
            from probepoint.reporters.json_reporter import JSONReporter
            reporter = JSONReporter(output)
            report_path = reporter.generate(scan_results)
        elif format == 'csv':
            from probepoint.reporters.csv_reporter import CSVReporter
            reporter = CSVReporter(output)
            report_path = reporter.generate(scan_results)
        elif format == 'html':
            from probepoint.reporters.html_reporter import HTMLReporter
            reporter = HTMLReporter(output)
            report_path = reporter.generate(scan_results)
        
        # Display success message
        click.echo("\n" + "="*75)
        click.echo("REPORT GENERATION COMPLETE")
        click.echo("="*75)
        click.echo(f"\n[✓] Report generated: {report_path}")
        click.echo(f"[✓] Format: {format.upper()}")
        click.echo(f"\n[✓] Report generation completed successfully!")
        
    except FileNotFoundError:
        click.echo(f"\n[✗] ERROR: Scan file not found: {scan_file}", err=True)
        click.echo("    Please check the file path and try again.", err=True)
        sys.exit(1)
    except json.JSONDecodeError as e:
        click.echo(f"\n[✗] ERROR: Invalid JSON in scan file", err=True)
        click.echo(f"    {e}", err=True)
        click.echo("    The file may be corrupted or not a valid JSON file.", err=True)
        sys.exit(1)
    except Exception as e:
        click.echo(f"\n[✗] ERROR: Failed to generate report - {e}", err=True)
        import traceback
        traceback.print_exc()
        sys.exit(1)


def main():
    """Main entry point for the CLI"""
    cli()


if __name__ == '__main__':
    main()
