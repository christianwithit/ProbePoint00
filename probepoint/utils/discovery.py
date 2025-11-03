"""
Discovery utilities for ProbePoint

This module provides host discovery functionality using ICMP and TCP-based methods.
"""

import asyncio
import logging
import platform
import subprocess
from typing import List

from probepoint.utils.network import scan_port

logger = logging.getLogger(__name__)


async def icmp_ping(host: str, timeout: float = 2.0) -> bool:
    """
    Perform ICMP ping to check host reachability.
    
    Note: Requires elevated privileges on most systems.
    Falls back to TCP-based discovery if ICMP fails.
    
    Args:
        host: Target IP address or hostname
        timeout: Timeout in seconds (default: 2.0)
    
    Returns:
        True if host responds to ICMP ping, False otherwise
    """
    try:
        # Validate input
        if not host or not isinstance(host, str):
            logger.warning(f"Invalid host parameter: {host}")
            return False
        
        # Determine ping command based on platform
        system = platform.system().lower()
        
        if system == 'windows':
            # Windows: ping -n 1 -w timeout_ms host
            timeout_ms = int(timeout * 1000)
            cmd = ['ping', '-n', '1', '-w', str(timeout_ms), host]
        else:
            # Linux/Mac: ping -c 1 -W timeout_sec host
            cmd = ['ping', '-c', '1', '-W', str(int(timeout)), host]
        
        # Run ping command
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL
            )
        except FileNotFoundError:
            logger.warning("ping command not found on system")
            return False
        except PermissionError as e:
            logger.debug(f"Permission denied for ping command: {e}")
            return False
        
        # Wait for process to complete with timeout
        try:
            returncode = await asyncio.wait_for(
                process.wait(),
                timeout=timeout + 1.0  # Add buffer to timeout
            )
            
            # Return code 0 means host is reachable
            return returncode == 0
            
        except asyncio.TimeoutError:
            # Kill process if it times out
            try:
                process.kill()
                await process.wait()
            except Exception as e:
                logger.debug(f"Error killing timed out ping process: {e}")
            return False
    
    except (OSError, PermissionError) as e:
        # ICMP may require elevated privileges or may not be available
        logger.debug(f"ICMP ping failed for {host}: {e}")
        return False
    except Exception as e:
        logger.error(f"Unexpected error during ICMP ping of {host}: {e}", exc_info=True)
        return False


async def tcp_ping(host: str, ports: List[int] = None, timeout: float = 1.0) -> bool:
    """
    Perform TCP connect to common ports to check reachability.
    
    More reliable than ICMP as it doesn't require privileges.
    Tries to connect to common ports to determine if host is reachable.
    
    Args:
        host: Target IP address or hostname
        ports: List of ports to try (default: [80, 443, 22, 21, 25, 3389])
        timeout: Timeout per port in seconds (default: 1.0)
    
    Returns:
        True if any port is reachable, False otherwise
    """
    try:
        # Validate input
        if not host or not isinstance(host, str):
            logger.warning(f"Invalid host parameter: {host}")
            return False
        
        # Default common ports if none specified
        if ports is None:
            ports = [80, 443, 22, 21, 25, 3389]  # HTTP, HTTPS, SSH, FTP, SMTP, RDP
        
        # Validate ports list
        if not ports or not isinstance(ports, list):
            logger.warning(f"Invalid ports parameter: {ports}")
            return False
        
        # Try each port
        for port in ports:
            try:
                if await scan_port(host, port, timeout):
                    logger.debug(f"TCP ping successful for {host} on port {port}")
                    return True
            except Exception as e:
                logger.debug(f"Error during TCP ping on {host}:{port}: {e}")
                continue
        
        logger.debug(f"TCP ping failed for {host} - no ports reachable")
        return False
        
    except Exception as e:
        logger.error(f"Unexpected error during TCP ping of {host}: {e}", exc_info=True)
        return False


async def discover_hosts(targets: List[str]) -> List[str]:
    """
    Discover reachable hosts from target list.
    
    Tries ICMP first for efficiency, falls back to TCP ping if ICMP fails
    or is not available. Processes all targets concurrently for speed.
    
    Args:
        targets: List of IP addresses or hostnames to check
    
    Returns:
        List of reachable hosts
    
    Raises:
        ValueError: If targets list is empty or invalid
        ConnectionError: If there's a critical network connectivity issue
    
    Example:
        >>> targets = ['192.168.1.1', '192.168.1.2', '192.168.1.3']
        >>> reachable = await discover_hosts(targets)
        >>> print(f"Found {len(reachable)} reachable hosts")
    """
    if not targets:
        logger.warning("No targets provided for discovery")
        return []
    
    logger.info(f"Starting discovery of {len(targets)} targets")
    reachable_hosts = []
    
    try:
        # Create discovery tasks for all targets
        tasks = []
        for target in targets:
            tasks.append(_discover_single_host(target))
        
        # Run all discovery tasks concurrently with error handling
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Collect reachable hosts and handle errors
        error_count = 0
        for target, result in zip(targets, results):
            if isinstance(result, Exception):
                logger.error(f"Discovery failed for {target}: {result}")
                error_count += 1
            elif result:
                reachable_hosts.append(target)
        
        # If too many errors, might be a connectivity issue
        if error_count > len(targets) * 0.8:  # More than 80% failed
            logger.error(f"Discovery failed for {error_count}/{len(targets)} targets")
            raise ConnectionError(
                f"Too many discovery failures ({error_count}/{len(targets)}). "
                "Check network connectivity."
            )
        
        logger.info(f"Discovery complete: {len(reachable_hosts)}/{len(targets)} hosts reachable")
        return reachable_hosts
        
    except ConnectionError:
        raise
    except Exception as e:
        logger.error(f"Unexpected error during host discovery: {e}", exc_info=True)
        raise ConnectionError("Host discovery failed") from e


async def _discover_single_host(host: str) -> bool:
    """
    Discover a single host using ICMP first, then TCP fallback.
    
    Args:
        host: Target IP address or hostname
    
    Returns:
        True if host is reachable, False otherwise
    
    Raises:
        Exception: If there's a critical error during discovery
    """
    try:
        logger.debug(f"Discovering host: {host}")
        
        # Try ICMP ping first
        try:
            if await icmp_ping(host):
                logger.info(f"Host {host} is reachable (ICMP)")
                return True
        except Exception as e:
            logger.debug(f"ICMP ping failed for {host}: {e}")
        
        # Fall back to TCP ping
        try:
            if await tcp_ping(host):
                logger.info(f"Host {host} is reachable (TCP)")
                return True
        except Exception as e:
            logger.debug(f"TCP ping failed for {host}: {e}")
        
        logger.debug(f"Host {host} is not reachable")
        return False
        
    except Exception as e:
        logger.error(f"Error discovering host {host}: {e}", exc_info=True)
        # Re-raise to be handled by caller
        raise


def expand_cidr(cidr: str) -> List[str]:
    """
    Expand CIDR notation to list of IP addresses.
    
    Args:
        cidr: CIDR notation (e.g., "192.168.1.0/24")
    
    Returns:
        List of IP addresses in the range
    
    Example:
        >>> expand_cidr("192.168.1.0/30")
        ['192.168.1.0', '192.168.1.1', '192.168.1.2', '192.168.1.3']
    """
    import ipaddress
    
    try:
        # Validate input
        if not cidr or not isinstance(cidr, str):
            logger.error(f"Invalid CIDR parameter: {cidr}")
            return []
        
        network = ipaddress.ip_network(cidr, strict=False)
        
        # Check if network is too large (prevent memory issues)
        if network.num_addresses > 65536:  # /16 or larger
            logger.warning(
                f"CIDR range {cidr} is very large ({network.num_addresses} addresses). "
                "This may take a long time and consume significant memory."
            )
        
        return [str(ip) for ip in network.hosts()]
    except ValueError as e:
        logger.error(f"Invalid CIDR notation: {cidr} - {e}")
        return []
    except Exception as e:
        logger.error(f"Unexpected error expanding CIDR {cidr}: {e}", exc_info=True)
        return []


def expand_ip_range(ip_range: str) -> List[str]:
    """
    Expand IP range notation to list of IP addresses.
    
    Supports formats:
    - Single IP: "192.168.1.1"
    - Range: "192.168.1.1-192.168.1.10"
    - CIDR: "192.168.1.0/24"
    
    Args:
        ip_range: IP range specification
    
    Returns:
        List of IP addresses
    
    Example:
        >>> expand_ip_range("192.168.1.1-192.168.1.3")
        ['192.168.1.1', '192.168.1.2', '192.168.1.3']
    """
    import ipaddress
    
    try:
        # Validate input
        if not ip_range or not isinstance(ip_range, str):
            logger.error(f"Invalid IP range parameter: {ip_range}")
            return []
        
        # Check if it's CIDR notation
        if '/' in ip_range:
            return expand_cidr(ip_range)
        
        # Check if it's a range
        if '-' in ip_range:
            try:
                start_ip, end_ip = ip_range.split('-', 1)
                start_ip = start_ip.strip()
                end_ip = end_ip.strip()
                
                # Parse IP addresses
                start = ipaddress.ip_address(start_ip)
                end = ipaddress.ip_address(end_ip)
                
                # Generate range
                if start > end:
                    logger.error(f"Invalid IP range: {ip_range} (start > end)")
                    return []
                
                # Check if range is too large (prevent memory issues)
                range_size = int(end) - int(start) + 1
                if range_size > 65536:
                    logger.warning(
                        f"IP range {ip_range} is very large ({range_size} addresses). "
                        "This may take a long time and consume significant memory."
                    )
                
                # Convert to integers and generate range
                ips = []
                current = int(start)
                end_int = int(end)
                
                while current <= end_int:
                    ips.append(str(ipaddress.ip_address(current)))
                    current += 1
                
                return ips
                
            except ValueError as e:
                logger.error(f"Invalid IP range format: {ip_range} - {e}")
                return []
        
        # Single IP address
        try:
            ipaddress.ip_address(ip_range)
            return [ip_range]
        except ValueError as e:
            logger.error(f"Invalid IP address: {ip_range} - {e}")
            return []
            
    except Exception as e:
        logger.error(f"Unexpected error expanding IP range {ip_range}: {e}", exc_info=True)
        return []
