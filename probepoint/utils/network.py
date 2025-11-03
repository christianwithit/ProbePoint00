import asyncio
import socket
import sys
import logging

logger = logging.getLogger(__name__)


def parse_port_range(port_spec: str) -> list[int]:
    """
    Parse port specification into list of ports.
    
    Supports multiple formats:
    - Single port: "80" → [80]
    - Multiple ports: "80,443" → [80, 443]
    - Port range: "8000-8010" → [8000, 8001, ..., 8010]
    - Mixed: "80,443,8000-8010" → [80, 443, 8000, 8001, ..., 8010]
    
    Args:
        port_spec: Port specification string
        
    Returns:
        List of port numbers
        
    Raises:
        ValueError: If port specification is invalid
    """
    ports = []
    
    # Split by comma to handle multiple specifications
    parts = port_spec.split(',')
    
    for part in parts:
        part = part.strip()
        
        if '-' in part:
            # Handle range (e.g., "8000-8010")
            try:
                start, end = part.split('-', 1)
                start_port = int(start.strip())
                end_port = int(end.strip())
                
                # Validate port range
                if start_port < 1 or start_port > 65535:
                    raise ValueError(f"Invalid start port: {start_port} (must be 1-65535)")
                if end_port < 1 or end_port > 65535:
                    raise ValueError(f"Invalid end port: {end_port} (must be 1-65535)")
                if start_port > end_port:
                    raise ValueError(f"Invalid range: {start_port}-{end_port} (start > end)")
                
                # Add all ports in range
                ports.extend(range(start_port, end_port + 1))
            except ValueError as e:
                if "invalid literal" in str(e):
                    raise ValueError(f"Invalid port range format: {part}")
                raise
        else:
            # Handle single port (e.g., "80")
            try:
                port = int(part)
                
                # Validate port number
                if port < 1 or port > 65535:
                    raise ValueError(f"Invalid port: {port} (must be 1-65535)")
                
                ports.append(port)
            except ValueError as e:
                if "invalid literal" in str(e):
                    raise ValueError(f"Invalid port number: {part}")
                raise
    
    # Remove duplicates and sort
    ports = sorted(set(ports))
    
    if not ports:
        raise ValueError("No valid ports specified")
    
    return ports


async def scan_port(ip: str, port: int, timeout: float = 1.0):
    """
    Try to connect to a port. Returns True if open, False if closed.
    
    Args:
        ip: Target IP address (e.g., "127.0.0.1")
        port: Port number (e.g., 80)
        timeout: How long to wait in seconds
    
    Returns:
        True if port is open, False otherwise
    
    Raises:
        ConnectionError: If there's a network connectivity issue
        ValueError: If the IP address or port is invalid
    """
    # Validate port number first (before any async operations)
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError(f"Invalid port number: {port}")
    
    try:
        # Try to open a connection
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout
        )
        
        # Close connection immediately
        writer.close()
        await writer.wait_closed()
        
        return True  # Port is open!
        
    except asyncio.TimeoutError:
        # Timeout is normal for closed/filtered ports
        logger.debug(f"Port {port} on {ip} timed out")
        return False
    except ConnectionRefusedError:
        # Connection refused is normal for closed ports
        logger.debug(f"Port {port} on {ip} refused connection")
        return False
    except OSError as e:
        # Network unreachable, host unreachable, etc.
        if e.errno in [101, 113, 111]:  # Network unreachable, No route to host, Connection refused
            logger.debug(f"Port {port} on {ip} - network error: {e}")
            return False
        else:
            # Unexpected OS error
            logger.error(f"OS error scanning port {port} on {ip}: {e}")
            raise ConnectionError(f"Network error while scanning {ip}:{port}") from e
    except Exception as e:
        # Unexpected error (but not ValueError which we already handled)
        logger.error(f"Unexpected error scanning port {port} on {ip}: {e}", exc_info=True)
        raise ConnectionError(f"Failed to scan {ip}:{port}") from e


async def scan_ports(ip: str, ports: list[int]):
    """
    Scan multiple ports concurrently.
    
    Args:
        ip: Target IP address
        ports: List of ports to scan (e.g., [80, 443, 8080])
    
    Returns:
        List of open ports
    
    Raises:
        ConnectionError: If there's a critical network connectivity issue
        ValueError: If the IP address is invalid
    """
    if not ports:
        logger.warning("No ports specified for scanning")
        return []
    
    logger.info(f"Starting scan of {len(ports)} ports on {ip}")
    
    try:
        # Create scan tasks for all ports at once
        tasks = [scan_port(ip, port) for port in ports]
        
        # Run all scans concurrently, return_exceptions=True to handle individual failures
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Process results and collect open ports
        open_ports = []
        error_count = 0
        
        for port, result in zip(ports, results):
            if isinstance(result, Exception):
                # Individual port scan failed
                logger.debug(f"Port {port} scan failed: {result}")
                error_count += 1
                # If too many errors, might be a connectivity issue
                if error_count > len(ports) * 0.5:  # More than 50% failed
                    raise ConnectionError(
                        f"Too many port scan failures ({error_count}/{len(ports)}). "
                        f"Check network connectivity to {ip}"
                    )
            elif result:
                open_ports.append(port)
        
        logger.info(f"Scan complete: {len(open_ports)} open ports found on {ip}")
        return open_ports
        
    except ConnectionError:
        # Re-raise connection errors
        raise
    except Exception as e:
        logger.error(f"Unexpected error during port scan of {ip}: {e}", exc_info=True)
        raise ConnectionError(f"Port scan failed for {ip}") from e


async def grab_banner(ip: str, port: int, timeout: float = 3.0) -> str:
    """
    Connect to a port and attempt to read banner data sent by the service.
    
    Many services (SSH, FTP, SMTP, etc.) send identification banners immediately
    upon connection. This function captures that initial data.
    
    Args:
        ip: Target IP address (e.g., "127.0.0.1")
        port: Port number (e.g., 22 for SSH)
        timeout: How long to wait for banner data in seconds (default: 3.0)
    
    Returns:
        Banner string if data received, empty string otherwise
    """
    try:
        logger.debug(f"Attempting to grab banner from {ip}:{port}")
        
        # Connect to the port
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout
        )
        
        try:
            # Read up to 1024 bytes with timeout
            data = await asyncio.wait_for(
                reader.read(1024),
                timeout=timeout
            )
            
            # Decode bytes to string with error handling for encoding issues
            banner = data.decode('utf-8', errors='ignore').strip()
            
            if banner:
                logger.debug(f"Banner grabbed from {ip}:{port} - {len(banner)} bytes")
            else:
                logger.debug(f"No banner data from {ip}:{port}")
            
            return banner
            
        finally:
            # Always close connection properly
            try:
                writer.close()
                await writer.wait_closed()
            except Exception as e:
                logger.debug(f"Error closing connection to {ip}:{port}: {e}")
    
    except asyncio.TimeoutError:
        logger.debug(f"Timeout grabbing banner from {ip}:{port}")
        return ""
    except ConnectionRefusedError:
        logger.debug(f"Connection refused when grabbing banner from {ip}:{port}")
        return ""
    except OSError as e:
        logger.debug(f"OS error grabbing banner from {ip}:{port}: {e}")
        return ""
    except Exception as e:
        logger.warning(f"Unexpected error grabbing banner from {ip}:{port}: {e}")
        return ""


# For testing our code
if __name__ == "__main__":
    async def test():
        print("Testing port scanner on localhost...")
        
        # Common ports to check
        common_ports = list(range(1, 1001))
        
        open_ports = await scan_ports("127.0.0.1", common_ports)
        
        print(f"Open ports: {open_ports}")
    
    # Run the test
    asyncio.run(test())