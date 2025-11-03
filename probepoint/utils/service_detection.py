"""
Service Detection and Fingerprinting

This module provides functionality to identify services running on open ports
by analyzing port numbers and banner data.
"""

import re
import logging
from typing import Optional

logger = logging.getLogger(__name__)


def fingerprint_service(port: int, banner: str) -> dict:
    """
    Identify service based on port number and banner data.
    
    Uses a combination of:
    1. Port-based identification (well-known ports)
    2. Banner-based identification (regex pattern matching)
    3. Product and version extraction from banners
    
    Args:
        port: Port number (e.g., 80, 443, 22)
        banner: Banner string captured from the service (may be empty)
    
    Returns:
        Dictionary containing service information:
        {
            'port': 80,
            'service': 'http',
            'product': 'nginx',
            'version': '1.18.0',
            'banner': 'Server: nginx/1.18.0'
        }
    
    Examples:
        >>> fingerprint_service(22, "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")
        {'port': 22, 'service': 'ssh', 'product': 'OpenSSH_8.2p1', 'version': None, 'banner': '...'}
        
        >>> fingerprint_service(80, "Server: nginx/1.18.0")
        {'port': 80, 'service': 'http', 'product': 'nginx', 'version': '1.18.0', 'banner': '...'}
    
    Note:
        This function handles errors gracefully and will always return a valid
        service_info dictionary, even if fingerprinting fails.
    """
    try:
        # Validate port number
        if not isinstance(port, int) or port < 1 or port > 65535:
            logger.warning(f"Invalid port number: {port}, using 0")
            port = 0
        
        # Ensure banner is a string
        if not isinstance(banner, str):
            logger.warning(f"Banner is not a string (type: {type(banner)}), converting")
            banner = str(banner) if banner else ""
        
        service_info = {
            'port': port,
            'service': 'unknown',
            'product': None,
            'version': None,
            'banner': banner
        }
        
        logger.debug(f"Fingerprinting service on port {port} with banner: {banner[:50] if banner else '(empty)'}")
        
        # Phase 1: Port-based identification
        # Map well-known ports to their typical services
        port_service_map = {
        21: 'ftp',
        22: 'ssh',
        23: 'telnet',
        25: 'smtp',
        53: 'dns',
        80: 'http',
        110: 'pop3',
        143: 'imap',
        443: 'https',
        445: 'smb',
        3306: 'mysql',
        3389: 'rdp',
        5432: 'postgresql',
        5900: 'vnc',
        6379: 'redis',
        8000: 'http',
        8080: 'http',
        8443: 'https',
        9200: 'elasticsearch',
            27017: 'mongodb',
        }
        
        if port in port_service_map:
            service_info['service'] = port_service_map[port]
        
        # Phase 2: Banner-based identification and refinement
        # Only process if we have banner data
        if banner:
            # SSH Service Detection
            if 'SSH' in banner.upper():
                service_info['service'] = 'ssh'
                # Extract SSH version and product: SSH-2.0-OpenSSH_8.2p1
                match = re.search(r'SSH-[\d.]+-(\S+)', banner, re.IGNORECASE)
                if match:
                    product_version = match.group(1)
                    service_info['product'] = product_version
                    # Try to extract version if format is Product_Version
                    version_match = re.search(r'_(\d+\.\d+[\w.]*)', product_version)
                    if version_match:
                        service_info['version'] = version_match.group(1)
            
            # HTTP/HTTPS Service Detection
            elif 'HTTP' in banner.upper() or 'SERVER:' in banner.upper():
                # Confirm it's HTTP if not already set
                if service_info['service'] == 'unknown':
                    service_info['service'] = 'http'
                
                # Extract server information: Server: nginx/1.18.0
                match = re.search(r'Server:\s*(\S+)', banner, re.IGNORECASE)
                if match:
                    server = match.group(1)
                    # Split product and version if format is product/version
                    if '/' in server:
                        parts = server.split('/', 1)
                        service_info['product'] = parts[0]
                        service_info['version'] = parts[1]
                    else:
                        service_info['product'] = server
            
            # FTP Service Detection
            elif 'FTP' in banner.upper():
                service_info['service'] = 'ftp'
                # Extract FTP server info: 220 ProFTPD 1.3.5 Server
                match = re.search(r'(\w+)\s+([\d.]+)', banner)
                if match:
                    service_info['product'] = match.group(1)
                    service_info['version'] = match.group(2)
            
            # SMTP Service Detection
            elif 'SMTP' in banner.upper() or banner.startswith('220'):
                service_info['service'] = 'smtp'
                # Extract SMTP server: 220 mail.example.com ESMTP Postfix
                match = re.search(r'ESMTP\s+(\S+)', banner, re.IGNORECASE)
                if match:
                    service_info['product'] = match.group(1)
                else:
                    # Try generic pattern: 220 hostname Product
                    match = re.search(r'220\s+\S+\s+(\S+)', banner)
                    if match:
                        service_info['product'] = match.group(1)
            
            # MySQL Service Detection
            elif 'MYSQL' in banner.upper() or port == 3306:
                service_info['service'] = 'mysql'
                # MySQL banners often contain version info
                match = re.search(r'(\d+\.\d+\.\d+)', banner)
                if match:
                    service_info['version'] = match.group(1)
                    service_info['product'] = 'MySQL'
            
            # PostgreSQL Service Detection
            elif 'POSTGRES' in banner.upper() or port == 5432:
                service_info['service'] = 'postgresql'
                service_info['product'] = 'PostgreSQL'
            
            # Redis Service Detection
            elif 'REDIS' in banner.upper() or banner.startswith('-ERR'):
                service_info['service'] = 'redis'
                service_info['product'] = 'Redis'
            
            # MongoDB Service Detection
            elif port == 27017 or 'MONGODB' in banner.upper():
                service_info['service'] = 'mongodb'
                service_info['product'] = 'MongoDB'
            
            # Elasticsearch Detection
            elif port == 9200 or 'ELASTICSEARCH' in banner.upper():
                service_info['service'] = 'elasticsearch'
                service_info['product'] = 'Elasticsearch'
            
            # Apache Detection (common HTTP server)
            elif 'APACHE' in banner.upper():
                service_info['service'] = 'http'
                # Extract Apache version: Apache/2.4.41
                match = re.search(r'Apache/([\d.]+)', banner, re.IGNORECASE)
                if match:
                    service_info['product'] = 'Apache'
                    service_info['version'] = match.group(1)
                else:
                    service_info['product'] = 'Apache'
            
            # Nginx Detection (common HTTP server)
            elif 'NGINX' in banner.upper():
                service_info['service'] = 'http'
                # Extract nginx version: nginx/1.18.0
                match = re.search(r'nginx/([\d.]+)', banner, re.IGNORECASE)
                if match:
                    service_info['product'] = 'nginx'
                    service_info['version'] = match.group(1)
                else:
                    service_info['product'] = 'nginx'
    
        logger.debug(
            f"Fingerprinting complete for port {port}: "
            f"service={service_info['service']}, product={service_info['product']}"
        )
        return service_info
    
    except Exception as e:
        logger.error(f"Error during service fingerprinting for port {port}: {e}", exc_info=True)
        # Return basic service info with error
        return {
            'port': port if isinstance(port, int) else 0,
            'service': 'unknown',
            'product': None,
            'version': None,
            'banner': banner if isinstance(banner, str) else '',
            'error': str(e)
        }


# For testing
if __name__ == "__main__":
    # Test cases
    test_cases = [
        (22, "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"),
        (80, "Server: nginx/1.18.0"),
        (80, "Server: Apache/2.4.41 (Ubuntu)"),
        (443, ""),
        (3306, "5.7.33-0ubuntu0.18.04.1"),
        (21, "220 ProFTPD 1.3.5 Server"),
        (25, "220 mail.example.com ESMTP Postfix"),
        (8080, "HTTP/1.1 200 OK\r\nServer: Apache-Coyote/1.1"),
    ]
    
    print("Service Fingerprinting Tests:")
    print("=" * 60)
    
    for port, banner in test_cases:
        result = fingerprint_service(port, banner)
        print(f"\nPort: {port}")
        print(f"Banner: {banner[:50]}...")
        print(f"Service: {result['service']}")
        print(f"Product: {result['product']}")
        print(f"Version: {result['version']}")
