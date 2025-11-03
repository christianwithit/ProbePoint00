"""
HTTP Security Headers Plugin

This plugin checks HTTP/HTTPS services for missing security headers
that help protect against common web vulnerabilities.
"""

import asyncio
import logging
from typing import List, Dict, Any

import aiohttp

from probepoint.plugins.base import BasePlugin


class HTTPHeaderPlugin(BasePlugin):
    """
    Check for missing HTTP security headers on web services.
    
    This plugin identifies HTTP and HTTPS services from scan results,
    sends GET requests to them, and checks for the presence of important
    security headers that help protect against various attacks.
    """
    
    name = "HTTP Security Headers"
    description = "Identifies missing security headers on HTTP services"
    version = "0.1.0"
    
    # Dictionary mapping header names to their severity levels
    REQUIRED_HEADERS = {
        'X-Frame-Options': 'medium',
        'X-Content-Type-Options': 'low',
        'Content-Security-Policy': 'medium',
        'Strict-Transport-Security': 'high',  # HTTPS only
        'X-XSS-Protection': 'low'
    }
    
    def __init__(self):
        """Initialize the HTTP Headers plugin."""
        super().__init__()
    
    async def run(self, scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Execute HTTP security header checks.
        
        Args:
            scan_results: Dictionary containing scan results with services information
        
        Returns:
            List of findings for missing security headers
        """
        findings = []
        target = scan_results['metadata']['target']
        services = scan_results.get('services', {})
        
        # Identify HTTP/HTTPS services from scan results
        for port, service_info in services.items():
            service_type = service_info.get('service', '').lower()
            
            # Check if this is an HTTP or HTTPS service
            if service_type in ['http', 'https']:
                self.logger.info(f"Checking HTTP headers on port {port}")
                
                # Check headers for this service
                service_findings = await self.check_headers(target, port, service_info)
                findings.extend(service_findings)
        
        return findings
    
    async def check_headers(
        self, 
        target: str, 
        port: int, 
        service_info: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        Check HTTP headers for security issues on a specific port.
        
        Args:
            target: Target IP address or hostname
            port: Port number to check
            service_info: Service information dictionary
        
        Returns:
            List of findings for missing headers on this service
        """
        findings = []
        service_type = service_info.get('service', 'http').lower()
        
        # Determine protocol (http or https)
        protocol = 'https' if service_type == 'https' else 'http'
        url = f"{protocol}://{target}:{port}/"
        
        try:
            # Create aiohttp session with timeout
            timeout = aiohttp.ClientTimeout(total=5)
            
            async with aiohttp.ClientSession(timeout=timeout) as session:
                # Send GET request to the service
                # For HTTPS, disable SSL verification for testing purposes
                async with session.get(
                    url, 
                    ssl=False,
                    allow_redirects=True
                ) as response:
                    headers = response.headers
                    
                    self.logger.debug(
                        f"Received response from {url} with {len(headers)} headers"
                    )
                    
                    # Check each required header
                    for header_name, severity in self.REQUIRED_HEADERS.items():
                        # Special handling for HSTS - only check on HTTPS
                        if header_name == 'Strict-Transport-Security' and protocol != 'https':
                            continue
                        
                        # Check if header is present (case-insensitive)
                        if header_name not in headers:
                            finding = {
                                'plugin': self.name,
                                'port': port,
                                'severity': severity,
                                'title': f'Missing {header_name} Header',
                                'description': (
                                    f'The {header_name} security header is not set on the '
                                    f'{protocol.upper()} service running on port {port}. '
                                    f'This header helps protect against specific types of attacks.'
                                ),
                                'remediation': self._get_remediation(header_name)
                            }
                            findings.append(finding)
                            self.logger.debug(
                                f"Found missing header: {header_name} on port {port}"
                            )
        
        except aiohttp.ClientConnectorError as e:
            self.logger.warning(
                f"Connection error while checking headers on {url}: {e}"
            )
        except aiohttp.ClientError as e:
            self.logger.warning(
                f"HTTP client error while checking headers on {url}: {e}"
            )
        except asyncio.TimeoutError:
            self.logger.warning(
                f"Timeout while checking headers on {url}"
            )
        except Exception as e:
            self.logger.error(
                f"Unexpected error while checking headers on {url}: {type(e).__name__}: {e}"
            )
        
        return findings
    
    def _get_remediation(self, header_name: str) -> str:
        """
        Get remediation advice for a specific missing header.
        
        Args:
            header_name: Name of the missing header
        
        Returns:
            Remediation advice string
        """
        remediation_map = {
            'X-Frame-Options': (
                'Add "X-Frame-Options: DENY" or "X-Frame-Options: SAMEORIGIN" '
                'header to HTTP responses to prevent clickjacking attacks.'
            ),
            'X-Content-Type-Options': (
                'Add "X-Content-Type-Options: nosniff" header to HTTP responses '
                'to prevent MIME type sniffing attacks.'
            ),
            'Content-Security-Policy': (
                'Add "Content-Security-Policy" header with appropriate directives '
                'to help prevent XSS, clickjacking, and other code injection attacks. '
                'Example: "Content-Security-Policy: default-src \'self\'"'
            ),
            'Strict-Transport-Security': (
                'Add "Strict-Transport-Security: max-age=31536000; includeSubDomains" '
                'header to HTTPS responses to enforce secure connections and prevent '
                'protocol downgrade attacks.'
            ),
            'X-XSS-Protection': (
                'Add "X-XSS-Protection: 1; mode=block" header to HTTP responses '
                'to enable browser XSS filtering (note: this is deprecated in favor '
                'of Content-Security-Policy but still useful for older browsers).'
            )
        }
        
        return remediation_map.get(
            header_name,
            f'Add {header_name} header to HTTP responses with appropriate value.'
        )
