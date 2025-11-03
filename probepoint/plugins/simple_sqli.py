"""
Simple SQL Injection Plugin

This plugin performs non-destructive SQL injection testing on HTTP services
by sending test payloads and analyzing responses for SQL error patterns.
"""

import re
import logging
from typing import List, Dict, Any
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

import aiohttp

from probepoint.plugins.base import BasePlugin


class SimpleSQLiPlugin(BasePlugin):
    """
    Lightweight SQL injection detection plugin.
    
    This plugin tests HTTP services for potential SQL injection vulnerabilities
    by sending non-destructive test payloads and checking for SQL error messages
    in the responses. All tests are read-only and designed to avoid any data
    modification or service disruption.
    """
    
    name = "Simple SQLi Probe"
    description = "Non-destructive SQL injection testing"
    version = "0.1.0"
    
    # Non-destructive SQL injection test payloads
    # These are designed to trigger errors without modifying data
    TEST_PAYLOADS = [
        "'",                    # Single quote - basic syntax error
        "1' OR '1'='1",        # Classic SQLi pattern
        "' OR 1=1--",          # Comment-based injection
        "1' AND '1'='2",       # False condition test
        "' OR 'a'='a",         # Alternative true condition
        "1' ORDER BY 1--",     # ORDER BY probe
        "1' UNION SELECT NULL--",  # UNION-based probe
    ]
    
    # Regex patterns to detect SQL error messages in responses
    ERROR_PATTERNS = [
        # MySQL errors
        r'SQL syntax.*MySQL',
        r'Warning.*mysql_',
        r'MySQLSyntaxErrorException',
        r'valid MySQL result',
        r'check the manual that corresponds to your MySQL',
        
        # PostgreSQL errors
        r'PostgreSQL.*ERROR',
        r'Warning.*\Wpg_',
        r'valid PostgreSQL result',
        r'Npgsql\.',
        
        # Microsoft SQL Server errors
        r'Driver.*SQL[\-\_\ ]*Server',
        r'OLE DB.*SQL Server',
        r'(\W|\A)SQL Server.*Driver',
        r'Warning.*mssql_',
        r'Microsoft SQL Native Client error',
        
        # SQLite errors
        r'SQLite/JDBCDriver',
        r'SQLite\.Exception',
        r'System\.Data\.SQLite\.SQLiteException',
        r'Warning.*sqlite_',
        r'SQLite error',
        
        # Oracle errors
        r'ORA-[0-9][0-9][0-9][0-9]',
        r'Oracle error',
        r'Oracle.*Driver',
        r'Warning.*\Woci_',
        
        # Generic SQL errors
        r'SQL syntax error',
        r'syntax error.*SQL',
        r'unclosed quotation mark',
        r'quoted string not properly terminated',
    ]
    
    def __init__(self):
        """Initialize the Simple SQLi plugin."""
        super().__init__()
        # Compile regex patterns for better performance
        self.compiled_patterns = [
            re.compile(pattern, re.IGNORECASE) for pattern in self.ERROR_PATTERNS
        ]
    
    async def run(self, scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Execute SQL injection tests on HTTP services.
        
        Args:
            scan_results: Dictionary containing scan results with services information
        
        Returns:
            List of findings for potential SQL injection vulnerabilities
        """
        findings = []
        target = scan_results['metadata']['target']
        services = scan_results.get('services', {})
        
        # Identify HTTP/HTTPS services from scan results
        for port, service_info in services.items():
            service_type = service_info.get('service', '').lower()
            
            # Check if this is an HTTP or HTTPS service
            if service_type in ['http', 'https']:
                self.logger.info(f"Testing for SQL injection on port {port}")
                
                # Test this service for SQLi vulnerabilities
                service_findings = await self.test_sqli(target, port, service_type)
                findings.extend(service_findings)
        
        return findings
    
    async def test_sqli(
        self, 
        target: str, 
        port: int,
        service_type: str = 'http'
    ) -> List[Dict[str, Any]]:
        """
        Test a specific HTTP service for SQL injection vulnerabilities.
        
        Args:
            target: Target IP address or hostname
            port: Port number to test
            service_type: Service type ('http' or 'https')
        
        Returns:
            List of findings for potential SQLi vulnerabilities on this service
        """
        findings = []
        
        # Determine protocol
        protocol = 'https' if service_type == 'https' else 'http'
        base_url = f"{protocol}://{target}:{port}/"
        
        try:
            # Create aiohttp session with timeout
            timeout = aiohttp.ClientTimeout(total=10)
            
            async with aiohttp.ClientSession(timeout=timeout) as session:
                # First, get the base page to establish a baseline
                baseline_response = await self._get_baseline(session, base_url)
                
                if baseline_response is None:
                    self.logger.debug(f"Could not establish baseline for {base_url}")
                    return findings
                
                # Test common endpoints with SQLi payloads
                test_endpoints = [
                    '/',
                    '/index.php',
                    '/search',
                    '/login',
                    '/api',
                ]
                
                for endpoint in test_endpoints:
                    url = urljoin(base_url, endpoint)
                    
                    # Test with GET parameters
                    get_findings = await self._test_get_parameters(
                        session, url, baseline_response, port
                    )
                    findings.extend(get_findings)
                    
                    # Limit findings to avoid excessive testing
                    if len(findings) >= 3:
                        self.logger.info(
                            f"Found {len(findings)} potential SQLi issues on port {port}, "
                            "stopping further tests"
                        )
                        break
        
        except aiohttp.ClientError as e:
            self.logger.warning(
                f"HTTP client error while testing SQLi on {base_url}: {e}"
            )
        except Exception as e:
            self.logger.error(
                f"Unexpected error while testing SQLi on {base_url}: "
                f"{type(e).__name__}: {e}"
            )
        
        return findings
    
    async def _get_baseline(
        self, 
        session: aiohttp.ClientSession, 
        url: str
    ) -> Dict[str, Any]:
        """
        Get baseline response from the target to compare against.
        
        Args:
            session: aiohttp session
            url: URL to request
        
        Returns:
            Dictionary with baseline response data or None if request fails
        """
        try:
            async with session.get(url, ssl=False, allow_redirects=True) as response:
                text = await response.text()
                return {
                    'status': response.status,
                    'text': text,
                    'length': len(text)
                }
        except Exception as e:
            self.logger.debug(f"Failed to get baseline from {url}: {e}")
            return None
    
    async def _test_get_parameters(
        self,
        session: aiohttp.ClientSession,
        url: str,
        baseline: Dict[str, Any],
        port: int
    ) -> List[Dict[str, Any]]:
        """
        Test GET parameters with SQL injection payloads.
        
        Args:
            session: aiohttp session
            url: URL to test
            baseline: Baseline response for comparison
            port: Port number being tested
        
        Returns:
            List of findings for this URL
        """
        findings = []
        
        # Common parameter names to test
        test_params = ['id', 'page', 'user', 'search', 'q', 'query', 'item']
        
        for param_name in test_params:
            for payload in self.TEST_PAYLOADS:
                # Construct URL with payload
                test_url = f"{url}?{param_name}={payload}"
                
                try:
                    async with session.get(
                        test_url, 
                        ssl=False, 
                        allow_redirects=True
                    ) as response:
                        response_text = await response.text()
                        
                        # Check for SQL error patterns in response
                        detected_error = self._check_for_sql_errors(response_text)
                        
                        if detected_error:
                            finding = {
                                'plugin': self.name,
                                'port': port,
                                'severity': 'high',
                                'title': 'Potential SQL Injection Vulnerability',
                                'description': (
                                    f'SQL error pattern detected when testing parameter '
                                    f'"{param_name}" with payload "{payload}" at {url}. '
                                    f'The response contained: "{detected_error}". '
                                    f'This may indicate a SQL injection vulnerability.'
                                ),
                                'remediation': (
                                    'Use parameterized queries (prepared statements) instead of '
                                    'string concatenation for SQL queries. Validate and sanitize '
                                    'all user input. Implement proper error handling that does not '
                                    'expose database error messages to users. Consider using an ORM '
                                    'framework that provides built-in SQL injection protection.'
                                )
                            }
                            findings.append(finding)
                            
                            self.logger.info(
                                f"Potential SQLi found on port {port} at {url} "
                                f"with parameter {param_name}"
                            )
                            
                            # Stop testing this parameter after finding vulnerability
                            break
                
                except aiohttp.ClientError as e:
                    self.logger.debug(
                        f"Request error while testing {test_url}: {e}"
                    )
                    continue
                except Exception as e:
                    self.logger.debug(
                        f"Error testing {test_url}: {type(e).__name__}: {e}"
                    )
                    continue
            
            # Limit findings per URL
            if len(findings) >= 2:
                break
        
        return findings
    
    def _check_for_sql_errors(self, response_text: str) -> str:
        """
        Check response text for SQL error patterns.
        
        Args:
            response_text: HTTP response body text
        
        Returns:
            Matched error pattern string if found, empty string otherwise
        """
        # Limit search to first 10KB to avoid performance issues
        search_text = response_text[:10240]
        
        for pattern in self.compiled_patterns:
            match = pattern.search(search_text)
            if match:
                # Return a snippet of the matched error (max 200 chars)
                start = max(0, match.start() - 50)
                end = min(len(search_text), match.end() + 50)
                snippet = search_text[start:end].strip()
                
                # Clean up the snippet
                snippet = ' '.join(snippet.split())
                if len(snippet) > 200:
                    snippet = snippet[:200] + '...'
                
                return snippet
        
        return ''
