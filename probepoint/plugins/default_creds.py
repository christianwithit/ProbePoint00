"""
Default Credentials Plugin

This plugin checks common services for default or weak credentials
that are often left unchanged after installation.
"""

import asyncio
import logging
from typing import List, Dict, Any, Tuple, Optional

from probepoint.plugins.base import BasePlugin


class DefaultCredsPlugin(BasePlugin):
    """
    Check for default credentials on common services.
    
    This plugin attempts to authenticate to identified services using
    common default credentials. It limits authentication attempts to
    prevent account lockouts and reports critical findings when
    default credentials are successful.
    """
    
    name = "Default Credentials"
    description = "Tests for default/common credentials on services"
    version = "0.1.0"
    
    # Maximum authentication attempts per service to prevent lockouts
    MAX_ATTEMPTS_PER_SERVICE = 3
    
    # Dictionary mapping service types to lists of (username, password) tuples
    DEFAULT_CREDS = {
        'ssh': [
            ('admin', 'admin'),
            ('root', 'root'),
            ('admin', 'password'),
        ],
        'ftp': [
            ('anonymous', ''),
            ('ftp', 'ftp'),
            ('admin', 'admin'),
        ],
        'mysql': [
            ('root', ''),
            ('root', 'root'),
            ('admin', 'admin'),
        ],
    }
    
    def __init__(self):
        """Initialize the Default Credentials plugin."""
        super().__init__()
    
    async def run(self, scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Execute default credential checks on identified services.
        
        Args:
            scan_results: Dictionary containing scan results with services information
        
        Returns:
            List of critical findings when default credentials succeed
        """
        findings = []
        target = scan_results['metadata']['target']
        services = scan_results.get('services', {})
        
        # Identify services that we can test for default credentials
        for port, service_info in services.items():
            service_type = service_info.get('service', '').lower()
            
            # Check if we have default credentials for this service type
            if service_type in self.DEFAULT_CREDS:
                self.logger.info(
                    f"Testing default credentials on {service_type} service at port {port}"
                )
                
                # Test credentials for this service
                finding = await self.test_credentials(target, port, service_type, service_info)
                
                if finding:
                    findings.append(finding)
        
        return findings
    
    async def test_credentials(
        self,
        target: str,
        port: int,
        service_type: str,
        service_info: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        Test default credentials for a specific service.
        
        Args:
            target: Target IP address or hostname
            port: Port number where service is running
            service_type: Type of service (ssh, ftp, mysql)
            service_info: Service information dictionary
        
        Returns:
            Finding dictionary if default credentials succeed, None otherwise
        """
        credentials = self.DEFAULT_CREDS.get(service_type, [])
        
        # Limit attempts to prevent lockouts
        credentials_to_test = credentials[:self.MAX_ATTEMPTS_PER_SERVICE]
        
        self.logger.debug(
            f"Testing {len(credentials_to_test)} credential pair(s) for {service_type} on port {port}"
        )
        
        # Test each credential pair
        for username, password in credentials_to_test:
            try:
                # Test based on service type
                if service_type == 'ssh':
                    success = await self._test_ssh(target, port, username, password)
                elif service_type == 'ftp':
                    success = await self._test_ftp(target, port, username, password)
                elif service_type == 'mysql':
                    success = await self._test_mysql(target, port, username, password)
                else:
                    self.logger.warning(f"Unsupported service type: {service_type}")
                    continue
                
                # If authentication succeeded, create critical finding
                if success:
                    self.logger.warning(
                        f"Default credentials found on {service_type} at {target}:{port} "
                        f"(username: {username})"
                    )
                    
                    return {
                        'plugin': self.name,
                        'port': port,
                        'severity': 'critical',
                        'title': f'Default Credentials on {service_type.upper()} Service',
                        'description': (
                            f'The {service_type.upper()} service on port {port} accepts '
                            f'default credentials (username: "{username}", password: "{password}"). '
                            f'This allows unauthorized access to the service and represents '
                            f'a critical security vulnerability.'
                        ),
                        'remediation': (
                            f'Immediately change the default credentials for the {service_type.upper()} '
                            f'service. Use strong, unique passwords and consider implementing '
                            f'additional authentication mechanisms such as key-based authentication '
                            f'(for SSH) or IP-based access controls.'
                        )
                    }
            
            except Exception as e:
                self.logger.debug(
                    f"Error testing {service_type} credentials on port {port}: {e}"
                )
                continue
        
        # No default credentials found
        self.logger.debug(f"No default credentials found for {service_type} on port {port}")
        return None
    
    async def _test_ssh(
        self,
        target: str,
        port: int,
        username: str,
        password: str
    ) -> bool:
        """
        Test SSH credentials.
        
        Args:
            target: Target IP address or hostname
            port: SSH port number
            username: Username to test
            password: Password to test
        
        Returns:
            True if authentication succeeds, False otherwise
        """
        try:
            # Try to import paramiko (SSH library)
            import paramiko
            
            # Create SSH client
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            # Attempt connection with timeout
            client.connect(
                hostname=target,
                port=port,
                username=username,
                password=password,
                timeout=5,
                allow_agent=False,
                look_for_keys=False,
                banner_timeout=5
            )
            
            # If we get here, authentication succeeded
            client.close()
            return True
        
        except paramiko.AuthenticationException:
            # Authentication failed - this is expected for wrong credentials
            return False
        except paramiko.SSHException as e:
            # SSH protocol error
            self.logger.debug(f"SSH protocol error: {e}")
            return False
        except ImportError:
            self.logger.warning(
                "paramiko library not installed - SSH credential testing disabled. "
                "Install with: pip install paramiko"
            )
            return False
        except Exception as e:
            # Other errors (connection timeout, network error, etc.)
            self.logger.debug(f"SSH connection error: {e}")
            return False
    
    async def _test_ftp(
        self,
        target: str,
        port: int,
        username: str,
        password: str
    ) -> bool:
        """
        Test FTP credentials.
        
        Args:
            target: Target IP address or hostname
            port: FTP port number
            username: Username to test
            password: Password to test
        
        Returns:
            True if authentication succeeds, False otherwise
        """
        try:
            # Use asyncio to run FTP connection in executor to avoid blocking
            import ftplib
            
            # Create FTP connection with timeout
            ftp = ftplib.FTP()
            ftp.connect(target, port, timeout=5)
            
            # Attempt login
            ftp.login(username, password)
            
            # If we get here, authentication succeeded
            ftp.quit()
            return True
        
        except ftplib.error_perm:
            # Authentication failed - this is expected for wrong credentials
            return False
        except Exception as e:
            # Other errors (connection timeout, network error, etc.)
            self.logger.debug(f"FTP connection error: {e}")
            return False
    
    async def _test_mysql(
        self,
        target: str,
        port: int,
        username: str,
        password: str
    ) -> bool:
        """
        Test MySQL credentials.
        
        Args:
            target: Target IP address or hostname
            port: MySQL port number
            username: Username to test
            password: Password to test
        
        Returns:
            True if authentication succeeds, False otherwise
        """
        try:
            # Try to import mysql connector
            import mysql.connector
            
            # Attempt connection with timeout
            connection = mysql.connector.connect(
                host=target,
                port=port,
                user=username,
                password=password,
                connect_timeout=5
            )
            
            # If we get here, authentication succeeded
            connection.close()
            return True
        
        except mysql.connector.errors.ProgrammingError:
            # Authentication failed - this is expected for wrong credentials
            return False
        except mysql.connector.errors.DatabaseError:
            # Database error (could be auth failure or other issue)
            return False
        except ImportError:
            self.logger.warning(
                "mysql-connector-python library not installed - MySQL credential testing disabled. "
                "Install with: pip install mysql-connector-python"
            )
            return False
        except Exception as e:
            # Other errors (connection timeout, network error, etc.)
            self.logger.debug(f"MySQL connection error: {e}")
            return False
