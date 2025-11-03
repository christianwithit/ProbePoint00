"""
Base plugin class for ProbePoint security check plugins.

All plugins must inherit from BasePlugin and implement the run() method.
"""

import logging
from typing import List, Dict, Any


class BasePlugin:
    """
    Base class for all ProbePoint security check plugins.
    
    Plugins should inherit from this class and implement the run() method
    to perform security checks on scan results.
    
    Attributes:
        name (str): Human-readable name of the plugin
        description (str): Brief description of what the plugin checks
        version (str): Plugin version string
    """
    
    name: str = "Base Plugin"
    description: str = "Base plugin class - should be overridden"
    version: str = "0.1.0"
    
    def __init__(self):
        """Initialize the plugin and set up logging."""
        self.logger = logging.getLogger(f"probepoint.plugin.{self.name}")
    
    async def run(self, scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Execute the plugin's security checks.
        
        This method must be implemented by all plugin subclasses.
        
        Args:
            scan_results (dict): Dictionary containing scan results with the following structure:
                {
                    'metadata': {
                        'probepoint_version': str,
                        'scan_time': str,
                        'duration_seconds': float,
                        'target': str
                    },
                    'open_ports': List[int],
                    'services': {
                        port: {
                            'port': int,
                            'service': str,
                            'product': str,
                            'version': str,
                            'banner': str
                        }
                    },
                    'findings': List[dict]
                }
        
        Returns:
            List[dict]: List of finding dictionaries. Each finding should have the structure:
                {
                    'plugin': str,        # Name of the plugin that generated the finding
                    'port': int,          # Port number where the issue was found
                    'severity': str,      # Severity level: 'low', 'medium', 'high', or 'critical'
                    'title': str,         # Short title describing the finding
                    'description': str,   # Detailed description of the security issue
                    'remediation': str    # Recommended steps to fix the issue
                }
        
        Raises:
            NotImplementedError: This method must be implemented by subclasses
        
        Example:
            >>> findings = await plugin.run(scan_results)
            >>> print(findings[0])
            {
                'plugin': 'HTTP Security Headers',
                'port': 80,
                'severity': 'medium',
                'title': 'Missing X-Frame-Options Header',
                'description': 'The X-Frame-Options security header is not set',
                'remediation': 'Add X-Frame-Options header to HTTP responses'
            }
        """
        raise NotImplementedError(
            f"Plugin {self.__class__.__name__} must implement the run() method"
        )
