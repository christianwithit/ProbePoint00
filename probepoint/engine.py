"""
Scanner Engine - Core orchestration component for ProbePoint

This module contains the ScanEngine class that coordinates all scanning operations.
"""

import asyncio
import importlib
import inspect
import logging
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any

from probepoint.utils.network import scan_ports, parse_port_range, grab_banner
from probepoint.utils.service_detection import fingerprint_service
from probepoint.plugins.base import BasePlugin
from probepoint.reporters.json_reporter import JSONReporter
from probepoint.reporters.csv_reporter import CSVReporter
from probepoint.reporters.html_reporter import HTMLReporter

# Set up logger for plugin loading
logger = logging.getLogger(__name__)


class ScanEngine:
    """
    Main scanning orchestrator that coordinates all scanning operations.
    
    The ScanEngine manages the complete scan workflow including port scanning,
    service detection, plugin execution, and result collection.
    """
    
    def __init__(self, target: str, config: dict):
        """
        Initialize the Scanner Engine.
        
        Args:
            target: Target IP address or hostname to scan
            config: Configuration dictionary containing scan parameters
                   (e.g., ports, timeout, plugins)
        """
        self.target = target
        self.config = config
        
        # Initialize results structure
        self.results = {
            'metadata': {
                'probepoint_version': '0.1.0',
                'scan_time': None,
                'duration_seconds': 0,
                'target': target
            },
            'open_ports': [],
            'services': {},
            'findings': []
        }
    
    async def run_full_scan(self) -> dict:
        """
        Execute complete scan workflow.
        
        Orchestrates the scanning process:
        1. Port scanning phase
        2. Service detection phase
        3. Plugin execution phase
        4. Report generation phase
        
        Returns:
            Dictionary containing complete scan results
        
        Raises:
            ConnectionError: If network connectivity issues prevent scanning
            TimeoutError: If operations take too long
            PermissionError: If insufficient privileges for operations
        """
        # Record start time
        start_time = time.time()
        self.results['metadata']['scan_time'] = datetime.now().isoformat()
        
        try:
            # Phase 1: Port scanning
            logger.info(f"Starting port scan phase for {self.target}")
            try:
                await self.scan_ports()
                logger.info(f"Port scan complete: {len(self.results['open_ports'])} ports found")
            except ConnectionError as e:
                logger.error(f"Port scanning failed: {e}")
                raise
            except Exception as e:
                logger.error(f"Unexpected error during port scanning: {e}", exc_info=True)
                raise ConnectionError(f"Port scanning failed: {e}") from e
            
            # Phase 2: Service detection
            if self.results['open_ports']:
                logger.info("Starting service detection phase")
                try:
                    await self.detect_services()
                    logger.info(f"Service detection complete: {len(self.results['services'])} services identified")
                except Exception as e:
                    logger.error(f"Service detection failed: {e}", exc_info=True)
                    # Continue even if service detection fails
                    logger.warning("Continuing scan without complete service information")
            else:
                logger.info("No open ports found, skipping service detection")
            
            # Phase 3: Plugin execution
            logger.info("Starting plugin execution phase")
            try:
                await self.run_plugins()
                logger.info(f"Plugin execution complete: {len(self.results['findings'])} findings generated")
            except Exception as e:
                logger.error(f"Plugin execution failed: {e}", exc_info=True)
                # Continue even if plugins fail
                logger.warning("Continuing scan without complete plugin results")
            
            # Calculate scan duration
            duration = time.time() - start_time
            self.results['metadata']['duration_seconds'] = round(duration, 2)
            logger.info(f"Scan completed in {duration:.2f} seconds")
            
            # Phase 4: Report generation
            logger.info("Generating scan report")
            try:
                self.generate_report()
            except Exception as e:
                logger.error(f"Report generation failed: {e}", exc_info=True)
                # Don't fail the entire scan if report generation fails
                logger.warning("Scan completed but report generation failed")
            
            return self.results
            
        except KeyboardInterrupt:
            logger.warning("Scan interrupted by user (Ctrl+C)")
            # Calculate partial duration
            duration = time.time() - start_time
            self.results['metadata']['duration_seconds'] = round(duration, 2)
            self.results['metadata']['interrupted'] = True
            raise
        except Exception as e:
            # Calculate partial duration
            duration = time.time() - start_time
            self.results['metadata']['duration_seconds'] = round(duration, 2)
            self.results['metadata']['error'] = str(e)
            logger.error(f"Scan failed: {e}", exc_info=True)
            raise
    
    async def scan_ports(self):
        """
        Scan ports using network utilities.
        
        Parses the port specification from config and performs
        asynchronous port scanning on the target.
        
        Raises:
            ValueError: If port specification is invalid
            ConnectionError: If network connectivity issues prevent scanning
        """
        try:
            # Get port specification from config (default to 1-1000)
            port_spec = self.config.get('ports', '1-1000')
            logger.debug(f"Port specification: {port_spec}")
            
            # Parse port specification into list of ports
            try:
                ports = parse_port_range(port_spec)
                logger.info(f"Scanning {len(ports)} ports on {self.target}")
            except ValueError as e:
                logger.error(f"Invalid port specification '{port_spec}': {e}")
                raise
            
            # Perform asynchronous port scan
            open_ports = await scan_ports(self.target, ports)
            
            # Store results
            self.results['open_ports'] = open_ports
            
        except ValueError:
            # Re-raise validation errors
            raise
        except ConnectionError:
            # Re-raise connection errors
            raise
        except Exception as e:
            logger.error(f"Port scanning failed: {e}", exc_info=True)
            raise ConnectionError(f"Port scanning failed for {self.target}") from e
    
    async def detect_services(self):
        """
        Detect services running on open ports.
        
        For each open port discovered during port scanning:
        1. Attempts to grab banner data from the service
        2. Fingerprints the service based on port and banner
        3. Stores service information in results
        
        Service information includes:
        - Port number
        - Service type (http, ssh, ftp, etc.)
        - Product name (nginx, OpenSSH, etc.)
        - Version (if detectable)
        - Raw banner data
        
        Note: Errors in individual service detection are logged but don't stop
        the overall detection process.
        """
        if not self.results['open_ports']:
            logger.debug("No open ports to detect services on")
            return
        
        logger.info(f"Detecting services on {len(self.results['open_ports'])} open ports")
        
        # Process each open port
        for port in self.results['open_ports']:
            try:
                logger.debug(f"Detecting service on port {port}")
                
                # Attempt to grab banner from the service
                banner = await grab_banner(self.target, port)
                
                # Fingerprint the service based on port and banner
                service_info = fingerprint_service(port, banner)
                
                # Store service info in results dictionary (port → service_info)
                self.results['services'][port] = service_info
                
                logger.debug(
                    f"Port {port}: {service_info.get('service', 'unknown')} "
                    f"({service_info.get('product', 'N/A')})"
                )
                
            except Exception as e:
                # Log error but continue with other ports
                logger.error(f"Failed to detect service on port {port}: {e}", exc_info=True)
                # Store minimal service info
                self.results['services'][port] = {
                    'port': port,
                    'service': 'unknown',
                    'product': None,
                    'version': None,
                    'banner': '',
                    'error': str(e)
                }
    
    async def run_plugins(self):
        """
        Load and execute security check plugins.
        
        This method:
        1. Loads plugins based on configuration (or all plugins by default)
        2. Executes each plugin's run() method with current scan results
        3. Collects findings from all plugins
        4. Handles plugin errors gracefully without stopping execution
        
        Plugin errors are logged but do not prevent other plugins from running.
        All findings are collected into self.results['findings'].
        """
        # Get plugin filter from config (default to 'all')
        plugin_filter = self.config.get('plugins', 'all')
        
        # Load plugins using the plugin loader
        logger.info(f"Loading plugins with filter: {plugin_filter}")
        plugins = load_plugins(plugin_filter)
        
        if not plugins:
            logger.warning("No plugins loaded - skipping plugin execution phase")
            return
        
        logger.info(f"Executing {len(plugins)} plugin(s)")
        
        # Execute each plugin
        for plugin in plugins:
            try:
                logger.debug(f"Running plugin: {plugin.name}")
                
                # Call plugin's run method with current scan results
                findings = await plugin.run(self.results)
                
                # Validate that findings is a list
                if not isinstance(findings, list):
                    logger.error(
                        f"Plugin {plugin.name} returned invalid data type: "
                        f"{type(findings).__name__} (expected list)"
                    )
                    continue
                
                # Collect findings into results
                if findings:
                    self.results['findings'].extend(findings)
                    logger.info(
                        f"Plugin {plugin.name} generated {len(findings)} finding(s)"
                    )
                else:
                    logger.debug(f"Plugin {plugin.name} generated no findings")
                
            except NotImplementedError as e:
                logger.error(f"Plugin {plugin.name} not properly implemented: {e}")
            except Exception as e:
                # Log error but continue with remaining plugins
                logger.error(
                    f"Plugin {plugin.name} raised an exception: {type(e).__name__}: {e}",
                    exc_info=True
                )
                logger.info(f"Continuing with remaining plugins...")
        
        logger.info(
            f"Plugin execution complete. Total findings: {len(self.results['findings'])}"
        )
    
    def generate_report(self):
        """
        Generate scan report in the specified format.
        
        This method generates a report based on the format specified in the config.
        By default, generates a JSON report. Supports JSON, CSV, and HTML formats.
        
        The report is saved to the output directory specified in config.
        File write errors are handled gracefully with logging.
        """
        # Get output directory from config (default to 'output')
        output_dir = self.config.get('output', 'output')
        
        # Get report format from config (default to 'json')
        report_format = self.config.get('format', 'json').lower()
        
        try:
            # Generate report based on format
            if report_format == 'json':
                reporter = JSONReporter(output_dir)
                report_path = reporter.generate(self.results)
                logger.info(f"JSON report generated: {report_path}")
                self.results['metadata']['report_path'] = report_path
                
            elif report_format == 'csv':
                reporter = CSVReporter(output_dir)
                report_path = reporter.generate(self.results)
                logger.info(f"CSV report generated: {report_path}")
                self.results['metadata']['report_path'] = report_path
                
            elif report_format == 'html':
                reporter = HTMLReporter(output_dir)
                report_path = reporter.generate(self.results)
                logger.info(f"HTML report generated: {report_path}")
                self.results['metadata']['report_path'] = report_path
                
            else:
                logger.warning(
                    f"Unknown report format '{report_format}', defaulting to JSON"
                )
                reporter = JSONReporter(output_dir)
                report_path = reporter.generate(self.results)
                logger.info(f"JSON report generated: {report_path}")
                self.results['metadata']['report_path'] = report_path
                
        except PermissionError as e:
            logger.error(f"Permission denied when writing report: {e}")
            logger.error(f"Check that you have write access to: {output_dir}")
        except OSError as e:
            logger.error(f"File system error when writing report: {e}")
        except Exception as e:
            logger.error(f"Unexpected error generating report: {e}", exc_info=True)



def load_plugins(plugin_filter: str = 'all') -> List[BasePlugin]:
    """
    Discover and load plugins from the plugins directory.
    
    This function dynamically discovers plugin files in the probepoint/plugins
    directory, imports them, and instantiates plugin classes that inherit from
    BasePlugin.
    
    Args:
        plugin_filter (str): Filter for which plugins to load. Options:
            - 'all': Load all available plugins (default)
            - Comma-separated plugin names: Load only specified plugins
              (e.g., 'http_headers,default_creds')
    
    Returns:
        List[BasePlugin]: List of instantiated plugin objects ready to execute
    
    Example:
        >>> # Load all plugins
        >>> plugins = load_plugins()
        >>> print(f"Loaded {len(plugins)} plugins")
        
        >>> # Load specific plugins
        >>> plugins = load_plugins('http_headers,default_creds')
        >>> for plugin in plugins:
        ...     print(f"Loaded: {plugin.name}")
    
    Notes:
        - Skips __init__.py and base.py files
        - Handles import errors gracefully with logging
        - Only loads classes that inherit from BasePlugin
        - Instantiates plugin classes automatically
    """
    plugins = []
    
    # Get the plugins directory path
    plugins_dir = Path(__file__).parent / 'plugins'
    
    # Parse plugin filter
    if plugin_filter == 'all':
        requested_plugins = None  # Load all plugins
    else:
        # Split comma-separated plugin names and strip whitespace
        requested_plugins = [name.strip() for name in plugin_filter.split(',')]
    
    # Discover plugin files using glob
    for plugin_file in plugins_dir.glob('*.py'):
        # Skip __init__.py and base.py
        if plugin_file.stem in ['__init__', 'base']:
            continue
        
        # If specific plugins requested, check if this one is in the list
        if requested_plugins is not None and plugin_file.stem not in requested_plugins:
            continue
        
        try:
            # Dynamically import the plugin module
            module_name = f'probepoint.plugins.{plugin_file.stem}'
            logger.debug(f"Attempting to import plugin module: {module_name}")
            module = importlib.import_module(module_name)
            
            # Find classes that inherit from BasePlugin
            for name, obj in inspect.getmembers(module, inspect.isclass):
                # Check if it's a subclass of BasePlugin (but not BasePlugin itself)
                if issubclass(obj, BasePlugin) and obj is not BasePlugin:
                    # Instantiate the plugin class
                    plugin_instance = obj()
                    plugins.append(plugin_instance)
                    logger.info(f"Loaded plugin: {plugin_instance.name} v{plugin_instance.version}")
        
        except ImportError as e:
            logger.error(f"Failed to import plugin {plugin_file.stem}: {e}")
        except Exception as e:
            logger.error(f"Error loading plugin {plugin_file.stem}: {e}")
    
    logger.info(f"Successfully loaded {len(plugins)} plugin(s)")
    return plugins
