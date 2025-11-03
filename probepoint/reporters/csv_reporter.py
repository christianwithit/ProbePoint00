"""CSV Reporter for ProbePoint scan results."""

import csv
import logging
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)


class CSVReporter:
    """Generate CSV reports from scan results."""
    
    def __init__(self, output_dir: str):
        """
        Initialize CSV reporter.
        
        Args:
            output_dir: Directory path where reports will be saved
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True, parents=True)
    
    def generate(self, scan_results: dict) -> str:
        """
        Generate CSV report from scan results.
        
        Exports findings to CSV format with columns:
        plugin, port, severity, title, description
        
        Args:
            scan_results: Dictionary containing scan results with findings
        
        Returns:
            Full path to the generated CSV file
        
        Raises:
            PermissionError: If unable to write to output directory
            OSError: If file system error occurs
            ValueError: If scan_results is invalid
        """
        try:
            # Validate input
            if not isinstance(scan_results, dict):
                raise ValueError("scan_results must be a dictionary")
            
            logger.debug("Generating CSV report")
            
            # Generate filename with timestamp
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"scan_{timestamp}.csv"
            filepath = self.output_dir / filename
            
            # Get findings from scan results
            findings = scan_results.get('findings', [])
            logger.debug(f"Exporting {len(findings)} findings to CSV")
            
            # Define CSV columns
            fieldnames = ['plugin', 'port', 'severity', 'title', 'description']
            
            # Write CSV file
            try:
                with open(filepath, 'w', newline='', encoding='utf-8') as f:
                    writer = csv.DictWriter(f, fieldnames=fieldnames)
                    
                    # Write header
                    writer.writeheader()
                    
                    # Handle empty findings gracefully
                    if not findings:
                        # Write a single row indicating no findings
                        writer.writerow({
                            'plugin': 'N/A',
                            'port': 'N/A',
                            'severity': 'info',
                            'title': 'No findings',
                            'description': 'Scan completed with no security findings'
                        })
                    else:
                        # Write each finding as a row
                        for finding in findings:
                            try:
                                # Extract only the columns we need
                                row = {
                                    'plugin': finding.get('plugin', 'Unknown'),
                                    'port': finding.get('port', 'N/A'),
                                    'severity': finding.get('severity', 'unknown'),
                                    'title': finding.get('title', 'No title'),
                                    'description': finding.get('description', 'No description')
                                }
                                writer.writerow(row)
                            except Exception as e:
                                logger.warning(f"Failed to write finding to CSV: {e}")
                                # Continue with other findings
                
            except PermissionError as e:
                logger.error(f"Permission denied writing to {filepath}: {e}")
                raise PermissionError(f"Cannot write to {filepath}. Check permissions.") from e
            except OSError as e:
                logger.error(f"File system error writing to {filepath}: {e}")
                raise OSError(f"Failed to write report to {filepath}") from e
            
            logger.info(f"CSV report generated successfully: {filepath}")
            return str(filepath)
            
        except (ValueError, PermissionError, OSError):
            raise
        except Exception as e:
            logger.error(f"Unexpected error generating CSV report: {e}", exc_info=True)
            raise OSError(f"Failed to generate CSV report") from e
