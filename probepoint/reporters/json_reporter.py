"""JSON Reporter for ProbePoint scan results."""

import json
import logging
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)


class JSONReporter:
    """Generate JSON reports from scan results."""
    
    def __init__(self, output_dir: str):
        """
        Initialize JSON reporter.
        
        Args:
            output_dir: Directory path where reports will be saved
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True, parents=True)
    
    def generate(self, scan_results: dict) -> str:
        """
        Generate JSON report from scan results.
        
        Args:
            scan_results: Dictionary containing scan results with metadata,
                         open_ports, services, and findings
        
        Returns:
            Full path to the generated JSON file
        
        Raises:
            PermissionError: If unable to write to output directory
            OSError: If file system error occurs
            ValueError: If scan_results is invalid
        """
        try:
            # Validate input
            if not isinstance(scan_results, dict):
                raise ValueError("scan_results must be a dictionary")
            
            logger.debug("Generating JSON report")
            
            # Ensure metadata exists and add/update required fields
            if 'metadata' not in scan_results:
                scan_results['metadata'] = {}
            
            # Add probepoint version if not present
            if 'probepoint_version' not in scan_results['metadata']:
                scan_results['metadata']['probepoint_version'] = '0.1.0'
            
            # Add scan time in ISO format if not present
            if 'scan_time' not in scan_results['metadata']:
                scan_results['metadata']['scan_time'] = datetime.now().isoformat()
            
            # Ensure duration is present (default to 0 if not set)
            if 'duration_seconds' not in scan_results['metadata']:
                scan_results['metadata']['duration_seconds'] = 0
            
            # Generate filename with timestamp
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"scan_{timestamp}.json"
            filepath = self.output_dir / filename
            
            logger.debug(f"Writing JSON report to: {filepath}")
            
            # Write JSON to file with indentation
            try:
                with open(filepath, 'w', encoding='utf-8') as f:
                    json.dump(scan_results, f, indent=2, ensure_ascii=False)
            except PermissionError as e:
                logger.error(f"Permission denied writing to {filepath}: {e}")
                raise PermissionError(f"Cannot write to {filepath}. Check permissions.") from e
            except OSError as e:
                logger.error(f"File system error writing to {filepath}: {e}")
                raise OSError(f"Failed to write report to {filepath}") from e
            
            logger.info(f"JSON report generated successfully: {filepath}")
            return str(filepath)
            
        except (ValueError, PermissionError, OSError):
            raise
        except Exception as e:
            logger.error(f"Unexpected error generating JSON report: {e}", exc_info=True)
            raise OSError(f"Failed to generate JSON report") from e
