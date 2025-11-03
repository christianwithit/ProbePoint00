"""HTML Reporter for ProbePoint scan results."""

import logging
from datetime import datetime
from pathlib import Path
import jinja2

logger = logging.getLogger(__name__)


class HTMLReporter:
    """Generate HTML reports from scan results using Jinja2 templating."""
    
    def __init__(self, output_dir: str, template_path: str = None):
        """
        Initialize HTML reporter.
        
        Args:
            output_dir: Directory path where reports will be saved
            template_path: Optional custom template path. If not provided,
                          uses the default template from templates/report.html
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True, parents=True)
        
        # Determine template path
        if template_path:
            self.template_path = Path(template_path)
        else:
            self.template_path = self._get_default_template()
        
        # Set up Jinja2 environment
        self.env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(self.template_path.parent)),
            autoescape=jinja2.select_autoescape(['html', 'xml'])
        )
    
    def _get_default_template(self) -> Path:
        """
        Get the default template path.
        
        Returns:
            Path to the default report.html template
        """
        # Get the project root (3 levels up from this file)
        project_root = Path(__file__).parent.parent.parent
        template_path = project_root / 'templates' / 'report.html'
        
        if not template_path.exists():
            raise FileNotFoundError(
                f"Default template not found at {template_path}. "
                "Please ensure templates/report.html exists."
            )
        
        return template_path
    
    def generate(self, scan_results: dict) -> str:
        """
        Generate HTML report from scan results.
        
        Args:
            scan_results: Dictionary containing scan results with metadata,
                         open_ports, services, and findings
        
        Returns:
            Full path to the generated HTML file
        
        Raises:
            PermissionError: If unable to write to output directory
            OSError: If file system error occurs
            ValueError: If scan_results is invalid
            jinja2.TemplateError: If template rendering fails
        """
        try:
            # Validate input
            if not isinstance(scan_results, dict):
                raise ValueError("scan_results must be a dictionary")
            
            logger.debug("Generating HTML report")
            
            # Ensure metadata exists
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
            
            # Ensure other required fields exist
            if 'open_ports' not in scan_results:
                scan_results['open_ports'] = []
            if 'services' not in scan_results:
                scan_results['services'] = {}
            if 'findings' not in scan_results:
                scan_results['findings'] = []
            
            # Load and render template
            try:
                template = self.env.get_template(self.template_path.name)
                html_content = template.render(results=scan_results)
            except jinja2.TemplateNotFound as e:
                logger.error(f"Template not found: {e}")
                raise FileNotFoundError(f"Template not found: {self.template_path}") from e
            except jinja2.TemplateError as e:
                logger.error(f"Template rendering error: {e}")
                raise ValueError(f"Failed to render HTML template: {e}") from e
            
            # Generate filename with timestamp
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"report_{timestamp}.html"
            filepath = self.output_dir / filename
            
            logger.debug(f"Writing HTML report to: {filepath}")
            
            # Write HTML to file
            try:
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write(html_content)
            except PermissionError as e:
                logger.error(f"Permission denied writing to {filepath}: {e}")
                raise PermissionError(f"Cannot write to {filepath}. Check permissions.") from e
            except OSError as e:
                logger.error(f"File system error writing to {filepath}: {e}")
                raise OSError(f"Failed to write report to {filepath}") from e
            
            logger.info(f"HTML report generated successfully: {filepath}")
            return str(filepath)
            
        except (ValueError, PermissionError, OSError, FileNotFoundError):
            raise
        except Exception as e:
            logger.error(f"Unexpected error generating HTML report: {e}", exc_info=True)
            raise OSError(f"Failed to generate HTML report") from e
