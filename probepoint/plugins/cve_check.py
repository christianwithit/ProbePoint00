"""
CVE Check Plugin

This plugin matches detected service versions against the National Vulnerability
Database (NVD) to identify known CVEs and security vulnerabilities.
"""

import logging
from typing import List, Dict, Any

from probepoint.plugins.base import BasePlugin
from probepoint.utils.cve_matcher import CVEMatcher


class CVEPlugin(BasePlugin):
    """
    Check detected services for known CVEs.
    
    This plugin uses the CVEMatcher utility to query the National Vulnerability
    Database (NVD) for known vulnerabilities affecting the detected service
    versions. It creates findings for each CVE match with severity based on
    the CVSS score.
    """
    
    name = "CVE Check"
    description = "Identifies known CVEs for detected service versions"
    version = "0.1.0"
    
    # CVSS score to severity mapping
    # Based on CVSS v3.0 severity ratings
    CVSS_SEVERITY_MAP = {
        'CRITICAL': 'critical',  # 9.0-10.0
        'HIGH': 'high',          # 7.0-8.9
        'MEDIUM': 'medium',      # 4.0-6.9
        'LOW': 'low',            # 0.1-3.9
        'NONE': 'low',           # 0.0
        'UNKNOWN': 'medium'      # Default for unknown
    }
    
    def __init__(self, api_key: str = None):
        """
        Initialize the CVE Check plugin.
        
        Args:
            api_key: Optional NVD API key for higher rate limits
        """
        super().__init__()
        self.api_key = api_key
        self.cve_matcher = None
    
    async def run(self, scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Execute CVE checks on detected services.
        
        Args:
            scan_results: Dictionary containing scan results with services information
        
        Returns:
            List of findings for CVE matches
        """
        findings = []
        services = scan_results.get('services', {})
        
        if not services:
            self.logger.info("No services detected, skipping CVE checks")
            return findings
        
        # Initialize CVE matcher
        async with CVEMatcher(api_key=self.api_key) as matcher:
            self.cve_matcher = matcher
            
            # Check each detected service for CVEs
            for port, service_info in services.items():
                self.logger.info(
                    f"Checking CVEs for service on port {port}: "
                    f"{service_info.get('product', 'unknown')} "
                    f"{service_info.get('version', 'unknown')}"
                )
                
                try:
                    # Match CVEs for this service
                    cves = await matcher.match_cves(service_info)
                    
                    if cves:
                        self.logger.info(
                            f"Found {len(cves)} CVE(s) for service on port {port}"
                        )
                        
                        # Create findings for each CVE
                        for cve in cves:
                            finding = self._create_finding(port, service_info, cve)
                            findings.append(finding)
                    else:
                        self.logger.debug(
                            f"No CVEs found for service on port {port}"
                        )
                
                except Exception as e:
                    self.logger.error(
                        f"Error checking CVEs for service on port {port}: "
                        f"{type(e).__name__}: {e}"
                    )
                    # Continue with other services even if one fails
                    continue
        
        return findings
    
    def _create_finding(
        self, 
        port: int, 
        service_info: Dict[str, Any], 
        cve: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Create a finding dictionary from CVE information.
        
        Args:
            port: Port number where the vulnerable service is running
            service_info: Service information dictionary
            cve: CVE information dictionary from CVEMatcher
        
        Returns:
            Finding dictionary
        """
        cve_id = cve.get('cve_id', 'Unknown')
        description = cve.get('description', 'No description available')
        cvss_score = cve.get('cvss_score')
        cvss_severity = cve.get('cvss_severity', 'UNKNOWN')
        published_date = cve.get('published_date', 'Unknown')
        references = cve.get('references', [])
        
        # Map CVSS severity to our severity levels
        severity = self.CVSS_SEVERITY_MAP.get(cvss_severity, 'medium')
        
        # Build product/version string
        product = service_info.get('product', 'unknown')
        version = service_info.get('version', 'unknown')
        product_version = f"{product} {version}" if version != 'unknown' else product
        
        # Build title
        title = f"{cve_id} in {product_version}"
        
        # Build detailed description
        detailed_description = (
            f"The service running on port {port} ({product_version}) is affected by "
            f"{cve_id}.\n\n"
            f"Description: {description}\n\n"
            f"CVSS Score: {cvss_score if cvss_score else 'N/A'} ({cvss_severity})\n"
            f"Published: {published_date}"
        )
        
        # Build remediation with references
        remediation = (
            f"Update {product} to a patched version that addresses {cve_id}. "
            f"Consult the vendor's security advisories for specific patch information."
        )
        
        if references:
            remediation += "\n\nReferences:\n"
            for ref in references[:3]:  # Limit to first 3 references
                remediation += f"- {ref}\n"
        
        # Add NVD link
        remediation += f"\nNVD Link: https://nvd.nist.gov/vuln/detail/{cve_id}"
        
        finding = {
            'plugin': self.name,
            'port': port,
            'severity': severity,
            'title': title,
            'description': detailed_description,
            'remediation': remediation
        }
        
        return finding

