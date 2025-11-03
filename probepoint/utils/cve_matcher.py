"""
CVE Matcher - CVE database integration for vulnerability matching

This module provides functionality to match detected service versions against
the National Vulnerability Database (NVD) to identify known CVEs.
"""

import asyncio
import json
import logging
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote

import aiohttp


# Set up logger
logger = logging.getLogger(__name__)

# NVD API Configuration
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_TIMEOUT = 10  # seconds
NVD_RATE_LIMIT_DELAY = 6  # seconds between requests (NVD allows 5 requests per 30 seconds without API key)

# Cache configuration
CACHE_DIR = Path.home() / '.probepoint' / 'cve_cache'
CACHE_EXPIRY_DAYS = 7  # Cache CVE data for 7 days


class CVEMatcher:
    """
    CVE Matcher for identifying known vulnerabilities in detected services.
    
    This class provides methods to:
    - Extract version information from service banners
    - Query the NVD API for CVEs matching product/version
    - Cache CVE data locally to reduce API calls
    - Return structured CVE information with CVSS scores
    """
    
    def __init__(self, cache_dir: Optional[Path] = None, api_key: Optional[str] = None):
        """
        Initialize CVE Matcher.
        
        Args:
            cache_dir: Directory for caching CVE data (default: ~/.probepoint/cve_cache)
            api_key: Optional NVD API key for higher rate limits
        """
        self.cache_dir = cache_dir or CACHE_DIR
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.api_key = api_key
        self.session = None
        self._last_request_time = 0
    
    async def __aenter__(self):
        """Async context manager entry."""
        self.session = aiohttp.ClientSession()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        if self.session:
            await self.session.close()
    
    def extract_version(self, service_info: dict) -> Optional[Tuple[str, str]]:
        """
        Extract product and version from service information.
        
        Args:
            service_info: Service information dictionary from fingerprint_service()
                         Expected keys: 'product', 'version', 'banner'
        
        Returns:
            Tuple of (product, version) or None if extraction fails
            
        Examples:
            >>> extract_version({'product': 'nginx', 'version': '1.18.0'})
            ('nginx', '1.18.0')
            
            >>> extract_version({'product': 'OpenSSH_8.2p1', 'version': None, 'banner': '...'})
            ('OpenSSH', '8.2p1')
        """
        product = service_info.get('product')
        version = service_info.get('version')
        banner = service_info.get('banner', '')
        
        # If we have both product and version, return them
        if product and version:
            # Clean up product name (remove underscores, etc.)
            product = self._normalize_product_name(product)
            return (product, version)
        
        # If we have product but no version, try to extract from product string
        if product and not version:
            # Handle cases like "OpenSSH_8.2p1" where version is embedded
            match = re.search(r'[_-](\d+[\d.p\-]+)', product)
            if match:
                version = match.group(1)
                # Clean product name by removing version suffix
                product = re.sub(r'[_-]\d+.*$', '', product)
                product = self._normalize_product_name(product)
                return (product, version)
        
        # Try to extract from banner as last resort
        if banner:
            # Common patterns for version extraction
            patterns = [
                r'(\w+)[/\s]+([\d.]+[\w\d.-]*)',  # nginx/1.18.0, Apache/2.4.41
                r'(\w+)-([\d.]+[\w\d.-]*)',        # OpenSSH-8.2p1
                r'(\w+)\s+version\s+([\d.]+)',     # MySQL version 5.7.33
            ]
            
            for pattern in patterns:
                match = re.search(pattern, banner, re.IGNORECASE)
                if match:
                    product = self._normalize_product_name(match.group(1))
                    version = match.group(2)
                    return (product, version)
        
        return None
    
    def _normalize_product_name(self, product: str) -> str:
        """
        Normalize product name for CVE matching.
        
        Args:
            product: Raw product name
        
        Returns:
            Normalized product name
        """
        if not product:
            return product
        
        # Remove common suffixes and prefixes
        product = product.strip()
        product = re.sub(r'[_-]$', '', product)  # Remove trailing underscore/dash
        
        # Normalize common product names
        product_map = {
            'openssh': 'OpenSSH',
            'apache': 'Apache HTTP Server',
            'nginx': 'nginx',
            'mysql': 'MySQL',
            'postgresql': 'PostgreSQL',
            'redis': 'Redis',
            'mongodb': 'MongoDB',
            'elasticsearch': 'Elasticsearch',
        }
        
        product_lower = product.lower()
        if product_lower in product_map:
            return product_map[product_lower]
        
        return product
    
    async def match_cves(self, service_info: dict) -> List[Dict]:
        """
        Match service information against CVE database.
        
        This is the main entry point for CVE matching. It:
        1. Extracts product and version from service_info
        2. Checks local cache for existing CVE data
        3. Queries NVD API if cache miss or expired
        4. Returns list of matching CVEs with details
        
        Args:
            service_info: Service information dictionary from fingerprint_service()
        
        Returns:
            List of CVE dictionaries:
            [
                {
                    'cve_id': 'CVE-2021-12345',
                    'description': 'Vulnerability description',
                    'cvss_score': 7.5,
                    'cvss_severity': 'HIGH',
                    'published_date': '2021-06-15',
                    'references': ['https://...']
                }
            ]
        
        Example:
            >>> service_info = {'product': 'nginx', 'version': '1.18.0', 'port': 80}
            >>> cves = await matcher.match_cves(service_info)
            >>> print(f"Found {len(cves)} CVEs")
        """
        # Extract product and version
        extracted = self.extract_version(service_info)
        if not extracted:
            logger.debug(
                f"Could not extract product/version from service info: {service_info}"
            )
            return []
        
        product, version = extracted
        logger.info(f"Searching CVEs for {product} {version}")
        
        # Check cache first
        cached_cves = self._load_from_cache(product, version)
        if cached_cves is not None:
            logger.debug(f"Using cached CVE data for {product} {version}")
            return cached_cves
        
        # Query NVD API
        try:
            cves = await self._query_nvd_api(product, version)
            
            # Cache the results
            self._save_to_cache(product, version, cves)
            
            return cves
        
        except Exception as e:
            logger.error(f"Error querying CVE database for {product} {version}: {e}")
            return []
    
    async def _query_nvd_api(self, product: str, version: str) -> List[Dict]:
        """
        Query the NVD API for CVEs matching product and version.
        
        Args:
            product: Product name (e.g., 'nginx')
            version: Version string (e.g., '1.18.0')
        
        Returns:
            List of CVE dictionaries
        """
        if not self.session:
            self.session = aiohttp.ClientSession()
        
        # Respect rate limiting
        await self._rate_limit()
        
        # Build API query
        # NVD API uses CPE (Common Platform Enumeration) format
        # We'll search by keyword for simplicity
        params = {
            'keywordSearch': f"{product} {version}",
            'resultsPerPage': 20,  # Limit results
        }
        
        headers = {}
        if self.api_key:
            headers['apiKey'] = self.api_key
        
        try:
            logger.debug(f"Querying NVD API: {NVD_API_BASE} with params {params}")
            
            async with self.session.get(
                NVD_API_BASE,
                params=params,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=NVD_API_TIMEOUT)
            ) as response:
                
                if response.status == 403:
                    logger.error("NVD API access forbidden - rate limit exceeded or API key invalid")
                    return []
                
                if response.status == 404:
                    logger.debug(f"No CVEs found for {product} {version}")
                    return []
                
                if response.status != 200:
                    logger.error(f"NVD API returned status {response.status}")
                    return []
                
                data = await response.json()
                
                # Parse CVE data from response
                cves = self._parse_nvd_response(data, product, version)
                
                logger.info(f"Found {len(cves)} CVE(s) for {product} {version}")
                return cves
        
        except asyncio.TimeoutError:
            logger.error(f"Timeout querying NVD API for {product} {version}")
            return []
        except aiohttp.ClientError as e:
            logger.error(f"HTTP error querying NVD API: {e}")
            return []
        except Exception as e:
            logger.error(f"Unexpected error querying NVD API: {e}")
            return []
    
    def _parse_nvd_response(self, data: dict, product: str, version: str) -> List[Dict]:
        """
        Parse NVD API response and extract relevant CVE information.
        
        Args:
            data: JSON response from NVD API
            product: Product name for filtering
            version: Version string for filtering
        
        Returns:
            List of parsed CVE dictionaries
        """
        cves = []
        
        vulnerabilities = data.get('vulnerabilities', [])
        
        for vuln in vulnerabilities:
            cve_data = vuln.get('cve', {})
            
            # Extract CVE ID
            cve_id = cve_data.get('id', 'Unknown')
            
            # Extract description
            descriptions = cve_data.get('descriptions', [])
            description = 'No description available'
            for desc in descriptions:
                if desc.get('lang') == 'en':
                    description = desc.get('value', description)
                    break
            
            # Extract CVSS score and severity
            metrics = cve_data.get('metrics', {})
            cvss_score = None
            cvss_severity = 'UNKNOWN'
            
            # Try CVSS v3.1 first, then v3.0, then v2.0
            for cvss_version in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
                if cvss_version in metrics and metrics[cvss_version]:
                    cvss_data = metrics[cvss_version][0].get('cvssData', {})
                    cvss_score = cvss_data.get('baseScore')
                    cvss_severity = cvss_data.get('baseSeverity', 'UNKNOWN')
                    break
            
            # Extract published date
            published = cve_data.get('published', '')
            if published:
                # Parse ISO format date
                try:
                    published_date = datetime.fromisoformat(published.replace('Z', '+00:00'))
                    published = published_date.strftime('%Y-%m-%d')
                except:
                    pass
            
            # Extract references
            references = []
            ref_data = cve_data.get('references', [])
            for ref in ref_data[:3]:  # Limit to first 3 references
                url = ref.get('url')
                if url:
                    references.append(url)
            
            # Create CVE dictionary
            cve_dict = {
                'cve_id': cve_id,
                'description': description[:500],  # Truncate long descriptions
                'cvss_score': cvss_score,
                'cvss_severity': cvss_severity,
                'published_date': published,
                'references': references
            }
            
            cves.append(cve_dict)
        
        return cves
    
    async def _rate_limit(self):
        """
        Implement rate limiting for NVD API requests.
        
        NVD allows 5 requests per 30 seconds without API key.
        With API key, allows 50 requests per 30 seconds.
        """
        current_time = asyncio.get_event_loop().time()
        time_since_last = current_time - self._last_request_time
        
        # Determine delay based on API key presence
        delay = NVD_RATE_LIMIT_DELAY if not self.api_key else 0.6
        
        if time_since_last < delay:
            wait_time = delay - time_since_last
            logger.debug(f"Rate limiting: waiting {wait_time:.2f}s")
            await asyncio.sleep(wait_time)
        
        self._last_request_time = asyncio.get_event_loop().time()
    
    def _get_cache_path(self, product: str, version: str) -> Path:
        """
        Get cache file path for product/version.
        
        Args:
            product: Product name
            version: Version string
        
        Returns:
            Path to cache file
        """
        # Create safe filename from product and version
        safe_product = re.sub(r'[^\w\-]', '_', product.lower())
        safe_version = re.sub(r'[^\w\-.]', '_', version)
        filename = f"{safe_product}_{safe_version}.json"
        
        return self.cache_dir / filename
    
    def _load_from_cache(self, product: str, version: str) -> Optional[List[Dict]]:
        """
        Load CVE data from local cache.
        
        Args:
            product: Product name
            version: Version string
        
        Returns:
            List of CVE dictionaries or None if cache miss/expired
        """
        cache_path = self._get_cache_path(product, version)
        
        if not cache_path.exists():
            return None
        
        try:
            # Check if cache is expired
            cache_age = datetime.now() - datetime.fromtimestamp(cache_path.stat().st_mtime)
            if cache_age > timedelta(days=CACHE_EXPIRY_DAYS):
                logger.debug(f"Cache expired for {product} {version}")
                return None
            
            # Load cache data
            with open(cache_path, 'r') as f:
                data = json.load(f)
            
            logger.debug(f"Loaded {len(data)} CVEs from cache for {product} {version}")
            return data
        
        except Exception as e:
            logger.warning(f"Error loading cache for {product} {version}: {e}")
            return None
    
    def _save_to_cache(self, product: str, version: str, cves: List[Dict]):
        """
        Save CVE data to local cache.
        
        Args:
            product: Product name
            version: Version string
            cves: List of CVE dictionaries to cache
        """
        cache_path = self._get_cache_path(product, version)
        
        try:
            with open(cache_path, 'w') as f:
                json.dump(cves, f, indent=2)
            
            logger.debug(f"Cached {len(cves)} CVEs for {product} {version}")
        
        except Exception as e:
            logger.warning(f"Error saving cache for {product} {version}: {e}")


# Convenience function for standalone usage
async def match_cves(service_info: dict, api_key: Optional[str] = None) -> List[Dict]:
    """
    Convenience function to match CVEs for a service.
    
    This function creates a CVEMatcher instance and performs CVE matching
    in a single call. Useful for one-off CVE lookups.
    
    Args:
        service_info: Service information dictionary from fingerprint_service()
        api_key: Optional NVD API key for higher rate limits
    
    Returns:
        List of CVE dictionaries
    
    Example:
        >>> service_info = {'product': 'nginx', 'version': '1.18.0', 'port': 80}
        >>> cves = await match_cves(service_info)
        >>> for cve in cves:
        ...     print(f"{cve['cve_id']}: {cve['cvss_score']}")
    """
    async with CVEMatcher(api_key=api_key) as matcher:
        return await matcher.match_cves(service_info)


# For testing
if __name__ == "__main__":
    import sys
    
    # Configure logging for testing
    logging.basicConfig(
        level=logging.DEBUG,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    async def test_cve_matcher():
        """Test CVE matcher with sample service info."""
        test_services = [
            {'product': 'nginx', 'version': '1.18.0', 'port': 80, 'banner': 'nginx/1.18.0'},
            {'product': 'OpenSSH_8.2p1', 'version': None, 'port': 22, 'banner': 'SSH-2.0-OpenSSH_8.2p1'},
            {'product': 'Apache', 'version': '2.4.41', 'port': 80, 'banner': 'Apache/2.4.41'},
        ]
        
        async with CVEMatcher() as matcher:
            for service_info in test_services:
                print(f"\n{'='*60}")
                print(f"Testing: {service_info}")
                print(f"{'='*60}")
                
                cves = await matcher.match_cves(service_info)
                
                if cves:
                    print(f"Found {len(cves)} CVE(s):")
                    for cve in cves[:3]:  # Show first 3
                        print(f"\n  {cve['cve_id']} - {cve['cvss_severity']} ({cve['cvss_score']})")
                        print(f"  {cve['description'][:100]}...")
                else:
                    print("No CVEs found")
    
    # Run test
    asyncio.run(test_cve_matcher())
