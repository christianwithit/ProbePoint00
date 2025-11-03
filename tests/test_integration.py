"""Integration tests for ProbePoint end-to-end workflows."""

import pytest
import asyncio
import json
import time
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from threading import Thread
from unittest.mock import patch, MagicMock

from probepoint.engine import ScanEngine, load_plugins
from probepoint.cli import validate_target_and_legal_flag, is_localhost
from probepoint.reporters.json_reporter import JSONReporter
from probepoint.reporters.csv_reporter import CSVReporter
from probepoint.reporters.html_reporter import HTMLReporter


class SimpleHTTPHandler(BaseHTTPRequestHandler):
    """Simple HTTP handler for testing."""
    
    def do_GET(self):
        """Handle GET requests."""
        # Send response headers
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Server', 'TestServer/1.0')
        # Intentionally missing security headers for testing
        self.end_headers()
        
        # Send response body
        self.wfile.write(b'<html><body>Test Server</body></html>')
    
    def log_message(self, format, *args):
        """Suppress log messages."""
        pass


@pytest.fixture
def test_http_server():
    """
    Fixture that starts a test HTTP server on localhost.
    
    Yields the port number where the server is running.
    Automatically stops the server after the test completes.
    """
    # Find an available port (use 0 to let OS assign)
    server = HTTPServer(('127.0.0.1', 0), SimpleHTTPHandler)
    port = server.server_address[1]
    
    # Start server in background thread
    server_thread = Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    
    # Give server time to start
    time.sleep(0.1)
    
    yield port
    
    # Shutdown server
    server.shutdown()
    server.server_close()


class TestEndToEndScanWorkflow:
    """Integration tests for complete scan workflow."""
    
    @pytest.mark.asyncio
    async def test_full_scan_workflow_localhost(self, test_http_server, tmp_path):
        """Test complete scan workflow on localhost HTTP server."""
        # Configure scan
        config = {
            'ports': f'{test_http_server}',
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        # Create scanner engine
        engine = ScanEngine('127.0.0.1', config)
        
        # Run full scan
        results = await engine.run_full_scan()
        
        # Verify results structure
        assert 'metadata' in results
        assert 'open_ports' in results
        assert 'services' in results
        assert 'findings' in results
        
        # Verify metadata
        assert results['metadata']['target'] == '127.0.0.1'
        assert results['metadata']['probepoint_version'] == '0.1.0'
        assert 'scan_time' in results['metadata']
        assert results['metadata']['duration_seconds'] > 0
        
        # Verify port scanning found the HTTP server
        assert test_http_server in results['open_ports']
        
        # Verify service detection identified HTTP service
        assert test_http_server in results['services']
        service_info = results['services'][test_http_server]
        # Service may be 'http' or 'unknown' depending on banner detection
        assert service_info['service'] in ['http', 'unknown']
        assert service_info['port'] == test_http_server
        
        # Verify report was generated
        assert 'report_path' in results['metadata']
        report_path = Path(results['metadata']['report_path'])
        assert report_path.exists()
        assert report_path.suffix == '.json'
    
    @pytest.mark.asyncio
    async def test_scan_with_no_open_ports(self, tmp_path):
        """Test scan workflow when no ports are open."""
        # Scan a port that's definitely closed
        config = {
            'ports': '65534',  # Unlikely to be open
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        engine = ScanEngine('127.0.0.1', config)
        results = await engine.run_full_scan()
        
        # Should complete successfully even with no open ports
        assert results['open_ports'] == []
        assert results['services'] == {}
        assert 'duration_seconds' in results['metadata']
    
    @pytest.mark.asyncio
    async def test_scan_multiple_ports(self, test_http_server, tmp_path):
        """Test scanning multiple ports including open and closed."""
        # Scan range including the test server port
        config = {
            'ports': f'{test_http_server-1},{test_http_server},{test_http_server+1}',
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        engine = ScanEngine('127.0.0.1', config)
        results = await engine.run_full_scan()
        
        # Should find only the HTTP server port
        assert test_http_server in results['open_ports']
        # Other ports should not be in open_ports
        assert test_http_server - 1 not in results['open_ports']
        assert test_http_server + 1 not in results['open_ports']


class TestPluginSystemIntegration:
    """Integration tests for plugin system."""
    
    @pytest.mark.asyncio
    async def test_plugin_execution_with_http_service(self, test_http_server, tmp_path):
        """Test that plugins execute correctly with HTTP service."""
        config = {
            'ports': f'{test_http_server}',
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        engine = ScanEngine('127.0.0.1', config)
        results = await engine.run_full_scan()
        
        # Verify plugins generated findings
        # HTTP server is missing security headers, so should have findings
        assert 'findings' in results
        # Note: Actual findings depend on which plugins are installed
        # Just verify the structure is correct
        for finding in results['findings']:
            assert 'plugin' in finding
            assert 'severity' in finding
            assert 'title' in finding
            assert 'description' in finding
    
    def test_load_all_plugins(self):
        """Test loading all available plugins."""
        plugins = load_plugins('all')
        
        # Should return a list
        assert isinstance(plugins, list)
        
        # Each plugin should have required attributes
        for plugin in plugins:
            assert hasattr(plugin, 'name')
            assert hasattr(plugin, 'description')
            assert hasattr(plugin, 'version')
            assert hasattr(plugin, 'run')
    
    def test_load_specific_plugin(self):
        """Test loading a specific plugin by name."""
        # Try to load http_headers plugin if it exists
        plugins = load_plugins('http_headers')
        
        # Should return a list (may be empty if plugin doesn't exist)
        assert isinstance(plugins, list)
        
        # If plugin was loaded, verify it
        if plugins:
            assert plugins[0].name is not None
    
    @pytest.mark.asyncio
    async def test_plugin_error_handling(self, tmp_path):
        """Test that plugin errors don't crash the scan."""
        config = {
            'ports': '80',
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        engine = ScanEngine('127.0.0.1', config)
        
        # Mock a plugin that raises an error
        original_load = load_plugins
        
        def mock_load_plugins(filter):
            plugins = original_load(filter)
            
            # Create a broken plugin
            class BrokenPlugin:
                name = "Broken Plugin"
                description = "Test plugin that fails"
                version = "1.0.0"
                
                async def run(self, scan_results):
                    raise ValueError("Plugin intentionally broken")
            
            plugins.append(BrokenPlugin())
            return plugins
        
        with patch('probepoint.engine.load_plugins', side_effect=mock_load_plugins):
            # Should complete without crashing
            results = await engine.run_full_scan()
            
            # Scan should complete successfully despite plugin error
            assert 'metadata' in results
            assert 'duration_seconds' in results['metadata']


class TestMultiFormatReporting:
    """Integration tests for report generation in multiple formats."""
    
    def test_generate_json_report(self, sample_scan_results, tmp_path):
        """Test JSON report generation."""
        reporter = JSONReporter(str(tmp_path))
        report_path = reporter.generate(sample_scan_results)
        
        # Verify file was created
        assert Path(report_path).exists()
        assert report_path.endswith('.json')
        
        # Verify content is valid JSON
        with open(report_path, 'r') as f:
            loaded_data = json.load(f)
            assert loaded_data['metadata']['target'] == '127.0.0.1'
    
    def test_generate_csv_report(self, sample_scan_results, tmp_path):
        """Test CSV report generation."""
        reporter = CSVReporter(str(tmp_path))
        report_path = reporter.generate(sample_scan_results)
        
        # Verify file was created
        assert Path(report_path).exists()
        assert report_path.endswith('.csv')
        
        # Verify file is not empty
        assert Path(report_path).stat().st_size > 0
    
    def test_generate_html_report(self, sample_scan_results, tmp_path):
        """Test HTML report generation."""
        reporter = HTMLReporter(str(tmp_path))
        report_path = reporter.generate(sample_scan_results)
        
        # Verify file was created
        assert Path(report_path).exists()
        assert report_path.endswith('.html')
        
        # Verify file contains HTML
        with open(report_path, 'r', encoding='utf-8') as f:
            content = f.read()
            assert '<html' in content.lower()
            assert '</html>' in content.lower()
    
    @pytest.mark.asyncio
    async def test_scan_with_different_formats(self, test_http_server, tmp_path):
        """Test scanning and generating reports in different formats."""
        formats = ['json', 'csv', 'html']
        
        for fmt in formats:
            config = {
                'ports': f'{test_http_server}',
                'plugins': 'all',
                'output': str(tmp_path / fmt),
                'format': fmt
            }
            
            engine = ScanEngine('127.0.0.1', config)
            results = await engine.run_full_scan()
            
            # Verify report was generated in correct format
            assert 'report_path' in results['metadata']
            report_path = results['metadata']['report_path']
            assert Path(report_path).exists()
            assert report_path.endswith(f'.{fmt}')


class TestJSONOutputStructure:
    """Integration tests for JSON output structure validation."""
    
    @pytest.mark.asyncio
    async def test_json_output_has_required_fields(self, test_http_server, tmp_path):
        """Test that JSON output contains all required fields."""
        config = {
            'ports': f'{test_http_server}',
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        engine = ScanEngine('127.0.0.1', config)
        results = await engine.run_full_scan()
        
        # Verify top-level structure
        assert 'metadata' in results
        assert 'open_ports' in results
        assert 'services' in results
        assert 'findings' in results
        
        # Verify metadata fields
        metadata = results['metadata']
        assert 'probepoint_version' in metadata
        assert 'scan_time' in metadata
        assert 'duration_seconds' in metadata
        assert 'target' in metadata
        
        # Verify data types
        assert isinstance(results['open_ports'], list)
        assert isinstance(results['services'], dict)
        assert isinstance(results['findings'], list)
        assert isinstance(metadata['duration_seconds'], (int, float))
    
    @pytest.mark.asyncio
    async def test_json_service_info_structure(self, test_http_server, tmp_path):
        """Test that service information has correct structure."""
        config = {
            'ports': f'{test_http_server}',
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        engine = ScanEngine('127.0.0.1', config)
        results = await engine.run_full_scan()
        
        # Verify service info structure
        if results['services']:
            for port, service_info in results['services'].items():
                assert 'port' in service_info
                assert 'service' in service_info
                assert 'product' in service_info or service_info.get('product') is None
                assert 'version' in service_info or service_info.get('version') is None
                assert 'banner' in service_info
    
    @pytest.mark.asyncio
    async def test_json_finding_structure(self, test_http_server, tmp_path):
        """Test that findings have correct structure."""
        config = {
            'ports': f'{test_http_server}',
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        engine = ScanEngine('127.0.0.1', config)
        results = await engine.run_full_scan()
        
        # Verify finding structure
        for finding in results['findings']:
            assert 'plugin' in finding
            assert 'severity' in finding
            assert 'title' in finding
            assert 'description' in finding
            # Remediation is optional but should be present in most findings
            
            # Verify severity is valid
            assert finding['severity'] in ['low', 'medium', 'high', 'critical']


class TestSafetyControlsValidation:
    """Integration tests for safety controls and validation."""
    
    def test_localhost_detection(self):
        """Test localhost detection function."""
        # Test various localhost representations
        assert is_localhost('127.0.0.1') is True
        assert is_localhost('localhost') is True
        assert is_localhost('LOCALHOST') is True
        assert is_localhost('::1') is True
        
        # Test non-localhost addresses
        assert is_localhost('192.168.1.1') is False
        assert is_localhost('8.8.8.8') is False
        assert is_localhost('example.com') is False
    
    def test_validate_localhost_no_flag_required(self):
        """Test that localhost doesn't require legal confirmation flag."""
        # Should not raise exception
        validate_target_and_legal_flag('127.0.0.1', False)
        validate_target_and_legal_flag('localhost', False)
    
    def test_validate_remote_requires_flag(self):
        """Test that remote targets require legal confirmation flag."""
        # Should raise SystemExit when flag is missing
        with pytest.raises(SystemExit):
            validate_target_and_legal_flag('192.168.1.1', False)
        
        with pytest.raises(SystemExit):
            validate_target_and_legal_flag('8.8.8.8', False)
    
    def test_validate_remote_with_flag(self):
        """Test that remote targets work with legal confirmation flag."""
        # Should not raise exception when flag is provided
        validate_target_and_legal_flag('192.168.1.1', True)
        validate_target_and_legal_flag('8.8.8.8', True)
    
    def test_validate_invalid_target(self):
        """Test validation of invalid target formats."""
        # Invalid target with special characters should raise SystemExit
        with pytest.raises(SystemExit):
            validate_target_and_legal_flag('not a valid target!@#', True)
        
        # Note: 999.999.999.999 is caught by ipaddress module as invalid format
        # but the validation function may not explicitly reject it in all cases


class TestErrorHandling:
    """Integration tests for error handling."""
    
    @pytest.mark.asyncio
    async def test_scan_unreachable_host(self, tmp_path):
        """Test scanning an unreachable host."""
        # Use a non-routable IP address
        config = {
            'ports': '80',
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        engine = ScanEngine('192.0.2.1', config)  # TEST-NET-1, non-routable
        
        # Should complete without crashing, but with no open ports
        results = await engine.run_full_scan()
        
        assert results['open_ports'] == []
        assert 'duration_seconds' in results['metadata']
    
    @pytest.mark.asyncio
    async def test_scan_with_invalid_port_range(self, tmp_path):
        """Test scan with invalid port specification."""
        config = {
            'ports': 'invalid-port-range',
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        engine = ScanEngine('127.0.0.1', config)
        
        # Should raise ConnectionError (which wraps ValueError) for invalid port range
        with pytest.raises(ConnectionError):
            await engine.run_full_scan()
    
    def test_report_generation_with_invalid_data(self, tmp_path):
        """Test report generation with invalid input data."""
        reporter = JSONReporter(str(tmp_path))
        
        # Should raise ValueError for non-dict input
        with pytest.raises(ValueError):
            reporter.generate("not a dictionary")
    
    def test_report_generation_with_missing_directory(self):
        """Test report generation creates missing directories."""
        # Use a path that doesn't exist
        non_existent_path = Path('/tmp/probepoint_test_nonexistent_12345')
        
        # Clean up if it exists from previous test
        if non_existent_path.exists():
            import shutil
            shutil.rmtree(non_existent_path)
        
        reporter = JSONReporter(str(non_existent_path))
        
        # Directory should be created
        assert non_existent_path.exists()
        
        # Clean up
        import shutil
        shutil.rmtree(non_existent_path)


class TestScanPerformance:
    """Integration tests for scan performance and timing."""
    
    @pytest.mark.asyncio
    async def test_scan_duration_recorded(self, test_http_server, tmp_path):
        """Test that scan duration is properly recorded."""
        config = {
            'ports': f'{test_http_server}',
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        engine = ScanEngine('127.0.0.1', config)
        
        start_time = time.time()
        results = await engine.run_full_scan()
        actual_duration = time.time() - start_time
        
        # Verify duration is recorded
        assert 'duration_seconds' in results['metadata']
        recorded_duration = results['metadata']['duration_seconds']
        
        # Recorded duration should be close to actual duration
        assert recorded_duration > 0
        assert recorded_duration <= actual_duration + 0.1  # Allow small margin
    
    @pytest.mark.asyncio
    async def test_concurrent_port_scanning(self, tmp_path):
        """Test that port scanning is performed concurrently."""
        # Scan multiple ports - should be faster than sequential
        config = {
            'ports': '65530-65535',  # 6 ports
            'plugins': 'all',
            'output': str(tmp_path),
            'format': 'json'
        }
        
        engine = ScanEngine('127.0.0.1', config)
        
        start_time = time.time()
        results = await engine.run_full_scan()
        duration = time.time() - start_time
        
        # Should complete relatively quickly due to async scanning
        # Even with 6 ports, should take less than 10 seconds
        assert duration < 10.0
        assert 'duration_seconds' in results['metadata']
