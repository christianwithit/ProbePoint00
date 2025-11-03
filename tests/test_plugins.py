"""Unit tests for plugin system."""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from probepoint.plugins.base import BasePlugin


class TestBasePlugin:
    """Tests for BasePlugin base class."""
    
    def test_plugin_initialization(self):
        """Test plugin initialization."""
        plugin = BasePlugin()
        
        assert plugin.name == "Base Plugin"
        assert plugin.description == "Base plugin class - should be overridden"
        assert plugin.version == "0.1.0"
        assert plugin.logger is not None
    
    @pytest.mark.asyncio
    async def test_run_not_implemented(self):
        """Test that run() raises NotImplementedError."""
        plugin = BasePlugin()
        
        with pytest.raises(NotImplementedError, match="must implement the run"):
            await plugin.run({})
    
    def test_plugin_attributes(self):
        """Test that plugin has required attributes."""
        plugin = BasePlugin()
        
        assert hasattr(plugin, 'name')
        assert hasattr(plugin, 'description')
        assert hasattr(plugin, 'version')
        assert hasattr(plugin, 'logger')


class MockPlugin(BasePlugin):
    """Mock plugin for testing."""
    
    name = "Mock Plugin"
    description = "A mock plugin for testing"
    version = "1.0.0"
    
    async def run(self, scan_results):
        """Mock implementation."""
        findings = []
        
        # Check for HTTP services
        for port, service_info in scan_results.get('services', {}).items():
            if service_info['service'] == 'http':
                findings.append({
                    'plugin': self.name,
                    'port': port,
                    'severity': 'low',
                    'title': 'HTTP Service Detected',
                    'description': 'An HTTP service was detected',
                    'remediation': 'Review HTTP service configuration'
                })
        
        return findings


class TestMockPlugin:
    """Tests for mock plugin implementation."""
    
    def test_mock_plugin_attributes(self):
        """Test mock plugin has correct attributes."""
        plugin = MockPlugin()
        
        assert plugin.name == "Mock Plugin"
        assert plugin.description == "A mock plugin for testing"
        assert plugin.version == "1.0.0"
    
    @pytest.mark.asyncio
    async def test_mock_plugin_run_with_http_service(self):
        """Test mock plugin detects HTTP services."""
        plugin = MockPlugin()
        
        scan_results = {
            'metadata': {'target': '127.0.0.1'},
            'open_ports': [80],
            'services': {
                80: {
                    'port': 80,
                    'service': 'http',
                    'product': 'nginx',
                    'version': '1.18.0',
                    'banner': 'Server: nginx/1.18.0'
                }
            },
            'findings': []
        }
        
        findings = await plugin.run(scan_results)
        
        assert len(findings) == 1
        assert findings[0]['plugin'] == 'Mock Plugin'
        assert findings[0]['port'] == 80
        assert findings[0]['severity'] == 'low'
    
    @pytest.mark.asyncio
    async def test_mock_plugin_run_without_http_service(self):
        """Test mock plugin returns no findings without HTTP services."""
        plugin = MockPlugin()
        
        scan_results = {
            'metadata': {'target': '127.0.0.1'},
            'open_ports': [22],
            'services': {
                22: {
                    'port': 22,
                    'service': 'ssh',
                    'product': 'OpenSSH',
                    'version': '8.2',
                    'banner': 'SSH-2.0-OpenSSH_8.2'
                }
            },
            'findings': []
        }
        
        findings = await plugin.run(scan_results)
        
        assert len(findings) == 0
    
    @pytest.mark.asyncio
    async def test_mock_plugin_run_with_empty_results(self):
        """Test mock plugin handles empty scan results."""
        plugin = MockPlugin()
        
        scan_results = {
            'metadata': {'target': '127.0.0.1'},
            'open_ports': [],
            'services': {},
            'findings': []
        }
        
        findings = await plugin.run(scan_results)
        
        assert len(findings) == 0


class TestPluginFindingStructure:
    """Tests for plugin finding structure."""
    
    @pytest.mark.asyncio
    async def test_finding_has_required_fields(self):
        """Test that findings have all required fields."""
        plugin = MockPlugin()
        
        scan_results = {
            'metadata': {'target': '127.0.0.1'},
            'open_ports': [80],
            'services': {
                80: {
                    'port': 80,
                    'service': 'http',
                    'product': 'nginx',
                    'version': '1.18.0',
                    'banner': ''
                }
            },
            'findings': []
        }
        
        findings = await plugin.run(scan_results)
        
        assert len(findings) > 0
        finding = findings[0]
        
        # Check required fields
        assert 'plugin' in finding
        assert 'port' in finding
        assert 'severity' in finding
        assert 'title' in finding
        assert 'description' in finding
        assert 'remediation' in finding
    
    @pytest.mark.asyncio
    async def test_finding_severity_values(self):
        """Test that severity values are valid."""
        plugin = MockPlugin()
        
        scan_results = {
            'metadata': {'target': '127.0.0.1'},
            'open_ports': [80],
            'services': {
                80: {'port': 80, 'service': 'http', 'product': 'nginx', 'version': '1.18.0', 'banner': ''}
            },
            'findings': []
        }
        
        findings = await plugin.run(scan_results)
        
        valid_severities = ['low', 'medium', 'high', 'critical']
        
        for finding in findings:
            assert finding['severity'] in valid_severities


class TestPluginIntegration:
    """Integration tests for plugin system."""
    
    @pytest.mark.asyncio
    async def test_multiple_plugins_execution(self):
        """Test executing multiple plugins."""
        plugin1 = MockPlugin()
        plugin2 = MockPlugin()
        
        scan_results = {
            'metadata': {'target': '127.0.0.1'},
            'open_ports': [80, 443],
            'services': {
                80: {'port': 80, 'service': 'http', 'product': 'nginx', 'version': '1.18.0', 'banner': ''},
                443: {'port': 443, 'service': 'https', 'product': 'nginx', 'version': '1.18.0', 'banner': ''}
            },
            'findings': []
        }
        
        findings1 = await plugin1.run(scan_results)
        findings2 = await plugin2.run(scan_results)
        
        # Both plugins should find the HTTP service
        assert len(findings1) > 0
        assert len(findings2) > 0
    
    @pytest.mark.asyncio
    async def test_plugin_error_handling(self):
        """Test that plugin errors can be caught."""
        
        class BrokenPlugin(BasePlugin):
            name = "Broken Plugin"
            
            async def run(self, scan_results):
                raise ValueError("Plugin error")
        
        plugin = BrokenPlugin()
        
        with pytest.raises(ValueError, match="Plugin error"):
            await plugin.run({})
