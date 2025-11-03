"""Unit tests for Scanner Engine."""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from probepoint.engine import ScanEngine, load_plugins


class TestScanEngine:
    """Tests for ScanEngine class."""
    
    def test_engine_initialization(self):
        """Test Scanner Engine initialization."""
        config = {'ports': '80,443', 'plugins': 'all'}
        engine = ScanEngine("127.0.0.1", config)
        
        assert engine.target == "127.0.0.1"
        assert engine.config == config
        assert 'metadata' in engine.results
        assert 'open_ports' in engine.results
        assert 'services' in engine.results
        assert 'findings' in engine.results
    
    def test_results_structure(self):
        """Test that results dictionary has correct structure."""
        engine = ScanEngine("127.0.0.1", {})
        
        assert engine.results['metadata']['target'] == "127.0.0.1"
        assert isinstance(engine.results['open_ports'], list)
        assert isinstance(engine.results['services'], dict)
        assert isinstance(engine.results['findings'], list)
    
    @pytest.mark.asyncio
    async def test_scan_ports(self):
        """Test port scanning phase."""
        config = {'ports': '80,443'}
        engine = ScanEngine("127.0.0.1", config)
        
        with patch('probepoint.engine.scan_ports', new_callable=AsyncMock) as mock_scan:
            mock_scan.return_value = [80, 443]
            
            await engine.scan_ports()
            
            assert engine.results['open_ports'] == [80, 443]
            mock_scan.assert_called_once()
    
    @pytest.mark.asyncio
    async def test_detect_services(self):
        """Test service detection phase."""
        engine = ScanEngine("127.0.0.1", {})
        engine.results['open_ports'] = [22, 80]
        
        with patch('probepoint.engine.grab_banner', new_callable=AsyncMock) as mock_banner, \
             patch('probepoint.engine.fingerprint_service') as mock_fingerprint:
            
            mock_banner.side_effect = ["SSH-2.0-OpenSSH_8.2", "Server: nginx/1.18.0"]
            mock_fingerprint.side_effect = [
                {'port': 22, 'service': 'ssh', 'product': 'OpenSSH', 'version': '8.2', 'banner': 'SSH-2.0-OpenSSH_8.2'},
                {'port': 80, 'service': 'http', 'product': 'nginx', 'version': '1.18.0', 'banner': 'Server: nginx/1.18.0'}
            ]
            
            await engine.detect_services()
            
            assert 22 in engine.results['services']
            assert 80 in engine.results['services']
            assert engine.results['services'][22]['service'] == 'ssh'
            assert engine.results['services'][80]['service'] == 'http'
    
    @pytest.mark.asyncio
    async def test_run_plugins(self):
        """Test plugin execution phase."""
        engine = ScanEngine("127.0.0.1", {})
        engine.results['open_ports'] = [80]
        engine.results['services'] = {
            80: {'port': 80, 'service': 'http', 'product': 'nginx', 'version': '1.18.0', 'banner': ''}
        }
        
        # Create mock plugin
        mock_plugin = MagicMock()
        mock_plugin.name = "Test Plugin"
        mock_plugin.run = AsyncMock(return_value=[
            {
                'plugin': 'Test Plugin',
                'port': 80,
                'severity': 'medium',
                'title': 'Test Finding',
                'description': 'Test description',
                'remediation': 'Test remediation'
            }
        ])
        
        with patch('probepoint.engine.load_plugins', return_value=[mock_plugin]):
            await engine.run_plugins()
            
            assert len(engine.results['findings']) == 1
            assert engine.results['findings'][0]['plugin'] == 'Test Plugin'
    
    @pytest.mark.asyncio
    async def test_run_plugins_handles_errors(self):
        """Test that plugin errors are handled gracefully."""
        engine = ScanEngine("127.0.0.1", {})
        
        # Create mock plugins - one succeeds, one fails
        mock_plugin1 = MagicMock()
        mock_plugin1.name = "Good Plugin"
        mock_plugin1.run = AsyncMock(return_value=[
            {'plugin': 'Good Plugin', 'port': 80, 'severity': 'low', 'title': 'Finding', 'description': 'Desc', 'remediation': 'Fix'}
        ])
        
        mock_plugin2 = MagicMock()
        mock_plugin2.name = "Bad Plugin"
        mock_plugin2.run = AsyncMock(side_effect=Exception("Plugin error"))
        
        with patch('probepoint.engine.load_plugins', return_value=[mock_plugin1, mock_plugin2]):
            await engine.run_plugins()
            
            # Should have findings from good plugin, bad plugin error should be logged
            assert len(engine.results['findings']) == 1
            assert engine.results['findings'][0]['plugin'] == 'Good Plugin'
    
    @pytest.mark.asyncio
    async def test_run_full_scan(self):
        """Test complete scan workflow."""
        config = {'ports': '80', 'plugins': 'all'}
        engine = ScanEngine("127.0.0.1", config)
        
        with patch('probepoint.engine.scan_ports', new_callable=AsyncMock) as mock_scan, \
             patch('probepoint.engine.grab_banner', new_callable=AsyncMock) as mock_banner, \
             patch('probepoint.engine.fingerprint_service') as mock_fingerprint, \
             patch('probepoint.engine.load_plugins', return_value=[]):
            
            mock_scan.return_value = [80]
            mock_banner.return_value = "Server: nginx/1.18.0"
            mock_fingerprint.return_value = {
                'port': 80, 'service': 'http', 'product': 'nginx', 'version': '1.18.0', 'banner': 'Server: nginx/1.18.0'
            }
            
            results = await engine.run_full_scan()
            
            assert results['open_ports'] == [80]
            assert 80 in results['services']
            assert 'duration_seconds' in results['metadata']
            assert results['metadata']['duration_seconds'] >= 0


class TestLoadPlugins:
    """Tests for load_plugins function."""
    
    def test_load_plugins_all(self):
        """Test loading all plugins."""
        # This test verifies the plugin loading mechanism works
        # In practice, load_plugins discovers real plugin files
        plugins = load_plugins('all')
        
        # Should return a list (may be empty if no plugins in directory)
        assert isinstance(plugins, list)
    
    def test_load_plugins_handles_import_errors(self):
        """Test that import errors are handled gracefully."""
        with patch('probepoint.engine.Path') as mock_path:
            mock_plugin_dir = MagicMock()
            mock_path.return_value.__truediv__.return_value = mock_plugin_dir
            
            mock_file = MagicMock()
            mock_file.stem = 'broken_plugin'
            mock_plugin_dir.glob.return_value = [mock_file]
            
            with patch('probepoint.engine.importlib.import_module', side_effect=ImportError("Module not found")):
                plugins = load_plugins('all')
                
                # Should return empty list when import fails
                assert plugins == []
    
    def test_load_plugins_skips_base_plugin(self):
        """Test that base.py is skipped during plugin loading."""
        with patch('probepoint.engine.Path') as mock_path:
            mock_plugin_dir = MagicMock()
            mock_path.return_value.__truediv__.return_value = mock_plugin_dir
            
            mock_file = MagicMock()
            mock_file.stem = 'base'  # Should be skipped
            mock_plugin_dir.glob.return_value = [mock_file]
            
            plugins = load_plugins('all')
            
            # Should not attempt to load base.py
            assert plugins == []
