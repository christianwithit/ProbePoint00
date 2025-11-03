"""Unit tests for network utilities."""

import pytest
import asyncio
from unittest.mock import AsyncMock, patch, MagicMock
from probepoint.utils.network import (
    parse_port_range,
    scan_port,
    scan_ports,
    grab_banner
)


class TestParsePortRange:
    """Tests for parse_port_range function."""
    
    def test_single_port(self):
        """Test parsing a single port."""
        result = parse_port_range("80")
        assert result == [80]
    
    def test_multiple_ports(self):
        """Test parsing comma-separated ports."""
        result = parse_port_range("80,443,8080")
        assert result == [80, 443, 8080]
    
    def test_port_range(self):
        """Test parsing a port range."""
        result = parse_port_range("8000-8003")
        assert result == [8000, 8001, 8002, 8003]
    
    def test_mixed_format(self):
        """Test parsing mixed format (ports and ranges)."""
        result = parse_port_range("80,443,8000-8002")
        assert result == [80, 443, 8000, 8001, 8002]
    
    def test_duplicate_removal(self):
        """Test that duplicates are removed."""
        result = parse_port_range("80,80,443")
        assert result == [80, 443]
    
    def test_sorting(self):
        """Test that ports are sorted."""
        result = parse_port_range("443,80,22")
        assert result == [22, 80, 443]
    
    def test_whitespace_handling(self):
        """Test that whitespace is handled correctly."""
        result = parse_port_range(" 80 , 443 , 8000 - 8002 ")
        assert result == [80, 443, 8000, 8001, 8002]
    
    def test_invalid_port_number(self):
        """Test that invalid port numbers raise ValueError."""
        with pytest.raises(ValueError, match="Invalid port"):
            parse_port_range("0")
        
        with pytest.raises(ValueError, match="Invalid port"):
            parse_port_range("65536")
    
    def test_invalid_range(self):
        """Test that invalid ranges raise ValueError."""
        with pytest.raises(ValueError, match="Invalid range"):
            parse_port_range("100-50")
    
    def test_invalid_format(self):
        """Test that invalid formats raise ValueError."""
        with pytest.raises(ValueError, match="Invalid port"):
            parse_port_range("abc")
    
    def test_empty_string(self):
        """Test that empty string raises ValueError."""
        with pytest.raises(ValueError, match="Invalid port number"):
            parse_port_range("")


class TestScanPort:
    """Tests for scan_port function."""
    
    @pytest.mark.asyncio
    async def test_open_port(self):
        """Test scanning an open port."""
        mock_reader = AsyncMock()
        mock_writer = AsyncMock()
        
        with patch('asyncio.open_connection', new_callable=AsyncMock) as mock_connect:
            mock_connect.return_value = (mock_reader, mock_writer)
            
            result = await scan_port("127.0.0.1", 80)
            
            assert result is True
            mock_connect.assert_called_once_with("127.0.0.1", 80)
            mock_writer.close.assert_called_once()
    
    @pytest.mark.asyncio
    async def test_closed_port_timeout(self):
        """Test scanning a closed port that times out."""
        with patch('asyncio.open_connection', new_callable=AsyncMock) as mock_connect:
            mock_connect.side_effect = asyncio.TimeoutError()
            
            result = await scan_port("127.0.0.1", 9999, timeout=0.1)
            
            assert result is False
    
    @pytest.mark.asyncio
    async def test_closed_port_refused(self):
        """Test scanning a port that refuses connection."""
        with patch('asyncio.open_connection', new_callable=AsyncMock) as mock_connect:
            mock_connect.side_effect = ConnectionRefusedError()
            
            result = await scan_port("127.0.0.1", 9999)
            
            assert result is False
    
    @pytest.mark.asyncio
    async def test_invalid_port_number(self):
        """Test that invalid port numbers raise ValueError."""
        with pytest.raises(ValueError, match="Invalid port"):
            await scan_port("127.0.0.1", 0)
        
        with pytest.raises(ValueError, match="Invalid port"):
            await scan_port("127.0.0.1", 65536)
    
    @pytest.mark.asyncio
    async def test_network_error(self):
        """Test handling of network errors."""
        with patch('asyncio.open_connection', new_callable=AsyncMock) as mock_connect:
            # Simulate network unreachable error
            os_error = OSError()
            os_error.errno = 101  # Network unreachable
            mock_connect.side_effect = os_error
            
            result = await scan_port("192.168.1.1", 80)
            
            assert result is False


class TestScanPorts:
    """Tests for scan_ports function."""
    
    @pytest.mark.asyncio
    async def test_scan_multiple_ports(self):
        """Test scanning multiple ports."""
        with patch('probepoint.utils.network.scan_port', new_callable=AsyncMock) as mock_scan:
            # Mock: ports 80 and 443 are open, 22 is closed
            async def mock_scan_port(ip, port):
                return port in [80, 443]
            
            mock_scan.side_effect = mock_scan_port
            
            result = await scan_ports("127.0.0.1", [22, 80, 443])
            
            assert result == [80, 443]
            assert mock_scan.call_count == 3
    
    @pytest.mark.asyncio
    async def test_scan_empty_port_list(self):
        """Test scanning with empty port list."""
        result = await scan_ports("127.0.0.1", [])
        assert result == []
    
    @pytest.mark.asyncio
    async def test_scan_all_closed(self):
        """Test scanning when all ports are closed."""
        with patch('probepoint.utils.network.scan_port', new_callable=AsyncMock) as mock_scan:
            mock_scan.return_value = False
            
            result = await scan_ports("127.0.0.1", [22, 80, 443])
            
            assert result == []
    
    @pytest.mark.asyncio
    async def test_scan_handles_individual_errors(self):
        """Test that individual port scan errors are handled gracefully."""
        with patch('probepoint.utils.network.scan_port', new_callable=AsyncMock) as mock_scan:
            # First port succeeds, second fails, third succeeds
            mock_scan.side_effect = [True, ValueError("Test error"), True]
            
            result = await scan_ports("127.0.0.1", [80, 443, 8080])
            
            # Should return the successful scans
            assert result == [80, 8080]


class TestGrabBanner:
    """Tests for grab_banner function."""
    
    @pytest.mark.asyncio
    async def test_grab_banner_success(self):
        """Test successfully grabbing a banner."""
        mock_reader = AsyncMock()
        mock_writer = AsyncMock()
        
        # Mock banner data
        banner_data = b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"
        mock_reader.read.return_value = banner_data
        
        with patch('asyncio.open_connection', new_callable=AsyncMock) as mock_connect:
            mock_connect.return_value = (mock_reader, mock_writer)
            
            result = await grab_banner("127.0.0.1", 22)
            
            assert result == "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
            mock_reader.read.assert_called_once_with(1024)
            mock_writer.close.assert_called_once()
    
    @pytest.mark.asyncio
    async def test_grab_banner_no_data(self):
        """Test grabbing banner when no data is sent."""
        mock_reader = AsyncMock()
        mock_writer = AsyncMock()
        
        # Mock empty data
        mock_reader.read.return_value = b""
        
        with patch('asyncio.open_connection', new_callable=AsyncMock) as mock_connect:
            mock_connect.return_value = (mock_reader, mock_writer)
            
            result = await grab_banner("127.0.0.1", 80)
            
            assert result == ""
    
    @pytest.mark.asyncio
    async def test_grab_banner_timeout(self):
        """Test grabbing banner when connection times out."""
        with patch('asyncio.open_connection', new_callable=AsyncMock) as mock_connect:
            mock_connect.side_effect = asyncio.TimeoutError()
            
            result = await grab_banner("127.0.0.1", 22, timeout=0.1)
            
            assert result == ""
    
    @pytest.mark.asyncio
    async def test_grab_banner_connection_refused(self):
        """Test grabbing banner when connection is refused."""
        with patch('asyncio.open_connection', new_callable=AsyncMock) as mock_connect:
            mock_connect.side_effect = ConnectionRefusedError()
            
            result = await grab_banner("127.0.0.1", 9999)
            
            assert result == ""
    
    @pytest.mark.asyncio
    async def test_grab_banner_encoding_error(self):
        """Test grabbing banner with invalid UTF-8 data."""
        mock_reader = AsyncMock()
        mock_writer = AsyncMock()
        
        # Mock invalid UTF-8 data
        mock_reader.read.return_value = b"\xff\xfe Invalid UTF-8"
        
        with patch('asyncio.open_connection', new_callable=AsyncMock) as mock_connect:
            mock_connect.return_value = (mock_reader, mock_writer)
            
            result = await grab_banner("127.0.0.1", 22)
            
            # Should handle encoding errors gracefully
            assert isinstance(result, str)
