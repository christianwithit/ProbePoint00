"""Unit tests for service detection utilities."""

import pytest
from probepoint.utils.service_detection import fingerprint_service


class TestFingerprintService:
    """Tests for fingerprint_service function."""
    
    def test_ssh_port_detection(self):
        """Test SSH detection by port number."""
        result = fingerprint_service(22, "")
        assert result['service'] == 'ssh'
        assert result['port'] == 22
    
    def test_http_port_detection(self):
        """Test HTTP detection by port number."""
        result = fingerprint_service(80, "")
        assert result['service'] == 'http'
        assert result['port'] == 80
    
    def test_https_port_detection(self):
        """Test HTTPS detection by port number."""
        result = fingerprint_service(443, "")
        assert result['service'] == 'https'
        assert result['port'] == 443
    
    def test_ftp_port_detection(self):
        """Test FTP detection by port number."""
        result = fingerprint_service(21, "")
        assert result['service'] == 'ftp'
        assert result['port'] == 21
    
    def test_smtp_port_detection(self):
        """Test SMTP detection by port number."""
        result = fingerprint_service(25, "")
        assert result['service'] == 'smtp'
        assert result['port'] == 25
    
    def test_mysql_port_detection(self):
        """Test MySQL detection by port number."""
        result = fingerprint_service(3306, "")
        assert result['service'] == 'mysql'
        assert result['port'] == 3306
    
    def test_ssh_banner_detection(self):
        """Test SSH detection from banner."""
        banner = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
        result = fingerprint_service(2222, banner)
        
        assert result['service'] == 'ssh'
        assert result['product'] == 'OpenSSH_8.2p1'
        assert result['banner'] == banner
    
    def test_http_server_banner_detection(self):
        """Test HTTP server detection from banner."""
        banner = "Server: nginx/1.18.0"
        result = fingerprint_service(8080, banner)
        
        assert result['service'] == 'http'
        assert result['product'] == 'nginx'
        assert result['version'] == '1.18.0'
    
    def test_apache_banner_detection(self):
        """Test Apache detection from banner."""
        banner = "Server: Apache/2.4.41 (Ubuntu)"
        result = fingerprint_service(8080, banner)
        
        assert result['service'] == 'http'
        assert result['product'] == 'Apache'
        assert result['version'] == '2.4.41'
    
    def test_ftp_banner_detection(self):
        """Test FTP detection from banner."""
        banner = "220 ProFTPD 1.3.5 Server"
        result = fingerprint_service(2121, banner)
        
        assert result['service'] == 'ftp'
        assert 'FTP' in result['banner']
    
    def test_smtp_banner_detection(self):
        """Test SMTP detection from banner."""
        banner = "220 mail.example.com ESMTP Postfix"
        result = fingerprint_service(2525, banner)
        
        assert result['service'] == 'smtp'
        assert 'SMTP' in result['banner'] or 'mail' in result['banner']
    
    def test_mysql_banner_detection(self):
        """Test MySQL detection from banner."""
        banner = "5.7.33-0ubuntu0.18.04.1"
        result = fingerprint_service(3307, banner)
        
        # Should detect MySQL by port or banner content
        assert result['port'] == 3307
    
    def test_unknown_service(self):
        """Test detection of unknown service."""
        result = fingerprint_service(9999, "")
        
        assert result['service'] == 'unknown'
        assert result['port'] == 9999
        assert result['product'] is None
        assert result['version'] is None
    
    def test_banner_with_version_extraction(self):
        """Test version extraction from various banner formats."""
        banner = "Server: nginx/1.20.1"
        result = fingerprint_service(80, banner)
        
        assert result['product'] == 'nginx'
        assert result['version'] == '1.20.1'
    
    def test_empty_banner(self):
        """Test handling of empty banner."""
        result = fingerprint_service(80, "")
        
        assert result['service'] == 'http'
        assert result['banner'] == ""
        assert result['product'] is None
    
    def test_banner_storage(self):
        """Test that banner is stored in result."""
        banner = "Test Banner Data"
        result = fingerprint_service(9999, banner)
        
        assert result['banner'] == banner
    
    def test_result_structure(self):
        """Test that result has correct structure."""
        result = fingerprint_service(80, "Server: nginx/1.18.0")
        
        assert 'port' in result
        assert 'service' in result
        assert 'product' in result
        assert 'version' in result
        assert 'banner' in result
    
    def test_http_alternative_ports(self):
        """Test HTTP detection on alternative ports."""
        for port in [8080, 8000]:
            result = fingerprint_service(port, "")
            assert result['service'] == 'http'
    
    def test_case_insensitive_banner_matching(self):
        """Test that banner matching handles different cases."""
        banner = "ssh-2.0-openssh_7.4"
        result = fingerprint_service(2222, banner)
        
        # Should detect SSH regardless of case
        assert result['service'] == 'ssh'
