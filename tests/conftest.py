"""Pytest configuration and shared fixtures."""

import pytest


@pytest.fixture
def sample_scan_results():
    """Fixture providing sample scan results for testing."""
    return {
        'metadata': {
            'probepoint_version': '0.1.0',
            'scan_time': '2025-11-03T10:30:00',
            'duration_seconds': 45.2,
            'target': '127.0.0.1'
        },
        'open_ports': [22, 80, 443],
        'services': {
            22: {
                'port': 22,
                'service': 'ssh',
                'product': 'OpenSSH',
                'version': '8.2p1',
                'banner': 'SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5'
            },
            80: {
                'port': 80,
                'service': 'http',
                'product': 'nginx',
                'version': '1.18.0',
                'banner': 'Server: nginx/1.18.0'
            },
            443: {
                'port': 443,
                'service': 'https',
                'product': 'nginx',
                'version': '1.18.0',
                'banner': 'Server: nginx/1.18.0'
            }
        },
        'findings': [
            {
                'plugin': 'HTTP Security Headers',
                'port': 80,
                'severity': 'medium',
                'title': 'Missing X-Frame-Options Header',
                'description': 'The X-Frame-Options security header is not set',
                'remediation': 'Add X-Frame-Options header to HTTP responses'
            },
            {
                'plugin': 'HTTP Security Headers',
                'port': 443,
                'severity': 'high',
                'title': 'Missing Strict-Transport-Security Header',
                'description': 'The HSTS header is not set on HTTPS service',
                'remediation': 'Add Strict-Transport-Security header'
            }
        ]
    }


@pytest.fixture
def sample_service_info():
    """Fixture providing sample service information."""
    return {
        'port': 80,
        'service': 'http',
        'product': 'nginx',
        'version': '1.18.0',
        'banner': 'Server: nginx/1.18.0'
    }


@pytest.fixture
def sample_finding():
    """Fixture providing a sample finding."""
    return {
        'plugin': 'Test Plugin',
        'port': 80,
        'severity': 'medium',
        'title': 'Test Finding',
        'description': 'This is a test security finding',
        'remediation': 'Apply the recommended fix'
    }


@pytest.fixture
def empty_scan_results():
    """Fixture providing empty scan results."""
    return {
        'metadata': {
            'probepoint_version': '0.1.0',
            'scan_time': '2025-11-03T10:30:00',
            'duration_seconds': 0.5,
            'target': '127.0.0.1'
        },
        'open_ports': [],
        'services': {},
        'findings': []
    }


@pytest.fixture
def mock_config():
    """Fixture providing mock configuration."""
    return {
        'ports': '1-1000',
        'plugins': 'all',
        'timeout': 1.0,
        'output': 'output'
    }
