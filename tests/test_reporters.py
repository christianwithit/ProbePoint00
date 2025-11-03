"""Unit tests for reporter system."""

import pytest
import json
import csv
from pathlib import Path
from datetime import datetime
from unittest.mock import patch, mock_open, MagicMock
from probepoint.reporters.json_reporter import JSONReporter
from probepoint.reporters.csv_reporter import CSVReporter


class TestJSONReporter:
    """Tests for JSONReporter class."""
    
    def test_json_reporter_initialization(self, tmp_path):
        """Test JSON reporter initialization."""
        output_dir = tmp_path / "output"
        reporter = JSONReporter(str(output_dir))
        
        assert reporter.output_dir == output_dir
        assert output_dir.exists()
    
    def test_json_reporter_creates_directory(self, tmp_path):
        """Test that reporter creates output directory if it doesn't exist."""
        output_dir = tmp_path / "new_output"
        assert not output_dir.exists()
        
        reporter = JSONReporter(str(output_dir))
        
        assert output_dir.exists()
    
    def test_json_reporter_generate(self, tmp_path):
        """Test JSON report generation."""
        output_dir = tmp_path / "output"
        reporter = JSONReporter(str(output_dir))
        
        scan_results = {
            'metadata': {
                'probepoint_version': '0.1.0',
                'scan_time': '2025-11-03T10:30:00',
                'duration_seconds': 45.2,
                'target': '127.0.0.1'
            },
            'open_ports': [22, 80, 443],
            'services': {
                22: {'port': 22, 'service': 'ssh', 'product': 'OpenSSH', 'version': '8.2', 'banner': 'SSH-2.0-OpenSSH_8.2'}
            },
            'findings': [
                {
                    'plugin': 'Test Plugin',
                    'port': 80,
                    'severity': 'medium',
                    'title': 'Test Finding',
                    'description': 'Test description',
                    'remediation': 'Test remediation'
                }
            ]
        }
        
        filepath = reporter.generate(scan_results)
        
        assert Path(filepath).exists()
        assert filepath.startswith(str(output_dir))
        assert filepath.endswith('.json')
        
        # Verify content
        with open(filepath, 'r') as f:
            loaded_data = json.load(f)
            assert loaded_data['metadata']['target'] == '127.0.0.1'
            assert loaded_data['open_ports'] == [22, 80, 443]
            assert len(loaded_data['findings']) == 1
    
    def test_json_reporter_adds_metadata(self, tmp_path):
        """Test that reporter adds missing metadata fields."""
        output_dir = tmp_path / "output"
        reporter = JSONReporter(str(output_dir))
        
        # Minimal scan results without metadata
        scan_results = {
            'open_ports': [80],
            'services': {},
            'findings': []
        }
        
        filepath = reporter.generate(scan_results)
        
        with open(filepath, 'r') as f:
            loaded_data = json.load(f)
            assert 'metadata' in loaded_data
            assert 'probepoint_version' in loaded_data['metadata']
            assert 'scan_time' in loaded_data['metadata']
            assert 'duration_seconds' in loaded_data['metadata']
    
    def test_json_reporter_filename_format(self, tmp_path):
        """Test that generated filename has correct format."""
        output_dir = tmp_path / "output"
        reporter = JSONReporter(str(output_dir))
        
        scan_results = {'metadata': {}, 'open_ports': [], 'services': {}, 'findings': []}
        
        filepath = reporter.generate(scan_results)
        filename = Path(filepath).name
        
        # Should match pattern: scan_YYYYMMDD_HHMMSS.json
        assert filename.startswith('scan_')
        assert filename.endswith('.json')
        assert len(filename) == len('scan_20251103_103000.json')
    
    def test_json_reporter_invalid_input(self, tmp_path):
        """Test that reporter handles invalid input."""
        output_dir = tmp_path / "output"
        reporter = JSONReporter(str(output_dir))
        
        with pytest.raises(ValueError, match="must be a dictionary"):
            reporter.generate("not a dict")
    
    def test_json_reporter_preserves_data(self, tmp_path):
        """Test that all data is preserved in JSON output."""
        output_dir = tmp_path / "output"
        reporter = JSONReporter(str(output_dir))
        
        scan_results = {
            'metadata': {'target': '192.168.1.1', 'custom_field': 'custom_value'},
            'open_ports': [80, 443, 8080],
            'services': {
                80: {'port': 80, 'service': 'http'},
                443: {'port': 443, 'service': 'https'}
            },
            'findings': [
                {'plugin': 'Plugin1', 'severity': 'high'},
                {'plugin': 'Plugin2', 'severity': 'low'}
            ]
        }
        
        filepath = reporter.generate(scan_results)
        
        with open(filepath, 'r') as f:
            loaded_data = json.load(f)
            assert loaded_data['metadata']['custom_field'] == 'custom_value'
            assert len(loaded_data['open_ports']) == 3
            assert len(loaded_data['services']) == 2
            assert len(loaded_data['findings']) == 2


class TestCSVReporter:
    """Tests for CSVReporter class."""
    
    def test_csv_reporter_initialization(self, tmp_path):
        """Test CSV reporter initialization."""
        output_dir = tmp_path / "output"
        reporter = CSVReporter(str(output_dir))
        
        assert reporter.output_dir == output_dir
        assert output_dir.exists()
    
    def test_csv_reporter_creates_directory(self, tmp_path):
        """Test that reporter creates output directory if it doesn't exist."""
        output_dir = tmp_path / "new_output"
        assert not output_dir.exists()
        
        reporter = CSVReporter(str(output_dir))
        
        assert output_dir.exists()
    
    def test_csv_reporter_generate(self, tmp_path):
        """Test CSV report generation."""
        output_dir = tmp_path / "output"
        reporter = CSVReporter(str(output_dir))
        
        scan_results = {
            'metadata': {'target': '127.0.0.1'},
            'findings': [
                {
                    'plugin': 'HTTP Headers',
                    'port': 80,
                    'severity': 'medium',
                    'title': 'Missing Header',
                    'description': 'X-Frame-Options header is missing'
                },
                {
                    'plugin': 'Default Creds',
                    'port': 22,
                    'severity': 'critical',
                    'title': 'Default Credentials',
                    'description': 'Default SSH credentials detected'
                }
            ]
        }
        
        filepath = reporter.generate(scan_results)
        
        assert Path(filepath).exists()
        assert filepath.endswith('.csv')
        
        # Verify content
        with open(filepath, 'r', newline='') as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            
            assert len(rows) == 2
            assert rows[0]['plugin'] == 'HTTP Headers'
            assert rows[0]['severity'] == 'medium'
            assert rows[1]['plugin'] == 'Default Creds'
            assert rows[1]['severity'] == 'critical'
    
    def test_csv_reporter_empty_findings(self, tmp_path):
        """Test CSV report with no findings."""
        output_dir = tmp_path / "output"
        reporter = CSVReporter(str(output_dir))
        
        scan_results = {
            'metadata': {'target': '127.0.0.1'},
            'findings': []
        }
        
        filepath = reporter.generate(scan_results)
        
        with open(filepath, 'r', newline='') as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            
            # Should have one row indicating no findings
            assert len(rows) == 1
            assert rows[0]['title'] == 'No findings'
    
    def test_csv_reporter_filename_format(self, tmp_path):
        """Test that generated filename has correct format."""
        output_dir = tmp_path / "output"
        reporter = CSVReporter(str(output_dir))
        
        scan_results = {'metadata': {}, 'findings': []}
        
        filepath = reporter.generate(scan_results)
        filename = Path(filepath).name
        
        # Should match pattern: scan_YYYYMMDD_HHMMSS.csv
        assert filename.startswith('scan_')
        assert filename.endswith('.csv')
    
    def test_csv_reporter_column_headers(self, tmp_path):
        """Test that CSV has correct column headers."""
        output_dir = tmp_path / "output"
        reporter = CSVReporter(str(output_dir))
        
        scan_results = {
            'findings': [
                {'plugin': 'Test', 'port': 80, 'severity': 'low', 'title': 'Title', 'description': 'Desc'}
            ]
        }
        
        filepath = reporter.generate(scan_results)
        
        with open(filepath, 'r', newline='') as f:
            reader = csv.reader(f)
            headers = next(reader)
            
            assert headers == ['plugin', 'port', 'severity', 'title', 'description']
    
    def test_csv_reporter_invalid_input(self, tmp_path):
        """Test that reporter handles invalid input."""
        output_dir = tmp_path / "output"
        reporter = CSVReporter(str(output_dir))
        
        with pytest.raises(ValueError, match="must be a dictionary"):
            reporter.generate("not a dict")
    
    def test_csv_reporter_handles_missing_fields(self, tmp_path):
        """Test that reporter handles findings with missing fields."""
        output_dir = tmp_path / "output"
        reporter = CSVReporter(str(output_dir))
        
        scan_results = {
            'findings': [
                {'plugin': 'Test'},  # Missing other fields
                {'port': 80, 'severity': 'low'}  # Missing plugin and title
            ]
        }
        
        filepath = reporter.generate(scan_results)
        
        with open(filepath, 'r', newline='') as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            
            # Should handle missing fields with defaults
            assert len(rows) == 2
            assert rows[0]['plugin'] == 'Test'
            assert rows[1]['port'] == '80'


class TestReporterIntegration:
    """Integration tests for reporter system."""
    
    def test_multiple_report_formats(self, tmp_path):
        """Test generating multiple report formats from same data."""
        output_dir = tmp_path / "output"
        
        scan_results = {
            'metadata': {'target': '127.0.0.1', 'scan_time': '2025-11-03T10:30:00'},
            'open_ports': [80, 443],
            'services': {
                80: {'port': 80, 'service': 'http'}
            },
            'findings': [
                {'plugin': 'Test', 'port': 80, 'severity': 'medium', 'title': 'Finding', 'description': 'Desc'}
            ]
        }
        
        json_reporter = JSONReporter(str(output_dir))
        csv_reporter = CSVReporter(str(output_dir))
        
        json_path = json_reporter.generate(scan_results)
        csv_path = csv_reporter.generate(scan_results)
        
        assert Path(json_path).exists()
        assert Path(csv_path).exists()
        assert json_path.endswith('.json')
        assert csv_path.endswith('.csv')
