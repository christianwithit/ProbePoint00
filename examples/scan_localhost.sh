#!/bin/bash
# ProbePoint - Localhost Scanning Example
# This script demonstrates basic usage of ProbePoint for scanning localhost

echo "=================================================="
echo "ProbePoint - Localhost Scanning Example"
echo "=================================================="
echo ""
echo "This example demonstrates scanning your local machine"
echo "for open ports, services, and security issues."
echo ""

# Colors for output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check if probepoint is installed
if ! command -v probepoint &> /dev/null; then
    echo -e "${YELLOW}Warning: probepoint command not found${NC}"
    echo "Please install ProbePoint first:"
    echo "  pip install -e ."
    echo ""
    echo "Or run with Python:"
    echo "  python -m probepoint.cli scan 127.0.0.1"
    exit 1
fi

echo -e "${BLUE}[1] Basic Scan - Common Ports${NC}"
echo "Scanning localhost on common ports (80, 443, 8080, 3306, 5432)..."
echo ""
probepoint scan 127.0.0.1 --ports 80,443,8080,3306,5432 --format json

echo ""
echo "=================================================="
echo ""

echo -e "${BLUE}[2] Extended Scan - Port Range${NC}"
echo "Scanning localhost on port range 1-1000..."
echo ""
probepoint scan 127.0.0.1 --ports 1-1000 --format html

echo ""
echo "=================================================="
echo ""

echo -e "${BLUE}[3] Quick Security Check${NC}"
echo "Running security checks on common web ports..."
echo ""
probepoint check 127.0.0.1 --ports 80,443,8000,8080,8443 --format json

echo ""
echo "=================================================="
echo ""

echo -e "${GREEN}✓ Localhost scanning examples completed!${NC}"
echo ""
echo "Check the 'output' directory for generated reports:"
echo "  - JSON reports: output/scan_*.json"
echo "  - HTML reports: output/report_*.html"
echo "  - CSV reports: output/findings_*.csv"
echo ""
echo "To view an HTML report, open it in your browser:"
echo "  firefox output/report_*.html"
echo "  # or"
echo "  chrome output/report_*.html"
echo ""
