# ProbePoint Demo Environment - Quick Start Guide

This guide will help you quickly set up and test ProbePoint using the included demo environment.

## Prerequisites

- Docker and Docker Compose installed
- ProbePoint installed (`pip install -e .`)
- 5-10 minutes of time

## Step 1: Start the Demo Environment

```bash
# From the project root directory
docker-compose -f docker-compose.demo.yml up -d
```

Wait about 30 seconds for all services to start.

## Step 2: Verify Services are Running

```bash
docker-compose -f docker-compose.demo.yml ps
```

You should see 7 services in "Up" state:
- nginx-demo (port 8080)
- apache-demo (port 8081)
- python-http-demo (port 8082)
- vulnerable-webapp (port 8083)
- mysql-demo (port 3306)
- postgres-demo (port 5432)
- ftp-demo (port 21)

## Step 3: Run Your First Scan

### Basic Scan

```bash
probepoint scan 127.0.0.1 --ports 8080,8081,8082
```

This will scan the three web servers and should detect:
- Open ports
- Service types (nginx, apache, python)
- Missing security headers

### Full Demo Scan

```bash
probepoint scan 127.0.0.1 --ports 8080,8081,8082,8083,3306,5432,21 --format html
```

This comprehensive scan will detect:
- All open ports and services
- Missing HTTP security headers
- Default database credentials
- Service version information
- Potential vulnerabilities

## Step 4: View the Results

### View HTML Report

```bash
# Linux/Mac
firefox output/report_*.html

# Windows
start output/report_*.html

# Or just open the file in your browser
```

### View JSON Results

```bash
# Pretty print JSON
cat output/scan_*.json | jq

# Or just view the file
cat output/scan_*.json
```

## Step 5: Try Different Commands

### Security Check Only

```bash
probepoint check 127.0.0.1 --ports 8080,8081,8082
```

### Generate Different Report Formats

```bash
# CSV report
probepoint report output/scan_*.json --format csv

# HTML report
probepoint report output/scan_*.json --format html
```

### Run Specific Plugins

```bash
probepoint check 127.0.0.1 --ports 8080,8081,8082 --plugins http_headers
```

## Step 6: Explore the Demo Services

### View Web Servers in Browser

```bash
# Nginx
firefox http://127.0.0.1:8080

# Apache
firefox http://127.0.0.1:8081

# Python HTTP
firefox http://127.0.0.1:8082

# Vulnerable Web App (DVWA)
firefox http://127.0.0.1:8083
```

### Test Database Connections

```bash
# MySQL (password: root)
mysql -h 127.0.0.1 -u root -proot

# PostgreSQL (password: postgres)
psql -h 127.0.0.1 -U postgres
```

## Step 7: Clean Up

When you're done testing:

```bash
# Stop all services
docker-compose -f docker-compose.demo.yml down

# Remove volumes (optional - clears database data)
docker-compose -f docker-compose.demo.yml down -v
```

## Expected Findings

When scanning the demo environment, ProbePoint should detect:

### HTTP Security Issues (Ports 8080, 8081, 8082)

✗ Missing X-Frame-Options header (Medium)
✗ Missing X-Content-Type-Options header (Low)
✗ Missing Content-Security-Policy header (Medium)
✗ Missing Strict-Transport-Security header (High)
✗ Missing X-XSS-Protection header (Low)

### Default Credentials (Ports 3306, 5432)

✗ MySQL default credentials: root/root (Critical)
✗ MySQL default credentials: admin/admin (Critical)
✗ PostgreSQL weak credentials: postgres/postgres (Critical)

### Service Information

✓ Nginx version detected
✓ Apache version detected
✓ MySQL version detected
✓ PostgreSQL version detected

## Troubleshooting

### Services Won't Start

```bash
# Check if ports are already in use
netstat -tuln | grep -E '8080|8081|8082|8083|3306|5432|21'

# View logs
docker-compose -f docker-compose.demo.yml logs
```

### Can't Connect to Services

```bash
# Verify containers are running
docker ps

# Check specific service logs
docker logs probepoint-nginx-demo
```

### ProbePoint Not Found

```bash
# Ensure ProbePoint is installed
pip install -e .

# Verify installation
probepoint --version
```

## Next Steps

1. **Read the Documentation**
   - [CONFIGURATION.md](CONFIGURATION.md) - Configuration options
   - [PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md) - Create custom plugins
   - [examples/README.md](examples/README.md) - More examples

2. **Try the Examples**
   ```bash
   ./examples/scan_localhost.sh
   ```

3. **Create a Custom Plugin**
   - See [PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md)
   - Test it against the demo environment

4. **Explore Advanced Features**
   - Host discovery with `discover` command
   - CVE matching
   - Custom report templates

## Learning Exercises

### Exercise 1: Identify All Services
Scan all ports and identify every service running in the demo environment.

```bash
probepoint scan 127.0.0.1 --ports 1-10000
```

### Exercise 2: Security Headers Deep Dive
Research each missing security header and understand what it protects against.

### Exercise 3: Test Default Credentials
Manually verify the default credentials that ProbePoint detects.

### Exercise 4: Compare Report Formats
Generate the same scan in JSON, CSV, and HTML formats and compare them.

### Exercise 5: Create a Custom Plugin
Write a plugin to detect a security issue not covered by existing plugins.

## Safety Reminder

The demo environment is intentionally vulnerable and should:
- ✓ Only be run locally
- ✓ Never be exposed to the internet
- ✓ Be stopped when not in use
- ✗ Never be used in production

## Support

For issues or questions:
- Check [demo-data/README.md](demo-data/README.md) for detailed documentation
- Review [CONFIGURATION.md](CONFIGURATION.md) for configuration help
- See [examples/README.md](examples/README.md) for more examples

---

**Happy scanning! Remember: Only scan systems you have permission to test.**
