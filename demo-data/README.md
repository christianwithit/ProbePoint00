# ProbePoint Demo Environment

This directory contains configuration files and data for the ProbePoint demo environment using Docker containers.

## ⚠️ Security Warning

**IMPORTANT:** This demo environment contains intentionally vulnerable and misconfigured services for testing purposes only.

- **DO NOT** expose these containers to the internet
- **DO NOT** use in production environments
- **DO NOT** use default credentials in real systems
- **ONLY** use in isolated, local testing environments

## Overview

The demo environment provides several services with known security issues that ProbePoint can detect:

| Service | Port | Purpose | Security Issues |
|---------|------|---------|----------------|
| Nginx | 8080 | Web server | Missing security headers, version disclosure |
| Apache | 8081 | Web server | Missing security headers |
| Python HTTP | 8082 | Simple web server | Minimal security features |
| DVWA | 8083 | Vulnerable web app | SQL injection, XSS, etc. |
| MySQL | 3306 | Database | Default credentials (root/root) |
| PostgreSQL | 5432 | Database | Weak credentials |
| FTP | 21 | File transfer | Default credentials |

## Prerequisites

- Docker and Docker Compose installed
- ProbePoint installed (`pip install -e .`)
- Ports 21, 3306, 5432, 8080-8083 available on localhost

## Quick Start

### 1. Start the Demo Environment

```bash
# From the project root directory
docker-compose -f docker-compose.demo.yml up -d
```

Wait a few seconds for all services to start.

### 2. Verify Services are Running

```bash
docker-compose -f docker-compose.demo.yml ps
```

You should see all services in "Up" state.

### 3. Run ProbePoint Scans

```bash
# Basic scan of all demo services
probepoint scan 127.0.0.1 --ports 8080,8081,8082,8083,3306,5432,21

# Scan with HTML report
probepoint scan 127.0.0.1 --ports 8080,8081,8082,8083 --format html

# Run security checks only
probepoint check 127.0.0.1 --ports 8080,8081,8082,8083

# Discover all services
probepoint scan 127.0.0.1 --ports 1-10000
```

### 4. View Results

```bash
# View JSON results
cat output/scan_*.json | jq

# Open HTML report in browser
firefox output/report_*.html
# or
chrome output/report_*.html
```

### 5. Stop the Demo Environment

```bash
docker-compose -f docker-compose.demo.yml down
```

## Expected Findings

When scanning the demo environment, ProbePoint should detect:

### HTTP Security Headers (Ports 8080, 8081, 8082)

- Missing `X-Frame-Options` header
- Missing `X-Content-Type-Options` header
- Missing `Content-Security-Policy` header
- Missing `Strict-Transport-Security` header
- Missing `X-XSS-Protection` header

### Default Credentials

- MySQL: root/root, admin/admin
- PostgreSQL: postgres/postgres
- FTP: ftpuser/ftppass

### Service Version Disclosure

- Nginx version exposed in headers
- Apache version exposed in headers
- Database versions in banners

### Vulnerable Web Application (Port 8083)

- SQL injection vulnerabilities
- Cross-site scripting (XSS)
- Other OWASP Top 10 issues

## Testing Individual Services

### Test Nginx (Port 8080)

```bash
# Scan just Nginx
probepoint scan 127.0.0.1 --ports 8080 --format html

# Check security headers
curl -I http://127.0.0.1:8080

# View in browser
firefox http://127.0.0.1:8080
```

### Test MySQL (Port 3306)

```bash
# Scan MySQL
probepoint scan 127.0.0.1 --ports 3306

# Test default credentials manually
mysql -h 127.0.0.1 -u root -proot
```

### Test DVWA (Port 8083)

```bash
# Scan vulnerable web app
probepoint scan 127.0.0.1 --ports 8083

# Access in browser
firefox http://127.0.0.1:8083
# Default credentials: admin/password
```

## Troubleshooting

### Services Won't Start

```bash
# Check if ports are already in use
netstat -tuln | grep -E '8080|8081|8082|8083|3306|5432|21'

# View container logs
docker-compose -f docker-compose.demo.yml logs

# View specific service logs
docker-compose -f docker-compose.demo.yml logs nginx-demo
```

### Permission Denied Errors

```bash
# Ensure Docker daemon is running
sudo systemctl start docker

# Add your user to docker group (Linux)
sudo usermod -aG docker $USER
# Then log out and back in
```

### Containers Keep Restarting

```bash
# Check container status
docker-compose -f docker-compose.demo.yml ps

# View logs for failing container
docker logs probepoint-nginx-demo

# Remove and recreate
docker-compose -f docker-compose.demo.yml down
docker-compose -f docker-compose.demo.yml up -d
```

## Customization

### Adding More Services

Edit `docker-compose.demo.yml` to add additional services:

```yaml
  my-service:
    image: my-image:latest
    ports:
      - "9000:80"
    networks:
      - probepoint-demo
```

### Modifying Web Content

Edit files in `demo-data/nginx/html/`, `demo-data/apache/html/`, or `demo-data/python/` to customize web content.

### Changing Credentials

Edit environment variables in `docker-compose.demo.yml`:

```yaml
environment:
  MYSQL_ROOT_PASSWORD: newpassword
```

## Cleanup

### Remove All Containers and Data

```bash
# Stop and remove containers
docker-compose -f docker-compose.demo.yml down

# Remove volumes (database data)
docker-compose -f docker-compose.demo.yml down -v

# Remove images (optional)
docker-compose -f docker-compose.demo.yml down --rmi all
```

## Learning Exercises

### Exercise 1: Basic Scanning

1. Start the demo environment
2. Scan all services
3. Review the findings
4. Identify which services have the most issues

### Exercise 2: Service Detection

1. Scan without looking at the docker-compose file
2. Identify all running services
3. Determine service versions
4. Compare with actual versions in containers

### Exercise 3: Security Headers

1. Scan web services (ports 8080-8083)
2. Identify missing security headers
3. Research what each header does
4. Understand the security implications

### Exercise 4: Default Credentials

1. Scan database services
2. Identify services with default credentials
3. Test the credentials manually
4. Understand why default credentials are dangerous

### Exercise 5: Plugin Development

1. Identify a security issue not detected by existing plugins
2. Create a custom plugin to detect it
3. Test your plugin against the demo environment
4. Refine and improve your plugin

## Additional Resources

- [ProbePoint Documentation](../README.md)
- [Plugin Development Guide](../PLUGIN_DEVELOPMENT.md)
- [Docker Documentation](https://docs.docker.com/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)

## Support

If you encounter issues with the demo environment:

1. Check the troubleshooting section above
2. Review Docker logs
3. Ensure all prerequisites are met
4. Check that ports are not in use by other services

---

**Remember: This is a learning environment. Never use these configurations in production!**
