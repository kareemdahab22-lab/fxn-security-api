# Quick Start - Security Platform API

## For Your Friend: 3-Step Quick Start

### Step 1: Install Docker (5 minutes)
1. Download Docker Desktop: https://www.docker.com/products/docker-desktop
2. Install and restart computer
3. Open Docker Desktop and wait for it to start

### Step 2: Build & Start (15 minutes)
```bash
# Open terminal in project folder
cd "F X N"

# Copy environment file
copy .env.example .env

# Build (takes 10-15 minutes first time)
docker-compose build --no-cache

# Start everything
docker-compose up -d

# Wait 30 seconds
timeout /t 30
```

### Step 3: Test It Works (2 minutes)
1. Open browser: http://localhost:8000/docs
2. Find `POST /api/v1/scan/nmap`
3. Click "Try it out"
4. Use this:
```json
{
  "target": "scanme.nmap.org",
  "options": {
    "scan_type": "vuln",
    "ports": "22,80",
    "scan_timeout": 300
  }
}
```
5. Click "Execute"
6. Copy the `scan_id`
7. Wait 2 minutes
8. Use `GET /api/v1/scans/{scan_id}` to check results

**✅ If you see vulnerabilities > 0, it's working!**

---

## Full Guide
See `INSTALLATION_GUIDE.md` for complete details.

## Need Help?
```bash
# View logs
docker-compose logs -f

# Restart
docker-compose restart

# Reset everything
docker-compose down
docker system prune -a
docker-compose build --no-cache
docker-compose up -d
```
