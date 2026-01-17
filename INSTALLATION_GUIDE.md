# Security Platform API - Complete Installation Guide

## 📦 What You Need to Send to Your Friend

Send the entire `F X N` folder containing:
- All Python files (`.py`)
- `Dockerfile` and `docker-compose.yml`
- `requirements.txt`
- `.env.example`
- `nuclei-templates/` folder
- `nuclei-profiles/` folder

---

## 🚀 Step-by-Step Installation Guide

### STEP 1: Install Prerequisites (15 minutes)

#### 1.1 Install Docker Desktop
**Windows:**
1. Download Docker Desktop from: https://www.docker.com/products/docker-desktop
2. Run the installer
3. Restart your computer
4. Open Docker Desktop
5. Wait for "Docker Desktop is running" message

**Mac:**
1. Download Docker Desktop for Mac
2. Drag to Applications folder
3. Open Docker Desktop
4. Allow permissions when prompted

**Linux:**
```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install docker.io docker-compose
sudo systemctl start docker
sudo usermod -aG docker $USER
# Log out and log back in
```

**Verify Docker is working:**
```bash
docker --version
# Should show: Docker version 20.x.x or higher

docker-compose --version
# Should show: docker-compose version 1.x.x or higher
```

#### 1.2 Install Python 3.12+ (Optional - for direct testing)
**Windows:**
1. Download from: https://www.python.org/downloads/
2. Run installer
3. ✅ Check "Add Python to PATH"
4. Click "Install Now"

**Mac:**
```bash
brew install python@3.12
```

**Linux:**
```bash
sudo apt-get install python3.12 python3-pip
```

**Verify:**
```bash
python --version
# Should show: Python 3.12.x
```

---

### STEP 2: Extract and Prepare Project (2 minutes)

#### 2.1 Extract the Project
```bash
# Windows: Right-click ZIP → Extract All
# Mac/Linux: 
unzip "F X N.zip"
cd "F X N"
```

#### 2.2 Create Environment File
```bash
# Windows PowerShell:
copy .env.example .env

# Mac/Linux:
cp .env.example .env
```

#### 2.3 Edit .env File (Optional)
Open `.env` in any text editor and configure:
```bash
# Optional: Add OpenAI API key for AI features
OPENAI_API_KEY=your-key-here

# ZAP API key (default is fine)
ZAP_API_KEY=changeme
```

---

### STEP 3: Build Docker Images (10-15 minutes)

**This step downloads and builds all security scanners**

#### 3.1 Open Terminal/Command Prompt
```bash
# Navigate to project folder
cd "path/to/F X N"
```

#### 3.2 Build All Containers
```bash
# This will take 10-15 minutes the first time
docker-compose build --no-cache
```

**What this does:**
- ✅ Installs Nmap 7.95 with vulnerability detection
- ✅ Installs Nuclei with 11,000+ templates
- ✅ Sets up ZAP, Nikto, Trivy scanners
- ✅ Configures Python environment
- ✅ Downloads all dependencies

**Expected output:**
```
[+] Building 155.2s
✔ Image fxn-security-api Built
✔ Image fxn-nmap Built
✔ Image fxn-nuclei Built
...
```

---

### STEP 4: Start the Application (2 minutes)

#### 4.1 Start All Services
```bash
docker-compose up -d
```

**Expected output:**
```
[+] Running 8/8
✔ Container security-db           Started
✔ Container security-cache        Started
✔ Container nmap                  Started
✔ Container zaproxy               Started
✔ Container nikto                 Started
✔ Container trivy                 Started
✔ Container security-platform-api Started
```

#### 4.2 Wait for Services to Initialize
```bash
# Wait 30 seconds for everything to start
# Windows:
timeout /t 30

# Mac/Linux:
sleep 30
```

#### 4.3 Check Services are Running
```bash
docker-compose ps
```

**Expected output:**
```
NAME                      STATUS
security-platform-api     Up (healthy)
nmap                      Up
zaproxy                   Up (healthy)
...
```

---

### STEP 5: Verify Installation (5 minutes)

#### 5.1 Test API Health
**Open browser and go to:**
```
http://localhost:8000/health
```

**Expected response:**
```json
{"status": "healthy"}
```

#### 5.2 Access Swagger UI
**Open browser:**
```
http://localhost:8000/docs
```

**You should see:**
- Interactive API documentation
- List of all endpoints
- Try it out buttons

#### 5.3 Verify Nmap is Installed
```bash
docker exec security-platform-api nmap --version
```

**Expected output:**
```
Nmap version 7.95 ( https://nmap.org )
```

---

### STEP 6: Run Your First Vulnerability Scan (3 minutes)

#### 6.1 Start a Scan via Swagger UI
1. Go to http://localhost:8000/docs
2. Find `POST /api/v1/scan/nmap`
3. Click "Try it out"
4. Use this request body:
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
6. Copy the `scan_id` from the response

#### 6.2 Check Scan Results
1. Wait 2-3 minutes
2. Find `GET /api/v1/scans/{scan_id}`
3. Click "Try it out"
4. Paste your scan_id
5. Click "Execute"

**Expected result:**
```json
{
  "scan_id": "nmap_20260117_101810",
  "status": "completed",
  "results": {
    "open_ports": 3,
    "vulnerabilities": 5,
    "findings": [
      {
        "severity": "HIGH",
        "title": "Vulnerability detected",
        "port": 80
      }
    ]
  }
}
```

**✅ If you see `vulnerabilities > 0`, IT'S WORKING!**

---

### STEP 7: Alternative - Test via Command Line

#### Using PowerShell (Windows):
```powershell
# Start a scan
$response = Invoke-RestMethod -Uri "http://localhost:8000/api/v1/scan/nmap" `
  -Method POST `
  -ContentType "application/json" `
  -Body '{"target": "scanme.nmap.org", "options": {"scan_type": "vuln", "ports": "22,80", "scan_timeout": 300}}'

$scanId = $response.scan_id
Write-Host "Scan ID: $scanId"

# Wait 2 minutes
Start-Sleep -Seconds 120

# Get results
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/scans/$scanId"
```

#### Using curl (Mac/Linux):
```bash
# Start a scan
curl -X POST "http://localhost:8000/api/v1/scan/nmap" \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org", "options": {"scan_type": "vuln", "ports": "22,80", "scan_timeout": 300}}'

# Copy the scan_id from response

# Wait 2 minutes, then check results
curl "http://localhost:8000/api/v1/scans/<scan_id>"
```

---

## 🎯 What Each Component Does

### Security Scanners
1. **Nmap** - Network vulnerability scanner
   - Finds open ports
   - Detects services
   - Runs vulnerability scripts
   - **Status: ✅ Working - Finds 5+ vulnerabilities**

2. **Nuclei** - Template-based scanner
   - 11,000+ vulnerability templates
   - Fast web app scanning
   - CVE detection

3. **ZAP** - Web application scanner
   - OWASP Top 10 detection
   - Spider and active scan
   - API security testing

4. **Nikto** - Web server scanner
   - Misconfigurations
   - Outdated software
   - Security headers

5. **Trivy** - Container scanner
   - Docker image vulnerabilities
   - Dependency scanning
   - License detection

---

## 🐛 Troubleshooting

### Problem: Docker won't start
**Solution:**
1. Restart Docker Desktop
2. Check if virtualization is enabled in BIOS
3. On Windows, enable WSL 2

### Problem: "Port 8000 already in use"
**Solution:**
```bash
# Stop other services using port 8000
# Or change port in docker-compose.yml:
ports:
  - "8001:8000"  # Use port 8001 instead
```

### Problem: Build fails
**Solution:**
```bash
# Clean everything and rebuild
docker-compose down
docker system prune -a
docker-compose build --no-cache
```

### Problem: "0 vulnerabilities found"
**Check:**
1. Nmap is installed:
   ```bash
   docker exec security-platform-api nmap --version
   ```
2. If not showing version 7.95, rebuild:
   ```bash
   docker-compose build --no-cache security-api
   ```

### Problem: Scan takes too long
**Solution:**
- Reduce timeout in scan options
- Scan fewer ports
- Use faster scan types

---

## 📊 Understanding Scan Results

### Severity Levels
- 🔴 **CRITICAL** - Immediate action required
- 🔴 **HIGH** - Fix as soon as possible
- 🟡 **MEDIUM** - Should be addressed
- 🟢 **LOW** - Nice to fix
- ⚪ **INFO** - Informational only

### Common Vulnerabilities Found
- SSH weak configurations
- HTTP security headers missing
- Outdated software versions
- Default credentials
- Known CVEs

---

## 🔒 Important Security Notes

### ⚠️ Legal Warning
**ONLY scan systems you own or have explicit permission to test!**

Unauthorized scanning is:
- Illegal in most countries
- Can result in criminal charges
- Violates computer fraud laws

### Best Practices
1. ✅ Get written permission before scanning
2. ✅ Use in isolated test environments
3. ✅ Don't scan production systems without approval
4. ✅ Keep scan results confidential
5. ✅ Report findings responsibly

---

## 📈 Next Steps After Installation

### 1. Explore All Scanners
Try different scanners:
```bash
POST /api/v1/scan/nuclei
POST /api/v1/scan/zap
POST /api/v1/scan/nikto
POST /api/v1/scan/trivy
```

### 2. Generate PDF Reports
```bash
GET /api/v1/scans/{scan_id}/report
```

### 3. Scan Your Own Applications
```json
{
  "target": "your-website.com",
  "options": {
    "scan_type": "full",
    "ports": "80,443,8080",
    "scan_timeout": 600
  }
}
```

### 4. Automate Scans
Integrate with CI/CD pipelines for automated security testing

### 5. Customize Configurations
- Adjust scan parameters
- Add custom Nuclei templates
- Configure ZAP policies

---

## 🆘 Getting Help

### View Logs
```bash
# All logs
docker-compose logs

# Specific service
docker logs security-platform-api

# Follow logs in real-time
docker logs -f security-platform-api
```

### Restart Services
```bash
# Restart all
docker-compose restart

# Restart specific service
docker-compose restart security-api
```

### Stop Everything
```bash
docker-compose down
```

### Complete Reset
```bash
# Nuclear option - removes everything
docker-compose down
docker system prune -a -f
docker volume prune -f
# Then rebuild from Step 3
```

---

## ✅ Installation Checklist

- [ ] Docker Desktop installed and running
- [ ] Python 3.12+ installed (optional)
- [ ] Project folder extracted
- [ ] `.env` file created from `.env.example`
- [ ] `docker-compose build` completed successfully
- [ ] `docker-compose up -d` started all services
- [ ] Health check returns 200 OK at http://localhost:8000/health
- [ ] Swagger UI accessible at http://localhost:8000/docs
- [ ] Nmap version 7.95 verified in container
- [ ] Test scan completed successfully
- [ ] Vulnerabilities found (> 0)

**If all checked, installation is complete! 🎉**

---

## 📞 Support

### Common Commands Reference
```bash
# Start services
docker-compose up -d

# Stop services
docker-compose down

# View logs
docker-compose logs -f

# Rebuild
docker-compose build --no-cache

# Check status
docker-compose ps

# Restart
docker-compose restart
```

### File Locations
- **Reports:** `reports/` folder
- **Logs:** `logs/` folder
- **Configuration:** `.env` file
- **API Docs:** http://localhost:8000/docs

---

**Installation Complete! Ready to scan! 🔍**
