# Docker Connection Fix Script
# Run this to fix Docker connectivity issues

Write-Host "🔧 Docker Connection Fix" -ForegroundColor Cyan
Write-Host "=" * 50

# Step 1: Check if Docker Desktop is running
Write-Host "`n[1/5] Checking Docker Desktop..." -ForegroundColor Yellow
$dockerProcess = Get-Process -Name "Docker Desktop" -ErrorAction SilentlyContinue
if ($dockerProcess) {
    Write-Host "  ✓ Docker Desktop is running" -ForegroundColor Green
}
else {
    Write-Host "  ✗ Docker Desktop is NOT running" -ForegroundColor Red
    Write-Host "  Starting Docker Desktop..." -ForegroundColor Yellow
    Start-Process "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    Write-Host "  Waiting 30 seconds for Docker to start..."
    Start-Sleep -Seconds 30
}

# Step 2: Test Docker connectivity
Write-Host "`n[2/5] Testing Docker connectivity..." -ForegroundColor Yellow
$maxRetries = 10
$retryCount = 0
$dockerWorking = $false

while ($retryCount -lt $maxRetries -and -not $dockerWorking) {
    try {
        $null = docker info 2>&1
        if ($LASTEXITCODE -eq 0) {
            Write-Host "  ✓ Docker is accessible" -ForegroundColor Green
            $dockerWorking = $true
        }
        else {
            $retryCount++
            Write-Host "  ⏳ Waiting for Docker... (attempt $retryCount/$maxRetries)" -ForegroundColor Yellow
            Start-Sleep -Seconds 3
        }
    }
    catch {
        $retryCount++
        Start-Sleep -Seconds 3
    }
}

if (-not $dockerWorking) {
    Write-Host "  ✗ Docker is not accessible after $maxRetries attempts" -ForegroundColor Red
    Write-Host "`n  Please try:" -ForegroundColor Yellow
    Write-Host "  1. Restart Docker Desktop manually"
    Write-Host "  2. Check Docker Desktop settings"
    Write-Host "  3. Run PowerShell as Administrator"
    exit 1
}

# Step 3: Set Docker environment variables
Write-Host "`n[3/5] Setting Docker environment variables..." -ForegroundColor Yellow
$env:DOCKER_HOST = "npipe:////./pipe/docker_engine"
Write-Host "  ✓ DOCKER_HOST set to: $env:DOCKER_HOST" -ForegroundColor Green

# Step 4: Test Trivy with Docker
Write-Host "`n[4/5] Testing Trivy Docker connection..." -ForegroundColor Yellow
try {
    $trivyTest = & "C:\ProgramData\chocolatey\bin\trivy.exe" image --image-src docker-daemon alpine:latest --format json --severity CRITICAL 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  ✓ Trivy can connect to Docker" -ForegroundColor Green
    }
    else {
        Write-Host "  ⚠ Trivy connection issue (may still work)" -ForegroundColor Yellow
    }
}
catch {
    Write-Host "  ⚠ Trivy test failed: $_" -ForegroundColor Yellow
}

# Step 5: Test Nikto Docker image
Write-Host "`n[5/5] Checking Nikto Docker image..." -ForegroundColor Yellow
$niktoImage = docker images -q nikto-scanner 2>&1
if ($niktoImage) {
    Write-Host "  ✓ Nikto image exists" -ForegroundColor Green
}
else {
    Write-Host "  ⚠ Nikto image not found, building..." -ForegroundColor Yellow
    docker build -f Dockerfile.nikto -t nikto-scanner .
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  ✓ Nikto image built successfully" -ForegroundColor Green
    }
    else {
        Write-Host "  ✗ Failed to build Nikto image" -ForegroundColor Red
    }
}

Write-Host "`n" + "=" * 50
Write-Host "✓ Docker fix complete!" -ForegroundColor Green
Write-Host "`nYou can now restart the API:" -ForegroundColor Cyan
Write-Host "  python security_api_main.py" -ForegroundColor White
