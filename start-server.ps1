<#
.SYNOPSIS
    ServerPulse Cyber-SOC Dashboard Launcher (Native PowerShell).
#>

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$Host.UI.RawUI.WindowTitle = "ServerPulse Cyber-SOC - Closed-Loop Engine"

$appDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $appDir

Clear-Host
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "   SERVERPULSE CYBER-SOC DASHBOARD - MONITORING & MITIGASI" -ForegroundColor Cyan
Write-Host "   Closed-Loop Automation Mitigasi DDoS 3 Level (WSL 2)" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Cek Node Modules & React Build
Write-Host "[1/4] Memeriksa dependensi modul Node.js..." -ForegroundColor White
if (-not (Test-Path "$appDir\node_modules")) {
    Write-Host "   Mengunduh dependensi npm..." -ForegroundColor Yellow
    npm install
} else {
    Write-Host "   [OK] Node modules tersedia." -ForegroundColor Green
}

if (-not (Test-Path "$appDir\dist\index.html")) {
    Write-Host "   Membangun bundle frontend React + Vite (dist/)..." -ForegroundColor Yellow
    npm run build
}

# 2. Cek dan Bersihkan Port 3000 jika Terpakai
Write-Host "`n[2/4] Memeriksa ketersediaan Port 3000..." -ForegroundColor White
$existing = Get-NetTCPConnection -LocalPort 3000 -ErrorAction SilentlyContinue | Select-Object -First 1
if ($existing) {
    Write-Host "   Melepaskan port 3000 dari proses PID: $($existing.OwningProcess)..." -ForegroundColor Yellow
    Stop-Process -Id $existing.OwningProcess -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
}
Write-Host "   Port 3000 siap digunakan." -ForegroundColor Green

# 3. Cek Profil Wi-Fi & Firewall untuk Akses Perangkat Lain (Termux / LAN)
Write-Host "`n[3/4] Memeriksa kesiapan Firewall untuk koneksi Termux / LAN..." -ForegroundColor White
$publicWifi = Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -match 'Wi-Fi' -and $_.NetworkCategory -eq 'Public' }
$fwOk = (netsh advfirewall firewall show rule name="ServerPulse-Termux-Testing" 2>$null) -match "ServerPulse-Termux-Testing"
if ($publicWifi -and -not $fwOk) {
    Write-Host "   [PERINGATAN] Wi-Fi berstatus PUBLIC dan aturan firewall port 3000 belum dibuat." -ForegroundColor Yellow
    Write-Host "   Jika Termux HP mengalami timeout (curl 28), jalankan 'setup-firewall.ps1' sebagai Administrator." -ForegroundColor Yellow
} else {
    Write-Host "   Jaringan siap menerima koneksi Termux / multi-device." -ForegroundColor Green
}

# 4. Jalankan Server
Write-Host "`n[4/4] Mengaktifkan ServerPulse Backend..." -ForegroundColor White
Write-Host "   * Dashboard UI  : http://localhost:3000" -ForegroundColor Green
Write-Host "   * Login Default : admin / admin123" -ForegroundColor Yellow
Write-Host "   * Target Netdata: http://localhost:19999" -ForegroundColor Green
Write-Host ""

Start-Process "http://localhost:3000"
node server.js
