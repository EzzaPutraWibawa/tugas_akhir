<#
.SYNOPSIS
    Mengekspos ServerPulse Hub & ke-4 Node Lab ke URL HTTPS Publik (tanpa localhost)
    menggunakan Cloudflare Quick Tunnel (trycloudflare.com) atau Tailscale Funnel,
    sehingga dapat diuji/diserang dari device & jaringan operator seluler mana saja.
#>

param(
    [ValidateSet("cloudflare", "tailscale")]
    [string]$Provider = "cloudflare",
    [int]$LocalPort = 3000,
    [switch]$InstallCloudflared
)

$ErrorActionPreference = "Stop"
$appDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $appDir

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  ServerPulse Public HTTPS Tunnel (Cross-Network Testing)" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# Pastikan Hub berjalan di port lokal terlebih dahulu
$hubUp = Get-NetTCPConnection -LocalPort $LocalPort -State Listen -ErrorAction SilentlyContinue
if (-not $hubUp) {
    Write-Host "[WARN] Backend belum aktif di port :$LocalPort. Jalankan start-server.ps1 terlebih dahulu!" -ForegroundColor Yellow
}

if ($Provider -eq "tailscale") {
    Write-Host "[Tunnel] Mengaktifkan Tailscale Funnel pada port :$LocalPort..." -ForegroundColor Cyan
    & tailscale funnel --bg $LocalPort
    $tsStatusJson = (& tailscale status --json) | ConvertFrom-Json
    $dnsName = ($tsStatusJson.Self.DNSName).TrimEnd('.')
    $pubUrl = "https://$dnsName"
    node -e "const DB=require('./db'); DB.init().then(()=>DB.setSetting('public_tunnel_url', '$pubUrl')).then(()=>process.exit(0));" | Out-Null
    Write-Host ""
    Write-Host "TUNNEL PUBLIK AKTIF: $pubUrl" -ForegroundColor Green
    Write-Host "Uji dari HP/Laptop mana saja tanpa localhost:" -ForegroundColor Cyan
    Write-Host "  curl -sSL `"$pubUrl/attack-fleet.sh`" | bash" -ForegroundColor Yellow
    exit 0
}

# Cloudflare Quick Tunnel mode
function Find-CloudflaredExe {
    $cmd = Get-Command cloudflared -ErrorAction SilentlyContinue
    if ($cmd -and (Test-Path $cmd.Source)) { return $cmd.Source }
    $candidates = @(
        "$env:ProgramFiles\cloudflared\cloudflared.exe",
        "${env:ProgramFiles(x86)}\cloudflared\cloudflared.exe",
        "C:\Program Files\cloudflared\cloudflared.exe",
        "C:\Program Files (x86)\cloudflared\cloudflared.exe",
        "$env:LOCALAPPDATA\Microsoft\WinGet\Links\cloudflared.exe",
        "$env:LOCALAPPDATA\Programs\cloudflared\cloudflared.exe"
    )
    return ($candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1)
}

$cfExe = Find-CloudflaredExe

if (-not $cfExe -and $InstallCloudflared) {
    Write-Host "[Setup] Menginstal Cloudflare Tunnel (cloudflared) via winget..." -ForegroundColor Yellow
    winget install --id Cloudflare.cloudflared -e --accept-source-agreements --accept-package-agreements
    $cfExe = Find-CloudflaredExe
}

if (-not $cfExe) {
    Write-Host "[INFO] 'cloudflared' belum terpasang di laptop ini." -ForegroundColor Yellow
    Write-Host "Untuk menginstal otomatis lewat winget lalu menjalankan tunnel publik, jalankan:" -ForegroundColor White
    Write-Host "  powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -InstallCloudflared" -ForegroundColor Cyan
    exit 1
}

Write-Host "[Tunnel] Menggunakan binary: $cfExe" -ForegroundColor DarkCyan

Write-Host "[Tunnel] Membuka Cloudflare Quick Tunnel -> http://127.0.0.1:$LocalPort ..." -ForegroundColor Cyan
Write-Host "Menunggu URL HTTPS publik dari Cloudflare (tekan Ctrl+C untuk menutup tunnel)..." -ForegroundColor DarkGray

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $cfExe
$psi.Arguments = "tunnel --url http://127.0.0.1:$LocalPort --no-autoupdate"
$psi.UseShellExecute = $false
$psi.RedirectStandardError = $true
$psi.RedirectStandardOutput = $true

$proc = New-Object System.Diagnostics.Process
$proc.StartInfo = $psi
$proc.Start() | Out-Null

$savedUrl = $false
while (-not $proc.HasExited) {
    $line = $proc.StandardError.ReadLine()
    if ($null -eq $line) { break }
    Write-Host $line -ForegroundColor DarkGray
    if (-not $savedUrl -and $line -match '(https://[a-z0-9-]+\.trycloudflare\.com)') {
        $pubUrl = $matches[1]
        $savedUrl = $true
        node -e "const DB=require('./db'); DB.init().then(()=>DB.setSetting('public_tunnel_url', '$pubUrl')).then(()=>process.exit(0));" 2>$null | Out-Null
        Write-Host ""
        Write-Host "==========================================================" -ForegroundColor Green
        Write-Host "  [URL] URL PUBLIK AKTIF (NON-LOCALHOST): $pubUrl" -ForegroundColor Green
        Write-Host "  [TERMUX] Uji di Termux (4G/Wi-Fi Lain/Device Lain):" -ForegroundColor Cyan
        Write-Host "     curl -sSL `"$pubUrl/attack-fleet.sh`" | bash" -ForegroundColor Yellow
        Write-Host "==========================================================" -ForegroundColor Green
        Write-Host ""
    }
}
