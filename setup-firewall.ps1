<#
.SYNOPSIS
    Membuka port Windows Defender Firewall (80, 3000, 8080, 8081, 8082) dan mengatur profil Wi-Fi ke Private
    agar Termux di HP Android dapat mengakses ServerPulse Hub & Remote Agent.
.NOTES
    Jalankan PowerShell sebagai Administrator (Klik kanan -> Run as Administrator).
#>

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[ERROR] Skrip ini memerlukan hak akses Administrator Windows." -ForegroundColor Red
    Write-Host "Silakan buka PowerShell (Run as Administrator) lalu jalankan:" -ForegroundColor Yellow
    Write-Host "  powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -ForegroundColor Cyan
    exit 1
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  ServerPulse Windows Firewall & Wi-Fi Profile Setup" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Ubah profil Wi-Fi aktif dari Public ke Private agar lalu lintas LAN dipercaya
$wifiProfiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -match 'Wi-Fi|Ethernet' }
foreach ($p in $wifiProfiles) {
    if ($p.NetworkCategory -eq 'Public') {
        Write-Host "[1/2] Mengubah profil jaringan '$($p.Name)' ($($p.InterfaceAlias)) dari Public -> Private..." -ForegroundColor Yellow
        Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Private -ErrorAction SilentlyContinue
    } else {
        Write-Host "[1/2] Profil jaringan '$($p.Name)' ($($p.InterfaceAlias)) sudah $($p.NetworkCategory)." -ForegroundColor Green
    }
}

# 2. Tambah / perbarui aturan Inbound Windows Firewall untuk port ServerPulse (80, 3000, 8080)
$ruleName = "ServerPulse-Termux-Testing"
Write-Host "[2/2] Mengonfigurasi aturan firewall inbound '$ruleName' (TCP 80, 3000, 8080, 8081, 8082)..." -ForegroundColor White

$existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
if ($existing) {
    Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
}

New-NetFirewallRule `
    -DisplayName $ruleName `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort 80,3000,8080,8081,8082 `
    -Profile Private,Public `
    -Enabled True | Out-Null

$curLanIp = (Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias 'Wi-Fi*' -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254*' } | Select-Object -First 1 -ExpandProperty IPAddress)
if (-not $curLanIp) { $curLanIp = "192.168.18.13" }
Write-Host ""
Write-Host "BERHASIL! Port TCP 80, 3000, 8080, 8081, dan 8082 kini terbuka untuk Termux HP Anda." -ForegroundColor Green
Write-Host "Uji di Termux Android:" -ForegroundColor Cyan
Write-Host "  curl -sSL `"http://${curLanIp}:3000/attack-fleet.sh`" | bash" -ForegroundColor Yellow
