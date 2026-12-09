<#
.SYNOPSIS
    ServerPulse Temporary Client-Server Experiment Launcher (Laptop -> Azure VPS Hub).
    Isolates runtime files inside tmp_client_experiment\ within the project directory.
#>
param(
    [string]$ServerUrl = "https://70-153-26-64.sslip.io",
    [string]$EnrollKey = $env:SERVERPULSE_ENROLL_KEY,
    [string]$AdminUser = "admin",
    [string]$AdminPassword = $env:SERVERPULSE_ADMIN_PASSWORD,
    [string]$Company = "PT Eksperimen Laptop",
    [string]$NodeName = "Laptop-Client-Sim",
    [int]$TargetPort = 19080,
    [switch]$TestBurst,
    [switch]$Cleanup
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$repoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$expDir = Join-Path $repoRoot "tmp_client_experiment"
$stateFile = Join-Path $expDir "state.json"
$agentFile = Join-Path $expDir "agent.py"

function Get-AdminToken {
    param([string]$Hub, [string]$User, [string]$Pass)
    $plainPass = $Pass
    if (-not $plainPass) {
        $sec = Read-Host "Masukkan password admin dashboard Hub ($Hub)" -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
        try { $plainPass = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    $body = @{ username = $User; password = $plainPass } | ConvertTo-Json -Compress
    $res = Invoke-RestMethod -Method POST -Uri "$Hub/api/auth/login" -ContentType "application/json" -Body $body
    return $res.token
}

if ($Cleanup) {
    Write-Host "==========================================================" -ForegroundColor Yellow
    Write-Host "  Membersihkan Eksperimen Server Client Sementara" -ForegroundColor Yellow
    Write-Host "==========================================================" -ForegroundColor Yellow

    Get-CimInstance Win32_Process -Filter "Name LIKE 'python%.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*tmp_client_experiment*" } |
        ForEach-Object {
            Write-Host "Menghentikan agent PID $($_.ProcessId)..."
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }

    if (Test-Path $stateFile) {
        $state = Get-Content $stateFile -Raw | ConvertFrom-Json
        $hubToClean = if ($state.server_url) { $state.server_url } else { $ServerUrl }
        if ($state.server_id) {
            try {
                $admToken = Get-AdminToken -Hub $hubToClean -User $AdminUser -Pass $AdminPassword
                $hdr = @{ Authorization = "Bearer $admToken" }
                Invoke-RestMethod -Method DELETE -Uri "$hubToClean/api/servers/$($state.server_id)" -Headers $hdr | Out-Null
                Write-Host "[OK] Node $($state.server_id) dihapus dari Hub $hubToClean." -ForegroundColor Green
            } catch {
                Write-Host "[WARN] Gagal menghapus node di Hub secara otomatis: $($_.Exception.Message)" -ForegroundColor Yellow
            }
        }
    }

    if (Test-Path $expDir) {
        Remove-Item -Path $expDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "[OK] Direktori sementara tmp_client_experiment dihapus." -ForegroundColor Green
    }
    exit 0
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Eksperimen Server Client Sementara -> Azure VPS Hub" -ForegroundColor Cyan
Write-Host "  Hub Target : $ServerUrl" -ForegroundColor Cyan
Write-Host "  Company    : $Company | Node: $NodeName | Port: $TargetPort" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) { throw "Python belum terpasang atau tidak ada di PATH." }

if (-not $EnrollKey) {
    if ($AdminPassword) {
        $admToken = Get-AdminToken -Hub $ServerUrl -User $AdminUser -Pass $AdminPassword
        $settings = Invoke-RestMethod -Method GET -Uri "$ServerUrl/api/settings" -Headers @{ Authorization = "Bearer $admToken" }
        $EnrollKey = $settings.enrollment_key
    } else {
        $EnrollKey = (Read-Host "Masukkan Enrollment Key (dari Settings & Users di dashboard Hub)").Trim()
    }
}
if (-not $EnrollKey) { throw "Enrollment Key wajib diisi." }

New-Item -ItemType Directory -Path $expDir -Force | Out-Null
Write-Host "[1/3] Mengunduh bundled agent.py dari $ServerUrl..."
Invoke-WebRequest -Uri "$ServerUrl/agent/agent.py" -OutFile $agentFile -UseBasicParsing

Write-Host "[2/3] Mendaftarkan node via POST $ServerUrl/api/node/enroll..."
$enrollBody = @{
    enroll_key = $EnrollKey
    name = $NodeName
    company_name = $Company
    environment = "staging"
    firewall_mode = "sandbox"
    target_port = $TargetPort
    ports = "$TargetPort"
} | ConvertTo-Json -Compress

$enrollRes = Invoke-RestMethod -Method POST -Uri "$ServerUrl/api/node/enroll" -ContentType "application/json" -Body $enrollBody
if (-not $enrollRes.success -or -not $enrollRes.token) {
    throw "Auto-enrollment gagal."
}

@{
    server_url = $ServerUrl
    server_id = $enrollRes.server_id
    node_name = $NodeName
    company_name = $Company
    target_port = $TargetPort
    enrolled_at = (Get-Date).ToString("o")
} | ConvertTo-Json | Set-Content -Path $stateFile -Encoding UTF8

Write-Host "[OK] Terdaftar! Server ID: $($enrollRes.server_id) | Re-Enrolled: $([bool]$enrollRes.re_enrolled)" -ForegroundColor Green

if ($TestBurst) {
    Write-Host "[TEST] Mode burst aktif: agent berjalan di background sementara selama 15 detik..." -ForegroundColor Yellow
    $proc = Start-Process -FilePath "python" -ArgumentList @($agentFile, "--server", $ServerUrl, "--token", $enrollRes.token, "--target-port", "$TargetPort", "--ports", "$TargetPort", "--firewall-mode", "sandbox", "--interval", "3") -PassThru -NoNewWindow
    try {
        Start-Sleep -Seconds 5
        $okCount = 0; $blockedCount = 0
        for ($i = 1; $i -le 25; $i++) {
            try {
                $r = Invoke-WebRequest -Uri "http://127.0.0.1:$TargetPort/" -Headers @{ "User-Agent" = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ExperimentBurst/1.0" } -TimeoutSec 4 -UseBasicParsing
                if ($r.StatusCode -eq 200) { $okCount++ }
            } catch {
                if ($_.Exception.Response -and ([int]$_.Exception.Response.StatusCode -eq 429)) { $blockedCount++ }
            }
        }
        Write-Host "[BURST RESULT] 200 OK: $okCount | 429 Blocked: $blockedCount" -ForegroundColor Green
        Start-Sleep -Seconds 6
    } finally {
        if ($proc -and -not $proc.HasExited) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        }
    }
    exit 0
}

Write-Host "[3/3] Menjalankan ServerPulse Agent di foreground (Tekan Ctrl+C untuk berhenti)..." -ForegroundColor Green
Write-Host "      Buka $ServerUrl -> Devices & Servers untuk melihat '$NodeName' secara live." -ForegroundColor Gray
Write-Host "      Untuk bersih-bersih nanti: powershell -File deploy\run_client_experiment.ps1 -Cleanup" -ForegroundColor Gray
& python $agentFile --server $ServerUrl --token $enrollRes.token --target-port $TargetPort --ports "$TargetPort" --firewall-mode "sandbox" --interval 3
