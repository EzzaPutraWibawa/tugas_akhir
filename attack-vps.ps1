param(
    [string]$HubUrl = "https://70-153-26-64.sslip.io",
    [ValidateSet("http-flood", "recon-scan", "web-sqli", "judol-spam", "mixed")]
    [string]$Mode = "http-flood",
    [int]$Count = 35,
    [int]$DelayMs = 40,
    [ValidateSet("windows", "linux", "ubuntu", "macos", "android")]
    [string]$Profile = "windows",
    [int]$RecoveryWait = 0,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.Net.Http

function Test-PrivateOrMeshHost {
    param([string]$HostName)
    if ([string]::IsNullOrWhiteSpace($HostName)) { return $false }
    $h = $HostName.Trim().ToLowerInvariant()
    if ($h -eq "localhost" -or $h -eq "::1" -or $h -like "127.*") { return $true }

    $parts = $h.Split(".")
    if ($parts.Count -ne 4) { return $false }
    $octets = @()
    foreach ($p in $parts) {
        $num = 0
        if (-not [int]::TryParse($p, [ref]$num) -or $num -lt 0 -or $num -gt 255) { return $false }
        $octets += $num
    }
    if ($octets[0] -eq 10) { return $true }
    if ($octets[0] -eq 192 -and $octets[1] -eq 168) { return $true }
    if ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) { return $true }
    if ($octets[0] -eq 100 -and $octets[1] -ge 64 -and $octets[1] -le 127) { return $true }
    return $false
}

function Test-AuthorizedHost {
    param([string]$Url)
    try {
        $uri = [Uri]$Url
    } catch {
        return $false
    }
    if ($uri.Scheme -notin @("http", "https")) { return $false }

    $h = $uri.Host.ToLowerInvariant()
    $allowedExact = @("70-153-26-64.sslip.io", "70.153.26.64")
    if ($h -in $allowedExact) { return $true }
    return (Test-PrivateOrMeshHost -HostName $h)
}

function Get-UserAgentProfile {
    param([string]$SelectedProfile)
    switch ($SelectedProfile) {
        "windows" { return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0" }
        "linux"   { return "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0" }
        "ubuntu"  { return "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0" }
        "macos"   { return "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Version/17.4 Safari/605.1.15" }
        "android" { return "Mozilla/5.0 (Linux; Android 14; Termux Mobile) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36" }
    }
}

function Resolve-TargetList {
    param(
        [string]$BaseUrl,
        [bool]$ViaPublicHub,
        [System.Net.Http.HttpClient]$Client
    )
    $targets = New-Object System.Collections.Generic.List[string]
    try {
        $srvJson = $Client.GetStringAsync("$BaseUrl/api/servers").GetAwaiter().GetResult()
        $servers = $srvJson | ConvertFrom-Json
        foreach ($srv in $servers) {
            if ($srv.type -eq "probe" -or $srv.status -ne "online") { continue }
            if ($srv.id -eq "local-host") {
                $targets.Add("$BaseUrl/api/target")
            } elseif ($srv.type -eq "agent") {
                if ($ViaPublicHub) {
                    $targets.Add("$BaseUrl/node-guard/$($srv.id)")
                } else {
                    $port = 8080
                    if ($srv.os_info) {
                        try {
                            $osObj = $srv.os_info | ConvertFrom-Json
                            if ($osObj.target_port -and [int]$osObj.target_port -gt 0) { $port = [int]$osObj.target_port }
                        } catch {}
                    }
                    $nodeIp = if ($srv.private_ip) { $srv.private_ip } elseif ($srv.public_ip -and $srv.public_ip -ne "127.0.0.1") { $srv.public_ip } else { "" }
                    if ($nodeIp -and (Test-PrivateOrMeshHost -HostName $nodeIp)) {
                        $targets.Add("http://${nodeIp}:${port}/")
                    }
                }
            }
        }
    } catch {
        Write-Host "[WARN] Gagal mengambil daftar armada (/api/servers), fallback ke /api/target: $($_.Exception.Message)" -ForegroundColor Yellow
    }

    if ($targets.Count -eq 0) {
        $targets.Add("$BaseUrl/api/target")
    }
    return @($targets | Select-Object -Unique)
}

if (-not (Test-AuthorizedHost -Url $HubUrl)) {
    Write-Host "[BLOCKED] Host '$HubUrl' ditolak oleh kebijakan keamanan lab." -ForegroundColor Red
    Write-Host "Target diizinkan: 70-153-26-64.sslip.io, 70.153.26.64, localhost, atau IP privat/Tailscale." -ForegroundColor Yellow
    exit 1
}

$SafeCount = [Math]::Min(100, [Math]::Max(10, $Count))
$SafeDelayMs = [Math]::Min(2000, [Math]::Max(0, $DelayMs))
$SafeRecoveryWait = [Math]::Min(120, [Math]::Max(0, $RecoveryWait))
$BaseUrl = $HubUrl.TrimEnd("/")
$HubHost = ([Uri]$BaseUrl).Host
$ViaPublicHub = -not (Test-PrivateOrMeshHost -HostName $HubHost)
$UserAgent = Get-UserAgentProfile -SelectedProfile $Profile

function Get-AttackUrlsForMode {
    param([string]$SelectedMode, [string]$BaseUrl, [string]$PrimaryTarget)
    $recon = @("$BaseUrl/.env", "$BaseUrl/.git/config", "$BaseUrl/wp-login.php", "$BaseUrl/config.php", "$BaseUrl/dump.sql", "$BaseUrl/backup.sql")
    $sqli = @("$BaseUrl/api/target?q=' OR 1=1", "$BaseUrl/api/target?id=1 UNION SELECT username FROM admin_users", "$BaseUrl/api/target?file=../../etc/passwd", "$BaseUrl/api/target?name=<script>alert(1)</script>")
    $judol = @("$BaseUrl/api/target?promo=slot-gacor", "$BaseUrl/api/target?ref=maxwin-togel", "$BaseUrl/api/target?bonus=judol-rtp-slot", "$BaseUrl/api/target?site=sbobet")
    switch ($SelectedMode) {
        "recon-scan" { return $recon }
        "web-sqli"   { return $sqli }
        "judol-spam" { return $judol }
        "mixed"      { return @($recon + $sqli + $judol) }
        default      { return @($PrimaryTarget) }
    }
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " ServerPulse Authorized Laptop -> Azure VPS Tester" -ForegroundColor Cyan
Write-Host " Hub URL  : $BaseUrl"
Write-Host " Mode     : $Mode | Requests: $SafeCount / target | Delay: ${SafeDelayMs} ms | Profile: $Profile"
if ($DryRun) { Write-Host " Preview  : DRY RUN (resolve targets only, no attack sent)" -ForegroundColor Yellow }
Write-Host "==========================================================" -ForegroundColor Cyan

$handler = New-Object System.Net.Http.HttpClientHandler
$client = New-Object System.Net.Http.HttpClient($handler)
$client.Timeout = [TimeSpan]::FromSeconds(5)
$client.DefaultRequestHeaders.UserAgent.ParseAdd($UserAgent)

try {
    try {
        $healthRaw = $client.GetStringAsync("$BaseUrl/api/health").GetAwaiter().GetResult()
        $health = $healthRaw | ConvertFrom-Json
        Write-Host "[HEALTH] Hub Status: $($health.status) | DB Mode: $($health.database_mode)" -ForegroundColor Green
    } catch {
        Write-Host "[ERROR] Tidak dapat menghubungi $BaseUrl/api/health : $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }

    $targets = Resolve-TargetList -BaseUrl $BaseUrl -ViaPublicHub $ViaPublicHub -Client $client
    Write-Host "[TARGETS] Terpilih $($targets.Count) target aktif:" -ForegroundColor Cyan
    foreach ($t in $targets) { Write-Host "  - $t" }

    if ($DryRun) {
        Write-Host "[DRY-RUN] Selesai tanpa mengirim trafik burst." -ForegroundColor Green
        exit 0
    }

    $totalOk = 0; $totalBlocked = 0; $totalErr = 0; $totalMs = 0.0; $totalSent = 0
    foreach ($targetUrl in $targets) {
        $probePool = Get-AttackUrlsForMode -SelectedMode $Mode -BaseUrl $BaseUrl -PrimaryTarget $targetUrl
        Write-Host "`n[ATTACK:$Mode] Mengirim $SafeCount request ke $targetUrl ..." -ForegroundColor Yellow
        $ok = 0; $blk = 0; $err = 0; $targetMs = 0.0
        for ($i = 1; $i -le $SafeCount; $i++) {
            $reqUrl = $probePool[($i - 1) % $probePool.Count]
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $resp = $client.GetAsync($reqUrl).GetAwaiter().GetResult()
                $sw.Stop()
                $targetMs += $sw.Elapsed.TotalMilliseconds
                $code = [int]$resp.StatusCode
                $resp.Dispose()
                if ($code -eq 200) { $ok++ }
                elseif ($code -eq 403 -or $code -eq 429 -or $code -eq 503) { $blk++ }
                else { $err++ }
            } catch {
                $sw.Stop()
                $targetMs += $sw.Elapsed.TotalMilliseconds
                $err++
            }
            Write-Host "`r [$i/$SafeCount] HTTP 200 OK: $ok | Blocked (403/429/503): $blk | Err: $err" -NoNewline
            if ($SafeDelayMs -gt 0 -and $i -lt $SafeCount) {
                Start-Sleep -Milliseconds $SafeDelayMs
            }
        }
        Write-Host ""
        $avgMs = if ($SafeCount -gt 0) { [Math]::Round($targetMs / $SafeCount, 1) } else { 0 }
        Write-Host "[DONE] $targetUrl -> 200 OK: $ok | Blocked: $blk | Err: $err | Avg Latency: ${avgMs} ms" -ForegroundColor Green
        $totalOk += $ok; $totalBlocked += $blk; $totalErr += $err; $totalMs += $targetMs; $totalSent += $SafeCount
    }

    $overallAvgMs = if ($totalSent -gt 0) { [Math]::Round($totalMs / $totalSent, 1) } else { 0 }
    Write-Host "`n==================== RINGKASAN PENGUJIAN ====================" -ForegroundColor Cyan
    Write-Host " Mode          : $Mode"
    Write-Host " Total Request : $totalSent"
    Write-Host " HTTP 200 OK   : $totalOk"
    Write-Host " Blocked (WAF) : $totalBlocked"
    Write-Host " Errors        : $totalErr"
    Write-Host " Avg Latency   : ${overallAvgMs} ms"
    Write-Host " Cek tab Threat Intel, Incidents & SLA, dan Bot Telegram HP Anda."
    Write-Host "=============================================================" -ForegroundColor Cyan

    if ($SafeRecoveryWait -gt 0) {
        Write-Host "`n[RECOVERY] Menunggu $SafeRecoveryWait detik cooldown Cloud Guard..." -ForegroundColor Yellow
        Start-Sleep -Seconds $SafeRecoveryWait
        foreach ($targetUrl in $targets) {
            try {
                $recResp = $client.GetAsync($targetUrl).GetAwaiter().GetResult()
                $recCode = [int]$recResp.StatusCode
                $recResp.Dispose()
                $color = if ($recCode -eq 200) { "Green" } else { "Yellow" }
                Write-Host "[RECOVERY] $targetUrl -> HTTP $recCode" -ForegroundColor $color
            } catch {
                Write-Host "[RECOVERY] $targetUrl -> ERROR: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
    }
} finally {
    $client.Dispose()
}
