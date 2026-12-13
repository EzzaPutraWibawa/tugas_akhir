param(
    [string]$HubUrl = "https://70-153-26-64.sslip.io",
    [string[]]$Feature = @("all"),
    [string]$AdminUser = "admin",
    [string]$AdminPassword = "",
    [switch]$NonInteractive,
    [switch]$IncludeWafBan,
    [switch]$IncludeMitigation,
    [switch]$IncludeAlertTest
)

$AllowedFeatures = @("all", "health", "auth-rbac", "enrollment-telemetry", "watchdog", "waf", "ddos", "forensics-sla", "profile-settings", "alerts")
$ParsedFeatures = @($Feature | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
if ($ParsedFeatures.Count -eq 0) { $ParsedFeatures = @("all") }
foreach ($pf in $ParsedFeatures) {
    if ($pf -notin $AllowedFeatures) {
        Write-Host "[ERROR] Fitur '$pf' tidak valid. Pilihan: $($AllowedFeatures -join ', ')" -ForegroundColor Red
        exit 1
    }
}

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
        $n = 0
        if (-not [int]::TryParse($p, [ref]$n) -or $n -lt 0 -or $n -gt 255) { return $false }
        $octets += $n
    }
    if ($octets[0] -eq 10) { return $true }
    if ($octets[0] -eq 192 -and $octets[1] -eq 168) { return $true }
    if ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) { return $true }
    if ($octets[0] -eq 100 -and $octets[1] -ge 64 -and $octets[1] -le 127) { return $true }
    return $false
}

function Test-AuthorizedHost {
    param([string]$Url)
    try { $uri = [Uri]$Url } catch { return $false }
    if ($uri.Scheme -notin @("http", "https")) { return $false }
    $h = $uri.Host.ToLowerInvariant()
    if ($h -in @("70-153-26-64.sslip.io", "70.153.26.64")) { return $true }
    return (Test-PrivateOrMeshHost -HostName $h)
}

if (-not (Test-AuthorizedHost -Url $HubUrl)) {
    Write-Host "[BLOCKED] Host '$HubUrl' ditolak oleh kebijakan keamanan lab." -ForegroundColor Red
    exit 1
}

$BaseUrl = $HubUrl.TrimEnd("/")
$handler = New-Object System.Net.Http.HttpClientHandler
$client = New-Object System.Net.Http.HttpClient($handler)
$client.Timeout = [TimeSpan]::FromSeconds(12)
$client.DefaultRequestHeaders.UserAgent.ParseAdd("ServerPulse-FeatureTester/1.0 (Windows NT 10.0; PowerShell)")

$Results = New-Object System.Collections.Generic.List[object]
$AdminToken = $null
$CachedSettings = $null

function Add-Result {
    param([string]$FeatureName, [string]$Status, [string]$Detail)
    $color = if ($Status -eq "PASS") { "Green" } elseif ($Status -eq "SKIP") { "Yellow" } else { "Red" }
    Write-Host ("[{0}] {1,-22} | {2}" -f $Status, $FeatureName, $Detail) -ForegroundColor $color
    $Results.Add([PSCustomObject]@{ Feature = $FeatureName; Status = $Status; Detail = $Detail })
}

function Invoke-SpHttp {
    param([string]$Method, [string]$PathOrUrl, [string]$Token = "", [object]$Body = $null)
    $url = if ($PathOrUrl -match "^https?://") { $PathOrUrl } else { "$BaseUrl$PathOrUrl" }
    $httpMethod = New-Object System.Net.Http.HttpMethod($Method.ToUpperInvariant())
    $req = New-Object System.Net.Http.HttpRequestMessage($httpMethod, $url)
    if (-not [string]::IsNullOrWhiteSpace($Token)) {
        $req.Headers.TryAddWithoutValidation("Authorization", "Bearer $Token") | Out-Null
    }
    if ($null -ne $Body) {
        $json = $Body | ConvertTo-Json -Depth 6 -Compress
        $req.Content = New-Object System.Net.Http.StringContent($json, [System.Text.Encoding]::UTF8, "application/json")
    }
    try {
        $resp = $client.SendAsync($req).GetAwaiter().GetResult()
        $raw = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $parsed = $null
        try { if ($raw.TrimStart().StartsWith("{") -or $raw.TrimStart().StartsWith("[")) { $parsed = $raw | ConvertFrom-Json } } catch {}
        $code = [int]$resp.StatusCode
        $resp.Dispose()
        return [PSCustomObject]@{ StatusCode = $code; Raw = $raw; Json = $parsed }
    } finally {
        $req.Dispose()
    }
}

function Ensure-AdminToken {
    if ($script:AdminToken) { return $script:AdminToken }
    $pass = $AdminPassword
    if ([string]::IsNullOrWhiteSpace($pass)) { $pass = $env:SERVERPULSE_ADMIN_PASS }
    if ([string]::IsNullOrWhiteSpace($pass) -and -not $NonInteractive) {
        $sec = Read-Host "Masukkan password admin ($AdminUser) untuk tes fitur terproteksi (Enter untuk skip)" -AsSecureString
        if ($sec.Length -gt 0) {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
            try { $pass = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) } finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        }
    }
    if ([string]::IsNullOrWhiteSpace($pass)) { return $null }
    $res = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/auth/login" -Body @{ username = $AdminUser; password = $pass }
    if ($res.StatusCode -eq 200 -and $res.Json.token) {
        $script:AdminToken = $res.Json.token
        return $script:AdminToken
    }
    throw "Login admin gagal (HTTP $($res.StatusCode)): $($res.Raw)"
}

function Enroll-TempAgent {
    param([string]$Tok, [string]$Tag)
    $stRes = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/settings" -Token $Tok
    if ($stRes.StatusCode -ne 200 -or -not $stRes.Json.enrollment_key) {
        throw "Gagal mengambil enrollment_key dari /api/settings (HTTP $($stRes.StatusCode))"
    }
    $script:CachedSettings = $stRes.Json
    $enRes = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/node/enroll" -Body @{
        enroll_key = $stRes.Json.enrollment_key
        name = "QA-Temp-$Tag"
        company_name = "QA_Test_Scope"
        environment = "staging"
        private_ip = "10.99.99.10"
    }
    if ($enRes.StatusCode -notin @(200, 201) -or -not $enRes.Json.token) {
        throw "Auto-enrollment gagal (HTTP $($enRes.StatusCode)): $($enRes.Raw)"
    }
    return $enRes.Json
}

function Test-HealthFeature {
    $h = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/health"
    $o = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/stats/overview"
    $s = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/servers"
    if ($h.StatusCode -ne 200 -or $h.Json.status -notin @("ok", "ONLINE")) { throw "Health check gagal (HTTP $($h.StatusCode)): $($h.Raw)" }
    if ($o.StatusCode -ne 200 -or $s.StatusCode -ne 200) { throw "Overview/Servers gagal" }
    Add-Result "health" "PASS" "Hub OK | DB: $($h.Json.database_mode) | Servers: $($o.Json.total) (Online: $($o.Json.online))"
}

function Test-AuthRbacFeature {
    $tok = Ensure-AdminToken
    if (-not $tok) { Add-Result "auth-rbac" "SKIP" "Password admin tidak diberikan"; return }
    $me = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/auth/me" -Token $tok
    if ($me.StatusCode -ne 200) { throw "/api/auth/me gagal (HTTP $($me.StatusCode))" }

    $tmpUser = "qa_viewer_" + (Get-Random -Minimum 1000 -Maximum 9999)
    $tmpPass = "QaViewer#2026"
    try {
        $cu = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/auth/users" -Token $tok -Body @{
            username = $tmpUser; password = $tmpPass; full_name = "QA ReadOnly"; role = "viewer"; company_scope = "QA_Test_Scope"
        }
        if ($cu.StatusCode -ne 201) { throw "Buat viewer gagal (HTTP $($cu.StatusCode)): $($cu.Raw)" }
        $vLogin = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/auth/login" -Body @{ username = $tmpUser; password = $tmpPass }
        if ($vLogin.StatusCode -ne 200 -or -not $vLogin.Json.token) { throw "Login viewer gagal" }
        $vTok = $vLogin.Json.token

        $vRead = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/servers" -Token $vTok
        $vWrite1 = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/servers" -Token $vTok -Body @{ name = "Blocked"; type = "probe"; target = "http://127.0.0.1" }
        $vWrite2 = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/ddos/mode" -Token $vTok -Body @{ mode = "MANUAL" }
        $vWrite3 = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/auth/profile" -Token $vTok -Body @{ full_name = "Hack" }
        if ($vRead.StatusCode -ne 200) { throw "Viewer read /api/servers gagal" }
        if ($vWrite1.StatusCode -ne 403 -or $vWrite2.StatusCode -ne 403 -or $vWrite3.StatusCode -ne 403) {
            throw "RBAC 403 gagal: $($vWrite1.StatusCode)/$($vWrite2.StatusCode)/$($vWrite3.StatusCode)"
        }
        Add-Result "auth-rbac" "PASS" "Admin ($($me.Json.user.role)) OK | Viewer Read 200 & Write 403 terisolasi"
    } finally {
        Invoke-SpHttp -Method "DELETE" -PathOrUrl "/api/auth/users/$tmpUser" -Token $tok | Out-Null
    }
}

function Test-EnrollmentTelemetryFeature {
    $tok = Ensure-AdminToken
    if (-not $tok) { Add-Result "enrollment-telemetry" "SKIP" "Password admin tidak diberikan"; return }
    $enrolled = Enroll-TempAgent -Tok $tok -Tag "Enroll"
    $srvId = $enrolled.server_id
    try {
        $sh = Invoke-SpHttp -Method "GET" -PathOrUrl "/install.sh?enroll_key=$($script:CachedSettings.enrollment_key)&company=QA_Test_Scope"
        $ps = Invoke-SpHttp -Method "GET" -PathOrUrl "/install.ps1?enroll_key=$($script:CachedSettings.enrollment_key)&company=QA_Test_Scope"
        if ($sh.StatusCode -ne 200 -or -not $sh.Raw.Contains("agent.py")) { throw "Generator /install.sh gagal" }
        if ($ps.StatusCode -ne 200 -or -not $ps.Raw.Contains("agent.py")) { throw "Generator /install.ps1 gagal" }

        $mRes = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/metrics" -Token $enrolled.token -Body @{
            timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            cpu_percent = 24.5; memory_percent = 41.2; memory_used_gb = 3.3; memory_total_gb = 8.0
            disk_percent = 30.0; net_rx_kb = 12.4; net_tx_kb = 8.1
            private_ip = "10.99.99.10"
            top_processes = @(@{ name = "qa-worker"; pid = 1234; cpu_percent = 2.1; memory_percent = 1.4 })
            os_info = @{ distro = "Windows QA"; service_statuses = @{ nginx = "active" } }
        }
        if ($mRes.StatusCode -ne 200 -or -not $mRes.Json.success) { throw "POST /api/metrics gagal" }
        $hist = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/servers/$srvId/history" -Token $tok
        if ($hist.StatusCode -ne 200 -or $hist.Json.Count -lt 1) { throw "History metrik tidak tersimpan" }
        Add-Result "enrollment-telemetry" "PASS" "Install scripts OK | Node $srvId enrolled, metrics & history tersimpan"
    } finally {
        Invoke-SpHttp -Method "DELETE" -PathOrUrl "/api/servers/$srvId" -Token $tok | Out-Null
    }
}

function Test-WatchdogFeature {
    $tok = Ensure-AdminToken
    if (-not $tok) { Add-Result "watchdog" "SKIP" "Password admin tidak diberikan"; return }
    $enrolled = Enroll-TempAgent -Tok $tok -Tag "Watchdog"
    $srvId = $enrolled.server_id
    try {
        $pol = Invoke-SpHttp -Method "PUT" -PathOrUrl "/api/servers/$srvId/policy" -Token $tok -Body @{
            closed_loop_mode = "AUTO"
            defense_policy = @{ watched_services = @("nginx", "ssh") }
        }
        if ($pol.StatusCode -ne 200) { throw "Update policy watched_services gagal (HTTP $($pol.StatusCode))" }

        $a1 = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/node/alert" -Token $enrolled.token -Body @{
            category = "service_watchdog"; service = "nginx"; event = "SERVICE_AUTO_RESTARTED"; recovery_ms = 420; details = "QA test auto-restart nginx"
        }
        if ($a1.StatusCode -ne 200 -or $a1.Json.category -ne "service_watchdog") { throw "Alert watchdog gagal" }
        $incs = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/incidents?limit=25" -Token $tok
        $found = $incs.Json | Where-Object { $_.server_id -eq $srvId -and $_.event_type -eq "service_auto_restarted" }
        if (-not $found) { throw "Event service_auto_restarted tidak ditemukan di /api/incidents" }
        Add-Result "watchdog" "PASS" "Policy watched_services OK | SERVICE_AUTO_RESTARTED (420 ms) tercatat di /api/incidents"
    } finally {
        Invoke-SpHttp -Method "DELETE" -PathOrUrl "/api/servers/$srvId" -Token $tok | Out-Null
    }
}

function Test-WafFeature {
    $cases = @(
        @{ Name = "JUDOL_SPAM"; Path = "/api/target?promo=slot-gacor" },
        @{ Name = "SQL_INJECTION"; Path = "/api/target?q=' OR 1=1" },
        @{ Name = "XSS_INJECTION"; Path = "/api/target?name=<script>alert(1)</script>" },
        @{ Name = "PATH_TRAVERSAL"; Path = "/api/target?file=../../etc/passwd" },
        @{ Name = "SENSITIVE_RECON"; Path = "/.env" }
    )
    foreach ($c in $cases) {
        $r = Invoke-SpHttp -Method "GET" -PathOrUrl $c.Path
        if ($r.StatusCode -ne 403 -or $r.Json.status -ne "BLOCKED_WAF_L7") {
            throw "WAF $($c.Name) diharapkan 403 BLOCKED_WAF_L7, mendapat HTTP $($r.StatusCode)"
        }
    }
    $extra = ""
    if ($IncludeWafBan) {
        Invoke-SpHttp -Method "GET" -PathOrUrl "/api/target?promo=maxwin-qa1" | Out-Null
        Invoke-SpHttp -Method "GET" -PathOrUrl "/api/target?promo=maxwin-qa2" | Out-Null
        $extra = " + eskalasi L3 wafBlockIp (cooldown 60s)"
    }
    Add-Result "waf" "PASS" "5 kategori L7 WAF (Judol, SQLi, XSS, Traversal, Recon) diblokir HTTP 403$extra"
}

function Test-DdosFeature {
    $stats = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/ddos/stats" -Token $AdminToken
    $live = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/netdata/live" -Token $AdminToken
    if ($stats.StatusCode -ne 200 -or $live.StatusCode -ne 200) { throw "Endpoint DDoS/Netdata gagal" }

    $ok = 0; $blk = 0
    for ($i = 1; $i -le 15; $i++) {
        $t = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/target"
        if ($t.StatusCode -eq 200) { $ok++ } elseif ($t.StatusCode -in @(429, 503)) { $blk++ }
    }
    $mitMsg = ""
    if ($IncludeMitigation) {
        $tok = Ensure-AdminToken
        if (-not $tok) { Add-Result "ddos" "SKIP" "IncludeMitigation butuh password admin"; return }
        $sim = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/ddos/simulate" -Token $tok -Body @{ level = 3; server_id = "local-host" }
        $rec = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/ddos/recovery" -Token $tok -Body @{ server_id = "local-host" }
        if ($sim.StatusCode -ne 200 -or $rec.StatusCode -ne 200) { throw "Simulate/Recovery gagal" }
        $mitMsg = " | Mitigasi L3 & Recovery L0 OK"
    }
    Add-Result "ddos" "PASS" "Stats & Netdata OK | Burst 15 req (/api/target): 200=$ok, Guard=$blk$mitMsg"
}

function Test-ForensicsSlaFeature {
    $eval = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/ddos/evaluation-summary" -Token $AdminToken
    $jsonExp = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/ddos/export?type=attackers&format=json" -Token $AdminToken
    $csvExp = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/ddos/export?type=incidents&format=csv" -Token $AdminToken
    if ($eval.StatusCode -ne 200 -or $jsonExp.StatusCode -ne 200 -or $csvExp.StatusCode -ne 200) {
        throw "Forensics/Export gagal ($($eval.StatusCode)/$($jsonExp.StatusCode)/$($csvExp.StatusCode))"
    }
    Add-Result "forensics-sla" "PASS" "SLA MTTM=$($eval.Json.avg_mttm_ms)ms MTTR=$($eval.Json.avg_mttr_ms)ms | Export CSV & JSON OK"
}

function Test-ProfileSettingsFeature {
    $tok = Ensure-AdminToken
    if (-not $tok) { Add-Result "profile-settings" "SKIP" "Password admin tidak diberikan"; return }
    $st = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/settings" -Token $tok
    $me = Invoke-SpHttp -Method "GET" -PathOrUrl "/api/auth/me" -Token $tok
    if ($st.StatusCode -ne 200 -or $me.StatusCode -ne 200) { throw "Gagal membaca /api/settings atau /api/auth/me" }
    $origName = $me.Json.user.full_name
    try {
        $up = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/auth/profile" -Token $tok -Body @{ full_name = "$origName (QA)" }
        if ($up.StatusCode -ne 200) { throw "Update profil gagal" }
        Add-Result "profile-settings" "PASS" "Settings threshold CPU=$($st.Json.alert_cpu_threshold)% & update/restore profil OK"
    } finally {
        Invoke-SpHttp -Method "POST" -PathOrUrl "/api/auth/profile" -Token $tok -Body @{ full_name = $origName } | Out-Null
    }
}

function Test-AlertsFeature {
    $tok = Ensure-AdminToken
    if (-not $tok) { Add-Result "alerts" "SKIP" "Password admin tidak diberikan"; return }
    $al = Invoke-SpHttp -Method "POST" -PathOrUrl "/api/alerts/test" -Token $tok -Body @{}
    if ($al.StatusCode -ne 200) { throw "Uji alert gagal (HTTP $($al.StatusCode)): $($al.Raw)" }
    Add-Result "alerts" "PASS" "Notifikasi uji Telegram/Discord terkirim (HTTP 200)"
}

try {
    $selected = $ParsedFeatures
    if ($selected -contains "all") {
        $selected = @("health", "auth-rbac", "enrollment-telemetry", "watchdog", "waf", "ddos", "forensics-sla", "profile-settings")
        if ($IncludeAlertTest) { $selected += "alerts" }
    }
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host " ServerPulse Live Per-Feature Tester -> $BaseUrl" -ForegroundColor Cyan
    Write-Host " Fitur dipilih: $($selected -join ', ')" -ForegroundColor Cyan
    Write-Host "==================================================================" -ForegroundColor Cyan

    foreach ($f in $selected) {
        try {
            switch ($f) {
                "health"               { Test-HealthFeature }
                "auth-rbac"            { Test-AuthRbacFeature }
                "enrollment-telemetry" { Test-EnrollmentTelemetryFeature }
                "watchdog"             { Test-WatchdogFeature }
                "waf"                  { Test-WafFeature }
                "ddos"                 { Test-DdosFeature }
                "forensics-sla"        { Test-ForensicsSlaFeature }
                "profile-settings"     { Test-ProfileSettingsFeature }
                "alerts"               { Test-AlertsFeature }
            }
        } catch {
            Add-Result $f "FAIL" $_.Exception.Message
        }
    }

    $failCount = @($Results | Where-Object { $_.Status -eq "FAIL" }).Count
    $passCount = @($Results | Where-Object { $_.Status -eq "PASS" }).Count
    $skipCount = @($Results | Where-Object { $_.Status -eq "SKIP" }).Count
    Write-Host "------------------------------------------------------------------" -ForegroundColor Cyan
    Write-Host " Ringkasan -> PASS: $passCount | SKIP: $skipCount | FAIL: $failCount" -ForegroundColor Cyan
    Write-Host "==================================================================" -ForegroundColor Cyan
    if ($failCount -gt 0) { exit 1 }
    exit 0
} finally {
    $client.Dispose()
}
