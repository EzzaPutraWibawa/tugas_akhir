<#
.SYNOPSIS
    Menyiapkan 4 server lab milik sendiri (tanpa probe eksternal pihak ketiga):
    1. local-host       -> Hub :3000/api/target & Bridge :80
    2. srv-bf2a4d92     -> Mie Ayam (Bali) / PT Mie Ayam (:8080)
    3. Node Web B       -> PT Nusantara (:8081)
    4. Node API C       -> CV Cipta (:8082)
#>

param(
    [string]$HubUrl = "http://127.0.0.1:3000",
    [switch]$KeepExternalProbes
)

$ErrorActionPreference = "Stop"
$appDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$agentPy = Join-Path $appDir "agent\agent.py"
Set-Location $appDir

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  ServerPulse 4-Node Self-Owned Lab Provisioner" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$keepFlag = if ($KeepExternalProbes) { "1" } else { "0" }
$provisionJson = node -e "
const crypto = require('node:crypto');
const DB = require('./db');
(async () => {
  await DB.init();
  let servers = await DB.getServers();
  if ('$keepFlag' !== '1') {
    for (const pid of ['probe-cloudflare', 'probe-google']) {
      if (servers.some(s => s.id === pid)) {
        await DB.deleteServer(pid);
      }
    }
    servers = await DB.getServers();
  }
  const desired = [
    { company: 'PT Nusantara', name: 'Node Web Produksi B', port: 8081, tags: 'production,jakarta,lab-3' },
    { company: 'CV Cipta', name: 'Node API Gateway C', port: 8082, tags: 'production,surabaya,lab-4' }
  ];
  const launchTargets = [];
  const s8080 = servers.find(s => s.id === 'srv-bf2a4d92' || (s.os_info && s.os_info.includes('8080')));
  if (s8080 && s8080.token) {
    launchTargets.push({ id: s8080.id, name: s8080.name, company: s8080.company_name || 'PT Mie Ayam', port: 8080, token: s8080.token });
  }
  for (const d of desired) {
    let srv = servers.find(s => s.name === d.name || (s.os_info && s.os_info.includes(String(d.port))));
    if (!srv) {
      const id = 'srv-' + crypto.randomBytes(4).toString('hex');
      const token = crypto.randomBytes(16).toString('hex');
      srv = await DB.createServer({
        id,
        name: d.name,
        type: 'agent',
        company_name: d.company,
        environment: 'production',
        closed_loop_mode: 'AUTO',
        tags: d.tags,
        token,
        status: 'offline',
        defense_policy: { firewall_mode: 'sandbox', protected_ports: [80, 443, d.port] }
      });
    }
    launchTargets.push({ id: srv.id, name: srv.name, company: srv.company_name, port: d.port, token: srv.token });
  }
  console.log(JSON.stringify({ launchTargets }));
  process.exit(0);
})();
"

$info = $provisionJson | ConvertFrom-Json
foreach ($node in $info.launchTargets) {
    $listening = Get-NetTCPConnection -LocalPort $node.port -State Listen -ErrorAction SilentlyContinue
    if (-not $listening -and $node.token) {
        Write-Host "Menyalakan agent.py untuk [$($node.company)] $($node.name) di port :$($node.port)..." -ForegroundColor Green
        Start-Process -FilePath "python" `
            -ArgumentList "`"$agentPy`" --server `"$HubUrl`" --token `"$($node.token)`" --target-port $($node.port) --ports `"80,443,$($node.port)`"" `
            -WindowStyle Minimized
    } else {
        Write-Host "Node [$($node.company)] $($node.name) (:$($node.port)) sudah aktif mendengarkan." -ForegroundColor DarkGray
    }
}

Start-Sleep -Seconds 4
$finalServers = Invoke-RestMethod -Uri "$HubUrl/api/servers"
Write-Host ""
Write-Host "Ringkasan Armada Saat Ini ($($finalServers.Count) server):" -ForegroundColor Cyan
$finalServers | ForEach-Object {
    $p = if ($_.os_info -and $_.os_info.target_port) { $_.os_info.target_port } else { "hub(:3000/:80)" }
    Write-Host (" - [{0}] {1} | status={2} | port={3}" -f $_.company_name, $_.name, $_.status, $p)
}
Write-Host ""
Write-Host "Siap diuji dari Termux HP!" -ForegroundColor Green
