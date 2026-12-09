function buildInstallSh({ token = '', enrollKey = '', company = 'Internal Infrastructure', name = '', env = 'production', targetPort, ports, firewall, asService, serverUrl }) {
  const enrollBlock = (!token && enrollKey) ? `
echo "[0/3] Mendaftarkan node otomatis ke ${serverUrl} (Company: ${company})..."
NODE_NAME="${name || '$(hostname -s 2>/dev/null || echo client-node)'}"
PRIV_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
ENROLL_PAYLOAD=$(python3 -c 'import json,sys; print(json.dumps({"enroll_key":sys.argv[1],"name":sys.argv[2],"company_name":sys.argv[3],"environment":sys.argv[4],"private_ip":sys.argv[5],"firewall_mode":sys.argv[6],"target_port":int(sys.argv[7])}))' "${enrollKey}" "$NODE_NAME" "${company}" "${env}" "$PRIV_IP" "${firewall}" "${targetPort}")
ENROLL_RES=$(curl -sS -X POST "${serverUrl}/api/node/enroll" -H "Content-Type: application/json" -d "$ENROLL_PAYLOAD")
NODE_TOKEN=$(printf '%s' "$ENROLL_RES" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("success") and d.get("token"), d.get("error","Enroll gagal"); print(d["token"])')
` : `NODE_TOKEN="${token}"`;

  const runCmd = `python3 agent.py --server "${serverUrl}" --token "$NODE_TOKEN" --target-port ${targetPort} --ports "${ports}" --firewall-mode "${firewall}"`;
  const serviceBlock = asService ? `
if [ "\${EUID:-1}" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
  echo "[3/3] Memasang service systemd (serverpulse-agent.service)..."
  cat <<UNIT > /etc/systemd/system/serverpulse-agent.service
[Unit]
Description=ServerPulse Enterprise Remote Agent & Closed-Loop Guard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
ExecStart=/usr/bin/env python3 $INSTALL_DIR/agent.py --server ${serverUrl} --token $NODE_TOKEN --target-port ${targetPort} --ports ${ports} --firewall-mode ${firewall}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
  chmod 600 /etc/systemd/system/serverpulse-agent.service
  systemctl daemon-reload
  systemctl enable --now serverpulse-agent.service
  echo "[OK] Service serverpulse-agent aktif di background! Cek status: systemctl status serverpulse-agent"
else
  echo "[3/3] Menjalankan agent sebagai daemon background (nohup)..."
  nohup ${runCmd} > "$INSTALL_DIR/agent.log" 2>&1 &
  echo "[OK] Agent berjalan di background (PID: $!). Log: $INSTALL_DIR/agent.log"
fi` : `
echo "[3/3] Menjalankan agent ServerPulse (Target Port: ${targetPort} | Protected: ${ports} | Firewall: ${firewall})..."
${runCmd}`;

  return `#!/usr/bin/env bash
set -e
echo "=========================================================="
echo "    Menginstal ServerPulse Enterprise Monitoring Agent..."
echo "=========================================================="

command -v python3 >/dev/null 2>&1 || { echo "[ERROR] Python3 belum terpasang. Jalankan: sudo apt update && sudo apt install -y python3"; exit 1; }
${enrollBlock}
if [ -z "$NODE_TOKEN" ]; then echo "[ERROR] Token node kosong."; exit 1; fi

INSTALL_DIR="\${HOME}/serverpulse-agent"
if [ "\${EUID:-1}" -eq 0 ]; then
  INSTALL_DIR="/opt/serverpulse-agent"
fi
mkdir -p "$INSTALL_DIR"
chmod 700 "$INSTALL_DIR"
cd "$INSTALL_DIR"

echo "[1/3] Mengunduh agent.py dari ${serverUrl}..."
curl -sSL "${serverUrl}/agent/agent.py" -o agent.py

echo "[2/3] Memeriksa paket psutil..."
python3 -m pip install psutil --quiet 2>/dev/null || echo "      psutil dilewati, menggunakan pembacaan sistem /proc native."
${serviceBlock}
`;
}

function buildInstallPs1({ token = '', enrollKey = '', company = 'Internal Infrastructure', name = '', env = 'production', targetPort, ports, firewall, asService, serverUrl }) {
  const enrollPs = (!token && enrollKey) ? `
$nodeName = if ("${name}") { "${name}" } else { $env:COMPUTERNAME }
$enrollBody = @{ enroll_key = "${enrollKey}"; name = $nodeName; company_name = "${company}"; environment = "${env}"; firewall_mode = "${firewall}"; target_port = ${targetPort} } | ConvertTo-Json
$enrollRes = Invoke-RestMethod -Method POST -Uri "${serverUrl}/api/node/enroll" -ContentType "application/json" -Body $enrollBody
$nodeToken = $enrollRes.token
` : `$nodeToken = "${token}"`;

  const runBlock = asService
    ? `Write-Host "[3/3] Mendaftarkan Scheduled Task background (ServerPulseRemoteAgent)..." -ForegroundColor Green
$argLine = "$dir\\agent.py --server ${serverUrl} --token $nodeToken --target-port ${targetPort} --ports ${ports} --firewall-mode ${firewall}"
$action = New-ScheduledTaskAction -Execute "python" -Argument $argLine -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "ServerPulseRemoteAgent" -Action $action -Trigger $trigger -Force | Out-Null
Start-ScheduledTask -TaskName "ServerPulseRemoteAgent"
Write-Host "Service task ServerPulseRemoteAgent aktif!" -ForegroundColor Green`
    : `Write-Host "[3/3] Menjalankan ServerPulse Agent -> ${serverUrl} (Guard Port ${targetPort} | Firewall ${firewall})..." -ForegroundColor Green
python agent.py --server "${serverUrl}" --token "$nodeToken" --target-port ${targetPort} --ports "${ports}" --firewall-mode "${firewall}"`;

  return `$ErrorActionPreference = "Stop"
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "    ServerPulse Enterprise Agent (Windows PowerShell)" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
${enrollPs}
$dir = Join-Path $env:USERPROFILE "serverpulse-agent"
New-Item -ItemType Directory -Path $dir -Force | Out-Null
Set-Location $dir
Write-Host "[1/3] Mengunduh agent.py..."
Invoke-WebRequest -Uri "${serverUrl}/agent/agent.py" -OutFile "agent.py" -UseBasicParsing
Write-Host "[2/3] Memeriksa psutil..."
try { python -m pip install psutil --quiet 2>$null } catch {}
${runBlock}
`;
}

function buildAttackSh(targetUrl, count) {
  return `#!/usr/bin/env bash
TARGET_URL="\${1:-${targetUrl}}"
COUNT="\${2:-${count}}"
UA="Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36"
OS_NAME="$(uname -s 2>/dev/null || echo Linux)"
if [ -n "\${ANDROID_ROOT:-}" ] || [ -d "/data/data/com.termux" ]; then
  UA="Mozilla/5.0 (Linux; Android 14; Termux Mobile) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36"
elif [ "$OS_NAME" = "Darwin" ]; then
  UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Version/17.4 Safari/605.1.15"
elif [ "$OS_NAME" = "Linux" ]; then
  if grep -qi "ubuntu" /etc/os-release 2>/dev/null; then
    UA="Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0"
  else
    UA="Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0"
  fi
fi
echo "=========================================================="
echo " ServerPulse Universal Device Tester (Zero-Install cURL)"
echo " Target : $TARGET_URL"
echo " Requests: $COUNT | OS Profile: $OS_NAME"
echo "=========================================================="
OK=0; BLK=0
for i in $(seq 1 "$COUNT"); do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -A "$UA" --max-time 5 "$TARGET_URL" || echo 000)
  if [ "$CODE" = "200" ]; then OK=$((OK+1));
  elif [ "$CODE" = "429" ] || [ "$CODE" = "503" ]; then BLK=$((BLK+1)); fi
  printf "\\r [%s/%s] HTTP 200: %s | Blocked (429/503): %s" "$i" "$COUNT" "$OK" "$BLK"
  sleep 0.12
done
echo ""
echo "Selesai! Cek dashboard Cyber-SOC untuk melihat IP & perangkat Anda tercatat."
`;
}

function buildAttackPs1(targetUrl, count) {
  return `param(
  [string]$TargetUrl = "${targetUrl}",
  [int]$Count = ${count}
)
Write-Host "ServerPulse Windows Zero-Install Tester -> $TargetUrl ($Count req)" -ForegroundColor Cyan
$ok = 0; $blk = 0
for ($i = 1; $i -le $Count; $i++) {
  try {
    $res = Invoke-WebRequest -Uri $TargetUrl -Headers @{ "User-Agent" = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/124.0" } -TimeoutSec 5 -UseBasicParsing
    if ($res.StatusCode -eq 200) { $ok++ }
  } catch {
    if ($_.Exception.Response -and ($_.Exception.Response.StatusCode.value__ -in 429,503)) { $blk++ }
  }
  Write-Host "\r [$i/$Count] HTTP 200: $ok | Blocked (429/503): $blk" -NoNewline
  Start-Sleep -Milliseconds 120
}
Write-Host ""
Write-Host "Selesai! Cek dashboard Cyber-SOC untuk melihat hasil penangkapan IP." -ForegroundColor Green
`;
}

function buildAttackFleetSh({ hubUrl, count, concurrency, recoveryWait, uniqueCurlTargets }) {
  return `#!/usr/bin/env bash
set -e
HUB_URL="\${1:-${hubUrl}}"
COUNT="\${2:-${count}}"

echo "=========================================================="
echo " ServerPulse Termux Multi-Server Authorized Tester"
echo " Hub: $HUB_URL | Requests/Target: $COUNT"
echo " Policy: Probe eksternal pihak ketiga otomatis dilewati."
echo "=========================================================="

if command -v python3 >/dev/null 2>&1; then
  TESTER_PY="\${TMPDIR:-/tmp}/sp_termux_tester.py"
  curl -sSL "$HUB_URL/agent/termux_fleet_tester.py" -o "$TESTER_PY"
  exec python3 "$TESTER_PY" --hub "$HUB_URL" --count "$COUNT" --concurrency ${concurrency} --recovery-wait ${recoveryWait}
fi

UA="Mozilla/5.0 (Linux; Android 14; Termux Mobile) AppleWebKit/537.36 Chrome/124.0 Mobile Safari/537.36"
TARGETS=(
${uniqueCurlTargets.map((u) => `  "${u}"`).join('\n')}
)
if [ \${#TARGETS[@]} -eq 0 ]; then
  TARGETS=("$HUB_URL/api/target")
fi

for TARGET_URL in "\${TARGETS[@]}"; do
  echo ""
  echo "--- Menguji: $TARGET_URL ($COUNT req) ---"
  OK=0; BLK=0; ERR=0
  for i in $(seq 1 "$COUNT"); do
    CODE=$(curl -s -o /dev/null -w "%{http_code}" -A "$UA" --max-time 4 "$TARGET_URL" || echo 000)
    if [ "$CODE" = "200" ] || [ "$CODE" = "201" ]; then OK=$((OK+1));
    elif [ "$CODE" = "429" ] || [ "$CODE" = "503" ]; then BLK=$((BLK+1));
    else ERR=$((ERR+1)); fi
    printf "\\r  [%s/%s] 200 OK: %s | 429 Mitigasi: %s | Err: %s" "$i" "$COUNT" "$OK" "$BLK" "$ERR"
    sleep 0.08
  done
  echo ""
done
echo ""
echo "[OK] Pengujian Termux selesai! Pantau Dashboard Cyber-SOC untuk hasil real-time."
`;
}

module.exports = {
  buildInstallSh,
  buildInstallPs1,
  buildAttackSh,
  buildAttackPs1,
  buildAttackFleetSh
};
