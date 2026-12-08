# Panduan Menjalankan ServerPulse Cyber-SOC 24/7 di Azure VPS

Panduan lengkap untuk menjadikan **Azure VPS Ubuntu** Anda sebagai server utama **24 jam non-stop** (Nginx + Netdata + Ansible iptables + WebSocket + Chat Bot Telegram + PWA HTTPS).

---

## Langkah 1: Buka Port Firewall di Azure Portal (NSG)
1. Buka **Azure Portal** -> pilih **Virtual Machine** Anda.
2. Di menu kiri klik **Networking** -> **Network settings** -> **Create port rule** -> **Inbound port rule**.
3. Pastikan port TCP berikut berstatus **Allow** (`Any` source):
   - Port **`22`** (SSH)
   - Port **`80`** (HTTP Website & Nginx)
   - Port **`443`** (HTTPS Website & PWA Mobile)

---

## Langkah 2: Salin Nilai Turso dari Laptop (Opsional tapi Disarankan)
Agar armada server, insiden, dan Bot Telegram yang sudah Anda atur tetap tersambung, tampilkan nilai Turso dari `.env` laptop Anda:
```powershell
Get-Content C:\Users\Zaa\Documents\NGAMPS\SEMESTER_7\Tugas_Akhir_1\server-monitoring-app\.env | Select-String "TURSO_"
```

---

## Langkah 3: Login SSH ke Azure VPS & Jalankan Setup Otomatis
Dari PowerShell di laptop Anda, masuk ke VPS (ganti `azureuser` dan `<IP_PUBLIC_VPS>` sesuai VM Anda):
```powershell
ssh azureuser@<IP_PUBLIC_VPS>
```

Setelah masuk ke terminal Ubuntu Azure VPS, jalankan perintah berikut:
```bash
git clone https://github.com/EzzaPutraWibawa/tugas_akhir.git /opt/serverpulse
cd /opt/serverpulse
```

Pilih salah satu mode instalasi berikut:
- **Mode HTTPS Otomatis (Disarankan agar PWA HP bisa diinstal via `sslip.io` + Let's Encrypt)**:
  ```bash
  sudo bash deploy/setup_vps.sh --https
  ```
- **Mode HTTP Biasa (`http://<IP_PUBLIC_VPS>`)**:
  ```bash
  sudo bash deploy/setup_vps.sh
  ```
*(Saat diminta di terminal, tempel `TURSO_DATABASE_URL` dan `TURSO_AUTH_TOKEN` dari Langkah 2).*

---

## Langkah 4: Pastikan Berjalan 24 Jam & Verifikasi
1. Cek status service `systemd`:
   ```bash
   sudo systemctl status serverpulse
   ```
   Pastikan bertuliskan **`active (running)`**. Service ini akan menyala otomatis **24 jam non-stop** meski jendela SSH ditutup atau VPS di-reboot.
2. Matikan `node server.js` lokal di laptop (jika menyala) agar **Bot Telegram** hanya dipolling oleh VPS dan tidak terjadi `409 Conflict`.
3. Buka URL publik VPS Anda (`https://<IP-anda>.sslip.io` atau `http://<IP-anda>`) di browser PC dan HP!
4. Untuk menguji serangan nyata dari **Laptop Windows (PowerShell)** ke Azure VPS (`https://70-153-26-64.sslip.io`):
   ```powershell
   cd C:\Users\Zaa\Documents\NGAMPS\SEMESTER_7\Tugas_Akhir_1\server-monitoring-app
   .\attack-vps.ps1
   ```
   Opsi tambahan:
   ```powershell
   # Uji profil Linux + verifikasi pemulihan otomatis setelah cooldown 65 detik
   .\attack-vps.ps1 -Profile linux -RecoveryWait 65

   # Cek target aktif tanpa mengirim trafik burst
   .\attack-vps.ps1 -DryRun
   ```
5. Untuk menguji serangan nyata dari **Termux HP** langsung ke Azure VPS:
   ```bash
   curl -sSL "https://<IP-anda>.sslip.io/attack-fleet.sh" | bash
   ```

---

## Perintah Pemeliharaan Harian
- **Update kode terbaru dari GitHub ke VPS**:
  ```bash
  cd /opt/serverpulse && git pull && npm install --include=dev && npm run build && sudo systemctl restart serverpulse
  ```
- **Lihat log real-time backend & Bot Telegram**:
  ```bash
  sudo journalctl -u serverpulse -f
  ```
