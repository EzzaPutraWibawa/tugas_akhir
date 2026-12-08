# Panduan Deploy ServerPulse Cyber-SOC 24/7 ke Render Cloud

Panduan ini menyiapkan aplikasi **ServerPulse** agar berjalan online 24 jam di domain HTTPS publik (`https://<nama-service>.onrender.com`) menggunakan database **Turso Cloud (`turso-cloud`)**, WebSocket `/ws`, PWA HP, dan Chat Bot Telegram 2-arah tanpa bergantung pada `localhost`.

---

## 1. Persiapan Environment Variable dari `.env` Lokal
Salin nilai `TURSO_DATABASE_URL` dan `TURSO_AUTH_TOKEN` dari berkas `.env` lokal Anda di folder `server-monitoring-app` (jangan pernah bagikan token rahasia ke repositori publik).

---

## 2. Deploy Otomatis via Blueprint `render.yaml`
1. Buka [dashboard.render.com](https://dashboard.render.com) dan masuk menggunakan akun GitHub Anda.
2. Klik **New +** lalu pilih **Blueprint** (atau **Web Service** -> **Build and deploy from a Git repository**).
3. Pilih repositori `EzzaPutraWibawa/tugas_akhir` (branch `main`).
4. Render akan otomatis membaca `render.yaml` di root repositori:
   - **Build Command**: `npm install --include=dev && npm run build`
   - **Start Command**: `npm start`
   - **Health Check Path**: `/api/health`
5. Pada form **Environment Variables**, isi:
   - `TURSO_DATABASE_URL`: tempel URL `libsql://...turso.io` Anda.
   - `TURSO_AUTH_TOKEN`: tempel token auth Turso Anda.
   - `PUBLIC_DASHBOARD_URL`: opsional (bisa dikosongkan; sistem otomatis menggunakan `RENDER_EXTERNAL_URL` bawaan Render setelah service live, atau isi dengan URL `https://<nama-service>.onrender.com`).
   - `GEMINI_API_KEY`: opsional jika memakai analisis Gemini API.
6. Klik **Apply** / **Create Web Service** dan tunggu proses build selesai (`dist/` ter-compile).

---

## 3. Verifikasi Setelah Service Live
1. Cek health endpoint di browser:
   `https://<nama-service>.onrender.com/api/health`
   Pastikan respons JSON menampilkan `"status": "ONLINE"` dan `"database_mode": "turso-cloud"`.
2. Buka `https://<nama-service>.onrender.com`, login sebagai `admin`, lalu pasang sebagai **PWA** dari Chrome Android (`Install App`) atau Safari iOS (`Add to Home Screen`).
3. Uji Chat Bot Telegram dari HP Anda dengan mengirim `/status` (pastikan tidak ada `node server.js` lokal yang menyala bersamaan memakai token bot yang sama, atau set `ENABLE_TELEGRAM_BOT=false` di `.env` lokal agar tidak terjadi `409 Conflict`).
4. Untuk menguji serangan dari Termux HP langsung ke cloud tanpa laptop:
   ```bash
   curl -sSL "https://<nama-service>.onrender.com/attack-fleet.sh" | bash
   ```
