# eGuard ZTNA Client — Peta Improvement "ala JumpServer Client"

Tanggal: 10 Des 2026 · Basis: `eguard-agent` `ztna/pam` @ `b278d49` (tray 15.1.9) · Lab: BSSB + VM win11
Status: **draft untuk disetujui Boss** — belum ada yang diporting ke kode.

---

## 0. Kondisi sekarang (apa adanya)

| Area | Sekarang | Masalah yang terlihat saat uji |
|---|---|---|
| Launcher | Menu tray + jendela "Manage ZTNA" (webview, 5 tab: Applications / This Device / Diagnostic / Logs / Uninstall) | Fungsional, tapi tidak ada tempat untuk *mengatur* — semua keputusan (klien apa, user apa) diambil otomatis atau lewat sub-menu tray yang tersembunyi |
| Pilih klien | Otomatis: PuTTY kalau ada → kalau tidak OpenSSH; RDP = mstsc; VNC = vncviewer/tvnviewer; web = browser default. Variasi bisa dipilih dari sub-menu tray per app ("Launch with PuTTY/OpenSSH/HTML5") | Tidak tersimpan (tiap launch balik ke default), tidak terlihat di Manage window, tidak bisa tunjuk path klien sendiri (Termius, Windows Terminal, Remmina-style, MobaXterm, Royal TS, DBeaver…) |
| Kredensial | PAM checkout otomatis bila `credential_id` ada di bookmark; kalau tidak, user ketik sendiri | Tidak bisa pilih di antara beberapa akun untuk 1 app; tidak ada opsi "pakai akun saya sendiri / temp token" yang jelas (ada `LaunchBookmarkWithTempToken` tapi tersembunyi) |
| Preferensi | `ztna-tray-preferences.json`: favorit, 10 launch terakhir, ack DLP | Tidak ada UI untuk melihat/ubah; tidak ada pengaturan per-app |
| Sesi | Daftar sesi di Manage + Disconnect/Disconnect All; agent hanya 1 target aktif | Hanya 1 tunnel aktif per agent → buka app ke-2 memutus app ke-1 secara diam-diam (akar "Disconnect lama") |
| Status/notifikasi | Label di menu tray; tidak ada toast | User tidak tahu kenapa gagal (deny, gateway down, approval) tanpa buka Manage → Logs |
| Enroll/first-run | `install.ps1` / setup.exe, tanpa onboarding di tray | Tidak ada "cek koneksi ke controller" yang bisa diklik user |

Bug yang **sudah** diperbaiki di sesi ini (sebagai konteks): ikon tray dari path CI, ACL ProgramData, menu gagal tanpa wg.exe, launch di UI thread, duplikat instance/watchdog, askpass, panic `Handle::current`, Disconnect tak membersihkan target.

---

## 1. Fitur JumpServer Client yang relevan → padanan di eGuard

| JumpServer Client | Relevan? | Bentuk di eGuard |
|---|---|---|
| **Pengaturan klien per protokol** (SSH: PuTTY/Xshell/SecureCRT/Terminal/Custom; RDP: mstsc/custom; DB: DBeaver/Navicat/custom; SFTP: WinSCP/FileZilla) + path exe + template argumen | ✅ inti permintaan | Tab **Settings › Clients** di Manage window; disimpan di preferences; dipakai `launch_ssh/rdp/vnc` sebelum fallback otomatis |
| Pilih **akun** sebelum connect (dropdown akun yang di-assign ke aset) | ✅ | Bookmark membawa daftar `credentials[]` (bukan 1 `credential_id`); dialog pilih akun kalau >1; opsi "Manual (ketik sendiri)" |
| **Default per-aset** ("ingat pilihan klien/akun untuk aset ini") | ✅ | `per_app: { app_id: { launcher, credential_id } }` di preferences; override tombol "Connect with…" |
| **Connect** vs **Connect with…** (default vs pilih) | ✅ | Tombol utama = default tersimpan; tombol sekunder = pilih klien + akun sekali ini |
| Daftar aset dengan **search/filter/favorit/recent** | ✅ (ada favorit & recent, tanpa UI) | Kolom kiri Manage: search box, filter tipe (SSH/RDP/Web/DB), bintang favorit, "Recent" di atas |
| **Multi-session** (beberapa koneksi berjalan) | ⚠️ perlu perubahan agent | Agent: izinkan N target aktif (map app_id→session) bukan 1; UI: daftar sesi aktif dengan durasi & Disconnect per sesi |
| Notifikasi hasil (toast) | ✅ | Toast Windows via `tray_icon` balloon/`windows` ToastNotification: granted / denied (alasan) / pending approval / gateway unreachable |
| Pengaturan umum (autostart, bahasa, tema, log level) | ✅ ringan | Tab **Settings › General**: autostart (HKCU Run), tema, buka Manage saat start, log level tray |
| Diagnostik koneksi ("test connection") | ✅ | Tombol di This Device: controller reachable, gateway handshake, DNS, versi agent/tray |
| Manajemen SFTP / file transfer | ❌ nanti | Di luar scope sekarang |
| Database client launch (DBeaver dll.) | ⚠️ nanti | Butuh app_type `db` di server; catat sebagai fase 3 |

---

## 2. Backlog yang diusulkan (urut prioritas)

### P1 — Settings & pilih klien sendiri (permintaan Boss)
1. **Model preferences v2** (`ztna-tray-preferences.json`, migrasi otomatis dari v1):
   ```json
   {
     "version": 2,
     "clients": {
       "ssh": {"default": "putty", "custom": [{"id":"termius","name":"Termius","path":"C:\\...\\Termius.exe","args":"ssh://{user}@{host}:{port}"}]},
       "rdp": {"default": "mstsc", "custom": []},
       "vnc": {"default": "auto", "custom": []},
       "web": {"default": "system", "custom": [{"id":"edge-app","name":"Edge (app mode)","path":"msedge.exe","args":"--app={url}"}]}
     },
     "per_app": {"lab-ssh": {"launcher": "openssh", "credential_id": 1}},
     "favorite_app_ids": [], "recent_launches": [], "general": {"autostart": true, "toast": true, "open_manager_on_start": false}
   }
   ```
   Placeholder argumen: `{host} {port} {user} {password_file} {url} {app_id} {session_id}`. Password **tidak pernah** masuk argumen; untuk klien custom hanya `{password_file}` (file sekali pakai, dihapus setelah 30 s / saat proses mulai) atau askpass.
2. **Tab Settings › Clients** di Manage: per protokol: radio built-in + daftar custom (Add/Edit/Remove, tombol Browse exe, Test launch). Deteksi otomatis klien terpasang (PuTTY, Windows Terminal, Termius, MobaXterm, WinSCP) untuk one-click add.
3. **Connect with…** di detail app: pilih klien + akun, checkbox "jadikan default untuk app ini".
4. **Launcher pakai preferences**: urutan resolusi = per_app → default protokol → auto-detect lama. Custom client dieksekusi lewat template; PAM diselipkan via askpass (OpenSSH), `-pw` (PuTTY), cmdkey (mstsc), `{password_file}` (custom).

### P2 — Akun & UX koneksi
5. **Multi-credential per app**: server `BuildBookmarks` mengirim `credentials: [{id,label,username,type}]`; UI dropdown akun; "Manual" = tanpa PAM.
6. **Toast notifikasi** untuk granted / denied(alasan policy) / pending approval / error gateway; klik toast → buka Manage di app itu.
7. **Status sesi yang jujur**: durasi, sisa TTL grant, RX/TX live; Disconnect per sesi tanpa blokir UI (sudah), konfirmasi hasil ≤2 s.
8. **Search/filter/favorit/recent** di kolom Applications; app yang `deny` oleh policy ditandai abu-abu + alasan (bukan error setelah klik).

### P3 — Platform
9. **Multi-tunnel di agent**: `ztna_active_sessions: HashMap<app_id, Session>`; WireGuard tetap 1 interface, `AllowedIPs` gabungan; Disconnect per app hanya cabut rute app itu.
10. **Diagnostik**: tombol "Test connection" (controller :50054, gateway UDP handshake, DNS target), ekspor bundle log zip.
11. **General settings**: autostart, tema, log level, bahasa (ID/EN).
12. **Onboarding**: first-run wizard di tray bila belum enroll (URL server + token) → ganti ketergantungan ke install.ps1 untuk re-enroll.

### Server-side kecil yang menyertai
- Bookmark payload: `credentials[]`, `policy_decision` (allow/deny + reason) agar UI bisa menandai app yang ditolak tanpa klik.
- `install.ps1` server: tulis `[ztna] enabled=true` (sudah di repo) — sudah diverifikasi perlu.

---

## 3. Estimasi & urutan eksekusi

| Paket | Isi | Perkiraan | Ketergantungan |
|---|---|---|---|
| **A** | P1.1–P1.4 (Settings › Clients, Connect with…, launcher via prefs) | 2 hari kerja agent (Pi+Opus paralel: model+launcher / UI webview) | tidak ada |
| **B** | P2.5 + server `credentials[]` + P2.6 toast | 1.5 hari | A |
| **C** | P2.7–P2.8 (sesi, search/filter, deny marking) + server `policy_decision` | 1 hari | B |
| **D** | P3.9 multi-tunnel agent | 1.5 hari + uji regresi | C |
| **E** | P3.10–P3.12 | 1 hari | — |

Build/uji: VM win11 (`E:\build\build.ps1 -Version 15.2.x -Upload`), uji di lab BSSB yang sudah ada (Finance/HR/SSH).

---

## 4. Keputusan yang saya butuhkan dari Boss
1. **Scope awal**: Paket **A** saja dulu, atau A+B?
2. Klien custom: cukup **path + template argumen** (model JumpServer), atau perlu juga "profil klien" (ikon, env var, working dir)?
3. Akun manual tanpa PAM: diizinkan untuk semua app, atau hanya app tanpa credential?
4. Multi-tunnel (D): dikerjakan sekarang atau setelah UX stabil?
5. Bahasa UI Manage: EN saja, atau ID/EN?
