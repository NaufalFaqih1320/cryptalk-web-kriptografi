# CRYPTALK (backend + frontend)

- `backend/`  FastAPI + SQLAlchemy + MySQL (acuan fungsi & alur, tidak diubah)
- `frontend/` React + Vite + Tailwind v4, tampilan glassmorphism

## Menjalankan
**Backend** (lihat `backend/README.md` untuk detail DB)
```bash
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env     # isi SECRET_KEY & DATABASE_URL (atau pakai .env milik Anda)
uvicorn app.main:app --reload
```
**Frontend**
```bash
cd frontend
npm install
cp .env.example .env     # VITE_API_URL=http://127.0.0.1:8000
npm run dev              # http://localhost:5173
```

## Pemenuhan ketentuan Tugas Akhir Kriptografi

| # | Ketentuan | Implementasi |
|---|-----------|--------------|
| 1 | Login biometrik + USB Token | Password Argon2id diikuti flashdisk biasa yang dideteksi USB Monitor Windows (`windows-usb-agent/usb_agent.py`). File token menyimpan private key Ed25519; backend memverifikasi tanda tangan challenge dan heartbeat. Token MFA ditolak dari endpoint data. Setelah USB valid, pengguna memilih **satu** metode biometrik: Face Recognition atau Windows Hello (platform WebAuthn). |
| 1b | Biometrik wajah (tambahan) | **Pilihan biometrik setelah USB**: Face Recognition (`frontend/src/lib/face.ts`, `/auth/face/*`) atau Windows Hello fingerprint (`frontend/src/lib/fingerprint.ts`, `/auth/fingerprint/*`). Model `@vladmandic/face-api` dimuat lokal dari `frontend/public/models`. Browser hanya mengirim descriptor 128 angka (bukan foto); server membandingkan jarak Euclidean (batas 0.5) dengan template tersimpan (terenkripsi AES-GCM di DB). **Liveness**: pengguna wajib berkedip (Eye Aspect Ratio dari 68 landmark). Salah 5x = dikunci 60 detik. |
| 2 | Login memakai algoritma kriptografi | Password di-hash **Argon2id**; sesi memakai JWT HS256; USB Token menggunakan tanda tangan kunci publik Ed25519. |
| 3 | Pesan teks: super enkripsi (modern + klasik) | Vigenère (byte) → Transposisi kolom → AES-256-GCM (`frontend/src/lib/crypto.ts`). |
| 4 | Pesan file: kripto berbeda dari teks | AES-256-CBC + HMAC-SHA256 (kunci HKDF), berbeda dari teks. |
| 5 | Pesan penting terenkripsi di basis data | Kolom `messages.ciphertext`, `stored_files.original_name`, `users.public_key` dienkripsi lagi AES-256-GCM sebelum masuk MySQL (`backend/app/dbcrypto.py`). Password di-hash Argon2. |
| 6 | Pesan gambar: steganografi | LSB pada kanal R,G,B PNG; isi rahasia lebih dulu disuper-enkripsi. Tombol ikon gambar di kolom chat; penerima menekan **Ekstrak pesan rahasia**. |
| 7 | Aset penting: blockchain sederhana | Tiap aktivitas dan **hash SHA-256 berkas/citra stego** menjadi blok dengan `previous_hash`, `nonce`, dan **proof-of-work** (hash diawali `000`). Menu *Audit chain* menampilkan blok dan fitur **Verifikasi aset**. |

### Alur login (3 lapis, biometrik alternatif)
Password (Argon2) -> flashdisk biasa sebagai USB Token (Ed25519 + USB Monitor Windows) -> **pilih salah satu**: Face Recognition + kedip atau Windows Hello. Keduanya tidak diwajibkan bersamaan. Tiap tahap memberi token dengan scope berbeda; hanya token `full` yang bisa memakai aplikasi. Pertama kali pengguna memilih metode biometrik, metode itu didaftarkan.
- Face Recognition membutuhkan kamera dan izin kamera browser.
- Fingerprint menggunakan WebAuthn platform authenticator Windows Hello. Sensor sidik jari harus tersedia dan dikonfigurasi di Windows. Windows Hello dapat menawarkan PIN sebagai fallback; WebAuthn `userVerification=required` tidak menjamin sensor sidik jari tertentu yang dipakai.
- Batas yang jujur: liveness kedip menahan foto diam, tetapi video rekaman yang berkedip masih bisa lolos (tidak ada kamera kedalaman/IR). Pencocokan wajah kurang kuat dibanding dongle FIDO2, karena itu wajah dipakai sebagai faktor tambahan, bukan pengganti.

### USB Token: catatan penting
- USB Monitor harus berjalan di Windows pada laptop yang membuka browser.
- Pertama kali login, akun diminta mendaftarkan flashdisk; login berikutnya wajib menggunakan flashdisk yang sama.
- WebAuthn/FIDO2 tidak digunakan oleh alur login aktif; `WEBAUTHN_ATTACHMENT` hanya tersisa sebagai konfigurasi untuk kode lama.

### Database
Pakai database **kosong** (`backend/database/cryptalk_db.sql` atau biarkan uvicorn membuat tabel). Bila sudah punya data dari versi lama, jalankan `backend/database/migrasi_dari_versi_lama.sql`.

## Cara kerja enkripsi
- Pesan: super enkripsi di browser (Vigenère → Transposisi → AES-256-GCM). Kunci AES diturunkan (PBKDF2) dari **kunci percakapan** yang
  dibagikan anggota di luar aplikasi; tag GCM dikirim ke field `auth_tag`. Server hanya menyimpan ciphertext (dan mengenkripsinya lagi di DB).
- Berkas: AES-256-CBC + HMAC-SHA256 (sesuai `StoredFile.algorithm`), kunci dari kunci perangkat di browser.
- Membuat percakapan memakai **ID pengguna** anggota (lihat Pengaturan). Pesan baru diambil via polling 5 detik.


## USB Auto Detection Windows (flashdisk biasa)

Alur autentikasi terbaru menggunakan password + flashdisk removable + pilihan satu biometrik (Face Recognition atau Windows Hello).
Flashdisk biasa bukan perangkat FIDO2; CRYPTALK membuat file token Ed25519 di dalam folder `CRYPTALK` pada flashdisk. Aplikasi `windows-usb-agent/usb_agent.py` memantau drive removable Windows, menandatangani challenge, dan mengirim heartbeat bertanda tangan ke backend.

### Menjalankan USB Monitor

1. Pastikan Python 3.10+ tersedia di Windows dan backend CRYPTALK berjalan.
2. Buka folder `windows-usb-agent`.
3. Jalankan `start_usb_monitor.bat` (atau `py -m pip install -r requirements.txt` lalu `py usb_agent.py`).
4. Biarkan jendela USB Monitor tetap berjalan selama CRYPTALK digunakan.
5. Pastikan tabel `usb_tokens` dibuat otomatis saat backend start (`Base.metadata.create_all`). Jika skema DB dikelola manual, jalankan `backend/database/add_usb_tokens.sql` satu kali.
6. Buka frontend di `http://localhost:5173`. Saat login pertama, colokkan flashdisk kosong/removable lalu pilih **Daftarkan flashdisk**. Token akan dibuat otomatis. Login berikutnya cukup colokkan flashdisk yang sudah didaftarkan dan pilih **Deteksi & verifikasi flashdisk**.

### Catatan keamanan penting

- Windows Hello didaftarkan sebagai WebAuthn platform authenticator. Jika pengguna memilih fingerprint untuk pertama kali, Windows akan meminta membuat/menggunakan Windows Hello. Browser/standar WebAuthn tidak memberi aplikasi cara yang andal untuk memaksa sensor sidik jari secara eksklusif; Windows mungkin meminta PIN sebagai fallback.
- Face Recognition dan Windows Hello adalah alternatif: satu metode yang berhasil sudah cukup setelah password dan USB valid.

- USB Monitor hanya bind ke `127.0.0.1:8765`, bukan ke jaringan lokal.
- Backend menolak endpoint aplikasi jika heartbeat USB bertanda tangan tidak diterima selama 8 detik. Lepas flashdisk atau hentikan USB Monitor untuk mengunci sesi.
- Gunakan flashdisk yang didedikasikan untuk CRYPTALK. Jangan menghapus atau mengedit `CRYPTALK/usb-token.json`.
- Token file berisi private key dan dapat disalin. Volume serial mencegah sekadar menyalin file ke flashdisk lain, tetapi ini **bukan** pengganti keamanan perangkat FIDO2 dengan private key non-exportable. Siapa pun yang memperoleh salinan file sekaligus dapat meniru identitas perangkat jika dapat memalsukan volume serial. Jangan gunakan ini sebagai satu-satunya pengamanan untuk sistem produksi bernilai tinggi.
- Sistem mendeteksi drive bertipe Windows `DRIVE_REMOVABLE`; beberapa USB flashdisk yang dilaporkan Windows sebagai fixed drive mungkin tidak terdeteksi.
- `REQUIRE_DONGLE=true` dan `REQUIRE_FACE=true` harus tetap aktif. Jangan menonaktifkan keduanya pada deployment.
- Token/heartbeat USB disimpan di memori proses backend; jalankan satu worker backend. Setelah backend restart, pengguna harus login ulang.
- Untuk pengguna yang sudah memiliki akun lama dengan WebAuthn, jalur login baru akan meminta mendaftarkan USB token pertama kali. Data kredensial WebAuthn lama tidak dihapus.
