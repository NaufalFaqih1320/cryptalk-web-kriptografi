# CRYPTALK Backend

Backend awal CRYPTALK berbasis FastAPI + SQLAlchemy + MySQL.

## 1. Persiapan

Pastikan Python 3.11+ dan MySQL/MariaDB aktif. Buat database:

```sql
CREATE DATABASE cryptalk_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

Salin `.env.example` menjadi `.env`, lalu sesuaikan `DATABASE_URL`.
Jangan gunakan password database contoh untuk penggunaan nyata.

## 2. Instalasi

Windows PowerShell:

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
```

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env`, terutama `SECRET_KEY` dan `DATABASE_URL`.

## 3. Jalankan

```bash
uvicorn app.main:app --reload
```

Dokumentasi API: http://127.0.0.1:8000/docs

## 4. Alur uji cepat

1. `POST /auth/register` untuk membuat akun.
2. `POST /auth/login` (password) -> token sementara; lanjutkan dengan dongle via `/auth/webauthn/*` (paling mudah lewat frontend). Untuk uji Swagger tanpa dongle set `REQUIRE_DONGLE=false`.
3. Klik **Authorize** di Swagger dan masukkan `Bearer <token>`.
4. `POST /conversations` untuk membuat percakapan.
5. `POST /conversations/{conversation_id}/messages` untuk mengirim ciphertext.
6. `GET /conversations/{conversation_id}/messages` untuk membaca pesan ciphertext.
7. `POST /files/upload` untuk mengunggah file yang sudah dienkripsi di frontend.
8. `GET /audit/chain` untuk melihat rantai audit.

## Catatan keamanan penting

- Endpoint pesan menerima ciphertext, nonce, dan metadata algoritma. Backend tidak mengetahui plaintext.
- Frontend harus melakukan enkripsi/dekripsi dan menjaga private key. Jangan mengirim private key ke API.
- Login memakai WebAuthn/FIDO2 (dongle USB + biometrik) setelah password Argon2; lihat README utama. Belum ada Signal Protocol/Double Ratchet.
- Blockchain di sini adalah rantai blok dengan proof-of-work pada satu server (bukan jaringan terdistribusi): mendeteksi perubahan data, tetapi administrator yang menguasai seluruh database tetap bisa menambang ulang rantai.
- Endpoint upload menganggap file yang dikirim sudah terenkripsi oleh frontend.
- Sebelum deployment: gunakan HTTPS, secret yang kuat, rate limiting, validasi ukuran file, backup, migrasi Alembic, dan pengujian keamanan.
