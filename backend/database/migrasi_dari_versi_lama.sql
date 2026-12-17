-- Migrasi dari skema lama (sebelum fitur tugas akhir) tanpa menghapus akun yang ada.
-- Jalankan sekali di database cryptalk_db. CATATAN: blok blockchain lama tidak memenuhi
-- proof-of-work, jadi status rantai akan "Bermasalah" -> kosongkan dulu tabel blok & log
-- (baris TRUNCATE di bawah) bila data lama memang hanya data uji.
ALTER TABLE users            MODIFY public_key TEXT NULL,
                             ADD COLUMN face_template TEXT NULL;
ALTER TABLE messages         MODIFY nonce VARCHAR(256) NOT NULL DEFAULT '',
                             ADD COLUMN kind VARCHAR(10) NOT NULL DEFAULT 'text',
                             ADD COLUMN file_id INT NULL;
ALTER TABLE stored_files     MODIFY original_name TEXT NOT NULL,
                             ADD COLUMN kind VARCHAR(10) NOT NULL DEFAULT 'file',
                             ADD COLUMN conversation_id INT NULL,
                             ADD COLUMN sha256 VARCHAR(64) NULL;
ALTER TABLE blockchain_blocks ADD COLUMN nonce INT NOT NULL DEFAULT 0,
                             ADD COLUMN difficulty INT NOT NULL DEFAULT 3,
                             ADD COLUMN block_type VARCHAR(10) NOT NULL DEFAULT 'AUDIT',
                             ADD COLUMN asset_hash VARCHAR(64) NULL,
                             ADD COLUMN log_id INT NULL;
SET FOREIGN_KEY_CHECKS=0;
TRUNCATE TABLE blockchain_blocks;
TRUNCATE TABLE audit_logs;
SET FOREIGN_KEY_CHECKS=1;
-- Tabel webauthn_credentials dibuat otomatis oleh aplikasi saat uvicorn dijalankan.
