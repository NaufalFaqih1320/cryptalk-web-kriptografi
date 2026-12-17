-- Jalankan hanya jika tabel usb_tokens belum dibuat otomatis oleh Base.metadata.create_all.
CREATE TABLE IF NOT EXISTS usb_tokens (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    token_id VARCHAR(64) NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    volume_serial VARCHAR(32) NOT NULL,
    last_seen_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX ix_usb_tokens_user_id (user_id),
    INDEX ix_usb_tokens_token_id (token_id),
    CONSTRAINT fk_usb_tokens_user_id FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
