-- Skema CRYPTALK (final tugas akhir) - dihasilkan dari app/models.py untuk MySQL/MariaDB.
-- Pakai pada database KOSONG:  CREATE DATABASE cryptalk_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
-- (Alternatif: biarkan uvicorn membuat tabel otomatis lewat Base.metadata.create_all pada database kosong.)

SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS=0;

CREATE TABLE users (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	username VARCHAR(50) NOT NULL, 
	email VARCHAR(255) NOT NULL, 
	password_hash VARCHAR(255) NOT NULL, 
	public_key TEXT, 
	is_active BOOL NOT NULL, 
	face_template TEXT, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);

CREATE INDEX ix_users_id ON users (id);
CREATE UNIQUE INDEX ix_users_email ON users (email);
CREATE UNIQUE INDEX ix_users_username ON users (username);

CREATE TABLE audit_logs (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	actor_id INTEGER, 
	action VARCHAR(100) NOT NULL, 
	details TEXT NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(actor_id) REFERENCES users (id)
);

CREATE INDEX ix_audit_logs_id ON audit_logs (id);

CREATE TABLE conversations (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	title VARCHAR(120), 
	created_by INTEGER NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(created_by) REFERENCES users (id)
);

CREATE INDEX ix_conversations_id ON conversations (id);

CREATE TABLE webauthn_credentials (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	user_id INTEGER NOT NULL, 
	credential_id VARCHAR(512) NOT NULL, 
	public_key TEXT NOT NULL, 
	sign_count INTEGER NOT NULL, 
	attachment VARCHAR(20), 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users (id), 
	UNIQUE (credential_id)
);

CREATE INDEX ix_webauthn_credentials_user_id ON webauthn_credentials (user_id);

CREATE TABLE blockchain_blocks (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	`index` INTEGER NOT NULL, 
	timestamp VARCHAR(50) NOT NULL, 
	data_hash VARCHAR(64) NOT NULL, 
	previous_hash VARCHAR(64) NOT NULL, 
	block_hash VARCHAR(64) NOT NULL, 
	nonce INTEGER NOT NULL, 
	difficulty INTEGER NOT NULL, 
	block_type VARCHAR(10) NOT NULL, 
	asset_hash VARCHAR(64), 
	log_id INTEGER, 
	PRIMARY KEY (id), 
	UNIQUE (`index`), 
	UNIQUE (block_hash), 
	FOREIGN KEY(log_id) REFERENCES audit_logs (id)
);

CREATE INDEX ix_blockchain_blocks_id ON blockchain_blocks (id);
CREATE INDEX ix_blockchain_blocks_asset_hash ON blockchain_blocks (asset_hash);

CREATE TABLE conversation_members (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	conversation_id INTEGER NOT NULL, 
	user_id INTEGER NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(conversation_id) REFERENCES conversations (id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE INDEX ix_conversation_members_user_id ON conversation_members (user_id);
CREATE INDEX ix_conversation_members_conversation_id ON conversation_members (conversation_id);

CREATE TABLE stored_files (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	owner_id INTEGER NOT NULL, 
	original_name TEXT NOT NULL, 
	storage_name VARCHAR(255) NOT NULL, 
	content_type VARCHAR(120), 
	size_bytes INTEGER NOT NULL, 
	kind VARCHAR(10) NOT NULL, 
	conversation_id INTEGER, 
	sha256 VARCHAR(64), 
	algorithm VARCHAR(80) NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(owner_id) REFERENCES users (id), 
	UNIQUE (storage_name), 
	FOREIGN KEY(conversation_id) REFERENCES conversations (id)
);

CREATE INDEX ix_stored_files_owner_id ON stored_files (owner_id);
CREATE INDEX ix_stored_files_id ON stored_files (id);

CREATE TABLE messages (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	conversation_id INTEGER NOT NULL, 
	sender_id INTEGER NOT NULL, 
	ciphertext TEXT NOT NULL, 
	nonce VARCHAR(256) NOT NULL, 
	kind VARCHAR(10) NOT NULL, 
	file_id INTEGER, 
	auth_tag VARCHAR(256), 
	algorithm VARCHAR(80) NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(conversation_id) REFERENCES conversations (id), 
	FOREIGN KEY(sender_id) REFERENCES users (id), 
	FOREIGN KEY(file_id) REFERENCES stored_files (id)
);

CREATE INDEX ix_messages_id ON messages (id);
CREATE INDEX ix_messages_conversation_id ON messages (conversation_id);
CREATE INDEX ix_messages_sender_id ON messages (sender_id);

SET FOREIGN_KEY_CHECKS=1;
