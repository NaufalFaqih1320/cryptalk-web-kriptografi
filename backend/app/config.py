from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    app_name: str = "CRYPTALK API"
    secret_key: str
    access_token_expire_minutes: int = 60
    database_url: str
    cors_origins: str = "http://localhost:5173"
    upload_dir: str = "storage/encrypted_files"

    # Enkripsi kolom sensitif di basis data (AES-256-GCM). Kosong = diturunkan dari SECRET_KEY.
    db_encryption_key: str = ""

    # Login bertahap: password + USB removable token (USB Monitor Windows) + Face Recognition
    require_dongle: bool = True
    webauthn_rp_id: str = "localhost"
    webauthn_rp_name: str = "CRYPTALK"
    webauthn_origins: str = "http://localhost:5173"
    # Konfigurasi WebAuthn lama dipertahankan untuk kompatibilitas, tidak dipakai alur USB baru.
    webauthn_attachment: str = "cross-platform"
    mfa_token_expire_minutes: int = 5

    # Face recognition (faktor ke-3 setelah password + dongle). Pencocokan dilakukan di server
    # dengan jarak Euclidean antar descriptor 128-dimensi; makin kecil makin ketat.
    require_face: bool = True
    face_threshold: float = 0.5
    face_max_attempts: int = 5
    face_lockout_seconds: int = 60

    # Blockchain sederhana: jumlah awalan '0' heksadesimal yang wajib pada hash blok (proof-of-work)
    pow_difficulty: int = 3

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    
    # Mode development untuk pengujian akun penerima tanpa USB
    app_env: str = "production"
    dev_usb_bypass_usernames: str = ""

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def webauthn_origin_list(self) -> list[str]:
        return [item.strip() for item in self.webauthn_origins.split(",") if item.strip()]
    
    @property
    def dev_usb_bypass_username_list(self) -> list[str]:
        return [
            item.strip()
            for item in self.dev_usb_bypass_usernames.split(",")
            if item.strip()
        ]

settings = Settings()
