"""CRYPTALK USB Monitor untuk Windows. Jalankan di laptop yang menjalankan browser."""
import base64
import ctypes
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

HOST, PORT = "127.0.0.1", 8765
TOKEN_DIR = "CRYPTALK"
TOKEN_FILE = "usb-token.json"
ALLOWED_ORIGINS = {"http://localhost:5173", "http://127.0.0.1:5173"}


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def removable_drives():
    if os.name != "nt":
        return []
    kernel32 = ctypes.windll.kernel32
    mask = kernel32.GetLogicalDrives()
    found = []
    for index in range(26):
        if not mask & (1 << index):
            continue
        root = f"{chr(65 + index)}:\\"
        if kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)) != 2:  # DRIVE_REMOVABLE
            continue
        serial = ctypes.c_uint(0)
        max_component = ctypes.c_uint(0)
        flags = ctypes.c_uint(0)
        volume_name = ctypes.create_unicode_buffer(261)
        fs_name = ctypes.create_unicode_buffer(261)
        ok = kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root), volume_name, 261, ctypes.byref(serial),
            ctypes.byref(max_component), ctypes.byref(flags), fs_name, 261
        )
        if ok:
            found.append((root, f"{serial.value:08X}"))
    return found


def read_token():
    for root, serial in removable_drives():
        path = Path(root) / TOKEN_DIR / TOKEN_FILE
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("volume_serial") == serial:
                return {"root": root, "path": str(path), "volume_serial": serial, **data}
        except (OSError, ValueError, TypeError):
            continue
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _json(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        origin = self.headers.get("Origin", "")
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self):
        origin = self.headers.get("Origin", "")
        if origin not in ALLOWED_ORIGINS:
            return self._json(403, {"error": "Origin ditolak"})
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")
        self.end_headers()

    def _body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 8192:
            raise ValueError("Payload terlalu besar")
        return json.loads(self.rfile.read(length) or b"{}")

    def do_GET(self):
        if urlparse(self.path).path != "/status":
            return self._json(404, {"error": "Not found"})
        token = read_token()
        if not token:
            return self._json(200, {"connected": False})
        return self._json(200, {"connected": True, "token_id": token["token_id"], "volume_serial": token["volume_serial"]})

    def do_POST(self):
        origin = self.headers.get("Origin", "")
        host = self.headers.get("Host", "")
        if origin not in ALLOWED_ORIGINS or host not in {"127.0.0.1:8765", "localhost:8765"}:
            return self._json(403, {"error": "Origin atau Host ditolak"})
        path = urlparse(self.path).path
        try:
            body = self._body()
            if path == "/provision":
                drives = removable_drives()
                if not drives:
                    return self._json(404, {"error": "Flashdisk removable tidak ditemukan"})
                root, serial = drives[0]
                folder = Path(root) / TOKEN_DIR
                folder.mkdir(exist_ok=True)
                target = folder / TOKEN_FILE
                if target.exists():
                    return self._json(409, {"error": "Token CRYPTALK sudah ada di flashdisk ini"})
                private = Ed25519PrivateKey.generate()
                private_raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
                public_raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                data = {"version": 1, "token_id": secrets.token_hex(16), "volume_serial": serial,
                        "private_key": b64u(private_raw), "public_key": b64u(public_raw)}
                target.write_text(json.dumps(data, indent=2), encoding="utf-8")
                return self._json(200, {"token_id": data["token_id"], "volume_serial": serial,
                                        "public_key": data["public_key"], "signature": b64u(private.sign(unb64u(body["challenge"])))})
            if path == "/sign":
                token = read_token()
                if not token:
                    return self._json(404, {"error": "Flashdisk CRYPTALK tidak terdeteksi"})
                private = Ed25519PrivateKey.from_private_bytes(unb64u(token["private_key"]))
                return self._json(200, {"token_id": token["token_id"], "volume_serial": token["volume_serial"],
                                        "signature": b64u(private.sign(unb64u(body["challenge"])))})
            if path == "/heartbeat":
                token = read_token()
                if not token:
                    return self._json(404, {"error": "Flashdisk CRYPTALK tidak terdeteksi"})
                timestamp = int(time.time())
                message = f"{token['token_id']}:{token['volume_serial']}:{timestamp}".encode()
                private = Ed25519PrivateKey.from_private_bytes(unb64u(token["private_key"]))
                return self._json(200, {"token_id": token["token_id"], "volume_serial": token["volume_serial"],
                                        "timestamp": timestamp, "signature": b64u(private.sign(message))})
            return self._json(404, {"error": "Not found"})
        except Exception as exc:
            return self._json(400, {"error": str(exc)})


def main():
    if os.name != "nt":
        raise SystemExit("USB Monitor ini hanya berjalan pada Windows.")
    print(f"CRYPTALK USB Monitor aktif di http://{HOST}:{PORT}")
    print("Colokkan flashdisk yang sudah didaftarkan. Tekan Ctrl+C untuk berhenti.")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
