import { FormEvent, ReactNode, useEffect, useRef, useState } from "react";
import { API_URL, ApiError, apiBlob, apiRequest } from "./lib/api";
import {
  getUSBStatus,
  registerUSB,
  verifyUSB,
  sendUSBHeartbeat,
} from "./lib/usb";
import { useWindowsHello } from "./lib/fingerprint";
import { captureFace, startCamera, warmUpFace } from "./lib/face";
import {
  FILE_ALGORITHM,
  decryptMessage,
  decryptConversationFile,
  encryptFile,
  decryptFileBytes,
  encryptMessage,
  encryptConversationFile,
  hasConversationSecret,
  packStegoSecret,
  saveConversationSecret,
  stegoEmbed,
  stegoExtract,
  unpackStegoSecret,
} from "./lib/crypto";
import type {
  AssetCheck,
  AuditLog,
  Chain,
  Conversation,
  LoginStep,
  Message,
  StoredFile,
  User,
  View,
} from "./lib/types";

const MAX_FILE_SIZE = 20 * 1024 * 1024; // sama dengan MAX_FILE_SIZE di backend
const POLL_INTERVAL_MS = 5000;

function Icon({
  name,
  size = 20,
  className = "",
}: {
  name: string;
  size?: number;
  className?: string;
}) {
  const paths: Record<string, ReactNode> = {
    shield: (
      <>
        <path d="M12 3 5 6v5c0 4.6 2.9 8.1 7 10 4.1-1.9 7-5.4 7-10V6l-7-3Z" />
        <path d="m9.5 12 1.6 1.6 3.7-4" />
      </>
    ),
    message: (
      <path d="M21 15a4 4 0 0 1-4 4H8l-5 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4v8Z" />
    ),
    folder: (
      <path d="M3 6.5A2.5 2.5 0 0 1 5.5 4h4l2 2H19a2 2 0 0 1 2 2v9.5a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5v-11Z" />
    ),
    activity: (
      <>
        <path d="M3 12h4l2.2-6 4.2 12 2.2-6H21" />
        <path d="M12 3a9 9 0 1 0 9 9" />
      </>
    ),
    settings: (
      <>
        <circle cx="12" cy="12" r="3" />
        <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6v.2h-4V21a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1L4.2 17l.1-.1a1.7 1.7 0 0 0 .3-1.9A1.7 1.7 0 0 0 3 14H2.8v-4H3a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9L4.2 7 7 4.2l.1.1a1.7 1.7 0 0 0 1.9.3A1.7 1.7 0 0 0 10 3v-.2h4V3a1.7 1.7 0 0 0 1 1.6 1.7 1.7 0 0 0 1.9-.3l.1-.1L19.8 7l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.6 1h.2v4H21a1.7 1.7 0 0 0-1.6 1Z" />
      </>
    ),
    search: (
      <>
        <circle cx="11" cy="11" r="7" />
        <path d="m20 20-4-4" />
      </>
    ),
    plus: <path d="M12 5v14M5 12h14" />,
    send: <path d="m22 2-7 20-4-9-9-4 20-7Z" />,
    lock: (
      <>
        <rect x="5" y="10" width="14" height="11" rx="2" />
        <path d="M8 10V7a4 4 0 0 1 8 0v3" />
      </>
    ),
    paperclip: (
      <path d="m21.4 11.6-8.9 8.9a6 6 0 0 1-8.5-8.5l9.6-9.6a4 4 0 0 1 5.7 5.7l-9.7 9.6a2 2 0 0 1-2.8-2.8l9-9" />
    ),
    more: (
      <>
        <circle cx="5" cy="12" r="1" />
        <circle cx="12" cy="12" r="1" />
        <circle cx="19" cy="12" r="1" />
      </>
    ),
    upload: (
      <>
        <path d="M12 16V4m0 0L7 9m5-5 5 5" />
        <path d="M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4" />
      </>
    ),
    download: (
      <>
        <path d="M12 4v12m0 0 5-5m-5 5-5-5" />
        <path d="M4 17v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3" />
      </>
    ),
    file: (
      <>
        <path d="M6 2h8l4 4v16H6z" />
        <path d="M14 2v5h5" />
      </>
    ),
    check: <path d="m5 12 4 4L19 6" />,
    trash: (
      <>
        <path d="M3 6h18" />
        <path d="M8 6V4h8v2" />
        <path d="m19 6-1 14H6L5 6" />
        <path d="M10 11v5M14 11v5" />
      </>
    ),
    logout: (
      <>
        <path d="M10 4H5v16h5" />
        <path d="M14 8l4 4-4 4m4-4H9" />
      </>
    ),
    chevron: <path d="m9 18 6-6-6-6" />,
    menu: <path d="M4 7h16M4 12h16M4 17h16" />,
    x: <path d="M6 6l12 12M18 6 6 18" />,
    image: (
      <>
        <rect x="3" y="4" width="18" height="16" rx="2" />
        <circle cx="9" cy="10" r="1.6" />
        <path d="m4 18 5-5 4 4 3-3 4 4" />
      </>
    ),
    key: (
      <>
        <circle cx="8" cy="15" r="4" />
        <path d="m11 12 9-9M16 7l3 3" />
      </>
    ),
    copy: (
      <>
        <rect x="8" y="8" width="12" height="12" rx="2" />
        <path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2" />
      </>
    ),
  };
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {paths[name]}
    </svg>
  );
}

function formatTime(value: string) {
  const date = new Date(value);
  const today = new Date();
  if (date.toDateString() === today.toDateString())
    return date.toLocaleTimeString("id-ID", {
      hour: "2-digit",
      minute: "2-digit",
    });
  return date.toLocaleDateString("id-ID", { day: "numeric", month: "short" });
}

function formatSize(bytes: number) {
  if (bytes > 1e6) return `${(bytes / 1e6).toFixed(1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1e3))} KB`;
}

function initials(name: string) {
  return name
    .split(" ")
    .map((x) => x[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();
}

function errorText(err: unknown, fallback: string) {
  if (err instanceof ApiError) return err.message;
  if (err instanceof TypeError)
    return "Backend tidak dapat dijangkau. Pastikan API berjalan.";
  return fallback;
}

/** Faktor ke-3: face recognition + liveness (kedip). Hanya descriptor 128 angka yang dikirim. */
function FaceStep({
  pending,
  onDone,
  onCancel,
}: {
  pending: LoginStep;
  onDone: (token: string) => void;
  onCancel: () => void;
}) {
  const video = useRef<HTMLVideoElement>(null);
  const stream = useRef<MediaStream | null>(null);
  const flag = useRef({ cancelled: false });
  const [status, setStatus] = useState(
    "Siap. Tekan tombol untuk membuka kamera."
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const enroll = pending.step === "face_enroll";

  useEffect(() => {
    const heartbeat = window.setInterval(() => {
      sendUSBHeartbeat(pending.token).catch(() => {
        setError(
          "Flashdisk CRYPTALK terlepas atau USB Monitor berhenti. Login dibatalkan."
        );
        onCancel();
      });
    }, 2000);
    warmUpFace();
    const f = flag.current;
    f.cancelled = false; // StrictMode (dev) menjalankan cleanup lalu efek lagi
    return () => {
      window.clearInterval(heartbeat);
      f.cancelled = true;
      stream.current?.getTracks().forEach((t) => t.stop());
    };
  }, [pending.token]);

  async function run() {
    if (!video.current) return;
    setBusy(true);
    setError("");
    try {
      stream.current = await startCamera(video.current);
      const descriptor = await captureFace(video.current, setStatus, {
        signal: flag.current,
      });
      setStatus("Memverifikasi ke server…");
      const result = await apiRequest<LoginStep>(
        enroll ? "/auth/face/enroll" : "/auth/face/verify",
        {
          token: pending.token,
          json: { descriptor },
        }
      );
      stream.current?.getTracks().forEach((t) => t.stop());
      onDone(result.token);
    } catch (err) {
      stream.current?.getTracks().forEach((t) => t.stop());
      setStatus("Gagal. Coba lagi.");
      setError(
        err instanceof DOMException
          ? "Kamera tidak bisa diakses. Izinkan akses kamera pada browser."
          : errorText(
              err,
              err instanceof Error ? err.message : "Verifikasi wajah gagal"
            )
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-form dongle-step">
      <h3>{enroll ? "Daftarkan wajah Anda" : "Verifikasi wajah"}</h3>
      <p>
        {enroll
          ? "USB Token terverifikasi. Daftarkan wajah sebagai faktor ketiga. Hanya pola numerik wajah yang disimpan (terenkripsi), bukan foto."
          : "USB Token terverifikasi. Hadapkan wajah ke kamera lalu kedipkan mata."}
      </p>
      <video ref={video} className="face-video" muted playsInline />
      <small className="face-status">{status}</small>
      {error && <div className="error-box">{error}</div>}
      <button className="primary-btn" onClick={run} disabled={busy}>
        {busy
          ? "Memindai…"
          : enroll
          ? "Buka kamera & daftarkan wajah"
          : "Buka kamera & verifikasi"}{" "}
        <Icon name="chevron" size={17} />
      </button>
      <button className="auth-switch" onClick={onCancel} disabled={busy}>
        Batal, kembali ke login
      </button>
    </div>
  );
}

function AuthScreen({
  onAuth,
}: {
  onAuth: (user: User, token: string) => void;
}) {
  const [register, setRegister] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [pending, setPending] = useState<LoginStep | null>(null);
  const [usbConnected, setUsbConnected] = useState(false);
  const [usbChecked, setUsbChecked] = useState(false);
  const [usbMonitorError, setUsbMonitorError] = useState("");
  const [allowReceiverLogin, setAllowReceiverLogin] = useState(false);
  const receiverBypassUsers = ["receiver_demo", "receiver_demo2"];

  // Memeriksa koneksi USB secara berkala.
  useEffect(() => {
    let active = true;

    const checkUSB = async () => {
      try {
        const status = await getUSBStatus();

        if (active) {
          setUsbConnected(status.connected);
          setUsbMonitorError("");
          setUsbChecked(true);
        }
      } catch (err) {
        if (active) {
          setUsbConnected(false);
          setUsbMonitorError(
            err instanceof Error
              ? err.message
              : "USB Monitor Windows belum berjalan."
          );
          setUsbChecked(true);
        }
      }
    };

    void checkUSB();

    const timer = window.setInterval(checkUSB, 1000);

    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  // USB harus tetap terpasang selama proses pemilihan biometrik.
  useEffect(() => {
    if (pending?.step !== "biometric_choice") return;

    let active = true;

    const beat = async () => {
      try {
        await sendUSBHeartbeat(pending.token);
      } catch {
        if (active) {
          setError(
            "Flashdisk dilepas atau USB Monitor berhenti. Silakan login kembali."
          );
          setPending(null);
        }
      }
    };

    void beat();

    const timer = window.setInterval(beat, 2000);

    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [pending?.step, pending?.token]);

  async function finishWithToken(token: string) {
    const me = await apiRequest<User>("/auth/me", { token });
    onAuth(me, token);
  }

  async function runDongle() {
    if (!pending) return;

    setLoading(true);
    setError("");

    try {
      const result =
        pending.step === "usb_enroll"
          ? await registerUSB(pending.token)
          : await verifyUSB(pending.token);

      if (result.step === "done") {
        await finishWithToken(result.token);
      } else {
        setPending(result);
      }
    } catch (err) {
      setError(
        errorText(
          err,
          err instanceof Error ? err.message : "Verifikasi USB gagal"
        )
      );
    } finally {
      setLoading(false);
    }
  }

  async function chooseFace() {
    if (!pending) return;

    setLoading(true);
    setError("");

    try {
      const next = await apiRequest<{
        step: "face_enroll" | "face_verify";
      }>("/auth/face/next", {
        token: pending.token,
      });

      setPending({
        step: next.step,
        token: pending.token,
      });
    } catch (err) {
      setError(errorText(err, "Face Recognition tidak dapat dimulai"));
    } finally {
      setLoading(false);
    }
  }

  async function chooseFingerprint() {
    if (!pending) return;

    setLoading(true);
    setError("");

    try {
      const result = await useWindowsHello(pending.token);

      if (result.step === "done") {
        await finishWithToken(result.token);
      } else {
        setPending(result);
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : errorText(err, "Verifikasi Windows Hello gagal")
      );
    } finally {
      setLoading(false);
    }
  }

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();

    setLoading(true);
    setError("");

    const fd = new FormData(e.currentTarget);
    const username = String(fd.get("username"));
    const password = String(fd.get("password"));

    if (
      !usbConnected &&
      (!allowReceiverLogin || !receiverBypassUsers.includes(username))
    ) {
      setError("401 — ACCESS RESTRICTED. Akun ini membutuhkan USB Token.");
      setLoading(false);
      return;
    }

    if (!usbConnected && register) {
      setError("Registrasi membutuhkan USB Token.");
      setLoading(false);
      return;
    }

    try {
      if (register) {
        await apiRequest<User>("/auth/register", {
          json: {
            username,
            email: String(fd.get("email")),
            password,
            public_key: `CRYP-PUB-${crypto.randomUUID()}`,
          },
        });
      }

      const login = await apiRequest<LoginStep>("/auth/login", {
        json: {
          username,
          password,
        },
      });

      if (login.step === "done") {
        await finishWithToken(login.token);
      } else {
        setPending(login);
      }
    } catch (err) {
      setError(errorText(err, register ? "Registrasi gagal" : "Login gagal"));
    } finally {
      setLoading(false);
    }
  }

  // ==================================================
  // TAMPILAN 1: USB BELUM TERPASANG
  // ==================================================
  if (!usbChecked || (!usbConnected && !allowReceiverLogin)) {
    return (
      <main className="auth-shell">
        <div className="orb orb-a" />
        <div className="orb orb-b" />
        <div className="noise" />

        <section className="auth-card glass">
          <div className="brand brand-auth">
            <span className="brand-mark">
              <Icon name="shield" size={25} />
            </span>
            <span>
              CRYP<span>TALK</span>
            </span>
          </div>

          <div className="auth-copy">
            <span className="eyebrow">
              <Icon name="lock" size={13} /> SYSTEM PROTECTION
            </span>

            <h1>
              {!usbChecked
                ? "Memeriksa perangkat..."
                : "403 — ACCESS RESTRICTED"}
            </h1>

            <p>
              {!usbChecked
                ? "Sedang memeriksa koneksi USB Token."
                : usbMonitorError ||
                  "Akses CRYPTALK ditolak. Hubungkan flashdisk untuk melanjutkan."}
            </p>
          </div>

          <div className="dongle-step">
            <div className="dongle-badge">
              <Icon name="key" size={30} />
            </div>

            <h3>USB Token Required</h3>

            <p>
              Hubungkan flashdisk ke komputer. Sistem akan mendeteksi perangkat
              secara otomatis.
            </p>

            <div className="face-status">
              {!usbChecked
                ? "○ Memeriksa USB..."
                : "○ Menunggu perangkat USB..."}

              {usbChecked && !usbConnected && (
                <button
                  className="auth-switch"
                  onClick={() => setAllowReceiverLogin(true)}
                >
                  Login akun penerima (Demo)
                </button>
              )}
            </div>
          </div>

          <div className="security-note">
            <span>
              <Icon name="shield" size={14} />
              CRYPTALK Security System
            </span>
            <span>Unauthorized access prohibited</span>
          </div>
        </section>
      </main>
    );
  }

  // ==================================================
  // TAMPILAN 2: USB TERPASANG - LOGIN / REGISTER
  // ==================================================
  return (
    <main className="auth-shell">
      <div className="orb orb-a" />
      <div className="orb orb-b" />
      <div className="noise" />

      <section className="auth-card glass">
        <div className="brand brand-auth">
          <span className="brand-mark">
            <Icon name="shield" size={25} />
          </span>
          <span>
            CRYP<span>TALK</span>
          </span>
        </div>

        <div className="auth-copy">
          <span className="eyebrow">
            <Icon name="lock" size={13} /> PRIVASI TANPA KOMPROMI
          </span>

          <h1>
            {register ? "Buat ruang aman Anda." : "Selamat datang kembali."}
          </h1>

          <p>
            {register
              ? "Identitas digital Anda dilindungi sejak pesan pertama."
              : "Masuk ke percakapan yang hanya dapat dibaca oleh Anda."}
          </p>
        </div>

        {pending && pending.step.startsWith("face_") ? (
          <FaceStep
            pending={pending}
            onDone={(t) =>
              finishWithToken(t).catch((e) =>
                setError(errorText(e, "Login gagal"))
              )
            }
            onCancel={() => setPending(null)}
          />
        ) : pending?.step === "biometric_choice" ? (
          <div className="auth-form dongle-step">
            <div className="dongle-badge">
              <Icon name="shield" size={30} />
            </div>

            <h3>Pilih verifikasi biometrik</h3>

            <p>
              Flashdisk CRYPTALK sudah terverifikasi. Pilih salah satu metode
              berikut untuk melanjutkan. Kamu tidak perlu menggunakan keduanya.
            </p>

            <button
              className="primary-btn"
              onClick={chooseFace}
              disabled={loading}
            >
              {loading ? "Memproses…" : "Face Recognition (kamera)"}{" "}
              <Icon name="chevron" size={17} />
            </button>

            <button
              className="primary-btn"
              onClick={chooseFingerprint}
              disabled={loading}
            >
              {loading ? "Memproses…" : "Fingerprint / Windows Hello"}{" "}
              <Icon name="chevron" size={17} />
            </button>

            <small>
              Windows Hello menggunakan autentikator bawaan Windows. Jika sensor
              sidik jari tersedia, Windows dapat meminta sidik jari; perangkat
              tertentu juga dapat menawarkan PIN Windows Hello.
            </small>

            {error && <div className="error-box">{error}</div>}

            <button
              className="auth-switch"
              onClick={() => {
                setPending(null);
                setError("");
              }}
            >
              Batal, kembali ke login
            </button>
          </div>
        ) : pending ? (
          <div className="auth-form dongle-step">
            <div className="dongle-badge">
              <Icon name="key" size={30} />
            </div>

            <h3>
              {pending.step === "usb_enroll"
                ? "Daftarkan flashdisk Anda"
                : "Verifikasi USB Token"}
            </h3>

            <p>
              {pending.step === "usb_enroll"
                ? "Password diterima. Colokkan flashdisk biasa ke laptop. USB Monitor Windows akan mendeteksinya dan membuat identitas keamanan CRYPTALK di dalam flashdisk."
                : "Password diterima. Colokkan flashdisk CRYPTALK yang sudah terdaftar. Sistem mendeteksi perangkat secara otomatis melalui USB Monitor Windows."}
            </p>

            <div className="face-status">
              {usbConnected
                ? "● Flashdisk terdeteksi oleh USB Monitor"
                : "○ Menunggu flashdisk CRYPTALK…"}
            </div>

            {error && <div className="error-box">{error}</div>}

            <button
              className="primary-btn"
              onClick={runDongle}
              disabled={loading}
            >
              {loading
                ? "Menunggu dongle…"
                : pending.step === "usb_enroll"
                ? "Daftarkan flashdisk"
                : "Deteksi & verifikasi flashdisk"}{" "}
              <Icon name="chevron" size={17} />
            </button>

            <button
              className="auth-switch"
              onClick={() => {
                setPending(null);
                setError("");
              }}
            >
              Batal, kembali ke login
            </button>
          </div>
        ) : (
          <form onSubmit={submit} className="auth-form">
            <label>
              Username
              <input
                name="username"
                required
                minLength={3}
                maxLength={50}
                pattern="[a-zA-Z0-9_.\-]+"
                title="Huruf, angka, titik, garis bawah, atau tanda hubung"
                placeholder="contoh: arunika"
                autoComplete="username"
              />
            </label>

            {register && (
              <label>
                Email
                <input
                  name="email"
                  type="email"
                  required
                  placeholder="nama@email.com"
                  autoComplete="email"
                />
              </label>
            )}

            <label>
              Password
              <input
                name="password"
                type="password"
                minLength={register ? 10 : 1}
                maxLength={128}
                required
                placeholder="••••••••••"
                autoComplete={register ? "new-password" : "current-password"}
              />
              {register && <small>Minimal 10 karakter.</small>}
            </label>

            {error && <div className="error-box">{error}</div>}

            <button className="primary-btn" disabled={loading}>
              {loading
                ? "Mengamankan sesi…"
                : register
                ? "Buat akun terenkripsi"
                : "Masuk dengan aman"}{" "}
              <Icon name="chevron" size={17} />
            </button>
          </form>
        )}

        {!pending && (
          <button
            className="auth-switch"
            onClick={() => {
              setRegister(!register);
              setError("");
            }}
          >
            {register
              ? "Sudah punya akun? Masuk"
              : "Belum punya akun? Daftar sekarang"}
          </button>
        )}

        <div className="security-note">
          <span>
            <Icon name="shield" size={14} /> Argon2 · USB Token · Biometrik
          </span>
          <span>Super enkripsi · Stego · Blockchain</span>
        </div>
      </section>
    </main>
  );
}

function Modal({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div className="modal glass" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <h3>{title}</h3>
          <button onClick={onClose} aria-label="Tutup">
            <Icon name="x" />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

/** Pesan gambar: citra PNG berisi pesan rahasia tersembunyi (LSB), terenkripsi berlapis. */

function StegoBubble({
  msg,
  userId,
  token,
  notify,
}: {
  msg: Message;
  userId: number;
  token: string;
  notify: (t: string) => void;
}) {
  const [url, setUrl] = useState("");
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [showPreview, setShowPreview] = useState(false);

  useEffect(() => {
    let revoked = false;
    let objectUrl = "";

    apiBlob(`/files/${msg.file_id}/download`, token)
      .then((blob) => {
        if (revoked) return;
        objectUrl = URL.createObjectURL(blob);
        setUrl(objectUrl);
      })
      .catch(() => {});

    return () => {
      revoked = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [msg.file_id, token]);

  async function reveal() {
    setBusy(true);
    try {
      const blob = await (await fetch(url)).blob();
      const payload = await stegoExtract(blob);

      setSecret(
        await unpackStegoSecret(
          userId,
          msg.conversation_id,
          msg.sender_id,
          payload
        )
      );
    } catch (err) {
      notify(
        err instanceof Error && err.message.includes("tersembunyi")
          ? err.message
          : "Gagal membuka pesan rahasia — kunci percakapan salah atau gambar berubah"
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stego-bubble">
      {url ? (
        <img
          src={url}
          alt="Gambar terkirim"
          onClick={() => setShowPreview(true)}
          title="Klik untuk memperbesar"
        />
      ) : (
        <div className="stego-skeleton">Memuat gambar…</div>
      )}

      {secret ? (
        <p className="stego-secret">
          <Icon name="lock" size={12} /> {secret}
        </p>
      ) : (
        <button
          type="button"
          className="demo-btn stego-btn"
          onClick={reveal}
          disabled={!url || busy}
        >
          <Icon name="image" size={15} />{" "}
          {busy ? "Mengekstrak…" : "Ekstrak pesan rahasia"}
        </button>
      )}

      {showPreview && url && (
        <div className="image-preview" onClick={() => setShowPreview(false)}>
          <button
            type="button"
            className="image-preview-close"
            onClick={() => setShowPreview(false)}
            aria-label="Tutup preview"
          >
            &times;
          </button>

          <img
            src={url}
            alt="Preview gambar"
            onClick={(e) => e.stopPropagation()}
          />
        </div>
      )}
    </div>
  );
}

export default function App() {
  const [user, setUser] = useState<User | null>(() => {
    try {
      return JSON.parse(localStorage.getItem("cryptalk_user") || "null");
    } catch {
      return null;
    }
  });
  const [token, setToken] = useState(
    () => localStorage.getItem("cryptalk_token") || ""
  );
  const isDevUsbBypassUser =
    import.meta.env.DEV &&
    ["receiver_demo", "receiver_demo2"].includes(user?.username ?? "");
  const [view, setView] = useState<View>("messages");
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [activeId, setActiveId] = useState<number | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [plain, setPlain] = useState<Record<number, string>>({});
  const [failed, setFailed] = useState<Set<number>>(new Set());
  const [keyVersion, setKeyVersion] = useState(0);
  const [files, setFiles] = useState<StoredFile[]>([]);
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [chain, setChain] = useState<Chain>({
    valid: true,
    block_count: 0,
    blocks: [],
  });
  const [online, setOnline] = useState<boolean | null>(null);
  const [search, setSearch] = useState("");
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [pendingChatFile, setPendingChatFile] = useState<File | null>(null);
  const [mobileNav, setMobileNav] = useState(false);
  const [newConversation, setNewConversation] = useState(false);
  const [keyModal, setKeyModal] = useState(false);
  const [toast, setToast] = useState("");
  const [uploading, setUploading] = useState(false);
  const [deletingFileId, setDeletingFileId] = useState<number | null>(null);
  const [downloadingFileId, setDownloadingFileId] = useState<number | null>(
    null
  );
  const [stegoModal, setStegoModal] = useState(false);
  const [stegoBusy, setStegoBusy] = useState(false);
  const [assetCheck, setAssetCheck] = useState<AssetCheck | null>(null);
  const assetInput = useRef<HTMLInputElement>(null);
  const chatFileInput = useRef<HTMLInputElement>(null);
  const vaultFileInput = useRef<HTMLInputElement>(null);
  const messageEnd = useRef<HTMLDivElement>(null);
  const messageList = useRef<HTMLDivElement>(null);

  const activeConversation = conversations.find((x) => x.id === activeId);
  const hasSecret = !!(
    user &&
    activeId &&
    hasConversationSecret(user.id, activeId)
  );
  void keyVersion; // render ulang setelah kunci percakapan disimpan
  const filteredConversations = conversations.filter((x) =>
    (x.title || "Percakapan baru").toLowerCase().includes(search.toLowerCase())
  );

  function notify(text: string) {
    setToast(text);
    window.setTimeout(() => setToast(""), 3200);
  }

  function signIn(nextUser: User, nextToken: string) {
    setUser(nextUser);
    setToken(nextToken);
    localStorage.setItem("cryptalk_user", JSON.stringify(nextUser));
    localStorage.setItem("cryptalk_token", nextToken);
  }

  function logout() {
    localStorage.removeItem("cryptalk_user");
    localStorage.removeItem("cryptalk_token");
    setUser(null);
    setToken("");
    setConversations([]);
    setActiveId(null);
    setMessages([]);
    setFiles([]);
    setLogs([]);
    setView("messages");
  }

  // USB wajib aktif selama sesi akun biasa.
  // Akun receiver_demo tidak memerlukan heartbeat USB.
  useEffect(() => {
    if (!user || !token || isDevUsbBypassUser) return;

    let stopped = false;

    const beat = async () => {
      try {
        await sendUSBHeartbeat(token);
      } catch {
        if (!stopped) logout();
      }
    };

    void beat();

    const timer = window.setInterval(beat, 2000);

    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [user?.id, token, isDevUsbBypassUser]);

  /** Request terautentikasi; token kedaluwarsa (401) otomatis mengeluarkan pengguna. */
  async function api<T>(
    path: string,
    options: Parameters<typeof apiRequest>[1] = {}
  ) {
    try {
      return await apiRequest<T>(path, { ...options, token });
    } catch (err) {
      if (
        err instanceof ApiError &&
        (err.status === 401 || err.status === 423)
      ) {
        logout();
        notify("Sesi berakhir, silakan masuk kembali");
      }
      throw err;
    }
  }

  /* Muat data awal + validasi token lewat /auth/me */
  useEffect(() => {
    if (!user || !token) return;

    if (!isDevUsbBypassUser) {
      sendUSBHeartbeat(token).catch(() => logout());
    }

    Promise.all([
      api<User>("/auth/me"),
      api<Conversation[]>("/conversations"),
      api<StoredFile[]>("/files"),
      api<AuditLog[]>("/audit/logs"),
      api<Chain>("/audit/chain"),
    ])
      .then(([me, c, f, l, ch]) => {
        setUser(me);
        localStorage.setItem("cryptalk_user", JSON.stringify(me));
        setConversations(c);
        setActiveId((current) => current ?? c[0]?.id ?? null);
        setFiles(f);
        setLogs(l);
        setChain(ch);
      })
      .catch((err) => {
        if (!(err instanceof ApiError && err.status === 401))
          notify(errorText(err, "Data gagal dimuat"));
      });
  }, [user?.id, token, isDevUsbBypassUser]);

  /* Segarkan berkas / audit setiap membuka halamannya */
  useEffect(() => {
    if (!user) return;
    if (view === "files")
      api<StoredFile[]>("/files")
        .then(setFiles)
        .catch(() => {});
    if (view === "audit") {
      api<AuditLog[]>("/audit/logs")
        .then(setLogs)
        .catch(() => {});
      api<Chain>("/audit/chain")
        .then(setChain)
        .catch(() => {});
    }
    if (view === "settings") {
      fetch(`${API_URL}/health`)
        .then((r) => setOnline(r.ok))
        .catch(() => setOnline(false));
    }
  }, [view]);

  /* Muat pesan percakapan aktif (ciphertext) lalu polling tiap beberapa detik */
  useEffect(() => {
    setMessages([]);
    setPlain({});
    setFailed(new Set());
    if (!user || !activeId) return;
    let cancelled = false;
    const load = (initial: boolean) =>
      api<Message[]>(`/conversations/${activeId}/messages`)
        .then((next) => {
          if (cancelled) return;
          setMessages((prev) =>
            prev.length === next.length &&
            prev[prev.length - 1]?.id === next[next.length - 1]?.id
              ? prev
              : next
          );
        })
        .catch(() => initial && !cancelled && notify("Pesan gagal dimuat"));
    load(true);
    const timer = window.setInterval(() => load(false), POLL_INTERVAL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeId, user?.id, token]);

  /* Dekripsi di perangkat: server hanya menyimpan ciphertext */
  useEffect(() => {
    if (!user || !activeId) return;
    let cancelled = false;
    (async () => {
      const nextPlain: Record<number, string> = {};
      const nextFailed = new Set<number>();
      if (hasConversationSecret(user.id, activeId)) {
        for (const msg of messages) {
          if (msg.kind === "stego" || msg.kind === "file") continue;
          try {
            nextPlain[msg.id] = await decryptMessage(user.id, msg);
          } catch {
            nextFailed.add(msg.id);
          }
        }
      }
      if (!cancelled) {
        setPlain(nextPlain);
        setFailed(nextFailed);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [messages, activeId, keyVersion, user?.id]);

  useEffect(() => {
    const container = messageList.current;
    if (!container) return;

    container.scrollTo({
      top: container.scrollHeight,
      behavior: "smooth",
    });
  }, [messages.length, plain, activeId]);

  async function sendMessage(e: FormEvent) {
    e.preventDefault();
    const text = draft.trim();
    if (!text || !activeId || !user || sending) return;
    setSending(true);
    try {
      // Pertahankan validasi kunci percakapan dari versi FIXED sebelum mengenkripsi pesan.
      if (!hasConversationSecret(user.id, activeId)) {
        throw new Error(
          "Kunci percakapan belum diatur. Masukkan kunci percakapan terlebih dahulu."
        );
      }
      const payload = await encryptMessage(user.id, activeId, text);
      const saved = await api<Message>(`/conversations/${activeId}/messages`, {
        json: payload,
      });
      setMessages((items) =>
        items.some((m) => m.id === saved.id) ? items : [...items, saved]
      );
      setDraft("");
    } catch (err) {
      notify(errorText(err, "Pesan gagal dikirim"));
    } finally {
      setSending(false);
    }
  }

  async function createConversation(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!user) return;
    const fd = new FormData(e.currentTarget);
    const title = String(fd.get("title")).trim();
    const secret = String(fd.get("secret"));
    const memberIds = String(fd.get("members"))
      .split(",")
      .map((x) => Number(x.trim()))
      .filter((n) => Number.isInteger(n) && n > 0);
    if (!memberIds.length) return notify("Masukkan minimal satu ID anggota");
    try {
      const item = await api<Conversation>("/conversations", {
        json: { title, member_ids: memberIds },
      });
      saveConversationSecret(user.id, item.id, secret);
      setKeyVersion((v) => v + 1);
      setConversations((x) => [item, ...x]);
      setActiveId(item.id);
      setNewConversation(false);
      setView("messages");
      notify("Percakapan aman dibuat. Bagikan kunci percakapan ke anggota.");
    } catch (err) {
      notify(errorText(err, "Gagal membuat percakapan"));
    }
  }

  function submitConversationKey(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!user || !activeId) return;
    const secret = String(new FormData(e.currentTarget).get("secret"));
    saveConversationSecret(user.id, activeId, secret);
    setKeyVersion((v) => v + 1);
    setKeyModal(false);
    notify("Kunci percakapan disimpan di perangkat ini");
  }

  async function sendStego(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!user || !activeId) return;
    const fd = new FormData(e.currentTarget);
    const cover = fd.get("cover");
    const secretText = String(fd.get("secret") || "").trim();
    if (!(cover instanceof File) || !cover.size)
      return notify("Pilih gambar sampul");
    if (!secretText) return notify("Tulis pesan rahasia");
    setStegoBusy(true);
    try {
      const payload = await packStegoSecret(user.id, activeId, secretText); // super enkripsi dulu
      const png = await stegoEmbed(cover, payload); // lalu sembunyikan di piksel gambar
      const body = new FormData();
      body.append("file", png, `stego-${Date.now()}.png`);
      body.append("kind", "stego");
      body.append("conversation_id", String(activeId));
      const uploaded = await api<{ id: number }>("/files/upload", { body });
      const saved = await api<Message>(`/conversations/${activeId}/messages`, {
        json: { kind: "stego", file_id: uploaded.id },
      });
      setMessages((items) =>
        items.some((m) => m.id === saved.id) ? items : [...items, saved]
      );
      setStegoModal(false);
      notify("Gambar dengan pesan tersembunyi terkirim");
    } catch (err) {
      notify(
        err instanceof Error && !(err instanceof ApiError)
          ? err.message
          : errorText(err, "Gagal mengirim gambar")
      );
    } finally {
      setStegoBusy(false);
    }
  }

  async function checkAsset(file?: File) {
    if (!file) return;
    try {
      const body = new FormData();
      body.append("file", file);
      setAssetCheck(await api<AssetCheck>("/audit/verify-asset", { body }));
    } catch (err) {
      notify(errorText(err, "Verifikasi aset gagal"));
    }
  }

  function selectChatFile(file?: File) {
    if (!file) return;

    if (file.size > MAX_FILE_SIZE) {
      notify("Ukuran file maksimal 20 MB");
      return;
    }

    if (!user || !activeId) return;

    if (!hasConversationSecret(user.id, activeId)) {
      notify("Atur kunci percakapan terlebih dahulu");
      return;
    }

    setPendingChatFile(file);
  }

  // Mengirim file terenkripsi ke percakapan aktif.
  async function sendChatFile(file?: File) {
    if (!file || !user || !activeId) return;
    if (file.size > MAX_FILE_SIZE) return notify("Ukuran file maksimal 20 MB");
    if (!hasConversationSecret(user.id, activeId)) {
      return notify("Atur kunci percakapan terlebih dahulu");
    }

    setUploading(true);

    try {
      const encrypted = await encryptConversationFile(user.id, activeId, file);

      const body = new FormData();
      body.append("file", encrypted, file.name);
      body.append("kind", "file");
      body.append("conversation_id", String(activeId));

      const uploaded = await api<{ id: number }>("/files/upload", { body });

      const saved = await api<Message>(`/conversations/${activeId}/messages`, {
        json: { kind: "file", file_id: uploaded.id },
      });

      setMessages((items) =>
        items.some((m) => m.id === saved.id) ? items : [...items, saved]
      );

      setPendingChatFile(null);
      notify("File terenkripsi berhasil dikirim ke percakapan");
    } catch (err) {
      notify(errorText(err, "Gagal mengirim file"));
    } finally {
      setUploading(false);
    }
  }

  // Mengunduh file dari chat lalu mendekripsinya di perangkat penerima.
  async function downloadChatFile(msg: Message) {
    if (!user || !msg.file_id) return;

    if (!hasConversationSecret(user.id, msg.conversation_id)) {
      return notify("Atur kunci percakapan terlebih dahulu");
    }

    try {
      setUploading(true);

      // Ambil file terenkripsi dari server.
      const encryptedBlob = await apiBlob(
        `/files/${msg.file_id}/download`,
        token
      );

      const encryptedBytes = new Uint8Array(await encryptedBlob.arrayBuffer());

      // Dekripsi menggunakan kunci percakapan dan ID pengirim.
      const decryptedBytes = await decryptConversationFile(
        user.id,
        msg.conversation_id,
        msg.sender_id,
        encryptedBytes
      );

      // Buat file asli untuk diunduh.
      const blob = new Blob([decryptedBytes]);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");

      link.href = url;
      link.download = msg.file_name || "file";
      document.body.appendChild(link);
      link.click();
      link.remove();

      window.setTimeout(() => URL.revokeObjectURL(url), 1000);

      notify("File berhasil didekripsi dan diunduh");
    } catch (err) {
      notify(errorText(err, "Gagal membuka file. Periksa kunci percakapan."));
    } finally {
      setUploading(false);
    }
  }

  // Menyimpan file pribadi ke Berkas Aman.
  async function uploadVaultFile(file?: File) {
    if (!file) return;

    if (file.size > MAX_FILE_SIZE) {
      return notify("Ukuran file maksimal 20 MB");
    }

    setUploading(true);

    try {
      // 1. Hitung SHA-256 dari file asli sebelum dienkripsi
      const originalBytes = await file.arrayBuffer();
      const hashBuffer = await crypto.subtle.digest("SHA-256", originalBytes);

      const originalSha256 = Array.from(new Uint8Array(hashBuffer))
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("");

      // 2. Enkripsi file untuk disimpan di server
      const encrypted = await encryptFile(file);

      // 3. Kirim ciphertext dan hash file asli
      const body = new FormData();
      body.append("file", encrypted, `${file.name}.cryptalk`);
      body.append("original_sha256", originalSha256);

      await api("/files/upload", { body });

      setFiles(await api<StoredFile[]>("/files"));

      notify("File dienkripsi dan hash aslinya tercatat di blockchain");
    } catch (err) {
      notify(errorText(err, "Unggah file gagal"));
    } finally {
      setUploading(false);
    }
  }

  // Menghapus file pribadi dari Berkas Aman.
  async function deleteVaultFile(file: StoredFile) {
    const confirmed = window.confirm(
      `Yakin ingin menghapus "${file.original_name}" dari Berkas Aman?`
    );

    if (!confirmed) return;

    setDeletingFileId(file.id);

    try {
      await api(`/files/${file.id}`, {
        method: "DELETE",
      });

      setFiles((items) => items.filter((item) => item.id !== file.id));

      notify("Berkas pribadi berhasil dihapus");
    } catch (err) {
      notify(errorText(err, "Gagal menghapus berkas"));
    } finally {
      setDeletingFileId(null);
    }
  }

  async function downloadVaultFile(file: StoredFile) {
    if (!token) {
      notify("Sesi login tidak ditemukan. Silakan login kembali.");
      return;
    }

    setDownloadingFileId(file.id);

    try {
      // Ambil file terenkripsi dari server.
      const encryptedBlob = await apiBlob(`/files/${file.id}/download`, token);

      // Ubah Blob menjadi Uint8Array.
      const encryptedBytes = new Uint8Array(await encryptedBlob.arrayBuffer());

      // Dekripsi menggunakan kunci perangkat.
      const decryptedBytes = await decryptFileBytes(encryptedBytes);

      // Buat salinan dengan ArrayBuffer agar kompatibel dengan Blob.
      const outputBuffer = new ArrayBuffer(decryptedBytes.byteLength);
      new Uint8Array(outputBuffer).set(decryptedBytes);

      const decryptedBlob = new Blob([outputBuffer], {
        type: "application/octet-stream",
      });

      // Unduh dengan nama file aslinya.
      const url = URL.createObjectURL(decryptedBlob);
      const link = document.createElement("a");

      link.href = url;
      link.download = file.original_name;

      document.body.appendChild(link);
      link.click();
      link.remove();

      window.setTimeout(() => URL.revokeObjectURL(url), 1000);

      notify("Berkas berhasil diunduh dan didekripsi");
    } catch (err) {
      notify(
        errorText(
          err,
          "Gagal mengunduh atau mendekripsi berkas. Periksa kunci perangkat."
        )
      );
    } finally {
      setDownloadingFileId(null);
    }
  }

  if (!user) return <AuthScreen onAuth={signIn} />;

  const navItems: Array<{ id: View; label: string; icon: string }> = [
    { id: "messages", label: "Pesan", icon: "message" },
    { id: "files", label: "Berkas aman", icon: "folder" },
    { id: "audit", label: "Audit chain", icon: "activity" },
    { id: "settings", label: "Pengaturan", icon: "settings" },
  ];
  const lastBlock = chain.blocks[chain.blocks.length - 1];

  return (
    <div className="app-shell">
      <div className="orb orb-a" />
      <div className="orb orb-b" />
      <div className="noise" />
      <header className="mobile-header glass">
        <div className="brand">
          <span className="brand-mark">
            <Icon name="shield" size={20} />
          </span>
          <span>
            CRYP<span>TALK</span>
          </span>
        </div>
        <button onClick={() => setMobileNav(!mobileNav)} aria-label="Menu">
          <Icon name={mobileNav ? "x" : "menu"} />
        </button>
      </header>
      <aside className={`sidebar glass ${mobileNav ? "open" : ""}`}>
        <div className="brand">
          <span className="brand-mark">
            <Icon name="shield" size={22} />
          </span>
          <span>
            CRYP<span>TALK</span>
          </span>
        </div>
        <div className="secure-pill">
          <i /> Koneksi terenkripsi
        </div>
        <nav>
          <p className="nav-label">RUANG KERJA</p>
          {navItems.map((item) => (
            <button
              key={item.id}
              className={view === item.id ? "active" : ""}
              onClick={() => {
                setView(item.id);
                setMobileNav(false);
              }}
            >
              <Icon name={item.icon} />
              <span>{item.label}</span>
              {item.id === "messages" && <b>{conversations.length}</b>}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="mini-profile">
            <span className="avatar">{initials(user.username)}</span>
            <div>
              <strong>@{user.username}</strong>
              <small>ID pengguna: {user.id}</small>
            </div>
            <button onClick={logout} aria-label="Keluar">
              <Icon name="logout" size={18} />
            </button>
          </div>
        </div>
      </aside>

      <main className="main-content">
        {view === "messages" && (
          <div className="messenger glass">
            <section
              className={`conversation-list ${activeId ? "has-active" : ""}`}
            >
              <div className="panel-title">
                <div>
                  <span className="eyebrow">PESAN TERENKRIPSI</span>
                  <h1>Inbox</h1>
                </div>
                <button
                  className="icon-btn accent"
                  onClick={() => setNewConversation(true)}
                  title="Percakapan baru"
                >
                  <Icon name="plus" />
                </button>
              </div>
              <label className="search-box">
                <Icon name="search" size={18} />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Cari percakapan…"
                />
              </label>
              <div className="conversation-scroll">
                {filteredConversations.length === 0 && (
                  <p className="empty-list-note">
                    {conversations.length === 0
                      ? "Belum ada percakapan. Tekan + untuk memulai."
                      : "Tidak ada percakapan yang cocok."}
                  </p>
                )}
                {filteredConversations.map((item, index) => {
                  const keyed = hasConversationSecret(user.id, item.id);
                  return (
                    <button
                      key={item.id}
                      onClick={() => setActiveId(item.id)}
                      className={`conversation-row ${
                        activeId === item.id ? "selected" : ""
                      }`}
                    >
                      <span className={`avatar avatar-${index % 4}`}>
                        {initials(item.title || "P")}
                      </span>
                      <span className="conversation-copy">
                        <span>
                          <strong>{item.title || "Percakapan baru"}</strong>
                          <time>{formatTime(item.created_at)}</time>
                        </span>
                        <small>
                          {keyed
                            ? "Kunci tersimpan di perangkat"
                            : "Kunci percakapan belum diatur"}
                        </small>
                      </span>
                      {!keyed && <i className="unread-dot" />}
                    </button>
                  );
                })}
              </div>
            </section>
            <section className={`chat-panel ${!activeId ? "empty" : ""}`}>
              {activeConversation ? (
                <>
                  <header className="chat-head">
                    <button
                      className="back-mobile"
                      onClick={() => setActiveId(null)}
                    >
                      <Icon name="chevron" />
                    </button>
                    <span className="avatar avatar-1">
                      {initials(activeConversation.title || "P")}
                    </span>
                    <div>
                      <h2>{activeConversation.title || "Percakapan baru"}</h2>
                      <p>
                        <i /> Super enkripsi: Vigenère + Transposisi +
                        AES-256-GCM
                      </p>
                    </div>
                    <button
                      className="icon-btn"
                      onClick={() => setKeyModal(true)}
                      title="Kunci percakapan"
                    >
                      <Icon name="lock" />
                    </button>
                  </header>
                  <div className="message-area" ref={messageList}>
                    <div className="encryption-banner">
                      <Icon name="lock" size={14} /> Pesan disuper-enkripsi di
                      perangkat Anda dan dienkripsi lagi di basis data. Server
                      hanya menyimpan ciphertext.
                    </div>
                    {!hasSecret && (
                      <div className="empty-chat">
                        <span>
                          <Icon name="lock" size={28} />
                        </span>
                        <h3>Masukkan kunci percakapan</h3>
                        <p>
                          Kunci ini dibagikan oleh anggota percakapan di luar
                          aplikasi dan tidak pernah dikirim ke server.
                        </p>
                        <button
                          className="primary-btn compact"
                          onClick={() => setKeyModal(true)}
                        >
                          <Icon name="lock" size={16} /> Atur kunci
                        </button>
                      </div>
                    )}

                    {hasSecret && messages.length === 0 && (
                      <div className="empty-chat">
                        <span>
                          <Icon name="shield" size={28} />
                        </span>
                        <h3>Mulai percakapan aman</h3>
                        <p>
                          Pesan akan dienkripsi di perangkat Anda sebelum
                          dikirim.
                        </p>
                      </div>
                    )}

                    {hasSecret && messages.length > 0 && (
                      <>
                        {messages.map((msg, i) => {
                          const mine = msg.sender_id === user.id;
                          const prev = messages[i - 1];

                          const newDay =
                            !prev ||
                            new Date(prev.created_at).toDateString() !==
                              new Date(msg.created_at).toDateString();

                          const text = plain[msg.id];

                          return (
                            <div key={msg.id}>
                              {newDay && (
                                <div className="date-separator">
                                  <span>
                                    {new Date(
                                      msg.created_at
                                    ).toLocaleDateString("id-ID", {
                                      day: "numeric",
                                      month: "long",
                                      year: "numeric",
                                    })}
                                  </span>
                                </div>
                              )}

                              <div
                                className={`message-wrap ${mine ? "mine" : ""}`}
                              >
                                <div className="message-bubble">
                                  {!mine && (
                                    <small className="sender-id">
                                      Pengguna #{msg.sender_id}
                                    </small>
                                  )}

                                  {msg.kind === "stego" ? (
                                    <StegoBubble
                                      msg={msg}
                                      userId={user.id}
                                      token={token}
                                      notify={notify}
                                    />
                                  ) : msg.kind === "file" ? (
                                    <div className="chat-file-card">
                                      <div className="chat-file-info">
                                        <Icon name="file" size={24} />
                                        <div>
                                          <strong>
                                            {msg.file_name || "Berkas terkirim"}
                                          </strong>
                                          <small>
                                            {msg.file_size != null
                                              ? formatSize(msg.file_size)
                                              : "Ukuran tidak diketahui"}
                                          </small>
                                        </div>
                                      </div>

                                      <button
                                        type="button"
                                        className="demo-btn"
                                        onClick={() => downloadChatFile(msg)}
                                        disabled={uploading}
                                      >
                                        <Icon name="download" size={15} />
                                        {uploading
                                          ? "Memproses..."
                                          : "Unduh & Dekripsi"}
                                      </button>
                                    </div>
                                  ) : (
                                    <p>
                                      {text !== undefined
                                        ? text
                                        : failed.has(msg.id)
                                        ? "Pesan tidak dapat didekripsi — kunci percakapan salah atau data berubah."
                                        : "Mendekripsi…"}
                                    </p>
                                  )}

                                  <span>
                                    <Icon name="lock" size={11} />{" "}
                                    {formatTime(msg.created_at)}{" "}
                                    {mine && <Icon name="check" size={13} />}
                                  </span>
                                </div>
                              </div>
                            </div>
                          );
                        })}
                      </>
                    )}
                    <div ref={messageEnd} />
                  </div>
                  <form
                    className="composer"
                    onSubmit={(e) => {
                      e.preventDefault();

                      if (pendingChatFile) {
                        void sendChatFile(pendingChatFile);
                      } else {
                        void sendMessage(e);
                      }
                    }}
                  >
                    {pendingChatFile && (
                      <div className="composer-file-preview">
                        <div className="composer-file-details">
                          <Icon name="file" size={24} />

                          <div>
                            <strong>{pendingChatFile.name}</strong>
                            <small>
                              {formatSize(pendingChatFile.size)} · Belum dikirim
                            </small>
                          </div>
                        </div>

                        <button
                          type="button"
                          className="icon-btn"
                          title="Batalkan file"
                          onClick={() => setPendingChatFile(null)}
                          disabled={uploading}
                        >
                          <Icon name="x" size={17} />
                        </button>
                      </div>
                    )}

                    <button
                      type="button"
                      className="icon-btn"
                      title="Unggah berkas terenkripsi"
                      onClick={() => chatFileInput.current?.click()}
                    >
                      <Icon name="paperclip" />
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      title="Kirim gambar dengan pesan tersembunyi (steganografi)"
                      disabled={!hasSecret}
                      onClick={() => setStegoModal(true)}
                    >
                      <Icon name="image" />
                    </button>
                    <input
                      value={draft}
                      onChange={(e) => setDraft(e.target.value)}
                      placeholder={
                        hasSecret
                          ? "Tulis pesan aman…"
                          : "Atur kunci percakapan lebih dulu"
                      }
                      disabled={!hasSecret}
                    />
                    <span className="composer-lock">
                      <Icon name="lock" size={13} />
                    </span>
                    <button
                      className="send-btn"
                      disabled={
                        !hasSecret ||
                        sending ||
                        uploading ||
                        (!draft.trim() && !pendingChatFile)
                      }
                    >
                      <Icon name="send" size={19} />
                    </button>
                  </form>
                </>
              ) : (
                <div className="empty-state">
                  <span>
                    <Icon name="message" size={34} />
                  </span>
                  <h2>Pilih percakapan</h2>
                  <p>
                    Pesan Anda dienkripsi sebelum meninggalkan perangkat ini.
                  </p>
                </div>
              )}
            </section>
          </div>
        )}

        {view === "files" && (
          <section className="page-panel glass">
            <div className="page-heading">
              <div>
                <span className="eyebrow">PENYIMPANAN PRIBADI</span>
                <h1>Berkas aman</h1>
                <p>
                  Semua berkas dienkripsi di perangkat sebelum diunggah ke
                  server.
                </p>
              </div>
              <button
                className="primary-btn compact"
                onClick={() => vaultFileInput.current?.click()}
                disabled={uploading}
              >
                <Icon name="upload" size={17} />{" "}
                {uploading ? "Mengenkripsi…" : "Unggah berkas"}
              </button>
            </div>
            <div className="stat-grid">
              <div className="stat-card">
                <span>
                  <Icon name="folder" />
                </span>
                <div>
                  <small>Total berkas</small>
                  <strong>{files.length}</strong>
                </div>
              </div>
              <div className="stat-card">
                <span>
                  <Icon name="shield" />
                </span>
                <div>
                  <small>Status proteksi</small>
                  <strong>Aktif</strong>
                </div>
              </div>
              <div className="stat-card">
                <span>
                  <Icon name="lock" />
                </span>
                <div>
                  <small>Algoritma utama</small>
                  <strong>AES-256</strong>
                </div>
              </div>
            </div>
            <div className="table-card">
              <div className="table-head">
                <strong>Berkas terbaru</strong>
                <span>Maksimal 20 MB per berkas</span>
              </div>
              {files.length === 0 && (
                <p className="empty-list-note">Belum ada berkas terunggah.</p>
              )}
              {files.map((file) => (
                <div className="file-row" key={file.id}>
                  <span className="file-icon">
                    <Icon name="file" />
                  </span>

                  <div>
                    <strong>{file.original_name}</strong>
                    <small>{file.algorithm || FILE_ALGORITHM}</small>
                  </div>

                  <span className="file-size">
                    {formatSize(file.size_bytes)}
                  </span>

                  <time>{formatTime(file.created_at)}</time>

                  <span className="status-tag">
                    <Icon name="check" size={13} /> Terenkripsi
                  </span>

                  <div className="file-actions">
                    <button
                      type="button"
                      className="icon-btn file-download-btn"
                      title="Unduh dan dekripsi berkas"
                      aria-label={`Unduh dan dekripsi ${file.original_name}`}
                      onClick={() => void downloadVaultFile(file)}
                      disabled={downloadingFileId === file.id}
                    >
                      <Icon name="download" size={17} />
                    </button>

                    <button
                      type="button"
                      className="icon-btn file-delete-btn"
                      title="Hapus berkas"
                      aria-label={`Hapus ${file.original_name}`}
                      onClick={() => void deleteVaultFile(file)}
                      disabled={uploading || deletingFileId === file.id}
                    >
                      <Icon name="trash" size={17} />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}

        {view === "audit" && (
          <section className="page-panel glass">
            <div className="page-heading">
              <div>
                <span className="eyebrow">TRANSPARANSI KEAMANAN</span>
                <h1>Audit chain</h1>
                <p>
                  Jejak aktivitas dengan rantai hash untuk mendeteksi perubahan
                  data.
                </p>
              </div>
              <div className={`chain-status ${chain.valid ? "" : "invalid"}`}>
                <span>
                  <Icon name={chain.valid ? "check" : "x"} />
                </span>
                <div>
                  <small>Integritas rantai</small>
                  <strong>
                    {chain.valid ? "Terverifikasi" : "Bermasalah"}
                  </strong>
                </div>
              </div>
            </div>
            <div className="audit-summary">
              <div>
                <span className="pulse-ring">
                  <Icon name="activity" />
                </span>
                <div>
                  <small>BLOCK TERAKHIR · {chain.block_count} BLOK</small>
                  <strong>#{lastBlock ? lastBlock.index : "—"}</strong>
                  {lastBlock && (
                    <small title={lastBlock.block_hash}>
                      {lastBlock.block_hash.slice(0, 20)}…
                    </small>
                  )}
                </div>
              </div>
              <p>
                Aktivitas dan aset penting (hash berkas &amp; citra stego)
                ditambang dengan proof-of-work lalu ditautkan ke blok
                sebelumnya.
              </p>
            </div>
            <div className="table-card audit-table">
              <div className="table-head">
                <strong>Verifikasi aset</strong>
                <span>
                  Cek apakah berkas/gambar identik dengan yang tercatat di
                  blockchain
                </span>
              </div>
              <div className="asset-check">
                <button
                  className="primary-btn compact"
                  onClick={() => assetInput.current?.click()}
                >
                  <Icon name="upload" size={16} /> Pilih berkas untuk
                  diverifikasi
                </button>
                {assetCheck && (
                  <div
                    className={`asset-result ${
                      assetCheck.registered ? "ok" : "bad"
                    }`}
                  >
                    <strong>
                      {assetCheck.registered
                        ? `Terdaftar di blok #${assetCheck.block_index}`
                        : "TIDAK terdaftar / isi berkas sudah berubah"}
                    </strong>
                    <small>SHA-256: {assetCheck.sha256}</small>
                  </div>
                )}
              </div>
            </div>
            <div className="table-card audit-table">
              <div className="table-head">
                <strong>Blockchain (proof-of-work)</strong>
                <span>
                  {chain.blocks.length} blok · target hash diawali{" "}
                  {"0".repeat(chain.blocks[0]?.difficulty ?? 3)}
                  {!chain.valid && chain.broken_at != null
                    ? ` · rantai putus di blok #${chain.broken_at}`
                    : ""}
                </span>
              </div>
              {[...chain.blocks]
                .reverse()
                .slice(0, 30)
                .map((b) => (
                  <div className="log-row" key={b.index}>
                    <span className="log-node">
                      <i />
                    </span>
                    <div>
                      <strong>
                        Blok #{b.index} ·{" "}
                        {b.block_type === "ASSET" ? "ASET" : "AUDIT"}
                      </strong>
                      <small title={b.block_hash}>
                        hash {b.block_hash.slice(0, 24)}… · prev{" "}
                        {b.previous_hash.slice(0, 10)}… · nonce {b.nonce}
                      </small>
                    </div>
                    <span className="hash-chip">
                      {b.block_type === "ASSET" ? "ASSET" : "LOG"}
                    </span>
                  </div>
                ))}
            </div>
            <div className="table-card audit-table">
              <div className="table-head">
                <strong>Aktivitas terkini</strong>
                <span>100 log terakhir</span>
              </div>
              {logs.length === 0 && (
                <p className="empty-list-note">Belum ada aktivitas tercatat.</p>
              )}
              {logs.map((log) => (
                <div className="log-row" key={log.id}>
                  <span className="log-node">
                    <i />
                  </span>
                  <div>
                    <strong>{log.action.replace(/_/g, " ")}</strong>
                    <small>{log.details || "Tidak ada detail tambahan"}</small>
                  </div>
                  <time>
                    {new Date(log.created_at).toLocaleString("id-ID", {
                      dateStyle: "medium",
                      timeStyle: "short",
                    })}
                  </time>
                  <span className="hash-chip">
                    #{String(log.id).padStart(4, "0")}
                  </span>
                </div>
              ))}
            </div>
          </section>
        )}

        {view === "settings" && (
          <section className="page-panel glass">
            <div className="page-heading">
              <div>
                <span className="eyebrow">IDENTITAS & PERANGKAT</span>
                <h1>Pengaturan</h1>
                <p>Kelola identitas dan koneksi aplikasi Anda.</p>
              </div>
            </div>
            <div className="settings-grid">
              <div className="settings-card profile-card">
                <span className="avatar large">{initials(user.username)}</span>
                <div>
                  <h3>@{user.username}</h3>
                  <p>{user.email}</p>
                  <span className="status-tag">
                    <Icon name="check" size={13} /> Identitas aktif
                  </span>
                </div>
              </div>
              <div className="settings-card">
                <div className="setting-icon">
                  <Icon name="message" />
                </div>
                <div>
                  <small>ID PENGGUNA</small>
                  <h3>{user.id}</h3>
                  <p>
                    Berikan ID ini kepada orang yang ingin membuat percakapan
                    dengan Anda.
                  </p>
                </div>
                <button
                  className="icon-btn"
                  onClick={() => {
                    navigator.clipboard.writeText(String(user.id));
                    notify("ID pengguna disalin");
                  }}
                >
                  <Icon name="copy" size={18} />
                </button>
              </div>
              <div className="settings-card">
                <div className="setting-icon">
                  <Icon name="lock" />
                </div>
                <div>
                  <small>KUNCI PUBLIK</small>
                  <h3>
                    {user.public_key
                      ? `${user.public_key.slice(0, 22)}…`
                      : "Belum ditambahkan"}
                  </h3>
                  <p>
                    Kunci privat dan kunci percakapan tidak pernah dikirim ke
                    server.
                  </p>
                </div>
                <button
                  className="icon-btn"
                  onClick={() => {
                    navigator.clipboard.writeText(user.public_key || "");
                    notify("Kunci publik disalin");
                  }}
                >
                  <Icon name="copy" size={18} />
                </button>
              </div>
              <div className="settings-card full">
                <div className="setting-icon">
                  <Icon name="activity" />
                </div>
                <div>
                  <small>ENDPOINT API</small>
                  <h3>{API_URL}</h3>
                  <p>
                    {online === null
                      ? "Memeriksa koneksi…"
                      : online
                      ? "Terhubung ke CRYPTALK API."
                      : "API tidak dapat dijangkau."}
                  </p>
                </div>
                <span
                  className="online-dot"
                  style={
                    online === false
                      ? { background: "#f87171", boxShadow: "none" }
                      : undefined
                  }
                />
              </div>
            </div>
            <button className="danger-btn" onClick={logout}>
              <Icon name="logout" size={17} /> Keluar dari perangkat ini
            </button>
          </section>
        )}
      </main>

      {/* Input khusus lampiran chat */}
      <input
        ref={chatFileInput}
        type="file"
        hidden
        onChange={(e) => {
          selectChatFile(e.target.files?.[0]);
          e.currentTarget.value = "";
        }}
      />

      {/* Input khusus Berkas Aman */}
      <input
        ref={vaultFileInput}
        type="file"
        hidden
        onChange={(e) => {
          void uploadVaultFile(e.target.files?.[0]);
          e.currentTarget.value = "";
        }}
      />
      <input
        ref={assetInput}
        type="file"
        hidden
        onChange={(e) => {
          checkAsset(e.target.files?.[0]);
          e.currentTarget.value = "";
        }}
      />
      {stegoModal && activeConversation && (
        <Modal
          title="Kirim gambar rahasia"
          onClose={() => setStegoModal(false)}
        >
          <form className="modal-form" onSubmit={sendStego}>
            <label>
              Gambar sampul
              <input name="cover" type="file" accept="image/*" required />
              <small>
                Gambar tampak biasa; pesan disembunyikan di bit piksel dan
                disimpan sebagai PNG.
              </small>
            </label>
            <label>
              Pesan rahasia
              <input
                name="secret"
                required
                maxLength={500}
                autoComplete="off"
                placeholder="Teks yang disembunyikan"
              />
              <small>
                Pesan lebih dulu disuper-enkripsi (Vigenère + Transposisi +
                AES-256-GCM), baru disisipkan.
              </small>
            </label>
            <div className="modal-actions">
              <button
                type="button"
                className="demo-btn"
                onClick={() => setStegoModal(false)}
              >
                Batal
              </button>
              <button className="primary-btn compact" disabled={stegoBusy}>
                <Icon name="image" size={16} />{" "}
                {stegoBusy ? "Menyembunyikan…" : "Sembunyikan & kirim"}
              </button>
            </div>
          </form>
        </Modal>
      )}
      {newConversation && (
        <Modal
          title="Percakapan baru"
          onClose={() => setNewConversation(false)}
        >
          <form className="modal-form" onSubmit={createConversation}>
            <label>
              Nama percakapan
              <input
                name="title"
                required
                maxLength={120}
                placeholder="Contoh: Tim Produk"
              />
            </label>
            <label>
              ID anggota
              <input name="members" required placeholder="Contoh: 2, 5, 8" />
              <small>
                Pisahkan beberapa ID dengan koma. ID ada di menu Pengaturan
                masing-masing.
              </small>
            </label>
            <label>
              Kunci percakapan
              <input
                name="secret"
                required
                minLength={8}
                autoComplete="off"
                placeholder="Minimal 8 karakter"
              />
              <small>
                Bagikan kunci ini ke anggota lewat jalur lain (bukan lewat
                CRYPTALK). Server tidak pernah menerimanya.
              </small>
            </label>
            <div className="modal-actions">
              <button
                type="button"
                className="demo-btn"
                onClick={() => setNewConversation(false)}
              >
                Batal
              </button>
              <button className="primary-btn compact">
                <Icon name="lock" size={16} /> Buat aman
              </button>
            </div>
          </form>
        </Modal>
      )}
      {keyModal && activeConversation && (
        <Modal title="Kunci percakapan" onClose={() => setKeyModal(false)}>
          <form className="modal-form" onSubmit={submitConversationKey}>
            <label>
              Kunci untuk “{activeConversation.title || "Percakapan baru"}”
              <input
                name="secret"
                required
                minLength={8}
                autoComplete="off"
                placeholder="Kunci yang disepakati anggota"
              />
              <small>
                Disimpan hanya di perangkat ini. Kunci yang salah membuat pesan
                tidak bisa dibaca.
              </small>
            </label>
            <div className="modal-actions">
              <button
                type="button"
                className="demo-btn"
                onClick={() => setKeyModal(false)}
              >
                Batal
              </button>
              <button className="primary-btn compact">
                <Icon name="check" size={16} /> Simpan kunci
              </button>
            </div>
          </form>
        </Modal>
      )}
      {toast && (
        <div className="toast">
          <Icon name="check" size={17} /> {toast}
        </div>
      )}
    </div>
  );
}
