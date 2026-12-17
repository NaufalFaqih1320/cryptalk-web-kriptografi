/**
 * Seluruh enkripsi/dekripsi terjadi di browser. Backend hanya menerima
 * ciphertext, nonce, auth_tag dan nama algoritma (lihat MessageCreate di backend).
 *
 * Pesan : SUPER ENKRIPSI = Vigenere (klasik) -> Transposisi kolom (klasik) -> AES-256-GCM (modern).
 *         Kunci AES diturunkan (PBKDF2-SHA256) dari kunci percakapan yang dibagikan anggota
 *         di luar aplikasi. Tag GCM dikirim lewat `auth_tag`.
 * Gambar: pesan rahasia disuper-enkripsi lalu disembunyikan di bit LSB piksel PNG (steganografi).
 * Berkas: AES-256-CBC + HMAC-SHA256 (sesuai default `StoredFile.algorithm`),
 *         kunci diturunkan (HKDF) dari kunci perangkat yang hanya ada di browser.
 */
import type { Message } from "./types";

const enc = new TextEncoder();
const dec = new TextDecoder();
const TAG_BYTES = 16;
const PBKDF2_ITERATIONS = 200_000;

export const MESSAGE_ALGORITHM = "Vigenere+Transposisi+AES-256-GCM";
const LEGACY_MESSAGE_ALGORITHM = "AES-256-GCM"; // pesan lama: tanpa lapisan klasik
export const FILE_ALGORITHM = "AES-256-CBC + HMAC-SHA256";

export function toB64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

export function fromB64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}

const buf = (b: Uint8Array) => b as unknown as BufferSource;

/* ------------------------------ Kunci percakapan ------------------------------ */

const secretStorageKey = (userId: number, conversationId: number) =>
  `cryptalk_convkey_${userId}_${conversationId}`;

const keyCache = new Map<string, CryptoKey>();

export function hasConversationSecret(userId: number, conversationId: number) {
  return !!localStorage.getItem(secretStorageKey(userId, conversationId));
}

export function saveConversationSecret(userId: number, conversationId: number, secret: string) {
  localStorage.setItem(secretStorageKey(userId, conversationId), secret);
}

async function getConversationKey(userId: number, conversationId: number) {
  const secret = localStorage.getItem(secretStorageKey(userId, conversationId));
  if (!secret) return null;
  const cacheId = `${userId}:${conversationId}:${secret}`;
  const cached = keyCache.get(cacheId);
  if (cached) return cached;
  const material = await crypto.subtle.importKey("raw", buf(enc.encode(secret)), "PBKDF2", false, [
    "deriveKey",
  ]);
  const key = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: buf(enc.encode(`cryptalk:conversation:${conversationId}`)),
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  keyCache.set(cacheId, key);
  return key;
}


/* ------------------------- Lapisan klasik (super enkripsi) ------------------------- */
/* Bekerja pada byte (mod 256) supaya aman untuk teks Unicode/emoji. Kata kunci = kunci
   percakapan. Urutan enkripsi: Vigenere -> Transposisi kolom -> (AES-256-GCM di bawah). */

function vigenere(data: Uint8Array, keyword: string, decrypt: boolean): Uint8Array {
  const k = enc.encode(keyword);
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) {
    const shift = k[i % k.length];
    out[i] = (data[i] + (decrypt ? 256 - shift : shift)) & 0xff;
  }
  return out;
}

/** Urutan kolom = peringkat huruf kata kunci (alfabetis, seri diurutkan berdasarkan posisi). */
function columnOrder(keyword: string): number[] {
  const chars = Array.from(keyword);
  return chars
    .map((ch, i) => ({ ch, i }))
    .sort((a, b) => (a.ch < b.ch ? -1 : a.ch > b.ch ? 1 : a.i - b.i))
    .map((x) => x.i);
}

function transposeEncrypt(data: Uint8Array, keyword: string): Uint8Array {
  const order = columnOrder(keyword);
  const cols = order.length;
  const out = new Uint8Array(data.length);
  let pos = 0;
  for (const col of order) for (let i = col; i < data.length; i += cols) out[pos++] = data[i];
  return out;
}

function transposeDecrypt(data: Uint8Array, keyword: string): Uint8Array {
  const order = columnOrder(keyword);
  const cols = order.length;
  const out = new Uint8Array(data.length);
  let pos = 0;
  for (const col of order) for (let i = col; i < data.length; i += cols) out[i] = data[pos++];
  return out;
}

export function classicEncrypt(data: Uint8Array, keyword: string): Uint8Array {
  return transposeEncrypt(vigenere(data, keyword, false), keyword);
}

export function classicDecrypt(data: Uint8Array, keyword: string): Uint8Array {
  return vigenere(transposeDecrypt(data, keyword), keyword, true);
}

function getConversationSecret(userId: number, conversationId: number) {
  return localStorage.getItem(secretStorageKey(userId, conversationId));
}

// AAD mengikat ciphertext ke percakapan & pengirimnya, jadi pesan tidak bisa
// dipindahkan ke percakapan lain tanpa terdeteksi.
const aad = (conversationId: number, senderId: number) =>
  buf(enc.encode(`cryptalk:${conversationId}:${senderId}`));

export async function encryptMessage(
  userId: number,
  conversationId: number,
  plaintext: string,
) {
  const key = await getConversationKey(userId, conversationId);
  const secret = getConversationSecret(userId, conversationId);
  if (!key || !secret) throw new Error("Kunci percakapan belum diatur");
  const classical = classicEncrypt(enc.encode(plaintext), secret); // lapisan 1 & 2 (klasik)
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: buf(nonce),
        additionalData: aad(conversationId, userId),
        tagLength: TAG_BYTES * 8,
      },
      key,
      buf(classical), // lapisan 3 (modern)
    ),
  );
  return {
    ciphertext: toB64(sealed.slice(0, -TAG_BYTES)),
    nonce: toB64(nonce),
    auth_tag: toB64(sealed.slice(-TAG_BYTES)),
    algorithm: MESSAGE_ALGORITHM,
  };
}

/** Mengembalikan plaintext, atau melempar error bila kunci salah / data diubah. */
export async function decryptMessage(
  userId: number,
  message: Pick<
    Message,
    "conversation_id" | "sender_id" | "ciphertext" | "nonce" | "auth_tag" | "algorithm"
  >,
): Promise<string> {
  const key = await getConversationKey(userId, message.conversation_id);
  const secret = getConversationSecret(userId, message.conversation_id);
  if (!key || !secret) throw new Error("Kunci percakapan belum diatur");
  const body = fromB64(message.ciphertext);
  const tag = message.auth_tag ? fromB64(message.auth_tag) : new Uint8Array();
  const sealed = new Uint8Array(body.length + tag.length);
  sealed.set(body);
  sealed.set(tag, body.length);
  const plain = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: buf(fromB64(message.nonce)),
      additionalData: aad(message.conversation_id, message.sender_id),
      tagLength: TAG_BYTES * 8,
    },
    key,
    buf(sealed),
  );
  const bytes = new Uint8Array(plain);
  if (message.algorithm === LEGACY_MESSAGE_ALGORITHM) return dec.decode(bytes);
  return dec.decode(classicDecrypt(bytes, secret));
}

/* ------------------------------ Steganografi (LSB) ------------------------------ */
/* Payload (hasil super enkripsi) disembunyikan di bit paling tidak signifikan kanal R,G,B.
   Format tersembunyi: "CSTG" | panjang (4 byte, big-endian) | nonce(12) | tag(16) | ciphertext.
   Citra harus disimpan sebagai PNG (lossless); JPEG akan merusak bit tersembunyi. */

const STEGO_MAGIC = [0x43, 0x53, 0x54, 0x47]; // "CSTG"
const STEGO_HEADER = 8;
const MAX_COVER_SIDE = 1600;

async function loadPixels(blob: Blob, limitSide: boolean) {
  const bitmap = await createImageBitmap(blob);
  const scale = limitSide ? Math.min(1, MAX_COVER_SIDE / Math.max(bitmap.width, bitmap.height)) : 1;
  const width = Math.max(1, Math.round(bitmap.width * scale));
  const height = Math.max(1, Math.round(bitmap.height * scale));
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true })!;
  ctx.fillStyle = "#fff"; // buang transparansi: piksel semi-transparan akan merusak bit LSB
  ctx.fillRect(0, 0, width, height);
  ctx.drawImage(bitmap, 0, 0, width, height);
  bitmap.close();
  return { canvas, ctx, image: ctx.getImageData(0, 0, width, height) };
}

export function stegoCapacityBytes(width: number, height: number) {
  return Math.floor((width * height * 3) / 8) - STEGO_HEADER;
}

export async function stegoEmbed(cover: Blob, payload: Uint8Array): Promise<Blob> {
  const { canvas, ctx, image } = await loadPixels(cover, true);
  if (payload.length > stegoCapacityBytes(image.width, image.height)) {
    throw new Error(
      `Pesan terlalu panjang untuk gambar ini (maks ${stegoCapacityBytes(image.width, image.height)} byte). Pilih gambar lebih besar.`,
    );
  }
  const framed = new Uint8Array(STEGO_HEADER + payload.length);
  framed.set(STEGO_MAGIC);
  new DataView(framed.buffer).setUint32(4, payload.length);
  framed.set(payload, STEGO_HEADER);
  const px = image.data;
  let bit = 0;
  const totalBits = framed.length * 8;
  for (let i = 0; i < px.length && bit < totalBits; i++) {
    if (i % 4 === 3) continue; // lewati alpha
    const b = (framed[bit >> 3] >> (7 - (bit & 7))) & 1;
    px[i] = (px[i] & 0xfe) | b;
    bit++;
  }
  ctx.putImageData(image, 0, 0);
  return new Promise((resolve, reject) =>
    canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("Gagal membuat PNG"))), "image/png"),
  );
}

export async function stegoExtract(stego: Blob): Promise<Uint8Array> {
  const { image } = await loadPixels(stego, false);
  const px = image.data;
  let idx = 0;
  const readBytes = (count: number) => {
    const out = new Uint8Array(count);
    for (let n = 0; n < count * 8; n++) {
      while (idx % 4 === 3) idx++;
      out[n >> 3] |= (px[idx++] & 1) << (7 - (n & 7));
    }
    return out;
  };
  const head = readBytes(STEGO_HEADER);
  if (!STEGO_MAGIC.every((v, i) => head[i] === v))
    throw new Error("Tidak ada pesan tersembunyi pada gambar ini");
  const length = new DataView(head.buffer).getUint32(4);
  if (length > stegoCapacityBytes(image.width, image.height))
    throw new Error("Data tersembunyi rusak");
  return readBytes(length);
}

/** Teks rahasia -> super enkripsi -> byte siap disembunyikan. */
export async function packStegoSecret(userId: number, conversationId: number, text: string) {
  const sealed = await encryptMessage(userId, conversationId, text);
  const nonce = fromB64(sealed.nonce);
  const tag = fromB64(sealed.auth_tag);
  const body = fromB64(sealed.ciphertext);
  const out = new Uint8Array(nonce.length + tag.length + body.length);
  out.set(nonce);
  out.set(tag, nonce.length);
  out.set(body, nonce.length + tag.length);
  return out;
}

export async function unpackStegoSecret(
  userId: number,
  conversationId: number,
  senderId: number,
  payload: Uint8Array,
): Promise<string> {
  return decryptMessage(userId, {
    conversation_id: conversationId,
    sender_id: senderId,
    nonce: toB64(payload.slice(0, 12)),
    auth_tag: toB64(payload.slice(12, 12 + TAG_BYTES)),
    ciphertext: toB64(payload.slice(12 + TAG_BYTES)),
    algorithm: MESSAGE_ALGORITHM,
  });
}

/* --------------------------------- Berkas --------------------------------- */

function getDeviceSecret(): Uint8Array {
  let encoded = localStorage.getItem("cryptalk_device_key");
  if (!encoded) {
    encoded = toB64(crypto.getRandomValues(new Uint8Array(32)));
    localStorage.setItem("cryptalk_device_key", encoded);
  }
  return fromB64(encoded);
}

async function getFileKeys() {
  const material = await crypto.subtle.importKey("raw", buf(getDeviceSecret()), "HKDF", false, [
    "deriveKey",
  ]);
  const derive = <T extends AesDerivedKeyParams | HmacImportParams>(
    info: string,
    algorithm: T,
    usages: KeyUsage[],
  ) =>
    crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new ArrayBuffer(0), info: buf(enc.encode(info)) },
      material,
      algorithm as AesDerivedKeyParams,
      false,
      usages,
    );
  return {
    aes: await derive("cryptalk:file:aes-256-cbc", { name: "AES-CBC", length: 256 }, [
      "encrypt",
      "decrypt",
    ]),
    mac: await derive("cryptalk:file:hmac-sha256", { name: "HMAC", hash: "SHA-256", length: 256 }, [
      "sign",
      "verify",
    ]),
  };
}

/** Format keluaran: IV (16 byte) | ciphertext | HMAC-SHA256 atas (IV | ciphertext). */
export async function encryptFile(file: File): Promise<Blob> {
  const { aes, mac } = await getFileKeys();
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-CBC", iv: buf(iv) }, aes, await file.arrayBuffer()),
  );
  const authenticated = new Uint8Array(iv.length + ciphertext.length);
  authenticated.set(iv);
  authenticated.set(ciphertext, iv.length);
  const tag = new Uint8Array(await crypto.subtle.sign("HMAC", mac, buf(authenticated)));
  return new Blob([buf(authenticated), buf(tag)], { type: "application/octet-stream" });
}

export async function decryptFileBytes(data: Uint8Array): Promise<Uint8Array> {
  const { aes, mac } = await getFileKeys();
  const authenticated = data.slice(0, -32);
  const tag = data.slice(-32);
  const ok = await crypto.subtle.verify("HMAC", mac, buf(tag), buf(authenticated));
  if (!ok) throw new Error("HMAC tidak cocok: berkas berubah atau kunci salah");
  const plain = await crypto.subtle.decrypt(
    { name: "AES-CBC", iv: buf(authenticated.slice(0, 16)) },
    aes,
    buf(authenticated.slice(16)),
  );
  return new Uint8Array(plain);
}


/* ---------------------- File chat (Conversation Key) ---------------------- */

/**
 * Format file:
 * nonce (12 byte) | ciphertext + authentication tag (AES-GCM)
 *
 * Kunci diturunkan dari kunci percakapan yang sama dengan pesan teks.
 */
export async function encryptConversationFile(
  userId: number,
  conversationId: number,
  file: File,
): Promise<Blob> {
  const key = await getConversationKey(userId, conversationId);

  if (!key) {
    throw new Error("Kunci percakapan belum diatur");
  }

  const nonce = crypto.getRandomValues(new Uint8Array(12));

  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: buf(nonce),
        additionalData: aad(conversationId, userId),
        tagLength: TAG_BYTES * 8,
      },
      key,
      await file.arrayBuffer(),
    ),
  );

  const output = new Uint8Array(nonce.length + sealed.length);
  output.set(nonce, 0);
  output.set(sealed, nonce.length);

  return new Blob([buf(output)], {
    type: "application/octet-stream",
  });
}

/**
 * Mendekripsi file chat menggunakan kunci percakapan.
 * senderId harus berasal dari data pesan di server.
 */
export async function decryptConversationFile(
  userId: number,
  conversationId: number,
  senderId: number,
  data: Uint8Array,
): Promise<Uint8Array> {
  const key = await getConversationKey(userId, conversationId);

  if (!key) {
    throw new Error("Kunci percakapan belum diatur");
  }

  if (data.length < 12 + TAG_BYTES) {
    throw new Error("Data file terenkripsi tidak valid");
  }

  const nonce = data.slice(0, 12);
  const sealed = data.slice(12);

  try {
    const plain = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: buf(nonce),
        additionalData: aad(conversationId, senderId),
        tagLength: TAG_BYTES * 8,
      },
      key,
      buf(sealed),
    );

    return new Uint8Array(plain);
  } catch {
    throw new Error(
      "Dekripsi gagal. Kunci salah atau file telah berubah.",
    );
  }
}