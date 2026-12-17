/**
 * Login biometrik + dongle memakai WebAuthn / FIDO2.
 * Dongle (security key USB, mis. dengan sensor sidik jari) menyimpan kunci privat; browser
 * hanya mengirim tanda tangan atas challenge dari server. `userVerification: required`
 * memaksa verifikasi biometrik/PIN pada dongle setiap login.
 */
import { apiRequest } from "./api";
import type { LoginStep } from "./types";

const fromB64u = (v: string): ArrayBuffer => {
  const b64 = v.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (v.length % 4)) % 4);
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)).buffer;
};

const toB64u = (buf: ArrayBuffer): string => {
  let s = "";
  new Uint8Array(buf).forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

export function webauthnSupported() {
  return !!(window.isSecureContext && navigator.credentials && window.PublicKeyCredential);
}

/** Daftarkan dongle (sekali per akun). Mengembalikan token akses penuh. */
export async function enrollDongle(token: string): Promise<LoginStep> {
  const opts = await apiRequest<any>("/auth/webauthn/register/options", { token, method: "POST", json: {} });
  const cred = (await navigator.credentials.create({
    publicKey: {
      ...opts,
      challenge: fromB64u(opts.challenge),
      user: { ...opts.user, id: fromB64u(opts.user.id) },
      excludeCredentials: (opts.excludeCredentials || []).map((c: any) => ({ ...c, id: fromB64u(c.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("Pendaftaran dongle dibatalkan");
  const r = cred.response as AuthenticatorAttestationResponse;
  return apiRequest<LoginStep>("/auth/webauthn/register/verify", {
    token,
    json: {
      id: cred.id,
      rawId: toB64u(cred.rawId),
      type: cred.type,
      authenticatorAttachment: (cred as any).authenticatorAttachment ?? null,
      clientExtensionResults: cred.getClientExtensionResults(),
      response: {
        clientDataJSON: toB64u(r.clientDataJSON),
        attestationObject: toB64u(r.attestationObject),
        transports: r.getTransports ? r.getTransports() : [],
      },
    },
  });
}

/** Login: sentuh dongle + verifikasi biometrik. Mengembalikan token akses penuh. */
export async function verifyDongle(token: string): Promise<LoginStep> {
  const opts = await apiRequest<any>("/auth/webauthn/login/options", { token, method: "POST", json: {} });
  const cred = (await navigator.credentials.get({
    publicKey: {
      ...opts,
      challenge: fromB64u(opts.challenge),
      allowCredentials: (opts.allowCredentials || []).map((c: any) => ({ ...c, id: fromB64u(c.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("Verifikasi dongle dibatalkan");
  const r = cred.response as AuthenticatorAssertionResponse;
  return apiRequest<LoginStep>("/auth/webauthn/login/verify", {
    token,
    json: {
      id: cred.id,
      rawId: toB64u(cred.rawId),
      type: cred.type,
      authenticatorAttachment: (cred as any).authenticatorAttachment ?? null,
      clientExtensionResults: cred.getClientExtensionResults(),
      response: {
        clientDataJSON: toB64u(r.clientDataJSON),
        authenticatorData: toB64u(r.authenticatorData),
        signature: toB64u(r.signature),
        userHandle: r.userHandle ? toB64u(r.userHandle) : null,
      },
    },
  });
}
