import { apiRequest } from "./api";
import type { LoginStep } from "./types";

const fromB64u = (value: string): ArrayBuffer => {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0)).buffer;
};
const toB64u = (buffer: ArrayBuffer): string => {
  let raw = "";
  new Uint8Array(buffer).forEach((byte) => (raw += String.fromCharCode(byte)));
  return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

function credentialPayload(credential: PublicKeyCredential, mode: "register" | "login") {
  const response = credential.response;
  const base: Record<string, unknown> = {
    id: credential.id,
    rawId: toB64u(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment,
    clientExtensionResults: credential.getClientExtensionResults(),
  };
  if (mode === "register") {
    const attestation = response as AuthenticatorAttestationResponse;
    base.response = {
      clientDataJSON: toB64u(attestation.clientDataJSON),
      attestationObject: toB64u(attestation.attestationObject),
      transports: attestation.getTransports ? attestation.getTransports() : [],
    };
  } else {
    const assertion = response as AuthenticatorAssertionResponse;
    base.response = {
      clientDataJSON: toB64u(assertion.clientDataJSON),
      authenticatorData: toB64u(assertion.authenticatorData),
      signature: toB64u(assertion.signature),
      userHandle: assertion.userHandle ? toB64u(assertion.userHandle) : null,
    };
  }
  return base;
}

export async function useWindowsHello(token: string): Promise<LoginStep> {
  if (!window.isSecureContext || !navigator.credentials || !window.PublicKeyCredential) {
    throw new Error("WebAuthn tidak tersedia. Gunakan localhost atau HTTPS pada Windows.");
  }
  const result = await apiRequest<{ mode: "register" | "login"; options: any }>("/auth/fingerprint/options", {
    token, method: "POST", json: {},
  });
  const opts = result.options;
  let credential: PublicKeyCredential | null;
  if (result.mode === "register") {
    credential = await navigator.credentials.create({ publicKey: {
      ...opts,
      challenge: fromB64u(opts.challenge),
      user: { ...opts.user, id: fromB64u(opts.user.id) },
      excludeCredentials: (opts.excludeCredentials || []).map((item: any) => ({ ...item, id: fromB64u(item.id) })),
    } }) as PublicKeyCredential | null;
    if (!credential) throw new Error("Pendaftaran Windows Hello dibatalkan.");
    return apiRequest<LoginStep>("/auth/fingerprint/register/verify", {
      token, json: credentialPayload(credential, "register"),
    });
  }
  credential = await navigator.credentials.get({ publicKey: {
    ...opts,
    challenge: fromB64u(opts.challenge),
    allowCredentials: (opts.allowCredentials || []).map((item: any) => ({ ...item, id: fromB64u(item.id) })),
  } }) as PublicKeyCredential | null;
  if (!credential) throw new Error("Verifikasi Windows Hello dibatalkan.");
  return apiRequest<LoginStep>("/auth/fingerprint/login/verify", {
    token, json: credentialPayload(credential, "login"),
  });
}
