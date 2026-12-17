import { apiRequest } from "./api";
import type { LoginStep } from "./types";

const AGENT = "http://127.0.0.1:8765";

async function agent<T>(path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${AGENT}${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
    });
  } catch {
    throw new Error("USB Monitor Windows belum berjalan. Jalankan windows-usb-agent\\start_usb_monitor.bat.");
  }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "USB Monitor gagal");
  return data as T;
}

type USBStatus = { connected: boolean; token_id?: string; volume_serial?: string };
type Signed = { token_id: string; volume_serial: string; signature: string; public_key?: string };

export async function getUSBStatus() {
  return agent<USBStatus>("/status");
}

export async function registerUSB(token: string): Promise<LoginStep> {
  const challenge = await apiRequest<{ challenge: string }>("/auth/usb/register/challenge", { token, method: "POST", json: {} });
  const proof = await agent<Signed>("/provision", { challenge: challenge.challenge });
  return apiRequest<LoginStep>("/auth/usb/register/verify", { token, json: proof });
}

export async function verifyUSB(token: string): Promise<LoginStep> {
  const status = await getUSBStatus();
  if (!status.connected) throw new Error("Flashdisk CRYPTALK belum terpasang. Colokkan flashdisk dan coba lagi.");
  const challenge = await apiRequest<{ challenge: string }>("/auth/usb/login/challenge", { token, method: "POST", json: {} });
  const proof = await agent<Signed>("/sign", { challenge: challenge.challenge });
  if (proof.token_id !== challenge.token_id) throw new Error("Flashdisk yang terpasang bukan token terdaftar.");
  return apiRequest<LoginStep>("/auth/usb/login/verify", { token, json: proof });
}

export async function sendUSBHeartbeat(token: string) {
  const proof = await agent<{ token_id: string; volume_serial: string; timestamp: number; signature: string }>("/heartbeat", {});
  await apiRequest("/auth/usb/heartbeat", { token, json: proof });
}
