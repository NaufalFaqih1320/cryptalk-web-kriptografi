// Tipe data ini mengikuti schemas.py / models.py di backend.
export type User = {
  id: number;
  username: string;
  email: string;
  public_key?: string | null;
  created_at: string;
};

export type Conversation = {
  id: number;
  title: string | null;
  created_by: number;
  created_at: string;
};

export type Message = {
  id: number;
  conversation_id: number;
  sender_id: number;
  kind: "text" | "stego" | "file";
  file_id: number | null;
  file_name: string | null;
  file_size: number | null;
  ciphertext: string;
  nonce: string;
  auth_tag: string | null;
  algorithm: string;
  created_at: string;
};

export type StoredFile = {
  id: number;
  original_name: string;
  size_bytes: number;
  algorithm: string;
  sha256?: string | null;
  created_at: string;
};

export type AuditLog = {
  id: number;
  actor_id: number | null;
  action: string;
  details: string;
  created_at: string;
};

export type Block = {
  index: number;
  timestamp: string;
  data_hash: string;
  previous_hash: string;
  block_hash: string;
  nonce: number;
  difficulty: number;
  block_type: "AUDIT" | "ASSET";
  asset_hash: string | null;
};

export type Chain = {
  valid: boolean;
  broken_at?: number | null;
  block_count: number;
  blocks: Block[];
};

export type View = "messages" | "files" | "audit" | "settings";

export type LoginStep = {
  step: "dongle_verify" | "dongle_enroll" | "usb_verify" | "usb_enroll" | "biometric_choice" | "face_verify" | "face_enroll" | "done";
  token: string;
};

export type AssetCheck = {
  sha256: string;
  registered: boolean;
  block_index: number | null;
  block_hash: string | null;
  chain_valid: boolean;
};
