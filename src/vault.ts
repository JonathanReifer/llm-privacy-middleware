import { renameSync, mkdirSync } from "fs";
import { join, dirname } from "path";
import type { IVault, PatternType, VaultData, VaultEntry } from "./types.js";

function base64urlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function base64urlDecode(s: string): Uint8Array {
  const normalized = s.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(normalized.length + (4 - (normalized.length % 4)) % 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

interface VaultEnvelope {
  v: 1;
  iv: string;
  tag: string;
  ciphertext: string;
}

async function getAesKey(): Promise<CryptoKey> {
  const raw = process.env.LLM_PRIVACY_VAULT_KEY;
  if (!raw) throw new Error("LLM_PRIVACY_VAULT_KEY env var is required");
  const normalized = raw.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized.padEnd(normalized.length + (4 - (normalized.length % 4)) % 4, "="));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return crypto.subtle.importKey("raw", bytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function encryptData(data: VaultData): Promise<VaultEnvelope> {
  const key = await getAesKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(data));
  const result = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  // AES-GCM appends the 16-byte tag at the end of ciphertext
  const full = new Uint8Array(result);
  const ciphertext = full.slice(0, full.length - 16);
  const tag = full.slice(full.length - 16);
  return {
    v: 1,
    iv: base64urlEncode(iv),
    tag: base64urlEncode(tag),
    ciphertext: base64urlEncode(ciphertext),
  };
}

async function decryptEnvelope(env: VaultEnvelope): Promise<VaultData> {
  const key = await getAesKey();
  const iv = base64urlDecode(env.iv);
  const ciphertext = base64urlDecode(env.ciphertext);
  const tag = base64urlDecode(env.tag);
  // Reassemble ciphertext+tag for AES-GCM
  const combined = new Uint8Array(ciphertext.length + tag.length);
  combined.set(ciphertext);
  combined.set(tag, ciphertext.length);
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, combined);
  return JSON.parse(new TextDecoder().decode(plaintext)) as VaultData;
}

export class FileVault implements IVault {
  private readonly path: string;
  private readonly tmpPath: string;

  constructor(vaultPath?: string) {
    this.path = vaultPath ?? join(process.env.HOME ?? "~", ".llm-privacy", "vault.enc.json");
    this.tmpPath = this.path + ".tmp";
    mkdirSync(dirname(this.path), { recursive: true });
  }

  private async readData(): Promise<VaultData> {
    try {
      const text = await Bun.file(this.path).text();
      const envelope = JSON.parse(text) as VaultEnvelope;
      return await decryptEnvelope(envelope);
    } catch {
      return { version: 1, entries: {} };
    }
  }

  private async writeData(data: VaultData): Promise<void> {
    const envelope = await encryptData(data);
    await Bun.write(this.tmpPath, JSON.stringify(envelope));
    renameSync(this.tmpPath, this.path);
  }

  async get(token: string): Promise<VaultEntry | null> {
    const data = await this.readData();
    return data.entries[token] ?? null;
  }

  async put(entry: VaultEntry): Promise<void> {
    const data = await this.readData();
    data.entries[entry.token] = entry;
    await this.writeData(data);
  }

  async list(limit = 50): Promise<VaultEntry[]> {
    const data = await this.readData();
    const all = Object.values(data.entries).sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    );
    return limit > 0 ? all.slice(0, limit) : all;
  }

  async search(query: string): Promise<VaultEntry[]> {
    const data = await this.readData();
    const q = query.toLowerCase();
    return Object.values(data.entries).filter(
      (e) => e.token.toLowerCase().includes(q) || e.original.toLowerCase().includes(q)
    );
  }

  async stats(): Promise<Partial<Record<PatternType, number>>> {
    const data = await this.readData();
    const counts: Partial<Record<PatternType, number>> = {};
    for (const entry of Object.values(data.entries)) {
      counts[entry.type] = (counts[entry.type] ?? 0) + 1;
    }
    return counts;
  }
}

export class MemoryVault implements IVault {
  private store = new Map<string, VaultEntry>();

  async get(token: string): Promise<VaultEntry | null> {
    return this.store.get(token) ?? null;
  }

  async put(entry: VaultEntry): Promise<void> {
    this.store.set(entry.token, entry);
  }

  async list(limit = 50): Promise<VaultEntry[]> {
    const all = [...this.store.values()].sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    );
    return limit > 0 ? all.slice(0, limit) : all;
  }

  async search(query: string): Promise<VaultEntry[]> {
    const q = query.toLowerCase();
    return [...this.store.values()].filter(
      (e) => e.token.toLowerCase().includes(q) || e.original.toLowerCase().includes(q)
    );
  }

  async stats(): Promise<Partial<Record<PatternType, number>>> {
    const counts: Partial<Record<PatternType, number>> = {};
    for (const entry of this.store.values()) {
      counts[entry.type] = (counts[entry.type] ?? 0) + 1;
    }
    return counts;
  }
}

export function createVault(vaultPath?: string): IVault {
  if (!process.env.LLM_PRIVACY_VAULT_KEY) return new MemoryVault();
  return new FileVault(vaultPath);
}
