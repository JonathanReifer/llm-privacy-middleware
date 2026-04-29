import type { PatternDefinition, PatternType, ScanMatch, ScanResult } from "./types.js";

export const PATTERNS: PatternDefinition[] = [
  {
    type: "api_key_openai",
    regex: /sk-[A-Za-z0-9]{20,60}/g,
    severity: "block",
    description: "OpenAI API key",
  },
  {
    type: "api_key_anthropic",
    regex: /sk-ant-[A-Za-z0-9\-_]{20,100}/g,
    severity: "block",
    description: "Anthropic API key",
  },
  {
    type: "api_key_xai",
    regex: /xai-[A-Za-z0-9]{20,80}/g,
    severity: "block",
    description: "xAI API key",
  },
  {
    type: "api_key_aws_access",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    severity: "block",
    description: "AWS Access Key ID",
  },
  {
    type: "api_key_github",
    regex: /ghp_[A-Za-z0-9]{36}/g,
    severity: "block",
    description: "GitHub personal access token",
  },
  {
    type: "api_key_generic",
    regex: /(?:api[_-]?key|secret|token|password)\s*[:=]\s*['"]?([A-Za-z0-9\-_+/=]{20,})/gi,
    severity: "block",
    description: "Generic API key or secret",
  },
  {
    type: "pii_email",
    regex: /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g,
    severity: "warn",
    description: "Email address",
  },
  {
    type: "pii_phone_us",
    regex: /(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g,
    severity: "warn",
    description: "US phone number",
  },
  {
    type: "pii_ssn_us",
    regex: /\b(?!000|666|9\d{2})\d{3}[-\s](?!00)\d{2}[-\s](?!0000)\d{4}\b/g,
    severity: "block",
    description: "US Social Security Number",
  },
  {
    type: "pii_credit_card",
    regex: /\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/g,
    severity: "block",
    description: "Credit card number",
  },
];

function base64urlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function base64ToBytes(b64: string): Uint8Array {
  const normalized = b64.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

let _hmacKey: CryptoKey | null = null;

async function getHmacKey(): Promise<CryptoKey> {
  if (_hmacKey) return _hmacKey;
  const raw = process.env.LLM_PRIVACY_HMAC_KEY;
  if (!raw) throw new Error("LLM_PRIVACY_HMAC_KEY env var is required");
  const keyBytes = base64ToBytes(raw);
  _hmacKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return _hmacKey;
}

export async function makeToken(original: string): Promise<string> {
  const key = await getHmacKey();
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(original));
  return "tok_" + base64urlEncode(new Uint8Array(sig).slice(0, 9));
}

function getActivePatterns(): PatternDefinition[] {
  const disabled = (process.env.LLM_PRIVACY_DISABLE_PATTERNS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean) as PatternType[];
  if (disabled.length === 0) return PATTERNS;
  return PATTERNS.filter((p) => !disabled.includes(p.type));
}

export async function scan(text: string): Promise<ScanResult> {
  const patterns = getActivePatterns();
  const matches: ScanMatch[] = [];

  for (const pattern of patterns) {
    const re = new RegExp(pattern.regex.source, pattern.regex.flags);
    for (const m of text.matchAll(re)) {
      const original = m[0];
      const offset = m.index ?? 0;
      const token = await makeToken(original);
      matches.push({
        type: pattern.type,
        severity: pattern.severity,
        original,
        token,
        offset,
        length: original.length,
      });
    }
  }

  return {
    matches,
    hasBlocks: matches.some((m) => m.severity === "block"),
    hasWarnings: matches.some((m) => m.severity === "warn"),
  };
}

export function dedupeMatches(matches: ScanMatch[]): ScanMatch[] {
  const seen = new Set<string>();
  return matches.filter((m) => {
    if (seen.has(m.token)) return false;
    seen.add(m.token);
    return true;
  });
}
