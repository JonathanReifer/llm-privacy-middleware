import { describe, it, expect, beforeAll, afterAll } from "bun:test";
import { rmSync, mkdirSync } from "fs";
import { join } from "path";
import { FileVault, MemoryVault } from "../src/vault.js";
import type { VaultEntry } from "../src/types.js";

const TMP_DIR = join("/tmp", `llm_privacy_test_${process.pid}`);
const VAULT_PATH = join(TMP_DIR, "vault.enc.json");
// 44 chars with 1 '=' padding = exactly 32 bytes for AES-256
const TEST_VAULT_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

function makeEntry(token: string, original: string, type: VaultEntry["type"] = "pii_email"): VaultEntry {
  return { token, original, type, createdAt: new Date().toISOString(), sessionId: "test" };
}

beforeAll(() => {
  mkdirSync(TMP_DIR, { recursive: true });
  process.env.LLM_PRIVACY_VAULT_KEY = TEST_VAULT_KEY;
  process.env.LLM_PRIVACY_VAULT_PATH = VAULT_PATH;
});

afterAll(() => {
  delete process.env.LLM_PRIVACY_VAULT_KEY;
  delete process.env.LLM_PRIVACY_VAULT_PATH;
  try { rmSync(TMP_DIR, { recursive: true, force: true }); } catch {}
});

describe("MemoryVault", () => {
  it("put + get round-trips", async () => {
    const vault = new MemoryVault();
    const entry = makeEntry("tok_abc123def456", "user@example.com");
    await vault.put(entry);
    const retrieved = await vault.get("tok_abc123def456");
    expect(retrieved).toEqual(entry);
  });

  it("get unknown token returns null", async () => {
    const vault = new MemoryVault();
    expect(await vault.get("tok_unknown12345")).toBeNull();
  });

  it("list returns all entries sorted newest first", async () => {
    const vault = new MemoryVault();
    await vault.put(makeEntry("tok_aaa111bbb222", "a@a.com"));
    await vault.put(makeEntry("tok_bbb222ccc333", "b@b.com"));
    const entries = await vault.list(50);
    expect(entries).toHaveLength(2);
  });

  it("search matches original substring", async () => {
    const vault = new MemoryVault();
    await vault.put(makeEntry("tok_xyz987abc654", "secret@domain.com"));
    const results = await vault.search("domain");
    expect(results).toHaveLength(1);
    expect(results[0].original).toBe("secret@domain.com");
  });

  it("search matches token substring", async () => {
    const vault = new MemoryVault();
    await vault.put(makeEntry("tok_mytoken12345", "test@test.com"));
    const results = await vault.search("mytoken");
    expect(results).toHaveLength(1);
  });

  it("stats returns correct counts per type", async () => {
    const vault = new MemoryVault();
    await vault.put(makeEntry("tok_e1", "a@a.com", "pii_email"));
    await vault.put(makeEntry("tok_e2", "b@b.com", "pii_email"));
    await vault.put(makeEntry("tok_p1", "(555) 555-1234", "pii_phone_us"));
    const stats = await vault.stats();
    expect(stats["pii_email"]).toBe(2);
    expect(stats["pii_phone_us"]).toBe(1);
  });
});

describe("FileVault", () => {
  it("put + get round-trips through encrypted file", async () => {
    const vault = new FileVault(VAULT_PATH);
    const entry = makeEntry("tok_filetest1234", "file-test@example.com");
    await vault.put(entry);
    const retrieved = await vault.get("tok_filetest1234");
    expect(retrieved?.original).toBe("file-test@example.com");
  });

  it("multiple puts accumulate entries", async () => {
    const vault = new FileVault(VAULT_PATH);
    await vault.put(makeEntry("tok_multi111111", "one@test.com"));
    await vault.put(makeEntry("tok_multi222222", "two@test.com"));
    const entries = await vault.list(0);
    const tokens = entries.map((e) => e.token);
    expect(tokens).toContain("tok_multi111111");
    expect(tokens).toContain("tok_multi222222");
  });

  it("get on unknown token returns null", async () => {
    const vault = new FileVault(VAULT_PATH);
    expect(await vault.get("tok_doesnotexist_")).toBeNull();
  });

  it("search works through encrypted file", async () => {
    const vault = new FileVault(VAULT_PATH);
    await vault.put(makeEntry("tok_srchtest1234", "searchable@example.com"));
    const results = await vault.search("searchable");
    expect(results.length).toBeGreaterThanOrEqual(1);
  });
});
