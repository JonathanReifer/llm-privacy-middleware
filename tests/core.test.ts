import { describe, it, expect, beforeAll, afterAll } from "bun:test";
import { makeToken, scan, PATTERNS } from "../src/core.js";

const TEST_HMAC_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

beforeAll(() => {
  process.env.LLM_PRIVACY_HMAC_KEY = TEST_HMAC_KEY;
});

afterAll(() => {
  delete process.env.LLM_PRIVACY_HMAC_KEY;
});

describe("makeToken", () => {
  it("produces tok_ prefix", async () => {
    const t = await makeToken("hello");
    expect(t).toMatch(/^tok_[A-Za-z0-9_-]{12}$/);
  });

  it("is deterministic", async () => {
    const a = await makeToken("test-secret");
    const b = await makeToken("test-secret");
    expect(a).toBe(b);
  });

  it("different inputs produce different tokens", async () => {
    const a = await makeToken("secret-a");
    const b = await makeToken("secret-b");
    expect(a).not.toBe(b);
  });
});

describe("scan — API keys", () => {
  it("detects OpenAI key", async () => {
    const r = await scan("my key is sk-abcdefghijklmnopqrstuvwxyz1234");
    expect(r.matches.some((m) => m.type === "api_key_openai")).toBe(true);
    expect(r.hasBlocks).toBe(true);
  });

  it("detects Anthropic key", async () => {
    const r = await scan("key=sk-ant-api03-abcdefghijklmnopqrstuvwxyz");
    expect(r.matches.some((m) => m.type === "api_key_anthropic")).toBe(true);
  });

  it("detects xAI key", async () => {
    const r = await scan("xai-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef");
    expect(r.matches.some((m) => m.type === "api_key_xai")).toBe(true);
  });

  it("detects AWS access key", async () => {
    const r = await scan("access_key: AKIAIOSFODNN7EXAMPLE");
    expect(r.matches.some((m) => m.type === "api_key_aws_access")).toBe(true);
  });

  it("detects GitHub PAT", async () => {
    const r = await scan("ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ");
    expect(r.matches.some((m) => m.type === "api_key_github")).toBe(true);
  });
});

describe("scan — PII", () => {
  it("detects email address", async () => {
    const r = await scan("contact me at user@example.com please");
    expect(r.matches.some((m) => m.type === "pii_email")).toBe(true);
    expect(r.hasWarnings).toBe(true);
    expect(r.hasBlocks).toBe(false);
  });

  it("detects US phone", async () => {
    const r = await scan("call me at (555) 123-4567");
    expect(r.matches.some((m) => m.type === "pii_phone_us")).toBe(true);
  });

  it("detects SSN", async () => {
    const r = await scan("ssn: 123-45-6789");
    expect(r.matches.some((m) => m.type === "pii_ssn_us")).toBe(true);
    expect(r.hasBlocks).toBe(true);
  });

  it("detects credit card", async () => {
    const r = await scan("card 4111 1111 1111 1111 exp 12/25");
    expect(r.matches.some((m) => m.type === "pii_credit_card")).toBe(true);
    expect(r.hasBlocks).toBe(true);
  });
});

describe("scan — clean input", () => {
  it("returns no matches for clean text", async () => {
    const r = await scan("Hello, how are you today? Please review the following code.");
    expect(r.matches).toHaveLength(0);
    expect(r.hasBlocks).toBe(false);
    expect(r.hasWarnings).toBe(false);
  });
});

describe("scan — disabled patterns", () => {
  it("skips disabled patterns", async () => {
    process.env.LLM_PRIVACY_DISABLE_PATTERNS = "pii_email,pii_phone_us";
    const r = await scan("user@example.com and (555) 123-4567");
    expect(r.matches.filter((m) => m.type === "pii_email")).toHaveLength(0);
    expect(r.matches.filter((m) => m.type === "pii_phone_us")).toHaveLength(0);
    delete process.env.LLM_PRIVACY_DISABLE_PATTERNS;
  });
});

describe("scan — multiple matches", () => {
  it("returns all matches from one string", async () => {
    const r = await scan("email user@test.com and also admin@test.com");
    expect(r.matches.filter((m) => m.type === "pii_email").length).toBeGreaterThanOrEqual(2);
  });
});
