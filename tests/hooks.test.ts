import { describe, it, expect, beforeAll, afterAll } from "bun:test";
import { rmSync, mkdirSync } from "fs";
import { join } from "path";

const TMP_DIR = join("/tmp", `llm_privacy_hooks_test_${process.pid}`);
const VAULT_PATH = join(TMP_DIR, "vault.enc.json");
const AUDIT_PATH = join(TMP_DIR, "audit.jsonl");

const HOOKS_DIR = join(import.meta.dir, "..", "src", "hooks");

const env = {
  ...process.env,
  LLM_PRIVACY_HMAC_KEY: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
  LLM_PRIVACY_VAULT_KEY: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
  LLM_PRIVACY_VAULT_PATH: VAULT_PATH,
  LLM_PRIVACY_AUDIT_PATH: AUDIT_PATH,
};

beforeAll(() => {
  mkdirSync(TMP_DIR, { recursive: true });
});

afterAll(() => {
  try { rmSync(TMP_DIR, { recursive: true, force: true }); } catch {}
});

async function runHook(hookFile: string, payload: object): Promise<{ stdout: string; exitCode: number }> {
  const proc = Bun.spawn(["bun", join(HOOKS_DIR, hookFile)], {
    stdin: new TextEncoder().encode(JSON.stringify(payload)),
    stdout: "pipe",
    stderr: "pipe",
    env,
  });
  const stdout = await new Response(proc.stdout).text();
  const exitCode = await proc.exited;
  return { stdout: stdout.trim(), exitCode };
}

describe("PrivacyPromptGuard", () => {
  it("clean prompt → continue", async () => {
    const { stdout, exitCode } = await runHook("PrivacyPromptGuard.hook.ts", {
      session_id: "test",
      hook_event_name: "UserPromptSubmit",
      prompt: "Hello, can you help me write a function?",
    });
    expect(exitCode).toBe(0);
    const out = JSON.parse(stdout);
    expect(out.continue).toBe(true);
  });

  it("email in prompt → ask decision", async () => {
    const { stdout, exitCode } = await runHook("PrivacyPromptGuard.hook.ts", {
      session_id: "test",
      hook_event_name: "UserPromptSubmit",
      prompt: "send results to user@example.com please",
    });
    expect(exitCode).toBe(0);
    const out = JSON.parse(stdout);
    expect(out.decision).toBe("ask");
  });

  it("API key in prompt → block decision", async () => {
    const { stdout, exitCode } = await runHook("PrivacyPromptGuard.hook.ts", {
      session_id: "test",
      hook_event_name: "UserPromptSubmit",
      prompt: "my anthropic key is sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
    });
    expect(exitCode).toBe(0);
    const out = JSON.parse(stdout);
    expect(out.decision).toBe("block");
  });

  it("missing prompt → continue (fail-open)", async () => {
    const { stdout, exitCode } = await runHook("PrivacyPromptGuard.hook.ts", {
      session_id: "test",
      hook_event_name: "UserPromptSubmit",
    });
    expect(exitCode).toBe(0);
    const out = JSON.parse(stdout);
    expect(out.continue).toBe(true);
  });
});

describe("PrivacyToolGuard", () => {
  it("clean bash command → continue", async () => {
    const { stdout, exitCode } = await runHook("PrivacyToolGuard.hook.ts", {
      session_id: "test",
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "ls -la /tmp" },
    });
    expect(exitCode).toBe(0);
    const out = JSON.parse(stdout);
    expect(out.continue).toBe(true);
  });

  it("API key in bash command → hard block (exit 2)", async () => {
    const { exitCode } = await runHook("PrivacyToolGuard.hook.ts", {
      session_id: "test",
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "curl -H 'Authorization: sk-ant-api03-abcdefghijklmnopqrstuvwxyz' https://example.com" },
    });
    expect(exitCode).toBe(2);
  });

  it("email in Write content → ask", async () => {
    const { stdout, exitCode } = await runHook("PrivacyToolGuard.hook.ts", {
      session_id: "test",
      hook_event_name: "PreToolUse",
      tool_name: "Write",
      tool_input: { file_path: "/tmp/test.txt", content: "Contact: admin@example.com" },
    });
    expect(exitCode).toBe(0);
    const out = JSON.parse(stdout);
    expect(out.decision).toBe("ask");
  });

  it("API key in Write content → hard block", async () => {
    const { exitCode } = await runHook("PrivacyToolGuard.hook.ts", {
      session_id: "test",
      hook_event_name: "PreToolUse",
      tool_name: "Write",
      tool_input: { file_path: "/tmp/test.txt", content: "API_KEY=sk-abcdefghijklmnopqrstuvwxyz123456" },
    });
    expect(exitCode).toBe(2);
  });

  it("unrecognized tool → continue", async () => {
    const { stdout, exitCode } = await runHook("PrivacyToolGuard.hook.ts", {
      session_id: "test",
      hook_event_name: "PreToolUse",
      tool_name: "Read",
      tool_input: { file_path: "/tmp/something.txt" },
    });
    expect(exitCode).toBe(0);
    const out = JSON.parse(stdout);
    expect(out.continue).toBe(true);
  });
});

describe("PrivacyResponseScanner", () => {
  it("clean response → continue", async () => {
    const { stdout, exitCode } = await runHook("PrivacyResponseScanner.hook.ts", {
      session_id: "test",
      hook_event_name: "Stop",
      last_assistant_message: "Here is how you can implement that feature...",
    });
    expect(exitCode).toBe(0);
    const out = JSON.parse(stdout);
    expect(out.continue).toBe(true);
  });

  it("response scanner never blocks even with PII", async () => {
    const { stdout, exitCode } = await runHook("PrivacyResponseScanner.hook.ts", {
      session_id: "test",
      hook_event_name: "Stop",
      last_assistant_message: "The email user@example.com was mentioned.",
    });
    expect(exitCode).toBe(0);
    const out = JSON.parse(stdout);
    expect(out.continue).toBe(true);
  });
});
