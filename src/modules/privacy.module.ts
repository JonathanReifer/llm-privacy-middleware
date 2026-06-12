import { scan, dedupeMatches } from "../core.js";
import { createVault } from "../vault.js";
import { logAuditEvent } from "../audit.js";
import type { HookModule, ModuleScanResult, HookEvent, ScanFinding } from "./registry.js";
import type { HookInput } from "../types.js";

function extractText(input: HookInput, event: HookEvent): string {
  if (event === "UserPromptSubmit") return input.prompt ?? "";
  if (event === "PreToolUse") {
    const toolName = input.tool_name ?? "";
    const toolInput = input.tool_input ?? {};
    switch (toolName) {
      case "Bash":
        return typeof toolInput.command === "string" ? toolInput.command : "";
      case "Write":
        return typeof toolInput.content === "string" ? toolInput.content : "";
      case "Edit": {
        const parts: string[] = [];
        if (typeof toolInput.new_string === "string") parts.push(toolInput.new_string);
        if (typeof toolInput.old_string === "string") parts.push(toolInput.old_string);
        return parts.join("\n");
      }
      default:
        return "";
    }
  }
  if (event === "Stop") {
    const i = input as unknown as Record<string, unknown>;
    if (typeof i.last_assistant_message === "string") return i.last_assistant_message as string;
    return JSON.stringify(i);
  }
  return "";
}

export class PrivacyHookModule implements HookModule {
  readonly id = "privacy";
  readonly events: HookEvent[] = ["UserPromptSubmit", "PreToolUse", "Stop"];

  async scan(input: HookInput, event: HookEvent): Promise<ModuleScanResult> {
    const start = performance.now();
    const text = extractText(input, event);

    if (!text) {
      return { decision: "allow", findings: [], durationMs: performance.now() - start };
    }

    let coreResult;
    try {
      coreResult = await scan(text);
    } catch (err) {
      process.stderr.write(`[llm-module] privacy error: ${err}\n`);
      return {
        decision: "allow",
        findings: [],
        durationMs: performance.now() - start,
        degraded: true,
        degradedReason: String(err),
      };
    }

    const { matches, hasBlocks } = coreResult;
    if (matches.length === 0) {
      // For Stop: check orphaned tokens that were never detokenized.
      if (event === "Stop" && /\btok_[A-Za-z0-9_-]{12}\b/.test(text)) {
        process.stderr.write(
          `[llm-privacy] Response contains orphaned tok_ tokens — these were not detokenized.\n`
        );
        logAuditEvent({
          ts: new Date().toISOString(),
          sessionId: input.session_id,
          hookEvent: "Stop",
          matches: [],
          decision: "allow",
        });
      }
      return { decision: "allow", findings: [], durationMs: performance.now() - start };
    }

    const unique = dedupeMatches(matches);

    // Vault writes (non-blocking — a write failure does not affect the decision).
    const vault = createVault();
    for (const m of unique) {
      try {
        await vault.put({
          token: m.token,
          original: m.original,
          type: m.type,
          createdAt: new Date().toISOString(),
          sessionId: input.session_id,
        });
      } catch {
        // vault write failure doesn't affect decision
      }
    }

    const findings: ScanFinding[] = unique.map((m) => ({
      scannerId: `privacy/${m.type}`,
      description: `Privacy pattern detected: ${m.type.replace(/_/g, " ")}`,
      severity: m.severity === "block" ? "block" : "warn",
      atlasTechnique: "AML.T0098",
    }));

    const decision: "block" | "ask" = hasBlocks ? "block" : "ask";

    logAuditEvent({
      ts: new Date().toISOString(),
      sessionId: input.session_id,
      hookEvent:
        event === "UserPromptSubmit"
          ? "UserPromptSubmit"
          : event === "PreToolUse"
            ? "PreToolUse"
            : "Stop",
      toolName: input.tool_name,
      matches: unique.map((m) => ({ type: m.type, severity: m.severity, token: m.token })),
      decision,
    });

    return { decision, findings, durationMs: performance.now() - start };
  }
}
