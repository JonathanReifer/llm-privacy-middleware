#!/usr/bin/env bun
import { scan, dedupeMatches } from "../core.js";
import { createVault } from "../vault.js";
import { logAuditEvent } from "../audit.js";
import { readStdin, allow, ask, hardBlock } from "./lib/hook-helpers.js";

const input = await readStdin();
if (!input?.tool_name || !input.tool_input) allow();

const toolName = input!.tool_name!;
const toolInput = input!.tool_input!;

function extractText(): string {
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

const text = extractText();
if (!text) allow();

let result;
try {
  result = await scan(text);
} catch (err) {
  process.stderr.write(`[llm-privacy] PrivacyToolGuard error: ${err}\n`);
  allow();
}

const { matches, hasBlocks, hasWarnings } = result!;
if (matches.length === 0) allow();

const unique = dedupeMatches(matches);

const vault = createVault();
for (const m of unique) {
  try {
    await vault.put({
      token: m.token,
      original: m.original,
      type: m.type,
      createdAt: new Date().toISOString(),
      sessionId: input!.session_id,
    });
  } catch {
    // vault write failure doesn't prevent block decision
  }
}

const summary = unique
  .map((m) => `  • ${m.type.replace(/_/g, " ")}`)
  .join("\n");

const decision = hasBlocks ? "block" : "ask";

logAuditEvent({
  ts: new Date().toISOString(),
  sessionId: input!.session_id,
  hookEvent: "PreToolUse",
  toolName,
  matches: unique.map((m) => ({ type: m.type, severity: m.severity, token: m.token })),
  decision,
});

if (hasBlocks) {
  hardBlock(
    `[llm-privacy] BLOCKED ${toolName} — secrets detected:\n${summary}\n\nDo not embed secrets in ${toolName} calls.`
  );
} else {
  ask(
    `Privacy Guard detected PII in ${toolName}:\n${summary}\n\nProceed?`
  );
}
