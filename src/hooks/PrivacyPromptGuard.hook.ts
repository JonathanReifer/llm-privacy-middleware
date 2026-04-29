#!/usr/bin/env bun
import { scan, dedupeMatches } from "../core.js";
import { createVault } from "../vault.js";
import { logAuditEvent } from "../audit.js";
import { readStdin, allow, ask, block } from "./lib/hook-helpers.js";

const input = await readStdin();
if (!input?.prompt) allow();

const text = input!.prompt!;

let result;
try {
  result = await scan(text);
} catch (err) {
  process.stderr.write(`[llm-privacy] PrivacyPromptGuard error: ${err}\n`);
  allow();
}

const { matches, hasBlocks, hasWarnings } = result!;
if (matches.length === 0) allow();

const unique = dedupeMatches(matches);

// Store all detections in vault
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
    // vault write failure doesn't prevent the guard decision
  }
}

const groupByType = (ms: typeof unique) => {
  const map: Record<string, number> = {};
  for (const m of ms) map[m.type] = (map[m.type] ?? 0) + 1;
  return map;
};

const groups = groupByType(unique);
const summary = Object.entries(groups)
  .map(([type, count]) => `  • ${type.replace(/_/g, " ")} (${count})`)
  .join("\n");

const decision = hasBlocks ? "block" : "ask";

logAuditEvent({
  ts: new Date().toISOString(),
  sessionId: input!.session_id,
  hookEvent: "UserPromptSubmit",
  matches: unique.map((m) => ({ type: m.type, severity: m.severity, token: m.token })),
  decision,
});

if (hasBlocks) {
  block(
    `Privacy Guard BLOCKED prompt — secrets detected:\n${summary}\n\nRemove secrets before sending. Use environment variables instead.`
  );
} else {
  ask(
    `Privacy Guard detected sensitive data in your prompt:\n${summary}\n\nThese will be visible to the LLM. Proceed anyway?`
  );
}
