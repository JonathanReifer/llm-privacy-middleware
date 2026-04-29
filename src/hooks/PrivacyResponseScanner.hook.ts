#!/usr/bin/env bun
import { scan, dedupeMatches } from "../core.js";
import { logAuditEvent } from "../audit.js";
import { readStdin, allow } from "./lib/hook-helpers.js";

const input = await readStdin();
if (!input) allow();

// Extract response text — Claude Code Stop hook may provide it in different fields
const text: string = (() => {
  const i = input!;
  if (typeof (i as Record<string, unknown>).last_assistant_message === "string")
    return (i as Record<string, unknown>).last_assistant_message as string;
  // Orphaned tok_ pattern check (fallback — scan whatever text fields exist)
  return JSON.stringify(i);
})();

// Only scan if we have meaningful text (skip if it's just the hook input JSON)
const hasOrphanedTokens = /\btok_[A-Za-z0-9_-]{12}\b/.test(text);

let result;
try {
  result = await scan(text);
} catch {
  allow();
}

const { matches } = result!;
const unique = dedupeMatches(matches);

if (unique.length > 0 || hasOrphanedTokens) {
  logAuditEvent({
    ts: new Date().toISOString(),
    sessionId: input!.session_id,
    hookEvent: "Stop",
    matches: unique.map((m) => ({ type: m.type, severity: m.severity, token: m.token })),
    decision: "allow",
  });

  if (hasOrphanedTokens) {
    process.stderr.write(
      `[llm-privacy] Response contains orphaned tok_ tokens — these were not detokenized.\n`
    );
  }
}

allow();
