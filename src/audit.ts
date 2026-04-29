import { appendFileSync, mkdirSync } from "fs";
import { dirname } from "path";
import { join } from "path";
import type { AuditEvent } from "./types.js";

function getAuditPath(): string {
  return (
    process.env.LLM_PRIVACY_AUDIT_PATH ??
    join(process.env.HOME ?? "~", ".llm-privacy", "audit.jsonl")
  );
}

export function logAuditEvent(event: AuditEvent): void {
  try {
    const path = getAuditPath();
    mkdirSync(dirname(path), { recursive: true });
    appendFileSync(path, JSON.stringify(event) + "\n", "utf8");
  } catch {
    // audit failure must not break hook execution
  }
}
