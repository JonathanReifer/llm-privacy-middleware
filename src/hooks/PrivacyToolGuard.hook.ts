#!/usr/bin/env bun
import { createDefaultHookPipeline } from "../modules/index.js";
import { readStdin, allow, ask, hardBlock } from "./lib/hook-helpers.js";

const input = await readStdin();
if (!input?.tool_name || !input.tool_input) allow();

const pipeline = createDefaultHookPipeline();
const result = await pipeline.runHook("PreToolUse", input!);

if (result.degraded) {
  process.stderr.write(`[llm-privacy] PrivacyToolGuard degraded: ${result.degradedReason}\n`);
}

if (result.decision === "block") {
  const toolName = input!.tool_name!;
  const summary = result.findings
    .filter((f) => f.severity === "block")
    .map((f) => `  • ${f.description}`)
    .join("\n");
  hardBlock(
    `[llm-privacy] BLOCKED ${toolName} — secrets detected:\n${summary}\n\nDo not embed secrets in ${toolName} calls.`
  );
} else if (result.decision === "ask") {
  const toolName = input!.tool_name!;
  const summary = result.findings
    .map((f) => `  • ${f.description}`)
    .join("\n");
  ask(
    `Privacy Guard detected PII in ${toolName}:\n${summary}\n\nProceed?`
  );
} else {
  allow();
}
