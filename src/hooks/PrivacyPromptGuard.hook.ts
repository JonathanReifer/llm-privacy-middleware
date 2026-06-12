#!/usr/bin/env bun
import { createDefaultHookPipeline } from "../modules/index.js";
import { readStdin, allow, ask, block } from "./lib/hook-helpers.js";

const input = await readStdin();
if (!input?.prompt) allow();

const pipeline = createDefaultHookPipeline();
const result = await pipeline.runHook("UserPromptSubmit", input!);

if (result.degraded) {
  process.stderr.write(`[llm-privacy] PrivacyPromptGuard degraded: ${result.degradedReason}\n`);
}

if (result.decision === "block") {
  const summary = result.findings
    .filter((f) => f.severity === "block")
    .map((f) => `  • ${f.description}`)
    .join("\n");
  block(
    `Privacy Guard BLOCKED prompt — secrets detected:\n${summary}\n\nRemove secrets before sending. Use environment variables instead.`
  );
} else if (result.decision === "ask") {
  const summary = result.findings
    .map((f) => `  • ${f.description}`)
    .join("\n");
  ask(
    `Privacy Guard detected sensitive data in your prompt:\n${summary}\n\nThese will be visible to the LLM. Proceed anyway?`
  );
} else {
  allow();
}
