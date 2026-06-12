#!/usr/bin/env bun
import { createDefaultHookPipeline } from "../modules/index.js";
import { readStdin, allow } from "./lib/hook-helpers.js";

const input = await readStdin();
if (!input) allow();

const pipeline = createDefaultHookPipeline();
const result = await pipeline.runHook("Stop", input!);

if (result.degraded) {
  process.stderr.write(`[llm-privacy] PrivacyResponseScanner degraded: ${result.degradedReason}\n`);
}

if (result.findings.length > 0) {
  process.stderr.write(
    `[llm-privacy] Stop hook findings: ${result.findings.map((f) => f.description).join(", ")}\n`
  );
}

allow();
