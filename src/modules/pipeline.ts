import {
  ModuleRegistry,
  ModuleScanResult,
  HookEvent,
  HookModule,
  ScanDecision,
  ScanFinding,
} from "./registry.js";
import type { HookInput } from "../types.js";

const SEVERITY_ORDER: Record<string, number> = { block: 2, warn: 1, info: 0 };
const DECISION_ORDER: Record<ScanDecision, number> = { block: 2, ask: 1, allow: 0 };

export class HookPipeline {
  constructor(private registry: ModuleRegistry) {}

  register(module: HookModule): void {
    this.registry.register(module);
  }

  async runHook(event: HookEvent, input: HookInput): Promise<ModuleScanResult> {
    const modules = this.registry.getModulesForEvent(event);
    const start = performance.now();

    const settled = await Promise.allSettled(
      modules.map((m) => m.scan(input, event))
    );

    let worstDecision: ScanDecision = "allow";
    const allFindings: ScanFinding[] = [];
    let anyDegraded = false;
    const degradedReasons: string[] = [];

    for (let i = 0; i < settled.length; i++) {
      const r = settled[i]!;
      if (r.status === "rejected") {
        process.stderr.write(`[llm-module] ${modules[i]!.id} error: ${r.reason}\n`);
        anyDegraded = true;
        degradedReasons.push(String(r.reason));
        continue;
      }
      const result = r.value;
      if (result.degraded) {
        anyDegraded = true;
        if (result.degradedReason) degradedReasons.push(result.degradedReason);
      }
      if (DECISION_ORDER[result.decision] > DECISION_ORDER[worstDecision]) {
        worstDecision = result.decision;
      }
      allFindings.push(...result.findings);
    }

    allFindings.sort(
      (a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0)
    );

    return {
      decision: worstDecision,
      findings: allFindings,
      durationMs: performance.now() - start,
      ...(anyDegraded ? { degraded: true, degradedReason: degradedReasons.join("; ") } : {}),
    };
  }
}
