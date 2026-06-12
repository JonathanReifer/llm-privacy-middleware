// Plugin module system core types and registry.
// These types are LOCAL to this project — no cross-project imports.

export type ScanDecision = "allow" | "ask" | "block";
export type FindingSeverity = "block" | "warn" | "info";

export interface ScanFinding {
  scannerId: string;
  description: string;
  severity: FindingSeverity;
  atlasTechnique?: string;
  detail?: Record<string, unknown>;
}

export interface ModuleScanResult {
  decision: ScanDecision;
  findings: ScanFinding[];
  durationMs: number;
  degraded?: boolean;
  degradedReason?: string;
}

export type HookEvent = "UserPromptSubmit" | "PreToolUse" | "Stop";

// Re-export HookInput from types.ts for module implementations.
export type { HookInput } from "../types.js";

import type { HookInput } from "../types.js";

export interface HookModule {
  readonly id: string;
  readonly events: HookEvent[];
  scan(input: HookInput, event: HookEvent): Promise<ModuleScanResult>;
}

export class ModuleRegistry {
  private modules = new Map<string, HookModule>();

  register(module: HookModule): void {
    this.modules.set(module.id, module);
  }

  getModulesForEvent(event: HookEvent): HookModule[] {
    return [...this.modules.values()].filter((m) => m.events.includes(event));
  }
}
