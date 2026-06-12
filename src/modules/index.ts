export { ModuleRegistry } from "./registry.js";
export type {
  HookModule,
  HookEvent,
  ScanDecision,
  FindingSeverity,
  ScanFinding,
  ModuleScanResult,
} from "./registry.js";
export { HookPipeline } from "./pipeline.js";
export { PrivacyHookModule } from "./privacy.module.js";

import { ModuleRegistry } from "./registry.js";
import { HookPipeline } from "./pipeline.js";
import { PrivacyHookModule } from "./privacy.module.js";

export function createDefaultHookPipeline(): HookPipeline {
  const registry = new ModuleRegistry();
  registry.register(new PrivacyHookModule());
  return new HookPipeline(registry);
}
