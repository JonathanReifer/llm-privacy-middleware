export type {
  PatternType,
  Severity,
  PatternDefinition,
  ScanMatch,
  ScanResult,
  VaultEntry,
  VaultData,
  IVault,
  AuditEvent,
  HookInput,
  HookOutput,
} from "./types.js";

export { PATTERNS, makeToken, scan, dedupeMatches } from "./core.js";
export { FileVault, MemoryVault, createVault } from "./vault.js";
export { logAuditEvent } from "./audit.js";
