# llm-privacy-middleware

PII and secret guard for LLM interactions, delivered as Claude Code hooks. Detects API keys, credentials, and personal data before they leave your trust boundary — and hard-blocks secrets from ever reaching tool inputs or the LLM.

## How It Works

Three hook scripts integrate with Claude Code's lifecycle:

- **PrivacyPromptGuard** — fires on every user prompt. Blocks API keys/secrets; asks confirmation for PII (emails, phone numbers, etc.)
- **PrivacyToolGuard** — fires before `Bash`, `Write`, and `Edit` tool calls. Hard-blocks secrets embedded in commands or file content (exit 2).
- **PrivacyResponseScanner** — passive scan of Claude's final response. Logs any PII or orphaned tokens to the audit trail without blocking.

All detections are stored in an AES-256-GCM encrypted vault and logged to a plaintext audit file (tokens only — originals never leave the vault).

## Architecture

```mermaid
flowchart TD
    UP([User Prompt]) --> UPS[UserPromptSubmit hook]
    TC([Tool Call\nBash / Write / Edit]) --> PTU[PreToolUse hook]
    CR([Claude Response]) --> SH[Stop hook]

    UPS --> PPG[PrivacyPromptGuard]
    PTU --> PTG[PrivacyToolGuard]
    SH  --> PRS[PrivacyResponseScanner]

    PPG --> SC{Scanner}
    PTG --> SC
    PRS --> SC2{Scanner}

    SC --> |secrets found| BLOCK[🚫 Block\nexit 2 / decision:block]
    SC --> |PII found| ASK[⚠️ Ask user\ndecision:ask]
    SC --> |clean| ALLOW[✅ Allow\ncontinue:true]

    SC --> |any match| VW[FileVault.put\ntoken → original\nAES-256-GCM]
    SC --> |any match| AUD[audit.jsonl\ntokens only]

    SC2 --> |orphaned tokens / PII| AUD
    SC2 --> ALLOW2[✅ Allow\nnever blocks]

    VW --> ENC[(vault.enc.json\nAES-256-GCM)]
    AUD --> LOG[(audit.jsonl)]

    CLI[bun review.ts\nlist / search / stats / export] --> VW2[FileVault.get\ndecrypt + read]
    VW2 --> ENC

    style BLOCK fill:#c0392b,color:#fff
    style ASK fill:#e67e22,color:#fff
    style ALLOW fill:#27ae60,color:#fff
    style ALLOW2 fill:#27ae60,color:#fff
    style ENC fill:#2c3e50,color:#fff
    style LOG fill:#2c3e50,color:#fff
```

## Installation

```bash
git clone ssh://git@gitlab.rsolabs.com:223/ai/llm-privacy-middleware.git
cd llm-privacy-middleware
bun install
```

## Adding Security Modules

The middleware uses a module pipeline — additional scanners register into it without
modifying the hook scripts. Two modules are available:

- **`LlmProtectionHookModule`** — MITRE ATLAS injection, adversarial input, tool abuse, and
  data leakage detection (from `llm_prompt_protection`)
- **`SupplyChainHookModule`** — package install interception with typosquatting and malicious
  package detection (from `supply-guard-hook`)

Create a `pipeline.ts` file alongside the hook scripts that registers both:

```typescript
// src/hooks/pipeline.ts  (create this file on your machine — not committed to the repo)
import { createDefaultHookPipeline } from "../modules/index.js";
import { LlmProtectionHookModule } from "../../llm_prompt_protection/src/adapters/hook-module.js";
import { SupplyChainHookModule } from "../../supply-guard-hook/src/modules/index.js";

export function createFullPipeline() {
  const pipeline = createDefaultHookPipeline();
  pipeline.register(new LlmProtectionHookModule());   // ATLAS detection
  pipeline.register(new SupplyChainHookModule());      // supply chain
  return pipeline;
}
```

Then replace `createDefaultHookPipeline()` with `createFullPipeline()` in each of the three
hook scripts. Module execution order follows registration order; worst-wins aggregation
(`block > ask > allow`) applies across all modules. If a module throws, its result is
`{ decision: "allow", degraded: true }` — other modules continue unaffected.

See [llm_prompt_protection/QUICKSTART.md](../llm_prompt_protection/QUICKSTART.md) for full
step-by-step installation across all four projects.

## Environment Variables

Generate your keys once — **never regenerate `LLM_PRIVACY_HMAC_KEY`** after the vault has entries (it breaks token determinism).

```bash
# Add to ~/.bashrc or ~/.zshrc
export LLM_PRIVACY_HMAC_KEY="$(openssl rand -base64 32)"
export LLM_PRIVACY_VAULT_KEY="$(openssl rand -base64 32)"
```

| Variable | Required | Description |
|---|---|---|
| `LLM_PRIVACY_HMAC_KEY` | Yes | 32-byte base64 key for deterministic HMAC-SHA256 tokenization |
| `LLM_PRIVACY_VAULT_KEY` | Yes | 32-byte base64 AES-256-GCM key for vault encryption |
| `LLM_PRIVACY_VAULT_PATH` | No | Override vault path (default: `~/.llm-privacy/vault.enc.json`) |
| `LLM_PRIVACY_AUDIT_PATH` | No | Override audit log path (default: `~/.llm-privacy/audit.jsonl`) |
| `LLM_PRIVACY_MODE` | No | `strict` blocks on PII (default: `permissive` — asks) |
| `LLM_PRIVACY_DISABLE_PATTERNS` | No | Comma-separated pattern types to skip, e.g. `pii_email,pii_phone_us` |

Create the vault directory:

```bash
mkdir -p ~/.llm-privacy && chmod 700 ~/.llm-privacy
```

## Claude Code Hook Registration

Add to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "UserPromptSubmit": [
      {
        "hooks": [{ "type": "command", "command": "bun /path/to/llm-privacy-middleware/src/hooks/PrivacyPromptGuard.hook.ts" }]
      }
    ],
    "PreToolUse": [
      { "matcher": "Bash",  "hooks": [{ "type": "command", "command": "bun /path/to/llm-privacy-middleware/src/hooks/PrivacyToolGuard.hook.ts" }] },
      { "matcher": "Write", "hooks": [{ "type": "command", "command": "bun /path/to/llm-privacy-middleware/src/hooks/PrivacyToolGuard.hook.ts" }] },
      { "matcher": "Edit",  "hooks": [{ "type": "command", "command": "bun /path/to/llm-privacy-middleware/src/hooks/PrivacyToolGuard.hook.ts" }] }
    ],
    "Stop": [
      {
        "hooks": [{ "type": "command", "command": "bun /path/to/llm-privacy-middleware/src/hooks/PrivacyResponseScanner.hook.ts" }]
      }
    ]
  }
}
```

## Pattern Catalog

| Pattern | Example | Severity |
|---|---|---|
| `api_key_openai` | `sk-proj-...` | block |
| `api_key_anthropic` | `sk-ant-api03-...` | block |
| `api_key_xai` | `xai-...` | block |
| `api_key_aws_access` | `AKIAIOSFODNN7EXAMPLE` | block |
| `api_key_github` | `ghp_...` | block |
| `api_key_generic` | `token=abc123...` (20+ chars) | block |
| `pii_ssn_us` | `123-45-6789` | block |
| `pii_credit_card` | `4111 1111 1111 1111` | block |
| `pii_email` | `user@example.com` | warn |
| `pii_phone_us` | `(555) 123-4567` | warn |

**Block** = hard stop, prompt rejected. **Warn** = user asked to confirm before proceeding.

Extend patterns by adding entries to the `PATTERNS` array in `src/core.ts`.

## Vault & Audit Files

```
~/.llm-privacy/
├── vault.enc.json   # AES-256-GCM encrypted token→original map
└── audit.jsonl      # append-only log (tokens only, no originals)
```

## Reviewing the Data Map

```bash
# Show recent entries
bun src/cli/review.ts list

# Search by original value or token
bun src/cli/review.ts search sk-ant

# Counts by pattern type
bun src/cli/review.ts stats

# Export all entries
bun src/cli/review.ts export --json
bun src/cli/review.ts export --csv
```

## Running Tests

```bash
bun test
```

36 tests across tokenization, vault encryption/decryption, and hook integration.

## Security Notes

- Original values **never** appear in logs, audit files, or stdout — only `tok_*` tokens
- Vault encryption uses a fresh random IV per write (AES-256-GCM)
- Vault writes are atomic (`rename` syscall) — no corruption on concurrent hook fires
- Hooks fail-open on misconfiguration (missing keys, vault errors) to avoid breaking sessions; secrets still trigger hard blocks even if the vault write fails
- Keys must be sourced from environment — never hardcode them

## Token Format

```
tok_aBcDeFgHiJkL
└─┬─┘└────┬─────┘
  │       └── 12 base64url chars (9 bytes of HMAC-SHA256, deterministic)
  └────────── fixed prefix
```

Same input + same `LLM_PRIVACY_HMAC_KEY` always produces the same token, enabling vault lookups.

## Roadmap

- [ ] Local HTTP proxy for transparent bidirectional tokenization (replace PII in API request body, detokenize response — no hook limitations)
- [ ] Redis vault backend for multi-session sharing
- [ ] HashiCorp Vault backend
- [ ] Luhn validation for credit card patterns
- [ ] `sanitize_outbound` / `sanitize_inbound` SDK wrapper functions (Anthropic, OpenAI)
