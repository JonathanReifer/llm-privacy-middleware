import type { HookInput, HookOutput } from "../../types.js";

export async function readStdin(): Promise<HookInput | null> {
  return new Promise((resolve) => {
    const timeout = setTimeout(() => resolve(null), 5000);
    let raw = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => (raw += chunk));
    process.stdin.on("end", () => {
      clearTimeout(timeout);
      try {
        resolve(JSON.parse(raw) as HookInput);
      } catch {
        resolve(null);
      }
    });
    process.stdin.on("error", () => {
      clearTimeout(timeout);
      resolve(null);
    });
  });
}

export function allow(): never {
  console.log(JSON.stringify({ continue: true } satisfies HookOutput));
  process.exit(0);
}

export function ask(message: string): never {
  console.log(JSON.stringify({ decision: "ask", message } satisfies HookOutput));
  process.exit(0);
}

export function block(message: string): never {
  console.log(JSON.stringify({ decision: "block", message } satisfies HookOutput));
  process.exit(0);
}

export function hardBlock(message: string): never {
  process.stderr.write(message + "\n");
  process.exit(2);
}
