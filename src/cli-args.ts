/**
 * Pure (side-effect-free) argument helpers for the canton-agent-wallet CLI.
 *
 * Kept in their own module so they can be unit-tested without importing
 * `cli.ts` (which auto-runs `main()` on import and would call
 * `process.exit`). `cli.ts` composes these with its env + `fail()`.
 */

export const DEFAULT_NETWORK = "canton:testnet";

/** Known `--flag <value>` options; used to strip flags out of positionals. */
export const VALUE_FLAGS: ReadonlySet<string> = new Set([
  "--relay-url",
  "--network",
  "--to",
  "--amount",
  "--allocation-cid",
  "--receiver",
  "--key-file",
  "--facilitator",
  "--synchronizer",
  // merchant-onboard-hosted (hosted-party merchant onboards via its OWN node's
  // Ledger API — no wallet, no relay): node connection flags. Secrets are NEVER
  // accepted as flags (OIDC config comes from env only), so none appear here.
  "--party",
  "--participant-url",
  "--user-id",
]);

/** First value following `--<name>` in `args`, or undefined. */
export function flag(args: readonly string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : undefined;
}

/**
 * Positional args with any known `--flag <value>` pairs removed, so a command
 * can read its positional (e.g. `pay <url>`) regardless of where the flags
 * were placed on the line. A trailing `--flag` with no value still consumes
 * the (missing) value slot, matching `flag()`'s lookahead.
 */
export function positionals(args: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i] as string;
    if (VALUE_FLAGS.has(a)) {
      i += 1; // skip this flag's value
      continue;
    }
    out.push(a);
  }
  return out;
}

/**
 * Resolve the relay (facilitator) URL: `--relay-url` flag wins, else the
 * CANTON_AGENT_RELAY_URL env var. There is intentionally NO default — a
 * stale built-in default silently sends an agent's payments to a dead host,
 * so the caller must fail fast when this returns undefined.
 */
export function resolveRelayUrl(
  args: readonly string[],
  env: NodeJS.ProcessEnv = process.env
): string | undefined {
  return flag(args, "--relay-url") || env.CANTON_AGENT_RELAY_URL || undefined;
}

/** Network: `--network` flag wins, else CANTON_AGENT_NETWORK, else testnet. */
export function resolveNetwork(
  args: readonly string[],
  env: NodeJS.ProcessEnv = process.env
): string {
  return flag(args, "--network") || env.CANTON_AGENT_NETWORK || DEFAULT_NETWORK;
}

/** Message shown when no relay URL is supplied (flag or env). */
export const MISSING_RELAY_HELP =
  "no relay URL — pass --relay-url <url> or set CANTON_AGENT_RELAY_URL.\n" +
  "  e.g. canton-agent-wallet create --relay-url https://facilitator.ftptech.xyz";
