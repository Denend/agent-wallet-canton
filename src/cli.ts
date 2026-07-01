#!/usr/bin/env node
/**
 * canton-agent-wallet CLI — the surface an agent (or its human) drives.
 *
 *   create  [--relay-url <url>]  generate + onboard a self-custody wallet (idempotent)
 *   address                      print the party id (fund this)
 *   balance                      print CC balance
 *   claim                        accept incoming transfers (e.g. the initial funding)
 *   reclaim --allocation-cid <c> [--receiver <merchantParty>]
 *                                reclaim a locked allocation back to this wallet
 *                                (Allocation_Withdraw; funds return to the sender).
 *                                Pass --receiver for a Design B DIRECT allocation
 *                                (receiver == merchant); omit it for v1/escrow.
 *   merchant-onboard --facilitator <p> --synchronizer <id>
 *                                EXTERNAL-PARTY merchant (this Ed25519 wallet):
 *                                sign this wallet's once-total MerchantConsent so
 *                                agents can pay it via the allocation-direct path
 *   merchant-onboard-hosted --party <p> --facilitator <p> --participant-url <url>
 *                           --synchronizer <id> --user-id <id>
 *                                HOSTED-PARTY merchant (party on its OWN Canton
 *                                node): create its once-total MerchantConsent via
 *                                that node's Ledger API (OIDC + actAs:[merchant]).
 *                                No wallet, no relay, no Ed25519 key. OIDC config
 *                                comes from env ONLY (OIDC_TOKEN_ENDPOINT,
 *                                OIDC_CLIENT_ID, OIDC_CLIENT_SECRET,
 *                                LEDGER_API_AUDIENCE, [OIDC_SCOPE]).
 *   pay [--relay-url <url>] <url> fetch a URL, auto-paying any x402 402 challenge
 *   withdraw --to <p>            send CC back out (--amount <cc> for a partial amount)
 *   export                       print the private key (backup; guard it)
 *   import [--relay-url <url>] [--key-file <p>]  restore a wallet from a backed-up
 *                                key (stdin or --key-file); inverse of export
 *
 * The relay (facilitator) URL is REQUIRED for the commands that talk to a
 * relay (`create`, `pay`, `import`). There is intentionally no built-in default — a
 * wrong/stale default would silently send an agent's payments to a dead host.
 * Supply it via `--relay-url <url>` or the `CANTON_AGENT_RELAY_URL` env var.
 * The current FTP facilitator is `https://facilitator.ftptech.xyz`. `address`,
 * `balance`, `claim`, `withdraw` and `export` reuse the relay stored in the
 * wallet at `create` time and do not need the flag.
 *
 * Behind a proxy? Node's fetch ignores HTTP(S)_PROXY by default; this CLI wires
 * an undici ProxyAgent when HTTPS_PROXY/HTTP_PROXY/ALL_PROXY is set (see proxy.ts).
 *
 * Config via env: CANTON_AGENT_RELAY_URL, CANTON_AGENT_NETWORK,
 * CANTON_AGENT_API_KEY. Wallet lives at ~/.canton-agent/wallet.json (0600).
 */
/* eslint-disable no-console -- CLI entrypoint: stdout is its result channel */
import { readFileSync } from "node:fs";
import { ensureWallet } from "./onboard.js";
import { loadWallet } from "./store.js";
import { agentKeyFromPrivatePem } from "./keys.js";
import { makePayingFetch } from "./pay.js";
import { RelayClient } from "./relay-client.js";
import { claimAll, reclaimAllocation, createMerchantConsent } from "./tx.js";
import { createMerchantConsentHosted } from "./hosted-onboard.js";
import { withdraw } from "./withdraw.js";
import { installProxyFromEnv } from "./proxy.js";
import {
  flag,
  positionals,
  resolveNetwork,
  resolveRelayUrl,
  MISSING_RELAY_HELP,
} from "./cli-args.js";

const API_KEY = process.env.CANTON_AGENT_API_KEY;

function fail(msg: string): never {
  console.error(msg);
  process.exit(1);
}

/** Resolve the relay URL or fail fast (never returns undefined). */
function requireRelay(args: string[]): string {
  return resolveRelayUrl(args) ?? fail(MISSING_RELAY_HELP);
}

/** Read all of stdin as UTF-8 (used by `import` to accept a piped key). */
function readStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    let data = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (c) => (data += c));
    process.stdin.on("end", () => resolve(data));
    process.stdin.on("error", reject);
  });
}

async function main(): Promise<void> {
  // Route outbound fetch through HTTP(S)_PROXY when set — node's fetch does not
  // honor those env vars on its own, so an agent behind a proxy would otherwise
  // see every relay call fail with an opaque `fetch failed`.
  const proxy = installProxyFromEnv(process.env);
  if (proxy) console.error(`(using proxy ${proxy})`);

  const [cmd, ...args] = process.argv.slice(2);
  switch (cmd) {
    case "create": {
      const relayUrl = requireRelay(args);
      const w = await ensureWallet({
        relayUrl,
        network: resolveNetwork(args),
        apiKey: API_KEY,
      });
      console.log(
        `wallet ready (${w.network})\n` +
          `  party:   ${w.party}\n` +
          `  fund me: send CC to that party id, then run: canton-agent-wallet claim\n` +
          `  keyfile: ~/.canton-agent/wallet.json  <- this IS your wallet; back it up`
      );
      break;
    }
    case "address": {
      const w = loadWallet();
      if (!w) return fail("no wallet yet — run: canton-agent-wallet create");
      console.log(w.party);
      break;
    }
    case "balance": {
      const w = loadWallet();
      if (!w) return fail("no wallet yet — run: canton-agent-wallet create");
      const b = await new RelayClient({ relayUrl: w.relayUrl, apiKey: API_KEY }).balance(w.party);
      console.log(`${b.cc} CC  (${b.amulet} holding${b.amulet === 1 ? "" : "s"})`);
      break;
    }
    case "claim": {
      const w = loadWallet();
      if (!w) return fail("no wallet yet — run: canton-agent-wallet create");
      const r = await claimAll(new RelayClient({ relayUrl: w.relayUrl, apiKey: API_KEY }), w);
      console.log(r.claimed ? `claimed ${r.claimed} incoming transfer(s)` : "nothing to claim");
      break;
    }
    case "reclaim": {
      // Track B: reclaim a locked allocation back to this wallet via
      // Allocation_Withdraw. Funds return to the sender (this agent) by
      // construction; verify-before-sign refuses any relay-swapped choice /
      // different contract / outbound drain.
      const w = loadWallet();
      if (!w) return fail("no wallet yet — run: canton-agent-wallet create");
      const allocationCid = flag(args, "--allocation-cid");
      if (!allocationCid)
        return fail(
          "usage: canton-agent-wallet reclaim --allocation-cid <cid> [--receiver <merchantParty>]"
        );
      // --receiver is OPTIONAL: supply it for a Design B DIRECT allocation, whose
      // receiver is the MERCHANT (not the facilitator). The legitimate
      // Allocation_Withdraw expire-lock context then references that merchant party,
      // so the verify-before-sign backstop must be told the caller-known receiver to
      // permit exactly that one party. Omit it for v1 / Design A escrow reclaim
      // (receiver == facilitator, already permitted) — behavior is unchanged.
      const receiver = flag(args, "--receiver");
      const updateId = await reclaimAllocation(
        new RelayClient({ relayUrl: w.relayUrl, apiKey: API_KEY }),
        w,
        { allocationCid, ...(receiver ? { receiver } : {}) }
      );
      console.log(`reclaimed allocation ${allocationCid}\n  updateId: ${updateId}`);
      break;
    }
    case "merchant-onboard": {
      // Design B "2-tx DIRECT" onboarding (MERCHANT side, ONCE-TOTAL): this wallet
      // signs its standing MerchantConsent so agents can later pay it via the
      // allocation-direct path. Creating the consent MOVES NO FUNDS — it only
      // captures the merchant's one-time authorization; verify-before-sign refuses
      // any relay-swapped value-moving choice / substituted facilitator.
      const w = loadWallet();
      if (!w) return fail("no wallet yet — run: canton-agent-wallet create");
      const facilitator =
        flag(args, "--facilitator") || process.env.CANTON_X402_FACILITATOR;
      const synchronizerId =
        flag(args, "--synchronizer") || process.env.CANTON_SYNCHRONIZER_ID;
      if (!facilitator || !synchronizerId)
        return fail(
          "usage: canton-agent-wallet merchant-onboard --facilitator <party> --synchronizer <id>\n" +
            "  (or set CANTON_X402_FACILITATOR / CANTON_SYNCHRONIZER_ID)"
        );
      const updateId = await createMerchantConsent(
        new RelayClient({ relayUrl: w.relayUrl, apiKey: API_KEY }),
        w,
        { facilitator, synchronizerId }
      );
      console.log(
        `merchant onboarded for direct settlement (facilitator ${facilitator})\n` +
          `  MerchantConsent updateId: ${updateId}`
      );
      break;
    }
    case "merchant-onboard-hosted": {
      // HOSTED-PARTY merchant onboarding (sibling of `merchant-onboard`, but for a
      // party that lives on its OWN Canton node — NOT an external Ed25519 wallet).
      // It authorizes its once-total MerchantConsent directly on its node's JSON
      // Ledger API (actAs:[merchant]); there is NO wallet, NO relay, and NO
      // Ed25519 key, so this case loads no wallet. The create shape is fixed
      // (MerchantConsent{merchant, facilitator}) and moves no funds, so there is
      // no untrusted relay to guard against — no verify-before-sign is needed.
      // See hosted-onboard.ts for the hosted-vs-external rationale.
      const merchant = flag(args, "--party");
      const facilitator = flag(args, "--facilitator");
      const participantUrl =
        flag(args, "--participant-url") || process.env.CANTON_PARTICIPANT_URL;
      const synchronizerId =
        flag(args, "--synchronizer") || process.env.CANTON_SYNCHRONIZER_ID;
      const userId = flag(args, "--user-id") || process.env.CANTON_USER_ID;
      const HOSTED_USAGE =
        "usage: canton-agent-wallet merchant-onboard-hosted --party <merchantParty> " +
        "--facilitator <facilitatorParty> --participant-url <url> --synchronizer <id> --user-id <id>\n" +
        "  --participant-url / --synchronizer / --user-id fall back to CANTON_PARTICIPANT_URL / " +
        "CANTON_SYNCHRONIZER_ID / CANTON_USER_ID.\n" +
        "  OIDC config is read from ENV ONLY (never flags): OIDC_TOKEN_ENDPOINT, OIDC_CLIENT_ID, " +
        "OIDC_CLIENT_SECRET, LEDGER_API_AUDIENCE, [OIDC_SCOPE].";
      if (!merchant || !facilitator || !participantUrl || !synchronizerId || !userId) {
        return fail(HOSTED_USAGE);
      }
      // Secrets come from ENV ONLY — never accept them on the command line (argv is
      // visible in `ps`/shell history). Fail fast with the same usage line if any
      // required OIDC value is missing.
      const tokenEndpoint = process.env.OIDC_TOKEN_ENDPOINT;
      const clientId = process.env.OIDC_CLIENT_ID;
      const clientSecret = process.env.OIDC_CLIENT_SECRET;
      const audience = process.env.LEDGER_API_AUDIENCE;
      if (!tokenEndpoint || !clientId || !clientSecret || !audience) {
        return fail(HOSTED_USAGE);
      }
      const res = await createMerchantConsentHosted({
        participantUrl,
        synchronizerId,
        userId,
        merchant,
        facilitator,
        oidc: {
          tokenEndpoint,
          clientId,
          clientSecret,
          audience,
          ...(process.env.OIDC_SCOPE ? { scope: process.env.OIDC_SCOPE } : {}),
        },
      });
      if (res.created) {
        console.log(
          `merchant onboarded for direct settlement (hosted party, facilitator ${facilitator})\n` +
            `  MerchantConsent created${res.contractId ? ` (cid ${res.contractId})` : ""}`
        );
      } else {
        console.log(
          `merchant already onboarded for direct settlement (hosted party, facilitator ${facilitator})\n` +
            `  existing MerchantConsent${res.contractId ? ` (cid ${res.contractId})` : ""} — nothing to do`
        );
      }
      break;
    }
    case "pay": {
      const url = positionals(args)[0];
      if (!url)
        return fail("usage: canton-agent-wallet pay [--relay-url <url>] <url>");
      // Reuse the wallet's stored relay (like claim/balance) when neither
      // --relay-url nor CANTON_AGENT_RELAY_URL is given, so an already-created
      // agent can pay without re-specifying the relay each time.
      const existing = loadWallet();
      const relayUrl =
        resolveRelayUrl(args) ?? existing?.relayUrl ?? fail(MISSING_RELAY_HELP);
      const f = await makePayingFetch({
        relayUrl,
        network: existing?.network ?? resolveNetwork(args),
        apiKey: API_KEY,
      });
      const res = await f(url);
      console.log(`${res.status} ${res.statusText}`);
      console.log(await res.text());
      break;
    }
    case "withdraw": {
      const to = flag(args, "--to");
      if (!to) return fail("usage: canton-agent-wallet withdraw --to <party> [--amount <cc>]");
      const amount = flag(args, "--amount");
      const r = await withdraw({ to, ...(amount ? { amount } : {}), apiKey: API_KEY });
      console.log(`withdrew ${r.amount} CC to ${to}\n  updateId: ${r.updateId}`);
      break;
    }
    case "export": {
      const w = loadWallet();
      if (!w) return fail("no wallet yet — run: canton-agent-wallet create");
      console.error(
        "!  PRIVATE KEY below — anyone who has it controls your funds. Store it securely.\n"
      );
      console.log(w.privateKeyPkcs8Pem);
      break;
    }
    case "import": {
      // Restore a wallet from a backed-up private key (the inverse of `export`).
      // Refuse to clobber an existing wallet — restore goes into a FRESH home.
      if (loadWallet())
        return fail(
          "a wallet already exists in this home — import restores into a FRESH wallet dir.\n" +
            "  point CANTON_AGENT_HOME at an empty directory and re-run."
        );
      const relayUrl = requireRelay(args);
      const keyFile = flag(args, "--key-file");
      let pem: string;
      if (keyFile) pem = readFileSync(keyFile, "utf8");
      else if (!process.stdin.isTTY) pem = await readStdin();
      else
        return fail(
          "no private key — pipe `export` output via stdin or pass --key-file <path>.\n" +
            "  e.g.  canton-agent-wallet export > key.pem  &&  CANTON_AGENT_HOME=./restored \\\n" +
            "          canton-agent-wallet import --relay-url <url> --key-file key.pem"
        );
      const w = await ensureWallet({
        relayUrl,
        network: resolveNetwork(args),
        apiKey: API_KEY,
        key: agentKeyFromPrivatePem(pem),
        restore: true,
      });
      console.log(
        `wallet restored (${w.network})\n` +
          `  party:   ${w.party}\n` +
          `  run: canton-agent-wallet balance`
      );
      break;
    }
    default:
      console.error(
        "canton-agent-wallet: create | address | balance | claim | reclaim --allocation-cid <cid> [--receiver <merchantParty>] | merchant-onboard --facilitator <party> --synchronizer <id> | merchant-onboard-hosted --party <merchantParty> --facilitator <party> --participant-url <url> --synchronizer <id> --user-id <id> | pay <url> | withdraw --to <party> | export | import\n" +
          "  relay required for create/pay/import: --relay-url <url> or CANTON_AGENT_RELAY_URL\n" +
          "  merchant-onboard = EXTERNAL-PARTY merchant (this Ed25519 wallet, via the relay).\n" +
          "  merchant-onboard-hosted = HOSTED-PARTY merchant (party on its OWN Canton node, via that node's Ledger API; OIDC config from env: OIDC_TOKEN_ENDPOINT/OIDC_CLIENT_ID/OIDC_CLIENT_SECRET/LEDGER_API_AUDIENCE/[OIDC_SCOPE])."
      );
      process.exit(cmd ? 1 : 0);
  }
}

main().catch((e: unknown) => {
  const msg = e instanceof Error ? e.message : String(e);
  // Surface the underlying cause — node's `fetch failed` is opaque without it;
  // the cause carries the real reason (ENOTFOUND / ECONNREFUSED / proxy auth).
  const rawCause =
    e && typeof e === "object" && "cause" in e
      ? (e as { cause?: unknown }).cause
      : undefined;
  const causeMsg =
    rawCause instanceof Error
      ? rawCause.message
      : rawCause != null
        ? String(rawCause)
        : "";
  console.error("error:", causeMsg ? `${msg} (cause: ${causeMsg})` : msg);
  // Network-reachability hint: the most common real-world failure is a proxy /
  // blocked egress, which the env-proxy support above fixes once configured.
  if (/fetch failed|ENOTFOUND|ECONNREFUSED|ETIMEDOUT|EAI_AGAIN|UND_ERR/i.test(`${msg} ${causeMsg}`)) {
    console.error(
      "  could not reach the relay. If you are behind a proxy, export HTTPS_PROXY " +
        "(e.g. HTTPS_PROXY=http://user:pass@host:port) — the CLI routes through it. " +
        "Otherwise verify the relay URL is reachable from this machine (try: curl <relay-url>/health)."
    );
  }
  process.exit(1);
});
