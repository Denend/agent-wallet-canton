/**
 * Bug-1 regression (dev report, allocation-direct on MainNet).
 *
 * The CLI `merchant-onboard` / `sender-onboard` call createMerchantConsent /
 * createSenderConsent WITHOUT an explicit hashBinding. createDirectConsent used to
 * forward that `undefined` binding straight to prepareSignExecute, which then
 * REFUSED TO SIGN:
 *
 *   "cannot bind the relay-returned hash to the validated prepared-transaction
 *    bytes: no hash recomputation is available and trustRelayHash is not set."
 *
 * The fix defaults to `args.hashBinding ?? resolveHashBinding()` — exactly like the
 * claimAll / withdraw / reclaim paths. These tests mock resolveHashBinding to a
 * constant recompute and assert that calling WITHOUT a hashBinding now resolves
 * one, passes the binding check against the relay's matching hash, and executes.
 *
 * With the bug present, prepareSignExecute throws the "no hash recomputation"
 * refusal and no updateId is returned, so these tests fail — the regression guard.
 */
import { describe, it, expect, vi, afterEach } from "vitest";

// Mock the hash-binding resolver to a constant recompute. The factory references
// only a string literal (no outside variables), so there is no vi.mock hoisting
// hazard. verify-prepared.ts (the real binding check + structural verify) is NOT
// mocked, so the binding is genuinely re-checked: recompute(bytes) === relayHash.
vi.mock("./hash-binding.js", () => ({
  resolveHashBinding: () => ({ recomputeHash: () => "MOCKHASH" }),
}));

import { createSenderConsent, createMerchantConsent } from "./tx.js";
import { RelayClient } from "./relay-client.js";
import { generateAgentKey } from "./keys.js";
import type { AgentWallet } from "./store.js";
import { buildPreparedConsentCreate } from "./_prepared-fixture.js";

const AGENT_PARTY = "agent::1220abcd";
const FAC = "fac.ilitator::1220beef";
const SYNC = "global-domain::1220xyz";

function wallet(): AgentWallet {
  const k = generateAgentKey();
  return {
    network: "canton:testnet",
    relayUrl: "http://relay",
    party: AGENT_PARTY,
    publicKeySpkiB64: k.publicKeySpkiB64,
    privateKeyPkcs8Pem: k.privateKeyPkcs8Pem,
    publicKeyFingerprint: "agentfp",
    createdAt: "t",
  };
}

/** Honest relay returning a fixture-built consent create whose `hash` equals what
 *  the (mocked) recompute produces, so the binding check passes. */
function stubRelay(): { executed: () => boolean } {
  let executed = false;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: { body?: string } = {}) => {
      if (url.endsWith("/v1/wallet/submit/prepare")) {
        const b = JSON.parse(init.body ?? "{}");
        const cmd = b.commands[0].CreateCommand;
        const args = cmd.createArguments as Record<string, string>;
        const consent: "sender" | "merchant" =
          "sender" in args ? "sender" : "merchant";
        const prepared = buildPreparedConsentCreate({
          selfParty: args[consent]!,
          facilitator: args.facilitator!,
          consent,
          synchronizerId: SYNC,
        });
        return new Response(
          JSON.stringify({ preparedTransaction: prepared, hash: "MOCKHASH" }),
          { status: 200 }
        );
      }
      if (url.endsWith("/v1/wallet/submit/execute")) {
        executed = true;
        return new Response(JSON.stringify({ updateId: "u-consent" }), {
          status: 200,
        });
      }
      return new Response("not found", { status: 404 });
    })
  );
  return { executed: () => executed };
}

afterEach(() => vi.unstubAllGlobals());

describe("Bug-1 regression: consent-create defaults the hash binding", () => {
  it("createMerchantConsent with NO hashBinding resolves one (does not refuse to sign) and executes", async () => {
    const r = stubRelay();
    const updateId = await createMerchantConsent(
      new RelayClient({ relayUrl: "http://relay" }),
      wallet(),
      { facilitator: FAC, synchronizerId: SYNC } // <- no hashBinding (the CLI path)
    );
    expect(updateId).toBe("u-consent");
    expect(r.executed()).toBe(true);
  });

  it("createSenderConsent with NO hashBinding resolves one and executes", async () => {
    const r = stubRelay();
    const updateId = await createSenderConsent(
      new RelayClient({ relayUrl: "http://relay" }),
      wallet(),
      { facilitator: FAC, synchronizerId: SYNC } // <- no hashBinding
    );
    expect(updateId).toBe("u-consent");
    expect(r.executed()).toBe(true);
  });
});
