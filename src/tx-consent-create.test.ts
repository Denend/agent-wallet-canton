/**
 * Tests for the agent-wallet x402-direct "Design B" onboarding tx functions
 * (`createSenderConsent` / `createMerchantConsent`): the agent SIGNS ITS OWN
 * standing consent create through the relay's prepare/execute, gated by
 * verify-before-sign (the consent-create arm). Mirrors tx.test.ts's fetch-stub
 * pattern; the HONEST relay returns a fixture-built consent CREATE prepared tx, a
 * TAMPERED relay returns a substituted-facilitator create (rejected, no execute).
 */
import { describe, it, expect, vi, afterEach } from "vitest";
import { createHash } from "node:crypto";
import { createSenderConsent, createMerchantConsent } from "./tx.js";
import { RelayClient } from "./relay-client.js";
import { generateAgentKey } from "./keys.js";
import { PreparedTransferMismatchError, type HashBindingOptions } from "./verify-prepared.js";
import type { AgentWallet } from "./store.js";
import { buildPreparedConsentCreate } from "./_prepared-fixture.js";

function RECOMPUTE(b64: string): string {
  return createHash("sha256").update(Buffer.from(b64, "base64")).digest("base64");
}
const BOUND: HashBindingOptions = { recomputeHash: RECOMPUTE };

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

interface Script {
  /** Build the prepared bytes the relay returns from the create command it was
   *  asked to prepare. Default: an honest consent create echoing the command. */
  prepared?: (consent: "sender" | "merchant", createArgs: Record<string, string>) => string;
  onExecute?: (body: Record<string, unknown>) => void;
}

function stubRelay(script: Script = {}): { executed: () => boolean; prepareBody: () => Record<string, unknown> | undefined } {
  let executed = false;
  let prepareBody: Record<string, unknown> | undefined;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: { body?: string } = {}) => {
      if (url.endsWith("/v1/wallet/submit/prepare")) {
        const b = JSON.parse(init.body ?? "{}");
        prepareBody = b;
        const cmd = b.commands[0].CreateCommand;
        const args = cmd.createArguments as Record<string, string>;
        const consent: "sender" | "merchant" =
          "sender" in args ? "sender" : "merchant";
        const prepared = script.prepared
          ? script.prepared(consent, args)
          : buildPreparedConsentCreate({
              selfParty: args[consent]!,
              facilitator: args.facilitator!,
              consent,
              synchronizerId: SYNC,
            });
        return new Response(
          JSON.stringify({ preparedTransaction: prepared, hash: RECOMPUTE(prepared) }),
          { status: 200 }
        );
      }
      if (url.endsWith("/v1/wallet/submit/execute")) {
        executed = true;
        script.onExecute?.(JSON.parse(init.body ?? "{}"));
        return new Response(JSON.stringify({ updateId: "u-consent" }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    })
  );
  return { executed: () => executed, prepareBody: () => prepareBody };
}

afterEach(() => vi.unstubAllGlobals());

describe("createSenderConsent (verify-before-sign)", () => {
  it("happy path: builds a SenderConsent CreateCommand, verifies, signs, executes, returns updateId", async () => {
    const r = stubRelay();
    const updateId = await createSenderConsent(new RelayClient({ relayUrl: "http://relay" }), wallet(), {
      facilitator: FAC,
      synchronizerId: SYNC,
      hashBinding: BOUND,
    });
    expect(updateId).toBe("u-consent");
    expect(r.executed()).toBe(true);
    // The create command is a CreateCommand of SenderConsent with {sender=self, facilitator}.
    const body = r.prepareBody()!;
    const cmd = (body.commands as Array<{ CreateCommand: { templateId: string; createArguments: Record<string, string> } }>)[0]!.CreateCommand;
    expect(cmd.templateId).toBe("#x402-direct:X402Direct:SenderConsent");
    expect(cmd.createArguments).toEqual({ sender: AGENT_PARTY, facilitator: FAC });
    expect(body.actAs).toEqual([AGENT_PARTY]);
    // The caller-intent synchronizer is threaded into the prepare body.
    expect(body.synchronizerId).toBe(SYNC);
  });

  it("REJECTS a relay that substitutes the facilitator in the prepared consent (no execute)", async () => {
    const r = stubRelay({
      prepared: (consent, args) =>
        buildPreparedConsentCreate({
          selfParty: args[consent]!,
          facilitator: "attacker::1220dead", // relay swapped the facilitator
          consent,
          synchronizerId: SYNC,
        }),
    });
    await expect(
      createSenderConsent(new RelayClient({ relayUrl: "http://relay" }), wallet(), {
        facilitator: FAC,
        synchronizerId: SYNC,
        hashBinding: BOUND,
      })
    ).rejects.toThrow(PreparedTransferMismatchError);
    expect(r.executed()).toBe(false);
  });
});

describe("createMerchantConsent (verify-before-sign)", () => {
  it("happy path: builds a MerchantConsent CreateCommand, verifies, signs, executes, returns updateId", async () => {
    const r = stubRelay();
    const updateId = await createMerchantConsent(new RelayClient({ relayUrl: "http://relay" }), wallet(), {
      facilitator: FAC,
      synchronizerId: SYNC,
      hashBinding: BOUND,
    });
    expect(updateId).toBe("u-consent");
    expect(r.executed()).toBe(true);
    const body = r.prepareBody()!;
    const cmd = (body.commands as Array<{ CreateCommand: { templateId: string; createArguments: Record<string, string> } }>)[0]!.CreateCommand;
    expect(cmd.templateId).toBe("#x402-direct:X402Direct:MerchantConsent");
    expect(cmd.createArguments).toEqual({ merchant: AGENT_PARTY, facilitator: FAC });
  });

  it("REJECTS a relay that swaps the create for a value-moving exercise (no execute)", async () => {
    const r = stubRelay({
      prepared: (consent, args) =>
        buildPreparedConsentCreate({
          selfParty: args[consent]!,
          facilitator: args.facilitator!,
          consent,
          asExerciseChoiceId: "Allocation_ExecuteTransfer", // relay swapped to a drain
          synchronizerId: SYNC,
        }),
    });
    await expect(
      createMerchantConsent(new RelayClient({ relayUrl: "http://relay" }), wallet(), {
        facilitator: FAC,
        synchronizerId: SYNC,
        hashBinding: BOUND,
      })
    ).rejects.toThrow(PreparedTransferMismatchError);
    expect(r.executed()).toBe(false);
  });
});
