/**
 * ADVERSARY — the reclaim path (tx.ts `reclaimAllocation`, Track B).
 *
 * THREAT MODEL: the relay is MALICIOUS; it returns the `preparedTransaction`
 * bytes + the `hash` the agent signs and re-submits. `reclaimAllocation` must NOT
 * blind-sign. It must structurally bind the prepared transaction to a single
 * `Allocation_Withdraw` on EXACTLY the caller's allocation cid, submitted by the
 * agent, with no outbound leg / foreign party — AND bind the signed hash to those
 * bytes, fail-closed — exactly like the claim/pay paths. A test that FAILS (a
 * relay-swapped choice / different contract / drain is signed + executed) is the
 * REAL bypass; fix it in production. DO NOT loosen this test.
 */
import { describe, it, expect, vi, afterEach } from "vitest";
import { createHash } from "node:crypto";
import { reclaimAllocation } from "./tx.js";
import { RelayClient } from "./relay-client.js";
import { generateAgentKey } from "./keys.js";
import {
  PreparedTransferMismatchError,
  type HashBindingOptions,
} from "./verify-prepared.js";
import type { AgentWallet } from "./store.js";
import {
  buildPreparedWithdraw,
  buildPrepared,
  buildPreparedV1,
  vRecord,
  vParty,
} from "./_prepared-fixture.js";

/** Deterministic stand-in for Canton's V2 hash (plain sha256 of the bytes). */
function RECOMPUTE(b64: string): string {
  return createHash("sha256").update(Buffer.from(b64, "base64")).digest("base64");
}
/** A configured hash binding, so these tests isolate the STRUCTURAL withdraw gate
 *  (a tamper is rejected because it is NOT a self-withdraw of the caller's cid,
 *  not merely because the default fail-closed hash binding refused). */
const BOUND: HashBindingOptions = { recomputeHash: RECOMPUTE };

const AGENT = "agent::1220abcd";
const ATTACKER = "att.acker::1220dead";
const DSO = "DSO::1220cafe";
const ALLOC = "00alloc-self";

function wallet(): AgentWallet {
  const k = generateAgentKey();
  return {
    network: "canton:testnet",
    relayUrl: "http://relay",
    party: AGENT,
    publicKeySpkiB64: k.publicKeySpkiB64,
    privateKeyPkcs8Pem: k.privateKeyPkcs8Pem,
    publicKeyFingerprint: "agentfp",
    createdAt: "t",
  };
}

/**
 * Stub a relay whose `submit/prepare` returns whatever `prepared` yields, paired
 * with the matching honest V2 hash. The agent's wallet party is fixed to AGENT so
 * the fixtures' act_as = AGENT lines up. Captures whether `execute` was reached.
 */
function stubReclaimRelay(prepared: string): { executed: () => boolean } {
  let executed = false;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      if (url.endsWith("/v1/wallet/resolve/withdraw")) {
        return new Response(
          JSON.stringify({ choiceContextData: {}, disclosedContracts: [] }),
          { status: 200 }
        );
      }
      if (url.endsWith("/v1/wallet/submit/prepare")) {
        return new Response(
          JSON.stringify({ preparedTransaction: prepared, hash: RECOMPUTE(prepared) }),
          { status: 200 }
        );
      }
      if (url.endsWith("/v1/wallet/submit/execute")) {
        executed = true;
        return new Response(JSON.stringify({ updateId: "u1" }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    })
  );
  return { executed: () => executed };
}

afterEach(() => vi.unstubAllGlobals());

describe("reclaimAllocation — blind-sign bypass on the reclaim path", () => {
  it("ACCEPTS the honest Allocation_Withdraw shape on the caller's own cid (executes)", async () => {
    const honest = buildPreparedWithdraw({ selfParty: AGENT, allocationCid: ALLOC });
    const r = stubReclaimRelay(honest);
    const updateId = await reclaimAllocation(
      new RelayClient({ relayUrl: "http://relay" }),
      wallet(),
      { allocationCid: ALLOC, hashBinding: BOUND }
    );
    expect(updateId).toBe("u1");
    expect(r.executed()).toBe(true);
  });

  it("REJECTS a relay swapping the choice to Allocation_ExecuteTransfer (no execute)", async () => {
    const swap = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      choiceId: "Allocation_ExecuteTransfer",
    });
    const r = stubReclaimRelay(swap);
    await expect(
      reclaimAllocation(new RelayClient({ relayUrl: "http://relay" }), wallet(), {
        allocationCid: ALLOC,
        hashBinding: BOUND,
      })
    ).rejects.toBeInstanceOf(PreparedTransferMismatchError);
    expect(r.executed()).toBe(false);
  });

  it("REJECTS a relay pointing the withdraw at a DIFFERENT contract (no execute)", async () => {
    const wrongCid = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: "00alloc-OTHER",
    });
    const r = stubReclaimRelay(wrongCid);
    await expect(
      reclaimAllocation(new RelayClient({ relayUrl: "http://relay" }), wallet(), {
        allocationCid: ALLOC, // caller intended a DIFFERENT cid
        hashBinding: BOUND,
      })
    ).rejects.toBeInstanceOf(PreparedTransferMismatchError);
    expect(r.executed()).toBe(false);
  });

  it("REJECTS a relay returning an OUTBOUND cip56 transfer DRAIN instead of a withdraw (no execute)", async () => {
    const drain = buildPrepared({
      sender: AGENT,
      receiver: ATTACKER,
      amount: "9999.0000000000",
      admin: DSO,
      id: "Amulet",
    });
    const r = stubReclaimRelay(drain);
    await expect(
      reclaimAllocation(new RelayClient({ relayUrl: "http://relay" }), wallet(), {
        allocationCid: ALLOC,
        hashBinding: BOUND,
      })
    ).rejects.toBeInstanceOf(PreparedTransferMismatchError);
    expect(r.executed()).toBe(false);
  });

  it("REJECTS a relay returning an OUTBOUND v1 CreateTransferCommand DRAIN (no execute)", async () => {
    const drain = buildPreparedV1({
      sender: AGENT,
      receiver: ATTACKER,
      delegate: ATTACKER,
      amount: "9999.0000000000",
      nonce: 1,
      expectedDso: DSO,
    });
    const r = stubReclaimRelay(drain);
    await expect(
      reclaimAllocation(new RelayClient({ relayUrl: "http://relay" }), wallet(), {
        allocationCid: ALLOC,
        hashBinding: BOUND,
      })
    ).rejects.toBeInstanceOf(PreparedTransferMismatchError);
    expect(r.executed()).toBe(false);
  });

  it("REJECTS a withdraw submitted under a FOREIGN party (no execute)", async () => {
    const foreign = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      actAs: [ATTACKER],
    });
    const r = stubReclaimRelay(foreign);
    await expect(
      reclaimAllocation(new RelayClient({ relayUrl: "http://relay" }), wallet(), {
        allocationCid: ALLOC,
        hashBinding: BOUND,
      })
    ).rejects.toBeInstanceOf(PreparedTransferMismatchError);
    expect(r.executed()).toBe(false);
  });

  // Design B DIRECT (receiver == MERCHANT): the legitimate expire-lock withdraw
  // context references the merchant. Through the REAL helper, passing the pinned
  // receiver lets it through; omitting it stays fail-closed.
  const MERCHANT = "merchant::1220beef";
  const directWithdrawCtx = (): string =>
    buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      chosenValue: vRecord([
        { label: "extraArgs", value: vRecord([{ label: "meta", value: vRecord([]) }]) },
        { label: "context", value: vRecord([{ label: "receiver", value: vParty(MERCHANT) }]) },
      ]),
    });

  it("ACCEPTS a Design B withdraw when the merchant receiver is pinned (executes)", async () => {
    const r = stubReclaimRelay(directWithdrawCtx());
    const updateId = await reclaimAllocation(
      new RelayClient({ relayUrl: "http://relay" }),
      wallet(),
      { allocationCid: ALLOC, receiver: MERCHANT, hashBinding: BOUND }
    );
    expect(updateId).toBe("u1");
    expect(r.executed()).toBe(true);
  });

  it("REJECTS the SAME Design B withdraw when the receiver is NOT pinned (no execute)", async () => {
    const r = stubReclaimRelay(directWithdrawCtx());
    await expect(
      reclaimAllocation(new RelayClient({ relayUrl: "http://relay" }), wallet(), {
        allocationCid: ALLOC, // receiver intentionally OMITTED
        hashBinding: BOUND,
      })
    ).rejects.toBeInstanceOf(PreparedTransferMismatchError);
    expect(r.executed()).toBe(false);
  });
});
