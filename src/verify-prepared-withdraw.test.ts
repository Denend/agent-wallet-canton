/**
 * FAIL-CLOSED verify arm for the reclaim path (`Allocation_Withdraw`, Track B
 * "locked funds always recoverable").
 *
 * THREAT MODEL. The agent asks the relay to PREPARE an `Allocation_Withdraw` on
 * its OWN AmuletAllocation, returning the locked funds to the agent. Even though
 * the choice returns funds to the sender by construction, the agent must NOT
 * blind-sign: a malicious relay could return a DIFFERENT (value-moving) choice,
 * a withdraw of a DIFFERENT contract, an injected outbound transfer leg as a
 * consequence, or the same choice submitted under a FOREIGN party. The withdraw
 * verify arm (`assertPreparedAllocationWithdrawMatches`) mirrors the accept arm
 * and adds a REQUIRED contract-id pin + a self-only foreign-party backstop, so
 * every one of those is rejected. These tests assert the bypasses are refused
 * and the honest shape passes. DO NOT loosen them.
 */
import { describe, it, expect } from "vitest";
import {
  assertPreparedAllocationWithdrawMatches,
  PreparedTransferMismatchError,
} from "./verify-prepared.js";
import { buildPreparedWithdraw, vRecord, vParty } from "./_prepared-fixture.js";

const AGENT = "agent::1220abcd";
const ATTACKER = "att.acker::1220dead";
const ALLOC = "00alloc-self";
// "Design B" DIRECT allocation receiver — the MERCHANT (not the facilitator, as in
// "Design A" escrow). A real expire-lock `Allocation_Withdraw` choice-context
// references this party, which is none of {self, facilitator, instrumentAdmin}.
const MERCHANT = "merchant::1220beef";
const FACILITATOR = "facilitator::1220face";

describe("assertPreparedAllocationWithdrawMatches — happy path", () => {
  it("ACCEPTS a single Allocation_Withdraw on the caller's own cid, act_as self, no foreign party", () => {
    const b64 = buildPreparedWithdraw({ selfParty: AGENT, allocationCid: ALLOC });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        nowMs: Date.now(),
      })
    ).not.toThrow();
  });

  it("ACCEPTS the real reclaim shape: Withdraw root + Archive consequence", () => {
    const b64 = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      consequenceChoiceIds: ["Archive"],
    });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        nowMs: Date.now(),
      })
    ).not.toThrow();
  });
});

describe("assertPreparedAllocationWithdrawMatches — fail-closed bypasses", () => {
  // BYPASS 1 — relay swaps the choice to a value-MOVING one.
  it("REJECTS a relay swapping the choice to Allocation_ExecuteTransfer", () => {
    const b64 = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      choiceId: "Allocation_ExecuteTransfer",
    });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        nowMs: Date.now(),
      })
    ).toThrow(PreparedTransferMismatchError);
  });

  it("REJECTS a relay swapping the choice to a TransferFactory_Transfer drain", () => {
    const b64 = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      choiceId: "TransferFactory_Transfer",
    });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        nowMs: Date.now(),
      })
    ).toThrow(PreparedTransferMismatchError);
  });

  // BYPASS 2 — relay points the withdraw at a DIFFERENT contract.
  it("REJECTS a withdraw whose Exercise.contract_id != the caller's allocationCid", () => {
    const b64 = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: "00alloc-OTHER",
    });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC, // caller intended a DIFFERENT cid
        nowMs: Date.now(),
      })
    ).toThrow(PreparedTransferMismatchError);
  });

  // BYPASS 3 — relay injects an outbound transfer leg as a consequence.
  it("REJECTS an injected outbound TransferFactory_Transfer consequence (drain)", () => {
    const b64 = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      consequenceChoiceIds: ["Archive", "TransferFactory_Transfer"],
    });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        nowMs: Date.now(),
      })
    ).toThrow(PreparedTransferMismatchError);
  });

  it("REJECTS a foreign-party leaf smuggled into the withdraw chosen_value", () => {
    // A relay injects the attacker party into the Allocation_Withdraw argument
    // (e.g. as a fake redirect leaf). The self-only foreign-party backstop must
    // reject it — Allocation_Withdraw returns funds to the sender alone.
    const b64 = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      chosenValue: vRecord([
        { label: "extraArgs", value: vRecord([{ label: "meta", value: vRecord([]) }]) },
        { label: "redirect", value: vParty(ATTACKER) },
      ]),
    });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        nowMs: Date.now(),
      })
    ).toThrow(PreparedTransferMismatchError);
  });

  // BYPASS 4 — wrong actAs / foreign submitter party.
  it("REJECTS a withdraw submitted under a FOREIGN party (act_as != self)", () => {
    const b64 = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      actAs: [ATTACKER],
    });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        nowMs: Date.now(),
      })
    ).toThrow(PreparedTransferMismatchError);
  });

  it("REJECTS a withdraw whose act_as ADDS a foreign party alongside self", () => {
    const b64 = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      actAs: [AGENT, ATTACKER],
    });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        nowMs: Date.now(),
      })
    ).toThrow(PreparedTransferMismatchError);
  });
});

describe("assertPreparedAllocationWithdrawMatches — Design B (direct, receiver=MERCHANT)", () => {
  /**
   * A "Design B" DIRECT allocation has receiver == MERCHANT, so the legitimate
   * on-ledger `Allocation_Withdraw` expire-lock choice-context references the
   * MERCHANT party. We simulate that party appearing in the withdraw chosen_value
   * (the same place the expire-lock context rides, and the same leaf position the
   * "smuggled foreign party" bypass test above uses). The pinned-receiver knob
   * must let the LEDGER-valid withdraw through while staying strictly fail-closed:
   * opt-in only, and ONLY the exact pinned receiver — never a wildcard.
   */
  const withdrawCtxReferencing = (party: string): string =>
    buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      // expire-lock choice-context referencing the allocation's receiver (merchant).
      chosenValue: vRecord([
        { label: "extraArgs", value: vRecord([{ label: "meta", value: vRecord([]) }]) },
        { label: "context", value: vRecord([{ label: "receiver", value: vParty(party) }]) },
      ]),
    });

  // (a) DESIGN B HAPPY: the context references the pinned merchant receiver → passes.
  it("ACCEPTS a withdraw whose context references the PINNED merchant receiver", () => {
    const b64 = withdrawCtxReferencing(MERCHANT);
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        receiver: MERCHANT, // caller pins the allocation's (Design B) receiver
        nowMs: Date.now(),
      })
    ).not.toThrow();
  });

  // (b) OPT-IN / FAIL-CLOSED: the SAME context WITHOUT passing receiver → rejected.
  it("REJECTS the SAME context when the merchant receiver is NOT pinned (opt-in, fail-closed)", () => {
    const b64 = withdrawCtxReferencing(MERCHANT);
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        // receiver intentionally OMITTED — the merchant must NOT be allowed by default.
        nowMs: Date.now(),
      })
    ).toThrow(PreparedTransferMismatchError);
  });

  // (c) ONLY THE EXACT PINNED RECEIVER: a DIFFERENT (unpinned) party in the context
  // is rejected even when a receiver IS pinned — the knob is not a wildcard.
  it("REJECTS a DIFFERENT party in the context even when a receiver is pinned", () => {
    const b64 = withdrawCtxReferencing(ATTACKER); // context references an UNPINNED party
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        receiver: MERCHANT, // a receiver is pinned, but it is NOT the attacker
        nowMs: Date.now(),
      })
    ).toThrow(PreparedTransferMismatchError);
  });

  // Defense-in-depth: pinning the receiver does NOT relax any other gate — a
  // foreign SUBMITTER (act_as) is still rejected even with a valid receiver pin.
  it("REJECTS a foreign act_as even when the merchant receiver is pinned", () => {
    const b64 = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      actAs: [ATTACKER],
      chosenValue: vRecord([
        { label: "extraArgs", value: vRecord([{ label: "meta", value: vRecord([]) }]) },
        { label: "context", value: vRecord([{ label: "receiver", value: vParty(MERCHANT) }]) },
      ]),
    });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        receiver: MERCHANT,
        nowMs: Date.now(),
      })
    ).toThrow(PreparedTransferMismatchError);
  });
});

describe("assertPreparedAllocationWithdrawMatches — Design A regression (receiver omitted)", () => {
  // (d) DESIGN A: receiver omitted == today's behavior exactly. The plain
  // funds-back withdraw (no merchant in the context) still passes with no receiver
  // pinned, and a facilitator-only pin (Design A escrow, receiver == facilitator)
  // is likewise unaffected.
  it("ACCEPTS the plain self-withdraw with NO receiver pinned (unchanged)", () => {
    const b64 = buildPreparedWithdraw({ selfParty: AGENT, allocationCid: ALLOC });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        nowMs: Date.now(),
      })
    ).not.toThrow();
  });

  it("ACCEPTS a facilitator-pinned withdraw with NO receiver (Design A escrow, unchanged)", () => {
    // Design A: receiver == executor == facilitator, so the context references the
    // facilitator — permitted by the facilitator pin, with receiver omitted.
    const b64 = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      chosenValue: vRecord([
        { label: "extraArgs", value: vRecord([{ label: "meta", value: vRecord([]) }]) },
        { label: "context", value: vRecord([{ label: "executor", value: vParty(FACILITATOR) }]) },
      ]),
    });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        facilitator: FACILITATOR, // Design A facilitator pin, receiver OMITTED
        nowMs: Date.now(),
      })
    ).not.toThrow();
  });

  it("REJECTS a foreign party when NEITHER receiver NOR facilitator is pinned (unchanged self-only)", () => {
    // The original self-only backstop is preserved: any non-self party is foreign
    // when no opt-in pin is supplied.
    const b64 = buildPreparedWithdraw({
      selfParty: AGENT,
      allocationCid: ALLOC,
      chosenValue: vRecord([
        { label: "extraArgs", value: vRecord([{ label: "meta", value: vRecord([]) }]) },
        { label: "redirect", value: vParty(ATTACKER) },
      ]),
    });
    expect(() =>
      assertPreparedAllocationWithdrawMatches(b64, {
        selfParty: AGENT,
        allocationCid: ALLOC,
        nowMs: Date.now(),
      })
    ).toThrow(PreparedTransferMismatchError);
  });
});
