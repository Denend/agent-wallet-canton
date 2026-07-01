/**
 * Fail-closed bypass suite for the allocation-api verify-before-sign arm
 * (`assertPreparedAllocationMatches`). Mirrors the cip56 / v1 bypass suites: a
 * MALICIOUS relay returns a prepared `AllocationFactory_Allocate` that diverges
 * from the agent's intent, and the verifier MUST refuse to sign.
 *
 * The decisive allocation-specific anchor is settlement.executor: a relay that
 * names an ATTACKER (not the facilitator) as executor would control the later
 * Allocation_ExecuteTransfer, so the executor pin is as load-bearing as the
 * receiver/amount pins on the pay paths.
 */
import { describe, it, expect } from "vitest";
import {
  assertPreparedAllocationMatches,
  assertHashBinding,
  extractAllocation,
  type PreparedAllocationExpectation,
} from "./verify-prepared.js";
import {
  buildPreparedAllocation,
  allocationArgument,
  vParty,
  vText,
  vTimestamp,
  vDualTimestamp,
  type AllocationOpts,
} from "./_prepared-fixture.js";
import { Value } from "@canton-network/core-ledger-proto";

const SENDER = "agent::1220aaaa";
const RECEIVER = "merchant::1220bbbb";
const EXECUTOR = "facilitator::1220cccc";
const ADMIN = "DSO::1220dddd";
const ATTACKER = "att.acker::1220dead";

const OK: AllocationOpts = {
  sender: SENDER,
  receiver: RECEIVER,
  amount: "0.1000000000",
  admin: ADMIN,
  id: "Amulet",
  executor: EXECUTOR,
};

const EXPECT: PreparedAllocationExpectation = {
  sender: SENDER,
  // OWN-PARTY PIN: the agent's own party (wallet.party) — must equal the
  // extracted transferLeg.sender.
  expectedSender: SENDER,
  receiver: RECEIVER,
  amount: "0.1000000000",
  instrumentId: "Amulet",
  executor: EXECUTOR,
};

describe("assertPreparedAllocationMatches — honest path", () => {
  it("accepts a faithful, fully-labelled allocation", () => {
    expect(() =>
      assertPreparedAllocationMatches(buildPreparedAllocation(OK), EXPECT)
    ).not.toThrow();
  });

  it("accepts a label-free (normalized) allocation by declaration order", () => {
    expect(() =>
      assertPreparedAllocationMatches(
        buildPreparedAllocation({ ...OK, noLabels: true }),
        EXPECT
      )
    ).not.toThrow();
  });

  it("extractAllocation reads the leaves positionally", () => {
    const a = extractAllocation(allocationArgument(OK));
    expect(a.sender).toBe(SENDER);
    expect(a.receiver).toBe(RECEIVER);
    expect(a.amount).toBe("0.1000000000");
    expect(a.instrumentId).toBe("Amulet");
    expect(a.instrumentAdmin).toBe(ADMIN);
    expect(a.executor).toBe(EXECUTOR);
  });

  it("accepts a short-form amount via canonicalization (0.1 == 0.1000000000)", () => {
    expect(() =>
      assertPreparedAllocationMatches(buildPreparedAllocation({ ...OK, amount: "0.1" }), {
        ...EXPECT,
        amount: "0.1",
      })
    ).not.toThrow();
  });
});

describe("assertPreparedAllocationMatches — fail-closed bypasses", () => {
  it("BYPASS executor: relay names an ATTACKER as settlement.executor → reject", () => {
    const attacked = buildPreparedAllocation({ ...OK, executor: ATTACKER });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow(
      /executor/i
    );
  });

  it("BYPASS amount: inflated transferLeg.amount → reject", () => {
    const attacked = buildPreparedAllocation({ ...OK, amount: "9999.0000000000" });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow(
      /amount/i
    );
  });

  it("BYPASS receiver: swapped transferLeg.receiver → reject", () => {
    const attacked = buildPreparedAllocation({ ...OK, receiver: ATTACKER });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow();
  });

  it("BYPASS sender: swapped transferLeg.sender (act_as still agent) → reject", () => {
    const attacked = buildPreparedAllocation({
      ...OK,
      sender: ATTACKER,
      actAs: [SENDER],
    });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow();
  });

  it("BYPASS instrument id: swapped transferLeg.instrumentId.id → reject", () => {
    const attacked = buildPreparedAllocation({ ...OK, id: "Sketchcoin" });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow(
      /instrumentId/i
    );
  });

  it("BYPASS instrument admin (pinned): swapped admin when caller pins it → reject", () => {
    const attacked = buildPreparedAllocation({ ...OK, admin: "EvilDSO::1220beef" });
    expect(() =>
      assertPreparedAllocationMatches(attacked, {
        ...EXPECT,
        instrumentAdmin: ADMIN,
      })
    ).toThrow(/admin/i);
  });

  it("BYPASS deadline: allocateBefore >= settleBefore → reject", () => {
    const now = Date.now();
    const attacked = buildPreparedAllocation({
      ...OK,
      allocateBeforeMicros: (now + 120_000) * 1000,
      settleBeforeMicros: (now + 60_000) * 1000, // BEFORE allocateBefore
    });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow(
      /allocateBefore|settleBefore|deadline/i
    );
  });

  it("BYPASS expired: settleBefore already in the past → reject", () => {
    const now = Date.now();
    const attacked = buildPreparedAllocation({
      ...OK,
      allocateBeforeMicros: (now - 120_000) * 1000,
      settleBeforeMicros: (now - 60_000) * 1000,
    });
    expect(() =>
      assertPreparedAllocationMatches(attacked, { ...EXPECT, nowMs: now })
    ).toThrow(/past|settleBefore/i);
  });

  it("BYPASS executor-alias: executor == receiver (escrow separation broken) → reject", () => {
    // Caller intent says executor==RECEIVER too, so the field pin passes; the
    // explicit alias guard must still reject the collapsed escrow role.
    const attacked = buildPreparedAllocation({ ...OK, executor: RECEIVER });
    expect(() =>
      assertPreparedAllocationMatches(attacked, { ...EXPECT, executor: RECEIVER })
    ).toThrow(/executor|escrow/i);
  });

  it("BYPASS admin-alias: instrumentId.admin == executor → reject", () => {
    const attacked = buildPreparedAllocation({ ...OK, admin: EXECUTOR });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow(
      /admin|escrow/i
    );
  });

  it("BYPASS foreign party: a third party smuggled into transferLeg.meta extra field → reject", () => {
    const attacked = buildPreparedAllocation({
      ...OK,
      legExtraFields: [{ label: "x", value: vParty(ATTACKER) }],
    });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow(
      /unexpected part/i
    );
  });

  it("BYPASS wrong choice: root exercise is not AllocationFactory_Allocate → reject", () => {
    const attacked = buildPreparedAllocation({ ...OK, choiceId: "Allocation_Evil" });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow();
  });

  it("BYPASS act_as: authoritative submitter is not the agent → reject", () => {
    const attacked = buildPreparedAllocation({ ...OK, actAs: [ATTACKER] });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow();
  });

  it("BYPASS synchronizer: SIGNED synchronizer_id != caller intent → reject", () => {
    const attacked = buildPreparedAllocation({ ...OK, synchronizerId: "evil::1220bad" });
    expect(() =>
      assertPreparedAllocationMatches(attacked, {
        ...EXPECT,
        synchronizerId: "sync::1220aaaa",
      })
    ).toThrow(/synchronizer/i);
  });

  it("BYPASS contract id (pinned): exercise targets a different factory cid → reject", () => {
    const attacked = buildPreparedAllocation({ ...OK, contractId: "00other" });
    expect(() =>
      assertPreparedAllocationMatches(attacked, {
        ...EXPECT,
        expectedContractId: "00factory",
      })
    ).toThrow(/contract/i);
  });

  it("BYPASS amount-as-text (type divergence): amount Value is text, not numeric → reject", () => {
    const attacked = buildPreparedAllocation({
      ...OK,
      // a TEXT leaf at the amount position is not a Numeric — extract must reject
      // (a relay cannot disguise the amount as a non-numeric leaf).
      amountValueOverride: vText("0.1000000000"),
    });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow(
      /amount is not numeric|amount/i
    );
  });
});

describe("assertPreparedAllocationMatches — OWN-PARTY SENDER PIN (hardening)", () => {
  it("HARDEN own-party: extracted sender != the agent's own party (expectedSender) → reject", () => {
    // The honest leaves are self-consistent (sender position holds ATTACKER, and
    // the caller-intent `sender` is set to ATTACKER too so the positional pin would
    // PASS), but expectedSender is the agent's real party. The own-party pin must
    // fail closed regardless: the agent will only ever lock ITS OWN funds.
    const attacked = buildPreparedAllocation({ ...OK, sender: ATTACKER, actAs: [ATTACKER] });
    expect(() =>
      assertPreparedAllocationMatches(attacked, {
        ...EXPECT,
        sender: ATTACKER, // positional pin satisfied …
        expectedSender: SENDER, // … but the own-party pin is NOT
      })
    ).toThrow(/own party|transpos/i);
  });

  it("HARDEN transposition: transferLeg.sender/receiver positions SWAPPED → reject via own-party pin", () => {
    // The two adjacent Party leaves are transposed on the wire: the SENDER
    // position now carries the merchant (RECEIVER) and the RECEIVER position the
    // agent. With the declared order taken at face value, extract reads
    // sender=RECEIVER. The own-party pin (expectedSender=SENDER) refuses to sign —
    // this is the load-bearing defense that holds even if the field order itself
    // is wrong, because the agent never signs an allocation whose sender is not
    // its own party.
    const swapped = buildPreparedAllocation({
      ...OK,
      sender: RECEIVER, // merchant in the sender position
      receiver: SENDER, // agent in the receiver position
      actAs: [SENDER], // act_as still the agent (the relay keeps the submitter honest)
    });
    expect(() => assertPreparedAllocationMatches(swapped, EXPECT)).toThrow(
      /own party|transpos/i
    );
  });

  it("HARDEN own-party fires BEFORE the positional pin (clear transposition message)", () => {
    // Same swap, but assert the FAILURE is the own-party message specifically (it
    // runs first), proving the dedicated pin — not an incidental receiver/amount
    // mismatch — is what rejects the transposition.
    const swapped = buildPreparedAllocation({
      ...OK,
      sender: RECEIVER,
      receiver: SENDER,
      actAs: [SENDER],
    });
    expect(() => assertPreparedAllocationMatches(swapped, EXPECT)).toThrow(
      /is not the agent's own party/i
    );
  });
});

describe("assertPreparedAllocationMatches — DEADLINE FAIL-CLOSED (hardening)", () => {
  it("HARDEN missing settleBefore: re-typed to a non-timestamp (text) leaf → reject", () => {
    // A relay re-types the settleBefore deadline leaf as Text, so extract reads it
    // back as undefined (not a timestamp). Previously the ordering+future check was
    // SKIPPED when a deadline was absent; now a missing/typeless deadline itself
    // fails closed.
    const attacked = buildPreparedAllocation({
      ...OK,
      settleBeforeValueOverride: vText("2099-01-01T00:00:00Z"),
    });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow(
      /missing a timestamp deadline|settleBefore/i
    );
  });

  it("HARDEN missing allocateBefore: re-typed to a non-timestamp (text) leaf → reject", () => {
    const attacked = buildPreparedAllocation({
      ...OK,
      allocateBeforeValueOverride: vText("2099-01-01T00:00:00Z"),
    });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow(
      /missing a timestamp deadline|allocateBefore/i
    );
  });

  it("HARDEN keeps allocateBefore >= settleBefore ordering rejection", () => {
    const now = Date.now();
    const attacked = buildPreparedAllocation({
      ...OK,
      allocateBeforeMicros: (now + 120_000) * 1000,
      settleBeforeMicros: (now + 60_000) * 1000, // BEFORE allocateBefore
    });
    expect(() =>
      assertPreparedAllocationMatches(attacked, { ...EXPECT, nowMs: now })
    ).toThrow(/allocateBefore.*>=.*settleBefore|invalid\/un-executable deadline window/i);
  });
});

describe("extractAllocation — Time is read from the REAL fixed64 wire (regression)", () => {
  // REGRESSION for the live-TestNet false-positive: Daml `Value.timestamp`
  // (settlement.allocateBefore[3]/settleBefore[4]) is a protobuf SFIXED64 (wire
  // type 1), NOT a varint. The reader previously used the varint accessor, so on
  // the real wire the deadline read back as ABSENT and a LEGITIMATE allocation
  // tripped the deadline-fail-closed check. These tests encode the deadlines as
  // fixed64 (what the participant actually emits) and prove the read succeeds.
  const now = Date.now();
  const allocateBeforeMicros = (now + 120_000) * 1000;
  const settleBeforeMicros = (now + 300_000) * 1000;

  it("reads allocateBefore/settleBefore as timestamp µs from the fixed64 leaf", () => {
    const a = extractAllocation(
      allocationArgument({ ...OK, allocateBeforeMicros, settleBeforeMicros })
    );
    expect(a.allocateBefore).toBe(String(allocateBeforeMicros));
    expect(a.settleBefore).toBe(String(settleBeforeMicros));
  });

  it("accepts a legitimate allocation whose deadlines are fixed64 (the live shape)", () => {
    // This is the exact case that failed on TestNet before the fix.
    expect(() =>
      assertPreparedAllocationMatches(
        buildPreparedAllocation({ ...OK, allocateBeforeMicros, settleBeforeMicros }),
        { ...EXPECT, nowMs: now }
      )
    ).not.toThrow();
  });

  it("the fixture's fixed64 timestamp is byte-identical to the canonical Canton codec", () => {
    // Pin that our fixture encodes Time EXACTLY as the real participant wire does,
    // so these tests genuinely exercise the production decode path (no
    // fixture-vs-reality drift). 0x29 = (field 5 << 3) | wire 1.
    const ours = vTimestamp(settleBeforeMicros);
    const canonical = Value.toBinary({
      sum: { oneofKind: "timestamp", timestamp: BigInt(settleBeforeMicros) },
    });
    expect(Buffer.from(ours).toString("hex")).toBe(
      Buffer.from(canonical).toString("hex")
    );
    expect(ours.length).toBe(9); // 1 tag byte + 8 fixed64 bytes
    expect(ours[0]).toBe(0x29);
  });

  it("BYPASS duplicate fixed64 deadline (decoy-first/real-second) → reject", () => {
    // A relay sets settleBefore TWICE as fixed64: a far-future decoy first, a
    // past/short real second (last-occurrence-wins on the participant). The
    // fixed64-aware single-member guard must reject the ambiguous Value before any
    // deadline comparison, exactly like the duplicate-int64/numeric guards.
    const attacked = buildPreparedAllocation({
      ...OK,
      settleBeforeValueOverride: vDualTimestamp(
        (now + 999_000) * 1000,
        (now + 300_000) * 1000
      ),
    });
    expect(() => assertPreparedAllocationMatches(attacked, EXPECT)).toThrow(
      /set 2 times|ambiguous/i
    );
  });
});

describe("assertPreparedAllocationMatches — hash binding fail-closed", () => {
  it("refuses to bind when no recompute is supplied and relay hash is not trusted", async () => {
    // Default (empty options) is fail-closed: a value-moving allocate must not
    // sign without a recompute or an explicit trustRelayHash.
    await expect(
      assertHashBinding(buildPreparedAllocation(OK), "deadbeef", {})
    ).rejects.toThrow();
  });
});
