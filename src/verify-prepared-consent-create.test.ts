/**
 * verify-before-sign tests for the x402-direct "Design B" CONSENT CREATE arm
 * (`assertPreparedConsentCreateMatches`), driven through real fixture-built
 * PreparedTransaction bytes (NOT mocks). Mirrors verify-prepared-escrow-accept.test.ts
 * (the closest analog: a funds-NEUTRAL create the agent signs).
 *
 * Covers the honest SenderConsent / MerchantConsent create shapes, plus the
 * fail-closed attacks: a value-moving root exercise (relay-swapped choice), a
 * relay-substituted facilitator, a wrong self-party, a foreign act_as, a foreign
 * party leaf smuggled into the create argument, a second root leg, and the
 * created-template + self-party label pins.
 */
import { describe, it, expect } from "vitest";
import {
  assertPreparedConsentCreateMatches,
  PreparedTransferMismatchError,
} from "./verify-prepared.js";
import {
  buildPreparedConsentCreate,
  consentCreateArgument,
  vRecord,
  vParty,
} from "./_prepared-fixture.js";

const AGENT = "agent::1220abcd"; // the signing party (sender or merchant)
const FAC = "fac.ilitator::1220beef"; // the facilitator the consent names
const ATTACKER = "att.acker::1220dead";
const SYNC = "sync::1220aaaa";

function expectSender(over: Record<string, unknown> = {}) {
  return { selfParty: AGENT, facilitator: FAC, consent: "sender" as const, synchronizerId: SYNC, nowMs: Date.now(), ...over };
}
function expectMerchant(over: Record<string, unknown> = {}) {
  return { selfParty: AGENT, facilitator: FAC, consent: "merchant" as const, synchronizerId: SYNC, nowMs: Date.now(), ...over };
}

describe("assertPreparedConsentCreateMatches — happy path", () => {
  it("ACCEPTS a single SenderConsent create by the agent naming {self, facilitator}", () => {
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: FAC,
      consent: "sender",
      synchronizerId: SYNC,
    });
    expect(() => assertPreparedConsentCreateMatches(b64, expectSender())).not.toThrow();
  });

  it("ACCEPTS a single MerchantConsent create by the agent naming {self, facilitator}", () => {
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: FAC,
      consent: "merchant",
      synchronizerId: SYNC,
    });
    expect(() => assertPreparedConsentCreateMatches(b64, expectMerchant())).not.toThrow();
  });

  it("ACCEPTS when the create carries no template id (normalized wire — self-anchored on principals)", () => {
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: FAC,
      consent: "sender",
      omitTemplateId: true,
      synchronizerId: SYNC,
    });
    expect(() => assertPreparedConsentCreateMatches(b64, expectSender())).not.toThrow();
  });
});

describe("assertPreparedConsentCreateMatches — fail-closed attacks", () => {
  it("REJECTS a value-moving root exercise (relay swapped the create for a drain)", () => {
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: FAC,
      consent: "sender",
      asExerciseChoiceId: "Allocation_ExecuteTransfer",
      synchronizerId: SYNC,
    });
    expect(() => assertPreparedConsentCreateMatches(b64, expectSender())).toThrow(
      PreparedTransferMismatchError
    );
  });

  it("REJECTS a relay-substituted facilitator (a different [1] party that could later mint+settle)", () => {
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: ATTACKER, // the create names the attacker as facilitator
      consent: "sender",
      synchronizerId: SYNC,
    });
    // Caller intent pins FAC; the create's facilitator is ATTACKER → reject.
    expect(() => assertPreparedConsentCreateMatches(b64, expectSender())).toThrow(
      /facilitator/
    );
  });

  it("REJECTS a self-party that is not the agent ([0] != selfParty)", () => {
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: FAC,
      consent: "sender",
      // The create argument records a DIFFERENT sender than the act_as agent.
      argOverride: consentCreateArgument({ selfLabel: "sender", self: ATTACKER, facilitator: FAC }),
      synchronizerId: SYNC,
    });
    expect(() => assertPreparedConsentCreateMatches(b64, expectSender())).toThrow(
      PreparedTransferMismatchError
    );
  });

  it("REJECTS a foreign act_as (submitter is not the agent)", () => {
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: FAC,
      consent: "sender",
      actAs: [ATTACKER],
      synchronizerId: SYNC,
    });
    expect(() => assertPreparedConsentCreateMatches(b64, expectSender())).toThrow(
      PreparedTransferMismatchError
    );
  });

  it("REJECTS a foreign party leaf smuggled into the create argument", () => {
    // An honest consent argument is {[0] self, [1] facilitator}; appending a third
    // party leaf is a smuggled recipient the foreign-party backstop must catch.
    const arg = vRecord([
      { label: "sender", value: vParty(AGENT) },
      { label: "facilitator", value: vParty(FAC) },
      { label: "smuggled", value: vParty(ATTACKER) },
    ]);
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: FAC,
      consent: "sender",
      argOverride: arg,
      synchronizerId: SYNC,
    });
    expect(() => assertPreparedConsentCreateMatches(b64, expectSender())).toThrow(
      PreparedTransferMismatchError
    );
  });

  it("REJECTS a second top-level CREATE root (single-root invariant)", () => {
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: FAC,
      consent: "sender",
      secondRootParties: [ATTACKER],
      synchronizerId: SYNC,
    });
    expect(() => assertPreparedConsentCreateMatches(b64, expectSender())).toThrow(
      PreparedTransferMismatchError
    );
  });

  it("REJECTS a wrong created-template (a confusable same-shape template)", () => {
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: FAC,
      consent: "sender",
      templateId: "evil-pkg:X402Direct:NotSenderConsent",
      synchronizerId: SYNC,
    });
    expect(() => assertPreparedConsentCreateMatches(b64, expectSender())).toThrow(
      PreparedTransferMismatchError
    );
  });

  it("REJECTS when the SIGNED synchronizer differs from caller intent", () => {
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: FAC,
      consent: "sender",
      synchronizerId: "other-domain::1220ffff",
    });
    expect(() =>
      assertPreparedConsentCreateMatches(b64, expectSender({ synchronizerId: SYNC }))
    ).toThrow(PreparedTransferMismatchError);
  });

  it("REJECTS a MerchantConsent verified with the wrong consent kind (sender label) — template/label pin", () => {
    // Bytes are a MerchantConsent create, but the caller verifies with consent:"sender"
    // → the created-template + [0] label pins mismatch → reject.
    const b64 = buildPreparedConsentCreate({
      selfParty: AGENT,
      facilitator: FAC,
      consent: "merchant",
      synchronizerId: SYNC,
    });
    expect(() => assertPreparedConsentCreateMatches(b64, expectSender())).toThrow(
      PreparedTransferMismatchError
    );
  });
});
