/**
 * Tests for the relay-signer's `signAllocationDirect` arm (Design B "2-tx DIRECT").
 * The arm orchestrates: enforce spend limits → ensure the standing both-party
 * DirectSettlementConsent (mint; on first-payment failure create the sender's own
 * SenderConsent and retry the mint ONCE) → `allocate` (receiver = merchant,
 * executor = facilitator) → return the allocation proof + the directConsentCid.
 *
 * We MOCK `./tx.js` (allocate + createSenderConsent) and `./relay-client.js`
 * (RelayClient.mintDirectConsent) to isolate that orchestration — the on-ledger
 * lock + verify-before-sign live in `tx.ts` and are covered by tx.test.ts /
 * verify-prepared-allocation.test.ts. This mirrors how the relay-signer/tx tests
 * stub their collaborators; here a module mock is the cleanest seam for the
 * consent-ensure idempotency logic.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import { makeRelaySigner } from "./relay-signer.js";
import { generateAgentKey } from "./keys.js";
import type { AgentWallet } from "./store.js";

// Mock the tx primitives the arm calls. allocate() returns the on-ledger
// allocation proof; createSenderConsent() returns the consent-create updateId.
vi.mock("./tx.js", () => ({
  allocate: vi.fn(),
  createSenderConsent: vi.fn(),
  // The other arms import this from ./tx.js too; provide a harmless stub so the
  // module shape is complete (that arm is not exercised here).
  transfer: vi.fn(),
}));

// Mock RelayClient so its mintDirectConsent is controllable per-test. The signer
// constructs `new RelayClient(...)`, so the mock must be a class whose instances
// expose the mocked method.
const mintDirectConsent = vi.fn();
vi.mock("./relay-client.js", () => ({
  RelayClient: class {
    mintDirectConsent = mintDirectConsent;
  },
}));

import { allocate, createSenderConsent } from "./tx.js";

const MERCHANT = "merchant::1220def";
const FACILITATOR = "ftp_facilitator::1220fff";
const SYNC = "global-domain::1220xyz";

function wallet(): AgentWallet {
  const k = generateAgentKey();
  return {
    network: "canton:testnet",
    relayUrl: "http://relay",
    party: "agent::12201",
    publicKeySpkiB64: k.publicKeySpkiB64,
    privateKeyPkcs8Pem: k.privateKeyPkcs8Pem,
    publicKeyFingerprint: "12201fp",
    createdAt: "t",
  };
}

function directInput(over: Record<string, unknown> = {}) {
  return {
    receiver: MERCHANT,
    amount: "0.1000000000",
    instrumentId: { admin: "DSO::1220", id: "Amulet" },
    executor: FACILITATOR,
    synchronizerId: SYNC,
    allocateBeforeSeconds: 60,
    settleBeforeSeconds: 120,
    transferMeta: { "x402.facilitatorParty": FACILITATOR },
    ...over,
  };
}

/** The allocate() result the happy path returns (completed case). */
const ALLOC_OK = {
  payerParty: "agent::12201",
  allocationCid: "00alloc",
  allocationInstructionCid: null,
  updateId: "1220alloc",
};

beforeEach(() => {
  vi.mocked(allocate).mockReset();
  vi.mocked(createSenderConsent).mockReset();
  mintDirectConsent.mockReset();
});

describe("RelaySigner.signAllocationDirect", () => {
  it("happy path: mintDirectConsent succeeds → allocate called → returns directConsentCid + allocation proof", async () => {
    mintDirectConsent.mockResolvedValue({ directConsentCid: "00consent", minted: true });
    vi.mocked(allocate).mockResolvedValue(ALLOC_OK);

    const signer = makeRelaySigner(wallet());
    const signed = await signer.signAllocationDirect!(directInput());

    // Consent was ensured exactly once; the sender consent was NOT created (the
    // mint succeeded straight away).
    expect(mintDirectConsent).toHaveBeenCalledTimes(1);
    expect(mintDirectConsent).toHaveBeenCalledWith({
      sender: "agent::12201",
      merchant: MERCHANT,
    });
    expect(createSenderConsent).not.toHaveBeenCalled();

    // allocate() got the merchant as receiver and the facilitator as executor.
    expect(allocate).toHaveBeenCalledTimes(1);
    const allocArgs = vi.mocked(allocate).mock.calls[0]![2];
    expect(allocArgs).toMatchObject({
      receiver: MERCHANT,
      amount: "0.1000000000",
      executor: FACILITATOR,
      synchronizerId: SYNC,
      allocateBeforeSeconds: 60,
      settleBeforeSeconds: 120,
    });

    // The returned signed object carries the allocation proof + the consent cid.
    expect(signed).toEqual({
      payerParty: "agent::12201",
      allocationCid: "00alloc",
      allocationInstructionCid: null,
      updateId: "1220alloc",
      directConsentCid: "00consent",
    });
  });

  it("create-on-failure-then-retry: first mint throws → createSenderConsent called → retry mint succeeds → allocate runs", async () => {
    mintDirectConsent
      .mockRejectedValueOnce(new Error("relay POST /v1/wallet/direct/mint -> 409 sender not onboarded"))
      .mockResolvedValueOnce({ directConsentCid: "00consent2", minted: true });
    vi.mocked(createSenderConsent).mockResolvedValue("u-sender-consent");
    vi.mocked(allocate).mockResolvedValue(ALLOC_OK);

    const signer = makeRelaySigner(wallet());
    const signed = await signer.signAllocationDirect!(directInput());

    // The arm minted twice (fail → create → retry) and created the sender consent
    // once in between, with the facilitator = executor + the caller-intent sync.
    expect(mintDirectConsent).toHaveBeenCalledTimes(2);
    expect(createSenderConsent).toHaveBeenCalledTimes(1);
    const consentArgs = vi.mocked(createSenderConsent).mock.calls[0]![2];
    expect(consentArgs).toMatchObject({
      facilitator: FACILITATOR,
      synchronizerId: SYNC,
    });

    // allocate ran after the retry succeeded; the consent cid is the RETRY's.
    expect(allocate).toHaveBeenCalledTimes(1);
    expect(signed.directConsentCid).toBe("00consent2");
    expect(signed.allocationCid).toBe("00alloc");
  });

  it("merchant not onboarded: both mints throw → clear error (merchant must onboard), original error preserved as cause, allocate NEVER called", async () => {
    const retryErr = new Error("relay POST /v1/wallet/direct/mint -> 409 merchant not onboarded");
    // Every mint attempt fails (the merchant never onboarded its MerchantConsent),
    // so use persistent rejections — the arm calls mint twice per invocation.
    mintDirectConsent.mockRejectedValue(retryErr);
    vi.mocked(createSenderConsent).mockResolvedValue("u-sender-consent");

    const signer = makeRelaySigner(wallet());
    await expect(signer.signAllocationDirect!(directInput())).rejects.toThrow(
      /merchant .* has not onboarded a MerchantConsent/i
    );

    // The sender side was created (once), the mint retried (twice total), but the
    // funds were NEVER locked — fail before allocate.
    expect(createSenderConsent).toHaveBeenCalledTimes(1);
    expect(mintDirectConsent).toHaveBeenCalledTimes(2);
    expect(allocate).not.toHaveBeenCalled();

    // The retry error is preserved as `cause` for debuggability. (Fresh call →
    // the persistent rejection re-arms both mint attempts.)
    try {
      await signer.signAllocationDirect!(directInput());
      throw new Error("expected throw");
    } catch (e) {
      expect((e as Error & { cause?: unknown }).cause).toBe(retryErr);
    }
  });

  it("spend breaker fires FIRST (fail-closed): an over-ceiling amount is refused before any consent mint or allocate", async () => {
    const signer = makeRelaySigner(wallet(), { maxPaymentValue: "1.0000000000" });
    await expect(
      signer.signAllocationDirect!(directInput({ amount: "2.0000000000" }))
    ).rejects.toThrow(/exceeds|max|ceiling|maxPaymentValue/i);
    // No relay/consent/allocate traffic when the guard fails closed.
    expect(mintDirectConsent).not.toHaveBeenCalled();
    expect(createSenderConsent).not.toHaveBeenCalled();
    expect(allocate).not.toHaveBeenCalled();
  });

  it("spend breaker fires FIRST (fail-closed): a wrong payee is refused before any consent mint or allocate", async () => {
    const signer = makeRelaySigner(wallet(), { expectedPayTo: "merchant::expected" });
    await expect(
      signer.signAllocationDirect!(directInput({ receiver: "attacker::evil" }))
    ).rejects.toThrow(/payee|recipient|expected|payTo/i);
    expect(mintDirectConsent).not.toHaveBeenCalled();
    expect(createSenderConsent).not.toHaveBeenCalled();
    expect(allocate).not.toHaveBeenCalled();
  });
});
