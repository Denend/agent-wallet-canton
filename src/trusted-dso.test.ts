/**
 * Tests for the out-of-band trusted-DSO anchor (CANTON_AGENT_DSO_PARTY) and its
 * plumbing through the autopay signer onto verify-before-sign.
 *
 * The trusted DSO is the independently-known Amulet instrument admin. The
 * allocation-direct signer pins it as `expectInstrumentAdmin` so the
 * foreign-party backstop can exempt the DSO at its instrument-admin position
 * WITHOUT trusting a relay-supplied value. These tests assert (1) the env/network
 * resolver helper and (2) that `signAllocationDirect` resolves the trusted DSO
 * per-call (env override → baked-in network constant → undefined) and threads it
 * into the `allocate` verify expectation.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  resolveTrustedDsoParty,
  TRUSTED_DSO_PARTY_ENV,
  KNOWN_DSO_BY_NETWORK,
} from "./trusted-dso.js";

// Mock the tx primitives the allocation-direct arm calls so we can inspect the
// verify expectation it threads into `allocate` (where verify-before-sign runs).
// This mirrors relay-signer-direct.test.ts's seam.
vi.mock("./tx.js", () => ({
  allocate: vi.fn(),
  createSenderConsent: vi.fn(),
  transfer: vi.fn(),
}));
// Mock RelayClient so mintDirectConsent is controllable (the arm ensures the
// both-party consent before allocating).
const mintDirectConsent = vi.fn();
vi.mock("./relay-client.js", () => ({
  RelayClient: class {
    mintDirectConsent = mintDirectConsent;
  },
}));

import { makeRelaySigner } from "./relay-signer.js";
import { generateAgentKey } from "./keys.js";
import type { AgentWallet } from "./store.js";
import { allocate } from "./tx.js";

const SENDER = "agent::1220abcd";
const MERCHANT = "merchant.payments::1220beef";
const FACILITATOR = "facilitator.fac::1220fac0";
const DSO = "dso.global::nonhexNS99";
const SYNC = "global-domain::12201";

afterEach(() => {
  vi.unstubAllGlobals();
  delete process.env[TRUSTED_DSO_PARTY_ENV];
});

describe("resolveTrustedDsoParty", () => {
  it("returns undefined when unset / blank", () => {
    delete process.env[TRUSTED_DSO_PARTY_ENV];
    expect(resolveTrustedDsoParty({})).toBeUndefined();
    expect(resolveTrustedDsoParty({ [TRUSTED_DSO_PARTY_ENV]: "   " })).toBeUndefined();
  });
  it("returns the trimmed party id when set", () => {
    expect(resolveTrustedDsoParty({ [TRUSTED_DSO_PARTY_ENV]: ` ${DSO} ` })).toBe(DSO);
  });
  it("auto-resolves the baked-in DSO for a known network when env is unset", () => {
    expect(resolveTrustedDsoParty({}, "canton:mainnet")).toBe(
      KNOWN_DSO_BY_NETWORK["canton:mainnet"]
    );
    expect(KNOWN_DSO_BY_NETWORK["canton:mainnet"]).toMatch(/^DSO::1220[0-9a-f]+$/);
  });
  it("env override beats the baked-in network constant", () => {
    expect(
      resolveTrustedDsoParty({ [TRUSTED_DSO_PARTY_ENV]: DSO }, "canton:mainnet")
    ).toBe(DSO);
  });
  it("returns undefined for a network with no baked-in constant and no env", () => {
    expect(resolveTrustedDsoParty({}, "canton:testnet")).toBeUndefined();
    expect(resolveTrustedDsoParty({}, "canton:devnet")).toBeUndefined();
    expect(resolveTrustedDsoParty({})).toBeUndefined();
  });
});

function wallet(network = "canton:testnet"): AgentWallet {
  const k = generateAgentKey();
  return {
    network,
    relayUrl: "http://relay",
    party: SENDER,
    publicKeySpkiB64: k.publicKeySpkiB64,
    privateKeyPkcs8Pem: k.privateKeyPkcs8Pem,
    publicKeyFingerprint: "agentfp",
    createdAt: "t",
  };
}

function directInput(over: Record<string, unknown> = {}) {
  return {
    receiver: MERCHANT,
    amount: "1.0000000000",
    instrumentId: { admin: DSO, id: "Amulet" },
    executor: FACILITATOR,
    synchronizerId: SYNC,
    allocateBeforeSeconds: 60,
    settleBeforeSeconds: 120,
    transferMeta: {},
    ...over,
  };
}

const ALLOC_OK = {
  payerParty: SENDER,
  allocationCid: "00alloc",
  allocationInstructionCid: null,
  updateId: "1220alloc",
};

/** The verify expectation passed into allocate() is its 3rd positional arg. */
function expectInstrumentAdminPassedToAllocate(): string | undefined {
  const args = vi.mocked(allocate).mock.calls[0]![2] as { expectInstrumentAdmin?: string };
  return args.expectInstrumentAdmin;
}

describe("signAllocationDirect threads the resolved trusted DSO into verify (expectInstrumentAdmin)", () => {
  beforeEach(() => {
    vi.mocked(allocate).mockReset();
    mintDirectConsent.mockReset();
    mintDirectConsent.mockResolvedValue({ directConsentCid: "00consent", minted: true });
    vi.mocked(allocate).mockResolvedValue(ALLOC_OK);
    delete process.env[TRUSTED_DSO_PARTY_ENV];
  });

  it("pins expectInstrumentAdmin to CANTON_AGENT_DSO_PARTY when set (env-resolved per call)", async () => {
    process.env[TRUSTED_DSO_PARTY_ENV] = DSO;
    const signer = makeRelaySigner(wallet());
    await signer.signAllocationDirect!(directInput());
    expect(allocate).toHaveBeenCalledTimes(1);
    expect(expectInstrumentAdminPassedToAllocate()).toBe(DSO);
  });

  it("pins expectInstrumentAdmin to the baked-in network DSO when env is unset (mainnet)", async () => {
    delete process.env[TRUSTED_DSO_PARTY_ENV];
    const signer = makeRelaySigner(wallet("canton:mainnet"));
    await signer.signAllocationDirect!(directInput());
    expect(expectInstrumentAdminPassedToAllocate()).toBe(KNOWN_DSO_BY_NETWORK["canton:mainnet"]);
  });

  it("the explicit opts.trustedDso beats both env and the network constant", async () => {
    process.env[TRUSTED_DSO_PARTY_ENV] = "env.dso::1220aaaa";
    const signer = makeRelaySigner(wallet("canton:mainnet"), { trustedDso: DSO });
    await signer.signAllocationDirect!(directInput());
    expect(expectInstrumentAdminPassedToAllocate()).toBe(DSO);
  });

  it("does NOT pin expectInstrumentAdmin when no DSO resolves (testnet, no env) — fail-closed default", async () => {
    delete process.env[TRUSTED_DSO_PARTY_ENV];
    const signer = makeRelaySigner(wallet("canton:testnet"));
    await signer.signAllocationDirect!(directInput());
    // No trusted anchor → the arm omits expectInstrumentAdmin so the backstop
    // never exempts an unverified admin party. (verify-prepared-allocation.test.ts
    // covers the verifier's behaviour under each case.)
    expect(expectInstrumentAdminPassedToAllocate()).toBeUndefined();
  });
});
