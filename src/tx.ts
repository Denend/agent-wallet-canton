/**
 * Transfer primitives for the agent's self-custody wallet, all routed through
 * the relay: resolve the factory / accept context (the agent has no Scan
 * access), build the choice, sign the prepared-tx hash LOCALLY with the agent's
 * key, execute via the relay. The relay only prepares + forwards; it can never
 * sign, so it can never move the agent's funds.
 */
import { signHashB64 } from "./keys.js";
import { resolveHashBinding } from "./hash-binding.js";
import type { RelayClient } from "./relay-client.js";
import type { AgentWallet } from "./store.js";
import {
  assertHashBinding,
  assertPreparedTransferMatches,
  assertPreparedAcceptMatches,
  assertPreparedAllocationMatches,
  assertPreparedAllocationWithdrawMatches,
  assertPreparedConsentCreateMatches,
  type HashBindingOptions,
  type PreparedTransferExpectation,
  type PreparedAcceptExpectation,
  type PreparedAllocationExpectation,
  type PreparedAllocationWithdrawExpectation,
  type PreparedConsentCreateExpectation,
} from "./verify-prepared.js";

const TI_IFACE =
  "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferInstruction";

/** The AllocationV1 interface the reclaim (`Allocation_Withdraw`) choice is
 *  exercised THROUGH. Like TI_IFACE, the `#`-prefixed package name lets the
 *  participant resolve the interface package at prepare time (the concrete
 *  AmuletAllocation template implements it). CALLER INTENT — the verify arm
 *  pins the target contract id + the choice + own-party, never this string. */
const ALLOCATION_IFACE =
  "#splice-api-token-allocation-v1:Splice.Api.Token.AllocationV1:Allocation";

/**
 * The instrument id the agent's self-custody wallet pays in: Canton Coin is the
 * Splice "Amulet" instrument. This is CALLER INTENT — a fixed value the agent
 * knows independently of the relay — so it can be used as a trust anchor when
 * verifying the relay-prepared transfer. We deliberately do NOT anchor on the
 * relay-resolved instrument ADMIN (the DSO party), because trusting a
 * relay-supplied party as a whitelist is exactly the trust-boundary inversion a
 * compromised relay would exploit. The recipient is pinned to caller intent and
 * the instrument id to this constant; the admin is validated only positionally.
 */
const EXPECTED_INSTRUMENT_ID = "Amulet";

/** AllocationFactory interface template id for `AllocationFactory_Allocate`. A
 *  PROTOCOL CONSTANT (the `#`-prefix resolves to the current Splice package), so
 *  the client uses it DIRECTLY rather than trusting the relay-supplied value —
 *  the contract cid it exercises against is pinned separately in
 *  verify-before-sign. Mirrors `ALLOCATION_FACTORY_TEMPLATE_ID` in
 *  @ftptech/x402-canton-core (kept local to avoid an agent-wallet→core dep). */
const ALLOCATION_FACTORY_TEMPLATE_ID =
  "#splice-api-token-allocation-instruction-v1:Splice.Api.Token.AllocationInstructionV1:AllocationFactory";

/** The x402-direct "Design B" standing-consent templates the agent creates by
 *  SIGNING ITS OWN create (signatory = the agent). The `#`-prefixed package NAME
 *  lets the participant resolve its vetted version at prepare time — the same
 *  convention the escrow offer / TI / Allocation interface refs use above. CALLER
 *  INTENT — the verify arm pins the created template's module:entity + the consent's
 *  {self, facilitator} principals, never this string. (Deployed package-id, for
 *  reference: x402-direct-0.1.0-f819db3288986a7f6c3157359ed02040e0a6080ceb6890309ecbb71eeeb93780.) */
const X402_DIRECT_SENDER_CONSENT_TEMPLATE_ID = "#x402-direct:X402Direct:SenderConsent";
const X402_DIRECT_MERCHANT_CONSENT_TEMPLATE_ID =
  "#x402-direct:X402Direct:MerchantConsent";

function rid(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

/**
 * verify-before-sign spec for `prepareSignExecute`: a discriminated union so the
 * SAME prepare→sign→execute helper structurally validates the cip56
 * `TransferFactory_Transfer`, the v1 `CreateTransferCommand`, AND the
 * `TransferInstruction_Accept` (claim) prepared bytes — each with its own
 * rigorous, fail-closed assertion. EVERY path supplies a spec: even the claim
 * path (funds-in) must structurally prove the prepared transaction is an inbound
 * accept (not a relay-injected outbound drain) and bind the signed hash to those
 * bytes, so a malicious relay can never get the agent to blind-sign.
 */
type VerifySpec =
  | { kind: "cip56"; expect: PreparedTransferExpectation }
  | { kind: "allocation"; expect: PreparedAllocationExpectation }
  | { kind: "accept"; expect: PreparedAcceptExpectation }
  | { kind: "allocation-withdraw"; expect: PreparedAllocationWithdrawExpectation }
  | { kind: "consent-create"; expect: PreparedConsentCreateExpectation };

/**
 * prepare (relay) → VERIFY → sign hash (local key) → execute (relay) → updateId.
 *
 * When `verify` is supplied (any command that MOVES the agent's funds), the
 * EXACT `preparedTransaction` bytes that will be submitted to `execute` are
 * structurally decoded and checked to encode exactly the intended
 * sender/receiver/amount/(instrument|delegate) BEFORE the agent signs its hash,
 * and the hash is bound to those same bytes. This is the self-custody guarantee:
 * a compromised relay cannot get the agent to sign a command it did not author —
 * any tamper either fails structural validation here, or (since the participant
 * recomputes the hash from the submitted bytes on execute) produces a signature
 * that the participant rejects. We fail closed: if validation or hash binding
 * does not pass, we never sign. See `verify-prepared.ts`.
 *
 * SECURITY: `verify` is REQUIRED for EVERY path — no caller can reach
 * `signHashB64` without a structural gate. The claim path (accepting incoming
 * transfers) is NOT exempt: it passes `kind: "accept"`, which structurally
 * proves the prepared transaction is a single `TransferInstruction_Accept`
 * submitted by the agent and NOT a relay-injected outbound drain. `hashBinding`
 * is likewise threaded on every path and enforced fail-closed.
 */
async function prepareSignExecute(
  relay: RelayClient,
  wallet: AgentWallet,
  commands: unknown[],
  disclosedContracts: unknown[],
  verify: VerifySpec,
  hashBinding?: HashBindingOptions,
  /** Caller-intent synchronizer id to PREPARE on. When supplied we send it in
   *  the prepare body so the relay cannot silently fill its own — and the verify
   *  arm pins the SIGNED Metadata.synchronizer_id to it. Omitted for the claim
   *  (funds-in) path, whose accept carries no caller-intent domain. */
  synchronizerId?: string
): Promise<string> {
  const prep = await relay.submitPrepare({
    userId: "agent", // relay overrides with the participant (m2m) user
    commandId: rid("agent"),
    actAs: [wallet.party],
    commands,
    disclosedContracts,
    packageIdSelectionPreference: [],
    verboseHashing: false,
    // Pin the synchronizer to caller intent so the relay cannot prepare on (and
    // sign the agent onto) a domain of its choosing. The verify arm additionally
    // asserts the SIGNED Metadata.synchronizer_id equals this.
    ...(synchronizerId !== undefined ? { synchronizerId } : {}),
  });
  // Bind to the EXACT bytes we will submit (single source `prep`, no TOCTOU).
  const preparedTransaction = prep.preparedTransaction;
  // VERIFY-BEFORE-SIGN: never sign a relay-prepared command we didn't author.
  // `verify` is required on EVERY path (transfer/allocation/accept/withdraw/
  // consent-create), so there is no branch that reaches signHashB64 ungated.
  if (verify.kind === "cip56") {
    assertPreparedTransferMatches(preparedTransaction, verify.expect);
  } else if (verify.kind === "allocation") {
    // allocation-api path: structurally prove the prepared tx is a single
    // AllocationFactory_Allocate locking funds with the intended
    // sender/receiver/amount/instrument AND naming the facilitator (not an
    // attacker) as settlement.executor, with a valid deadline window.
    assertPreparedAllocationMatches(preparedTransaction, verify.expect);
  } else if (verify.kind === "allocation-withdraw") {
    // reclaim path (Track B): structurally prove the prepared tx is a single
    // Allocation_Withdraw on the caller's OWN allocation cid, submitted by the
    // agent, with no outbound transfer leg and no foreign party — Allocation_Withdraw
    // returns funds to the sender by construction, so anything else is a redirect.
    assertPreparedAllocationWithdrawMatches(preparedTransaction, verify.expect);
  } else if (verify.kind === "consent-create") {
    // x402-direct "Design B" onboarding: structurally prove the prepared tx is a
    // single SenderConsent / MerchantConsent CREATE by the agent (the signing
    // party), naming exactly {selfParty, facilitator} — no value-moving choice, no
    // injected outbound leg, no relay-substituted facilitator, no foreign-party
    // submission. Creating a standing consent moves NO funds (it only captures the
    // party's one-time authorization), so anything else is a relay-injected drain or
    // a substituted facilitator that could later settle the agent's allocations.
    assertPreparedConsentCreateMatches(preparedTransaction, verify.expect);
  } else {
    // claim path: structurally prove the prepared tx is a single inbound
    // TransferInstruction_Accept by the agent, not an outbound drain.
    assertPreparedAcceptMatches(preparedTransaction, verify.expect);
  }
  // Hash binding: prove the hash we are about to sign is the hash OF THE BYTES
  // we just validated, not an opaque relay-chosen value. Without this a
  // compromised relay can return honest bytes + the hash of a tampered tx and
  // swap the bytes on the way to the participant. Fail closed: if the binding
  // cannot be established (no recompute available and no explicit opt-in to
  // trust the relay hash) we never sign. See verify-prepared.ts.
  await assertHashBinding(preparedTransaction, prep.hash, hashBinding ?? {});
  const signature = signHashB64(prep.hash, wallet.privateKeyPkcs8Pem);
  const exec = await relay.submitExecute({
    submissionId: rid("agent-exec"),
    preparedTransaction,
    hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
    partySignatures: {
      signatures: [
        {
          party: wallet.party,
          signatures: [
            {
              format: "SIGNATURE_FORMAT_CONCAT",
              signature,
              signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
              signedBy: wallet.publicKeyFingerprint,
            },
          ],
        },
      ],
    },
    deduplicationPeriod: { Empty: {} },
  });
  return exec.updateId;
}

/**
 * Send CC from the agent to `receiver`. Returns the ledger updateId.
 *
 * `opts.expectInstrumentId` overrides the asset the verifier pins the prepared
 * transfer to (defaults to Canton Coin / "Amulet"). It is CALLER INTENT, never
 * taken from the relay.
 */
export async function transfer(
  relay: RelayClient,
  wallet: AgentWallet,
  opts: {
    receiver: string;
    amount: string;
    meta?: Record<string, string>;
    expectInstrumentId?: string;
    /** Optional, caller-intent synchronizer id to PREPARE on and to pin the
     *  SIGNED Metadata.synchronizer_id to. When supplied, the relay cannot land
     *  the agent's signature on a domain of its choosing. */
    expectSynchronizerId?: string;
    /** Optional, independently-trusted instrument admin (DSO) to pin. When
     *  supplied it closes the unpinned-admin neutralization fully (the admin can
     *  no longer be aliased to an attacker and smuggled in as a consequence
     *  recipient). Omitted by default — the agent has no out-of-band DSO. */
    expectInstrumentAdmin?: string;
    /**
     * How to bind the relay-returned hash to the validated bytes before signing.
     * Defaults (when omitted) to fail-closed: a value-moving transfer refuses to
     * sign unless a `recomputeHash` is supplied or `trustRelayHash` is explicitly
     * set. See HashBindingOptions / verify-prepared.ts.
     */
    hashBinding?: HashBindingOptions;
  }
): Promise<string> {
  const bal = await relay.balance(wallet.party);
  const inputHoldingCids = bal.holdings.map((h) => h.cid);
  const f = await relay.resolveTransferFactory({
    sender: wallet.party,
    receiver: opts.receiver,
    amount: opts.amount,
    ...(opts.meta ? { meta: opts.meta } : {}),
  });
  const now = Date.now();
  const ex = {
    ExerciseCommand: {
      templateId: f.transferFactoryTemplateId,
      contractId: f.factoryId,
      choice: "TransferFactory_Transfer",
      choiceArgument: {
        expectedAdmin: f.instrumentId.admin,
        transfer: {
          sender: wallet.party,
          receiver: opts.receiver,
          amount: opts.amount,
          instrumentId: f.instrumentId,
          requestedAt: new Date(now - 2000).toISOString(),
          executeBefore: new Date(now + 600_000).toISOString(),
          inputHoldingCids,
          meta: { values: opts.meta ?? {} },
        },
        extraArgs: { context: f.choiceContextData, meta: { values: {} } },
      },
    },
  };
  return prepareSignExecute(
    relay,
    wallet,
    [ex],
    f.disclosedContracts,
    {
      kind: "cip56",
      expect: {
        // Trust anchors are CALLER INTENT only — never the relay's resolve response:
        sender: wallet.party,
        receiver: opts.receiver,
        amount: opts.amount,
        instrumentId: opts.expectInstrumentId ?? EXPECTED_INSTRUMENT_ID,
        // Pin the exercise's target to the SAME factory cid we built the command
        // against, so a relay cannot resolve one factory to us then prepare the
        // exercise against another (resolve→prepare TOCTOU). Defense-in-depth on
        // top of the all-nodes party backstop.
        expectedContractId: f.factoryId,
        // Optional caller-intent pins (off by default — the agent has no out-of-
        // band DSO/domain in the base CC flow): the SIGNED synchronizer_id and
        // the instrument admin (DSO). When supplied they close the relay-chosen-
        // domain and unpinned-admin neutralization fully; always sanity-bound the
        // SIGNED timing metadata via nowMs.
        ...(opts.expectSynchronizerId !== undefined
          ? { synchronizerId: opts.expectSynchronizerId }
          : {}),
        ...(opts.expectInstrumentAdmin !== undefined
          ? { instrumentAdmin: opts.expectInstrumentAdmin }
          : {}),
        nowMs: Date.now(),
      },
    },
    opts.hashBinding,
    opts.expectSynchronizerId
  );
}

/**
 * Per-wallet in-process reservation of input-holding cids. allocation-direct /
 * allocation-api have NO nonce, so concurrent pays from one wallet are allowed —
 * BUT two concurrent allocates must not pick the SAME Amulet holding: the first
 * to settle archives it, and the second's already-prepared tx then references an
 * archived contract → HTTP 400 at /v2/interactive-submission/prepare (or at
 * execute). To keep concurrent allocates disjoint we pick the SMALLEST single
 * free holding that covers the amount and reserve its cid for the duration of the
 * prepare→sign→execute dance; a sibling allocate then skips it and picks the next
 * one. Released in `finally` (success OR throw).
 *
 * LIMITATION (documented): this Map is in-memory, so it only de-conflicts
 * concurrency WITHIN one process. Two separate processes paying from the same
 * wallet can still pick the same holding — that loser fails closed (400) and the
 * client's bounded re-pay loop retries with a fresh balance read, by which point
 * the winner has released. No double-spend is possible: verify-before-sign + the
 * facilitator re-validate every settle, so a lost race only costs a retry. (The
 * v1 nonce path keeps its cross-process pay-lock; see pay.ts.)
 */
const reservedHoldings = new Map<string, Set<string>>();

/** @internal Exported for unit tests (disjoint selection + release). Not part of
 *  the public API. */
export function reserveHolding(
  party: string,
  holdings: Array<{ cid: string; amount: string }>,
  amount: string
): { cids: string[]; release: () => void } {
  const want = Number(amount);
  let set = reservedHoldings.get(party);
  if (!set) {
    set = new Set<string>();
    reservedHoldings.set(party, set);
  }
  const free = holdings.filter((h) => !set.has(h.cid));
  // Prefer the SMALLEST single free holding that covers the amount — leaving the
  // larger holdings free for sibling concurrent allocates.
  const single = free
    .filter((h) => Number(h.amount) >= want)
    .sort((a, b) => Number(a.amount) - Number(b.amount))[0];
  let chosen: Array<{ cid: string; amount: string }>;
  if (single) {
    chosen = [single];
  } else {
    // No single free holding covers it → accumulate free holdings largest-first
    // until they cover the amount.
    const byDesc = [...free].sort((a, b) => Number(b.amount) - Number(a.amount));
    chosen = [];
    let acc = 0;
    for (const h of byDesc) {
      chosen.push(h);
      acc += Number(h.amount);
      if (acc >= want) break;
    }
    // Nothing free at all (every holding reserved by a sibling) → fall back to the
    // full set (legacy behavior). A sibling may archive these first → the prepared
    // tx 400s → the client re-pay loop retries, by which point a sibling released.
    if (chosen.length === 0) chosen = holdings;
  }
  const cids = chosen.map((h) => h.cid);
  for (const c of cids) set.add(c);
  let released = false;
  const release = (): void => {
    if (released) return;
    released = true;
    const s = reservedHoldings.get(party);
    if (!s) return;
    for (const c of cids) s.delete(c);
    if (s.size === 0) reservedHoldings.delete(party);
  };
  return { cids, release };
}

/**
 * True when a relay prepare/execute failure is a STALE input-holding rejection:
 * the participant reports the chosen input contract already archived
 * (`UNKNOWN_CONTRACT_SYNCHRONIZERS` / "have been archived"). This is TRANSIENT —
 * the relay's `/balance` ACS read lagged the validation state and handed back a
 * holding the ledger already consumed (e.g. after a prior allocate whose execute
 * timed out but still committed). The caller can re-read balance + retry rather
 * than fail the pay. Walks the error + `cause` chain (the relay wraps the
 * participant 400 as a 502 with the detail in the message/cause). @internal
 */
export function isStaleInputHoldingError(err: unknown): boolean {
  let cur: unknown = err;
  for (let depth = 0; cur && depth < 6; depth++) {
    const e = cur as { message?: unknown; detail?: unknown; cause?: unknown };
    const hay = `${typeof e.message === "string" ? e.message : ""} ${
      typeof e.detail === "string" ? e.detail : ""
    }`;
    if (/UNKNOWN_CONTRACT_SYNCHRONIZERS|have been archived/i.test(hay)) return true;
    cur = e.cause;
  }
  return false;
}

/**
 * allocation-api (CIP-56 DVP) — exercise `AllocationFactory_Allocate` to LOCK
 * the agent's funds into an Allocation naming the facilitator as
 * settlement.executor. The facilitator later submits Allocation_ExecuteTransfer
 * (sponsored gas) to settle. The agent signs only the lock here (its own key;
 * the choice's sole controller is transferLeg.sender = the agent) — no gas, no
 * nonce, no merchant preapproval.
 *
 * Mirrors the cip56 `transfer` flow: resolve the allocation factory via the
 * relay → build the allocate exercise → VERIFY-before-sign over the EXACT
 * prepared bytes (pinning sender/receiver/amount/instrument + the executor +
 * the deadline window) → sign locally → execute via relay → read back the
 * created Allocation cid from THIS transaction's events.
 *
 * SECURITY: every money/escrow-critical field the verifier pins (sender == own
 * party, receiver == merchant payTo, amount == required, instrument == intent,
 * settlement.executor == facilitatorParty) is CALLER INTENT passed in `opts`,
 * NOT taken from the relay's resolve response. The relay-resolved factory
 * refs/admin/context are used only to BUILD the exercise; they widen nothing the
 * agent will sign. The cid returned moves no funds on its own — the facilitator
 * independently re-validates every field at /verify + /settle, and only the
 * executor (+ baked-in sender/receiver auth) can ever move the locked funds.
 */
export async function allocate(
  relay: RelayClient,
  wallet: AgentWallet,
  opts: {
    /** Merchant party id (PaymentRequirements.payTo). CALLER INTENT. */
    receiver: string;
    /** Daml Decimal amount string (PaymentRequirements.amount). CALLER INTENT. */
    amount: string;
    /** The facilitator party that MUST be settlement.executor
     *  (extra.executor = extra.facilitatorParty). CALLER INTENT — pinned by
     *  exact equality at the allocation's executor position. */
    executor: string;
    /** Synchronizer id (extra.synchronizerId). CALLER INTENT — pins the prepare's
     *  synchronizer + the SIGNED Metadata.synchronizer_id. */
    synchronizerId: string;
    /** Relative allocateBefore deadline (extra.allocateBeforeSeconds). */
    allocateBeforeSeconds: number;
    /** Relative settleBefore deadline (extra.settleBeforeSeconds). MUST be
     *  strictly greater than allocateBeforeSeconds. */
    settleBeforeSeconds: number;
    /** Instrument id the agent expects (default "Amulet"). CALLER INTENT. */
    expectInstrumentId?: string;
    /** Optional, independently-trusted instrument admin (DSO) to pin. */
    expectInstrumentAdmin?: string;
    /** x402 reconciliation metadata stamped into transferLeg.meta (paymentId,
     *  resourceUrl, version, memo?). */
    transferMeta?: Record<string, string>;
    /** Hash-binding policy; defaults to fail-closed (see HashBindingOptions). */
    hashBinding?: HashBindingOptions;
  }
): Promise<{
  payerParty: string;
  /** The Allocation cid (the _Completed case — Amulet creates it synchronously). */
  allocationCid: string | null;
  /** The AllocationInstruction cid (the _Pending case). Track A rejects pending,
   *  but the relay surfaces it so the facilitator can return the right error. */
  allocationInstructionCid: string | null;
  /** updateId of the AllocationFactory_Allocate exercise. */
  updateId: string;
}> {
  if (!(opts.settleBeforeSeconds > opts.allocateBeforeSeconds)) {
    throw new Error(
      `allocate: settleBeforeSeconds (${opts.settleBeforeSeconds}) must be > ` +
        `allocateBeforeSeconds (${opts.allocateBeforeSeconds})`
    );
  }
  const bal = await relay.balance(wallet.party);
  // Reserve DISJOINT input holdings so concurrent allocates from THIS wallet
  // (allocation has no nonce → concurrency is allowed) don't collide on the same
  // Amulet — the first to settle archives it and the loser's prepared tx then
  // 400s on an archived contract. Held until the allocate commits (its inputs are
  // archived on-ledger) or throws; released in the finally below either way.
  const reservation = reserveHolding(wallet.party, bal.holdings, opts.amount);
  const inputHoldingCids = reservation.cids;

  let updateId: string;
  try {
    const f = await relay.resolveAllocationFactory({
      sender: wallet.party,
      receiver: opts.receiver,
      amount: opts.amount,
      executor: opts.executor,
      allocateBeforeSeconds: opts.allocateBeforeSeconds,
      settleBeforeSeconds: opts.settleBeforeSeconds,
      ...(opts.transferMeta ? { meta: opts.transferMeta } : {}),
    });

    const now = Date.now();
    // Mirror the relay's resolve deadlines so verify-before-sign sees the same
    // window the relay prepared against. The verify arm asserts allocateBefore <
    // settleBefore and settleBefore in the future; we compute them here from the
    // caller-intent relative seconds so the relay cannot widen them silently.
    const requestedAt = new Date(now - 2000).toISOString();
    const allocateBefore = new Date(now + opts.allocateBeforeSeconds * 1000).toISOString();
    const settleBefore = new Date(now + opts.settleBeforeSeconds * 1000).toISOString();

    const allocation = {
      settlement: {
        executor: opts.executor,
        settlementRef: f.settlementRef,
        requestedAt,
        allocateBefore,
        settleBefore,
        meta: { values: {} as Record<string, string> },
      },
      transferLegId: f.transferLegId,
      transferLeg: {
        sender: wallet.party,
        receiver: opts.receiver,
        amount: opts.amount,
        instrumentId: f.instrumentId,
        meta: { values: opts.transferMeta ?? {} },
      },
    };

    const ex = {
      ExerciseCommand: {
        templateId: ALLOCATION_FACTORY_TEMPLATE_ID,
        contractId: f.factoryId,
        choice: "AllocationFactory_Allocate",
        choiceArgument: {
          expectedAdmin: f.instrumentId.admin,
          allocation,
          requestedAt,
          inputHoldingCids,
          extraArgs: { context: f.choiceContextData, meta: { values: {} } },
        },
      },
    };

    updateId = await prepareSignExecute(
      relay,
      wallet,
      [ex],
      f.disclosedContracts,
      {
        kind: "allocation",
        expect: {
          // Trust anchors are CALLER INTENT only — never the relay's resolve response:
          sender: wallet.party,
          // OWN-PARTY PIN: the allocate controller IS the sender, so the prepared
          // transferLeg.sender MUST equal the agent's own party. Threaded from
          // wallet.party (known independently of the relay). Fails closed on any
          // sender/receiver transposition regardless of the unconfirmed field order.
          expectedSender: wallet.party,
          receiver: opts.receiver,
          amount: opts.amount,
          instrumentId: opts.expectInstrumentId ?? EXPECTED_INSTRUMENT_ID,
          executor: opts.executor,
          // Pin the exercise's target to the SAME factory cid we built against
          // (resolve→prepare TOCTOU defense-in-depth).
          expectedContractId: f.factoryId,
          ...(opts.expectInstrumentAdmin !== undefined
            ? { instrumentAdmin: opts.expectInstrumentAdmin }
            : {}),
          synchronizerId: opts.synchronizerId,
          nowMs: Date.now(),
        },
      },
      opts.hashBinding,
      opts.synchronizerId
    );
  } finally {
    // Allocate committed (its input holdings are now archived on-ledger) or threw
    // — either way the in-process reservation has done its job; free the cids so a
    // sibling concurrent allocate (or a retry) can pick them.
    reservation.release();
  }

  // Read THIS transaction's events (via the relay) to surface the created
  // Allocation / AllocationInstruction cid. The relay resolves it for us (the
  // agent is relay-only). The cid moves no funds; the facilitator re-validates
  // and executes.
  const alloc = await relay.allocationResult(wallet.party, updateId);
  return {
    payerParty: wallet.party,
    allocationCid: alloc.allocationCid ?? null,
    allocationInstructionCid: alloc.allocationInstructionCid ?? null,
    updateId,
  };
}

/**
 * x402-direct "Design B" onboarding (SENDER side, ONCE-TOTAL). Create the standing
 * `SenderConsent {sender = self, facilitator}` the facilitator later uses to MINT
 * the both-party DirectSettlementConsent for ANY merchant it names. The choice's
 * sole signatory is the SENDER = the agent, so the agent signs only its own create
 * (its own key; no gas, no facilitator signature). Creating the consent MOVES NO
 * FUNDS — it only durably captures the sender's one-time authorization.
 *
 * Mirrors the cip56/v1/allocate flows: build the create exercise → VERIFY-before-sign
 * over the EXACT prepared bytes (pinning the created template + the consent's
 * {sender == self, facilitator} principals + act_as == self, and the foreign-party
 * backstop allowing ONLY {self, facilitator}) → sign locally → execute via the relay
 * → return the create's updateId.
 *
 * SECURITY: every pinned field is CALLER INTENT passed in `opts`, never taken from
 * the relay. A relay-substituted facilitator (which could later mint a both-party
 * consent and settle the agent's allocations) is rejected by the [1] facilitator pin
 * + the foreign-party backstop; a relay-injected value-moving exercise / extra leg /
 * foreign submitter is rejected by the create-root invariant. The cid moves no funds
 * on its own — the facilitator's later DirectSettlementConsent_Execute re-validates
 * every term against the live allocation.
 */
export async function createSenderConsent(
  relay: RelayClient,
  wallet: AgentWallet,
  opts: {
    /** The facilitator party the consent grants (extra.facilitatorParty). CALLER
     *  INTENT — pinned by exact equality at the consent's [1] facilitator position. */
    facilitator: string;
    /** Caller-intent synchronizer id to PREPARE on + pin the SIGNED
     *  Metadata.synchronizer_id to. The consent lives on a specific synchronizer. */
    synchronizerId: string;
    /** Hash-binding policy; defaults to fail-closed (see HashBindingOptions). */
    hashBinding?: HashBindingOptions;
  }
): Promise<string> {
  return createDirectConsent(relay, wallet, {
    consent: "sender",
    templateId: X402_DIRECT_SENDER_CONSENT_TEMPLATE_ID,
    // SenderConsent create-args (Daml declaration order): [0] sender, [1] facilitator.
    createArguments: { sender: wallet.party, facilitator: opts.facilitator },
    facilitator: opts.facilitator,
    synchronizerId: opts.synchronizerId,
    ...(opts.hashBinding ? { hashBinding: opts.hashBinding } : {}),
  });
}

/**
 * x402-direct "Design B" onboarding (MERCHANT side, ONCE-TOTAL). Symmetric to
 * `createSenderConsent`: create the standing `MerchantConsent {merchant = self,
 * facilitator}` the facilitator later uses to MINT the both-party
 * DirectSettlementConsent (MerchantConsent_Accept) from ANY sender it names. The
 * choice's sole signatory is the MERCHANT = the agent. Creating the consent MOVES NO
 * FUNDS. Same verify-before-sign guarantees as the sender side.
 */
export async function createMerchantConsent(
  relay: RelayClient,
  wallet: AgentWallet,
  opts: {
    facilitator: string;
    synchronizerId: string;
    hashBinding?: HashBindingOptions;
  }
): Promise<string> {
  return createDirectConsent(relay, wallet, {
    consent: "merchant",
    templateId: X402_DIRECT_MERCHANT_CONSENT_TEMPLATE_ID,
    // MerchantConsent create-args (Daml declaration order): [0] merchant, [1] facilitator.
    createArguments: { merchant: wallet.party, facilitator: opts.facilitator },
    facilitator: opts.facilitator,
    synchronizerId: opts.synchronizerId,
    ...(opts.hashBinding ? { hashBinding: opts.hashBinding } : {}),
  });
}

/** Shared create+verify+sign for the two standing x402-direct consents (the only
 *  difference is the template + the [0] field label). No funds move; the consent
 *  binds exactly {self, facilitator}. */
async function createDirectConsent(
  relay: RelayClient,
  wallet: AgentWallet,
  args: {
    consent: "sender" | "merchant";
    templateId: string;
    createArguments: Record<string, string>;
    facilitator: string;
    synchronizerId: string;
    hashBinding?: HashBindingOptions;
  }
): Promise<string> {
  const ex = {
    CreateCommand: {
      templateId: args.templateId,
      createArguments: args.createArguments,
    },
  };
  return prepareSignExecute(
    relay,
    wallet,
    [ex],
    [], // a bare consent create discloses nothing (signatory = the agent).
    // VERIFY-before-sign: the prepared tx MUST be a single SenderConsent /
    // MerchantConsent create by the agent naming exactly {self, facilitator} —
    // never a relay-swapped value-moving choice, a substituted facilitator, an
    // outbound drain, or a foreign-party submission.
    {
      kind: "consent-create",
      expect: {
        selfParty: wallet.party,
        facilitator: args.facilitator,
        consent: args.consent,
        synchronizerId: args.synchronizerId,
        nowMs: Date.now(),
      },
    },
    // BUG FIX: default to resolveHashBinding() when the caller (e.g. the CLI
    // merchant-onboard / sender-onboard) does not pass one — exactly like the
    // reclaim/withdraw/accept paths. Without this, prepareSignExecute receives
    // an empty binding and refuses to sign ("no hash recomputation available").
    args.hashBinding ?? resolveHashBinding(),
    args.synchronizerId
  );
}

/**
 * Accept every pending incoming transfer (e.g. the agent's initial funding).
 *
 * SECURITY: even though this path is funds-IN, it is NOT exempt from
 * verify-before-sign. A malicious relay returning an OUTBOUND drain
 * (CreateTransferCommand / TransferFactory_Transfer sending the agent's balance
 * to an attacker) instead of the accept the agent built would otherwise be
 * blind-signed. We pass `kind: "accept"`, which structurally proves the prepared
 * transaction is a single `TransferInstruction_Accept` submitted by the agent —
 * any outbound leg is rejected — and we bind the signed hash to those bytes
 * (fail-closed by default, exactly like the other paths). `opts.hashBinding`
 * lets a programmatic caller supply a participant-conformant recompute; the CLI
 * resolves it from the environment (default fail-closed).
 */
export async function claimAll(
  relay: RelayClient,
  wallet: AgentWallet,
  opts: { hashBinding?: HashBindingOptions } = {}
): Promise<{ claimed: number; updateIds: string[] }> {
  const hashBinding = opts.hashBinding ?? resolveHashBinding();
  const { pending } = await relay.pending(wallet.party);
  const updateIds: string[] = [];
  for (const p of pending) {
    const ctx = await relay.resolveAccept({ instructionCid: p.cid });
    const ex = {
      ExerciseCommand: {
        templateId: TI_IFACE,
        contractId: p.cid,
        choice: "TransferInstruction_Accept",
        choiceArgument: {
          extraArgs: { context: ctx.choiceContextData, meta: { values: {} } },
        },
      },
    };
    updateIds.push(
      await prepareSignExecute(
        relay,
        wallet,
        [ex],
        ctx.disclosedContracts,
        // VERIFY-before-sign: the prepared tx MUST be a single inbound accept by
        // the agent — never a relay-injected outbound drain.
        { kind: "accept", expect: { selfParty: wallet.party, nowMs: Date.now() } },
        hashBinding
      )
    );
  }
  return { claimed: pending.length, updateIds };
}

/**
 * Reclaim a locked allocation: exercise `Allocation_Withdraw` on the agent's own
 * `AmuletAllocation`, returning its locked funds to the agent (Track B — "locked
 * funds always recoverable"). The choice's sole controller is
 * `allocation.transferLeg.sender` = the agent, and `Allocation_Withdraw` returns
 * the funds to the sender BY CONSTRUCTION — there is no attacker-controllable
 * destination in the choice argument.
 *
 * SECURITY: like every path, this is NOT exempt from verify-before-sign. A
 * malicious relay could return a DIFFERENT choice that DOES move value to an
 * attacker (Allocation_ExecuteTransfer / a TransferFactory_Transfer drain), a
 * withdraw of a DIFFERENT allocation, an injected outbound transfer leg, or a
 * foreign-party submission. We pass `kind: "allocation-withdraw"`, which
 * structurally proves the prepared transaction is a single `Allocation_Withdraw`
 * on EXACTLY `opts.allocationCid` (caller intent, REQUIRED contract-id pin),
 * submitted by the agent (act_as == wallet.party), with NO foreign party
 * anywhere — and binds the signed hash to those bytes (fail-closed by default,
 * exactly like the accept/allocate paths). `opts.hashBinding` lets a programmatic
 * caller supply a participant-conformant recompute; the CLI resolves it from the
 * environment (default fail-closed).
 *
 * No caller-intent synchronizer is threaded (like the claim/accept path): the
 * withdraw carries no caller-chosen domain — `prepareSignExecute` omits the
 * synchronizerId arg.
 */
export async function reclaimAllocation(
  relay: RelayClient,
  wallet: AgentWallet,
  opts: {
    allocationCid: string;
    hashBinding?: HashBindingOptions;
    /** CALLER-INTENT reference parties for the lock-expiry withdraw: the
     *  allocation executor / lock holder (facilitator) and the instrument admin
     *  (DSO). Supply when the allocation was locked to a facilitator (Design A) so
     *  the verify foreign-party backstop permits the AmuletRules/round/unlock refs
     *  these two legitimately produce. Omit on the no-lock path. */
    facilitator?: string;
    instrumentAdmin?: string;
    /** CALLER-INTENT allocation RECEIVER (the merchant). Supply for a "Design B"
     *  DIRECT allocation, where the receiver is the MERCHANT (not the facilitator)
     *  — the legitimate `Allocation_Withdraw` expire-lock choice-context then
     *  references the merchant party, so the verify foreign-party backstop must
     *  permit EXACTLY this caller-pinned party. Pass the allocation's known
     *  receiver (never a relay-supplied value). Omit for "Design A" escrow, where
     *  receiver == facilitator (already permitted) — behavior is then unchanged. */
    receiver?: string;
  }
): Promise<string> {
  const hashBinding = opts.hashBinding ?? resolveHashBinding();
  // Resolve the (possibly empty) withdraw choice-context + the disclosed
  // AmuletAllocation contract via the relay (the agent has no Scan access).
  const ctx = await relay.resolveWithdraw({ allocationCid: opts.allocationCid });
  const ex = {
    ExerciseCommand: {
      // Exercise THROUGH the AllocationV1 interface; the concrete AmuletAllocation
      // implements it. The choice's controller is transferLeg.sender = the agent.
      templateId: ALLOCATION_IFACE,
      contractId: opts.allocationCid,
      choice: "Allocation_Withdraw",
      choiceArgument: {
        extraArgs: { context: ctx.choiceContextData, meta: { values: {} } },
      },
    },
  };
  return prepareSignExecute(
    relay,
    wallet,
    [ex],
    ctx.disclosedContracts,
    // VERIFY-before-sign: the prepared tx MUST be a single Allocation_Withdraw on
    // the caller's OWN allocation cid by the agent — never a relay-swapped choice,
    // a different contract, an outbound drain, or a foreign-party submission.
    {
      kind: "allocation-withdraw",
      expect: {
        selfParty: wallet.party,
        allocationCid: opts.allocationCid,
        nowMs: Date.now(),
        ...(opts.facilitator ? { facilitator: opts.facilitator } : {}),
        ...(opts.instrumentAdmin ? { instrumentAdmin: opts.instrumentAdmin } : {}),
        // Design B DIRECT: pin the allocation's MERCHANT receiver so the verify
        // backstop permits exactly that one party (Design A omits it — receiver ==
        // facilitator). Caller intent only; never the relay's value.
        ...(opts.receiver ? { receiver: opts.receiver } : {}),
      },
    },
    hashBinding
  );
}
