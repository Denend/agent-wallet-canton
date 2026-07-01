/**
 * HTTP client for the facilitator's agent-wallet relay. The agent talks ONLY to
 * this — plain HTTP, no Canton auth. The relay bridges to the participant using
 * the validator token (onboarding + interactive submission) and proxies the
 * public Scan registry resolves (the agent has no Scan access).
 */
export interface RelayPublicKey {
  format: string;
  keyData: string;
  keySpec: string;
}
export interface RelaySignature {
  format: string;
  signature: string;
  signingAlgorithmSpec: string;
  signedBy: string;
}
export interface OnboardPrepareResult {
  party: string;
  publicKeyFingerprint: string;
  onboardingTransactions: string[];
  hashToSign: string;
}
export interface BalanceResult {
  party: string;
  amulet: number;
  cc: string;
  holdings: Array<{ cid: string; amount: string }>;
}
export interface ResolveFactoryResult {
  factoryId: string;
  transferKind: string;
  transferFactoryTemplateId: string;
  instrumentId: { admin: string; id: string };
  choiceContextData: unknown;
  disclosedContracts: unknown[];
}
export interface ResolveAcceptResult {
  choiceContextData: unknown;
  disclosedContracts: unknown[];
}
/** allocation-api reclaim (Track B): the (possibly empty) Allocation_Withdraw
 *  choice-context + the disclosed AmuletAllocation contract the agent needs to
 *  exercise the withdraw. Same envelope as ResolveAcceptResult; an empty context
 *  (`{}` / `[]`) is valid when the registry exposes no withdraw choice-context. */
export interface ResolveWithdrawResult {
  choiceContextData: unknown;
  disclosedContracts: unknown[];
}
export interface PendingResult {
  party: string;
  pending: Array<{ cid: string; amount?: string; sender?: string }>;
}
/** allocation-api: everything the agent needs to BUILD an
 *  `AllocationFactory_Allocate` exercise. None of these is a verify trust
 *  anchor — the agent pins sender/receiver/amount/executor to its OWN intent in
 *  verify-before-sign; these refs widen nothing it will sign. */
export interface ResolveAllocationFactoryResult {
  /** The resolved AllocationFactory cid to exercise against. */
  factoryId: string;
  /** `{admin, id}` of the instrument (Amulet = {DSO, "Amulet"}). */
  instrumentId: { admin: string; id: string };
  /** The settlementRef the SettlementInfo carries (registry-/relay-supplied;
   *  the facilitator binds it informationally). */
  settlementRef: unknown;
  /** The transferLegId the AllocationSpecification carries. */
  transferLegId: string;
  /** Registry choice-context for the AllocationFactory_Allocate extraArgs. */
  choiceContextData: unknown;
  disclosedContracts: unknown[];
}
/** The created Allocation / AllocationInstruction cid read off the
 *  AllocationFactory_Allocate transaction by the relay. Exactly one is set for
 *  a successful allocate (Completed vs Pending); both null if neither resolved. */
export interface AllocationResultResult {
  party: string;
  updateId: string;
  allocationCid?: string | null;
  allocationInstructionCid?: string | null;
}
/** x402-direct "Design B": the result of resolving/minting the standing both-party
 *  DirectSettlementConsent for a {sender, merchant} pair (facilitator-side
 *  MerchantConsent_Accept). `minted` is false when an existing consent was reused. */
export interface MintDirectConsentResult {
  directConsentCid: string;
  minted: boolean;
  updateId?: string;
}

export class RelayClient {
  constructor(
    private readonly opts: { relayUrl: string; apiKey?: string | undefined }
  ) {}

  private headers(): Record<string, string> {
    const h: Record<string, string> = { "content-type": "application/json" };
    if (this.opts.apiKey) h["x-agent-key"] = this.opts.apiKey;
    return h;
  }

  private async req<T>(method: string, path: string, body?: unknown): Promise<T> {
    const url = this.opts.relayUrl.replace(/\/$/, "") + path;
    const r = await fetch(url, {
      method,
      headers: this.headers(),
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const text = await r.text();
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      /* leave undefined */
    }
    if (!r.ok) {
      throw new Error(`relay ${method} ${path} -> ${r.status} ${text.slice(0, 200)}`);
    }
    return json as T;
  }

  onboardPrepare(b: { publicKey: RelayPublicKey; partyHint: string }) {
    return this.req<OnboardPrepareResult>("POST", "/v1/wallet/onboard/prepare", b);
  }
  onboardFinalize(b: {
    onboardingTransactions: string[];
    multiHashSignatures: RelaySignature[];
  }) {
    return this.req<{ party: string }>("POST", "/v1/wallet/onboard/finalize", b);
  }
  submitPrepare(b: unknown) {
    return this.req<{ preparedTransaction: string; hash: string }>(
      "POST",
      "/v1/wallet/submit/prepare",
      b
    );
  }
  submitExecute(b: unknown) {
    return this.req<{ updateId: string }>("POST", "/v1/wallet/submit/execute", b);
  }
  balance(party: string) {
    return this.req<BalanceResult>(
      "GET",
      `/v1/wallet/${encodeURIComponent(party)}/balance`
    );
  }
  pending(party: string) {
    return this.req<PendingResult>(
      "GET",
      `/v1/wallet/${encodeURIComponent(party)}/pending`
    );
  }
  /** Request a one-time faucet seed for `party` (out-of-box e2e funding). The
   *  facilitator sends a tiny CC grant FROM ITS OWN party; it lands as a pending
   *  TransferInstruction the agent then accepts via `claimAll`. Throws (relay
   *  error) when the faucet is disabled / already claimed / over budget — the MCP
   *  `auto_fund` tool maps that to the manual-funding fallback. */
  faucetClaim(party: string) {
    return this.req<{ updateId: string; amount: string; party: string }>(
      "POST",
      "/v1/wallet/faucet/claim",
      { party }
    );
  }
  /** The facilitator's advertised x402 kinds. Used at onboarding to learn the
   *  AUTHORITATIVE Canton network the relay settles on (kinds[].network), so the
   *  persisted wallet.network is never a wrong client-side default — that default
   *  would otherwise break the network-keyed DSO pin on withdraw / cip56. */
  supported() {
    return this.req<{
      kinds?: Array<{ network?: string }>;
    }>("GET", "/supported");
  }
  resolveTransferFactory(b: {
    sender: string;
    receiver: string;
    amount: string;
    meta?: Record<string, string>;
  }) {
    return this.req<ResolveFactoryResult>(
      "POST",
      "/v1/wallet/resolve/transfer-factory",
      b
    );
  }
  resolveAccept(b: { instructionCid: string }) {
    return this.req<ResolveAcceptResult>("POST", "/v1/wallet/resolve/accept", b);
  }
  /** allocation-api reclaim: resolve the Allocation_Withdraw choice-context +
   *  disclosed AmuletAllocation for `allocationCid` (the agent has no Scan
   *  access). Mirrors resolveAccept. */
  resolveWithdraw(b: { allocationCid: string }) {
    return this.req<ResolveWithdrawResult>(
      "POST",
      "/v1/wallet/resolve/withdraw",
      b
    );
  }
  /** allocation-api: resolve the AllocationFactory + its disclosed contracts +
   *  choice-context (the agent has no Scan access). Mirrors
   *  resolveTransferFactory. */
  resolveAllocationFactory(b: {
    sender: string;
    receiver: string;
    amount: string;
    executor: string;
    allocateBeforeSeconds: number;
    settleBeforeSeconds: number;
    meta?: Record<string, string>;
  }) {
    return this.req<ResolveAllocationFactoryResult>(
      "POST",
      "/v1/wallet/resolve/allocation-factory",
      b
    );
  }
  /** allocation-api: read the created Allocation / AllocationInstruction cid off
   *  the AllocationFactory_Allocate transaction (the agent is relay-only). */
  allocationResult(party: string, updateId: string) {
    return this.req<AllocationResultResult>(
      "GET",
      `/v1/wallet/${encodeURIComponent(party)}/allocation-result?updateId=${encodeURIComponent(updateId)}`
    );
  }
  /** x402-direct "Design B": resolve OR mint the standing both-party
   *  DirectSettlementConsent for the {sender, merchant} pair (the facilitator
   *  exercises MerchantConsent_Accept ALONE off the two standing consents). The
   *  client may pass the returned cid as the O(1) /settle fast-path
   *  (payload.directConsentCid). Idempotent: returns an existing consent
   *  (minted:false) when one is already standing; throws (relay error) when either
   *  party has not onboarded its once-total SenderConsent / MerchantConsent yet. */
  mintDirectConsent(b: {
    sender: string;
    merchant: string;
    maxAmount?: string | null;
  }) {
    return this.req<MintDirectConsentResult>(
      "POST",
      "/v1/wallet/direct/mint",
      b
    );
  }
}
