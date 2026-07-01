/**
 * Tests for the HOSTED-party merchant onboarder (`createMerchantConsentHosted`).
 *
 * Unlike the external-party `createMerchantConsent` (relay prepare/sign/execute,
 * gated by verify-before-sign), the hosted path talks ONLY to the merchant's own
 * participant JSON Ledger API v2 with an OIDC client-credentials token. There is
 * no relay, no Ed25519 key, and no prepared-bytes to verify — the merchant's own
 * node builds + submits the fixed `MerchantConsent {merchant, facilitator}` create.
 * So these tests mock the global `fetch` and assert the OIDC token mint, the ACS
 * idempotency guard, and the exact CreateCommand emitted.
 */
import { describe, it, expect, vi, afterEach } from "vitest";
import { createMerchantConsentHosted } from "./hosted-onboard.js";

const PARTICIPANT = "http://participant:7575";
const TOKEN_ENDPOINT = "https://issuer.example/oauth/token";
const MERCHANT = "merchant::1220abcd";
const FACILITATOR = "fac.ilitator::1220beef";
const SYNC = "global-domain::1220xyz";
const USER_ID = "participant_admin";
const TEMPLATE = "#x402-direct:X402Direct:MerchantConsent";

const OIDC = {
  tokenEndpoint: TOKEN_ENDPOINT,
  clientId: "m2m-client",
  clientSecret: "shh-secret",
  audience: "https://ledger.example",
};

function baseOpts() {
  return {
    participantUrl: PARTICIPANT,
    synchronizerId: SYNC,
    userId: USER_ID,
    merchant: MERCHANT,
    facilitator: FACILITATOR,
    oidc: OIDC,
  };
}

type Call = { url: string; init: { method?: string; body?: string; headers?: Record<string, string> } };

interface StubScript {
  /** Status the token endpoint returns (default 200). */
  tokenStatus?: number;
  /** Whether the token response includes access_token (default true). */
  tokenHasAccess?: boolean;
  /** Active-contracts list returned by the ACS query (default: empty -> no consent). */
  acs?: unknown[];
  /** Status the submit-and-wait create returns (default 200). */
  createStatus?: number;
  /** Body the create returns (default: a transaction with a CreatedEvent cid). */
  createBody?: unknown;
}

function stub(script: StubScript = {}): { calls: Call[] } {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: Call["init"] = {}) => {
      calls.push({ url, init });
      if (url === TOKEN_ENDPOINT) {
        const status = script.tokenStatus ?? 200;
        const hasAccess = script.tokenHasAccess ?? true;
        return new Response(
          JSON.stringify(hasAccess ? { access_token: "tok-123" } : {}),
          { status }
        );
      }
      if (url.endsWith("/v2/state/ledger-end")) {
        return new Response(JSON.stringify({ offset: 42 }), { status: 200 });
      }
      if (url.endsWith("/v2/state/active-contracts")) {
        return new Response(JSON.stringify(script.acs ?? []), { status: 200 });
      }
      if (url.endsWith("/v2/commands/submit-and-wait-for-transaction")) {
        const status = script.createStatus ?? 200;
        const body =
          script.createBody ??
          { transaction: { events: [{ CreatedEvent: { contractId: "00freshcid" } }] } };
        return new Response(
          status === 200 ? JSON.stringify(body) : "ledger error detail",
          { status }
        );
      }
      return new Response("not found", { status: 404 });
    })
  );
  return { calls };
}

/** Build an ACS active-contract entry shaped like the JSON Ledger API v2 returns. */
function acsEntry(
  facilitator: string,
  contractId: string,
  merchant: string = MERCHANT
): unknown {
  return {
    contractEntry: {
      JsActiveContract: {
        createdEvent: {
          contractId,
          createArgument: { merchant, facilitator },
        },
      },
    },
  };
}

afterEach(() => vi.unstubAllGlobals());

describe("createMerchantConsentHosted — token mint + fresh create", () => {
  it("mints an OIDC client_credentials token, then submits the MerchantConsent create", async () => {
    const s = stub();
    const res = await createMerchantConsentHosted(baseOpts());

    expect(res).toEqual({ created: true, contractId: "00freshcid" });

    // 1) OIDC token mint: client_credentials grant with the configured client + audience.
    const tokenCall = s.calls.find((c) => c.url === TOKEN_ENDPOINT)!;
    expect(tokenCall).toBeDefined();
    expect(tokenCall.init.method).toBe("POST");
    const form = new URLSearchParams(tokenCall.init.body);
    expect(form.get("grant_type")).toBe("client_credentials");
    expect(form.get("client_id")).toBe("m2m-client");
    expect(form.get("client_secret")).toBe("shh-secret");
    expect(form.get("audience")).toBe("https://ledger.example");
    // No scope configured -> not sent.
    expect(form.get("scope")).toBeNull();

    // 2) The create command: a CreateCommand of MerchantConsent {merchant, facilitator},
    //    actAs:[merchant], on the caller-intent synchronizer, disclosing nothing.
    const createCall = s.calls.find((c) =>
      c.url.endsWith("/v2/commands/submit-and-wait-for-transaction")
    )!;
    expect(createCall).toBeDefined();
    expect(createCall.init.headers?.Authorization).toBe("Bearer tok-123");
    const body = JSON.parse(createCall.init.body ?? "{}");
    expect(body.commands.actAs).toEqual([MERCHANT]);
    expect(body.commands.userId).toBe(USER_ID);
    expect(body.commands.synchronizerId).toBe(SYNC);
    expect(body.commands.disclosedContracts).toEqual([]);
    const cmd = body.commands.commands[0].CreateCommand;
    expect(cmd.templateId).toBe(TEMPLATE);
    expect(cmd.createArguments).toEqual({ merchant: MERCHANT, facilitator: FACILITATOR });
  });

  it("includes scope in the token request when oidc.scope is set", async () => {
    const s = stub();
    await createMerchantConsentHosted({
      ...baseOpts(),
      oidc: { ...OIDC, scope: "daml_ledger_api" },
    });
    const tokenCall = s.calls.find((c) => c.url === TOKEN_ENDPOINT)!;
    const form = new URLSearchParams(tokenCall.init.body);
    expect(form.get("scope")).toBe("daml_ledger_api");
  });

  it("scopes the ACS query to the MerchantConsent template, filtered by the merchant, at ledger-end", async () => {
    const s = stub();
    await createMerchantConsentHosted(baseOpts());
    const acsCall = s.calls.find((c) => c.url.endsWith("/v2/state/active-contracts"))!;
    const body = JSON.parse(acsCall.init.body ?? "{}");
    expect(body.activeAtOffset).toBe(42); // from the ledger-end stub
    const filter = body.filter.filtersByParty[MERCHANT];
    const tf =
      filter.cumulative[0].identifierFilter.TemplateFilter.value.templateId;
    expect(tf).toBe(TEMPLATE);
  });
});

describe("createMerchantConsentHosted — idempotency (once-total)", () => {
  it("returns {created:false} and does NOT submit when a consent for this facilitator already exists", async () => {
    const s = stub({ acs: [acsEntry(FACILITATOR, "00existingcid")] });
    const res = await createMerchantConsentHosted(baseOpts());

    expect(res).toEqual({ created: false, contractId: "00existingcid" });
    // The create endpoint must NOT have been hit.
    const createCall = s.calls.find((c) =>
      c.url.endsWith("/v2/commands/submit-and-wait-for-transaction")
    );
    expect(createCall).toBeUndefined();
  });

  it("ignores an existing consent that names a DIFFERENT facilitator (creates a fresh one)", async () => {
    const s = stub({ acs: [acsEntry("other.fac::1220cafe", "00othercid")] });
    const res = await createMerchantConsentHosted(baseOpts());

    expect(res.created).toBe(true);
    const createCall = s.calls.find((c) =>
      c.url.endsWith("/v2/commands/submit-and-wait-for-transaction")
    );
    expect(createCall).toBeDefined();
  });

  it("ignores an existing consent with the SAME facilitator but a DIFFERENT merchant (observer false-positive guard)", async () => {
    // Regression (dev bug report, allocation-direct): when the onboarding party
    // IS the facilitator (or any observer), the ACS query — keyed on the merchant
    // party — also returns OTHER merchants' MerchantConsents, since they all carry
    // this facilitator as observer. The old guard matched only `facilitator`, so it
    // FALSE-POSITIVED "already onboarded" and skipped creating this merchant's own
    // consent; the facilitator's findMerchantConsent (which correctly pins
    // `merchant`) then reported "no MerchantConsent". The guard must pin BOTH.
    const s = stub({
      acs: [acsEntry(FACILITATOR, "00othermerchantcid", "other.merchant::1220dead")],
    });
    const res = await createMerchantConsentHosted(baseOpts());

    expect(res.created).toBe(true);
    const createCall = s.calls.find((c) =>
      c.url.endsWith("/v2/commands/submit-and-wait-for-transaction")
    );
    expect(createCall).toBeDefined();
  });
});

describe("createMerchantConsentHosted — error paths", () => {
  it("throws when the OIDC token mint returns non-200", async () => {
    stub({ tokenStatus: 401 });
    await expect(createMerchantConsentHosted(baseOpts())).rejects.toThrow(
      /token mint failed: HTTP 401/
    );
  });

  it("throws when the token response has no access_token", async () => {
    stub({ tokenHasAccess: false });
    await expect(createMerchantConsentHosted(baseOpts())).rejects.toThrow(
      /no access_token/
    );
  });

  it("throws when the create returns non-200", async () => {
    stub({ createStatus: 400 });
    await expect(createMerchantConsentHosted(baseOpts())).rejects.toThrow(
      /merchant consent create failed: HTTP 400/
    );
  });

  it("returns created:true with no contractId when the create response has no created event", async () => {
    stub({ createBody: { transaction: { events: [] } } });
    const res = await createMerchantConsentHosted(baseOpts());
    expect(res.created).toBe(true);
    expect(res.contractId).toBeUndefined();
  });
});
