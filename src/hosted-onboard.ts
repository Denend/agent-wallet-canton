/**
 * HOSTED-party merchant onboarding for x402-direct ("Design B").
 *
 * HOSTED vs EXTERNAL — why this is a separate path
 * ================================================
 * The agent-wallet `merchant-onboard` command (`createMerchantConsent` in tx.ts)
 * is EXTERNAL-PARTY only: the merchant party is an Ed25519 self-custody wallet,
 * so it onboards via the relay's interactive prepare -> sign-the-hash-locally ->
 * execute flow, gated by verify-before-sign (the relay is untrusted, so the agent
 * structurally re-checks the relay-prepared bytes before signing with its key).
 *
 * A HOSTED-party merchant is different: its party lives on its OWN Canton node
 * (a validator it operates), NOT in an external Ed25519 wallet. It therefore has
 * NO Ed25519 key, NO relay, NO wallet.json — and needs none of them. It authorizes
 * the `MerchantConsent` create directly on its own participant's JSON Ledger API
 * with a plain `CreateCommand` (`actAs: [merchant]`); the merchant's node supplies
 * the signatory authority. The facilitator is only an `observer` of the consent,
 * so it sees it over the synchronizer and the existing facilitator-minted path
 * (MerchantConsent_Accept) settles unchanged. No protocol change, no Ed25519.
 *
 * NO verify-before-sign is needed here (and there is nothing to verify against):
 * the merchant's OWN node builds and submits exactly what this function asks it to.
 * The create shape is fixed and value-moving-free by construction — a single
 * `MerchantConsent {merchant, facilitator}` create that captures the merchant's
 * one-time authorization and MOVES NO FUNDS. There is no untrusted relay in the
 * loop to substitute a facilitator or swap in a drain, so the structural
 * verify-before-sign backstop the external path applies has no role.
 *
 * PREREQ: the `x402-direct` DAR (x402-direct-0.1.0, package-id
 * f819db3288986a7f6c3157359ed02040e0a6080ceb6890309ecbb71eeeb93780) must be
 * uploaded + vetted on the merchant's participant so `#x402-direct:...` resolves.
 *
 * Idempotent (the consent is once-total): if a `MerchantConsent` for this
 * (merchant, facilitator) already exists, this returns `{ created: false }` and
 * submits nothing.
 *
 * Uses the global `fetch` (Node 18+); imports no Canton SDK — it is the same
 * dependency-free OIDC + JSON Ledger API v2 pattern the facilitator's funder
 * (e2e/fund.mjs) uses.
 */

/** The x402-direct "Design B" standing-consent template the hosted merchant
 *  creates. The `#`-prefixed package NAME (not the hex package-id) lets the
 *  participant resolve its vetted version at create time — the same convention
 *  tx.ts's external-party path uses. */
const MERCHANT_CONSENT_TEMPLATE_ID = "#x402-direct:X402Direct:MerchantConsent";

/** OIDC client-credentials config for minting the JSON Ledger API bearer token. */
export interface HostedOidcConfig {
  /** OIDC token endpoint (e.g. `https://<issuer>/oauth/token`). */
  tokenEndpoint: string;
  /** OIDC client id (m2m client authorized for the merchant's participant). */
  clientId: string;
  /** OIDC client secret. */
  clientSecret: string;
  /** Ledger API audience the token is minted for. */
  audience: string;
  /** Optional OIDC scope. */
  scope?: string;
}

/** Inputs for {@link createMerchantConsentHosted}. */
export interface CreateMerchantConsentHostedOptions {
  /** The merchant's participant JSON Ledger API base URL (no trailing path). */
  participantUrl: string;
  /** The synchronizer the consent is created on. */
  synchronizerId: string;
  /** The Ledger API user id to submit as (the merchant's participant m2m user). */
  userId: string;
  /** The merchant party id (signatory of the consent; also the `actAs` party). */
  merchant: string;
  /** The facilitator party id (observer of the consent). */
  facilitator: string;
  /** OIDC client-credentials config (token mint). */
  oidc: HostedOidcConfig;
}

/** Result of {@link createMerchantConsentHosted}. */
export interface CreateMerchantConsentHostedResult {
  /** `true` if a new MerchantConsent was created; `false` if one already existed. */
  created: boolean;
  /** The MerchantConsent contract id, when resolvable (the existing one on a
   *  no-op, or the freshly created one when the transaction's created event is
   *  available). May be undefined on a fresh create if the event was not returned. */
  contractId?: string;
}

/** Mint a JSON Ledger API bearer token via the OIDC client-credentials grant. */
async function mintToken(oidc: HostedOidcConfig): Promise<string> {
  const body = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: oidc.clientId,
    client_secret: oidc.clientSecret,
    audience: oidc.audience,
  });
  if (oidc.scope) body.set("scope", oidc.scope);
  const r = await fetch(oidc.tokenEndpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  if (r.status !== 200) {
    throw new Error(`OIDC token mint failed: HTTP ${r.status}`);
  }
  const j = (await r.json()) as { access_token?: string };
  if (!j.access_token) {
    throw new Error("OIDC token mint: no access_token in response");
  }
  return j.access_token;
}

/**
 * Onboard a HOSTED-party merchant for x402-direct by creating its once-total
 * `MerchantConsent {merchant, facilitator}` on its own participant's JSON Ledger
 * API. Idempotent: returns `{ created: false, contractId }` if the consent
 * already exists, else creates it and returns `{ created: true, contractId? }`.
 *
 * See the file-level doc for the HOSTED-vs-EXTERNAL distinction and why no
 * verify-before-sign is required.
 */
export async function createMerchantConsentHosted(
  opts: CreateMerchantConsentHostedOptions
): Promise<CreateMerchantConsentHostedResult> {
  const { participantUrl, synchronizerId, userId, merchant, facilitator, oidc } =
    opts;
  const token = await mintToken(oidc);

  // Authenticated POST to the merchant's JSON Ledger API v2.
  const ledgerPost = async (
    path: string,
    payload: unknown
  ): Promise<{ status: number; json: unknown; text: string }> => {
    const r = await fetch(participantUrl + path, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(payload),
    });
    const text = await r.text();
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      json = undefined;
    }
    return { status: r.status, json, text };
  };
  const ledgerGet = async (path: string): Promise<unknown> => {
    const r = await fetch(participantUrl + path, {
      headers: { Authorization: `Bearer ${token}` },
    });
    return r.json();
  };

  // Once-total guard: is there already a MerchantConsent for this merchant naming
  // this facilitator? A TemplateFilter (not a wildcard) keeps the ACS query small
  // — a busy validator-operator party can hold many contracts.
  const existing = await existingConsentCid(
    ledgerPost,
    ledgerGet,
    merchant,
    facilitator
  );
  if (existing) {
    return { created: false, contractId: existing };
  }

  // No existing consent — create it. The merchant's node supplies the signatory
  // authority via actAs:[merchant]; the create shape is fixed and moves no funds.
  const commandId = `merchant-onboard-hosted-${Date.now()}`;
  const send = await ledgerPost("/v2/commands/submit-and-wait-for-transaction", {
    commands: {
      commandId,
      userId,
      actAs: [merchant],
      synchronizerId,
      disclosedContracts: [],
      commands: [
        {
          CreateCommand: {
            templateId: MERCHANT_CONSENT_TEMPLATE_ID,
            // Daml declaration order: [0] merchant, [1] facilitator.
            createArguments: { merchant, facilitator },
          },
        },
      ],
    },
  });
  if (send.status !== 200) {
    throw new Error(
      `merchant consent create failed: HTTP ${send.status} ${send.text.slice(0, 400)}`
    );
  }

  // contractId is best-effort: spread it only when resolvable so the result
  // conforms to exactOptionalPropertyTypes (no explicit `contractId: undefined`).
  const contractId = createdConsentCid(send.json);
  return { created: true, ...(contractId ? { contractId } : {}) };
}

/**
 * Scan the submit-and-wait-for-transaction response for the created
 * MerchantConsent's contract id. Best-effort — the contract id is informational
 * (the consent is once-total and the facilitator re-resolves it), so an
 * unrecognized event shape yields `undefined` rather than an error.
 */
function createdConsentCid(transactionResponse: unknown): string | undefined {
  if (typeof transactionResponse !== "object" || transactionResponse === null) {
    return undefined;
  }
  const tx = (transactionResponse as { transaction?: { events?: unknown[] } })
    .transaction;
  const events = tx?.events;
  if (!Array.isArray(events)) return undefined;
  for (const ev of events) {
    const created = (ev as { CreatedEvent?: { contractId?: string } })
      ?.CreatedEvent;
    if (created?.contractId) return created.contractId;
  }
  return undefined;
}

/**
 * Query the merchant's ACS (scoped by a TemplateFilter to the MerchantConsent
 * template, active at ledger-end) for an existing consent naming this
 * facilitator. Returns its contract id, or `null` if none exists.
 */
async function existingConsentCid(
  ledgerPost: (
    path: string,
    payload: unknown
  ) => Promise<{ status: number; json: unknown; text: string }>,
  ledgerGet: (path: string) => Promise<unknown>,
  merchant: string,
  facilitator: string
): Promise<string | null> {
  const end = (await ledgerGet("/v2/state/ledger-end")) as { offset?: number };
  const acs = await ledgerPost("/v2/state/active-contracts", {
    filter: {
      filtersByParty: {
        [merchant]: {
          cumulative: [
            {
              identifierFilter: {
                TemplateFilter: {
                  value: {
                    templateId: MERCHANT_CONSENT_TEMPLATE_ID,
                    includeCreatedEventBlob: false,
                  },
                },
              },
            },
          ],
        },
      },
    },
    verbose: false,
    activeAtOffset: end.offset,
  });
  const list = Array.isArray(acs.json)
    ? (acs.json as unknown[])
    : ((acs.json as { contractEntries?: unknown[] })?.contractEntries ?? []);
  for (const entry of list) {
    const created = (
      entry as {
        contractEntry?: {
          JsActiveContract?: {
            createdEvent?: {
              contractId?: string;
              createArgument?: { merchant?: string; facilitator?: string };
            };
          };
        };
      }
    )?.contractEntry?.JsActiveContract?.createdEvent;
    // Must match BOTH merchant AND facilitator. The ACS query is keyed on the
    // merchant party, but when that party is itself the facilitator (or any
    // observer of other consents), the query returns OTHER merchants'
    // MerchantConsents too — they all carry the same `facilitator`. Matching only
    // `facilitator` then FALSE-POSITIVES "already onboarded" and skips creating
    // this merchant's own consent, so the facilitator's findMerchantConsent (which
    // correctly pins `merchant`) later reports "no MerchantConsent". Pin both.
    if (
      created &&
      created.createArgument?.merchant === merchant &&
      created.createArgument?.facilitator === facilitator
    ) {
      return created.contractId ?? null;
    }
  }
  return null;
}
