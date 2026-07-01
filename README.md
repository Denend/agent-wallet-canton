# @ftptech/canton-agent-wallet

A self-custody Canton wallet + x402 autopay for AI agents. The agent holds its
own Ed25519 key and pays for x402-gated resources on the Canton Network on its
own — the hard parts of Canton (a party must be hosted on a validator, and its
API is authed) are hidden behind a facilitator **relay** the agent talks to over
plain HTTP. The relay can *prepare* and *submit* on the agent's behalf but never
*signs*, so it has no custody.

Backs the `canton-x402-agent` skill.

## Install

```bash
npm install @ftptech/canton-agent-wallet
# or run the CLI without installing:
npx @ftptech/canton-agent-wallet <command>
```

Bin: `canton-agent-wallet`.

## CLI

```
canton-agent-wallet create --relay-url <url>        # generate + onboard a self-custody wallet (idempotent)
canton-agent-wallet address                         # print the party id (fund this)
canton-agent-wallet balance                         # print CC balance
canton-agent-wallet claim                           # accept incoming transfers (e.g. the initial funding)
canton-agent-wallet merchant-onboard --facilitator <party> --synchronizer <id>   # EXTERNAL-PARTY merchant: sign this wallet's once-total MerchantConsent (allocation-direct)
canton-agent-wallet merchant-onboard-hosted --party <merchantParty> --facilitator <party> --participant-url <url> --synchronizer <id> --user-id <id>   # HOSTED-PARTY merchant: create its once-total MerchantConsent via its own node's Ledger API
canton-agent-wallet pay --relay-url <url> <url>      # fetch a URL, auto-paying any x402 402 challenge
canton-agent-wallet withdraw --to <party> [--amount <cc>]   # send CC back out (default: full balance)
canton-agent-wallet reclaim --allocation-cid <cid> [--receiver <merchantParty>]   # recover funds from an unsettled DIRECT allocation after settleBefore (Allocation_Withdraw)
canton-agent-wallet export                           # print the private key (backup; guard it)
```

`create` and `pay` **require** a relay (facilitator) URL — pass `--relay-url
<url>` or set `CANTON_AGENT_RELAY_URL`. There is no default: a stale built-in
default would silently send payments to a dead host, so the CLI fails fast when
none is given. `address`, `balance`, `claim`, `withdraw` and `export` reuse the
relay stored in the wallet at `create` time. The current FTP facilitator is
`https://facilitator.ftptech.xyz`.

### Merchant onboarding: external-party vs hosted-party

To be paid via the allocation-direct (Design B) path, a merchant signs a
once-total `MerchantConsent` naming the facilitator. There are two onboarding
commands depending on where the merchant party lives:

- **`merchant-onboard`** — the merchant is an **external party** held in *this*
  agent-wallet (an Ed25519 self-custody key). It onboards through the relay's
  interactive prepare → sign-the-hash-locally → execute flow, gated by
  verify-before-sign. Needs a wallet (and a relay).
- **`merchant-onboard-hosted`** — the merchant is a **hosted party** that lives
  on its **own Canton node** (a validator it operates), with no Ed25519 key. It
  authorizes the consent directly on its own participant's JSON Ledger API
  (`actAs: [merchant]`); there is **no wallet, no relay, and no Ed25519 key**, so
  this command loads none. The create shape is fixed
  (`MerchantConsent {merchant, facilitator}`) and moves no funds — there is no
  untrusted relay in the loop, so no verify-before-sign is required. Node
  connection comes from `--participant-url` / `--synchronizer` / `--user-id`
  (falling back to `CANTON_PARTICIPANT_URL` / `CANTON_SYNCHRONIZER_ID` /
  `CANTON_USER_ID`); flags override env. **OIDC credentials are read from env
  ONLY** (never accepted as flags): `OIDC_TOKEN_ENDPOINT`, `OIDC_CLIENT_ID`,
  `OIDC_CLIENT_SECRET`, `LEDGER_API_AUDIENCE`, and optional `OIDC_SCOPE`. The
  command is idempotent — if the consent already exists it prints "already
  onboarded" and submits nothing.

On Canton, incoming CC arrives as a **pending transfer** the agent must accept,
so the first-run flow is:
`create --relay-url https://facilitator.ftptech.xyz` → tell your human to send CC to
the printed party id → `claim` → `balance`. Funding once is the only human step,
exactly like funding an EVM agent.

## Programmatic API

`makePayingFetch()` returns a `fetch` that transparently pays x402 challenges
from the agent's wallet (lazily creating the wallet on first use):

```ts
import { makePayingFetch } from "@ftptech/canton-agent-wallet";

const fetch = await makePayingFetch({
  relayUrl: process.env.CANTON_AGENT_RELAY_URL,
  network: "canton:testnet",
});

const res = await fetch("https://paid.api/resource"); // 402 -> pay -> retry, transparently
```

On a 402 it resolves the transfer factory via the relay, builds the CIP-56
transfer, signs the prepared-transaction hash locally, has the relay submit it,
then retries the request with the on-ledger proof.

## Config (env)

- `CANTON_AGENT_RELAY_URL` — facilitator relay base URL. **Required** for the
  commands that talk to a relay (`create`, `pay`); there is intentionally no
  built-in default (a stale default would silently send payments to a dead
  host). Supply it here or via `--relay-url <url>`. The current FTP facilitator
  is `https://facilitator.ftptech.xyz`.
- `CANTON_AGENT_NETWORK` — `canton:testnet` (default) or `canton:mainnet`; also
  settable via `--network <net>`.
- `CANTON_AGENT_API_KEY` — only if the relay requires one (sent as the
  `X-Agent-Key` header).
- `HTTPS_PROXY` / `HTTP_PROXY` (or `ALL_PROXY`) — if set, the CLI routes all
  relay calls through that proxy. Node's `fetch` does NOT honor these on its
  own, so behind a corporate/regional proxy you must set one of them or every
  call fails with `fetch failed`. Credentials are supported
  (`http://user:pass@host:port`) and never logged.
- `CANTON_AGENT_HOME` — override the wallet directory (default `~/.canton-agent`;
  used by tests and power users).

## Your wallet is YOURS (self-custody)

The wallet lives at `~/.canton-agent/wallet.json` (mode `0600`). **This file IS
your money — back it up.** Losing it loses the funds. The agent reuses the same
wallet forever and never silently creates a second one. The validator only
*hosts* your party; it can never spend your CC — only your signature authorizes a
transfer. `canton-agent-wallet export` prints the private key for backup or
import.

## How it works

Self-custody external party per **CIP-0103**: you generate and hold the Ed25519
key; the facilitator relay bridges onboarding and submission to the Canton
participant using the validator's auth, so you need no Canton account.

- **Onboard:** the relay runs `generate-topology`; the agent signs the returned
  multi-hash locally; the relay allocates the party.
- **Pay / withdraw:** the relay prepares the transaction (and proxies the public
  Scan registry resolves the agent can't reach); the agent **verifies the
  prepared transaction matches its intent and binds the hash to those exact
  bytes** before signing; the relay only forwards the signed submission.

Every state-changing operation is authorized by the agent's signature.

### Verify-before-sign and hash binding (fail-closed)

The relay is treated as untrusted. Before signing any transfer that moves funds,
the agent structurally decodes the relay-prepared transaction and checks the
sender / receiver / amount / instrument against its own intent (rejecting
ambiguous encodings that a spec-conformant parser would read differently). It
then **binds** the hash it signs to those validated bytes — because the Canton
Ledger API is explicit that "clients MUST recompute the hash from the raw
transaction if the preparing participant is not trusted". A compromised relay
that returns honest bytes paired with the hash of a different (tampered)
transaction is therefore rejected.

Binding requires one of:

- **`recomputeHash`** (programmatic): pass `hashBinding: { recomputeHash }` to
  `makePayingFetch` / `withdraw` / `transfer`, where `recomputeHash` reproduces
  Canton's `HASHING_SCHEME_VERSION_V2` for the prepared bytes. This is the real
  cryptographic binding.
- **`CANTON_AGENT_TRUST_RELAY_HASH=1`** (operator opt-in): accept the relay's
  hash WITHOUT recomputation. This re-opens the blind-signing risk and is only
  acceptable when a human reviews each transfer or the relay is fully trusted.

With neither configured, a value-moving transfer **refuses to sign** (fail-closed)
rather than blind-sign a relay-chosen hash. Accepting incoming transfers
(`claim`) needs no binding — no funds leave.

## License

Apache-2.0.
