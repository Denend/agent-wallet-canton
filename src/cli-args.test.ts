import { describe, it, expect } from "vitest";
import {
  flag,
  positionals,
  resolveNetwork,
  resolveRelayUrl,
  DEFAULT_NETWORK,
  MISSING_RELAY_HELP,
} from "./cli-args.js";

describe("cli-args.flag", () => {
  it("returns the value after the flag", () => {
    expect(flag(["--relay-url", "http://x:1"], "--relay-url")).toBe(
      "http://x:1"
    );
  });
  it("returns undefined when the flag is absent", () => {
    expect(flag(["pay", "http://x"], "--relay-url")).toBeUndefined();
  });
  it("returns undefined when the flag is last with no value", () => {
    expect(flag(["pay", "--relay-url"], "--relay-url")).toBeUndefined();
  });
  it("parses the reclaim --receiver merchant party (Design B DIRECT)", () => {
    // The `reclaim` command threads this value into reclaimAllocation({ receiver })
    // so the verify-before-sign backstop permits the merchant receiver of a Design B
    // DIRECT allocation. Optional: absent on the v1/escrow reclaim path.
    const args = ["--allocation-cid", "00alloc", "--receiver", "merchant::1220beef"];
    expect(flag(args, "--allocation-cid")).toBe("00alloc");
    expect(flag(args, "--receiver")).toBe("merchant::1220beef");
    // Stays undefined (optional) when omitted, so escrow reclaim is unchanged.
    expect(flag(["--allocation-cid", "00alloc"], "--receiver")).toBeUndefined();
  });
  it("parses the merchant-onboard-hosted node-connection flags", () => {
    // The `merchant-onboard-hosted` command reads node connection from these flags
    // (with env fallbacks in cli.ts). OIDC secrets are NEVER flags — they come from
    // env only — so there is intentionally no secret flag here to parse.
    const args = [
      "--party",
      "merchant::1220abcd",
      "--facilitator",
      "fac::1220beef",
      "--participant-url",
      "http://participant:7575",
      "--synchronizer",
      "global-domain::1220xyz",
      "--user-id",
      "participant_admin",
    ];
    expect(flag(args, "--party")).toBe("merchant::1220abcd");
    expect(flag(args, "--facilitator")).toBe("fac::1220beef");
    expect(flag(args, "--participant-url")).toBe("http://participant:7575");
    expect(flag(args, "--synchronizer")).toBe("global-domain::1220xyz");
    expect(flag(args, "--user-id")).toBe("participant_admin");
  });
});

describe("cli-args.positionals", () => {
  it("strips known --flag value pairs, keeping the URL", () => {
    expect(
      positionals(["--relay-url", "http://r:1", "https://api/x"])
    ).toEqual(["https://api/x"]);
  });
  it("works when the flag comes AFTER the positional", () => {
    expect(
      positionals(["https://api/x", "--relay-url", "http://r:1"])
    ).toEqual(["https://api/x"]);
  });
  it("strips multiple flags (--relay-url and --network)", () => {
    expect(
      positionals([
        "--network",
        "canton:mainnet",
        "https://api/x",
        "--relay-url",
        "http://r:1",
      ])
    ).toEqual(["https://api/x"]);
  });
  it("leaves a plain positional list untouched", () => {
    expect(positionals(["https://api/x"])).toEqual(["https://api/x"]);
  });
  it("strips the reclaim --receiver <party> value flag (known value flag)", () => {
    // --receiver must be a registered VALUE_FLAG so its value is never mistaken
    // for a positional anywhere on the line.
    expect(
      positionals(["--allocation-cid", "00alloc", "--receiver", "merchant::1220beef"])
    ).toEqual([]);
  });
  it("strips the merchant-onboard-hosted value flags (none leak as positionals)", () => {
    // --party / --participant-url / --user-id (plus the pre-existing
    // --facilitator / --synchronizer) must all be registered VALUE_FLAGS so a
    // party id or URL is never mistaken for a positional command argument.
    expect(
      positionals([
        "--party",
        "merchant::1220abcd",
        "--facilitator",
        "fac::1220beef",
        "--participant-url",
        "http://participant:7575",
        "--synchronizer",
        "global-domain::1220xyz",
        "--user-id",
        "participant_admin",
      ])
    ).toEqual([]);
  });
  it("does not treat an unknown --foo as a value flag", () => {
    // --foo is not in VALUE_FLAGS, so it (and its 'bar') stay as positionals.
    expect(positionals(["--foo", "bar", "https://api/x"])).toEqual([
      "--foo",
      "bar",
      "https://api/x",
    ]);
  });
});

describe("cli-args.resolveRelayUrl — no dead default (fail-fast)", () => {
  it("returns undefined when neither flag nor env is set", () => {
    // The whole point: there is NO built-in relay default. The caller must
    // fail fast rather than silently hitting a dead host.
    expect(resolveRelayUrl([], {})).toBeUndefined();
  });
  it("uses the --relay-url flag when present", () => {
    expect(resolveRelayUrl(["--relay-url", "http://flag:1"], {})).toBe(
      "http://flag:1"
    );
  });
  it("falls back to CANTON_AGENT_RELAY_URL env", () => {
    expect(
      resolveRelayUrl([], { CANTON_AGENT_RELAY_URL: "http://env:1" })
    ).toBe("http://env:1");
  });
  it("flag wins over env", () => {
    expect(
      resolveRelayUrl(["--relay-url", "http://flag:1"], {
        CANTON_AGENT_RELAY_URL: "http://env:1",
      })
    ).toBe("http://flag:1");
  });
  it("does NOT fall back to the old dead sslip.io testnet relay", () => {
    const r = resolveRelayUrl([], {});
    expect(r).toBeUndefined();
    expect(r ?? "").not.toContain("sslip.io");
    expect(r ?? "").not.toContain("178-105-206-80");
  });
});

describe("cli-args.resolveNetwork", () => {
  it("defaults to canton:testnet", () => {
    expect(resolveNetwork([], {})).toBe(DEFAULT_NETWORK);
    expect(DEFAULT_NETWORK).toBe("canton:testnet");
  });
  it("uses the --network flag", () => {
    expect(resolveNetwork(["--network", "canton:mainnet"], {})).toBe(
      "canton:mainnet"
    );
  });
  it("falls back to CANTON_AGENT_NETWORK env", () => {
    expect(
      resolveNetwork([], { CANTON_AGENT_NETWORK: "canton:devnet" })
    ).toBe("canton:devnet");
  });
});

describe("cli-args.MISSING_RELAY_HELP", () => {
  it("names both the flag and the env var, with the live relay endpoint", () => {
    expect(MISSING_RELAY_HELP).toContain("--relay-url");
    expect(MISSING_RELAY_HELP).toContain("CANTON_AGENT_RELAY_URL");
    expect(MISSING_RELAY_HELP).toContain("facilitator.ftptech.xyz");
  });
  it("does not point at the dead sslip relay", () => {
    expect(MISSING_RELAY_HELP).not.toContain("sslip.io");
  });
});
