import { describe, it, expect, vi, afterEach } from "vitest";
import { RelayClient } from "./relay-client.js";

afterEach(() => vi.unstubAllGlobals());

function captureFetch(
  responder: (url: string, init: RequestInit) => Response
): { calls: Array<{ url: string; init: RequestInit }> } {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      return responder(url, init);
    })
  );
  return { calls };
}

describe("RelayClient", () => {
  it("sends content-type and omits x-agent-key when no apiKey", async () => {
    const cap = captureFetch(() => new Response(JSON.stringify({ party: "p", amulet: 0, cc: "0", holdings: [] }), { status: 200 }));
    const c = new RelayClient({ relayUrl: "http://relay/" });
    await c.balance("agent::1");
    const h = cap.calls[0]!.init.headers as Record<string, string>;
    expect(h["content-type"]).toBe("application/json");
    expect(h["x-agent-key"]).toBeUndefined();
  });

  it("attaches x-agent-key when apiKey is set", async () => {
    const cap = captureFetch(() => new Response(JSON.stringify({ party: "p", amulet: 0, cc: "0", holdings: [] }), { status: 200 }));
    await new RelayClient({ relayUrl: "http://relay", apiKey: "secret" }).balance("agent::1");
    const h = cap.calls[0]!.init.headers as Record<string, string>;
    expect(h["x-agent-key"]).toBe("secret");
  });

  it("strips a trailing slash from relayUrl (no double slash)", async () => {
    const cap = captureFetch(() => new Response(JSON.stringify({ party: "p", amulet: 0, cc: "0", holdings: [] }), { status: 200 }));
    await new RelayClient({ relayUrl: "http://relay/" }).balance("agent::1");
    expect(cap.calls[0]!.url).toBe("http://relay/v1/wallet/agent%3A%3A1/balance");
  });

  it("URL-encodes the party id in the path (':' → %3A)", async () => {
    const cap = captureFetch(() => new Response(JSON.stringify({ party: "p", pending: [] }), { status: 200 }));
    await new RelayClient({ relayUrl: "http://relay" }).pending("agent::1220abcd");
    expect(cap.calls[0]!.url).toContain("agent%3A%3A1220abcd");
    expect(cap.calls[0]!.url).not.toContain("agent::1220abcd");
  });

  it("maps a non-2xx response to a descriptive Error including status + body snippet", async () => {
    captureFetch(() => new Response("boom detail", { status: 502 }));
    await expect(
      new RelayClient({ relayUrl: "http://relay" }).balance("agent::1")
    ).rejects.toThrow(/relay GET .*balance -> 502 boom detail/);
  });

  it("POST bodies are JSON-serialized; GET sends no body", async () => {
    const cap = captureFetch((url) => {
      if (url.endsWith("/resolve/transfer-factory")) {
        return new Response(
          JSON.stringify({
            factoryId: "f",
            transferKind: "k",
            instrumentId: { admin: "DSO", id: "Amulet" },
            choiceContextData: {},
            disclosedContracts: [],
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ party: "p", amulet: 0, cc: "0", holdings: [] }), { status: 200 });
    });
    const c = new RelayClient({ relayUrl: "http://relay" });
    await c.resolveTransferFactory({ sender: "a", receiver: "b", amount: "1" });
    await c.balance("agent::1");
    const post = cap.calls[0]!;
    const get = cap.calls[1]!;
    expect(post.init.method).toBe("POST");
    expect(JSON.parse(post.init.body as string)).toEqual({ sender: "a", receiver: "b", amount: "1" });
    expect(get.init.method).toBe("GET");
    expect(get.init.body).toBeUndefined();
  });

  it("parses a JSON success body into the typed result", async () => {
    captureFetch(() => new Response(JSON.stringify({ party: "agent::1", amulet: 2, cc: "10.0000000000", holdings: [{ cid: "h", amount: "10.0" }] }), { status: 200 }));
    const r = await new RelayClient({ relayUrl: "http://relay" }).balance("agent::1");
    expect(r.cc).toBe("10.0000000000");
    expect(r.holdings[0]!.cid).toBe("h");
  });

  it("faucetClaim POSTs {party} to /v1/wallet/faucet/claim and returns the parsed body", async () => {
    const cap = captureFetch(() =>
      new Response(
        JSON.stringify({ updateId: "u-fc", amount: "0.02", party: "agent::1220abcd" }),
        { status: 200 }
      )
    );
    const r = await new RelayClient({ relayUrl: "http://relay" }).faucetClaim("agent::1220abcd");
    expect(cap.calls[0]!.url).toBe("http://relay/v1/wallet/faucet/claim");
    expect(cap.calls[0]!.init.method).toBe("POST");
    expect(JSON.parse(cap.calls[0]!.init.body as string)).toEqual({ party: "agent::1220abcd" });
    expect(r).toEqual({ updateId: "u-fc", amount: "0.02", party: "agent::1220abcd" });
  });

  it("faucetClaim surfaces a relay 503 (faucet disabled / over budget) as a descriptive Error", async () => {
    captureFetch(() => new Response(JSON.stringify({ error: "faucet disabled" }), { status: 503 }));
    await expect(
      new RelayClient({ relayUrl: "http://relay" }).faucetClaim("agent::1")
    ).rejects.toThrow(/relay POST .*faucet\/claim -> 503/);
  });

  it("resolveAllocationFactory POSTs the allocation refs and returns the factory envelope", async () => {
    const cap = captureFetch(() =>
      new Response(
        JSON.stringify({
          factoryId: "00fac",
          allocationFactoryTemplateId: "pkg:...:AllocationFactory",
          instrumentId: { admin: "DSO::1", id: "Amulet" },
          settlementRef: { id: "ref-1", cid: null },
          transferLegId: "leg-1",
          choiceContextData: { values: {} },
          disclosedContracts: [],
        }),
        { status: 200 }
      )
    );
    const r = await new RelayClient({ relayUrl: "http://relay" }).resolveAllocationFactory({
      sender: "agent::1",
      receiver: "m::1",
      amount: "0.1000000000",
      executor: "fac::1",
      allocateBeforeSeconds: 60,
      settleBeforeSeconds: 120,
    });
    expect(cap.calls[0]!.url).toBe("http://relay/v1/wallet/resolve/allocation-factory");
    expect(cap.calls[0]!.init.method).toBe("POST");
    expect(JSON.parse(cap.calls[0]!.init.body as string)).toMatchObject({
      sender: "agent::1",
      executor: "fac::1",
      settleBeforeSeconds: 120,
    });
    expect(r.factoryId).toBe("00fac");
    expect(r.transferLegId).toBe("leg-1");
  });

  it("allocationResult GETs by updateId and URL-encodes the party", async () => {
    const cap = captureFetch(() =>
      new Response(
        JSON.stringify({
          party: "agent::1220abcd",
          updateId: "u-1",
          allocationCid: "00alloc",
          allocationInstructionCid: null,
        }),
        { status: 200 }
      )
    );
    const r = await new RelayClient({ relayUrl: "http://relay" }).allocationResult(
      "agent::1220abcd",
      "u-1"
    );
    expect(cap.calls[0]!.url).toBe(
      "http://relay/v1/wallet/agent%3A%3A1220abcd/allocation-result?updateId=u-1"
    );
    expect(cap.calls[0]!.init.method).toBe("GET");
    expect(r.allocationCid).toBe("00alloc");
  });
});
