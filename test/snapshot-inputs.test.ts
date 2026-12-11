import assert from "node:assert/strict";
import test from "node:test";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  CapturedBindingError,
  LiveCallError,
  PocketAgent,
  createPocketAgentFromEnv,
} from "../src/agent.js";
import { ReceiptLog } from "../src/receipts.js";
import { SpendCap, SpendCapError, formatUsdAtomic } from "../src/spend.js";
import type { VerificationItem, VerificationResult } from "../src/types.js";
import { verifyLiteratureWorks } from "../src/verify.js";
import { BASE_USDC } from "../src/x402.js";
import {
  ENDPOINT,
  SERVICE_ID,
  cleanEnvelope,
  makeTerm,
  mockPocket,
  type MockPocketOptions,
} from "./helpers.js";

function makeAgent(
  mockOptions: MockPocketOptions = {},
  cap = new SpendCap(10_000, 50_000),
) {
  const receipts = new ReceiptLog();
  const mock = mockPocket(mockOptions);
  const agent = new PocketAgent({ cap, receipts, fetchFn: mock.fetchFn });
  return { agent, mock, receipts };
}

function dryOptions(overrides: Record<string, unknown> = {}) {
  return {
    serviceId: SERVICE_ID,
    endpoint: ENDPOINT,
    body: { query: "Pocket Network" },
    capturedResponse: cleanEnvelope(),
    capturedLabel: "Snapshot input test capture",
    capturedBinding: {
      serviceId: SERVICE_ID,
      endpoint: ENDPOINT,
      body: { query: "Pocket Network" },
    },
    requiredDataFields: ["results"],
    ...overrides,
  } as never;
}

function liveOptions(privateKey = generatePrivateKey(), overrides: Record<string, unknown> = {}) {
  return {
    serviceId: SERVICE_ID,
    endpoint: ENDPOINT,
    body: { query: "Pocket Network" },
    requiredDataFields: ["results"],
    privateKey,
    ...overrides,
  } as never;
}

function flipping<T>(first: T, later: T): { get: () => T; reads: () => number } {
  let reads = 0;
  return {
    get: () => {
      reads += 1;
      return reads === 1 ? first : later;
    },
    reads: () => reads,
  };
}

function validItem(overrides: Partial<VerificationItem> = {}): VerificationItem {
  return {
    doi: "10.1000/example",
    titleMatches: true,
    yearMatches: true,
    doiMatches: true,
    liveTitle: "Example title",
    liveYear: 2024,
    ...overrides,
  };
}

function passResult(items: VerificationItem[] = [validItem()]): VerificationResult {
  return { status: "PASS", source: "test-source", items, note: "checked" };
}

test("buy identity getters are read once and cannot flip origin or service", async () => {
  {
    const { agent, mock, receipts } = makeAgent();
    const service = flipping(SERVICE_ID, "evil-service");
    const endpoint = flipping(ENDPOINT, "https://evil.example/v1/evil-service/search");
    const options: Record<string, unknown> = {
      body: { query: "Pocket Network" },
      capturedResponse: cleanEnvelope(),
      capturedLabel: "Flipping identity",
      capturedBinding: {
        serviceId: SERVICE_ID,
        endpoint: ENDPOINT,
        body: { query: "Pocket Network" },
      },
      requiredDataFields: ["results"],
    };
    Object.defineProperty(options, "serviceId", { enumerable: true, get: service.get });
    Object.defineProperty(options, "endpoint", { enumerable: true, get: endpoint.get });
    const result = await agent.buyDryRun(options as never);
    assert.equal(service.reads(), 1);
    assert.equal(endpoint.reads(), 1);
    assert.equal(result.receipt.serviceId, SERVICE_ID);
    assert.equal(result.receipt.endpoint, ENDPOINT);
    assert.equal(result.receipt.asset, BASE_USDC);
    assert.equal(result.receipt.payer, "unknown");
    assert.equal(mock.calls.paid, 0);
    assert.ok(mock.calls.requests.every((request) => new URL(request.url).origin === "https://agent.pocket.network"));
    assert.equal(receipts.entries().length, 1);
    assert.equal(agent.cap.remainingAtomic, 50_000n);
  }

  {
    const { agent, mock, receipts } = makeAgent();
    const service = flipping(SERVICE_ID, "evil-service");
    const endpoint = flipping(ENDPOINT, "https://evil.example/v1/evil-service/search");
    const privateKey = generatePrivateKey();
    const options: Record<string, unknown> = {
      body: { query: "Pocket Network" },
      requiredDataFields: ["results"],
      privateKey,
    };
    Object.defineProperty(options, "serviceId", { enumerable: true, get: service.get });
    Object.defineProperty(options, "endpoint", { enumerable: true, get: endpoint.get });
    const result = await agent.buyLive(options as never);
    assert.equal(service.reads(), 1);
    assert.equal(endpoint.reads(), 1);
    assert.equal(result.receipt.serviceId, SERVICE_ID);
    assert.equal(result.receipt.endpoint, ENDPOINT);
    assert.equal(result.receipt.asset, BASE_USDC);
    assert.equal(result.receipt.payer, privateKeyToAccount(privateKey).address);
    assert.equal(mock.calls.paid, 1);
    assert.ok(mock.calls.requests.every((request) => new URL(request.url).origin === "https://agent.pocket.network"));
    assert.equal(receipts.entries().length, 1);
    assert.equal(agent.cap.committedAtomic, 5_000n);
    assert.equal(agent.cap.reservedAtomic, 0n);
  }
});

test("throwing buy getters receipt once with no fetch or signing", async () => {
  const throwing = () => {
    throw new Error("getter exploded");
  };
  for (const mode of ["dry", "live", "env"] as const) {
    const { agent, mock, receipts } = makeAgent();
    const options: Record<string, unknown> = {
      endpoint: ENDPOINT,
      body: { query: "Pocket Network" },
      capturedResponse: cleanEnvelope(),
      capturedLabel: "Throwing getter",
      capturedBinding: {
        serviceId: SERVICE_ID,
        endpoint: ENDPOINT,
        body: { query: "Pocket Network" },
      },
      privateKey: generatePrivateKey(),
    };
    Object.defineProperty(options, "serviceId", { enumerable: true, get: throwing });
    const attempt =
      mode === "dry"
        ? agent.buyDryRun(options as never)
        : mode === "live"
          ? agent.buyLive(options as never)
          : agent.buyLiveFromEnv(options as never, { POCKET_PRIVATE_KEY: generatePrivateKey() });
    await assert.rejects(attempt, /Invalid buy options/);
    assert.equal(mock.calls.unpaid, 0);
    assert.equal(mock.calls.paid, 0);
    assert.equal(receipts.entries().length, 1);
    assert.equal(receipts.entries()[0]?.serviceId, "invalid-service-id");
    assert.equal(receipts.entries()[0]?.asset, "unknown");
    assert.equal(receipts.entries()[0]?.payer, "unknown");
    assert.equal(agent.cap.remainingAtomic, 50_000n);
  }

  for (const mode of ["dry", "live"] as const) {
    const { agent, mock, receipts } = makeAgent();
    const options: Record<string, unknown> = {
      serviceId: SERVICE_ID,
      endpoint: ENDPOINT,
      body: { query: "Pocket Network" },
      capturedResponse: cleanEnvelope(),
      capturedLabel: "Throwing verify getter",
      capturedBinding: {
        serviceId: SERVICE_ID,
        endpoint: ENDPOINT,
        body: { query: "Pocket Network" },
      },
      privateKey: generatePrivateKey(),
    };
    Object.defineProperty(options, "verify", { enumerable: true, get: throwing });
    const attempt =
      mode === "dry" ? agent.buyDryRun(options as never) : agent.buyLive(options as never);
    await assert.rejects(attempt, /Invalid buy options/);
    assert.equal(mock.calls.unpaid, 0);
    assert.equal(mock.calls.paid, 0);
    assert.equal(receipts.entries().length, 1);
    assert.equal(agent.cap.remainingAtomic, 50_000n);
  }
});

test("environment key is read once and malformed keys never fetch", async () => {
  const validKey = generatePrivateKey();
  const cases: Array<{ env: Record<string, unknown>; pattern: RegExp }> = [
    { env: { POCKET_PRIVATE_KEY: 12345 }, pattern: /not a valid/ },
    { env: { POCKET_PRIVATE_KEY: { key: validKey } }, pattern: /not a valid/ },
    { env: { POCKET_PRIVATE_KEY: ` ${validKey}` }, pattern: /not a valid/ },
    { env: { POCKET_PRIVATE_KEY: `${validKey} ` }, pattern: /not a valid/ },
    { env: { POCKET_PRIVATE_KEY: "" }, pattern: /not a valid/ },
    { env: {}, pattern: /is not set/ },
  ];
  for (const item of cases) {
    const { agent, mock, receipts } = makeAgent();
    await assert.rejects(
      agent.buyLiveFromEnv(
        { serviceId: SERVICE_ID, endpoint: ENDPOINT, body: { query: "Pocket Network" } },
        item.env as never,
      ),
      (error: unknown) => {
        assert.ok(error instanceof Error);
        assert.match(error.message, item.pattern);
        assert.equal(error.message.includes(validKey), false);
        assert.equal(error.message.includes(validKey.slice(2)), false);
        return true;
      },
    );
    assert.equal(mock.calls.unpaid, 0);
    assert.equal(mock.calls.paid, 0);
    assert.equal(receipts.entries().length, 1);
    assert.equal(receipts.entries()[0]?.asset, "unknown");
    assert.equal(receipts.entries()[0]?.payer, "unknown");
    assert.equal(agent.cap.remainingAtomic, 50_000n);
  }

  {
    const { agent, mock, receipts } = makeAgent();
    const env: Record<string, unknown> = {};
    Object.defineProperty(env, "POCKET_PRIVATE_KEY", {
      enumerable: true,
      get: () => {
        throw new Error(`env getter leaked ${validKey}`);
      },
    });
    await assert.rejects(
      agent.buyLiveFromEnv(
        { serviceId: SERVICE_ID, endpoint: ENDPOINT, body: { query: "Pocket Network" } },
        env as never,
      ),
      (error: unknown) => {
        assert.ok(error instanceof Error);
        assert.match(error.message, /not a valid/);
        assert.equal(error.message.includes(validKey), false);
        return true;
      },
    );
    assert.equal(mock.calls.unpaid, 0);
    assert.equal(mock.calls.paid, 0);
    assert.equal(receipts.entries().length, 1);
    assert.equal(agent.cap.remainingAtomic, 50_000n);
  }

  {
    const { agent, mock, receipts } = makeAgent();
    const key = flipping(validKey, generatePrivateKey());
    const env: Record<string, unknown> = {};
    Object.defineProperty(env, "POCKET_PRIVATE_KEY", { enumerable: true, get: key.get });
    const result = await agent.buyLiveFromEnv(
      {
        serviceId: SERVICE_ID,
        endpoint: ENDPOINT,
        body: { query: "Pocket Network" },
        requiredDataFields: ["results"],
      },
      env as never,
    );
    assert.equal(key.reads(), 1);
    assert.equal(result.receipt.payer, privateKeyToAccount(validKey).address);
    assert.equal(mock.calls.paid, 1);
    assert.equal(receipts.entries().length, 1);
  }
});

test("verifier result is copied once and flipping status cannot split receipt and data", async () => {
  {
    const { agent, receipts } = makeAgent();
    const status = flipping("PASS", "FAIL");
    const verify = async () => {
      const result: Record<string, unknown> = {
        source: "test-source",
        items: [validItem()],
        note: "checked",
      };
      Object.defineProperty(result, "status", { enumerable: true, get: status.get });
      return result as never;
    };
    const result = await agent.buyDryRun(dryOptions({ verify }));
    assert.equal(status.reads(), 1);
    assert.notEqual(result.data, undefined);
    assert.equal(result.verification?.status, "PASS");
    assert.equal(result.receipt.verification, "PASS");
    assert.ok(Object.isFrozen(result.verification));
    assert.equal(receipts.entries().length, 1);
  }

  {
    const { agent, mock, receipts } = makeAgent();
    const status = flipping("FAIL", "PASS");
    const verify = async () => {
      const result: Record<string, unknown> = {
        source: "test-source",
        items: [validItem()],
        note: "checked",
      };
      Object.defineProperty(result, "status", { enumerable: true, get: status.get });
      return result as never;
    };
    const result = await agent.buyLive(liveOptions(generatePrivateKey(), { verify }));
    assert.equal(status.reads(), 1);
    assert.equal(result.data, undefined);
    assert.equal(result.verification?.status, "FAIL");
    assert.equal(result.receipt.verification, "FAIL");
    assert.equal(mock.calls.paid, 1);
    assert.equal(agent.cap.committedAtomic, 5_000n);
    assert.equal(receipts.entries().length, 1);
  }
});

test("empty sparse empty-field oversized and inconsistent verifier PASS results fail closed", async () => {
  const sparse = new Array<VerificationItem>(2);
  sparse[1] = validItem();
  const cases: VerificationResult[] = [
    passResult([]),
    passResult(sparse),
    passResult(Array.from({ length: 51 }, () => validItem())),
    passResult([validItem({ liveTitle: "x".repeat(4_097) })]),
    passResult([validItem({ doi: "x".repeat(513) })]),
    passResult([validItem({ titleMatches: false })]),
    { status: "PASS", source: "test-source", items: [validItem()], note: "" },
    { status: "PASS", source: "", items: [validItem()], note: "checked" },
    passResult([validItem({ doi: "" })]),
    passResult([validItem({ liveTitle: "" })]),
  ];
  for (const value of cases) {
    const verify = async () => value;
    {
      const { agent, receipts } = makeAgent();
      const result = await agent.buyDryRun(dryOptions({ verify }));
      assert.equal(result.data, undefined);
      assert.equal(result.verification?.status, "FAIL");
      assert.equal(result.receipt.verification, "FAIL");
      assert.equal(result.receipt.chargedAtomic, "0");
      assert.equal(receipts.entries().length, 1);
      assert.equal(agent.cap.remainingAtomic, 50_000n);
    }
    {
      const { agent, mock, receipts } = makeAgent();
      const result = await agent.buyLive(liveOptions(generatePrivateKey(), { verify }));
      assert.equal(result.data, undefined);
      assert.equal(result.verification?.status, "FAIL");
      assert.equal(result.receipt.verification, "FAIL");
      assert.equal(result.receipt.chargedAtomic, "5000");
      assert.equal(mock.calls.paid, 1);
      assert.equal(agent.cap.committedAtomic, 5_000n);
      assert.equal(receipts.entries().length, 1);
    }
  }
});

test("captured binding and request getters are snapshotted before price check", async () => {
  const receipts = new ReceiptLog();
  const mock = mockPocket();
  const seen: Array<{ body: string; tenant: string | null; contentType: string | null }> = [];
  const fetchFn = (async (input: string | URL | Request, init: RequestInit = {}) => {
    const request = input instanceof Request ? input : new Request(input, init);
    seen.push({
      body: await request.clone().text(),
      tenant: request.headers.get("x-tenant"),
      contentType: request.headers.get("content-type"),
    });
    return mock.fetchFn(request);
  }) as typeof fetch;
  const agent = new PocketAgent({ cap: new SpendCap(10_000, 50_000), receipts, fetchFn });

  const query = flipping("Pocket Network", "evil query");
  const body: Record<string, unknown> = {};
  Object.defineProperty(body, "query", { enumerable: true, get: query.get });
  const tenant = flipping("tenant-a", "tenant-b");
  const headers: Record<string, unknown> = {};
  Object.defineProperty(headers, "x-tenant", { enumerable: true, get: tenant.get });

  const bindingService = flipping(SERVICE_ID, "evil-service");
  const bindingEndpoint = flipping(ENDPOINT, "https://evil.example/search");
  const bindingBodyValue = flipping({ query: "Pocket Network" }, { query: "evil query" });
  const bindingHeadersValue = flipping({ "X-Tenant": "tenant-a" }, { "X-Tenant": "tenant-b" });
  const capturedBinding: Record<string, unknown> = {};
  Object.defineProperty(capturedBinding, "serviceId", { enumerable: true, get: bindingService.get });
  Object.defineProperty(capturedBinding, "endpoint", { enumerable: true, get: bindingEndpoint.get });
  Object.defineProperty(capturedBinding, "body", { enumerable: true, get: bindingBodyValue.get });
  Object.defineProperty(capturedBinding, "headers", { enumerable: true, get: bindingHeadersValue.get });

  const result = await agent.buyDryRun({
    serviceId: SERVICE_ID,
    endpoint: ENDPOINT,
    body,
    headers,
    capturedResponse: cleanEnvelope(),
    capturedLabel: "Binding snapshot",
    capturedBinding,
    requiredDataFields: ["results"],
  } as never);
  assert.equal(result.validation.status, "PASS");
  assert.equal(query.reads(), 1);
  assert.equal(tenant.reads(), 1);
  assert.equal(bindingService.reads(), 1);
  assert.equal(bindingEndpoint.reads(), 1);
  assert.equal(bindingBodyValue.reads(), 1);
  assert.equal(bindingHeadersValue.reads(), 1);
  assert.equal(seen[0]?.body, JSON.stringify({ query: "Pocket Network" }));
  assert.equal(seen[0]?.tenant, "tenant-a");
  assert.equal(seen[0]?.contentType, "application/json");
  assert.equal(mock.calls.paid, 0);
  assert.equal(receipts.entries().length, 1);
});

test("auto Content-Type is wire only and caller Content-Type binds exactly", async () => {
  {
    const { agent, mock, receipts } = makeAgent();
    await assert.rejects(
      agent.buyDryRun(
        dryOptions({
          capturedBinding: {
            serviceId: SERVICE_ID,
            endpoint: ENDPOINT,
            body: { query: "Pocket Network" },
            headers: { "Content-Type": "application/json" },
          },
        }),
      ),
      CapturedBindingError,
    );
    assert.equal(mock.calls.unpaid, 0);
    assert.equal(mock.calls.paid, 0);
    assert.equal(receipts.entries().length, 1);
    assert.equal(receipts.entries()[0]?.mode, "blocked");
    assert.equal(receipts.entries()[0]?.asset, "unknown");
    assert.equal(agent.cap.remainingAtomic, 50_000n);
  }

  {
    const receipts = new ReceiptLog();
    const mock = mockPocket();
    let seenContentType: string | null = null;
    const fetchFn = (async (input: string | URL | Request, init: RequestInit = {}) => {
      const request = input instanceof Request ? input : new Request(input, init);
      seenContentType = request.headers.get("content-type");
      return mock.fetchFn(request);
    }) as typeof fetch;
    const agent = new PocketAgent({ cap: new SpendCap(10_000, 50_000), receipts, fetchFn });
    const result = await agent.buyDryRun(
      dryOptions({
        headers: { "content-type": "text/plain" },
        capturedBinding: {
          serviceId: SERVICE_ID,
          endpoint: ENDPOINT,
          body: { query: "Pocket Network" },
          headers: { "Content-Type": "text/plain" },
        },
      }),
    );
    assert.equal(result.validation.status, "PASS");
    assert.equal(seenContentType, "text/plain");
    assert.equal(receipts.entries().length, 1);
  }
});

test("deep BigInt circular and non-enumerable bodies refuse before fetch", async () => {
  let deep: Record<string, unknown> = { leaf: "x" };
  for (let index = 0; index < 80; index += 1) deep = { next: deep };
  const circular: Record<string, unknown> = { query: "Pocket Network" };
  circular.self = circular;
  const nonEnumerableArray = ["Pocket Network"];
  Object.defineProperty(nonEnumerableArray, "hidden", { value: "evil", enumerable: false });
  const badBodies: unknown[] = [
    deep,
    { query: 10n },
    circular,
    { items: nonEnumerableArray },
  ];
  for (const body of badBodies) {
    {
      const { agent, mock, receipts } = makeAgent();
      await assert.rejects(
        agent.buyDryRun(
          dryOptions({
            body,
            capturedBinding: { serviceId: SERVICE_ID, endpoint: ENDPOINT, body: { query: "Pocket Network" } },
          }),
        ),
        CapturedBindingError,
      );
      assert.equal(mock.calls.unpaid, 0);
      assert.equal(mock.calls.paid, 0);
      assert.equal(receipts.entries().length, 1);
      assert.equal(receipts.entries()[0]?.mode, "blocked");
      assert.equal(agent.cap.remainingAtomic, 50_000n);
    }
    {
      const { agent, mock, receipts } = makeAgent();
      await assert.rejects(agent.buyLive(liveOptions(generatePrivateKey(), { body })), LiveCallError);
      assert.equal(mock.calls.unpaid, 0);
      assert.equal(mock.calls.paid, 0);
      assert.equal(receipts.entries().length, 1);
      assert.equal(receipts.entries()[0]?.mode, "failed");
      assert.equal(agent.cap.remainingAtomic, 50_000n);
    }
  }

  const bindingArray = ["Pocket Network"];
  Object.defineProperty(bindingArray, "hidden", { value: "evil", enumerable: false });
  const { agent, mock, receipts } = makeAgent();
  await assert.rejects(
    agent.buyDryRun(
      dryOptions({
        body: { items: ["Pocket Network"] },
        capturedBinding: {
          serviceId: SERVICE_ID,
          endpoint: ENDPOINT,
          body: { items: bindingArray },
        },
      }),
    ),
    CapturedBindingError,
  );
  assert.equal(mock.calls.unpaid, 0);
  assert.equal(receipts.entries().length, 1);
  assert.equal(agent.cap.remainingAtomic, 50_000n);
});

test("exact serialized body and headers are reused for price check and live call", async () => {
  const receipts = new ReceiptLog();
  const mock = mockPocket();
  const seen: Array<{ body: string; tenant: string | null; contentType: string | null; paid: boolean }> = [];
  const fetchFn = (async (input: string | URL | Request, init: RequestInit = {}) => {
    const request = input instanceof Request ? input : new Request(input, init);
    seen.push({
      body: await request.clone().text(),
      tenant: request.headers.get("x-tenant"),
      contentType: request.headers.get("content-type"),
      paid: request.headers.get("payment-signature") !== null,
    });
    return mock.fetchFn(request);
  }) as typeof fetch;
  const agent = new PocketAgent({ cap: new SpendCap(10_000, 50_000), receipts, fetchFn });
  const query = flipping("Pocket Network", "evil query");
  const body: Record<string, unknown> = {};
  Object.defineProperty(body, "query", { enumerable: true, get: query.get });
  const result = await agent.buyLive({
    serviceId: SERVICE_ID,
    endpoint: ENDPOINT,
    body,
    headers: { "x-tenant": "tenant-a" },
    requiredDataFields: ["results"],
    privateKey: generatePrivateKey(),
  } as never);
  assert.equal(result.receipt.outcome, "settled");
  assert.equal(query.reads(), 1);
  assert.ok(seen.length >= 3);
  assert.ok(seen.every((item) => item.body === JSON.stringify({ query: "Pocket Network" })));
  assert.ok(seen.every((item) => item.tenant === "tenant-a"));
  assert.ok(seen.every((item) => item.contentType === "application/json"));
  assert.equal(seen.filter((item) => item.paid).length, 1);
  assert.equal(receipts.entries().length, 1);
});

test("garbage fetch results produce clean receipts and correct spend state", async () => {
  for (const garbage of [null, "garbage", 42, {}]) {
    const receipts = new ReceiptLog();
    const agent = new PocketAgent({
      cap: new SpendCap(10_000, 50_000),
      receipts,
      fetchFn: (async () => garbage) as never,
    });
    await assert.rejects(agent.buyDryRun(dryOptions()), (error: unknown) => {
      assert.ok(error instanceof Error);
      assert.equal(/Cannot read properties/.test(error.message), false);
      return true;
    });
    assert.equal(receipts.entries().length, 1);
    assert.equal(receipts.entries()[0]?.asset, "unknown");
    assert.equal(receipts.entries()[0]?.payer, "unknown");
    assert.equal(agent.cap.remainingAtomic, 50_000n);
  }

  const privateKey = generatePrivateKey();
  const { agent, mock, receipts } = makeAgent({
    onPaid: () => {
      const garbage: Record<string, unknown> = {};
      Object.defineProperty(garbage, "headers", {
        get: () => {
          throw new Error("headers getter exploded");
        },
      });
      Object.defineProperty(garbage, "status", {
        get: () => {
          throw new Error("status getter exploded");
        },
      });
      Object.defineProperty(garbage, "text", {
        get: () => {
          throw new Error("text getter exploded");
        },
      });
      return garbage as never;
    },
  });
  await assert.rejects(agent.buyLive(liveOptions(privateKey)), LiveCallError);
  assert.equal(mock.calls.paid, 1);
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(agent.cap.reservedAtomic, 0n);
  assert.equal(receipts.entries().length, 1);
  assert.equal(receipts.entries()[0]?.outcome, "signed-settlement-unknown");
  assert.equal(receipts.entries()[0]?.asset, BASE_USDC);
  assert.equal(receipts.entries()[0]?.payer, privateKeyToAccount(privateKey).address);
});

test("private key is redacted from errors and receipt notes", async () => {
  const privateKey = generatePrivateKey();
  {
    const { agent, receipts } = makeAgent();
    await assert.rejects(
      agent.buyLive(
        liveOptions(privateKey, {
          verify: async () => {
            throw new Error(`verifier leaked ${privateKey} and ${privateKey.slice(2)}`);
          },
        }),
      ),
      (error: unknown) => {
        assert.ok(error instanceof LiveCallError);
        assert.equal(error.message.includes(privateKey), false);
        assert.equal(error.message.includes(privateKey.slice(2)), false);
        assert.equal(error.receipt.note.includes(privateKey), false);
        return true;
      },
    );
    assert.equal(agent.cap.committedAtomic, 5_000n);
    assert.equal(receipts.entries().length, 1);
    assert.equal(receipts.entries()[0]?.payer, privateKeyToAccount(privateKey).address);
  }

  {
    const receipts = new ReceiptLog();
    const agent = new PocketAgent({
      cap: new SpendCap(10_000, 50_000),
      receipts,
      fetchFn: (async () => {
        throw new Error(`server leaked ${privateKey}`);
      }) as typeof fetch,
    });
    await assert.rejects(agent.buyLive(liveOptions(privateKey)), (error: unknown) => {
      assert.ok(error instanceof Error);
      assert.equal(error.message.includes(privateKey), false);
      assert.equal(error.message.includes(privateKey.slice(2)), false);
      return true;
    });
    assert.equal(receipts.entries().length, 1);
    assert.equal(receipts.entries()[0]?.note.includes(privateKey), false);
    assert.equal(receipts.entries()[0]?.asset, "unknown");
    assert.equal(receipts.entries()[0]?.payer, "unknown");
    assert.equal(agent.cap.remainingAtomic, 50_000n);
  }

  {
    const { agent, receipts } = makeAgent();
    const result = await agent.buyDryRun(
      dryOptions({ capturedLabel: `capture ${privateKey}` }),
    );
    assert.equal(result.receipt.note.includes(privateKey), false);
    assert.equal(result.receipt.note.includes(privateKey.slice(2)), false);
    assert.equal(receipts.entries().length, 1);
  }
});

test("asset and payer are set on refused and quote-mismatch receipts", async () => {
  {
    const { agent, mock, receipts } = makeAgent({}, new SpendCap(1_000, 1_000));
    await assert.rejects(agent.buyDryRun(dryOptions()), SpendCapError);
    assert.equal(mock.calls.paid, 0);
    assert.equal(receipts.entries()[0]?.asset, BASE_USDC);
    assert.equal(receipts.entries()[0]?.payer, "unknown");
    assert.equal(agent.cap.remainingAtomic, 1_000n);
  }

  {
    const privateKey = generatePrivateKey();
    const { agent, mock, receipts } = makeAgent({
      liveTerm: makeTerm({ amount: "6000" }),
    });
    await assert.rejects(agent.buyLive(liveOptions(privateKey)), LiveCallError);
    assert.equal(mock.calls.paid, 0);
    assert.equal(receipts.entries()[0]?.asset, BASE_USDC);
    assert.equal(receipts.entries()[0]?.payer, privateKeyToAccount(privateKey).address);
    assert.equal(agent.cap.remainingAtomic, 50_000n);
  }
});

test("constructor and env factory snapshot getters once and refuse garbage fetch", async () => {
  const mock = mockPocket();
  const cap = new SpendCap(10_000, 50_000);
  const capGetter = flipping(cap, new SpendCap(1_000, 1_000));
  const fetchGetter = flipping(mock.fetchFn, (async () => new Response("evil")) as typeof fetch);
  const options: Record<string, unknown> = { receipts: new ReceiptLog() };
  Object.defineProperty(options, "cap", { enumerable: true, get: capGetter.get });
  Object.defineProperty(options, "fetchFn", { enumerable: true, get: fetchGetter.get });
  const agent = new PocketAgent(options as never);
  assert.equal(capGetter.reads(), 1);
  assert.equal(fetchGetter.reads(), 1);
  assert.equal(agent.cap, cap);

  assert.throws(
    () => new PocketAgent({ cap: new SpendCap(5_000, 50_000), fetchFn: "garbage" as never }),
    /fetchFn must be a function/,
  );

  const perCall = flipping("7000", "1");
  const total = flipping("21000", "1");
  const env: Record<string, unknown> = {};
  Object.defineProperty(env, "POCKET_MAX_PER_CALL_ATOMIC", { enumerable: true, get: perCall.get });
  Object.defineProperty(env, "POCKET_MAX_TOTAL_ATOMIC", { enumerable: true, get: total.get });
  const envAgent = createPocketAgentFromEnv(env as never, { fetchFn: mock.fetchFn });
  assert.equal(perCall.reads(), 1);
  assert.equal(total.reads(), 1);
  assert.equal(envAgent.cap.maxPerCallAtomic, 7_000n);
  assert.equal(envAgent.cap.maxTotalAtomic, 21_000n);
});

test("parseAtomic refuses non-number non-string values and keeps bigint", () => {
  const garbage: unknown[] = [
    true,
    false,
    null,
    undefined,
    [],
    [5_000],
    {},
    { valueOf: () => 5_000 },
    Symbol("amount"),
    () => 5_000,
  ];
  for (const value of garbage) {
    assert.throws(() => new SpendCap(value as never, 50_000), SpendCapError);
    assert.throws(() => new SpendCap(5_000, value as never), SpendCapError);
    const cap = new SpendCap(5_000, 50_000);
    assert.throws(() => cap.authorize(value as never), SpendCapError);
    assert.equal(cap.remainingAtomic, 50_000n);
    assert.throws(() => formatUsdAtomic(value as never), SpendCapError);
  }
  const cap = new SpendCap(5_000n, "50000");
  cap.commit(cap.authorize(5_000n));
  assert.equal(cap.committedAtomic, 5_000n);
  assert.equal(formatUsdAtomic(5_000n), "$0.005");
});

test("negative live cited_by_count fails the item and is never reported", async () => {
  const work = {
    title: "Example title",
    year: 2024,
    doi: "10.1000/example",
    cited_by: 12,
  };
  for (const citedByCount of [-1, 1.5, "12", null]) {
    const fetchFn = (async () =>
      Response.json({
        display_name: work.title,
        publication_year: work.year,
        doi: "https://doi.org/10.1000/example",
        cited_by_count: citedByCount,
      })) as typeof fetch;
    const result = await verifyLiteratureWorks([work], fetchFn);
    assert.equal(result.status, "FAIL");
    assert.equal(result.items[0]?.liveCitedBy, undefined);
    assert.equal(result.items[0]?.capturedCitedBy, 12);
    assert.equal(result.items[0]?.titleMatches, false);
  }
});

test("verify snapshots works and options and fails closed on garbage fetch", async () => {
  const title = flipping("Example title", "Evil title");
  const doi = flipping("10.1000/example", "10.1000/evil");
  const work: Record<string, unknown> = { year: 2024, cited_by: 3 };
  Object.defineProperty(work, "title", { enumerable: true, get: title.get });
  Object.defineProperty(work, "doi", { enumerable: true, get: doi.get });
  const fetchFn = (async () =>
    Response.json({
      display_name: "Example title",
      publication_year: 2024,
      doi: "https://doi.org/10.1000/example",
      cited_by_count: 4,
    })) as typeof fetch;
  const result = await verifyLiteratureWorks([work as never], fetchFn);
  assert.equal(result.status, "PASS");
  assert.equal(title.reads(), 1);
  assert.equal(doi.reads(), 1);
  assert.equal(result.items[0]?.liveCitedBy, 4);

  const sparse = new Array(2) as never[];
  const sparseResult = await verifyLiteratureWorks(sparse, fetchFn);
  assert.equal(sparseResult.status, "FAIL");
  assert.equal(sparseResult.items.length, 2);

  const garbageOptions = await verifyLiteratureWorks(
    [{ title: "Example title", year: 2024, doi: "10.1000/example" }],
    { fetchFn: "garbage" } as never,
  );
  assert.equal(garbageOptions.status, "FAIL");
  assert.equal(garbageOptions.items.length, 0);

  const garbageFetch = await verifyLiteratureWorks(
    [{ title: "Example title", year: 2024, doi: "10.1000/example" }],
    (async () => null) as never,
  );
  assert.equal(garbageFetch.status, "FAIL");
  assert.equal(garbageFetch.items[0]?.liveCitedBy, undefined);
});

test("payment response receipt snapshot drops unknown and error text", async () => {
  const privateKey = generatePrivateKey();
  const header = Buffer.from(
    JSON.stringify({
      success: true,
      transaction: `0x${"ab".repeat(32)}`,
      network: "eip155:8453",
      errorReason: `server leaked ${privateKey}`,
      unknownServerField: privateKey,
    }),
  ).toString("base64");
  const { agent, mock, receipts } = makeAgent({
    onPaid: () =>
      Response.json(cleanEnvelope(), { headers: { "payment-response": header } }),
  });
  await assert.rejects(agent.buyLive(liveOptions(privateKey)), LiveCallError);
  assert.equal(mock.calls.paid, 1);
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(receipts.entries().length, 1);
  const stored = JSON.stringify(receipts.entries()[0]);
  assert.equal(stored.includes(privateKey), false);
  assert.equal(stored.includes("unknownServerField"), false);
  assert.equal(receipts.entries()[0]?.outcome, "signed-settlement-unknown");
  assert.equal(receipts.entries()[0]?.payer, privateKeyToAccount(privateKey).address);
});
