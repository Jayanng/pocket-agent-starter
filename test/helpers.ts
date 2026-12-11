import { BASE_USDC } from "../src/x402.js";
import type { PaymentTerm } from "../src/types.js";

export const SERVICE_ID = "agentsearch-web-search-v1";
export const ENDPOINT =
  "https://agent.pocket.network/v1/agentsearch-web-search-v1/v1/search";
export const RESOURCE_URL = "https://agent.pocket.network/v1/agentsearch-web-search-v1";
export const PAY_TO = "0xF732ea490c5766071785a2310523f7fA2CEbB829";
export const OTHER_PAY_TO = "0x000000000000000000000000000000000000dEaD";

export function makeTerm(overrides: Partial<PaymentTerm> = {}): PaymentTerm {
  return {
    scheme: "exact",
    network: "eip155:8453",
    amount: "5000",
    asset: BASE_USDC,
    payTo: PAY_TO,
    maxTimeoutSeconds: 60,
    extra: { name: "USD Coin", version: "2" },
    ...overrides,
  };
}

export function termsHeader(term: PaymentTerm, resourceUrl = RESOURCE_URL): string {
  return Buffer.from(
    JSON.stringify({
      x402Version: 2,
      resource: { url: resourceUrl },
      accepts: [term],
    }),
  ).toString("base64");
}

export function paymentResponseHeader(success = true): string {
  return Buffer.from(
    JSON.stringify({
      success,
      transaction: `0x${"ab".repeat(32)}`,
      network: "eip155:8453",
    }),
  ).toString("base64");
}

export function cleanEnvelope(data: unknown = { results: [{ title: "Pocket", snippet: "Clean result" }] }) {
  return {
    portal: {
      serviceId: SERVICE_ID,
      provenance: "third-party-supplier",
      schemaCheck: "passed",
    },
    data,
  };
}

export interface MockPocketOptions {
  quoteTerm?: PaymentTerm;
  liveTerm?: PaymentTerm;
  quoteResourceUrl?: string;
  liveResourceUrl?: string;
  onPaid?: (request: Request, paymentPayload: unknown) => Response | Promise<Response>;
  priceCheckResponse?: () => Response | Promise<Response>;
}

export interface MockPocket {
  fetchFn: typeof fetch;
  calls: {
    unpaid: number;
    paid: number;
    requests: Array<{ method: string; url: string; paid: boolean }>;
    paymentPayloads: unknown[];
  };
}

/**
 * Mocked Pocket x402 server. The first unpaid request is the price
 * check and gets the quote terms. Later unpaid requests are the live
 * challenge and get the live terms, which tests can mutate to prove
 * signing refuses a changed quote. Paid requests carry a real
 * payment-signature header created by the x402 client with a
 * throwaway in-memory key. No real money moves.
 */
export function mockPocket(options: MockPocketOptions = {}): MockPocket {
  const calls: MockPocket["calls"] = { unpaid: 0, paid: 0, requests: [], paymentPayloads: [] };
  const fetchFn = (async (input: string | URL | Request, init: RequestInit = {}) => {
    const request = input instanceof Request ? input : new Request(input, init);
    const payment = request.headers.get("payment-signature");
    calls.requests.push({ method: request.method, url: request.url, paid: payment !== null });
    if (payment) {
      calls.paid += 1;
      let payload: unknown;
      try {
        payload = JSON.parse(Buffer.from(payment, "base64").toString("utf8")) as unknown;
      } catch {
        payload = undefined;
      }
      calls.paymentPayloads.push(payload);
      if (options.onPaid) return options.onPaid(request, payload);
      return Response.json(cleanEnvelope(), {
        headers: { "payment-response": paymentResponseHeader(true) },
      });
    }
    calls.unpaid += 1;
    if (calls.unpaid === 1 && options.priceCheckResponse) {
      return options.priceCheckResponse();
    }
    const isQuote = calls.unpaid === 1;
    const term = isQuote
      ? (options.quoteTerm ?? makeTerm())
      : (options.liveTerm ?? options.quoteTerm ?? makeTerm());
    const resource = isQuote
      ? (options.quoteResourceUrl ?? RESOURCE_URL)
      : (options.liveResourceUrl ?? options.quoteResourceUrl ?? RESOURCE_URL);
    return new Response("{}", {
      status: 402,
      headers: { "payment-required": termsHeader(term, resource) },
    });
  }) as typeof fetch;
  return { fetchFn, calls };
}
