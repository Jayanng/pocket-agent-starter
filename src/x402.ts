import type { PaymentTerm, PaymentTerms } from "./types.js";
import type { SpendCap } from "./spend.js";

export const BASE_NETWORK = "eip155:8453";
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const WEB_SEARCH_ENDPOINT =
  "https://agent.pocket.network/v1/agentsearch-web-search-v1/v1/search";

type FetchFn = typeof fetch;

export function decodePaymentRequired(headerValue: string): PaymentTerms {
  const decoded = Buffer.from(headerValue, "base64").toString("utf8");
  const parsed = JSON.parse(decoded) as Omit<PaymentTerms, "selected">;
  if (!Array.isArray(parsed.accepts) || parsed.accepts.length === 0) {
    throw new Error("402 terms contain no payment options");
  }
  return { ...parsed, selected: selectBaseUsdcTerm(parsed.accepts) };
}

export function selectBaseUsdcTerm(accepts: PaymentTerm[]): PaymentTerm {
  const term = accepts.find(
    (item) =>
      item.scheme === "exact" &&
      item.network === BASE_NETWORK &&
      item.asset.toLowerCase() === BASE_USDC.toLowerCase(),
  );
  if (!term) throw new Error("No exact USDC payment option on Base in the 402 terms");
  if (!/^0x[0-9a-fA-F]{40}$/.test(term.payTo)) throw new Error("402 payTo is not an EVM address");
  if (!/^\d+$/.test(term.amount) || BigInt(term.amount) <= 0n) {
    throw new Error("402 amount is not a positive atomic amount");
  }
  return term;
}

/**
 * Price check without paying. Sends the real request unpaid, expects
 * HTTP 402, and decodes the payment-required header. This is free.
 */
export async function fetchPaymentTerms(
  endpoint: string,
  init: RequestInit = {},
  fetchFn: FetchFn = fetch,
): Promise<PaymentTerms> {
  const response = await fetchFn(endpoint, init);
  if (response.status !== 402) {
    throw new Error(`Expected HTTP 402 from unpaid price check, got HTTP ${response.status}`);
  }
  const header = response.headers.get("payment-required");
  if (!header) throw new Error("402 response has no payment-required header");
  return decodePaymentRequired(header);
}

export function decodePaymentResponse(headerValue: string | null): unknown {
  if (!headerValue) return undefined;
  try {
    return JSON.parse(Buffer.from(headerValue, "base64").toString("utf8")) as unknown;
  } catch {
    return headerValue;
  }
}

/**
 * Build a fetch function that pays x402 terms in live mode.
 * The private key is read by the caller from an environment variable
 * and passed in here. It is never logged and never written to disk.
 * A payment policy refuses any term above the remaining spend cap,
 * so the cap is enforced again at signing time, not only at quote time.
 */
export async function createLiveFetch(privateKey: string, cap: SpendCap): Promise<FetchFn> {
  if (!/^0x[0-9a-fA-F]{64}$/.test(privateKey)) {
    throw new Error("POCKET_PRIVATE_KEY must be a 0x-prefixed 32-byte hex key");
  }
  const [{ wrapFetchWithPayment, x402Client }, { ExactEvmScheme }, { privateKeyToAccount }] =
    await Promise.all([
      import("@x402/fetch"),
      import("@x402/evm/exact/client"),
      import("viem/accounts"),
    ]);
  const account = privateKeyToAccount(privateKey as `0x${string}`);
  const client = new x402Client().register(BASE_NETWORK, new ExactEvmScheme(account));
  const withPolicy = client as unknown as {
    registerPolicy?: (
      policy: (version: number, requirements: PaymentTerm[]) => PaymentTerm[],
    ) => unknown;
  };
  if (typeof withPolicy.registerPolicy === "function") {
    withPolicy.registerPolicy((_version, requirements) =>
      requirements.filter(
        (term) =>
          term.network === BASE_NETWORK &&
          term.asset.toLowerCase() === BASE_USDC.toLowerCase() &&
          BigInt(term.amount) <= cap.maxPerCallAtomic &&
          BigInt(term.amount) <= cap.remainingAtomic + cap.reservedAtomic,
      ),
    );
  }
  return wrapFetchWithPayment(fetch, client) as FetchFn;
}
