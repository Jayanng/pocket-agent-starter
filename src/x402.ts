import type { PaymentPolicy, PaymentRequirements } from "@x402/fetch";
import { boundedFetch, type HttpLimits } from "./http.js";
import type { AuthorizedQuote, PaymentResource, PaymentTerm, PaymentTerms } from "./types.js";

export const BASE_NETWORK = "eip155:8453";
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const WEB_SEARCH_ENDPOINT =
  "https://agent.pocket.network/v1/agentsearch-web-search-v1/v1/search";

export class PaymentTermsError extends Error {
  readonly code = "PAYMENT_TERMS_INVALID";
  constructor(message: string) {
    super(message);
    this.name = "PaymentTermsError";
  }
}

export class QuoteMismatchError extends Error {
  readonly code = "QUOTE_MISMATCH_REFUSED";
  constructor(message: string) {
    super(message);
    this.name = "QuoteMismatchError";
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireString(record: Record<string, unknown>, field: string, label: string): string {
  const value = record[field];
  if (typeof value !== "string" || value.length === 0) {
    throw new PaymentTermsError(`${label} field ${field} must be a non-empty string`);
  }
  return value;
}

function optionalString(
  record: Record<string, unknown>,
  field: string,
  label: string,
): string | undefined {
  const value = record[field];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") {
    throw new PaymentTermsError(`${label} field ${field} must be a string`);
  }
  return value;
}

const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;

/** Bounds on a payment term extra object, enforced while parsing. */
export const MAX_PAYMENT_EXTRA_DEPTH = 16;
export const MAX_PAYMENT_EXTRA_NODES = 1_000;
export const MAX_PAYMENT_EXTRA_SERIALIZED_CHARS = 16_384;

/**
 * Validate a payment term extra object iteratively: plain JSON values
 * only, bounded depth, node count, and serialized size. A deeply
 * nested or huge extra is refused with a clean PaymentTermsError
 * instead of overflowing the stack during parsing or quote matching.
 */
function validatePaymentExtra(extra: Record<string, unknown>, label: string): void {
  let nodes = 0;
  const path = new Set<object>();
  const stack: Array<{ value: unknown; depth: number; exiting?: boolean }> = [
    { value: extra, depth: 0 },
  ];
  while (stack.length > 0) {
    const frame = stack.pop() as { value: unknown; depth: number; exiting?: boolean };
    if (frame.exiting) {
      path.delete(frame.value as object);
      continue;
    }
    nodes += 1;
    if (nodes > MAX_PAYMENT_EXTRA_NODES) {
      throw new PaymentTermsError(
        `${label} extra exceeds the ${MAX_PAYMENT_EXTRA_NODES} node limit`,
      );
    }
    if (frame.depth > MAX_PAYMENT_EXTRA_DEPTH) {
      throw new PaymentTermsError(
        `${label} extra exceeds the depth limit of ${MAX_PAYMENT_EXTRA_DEPTH}`,
      );
    }
    const value = frame.value;
    if (value === null || typeof value === "string" || typeof value === "boolean") continue;
    if (typeof value === "number") {
      if (!Number.isFinite(value)) {
        throw new PaymentTermsError(`${label} extra contains a non-finite number`);
      }
      continue;
    }
    if (Array.isArray(value) || isRecord(value)) {
      if (!Array.isArray(value)) {
        const prototype = Object.getPrototypeOf(value) as unknown;
        if (prototype !== Object.prototype && prototype !== null) {
          throw new PaymentTermsError(`${label} extra contains a non-plain object`);
        }
      }
      if (path.has(value)) {
        throw new PaymentTermsError(`${label} extra contains a circular reference`);
      }
      path.add(value);
      stack.push({ value, depth: frame.depth, exiting: true });
      const children = Array.isArray(value) ? value : Object.values(value);
      for (let index = children.length - 1; index >= 0; index -= 1) {
        stack.push({ value: children[index], depth: frame.depth + 1 });
      }
      continue;
    }
    throw new PaymentTermsError(`${label} extra contains a value JSON cannot carry`);
  }
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(extra) as string | undefined;
  } catch {
    throw new PaymentTermsError(`${label} extra cannot be serialized`);
  }
  if (serialized === undefined || serialized.length > MAX_PAYMENT_EXTRA_SERIALIZED_CHARS) {
    throw new PaymentTermsError(
      `${label} extra exceeds the ${MAX_PAYMENT_EXTRA_SERIALIZED_CHARS} character serialized limit`,
    );
  }
}

export function parsePaymentTerm(value: unknown, index = 0): PaymentTerm {
  const label = `402 accepts[${index}]`;
  if (!isRecord(value)) throw new PaymentTermsError(`${label} is not an object`);
  const scheme = requireString(value, "scheme", label);
  const network = requireString(value, "network", label);
  const amount = requireString(value, "amount", label);
  const asset = requireString(value, "asset", label);
  const payTo = requireString(value, "payTo", label);
  if (!/^[a-z0-9]+:[^\s]+$/i.test(network)) {
    throw new PaymentTermsError(`${label} network is not a CAIP-2 identifier`);
  }
  if (!/^\d+$/.test(amount) || BigInt(amount) <= 0n) {
    throw new PaymentTermsError(`${label} amount is not a positive atomic amount`);
  }
  if (!EVM_ADDRESS.test(asset)) throw new PaymentTermsError(`${label} asset is not an EVM address`);
  if (!EVM_ADDRESS.test(payTo)) throw new PaymentTermsError(`${label} payTo is not an EVM address`);
  const maxTimeoutSeconds = value.maxTimeoutSeconds;
  if (
    typeof maxTimeoutSeconds !== "number" ||
    !Number.isSafeInteger(maxTimeoutSeconds) ||
    maxTimeoutSeconds <= 0 ||
    maxTimeoutSeconds > 3600
  ) {
    throw new PaymentTermsError(`${label} maxTimeoutSeconds must be an integer from 1 to 3600`);
  }
  let extra: Record<string, unknown> = {};
  if (value.extra !== undefined && value.extra !== null) {
    if (!isRecord(value.extra)) throw new PaymentTermsError(`${label} extra is not an object`);
    validatePaymentExtra(value.extra, label);
    extra = value.extra;
  }
  return { scheme, network, amount, asset, payTo, maxTimeoutSeconds, extra };
}

function parseResource(value: unknown): PaymentResource {
  if (!isRecord(value)) throw new PaymentTermsError("402 resource is not an object");
  const url = requireString(value, "url", "402 resource");
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new PaymentTermsError("402 resource url is not a valid URL");
  }
  if (parsed.protocol !== "https:") {
    throw new PaymentTermsError("402 resource url must use https");
  }
  const resource: PaymentResource = { url };
  const description = optionalString(value, "description", "402 resource");
  const mimeType = optionalString(value, "mimeType", "402 resource");
  const serviceName = optionalString(value, "serviceName", "402 resource");
  const iconUrl = optionalString(value, "iconUrl", "402 resource");
  if (description !== undefined) resource.description = description;
  if (mimeType !== undefined) resource.mimeType = mimeType;
  if (serviceName !== undefined) resource.serviceName = serviceName;
  if (iconUrl !== undefined) resource.iconUrl = iconUrl;
  if (value.tags !== undefined && value.tags !== null) {
    if (!Array.isArray(value.tags) || value.tags.some((tag) => typeof tag !== "string")) {
      throw new PaymentTermsError("402 resource tags must be an array of strings");
    }
    resource.tags = value.tags as string[];
  }
  return resource;
}

export interface ExpectedPaymentBinding {
  endpoint?: string;
  serviceId?: string;
}

function pathSegments(url: URL): string[] {
  return url.pathname.split("/").filter(Boolean).map((segment) => {
    try {
      return decodeURIComponent(segment);
    } catch {
      return segment;
    }
  });
}

/**
 * Bind the 402 resource to the request that was actually made. The
 * resource URL must be the endpoint itself or its service prefix, on
 * the same origin, and the service id must appear as a path segment
 * in both URLs. A challenge for another service or endpoint is refused
 * before authorization.
 */
export function assertResourceBinding(
  resourceUrl: string,
  expected: ExpectedPaymentBinding,
): void {
  if (!expected.endpoint && !expected.serviceId) return;
  let resource: URL;
  try {
    resource = new URL(resourceUrl);
  } catch {
    throw new PaymentTermsError("402 resource url is not a valid URL");
  }
  if (expected.endpoint) {
    let endpoint: URL;
    try {
      endpoint = new URL(expected.endpoint);
    } catch {
      throw new PaymentTermsError("Requested endpoint is not a valid URL");
    }
    if (endpoint.protocol !== "https:") {
      throw new PaymentTermsError("Requested endpoint must use https");
    }
    const resourcePath = resource.pathname.replace(/\/+$/, "");
    const endpointPath = endpoint.pathname.replace(/\/+$/, "");
    const bound =
      resourcePath.length > 1 &&
      resource.origin === endpoint.origin &&
      (endpointPath === resourcePath || endpointPath.startsWith(`${resourcePath}/`));
    if (!bound) {
      throw new PaymentTermsError(
        `402 resource ${resourceUrl} is not bound to requested endpoint ${expected.endpoint}`,
      );
    }
    if (expected.serviceId && !pathSegments(endpoint).includes(expected.serviceId)) {
      throw new PaymentTermsError(
        `Requested endpoint does not contain service id ${expected.serviceId}`,
      );
    }
  }
  if (expected.serviceId && !pathSegments(resource).includes(expected.serviceId)) {
    throw new PaymentTermsError(
      `402 resource does not contain service id ${expected.serviceId}`,
    );
  }
}

export function selectBaseUsdcTerm(accepts: PaymentTerm[]): PaymentTerm {
  const parsed = accepts.map((term, index) => parsePaymentTerm(term, index));
  const matches = parsed.filter(
    (item) =>
      item.scheme === "exact" &&
      item.network === BASE_NETWORK &&
      item.asset.toLowerCase() === BASE_USDC.toLowerCase(),
  );
  const term = matches[0];
  if (!term) throw new PaymentTermsError("No exact USDC payment option on Base in the 402 terms");
  const distinct = new Set(
    matches.map(
      (item) =>
        `${item.scheme}|${item.network}|${item.asset.toLowerCase()}|${item.amount}|${item.payTo.toLowerCase()}|${item.maxTimeoutSeconds}|${stableStringify(item.extra ?? {})}`,
    ),
  );
  if (distinct.size > 1) {
    throw new PaymentTermsError("402 terms contain ambiguous exact USDC options on Base");
  }
  return term;
}

export function decodePaymentRequired(
  headerValue: string,
  expected: ExpectedPaymentBinding = {},
): PaymentTerms {
  if (typeof headerValue !== "string" || headerValue.trim().length === 0) {
    throw new PaymentTermsError("402 payment-required header is empty");
  }
  const compact = headerValue.trim();
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(compact)) {
    throw new PaymentTermsError("402 payment-required header is not valid base64");
  }
  const decoded = Buffer.from(compact, "base64").toString("utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded) as unknown;
  } catch {
    throw new PaymentTermsError("402 payment-required header does not contain JSON");
  }
  if (!isRecord(parsed)) throw new PaymentTermsError("402 terms are not a JSON object");
  if (parsed.x402Version !== 2) {
    throw new PaymentTermsError(
      `Unsupported x402 version ${String(parsed.x402Version)}; this starter requires version 2`,
    );
  }
  const resource = parseResource(parsed.resource);
  assertResourceBinding(resource.url, expected);
  if (!Array.isArray(parsed.accepts) || parsed.accepts.length === 0) {
    throw new PaymentTermsError("402 terms contain no payment options");
  }
  const accepts = parsed.accepts.map((term, index) => parsePaymentTerm(term, index));
  return {
    x402Version: 2,
    resource,
    accepts,
    // Code-added selection. Not present in the server header.
    selected: selectBaseUsdcTerm(accepts),
  };
}

const PAYMENT_HEADER_NAMES = new Set([
  "payment-signature",
  "payment-required",
  "payment-response",
  "x-payment",
  "x-payment-signature",
  "x-payment-required",
  "x-payment-response",
]);

/**
 * Remove caller-supplied payment headers. A payment-signature header
 * is a bearer payment authorization: only the internal live fetch may
 * add one, after authorization and exact-quote re-checking. Price
 * checks and dry-runs must never forward a caller-supplied one.
 */
export function stripPaymentHeaders(
  headers: Record<string, string>,
): Record<string, string> {
  const stripped: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (!PAYMENT_HEADER_NAMES.has(name.toLowerCase())) stripped[name] = value;
  }
  return stripped;
}

function stripPaymentHeadersFromInit(init: RequestInit): RequestInit {
  if (!init.headers) return init;
  const headers = new Headers(init.headers);
  for (const name of PAYMENT_HEADER_NAMES) headers.delete(name);
  return { ...init, headers };
}

export interface FetchPaymentTermsOptions extends HttpLimits {
  serviceId?: string;
}

/**
 * Price check without paying. Sends the real request unpaid, expects
 * HTTP 402, validates the terms at runtime, and binds the resource to
 * the requested endpoint and service. This is free.
 */
export async function fetchPaymentTerms(
  endpoint: string,
  init: RequestInit = {},
  fetchFn: typeof fetch = fetch,
  options: FetchPaymentTermsOptions = {},
): Promise<PaymentTerms> {
  assertResourceBinding(endpoint, { endpoint, ...(options.serviceId ? { serviceId: options.serviceId } : {}) });
  const response = await boundedFetch(fetchFn, options)(
    endpoint,
    stripPaymentHeadersFromInit(init),
  );
  if (response.status !== 402) {
    throw new PaymentTermsError(
      `Expected HTTP 402 from unpaid price check, got HTTP ${response.status}`,
    );
  }
  const header = response.headers.get("payment-required");
  if (!header) throw new PaymentTermsError("402 response has no payment-required header");
  return decodePaymentRequired(header, { endpoint, ...(options.serviceId ? { serviceId: options.serviceId } : {}) });
}

export function decodePaymentResponse(headerValue: string | null): unknown {
  if (!headerValue) return undefined;
  const compact = headerValue.trim();
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(compact)) {
    return { malformed: true };
  }
  try {
    const parsed = JSON.parse(Buffer.from(compact, "base64").toString("utf8")) as unknown;
    if (!isRecord(parsed) || typeof parsed.success !== "boolean") return { malformed: true };
    return parsed;
  } catch {
    return { malformed: true };
  }
}

const TX_HASH = /^0x[0-9a-fA-F]{64}$/;

function presentFields(
  record: Record<string, unknown>,
  names: string[],
): unknown[] {
  return names.filter((name) => record[name] !== undefined).map((name) => record[name]);
}

function addressFieldMatches(values: unknown[], expected: string): boolean {
  return values.every(
    (value) =>
      typeof value === "string" &&
      EVM_ADDRESS.test(value) &&
      value.toLowerCase() === expected.toLowerCase(),
  );
}

function hasNonEmptyErrorValue(value: unknown): boolean {
  if (value === undefined || value === null || value === false) return false;
  if (typeof value === "string") return value.trim().length > 0;
  if (typeof value === "number") return value !== 0;
  if (Array.isArray(value)) return value.length > 0;
  if (isRecord(value)) return Object.keys(value).length > 0;
  return true;
}

/**
 * Settlement proof bound to the authorized quote. A bare
 * success flag proves nothing: the response must report success with
 * no non-empty error field of any type, on the exact quoted network
 * with a well-formed transaction hash, and every payer, amount, asset,
 * payee, scheme, chain, or resource field the facilitator returns must
 * match the quote. Anything missing or mismatched is not settlement
 * proof, so the caller holds the spend as signed-settlement-unknown
 * and withholds the data.
 *
 * Residual trust, stated plainly: this checks the facilitator payment
 * response for internal consistency with the quote. It does not
 * independently verify the transaction on chain, so settlement still
 * trusts the facilitator and portal to report a real transaction hash
 * for the authorized payment. Reconcile against the wallet or chain
 * before treating large amounts as final.
 */
export function paymentResponseProvesSettlement(
  paymentResponse: unknown,
  quote: AuthorizedQuote,
  payerAddress?: string,
): boolean {
  if (!isRecord(paymentResponse) || paymentResponse.success !== true) return false;
  for (const field of ["errorReason", "error", "errorMessage"] as const) {
    if (hasNonEmptyErrorValue(paymentResponse[field])) return false;
  }
  if (paymentResponse.network !== quote.term.network) return false;

  const hashes = presentFields(paymentResponse, ["transaction", "txHash", "transactionHash"]);
  if (hashes.length === 0) return false;
  if (!hashes.every((hash) => typeof hash === "string" && TX_HASH.test(hash))) return false;
  if (new Set((hashes as string[]).map((hash) => hash.toLowerCase())).size !== 1) return false;

  const payers = presentFields(paymentResponse, ["payer", "payerAddress", "from"]);
  if (payers.length > 0) {
    if (!payers.every((payer) => typeof payer === "string" && EVM_ADDRESS.test(payer))) {
      return false;
    }
    if (payerAddress && !addressFieldMatches(payers, payerAddress)) return false;
  }

  const amounts = presentFields(paymentResponse, ["amount", "amountAtomic", "value"]);
  for (const amount of amounts) {
    if (typeof amount === "string") {
      if (!/^\d+$/.test(amount) || BigInt(amount) !== BigInt(quote.term.amount)) return false;
    } else if (typeof amount === "number") {
      if (!Number.isSafeInteger(amount) || BigInt(amount) !== BigInt(quote.term.amount)) {
        return false;
      }
    } else {
      return false;
    }
  }

  if (!addressFieldMatches(presentFields(paymentResponse, ["asset", "token", "tokenAddress"]), quote.term.asset)) {
    return false;
  }
  if (
    !addressFieldMatches(
      presentFields(paymentResponse, ["payTo", "payee", "recipient", "to"]),
      quote.term.payTo,
    )
  ) {
    return false;
  }

  const schemes = presentFields(paymentResponse, ["scheme"]);
  if (!schemes.every((scheme) => scheme === quote.term.scheme)) return false;

  const resources = presentFields(paymentResponse, ["resource", "resourceUrl", "url"]);
  for (const resource of resources) {
    const resourceUrl = isRecord(resource) ? resource.url : resource;
    if (resourceUrl !== quote.resourceUrl) return false;
  }

  const chainIds = presentFields(paymentResponse, ["chainId", "networkId"]);
  const expectedChainId = quote.term.network.startsWith("eip155:")
    ? Number(quote.term.network.slice("eip155:".length))
    : undefined;
  for (const chainId of chainIds) {
    const parsed = typeof chainId === "string" && /^\d+$/.test(chainId) ? Number(chainId) : chainId;
    if (expectedChainId === undefined || parsed !== expectedChainId) return false;
  }

  return true;
}

/**
 * Iterative stable stringify with the same depth, node, and size
 * bounds as payment extra parsing. Quote matching can therefore never
 * overflow the stack on a hostile extra object; exceeding a bound is
 * a clean PaymentTermsError, and paymentTermMatchesQuote treats it as
 * a mismatch.
 */
function stableStringify(value: unknown): string {
  let nodes = 0;
  const parts: string[] = [];
  let length = 0;
  const push = (part: string) => {
    length += part.length;
    if (length > MAX_PAYMENT_EXTRA_SERIALIZED_CHARS) {
      throw new PaymentTermsError(
        `Payment extra exceeds the ${MAX_PAYMENT_EXTRA_SERIALIZED_CHARS} character serialized limit`,
      );
    }
    parts.push(part);
  };
  const stack: Array<{ value?: unknown; depth?: number; literal?: string }> = [
    { value, depth: 0 },
  ];
  while (stack.length > 0) {
    const frame = stack.pop() as { value?: unknown; depth?: number; literal?: string };
    if (frame.literal !== undefined) {
      push(frame.literal);
      continue;
    }
    nodes += 1;
    if (nodes > MAX_PAYMENT_EXTRA_NODES) {
      throw new PaymentTermsError(
        `Payment extra exceeds the ${MAX_PAYMENT_EXTRA_NODES} node limit`,
      );
    }
    if ((frame.depth ?? 0) > MAX_PAYMENT_EXTRA_DEPTH) {
      throw new PaymentTermsError(
        `Payment extra exceeds the depth limit of ${MAX_PAYMENT_EXTRA_DEPTH}`,
      );
    }
    const item = frame.value;
    if (item === null || typeof item !== "object") {
      push(JSON.stringify(item) ?? "null");
      continue;
    }
    const depth = (frame.depth ?? 0) + 1;
    if (Array.isArray(item)) {
      stack.push({ literal: "]" });
      for (let index = item.length - 1; index >= 0; index -= 1) {
        stack.push({ value: item[index], depth });
        if (index > 0) stack.push({ literal: "," });
      }
      stack.push({ literal: "[" });
      continue;
    }
    const entries = Object.entries(item as Record<string, unknown>).sort(([a], [b]) =>
      a.localeCompare(b),
    );
    stack.push({ literal: "}" });
    for (let index = entries.length - 1; index >= 0; index -= 1) {
      const entry = entries[index] as [string, unknown];
      stack.push({ value: entry[1], depth });
      stack.push({ literal: `${JSON.stringify(entry[0])}:` });
      if (index > 0) stack.push({ literal: "," });
    }
    stack.push({ literal: "{" });
  }
  return parts.join("");
}

/**
 * Exact quote match. Every field that decides where money goes must
 * equal the authorized quote: scheme, network, asset, amount, payee,
 * timeout, and extra. Resource and service are checked in the signing
 * hook, which receives the full payment-required challenge.
 */
export function paymentTermMatchesQuote(
  candidate: PaymentTerm | PaymentRequirements,
  quote: AuthorizedQuote,
): boolean {
  const term = quote.term;
  let extraMatches = false;
  try {
    extraMatches =
      stableStringify(candidate.extra ?? {}) === stableStringify(term.extra ?? {});
  } catch {
    // An extra beyond the depth, node, or size bounds cannot match the
    // authorized quote. Refuse it as a mismatch, never as a crash.
    extraMatches = false;
  }
  return (
    candidate.scheme === term.scheme &&
    candidate.network === term.network &&
    candidate.asset.toLowerCase() === term.asset.toLowerCase() &&
    candidate.amount === term.amount &&
    candidate.payTo.toLowerCase() === term.payTo.toLowerCase() &&
    candidate.maxTimeoutSeconds === term.maxTimeoutSeconds &&
    extraMatches
  );
}

/**
 * Typed x402 policy bound to one authorized quote. A changed amount,
 * payee, scheme, asset, network, timeout, or extra at signing time is
 * filtered out, so the client has nothing it may sign.
 */
export function createExactQuotePolicy(quote: AuthorizedQuote): PaymentPolicy {
  return (x402Version, requirements) => {
    if (x402Version !== 2) return [];
    return requirements.filter((requirement) => paymentTermMatchesQuote(requirement, quote));
  };
}

export interface LiveSigningState {
  /** The exact-quote check passed and payment creation began. */
  signingAttempted: boolean;
  /** A payment payload was created. Settlement is still unproven. */
  signed: boolean;
  refusedBeforeSigning: boolean;
  refusalReason?: string;
}

export interface LiveFetchHandle {
  fetch: typeof fetch;
  state: LiveSigningState;
  /** Address that will sign, used to bind settlement proof to the payer. */
  payerAddress: string;
}

export interface CreateLiveFetchOptions extends HttpLimits {
  fetchFn?: typeof fetch;
}

/**
 * Internal live paying fetch, bound to one authorized quote. Not part
 * of the public package index: callers go through PocketAgent.buyLive,
 * which price-checks, authorizes against the spend cap, and records a
 * terminal receipt. The key is passed in by that caller, is never
 * logged, and is never written to disk. Fails closed if the typed
 * policy or signing hooks are unavailable in the installed x402 client.
 */
export async function createLiveFetch(
  privateKey: string,
  quote: AuthorizedQuote,
  options: CreateLiveFetchOptions = {},
): Promise<LiveFetchHandle> {
  if (!/^0x[0-9a-fA-F]{64}$/.test(privateKey)) {
    throw new Error("POCKET_PRIVATE_KEY must be a 0x-prefixed 32-byte hex key");
  }
  assertResourceBinding(quote.resourceUrl, {
    endpoint: quote.endpoint,
    serviceId: quote.serviceId,
  });
  const [{ wrapFetchWithPayment, x402Client }, { ExactEvmScheme }, { privateKeyToAccount }] =
    await Promise.all([
      import("@x402/fetch"),
      import("@x402/evm/exact/client"),
      import("viem/accounts"),
    ]);
  const account = privateKeyToAccount(privateKey as `0x${string}`);
  const client = new x402Client().register(BASE_NETWORK, new ExactEvmScheme(account));

  if (
    typeof client.registerPolicy !== "function" ||
    typeof client.onBeforePaymentCreation !== "function" ||
    typeof client.onAfterPaymentCreation !== "function" ||
    typeof client.setSpendControls !== "function"
  ) {
    throw new Error(
      "Installed x402 client lacks the typed policy or signing hooks; refusing to sign without exact-quote binding",
    );
  }

  const state: LiveSigningState = {
    signingAttempted: false,
    signed: false,
    refusedBeforeSigning: false,
  };

  client.setSpendControls({
    maxAmountPerPayment: false,
    allowedAssets: [
      {
        network: BASE_NETWORK,
        asset: BASE_USDC,
        maxAmountPerPayment: quote.term.amount,
      },
    ],
  });
  client.registerPolicy(createExactQuotePolicy(quote));
  client.onBeforePaymentCreation(async (context) => {
    const challenge = context.paymentRequired;
    const selected = context.selectedRequirements;
    const mismatch =
      challenge.x402Version !== 2 ||
      challenge.resource.url !== quote.resourceUrl ||
      !paymentTermMatchesQuote(selected, quote);
    if (mismatch) {
      state.refusedBeforeSigning = true;
      state.refusalReason =
        "Live 402 challenge does not exactly match the authorized quote; signing refused";
      return { abort: true, reason: state.refusalReason };
    }
    try {
      assertResourceBinding(challenge.resource.url, {
        endpoint: quote.endpoint,
        serviceId: quote.serviceId,
      });
    } catch {
      state.refusedBeforeSigning = true;
      state.refusalReason =
        "Live 402 resource is not bound to the authorized service and endpoint; signing refused";
      return { abort: true, reason: state.refusalReason };
    }
    state.signingAttempted = true;
    return undefined;
  });
  client.onAfterPaymentCreation(async () => {
    state.signed = true;
  });

  const underlying = boundedFetch(options.fetchFn ?? fetch, options);
  return {
    fetch: wrapFetchWithPayment(underlying, client) as typeof fetch,
    state,
    payerAddress: account.address,
  };
}
