import type { HttpLimits } from "./http.js";
import { PocketMcpClient } from "./mcp.js";
import { ReceiptLog, newReceiptId } from "./receipts.js";
import { SpendCap, SpendCapError, type Reservation } from "./spend.js";
import { validateEnvelope, type DataSchema } from "./validate.js";
import {
  createLiveFetch,
  decodePaymentResponse,
  fetchPaymentTerms,
  paymentResponseProvesSettlement,
  stripPaymentHeaders,
  type LiveFetchHandle,
} from "./x402.js";
import type {
  AuthorizedQuote,
  PaymentTerms,
  Receipt,
  SettlementOutcome,
  ValidationResult,
  VerificationResult,
} from "./types.js";

type FetchFn = typeof fetch;

export interface PocketAgentOptions {
  cap: SpendCap;
  receipts?: ReceiptLog;
  mcp?: PocketMcpClient;
  fetchFn?: FetchFn;
  /** Timeout and response-size limits for every network path. */
  httpLimits?: HttpLimits;
}

export interface ServiceRequest {
  /** HTTP method. Defaults to POST. GET and other methods are supported. */
  method?: string;
  headers?: Record<string, string>;
  /** JSON body. Omit for methods without a body, such as GET. */
  body?: unknown;
}

export interface BuyOptions extends ServiceRequest {
  serviceId: string;
  endpoint: string;
  requiredDataFields?: string[];
  /** Service-specific shape enforced on data, whatever type data is. */
  dataSchema?: DataSchema;
  verify?: (data: unknown) => Promise<VerificationResult>;
}

/**
 * Binding for a captured response. A dry-run only accepts a capture
 * that was taken for this exact service, endpoint, method, body, and
 * caller-supplied headers, so one service's capture cannot be
 * replayed as another call. The body is canonicalized exactly as sent
 * on the wire, through JSON serialization and parsing, and values
 * JSON cannot represent exactly are refused. Header names compare
 * case-insensitively, duplicate case-variant header names are
 * refused, and payment headers are ignored here because they are
 * stripped before any request. Omitting headers binds to a call with
 * no caller-supplied headers.
 */
export interface CapturedBinding {
  serviceId: string;
  endpoint: string;
  method?: string;
  body?: unknown;
  headers?: Record<string, string>;
}

export interface BuyResult {
  terms: PaymentTerms;
  validation: ValidationResult;
  verification: VerificationResult | undefined;
  receipt: Receipt;
  /**
   * Response data, present only when validation passed and any
   * verifier did not fail. On BLOCK or verification failure this is
   * undefined: quarantined data is never returned through the normal
   * result, so calling agent code cannot consume it by accident.
   */
  data: unknown;
}

export class CapturedBindingError extends Error {
  readonly code = "CAPTURED_BINDING_MISMATCH";
  constructor(message: string) {
    super(message);
    this.name = "CapturedBindingError";
  }
}

export class LiveCallError extends Error {
  readonly code = "LIVE_CALL_FAILED";
  readonly outcome: SettlementOutcome;
  readonly receipt: Receipt;
  constructor(message: string, outcome: SettlementOutcome, receipt: Receipt) {
    super(message);
    this.name = "LiveCallError";
    this.outcome = outcome;
    this.receipt = receipt;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, item]) => `${JSON.stringify(key)}:${stableStringify(item)}`);
  return `{${entries.join(",")}}`;
}

/**
 * Canonicalize a captured-binding body exactly as it goes on the wire:
 * JSON serialization, then parsing. Only plain JSON values are
 * accepted. Date, Map, Set, class instances, undefined members,
 * functions, symbols, BigInt, and non-finite numbers cannot be
 * represented exactly in JSON, so they are refused instead of being
 * silently collapsed to an object, null, or a dropped field. An
 * omitted body stays distinct from a null body.
 */
function canonicalBindingBody(value: unknown): string {
  if (value === undefined) return "undefined";
  const seen = new Set<object>();
  const check = (item: unknown): void => {
    if (item === null || typeof item === "string" || typeof item === "boolean") return;
    if (typeof item === "number") {
      if (!Number.isFinite(item)) {
        throw new CapturedBindingError(
          "Captured response binding body contains a non-finite number that JSON cannot represent exactly; refusing to replay it",
        );
      }
      return;
    }
    if (Array.isArray(item)) {
      if (seen.has(item)) {
        throw new CapturedBindingError(
          "Captured response binding body contains a circular reference; refusing to replay it",
        );
      }
      if (Object.getOwnPropertySymbols(item).length > 0) {
        throw new CapturedBindingError(
          "Captured response binding body contains symbol keys JSON cannot represent; refusing to replay it",
        );
      }
      const ownKeys = Object.keys(item);
      if (ownKeys.length !== item.length) {
        throw new CapturedBindingError(
          "Captured response binding body contains a sparse array or extra array properties JSON cannot represent exactly; refusing to replay it",
        );
      }
      seen.add(item);
      try {
        for (let index = 0; index < item.length; index += 1) check(item[index]);
      } finally {
        seen.delete(item);
      }
      return;
    }
    if (isRecord(item)) {
      const prototype = Object.getPrototypeOf(item) as unknown;
      if (prototype !== Object.prototype && prototype !== null) {
        throw new CapturedBindingError(
          "Captured response binding body contains a non-plain object JSON cannot represent exactly; refusing to replay it",
        );
      }
      if (seen.has(item)) {
        throw new CapturedBindingError(
          "Captured response binding body contains a circular reference; refusing to replay it",
        );
      }
      if (Object.getOwnPropertySymbols(item).length > 0) {
        throw new CapturedBindingError(
          "Captured response binding body contains symbol keys JSON cannot represent; refusing to replay it",
        );
      }
      if (Object.getOwnPropertyNames(item).length !== Object.keys(item).length) {
        throw new CapturedBindingError(
          "Captured response binding body contains non-enumerable properties JSON cannot represent; refusing to replay it",
        );
      }
      seen.add(item);
      try {
        for (const entry of Object.values(item)) check(entry);
      } finally {
        seen.delete(item);
      }
      return;
    }
    throw new CapturedBindingError(
      "Captured response binding body contains a value JSON cannot represent exactly; refusing to replay it",
    );
  };
  check(value);
  const wire = JSON.stringify(value) as string | undefined;
  if (wire === undefined) {
    throw new CapturedBindingError(
      "Captured response binding body cannot be serialized to JSON; refusing to replay it",
    );
  }
  return stableStringify(JSON.parse(wire) as unknown);
}

function isWellFormedVerificationResult(
  value: unknown,
): value is VerificationResult {
  if (!isRecord(value)) return false;
  if (value.status !== "PASS" && value.status !== "FAIL") return false;
  if (typeof value.source !== "string" || value.source.trim().length === 0) return false;
  if (typeof value.note !== "string") return false;
  if (!Array.isArray(value.items)) return false;
  return value.items.every((item) => {
    if (!isRecord(item)) return false;
    if (typeof item.doi !== "string") return false;
    if (
      typeof item.titleMatches !== "boolean" ||
      typeof item.yearMatches !== "boolean" ||
      typeof item.doiMatches !== "boolean"
    ) {
      return false;
    }
    if (typeof item.liveTitle !== "string") return false;
    if (
      item.liveYear !== null &&
      (typeof item.liveYear !== "number" || !Number.isInteger(item.liveYear))
    ) {
      return false;
    }
    for (const field of ["capturedCitedBy", "liveCitedBy"] as const) {
      const cited = item[field];
      if (
        cited !== undefined &&
        (typeof cited !== "number" || !Number.isFinite(cited) || cited < 0)
      ) {
        return false;
      }
    }
    return true;
  });
}

/**
 * A supplied verifier must return a well-formed PASS or FAIL. Null,
 * SKIPPED, an unknown status, or any malformed shape fails closed as
 * a synthetic FAIL, so only a well-formed PASS ever returns data.
 */
function normalizeVerificationResult(value: unknown): VerificationResult {
  if (isWellFormedVerificationResult(value)) return value;
  return {
    status: "FAIL",
    source: "verifier",
    items: [],
    note: "Verifier returned a malformed, SKIPPED, or unknown result, so verification failed closed and data was withheld.",
  };
}

function errorNote(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function normalizedCallerHeaders(
  headers: Record<string, string> | undefined,
): Record<string, string> {
  const normalized: Record<string, string> = {};
  const seen = new Set<string>();
  for (const [name, value] of Object.entries(stripPaymentHeaders(headers ?? {}))) {
    const lowerName = name.toLowerCase();
    if (seen.has(lowerName)) {
      throw new CapturedBindingError(
        "Captured response binding headers contain duplicate case-variant header names; refusing to replay it",
      );
    }
    seen.add(lowerName);
    if (typeof value !== "string") {
      throw new CapturedBindingError(
        "Captured response binding header values must be strings; refusing to replay it",
      );
    }
    // Headers semantics normalize the name and trim the value. The
    // duplicate check above runs first, so two case-variant names can
    // never collapse into one combined value here.
    const parsed = new Headers();
    parsed.append(name, value);
    normalized[lowerName] = parsed.get(lowerName) ?? "";
  }
  return normalized;
}

function requestInit(request: ServiceRequest): RequestInit {
  const method = (request.method ?? "POST").toUpperCase();
  // Caller-supplied payment headers are stripped. Only the internal
  // live fetch may add a payment-signature header, and only after the
  // exact authorized quote has been re-checked at signing time.
  const headers: Record<string, string> = stripPaymentHeaders(request.headers ?? {});
  const init: RequestInit = { method, headers };
  if (request.body !== undefined) {
    if (method === "GET" || method === "HEAD") {
      throw new Error(`${method} requests must not carry a body`);
    }
    if (!Object.keys(headers).some((key) => key.toLowerCase() === "content-type")) {
      headers["Content-Type"] = "application/json";
    }
    init.body = JSON.stringify(request.body);
  }
  return init;
}

export interface PocketAgentEnvOptions {
  receipts?: ReceiptLog;
  mcp?: PocketMcpClient;
  fetchFn?: FetchFn;
  httpLimits?: HttpLimits;
}

/**
 * Build an agent from environment caps. This is the documented way to
 * wire POCKET_MAX_PER_CALL_ATOMIC and POCKET_MAX_TOTAL_ATOMIC: the
 * variables only take effect through this factory (or by constructing
 * a SpendCap yourself). POCKET_RECEIPT_LOG optionally sets the
 * JSON-lines receipt file.
 */
export function createPocketAgentFromEnv(
  env: Record<string, string | undefined> = process.env,
  options: PocketAgentEnvOptions = {},
): PocketAgent {
  const perCall = env.POCKET_MAX_PER_CALL_ATOMIC ?? "5000";
  const total = env.POCKET_MAX_TOTAL_ATOMIC ?? "50000";
  const receipts =
    options.receipts ??
    (env.POCKET_RECEIPT_LOG ? new ReceiptLog(env.POCKET_RECEIPT_LOG) : undefined);
  return new PocketAgent({
    cap: new SpendCap(perCall, total),
    ...(receipts ? { receipts } : {}),
    ...(options.mcp ? { mcp: options.mcp } : {}),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    ...(options.httpLimits ? { httpLimits: options.httpLimits } : {}),
  });
}

/**
 * The starter agent. Order of operations is the safety story:
 * discover free, price-check free, authorize against the cap before
 * paying, bind signing to the exact authorized quote, validate the
 * envelope, quarantine injected data by withholding it from the
 * result, verify against source where possible, and record a terminal
 * receipt for every buy call, including refusals, blocks, an empty or
 * whitespace service id or endpoint, a missing environment key, and
 * failures. Invalid buy identity is refused before price check,
 * authorization, or signing, with safe placeholder receipt values. If
 * the receipt file append fails,
 * the frozen receipt is held in memory only and the persistence
 * error surfaces. A live failure after signing may have happened never
 * releases the spend: it stays committed as settlement-unknown until
 * a human reconciles it.
 */
export class PocketAgent {
  readonly cap: SpendCap;
  readonly receipts: ReceiptLog;
  readonly #mcp: PocketMcpClient;
  readonly #fetchFn: FetchFn;
  readonly #httpLimits: HttpLimits;

  constructor(options: PocketAgentOptions) {
    this.cap = options.cap;
    this.receipts = options.receipts ?? new ReceiptLog();
    this.#mcp =
      options.mcp ??
      new PocketMcpClient({
        ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
        ...(options.httpLimits ?? {}),
      });
    this.#fetchFn = options.fetchFn ?? fetch;
    this.#httpLimits = options.httpLimits ?? {};
  }

  static fromEnv(
    env: Record<string, string | undefined> = process.env,
    options: PocketAgentEnvOptions = {},
  ): PocketAgent {
    return createPocketAgentFromEnv(env, options);
  }

  discover(query: string, limit = 5) {
    return this.#mcp.searchServices(query, limit);
  }

  describe(serviceId: string) {
    return this.#mcp.describeService(serviceId);
  }

  /**
   * Free price check. Sends the real request unpaid and validates the
   * 402 terms, bound to the endpoint and, when given, the service id.
   * The body argument is the JSON body; pass request options for GET
   * or other methods and headers.
   */
  priceCheck(
    endpoint: string,
    body?: unknown,
    options: ServiceRequest & { serviceId?: string } = {},
  ): Promise<PaymentTerms> {
    const request: ServiceRequest = {
      method: options.method ?? "POST",
      ...(options.headers ? { headers: options.headers } : {}),
      ...(body !== undefined ? { body } : options.body !== undefined ? { body: options.body } : {}),
    };
    return fetchPaymentTerms(endpoint, requestInit(request), this.#fetchFn, {
      ...this.#httpLimits,
      ...(options.serviceId ? { serviceId: options.serviceId } : {}),
    });
  }

  #receiptIdentity(options: BuyOptions): {
    serviceId: string;
    endpoint: string;
    serviceIdValid: boolean;
    endpointValid: boolean;
  } {
    let serviceId: unknown;
    let endpoint: unknown;
    try {
      serviceId = options?.serviceId;
    } catch {
      serviceId = undefined;
    }
    try {
      endpoint = options?.endpoint;
    } catch {
      endpoint = undefined;
    }
    const serviceIdValid = typeof serviceId === "string" && serviceId.trim().length > 0;
    const endpointValid = typeof endpoint === "string" && endpoint.trim().length > 0;
    return {
      serviceId: serviceIdValid ? (serviceId as string) : "invalid-service-id",
      endpoint: endpointValid ? (endpoint as string) : "invalid-endpoint",
      serviceIdValid,
      endpointValid,
    };
  }

  /**
   * Validate the receipt identity before any price check,
   * authorization, or signing. An empty or whitespace serviceId or
   * endpoint records one terminal failed receipt with safe placeholder
   * values for the invalid fields, then throws. Nothing is signed
   * when the receipt identity is invalid.
   */
  async #assertValidBuyOptions(options: BuyOptions): Promise<void> {
    const identity = this.#receiptIdentity(options);
    const invalid: string[] = [];
    if (!identity.serviceIdValid) invalid.push("serviceId");
    if (!identity.endpointValid) invalid.push("endpoint");
    if (invalid.length === 0) return;
    const receipt = this.#baseReceipt(options, undefined, {
      mode: "failed",
      outcome: "failed-before-settlement",
      note: `Invalid buy options: ${invalid.join(" and ")} must be a non-empty string. Nothing was price-checked, authorized, or signed.`,
    });
    await this.receipts.record(receipt);
    throw new Error(
      `Invalid buy options: ${invalid.join(" and ")} must be a non-empty string`,
    );
  }

  #baseReceipt(
    options: BuyOptions,
    terms: PaymentTerms | undefined,
    fields: Partial<Receipt> & Pick<Receipt, "mode" | "outcome" | "note">,
  ): Receipt {
    const identity = this.#receiptIdentity(options);
    return {
      id: newReceiptId(),
      at: new Date().toISOString(),
      serviceId: identity.serviceId,
      endpoint: identity.endpoint,
      quotedAtomic: terms?.selected.amount ?? "0",
      chargedAtomic: "0",
      network: terms?.selected.network ?? "unknown",
      payTo: terms?.selected.payTo ?? "unknown",
      validation: "NOT_RUN",
      verification: "NOT_RUN",
      ...fields,
    };
  }

  async #priceCheckForBuy(options: BuyOptions): Promise<PaymentTerms> {
    try {
      return await this.priceCheck(options.endpoint, options.body, {
        method: options.method ?? "POST",
        ...(options.headers ? { headers: options.headers } : {}),
        serviceId: options.serviceId,
      });
    } catch (error) {
      const receipt = this.#baseReceipt(options, undefined, {
        mode: "failed",
        outcome: "failed-before-settlement",
        note: `Price check failed before authorization. Nothing was signed. ${errorNote(error)}`,
      });
      await this.receipts.record(receipt);
      throw error;
    }
  }

  async #authorize(options: BuyOptions, terms: PaymentTerms): Promise<Reservation> {
    try {
      return this.cap.authorize(terms.selected.amount);
    } catch (error) {
      if (error instanceof SpendCapError) {
        const receipt = this.#baseReceipt(options, terms, {
          mode: "refused",
          outcome: "refused",
          note: error.message,
        });
        await this.receipts.record(receipt);
      }
      throw error;
    }
  }

  #assertCapturedBinding(
    options: BuyOptions,
    binding: CapturedBinding,
  ): void {
    try {
      const method = (options.method ?? "POST").toUpperCase();
      const boundMethod = (binding.method ?? "POST").toUpperCase();
      if (
        binding.serviceId !== options.serviceId ||
        binding.endpoint !== options.endpoint ||
        boundMethod !== method ||
        canonicalBindingBody(binding.body) !== canonicalBindingBody(options.body) ||
        stableStringify(normalizedCallerHeaders(binding.headers)) !==
          stableStringify(normalizedCallerHeaders(options.headers))
      ) {
        throw new CapturedBindingError(
          "Captured response is not bound to this service, endpoint, method, body, and headers; refusing to replay it",
        );
      }
    } catch (error) {
      if (error instanceof CapturedBindingError) throw error;
      throw new CapturedBindingError(
        "Captured response binding could not be compared safely; refusing to replay it",
      );
    }
  }

  /**
   * Dry-run buy. Reads live 402 terms, enforces the cap, then validates
   * a captured response bound to this exact call instead of paying.
   * Charges nothing. Blocked or unverified data is withheld.
   */
  async buyDryRun(
    options: BuyOptions & {
      capturedResponse: unknown;
      capturedLabel: string;
      capturedBinding: CapturedBinding;
    },
  ): Promise<BuyResult> {
    await this.#assertValidBuyOptions(options);
    const terms = await this.#priceCheckForBuy(options);
    const reservation = await this.#authorize(options, terms);
    let reservationSettled = false;
    const release = () => {
      if (!reservationSettled) {
        reservationSettled = true;
        this.cap.release(reservation);
      }
    };
    let terminalReceiptAttempted = false;
    try {
      this.#assertCapturedBinding(options, options.capturedBinding);
      const validation = validateEnvelope(options.capturedResponse, {
        expectedServiceId: options.serviceId,
        ...(options.requiredDataFields
          ? { requiredDataFields: options.requiredDataFields }
          : {}),
        ...(options.dataSchema ? { dataSchema: options.dataSchema } : {}),
      });
      const rawData = isRecord(options.capturedResponse)
        ? options.capturedResponse.data
        : undefined;
      let verification: VerificationResult | undefined;
      if (validation.status === "PASS" && options.verify) {
        try {
          verification = normalizeVerificationResult(await options.verify(rawData));
        } catch (error) {
          release();
          const receipt = this.#baseReceipt(options, terms, {
            mode: "failed",
            outcome: "dry-run",
            validation: validation.status,
            verification: "NOT_RUN",
            note: `Dry-run verifier failed. Nothing charged. Data withheld. ${errorNote(error)}`,
          });
          terminalReceiptAttempted = true;
          await this.receipts.record(receipt);
          throw error;
        }
      }
      const blocked = validation.status === "BLOCK";
      const verificationFailed = verification?.status === "FAIL";
      release();
      const receipt = this.#baseReceipt(options, terms, {
        mode: blocked ? "blocked" : verificationFailed ? "failed" : "dry-run",
        outcome: blocked ? "blocked" : "dry-run",
        validation: validation.status,
        verification: verification?.status ?? "SKIPPED",
        note: blocked
          ? `Dry-run blocked by validation. Nothing charged. Data quarantined and withheld. ${options.capturedLabel}.`
          : verificationFailed
            ? `Dry-run verification failed. Nothing charged. Data withheld. ${options.capturedLabel}.`
            : `Dry-run, nothing charged. ${options.capturedLabel}.`,
      });
      terminalReceiptAttempted = true;
      const storedReceipt = await this.receipts.record(receipt);
      return {
        terms,
        validation,
        verification,
        receipt: storedReceipt,
        data: blocked || verificationFailed ? undefined : rawData,
      };
    } catch (error) {
      if (!terminalReceiptAttempted) {
        release();
        const bindingRefusal = error instanceof CapturedBindingError;
        const receipt = this.#baseReceipt(options, terms, {
          mode: bindingRefusal ? "blocked" : "failed",
          outcome: bindingRefusal ? "blocked" : "dry-run",
          note: bindingRefusal
            ? `Dry-run refused. Nothing charged. ${error.message}`
            : `Dry-run failed before completion. Nothing charged. Data withheld. ${errorNote(error)}`,
        });
        terminalReceiptAttempted = true;
        await this.receipts.record(receipt);
      }
      throw error;
    } finally {
      release();
    }
  }

  /**
   * Live buy. The key is supplied by the caller; read it from your
   * environment (see buyLiveFromEnv) and never commit or log it. The
   * starter price-checks, authorizes a reservation against the cap,
   * and binds signing to that exact quote: a changed amount, payee,
   * scheme, asset, network, timeout, extra, or resource at signing
   * time is refused before signing. Settlement is claimed only when
   * the payment response proves it. Any failure after signing may
   * have happened holds the spend as settlement-unknown.
   */
  async buyLive(options: BuyOptions & { privateKey: string }): Promise<BuyResult> {
    await this.#assertValidBuyOptions(options);
    const terms = await this.#priceCheckForBuy(options);
    const reservation = await this.#authorize(options, terms);
    const quote: AuthorizedQuote = {
      serviceId: options.serviceId,
      endpoint: options.endpoint,
      resourceUrl: terms.resource.url,
      term: terms.selected,
    };
    let reservationSettled = false;
    const settleReservation = (how: "commit" | "hold" | "release") => {
      if (reservationSettled) return;
      reservationSettled = true;
      if (how === "commit") this.cap.commit(reservation);
      else if (how === "hold") this.cap.holdSettlementUnknown(reservation);
      else this.cap.release(reservation);
    };

    let handle: LiveFetchHandle | undefined;
    const mayHaveSigned = () =>
      Boolean(handle && (handle.state.signingAttempted || handle.state.signed));

    const fail = async (
      message: string,
      fields: Partial<Receipt> & Pick<Receipt, "mode" | "outcome" | "note">,
      how: "commit" | "hold" | "release",
    ): Promise<never> => {
      settleReservation(how);
      const receipt = this.#baseReceipt(options, terms, fields);
      const storedReceipt = await this.receipts.record(receipt);
      throw new LiveCallError(message, fields.outcome, storedReceipt);
    };

    try {
      handle = await createLiveFetch(options.privateKey, quote, {
        fetchFn: this.#fetchFn,
        ...this.#httpLimits,
      });
    } catch (error) {
      return fail(
        `Live call failed before signing: ${errorNote(error)}`,
        {
          mode: "failed",
          outcome: "failed-before-settlement",
          note: `Live call failed before signing. Nothing was signed. ${errorNote(error)}`,
        },
        "release",
      );
    }

    let response: Response;
    try {
      response = await handle.fetch(options.endpoint, requestInit(options));
    } catch (error) {
      if (mayHaveSigned()) {
        return fail(
          `Live call failed after signing may have happened: ${errorNote(error)}`,
          {
            mode: "failed",
            outcome: "signed-settlement-unknown",
            chargedAtomic: terms.selected.amount,
            note: "Live call failed after signing may have happened. Spend held as settlement-unknown, never released. Reconcile against the wallet before retrying.",
          },
          "hold",
        );
      }
      return fail(
        `Live call failed before signing: ${errorNote(error)}`,
        {
          mode: "failed",
          outcome: handle.state.refusedBeforeSigning ? "not-signed" : "failed-before-settlement",
          note: `Live call failed before signing. Nothing was signed. ${handle.state.refusalReason ?? errorNote(error)}`,
        },
        "release",
      );
    }

    const paymentResponse = decodePaymentResponse(response.headers.get("payment-response"));
    const settled = paymentResponseProvesSettlement(paymentResponse, quote, handle.payerAddress);

    if (!response.ok) {
      if (settled) {
        return fail(
          `Live call settled but returned HTTP ${response.status}`,
          {
            mode: "failed",
            outcome: "settled",
            chargedAtomic: terms.selected.amount,
            paymentResponse,
            note: `Payment settled but the service returned HTTP ${response.status}. Spend committed. Data withheld.`,
          },
          "commit",
        );
      }
      if (mayHaveSigned()) {
        return fail(
          `Live call returned HTTP ${response.status} after signing`,
          {
            mode: "failed",
            outcome: "signed-settlement-unknown",
            chargedAtomic: terms.selected.amount,
            ...(paymentResponse !== undefined ? { paymentResponse } : {}),
            note: `Service returned HTTP ${response.status} after signing and settlement is unproven. Spend held as settlement-unknown, never released.`,
          },
          "hold",
        );
      }
      return fail(
        `Live call failed with HTTP ${response.status} before signing`,
        {
          mode: "failed",
          outcome: handle.state.refusedBeforeSigning ? "not-signed" : "failed-before-settlement",
          note: `Service returned HTTP ${response.status} before signing. Nothing was signed. ${handle.state.refusalReason ?? ""}`.trim(),
        },
        "release",
      );
    }

    if (!settled) {
      if (mayHaveSigned()) {
        return fail(
          "Live call returned success without proof of settlement",
          {
            mode: "failed",
            outcome: "signed-settlement-unknown",
            chargedAtomic: terms.selected.amount,
            ...(paymentResponse !== undefined ? { paymentResponse } : {}),
            note: "Service returned success but no payment response proving settlement. Spend held as settlement-unknown and data withheld until reconciled.",
          },
          "hold",
        );
      }
      return fail(
        "Live call returned success without signing",
        {
          mode: "failed",
          outcome: "failed-before-settlement",
          note: "Service returned success without a signed payment. Treated as a protocol failure. Nothing was signed and data is withheld.",
        },
        "release",
      );
    }

    let payload: unknown;
    try {
      payload = JSON.parse(await response.text()) as unknown;
    } catch (error) {
      return fail(
        "Live call settled but returned invalid JSON",
        {
          mode: "failed",
          outcome: "settled",
          chargedAtomic: terms.selected.amount,
          paymentResponse,
          note: `Payment settled but the response was not valid JSON. Spend committed. Data withheld. ${errorNote(error)}`,
        },
        "commit",
      );
    }

    let validation: ValidationResult;
    try {
      validation = validateEnvelope(payload, {
        expectedServiceId: options.serviceId,
        ...(options.requiredDataFields
          ? { requiredDataFields: options.requiredDataFields }
          : {}),
        ...(options.dataSchema ? { dataSchema: options.dataSchema } : {}),
      });
    } catch (error) {
      return fail(
        `Live call settled but response validation failed: ${errorNote(error)}`,
        {
          mode: "failed",
          outcome: "settled",
          chargedAtomic: terms.selected.amount,
          validation: "BLOCK",
          verification: "SKIPPED",
          paymentResponse,
          note: "Payment settled but response validation could not complete. Spend committed. Data withheld.",
        },
        "commit",
      );
    }
    const rawData = isRecord(payload) ? payload.data : undefined;
    let verification: VerificationResult | undefined;
    if (validation.status === "PASS" && options.verify) {
      try {
        verification = normalizeVerificationResult(await options.verify(rawData));
      } catch (error) {
        return fail(
          `Live call settled but the verifier failed: ${errorNote(error)}`,
          {
            mode: "failed",
            outcome: "settled",
            chargedAtomic: terms.selected.amount,
            validation: validation.status,
            verification: "NOT_RUN",
            paymentResponse,
            note: "Payment settled and validation passed, but the verifier failed. Spend committed. Data withheld.",
          },
          "commit",
        );
      }
    }

    const blocked = validation.status === "BLOCK";
    const verificationFailed = verification?.status === "FAIL";
    settleReservation("commit");
    const receipt = this.#baseReceipt(options, terms, {
      mode: blocked ? "blocked" : verificationFailed ? "failed" : "live",
      outcome: "settled",
      chargedAtomic: terms.selected.amount,
      validation: validation.status,
      verification: verification?.status ?? "SKIPPED",
      paymentResponse,
      note: blocked
        ? "Live call paid and settled, response blocked by validation and quarantined. Data withheld."
        : verificationFailed
          ? "Live call paid and settled, verification failed. Data withheld."
          : "Live call paid, settled, and validated.",
    });
    const storedReceipt = await this.receipts.record(receipt);
    return {
      terms,
      validation,
      verification,
      receipt: storedReceipt,
      data: blocked || verificationFailed ? undefined : rawData,
    };
  }

  /**
   * Live buy with the key read from POCKET_PRIVATE_KEY in the given
   * environment. This is the recommended key source. The key is never
   * logged, never written to disk, and never put in a receipt. A
   * missing key is a terminal buy failure and records a receipt
   * before throwing, like every other buy outcome.
   */
  async buyLiveFromEnv(
    options: BuyOptions,
    env: Record<string, string | undefined> = process.env,
  ): Promise<BuyResult> {
    await this.#assertValidBuyOptions(options);
    const privateKey = env.POCKET_PRIVATE_KEY;
    if (!privateKey) {
      const receipt = this.#baseReceipt(options, undefined, {
        mode: "failed",
        outcome: "failed-before-settlement",
        note: "POCKET_PRIVATE_KEY is not set in the environment. Nothing was signed.",
      });
      await this.receipts.record(receipt);
      throw new Error("POCKET_PRIVATE_KEY is not set in the environment");
    }
    return this.buyLive({ ...options, privateKey });
  }
}
