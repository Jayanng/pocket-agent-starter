import { PocketMcpClient } from "./mcp.js";
import { ReceiptLog, newReceiptId } from "./receipts.js";
import { SpendCap, SpendCapError } from "./spend.js";
import { validateEnvelope } from "./validate.js";
import { createLiveFetch, decodePaymentResponse, fetchPaymentTerms } from "./x402.js";
import type { PaymentTerms, Receipt, VerificationResult } from "./types.js";

type FetchFn = typeof fetch;

export interface PocketAgentOptions {
  cap: SpendCap;
  receipts?: ReceiptLog;
  mcp?: PocketMcpClient;
  fetchFn?: FetchFn;
}

export interface BuyOptions {
  serviceId: string;
  endpoint: string;
  body: unknown;
  requiredDataFields?: string[];
  verify?: (data: unknown) => Promise<VerificationResult>;
}

/**
 * The starter agent. Order of operations is the safety story:
 * discover free, price-check free, authorize against the cap before
 * paying, validate the envelope, quarantine injected data, verify
 * against source where possible, and record a receipt for every call,
 * including refusals and blocks.
 */
export class PocketAgent {
  readonly cap: SpendCap;
  readonly receipts: ReceiptLog;
  readonly #mcp: PocketMcpClient;
  readonly #fetchFn: FetchFn;

  constructor(options: PocketAgentOptions) {
    this.cap = options.cap;
    this.receipts = options.receipts ?? new ReceiptLog();
    this.#mcp = options.mcp ?? new PocketMcpClient();
    this.#fetchFn = options.fetchFn ?? fetch;
  }

  discover(query: string, limit = 5) {
    return this.#mcp.searchServices(query, limit);
  }

  describe(serviceId: string) {
    return this.#mcp.describeService(serviceId);
  }

  priceCheck(endpoint: string, body: unknown): Promise<PaymentTerms> {
    return fetchPaymentTerms(
      endpoint,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      },
      this.#fetchFn,
    );
  }

  async #recordRefusal(options: BuyOptions, terms: PaymentTerms, error: SpendCapError): Promise<never> {
    await this.receipts.record({
      id: newReceiptId(),
      at: new Date().toISOString(),
      mode: "refused",
      serviceId: options.serviceId,
      endpoint: options.endpoint,
      quotedAtomic: terms.selected.amount,
      chargedAtomic: "0",
      network: terms.selected.network,
      payTo: terms.selected.payTo,
      validation: "NOT_RUN",
      verification: "NOT_RUN",
      note: error.message,
    });
    throw error;
  }

  /**
   * Dry-run buy. Reads live 402 terms, enforces the cap, then validates
   * a captured response instead of paying. Charges nothing. Use this to
   * develop and test your agent for free.
   */
  async buyDryRun(options: BuyOptions & { capturedResponse: unknown; capturedLabel: string }) {
    const terms = await this.priceCheck(options.endpoint, options.body);
    try {
      this.cap.authorize(terms.selected.amount);
    } catch (error) {
      if (error instanceof SpendCapError) await this.#recordRefusal(options, terms, error);
      throw error;
    }
    try {
      const validation = validateEnvelope(options.capturedResponse, {
        expectedServiceId: options.serviceId,
        requiredDataFields: options.requiredDataFields,
      });
      const data = (options.capturedResponse as { data?: unknown }).data;
      const verification = validation.status === "PASS" && options.verify
        ? await options.verify(data)
        : undefined;
      const receipt: Receipt = {
        id: newReceiptId(),
        at: new Date().toISOString(),
        mode: validation.status === "PASS" ? "dry-run" : "blocked",
        serviceId: options.serviceId,
        endpoint: options.endpoint,
        quotedAtomic: terms.selected.amount,
        chargedAtomic: "0",
        network: terms.selected.network,
        payTo: terms.selected.payTo,
        validation: validation.status,
        verification: verification?.status ?? "SKIPPED",
        note: `Dry-run, nothing charged. ${options.capturedLabel}.`,
      };
      await this.receipts.record(receipt);
      return { terms, validation, verification, receipt, data };
    } finally {
      this.cap.release(terms.selected.amount);
    }
  }

  /**
   * Live buy. Requires a dedicated wallet key from the environment.
   * The cap is checked against live terms before the paying fetch is
   * created, and again by payment policy at signing time. Spend is
   * committed only after a successful, validated response.
   */
  async buyLive(options: BuyOptions & { privateKey: string }) {
    const terms = await this.priceCheck(options.endpoint, options.body);
    try {
      this.cap.authorize(terms.selected.amount);
    } catch (error) {
      if (error instanceof SpendCapError) await this.#recordRefusal(options, terms, error);
      throw error;
    }
    let committed = false;
    try {
      const liveFetch = await createLiveFetch(options.privateKey, this.cap);
      const response = await liveFetch(options.endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(options.body),
      });
      if (!response.ok) throw new Error(`Live call failed with HTTP ${response.status}`);
      const payload: unknown = await response.json();
      const validation = validateEnvelope(payload, {
        expectedServiceId: options.serviceId,
        requiredDataFields: options.requiredDataFields,
      });
      const data = (payload as { data?: unknown }).data;
      const verification = validation.status === "PASS" && options.verify
        ? await options.verify(data)
        : undefined;
      this.cap.commit(terms.selected.amount);
      committed = true;
      const receipt: Receipt = {
        id: newReceiptId(),
        at: new Date().toISOString(),
        mode: validation.status === "PASS" ? "live" : "blocked",
        serviceId: options.serviceId,
        endpoint: options.endpoint,
        quotedAtomic: terms.selected.amount,
        chargedAtomic: terms.selected.amount,
        network: terms.selected.network,
        payTo: terms.selected.payTo,
        validation: validation.status,
        verification: verification?.status ?? "SKIPPED",
        paymentResponse: decodePaymentResponse(response.headers.get("payment-response")),
        note: validation.status === "PASS"
          ? "Live call paid and validated."
          : "Live call paid, response blocked by validation and quarantined. Do not pass it to an agent.",
      };
      await this.receipts.record(receipt);
      return { terms, validation, verification, receipt, data };
    } finally {
      if (!committed) this.cap.release(terms.selected.amount);
    }
  }
}
