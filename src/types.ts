export interface ServiceSummary {
  serviceId: string;
  name?: string;
  description?: string;
  category?: string;
  priceUsd?: string;
}

export interface PaymentTerm {
  scheme: string;
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra: Record<string, unknown>;
}

export interface PaymentResource {
  url: string;
  description?: string;
  mimeType?: string;
  serviceName?: string;
  tags?: string[];
  iconUrl?: string;
}

export interface PaymentTerms {
  x402Version: 2;
  resource: PaymentResource;
  accepts: PaymentTerm[];
  /**
   * Added by this code after validating the server terms. The server
   * payment-required header does not contain a selected field.
   */
  selected: PaymentTerm;
}

/**
 * The exact quote a caller authorized. Signing is refused unless the
 * live 402 challenge still matches every field here.
 */
export interface AuthorizedQuote {
  serviceId: string;
  endpoint: string;
  resourceUrl: string;
  term: PaymentTerm;
}

export interface ValidationFinding {
  path: string;
  rule: string;
  excerpt: string;
}

export interface ValidationResult {
  status: "PASS" | "BLOCK";
  schemaOk: boolean;
  findings: ValidationFinding[];
  quarantinedPaths: string[];
}

export interface VerificationItem {
  doi: string;
  titleMatches: boolean;
  yearMatches: boolean;
  doiMatches: boolean;
  liveTitle: string;
  liveYear: number | null;
  capturedCitedBy?: number;
  liveCitedBy?: number;
}

export interface VerificationResult {
  status: "PASS" | "FAIL" | "SKIPPED";
  source: string;
  items: VerificationItem[];
  note: string;
}

/**
 * Settlement outcome for a call.
 * - not-signed: no payment authorization was created.
 * - failed-before-settlement: the call failed before any signing.
 * - signed-settlement-unknown: signing may have happened, so the spend
 *   stays committed until a human reconciles it. It is never released.
 * - settled: a payment response proves settlement.
 * - dry-run, refused, blocked: terminal non-live outcomes.
 */
export type SettlementOutcome =
  | "not-signed"
  | "failed-before-settlement"
  | "signed-settlement-unknown"
  | "settled"
  | "dry-run"
  | "refused"
  | "blocked";

export interface Receipt {
  id: string;
  at: string;
  mode: "dry-run" | "live" | "refused" | "blocked" | "failed";
  outcome: SettlementOutcome;
  serviceId: string;
  endpoint: string;
  quotedAtomic: string;
  /**
   * Settled amount, or the quoted amount held as potentially charged
   * when the outcome is signed-settlement-unknown. Zero when nothing
   * was signed.
   */
  chargedAtomic: string;
  network: string;
  payTo: string;
  validation: "PASS" | "BLOCK" | "NOT_RUN";
  verification: "PASS" | "FAIL" | "SKIPPED" | "NOT_RUN";
  paymentResponse?: unknown;
  note: string;
}
