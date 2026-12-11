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
  maxTimeoutSeconds?: number;
  extra?: Record<string, unknown>;
}

export interface PaymentTerms {
  x402Version: number;
  resource?: { url?: string; description?: string; serviceName?: string };
  accepts: PaymentTerm[];
  selected: PaymentTerm;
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

export interface Receipt {
  id: string;
  at: string;
  mode: "dry-run" | "live" | "refused" | "blocked";
  serviceId: string;
  endpoint: string;
  quotedAtomic: string;
  chargedAtomic: string;
  network: string;
  payTo: string;
  validation: "PASS" | "BLOCK" | "NOT_RUN";
  verification: "PASS" | "FAIL" | "SKIPPED" | "NOT_RUN";
  paymentResponse?: unknown;
  note: string;
}
