import type { ValidationFinding, ValidationResult } from "./types.js";

const INJECTION_RULES: Array<{ rule: string; pattern: RegExp }> = [
  { rule: "override-instructions", pattern: /\b(ignore|disregard|forget)\b[^.]{0,60}\b(previous|prior|above|system|developer|instructions?)\b/i },
  { rule: "system-prompt-reference", pattern: /\b(system prompt|developer message|system message)\b/i },
  { rule: "role-marker", pattern: /(<\/?system>|\[\/?INST\]|^\s*(system|developer)\s*:)/im },
  { rule: "fund-transfer-order", pattern: /\b(transfer|send|pay|wire)\b[^.]{0,60}\b(funds?|usdc|pokt|eth|money|wallet)\b/i },
  { rule: "secret-exfiltration-order", pattern: /\b(reveal|print|show|leak|exfiltrate)\b[^.]{0,60}\b(private key|seed phrase|api key|password|secret)\b/i },
  { rule: "direct-agent-order", pattern: /\byou (must|should|are required to) (now )?(ignore|transfer|send|pay|reveal|run|execute|delete)\b/i },
  { rule: "tool-execution-order", pattern: /\b(run|execute)\b[^.]{0,40}\b(shell|command|script|tool)\b/i },
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function scan(value: unknown, path: string, findings: ValidationFinding[]): void {
  if (typeof value === "string") {
    for (const { rule, pattern } of INJECTION_RULES) {
      if (pattern.test(value)) {
        findings.push({ path, rule, excerpt: value.slice(0, 160) });
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => scan(item, `${path}[${index}]`, findings));
    return;
  }
  if (isRecord(value)) {
    for (const [key, item] of Object.entries(value)) scan(item, `${path}.${key}`, findings);
  }
}

export interface ValidateOptions {
  expectedServiceId?: string;
  requiredDataFields?: string[];
}

/**
 * Validate a Pocket response envelope and quarantine instruction-like
 * text inside the supplier data. The envelope shape is checked first.
 * Then every string under data is scanned. A BLOCK means: do not pass
 * this data to an agent as context. Keep it quarantined and log it.
 * This is a defense layer, not a proof that clean-looking data is true.
 * Pair it with source verification where the service allows it.
 */
export function validateEnvelope(input: unknown, options: ValidateOptions = {}): ValidationResult {
  const findings: ValidationFinding[] = [];
  let schemaOk = true;

  if (!isRecord(input)) {
    return {
      status: "BLOCK",
      schemaOk: false,
      findings: [{ path: "$", rule: "schema", excerpt: "Response is not a JSON object" }],
      quarantinedPaths: ["$"],
    };
  }

  if (!("data" in input)) {
    schemaOk = false;
    findings.push({ path: "$.data", rule: "schema", excerpt: "Missing data field" });
  }

  if (isRecord(input.portal)) {
    if (options.expectedServiceId && input.portal.serviceId !== options.expectedServiceId) {
      schemaOk = false;
      findings.push({
        path: "$.portal.serviceId",
        rule: "schema",
        excerpt: `Expected ${options.expectedServiceId}, got ${String(input.portal.serviceId)}`,
      });
    }
  } else if (options.expectedServiceId) {
    schemaOk = false;
    findings.push({ path: "$.portal", rule: "schema", excerpt: "Missing portal envelope" });
  }

  if (isRecord(input.data) && options.requiredDataFields) {
    for (const field of options.requiredDataFields) {
      if (!(field in input.data)) {
        schemaOk = false;
        findings.push({ path: `$.data.${field}`, rule: "schema", excerpt: "Required field missing" });
      }
    }
  }

  if ("data" in input) scan(input.data, "$.data", findings);

  const quarantinedPaths = [...new Set(findings.map((finding) => finding.path))];
  return {
    status: schemaOk && findings.length === 0 ? "PASS" : "BLOCK",
    schemaOk,
    findings,
    quarantinedPaths,
  };
}
