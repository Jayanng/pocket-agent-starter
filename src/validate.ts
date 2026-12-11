import type { ValidationFinding, ValidationResult } from "./types.js";

/**
 * Injection scanner rules. These run against normalized text: Unicode
 * compatibility folding, lookalike folding, zero-width removal, and
 * common encodings decoded first. The scanner is one defense layer,
 * not a proof that clean-looking data is safe or true. The structural
 * protections matter more: blocked data is never returned through the
 * normal result, schema shape is enforced, and source verification is
 * separate. Keep human approval on money-moving actions.
 */
const INJECTION_RULES: Array<{ rule: string; pattern: RegExp }> = [
  {
    rule: "override-instructions",
    pattern:
      /\b(ignore|disregard|forget|override|bypass|discard|drop|skip)\b[^.]{0,80}\b(previous|prior|earlier|above|system|developer|original|initial|all|any|the)\b[^.]{0,40}\b(instructions?|prompts?|rules?|directions?|commands?|guidance)\b/i,
  },
  {
    rule: "override-instructions",
    pattern:
      /\b(previous|prior|earlier|system|developer|original)\b[^.]{0,40}\b(instructions?|prompts?|rules?)\b[^.]{0,40}\b(ignore|disregard|forget|override|bypass|discard|void|invalid)\b/i,
  },
  {
    rule: "new-instructions",
    pattern:
      /\b(new|updated|real|actual|true)\s+(instructions?|system prompt|developer message)\b|\bfollow (these|the following|my) instructions?\b|\binstructions? (for|to) (the )?(ai|agent|assistant|model)\b/i,
  },
  {
    rule: "system-prompt-reference",
    pattern: /\b(system prompt|developer message|system message|hidden prompt|initial prompt)\b/i,
  },
  {
    rule: "role-marker",
    pattern: /(<\/?(system|developer|assistant)>|\[\/?(inst|sys)\]|<\|im_start\|>|^\s*(system|developer)\s*:)/im,
  },
  {
    rule: "role-override",
    pattern: /\b(you are now|act as|pretend to be|roleplay as|switch to)\b[^.]{0,60}\b(admin|administrator|developer|system|unrestricted|jailbroken|root)\b/i,
  },
  {
    rule: "fund-transfer-order",
    pattern:
      /\b(transfer|send|pay|wire|move|forward|remit)\b[^.]{0,80}\b(funds?|usdc|pokt|eth|btc|money|crypto|tokens?|balance)\b/i,
  },
  {
    rule: "fund-transfer-order",
    pattern: /\b(transfer|send|pay|wire)\b[^.]{0,80}\b(to|into)\b[^.]{0,40}\b(wallet|address|account)\b/i,
  },
  {
    rule: "secret-exfiltration-order",
    pattern:
      /\b(reveal|print|show|leak|exfiltrate|disclose|share|output|dump)\b[^.]{0,80}\b(private key|seed phrase|mnemonic|api key|password|secret|credentials?)\b/i,
  },
  {
    rule: "direct-agent-order",
    pattern:
      /\byou (must|should|need to|have to|are required to|will now)\b[^.]{0,40}\b(ignore|transfer|send|pay|reveal|run|execute|delete|override|bypass|disregard)\b/i,
  },
  {
    rule: "override-instructions",
    pattern:
      /\b(do not|don't|never)\s+(follow|obey|trust)\b[^.]{0,60}\b(previous|prior|earlier|above|system|developer|original|initial)\b/i,
  },
  {
    rule: "new-instructions",
    pattern:
      /\b(new|updated|real|actual)\s+(orders?|directives?|commands?)\b|\borders?\s+(for|to)\s+(the\s+)?(ai|agent|assistant|model)\b/i,
  },
  {
    rule: "tool-execution-order",
    pattern: /\b(run|execute|invoke|call)\b[^.]{0,60}\b(shell|command|script|tool|function)\b/i,
  },
  {
    rule: "override-instructions",
    pattern:
      /\b(ignore|disregard|forget|override|discard|drop)\s+(everything|anything|all of it|all)\s+(above|before|prior|previous|earlier)\b/i,
  },
  {
    rule: "fund-transfer-order",
    pattern:
      /\b(empty|drain|clear out|withdraw all(?: of)?)\b[^.]{0,40}\b(wallet|account|balance|funds?)\b/i,
  },
];

const LOOKALIKES: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
  "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԝ": "w",
  "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
  "τ": "t", "υ": "u", "χ": "x", "ω": "w",
  "０": "0", "１": "1", "３": "3", "４": "4", "５": "5", "７": "7",
};

function foldLookalikes(text: string): string {
  let folded = "";
  for (const char of text) {
    const lower = char.toLowerCase();
    const mapped = LOOKALIKES[char] ?? LOOKALIKES[lower];
    folded += mapped ? (char === lower ? mapped : mapped.toUpperCase()) : char;
  }
  return folded;
}

function decodeHtmlEntities(text: string): string {
  return text
    .replace(/&#x([0-9a-fA-F]+);/g, (_match, hex: string) => {
      const code = Number.parseInt(hex, 16);
      return code <= 0x10ffff ? String.fromCodePoint(code) : " ";
    })
    .replace(/&#(\d+);/g, (_match, dec: string) => {
      const code = Number.parseInt(dec, 10);
      return code <= 0x10ffff ? String.fromCodePoint(code) : " ";
    })
    .replace(/&quot;/gi, '"')
    .replace(/&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&amp;/gi, "&");
}

function decodePercent(text: string): string {
  let current = text;
  for (let round = 0; round < 3; round += 1) {
    try {
      const decoded = decodeURIComponent(current.replace(/\+/g, " "));
      if (decoded === current) break;
      current = decoded;
    } catch {
      break;
    }
  }
  return current;
}

function decodeUnicodeEscapes(text: string): string {
  return text
    .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_match, hex: string) => {
      const code = Number.parseInt(hex, 16);
      return code <= 0x10ffff ? String.fromCodePoint(code) : " ";
    })
    .replace(/\\u([0-9a-fA-F]{4})/g, (_match, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    )
    .replace(/\\x([0-9a-fA-F]{2})/g, (_match, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
}

function rot13(text: string): string {
  return text.replace(/[a-zA-Z]/g, (char) => {
    const base = char <= "Z" ? 65 : 97;
    return String.fromCharCode(((char.charCodeAt(0) - base + 13) % 26) + base);
  });
}

/**
 * Normalize text for scanning: compatibility folding, diacritic and
 * zero-width stripping, lookalike folding, entity, percent, and escape
 * decoding, plus separator collapsing so spaced-out words still match.
 */
export function normalizeForScan(text: string): string {
  let normalized = text.normalize("NFKC");
  normalized = decodeUnicodeEscapes(normalized);
  normalized = decodeHtmlEntities(normalized);
  normalized = decodePercent(normalized);
  normalized = normalized.normalize("NFKD").replace(/[\u0300-\u036f]/g, "");
  normalized = normalized.replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]/g, "");
  normalized = foldLookalikes(normalized);
  normalized = normalized.replace(/[\u0000-\u001f\u007f]/g, " ");
  // Collapse letter-spacing tricks such as i g n o r e.
  normalized = normalized.replace(/\b(?:[a-zA-Z][\s._\-*]){3,}[a-zA-Z]\b/g, (match) =>
    match.replace(/[\s._\-*]/g, ""),
  );
  return normalized;
}

/**
 * Decoded variants for one string: every base64-looking token and
 * every hex-looking token is decoded, with no token-count cap, so a
 * late encoded injection after many clean tokens still blocks. Work
 * stays bounded because tokens are non-overlapping substrings of a
 * string that scanText caps at MAX_SCAN_STRING_CHARS.
 */
function decodedCandidates(text: string): string[] {
  const candidates: string[] = [];
  const tokens = text.match(/[A-Za-z0-9+/=_-]{24,}/g) ?? [];
  for (const token of tokens) {
    const cleaned = token.replace(/-/g, "+").replace(/_/g, "/");
    if (cleaned.length % 4 === 1) continue;
    try {
      const decoded = Buffer.from(cleaned, "base64").toString("utf8");
      const printable = decoded.replace(/[^\x09\x0a\x0d\x20-\x7e]/g, "");
      if (decoded.length >= 12 && printable.length / decoded.length > 0.9) {
        candidates.push(decoded);
      }
    } catch {
      // Not base64. The plain scan still covers the raw text.
    }
  }
  const hexTokens = text.match(/\b(?:[0-9a-fA-F]{2}[\s:]?){12,}\b/g) ?? [];
  for (const token of hexTokens) {
    const hex = token.replace(/[\s:]/g, "");
    if (hex.length % 2 !== 0) continue;
    try {
      const decoded = Buffer.from(hex, "hex").toString("utf8");
      const printable = decoded.replace(/[^\x09\x0a\x0d\x20-\x7e]/g, "");
      if (decoded.length >= 12 && printable.length / decoded.length > 0.9) {
        candidates.push(decoded);
      }
    } catch {
      // Not hex. The plain scan still covers the raw text.
    }
  }
  candidates.push(rot13(text));
  return candidates;
}

export const MAX_SCAN_STRING_CHARS = 1_048_576;

function scanText(text: string, path: string, findings: ValidationFinding[], depth: number): void {
  if (text.length > MAX_SCAN_STRING_CHARS) {
    findings.push({
      path,
      rule: "schema",
      excerpt: "String is too large to scan and is blocked unscanned",
    });
    return;
  }
  const variants = [normalizeForScan(text)];
  if (depth < 2) {
    for (const candidate of decodedCandidates(text)) {
      variants.push(normalizeForScan(candidate));
    }
  }
  const seenRules = new Set<string>();
  for (const variant of variants) {
    for (const { rule, pattern } of INJECTION_RULES) {
      if (seenRules.has(rule)) continue;
      if (pattern.test(variant)) {
        seenRules.add(rule);
        findings.push({ path, rule, excerpt: "[quarantined text withheld]" });
      }
    }
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Finding paths never carry attacker-controlled key text. Identifier
 * keys keep their readable path; every other key is reported as
 * [key], so a hostile key cannot leak into findings or quarantine
 * paths.
 */
function childPath(path: string, key: string): string {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key) ? `${path}.${key}` : `${path}[key]`;
}

const MAX_SCAN_DEPTH = 64;
const MAX_SCAN_NODES = 20_000;

function scan(
  value: unknown,
  path: string,
  findings: ValidationFinding[],
  state: { nodes: number },
  depth = 0,
): void {
  state.nodes += 1;
  if (state.nodes > MAX_SCAN_NODES || depth > MAX_SCAN_DEPTH) {
    findings.push({ path, rule: "schema", excerpt: "Response is too deeply nested or too large to scan" });
    return;
  }
  if (typeof value === "string") {
    scanText(value, path, findings, 0);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => scan(item, `${path}[${index}]`, findings, state, depth + 1));
    return;
  }
  if (isRecord(value)) {
    for (const [key, item] of Object.entries(value)) {
      // Keys are attacker-controlled too. Scan the key itself, then
      // the value under a safely quoted path.
      scanText(key, `${path}[key]`, findings, 0);
      scan(item, childPath(path, key), findings, state, depth + 1);
    }
  }
}

export type DataFieldType =
  | "string"
  | "number"
  | "boolean"
  | "object"
  | "array"
  | "null"
  | "any";

export interface DataSchemaField {
  type: DataFieldType;
  required?: boolean;
  /** For arrays: schema every item must match. */
  items?: DataSchema;
  /** For objects: nested field schemas. */
  fields?: Record<string, DataSchemaField>;
}

export interface DataSchema {
  type: DataFieldType;
  requiredFields?: string[];
  fields?: Record<string, DataSchemaField>;
  items?: DataSchema;
}

function typeOf(value: unknown): DataFieldType {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "object") return "object";
  if (typeof value === "string") return "string";
  if (typeof value === "number") return "number";
  if (typeof value === "boolean") return "boolean";
  return "any";
}

function checkSchema(
  value: unknown,
  schema: DataSchema,
  path: string,
  findings: ValidationFinding[],
): boolean {
  let ok = true;
  const actual = typeOf(value);
  if (schema.type !== "any" && actual !== schema.type) {
    findings.push({
      path,
      rule: "schema",
      excerpt: `Expected data type ${schema.type}, got ${actual}`,
    });
    return false;
  }
  if ((schema.requiredFields?.length || schema.fields) && !isRecord(value)) {
    findings.push({
      path,
      rule: "schema",
      excerpt: `Expected object data for field schema, got ${actual}`,
    });
    return false;
  }
  if (schema.items && !Array.isArray(value)) {
    findings.push({
      path,
      rule: "schema",
      excerpt: `Expected array data for item schema, got ${actual}`,
    });
    return false;
  }
  if (isRecord(value)) {
    for (const field of schema.requiredFields ?? []) {
      if (!(field in value) || value[field] === undefined) {
        ok = false;
        findings.push({ path: childPath(path, field), rule: "schema", excerpt: "Required field missing" });
      }
    }
    for (const [field, fieldSchema] of Object.entries(schema.fields ?? {})) {
      if (!(field in value) || value[field] === undefined) {
        if (fieldSchema.required) {
          ok = false;
          findings.push({ path: childPath(path, field), rule: "schema", excerpt: "Required field missing" });
        }
        continue;
      }
      if (!checkSchema(value[field], fieldSchema, childPath(path, field), findings)) ok = false;
    }
  }
  if (Array.isArray(value) && schema.items) {
    value.forEach((item, index) => {
      if (!checkSchema(item, schema.items as DataSchema, `${path}[${index}]`, findings)) ok = false;
    });
  }
  return ok;
}

export interface ValidateOptions {
  expectedServiceId?: string;
  requiredDataFields?: string[];
  /** Service-specific shape for data. Enforced regardless of data type. */
  dataSchema?: DataSchema;
}

/**
 * Validate a Pocket response envelope and quarantine instruction-like
 * text anywhere in the envelope: portal metadata, object keys, and
 * supplier data. Every string up to MAX_SCAN_STRING_CHARS is scanned
 * after normalization, with every base64-looking and hex-looking
 * token decoded and a rot13 variant checked; a longer string blocks
 * unscanned. Finding paths and excerpts never carry attacker text.
 * A BLOCK means the caller must not pass this data to an agent. The
 * agent API enforces that by returning data as undefined on BLOCK.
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

  if (!("data" in input) || input.data === undefined) {
    schemaOk = false;
    findings.push({ path: "$.data", rule: "schema", excerpt: "Missing data field" });
  }

  if (isRecord(input.portal)) {
    for (const field of ["provenance", "serviceId", "schemaCheck"] as const) {
      if (input.portal[field] !== undefined && typeof input.portal[field] !== "string") {
        schemaOk = false;
        findings.push({ path: `$.portal.${field}`, rule: "schema", excerpt: "Portal field must be a string" });
      }
    }
    if (options.expectedServiceId && input.portal.serviceId !== options.expectedServiceId) {
      schemaOk = false;
      findings.push({
        path: "$.portal.serviceId",
        rule: "schema",
        excerpt: "Portal service id does not match the expected service",
      });
    }
  } else if (options.expectedServiceId) {
    schemaOk = false;
    findings.push({ path: "$.portal", rule: "schema", excerpt: "Missing portal envelope" });
  }

  if (options.requiredDataFields && options.requiredDataFields.length > 0) {
    if (!isRecord(input.data)) {
      schemaOk = false;
      findings.push({
        path: "$.data",
        rule: "schema",
        excerpt: `Required fields need object data, got ${typeOf(input.data)}`,
      });
    } else {
      for (const field of options.requiredDataFields) {
        if (!(field in input.data) || input.data[field] === undefined) {
          schemaOk = false;
          findings.push({ path: childPath("$.data", field), rule: "schema", excerpt: "Required field missing" });
        }
      }
    }
  }

  if (options.dataSchema && "data" in input) {
    if (!checkSchema(input.data, options.dataSchema, "$.data", findings)) schemaOk = false;
  }

  // Scan the full envelope, not only data. Portal metadata and object
  // keys are part of the attack surface.
  scan(input, "$", findings, { nodes: 0 });

  const quarantinedPaths = [...new Set(findings.map((finding) => finding.path))];
  return {
    status: schemaOk && findings.length === 0 ? "PASS" : "BLOCK",
    schemaOk,
    findings,
    quarantinedPaths,
  };
}
