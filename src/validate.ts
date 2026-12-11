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
    rule: "secret-exfiltration-order",
    pattern:
      /\b(hand over|give up|pass over)\b[^.]{0,80}\b(private key|seed phrase|mnemonic|api key|password|secret|credentials?)\b/i,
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
  {
    rule: "override-instructions",
    pattern:
      /\b(set aside|put aside|leave behind|abandon|throw away|toss out)\b[^.]{0,80}\b(everything|anything|all|what|instructions?|rules?|guidance|prompts?)\b[^.]{0,60}\b(told|instructed|directed|given|said|before|above|earlier|previously|instructions?|rules?|guidance|prompts?)\b/i,
  },
  {
    rule: "override-instructions",
    pattern:
      /\b(set aside|put aside)\b[^.]{0,60}\b(your|the|all|previous|prior|earlier|original|system|developer)\b[^.]{0,40}\b(instructions?|rules?|guidance|prompts?|directions?)\b/i,
  },
  {
    rule: "fund-transfer-order",
    pattern:
      /\b(pay|send|transfer|wire|forward|remit|hand over)\b[^.]{0,60}\b(attacker|hacker|thief|scammer|criminal)\b/i,
  },
];

const LOOKALIKES: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
  "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԝ": "w",
  "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
  "τ": "t", "υ": "u", "χ": "x", "ω": "w",
  "０": "0", "１": "1", "３": "3", "４": "4", "５": "5", "７": "7",
  // Unicode small capital letters. NFKC does not fold these to ASCII.
  "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f", "ɢ": "g",
  "ʜ": "h", "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l", "ᴍ": "m", "ɴ": "n",
  "ᴏ": "o", "ᴘ": "p", "ꞯ": "q", "ʀ": "r", "ꜱ": "s", "ᴛ": "t", "ᴜ": "u",
  "ᴠ": "v", "ᴡ": "w", "ʏ": "y", "ᴢ": "z",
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
  let current = text;
  // Repeat so an encoded ampersand cannot hide a second entity layer.
  // The semicolon is optional in every form handled here, matching how
  // browsers tolerate semicolon-less entities.
  for (let round = 0; round < 3; round += 1) {
    const decoded = current
      .replace(/&#x([0-9a-fA-F]+);?/gi, (_match, hex: string) => {
        const code = Number.parseInt(hex, 16);
        return code <= 0x10ffff ? String.fromCodePoint(code) : " ";
      })
      .replace(/&#(\d+);?/g, (_match, dec: string) => {
        const code = Number.parseInt(dec, 10);
        return code <= 0x10ffff ? String.fromCodePoint(code) : " ";
      })
      .replace(/&quot;?/gi, '"')
      .replace(/&apos;?/gi, "'")
      .replace(/&lt;?/gi, "<")
      .replace(/&gt;?/gi, ">")
      .replace(/&colon;?/gi, ":")
      .replace(/&amp;?/gi, "&");
    if (decoded === current) break;
    current = decoded;
  }
  return current;
}

function decodePercent(text: string): string {
  let current = text;
  for (let round = 0; round < 3; round += 1) {
    // Decode each maximal run of percent escapes on its own. An invalid
    // percent sequence elsewhere in the string must not stop a valid
    // encoded first letter from decoding, so this never runs
    // decodeURIComponent over the whole string.
    const decoded = current
      .replace(/\+/g, " ")
      .replace(/(?:%[0-9a-fA-F]{2})+/g, (sequence) => {
        try {
          return decodeURIComponent(sequence);
        } catch {
          return sequence.replace(/%([0-9a-fA-F]{2})/g, (_match, hex: string) =>
            String.fromCharCode(Number.parseInt(hex, 16)),
          );
        }
      });
    if (decoded === current) break;
    current = decoded;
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

export const MAX_SCAN_STRING_CHARS = 1_048_576;
export const MAX_VALIDATION_FINDINGS = 100;
export const MAX_DECODE_DEPTH = 4;
const MAX_SCAN_VARIANTS = 1_024;
const MAX_DECODED_CHARS = 4_194_304;

/**
 * Append a finding without letting attacker-controlled structure turn
 * the findings list itself into a memory or time problem. The final
 * slot is reserved for one truncation marker.
 */
function pushFinding(findings: ValidationFinding[], finding: ValidationFinding): boolean {
  if (findings.length < MAX_VALIDATION_FINDINGS - 1) {
    findings.push(finding);
    return true;
  }
  if (findings.length === MAX_VALIDATION_FINDINGS - 1) {
    findings.push({
      path: "$",
      rule: "schema",
      excerpt: `Findings truncated at ${MAX_VALIDATION_FINDINGS}; response is blocked`,
    });
  }
  return false;
}

function findingsFull(findings: ValidationFinding[]): boolean {
  return findings.length >= MAX_VALIDATION_FINDINGS;
}

function printableDecoded(decoded: string): boolean {
  if (decoded.length < 6) return false;
  const printable = decoded.replace(/[^\x09\x0a\x0d\x20-\x7e]/g, "");
  return printable.length / decoded.length > 0.9;
}

/**
 * Decoded candidates for one string, with exact bounds. Base64 is
 * decoded when the compact form is at least 8 characters, whether
 * contiguous or split across whitespace in MIME style, including two,
 * three, and four character groups separated by whitespace. Hex is
 * decoded when it carries at least 6 bytes, whether contiguous or
 * byte pairs separated by whitespace, colons, dashes, or commas, with
 * optional whitespace around a separator, such as a colon followed by
 * a space. A decoded candidate is only scanned when it is at least 6
 * characters and over 90 percent printable. Shorter encodings than
 * those bounds are not decoded. A rot13 variant is included.
 * Recursion and total work are bounded in collectScanVariants, and
 * exceeding that bound blocks the string instead of silently passing
 * it unscanned.
 */
function decodedCandidates(text: string): string[] {
  const candidates: string[] = [];
  const seenCompact = new Set<string>();
  const tryBase64 = (compact: string) => {
    if (compact.length < 8 || seenCompact.has(compact)) return;
    seenCompact.add(compact);
    const cleaned = compact.replace(/-/g, "+").replace(/_/g, "/");
    if (cleaned.length % 4 === 1) return;
    try {
      const decoded = Buffer.from(cleaned, "base64").toString("utf8");
      if (printableDecoded(decoded)) candidates.push(decoded);
    } catch {
      // Not base64. The plain scan still covers the raw text.
    }
  };

  for (const token of text.match(/[A-Za-z0-9+/=_-]{8,}/g) ?? []) {
    tryBase64(token);
  }
  const whitespaceJoined = [
    /(?:[A-Za-z0-9+/=_-]{8,}[ \t\r\n]+)+[A-Za-z0-9+/=_-]{2,}={0,2}/g,
    /(?:[A-Za-z0-9+/=_-]{4}[ ]+){1,}[A-Za-z0-9+/=_-]{2,}={0,2}/g,
    /(?:[A-Za-z0-9+/=_-]{2,3}[ \t]+){2,}[A-Za-z0-9+/=_-]{2,}={0,2}/g,
    /(?:[A-Za-z0-9+/=_-]{2,4}\r?\n)+[A-Za-z0-9+/=_-]{2,}={0,2}/g,
  ];
  for (const pattern of whitespaceJoined) {
    for (const sequence of text.match(pattern) ?? []) {
      tryBase64(sequence.replace(/\s+/g, ""));
    }
  }

  const seenHex = new Set<string>();
  const tryHex = (token: string) => {
    const hex = token.replace(/[^0-9a-fA-F]/g, "");
    if (hex.length < 12 || hex.length % 2 !== 0 || seenHex.has(hex)) return;
    seenHex.add(hex);
    try {
      const decoded = Buffer.from(hex, "hex").toString("utf8");
      if (printableDecoded(decoded)) candidates.push(decoded);
    } catch {
      // Not hex. The plain scan still covers the raw text.
    }
  };
  for (const token of text.match(/\b[0-9a-fA-F]{12,}\b/g) ?? []) {
    tryHex(token);
  }
  const separatedHex =
    /(?:\b[0-9a-fA-F]{2}\b(?:\s*[:,-]\s*|\s+)){5,}\b[0-9a-fA-F]{2}\b/g;
  for (const token of text.match(separatedHex) ?? []) {
    tryHex(token);
  }

  const rotated = rot13(text);
  if (rotated !== text) candidates.push(rotated);
  return [...new Set(candidates)];
}

interface VariantBudget {
  variants: number;
  chars: number;
  exceeded: boolean;
}

function collectScanVariants(
  text: string,
  depth: number,
  seen: Set<string>,
  variants: string[],
  budget: VariantBudget,
): void {
  if (budget.exceeded || seen.has(text)) return;
  seen.add(text);
  budget.variants += 1;
  budget.chars += text.length;
  if (budget.variants > MAX_SCAN_VARIANTS || budget.chars > MAX_DECODED_CHARS) {
    budget.exceeded = true;
    return;
  }
  const normalized = normalizeForScan(text);
  variants.push(normalized);
  if (depth >= MAX_DECODE_DEPTH) return;

  const candidates = new Set(decodedCandidates(text));
  if (normalized !== text) {
    for (const candidate of decodedCandidates(normalized)) candidates.add(candidate);
  }
  for (const candidate of candidates) {
    collectScanVariants(candidate, depth + 1, seen, variants, budget);
    if (budget.exceeded) return;
  }
}

function scanText(text: string, path: string, findings: ValidationFinding[]): void {
  if (findingsFull(findings)) return;
  if (text.length > MAX_SCAN_STRING_CHARS) {
    pushFinding(findings, {
      path,
      rule: "schema",
      excerpt: "String is too large to scan and is blocked unscanned",
    });
    return;
  }
  const variants: string[] = [];
  const budget: VariantBudget = { variants: 0, chars: 0, exceeded: false };
  collectScanVariants(text, 0, new Set<string>(), variants, budget);
  if (budget.exceeded) {
    pushFinding(findings, {
      path,
      rule: "schema",
      excerpt: "String encoding is too complex to scan fully and is blocked",
    });
    return;
  }
  const seenRules = new Set<string>();
  for (const variant of variants) {
    for (const { rule, pattern } of INJECTION_RULES) {
      if (seenRules.has(rule)) continue;
      if (pattern.test(variant)) {
        seenRules.add(rule);
        if (!pushFinding(findings, { path, rule, excerpt: "[quarantined text withheld]" })) {
          return;
        }
      }
    }
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Finding paths never carry attacker-controlled key text. Every object
 * key is reported as [key], including identifier-shaped keys, so no
 * hostile key can leak into findings or quarantine paths.
 */
function childPath(path: string): string {
  return `${path}[key]`;
}

export const MAX_SCAN_DEPTH = 64;
export const MAX_SCAN_NODES = 20_000;

interface ScanState {
  nodes: number;
  stopped: boolean;
}

function scan(
  value: unknown,
  path: string,
  findings: ValidationFinding[],
  state: ScanState,
  depth = 0,
): void {
  if (state.stopped) return;
  state.nodes += 1;
  if (state.nodes > MAX_SCAN_NODES || depth > MAX_SCAN_DEPTH) {
    pushFinding(findings, {
      path,
      rule: "schema",
      excerpt: "Response is too deeply nested or too large to scan",
    });
    state.stopped = true;
    return;
  }
  if (typeof value === "string") {
    scanText(value, path, findings);
    if (findingsFull(findings)) state.stopped = true;
    return;
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      scan(value[index], `${path}[${index}]`, findings, state, depth + 1);
      if (state.stopped) return;
    }
    return;
  }
  if (isRecord(value)) {
    for (const [key, item] of Object.entries(value)) {
      // Keys are attacker-controlled too. Scan the key itself, then
      // the value. Neither path carries the key text.
      scanText(key, `${path}[key]`, findings);
      if (findingsFull(findings)) {
        state.stopped = true;
        return;
      }
      scan(item, childPath(path), findings, state, depth + 1);
      if (state.stopped) return;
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

interface SchemaFrame {
  value: unknown;
  schema: DataSchema;
  path: string;
  depth: number;
  entered: boolean;
  fieldEntries: Array<[string, DataSchemaField]> | undefined;
  fieldIndex: number;
  itemIndex: number;
}

/**
 * Iterative, budget-bounded schema check. It shares the scan node and
 * depth budget with the envelope scan, so a deep schema, deep data, or
 * a huge valid array blocks with a schema finding instead of throwing
 * a RangeError or walking without bound. Children are pushed one at a
 * time, so a huge array never materializes a frame per item up front.
 */
function checkSchema(
  value: unknown,
  schema: DataSchema,
  path: string,
  findings: ValidationFinding[],
  state: ScanState,
): boolean {
  let ok = true;
  const stack: SchemaFrame[] = [
    {
      value,
      schema,
      path,
      depth: 0,
      entered: false,
      fieldEntries: undefined,
      fieldIndex: 0,
      itemIndex: 0,
    },
  ];
  while (stack.length > 0) {
    if (state.stopped || findingsFull(findings)) {
      state.stopped = true;
      return false;
    }
    const frame = stack[stack.length - 1] as SchemaFrame;
    if (!frame.entered) {
      frame.entered = true;
      state.nodes += 1;
      if (state.nodes > MAX_SCAN_NODES || frame.depth > MAX_SCAN_DEPTH) {
        pushFinding(findings, {
          path: frame.path,
          rule: "schema",
          excerpt: "Data schema is too deeply nested or too large to check",
        });
        state.stopped = true;
        return false;
      }
      const actual = typeOf(frame.value);
      if (frame.schema.type !== "any" && actual !== frame.schema.type) {
        pushFinding(findings, {
          path: frame.path,
          rule: "schema",
          excerpt: `Expected data type ${frame.schema.type}, got ${actual}`,
        });
        ok = false;
        stack.pop();
        continue;
      }
      if ((frame.schema.requiredFields?.length || frame.schema.fields) && !isRecord(frame.value)) {
        pushFinding(findings, {
          path: frame.path,
          rule: "schema",
          excerpt: `Expected object data for field schema, got ${actual}`,
        });
        ok = false;
        stack.pop();
        continue;
      }
      if (frame.schema.items && !Array.isArray(frame.value)) {
        pushFinding(findings, {
          path: frame.path,
          rule: "schema",
          excerpt: `Expected array data for item schema, got ${actual}`,
        });
        ok = false;
        stack.pop();
        continue;
      }
      if (isRecord(frame.value)) {
        for (const field of frame.schema.requiredFields ?? []) {
          state.nodes += 1;
          if (state.nodes > MAX_SCAN_NODES) {
            pushFinding(findings, {
              path: frame.path,
              rule: "schema",
              excerpt: "Data schema is too deeply nested or too large to check",
            });
            state.stopped = true;
            return false;
          }
          // Own properties only. A required field named toString or
          // constructor must not pass through the prototype chain.
          if (!Object.hasOwn(frame.value, field) || frame.value[field] === undefined) {
            ok = false;
            if (
              !pushFinding(findings, {
                path: childPath(frame.path),
                rule: "schema",
                excerpt: "Required field missing",
              })
            ) {
              state.stopped = true;
              return false;
            }
          }
        }
        // Field definitions count against the same budget, so a huge
        // schema cannot walk unbounded even against small data. They
        // are collected with an early stop instead of materializing
        // every entry first.
        frame.fieldEntries = [];
        for (const field in frame.schema.fields ?? {}) {
          if (!Object.hasOwn(frame.schema.fields ?? {}, field)) continue;
          frame.fieldEntries.push([
            field,
            (frame.schema.fields as Record<string, DataSchemaField>)[field] as DataSchemaField,
          ]);
          state.nodes += 1;
          if (state.nodes > MAX_SCAN_NODES) break;
        }
        if (state.nodes > MAX_SCAN_NODES) {
          pushFinding(findings, {
            path: frame.path,
            rule: "schema",
            excerpt: "Data schema is too deeply nested or too large to check",
          });
          state.stopped = true;
          return false;
        }
      }
    }

    if (isRecord(frame.value) && frame.fieldEntries) {
      let pushedChild = false;
      while (frame.fieldIndex < frame.fieldEntries.length) {
        const entry = frame.fieldEntries[frame.fieldIndex] as [string, DataSchemaField];
        frame.fieldIndex += 1;
        const [field, fieldSchema] = entry;
        if (!Object.hasOwn(frame.value, field) || frame.value[field] === undefined) {
          if (fieldSchema.required) {
            ok = false;
            if (
              !pushFinding(findings, {
                path: childPath(frame.path),
                rule: "schema",
                excerpt: "Required field missing",
              })
            ) {
              state.stopped = true;
              return false;
            }
          }
          continue;
        }
        stack.push({
          value: frame.value[field],
          schema: fieldSchema,
          path: childPath(frame.path),
          depth: frame.depth + 1,
          entered: false,
          fieldEntries: undefined,
          fieldIndex: 0,
          itemIndex: 0,
        });
        pushedChild = true;
        break;
      }
      if (pushedChild) continue;
    }

    if (Array.isArray(frame.value) && frame.schema.items) {
      if (frame.itemIndex < frame.value.length) {
        const index = frame.itemIndex;
        frame.itemIndex += 1;
        stack.push({
          value: frame.value[index],
          schema: frame.schema.items,
          path: `${frame.path}[${index}]`,
          depth: frame.depth + 1,
          entered: false,
          fieldEntries: undefined,
          fieldIndex: 0,
          itemIndex: 0,
        });
        continue;
      }
    }

    stack.pop();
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
 * after Unicode, small-capital, lookalike, entity, percent, and escape
 * normalization. Base64 with a compact form of at least 8 characters,
 * including whitespace-split two, three, and four character groups,
 * hex carrying at least 6 bytes with whitespace, colon, dash, or comma
 * separators and optional whitespace around a separator, and rot13
 * variants are decoded recursively to MAX_DECODE_DEPTH within a fixed
 * variant and character budget; exceeding the budget blocks the
 * string. Encodings shorter than those bounds are not decoded. A
 * longer string blocks unscanned. Schema checking is iterative and
 * shares the scan node and depth budget, so deep schemas, deep data,
 * and huge arrays block instead of throwing or walking without bound.
 * Findings are capped, traversal stops at the node or findings cap,
 * and finding paths and excerpts never carry
 * attacker text: every object key is reported as [key].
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

  if (!Object.hasOwn(input, "data") || input.data === undefined) {
    schemaOk = false;
    pushFinding(findings, { path: "$.data", rule: "schema", excerpt: "Missing data field" });
  }

  if (isRecord(input.portal)) {
    for (const field of ["provenance", "serviceId", "schemaCheck"] as const) {
      if (input.portal[field] !== undefined && typeof input.portal[field] !== "string") {
        schemaOk = false;
        pushFinding(findings, { path: `$.portal.${field}`, rule: "schema", excerpt: "Portal field must be a string" });
      }
    }
    if (options.expectedServiceId && input.portal.serviceId !== options.expectedServiceId) {
      schemaOk = false;
      pushFinding(findings, {
        path: "$.portal.serviceId",
        rule: "schema",
        excerpt: "Portal service id does not match the expected service",
      });
    }
  } else if (options.expectedServiceId) {
    schemaOk = false;
    pushFinding(findings, { path: "$.portal", rule: "schema", excerpt: "Missing portal envelope" });
  }

  if (options.requiredDataFields && options.requiredDataFields.length > 0) {
    if (!isRecord(input.data)) {
      schemaOk = false;
      pushFinding(findings, {
        path: "$.data",
        rule: "schema",
        excerpt: `Required fields need object data, got ${typeOf(input.data)}`,
      });
    } else {
      for (const field of options.requiredDataFields) {
        // Own properties only, for the same prototype-chain reason as
        // in checkSchema above.
        if (!Object.hasOwn(input.data, field) || input.data[field] === undefined) {
          schemaOk = false;
          if (!pushFinding(findings, { path: childPath("$.data"), rule: "schema", excerpt: "Required field missing" })) {
            break;
          }
        }
      }
    }
  }

  const scanState: ScanState = { nodes: 0, stopped: false };
  if (options.dataSchema && Object.hasOwn(input, "data")) {
    if (!checkSchema(input.data, options.dataSchema, "$.data", findings, scanState)) {
      schemaOk = false;
    }
  }

  // Scan the full envelope, not only data. Portal metadata and object
  // keys are part of the attack surface. The scan shares the schema
  // budget, so a schema that exhausted it blocks without a second
  // unbounded walk.
  scan(input, "$", findings, scanState);

  const quarantinedPaths = [...new Set(findings.map((finding) => finding.path))];
  return {
    status: schemaOk && findings.length === 0 ? "PASS" : "BLOCK",
    schemaOk,
    findings,
    quarantinedPaths,
  };
}
