import { resolveHttpLimits, type HttpLimits } from "./http.js";
import { PocketMcpClient } from "./mcp.js";
import { ReceiptLog, newReceiptId } from "./receipts.js";
import { SpendCap, SpendCapError, type Reservation } from "./spend.js";
import { validateEnvelope, type DataSchema } from "./validate.js";
import {
  createLiveFetch,
  decodePaymentResponse,
  fetchPaymentTerms,
  paymentResponseProvesSettlement,
  type LiveFetchHandle,
} from "./x402.js";
import type {
  AuthorizedQuote,
  PaymentTerm,
  PaymentTerms,
  Receipt,
  SettlementOutcome,
  ValidationResult,
  VerificationItem,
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
 * replayed as another call. The binding is snapshotted and compared
 * before any price-check fetch. The body is canonicalized exactly as
 * sent on the wire, through JSON serialization and parsing, and
 * values JSON cannot represent exactly are refused. Header names
 * compare case-insensitively, duplicate case-variant header names
 * are refused, and payment headers are ignored here because they are
 * stripped before any request. Omitting headers binds to a call with
 * no caller-supplied headers.
 *
 * Auto Content-Type behavior, exactly: when a body is present and
 * the caller supplied no Content-Type header under any casing, the
 * wire request for the price check and for a live call gains
 * "Content-Type: application/json". That auto header is added only
 * to the wire request. It is not a caller-supplied header and it is
 * not part of captured-binding comparison, so a binding must list
 * the caller-supplied headers as supplied, without the auto header,
 * to match a call that omitted Content-Type. When the caller does
 * supply Content-Type under any casing, that exact caller header is
 * sent and is part of binding comparison, and no auto header is
 * added. When no body is present, no auto header is added.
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

const PRIVATE_KEY_PATTERN = /^0x[0-9a-fA-F]{64}$/;
const KEY_SHAPED_PATTERN = /0[xX][0-9a-fA-F]{64}/g;
const BARE_KEY_SHAPED_PATTERN = /\b[0-9a-fA-F]{64}\b/g;
const EVM_ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
const HEADER_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const METHOD_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const PAYMENT_HEADER_NAMES = new Set([
  "payment-signature",
  "payment-required",
  "payment-response",
  "x-payment",
  "x-payment-signature",
  "x-payment-required",
  "x-payment-response",
]);

const MAX_SNAPSHOT_DEPTH = 64;
const MAX_SNAPSHOT_NODES = 20_000;
const MAX_SNAPSHOT_STRING_CHARS = 1_048_576;
const MAX_BODY_SERIALIZED_CHARS = 1_048_576;
const MAX_HEADERS = 100;
const MAX_HEADER_VALUE_CHARS = 8_192;
const MAX_REQUIRED_DATA_FIELDS = 100;
const MAX_VERIFICATION_ITEMS = 50;
const MAX_VERIFICATION_SOURCE_CHARS = 512;
const MAX_VERIFICATION_NOTE_CHARS = 2_048;
const MAX_VERIFICATION_DOI_CHARS = 512;
const MAX_VERIFICATION_TITLE_CHARS = 4_096;

/**
 * Total record check. Array.isArray throws on a revoked proxy, so
 * the check itself is guarded: a revoked proxy is simply not a
 * record, and every snapshot entry point then refuses it with its
 * fixed message (and, for a buy, its terminal receipt) instead of
 * leaking a raw TypeError.
 */
function isRecord(value: unknown): value is Record<string, unknown> {
  try {
    return typeof value === "object" && value !== null && !Array.isArray(value);
  } catch {
    return false;
  }
}

function safeInstanceOf(value: unknown, ctor: abstract new (...args: never[]) => unknown): boolean {
  try {
    return value instanceof ctor;
  } catch {
    return false;
  }
}

/**
 * Redact an exact private key, the same key without its 0x prefix,
 * and any key-shaped 64-hex value from text that may reach an error
 * message or a receipt note. Transaction hashes are also 64-hex and
 * are redacted in free text for the same reason; structured payment
 * response fields are not free text and are handled separately.
 */
function redactSecrets(text: string, privateKey?: string): string {
  let redacted = text;
  if (privateKey) {
    // Case-insensitive: the same key in uppercase, mixed case, bare,
    // or 0X form is still the key and is redacted the same way.
    const escapeRegExp = (value: string) =>
      value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    redacted = redacted.replace(
      new RegExp(escapeRegExp(privateKey), "gi"),
      "[redacted]",
    );
    const bare = privateKey.startsWith("0x") ? privateKey.slice(2) : privateKey;
    if (bare.length > 0) {
      redacted = redacted.replace(new RegExp(escapeRegExp(bare), "gi"), "[redacted]");
    }
  }
  return redacted
    .replace(KEY_SHAPED_PATTERN, "[redacted]")
    .replace(BARE_KEY_SHAPED_PATTERN, "[redacted]");
}

function boundedRedactedText(
  text: string,
  maxChars: number,
  privateKey?: string,
): string {
  const clean = redactSecrets(text, privateKey).replace(
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g,
    " ",
  );
  return clean.length > maxChars ? clean.slice(0, maxChars) : clean;
}

/**
 * Extract an error message without trusting it: a throwing message
 * getter, a non-Error throw, an embedded private key, and an
 * unbounded server-supplied string all become a bounded redacted
 * message. Receipt notes do not use this; they are fixed text with
 * no server or error interpolation.
 */
function safeErrorMessage(error: unknown, privateKey?: string): string {
  let message: string;
  try {
    if (error instanceof Error) {
      const candidate: unknown = error.message;
      message = typeof candidate === "string" ? candidate : "Operation failed";
    } else if (typeof error === "string") {
      message = error;
    } else {
      message = "Operation failed";
    }
  } catch {
    message = "Operation failed";
  }
  const bounded = boundedRedactedText(message, 500, privateKey).trim();
  return bounded.length > 0 ? bounded : "Operation failed";
}

function sanitizedError(error: unknown, privateKey?: string): Error {
  return new Error(safeErrorMessage(error, privateKey));
}

interface ReadResult {
  value: unknown;
  threw: boolean;
}

/** Read one property exactly once, converting a throw into a flag. */
function readOnce(record: Record<string, unknown>, field: string): ReadResult {
  try {
    return { value: record[field], threw: false };
  } catch {
    return { value: undefined, threw: true };
  }
}

interface PlainSnapshotOptions {
  allowUndefined: boolean;
  allowNonFiniteNumber: boolean;
  /**
   * Aggregate serialized-character budget, charged as each string,
   * key, and structural character is encountered during the walk,
   * before the clone or any serialization is materialized. A body
   * of thirty 1M-character strings is refused after the second
   * string crosses the budget, not after all thirty are cloned and
   * stringified. The charge equals the exact JSON serialized
   * length, so a value inside the budget is never refused by it.
   */
  maxTotalChars?: number;
}

/**
 * Exact JSON-escaped length of a string body, counting only until
 * the limit is crossed so an oversized string is refused without
 * scanning all of it.
 */
function jsonEscapedLength(value: string, limit: number): number {
  let length = 0;
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code === 0x22 || code === 0x5c) length += 2;
    else if (code < 0x20) {
      length +=
        code === 0x08 || code === 0x09 || code === 0x0a || code === 0x0c || code === 0x0d
          ? 2
          : 6;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = index + 1 < value.length ? value.charCodeAt(index + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        length += 2;
        index += 1;
      } else {
        length += 6;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) length += 6;
    else length += 1;
    if (length > limit) return length;
  }
  return length;
}

/**
 * Deep-snapshot a plain JSON-like value into plain locals, reading
 * every nested property exactly once. Only plain objects, dense
 * arrays with no extra, sparse, symbol, or non-enumerable
 * properties, strings, booleans, null, and numbers are accepted.
 * Circular references, class instances, Date, Map, Set, functions,
 * symbols, BigInt, excessive depth, excessive node count, and
 * oversized strings are refused. Depth is bounded before recursion
 * can grow without limit, so a deep value is a clean refusal rather
 * than a stack overflow. Object clones are built with
 * defineProperty, so an own __proto__ key is carried as data,
 * exactly as JSON carries it, instead of being dropped into the
 * clone prototype. When maxTotalChars is set, the aggregate
 * serialized size is charged during the walk and crossing it
 * refuses before the rest of the value is read or cloned.
 */
function snapshotPlainValue(
  value: unknown,
  options: PlainSnapshotOptions,
): { ok: true; value: unknown } | { ok: false } {
  let nodes = 0;
  let totalChars = 0;
  const charge = (chars: number): boolean => {
    if (options.maxTotalChars === undefined) return true;
    totalChars += chars;
    return totalChars <= options.maxTotalChars;
  };
  const chargeString = (text: string, extra: number): boolean => {
    if (options.maxTotalChars === undefined) return true;
    const remaining = options.maxTotalChars - totalChars - extra;
    if (remaining < 0) return false;
    return charge(jsonEscapedLength(text, remaining) + extra);
  };
  const path = new Set<object>();
  const visit = (item: unknown, depth: number): { ok: true; value: unknown } | { ok: false } => {
    nodes += 1;
    if (nodes > MAX_SNAPSHOT_NODES || depth > MAX_SNAPSHOT_DEPTH) return { ok: false };
    if (item === null || typeof item === "boolean") {
      return charge(item === false ? 5 : 4) ? { ok: true, value: item } : { ok: false };
    }
    if (typeof item === "string") {
      if (item.length > MAX_SNAPSHOT_STRING_CHARS) return { ok: false };
      return chargeString(item, 2) ? { ok: true, value: item } : { ok: false };
    }
    if (typeof item === "number") {
      if (!options.allowNonFiniteNumber && !Number.isFinite(item)) return { ok: false };
      return charge(String(item).length) ? { ok: true, value: item } : { ok: false };
    }
    if (item === undefined) {
      if (!options.allowUndefined) return { ok: false };
      return charge(4) ? { ok: true, value: undefined } : { ok: false };
    }
    if (Array.isArray(item)) {
      if (path.has(item)) return { ok: false };
      let length: number;
      let keys: string[];
      let names: string[];
      let symbols: symbol[];
      try {
        length = item.length;
        keys = Object.keys(item);
        names = Object.getOwnPropertyNames(item);
        symbols = Object.getOwnPropertySymbols(item);
      } catch {
        return { ok: false };
      }
      if (
        !Number.isSafeInteger(length) ||
        length < 0 ||
        symbols.length > 0 ||
        keys.length !== length ||
        names.length !== length + 1
      ) {
        return { ok: false };
      }
      if (nodes + length > MAX_SNAPSHOT_NODES) return { ok: false };
      if (!charge(2 + Math.max(0, length - 1))) return { ok: false };
      path.add(item);
      try {
        const clone: unknown[] = new Array<unknown>(length);
        for (let index = 0; index < length; index += 1) {
          let child: unknown;
          try {
            child = item[index];
          } catch {
            return { ok: false };
          }
          const childSnapshot = visit(child, depth + 1);
          if (!childSnapshot.ok) return { ok: false };
          clone[index] = childSnapshot.value;
        }
        return { ok: true, value: clone };
      } finally {
        path.delete(item);
      }
    }
    if (isRecord(item)) {
      if (path.has(item)) return { ok: false };
      let prototype: unknown;
      let keys: string[];
      let names: string[];
      let symbols: symbol[];
      try {
        prototype = Object.getPrototypeOf(item);
        keys = Object.keys(item);
        names = Object.getOwnPropertyNames(item);
        symbols = Object.getOwnPropertySymbols(item);
      } catch {
        return { ok: false };
      }
      if (
        (prototype !== Object.prototype && prototype !== null) ||
        symbols.length > 0 ||
        names.length !== keys.length
      ) {
        return { ok: false };
      }
      if (nodes + keys.length > MAX_SNAPSHOT_NODES) return { ok: false };
      if (!charge(2 + Math.max(0, keys.length - 1))) return { ok: false };
      path.add(item);
      try {
        const clone: Record<string, unknown> = {};
        for (const key of keys) {
          if (key.length > MAX_SNAPSHOT_STRING_CHARS) return { ok: false };
          if (!chargeString(key, 3)) return { ok: false };
          let child: unknown;
          try {
            child = item[key];
          } catch {
            return { ok: false };
          }
          const childSnapshot = visit(child, depth + 1);
          if (!childSnapshot.ok) return { ok: false };
          Object.defineProperty(clone, key, {
            value: childSnapshot.value,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
        return { ok: true, value: clone };
      } finally {
        path.delete(item);
      }
    }
    return { ok: false };
  };
  try {
    return visit(value, 0);
  } catch {
    return { ok: false };
  }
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

interface BodySnapshot {
  present: boolean;
  serialized: string | undefined;
  canonical: string;
}

/**
 * Snapshot a request or binding body once. The serialized string is
 * the exact body sent on the wire for both the price check and a
 * live call. The canonical string is the stable form used only for
 * captured-binding comparison. An omitted body stays distinct from
 * a null body.
 */
function snapshotBody(value: unknown): BodySnapshot | null {
  if (value === undefined) {
    return { present: false, serialized: undefined, canonical: "undefined" };
  }
  const clone = snapshotPlainValue(value, {
    allowUndefined: false,
    allowNonFiniteNumber: false,
    // Aggregate serialized size is charged during the snapshot
    // walk, so an oversized body is refused before the clone or
    // the serialized string is fully materialized.
    maxTotalChars: MAX_BODY_SERIALIZED_CHARS,
  });
  if (!clone.ok) return null;
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(clone.value) as string | undefined;
  } catch {
    return null;
  }
  if (serialized === undefined || serialized.length > MAX_BODY_SERIALIZED_CHARS) {
    return null;
  }
  let canonical: string;
  try {
    canonical = stableStringify(JSON.parse(serialized) as unknown);
  } catch {
    return null;
  }
  return { present: true, serialized, canonical };
}

interface HeadersSnapshot {
  callerHeaders: Record<string, string>;
  canonical: string;
  /**
   * Every raw header name and string value exactly as supplied,
   * including payment headers that are stripped from callerHeaders.
   * The live key leak check scans these raw entries, so a key hidden
   * in a stripped payment header is refused even though that header
   * would never be transmitted.
   */
  rawEntries: string[];
}

/**
 * Snapshot caller headers once. Payment headers are stripped and
 * ignored for binding, but their raw names and string values are
 * retained in rawEntries for the live key leak check. Remaining
 * names must be valid header names of at most 256 characters,
 * values must be bounded strings, duplicate case-variant names are
 * refused, and symbol or non-enumerable properties are refused so
 * nothing hidden can reach the wire or escape binding comparison.
 * The canonical form lowercases names and applies Headers value
 * normalization, matching what fetch sends.
 */
function snapshotHeaders(value: unknown): HeadersSnapshot | null {
  if (value === undefined) return { callerHeaders: {}, canonical: "{}", rawEntries: [] };
  if (!isRecord(value)) return null;
  let prototype: unknown;
  let keys: string[];
  let names: string[];
  let symbols: symbol[];
  try {
    prototype = Object.getPrototypeOf(value);
    keys = Object.keys(value);
    names = Object.getOwnPropertyNames(value);
    symbols = Object.getOwnPropertySymbols(value);
  } catch {
    return null;
  }
  if (
    (prototype !== Object.prototype && prototype !== null) ||
    symbols.length > 0 ||
    names.length !== keys.length ||
    keys.length > MAX_HEADERS
  ) {
    return null;
  }
  const callerHeaders: Record<string, string> = {};
  const normalized: Record<string, string> = {};
  const seen = new Set<string>();
  const rawEntries: string[] = [];
  for (const name of keys) {
    let headerValue: unknown;
    try {
      headerValue = value[name];
    } catch {
      return null;
    }
    rawEntries.push(name);
    if (typeof headerValue === "string") rawEntries.push(headerValue);
    const lowerName = name.toLowerCase();
    // Trim before the payment-name check, matching fetch Headers
    // normalization: a whitespace-padded payment header name is
    // stripped and ignored for binding exactly like the unpadded
    // name, instead of slipping past or being treated as a caller
    // header. Padded non-payment names are still refused below.
    if (PAYMENT_HEADER_NAMES.has(name.trim().toLowerCase())) continue;
    if (seen.has(lowerName)) return null;
    seen.add(lowerName);
    if (
      name.length > 256 ||
      !HEADER_NAME_PATTERN.test(name) ||
      typeof headerValue !== "string" ||
      headerValue.length > MAX_HEADER_VALUE_CHARS ||
      /[\u0000-\u0008\u000a-\u001f\u007f]/.test(headerValue)
    ) {
      return null;
    }
    let normalizedValue: string;
    try {
      const parsed = new Headers();
      parsed.append(name, headerValue);
      normalizedValue = parsed.get(lowerName) ?? "";
    } catch {
      return null;
    }
    // defineProperty so a header literally named __proto__ is
    // carried as data in both the wire snapshot and the binding
    // canonical form, instead of being dropped into the prototype.
    Object.defineProperty(callerHeaders, name, {
      value: headerValue,
      enumerable: true,
      writable: true,
      configurable: true,
    });
    Object.defineProperty(normalized, lowerName, {
      value: normalizedValue,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return { callerHeaders, canonical: stableStringify(normalized), rawEntries };
}

/**
 * Build wire headers from the caller-header snapshot. Auto
 * Content-Type behavior is documented on CapturedBinding: it is
 * added here, only to the wire request, only when a body is present
 * and the caller supplied no Content-Type under any casing.
 */
function wireHeaders(
  callerHeaders: Record<string, string>,
  bodyPresent: boolean,
): Record<string, string> {
  const headers: Record<string, string> = { ...callerHeaders };
  if (
    bodyPresent &&
    !Object.keys(headers).some((key) => key.toLowerCase() === "content-type")
  ) {
    headers["Content-Type"] = "application/json";
  }
  return headers;
}

function snapshotMethod(value: unknown): string | null {
  if (value === undefined) return "POST";
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 32 ||
    value.trim() !== value ||
    !METHOD_PATTERN.test(value)
  ) {
    return null;
  }
  return value.toUpperCase();
}

function snapshotRequiredDataFields(
  value: unknown,
): { ok: true; value: string[] | undefined } | { ok: false } {
  if (value === undefined) return { ok: true, value: undefined };
  let isArray = false;
  try {
    isArray = Array.isArray(value);
  } catch {
    return { ok: false };
  }
  if (!isArray) return { ok: false };
  const arrayValue = value as unknown[];
  let length: number;
  let keys: string[];
  let names: string[];
  let symbols: symbol[];
  try {
    length = arrayValue.length;
    keys = Object.keys(arrayValue);
    names = Object.getOwnPropertyNames(arrayValue);
    symbols = Object.getOwnPropertySymbols(arrayValue);
  } catch {
    return { ok: false };
  }
  if (
    !Number.isSafeInteger(length) ||
    length > MAX_REQUIRED_DATA_FIELDS ||
    symbols.length > 0 ||
    keys.length !== length ||
    names.length !== length + 1
  ) {
    return { ok: false };
  }
  const fields: string[] = [];
  for (let index = 0; index < length; index += 1) {
    let field: unknown;
    try {
      field = arrayValue[index];
    } catch {
      return { ok: false };
    }
    if (
      typeof field !== "string" ||
      field.length === 0 ||
      field.length > 512 ||
      /[\u0000-\u001f\u007f]/.test(field)
    ) {
      return { ok: false };
    }
    fields.push(field);
  }
  return { ok: true, value: fields };
}

function validServiceId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 256 &&
    value.trim() === value &&
    !/[\s\u0000-\u001f\u007f]/.test(value)
  );
}

function validEndpoint(value: unknown): value is string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 2_048 ||
    value.trim() !== value ||
    /[\s\u0000-\u001f\u007f]/.test(value)
  ) {
    return false;
  }
  try {
    const parsed = new URL(value);
    return (
      parsed.protocol === "https:" &&
      parsed.username.length === 0 &&
      parsed.password.length === 0 &&
      parsed.hash.length === 0
    );
  } catch {
    return false;
  }
}

function syntheticVerificationFailure(): VerificationResult {
  return Object.freeze({
    status: "FAIL",
    source: "verifier",
    items: Object.freeze([]) as unknown as VerificationItem[],
    note: "Verifier returned a malformed, SKIPPED, unknown, empty, sparse, oversized, empty-field, or inconsistent result, so verification failed closed and data was withheld.",
  });
}

/**
 * Normalize a verifier result into a plain frozen copy, reading the
 * result fields and every item field exactly once. Mode, receipt
 * verification, and the data decision are derived only from this
 * copy, so a flipping status getter cannot make the receipt say one
 * thing while data is released on another. A PASS may carry at most
 * MAX_VERIFICATION_ITEMS dense items and at least one item, every item must report
 * title, year, and DOI matches, and source, note, DOI, and live
 * title strings are bounded and non-empty on a PASS. Empty, sparse,
 * oversized, empty-field, or inconsistent PASS results fail closed
 * as a synthetic FAIL. Only a well-formed PASS ever returns data.
 */
function normalizeVerificationResult(value: unknown): VerificationResult {
  try {
    if (!isRecord(value)) return syntheticVerificationFailure();
    const statusRead = readOnce(value, "status");
    const sourceRead = readOnce(value, "source");
    const itemsRead = readOnce(value, "items");
    const noteRead = readOnce(value, "note");
    if (statusRead.threw || sourceRead.threw || itemsRead.threw || noteRead.threw) {
      return syntheticVerificationFailure();
    }
    const status = statusRead.value;
    const source = sourceRead.value;
    const rawItems = itemsRead.value;
    const note = noteRead.value;
    if (status !== "PASS" && status !== "FAIL") return syntheticVerificationFailure();
    if (
      typeof source !== "string" ||
      source.trim().length === 0 ||
      source.length > MAX_VERIFICATION_SOURCE_CHARS
    ) {
      return syntheticVerificationFailure();
    }
    if (typeof note !== "string" || note.length > MAX_VERIFICATION_NOTE_CHARS) {
      return syntheticVerificationFailure();
    }
    if (status === "PASS" && note.trim().length === 0) {
      return syntheticVerificationFailure();
    }
    if (!Array.isArray(rawItems)) return syntheticVerificationFailure();
    let itemCount: number;
    let itemKeys: string[];
    let itemNames: string[];
    let itemSymbols: symbol[];
    try {
      itemCount = rawItems.length;
      itemKeys = Object.keys(rawItems);
      itemNames = Object.getOwnPropertyNames(rawItems);
      itemSymbols = Object.getOwnPropertySymbols(rawItems);
    } catch {
      return syntheticVerificationFailure();
    }
    if (
      !Number.isSafeInteger(itemCount) ||
      (status === "PASS" && itemCount === 0) ||
      itemCount > MAX_VERIFICATION_ITEMS ||
      itemSymbols.length > 0 ||
      itemKeys.length !== itemCount ||
      itemNames.length !== itemCount + 1
    ) {
      return syntheticVerificationFailure();
    }

    const items: VerificationItem[] = [];
    for (let index = 0; index < itemCount; index += 1) {
      let rawItem: unknown;
      try {
        rawItem = rawItems[index];
      } catch {
        return syntheticVerificationFailure();
      }
      if (!isRecord(rawItem)) return syntheticVerificationFailure();
      const doiRead = readOnce(rawItem, "doi");
      const titleMatchesRead = readOnce(rawItem, "titleMatches");
      const yearMatchesRead = readOnce(rawItem, "yearMatches");
      const doiMatchesRead = readOnce(rawItem, "doiMatches");
      const liveTitleRead = readOnce(rawItem, "liveTitle");
      const liveYearRead = readOnce(rawItem, "liveYear");
      const capturedCitedByRead = readOnce(rawItem, "capturedCitedBy");
      const liveCitedByRead = readOnce(rawItem, "liveCitedBy");
      if (
        doiRead.threw ||
        titleMatchesRead.threw ||
        yearMatchesRead.threw ||
        doiMatchesRead.threw ||
        liveTitleRead.threw ||
        liveYearRead.threw ||
        capturedCitedByRead.threw ||
        liveCitedByRead.threw
      ) {
        return syntheticVerificationFailure();
      }
      const doi = doiRead.value;
      const titleMatches = titleMatchesRead.value;
      const yearMatches = yearMatchesRead.value;
      const doiMatches = doiMatchesRead.value;
      const liveTitle = liveTitleRead.value;
      const liveYear = liveYearRead.value;
      const capturedCitedBy = capturedCitedByRead.value;
      const liveCitedBy = liveCitedByRead.value;
      if (
        typeof doi !== "string" ||
        doi.length > MAX_VERIFICATION_DOI_CHARS ||
        typeof titleMatches !== "boolean" ||
        typeof yearMatches !== "boolean" ||
        typeof doiMatches !== "boolean" ||
        typeof liveTitle !== "string" ||
        liveTitle.length > MAX_VERIFICATION_TITLE_CHARS
      ) {
        return syntheticVerificationFailure();
      }
      if (
        liveYear !== null &&
        (typeof liveYear !== "number" ||
          !Number.isInteger(liveYear) ||
          liveYear < 1000 ||
          liveYear > 9999)
      ) {
        return syntheticVerificationFailure();
      }
      for (const cited of [capturedCitedBy, liveCitedBy]) {
        if (
          cited !== undefined &&
          (typeof cited !== "number" || !Number.isSafeInteger(cited) || cited < 0)
        ) {
          return syntheticVerificationFailure();
        }
      }
      if (status === "PASS") {
        if (
          doi.trim().length === 0 ||
          liveTitle.trim().length === 0 ||
          liveYear === null ||
          !titleMatches ||
          !yearMatches ||
          !doiMatches
        ) {
          return syntheticVerificationFailure();
        }
      }
      items.push(
        Object.freeze({
          doi,
          titleMatches,
          yearMatches,
          doiMatches,
          liveTitle,
          liveYear: liveYear as number | null,
          ...(capturedCitedBy !== undefined
            ? { capturedCitedBy: capturedCitedBy as number }
            : {}),
          ...(liveCitedBy !== undefined ? { liveCitedBy: liveCitedBy as number } : {}),
        }),
      );
    }
    return Object.freeze({
      status,
      source,
      items: Object.freeze(items) as unknown as VerificationItem[],
      note,
    });
  } catch {
    return syntheticVerificationFailure();
  }
}

/**
 * Snapshot a validation result into plain locals, reading each field
 * exactly once. The receipt and data decision use only this copy.
 * Finding excerpts are bounded and redacted before they can reach a
 * caller through the result.
 */
function snapshotValidationResult(
  value: unknown,
  privateKey?: string,
): ValidationResult | null {
  try {
    if (!isRecord(value)) return null;
    const statusRead = readOnce(value, "status");
    const schemaOkRead = readOnce(value, "schemaOk");
    const findingsRead = readOnce(value, "findings");
    const quarantinedRead = readOnce(value, "quarantinedPaths");
    if (
      statusRead.threw ||
      schemaOkRead.threw ||
      findingsRead.threw ||
      quarantinedRead.threw
    ) {
      return null;
    }
    const status = statusRead.value;
    const schemaOk = schemaOkRead.value;
    const rawFindings = findingsRead.value;
    const rawQuarantined = quarantinedRead.value;
    if (status !== "PASS" && status !== "BLOCK") return null;
    if (typeof schemaOk !== "boolean") return null;
    if (!Array.isArray(rawFindings) || rawFindings.length > 100) return null;
    if (!Array.isArray(rawQuarantined) || rawQuarantined.length > 100) return null;
    const findings: ValidationResult["findings"] = [];
    for (let index = 0; index < rawFindings.length; index += 1) {
      const rawFinding: unknown = rawFindings[index];
      if (!isRecord(rawFinding)) return null;
      const pathRead = readOnce(rawFinding, "path");
      const ruleRead = readOnce(rawFinding, "rule");
      const excerptRead = readOnce(rawFinding, "excerpt");
      if (pathRead.threw || ruleRead.threw || excerptRead.threw) return null;
      if (
        typeof pathRead.value !== "string" ||
        typeof ruleRead.value !== "string" ||
        typeof excerptRead.value !== "string"
      ) {
        return null;
      }
      findings.push({
        path: boundedRedactedText(pathRead.value, 512, privateKey),
        rule: boundedRedactedText(ruleRead.value, 128, privateKey),
        excerpt: boundedRedactedText(excerptRead.value, 512, privateKey),
      });
    }
    const quarantinedPaths: string[] = [];
    for (let index = 0; index < rawQuarantined.length; index += 1) {
      const path: unknown = rawQuarantined[index];
      if (typeof path !== "string") return null;
      quarantinedPaths.push(boundedRedactedText(path, 512, privateKey));
    }
    return { status, schemaOk, findings, quarantinedPaths };
  } catch {
    return null;
  }
}

/**
 * Clone validated data for the verifier. The verifier receives the
 * clone and the caller receives the validated original, so a
 * verifier that mutates its argument, for example by injecting an
 * instruction into a result, cannot make that mutation the data
 * returned under a PASS. Dry-run data comes from the plain
 * captured snapshot and is cloned with the same plain snapshot;
 * live data comes from parsed JSON and is cloned by JSON
 * round-trip, which is exact for JSON values including an own
 * __proto__ key.
 */
function cloneDataForVerifier(
  data: unknown,
  live: boolean,
): { ok: true; value: unknown } | { ok: false } {
  if (!live) {
    return snapshotPlainValue(data, {
      allowUndefined: true,
      allowNonFiniteNumber: true,
    });
  }
  if (data === null || typeof data !== "object") return { ok: true, value: data };
  try {
    return { ok: true, value: JSON.parse(JSON.stringify(data) as string) as unknown };
  } catch {
    return { ok: false };
  }
}

interface TermsSnapshot {
  terms: PaymentTerms;
  term: PaymentTerm;
  amount: string;
  network: string;
  payTo: string;
  asset: string;
  resourceUrl: string;
}

function snapshotPaymentTerm(value: unknown): PaymentTerm | null {
  if (!isRecord(value)) return null;
  const schemeRead = readOnce(value, "scheme");
  const networkRead = readOnce(value, "network");
  const amountRead = readOnce(value, "amount");
  const assetRead = readOnce(value, "asset");
  const payToRead = readOnce(value, "payTo");
  const timeoutRead = readOnce(value, "maxTimeoutSeconds");
  const extraRead = readOnce(value, "extra");
  if (
    schemeRead.threw ||
    networkRead.threw ||
    amountRead.threw ||
    assetRead.threw ||
    payToRead.threw ||
    timeoutRead.threw ||
    extraRead.threw
  ) {
    return null;
  }
  const scheme = schemeRead.value;
  const network = networkRead.value;
  const amount = amountRead.value;
  const asset = assetRead.value;
  const payTo = payToRead.value;
  const maxTimeoutSeconds = timeoutRead.value;
  if (
    typeof scheme !== "string" ||
    scheme.length === 0 ||
    scheme.length > 64 ||
    typeof network !== "string" ||
    !/^[a-z0-9]+:[^\s]+$/i.test(network) ||
    typeof amount !== "string" ||
    amount.length > 100 ||
    !/^\d+$/.test(amount) ||
    BigInt(amount) <= 0n ||
    typeof asset !== "string" ||
    !EVM_ADDRESS_PATTERN.test(asset) ||
    typeof payTo !== "string" ||
    !EVM_ADDRESS_PATTERN.test(payTo) ||
    typeof maxTimeoutSeconds !== "number" ||
    !Number.isSafeInteger(maxTimeoutSeconds) ||
    maxTimeoutSeconds <= 0 ||
    maxTimeoutSeconds > 3600
  ) {
    return null;
  }
  const extraValue = extraRead.value === undefined ? {} : extraRead.value;
  if (!isRecord(extraValue)) return null;
  const extraSnapshot = snapshotPlainValue(extraValue, {
    allowUndefined: false,
    allowNonFiniteNumber: false,
  });
  if (!extraSnapshot.ok || !isRecord(extraSnapshot.value)) return null;
  return {
    scheme,
    network,
    amount,
    asset,
    payTo,
    maxTimeoutSeconds,
    extra: extraSnapshot.value,
  };
}

/**
 * Snapshot payment terms into plain locals, reading each field
 * exactly once. Only the resource URL and optional MIME type are
 * retained. Price authorization, quote binding, receipts, and the
 * returned terms all use this snapshot, never a re-read.
 */
function snapshotTerms(value: unknown): TermsSnapshot | null {
  try {
    if (!isRecord(value)) return null;
    const versionRead = readOnce(value, "x402Version");
    const resourceRead = readOnce(value, "resource");
    const acceptsRead = readOnce(value, "accepts");
    const selectedRead = readOnce(value, "selected");
    if (versionRead.threw || resourceRead.threw || acceptsRead.threw || selectedRead.threw) {
      return null;
    }
    if (versionRead.value !== 2 || !isRecord(resourceRead.value)) return null;
    const resourceUrlRead = readOnce(resourceRead.value, "url");
    const mimeTypeRead = readOnce(resourceRead.value, "mimeType");
    if (resourceUrlRead.threw || mimeTypeRead.threw) return null;
    const resourceUrl = resourceUrlRead.value;
    const mimeType = mimeTypeRead.value;
    if (
      typeof resourceUrl !== "string" ||
      resourceUrl.length === 0 ||
      resourceUrl.length > 2_048 ||
      (mimeType !== undefined &&
        (typeof mimeType !== "string" || mimeType.length > 256))
    ) {
      return null;
    }
    try {
      if (new URL(resourceUrl).protocol !== "https:") return null;
    } catch {
      return null;
    }
    const selected = snapshotPaymentTerm(selectedRead.value);
    if (!selected) return null;
    if (!Array.isArray(acceptsRead.value) || acceptsRead.value.length > 100) return null;
    const accepts: PaymentTerm[] = [];
    for (let index = 0; index < acceptsRead.value.length; index += 1) {
      const term = snapshotPaymentTerm(acceptsRead.value[index] as unknown);
      if (!term) return null;
      accepts.push(term);
    }
    const term: PaymentTerm = {
      ...selected,
      extra: JSON.parse(JSON.stringify(selected.extra)) as Record<string, unknown>,
    };
    return {
      terms: {
        x402Version: 2,
        resource: {
          url: resourceUrl,
          ...(mimeType !== undefined ? { mimeType: mimeType as string } : {}),
        },
        accepts,
        selected: term,
      },
      term,
      amount: term.amount,
      network: term.network,
      payTo: term.payTo,
      asset: term.asset,
      resourceUrl,
    };
  } catch {
    return null;
  }
}

const PAYMENT_RESPONSE_HASH_FIELDS = [
  "transaction",
  "txHash",
  "transactionHash",
] as const;
const PAYMENT_RESPONSE_ADDRESS_FIELDS = [
  "payer",
  "payerAddress",
  "from",
  "asset",
  "token",
  "tokenAddress",
  "payTo",
  "payee",
  "recipient",
  "to",
] as const;
const TX_HASH_PATTERN = /^0x[0-9a-fA-F]{64}$/;
const CAIP2_NETWORK_PATTERN = /^[a-z0-9-]{3,8}:[-_A-Za-z0-9]{1,32}$/;
const PAYMENT_SCHEME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;
/** Fixed marker replacing any retained field that fails its shape. */
const INVALID_PAYMENT_FIELD = "[invalid]";

function validPaymentResourceUrl(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 2_048) {
    return false;
  }
  try {
    const parsed = new URL(value);
    return (
      parsed.protocol === "https:" &&
      parsed.username.length === 0 &&
      parsed.password.length === 0 &&
      parsed.hash.length === 0
    );
  } catch {
    return false;
  }
}

/**
 * Snapshot a decoded payment response into a plain record holding
 * only settlement fields, reading each known field exactly once.
 * Unknown server fields are dropped and error text is replaced
 * with a fixed marker. Every retained known field is shape
 * validated: transaction hashes must be 0x 64-hex, payer, asset,
 * and payee aliases must be EVM addresses, network must be a
 * CAIP-2 identifier, scheme must be a bounded scheme token,
 * amounts must be bounded atomic digits or a safe integer, chain
 * ids must be bounded digits or a positive safe integer, and
 * resource values must be bounded https URLs. A present field
 * that fails its shape is replaced with the fixed "[invalid]"
 * marker instead of being retained as server-supplied text in the
 * receipt, and it can never prove settlement. Only a throwing
 * getter or a non-boolean success field collapses the whole
 * response to the malformed marker. Settlement proof and the
 * receipt both use this snapshot.
 */
function sanitizePaymentResponse(value: unknown): unknown {
  if (value === undefined) return undefined;
  try {
    if (!isRecord(value)) return { malformed: true };
    const successRead = readOnce(value, "success");
    if (successRead.threw || typeof successRead.value !== "boolean") {
      return { malformed: true };
    }
    const sanitized: Record<string, unknown> = { success: successRead.value };
    const retainString = (
      field: string,
      shape: (candidate: unknown) => boolean,
    ): boolean => {
      const fieldRead = readOnce(value, field);
      if (fieldRead.threw) return false;
      if (fieldRead.value === undefined) return true;
      sanitized[field] = shape(fieldRead.value)
        ? fieldRead.value
        : INVALID_PAYMENT_FIELD;
      return true;
    };
    for (const field of PAYMENT_RESPONSE_HASH_FIELDS) {
      if (
        !retainString(
          field,
          (candidate) => typeof candidate === "string" && TX_HASH_PATTERN.test(candidate),
        )
      ) {
        return { malformed: true };
      }
    }
    if (
      !retainString(
        "network",
        (candidate) =>
          typeof candidate === "string" && CAIP2_NETWORK_PATTERN.test(candidate),
      )
    ) {
      return { malformed: true };
    }
    for (const field of PAYMENT_RESPONSE_ADDRESS_FIELDS) {
      if (
        !retainString(
          field,
          (candidate) =>
            typeof candidate === "string" && EVM_ADDRESS_PATTERN.test(candidate),
        )
      ) {
        return { malformed: true };
      }
    }
    if (
      !retainString(
        "scheme",
        (candidate) =>
          typeof candidate === "string" && PAYMENT_SCHEME_PATTERN.test(candidate),
      )
    ) {
      return { malformed: true };
    }
    for (const field of ["amount", "amountAtomic", "value"] as const) {
      const fieldRead = readOnce(value, field);
      if (fieldRead.threw) return { malformed: true };
      if (fieldRead.value === undefined) continue;
      const amount = fieldRead.value;
      sanitized[field] =
        (typeof amount === "string" && /^\d{1,78}$/.test(amount)) ||
        (typeof amount === "number" && Number.isSafeInteger(amount) && amount >= 0)
          ? amount
          : INVALID_PAYMENT_FIELD;
    }
    for (const field of ["chainId", "networkId"] as const) {
      const fieldRead = readOnce(value, field);
      if (fieldRead.threw) return { malformed: true };
      if (fieldRead.value === undefined) continue;
      const chainId = fieldRead.value;
      sanitized[field] =
        (typeof chainId === "string" && /^\d{1,20}$/.test(chainId)) ||
        (typeof chainId === "number" && Number.isSafeInteger(chainId) && chainId > 0)
          ? chainId
          : INVALID_PAYMENT_FIELD;
    }
    for (const field of ["errorReason", "error", "errorMessage"] as const) {
      const fieldRead = readOnce(value, field);
      if (fieldRead.threw) return { malformed: true };
      const errorValue = fieldRead.value;
      let nonEmpty: boolean;
      try {
        nonEmpty =
          errorValue !== undefined &&
          errorValue !== null &&
          errorValue !== false &&
          !(typeof errorValue === "string" && errorValue.trim().length === 0) &&
          !(typeof errorValue === "number" && errorValue === 0) &&
          !(Array.isArray(errorValue) && errorValue.length === 0) &&
          !(isRecord(errorValue) && Object.keys(errorValue).length === 0);
      } catch {
        return { malformed: true };
      }
      if (nonEmpty) sanitized[field] = "error reported";
    }
    for (const field of ["resource", "resourceUrl", "url"] as const) {
      const fieldRead = readOnce(value, field);
      if (fieldRead.threw) return { malformed: true };
      if (fieldRead.value === undefined) continue;
      if (typeof fieldRead.value === "string") {
        sanitized[field] = validPaymentResourceUrl(fieldRead.value)
          ? fieldRead.value
          : INVALID_PAYMENT_FIELD;
      } else if (isRecord(fieldRead.value)) {
        const urlRead = readOnce(fieldRead.value, "url");
        if (urlRead.threw) return { malformed: true };
        sanitized[field] = {
          url: validPaymentResourceUrl(urlRead.value)
            ? urlRead.value
            : INVALID_PAYMENT_FIELD,
        };
      } else {
        sanitized[field] = INVALID_PAYMENT_FIELD;
      }
    }
    return sanitized;
  } catch {
    return { malformed: true };
  }
}

interface BuySnapshot {
  serviceId: string;
  endpoint: string;
  method: string;
  callerHeaders: Record<string, string>;
  body: BodySnapshot;
  requiredDataFields: string[] | undefined;
  dataSchema: DataSchema | undefined;
  verify: BuyOptions["verify"];
  capturedResponse: unknown;
  capturedLabel: string;
  privateKey: string | undefined;
}

interface BuySnapshotFailure {
  receiptServiceId: string;
  receiptEndpoint: string;
  message: string;
  note: string;
  bindingRefusal: boolean;
}

type BuySnapshotResult =
  | { ok: true; snapshot: BuySnapshot }
  | { ok: false; failure: BuySnapshotFailure };

interface BuySnapshotRequest {
  mode: "dry-run" | "live" | "live-env";
  keyValue: unknown;
  keyThrew: boolean;
  keyMissing: boolean;
}

/**
 * Snapshot every buy option exactly once into plain locals and
 * validate the snapshot before any fetch or signing. Top-level
 * fields are read once in a fixed order even when some are invalid,
 * nested body, headers, schema, captured response, and captured
 * binding values are deep-snapshotted once, and only the snapshot
 * is used for price check, authorization, quote binding, fetch,
 * validation, verification, and receipts. A throwing getter, a
 * flipping getter, a revoked proxy at any level, a malformed body
 * or headers, a binding mismatch, and a malformed or
 * whitespace-padded private key are all refused here, before any
 * network call. The private key must not appear in the service
 * id, endpoint, raw header names or values (including stripped
 * payment headers), or body in any casing or literal form, bare,
 * 0x, or 0X; that leak check is case-insensitive.
 */
function snapshotBuyOptions(
  options: unknown,
  request: BuySnapshotRequest,
): BuySnapshotResult {
  const invalidFields: string[] = [];
  const bindingFields: string[] = [];
  const record = isRecord(options) ? options : null;
  const readField = (field: string): ReadResult =>
    record ? readOnce(record, field) : { value: undefined, threw: true };

  const serviceIdRead = readField("serviceId");
  const endpointRead = readField("endpoint");
  const methodRead = readField("method");
  const headersRead = readField("headers");
  const bodyRead = readField("body");
  const requiredRead = readField("requiredDataFields");
  const schemaRead = readField("dataSchema");
  const verifyRead = readField("verify");
  const capturedResponseRead =
    request.mode === "dry-run" ? readField("capturedResponse") : { value: undefined, threw: false };
  const capturedLabelRead =
    request.mode === "dry-run" ? readField("capturedLabel") : { value: undefined, threw: false };
  const capturedBindingRead =
    request.mode === "dry-run" ? readField("capturedBinding") : { value: undefined, threw: false };
  const privateKeyRead =
    request.mode === "live" ? readField("privateKey") : { value: undefined, threw: false };

  const serviceIdValid = !serviceIdRead.threw && validServiceId(serviceIdRead.value);
  const endpointValid = !endpointRead.threw && validEndpoint(endpointRead.value);
  if (!serviceIdValid) invalidFields.push("serviceId");
  if (!endpointValid) invalidFields.push("endpoint");
  const receiptServiceId = serviceIdValid
    ? (serviceIdRead.value as string)
    : "invalid-service-id";
  const receiptEndpoint = endpointValid
    ? (endpointRead.value as string)
    : "invalid-endpoint";

  const method = methodRead.threw ? null : snapshotMethod(methodRead.value);
  if (method === null) invalidFields.push("method");

  const body = bodyRead.threw ? null : snapshotBody(bodyRead.value);
  if (body === null) {
    if (request.mode === "dry-run") bindingFields.push("body");
    else invalidFields.push("body");
  }
  if (method !== null && body !== null && body.present && (method === "GET" || method === "HEAD")) {
    invalidFields.push("body");
  }

  const headers = headersRead.threw ? null : snapshotHeaders(headersRead.value);
  if (headers === null) {
    if (request.mode === "dry-run") bindingFields.push("headers");
    else invalidFields.push("headers");
  }

  const required = requiredRead.threw
    ? { ok: false as const }
    : snapshotRequiredDataFields(requiredRead.value);
  if (!required.ok) invalidFields.push("requiredDataFields");

  let dataSchema: DataSchema | undefined;
  if (schemaRead.threw) {
    invalidFields.push("dataSchema");
  } else if (schemaRead.value !== undefined) {
    if (!isRecord(schemaRead.value)) {
      invalidFields.push("dataSchema");
    } else {
      const schemaSnapshot = snapshotPlainValue(schemaRead.value, {
        allowUndefined: true,
        allowNonFiniteNumber: false,
      });
      if (!schemaSnapshot.ok || !isRecord(schemaSnapshot.value)) {
        invalidFields.push("dataSchema");
      } else {
        dataSchema = schemaSnapshot.value as unknown as DataSchema;
      }
    }
  }

  let verify: BuyOptions["verify"];
  if (verifyRead.threw) {
    invalidFields.push("verify");
  } else if (verifyRead.value !== undefined) {
    if (typeof verifyRead.value !== "function") invalidFields.push("verify");
    else verify = verifyRead.value as BuyOptions["verify"];
  }

  let capturedResponse: unknown;
  let capturedLabel = "";
  if (request.mode === "dry-run") {
    if (capturedResponseRead.threw) {
      invalidFields.push("capturedResponse");
    } else {
      const capturedSnapshot = snapshotPlainValue(capturedResponseRead.value, {
        allowUndefined: true,
        allowNonFiniteNumber: true,
      });
      if (!capturedSnapshot.ok) invalidFields.push("capturedResponse");
      else capturedResponse = capturedSnapshot.value;
    }
    if (
      capturedLabelRead.threw ||
      typeof capturedLabelRead.value !== "string" ||
      capturedLabelRead.value.length > 512
    ) {
      invalidFields.push("capturedLabel");
    } else {
      capturedLabel = capturedLabelRead.value;
    }

    let bindingMatches = false;
    let bindingReadable = false;
    if (!capturedBindingRead.threw && isRecord(capturedBindingRead.value)) {
      const binding = capturedBindingRead.value;
      const bindingServiceRead = readOnce(binding, "serviceId");
      const bindingEndpointRead = readOnce(binding, "endpoint");
      const bindingMethodRead = readOnce(binding, "method");
      const bindingBodyRead = readOnce(binding, "body");
      const bindingHeadersRead = readOnce(binding, "headers");
      const bindingMethod = bindingMethodRead.threw
        ? null
        : snapshotMethod(bindingMethodRead.value);
      const bindingBody = bindingBodyRead.threw ? null : snapshotBody(bindingBodyRead.value);
      const bindingHeaders = bindingHeadersRead.threw
        ? null
        : snapshotHeaders(bindingHeadersRead.value);
      bindingReadable =
        !bindingServiceRead.threw &&
        !bindingEndpointRead.threw &&
        bindingMethod !== null &&
        bindingBody !== null &&
        bindingHeaders !== null;
      if (
        bindingReadable &&
        serviceIdValid &&
        endpointValid &&
        method !== null &&
        body !== null &&
        headers !== null
      ) {
        bindingMatches =
          bindingServiceRead.value === serviceIdRead.value &&
          bindingEndpointRead.value === endpointRead.value &&
          bindingMethod === method &&
          (bindingBody as BodySnapshot).canonical === body.canonical &&
          (bindingHeaders as HeadersSnapshot).canonical === headers.canonical;
      }
    }
    if (!bindingReadable || !bindingMatches) bindingFields.push("capturedBinding");
  }

  let privateKey: string | undefined;
  let keyMessage: string | undefined;
  if (request.mode === "live" || request.mode === "live-env") {
    const keyValue = request.mode === "live" ? privateKeyRead.value : request.keyValue;
    const keyThrew = request.mode === "live" ? privateKeyRead.threw : request.keyThrew;
    const keyMissing =
      request.mode === "live-env" && !keyThrew && keyValue === undefined;
    if (keyMissing || request.keyMissing) {
      invalidFields.push("privateKey");
      keyMessage = "POCKET_PRIVATE_KEY is not set in the environment";
    } else if (
      keyThrew ||
      typeof keyValue !== "string" ||
      !PRIVATE_KEY_PATTERN.test(keyValue)
    ) {
      invalidFields.push("privateKey");
      keyMessage =
        request.mode === "live-env"
          ? "POCKET_PRIVATE_KEY is not a valid 0x-prefixed 32-byte hex key"
          : "Invalid buy options: privateKey must be a 0x-prefixed 32-byte hex key";
    } else {
      privateKey = keyValue;
      // Case-insensitive leak check. Every literal form of the key,
      // bare, 0x, or 0X, in any casing, contains the bare hex
      // sequence, so one case-insensitive search against each
      // candidate covers all literal forms. Raw header names and
      // values are checked before stripping takes effect, including
      // payment headers and whitespace-padded payment names, so a
      // key placed in a header that would be stripped is still
      // refused. Encoded, split, or otherwise transformed forms of
      // the key are not detected by this literal check.
      const bareKeyPattern = new RegExp(keyValue.slice(2), "i");
      const leakCandidates = [
        serviceIdValid ? (serviceIdRead.value as string) : "",
        endpointValid ? (endpointRead.value as string) : "",
        body?.serialized ?? "",
        ...(headers ? headers.rawEntries : []),
      ];
      if (
        leakCandidates.some((candidate) => bareKeyPattern.test(candidate))
      ) {
        invalidFields.push("privateKey");
        keyMessage =
          "Invalid buy options: privateKey must not appear in the service, endpoint, headers, or body";
        privateKey = undefined;
      }
    }
  }

  if (invalidFields.length > 0 || bindingFields.length > 0) {
    const bindingRefusal =
      request.mode === "dry-run" && invalidFields.length === 0 && bindingFields.length > 0;
    const fields = [...invalidFields, ...bindingFields];
    const message = bindingRefusal
      ? "Captured response is not bound to this service, endpoint, method, body, and headers; refusing to replay it"
      : keyMessage && invalidFields.length === 1 && invalidFields[0] === "privateKey"
        ? keyMessage
        : `Invalid buy options: ${fields.join(" and ")} must be valid. Nothing was price-checked, authorized, or signed.`;
    return {
      ok: false,
      failure: {
        receiptServiceId,
        receiptEndpoint,
        message,
        note: bindingRefusal
          ? "Dry-run refused before price check. Nothing charged. Captured response binding could not be verified against the exact snapshotted request."
          : "Invalid buy options refused before price check. Nothing was price-checked, authorized, or signed.",
        bindingRefusal,
      },
    };
  }

  return {
    ok: true,
    snapshot: {
      serviceId: serviceIdRead.value as string,
      endpoint: endpointRead.value as string,
      method: method as string,
      callerHeaders: (headers as HeadersSnapshot).callerHeaders,
      body: body as BodySnapshot,
      requiredDataFields: required.ok ? required.value : undefined,
      dataSchema,
      verify,
      capturedResponse,
      capturedLabel,
      privateKey,
    },
  };
}

function requestInitFromSnapshot(snapshot: BuySnapshot): RequestInit {
  const init: RequestInit = {
    method: snapshot.method,
    headers: wireHeaders(snapshot.callerHeaders, snapshot.body.present),
  };
  if (snapshot.body.present) init.body = snapshot.body.serialized as string;
  return init;
}

export interface PocketAgentEnvOptions {
  receipts?: ReceiptLog;
  mcp?: PocketMcpClient;
  fetchFn?: FetchFn;
  httpLimits?: HttpLimits;
}

interface AgentOptionsSnapshot {
  cap: SpendCap;
  receipts: ReceiptLog | undefined;
  mcp: PocketMcpClient | undefined;
  fetchFn: FetchFn | undefined;
  httpLimits: Required<HttpLimits>;
}

function snapshotHttpLimits(value: unknown): Required<HttpLimits> {
  if (value === undefined) return resolveHttpLimits({});
  if (!isRecord(value)) throw new Error("httpLimits must be an object");
  const timeoutRead = readOnce(value, "timeoutMs");
  const maxBytesRead = readOnce(value, "maxResponseBytes");
  if (timeoutRead.threw || maxBytesRead.threw) {
    throw new Error("httpLimits could not be read safely");
  }
  return resolveHttpLimits({
    ...(timeoutRead.value !== undefined
      ? { timeoutMs: timeoutRead.value as number }
      : {}),
    ...(maxBytesRead.value !== undefined
      ? { maxResponseBytes: maxBytesRead.value as number }
      : {}),
  });
}

function snapshotAgentOptions(
  options: unknown,
  capOverride?: SpendCap,
): AgentOptionsSnapshot {
  const record = isRecord(options) ? options : null;
  const readField = (field: string): ReadResult =>
    record ? readOnce(record, field) : { value: undefined, threw: true };
  const capRead = capOverride ? { value: capOverride, threw: false } : readField("cap");
  const receiptsRead = readField("receipts");
  const mcpRead = readField("mcp");
  const fetchFnRead = readField("fetchFn");
  const httpLimitsRead = readField("httpLimits");
  if (
    capRead.threw ||
    receiptsRead.threw ||
    mcpRead.threw ||
    fetchFnRead.threw ||
    httpLimitsRead.threw
  ) {
    throw new Error("PocketAgent options could not be read safely");
  }
  if (!safeInstanceOf(capRead.value, SpendCap)) {
    throw new Error("PocketAgent cap must be a SpendCap");
  }
  if (receiptsRead.value !== undefined && !safeInstanceOf(receiptsRead.value, ReceiptLog)) {
    throw new Error("PocketAgent receipts must be a ReceiptLog");
  }
  if (mcpRead.value !== undefined && !safeInstanceOf(mcpRead.value, PocketMcpClient)) {
    throw new Error("PocketAgent mcp must be a PocketMcpClient");
  }
  if (fetchFnRead.value !== undefined && typeof fetchFnRead.value !== "function") {
    throw new Error("PocketAgent fetchFn must be a function");
  }
  return {
    cap: capRead.value as SpendCap,
    receipts: receiptsRead.value as ReceiptLog | undefined,
    mcp: mcpRead.value as PocketMcpClient | undefined,
    fetchFn: fetchFnRead.value as FetchFn | undefined,
    httpLimits: snapshotHttpLimits(httpLimitsRead.value),
  };
}

/**
 * Build an agent from environment caps. This is the documented way to
 * wire POCKET_MAX_PER_CALL_ATOMIC and POCKET_MAX_TOTAL_ATOMIC: the
 * variables only take effect through this factory (or by constructing
 * a SpendCap yourself). POCKET_RECEIPT_LOG optionally sets the
 * JSON-lines receipt file, but an options.receipts log takes
 * precedence and the environment value is then ignored, even when
 * it is empty. Without an override, an empty POCKET_RECEIPT_LOG is
 * refused. A whitespace-only value is accepted as a literal file
 * name. Environment values and options fields are each read
 * exactly once into plain locals.
 */
export function createPocketAgentFromEnv(
  env: Record<string, string | undefined> = process.env,
  options: PocketAgentEnvOptions = {},
): PocketAgent {
  const envRecord = isRecord(env) ? env : null;
  const readEnv = (field: string): ReadResult =>
    envRecord ? readOnce(envRecord, field) : { value: undefined, threw: true };
  const perCallRead = readEnv("POCKET_MAX_PER_CALL_ATOMIC");
  const totalRead = readEnv("POCKET_MAX_TOTAL_ATOMIC");
  const receiptLogRead = readEnv("POCKET_RECEIPT_LOG");
  if (perCallRead.threw || totalRead.threw || receiptLogRead.threw) {
    throw new Error("PocketAgent environment could not be read safely");
  }
  const perCall = perCallRead.value === undefined ? "5000" : perCallRead.value;
  const total = totalRead.value === undefined ? "50000" : totalRead.value;
  if (typeof perCall !== "string" || typeof total !== "string") {
    throw new Error("PocketAgent environment caps must be integer atomic strings");
  }
  const optionsSnapshot = snapshotAgentOptions(options, new SpendCap(perCall, total));
  if (
    !optionsSnapshot.receipts &&
    receiptLogRead.value !== undefined &&
    (typeof receiptLogRead.value !== "string" || receiptLogRead.value === "")
  ) {
    throw new Error("POCKET_RECEIPT_LOG must be a non-empty string path");
  }
  const receipts =
    optionsSnapshot.receipts ??
    (receiptLogRead.value ? new ReceiptLog(receiptLogRead.value as string) : undefined);
  return new PocketAgent({
    cap: optionsSnapshot.cap,
    ...(receipts ? { receipts } : {}),
    ...(optionsSnapshot.mcp ? { mcp: optionsSnapshot.mcp } : {}),
    ...(optionsSnapshot.fetchFn ? { fetchFn: optionsSnapshot.fetchFn } : {}),
    httpLimits: optionsSnapshot.httpLimits,
  });
}

/**
 * The starter agent. Order of operations is the safety story:
 * snapshot and validate every buy option exactly once before any
 * fetch, discover free, price-check free, authorize against the cap
 * before paying, bind signing to the exact authorized quote,
 * validate the envelope, quarantine injected data by withholding it
 * from the result, verify against source where possible, and record
 * a terminal receipt for every buy call, including snapshot
 * refusals, captured-binding refusals, cap refusals, blocks, a
 * missing or malformed environment key, and failures. Every agent
 * receipt carries asset and payer: asset is the selected term asset
 * or "unknown" with no quote, payer is "unknown" unless a live
 * signer is known. Receipt notes are fixed text with no server or
 * error interpolation, and private keys are redacted from every
 * error message the agent creates. If the receipt file append
 * fails, the frozen receipt is held in memory only and the
 * persistence error surfaces. A live failure after signing may have
 * happened never releases the spend: it stays committed as
 * settlement-unknown until a human reconciles it.
 */
export class PocketAgent {
  readonly cap: SpendCap;
  readonly receipts: ReceiptLog;
  readonly #mcp: PocketMcpClient;
  readonly #fetchFn: FetchFn;
  readonly #httpLimits: Required<HttpLimits>;

  constructor(options: PocketAgentOptions) {
    const snapshot = snapshotAgentOptions(options);
    this.cap = snapshot.cap;
    this.receipts = snapshot.receipts ?? new ReceiptLog();
    this.#fetchFn = snapshot.fetchFn ?? fetch;
    this.#httpLimits = snapshot.httpLimits;
    this.#mcp =
      snapshot.mcp ??
      new PocketMcpClient({
        ...(snapshot.fetchFn ? { fetchFn: snapshot.fetchFn } : {}),
        ...snapshot.httpLimits,
      });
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
   * or other methods and headers. Arguments and options fields are
   * snapshotted exactly once before the fetch.
   */
  async priceCheck(
    endpoint: string,
    body?: unknown,
    options: ServiceRequest & { serviceId?: string } = {},
  ): Promise<PaymentTerms> {
    const record = isRecord(options) ? options : null;
    const readField = (field: string): ReadResult =>
      record ? readOnce(record, field) : { value: undefined, threw: true };
    const methodRead = readField("method");
    const headersRead = readField("headers");
    const optionsBodyRead = readField("body");
    const serviceIdRead = readField("serviceId");
    const method = methodRead.threw ? null : snapshotMethod(methodRead.value);
    const headers = headersRead.threw ? null : snapshotHeaders(headersRead.value);
    const effectiveBody = body !== undefined ? body : optionsBodyRead.value;
    const bodySnapshot =
      body === undefined && optionsBodyRead.threw ? null : snapshotBody(effectiveBody);
    const serviceId = serviceIdRead.value;
    if (
      !validEndpoint(endpoint) ||
      method === null ||
      headers === null ||
      bodySnapshot === null ||
      serviceIdRead.threw ||
      (serviceId !== undefined && !validServiceId(serviceId)) ||
      (bodySnapshot.present && (method === "GET" || method === "HEAD"))
    ) {
      throw new Error("Invalid price-check request: endpoint, method, headers, body, and serviceId must be valid");
    }
    const snapshot: BuySnapshot = {
      serviceId: typeof serviceId === "string" ? serviceId : "",
      endpoint,
      method,
      callerHeaders: headers.callerHeaders,
      body: bodySnapshot,
      requiredDataFields: undefined,
      dataSchema: undefined,
      verify: undefined,
      capturedResponse: undefined,
      capturedLabel: "",
      privateKey: undefined,
    };
    try {
      const rawTerms: unknown = await fetchPaymentTerms(
        endpoint,
        requestInitFromSnapshot(snapshot),
        this.#fetchFn,
        {
          ...this.#httpLimits,
          ...(typeof serviceId === "string" ? { serviceId } : {}),
        },
      );
      const terms = snapshotTerms(rawTerms);
      if (!terms) throw new Error("Price check returned malformed payment terms");
      return terms.terms;
    } catch (error) {
      throw sanitizedError(error);
    }
  }

  #baseReceipt(
    identity: { serviceId: string; endpoint: string },
    terms: TermsSnapshot | null,
    payer: string,
    fields: Partial<Receipt> & Pick<Receipt, "mode" | "outcome" | "note">,
  ): Receipt {
    return {
      id: newReceiptId(),
      at: new Date().toISOString(),
      serviceId: identity.serviceId,
      endpoint: identity.endpoint,
      quotedAtomic: terms?.amount ?? "0",
      chargedAtomic: "0",
      network: terms?.network ?? "unknown",
      payTo: terms?.payTo ?? "unknown",
      validation: "NOT_RUN",
      verification: "NOT_RUN",
      ...fields,
      asset: terms?.asset ?? "unknown",
      payer,
    };
  }

  async #recordSnapshotFailure(
    failure: BuySnapshotFailure,
  ): Promise<Receipt> {
    const receipt = this.#baseReceipt(
      { serviceId: failure.receiptServiceId, endpoint: failure.receiptEndpoint },
      null,
      "unknown",
      {
        mode: failure.bindingRefusal ? "blocked" : "failed",
        outcome: failure.bindingRefusal ? "blocked" : "failed-before-settlement",
        note: failure.note,
      },
    );
    return this.receipts.record(receipt);
  }

  async #priceCheckForBuy(
    snapshot: BuySnapshot,
  ): Promise<TermsSnapshot> {
    try {
      const rawTerms: unknown = await fetchPaymentTerms(
        snapshot.endpoint,
        requestInitFromSnapshot(snapshot),
        this.#fetchFn,
        { ...this.#httpLimits, serviceId: snapshot.serviceId },
      );
      const terms = snapshotTerms(rawTerms);
      if (!terms) throw new Error("Price check returned malformed payment terms");
      return terms;
    } catch (error) {
      const receipt = this.#baseReceipt(snapshot, null, "unknown", {
        mode: "failed",
        outcome: "failed-before-settlement",
        note: "Price check failed before authorization. Nothing was signed.",
      });
      await this.receipts.record(receipt);
      throw sanitizedError(error, snapshot.privateKey);
    }
  }

  async #authorize(
    snapshot: BuySnapshot,
    terms: TermsSnapshot,
  ): Promise<Reservation> {
    try {
      return this.cap.authorize(terms.amount);
    } catch (error) {
      if (error instanceof SpendCapError) {
        const receipt = this.#baseReceipt(snapshot, terms, "unknown", {
          mode: "refused",
          outcome: "refused",
          note: boundedRedactedText(error.message, 500, snapshot.privateKey),
        });
        await this.receipts.record(receipt);
        throw new SpendCapError(
          boundedRedactedText(error.message, 500, snapshot.privateKey),
        );
      }
      const receipt = this.#baseReceipt(snapshot, terms, "unknown", {
        mode: "failed",
        outcome: "failed-before-settlement",
        note: "Authorization failed before signing. Nothing was signed.",
      });
      await this.receipts.record(receipt);
      throw sanitizedError(error, snapshot.privateKey);
    }
  }

  /**
   * Dry-run buy. Snapshots and binding-checks the exact call before
   * any fetch, reads live 402 terms, enforces the cap, then
   * validates the snapshotted captured response instead of paying.
   * Charges nothing. Blocked or unverified data is withheld.
   */
  async buyDryRun(
    options: BuyOptions & {
      capturedResponse: unknown;
      capturedLabel: string;
      capturedBinding: CapturedBinding;
    },
  ): Promise<BuyResult> {
    const snapshotResult = snapshotBuyOptions(options, {
      mode: "dry-run",
      keyValue: undefined,
      keyThrew: false,
      keyMissing: false,
    });
    if (!snapshotResult.ok) {
      await this.#recordSnapshotFailure(snapshotResult.failure);
      if (snapshotResult.failure.bindingRefusal) {
        throw new CapturedBindingError(snapshotResult.failure.message);
      }
      throw new Error(snapshotResult.failure.message);
    }
    const snapshot = snapshotResult.snapshot;
    const terms = await this.#priceCheckForBuy(snapshot);
    const reservation = await this.#authorize(snapshot, terms);
    let reservationSettled = false;
    const release = () => {
      if (!reservationSettled) {
        reservationSettled = true;
        this.cap.release(reservation);
      }
    };
    let terminalReceiptAttempted = false;
    const label = boundedRedactedText(snapshot.capturedLabel, 512);
    const labelSuffix = label.trim().length > 0 ? ` ${label}.` : "";
    try {
      let validation: ValidationResult;
      try {
        const rawValidation: unknown = validateEnvelope(snapshot.capturedResponse, {
          expectedServiceId: snapshot.serviceId,
          ...(snapshot.requiredDataFields
            ? { requiredDataFields: [...snapshot.requiredDataFields] }
            : {}),
          ...(snapshot.dataSchema ? { dataSchema: snapshot.dataSchema } : {}),
        });
        const validationSnapshot = snapshotValidationResult(rawValidation);
        if (!validationSnapshot) throw new Error("Validation returned a malformed result");
        validation = validationSnapshot;
      } catch (error) {
        release();
        const receipt = this.#baseReceipt(snapshot, terms, "unknown", {
          mode: "failed",
          outcome: "dry-run",
          note: `Dry-run validation could not complete. Nothing charged. Data withheld.${labelSuffix}`,
        });
        terminalReceiptAttempted = true;
        await this.receipts.record(receipt);
        throw sanitizedError(error);
      }
      const rawData = isRecord(snapshot.capturedResponse)
        ? snapshot.capturedResponse.data
        : undefined;
      let verification: VerificationResult | undefined;
      if (validation.status === "PASS" && snapshot.verify) {
        const verify = snapshot.verify;
        try {
          const verifierData = cloneDataForVerifier(rawData, false);
          if (!verifierData.ok) {
            throw new Error("Validated data could not be cloned for verification");
          }
          verification = normalizeVerificationResult(await verify(verifierData.value));
        } catch (error) {
          release();
          const receipt = this.#baseReceipt(snapshot, terms, "unknown", {
            mode: "failed",
            outcome: "dry-run",
            validation: validation.status,
            verification: "NOT_RUN",
            note: `Dry-run verifier failed. Nothing charged. Data withheld.${labelSuffix}`,
          });
          terminalReceiptAttempted = true;
          await this.receipts.record(receipt);
          // Fixed text only. Verifier error text is untrusted and
          // may carry instruction-bearing content, so it is never
          // copied into the thrown error.
          throw new Error(
            "Dry-run verifier failed. Nothing charged. Data withheld.",
          );
        }
      }
      const blocked = validation.status === "BLOCK";
      const verificationFailed = verification?.status === "FAIL";
      release();
      const receipt = this.#baseReceipt(snapshot, terms, "unknown", {
        mode: blocked ? "blocked" : verificationFailed ? "failed" : "dry-run",
        outcome: blocked ? "blocked" : "dry-run",
        validation: validation.status,
        verification: verification?.status ?? "SKIPPED",
        note: blocked
          ? `Dry-run blocked by validation. Nothing charged. Data quarantined and withheld.${labelSuffix}`
          : verificationFailed
            ? `Dry-run verification failed. Nothing charged. Data withheld.${labelSuffix}`
            : `Dry-run, nothing charged.${labelSuffix}`,
      });
      terminalReceiptAttempted = true;
      const storedReceipt = await this.receipts.record(receipt);
      return {
        terms: terms.terms,
        validation,
        verification,
        receipt: storedReceipt,
        data: blocked || verificationFailed ? undefined : rawData,
      };
    } catch (error) {
      if (!terminalReceiptAttempted) {
        release();
        const receipt = this.#baseReceipt(snapshot, terms, "unknown", {
          mode: "failed",
          outcome: "dry-run",
          note: `Dry-run failed before completion. Nothing charged. Data withheld.${labelSuffix}`,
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
   * environment (see buyLiveFromEnv) and never commit or log it. All
   * options, including the key format, are snapshotted and validated
   * before any fetch. The starter price-checks, authorizes a
   * reservation against the cap, and binds signing to that exact
   * quote: a changed amount, payee, scheme, asset, network, timeout,
   * extra, or resource at signing time is refused before signing.
   * The live 402 challenge is bound-validated in full before
   * signing, including resource metadata, non-selected accepts, and
   * unknown fields at every level, and an oversized
   * payment-required header is refused before the x402 library
   * decodes it. A literal private key in any raw caller header,
   * including a stripped payment header, is refused before any
   * fetch. Verifier failures throw fixed text with no verifier
   * error content copied into the message. Settlement is claimed
   * only when the payment response proves it, and retained
   * payment-response fields that fail their shape are replaced
   * with a fixed marker in the receipt instead of server-supplied
   * text.
   * Every post-signing path, including payment-response decoding and
   * proof, response header, status, and text reads, validation,
   * verification, and receipt construction, is guarded so the spend
   * is committed or held exactly once and exactly one terminal
   * receipt is attempted. Any failure after signing may have
   * happened holds the spend as settlement-unknown.
   */
  async buyLive(options: BuyOptions & { privateKey: string }): Promise<BuyResult> {
    const snapshotResult = snapshotBuyOptions(options, {
      mode: "live",
      keyValue: undefined,
      keyThrew: false,
      keyMissing: false,
    });
    if (!snapshotResult.ok) {
      const storedReceipt = await this.#recordSnapshotFailure(snapshotResult.failure);
      throw new LiveCallError(
        snapshotResult.failure.message,
        "failed-before-settlement",
        storedReceipt,
      );
    }
    return this.#buyLiveSnapshot(snapshotResult.snapshot);
  }

  /**
   * Live buy with the key read from POCKET_PRIVATE_KEY in the given
   * environment. This is the recommended key source. The environment
   * key and every buy option are read exactly once and validated
   * before any fetch. The key is never logged, never written to
   * disk, and never put in a receipt. A missing, malformed,
   * non-string, or whitespace-padded key is a terminal buy failure
   * and records a receipt before throwing, like every other buy
   * outcome.
   */
  async buyLiveFromEnv(
    options: BuyOptions,
    env: Record<string, string | undefined> = process.env,
  ): Promise<BuyResult> {
    const envRecord = isRecord(env) ? env : null;
    const keyRead = envRecord
      ? readOnce(envRecord, "POCKET_PRIVATE_KEY")
      : { value: undefined, threw: true };
    const snapshotResult = snapshotBuyOptions(options, {
      mode: "live-env",
      keyValue: keyRead.value,
      keyThrew: keyRead.threw,
      keyMissing: false,
    });
    if (!snapshotResult.ok) {
      await this.#recordSnapshotFailure(snapshotResult.failure);
      throw new Error(snapshotResult.failure.message);
    }
    return this.#buyLiveSnapshot(snapshotResult.snapshot);
  }

  async #buyLiveSnapshot(snapshot: BuySnapshot): Promise<BuyResult> {
    const privateKey = snapshot.privateKey as string;
    const terms = await this.#priceCheckForBuy(snapshot);
    const reservation = await this.#authorize(snapshot, terms);
    const quote: AuthorizedQuote = {
      serviceId: snapshot.serviceId,
      endpoint: snapshot.endpoint,
      resourceUrl: terms.resourceUrl,
      term: terms.term,
    };
    let reservationSettled = false;
    const settleReservation = (how: "commit" | "hold" | "release") => {
      if (reservationSettled) return;
      reservationSettled = true;
      if (how === "commit") this.cap.commit(reservation);
      else if (how === "hold") this.cap.holdSettlementUnknown(reservation);
      else this.cap.release(reservation);
    };

    let payer = "unknown";
    let paymentResponse: unknown;
    let settled = false;
    let mayHaveSigned = false;
    let refusedBeforeSigning = false;
    let refusalReason: string | undefined;
    let terminalReceiptAttempted = false;

    const fail = async (
      message: string,
      fields: Partial<Receipt> & Pick<Receipt, "mode" | "outcome" | "note">,
      how: "commit" | "hold" | "release",
    ): Promise<never> => {
      settleReservation(how);
      const receipt = this.#baseReceipt(snapshot, terms, payer, fields);
      terminalReceiptAttempted = true;
      const storedReceipt = await this.receipts.record(receipt);
      throw new LiveCallError(
        boundedRedactedText(message, 500, privateKey),
        fields.outcome,
        storedReceipt,
      );
    };

    try {
      let handle: LiveFetchHandle;
      try {
        const created: unknown = await createLiveFetch(privateKey, quote, {
          fetchFn: this.#fetchFn,
          ...this.#httpLimits,
        });
        if (!isRecord(created)) throw new Error("Live fetch handle was malformed");
        const fetchRead = readOnce(created, "fetch");
        const stateRead = readOnce(created, "state");
        const payerRead = readOnce(created, "payerAddress");
        if (
          !payerRead.threw &&
          typeof payerRead.value === "string" &&
          EVM_ADDRESS_PATTERN.test(payerRead.value)
        ) {
          payer = payerRead.value;
        }
        if (
          fetchRead.threw ||
          stateRead.threw ||
          payerRead.threw ||
          typeof fetchRead.value !== "function" ||
          !isRecord(stateRead.value) ||
          payer === "unknown"
        ) {
          throw new Error("Live fetch handle was malformed");
        }
        handle = {
          fetch: fetchRead.value as typeof fetch,
          state: stateRead.value as unknown as LiveFetchHandle["state"],
          payerAddress: payer,
        };
      } catch (error) {
        return fail(
          `Live call failed before signing: ${safeErrorMessage(error, privateKey)}`,
          {
            mode: "failed",
            outcome: "failed-before-settlement",
            note: "Live call failed before signing. Nothing was signed.",
          },
          "release",
        );
      }

      const snapshotSigningState = (): void => {
        try {
          const state: unknown = handle.state;
          if (!isRecord(state)) {
            mayHaveSigned = true;
            return;
          }
          const signingAttemptedRead = readOnce(state, "signingAttempted");
          const signedRead = readOnce(state, "signed");
          const refusedRead = readOnce(state, "refusedBeforeSigning");
          const reasonRead = readOnce(state, "refusalReason");
          if (
            signingAttemptedRead.threw ||
            signedRead.threw ||
            refusedRead.threw ||
            reasonRead.threw
          ) {
            mayHaveSigned = true;
            return;
          }
          mayHaveSigned =
            signingAttemptedRead.value === true || signedRead.value === true;
          refusedBeforeSigning = refusedRead.value === true;
          refusalReason =
            typeof reasonRead.value === "string"
              ? boundedRedactedText(reasonRead.value, 500, privateKey)
              : undefined;
        } catch {
          mayHaveSigned = true;
        }
      };

      let responseValue: unknown;
      try {
        responseValue = await handle.fetch(
          snapshot.endpoint,
          requestInitFromSnapshot(snapshot),
        );
      } catch (error) {
        snapshotSigningState();
        if (mayHaveSigned) {
          return fail(
            `Live call failed after signing may have happened: ${safeErrorMessage(error, privateKey)}`,
            {
              mode: "failed",
              outcome: "signed-settlement-unknown",
              chargedAtomic: terms.amount,
              note: "Live call failed after signing may have happened. Spend held as settlement-unknown, never released. Reconcile against the wallet before retrying.",
            },
            "hold",
          );
        }
        return fail(
          `Live call failed before signing: ${safeErrorMessage(error, privateKey)}`,
          {
            mode: "failed",
            outcome: refusedBeforeSigning ? "not-signed" : "failed-before-settlement",
            note: refusedBeforeSigning
              ? `Live call refused before signing. Nothing was signed. ${refusalReason ?? "Signing was refused."}`
              : "Live call failed before signing. Nothing was signed.",
          },
          "release",
        );
      }
      snapshotSigningState();

      // Snapshot the response exactly once inside the guarded region.
      // Garbage fetch results, throwing header, status, ok, or text
      // getters, and malformed payment-response values become clean
      // terminal failures with the spend held or released according
      // to whether signing may have happened.
      let responseStatus: number | null = null;
      let responseOk: boolean | null = null;
      let responseText: (() => Promise<unknown>) | null = null;
      let responseReadable = isRecord(responseValue) || typeof responseValue === "object";
      if (responseReadable && responseValue !== null) {
        const responseRecord = responseValue as Record<string, unknown>;
        const headersRead = readOnce(responseRecord, "headers");
        const statusRead = readOnce(responseRecord, "status");
        const okRead = readOnce(responseRecord, "ok");
        const textRead = readOnce(responseRecord, "text");
        if (statusRead.threw || okRead.threw || textRead.threw) {
          responseReadable = false;
        } else {
          responseStatus =
            typeof statusRead.value === "number" &&
            Number.isInteger(statusRead.value) &&
            statusRead.value >= 100 &&
            statusRead.value <= 599
              ? statusRead.value
              : null;
          responseOk = typeof okRead.value === "boolean" ? okRead.value : null;
          responseText =
            typeof textRead.value === "function"
              ? (textRead.value as () => Promise<unknown>).bind(responseValue)
              : null;
          if (
            responseStatus === null ||
            responseOk === null ||
            responseOk !== (responseStatus >= 200 && responseStatus <= 299)
          ) {
            responseReadable = false;
          }
        }
        let paymentHeader: unknown;
        let paymentHeaderReadable = true;
        if (headersRead.threw || !isRecord(headersRead.value)) {
          // Real Headers objects are not plain records, so accept any
          // object with a callable get read exactly once.
          const headersValue: unknown = headersRead.value;
          if (
            headersRead.threw ||
            headersValue === null ||
            (typeof headersValue !== "object" && typeof headersValue !== "function")
          ) {
            paymentHeaderReadable = false;
          } else {
            const getRead = readOnce(
              headersValue as Record<string, unknown>,
              "get",
            );
            if (getRead.threw || typeof getRead.value !== "function") {
              paymentHeaderReadable = false;
            } else {
              try {
                paymentHeader = (getRead.value as (name: string) => unknown).call(
                  headersValue,
                  "payment-response",
                );
              } catch {
                paymentHeaderReadable = false;
              }
            }
          }
        } else {
          const getRead = readOnce(headersRead.value, "get");
          if (getRead.threw || typeof getRead.value !== "function") {
            paymentHeaderReadable = false;
          } else {
            try {
              paymentHeader = (getRead.value as (name: string) => unknown).call(
                headersRead.value,
                "payment-response",
              );
            } catch {
              paymentHeaderReadable = false;
            }
          }
        }
        if (!paymentHeaderReadable) {
          paymentResponse = undefined;
          settled = false;
        } else if (paymentHeader !== null && typeof paymentHeader !== "string") {
          paymentResponse = { malformed: true };
          settled = false;
        } else {
          try {
            paymentResponse = sanitizePaymentResponse(
              decodePaymentResponse(paymentHeader as string | null),
            );
          } catch {
            paymentResponse = { malformed: true };
          }
          try {
            settled =
              paymentResponse !== undefined &&
              paymentResponseProvesSettlement(paymentResponse, quote, payer) === true;
          } catch {
            settled = false;
          }
        }
      } else {
        responseReadable = false;
      }

      if (!responseReadable) {
        if (settled) {
          return fail(
            "Live call settled but returned a malformed response",
            {
              mode: "failed",
              outcome: "settled",
              chargedAtomic: terms.amount,
              paymentResponse,
              note: "Payment settled but the response could not be read safely. Spend committed. Data withheld.",
            },
            "commit",
          );
        }
        if (mayHaveSigned) {
          return fail(
            "Live call returned a malformed response after signing",
            {
              mode: "failed",
              outcome: "signed-settlement-unknown",
              chargedAtomic: terms.amount,
              ...(paymentResponse !== undefined ? { paymentResponse } : {}),
              note: "Service returned a malformed response after signing and settlement is unproven. Spend held as settlement-unknown, never released.",
            },
            "hold",
          );
        }
        return fail(
          "Live call returned a malformed response before signing",
          {
            mode: "failed",
            outcome: refusedBeforeSigning ? "not-signed" : "failed-before-settlement",
            note: "Service returned a malformed response before signing. Nothing was signed.",
          },
          "release",
        );
      }

      const status = responseStatus as number;
      if (!responseOk) {
        if (settled) {
          return fail(
            `Live call settled but returned HTTP ${status}`,
            {
              mode: "failed",
              outcome: "settled",
              chargedAtomic: terms.amount,
              paymentResponse,
              note: `Payment settled but the service returned HTTP ${status}. Spend committed. Data withheld.`,
            },
            "commit",
          );
        }
        if (mayHaveSigned) {
          return fail(
            `Live call returned HTTP ${status} after signing`,
            {
              mode: "failed",
              outcome: "signed-settlement-unknown",
              chargedAtomic: terms.amount,
              ...(paymentResponse !== undefined ? { paymentResponse } : {}),
              note: `Service returned HTTP ${status} after signing and settlement is unproven. Spend held as settlement-unknown, never released.`,
            },
            "hold",
          );
        }
        return fail(
          `Live call failed with HTTP ${status} before signing`,
          {
            mode: "failed",
            outcome: refusedBeforeSigning ? "not-signed" : "failed-before-settlement",
            note: refusedBeforeSigning
              ? `Service returned HTTP ${status} and signing was refused. Nothing was signed. ${refusalReason ?? "Signing was refused."}`
              : `Service returned HTTP ${status} before signing. Nothing was signed.`,
          },
          "release",
        );
      }

      if (!settled) {
        if (mayHaveSigned) {
          return fail(
            "Live call returned success without proof of settlement",
            {
              mode: "failed",
              outcome: "signed-settlement-unknown",
              chargedAtomic: terms.amount,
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
        if (!responseText) throw new Error("Response text was unavailable");
        const textValue: unknown = await responseText();
        if (
          typeof textValue !== "string" ||
          textValue.length > this.#httpLimits.maxResponseBytes
        ) {
          throw new Error("Response text was malformed or oversized");
        }
        payload = JSON.parse(textValue) as unknown;
      } catch (error) {
        return fail(
          `Live call settled but returned invalid JSON: ${safeErrorMessage(error, privateKey)}`,
          {
            mode: "failed",
            outcome: "settled",
            chargedAtomic: terms.amount,
            paymentResponse,
            note: "Payment settled but the response was not valid JSON. Spend committed. Data withheld.",
          },
          "commit",
        );
      }

      let validation: ValidationResult;
      try {
        const rawValidation: unknown = validateEnvelope(payload, {
          expectedServiceId: snapshot.serviceId,
          ...(snapshot.requiredDataFields
            ? { requiredDataFields: [...snapshot.requiredDataFields] }
            : {}),
          ...(snapshot.dataSchema ? { dataSchema: snapshot.dataSchema } : {}),
        });
        const validationSnapshot = snapshotValidationResult(rawValidation, privateKey);
        if (!validationSnapshot) throw new Error("Validation returned a malformed result");
        validation = validationSnapshot;
      } catch (error) {
        return fail(
          `Live call settled but response validation failed: ${safeErrorMessage(error, privateKey)}`,
          {
            mode: "failed",
            outcome: "settled",
            chargedAtomic: terms.amount,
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
      if (validation.status === "PASS" && snapshot.verify) {
        const verify = snapshot.verify;
        try {
          const verifierData = cloneDataForVerifier(rawData, true);
          if (!verifierData.ok) {
            throw new Error("Validated data could not be cloned for verification");
          }
          verification = normalizeVerificationResult(await verify(verifierData.value));
        } catch {
          // Fixed text only. Verifier error text is untrusted and
          // may carry instruction-bearing content, so it is never
          // copied into the thrown error.
          return fail(
            "Live call settled but the verifier failed. Spend committed. Data withheld.",
            {
              mode: "failed",
              outcome: "settled",
              chargedAtomic: terms.amount,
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
      const receipt = this.#baseReceipt(snapshot, terms, payer, {
        mode: blocked ? "blocked" : verificationFailed ? "failed" : "live",
        outcome: "settled",
        chargedAtomic: terms.amount,
        validation: validation.status,
        verification: verification?.status ?? "SKIPPED",
        paymentResponse,
        note: blocked
          ? "Live call paid and settled, response blocked by validation and quarantined. Data withheld."
          : verificationFailed
            ? "Live call paid and settled, verification failed. Data withheld."
            : "Live call paid, settled, and validated.",
      });
      terminalReceiptAttempted = true;
      const storedReceipt = await this.receipts.record(receipt);
      return {
        terms: terms.terms,
        validation,
        verification,
        receipt: storedReceipt,
        data: blocked || verificationFailed ? undefined : rawData,
      };
    } catch (error) {
      if (terminalReceiptAttempted) throw error;
      if (settled) {
        return fail(
          `Live call settled but failed before completion: ${safeErrorMessage(error, privateKey)}`,
          {
            mode: "failed",
            outcome: "settled",
            chargedAtomic: terms.amount,
            paymentResponse,
            note: "Payment settled but the call failed before completion. Spend committed. Data withheld.",
          },
          "commit",
        );
      }
      if (mayHaveSigned) {
        return fail(
          `Live call failed after signing may have happened: ${safeErrorMessage(error, privateKey)}`,
          {
            mode: "failed",
            outcome: "signed-settlement-unknown",
            chargedAtomic: terms.amount,
            ...(paymentResponse !== undefined ? { paymentResponse } : {}),
            note: "Live call failed after signing may have happened. Spend held as settlement-unknown, never released. Reconcile against the wallet before retrying.",
          },
          "hold",
        );
      }
      return fail(
        `Live call failed before signing: ${safeErrorMessage(error, privateKey)}`,
        {
          mode: "failed",
          outcome: refusedBeforeSigning ? "not-signed" : "failed-before-settlement",
          note: "Live call failed before signing. Nothing was signed.",
        },
        "release",
      );
    }
  }
}
