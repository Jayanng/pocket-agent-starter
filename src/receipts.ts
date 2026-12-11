import { createHash } from "node:crypto";
import { lstatSync, readlinkSync, realpathSync, statSync, type Stats } from "node:fs";
import {
  appendFile,
  link,
  lstat,
  open,
  readFile,
  rename,
  stat,
  unlink,
  type FileHandle,
} from "node:fs/promises";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import type { Receipt } from "./types.js";

/**
 * Receipt with the optional asset and payer identity fields. The
 * intersection keeps this module compiling whether or not the Receipt
 * type already declares those optional fields.
 */
type ReceiptWithIdentity = Receipt & { asset?: string; payer?: string };

export class ReceiptPersistenceError extends Error {
  readonly code = "RECEIPT_PERSISTENCE_FAILED";
  readonly receipt: Receipt;
  constructor(receipt: Receipt, cause: unknown) {
    super(
      `Receipt ${receipt.id} could not be persisted to the receipt file; ` +
        `it is held in memory only and must be reconciled: ${
          cause instanceof Error ? cause.message : String(cause)
        }`,
    );
    this.name = "ReceiptPersistenceError";
    this.receipt = receipt;
  }
}

export class DuplicateReceiptError extends Error {
  readonly code = "RECEIPT_DUPLICATE_ID";
  constructor(id: string) {
    super(`Receipt id ${id} is already recorded; duplicate receipts are refused`);
    this.name = "DuplicateReceiptError";
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Bounds for JSON cloning. A payment response is a flat settlement
 * record, so depth 100, 10,000 nodes, and 1,000,000 total string and
 * key characters are generous. Anything past a bound is refused with
 * a plain Error before it is stored, so a deep or huge response can
 * never make record(), entries(), or serialization throw a
 * RangeError from unbounded recursion. Cloning and freezing are
 * iterative, with explicit stacks, for the same reason.
 */
const MAX_JSON_DEPTH = 100;
const MAX_JSON_NODES = 10_000;
const MAX_JSON_STRING_CHARS = 1_000_000;

interface JsonLimits {
  maxDepth: number;
  maxNodes: number;
  maxStringChars: number;
}

const PAYMENT_RESPONSE_LIMITS: JsonLimits = {
  maxDepth: MAX_JSON_DEPTH,
  maxNodes: MAX_JSON_NODES,
  maxStringChars: MAX_JSON_STRING_CHARS,
};

/** entries() clones the whole receipt, so allow the wrapper overhead. */
const RECEIPT_CLONE_LIMITS: JsonLimits = {
  maxDepth: MAX_JSON_DEPTH + 1,
  maxNodes: MAX_JSON_NODES + 64,
  maxStringChars: MAX_JSON_STRING_CHARS + 200_000,
};

function deepFreeze<T>(value: T): T {
  const seen = new Set<object>();
  const stack: unknown[] = [value];
  let nodes = 0;
  while (stack.length > 0) {
    const item = stack.pop();
    if (item === null || typeof item !== "object" || seen.has(item)) continue;
    seen.add(item);
    nodes += 1;
    if (nodes > MAX_JSON_NODES + 128) {
      throw new Error("Receipt is too large to freeze safely");
    }
    for (const child of Object.values(item as Record<string, unknown>)) {
      stack.push(child);
    }
    Object.freeze(item);
  }
  return value;
}

interface CloneFrame {
  source: object;
  target: Record<string, unknown> | unknown[];
  keys: string[];
  index: number;
  isArray: boolean;
  depth: number;
}

/**
 * Clone a value exactly as JSON would carry it, refusing anything
 * JSON cannot carry exactly instead of silently changing it:
 * circular references, BigInt, functions, symbols, undefined members,
 * non-finite numbers, negative zero, Date, Map, Set, RegExp, typed
 * arrays and every other non-plain object, symbol keys,
 * non-enumerable properties, accessor properties (the getter is
 * never invoked; the descriptor alone refuses it), sparse arrays,
 * and arrays with extra properties. Each property descriptor is read
 * exactly once and the clone is built from that snapshot, so a
 * flipping getter or proxy cannot make the stored clone differ from
 * what was validated. Depth, node, and string-size bounds are
 * enforced while cloning, iteratively, so refusal is a plain Error,
 * never a stack overflow.
 */
function cloneJson(value: unknown, label: string, limits: JsonLimits): unknown {
  let nodes = 0;
  let stringChars = 0;
  const countNode = (depth: number): void => {
    nodes += 1;
    if (nodes > limits.maxNodes) {
      throw new Error(`${label} exceeds ${limits.maxNodes} JSON nodes`);
    }
    if (depth > limits.maxDepth) {
      throw new Error(`${label} exceeds JSON depth ${limits.maxDepth}`);
    }
  };
  const countString = (text: string): void => {
    stringChars += text.length;
    if (stringChars > limits.maxStringChars) {
      throw new Error(`${label} exceeds ${limits.maxStringChars} JSON string characters`);
    }
  };
  const primitive = (item: unknown): { ok: boolean; value: unknown } => {
    if (item === null || typeof item === "boolean") return { ok: true, value: item };
    if (typeof item === "string") {
      countString(item);
      return { ok: true, value: item };
    }
    if (typeof item === "number") {
      if (!Number.isFinite(item)) throw new Error(`${label} contains a non-finite number`);
      if (Object.is(item, -0)) throw new Error(`${label} contains negative zero`);
      return { ok: true, value: item };
    }
    return { ok: false, value: undefined };
  };
  const containerFrame = (source: object, depth: number): CloneFrame => {
    if (Object.getOwnPropertySymbols(source).length > 0) {
      throw new Error(`${label} contains a symbol key`);
    }
    if (Array.isArray(source)) {
      if (Object.getPrototypeOf(source) !== Array.prototype) {
        throw new Error(`${label} contains a non-plain array`);
      }
      const lengthDescriptor = Object.getOwnPropertyDescriptor(source, "length");
      const length = lengthDescriptor?.value as unknown;
      if (typeof length !== "number" || !Number.isSafeInteger(length) || length < 0) {
        throw new Error(`${label} contains an array with an invalid length`);
      }
      if (length > limits.maxNodes) {
        throw new Error(`${label} exceeds ${limits.maxNodes} JSON nodes`);
      }
      const ownNames = Object.getOwnPropertyNames(source);
      const keys = Object.keys(source);
      if (ownNames.length !== length + 1 || keys.length !== length) {
        throw new Error(`${label} contains a sparse array or an array with extra properties`);
      }
      return {
        source,
        target: new Array<unknown>(length),
        keys: Array.from({ length }, (_unused, index) => String(index)),
        index: 0,
        isArray: true,
        depth,
      };
    }
    const prototype = Object.getPrototypeOf(source) as unknown;
    if (prototype !== Object.prototype && prototype !== null) {
      throw new Error(`${label} contains a non-plain object`);
    }
    const keys = Object.keys(source);
    if (Object.getOwnPropertyNames(source).length !== keys.length) {
      throw new Error(`${label} contains a non-enumerable property`);
    }
    if (keys.length > limits.maxNodes) {
      throw new Error(`${label} exceeds ${limits.maxNodes} JSON nodes`);
    }
    return { source, target: {}, keys, index: 0, isArray: false, depth };
  };

  countNode(1);
  const rootPrimitive = primitive(value);
  if (rootPrimitive.ok) return rootPrimitive.value;
  if (value === null || typeof value !== "object") {
    throw new Error(`${label} is not JSON-serializable`);
  }
  const rootFrame = containerFrame(value, 1);
  const ancestors = new Set<object>([value]);
  const stack: CloneFrame[] = [rootFrame];
  while (stack.length > 0) {
    const frame = stack[stack.length - 1] as CloneFrame;
    if (frame.index >= frame.keys.length) {
      ancestors.delete(frame.source);
      stack.pop();
      continue;
    }
    const key = frame.keys[frame.index] as string;
    frame.index += 1;
    countString(key);
    const descriptor = Object.getOwnPropertyDescriptor(frame.source, key);
    if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) {
      throw new Error(
        `${label} contains a sparse, non-enumerable, or accessor property`,
      );
    }
    const child: unknown = descriptor.value;
    const childDepth = frame.depth + 1;
    countNode(childDepth);
    const assign = (cloned: unknown): void => {
      if (frame.isArray) {
        (frame.target as unknown[])[Number(key)] = cloned;
      } else {
        Object.defineProperty(frame.target, key, {
          value: cloned,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    };
    const childPrimitive = primitive(child);
    if (childPrimitive.ok) {
      assign(childPrimitive.value);
      continue;
    }
    if (child === null || typeof child !== "object") {
      throw new Error(`${label} is not JSON-serializable`);
    }
    if (ancestors.has(child)) {
      throw new Error(`${label} contains a circular reference`);
    }
    const childFrame = containerFrame(child, childDepth);
    assign(childFrame.target);
    ancestors.add(child);
    stack.push(childFrame);
  }
  return rootFrame.target;
}

const MODES = ["dry-run", "live", "refused", "blocked", "failed"] as const;
const OUTCOMES = [
  "not-signed",
  "failed-before-settlement",
  "signed-settlement-unknown",
  "settled",
  "dry-run",
  "refused",
  "blocked",
] as const;
const VALIDATIONS = ["PASS", "BLOCK", "NOT_RUN"] as const;
const VERIFICATIONS = ["PASS", "FAIL", "SKIPPED", "NOT_RUN"] as const;
const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const TX_HASH = /^0x[0-9a-fA-F]{64}$/;
/**
 * Settlement-unknown payment response shapes, mirroring the agent
 * sanitizer field for field. The agent retains only known fields,
 * replaces a present field that fails its shape with the fixed
 * "[invalid]" marker, and replaces error text with the fixed
 * "error reported" marker, so a receipt the agent produced always
 * passes this validation, and a caller-constructed or hand-edited
 * response carrying raw server text, a malformed known field, or an
 * unknown field is refused instead of stored verbatim.
 */
const INVALID_PAYMENT_FIELD = "[invalid]";
const CAIP2_NETWORK = /^[a-z0-9-]{3,8}:[-_A-Za-z0-9]{1,32}$/;
const PAYMENT_SCHEME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$/;
const PAYMENT_HASH_FIELDS = ["transaction", "txHash", "transactionHash"] as const;
const PAYMENT_ADDRESS_FIELDS = [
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
const PAYMENT_AMOUNT_FIELDS = ["amount", "amountAtomic", "value"] as const;
const PAYMENT_CHAIN_FIELDS = ["chainId", "networkId"] as const;
const PAYMENT_ERROR_FIELDS = ["errorReason", "error", "errorMessage"] as const;
const PAYMENT_RESOURCE_FIELDS = ["resource", "resourceUrl", "url"] as const;
const PAYMENT_RESPONSE_FIELDS = new Set<string>([
  "success",
  ...PAYMENT_HASH_FIELDS,
  "network",
  ...PAYMENT_ADDRESS_FIELDS,
  "scheme",
  ...PAYMENT_AMOUNT_FIELDS,
  ...PAYMENT_CHAIN_FIELDS,
  ...PAYMENT_ERROR_FIELDS,
  ...PAYMENT_RESOURCE_FIELDS,
]);

function isValidPaymentResourceUrl(value: unknown): boolean {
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
 * Shape-validate a settlement-unknown payment response with the
 * exact shapes the agent sanitizer retains. Every key must be a
 * known settlement field, each known field must either conform or
 * carry the fixed "[invalid]" marker, error fields must carry only
 * the fixed "error reported" marker, and a resource record must
 * hold exactly one url entry that conforms or carries the marker.
 * Refusal messages name the field only, never its value, so raw
 * server text cannot propagate through the error either.
 */
function validateSettlementUnknownPaymentResponse(
  value: Record<string, unknown>,
  where: string,
): void {
  const refuse = (field: string): never => {
    throw new Error(
      `${where} settlement-unknown payment response has a malformed ${field} field`,
    );
  };
  for (const field of Object.keys(value)) {
    if (!PAYMENT_RESPONSE_FIELDS.has(field)) {
      throw new Error(
        `${where} settlement-unknown payment response has an unknown field`,
      );
    }
  }
  const checkString = (
    field: string,
    shape: (candidate: string) => boolean,
  ): void => {
    const fieldValue = value[field];
    if (fieldValue === undefined || fieldValue === INVALID_PAYMENT_FIELD) return;
    if (typeof fieldValue !== "string" || !shape(fieldValue)) refuse(field);
  };
  for (const field of PAYMENT_HASH_FIELDS) {
    checkString(field, (candidate) => TX_HASH.test(candidate));
  }
  checkString("network", (candidate) => CAIP2_NETWORK.test(candidate));
  for (const field of PAYMENT_ADDRESS_FIELDS) {
    checkString(field, (candidate) => EVM_ADDRESS.test(candidate));
  }
  checkString("scheme", (candidate) => PAYMENT_SCHEME.test(candidate));
  for (const field of PAYMENT_AMOUNT_FIELDS) {
    const amount = value[field];
    if (amount === undefined || amount === INVALID_PAYMENT_FIELD) continue;
    const conforms =
      (typeof amount === "string" && /^\d{1,78}$/.test(amount)) ||
      (typeof amount === "number" && Number.isSafeInteger(amount) && amount >= 0);
    if (!conforms) refuse(field);
  }
  for (const field of PAYMENT_CHAIN_FIELDS) {
    const chainId = value[field];
    if (chainId === undefined || chainId === INVALID_PAYMENT_FIELD) continue;
    const conforms =
      (typeof chainId === "string" && /^\d{1,20}$/.test(chainId)) ||
      (typeof chainId === "number" &&
        Number.isSafeInteger(chainId) &&
        chainId > 0);
    if (!conforms) refuse(field);
  }
  for (const field of PAYMENT_ERROR_FIELDS) {
    const errorValue = value[field];
    if (errorValue !== undefined && errorValue !== "error reported") {
      refuse(field);
    }
  }
  for (const field of PAYMENT_RESOURCE_FIELDS) {
    const resource = value[field];
    if (resource === undefined || resource === INVALID_PAYMENT_FIELD) continue;
    if (typeof resource === "string") {
      if (!isValidPaymentResourceUrl(resource)) refuse(field);
      continue;
    }
    if (
      !isRecord(resource) ||
      Object.keys(resource).length !== 1 ||
      !("url" in resource) ||
      (resource.url !== INVALID_PAYMENT_FIELD &&
        !isValidPaymentResourceUrl(resource.url))
    ) {
      refuse(field);
    }
  }
}

function presentFields(
  record: Record<string, unknown>,
  names: string[],
): unknown[] {
  const values: unknown[] = [];
  for (const name of names) {
    const value = record[name];
    if (value !== undefined) values.push(value);
  }
  return values;
}

/**
 * Every address alias in a settled payment response must match the
 * receipt field it names. If the response carries an asset or payer
 * alias but the receipt asset or payer is absent or "unknown", the
 * response is unverifiable against the receipt and is refused, not
 * merely checked for address shape.
 */
function requireAddressAliasesMatch(
  values: unknown[],
  expected: string | undefined,
  field: string,
  where: string,
): void {
  for (const value of values) {
    if (typeof value !== "string" || !EVM_ADDRESS.test(value)) {
      throw new Error(`${where} settled payment response has a malformed ${field} field`);
    }
    if (expected === undefined || expected === "unknown") {
      throw new Error(
        `${where} settled payment response ${field} is unverifiable: the receipt has no ${field}`,
      );
    }
    if (value.toLowerCase() !== expected.toLowerCase()) {
      throw new Error(
        `${where} settled payment response ${field} does not match the receipt`,
      );
    }
  }
}

/**
 * Payment-response consistency for caller-constructed receipts. A
 * settled receipt must carry a payment response that proves
 * settlement against the receipt itself: success with no non-empty
 * error field, the exact receipt network, one well-formed transaction
 * hash, and every amount, payee, asset, payer, scheme, chain, or
 * resource field present matching the quoted amount, payee, asset,
 * payer, network, service, and endpoint. Asset aliases (asset,
 * token, tokenAddress) must match the receipt asset and payer
 * aliases (payer, payerAddress, from) must match the receipt payer;
 * a response carrying either while the receipt lacks it or records
 * it as unknown is unverifiable and refused. A settled response
 * carries no error field at all, matching what the agent retains,
 * and unknown extra fields on a settled response stay bounded exact
 * JSON. A settlement-unknown receipt may carry the decoded response
 * that failed to prove settlement, including the malformed marker,
 * but it must have the exact shape the agent sanitizer retains: a
 * record with a boolean success field, only known settlement
 * fields, each conforming or carrying the fixed "[invalid]" marker,
 * error fields carrying only the fixed "error reported" marker, or
 * exactly the malformed marker. Raw server text and unknown fields
 * are refused, never stored verbatim. Any other outcome must carry
 * no payment
 * response at all. This checks internal consistency only; it does
 * not verify the transaction on chain. The value checked here is
 * always the bounded JSON clone, never the caller's object.
 */
function validatePaymentResponse(
  receipt: ReceiptWithIdentity,
  value: unknown,
  where: string,
): void {
  if (receipt.outcome === "settled") {
    if (!isRecord(value) || value.success !== true) {
      throw new Error(`${where} settled receipt needs a successful payment response`);
    }
    for (const field of PAYMENT_ERROR_FIELDS) {
      if (field in value) {
        throw new Error(`${where} settled payment response carries an error field`);
      }
    }
    if (value.network !== receipt.network) {
      throw new Error(`${where} settled payment response network does not match the receipt`);
    }
    const hashes = presentFields(value, ["transaction", "txHash", "transactionHash"]);
    if (
      hashes.length === 0 ||
      !hashes.every((hash) => typeof hash === "string" && TX_HASH.test(hash)) ||
      new Set((hashes as string[]).map((hash) => hash.toLowerCase())).size !== 1
    ) {
      throw new Error(`${where} settled payment response needs one well-formed transaction hash`);
    }
    for (const amount of presentFields(value, ["amount", "amountAtomic", "value"])) {
      const matches =
        typeof amount === "string"
          ? /^\d+$/.test(amount) && BigInt(amount) === BigInt(receipt.chargedAtomic)
          : typeof amount === "number" &&
            Number.isSafeInteger(amount) &&
            BigInt(amount) === BigInt(receipt.chargedAtomic);
      if (!matches) {
        throw new Error(`${where} settled payment response amount does not match the charge`);
      }
    }
    requireAddressAliasesMatch(
      presentFields(value, ["payTo", "payee", "recipient", "to"]),
      receipt.payTo,
      "payee",
      where,
    );
    requireAddressAliasesMatch(
      presentFields(value, ["asset", "token", "tokenAddress"]),
      receipt.asset,
      "asset",
      where,
    );
    requireAddressAliasesMatch(
      presentFields(value, ["payer", "payerAddress", "from"]),
      receipt.payer,
      "payer",
      where,
    );
    for (const scheme of presentFields(value, ["scheme"])) {
      if (scheme !== "exact") {
        throw new Error(`${where} settled payment response scheme is not exact`);
      }
    }
    const expectedChainId = receipt.network.startsWith("eip155:")
      ? Number(receipt.network.slice("eip155:".length))
      : undefined;
    for (const chainId of presentFields(value, ["chainId", "networkId"])) {
      const parsed =
        typeof chainId === "string" && /^\d+$/.test(chainId) ? Number(chainId) : chainId;
      if (expectedChainId === undefined || parsed !== expectedChainId) {
        throw new Error(`${where} settled payment response chain does not match the receipt`);
      }
    }
    for (const resource of presentFields(value, ["resource", "resourceUrl", "url"])) {
      const resourceUrl =
        isRecord(resource) &&
        Object.keys(resource).length === 1 &&
        "url" in resource
          ? resource.url
          : isRecord(resource)
            ? undefined
            : resource;
      let bound = false;
      if (typeof resourceUrl === "string" && isValidPaymentResourceUrl(resourceUrl)) {
        try {
          const resourceParsed = new URL(resourceUrl);
          const endpointParsed = new URL(receipt.endpoint);
          const resourcePath = resourceParsed.pathname.replace(/\/+$/, "");
          const endpointPath = endpointParsed.pathname.replace(/\/+$/, "");
          const segments = resourceParsed.pathname
            .split("/")
            .filter(Boolean)
            .map((segment) => {
              try {
                return decodeURIComponent(segment);
              } catch {
                return segment;
              }
            });
          bound =
            resourceParsed.protocol === "https:" &&
            resourceParsed.origin === endpointParsed.origin &&
            resourcePath.length > 1 &&
            (endpointPath === resourcePath || endpointPath.startsWith(`${resourcePath}/`)) &&
            segments.includes(receipt.serviceId);
        } catch {
          bound = false;
        }
      }
      if (!bound) {
        throw new Error(`${where} settled payment response resource is not bound to the receipt`);
      }
    }
    return;
  }
  if (receipt.outcome === "signed-settlement-unknown") {
    if (value === undefined) return;
    const malformedMarker =
      isRecord(value) && value.malformed === true && Object.keys(value).length === 1;
    if (!malformedMarker && (!isRecord(value) || typeof value.success !== "boolean")) {
      throw new Error(
        `${where} settlement-unknown payment response must be a decoded response or the malformed marker`,
      );
    }
    if (!malformedMarker) {
      validateSettlementUnknownPaymentResponse(
        value as Record<string, unknown>,
        where,
      );
    }
    return;
  }
  if (value !== undefined) {
    throw new Error(`${where} payment response is only allowed on settled or settlement-unknown receipts`);
  }
}

const RECEIPT_FIELDS = [
  "id", "at", "mode", "outcome", "serviceId", "endpoint",
  "quotedAtomic", "chargedAtomic", "network", "payTo",
  "asset", "payer", "validation", "verification",
  "paymentResponse", "note",
] as const;

/**
 * Validate and normalize a receipt into a frozen clone holding only
 * the known receipt fields. Every known field, including asset,
 * payer, and paymentResponse, is read from the caller's object
 * exactly once into a snapshot, the payment response is cloned
 * through the bounded exact JSON clone first, and only the snapshot
 * and clone are validated and stored. A getter that flips its answer
 * after the first read therefore cannot make the stored combination,
 * amounts, or totals differ from what was validated, and mutating
 * the caller's object afterwards cannot change the stored receipt.
 */
function normalizeReceipt(value: unknown, line: number): ReceiptWithIdentity {
  const where = line > 0 ? `Receipt log line ${line}` : "Receipt";
  let recordValue: boolean;
  try {
    recordValue = isRecord(value);
  } catch {
    throw new Error(`${where} could not be read`);
  }
  if (!recordValue) throw new Error(`${where} is not a JSON object`);
  const receiptValue = value as Record<string, unknown>;
  // A throwing getter or proxy trap must never propagate its own
  // message, which can carry arbitrary caller text. Every field read
  // is wrapped in a fixed-message error naming only the field.
  const readField = (field: string): unknown => {
    try {
      return receiptValue[field];
    } catch {
      throw new Error(`${where} ${field} field could not be read`);
    }
  };
  // The payment response is read and cloned first, before any other
  // field getter runs, so no later getter can mutate the response
  // object between its snapshot and its clone.
  const paymentResponseValue = readField("paymentResponse");
  let paymentResponse: unknown;
  if (paymentResponseValue !== undefined) {
    try {
      paymentResponse = cloneJson(
        paymentResponseValue,
        `${where} paymentResponse`,
        PAYMENT_RESPONSE_LIMITS,
      );
    } catch (error) {
      // cloneJson refusal messages all carry its label. Anything else
      // came from a proxy trap inside the response and is replaced
      // with a fixed message so trap text never propagates verbatim.
      if (
        error instanceof Error &&
        error.message.startsWith(`${where} paymentResponse`)
      ) {
        throw error;
      }
      throw new Error(`${where} paymentResponse field could not be read`);
    }
  }
  const snapshot: Record<string, unknown> = {};
  for (const field of RECEIPT_FIELDS) {
    if (field !== "paymentResponse") snapshot[field] = readField(field);
  }
  const stringFields = [
    "id", "at", "mode", "outcome", "serviceId", "endpoint",
    "quotedAtomic", "chargedAtomic", "network", "payTo",
    "validation", "verification", "note",
  ] as const;
  for (const field of stringFields) {
    if (typeof snapshot[field] !== "string") {
      throw new Error(`${where} has no string ${field} field`);
    }
    if ((snapshot[field] as string).length > 10_000) {
      throw new Error(`${where} ${field} field exceeds 10000 characters`);
    }
  }
  for (const field of ["asset", "payer"] as const) {
    const identity = snapshot[field];
    if (
      identity !== undefined &&
      (typeof identity !== "string" ||
        (identity !== "unknown" && !EVM_ADDRESS.test(identity)))
    ) {
      throw new Error(`${where} ${field} is neither unknown nor an EVM address`);
    }
  }
  const receipt = snapshot as unknown as ReceiptWithIdentity;
  if (receipt.id.trim().length === 0 || /[\s\u0000-\u001f\u007f]/.test(receipt.id)) {
    throw new Error(`${where} has an invalid id`);
  }
  if (Number.isNaN(Date.parse(receipt.at))) {
    throw new Error(`${where} has an invalid at timestamp`);
  }
  if (!MODES.includes(receipt.mode)) throw new Error(`${where} has an unknown mode`);
  if (!OUTCOMES.includes(receipt.outcome)) throw new Error(`${where} has an unknown outcome`);
  if (!VALIDATIONS.includes(receipt.validation)) {
    throw new Error(`${where} has an unknown validation value`);
  }
  if (!VERIFICATIONS.includes(receipt.verification)) {
    throw new Error(`${where} has an unknown verification value`);
  }
  if (!/^\d+$/.test(receipt.quotedAtomic) || !/^\d+$/.test(receipt.chargedAtomic)) {
    throw new Error(`${where} has a non-atomic amount`);
  }
  if (receipt.serviceId.trim().length === 0 || receipt.endpoint.trim().length === 0) {
    throw new Error(`${where} has an empty serviceId or endpoint`);
  }
  if (receipt.payTo !== "unknown" && !EVM_ADDRESS.test(receipt.payTo)) {
    throw new Error(`${where} payTo is neither unknown nor an EVM address`);
  }
  // Mode, outcome, validation, verification, and amounts must form a
  // combination the agent can actually produce. A caller-constructed
  // receipt cannot claim, for example, a dry-run that settled, a live
  // call that charged nothing, or a charge above the quote.
  const allowedOutcomes: Record<Receipt["mode"], readonly Receipt["outcome"][]> = {
    "dry-run": ["dry-run"],
    live: ["settled"],
    refused: ["refused"],
    blocked: ["blocked", "settled"],
    failed: [
      "not-signed",
      "failed-before-settlement",
      "dry-run",
      "signed-settlement-unknown",
      "settled",
    ],
  };
  if (!allowedOutcomes[receipt.mode].includes(receipt.outcome)) {
    throw new Error(`${where} has an impossible mode and outcome combination`);
  }
  const quoted = BigInt(receipt.quotedAtomic);
  const charged = BigInt(receipt.chargedAtomic);
  if (charged > quoted) {
    throw new Error(`${where} chargedAtomic exceeds quotedAtomic`);
  }
  if (receipt.outcome === "settled" || receipt.outcome === "signed-settlement-unknown") {
    if (quoted === 0n || charged !== quoted) {
      throw new Error(`${where} settled or held charge must equal a positive quote`);
    }
  } else if (charged !== 0n) {
    throw new Error(`${where} chargedAtomic must be zero when nothing settled or is held`);
  }
  if (quoted === 0n) {
    if (receipt.network !== "unknown" || receipt.payTo !== "unknown") {
      throw new Error(`${where} zero quote must have unknown network and payTo`);
    }
  } else if (!/^[a-z0-9]+:[^\s]+$/i.test(receipt.network) || !EVM_ADDRESS.test(receipt.payTo)) {
    throw new Error(`${where} positive quote needs a CAIP-2 network and EVM payTo`);
  }
  const validationPairOk = (() => {
    switch (receipt.mode) {
      case "dry-run":
      case "live":
        return (
          receipt.validation === "PASS" &&
          (receipt.verification === "PASS" || receipt.verification === "SKIPPED")
        );
      case "refused":
        return receipt.validation === "NOT_RUN" && receipt.verification === "NOT_RUN";
      case "blocked":
        return receipt.outcome === "settled"
          ? receipt.validation === "BLOCK" && receipt.verification === "SKIPPED"
          : (receipt.validation === "BLOCK" && receipt.verification === "SKIPPED") ||
              (receipt.validation === "NOT_RUN" && receipt.verification === "NOT_RUN");
      case "failed":
        if (receipt.outcome === "dry-run") {
          return (
            (receipt.validation === "PASS" &&
              (receipt.verification === "FAIL" || receipt.verification === "NOT_RUN")) ||
            (receipt.validation === "NOT_RUN" && receipt.verification === "NOT_RUN")
          );
        }
        if (receipt.outcome === "settled") {
          return (
            ((receipt.validation === "NOT_RUN" || receipt.validation === "PASS") &&
              (receipt.verification === "NOT_RUN" || receipt.verification === "FAIL")) ||
            (receipt.validation === "BLOCK" && receipt.verification === "SKIPPED")
          );
        }
        return receipt.validation === "NOT_RUN" && receipt.verification === "NOT_RUN";
    }
  })();
  if (!validationPairOk) {
    throw new Error(`${where} has an impossible validation and verification combination`);
  }
  const normalized: ReceiptWithIdentity = {
    id: receipt.id,
    at: receipt.at,
    mode: receipt.mode,
    outcome: receipt.outcome,
    serviceId: receipt.serviceId,
    endpoint: receipt.endpoint,
    quotedAtomic: receipt.quotedAtomic,
    chargedAtomic: receipt.chargedAtomic,
    network: receipt.network,
    payTo: receipt.payTo,
    validation: receipt.validation,
    verification: receipt.verification,
    note: receipt.note,
  };
  if (receipt.asset !== undefined) normalized.asset = receipt.asset;
  if (receipt.payer !== undefined) normalized.payer = receipt.payer;
  if (paymentResponse !== undefined) {
    normalized.paymentResponse = paymentResponse;
  }
  validatePaymentResponse(normalized, paymentResponse, where);
  return deepFreeze(normalized);
}

/**
 * Canonical target path for queue, lock, cache, and append identity.
 * Symlinks are followed by hand, including dangling symlinks whose
 * target does not exist yet, so a dangling link and its future target
 * share one queue and one lock beside the target, never beside the
 * link. A missing final component is canonicalized through its
 * parent directory. A symlink loop stops after 40 hops and the
 * append then fails loudly as a persistence error.
 */
function canonicalTargetPath(filePath: string): string {
  let current = resolve(filePath);
  for (let hops = 0; hops < 40; hops += 1) {
    let info: Stats;
    try {
      info = lstatSync(current);
    } catch {
      try {
        return join(realpathSync(dirname(current)), basename(current));
      } catch {
        return current;
      }
    }
    if (!info.isSymbolicLink()) {
      try {
        return realpathSync(current);
      } catch {
        return current;
      }
    }
    let target: string;
    try {
      target = readlinkSync(current);
    } catch {
      return current;
    }
    current = isAbsolute(target) ? resolve(target) : resolve(dirname(current), target);
  }
  return current;
}

interface FileIdentity {
  canonicalPath: string;
  /** Queue key: device and inode when the file exists, else the path. */
  key: string;
  pathKey: string;
}

function fileIdentity(filePath: string): FileIdentity {
  const canonicalPath = canonicalTargetPath(filePath);
  const pathKey = `path:${canonicalPath}`;
  try {
    const info = statSync(canonicalPath);
    if (info.isFile()) {
      return { canonicalPath, key: `ino:${info.dev}:${info.ino}`, pathKey };
    }
  } catch {
    // Missing or unreadable target: the canonical path is the identity.
  }
  return { canonicalPath, key: pathKey, pathKey };
}

interface SharedFileQueue {
  queue: Promise<void>;
  pending: number;
  keys: Set<string>;
}

/**
 * In-process append queues, keyed by device and inode for an existing
 * file so hardlink aliases share one queue, and by canonical target
 * path before the file exists so dangling-symlink and target
 * spellings share one queue. Both keys are bound to the same queue
 * object when known. An entry is removed as soon as its queue is
 * idle, so the map holds only files with appends in flight and does
 * not grow with the number of files ever used.
 */
const sharedFileQueues = new Map<string, SharedFileQueue>();

function sharedQueueFor(identity: FileIdentity): SharedFileQueue {
  let shared = sharedFileQueues.get(identity.key) ?? sharedFileQueues.get(identity.pathKey);
  if (!shared) {
    shared = { queue: Promise.resolve(), pending: 0, keys: new Set() };
  }
  for (const key of [identity.key, identity.pathKey]) {
    const bound = sharedFileQueues.get(key);
    if (bound === undefined || bound === shared) {
      sharedFileQueues.set(key, shared);
      shared.keys.add(key);
    }
  }
  return shared;
}

function enqueueShared<T>(shared: SharedFileQueue, task: () => Promise<T>): Promise<T> {
  shared.pending += 1;
  const result = shared.queue.then(task);
  shared.queue = result.then(
    () => undefined,
    () => undefined,
  );
  const cleanup = (): void => {
    shared.pending -= 1;
    if (shared.pending === 0) {
      for (const key of shared.keys) {
        if (sharedFileQueues.get(key) === shared) sharedFileQueues.delete(key);
      }
      shared.keys.clear();
    }
  };
  void result.then(cleanup, cleanup);
  return result;
}

/**
 * Existing-id cache. Re-reading and re-validating the whole log on
 * every append is quadratic in log size, so the validated id set is
 * cached per file inode, bounded to 32 files with least-recently-used
 * eviction. A cache entry is used only when a fresh stat under the
 * append lock matches the cached device, inode, size, mtime, and
 * ctime exactly; any external append, rewrite, or replacement
 * changes at least one of those and forces a full re-read and
 * re-validation. The residual risk is an external rewrite that
 * preserves size and restores mtime within the same ctime tick on a
 * coarse-timestamp filesystem; cooperating writers hold the lock and
 * update the cache after their own append, so only a non-cooperating
 * writer can exploit that window. After an append, the updated id
 * set is cached only when a stat, re-read, stat sandwich proves the
 * file still holds exactly the validated bytes plus the appended
 * bytes: both stats name the validated device and inode at exactly
 * the validated size plus the appended byte length with identical
 * mtime and ctime, the re-read prefix hashes to the validated
 * content hash, and the re-read suffix equals the appended bytes.
 * A same-size interleaved rewrite between validation and that
 * sandwich therefore fails the prefix hash even though every stat
 * field it leaves behind looks expected, and any mismatch deletes
 * the cache entry instead of storing ids under a stat they do not
 * describe, so the next append re-reads and re-validates the log
 * and refuses a duplicate the rewrite introduced. The sandwich
 * re-reads bytes but does not re-parse them, so the cache still
 * avoids the quadratic parse and validation cost.
 */
const MAX_CACHED_FILES = 32;

interface CachedExistingState {
  dev: number;
  ino: number;
  size: number;
  mtimeMs: number;
  ctimeMs: number;
  ids: Set<string>;
  needsLeadingNewline: boolean;
  /** SHA-256 of the exact validated file bytes, hex encoded. */
  contentHash: string;
}

function contentHashOf(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

const existingStateCache = new Map<string, CachedExistingState>();

function cacheKeyFor(info: Stats): string {
  return `ino:${info.dev}:${info.ino}`;
}

function cacheLookup(info: Stats): CachedExistingState | undefined {
  const key = cacheKeyFor(info);
  const cached = existingStateCache.get(key);
  if (!cached) return undefined;
  if (
    cached.dev !== info.dev ||
    cached.ino !== info.ino ||
    cached.size !== info.size ||
    cached.mtimeMs !== info.mtimeMs ||
    cached.ctimeMs !== info.ctimeMs
  ) {
    existingStateCache.delete(key);
    return undefined;
  }
  existingStateCache.delete(key);
  existingStateCache.set(key, cached);
  return cached;
}

function cacheStore(
  info: Stats,
  ids: Set<string>,
  needsLeadingNewline: boolean,
  contentHash: string,
): void {
  const key = cacheKeyFor(info);
  existingStateCache.delete(key);
  existingStateCache.set(key, {
    dev: info.dev,
    ino: info.ino,
    size: info.size,
    mtimeMs: info.mtimeMs,
    ctimeMs: info.ctimeMs,
    ids: new Set(ids),
    needsLeadingNewline,
    contentHash,
  });
  while (existingStateCache.size > MAX_CACHED_FILES) {
    const oldest = existingStateCache.keys().next().value as string;
    existingStateCache.delete(oldest);
  }
}

interface ParsedReceiptText {
  receipts: ReceiptWithIdentity[];
  ids: Set<string>;
  needsLeadingNewline: boolean;
}

/**
 * Decode receipt log bytes strictly. Invalid UTF-8 is refused
 * instead of being silently replaced with U+FFFD, which could turn
 * corrupt bytes into a valid-looking receipt, and a leading byte
 * order mark is refused instead of being stripped. Both the append
 * validation path and readFile decode through here, so they accept
 * and refuse exactly the same files.
 */
function decodeReceiptBytes(bytes: Buffer): string {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw new Error("Receipt log starts with a UTF-8 byte order mark; the log is refused");
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error("Receipt log is not valid UTF-8; the log is refused");
  }
}

async function readReceiptFileText(filePath: string): Promise<string> {
  return decodeReceiptBytes(await readFile(filePath));
}

interface JsonScanFrame {
  isObject: boolean;
  keys: Set<string>;
  /** Object: expecting a key, a colon, or a value. Array: a value. */
  expecting: "key" | "colon" | "value" | "comma";
}

/**
 * Refuse duplicate keys anywhere in one receipt line, including
 * nested payment response objects and keys that only collide after
 * escape decoding, such as "id" and its unicode-escaped spelling.
 * JSON.parse silently keeps the last duplicate, which would let a
 * hand-edited line claim one id or amount and record another. The
 * line has already parsed as valid JSON before this scan runs, so
 * the scanner only tracks structure: string tokens are decoded
 * exactly, and braces or key-like text inside string values are
 * never mistaken for structure. The scan is iterative, so a deeply
 * nested line cannot overflow the stack here.
 */
function assertNoDuplicateJsonKeys(line: string, lineNumber: number): void {
  const stack: JsonScanFrame[] = [];
  let index = 0;
  const valueComplete = (): void => {
    const parent = stack[stack.length - 1];
    if (parent) parent.expecting = "comma";
  };
  const readString = (decode: boolean): string => {
    // line[index] is the opening quote of a valid JSON string.
    // Only key strings are decoded; value strings are skipped
    // without building a copy.
    let result = "";
    index += 1;
    while (index < line.length) {
      const char = line[index] as string;
      if (char === '"') {
        index += 1;
        return result;
      }
      if (!decode) {
        index += char === "\\" ? 2 : 1;
        continue;
      }
      if (char === "\\") {
        const escape = line[index + 1] as string;
        if (escape === "u") {
          result += String.fromCharCode(
            Number.parseInt(line.slice(index + 2, index + 6), 16),
          );
          index += 6;
        } else {
          const decoded: Record<string, string> = {
            '"': '"',
            "\\": "\\",
            "/": "/",
            b: "\b",
            f: "\f",
            n: "\n",
            r: "\r",
            t: "\t",
          };
          result += decoded[escape] ?? escape;
          index += 2;
        }
        continue;
      }
      result += char;
      index += 1;
    }
    return result;
  };
  while (index < line.length) {
    const char = line[index] as string;
    if (char === " " || char === "\t" || char === "\r") {
      index += 1;
      continue;
    }
    const frame = stack[stack.length - 1];
    if (char === "{") {
      stack.push({ isObject: true, keys: new Set(), expecting: "key" });
      index += 1;
      continue;
    }
    if (char === "[") {
      stack.push({ isObject: false, keys: new Set(), expecting: "value" });
      index += 1;
      continue;
    }
    if (char === "}" || char === "]") {
      stack.pop();
      index += 1;
      valueComplete();
      continue;
    }
    if (char === ":") {
      if (frame) frame.expecting = "value";
      index += 1;
      continue;
    }
    if (char === ",") {
      if (frame) frame.expecting = frame.isObject ? "key" : "value";
      index += 1;
      continue;
    }
    if (char === '"') {
      const isKey = frame?.isObject === true && frame.expecting === "key";
      const text = readString(isKey);
      if (frame?.isObject && frame.expecting === "key") {
        if (frame.keys.has(text)) {
          throw new Error(
            `Receipt log line ${lineNumber} contains duplicate JSON keys; the log is refused`,
          );
        }
        frame.keys.add(text);
        frame.expecting = "colon";
      } else {
        valueComplete();
      }
      continue;
    }
    // Number, true, false, or null: consume to the next delimiter.
    while (index < line.length && !" \t\r,}]".includes(line[index] as string)) {
      index += 1;
    }
    valueComplete();
  }
}

/**
 * Parse receipt log text with exactly the normalization readFile
 * applies. Blank lines are skipped. A final line without a trailing
 * newline is accepted only when it is a complete valid receipt, and
 * the caller prepends a newline before appending after it. A partial
 * final line, an invalid line, or a duplicate id inside the existing
 * log refuses the append: nothing is ever appended onto a partial
 * line, and the file is left untouched for an operator to repair.
 */
function parseReceiptText(
  text: string,
  duplicateError: (id: string, line: number) => Error,
): ParsedReceiptText {
  const receipts: ReceiptWithIdentity[] = [];
  const ids = new Set<string>();
  const lines = text.split("\n");
  for (let index = 0; index < lines.length; index += 1) {
    // Only JSON whitespace is trimmed. A byte order mark or other
    // unicode space padding a line is not JSON whitespace, so it
    // reaches JSON.parse and is refused instead of being stripped.
    const line = (lines[index] ?? "").replace(/^[ \t\r]+|[ \t\r]+$/g, "");
    if (line.length === 0) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line) as unknown;
    } catch {
      throw new Error(`Receipt log line ${index + 1} is not valid JSON`);
    }
    assertNoDuplicateJsonKeys(line, index + 1);
    const receipt = normalizeReceipt(parsed, index + 1);
    if (ids.has(receipt.id)) throw duplicateError(receipt.id, index + 1);
    ids.add(receipt.id);
    receipts.push(receipt);
  }
  return {
    receipts,
    ids,
    needsLeadingNewline: text.length > 0 && !text.endsWith("\n"),
  };
}

interface ExistingState {
  ids: Set<string>;
  needsLeadingNewline: boolean;
  cacheKey: string | undefined;
  /**
   * Device, inode, size, and content hash of the exact file state
   * that was validated. The post-append cache store verifies the
   * re-read file against this, so an interleaving writer that
   * changed the file between validation and the post-append
   * sandwich, even with a same-size rewrite, cannot poison the
   * cache with an id set that does not describe the stat it is
   * stored under. Undefined when no file existed at validation
   * time.
   */
  validated:
    | { dev: number; ino: number; size: number; contentHash: string }
    | undefined;
}

/**
 * Load and fully validate the existing log under the append lock,
 * using the id cache only on an exact stat match. The file is
 * stat-checked before and after reading; if a non-cooperating writer
 * changed it mid-read, the read is retried, and after three unstable
 * reads the append is refused rather than trusting a torn snapshot.
 */
async function loadExistingState(canonicalPath: string): Promise<ExistingState> {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    let before: Stats;
    try {
      before = await stat(canonicalPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        return {
          ids: new Set(),
          needsLeadingNewline: false,
          cacheKey: undefined,
          validated: undefined,
        };
      }
      throw error;
    }
    if (!before.isFile()) {
      throw new Error(`Receipt path ${canonicalPath} is not a regular file`);
    }
    const cached = cacheLookup(before);
    if (cached) {
      return {
        ids: cached.ids,
        needsLeadingNewline: cached.needsLeadingNewline,
        cacheKey: cacheKeyFor(before),
        validated: {
          dev: before.dev,
          ino: before.ino,
          size: before.size,
          contentHash: cached.contentHash,
        },
      };
    }
    let bytes: Buffer;
    let text: string;
    try {
      bytes = await readFile(canonicalPath);
      text = decodeReceiptBytes(bytes);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
      existingStateCache.delete(cacheKeyFor(before));
      throw error;
    }
    let after: Stats;
    try {
      after = await stat(canonicalPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
      throw error;
    }
    if (
      after.dev !== before.dev ||
      after.ino !== before.ino ||
      after.size !== before.size ||
      after.mtimeMs !== before.mtimeMs ||
      after.ctimeMs !== before.ctimeMs
    ) {
      continue;
    }
    let parsed: ParsedReceiptText;
    try {
      parsed = parseReceiptText(
        text,
        (id, line) =>
          new Error(
            `Receipt log line ${line} duplicates receipt id ${id}; ` +
              `the existing log is corrupt and the append is refused`,
          ),
      );
    } catch (error) {
      existingStateCache.delete(cacheKeyFor(before));
      throw error;
    }
    const contentHash = contentHashOf(bytes);
    cacheStore(after, parsed.ids, parsed.needsLeadingNewline, contentHash);
    return {
      ids: parsed.ids,
      needsLeadingNewline: parsed.needsLeadingNewline,
      cacheKey: cacheKeyFor(after),
      validated: {
        dev: after.dev,
        ino: after.ino,
        size: after.size,
        contentHash,
      },
    };
  }
  throw new Error(`Receipt file ${canonicalPath} kept changing while it was read`);
}

/**
 * Prove, after an append, that the file holds exactly the validated
 * bytes plus the appended bytes, sandwiched by two stats. Both
 * stats must name the validated device and inode at exactly the
 * validated size plus the appended byte length with identical mtime
 * and ctime, the re-read prefix must hash to the validated content
 * hash, and the re-read suffix must equal the appended bytes. Any
 * interleaving change, including a same-size rewrite that leaves
 * every stat field looking expected, fails one of those checks and
 * returns undefined, and the caller drops the cache entry so the
 * next append re-reads and re-validates the whole log. A rewrite
 * that lands after the second stat is caught by the next cache
 * lookup stat mismatch, subject to the coarse-timestamp residual
 * stated on the cache. On success the second stat and the hash of
 * the full verified bytes describe exactly the id set being cached.
 */
async function verifyAppendedContent(
  canonicalPath: string,
  validated: { dev: number; ino: number; size: number; contentHash: string },
  appended: Buffer,
): Promise<{ info: Stats; contentHash: string } | undefined> {
  const expectedSize = validated.size + appended.length;
  const matchesExpected = (info: Stats): boolean =>
    info.isFile() &&
    info.dev === validated.dev &&
    info.ino === validated.ino &&
    info.size === expectedSize;
  try {
    const before = await stat(canonicalPath);
    if (!matchesExpected(before)) return undefined;
    const bytes = await readFile(canonicalPath);
    const after = await stat(canonicalPath);
    if (
      !matchesExpected(after) ||
      after.mtimeMs !== before.mtimeMs ||
      after.ctimeMs !== before.ctimeMs ||
      bytes.length !== expectedSize
    ) {
      return undefined;
    }
    if (
      contentHashOf(bytes.subarray(0, validated.size)) !==
      validated.contentHash
    ) {
      return undefined;
    }
    if (!bytes.subarray(validated.size).equals(appended)) return undefined;
    return { info: after, contentHash: contentHashOf(bytes) };
  } catch {
    return undefined;
  }
}

const LOCK_TIMEOUT_MS = 5_000;
const LOCK_STALE_MS = 30_000;
const LOCK_POLL_MS = 10;
const LOCK_REFRESH_MS = 5_000;

interface ReceiptFileLock {
  release: () => Promise<void>;
}

let lockTrashCounter = 0;

/**
 * Remove a lock path only when it still names the exact inode the
 * caller observed. The path is renamed to a unique trash name first,
 * which only one remover can win, the renamed file is verified by
 * device and inode, and only a verified match is unlinked. A
 * mismatched file, meaning a fresh lock replaced the observed one in
 * the race window, is linked back to the lock path when possible and
 * is never unlinked, at the lock path or at the trash path, even
 * when link-back fails.
 */
async function removeLockIfInode(
  lockPath: string,
  dev: number,
  ino: number,
): Promise<boolean> {
  let current: Stats;
  try {
    current = await lstat(lockPath);
  } catch {
    return false;
  }
  if (current.dev !== dev || current.ino !== ino) return false;
  lockTrashCounter += 1;
  const trashPath =
    `${lockPath}.stale-${process.pid}-${Date.now()}-${lockTrashCounter}-` +
    `${Math.random().toString(36).slice(2, 10)}`;
  try {
    await rename(lockPath, trashPath);
  } catch {
    return false;
  }
  let renamed: Stats;
  try {
    renamed = await lstat(trashPath);
  } catch {
    return false;
  }
  if (renamed.dev === dev && renamed.ino === ino) {
    await unlink(trashPath).catch(() => undefined);
    return true;
  }
  try {
    await link(trashPath, lockPath);
    // The mismatched inode is back at the lock path, so removing
    // the trash name removes only the extra name, never the file.
    await unlink(trashPath).catch(() => undefined);
  } catch {
    // Link-back failed, usually because another lock already sits
    // at the lock path. The mismatched inode is a live lock some
    // other holder created, so it is never unlinked here. When the
    // lock path is absent it is renamed back; when it is occupied
    // the trash file is left in place rather than destroyed, which
    // leaks one stale-named file instead of breaking a live lock.
    try {
      await lstat(lockPath);
    } catch {
      await rename(trashPath, lockPath).catch(() => undefined);
    }
  }
  return false;
}

function pidIsAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

async function readLockHolderPid(lockPath: string): Promise<number | undefined> {
  let handle: FileHandle | undefined;
  try {
    handle = await open(lockPath, "r");
    const buffer = Buffer.alloc(128);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    const first = buffer.toString("utf8", 0, bytesRead).trim().split(/\s+/)[0] ?? "";
    const pid = Number(first);
    return Number.isSafeInteger(pid) && pid > 0 ? pid : undefined;
  } catch {
    return undefined;
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

/**
 * Steal a lock only when it is a regular file, untouched for over 30
 * seconds, and its recorded holder pid is missing, unparsable, or
 * dead. A live holder is never stolen from, however old the lock
 * looks, because the holder refreshes the lock mtime every 5 seconds
 * and a live pid with an old mtime means a hung holder, not a
 * crashed one; the waiter then fails at its deadline instead. A
 * directory, symlink, or other non-regular lock is foreign, is never
 * removed, and simply blocks until the deadline. The inode and mtime
 * are re-verified after reading the pid, and removal itself is
 * inode-verified, so a fresh lock created in the race window is not
 * unlinked.
 */
async function tryStealStaleLock(lockPath: string): Promise<boolean> {
  let info: Stats;
  try {
    info = await lstat(lockPath);
  } catch {
    return false;
  }
  if (!info.isFile()) return false;
  if (Date.now() - info.mtimeMs <= LOCK_STALE_MS) return false;
  const pid = await readLockHolderPid(lockPath);
  if (pid !== undefined && pidIsAlive(pid)) return false;
  let rechecked: Stats;
  try {
    rechecked = await lstat(lockPath);
  } catch {
    return false;
  }
  if (
    rechecked.dev !== info.dev ||
    rechecked.ino !== info.ino ||
    rechecked.mtimeMs !== info.mtimeMs ||
    Date.now() - rechecked.mtimeMs <= LOCK_STALE_MS
  ) {
    return false;
  }
  return removeLockIfInode(lockPath, info.dev, info.ino);
}

/**
 * Cross-process append lock: an exclusively created lock file, held
 * only while existing ids are validated, the duplicate check runs,
 * and the line is appended. The holder writes its pid into the lock
 * and refreshes its mtime every 5 seconds. Every wait iteration
 * checks the shared 5 second deadline and sleeps, including after a
 * stale-lock steal attempt and when the lock is a directory or
 * symlink, so waiting is never a busy loop and never unbounded. If
 * the lock cannot be taken within 5 seconds the append fails as a
 * persistence error and the receipt is held in memory only.
 * Release removes the lock path only when it still names the exact
 * inode this holder created.
 */
async function acquireReceiptFileLock(
  lockPath: string,
  deadline: number,
): Promise<ReceiptFileLock> {
  for (;;) {
    let handle: FileHandle;
    try {
      handle = await open(lockPath, "wx");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      await tryStealStaleLock(lockPath).catch(() => false);
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`Receipt file lock ${lockPath} could not be taken within 5 seconds`);
      }
      await new Promise((resolveSleep) =>
        setTimeout(resolveSleep, Math.min(LOCK_POLL_MS, remaining)),
      );
      continue;
    }
    let created: Stats;
    try {
      created = await handle.stat();
    } catch (error) {
      await handle.close().catch(() => undefined);
      throw error;
    }
    try {
      await handle.write(`${process.pid} ${new Date().toISOString()}\n`, 0, "utf8");
    } catch {
      // The lock is the file's existence and refreshed mtime. Its
      // contents are the holder pid used by the stale check.
    }
    const refresh = setInterval(() => {
      const now = new Date();
      void handle.utimes(now, now).catch(() => undefined);
    }, LOCK_REFRESH_MS);
    refresh.unref();
    let released = false;
    return {
      release: async () => {
        if (released) return;
        released = true;
        clearInterval(refresh);
        await handle.close().catch(() => undefined);
        await removeLockIfInode(lockPath, created.dev, created.ino).catch(
          () => false,
        );
      },
    };
  }
}

/**
 * Refuse lock-file names as receipt targets before anything is
 * touched. Any canonical basename ending in .lock is refused, which
 * covers a target that is another log's path lock ("x.jsonl.lock"),
 * a target matching the inode lock pattern
 * (".pocket-receipts-<dev>-<ino>.lock"), and the case where the
 * inode lock path would equal the canonical path itself. The bare
 * inode lock stem (".pocket-receipts-<dev>-<ino>" with no suffix)
 * is refused too, because its path lock would equal its inode lock
 * when the numbers match its own device and inode. Refusing by
 * name, before any lock is taken or any file is created, means a
 * seeded file at such a name is never appended to, stolen as a
 * stale lock, or unlinked. Matching is case-insensitive so a
 * case-insensitive filesystem cannot alias a refused name onto a
 * lock name. A symlink whose canonical target has an ordinary name
 * is unaffected; only the canonical basename is judged.
 */
function assertReceiptTargetNotLockName(canonicalPath: string): void {
  const name = basename(canonicalPath);
  if (/\.lock$/i.test(name) || /^\.pocket-receipts-\d+-\d+$/i.test(name)) {
    throw new Error(
      `Receipt path ${canonicalPath} uses a lock file name; ` +
        `lock file names are refused as receipt targets`,
    );
  }
}

/**
 * Append one receipt to the file under both cross-process locks: a
 * path lock beside the canonical target ("<target>.lock", so a
 * dangling symlink and its target agree) and, once the target exists
 * or has been created empty under the path lock, an inode lock beside
 * the target (".pocket-receipts-<dev>-<ino>.lock") so hardlink
 * aliases in the same directory serialize across processes even
 * though their path locks differ. Locks are always taken in that
 * order and share one 5 second deadline. The residual cross-process
 * gap is hardlink aliases in different directories: each directory
 * holds its own inode lock name, so those appends are serialized
 * in-process by the device-and-inode queue but not across processes;
 * use one canonical name across processes in that layout. If the
 * target inode changes while the locks are taken, the locks are
 * released and identity resolution retries within the same deadline.
 * onBeforeAppend runs after the existing log validates and the
 * duplicate check passes, immediately before the append itself.
 */
async function appendReceiptToFile(
  filePath: string,
  stored: ReceiptWithIdentity,
  deadline: number,
  onBeforeAppend: () => void,
): Promise<void> {
  for (;;) {
    const identity = fileIdentity(filePath);
    const canonicalPath = identity.canonicalPath;
    assertReceiptTargetNotLockName(canonicalPath);
    let identityChanged = false;
    const pathLockPath = `${canonicalPath}.lock`;
    const pathLock = await acquireReceiptFileLock(pathLockPath, deadline);
    try {
      let info: Stats | undefined;
      try {
        info = await stat(canonicalPath);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        info = undefined;
      }
      if (info && !info.isFile()) {
        throw new Error(`Receipt path ${canonicalPath} is not a regular file`);
      }
      if (!info) {
        await appendFile(canonicalPath, "", "utf8");
        info = await stat(canonicalPath);
      }
      const inodeLockPath = join(
        dirname(canonicalPath),
        `.pocket-receipts-${info.dev}-${info.ino}.lock`,
      );
      // Defense in depth behind the name refusal above, which
      // already makes both equalities impossible by basename: never
      // take a lock that is the receipt file itself, and never take
      // the same lock twice under its two names.
      if (inodeLockPath === canonicalPath || inodeLockPath === pathLockPath) {
        throw new Error(
          `Receipt path ${canonicalPath} collides with its own lock file; ` +
            `the append is refused`,
        );
      }
      const inodeLock = await acquireReceiptFileLock(inodeLockPath, deadline);
      try {
        let current: Stats | undefined;
        try {
          current = await stat(canonicalPath);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
          current = undefined;
        }
        if (!current || current.dev !== info.dev || current.ino !== info.ino) {
          identityChanged = true;
        } else {
          const existing = await loadExistingState(canonicalPath);
          if (existing.ids.has(stored.id)) {
            throw new DuplicateReceiptError(stored.id);
          }
          onBeforeAppend();
          const appended = Buffer.from(
            `${existing.needsLeadingNewline ? "\n" : ""}${JSON.stringify(stored)}\n`,
            "utf8",
          );
          try {
            await appendFile(canonicalPath, appended);
          } catch (error) {
            if (existing.cacheKey) existingStateCache.delete(existing.cacheKey);
            throw error;
          }
          // Cache only when the stat, re-read, stat sandwich proves
          // the file holds exactly the validated bytes plus the
          // bytes just appended. A lock-ignoring writer that
          // interleaved its own append, replaced the file, or
          // rewrote it at the same size fails that proof, and
          // caching the validated id set under the resulting stat
          // would poison duplicate checks with ids the set does
          // not contain. On any mismatch the cache entry is
          // deleted instead, so the next append re-reads the log
          // and refuses a duplicate the interleaving introduced.
          // The append itself already landed either way, so a
          // failed proof never fails the record.
          const verified =
            existing.validated === undefined
              ? undefined
              : await verifyAppendedContent(
                  canonicalPath,
                  existing.validated,
                  appended,
                );
          if (verified) {
            const ids = new Set(existing.ids);
            ids.add(stored.id);
            cacheStore(verified.info, ids, false, verified.contentHash);
          } else {
            if (existing.cacheKey) existingStateCache.delete(existing.cacheKey);
            if (existing.validated) {
              existingStateCache.delete(
                `ino:${existing.validated.dev}:${existing.validated.ino}`,
              );
            }
          }
          return;
        }
      } finally {
        await inodeLock.release();
      }
    } finally {
      await pathLock.release();
    }
    if (identityChanged) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(
          `Receipt file ${canonicalPath} kept changing identity and could not be locked within 5 seconds`,
        );
      }
      await new Promise((resolveSleep) =>
        setTimeout(resolveSleep, Math.min(LOCK_POLL_MS, remaining)),
      );
      continue;
    }
  }
}

/**
 * Receipt log. Every terminal receipt is snapshotted field by field,
 * validated for a possible mode, outcome, validation, verification,
 * amount, asset, payer, and payment-response combination, including
 * charged never exceeding quoted, settled receipts carrying a
 * consistent payment response whose asset and payer aliases match
 * the receipt, and settlement-unknown receipts carrying only the
 * known-field payment response shape with its fixed markers, then
 * cloned, frozen, and held in memory. Records are
 * serialized within this process, and instances pointing at the same
 * file, by canonical target path or by device and inode for hardlink
 * aliases, share one append queue, so memory order matches file
 * order. Before every file append the existing log is validated with
 * the same normalization readFile applies, under cross-process lock
 * files beside the canonical target, so a restart or a second
 * instance or process cannot append an id that is already present,
 * and a corrupt, duplicate-bearing, invalid-UTF-8, byte-order-mark,
 * duplicate-JSON-key, or partial-final-line log refuses the append
 * untouched instead of being appended onto, exactly as readFile
 * refuses it. Lock file names, including any name ending in .lock
 * and the bare inode lock stem, are refused as receipt targets
 * before anything is touched, and an empty file path is refused at
 * construction instead of silently selecting memory-only mode. A
 * complete final line without a trailing newline gets a newline
 * prepended before the new line. When a file is configured the
 * receipt is appended as JSON lines; if that append fails, the
 * receipt stays held in memory as a memory-only terminal record, is
 * listed by unpersistedEntries(), and a ReceiptPersistenceError
 * carrying the frozen receipt is thrown so the failure surfaces
 * instead of vanishing. Duplicate receipt ids are refused with
 * DuplicateReceiptError and are not added to memory or the file, and
 * an invalid receipt is refused with a plain Error and is not held
 * either; only persistence failures hold a memory-only record, so
 * the error type always says whether the receipt was kept. A
 * memory-only receipt cannot be re-recorded on the same instance,
 * because its id is already held and a retry is a duplicate;
 * reconcile it manually, or record it from a fresh instance once the
 * file is repaired, since the file does not contain its id.
 * entries() and totalChargedAtomic() cover
 * this instance only, not receipts loaded from the file. A crash
 * during append can leave a partial final line which readFile
 * rejects loudly and which blocks further appends until repaired, a
 * crashed writer can leave a lock file that blocks appends until it
 * is 30 seconds old with a dead holder pid, a live but hung holder
 * blocks appends until the 5 second lock deadline fails them, a
 * foreign directory or symlink at a lock path is never removed and
 * blocks until the same deadline, hardlink aliases in different
 * directories are not lock-serialized across processes, and a
 * memory-only receipt does not survive process exit. Reconcile
 * unpersisted entries before trusting the file alone.
 */
export class ReceiptLog {
  readonly #filePath: string | undefined;
  readonly #entries: ReceiptWithIdentity[] = [];
  readonly #ids = new Set<string>();
  readonly #unpersistedIds = new Set<string>();
  #queue: Promise<void> = Promise.resolve();

  constructor(filePath?: string) {
    // An empty path is refused, never silently treated as the
    // memory-only mode that omitting the argument selects. A
    // caller that configured a file must not lose persistence to
    // an empty configuration value without an error.
    if (
      filePath !== undefined &&
      (typeof filePath !== "string" || filePath.length === 0)
    ) {
      throw new Error("Receipt log file path must be a non-empty string when provided");
    }
    this.#filePath = filePath;
  }

  async record(receipt: Receipt): Promise<Receipt> {
    const stored = normalizeReceipt(receipt, 0);
    const task = this.#queue.then(() => this.#recordSerialized(stored));
    this.#queue = task.then(
      () => undefined,
      () => undefined,
    );
    return task;
  }

  async #recordSerialized(stored: ReceiptWithIdentity): Promise<Receipt> {
    if (this.#ids.has(stored.id)) throw new DuplicateReceiptError(stored.id);
    if (!this.#filePath) {
      this.#ids.add(stored.id);
      this.#entries.push(stored);
      return stored;
    }
    const filePath = this.#filePath;
    const shared = sharedQueueFor(fileIdentity(filePath));
    return enqueueShared(shared, async () => {
      if (this.#ids.has(stored.id)) throw new DuplicateReceiptError(stored.id);
      let heldInMemory = false;
      const holdInMemory = (): void => {
        if (heldInMemory) return;
        heldInMemory = true;
        this.#ids.add(stored.id);
        this.#entries.push(stored);
      };
      try {
        await appendReceiptToFile(filePath, stored, Date.now() + LOCK_TIMEOUT_MS, holdInMemory);
        return stored;
      } catch (error) {
        if (error instanceof DuplicateReceiptError) throw error;
        holdInMemory();
        this.#unpersistedIds.add(stored.id);
        throw new ReceiptPersistenceError(stored, error);
      }
    });
  }

  /** Frozen copies. Mutating a returned receipt cannot change the log. */
  entries(): Receipt[] {
    return this.#entries.map((entry) =>
      deepFreeze(cloneJson(entry, "Receipt", RECEIPT_CLONE_LIMITS) as Receipt),
    );
  }

  /** Terminal receipts held in memory because the file append failed. */
  unpersistedEntries(): Receipt[] {
    return this.entries().filter((entry) => this.#unpersistedIds.has(entry.id));
  }

  totalChargedAtomic(): bigint {
    return this.#entries.reduce((sum, entry) => sum + BigInt(entry.chargedAtomic), 0n);
  }

  static async readFile(filePath: string): Promise<Receipt[]> {
    if (typeof filePath !== "string" || filePath.length === 0) {
      throw new Error("Receipt log file path must be a non-empty string when provided");
    }
    const info = await stat(filePath);
    if (!info.isFile()) {
      throw new Error(`Receipt path ${filePath} is not a regular file`);
    }
    const text = await readReceiptFileText(filePath);
    return parseReceiptText(text, (id) => new DuplicateReceiptError(id)).receipts;
  }
}

export function newReceiptId(): string {
  return `rcpt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
}
